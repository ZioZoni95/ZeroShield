// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

// Package canary: esche anti-ransomware via fanotify (vedi docs/CANARY.md).
//
// Due trigger, stessa filosofia audit/enforce del resto dello scudo:
//   - tocco canary (open/write/close di un file esca) -> kill in enforce, alert in audit.
//   - massa di rename/delete/close-write per PID oltre soglia -> solo alert
//     (mai kill: troppi falsi positivi da compilazioni e backup).
//
// Il kill e' l'unico punto dove il demone agisce invece di osservare: per questo
// non killa mai pid<=1, se stesso, né in audit. fanotify richiede CAP_SYS_ADMIN:
// senza privilegi Start fallisce e il resto dello scudo continua.
package canary

import (
	"crypto/rand"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Kind di evento osservato (nomi stabili per log e IPC).
type Kind string

const (
	KindOpen   Kind = "open"
	KindWrite  Kind = "write"
	KindDelete Kind = "delete"
	KindRename Kind = "rename"
)

// Verdict del detector: osserva, avvisa, o neutralizza.
type Verdict int

const (
	VerdictIgnore Verdict = iota
	VerdictAlert
	VerdictKill
)

// Hit: un fatto attribuito a un PID.
type Hit struct {
	PID     int
	Exe     string
	Path    string
	Kind    Kind
	Canary  bool
	Verdict Verdict
	Enforce bool
	At      time.Time
	Reason  string
	KillErr error
	Killed  bool
}

// Detector: logica pura e testabile senza fd fanotify né root.
// canaries = set di path esca (assoluti, puliti). exclude = sottostringhe exe
// saltate dal conteggio massa (mai dal trip canary: le esche non si toccano).
type Detector struct {
	burstCount int
	window     time.Duration
	exclude    []string
	canaries   map[string]bool
	allowExe   map[string]bool // exe (percorso esatto) che puo' toccare le esche

	mu       sync.Mutex
	hits     map[int][]time.Time
	cooldown map[int]time.Time
}

func NewDetector(burstCount int, burstSecs int, exclude []string, canaries []string) *Detector {
	set := map[string]bool{}
	for _, c := range canaries {
		set[filepath.Clean(c)] = true
	}
	return &Detector{
		burstCount: burstCount,
		window:     time.Duration(burstSecs) * time.Second,
		exclude:    exclude,
		canaries:   set,
		hits:       map[int][]time.Time{},
		cooldown:   map[int]time.Time{},
	}
}

// SetAllowExe: percorsi esatti di binari fidati che possono aprire le esche senza
// scatenare allarme o kill (indicizzatori, backup). Confronto esatto su /proc/<pid>/exe:
// niente sottostringhe, un nome simile in una cartella scrivibile non passa.
// Chiamarlo prima di Start dei loop (non e' sincronizzato).
func (d *Detector) SetAllowExe(paths []string) {
	d.allowExe = map[string]bool{}
	for _, p := range paths {
		if p != "" {
			d.allowExe[filepath.Clean(p)] = true
		}
	}
}

func (d *Detector) excluded(exe string) bool {
	for _, e := range d.exclude {
		if e != "" && strings.Contains(exe, e) {
			return true
		}
	}
	return false
}

// Record valuta un evento. isCanary = path risolto dentro il set esche.
// Ritorna il verdetto; l'azione (kill/log) sta al chiamante.
func (d *Detector) Record(pid int, exe, path string, kind Kind, enforce bool, now time.Time) Verdict {
	if pid <= 1 {
		return VerdictIgnore // mai pid 1/init: fail-safe contro kill catastrofici
	}
	if d.canaries[filepath.Clean(path)] {
		if exe != "" && d.allowExe[exe] {
			return VerdictIgnore
		}
		if enforce {
			return VerdictKill
		}
		return VerdictAlert
	}
	if kind != KindRename && kind != KindDelete && kind != KindWrite {
		return VerdictIgnore // open/letture non contano per la massa
	}
	if d.excluded(exe) {
		return VerdictIgnore
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.Sub(d.cooldown[pid]) < d.window {
		return VerdictIgnore // un allarme per finestra basta, niente spam
	}
	// Senza pulizia le due mappe tengono per sempre ogni PID visto.
	if len(d.hits)+len(d.cooldown) > maxTracked {
		d.prune(now)
	}
	h := d.hits[pid]
	// Tieni solo la finestra: slice senza riallocazioni selvagge.
	kept := h[:0]
	for _, t := range h {
		if now.Sub(t) < d.window {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	d.hits[pid] = kept
	if len(kept) >= d.burstCount {
		d.cooldown[pid] = now
		delete(d.hits, pid)
		return VerdictAlert
	}
	return VerdictIgnore
}

const maxTracked = 1024

func (d *Detector) prune(now time.Time) {
	for pid, h := range d.hits {
		if now.Sub(h[len(h)-1]) >= d.window {
			delete(d.hits, pid)
		}
	}
	for pid, t := range d.cooldown {
		if now.Sub(t) >= d.window {
			delete(d.cooldown, pid)
		}
	}
}

// Owner: utente a cui assegnare cartelle ed esche create dal demone. Il demone gira
// come root: senza chown una ~/Documents mancante nascerebbe di root e l'utente non
// potrebbe piu' scriverci. nil = nessun chown (test, esecuzione non root).
type Owner struct{ UID, GID int }

// mkdirAllOwned come os.MkdirAll, ma assegna all'owner SOLO le directory che crea:
// quelle gia' esistenti restano com'erano.
func mkdirAllOwned(dir string, perm os.FileMode, o *Owner) error {
	if fi, err := os.Stat(dir); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%s non e' una directory", dir)
		}
		return nil
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := mkdirAllOwned(parent, perm, o); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, perm); err != nil && !os.IsExist(err) {
		return err
	}
	if o != nil {
		return os.Lchown(dir, o.UID, o.GID)
	}
	return nil
}

// checkInHome: una cartella scritta sotto la home che, risolti i collegamenti, finisce in una directory di altri
// (es. ~/Documents -> /etc) farebbe creare al demone root file intestati all'utente dentro cartelle di sistema.
// shortcut: controllo prima dell'uso, non atomico; per chiuderlo servirebbe openat2(RESOLVE_NO_SYMLINKS).
func checkInHome(home, dir string, o *Owner) error {
	if o == nil || !strings.HasPrefix(filepath.Clean(dir)+"/", filepath.Clean(home)+"/") {
		return nil // percorso assoluto scelto dall'amministratore
	}
	for cur := filepath.Clean(dir); ; cur = filepath.Dir(cur) {
		fi, err := os.Stat(cur)
		if os.IsNotExist(err) && cur != filepath.Dir(cur) {
			continue
		}
		if err != nil {
			return fmt.Errorf("canary %s: %w", cur, err)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != o.UID {
			return fmt.Errorf("canary %s: non e' una cartella dell'utente protetto (collegamento verso il sistema?)", cur)
		}
		return nil
	}
}

// inodes: l'identita' attuale di ogni esca (0 = non c'e').
func inodes(paths []string) map[string]uint64 {
	m := make(map[string]uint64, len(paths))
	for _, p := range paths {
		m[p] = 0
		if fi, err := os.Lstat(p); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				m[p] = st.Ino
			}
		}
	}
	return m
}

// rearm: un'esca cancellata, rinominata o sostituita perde il mark fanotify (che segue l'inode) e smetterebbe di
// essere sorvegliata in silenzio. Si ricrea se manca e si rimette il mark.
func (w *Watcher) rearm(o Options, paths []string, mark func(string) error) {
	defer w.wg.Done()
	known := inodes(paths)
	tick := time.NewTicker(rearmEvery)
	defer tick.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-tick.C:
		}
		now := inodes(paths)
		var changed []string
		for _, p := range paths {
			if now[p] == 0 || now[p] != known[p] {
				changed = append(changed, p)
			}
		}
		if len(changed) == 0 {
			continue
		}
		log.Printf("⚠️ canary: esche cancellate o sostituite, le ripristino: %v", changed)
		if _, err := DeployCanaries(o.Home, o.Dirs, o.Names, o.Owner); err != nil {
			log.Printf("⚠️ canary: ripristino non riuscito: %v", err)
		}
		for _, p := range changed {
			if err := mark(p); err != nil {
				log.Printf("⚠️ canary: %s non sorvegliata: %v", p, err)
			}
		}
		known = inodes(paths)
	}
}

const rearmEvery = 5 * time.Second

// DeployCanaries crea dir ed esche mancanti (4KB casuali, 0644 come file normali).
// Mai sovrascritte: un'esca esistente potrebbe essere un tuo file vero.
// Le esche si scrivono con O_EXCL|O_NOFOLLOW: se qualcuno ha piazzato un symlink con
// il nome di un'esca, il demone root non lo segue (niente scrittura su file altrui).
func DeployCanaries(home string, dirs, names []string, owner *Owner) ([]string, error) {
	var out []string
	for _, dir := range dirs {
		d := dir
		if !filepath.IsAbs(d) {
			d = filepath.Join(home, d)
		}
		if err := checkInHome(home, d, owner); err != nil {
			return out, err
		}
		if err := mkdirAllOwned(d, 0o755, owner); err != nil {
			return out, fmt.Errorf("canary mkdir %s: %w", d, err)
		}
		for _, n := range names {
			p := filepath.Join(d, n)
			out = append(out, p)
			if _, err := os.Lstat(p); err == nil {
				continue
			}
			buf := make([]byte, 4096)
			if _, err := rand.Read(buf); err != nil {
				return out, err
			}
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o644)
			if err != nil {
				return out, fmt.Errorf("canary write %s: %w", p, err)
			}
			_, werr := f.Write(buf)
			if werr == nil && owner != nil {
				werr = f.Chown(owner.UID, owner.GID)
			}
			if cerr := f.Close(); werr == nil {
				werr = cerr
			}
			if werr != nil {
				return out, fmt.Errorf("canary write %s: %w", p, werr)
			}
			log.Printf("🐤 esca creata: %s (non aprirla mai: ogni tocco e' allarme)", p)
		}
	}
	return out, nil
}

// Watcher: due gruppi fanotify + un loop per gruppo. Chiudere con Close.
//
// FIX: prima un solo gruppo senza FAN_REPORT_FID. Il kernel accetta
// FAN_DELETE/FAN_MOVED_* solo su gruppi FID, quindi fanotify_mark sulle dir
// falliva con EINVAL e il canary non partiva mai (verificato su kernel reale).
// Ma un gruppo FID non consegna fd negli eventi, e senza fd il path dell'esca
// non si ricava. Da qui due gruppi:
//   - baits: classico (fd negli eventi), esche con OPEN/MODIFY/CLOSE_WRITE -> path noto.
//   - dirs:  FAN_REPORT_FID, dir con DELETE/MOVED/CLOSE_WRITE dei figli -> conta
//     per massa, basta il PID (path non necessario).
type Watcher struct {
	baits int
	dirs  int
	det   *Detector

	// FIX: prima Close() chiudeva gli fd mentre i loop erano ancora in Read.
	// Il numero di fd veniva riusato dal prossimo fanotify_init e il vecchio loop
	// leggeva (e attribuiva al detector sbagliato) gli eventi del nuovo gruppo:
	// riprodotto con test ripetuti su kernel reale. Ora i loop aspettano in poll()
	// anche sul pipe di stop, escono, e solo dopo gli fd vengono chiusi.
	stopR, stopW int
	done         chan struct{}
	wg           sync.WaitGroup
	closeOnce    sync.Once
}

// Options di Start. Owner e' l'utente protetto (nil = nessun chown).
type Options struct {
	Home       string
	Dirs       []string
	Names      []string
	ExcludeExe []string // sottostringhe: solo conteggio massa
	AllowExe   []string // percorsi esatti: possono toccare le esche (filtrati da TrustedExe)
	BurstCount int
	BurstSecs  int
	Enforce    bool
	Owner      *Owner
}

// TrustedExe tiene solo i binari che un attaccante utente non puo' impersonare o
// sostituire: percorso assoluto, file regolare, proprietario root, non scrivibile da
// gruppo/altri, e ogni directory del percorso con la stessa proprieta'. Gli scartati
// tornano in rejected con il motivo, per il log.
func TrustedExe(paths []string) (ok []string, rejected map[string]string) {
	rejected = map[string]string{}
	for _, p := range paths {
		if reason := untrustedReason(p); reason != "" {
			rejected[p] = reason
			continue
		}
		ok = append(ok, p)
	}
	return ok, rejected
}

func untrustedReason(p string) string {
	if !filepath.IsAbs(p) {
		return "percorso non assoluto"
	}
	for cur := p; ; cur = filepath.Dir(cur) {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err.Error()
		}
		if cur == p && !fi.Mode().IsRegular() {
			return "non e' un file regolare (symlink?)"
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return cur + " non e' di root"
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return cur + " scrivibile da gruppo/altri"
		}
		if cur == "/" || filepath.Dir(cur) == cur {
			return ""
		}
	}
}

// Start arma dir (eventi figli) ed esche (open/write/close). Enforce decide kill/alert.
// onHit chiamato per ogni Alert/Kill: log + IPC nel demone.
func Start(o Options, onHit func(Hit)) (*Watcher, error) {
	home, dirs, names, enforce := o.Home, o.Dirs, o.Names, o.Enforce
	paths, err := DeployCanaries(home, dirs, names, o.Owner)
	if err != nil {
		return nil, err
	}
	allow, rejected := TrustedExe(o.AllowExe)
	for p, why := range rejected {
		log.Printf("⚠️ canary.allow_exe %q scartato: %s", p, why)
	}
	baits, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_LARGEFILE)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init (serve CAP_SYS_ADMIN/root): %w", err)
	}
	dfd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_FID, unix.O_RDONLY|unix.O_LARGEFILE)
	if err != nil {
		unix.Close(baits)
		return nil, fmt.Errorf("fanotify_init FID (kernel >= 5.1): %w", err)
	}
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		unix.Close(baits)
		unix.Close(dfd)
		return nil, fmt.Errorf("pipe: %w", err)
	}
	w := &Watcher{baits: baits, dirs: dfd, det: NewDetector(o.BurstCount, o.BurstSecs, o.ExcludeExe, paths),
		stopR: pipe[0], stopW: pipe[1], done: make(chan struct{})}
	w.det.SetAllowExe(allow)
	// Dir: conta massa sui figli. OPEN escluso qui (troppo rumore: ogni ls).
	for _, dir := range dirs {
		d := dir
		if !filepath.IsAbs(d) {
			d = filepath.Join(home, d)
		}
		mask := uint64(unix.FAN_CLOSE_WRITE | unix.FAN_DELETE | unix.FAN_MOVED_FROM | unix.FAN_MOVED_TO | unix.FAN_EVENT_ON_CHILD)
		if err := unix.FanotifyMark(dfd, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, d); err != nil {
			w.Close()
			return nil, fmt.Errorf("fanotify_mark dir %s: %w", d, err)
		}
	}
	// Esche: trip diretto su open/write/close (path noto via fd evento).
	markBait := func(p string) error {
		mask := uint64(unix.FAN_OPEN | unix.FAN_MODIFY | unix.FAN_CLOSE_WRITE)
		return unix.FanotifyMark(baits, unix.FAN_MARK_ADD|unix.FAN_MARK_DONT_FOLLOW, mask, unix.AT_FDCWD, p)
	}
	for _, p := range paths {
		if err := markBait(p); err != nil {
			w.Close()
			return nil, fmt.Errorf("fanotify_mark esca %s: %w", p, err)
		}
	}
	w.wg.Add(3)
	go w.rearm(o, paths, markBait)
	go w.loop(baits, enforce, onHit)
	go w.loop(dfd, enforce, onHit)
	return w, nil
}

// Close ferma i loop, li aspetta e solo allora chiude gli fd. Idempotente.
func (w *Watcher) Close() error {
	var err error
	w.closeOnce.Do(func() {
		_, _ = unix.Write(w.stopW, []byte{1})
		close(w.done)
		w.wg.Wait()
		for _, fd := range []int{w.baits, w.dirs, w.stopR, w.stopW} {
			if e := unix.Close(fd); e != nil && err == nil {
				err = e
			}
		}
	})
	return err
}

// metadata fanotify: event_len u32, vers u8, res u8, metadata_len u16,
// mask u64, fd i32, pid i32 = 24 byte little-endian (layout kernel stabile).
// Nei gruppi FID fd vale FAN_NOFD (-1) e seguono record info: event_len li
// comprende, quindi saltarli e' gratis.
func (w *Watcher) loop(fd int, enforce bool, onHit func(Hit)) {
	defer w.wg.Done()
	buf := make([]byte, 8192)
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(w.stopR), Events: unix.POLLIN}}
	for {
		if _, err := unix.Poll(fds, -1); err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if fds[1].Revents != 0 {
			return // Close(): stop prima che l'fd venga chiuso e riusato
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			return
		}
		off := 0
		for off+24 <= n {
			mask := u64le(buf[off+8:])
			efd := int(i32le(buf[off+16:]))
			pid := int(i32le(buf[off+20:]))
			elen := int(u32le(buf[off:]))
			if elen <= 0 {
				break
			}
			w.handle(mask, efd, pid, enforce, onHit)
			if efd >= 0 {
				unix.Close(efd)
			}
			off += elen
		}
	}
}

func (w *Watcher) handle(mask uint64, efd int, pid int, enforce bool, onHit func(Hit)) {
	var kind Kind
	var needPath bool
	switch {
	case mask&uint64(unix.FAN_DELETE) != 0:
		kind, needPath = KindDelete, false // path ignoto senza DFID: conta per massa
	case mask&uint64(unix.FAN_MOVED_FROM|unix.FAN_MOVED_TO) != 0:
		kind, needPath = KindRename, false
	case mask&uint64(unix.FAN_CLOSE_WRITE|unix.FAN_MODIFY) != 0:
		kind, needPath = KindWrite, true
	case mask&uint64(unix.FAN_OPEN) != 0:
		kind, needPath = KindOpen, true
	default:
		return
	}
	path := ""
	if needPath && efd >= 0 {
		if link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", efd)); err == nil {
			path = link
		}
	}
	now := time.Now()
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	// Per eventi senza path (delete/move su dir) il trip canary non e'
	// attribuibile: valgono solo per la massa (documentato in CANARY.md).
	v := w.det.Record(pid, exe, path, kind, enforce, now)
	if v == VerdictIgnore {
		return
	}
	hit := Hit{PID: pid, Exe: exe, Path: path, Kind: kind, At: now, Enforce: enforce,
		Canary: w.det.canaries[filepath.Clean(path)]}
	if v == VerdictKill {
		hit.Verdict = VerdictKill
		hit.Reason = "tocco esca canary"
		if pid != os.Getpid() {
			if err := unix.Kill(pid, unix.SIGKILL); err != nil {
				hit.KillErr = err
			} else {
				hit.Killed = true
			}
		}
	} else {
		hit.Verdict = VerdictAlert
		if w.det.canaries[filepath.Clean(path)] {
			hit.Canary = true
			hit.Reason = "tocco esca canary (audit: solo log)"
		} else {
			hit.Reason = "massa rename/delete oltre soglia"
		}
	}
	onHit(hit)
}

func u32le(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
func u64le(b []byte) uint64 {
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}
func i32le(b []byte) int32 { return int32(u32le(b)) }
