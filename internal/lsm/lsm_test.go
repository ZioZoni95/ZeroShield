// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package lsm

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zt-shield/internal/config"
)

func TestTrustedExeSystemBinary(t *testing.T) {
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("niente /bin/sh")
	}
	if err := trustedExe(sh); err != nil {
		t.Fatalf("binario di sistema rifiutato: %v", err)
	}
}

func TestTrustedExeRejectsWritable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "aws")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Non root: la tempdir e' dell'utente, va rifiutata.
	// Root: la tempdir e' di root ma /tmp e' scrivibile da tutti, idem.
	if err := trustedExe(exe); err == nil {
		t.Fatal("binario in directory utente/temp accettato")
	}
	if os.Geteuid() == 0 {
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := trustedExe(exe); err == nil {
			t.Fatal("binario in directory world-writable accettato")
		}
	}
}

func TestExpandSkipsForeignSymlink(t *testing.T) {
	home := t.TempDir()
	own := filepath.Join(home, ".ssh", "id_ok")
	if err := os.MkdirAll(filepath.Dir(own), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(own, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlink dell'utente verso un file di sistema: non deve diventare "segreto".
	if err := os.Symlink("/etc/hostname", filepath.Join(home, ".ssh", "id_evil")); err != nil {
		t.Fatal(err)
	}
	uid := int64(os.Getuid())
	if uid == 0 {
		// Da root /etc/hostname e' dello stesso uid: simula un utente diverso.
		uid = 4242
		if err := os.Chown(own, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}
	got := expand(home, ".ssh/id_*", uid)
	if len(got) != 1 || got[0] != own {
		t.Fatalf("expand = %v, atteso solo %s", got, own)
	}
	// Pattern assoluto (admin): nessun filtro proprietario.
	if got := expand(home, "/etc/hostname", uid); len(got) != 1 {
		t.Fatalf("pattern assoluto filtrato: %v", got)
	}
}

func writeFiles(t *testing.T, dir string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func hasKey(t *testing.T, sel selection, path string) bool {
	t.Helper()
	k, ok := fileKey(path)
	if !ok {
		t.Fatalf("stat %s", path)
	}
	_, in := sel.want[k]
	return in
}

// Un processo che inonda una directory protetta non deve spingere fuori le chiavi vere
// di un'altra regola, ne' quelle nominate esplicitamente nella stessa.
func TestSelectFilesFloodDoesNotEvictRealSecrets(t *testing.T) {
	home := t.TempDir()
	// Regola "browser": directory enorme riempita da un processo ostile.
	writeFiles(t, filepath.Join(home, "flood"), 4500)
	// Regola "ssh": una chiave vera, nominata.
	key := filepath.Join(home, ".ssh", "id_ed25519")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []config.Rule{
		{Name: "browser", Paths: []string{"flood"}, Allow: []string{"x"}},
		{Name: "ssh", Paths: []string{".ssh/id_*"}, Allow: []string{"ssh"}},
	}
	sel := selectFiles(home, rules, -1)
	if !hasKey(t, sel, key) {
		t.Fatal("la chiave vera e' stata sfrattata dal diluvio")
	}
	walked := len(sel.want) - 1
	if walked != maxWalkedPerRule {
		t.Errorf("file della regola inondata = %d, atteso il tetto %d", walked, maxWalkedPerRule)
	}
	if sel.dropped["browser"] != 4500-maxWalkedPerRule {
		t.Errorf("scartati dichiarati = %d, attesi %d", sel.dropped["browser"], 4500-maxWalkedPerRule)
	}
	if _, bad := sel.dropped["ssh"]; bad {
		t.Error("la regola ssh non ha perso nulla")
	}
}

// Anche con la mappa piena di file "camminati", i file nominati dell'ultima regola
// entrano comunque, e il totale non supera mai la capienza.
func TestSelectFilesNamedFilesWinWhenMapIsFull(t *testing.T) {
	if testing.Short() {
		t.Skip("crea ~20000 file")
	}
	home := t.TempDir()
	var rules []config.Rule
	for i := 0; i < 5; i++ {
		d := fmt.Sprintf("dir%d", i)
		writeFiles(t, filepath.Join(home, d), 4200)
		rules = append(rules, config.Rule{Name: d, Paths: []string{d}, Allow: []string{"x"}})
	}
	secret := filepath.Join(home, "secret.key")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules = append(rules, config.Rule{Name: "named", Paths: []string{"secret.key"}, Allow: []string{"x"}})
	sel := selectFiles(home, rules, -1)
	if !hasKey(t, sel, secret) {
		t.Fatal("file nominato escluso da una mappa piena")
	}
	if len(sel.want) > maxProtectedFiles {
		t.Errorf("selezione %d > capienza %d", len(sel.want), maxProtectedFiles)
	}
	if len(sel.want) < maxProtectedFiles-1 {
		t.Errorf("la mappa doveva riempirsi: %d", len(sel.want))
	}
}

func TestSelectFilesDeterministic(t *testing.T) {
	home := t.TempDir()
	writeFiles(t, filepath.Join(home, "d"), 50)
	rules := []config.Rule{{Name: "r", Paths: []string{"d"}, Allow: []string{"x"}, DenyWrite: true}}
	a, b := selectFiles(home, rules, -1), selectFiles(home, rules, -1)
	if len(a.want) != 50 || len(b.want) != 50 {
		t.Fatalf("attesi 50 file, avuti %d/%d", len(a.want), len(b.want))
	}
	for k, v := range a.want {
		if b.want[k] != v {
			t.Fatal("selezione non deterministica")
		}
		if v&(1<<31) == 0 || v&^(1<<31) != 1 {
			t.Fatalf("valore %#x: attesi id=1 e bit deny_write", v)
		}
	}
}

func TestWatchBase(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		".ssh/id_*":              filepath.Join(home, ".ssh"),
		".ssh/id_ed25519":        filepath.Join(home, ".ssh"),
		".ssh":                   home,
		".aws/credentials":       home, // ~/.aws non esiste ancora: si guarda la home
		".mozilla/firefox/*/key": home,
	}
	for pat, want := range cases {
		if got := watchBase(home, pat); got != want {
			t.Errorf("watchBase(%q) = %q, atteso %q", pat, got, want)
		}
	}
}

// La finestra di rescan: un file creato o rinominato in una directory osservata fa
// scattare onChange subito, senza aspettare il rescan periodico.
func TestWatcherFiresOnRenameIntoPlace(t *testing.T) {
	dir := t.TempDir()
	fired := make(chan struct{}, 4)
	w, err := NewWatcher(func() { fired <- struct{}{} })
	if err != nil {
		t.Skipf("inotify non disponibile: %v", err)
	}
	defer w.Close()
	w.Set([]string{dir})
	if w.Watched() != 1 {
		t.Fatalf("directory osservate = %d", w.Watched())
	}
	tmp, final := filepath.Join(dir, ".id.tmp"), filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(tmp, []byte("nuova chiave"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, final); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fired:
	case <-time.After(5 * time.Second):
		t.Fatal("nessun rescan dopo il rename")
	}
	// ZS-003: a riposo la finestra tra la sostituzione e il rescan resta sotto mezzo secondo.
	time.Sleep(watchMinGap + 200*time.Millisecond) // lascia passare il minimo tra due rescan
	for len(fired) > 0 {
		<-fired
	}
	t0 := time.Now()
	if err := os.WriteFile(tmp, []byte("altra"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, final); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fired:
		if d := time.Since(t0); d > 500*time.Millisecond {
			t.Errorf("rescan dopo %v da una sostituzione a riposo, atteso < 500ms", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nessun rescan dopo il secondo rename")
	}
	// Raffica di eventi: debounce, non un rescan per file.
	for len(fired) > 0 {
		<-fired
	}
	for i := 0; i < 200; i++ {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("n%d", i)), nil, 0o600)
	}
	time.Sleep(watchMinGap + time.Second)
	if n := len(fired); n < 1 || n > 3 {
		t.Errorf("raffica di 200 file: %d rescan, attesi 1 (max 3)", n)
	}
	// Set vuoto = niente piu' osservazione.
	w.Set(nil)
	if w.Watched() != 0 {
		t.Error("Set(nil) deve togliere le watch")
	}
}

// Stress: tante sostituzioni atomiche in rapida successione. Il watcher non deve perdere l'ultima
// (dopo l'ultimo rename scatta sempre un rescan, che allinea le mappe) e non deve fare un rescan per file.
func TestWatcherStressRapidRenames(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var fires []time.Time
	w, err := NewWatcher(func() { mu.Lock(); fires = append(fires, time.Now()); mu.Unlock() })
	if err != nil {
		t.Skipf("inotify non disponibile: %v", err)
	}
	defer w.Close()
	w.Set([]string{dir})

	final := filepath.Join(dir, "id_ed25519")
	start := time.Now()
	var last time.Time
	for i := 0; i < 300; i++ {
		tmp := filepath.Join(dir, fmt.Sprintf(".id.%d.tmp", i))
		if err := os.WriteFile(tmp, []byte(fmt.Sprintf("v%d", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, final); err != nil {
			t.Fatal(err)
		}
		last = time.Now()
		time.Sleep(5 * time.Millisecond)
	}
	// Dopo l'ultimo rename deve esserci almeno un rescan entro il tempo massimo previsto.
	deadline := time.Now().Add(watchMinGap + 2*watchDebounce + 500*time.Millisecond)
	var afterLast bool
	for time.Now().Before(deadline) && !afterLast {
		mu.Lock()
		for _, f := range fires {
			if f.After(last) {
				afterLast = true
			}
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	if !afterLast {
		t.Fatal("nessun rescan dopo l'ultima sostituzione: le mappe resterebbero disallineate")
	}
	mu.Lock()
	n := len(fires)
	mu.Unlock()
	maxFires := int(time.Since(start)/watchMinGap) + 3
	if n > maxFires {
		t.Errorf("%d rescan per 300 rename in %v: troppi (max %d), manca il debounce", n, time.Since(start).Round(time.Millisecond), maxFires)
	}
	t.Logf("300 rename in %v -> %d rescan", time.Since(start).Round(time.Millisecond), n)
}

func TestIsBaseProgram(t *testing.T) {
	for _, c := range []struct {
		rule, name string
		want       bool
	}{
		{"cloud-creds", "aws", true},
		{"dev-tokens", "glab", true},
		{"dev-tokens", "cargo", true},
		{"cloud-creds", "terraform", true},
		{"ssh-keys", "ssh", true},
		{"cloud-creds", "/usr/local/bin/aws", false}, // un percorso scritto a mano che non esiste è un errore da segnalare
		{"cloud-creds", "programma-mio", false},
		{"cloud-creds", "", false},
		// regola dell'utente: anche se il nome coincide con un programma di base, un refuso o un binario mancante si segnala
		{"mia-regola", "aws", false},
		// il programma e' di base per un altro gruppo, non per questo
		{"ssh-keys", "aws", false},
	} {
		if got := isBaseProgram(c.rule, c.name); got != c.want {
			t.Errorf("isBaseProgram(%q, %q) = %v, atteso %v", c.rule, c.name, got, c.want)
		}
	}
}

func TestMissingBaseMessageIsOneSortedLine(t *testing.T) {
	if missingBaseMessage(nil) != "" || missingBaseMessage(map[string]bool{}) != "" {
		t.Error("senza programmi mancanti non si scrive niente")
	}
	msg := missingBaseMessage(map[string]bool{"tofu": true, "aws": true, "glab": true})
	if strings.Count(msg, "\n") != 0 || !strings.HasSuffix(msg, ": aws, glab, tofu") {
		t.Errorf("una riga sola, in ordine: %q", msg)
	}
}

// Le cartelle che contengono un segreto vanno in mappa (per non poterle rinominare), la home no.
func TestSelectFilesMarksSecretDirs(t *testing.T) {
	home := t.TempDir()
	file := filepath.Join(home, ".config", "gh", "hosts.yml")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := []config.Rule{{Name: "r", Paths: []string{".config/gh/hosts.yml"}, DenyWrite: true}}
	sel := selectFiles(home, rules, int64(os.Getuid()))
	for _, d := range []string{filepath.Dir(file), filepath.Join(home, ".config")} {
		k, _ := fileKey(d)
		if sel.anc[k] != 1|dirBit {
			t.Errorf("%s: valore %#x, atteso %#x", d, sel.anc[k], 1|dirBit)
		}
	}
	if k, _ := fileKey(home); sel.anc[k] != 0 {
		t.Error("la home non va protetta")
	}
}

func TestGuardMapKeepsStrictestRule(t *testing.T) {
	rules := []config.Rule{{Mode: "audit"}, {Mode: "enforce"}, {}}
	got := guardMap(map[key]uint32{{Ino: 7, Extra: 1}: 1, {Ino: 7, Extra: 2}: 1, {Ino: 7, Extra: 3}: 1}, rules)
	if len(got) != 1 || got[key{Ino: 7}] != 2 {
		t.Errorf("mappa: %v", got)
	}
}

func TestDirExecutables(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	os.MkdirAll(filepath.Join(proj, "bin"), 0o755)
	os.MkdirAll(filepath.Join(proj, "a", "b"), 0o755)
	os.MkdirAll(filepath.Join(proj, ".git"), 0o755)
	mk := func(rel string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(proj, rel), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	mk("app", 0o755)                                 // eseguibile in radice: fidato
	mk("bin/tool", 0o755)                            // un livello sotto: fidato
	mk("notes.txt", 0o644)                           // non eseguibile: no
	mk("a/b/deep", 0o755)                            // troppo in basso: no
	mk(".git/hook", 0o755)                           // .git saltata
	os.Symlink("/bin/sh", filepath.Join(proj, "sh")) // collegamento: no
	m := &Manager{home: home}
	keys, ok := m.dirExecutables(proj, int64(os.Getuid()))
	if !ok || len(keys) != 2 {
		t.Fatalf("attesi 2 eseguibili, trovati %d (ok=%v)", len(keys), ok)
	}
	if _, ok := m.dirExecutables(home, int64(os.Getuid())); ok {
		t.Error("la home intera non deve essere accettata")
	}
	if _, ok := m.dirExecutables("/usr/bin", int64(os.Getuid())); ok {
		t.Error("una cartella fuori dalla home non deve essere accettata")
	}
}
