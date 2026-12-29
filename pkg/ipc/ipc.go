// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

// Package ipc espone stato ed eventi del demone alle UI (TUI/GUI) via Unix socket.
//
// Il demone gira root (eBPF), le UI girano come utente: il socket e' il confine.
// Protocollo: JSON delimitato da newline. Alla connessione il server invia prima
// una riga `status`, poi una riga `event` per ogni evento di audit.
// Solo lettura per ora: le azioni privilegiate (cambio mode) restano via config +
// restart + polkit in futuro, non via socket senza auth.
package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultSocketPath: percorso fisso del demone vero (/run, serve root per crearlo).
const DefaultSocketPath = "/run/zt-shield/api.sock"

// SocketPath: DefaultSocketPath, oppure l'override per test locali senza root
// ZT_SOCKET=/tmp/zt-shield.sock (usato da mockd, TUI e GUI). Il demone root NON lo
// rispetta: cmd/zt-shield rimette DefaultSocketPath se euid 0, cosi' un ambiente
// ereditato (sudo -E) non sposta il socket di un processo privilegiato.
var SocketPath = socketPath()

func socketPath() string {
	if p := os.Getenv("ZT_SOCKET"); p != "" {
		return p
	}
	return DefaultSocketPath
}

// RuleSummary: una regola in forma leggibile per le UI (niente inode qui).
type RuleSummary struct {
	Name      string   `json:"name"`
	Paths     []string `json:"paths"`
	Allow     []string `json:"allow"`
	Mode      string   `json:"mode"`       // audit | enforce: quella che vale per la regola
	DenyWrite bool     `json:"deny_write"` // nega anche le scritture
}

// IfaceInfo: una interfaccia di rete per le UI, con il tipo e se il filtro XDP la copre.
type IfaceInfo struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // ethernet | usb | wifi | vpn | bridge | virtual | loopback
	Up      bool   `json:"up"`
	Covered bool   `json:"covered"`          // il filtro XDP e' agganciato
	NoEth   bool   `json:"no_eth,omitempty"` // senza intestazione Ethernet: il filtro non la puo' leggere
}

// ListenEntry: una porta TCP in ascolto (da internal/netstat del demone).
type ListenEntry struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  uint16 `json:"port"`
	PID   int    `json:"pid,omitempty"`
	Exe   string `json:"exe,omitempty"`
}

// SourceStat: una sorgente droppata da XDP, per il radar delle UI.
// Total = Poison+Subnet+Inbound. LastSeen wall-clock del demone (ktime kernel non
// convertibile direttamente: il demone timestampa quando vede crescere i contatori).
type SourceStat struct {
	IP       string `json:"ip"`
	Poison   uint32 `json:"poison"`
	Subnet   uint32 `json:"subnet"`
	Inbound  uint32 `json:"inbound,omitempty"` // connessioni TCP in ingresso bloccate (compreso in Total)
	Total    uint32 `json:"total"`
	LastSeen string `json:"last_seen"`
	New      bool   `json:"new,omitempty"` // comparsa da poco: si manda anche se ha pochi pacchetti
}

// CanaryAlert: trip esca o massa rilevati dal watcher fanotify.
// Action: "killed" (enforce, PID terminato) o "alert" (loggato e basta).
type CanaryAlert struct {
	Type   string `json:"-"`
	Time   string `json:"time"`
	Action string `json:"action"`
	PID    int    `json:"pid"`
	Comm   string `json:"comm,omitempty"`
	Exe    string `json:"exe,omitempty"`
	Path   string `json:"path,omitempty"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Replay bool   `json:"replay,omitempty"` // vedi WireEvent.Replay
}

// VpnStatus: stato osservato di tunnel e kill-switch (non quello "voluto").
//
//   - Enabled: la stanza vpn: e' attiva nel config (il demone MONITORA, non applica).
//   - Up: l'interfaccia del tunnel esiste ed e' UP. Non prova che il traffico passi.
//   - KillSwitch: la tabella nft zt-killswitch e' realmente caricata ora.
//   - HandshakeAge: secondi dall'ultimo handshake WireGuard, -1 se sconosciuto o mai.
//
// Le UI combinano i campi: tunnel su + kill-switch = protetto; tunnel giu' senza
// kill-switch = in chiaro; tunnel su senza kill-switch = protetto solo finche' regge.
type VpnStatus struct {
	Enabled      bool   `json:"enabled"`
	Endpoint     string `json:"endpoint,omitempty"`
	Tunnel       string `json:"tunnel,omitempty"`
	Up           bool   `json:"up"`
	KillSwitch   bool   `json:"killswitch"`
	HandshakeAge int    `json:"handshake_age"`
}

// Status: fotografia del demone. Inviata a ogni nuova connessione e su UpdateStatus.
// CanaryState: stato dell'anti-ransomware (canary). Enabled = voluto dalla config; Active = il watcher e'
// davvero partito (puo' fallire senza CAP_SYS_ADMIN o con la home in sola lettura sotto systemd).
type CanaryState struct {
	Enabled bool `json:"enabled"`
	Active  bool `json:"active"`
	Dirs    int  `json:"dirs"`
}

type Status struct {
	Type           string        `json:"-"`
	Profile        string        `json:"profile"`
	Mode           string        `json:"mode"`
	Home           string        `json:"home"`
	HookLSM        bool          `json:"hook_lsm"`
	XDP            []string      `json:"xdp"`
	Protected      int           `json:"protected"`
	Allowed        int           `json:"allowed"`
	BlockPoisoning bool          `json:"block_poisoning"`
	BlockSubnets   []string      `json:"block_subnets"`
	Vpn            VpnStatus     `json:"vpn"`
	TopSources     []SourceStat  `json:"top_sources"`
	SourcesTotal   int           `json:"sources_total"` // > len(TopSources) se troncato
	DropsTotal     uint64        `json:"drops_total"`
	BlockInbound   bool          `json:"block_inbound"` // attivo davvero (config + enforce)
	AllowInbound   []string      `json:"allow_inbound"`
	Listening      []ListenEntry `json:"listening"`
	ListeningTotal int           `json:"listening_total"` // > len(Listening) se troncato
	Rules          []RuleSummary `json:"rules"`
	Time           string        `json:"time"`
	Version        string        `json:"version"` // versione del demone (le UI avvisano se e' diversa dalla loro)
	Interfaces     []IfaceInfo   `json:"interfaces"`
	IfaceAuto      bool          `json:"iface_auto"` // nessuna `interface` nel config: si filtra la rete in uso
	Canary         CanaryState   `json:"canary"`
	// Posture: impostazioni del kernel che cambiano l'efficacia dello scudo (ptrace, io_uring).
	Posture []PostureItem `json:"posture,omitempty"`
}

// PostureItem: un controllo di postura del sistema. OK=true: nessuna azione consigliata.
// Fix e' un comando da eseguire con sudo (vuoto se non c'e' nulla da fare da qui).
type PostureItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// WireEvent: un evento di audit serializzato (stessi campi del log JSON).
type WireEvent struct {
	Type   string `json:"-"`
	Time   string `json:"time"`
	Action string `json:"action"` // audit | blocked
	PID    uint32 `json:"pid"`
	Comm   string `json:"comm"`
	Exe    string `json:"exe,omitempty"`
	Rule   string `json:"rule"`
	Inode  uint64 `json:"inode"`
	// Dest/Scope: solo per Action "egress" (connessione in uscita di un programma che ha letto un segreto):
	// destinazione "IP:porta" e ambito (lan | internet).
	Dest  string `json:"dest,omitempty"`
	Scope string `json:"scope,omitempty"`
	// Detail: solo per Action "net" (segnale dalla rete, internal/netwatch): cosa e' successo, in una frase.
	// Rule dice il tipo (port-scan | gateway-mac | new-port | inbound-blocked | inbound-allowed | source-mac | source-dropped), Dest l'indirizzo coinvolto.
	// Con Action "egress" c'e' solo se la destinazione non e' tra quelle previste (expect_egress).
	Detail string `json:"detail,omitempty"`
	// Replay: evento riletto dallo storico alla connessione (non e' successo adesso). Le UI lo
	// mostrano ma non lo notificano; la GUI lo scarta se l'ha gia' visto (riconnessione).
	Replay bool `json:"replay,omitempty"`
}

// NetNotice: titolo della notifica desktop per un segnale dalla rete. ok=false se non merita una notifica: una porta
// aperta da un programma locale resta in Eventi, chi sviluppa ne apre di continuo.
func (ev WireEvent) NetNotice() (title string, ok bool) {
	if ev.Replay {
		return "", false
	}
	if ev.Action == "egress" && ev.Detail != "" {
		return "ZeroShield — uscita non prevista", true
	}
	if ev.Action != "net" {
		return "", false
	}
	switch ev.Rule {
	case "port-scan":
		return "ZeroShield — scansione di porte", true
	case "gateway-mac":
		return "ZeroShield — il gateway è cambiato", true
	case "source-mac":
		return "ZeroShield — possibile indirizzo rubato", true
	}
	return "", false
}

// envelope distingue i tipi sulla stessa connessione.
type envelope struct {
	Type string `json:"type"`
}

// Server: listener Unix + fan-out eventi ai subscriber connessi.
type Server struct {
	mu     sync.Mutex
	subs   map[chan []byte]struct{}
	status []byte   // ultima riga status (già con \n)
	hist   [][]byte // ultimi eventi/alert, gia' marcati "replay": chi si collega adesso li rilegge

	lis    net.Listener
	closed bool
}

// histMax: quanti eventi il demone ricorda per chi si collega dopo (la GUI mostra gli ultimi 200).
const histMax = 200

// remember accoda una riga allo storico (con il campo replay) e butta la piu' vecchia oltre histMax.
// Va chiamato con s.mu preso.
func (s *Server) remember(typ string, raw []byte) {
	line := make([]byte, 0, len(raw)+32)
	line = append(line, []byte(`{"type":"`+typ+`","replay":true,`)...)
	line = append(line, raw[1:]...)
	s.hist = append(s.hist, line)
	if len(s.hist) > histMax {
		s.hist = append([][]byte(nil), s.hist[len(s.hist)-histMax:]...)
	}
}

// NewServer apre il socket con permessi 0666: qualunque utente locale lo legge.
// Solo per mock e test, dove il socket sta in una directory temporanea dell'utente.
// Il demone usa NewServerOwnedBy.
func NewServer() (*Server, error) { return newServer(-1, -1) }

// NewServerOwnedBy apre il socket di proprieta' di uid:gid con modo 0600: possono
// collegarsi solo root e l'utente protetto.
//
// Perche': stato ed eventi contengono PID, exe e percorsi dei processi di tutti
// (porte in ascolto comprese). Con 0666 qualunque utente locale otteneva da qui
// quello che /proc gli nasconde. Le UI girano come l'utente protetto, quindi a loro
// non cambia nulla; un secondo utente sulla stessa macchina non vede piu' niente.
func NewServerOwnedBy(uid, gid int) (*Server, error) { return newServer(uid, gid) }

func newServer(uid, gid int) (*Server, error) {
	dir := filepath.Dir(SocketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("ipc mkdir: %w", err)
	}
	// Socket stale da crash precedente: rimuove, altrimenti Listen fallisce.
	_ = os.Remove(SocketPath)
	lis, err := net.Listen("unix", SocketPath)
	if err != nil {
		return nil, fmt.Errorf("ipc listen: %w", err)
	}
	// Il protocollo e' di sola lettura (nessun comando): l'unico controllo d'accesso
	// e' chi puo' aprire il socket. Prima chmod, poi chown: il modo restrittivo
	// vale gia' quando la proprieta' cambia.
	mode := os.FileMode(0o666)
	if uid >= 0 {
		mode = 0o600
	}
	if err := os.Chmod(SocketPath, mode); err != nil {
		lis.Close()
		return nil, fmt.Errorf("ipc chmod: %w", err)
	}
	if uid >= 0 {
		if err := os.Chown(SocketPath, uid, gid); err != nil {
			lis.Close()
			return nil, fmt.Errorf("ipc chown: %w", err)
		}
	}
	s := &Server{subs: map[chan []byte]struct{}{}, lis: lis}
	go s.accept()
	return s, nil
}

// UpdateStatus memorizza e ritrasmette lo stato ai nuovi client.
// I client già connessi ricevono la riga status come aggiornamento live.
func (s *Server) UpdateStatus(st Status) {
	st.sanitize()
	st.Time = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	line := markType(raw, "status")
	s.mu.Lock()
	s.status = line
	for ch := range s.subs {
		select {
		case ch <- line:
		default:
			// Subscriber lento: salta, non blocca il demone. Il client TUI
			// ricarica lo stato al prossimo poll in ogni caso.
		}
	}
	s.mu.Unlock()
}

// Publish invia un evento a tutti i connessi (drop se pieni, mai blocco).
func (s *Server) Publish(ev WireEvent) {
	ev.Comm, ev.Exe, ev.Rule = SafeText(ev.Comm), SafeText(ev.Exe), SafeText(ev.Rule)
	ev.Dest, ev.Scope, ev.Detail = SafeText(ev.Dest), SafeText(ev.Scope), SafeText(ev.Detail)
	ev.Time = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	line := markType(raw, "event")
	s.mu.Lock()
	s.remember("event", raw)
	for ch := range s.subs {
		select {
		case ch <- line:
		default:
		}
	}
	s.mu.Unlock()
}

// PublishCanary invia un alert canary a tutti i connessi (drop se pieni).
func (s *Server) PublishCanary(a CanaryAlert) {
	a.Comm, a.Exe, a.Path = SafeText(a.Comm), SafeText(a.Exe), SafeText(a.Path)
	a.Kind, a.Reason = SafeText(a.Kind), SafeText(a.Reason)
	a.Time = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(a)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	line := markType(raw, "canary")
	s.mu.Lock()
	s.remember("canary", raw)
	for ch := range s.subs {
		select {
		case ch <- line:
		default:
		}
	}
	s.mu.Unlock()
}

// Close chiude listener, connessioni e rimuove il socket.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for ch := range s.subs {
		close(ch)
	}
	s.subs = map[chan []byte]struct{}{}
	s.mu.Unlock()
	s.lis.Close()
	_ = os.Remove(SocketPath)
}

func (s *Server) accept() {
	for {
		conn, err := s.lis.Accept()
		if err != nil {
			return // listener chiuso
		}
		go s.serve(conn)
	}
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	ch := make(chan []byte, 128)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.subs[ch] = struct{}{}
	status := s.status
	// Lo storico si copia nella stessa sezione critica in cui ci si iscrive: niente buchi e niente
	// doppioni tra gli eventi riletti e quelli in diretta.
	hist := append([][]byte(nil), s.hist...)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()
	w := bufio.NewWriter(conn)
	if len(status) > 0 {
		if _, err := w.Write(status); err != nil {
			return
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
	for _, line := range hist {
		if _, err := w.Write(line); err != nil {
			return
		}
	}
	if err := w.Flush(); err != nil {
		return
	}
	for line := range ch {
		if _, err := w.Write(line); err != nil {
			return
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

// markType aggiunge {"type":...} in testa senza rimarshal: sostituisce il primo '{'.
// Le struct non hanno campo type nel JSON, quindi l'iniezione e' sicura.
func markType(raw []byte, t string) []byte {
	out := make([]byte, 0, len(raw)+16)
	out = append(out, []byte(`{"type":"`+t+`",`)...)
	out = append(out, raw[1:]...)
	return out
}

// GetStatus diala, legge la prima riga e chiude. Errore se demone non attivo.
func GetStatus() (Status, error) {
	var st Status
	conn, err := net.DialTimeout("unix", SocketPath, 2*time.Second)
	if err != nil {
		return st, err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return st, err
	}
	// Rimuove l'envelope: decodifica in map e poi nella struct (type ignorato).
	if err := json.Unmarshal(line, &st); err != nil {
		return st, err
	}
	return st, nil
}

// Subscribe resta connesso e chiama fn per ogni evento (salta le altre righe).
// Ritorna alla cancellazione del contesto o a errore di rete.
func Subscribe(ctx context.Context, fn func(WireEvent)) error {
	return subscribeType(ctx, "event", func(raw []byte) {
		var ev WireEvent
		if err := json.Unmarshal(raw, &ev); err == nil {
			fn(ev)
		}
	})
}

// SubscribeCanary come Subscribe ma per gli alert canary (fanotify).
func SubscribeCanary(ctx context.Context, fn func(CanaryAlert)) error {
	return subscribeType(ctx, "canary", func(raw []byte) {
		var a CanaryAlert
		if err := json.Unmarshal(raw, &a); err == nil {
			fn(a)
		}
	})
}

func subscribeType(ctx context.Context, typ string, fn func(raw []byte)) error {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "unix", SocketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var env envelope
		if err := json.Unmarshal(sc.Bytes(), &env); err != nil {
			continue
		}
		if env.Type != typ {
			continue
		}
		fn(sc.Bytes())
	}
	return sc.Err()
}

// sanitize neutralizza i caratteri di controllo in ogni stringa che arriva da fuori
// dal demone: exe e percorsi li sceglie chi lancia il processo, non noi. Va fatto
// qui, nel punto unico da cui tutto passa verso le UI, e non campo per campo nei
// chiamanti: un campo nuovo non puo' dimenticarsene (e' gia' successo con Listening).
func (s *Status) sanitize() {
	s.Profile, s.Mode, s.Home = SafeText(s.Profile), SafeText(s.Mode), SafeText(s.Home)
	for i := range s.XDP {
		s.XDP[i] = SafeText(s.XDP[i])
	}
	for i := range s.BlockSubnets {
		s.BlockSubnets[i] = SafeText(s.BlockSubnets[i])
	}
	s.Vpn.Endpoint, s.Vpn.Tunnel = SafeText(s.Vpn.Endpoint), SafeText(s.Vpn.Tunnel)
	for i := range s.TopSources {
		s.TopSources[i].IP = SafeText(s.TopSources[i].IP)
	}
	for i := range s.Listening {
		l := &s.Listening[i]
		l.Proto, l.Addr, l.Exe = SafeText(l.Proto), SafeText(l.Addr), SafeText(l.Exe)
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		r.Name = SafeText(r.Name)
		for j := range r.Paths {
			r.Paths[j] = SafeText(r.Paths[j])
		}
		for j := range r.Allow {
			r.Allow[j] = SafeText(r.Allow[j])
		}
	}
}
