// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

// Package netwatch cerca segnali di intrusione dalla rete: scansioni di porte, gateway sostituito (ARP spoofing) e
// programmi che aprono una porta verso l'esterno. Segnala e basta: gli indirizzi si falsificano, e un blocco
// automatico sbagliato toglierebbe la rete all'utente.
package netwatch

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"zt-shield/internal/netstat"
	"zt-shield/internal/xdp"
)

// Tipi di avviso: viaggiano nel campo Rule dell'evento, le UI li traducono.
const (
	KindScan    = "port-scan"
	KindGateway = "gateway-mac"
	KindPort    = "new-port"
)

const (
	scanPorts     = 10               // porte diverse in un minuto: nessun uso normale di un PC ne riceve tante dalla stessa sorgente
	realert       = 10 * time.Minute // stessa sorgente: un avviso ogni tanto, non uno a ogni giro
	maxScanAlerts = 20               // per intervallo realert: con sorgenti falsificate lo storico degli eventi si riempirebbe
	learn         = 5 * time.Minute  // dopo l'avvio le porte aperte sono quelle abituali: si imparano senza avvisare
	ephemeral     = 32768
)

// Alert: un segnale. Source e' l'indirizzo coinvolto (vuoto per una porta aperta da un programma locale).
type Alert struct {
	Kind, Source, Detail, Exe string
	PID                       int
}

type scanSeen struct {
	window uint64
	at     time.Time
}

type gateway struct {
	mac, carrier string
	alerted      time.Time
}

// Watcher ricorda cosa e' gia' stato visto. Non e' sicuro per piu' goroutine.
type Watcher struct {
	root  string // "/" (parametro per i test)
	now   func() time.Time
	start time.Time
	scans map[string]scanSeen
	gws   map[string]gateway
	ports map[string]bool
}

func New() *Watcher { return newWatcher("/", time.Now) }

func newWatcher(root string, now func() time.Time) *Watcher {
	return &Watcher{root: root, now: now, start: now(), scans: map[string]scanSeen{}, gws: map[string]gateway{}, ports: map[string]bool{}}
}

// Scans: sorgenti che hanno toccato molte porte diverse in un minuto.
func (w *Watcher) Scans(stats []xdp.ScanStat) []Alert {
	now := w.now()
	live := make(map[string]bool, len(stats))
	for _, s := range stats {
		live[s.IP] = true
	}
	recent := 0
	for ip, s := range w.scans {
		if !live[ip] {
			delete(w.scans, ip) // uscita dalla LRU del kernel: qui non deve restare, o la memoria cresce
		} else if now.Sub(s.at) < realert {
			recent++
		}
	}
	var out []Alert
	for _, s := range stats {
		prev, seen := w.scans[s.IP]
		// Stessa finestra = dati gia' segnalati, rimasti in mappa dopo la fine della scansione.
		if s.Ports < scanPorts || recent >= maxScanAlerts || (seen && (prev.window == s.StartNs || now.Sub(prev.at) < realert)) {
			continue
		}
		w.scans[s.IP] = scanSeen{s.StartNs, now}
		recent++
		out = append(out, Alert{Kind: KindScan, Source: s.IP, Detail: fmt.Sprintf("ha provato almeno %d porte diverse di questo PC in un minuto", s.Ports)})
	}
	return out
}

// Gateway: l'indirizzo hardware del gateway e' cambiato senza che il collegamento sia caduto. Cambiando rete (cavo
// staccato, altro Wi-Fi) carrier_changes cresce e si riparte da zero.
func (w *Watcher) Gateway() []Alert {
	var out []Alert
	live := map[string]bool{}
	macs := w.arp()
	for _, g := range w.defaultGateways() {
		key := g.dev + "|" + g.ip
		mac := macs[key]
		if mac == "" {
			live[key] = true // voce ARP scaduta: torna da sola, non si dimentica quella nota
			continue
		}
		live[key] = true
		b, _ := os.ReadFile(filepath.Join(w.root, "sys/class/net", g.dev, "carrier_changes"))
		carrier := strings.TrimSpace(string(b))
		prev, seen := w.gws[key]
		cur := gateway{mac: mac, carrier: carrier, alerted: prev.alerted}
		if seen && prev.carrier == carrier && prev.mac != mac && w.now().Sub(prev.alerted) >= realert {
			cur.alerted = w.now()
			out = append(out, Alert{Kind: KindGateway, Source: g.ip, Detail: fmt.Sprintf("su %s l'indirizzo hardware del gateway è passato da %s a %s senza cambiare rete", g.dev, prev.mac, mac)})
		}
		w.gws[key] = cur
	}
	for k := range w.gws {
		if !live[k] {
			delete(w.gws, k)
		}
	}
	return out
}

// Ports: un programma ha aperto una porta TCP raggiungibile dalla rete che prima non c'era.
// shortcut: si guarda a ogni rescan, una porta aperta per pochi secondi puo' sfuggire; per vederle tutte serve l'hook lsm/socket_listen.
func (w *Watcher) Ports(entries []netstat.Entry) []Alert {
	learning := w.now().Sub(w.start) < learn
	var out []Alert
	for _, e := range entries {
		ip := net.ParseIP(e.Addr)
		if !strings.HasPrefix(e.Proto, "tcp") || ip == nil || ip.IsLoopback() {
			continue
		}
		key := e.Exe + "|" + strconv.Itoa(int(e.Port))
		if e.Port >= ephemeral {
			key = e.Exe + "|*" // porte scelte a caso a ogni avvio: conta il programma, non il numero
		}
		if w.ports[key] {
			continue
		}
		w.ports[key] = true
		if !learning {
			out = append(out, Alert{Kind: KindPort, Exe: e.Exe, PID: e.PID, Detail: fmt.Sprintf("ha aperto la porta %d verso la rete (%s)", e.Port, net.JoinHostPort(e.Addr, strconv.Itoa(int(e.Port))))})
		}
	}
	return out
}

type route struct{ dev, ip string }

func (w *Watcher) defaultGateways() []route {
	var out []route
	for _, f := range w.table("proc/net/route") {
		if len(f) < 4 || f[1] != "00000000" || f[2] == "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2]) // u32 little-endian: i byte vanno letti al contrario
		if err != nil || len(b) != 4 {
			continue
		}
		out = append(out, route{f[0], net.IPv4(b[3], b[2], b[1], b[0]).String()})
	}
	return out
}

// arp: "interfaccia|ip" -> indirizzo hardware, solo voci complete.
func (w *Watcher) arp() map[string]string {
	out := map[string]string{}
	for _, f := range w.table("proc/net/arp") {
		if len(f) < 6 || f[3] == "00:00:00:00:00:00" {
			continue
		}
		out[f[5]+"|"+f[0]] = f[3]
	}
	return out
}

// table legge una tabella di /proc saltando l'intestazione.
func (w *Watcher) table(rel string) [][]string {
	b, err := os.ReadFile(filepath.Join(w.root, rel))
	if err != nil {
		return nil
	}
	var out [][]string
	for i, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); i > 0 && len(f) > 0 {
			out = append(out, f)
		}
	}
	return out
}
