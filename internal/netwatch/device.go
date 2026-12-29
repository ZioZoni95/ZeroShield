// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package netwatch

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zt-shield/internal/xdp"
)

const (
	cardMemory = time.Hour // oltre, un indirizzo puo' essere passato a un altro dispositivo in modo normale (DHCP)
	maxCards   = 4096      // con sorgenti falsificate la memoria non deve crescere
)

type cardSeen struct {
	mac     [6]byte
	lastNs  uint64
	alerted time.Time
}

// Devices: lo stesso indirizzo IP si presenta con un'altra scheda di rete entro cardMemory. E' il segno di chi si prende
// l'indirizzo di un altro, per esempio per passare da allow_inbound. Un indizio, non una prova: anche il MAC si falsifica.
func (w *Watcher) Devices(stats []xdp.InboundStat) []Alert {
	last := map[string]xdp.InboundStat{} // per indirizzo conta solo il pacchetto piu' recente
	var newest uint64
	for _, s := range stats {
		newest = max(newest, s.LastNs)
		if s.LastNs > last[s.IP].LastNs {
			last[s.IP] = s
		}
	}
	for ip, c := range w.cards {
		if newest > c.lastNs+uint64(cardMemory) {
			delete(w.cards, ip)
		}
	}
	var out []Alert
	for ip, s := range last {
		prev, seen := w.cards[ip]
		if s.LastNs <= prev.lastNs || (!seen && len(w.cards) >= maxCards) || !w.onLink(ip) {
			continue
		}
		cur := cardSeen{mac: s.MAC, lastNs: s.LastNs, alerted: prev.alerted}
		if seen && prev.mac != s.MAC && w.now().Sub(prev.alerted) >= realert {
			cur.alerted = w.now()
			out = append(out, Alert{Kind: KindDevice, Source: ip, Detail: fmt.Sprintf("ora arriva da un'altra scheda di rete: prima %s, adesso %s", w.describe(prev.mac), w.describe(s.MAC))})
		}
		w.cards[ip] = cur
	}
	return out
}

// onLink: l'indirizzo sta su una rete a cui questo PC e' collegato. Altrimenti il MAC che si vede e' quello del router.
func (w *Watcher) onLink(ip string) bool {
	addrs, _ := w.addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.Contains(net.ParseIP(ip)) {
			return true
		}
	}
	return false
}

// card: la coda da aggiungere a un avviso per riconoscere il dispositivo.
func (w *Watcher) card(ip string, mac [6]byte) string {
	switch {
	case mac == [6]byte{}:
		return ""
	case !w.onLink(ip):
		return "; viene da un'altra rete, attraverso il router"
	}
	return "; scheda " + w.describe(mac)
}

// describe: MAC e produttore. Il bit 0x02 dice che l'indirizzo non e' quello di fabbrica (telefoni, macchine virtuali).
func (w *Watcher) describe(mac [6]byte) string {
	s := net.HardwareAddr(mac[:]).String()
	if mac[0]&0x02 != 0 {
		return s + " (indirizzo casuale o virtuale, tipico dei telefoni)"
	}
	if v := w.vendor(mac); v != "" {
		return s + " (" + v + ")"
	}
	return s
}

// vendor cerca il produttore nell'elenco che systemd installa gia'. Si legge solo per un avviso, e gli avvisi hanno un tetto.
func (w *Watcher) vendor(mac [6]byte) string {
	f, err := os.Open(filepath.Join(w.root, "usr/lib/udev/hwdb.d/20-OUI.hwdb"))
	if err != nil {
		return ""
	}
	defer f.Close() //nolint:errcheck // sola lettura
	want := fmt.Sprintf("OUI:%02X%02X%02X*", mac[0], mac[1], mac[2])
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if sc.Text() == want && sc.Scan() {
			_, v, _ := strings.Cut(sc.Text(), "=")
			return v
		}
	}
	return ""
}
