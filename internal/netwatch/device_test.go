// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package netwatch

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zt-shield/internal/xdp"
)

func TestDevices(t *testing.T) {
	root := t.TempDir()
	hw := filepath.Join(root, "usr/lib/udev/hwdb.d")
	if err := os.MkdirAll(hw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hw, "20-OUI.hwdb"), []byte("OUI:0000010*\n ID_OUI_FROM_DATABASE=Altro\n\nOUI:000001*\n ID_OUI_FROM_DATABASE=XEROX\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100000, 0)
	w := newWatcher(root, func() time.Time { return now })
	_, lan, _ := net.ParseCIDR("192.0.2.0/24")
	w.addrs = func() ([]net.Addr, error) { return []net.Addr{lan}, nil }
	a, b := [6]byte{0, 0, 1, 0, 0, 9}, [6]byte{0xda, 0, 0, 0, 0, 1}
	st := func(ip string, port uint16, sec uint64, mac [6]byte, ok bool) xdp.InboundStat {
		return xdp.InboundStat{IP: ip, Port: port, Count: sec, LastNs: sec * 1e9, MAC: mac, Allowed: ok}
	}
	old := st("192.0.2.9", 80, 10, a, false)
	if al := w.Devices([]xdp.InboundStat{old}); len(al) != 0 {
		t.Fatalf("prima volta: %+v", al)
	}
	// Chi si prende l'indirizzo ed entra: la voce vecchia resta in mappa e non deve far rimbalzare l'avviso.
	thief := []xdp.InboundStat{st("192.0.2.9", 22, 20, b, true), old}
	al := w.Devices(thief)
	if len(al) != 1 || al[0].Kind != KindDevice || !strings.Contains(al[0].Detail, "prima 00:00:01:00:00:09 (XEROX), adesso da:00:00:00:00:01 (indirizzo casuale") {
		t.Fatalf("scheda cambiata: %+v", al)
	}
	now = now.Add(2 * realert)
	if al := w.Devices(thief); len(al) != 0 {
		t.Fatalf("stessi dati segnalati di nuovo: %+v", al)
	}
	// Dopo piu' di un'ora l'indirizzo puo' essere di un altro in modo normale.
	if al := w.Devices([]xdp.InboundStat{st("192.0.2.9", 22, 20+3601, a, true)}); len(al) != 0 {
		t.Fatalf("riuso normale segnalato: %+v", al)
	}
	// Da un'altra rete il MAC e' del router: cambiare router non e' un furto.
	w.Devices([]xdp.InboundStat{st("198.51.100.1", 22, 5000, a, false)})
	if al := w.Devices([]xdp.InboundStat{st("198.51.100.1", 22, 5001, b, false)}); len(al) != 0 {
		t.Fatalf("sorgente remota: %+v", al)
	}

	// Fermati ed entrati sono righe diverse, con la scheda.
	al = w.Inbound([]xdp.InboundStat{st("192.0.2.9", 80, 1, a, false), st("192.0.2.9", 22, 2, a, true), st("198.51.100.1", 22, 1, a, false)})
	if len(al) != 3 || !strings.HasSuffix(al[2].Detail, "attraverso il router") {
		t.Fatalf("righe: %+v", al)
	}
	got := map[string]string{al[0].Kind: al[0].Detail, al[1].Kind: al[1].Detail}
	if got[KindAllowed] != "connessione ammessa sulla porta 22; scheda 00:00:01:00:00:09 (XEROX)" || !strings.Contains(got[KindInbound], "bloccata sulla porta 80; scheda") {
		t.Fatalf("dettagli: %+v", got)
	}
}
