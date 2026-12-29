// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package netwatch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zt-shield/internal/netstat"
	"zt-shield/internal/xdp"
)

func clock(t0 time.Time) (func() time.Time, func(time.Duration)) {
	t := t0
	return func() time.Time { return t }, func(d time.Duration) { t = t.Add(d) }
}

func TestScans(t *testing.T) {
	now, add := clock(time.Unix(1000, 0))
	w := newWatcher(t.TempDir(), now)
	st := func(n int, win uint64) []xdp.ScanStat {
		return []xdp.ScanStat{{IP: "192.0.2.9", Ports: n, StartNs: win}}
	}
	if a := w.Scans(st(scanPorts-1, 1)); len(a) != 0 {
		t.Fatalf("sotto soglia: %+v", a)
	}
	if a := w.Scans(st(scanPorts, 1)); len(a) != 1 || a[0].Kind != KindScan || a[0].Source != "192.0.2.9" {
		t.Fatalf("scansione non segnalata: %+v", a)
	}
	add(2 * realert)
	if a := w.Scans(st(scanPorts, 1)); len(a) != 0 {
		t.Fatalf("dati vecchi rimasti in mappa segnalati di nuovo: %+v", a)
	}
	if a := w.Scans(st(scanPorts, 2)); len(a) != 1 {
		t.Fatalf("nuova scansione dopo l'intervallo non segnalata: %+v", a)
	}
	// Sorgenti falsificate: gli avvisi hanno un tetto e lo stato segue la mappa.
	var many []xdp.ScanStat
	for i := 0; i < 500; i++ {
		many = append(many, xdp.ScanStat{IP: fmt.Sprintf("198.51.100.%d-%d", i%250, i), Ports: 64, StartNs: 3})
	}
	if a := w.Scans(many); len(a) != maxScanAlerts {
		t.Fatalf("avvisi %d, atteso il tetto %d", len(a), maxScanAlerts)
	}
	w.Scans(nil)
	if len(w.scans) != 0 {
		t.Errorf("stato non ripulito: %d", len(w.scans))
	}
}

func TestGateway(t *testing.T) {
	root := t.TempDir()
	write := func(rel, s string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	arp := func(mac string) {
		write("proc/net/arp", "IP address HW type Flags HW address Mask Device\n192.0.2.1 0x1 0x2 "+mac+" * eth0\n")
	}
	write("proc/net/route", "Iface Destination Gateway Flags\neth0 00000000 010200C0 0003\neth0 000200C0 00000000 0001\n")
	write("sys/class/net/eth0/carrier_changes", "1\n")
	now, add := clock(time.Unix(1000, 0))
	w := newWatcher(root, now)

	arp("aa:aa:aa:aa:aa:aa")
	if a := w.Gateway(); len(a) != 0 {
		t.Fatalf("prima lettura: %+v", a)
	}
	arp("00:00:00:00:00:00") // voce scaduta: non e' un cambio e non fa dimenticare quello noto
	if a := w.Gateway(); len(a) != 0 {
		t.Fatalf("voce incompleta: %+v", a)
	}
	arp("bb:bb:bb:bb:bb:bb")
	if a := w.Gateway(); len(a) != 1 || a[0].Kind != KindGateway || a[0].Source != "192.0.2.1" {
		t.Fatalf("cambio non segnalato: %+v", a)
	}
	arp("aa:aa:aa:aa:aa:aa")
	if a := w.Gateway(); len(a) != 0 {
		t.Fatalf("altalena segnalata a raffica: %+v", a)
	}
	add(2 * realert)
	arp("cc:cc:cc:cc:cc:cc")
	write("sys/class/net/eth0/carrier_changes", "3\n")
	if a := w.Gateway(); len(a) != 0 {
		t.Fatalf("altra rete con lo stesso indirizzo di gateway: %+v", a)
	}
}

func TestPorts(t *testing.T) {
	now, add := clock(time.Unix(1000, 0))
	w := newWatcher(t.TempDir(), now)
	e := func(proto, addr string, port uint16, exe string) netstat.Entry {
		return netstat.Entry{Proto: proto, Addr: addr, Port: port, Exe: exe}
	}
	base := []netstat.Entry{e("tcp", "0.0.0.0", 22, "/usr/sbin/sshd")}
	if a := w.Ports(base); len(a) != 0 {
		t.Fatalf("porte abituali segnalate all'avvio: %+v", a)
	}
	add(2 * learn)
	quiet := append(base, e("tcp6", "::", 22, "/usr/sbin/sshd"), e("tcp", "127.0.0.1", 9000, "/usr/bin/x"), e("tcp6", "::1", 9000, "/usr/bin/x"), e("udp", "0.0.0.0", 5000, "/usr/bin/x"))
	if a := w.Ports(quiet); len(a) != 0 {
		t.Fatalf("gia' nota, locale o UDP: %+v", a)
	}
	if a := w.Ports([]netstat.Entry{e("tcp", "0.0.0.0", 4444, "/tmp/nc")}); len(a) != 1 || a[0].Exe != "/tmp/nc" {
		t.Fatalf("porta nuova non segnalata: %+v", a)
	}
	w.Ports([]netstat.Entry{e("tcp", "0.0.0.0", 40001, "/opt/app")})
	if a := w.Ports([]netstat.Entry{e("tcp", "0.0.0.0", 40002, "/opt/app"), e("tcp", "0.0.0.0", 4444, "/tmp/nc")}); len(a) != 0 {
		t.Fatalf("porta casuale o gia' segnalata: %+v", a)
	}
}

func TestInboundAndDropped(t *testing.T) {
	now := time.Unix(1000, 0)
	w := newWatcher(t.TempDir(), func() time.Time { return now })
	st := []xdp.InboundStat{{IP: "192.0.2.9", Port: 5100, Count: 2}, {IP: "192.0.2.9", Port: 22, Count: 1}, {IP: "2001:db8::1", Port: 80, Count: 1}}
	al := w.Inbound(st)
	if len(al) != 2 || al[0].Kind != KindInbound || al[0].Detail != "connessioni in ingresso bloccate sulle porte 22, 5100" || al[1].Detail != "connessione in ingresso bloccata sulla porta 80" {
		t.Fatalf("primo blocco: %+v", al)
	}
	st[0].Count = 50
	if al = w.Inbound(st); len(al) != 0 {
		t.Fatalf("la stessa sorgente non va ripetuta subito: %+v", al)
	}
	now = now.Add(realert)
	if al = w.Inbound(st); len(al) != 1 || al[0].Source != "192.0.2.9" {
		t.Fatalf("dopo l'intervallo si riferisce solo chi ha riprovato: %+v", al)
	}

	if al = w.Dropped(nil); al != nil {
		t.Fatalf("niente di nuovo: %+v", al)
	}
	if al = w.Dropped([]string{"192.0.2.1"}); len(al) != 1 || al[0].Source != "192.0.2.1" {
		t.Fatalf("prima sorgente: %+v", al)
	}
	if al = w.Dropped([]string{"192.0.2.2", "192.0.2.3", "192.0.2.4"}); al != nil {
		t.Fatalf("una riga al minuto: %+v", al)
	}
	now = now.Add(droppedEvery)
	if al = w.Dropped(nil); len(al) != 1 || !strings.HasSuffix(al[0].Detail, "altre 2 sorgenti: 192.0.2.3, 192.0.2.4") {
		t.Fatalf("le sorgenti in attesa vanno riferite: %+v", al)
	}
}
