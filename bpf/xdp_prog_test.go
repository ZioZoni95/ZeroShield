// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package bpf

import (
	"encoding/binary"
	"math/bits"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

// Questi test eseguono il vero xdp_shield con BPF_PROG_TEST_RUN (serve root; senza, si
// saltano). Stanno in package bpf perche' richiedono gli stub generati: il job `test`
// della CI non li ha, il job `ebpf` si'.

// xdpObjs: solo il programma XDP e le mappe che usa. I programmi LSM restano fuori
// perche' molti kernel (CI, container) non li caricano: qui si prova solo il parser.
type xdpObjs struct {
	XdpShield  *ebpf.Program `ebpf:"xdp_shield"`
	Settings   *ebpf.Map     `ebpf:"settings"`
	XdpV6Drops *ebpf.Map     `ebpf:"xdp_v6_drops"`
	XdpScan    *ebpf.Map     `ebpf:"xdp_scan"`
	AllowIn    *ebpf.Map     `ebpf:"allow_inbound"`
	XdpInbound *ebpf.Map     `ebpf:"xdp_inbound"`
}

// loadXDP carica il vero programma xdp_shield e salta il test se il kernel o i
// privilegi non lo permettono (CI senza root, kernel senza BPF).
func loadXDP(t *testing.T) *xdpObjs {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("memlock: %v", err)
	}
	spec, err := LoadShield()
	if err != nil {
		t.Fatalf("spec eBPF: %v", err)
	}
	for name := range spec.Programs {
		if name != "xdp_shield" {
			delete(spec.Programs, name)
		}
	}
	var objs xdpObjs
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Skipf("eBPF non caricabile qui: %v", err)
	}
	t.Cleanup(func() {
		objs.XdpShield.Close()
		objs.Settings.Close()
		objs.XdpV6Drops.Close()
		objs.XdpScan.Close()
		objs.AllowIn.Close()
		objs.XdpInbound.Close()
	})
	if err := objs.Settings.Put(uint32(1), uint32(1)); err != nil { // SETTING_POISON
		t.Fatal(err)
	}
	return &objs
}

func run(t *testing.T, p *ebpf.Program, pkt []byte) uint32 {
	t.Helper()
	ret, _, err := p.Test(pkt)
	if err != nil {
		t.Skipf("BPF_PROG_TEST_RUN non disponibile: %v", err)
	}
	return ret
}

func u16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }

func ethHdr(proto uint16) []byte {
	b := make([]byte, 12)
	b[0], b[6] = 0x02, 0x04
	return append(b, u16(proto)...)
}

// vlan avvolge payload in tag: ogni tag = TCI(2) + EtherType incapsulato(2).
// outer sono gli ethertype dei tag, nell'ordine in cui compaiono sul filo.
func vlanFrame(tags []uint16, inner uint16, payload []byte) []byte {
	if len(tags) == 0 {
		return append(ethHdr(inner), payload...)
	}
	out := ethHdr(tags[0])
	for i := range tags {
		out = append(out, 0x00, byte(100+i)) // TCI
		next := inner
		if i+1 < len(tags) {
			next = tags[i+1]
		}
		out = append(out, u16(next)...)
	}
	return append(out, payload...)
}

func udp(sport, dport uint16) []byte {
	b := append(u16(sport), u16(dport)...)
	return append(b, 0, 8, 0, 0)
}

func ip4(proto byte, l4 []byte) []byte {
	h := make([]byte, 20)
	h[0], h[8], h[9] = 0x45, 64, proto
	copy(h[12:], []byte{10, 1, 2, 3})
	copy(h[16:], []byte{224, 0, 0, 251})
	return append(h, l4...)
}

// ip4frag e' ip4 con il campo flags+offset (frag_off) impostato: 0x2000 = MF, 0x4000 = DF,
// i 13 bit bassi sono l'offset in unita' da 8 byte.
func ip4frag(fragOff uint16, proto byte, l4 []byte) []byte {
	h := ip4(proto, l4)
	h[6], h[7] = byte(fragOff>>8), byte(fragOff)
	return h
}

func ip6(next byte, l4 []byte) []byte {
	h := make([]byte, 40)
	h[0], h[6], h[7] = 0x60, next, 255
	h[8], h[9] = 0xfe, 0x80
	h[24], h[25], h[39] = 0xff, 0x02, 0xfb
	return append(h, l4...)
}

func pad(b []byte) []byte {
	for len(b) < 64 {
		b = append(b, 0)
	}
	return b
}

func TestXDPPoisoningParsing(t *testing.T) {
	objs := loadXDP(t)
	p := objs.XdpShield
	q, ad := uint16(0x8100), uint16(0x88A8)
	cases := []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"v4 mDNS", vlanFrame(nil, 0x0800, ip4(17, udp(5353, 5353))), xdpDrop},
		{"v4 LLMNR risposta (sport)", vlanFrame(nil, 0x0800, ip4(17, udp(5355, 49152))), xdpDrop},
		{"v4 NBT-NS", vlanFrame(nil, 0x0800, ip4(17, udp(40000, 137))), xdpDrop},
		{"v4 DNS normale", vlanFrame(nil, 0x0800, ip4(17, udp(40000, 53))), xdpPass},
		{"v4 TCP su 5353 non e' UDP", vlanFrame(nil, 0x0800, ip4(6, udp(5353, 5353))), xdpPass},
		{"v4 1 tag 802.1Q", vlanFrame([]uint16{q}, 0x0800, ip4(17, udp(5353, 5353))), xdpDrop},
		{"v4 QinQ 88a8+8100", vlanFrame([]uint16{ad, q}, 0x0800, ip4(17, udp(5353, 5353))), xdpDrop},
		{"v4 doppio 8100", vlanFrame([]uint16{q, q}, 0x0800, ip4(17, udp(5355, 5355))), xdpDrop},
		{"v4 QinQ traffico normale", vlanFrame([]uint16{ad, q}, 0x0800, ip4(17, udp(40000, 53))), xdpPass},
		{"v4 tre tag: oltre il limite, PASS", vlanFrame([]uint16{q, q, q}, 0x0800, ip4(17, udp(5353, 5353))), xdpPass},
		{"v6 mDNS", vlanFrame(nil, 0x86DD, ip6(17, udp(5353, 5353))), xdpDrop},
		{"v6 LLMNR", vlanFrame(nil, 0x86DD, ip6(17, udp(49152, 5355))), xdpDrop},
		{"v6 con QinQ", vlanFrame([]uint16{ad, q}, 0x86DD, ip6(17, udp(5353, 5353))), xdpDrop},
		{"v6 DNS normale", vlanFrame(nil, 0x86DD, ip6(17, udp(40000, 53))), xdpPass},
		{"v6 DHCPv6 (non toccato)", vlanFrame(nil, 0x86DD, ip6(17, udp(546, 547))), xdpPass},
		{"v6 TCP", vlanFrame(nil, 0x86DD, ip6(6, udp(5353, 5353))), xdpPass},
		{"ARP passa", vlanFrame(nil, 0x0806, make([]byte, 28)), xdpPass},
		{"troncato dopo eth", ethHdr(0x0800), xdpPass},
		{"troncato nel tag", append(ethHdr(0x8100), 0, 1), xdpPass},
		{"troncato in ipv6", vlanFrame(nil, 0x86DD, make([]byte, 20)), xdpPass},
	}
	for _, c := range cases {
		if got := run(t, p, pad(c.pkt)); got != c.want {
			t.Errorf("%s: XDP=%d, atteso %d", c.name, got, c.want)
		}
	}
	// I troncati vanno provati senza padding (pad li renderebbe lunghi): ricontrollo.
	for _, c := range cases[len(cases)-3:] {
		if got := run(t, p, c.pkt); got != xdpPass {
			t.Errorf("%s (senza padding): XDP=%d, atteso PASS", c.name, got)
		}
	}
}

// ZS-001 (revisione del codice 2026-11-05): il primo frammento di un datagramma UDP (offset 0,
// MF=1) porta l'header UDP e va ispezionato; con la maschera 0x3FFF veniva saltato e una
// risposta di poisoning frammentata di proposito passava. I frammenti successivi (offset > 0)
// non hanno header UDP: li' si legge payload a caso e si lascia passare.
func TestXDPFragments(t *testing.T) {
	objs := loadXDP(t)
	const mf, df = 0x2000, 0x4000
	cases := []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"mDNS non frammentato", vlanFrame(nil, 0x0800, ip4frag(0, 17, udp(5353, 5353))), xdpDrop},
		{"mDNS con DF", vlanFrame(nil, 0x0800, ip4frag(df, 17, udp(5353, 5353))), xdpDrop},
		{"LLMNR risposta, primo frammento (MF, offset 0)", vlanFrame(nil, 0x0800, ip4frag(mf, 17, udp(5355, 49152))), xdpDrop},
		{"NBT-NS, primo frammento con DF+MF", vlanFrame(nil, 0x0800, ip4frag(df|mf, 17, udp(40000, 137))), xdpDrop},
		{"traffico normale, primo frammento", vlanFrame(nil, 0x0800, ip4frag(mf, 17, udp(40000, 53))), xdpPass},
		{"frammento successivo (offset 185): niente header UDP, passa", vlanFrame(nil, 0x0800, ip4frag(185, 17, udp(5353, 5353))), xdpPass},
		{"ultimo frammento (offset 1, MF=0): passa", vlanFrame(nil, 0x0800, ip4frag(1, 17, udp(5355, 5355))), xdpPass},
		{"frammento successivo con MF: passa", vlanFrame(nil, 0x0800, ip4frag(mf|100, 17, udp(5353, 5353))), xdpPass},
	}
	for _, c := range cases {
		if got := run(t, objs.XdpShield, pad(c.pkt)); got != c.want {
			t.Errorf("%s: XDP=%d, atteso %d", c.name, got, c.want)
		}
	}
}

// ZS (revisione 2026-11-05): un pacchetto IPv6 con extension header passava senza controllo. Ora XDP le
// attraversa (hop-by-hop, routing, destination options, fragment primo, AH) fino all'UDP.
func TestXDPIPv6ExtensionHeaders(t *testing.T) {
	objs := loadXDP(t)
	// ext: header di tipo "len8" (hop-by-hop/routing/dest opts): nexthdr, hdrlen, poi 6 + 8*hdrlen byte di padding.
	len8 := func(next byte, hdrlen int) []byte {
		b := []byte{next, byte(hdrlen)}
		return append(b, make([]byte, 6+8*hdrlen)...)
	}
	frag := func(next byte, off uint16) []byte { // nexthdr, riservato, offset(13 bit)<<3 | M, id (4 byte)
		return append([]byte{next, 0}, append(u16(off<<3|1), 0, 0, 0, 1)...)
	}
	ah := func(next byte, hdrlen int) []byte { // (hdrlen+2)*4 byte in tutto
		b := []byte{next, byte(hdrlen)}
		return append(b, make([]byte, (hdrlen+2)*4-2)...)
	}
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	mdns, dns := udp(5353, 5353), udp(40000, 53)
	cases := []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"nessuna extension header (riferimento)", vlanFrame(nil, 0x86DD, ip6(17, mdns)), xdpDrop},
		{"hop-by-hop + mDNS", vlanFrame(nil, 0x86DD, ip6(0, cat(len8(17, 0), mdns))), xdpDrop},
		{"hop-by-hop lungo (hdrlen 2) + mDNS", vlanFrame(nil, 0x86DD, ip6(0, cat(len8(17, 2), mdns))), xdpDrop},
		{"routing + destination options + LLMNR", vlanFrame(nil, 0x86DD, ip6(43, cat(len8(60, 0), len8(17, 0), udp(49152, 5355)))), xdpDrop},
		{"fragment, primo frammento (offset 0) + mDNS", vlanFrame(nil, 0x86DD, ip6(44, cat(frag(17, 0), mdns))), xdpDrop},
		{"fragment, frammento non-primo: niente UDP, passa", vlanFrame(nil, 0x86DD, ip6(44, cat(frag(17, 100), mdns))), xdpPass},
		{"AH + mDNS", vlanFrame(nil, 0x86DD, ip6(51, cat(ah(17, 1), mdns))), xdpDrop},
		{"hop-by-hop + traffico normale", vlanFrame(nil, 0x86DD, ip6(0, cat(len8(17, 0), dns))), xdpPass},
		{"ESP (cifrato): passa", vlanFrame(nil, 0x86DD, ip6(50, make([]byte, 32))), xdpPass},
		{"header sconosciuta: passa", vlanFrame(nil, 0x86DD, ip6(135, cat(len8(17, 0), mdns))), xdpPass},
		{"TCP dopo hop-by-hop: passa", vlanFrame(nil, 0x86DD, ip6(0, cat(len8(6, 0), mdns))), xdpPass},
		{"catena entro il limite (6 header) + mDNS", vlanFrame(nil, 0x86DD, ip6(0, cat(len8(60, 0), len8(60, 0), len8(60, 0), len8(60, 0), len8(60, 0), len8(17, 0), mdns))), xdpDrop},
		{"catena oltre il limite (7 header): passa", vlanFrame(nil, 0x86DD, ip6(0, cat(len8(60, 0), len8(60, 0), len8(60, 0), len8(60, 0), len8(60, 0), len8(60, 0), len8(17, 0), mdns))), xdpPass},
		{"troncato dentro l'extension header: passa", vlanFrame(nil, 0x86DD, ip6(0, []byte{17})), xdpPass},
	}
	for _, c := range cases {
		if got := run(t, objs.XdpShield, c.pkt); got != c.want {
			t.Errorf("%s: XDP=%d, atteso %d", c.name, got, c.want)
		}
	}
}

func TestXDPPoisoningOffPassesEverything(t *testing.T) {
	objs := loadXDP(t)
	if err := objs.Settings.Put(uint32(1), uint32(0)); err != nil {
		t.Fatal(err)
	}
	for name, pkt := range map[string][]byte{
		"v4": vlanFrame(nil, 0x0800, ip4(17, udp(5353, 5353))),
		"v6": vlanFrame(nil, 0x86DD, ip6(17, udp(5353, 5353))),
	} {
		if got := run(t, objs.XdpShield, pad(pkt)); got != xdpPass {
			t.Errorf("%s con block_poisoning=false: XDP=%d, atteso PASS", name, got)
		}
	}
}

func TestXDPCountsV6Drops(t *testing.T) {
	objs := loadXDP(t)
	for i := 0; i < 3; i++ {
		run(t, objs.XdpShield, pad(vlanFrame(nil, 0x86DD, ip6(17, udp(5353, 5353)))))
	}
	var n uint64
	if err := objs.XdpV6Drops.Lookup(uint32(0), &n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("contatore v6 = %d, atteso 3", n)
	}
}

func tcpSeg(dport uint16, flags byte) []byte {
	b := make([]byte, 20)
	copy(b, append(u16(40000), u16(dport)...))
	b[12], b[13] = 0x50, flags
	return b
}

// block_inbound: chi bussa da fuori non entra, le connessioni aperte da questo PC continuano, e gli header spezzati o le
// catene IPv6 troppo lunghe non sono una scappatoia.
func TestXDPBlockInbound(t *testing.T) {
	objs := loadXDP(t)
	const syn, synAck, ack, rst, fin = 0x02, 0x12, 0x10, 0x04, 0x01
	v4 := func(l4 []byte) []byte { return vlanFrame(nil, 0x0800, ip4(6, l4)) }
	v6 := func(l4 []byte) []byte { return vlanFrame(nil, 0x86DD, ip6(6, l4)) }
	hbh := func(next byte, rest []byte) []byte { return append([]byte{next, 0, 0, 0, 0, 0, 0, 0}, rest...) }
	long := tcpSeg(5100, syn)
	for i := 0; i < 7; i++ {
		next := byte(60)
		if i == 0 {
			next = 6
		}
		long = hbh(next, long)
	}
	cases := []struct {
		name string
		pkt  []byte
		want uint32 // con il blocco acceso; spento passa tutto
	}{
		{"v4 SYN", v4(tcpSeg(5100, syn)), xdpDrop},
		{"v4 SYN con tag VLAN", vlanFrame([]uint16{0x8100}, 0x0800, ip4(6, tcpSeg(5100, syn))), xdpDrop},
		{"v4 FIN (scansione nascosta)", v4(tcpSeg(5100, fin)), xdpDrop},
		{"v4 porta lasciata aperta", v4(tcpSeg(22, syn)), xdpPass},
		{"v4 porta aperta alla mia rete", v4(tcpSeg(5200, syn)), xdpPass},
		{"v4 porta aperta solo ad altri", v4(tcpSeg(5300, syn)), xdpDrop},
		{"v6 porta aperta alla mia rete", v6(tcpSeg(5200, syn)), xdpPass},
		{"v6 porta aperta solo ad altri", v6(tcpSeg(5300, syn)), xdpDrop},
		{"v4 risposta SYN+ACK", v4(tcpSeg(5100, synAck)), xdpPass},
		{"v4 dati (ACK)", v4(tcpSeg(5100, ack)), xdpPass},
		{"v4 RST", v4(tcpSeg(5100, rst)), xdpPass},
		{"v4 primo frammento con header spezzato", vlanFrame(nil, 0x0800, ip4frag(0x2000, 6, tcpSeg(5100, syn)[:8])), xdpDrop},
		{"v4 DNS (UDP)", vlanFrame(nil, 0x0800, ip4(17, udp(53, 40000))), xdpPass},
		{"v4 ping", vlanFrame(nil, 0x0800, ip4(1, make([]byte, 16))), xdpPass},
		{"v6 SYN", v6(tcpSeg(5100, syn)), xdpDrop},
		{"v6 SYN dietro hop-by-hop", vlanFrame(nil, 0x86DD, ip6(0, hbh(6, tcpSeg(5100, syn)))), xdpDrop},
		{"v6 SYN dietro 7 header", vlanFrame(nil, 0x86DD, ip6(60, long)), xdpDrop},
		{"v6 porta lasciata aperta", v6(tcpSeg(22, syn)), xdpPass},
		{"v6 risposta SYN+ACK", v6(tcpSeg(5100, synAck)), xdpPass},
		{"v6 neighbor discovery (ICMPv6)", vlanFrame(nil, 0x86DD, ip6(58, make([]byte, 24))), xdpPass},
	}
	// Stesso layout di struct inbound_allow. 22 a tutti; 5200 solo alla sorgente dei pacchetti di prova (10.1.2.0/24 e
	// fe80::/64); 5300 solo ad altri.
	type allow struct {
		PrefixLen  uint32
		Zone, Port uint16
		Addr       [16]byte
	}
	mapped := func(a, b, c, d byte) [16]byte { return [16]byte{10: 0xff, 11: 0xff, 12: a, 13: b, 14: c, 15: d} }
	for _, k := range []allow{
		{32, 0, 22, [16]byte{}},
		{32 + 96 + 24, 0, 5200, mapped(10, 1, 2, 0)},
		{32 + 64, 0, 5200, [16]byte{0xfe, 0x80}},
		{32 + 128, 0, 5300, mapped(10, 1, 2, 4)},
		{32 + 128, 0, 5300, [16]byte{0xfe, 0x80, 15: 9}},
	} {
		if err := objs.AllowIn.Put(k, uint32(1)); err != nil {
			t.Fatal(err)
		}
	}
	for _, on := range []uint32{0, 1} {
		// Il blocco non deve dipendere dal filtro anti-poisoning.
		for _, poison := range []uint32{0, 1} {
			if err := objs.Settings.Put(uint32(1), poison); err != nil {
				t.Fatal(err)
			}
			if err := objs.Settings.Put(uint32(2), on); err != nil {
				t.Fatal(err)
			}
			for _, c := range cases {
				want := c.want
				if on == 0 {
					want = xdpPass
				}
				if got := run(t, objs.XdpShield, c.pkt); got != want {
					t.Errorf("%s (blocco=%d poison=%d): XDP=%d, atteso %d", c.name, on, poison, got, want)
				}
			}
		}
	}
	// Chiave IPv4 = ::ffff:10.1.2.3, porta: 3 casi bloccati contati x 2 giri.
	type inKey struct {
		Addr          [16]byte
		Port, Allowed uint16
	}
	key := inKey{Addr: [16]byte{10: 0xff, 11: 0xff, 12: 10, 13: 1, 14: 2, 15: 3}, Port: 5100}
	var v struct {
		Count, LastNs uint64
		MAC           [6]byte
		Pad           uint16
	}
	if err := objs.XdpInbound.Lookup(key, &v); err != nil || v.Count != 6 || v.MAC != [6]byte{0x04} {
		t.Errorf("bloccati = %d, scheda %x (%v), attesi 6 e 04:00:00:00:00:00", v.Count, v.MAC, err)
	}
	// Chi entra con allow_inbound lascia traccia a parte.
	key.Port, key.Allowed = 5200, 1
	if err := objs.XdpInbound.Lookup(key, &v); err != nil || v.Count != 2 || v.MAC != [6]byte{0x04} {
		t.Errorf("ammessi = %d, scheda %x (%v), attesi 2", v.Count, v.MAC, err)
	}
}

// Le sonde TCP si contano per porta e passano sempre; le risposte (ACK, RST) e i frammenti successivi non contano.
func TestXDPCountsTCPProbes(t *testing.T) {
	objs := loadXDP(t)
	tcp := func(dport uint16, flags byte) []byte {
		b := make([]byte, 20)
		copy(b, append(u16(40000), u16(dport)...))
		b[12], b[13] = 0x50, flags
		return b
	}
	src := [4]byte{10, 1, 2, 3} // sorgente usata da ip4()
	ports := func() int {
		var v struct {
			StartNs, Ports uint64
			MAC            [6]byte
			Pad            uint16
		}
		if err := objs.XdpScan.Lookup(src, &v); err != nil {
			return 0
		}
		return bits.OnesCount64(v.Ports)
	}
	send := func(pkt []byte) {
		if got := run(t, objs.XdpShield, pkt); got != xdpPass {
			t.Fatalf("una sonda TCP deve passare, XDP=%d", got)
		}
	}
	for p := uint16(1); p <= 100; p++ {
		send(vlanFrame(nil, 0x0800, ip4(6, tcp(p, 0x12)))) // SYN+ACK: risposta
		send(vlanFrame(nil, 0x0800, ip4(6, tcp(p, 0x04)))) // RST
		send(vlanFrame(nil, 0x0800, ip4frag(0x0010, 6, tcp(p, 0x02))))
	}
	if n := ports(); n != 0 {
		t.Fatalf("risposte e frammenti contati come sonde: %d", n)
	}
	for i := 0; i < 5; i++ {
		send(vlanFrame(nil, 0x0800, ip4(6, tcp(443, 0x02))))
	}
	if n := ports(); n != 1 {
		t.Fatalf("stessa porta piu' volte: %d, atteso 1", n)
	}
	for p := uint16(20); p < 60; p++ {
		send(vlanFrame(nil, 0x0800, ip4(6, tcp(p, 0x02))))
	}
	if n := ports(); n < 10 {
		t.Fatalf("40 porte diverse: %d gruppi, attesi almeno 10", n)
	}
}
