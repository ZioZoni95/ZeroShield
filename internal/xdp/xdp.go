// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

// Package xdp gestisce attach XDP (generic mode) e la trie LPM delle subnet bloccate.
//
// Nota di contesto: il programma XDP di questo progetto fa due cose, drop di 4
// porte UDP e drop di subnet configurate. Entrambe sono replicabili con nftables in
// due righe, senza hook nel driver. XDP serve per filtrare a 10-100 Gbps, non per
// "chiudere delle porte". Qui e' scelto perche' il drop avviene prima dello stack di
// rete e non lascia tracce in conntrack, non perche' sia necessario.
package xdp

import (
	"fmt"
	"log"
	"math/bits"
	"net"
	"strings"

	"github.com/cilium/ebpf"

	"zt-shield/internal/config"
)

// lpmKey ha lo stesso layout di lpm_key in zerotrust.c.
//
//	prefixlen@0 (4) | addr@4 (4)  = 8 byte
//
// Addr e' l'indirizzo in NETWORK BYTE ORDER, grezzo. Per questo si usa net.IP
// e non un uint32: nel passaggio uint32 <-> struct i byte verrebbero invertiti,
// e la chiave non matcherebbe piu' nessuna subnet. era esattamente il bug della v1.
type lpmKey struct {
	PrefixLen uint32
	Addr      [4]byte
}

// L'aggancio alle interfacce (anche a caldo) e' in manager.go.
//
// NOTA: XDP vede SOLO i pacchetti in ingresso. Non e' un filtro di flusso: non distingue una connessione da uno
// scan, e non vede nulla di quello che esce. Si usa la modalita' generica (XDPGenericMode): il programma gira nel
// percorso software della ricezione invece che nel driver, perche' i driver nativi esistono solo per schede specifiche
// e la macchina puo' avere un Wi-Fi, un dongle USB o un tunnel VPN. Il prezzo e' un po' di CPU in piu'.

// splitList divide "eth0, wlan0" in nomi puliti, senza vuoti.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// xdpStat rispecchia struct xdp_stat in zerotrust.c (16 byte: 4+4+8).
type xdpStat struct {
	Poison uint32
	Subnet uint32
	LastNs uint64
}

// SourceStat: una sorgente che XDP ha droppato, pronta per radar/UI.
type SourceStat struct {
	IP     [4]byte
	Poison uint32
	Subnet uint32
	LastNs uint64
}

// ReadStats svuota la mappa LRU xdp_stats in slice (ordine casuale).
// La chiave e' letta come [4]byte per conservare il network order:
// come uint32 host verrebbe invertita e gli IP risulterebbero sbagliati.
// Chiamato dal demone ogni rescan: 1024 entry max, costo una passata.
func ReadStats(m *ebpf.Map) []SourceStat {
	var out []SourceStat
	var k [4]byte
	var v xdpStat
	it := m.Iterate()
	for it.Next(&k, &v) {
		out = append(out, SourceStat{IP: k, Poison: v.Poison, Subnet: v.Subnet, LastNs: v.LastNs})
	}
	return out
}

// ScanStat: sonde TCP ricevute da una sorgente nella finestra corrente (struct scan_stat in zerotrust.c).
// Ports e' il numero minimo di porte diverse toccate, StartNs identifica la finestra.
type ScanStat struct {
	IP      string
	Ports   int
	StartNs uint64
	MAC     [6]byte
}

// ReadScans legge le sorgenti che hanno bussato a questo PC.
func ReadScans(m *ebpf.Map) []ScanStat {
	var out []ScanStat
	var k [4]byte
	var v struct {
		StartNs, Ports uint64
		MAC            [6]byte
		Pad            uint16
	}
	it := m.Iterate()
	for it.Next(&k, &v) {
		out = append(out, ScanStat{IP: IPString(k), Ports: bits.OnesCount64(v.Ports), StartNs: v.StartNs, MAC: v.MAC})
	}
	return out
}

// inboundAllow ha lo stesso layout di struct inbound_allow in zerotrust.c. Il prefisso conta zona e porta (32 bit) piu' i
// bit dell'indirizzo.
type inboundAllow struct {
	PrefixLen  uint32
	Zone, Port uint16
	Addr       [16]byte
}

func inboundKey(a config.Access) inboundAllow {
	k := inboundAllow{PrefixLen: 32, Port: a.Port}
	if a.Net.IsValid() {
		k.Addr = a.Net.Addr().As16()
		k.PrefixLen += uint32(128 - a.Net.Addr().BitLen() + a.Net.Bits())
	}
	return k
}

// AllowInbound riempie la trie di chi entra nonostante block_inbound.
func AllowInbound(m *ebpf.Map, entries []string) error {
	for _, e := range entries {
		a, err := config.ParseAccess(e)
		if err != nil {
			return err
		}
		if err := m.Put(inboundKey(a), uint32(1)); err != nil {
			return fmt.Errorf("allow_inbound %s: %w", e, err)
		}
	}
	return nil
}

// InboundStat: connessioni TCP in ingresso fermate da block_inbound o ammesse da allow_inbound, per sorgente e porta (struct inbound_key/inbound_stat).
type InboundStat struct {
	IP    string
	Port  uint16
	Count uint64

	Allowed bool
	LastNs  uint64
	MAC     [6]byte // scheda dell'ultimo pacchetto
}

// ReadInbound legge chi ha bussato con block_inbound attivo. IPv4 arriva come ::ffff:a.b.c.d e net.IP lo scrive puntato.
func ReadInbound(m *ebpf.Map) []InboundStat {
	var out []InboundStat
	var k struct {
		Addr    [16]byte
		Port    uint16
		Allowed uint16
	}
	var v struct {
		Count, LastNs uint64
		MAC           [6]byte
		Pad           uint16
	}
	it := m.Iterate()
	for it.Next(&k, &v) {
		out = append(out, InboundStat{IP: IPString6(k.Addr), Port: k.Port, Count: v.Count, Allowed: k.Allowed == 1, LastNs: v.LastNs, MAC: v.MAC})
	}
	return out
}

// xdpStat6 rispecchia struct xdp_stat6 in zerotrust.c (16 byte: 4+4+8).
type xdpStat6 struct {
	Poison uint32
	_      uint32
	LastNs uint64
}

// SourceStat6: una sorgente IPv6 che XDP ha scartato.
type SourceStat6 struct {
	IP     [16]byte
	Poison uint32
	LastNs uint64
}

// ReadStats6 legge la LRU per sorgente IPv6 (chiave a 16 byte, network order).
func ReadStats6(m *ebpf.Map) []SourceStat6 {
	var out []SourceStat6
	var k [16]byte
	var v xdpStat6
	it := m.Iterate()
	for it.Next(&k, &v) {
		out = append(out, SourceStat6{IP: k, Poison: v.Poison, LastNs: v.LastNs})
	}
	return out
}

// IPString6 formatta un indirizzo IPv6 (compresso, es. fe80::1).
func IPString6(ip [16]byte) string { return net.IP(ip[:]).String() }

// ReadV6Drops: totale dei pacchetti di poisoning IPv6 scartati (contatore aggregato,
// il radar per-IP e' solo IPv4). 0 se la mappa non si legge.
func ReadV6Drops(m *ebpf.Map) uint64 {
	var n uint64
	if err := m.Lookup(uint32(0), &n); err != nil {
		return 0
	}
	return n
}

// IPString rende "192.168.1.5" dai 4 byte network order.
func IPString(ip [4]byte) string {
	return net.IPv4(ip[0], ip[1], ip[2], ip[3]).String()
}

// BlockSubnets inserisce i CIDR IPv4 nella trie.
//
// net.ParseCIDR restituisce due indirizzi: quello passato e quello mascherato alla
// lunghezza della rete. Si usa il mascherato (`ipn.IP`) perche' la trie pretende che
// i bit sotto la maschera siano zero: con l'indirizzo non mascherato la chiave /24
// su 192.168.1.77 non matcherebbe mai.
//
// ATTENZIONE: il drop e' su saddr, quindi scarta anche le RISPOSTE provenienti da
// quelle subnet. Se il gateway o il DNS stanno dentro una subnet bloccata, perdi
// connettivita' e risoluzione. Non includerli.
func BlockSubnets(m *ebpf.Map, cidrs []string) int {
	n := 0
	for _, c := range cidrs {
		_, ipn, err := net.ParseCIDR(c)
		if err != nil || ipn.IP.To4() == nil {
			log.Printf("⚠️ CIDR IPv4 non valido: %q", c)
			continue
		}
		ones, _ := ipn.Mask.Size()
		k := lpmKey{PrefixLen: uint32(ones)}
		copy(k.Addr[:], ipn.IP.To4()) // byte grezzi = network order
		if err := m.Put(k, uint32(1)); err != nil {
			log.Printf("⚠️ subnet %s: %v", c, err)
			continue
		}
		log.Printf("🚫 Subnet bloccata in XDP: %s", c)
		n++
	}
	return n
}

// defaultInterface individua l'interfaccia su cui montare XDP.
//
// Il trucco del Dial UDP: connect() su un socket UDP NON trasmette nulla, non
// genera traffico. Serve solo a far scegliere al kernel la route, e dal LocalAddr
// ottenere l'IP sorgente che quella route avrebbe usato. Piu' economico e senza
// effetti di un pacchetto di prova, che su una rete ostile sarebbe informazione
// donata all'attaccante.
//
// BUG: come sopra, si copre una sola interfaccia. Inoltre, se l'utente ha piu' di
// una scheda attiva, quella scelta silenziosa esclude dalla protezione tutte le altre.
func defaultInterface(custom string) (*net.Interface, error) {
	// Se specificata, si usa quella e basta: nessuna euristica.
	if custom != "" {
		return net.InterfaceByName(custom)
	}
	conn, err := net.Dial("udp", "1.1.1.1:80") // nessun pacchetto inviato: serve solo la route
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr)

	// Si riscandaglia tutte le interfacce cercando quella che possiede quell'IP.
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			// Solo *net.IPNet: le voci *net.IPAddr (indirizzo senza maschera)
			// si presentano in alcuni casi e verrebbero ignorate.
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(local.IP) {
				return &ifc, nil
			}
		}
	}
	return nil, fmt.Errorf("nessuna interfaccia di default identificata (imposta 'interface')")
}
