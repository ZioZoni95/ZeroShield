// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package main

import (
	"slices"
	"testing"
	"time"

	"zt-shield/internal/xdp"
	"zt-shield/pkg/ipc"
)

// Una sorgente appena arrivata con pochi pacchetti deve comparire anche se 12 dispositivi rumorosi riempiono la classifica.
func TestRadarShowsNewQuietSource(t *testing.T) {
	now := time.Unix(1000, 0)
	r := newRadar(func() time.Time { return now })
	var v4 []xdp.SourceStat
	for i := byte(1); i <= 20; i++ {
		v4 = append(v4, xdp.SourceStat{IP: [4]byte{192, 0, 2, i}, Poison: 200 + uint32(i)})
	}
	r.update(v4, nil, nil)
	if n := len(r.takeFresh()); n != 20 {
		t.Fatalf("sorgenti nuove = %d, attese 20", n)
	}
	if top := r.top(); len(top) != radarTop || top[0].New {
		t.Fatalf("all'avvio solo le piu' attive, nessuna «nuova»: %+v", top)
	}
	now = now.Add(5 * time.Minute)
	v4 = append(v4, xdp.SourceStat{IP: [4]byte{198, 51, 100, 7}, Poison: 1})
	in := []xdp.InboundStat{{IP: "192.0.2.3", Port: 22, Count: 2}, {IP: "203.0.113.5", Port: 22, Count: 1}}
	r.update(v4, nil, in)
	top := r.top()
	find := func(ip string) ipc.SourceStat {
		i := slices.IndexFunc(top, func(s ipc.SourceStat) bool { return s.IP == ip })
		if i < 0 {
			t.Fatalf("%s non compare: %+v", ip, top)
		}
		return top[i]
	}
	if s := find("198.51.100.7"); !s.New || s.Total != 1 {
		t.Errorf("sorgente nuova: %+v", s)
	}
	if s := find("192.0.2.3"); s.New || s.Inbound != 2 || s.Total != 205 {
		t.Errorf("sorgente nota che ora viene bloccata: %+v", s)
	}
	find("203.0.113.5")
	if f := r.takeFresh(); !slices.Equal(f, []string{"198.51.100.7"}) {
		t.Errorf("nuove = %v: chi e' solo bloccato in ingresso ha gia' il suo evento", f)
	}
	if n := r.total(); n != 4210+1+3 {
		t.Errorf("totale = %d", n)
	}
	now = now.Add(radarNewFor)
	r.update(v4, nil, nil)
	if len(r.top()) != radarTop {
		t.Error("passati i 10 minuti la sorgente non e' piu' nuova")
	}
}
