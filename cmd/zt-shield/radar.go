// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"slices"
	"time"

	"zt-shield/internal/xdp"
	"zt-shield/pkg/ipc"
)

const (
	radarTop    = 12               // le sorgenti piu' attive
	radarRecent = 8                // piu' quelle nuove o bloccate, che con pochi pacchetti non entrerebbero mai in classifica
	radarNewFor = 10 * time.Minute // per quanto una sorgente resta «nuova»
	radarWarmup = time.Minute      // appena avviato il demone sono tutte nuove: non vuol dire niente
)

// seenSource: contatori del kernel piu' l'ora vera (il kernel conta in ktime).
type seenSource struct {
	poison, subnet, inbound uint32
	first, last             time.Time
}

func (s *seenSource) total() uint32 { return s.poison + s.subnet + s.inbound }

// radar segue le mappe LRU del kernel: un IP sfrattato di la' esce anche da qui, quindi la memoria non cresce con le
// sorgenti falsificate. Non e' sicuro per piu' goroutine.
type radar struct {
	now   func() time.Time
	start time.Time
	seen  map[string]*seenSource
	fresh []string // comparse dall'ultima takeFresh per traffico scartato (le connessioni bloccate hanno il loro evento)
}

func newRadar(now func() time.Time) *radar {
	return &radar{now: now, start: now(), seen: map[string]*seenSource{}}
}

func (r *radar) update(v4 []xdp.SourceStat, v6 []xdp.SourceStat6, inbound []xdp.InboundStat) {
	cur := map[string]*seenSource{}
	at := func(ip string) *seenSource {
		if cur[ip] == nil {
			cur[ip] = &seenSource{}
		}
		return cur[ip]
	}
	for _, s := range v4 {
		e := at(xdp.IPString(s.IP))
		e.poison, e.subnet = s.Poison, s.Subnet
	}
	for _, s := range v6 {
		at(xdp.IPString6(s.IP)).poison = s.Poison
	}
	for _, s := range inbound {
		if s.Allowed {
			continue // il radar conta cio' che viene scartato
		}
		at(s.IP).inbound += uint32(s.Count)
	}
	now := r.now()
	for ip, e := range cur {
		e.first, e.last = now, now
		old, ok := r.seen[ip]
		if ok {
			e.first = old.first
			if e.total() <= old.total() {
				e.last = old.last
			}
		}
		if e.poison+e.subnet > 0 && (!ok || old.poison+old.subnet == 0) {
			r.fresh = append(r.fresh, ip)
		}
	}
	r.seen = cur
	slices.Sort(r.fresh)
}

func (r *radar) takeFresh() []string {
	f := r.fresh
	r.fresh = nil
	return f
}

func (r *radar) total() (n uint64) {
	for _, e := range r.seen {
		n += uint64(e.total())
	}
	return n
}

// top: le piu' attive, poi le ultime arrivate tra quelle nuove o bloccate.
func (r *radar) top() []ipc.SourceStat {
	type row struct {
		ip string
		*seenSource
	}
	var rows []row
	for ip, e := range r.seen {
		rows = append(rows, row{ip, e})
	}
	slices.SortFunc(rows, func(a, b row) int { return cmp.Or(cmp.Compare(b.total(), a.total()), cmp.Compare(a.ip, b.ip)) })
	isNew := func(e row) bool { return e.first.Sub(r.start) > radarWarmup && r.now().Sub(e.first) < radarNewFor }
	if len(rows) > radarTop {
		rest := slices.DeleteFunc(slices.Clone(rows[radarTop:]), func(e row) bool { return !isNew(e) && e.inbound == 0 })
		slices.SortStableFunc(rest, func(a, b row) int { return b.last.Compare(a.last) })
		rows = append(rows[:radarTop:radarTop], rest[:min(len(rest), radarRecent)]...)
	}
	out := make([]ipc.SourceStat, 0, len(rows))
	for _, e := range rows {
		out = append(out, ipc.SourceStat{IP: e.ip, Poison: e.poison, Subnet: e.subnet, Inbound: e.inbound,
			Total: e.total(), LastSeen: e.last.UTC().Format(time.RFC3339), New: isNew(e)})
	}
	return out
}
