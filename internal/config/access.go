// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

// Access: una voce «porta» oppure «porta@chi». Senza chi (Net non valido) vale per tutta la rete.
type Access struct {
	Port uint16
	Net  netip.Prefix
}

// maxInbound: voci della mappa allow_inbound in zerotrust.c.
const maxInbound = 256

// ParseAccess legge «22», «22@192.0.2.5», «22@192.0.2.0/24», «22@2001:db8::1».
func ParseAccess(s string) (Access, error) {
	port, who, scoped := strings.Cut(strings.TrimSpace(s), "@")
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return Access{}, fmt.Errorf("%q: serve una porta da 1 a 65535, eventualmente seguita da @indirizzo", s)
	}
	a := Access{Port: uint16(n)}
	if !scoped {
		return a, nil
	}
	a.Net, err = parseNet(who)
	if err != nil {
		return Access{}, fmt.Errorf("%q: dopo @ serve un indirizzo o una rete (192.0.2.5, 192.0.2.0/24)", s)
	}
	return a, nil
}

// parseNet accetta un indirizzo o un CIDR. Niente zone (%eth0) ne' IPv4 scritto dentro IPv6: nel filtro non corrisponderebbero.
func parseNet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		ip, ierr := netip.ParseAddr(s)
		if ierr != nil {
			return netip.Prefix{}, ierr
		}
		if ip.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("zona non ammessa")
		}
		p = netip.PrefixFrom(ip, ip.BitLen())
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("IPv4 in IPv6 non ammesso")
	}
	return p.Masked(), nil
}

// ValidateInbound controlla allow_inbound.
func ValidateInbound(entries []string) error {
	if len(entries) > maxInbound {
		return fmt.Errorf("allow_inbound: massimo %d voci", maxInbound)
	}
	for _, e := range entries {
		if _, err := ParseAccess(e); err != nil {
			return fmt.Errorf("allow_inbound: %w", err)
		}
	}
	return nil
}

// Match dice se la voce copre questo indirizzo e questa porta.
func (a Access) Match(ip netip.Addr, port uint16) bool {
	return a.Port == port && (!a.Net.IsValid() || a.Net.Contains(ip.Unmap()))
}

// ParseEgress legge expect_egress: programma (percorso assoluto) -> destinazioni previste, «porta» o «porta@indirizzo».
func ParseEgress(m map[string][]string) (map[string][]Access, error) {
	out := map[string][]Access{}
	for exe, entries := range m {
		if !filepath.IsAbs(exe) || exe != filepath.Clean(exe) || strings.ContainsAny(exe, "*?[\x00\n\r\t") {
			return nil, fmt.Errorf("expect_egress: %q: serve un percorso assoluto pulito, senza glob", exe)
		}
		for _, e := range entries {
			a, err := ParseAccess(e)
			if err != nil {
				return nil, fmt.Errorf("expect_egress: %w", err)
			}
			out[exe] = append(out[exe], a)
		}
	}
	return out, nil
}
