// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package xdp

import (
	"testing"

	"zt-shield/internal/config"
)

// Il prefisso sbagliato di un bit apre o chiude la porta a mezza rete: i valori sono scritti a mano.
func TestInboundKey(t *testing.T) {
	for in, want := range map[string]inboundAllow{
		"22":               {PrefixLen: 32, Port: 22},
		"22@192.0.2.5":     {PrefixLen: 160, Port: 22, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 5}},
		"80@192.0.2.9/24":  {PrefixLen: 152, Port: 80, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2}},
		"80@2001:db8::/32": {PrefixLen: 64, Port: 80, Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8}},
	} {
		a, err := config.ParseAccess(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := inboundKey(a); got != want {
			t.Errorf("%s: %+v, atteso %+v", in, got, want)
		}
	}
}
