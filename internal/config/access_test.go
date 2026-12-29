// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package config

import "testing"

func TestParseAccess(t *testing.T) {
	for in, want := range map[string]string{
		"22": "invalid Prefix", " 22@192.0.2.5 ": "192.0.2.5/32", "443@192.0.2.77/24": "192.0.2.0/24", "22@2001:db8::1": "2001:db8::1/128",
	} {
		a, err := ParseAccess(in)
		if err != nil || a.Net.String() != want {
			t.Errorf("%q: %v %v, atteso %s", in, a, err, want)
		}
	}
	// Un refuso non deve diventare una porta aperta a tutti.
	for _, in := range []string{"", "0", "65536", "ssh", "22@", "@192.0.2.5", "22@casa", "22@192.0.2.5/33", "22@fe80::1%eth0", "22@::ffff:192.0.2.5", "22@192.0.2.5@x", "-1", "22:192.0.2.5"} {
		if a, err := ParseAccess(in); err == nil {
			t.Errorf("%q accettata: %+v", in, a)
		}
	}
}
