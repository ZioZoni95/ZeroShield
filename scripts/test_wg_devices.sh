#!/bin/bash
# Copyright (c) 2026 ZioZoni95
# SPDX-License-Identifier: MIT
# Test di wg_devices.sh con traffico vero, in un network + mount namespace usa e getta: non tocca la rete ne'
# /etc/wireguard di questo PC. Serve root; altrimenti si salta (exit 0).
#
#   sudo scripts/test_wg_devices.sh
set -uo pipefail

if [ "${ZT_IN_NETNS:-}" != "1" ]; then
    [ "$(id -u)" -eq 0 ] || { echo "SKIP: serve root"; exit 0; }
    for c in wg nft unshare python3; do command -v "$c" >/dev/null || { echo "SKIP: manca $c"; exit 0; }; done
    ZT_ORIG_NETNS="$(readlink /proc/self/ns/net)" ZT_IN_NETNS=1 exec unshare -n -m --propagation private bash "$0" "$@"
fi
# Mai sulla rete vera, nemmeno con ZT_IN_NETNS impostata a mano.
[ -n "${ZT_ORIG_NETNS:-}" ] && [ "$(readlink /proc/self/ns/net)" != "$ZT_ORIG_NETNS" ] || { echo "ERRORE: non sono in un namespace separato"; exit 2; }
ip link add zt-probe type wireguard 2>/dev/null || { echo "SKIP: modulo wireguard assente"; exit 0; }
ip link del zt-probe
mkdir -p /etc/wireguard
mount -t tmpfs tmpfs /etc/wireguard || exit 2

WG="$(cd "$(dirname "$0")" && pwd)/wg_devices.sh"
T="$(mktemp -d)"
PASS=0; FAIL=0; PIDS=()
check() { if eval "$2"; then PASS=$((PASS + 1)); echo "  ✅ $1"; else FAIL=$((FAIL + 1)); echo "  ❌ $1   [$2]"; fi; }
trap 'kill "${PIDS[@]}" 2>/dev/null; rm -rf "$T"' EXIT

# La rete «di casa»: questo PC (192.0.2.1) e un telefono (192.0.2.2) in un altro namespace.
unshare -n sleep 300 & PIDS+=($!); PEER=$!
sleep 0.3
in_peer() { nsenter -t "$PEER" -n "$@"; }
ip link set lo up
ip link add veth0 type veth peer name veth1
ip link set veth1 netns "$PEER"
ip addr add 192.0.2.1/24 dev veth0; ip link set veth0 up
in_peer ip addr add 192.0.2.2/24 dev veth1; in_peer ip link set veth1 up
for p in 8022 8080 8000; do python3 -c "
import socket
s=socket.create_server(('0.0.0.0',$p))
while True: c,_=s.accept(); c.sendall(b'ok'); c.close()" & PIDS+=($!); done
# Finta porta pubblicata da Docker: 5100 -> 8000 nel DNAT.
nft -f - <<'R'
table ip fakedocker {
  chain pre { type nat hook prerouting priority dstnat; tcp dport 5100 redirect to :8000; }
}
R
reach() { in_peer timeout 2 python3 -c "
import socket,sys
s=socket.create_connection(('$1',$2),1.5); sys.exit(s.recv(2)!=b'ok')" 2>/dev/null; }
# Il dispositivo prende la config stampata da 'add' e alza il suo tunnel.
join() {
    sed -n '/^\[Interface\]/,/^PersistentKeepalive/p' "$T/$1" | grep -v '^Address' > "$T/$1.conf"
    in_peer ip link add wgp type wireguard
    in_peer wg setconf wgp /dev/stdin < <(cat "$T/$1.conf")
    in_peer ip addr add "$(sed -n 's/^Address = //p' "$T/$1")" dev wgp
    in_peer ip link set wgp up
    in_peer ip route add 10.77.77.1/32 dev wgp
}
leave() { in_peer ip link del wgp; }

echo "== argomenti"
check "nome non valido rifiutato"  '! "$WG" add "a;b" 22 192.0.2.1 >/dev/null 2>&1'
check "porta 0 rifiutata"          '! "$WG" add x 0 192.0.2.1 >/dev/null 2>&1'
check "porta con zero davanti rifiutata (nft la leggerebbe in ottale)" '! "$WG" add x 022 192.0.2.1 >/dev/null 2>&1'
check "porte con testo rifiutate"  '! "$WG" add x "22 } accept" 192.0.2.1 >/dev/null 2>&1'
check "nessun file scritto per argomenti sbagliati" '[ -z "$(ls /etc/wireguard)" ]'

echo "== dispositivi"
"$WG" add telefono 8022,5100 192.0.2.1 > "$T/telefono" || cat "$T/telefono"
check "doppione rifiutato" '! "$WG" add telefono 22 192.0.2.1 >/dev/null 2>&1'
check "la chiave privata del dispositivo non resta sul PC" '! grep -rqF "$(sed -n "s/^PrivateKey = //p" "$T/telefono")" /etc/wireguard'
check "file leggibili solo da root" '[ "$(stat -c %a /etc/wireguard/zt-wg0.conf)" = 600 ]'

"$WG" list > "$T/list"; check "elenco anche a tunnel spento" 'grep -q "telefono  10.77.77.2  porte 8022,5100" "$T/list"'
mkdir "$T/bin"; printf '#!/bin/sh\nexit 1\n' > "$T/bin/nft"; chmod +x "$T/bin/nft"
check "senza regole il tunnel non parte" '! PATH="$T/bin:$PATH" "$WG" up >/dev/null 2>&1 && ! ip link show zt-wg0 >/dev/null 2>&1'
"$WG" up
check "tunnel acceso" 'ip link show zt-wg0 >/dev/null 2>&1'

join telefono
check "telefono: porta permessa raggiunta"               'reach 10.77.77.1 8022'
check "telefono: porta non permessa chiusa"              '! reach 10.77.77.1 8080'
check "telefono: porta di Docker permessa raggiunta"     'reach 10.77.77.1 5100'
in_peer ip route add 192.0.2.9/32 dev wgp; ip addr add 192.0.2.9/32 dev lo
in_peer wg set wgp peer "$(in_peer wg show wgp peers)" allowed-ips 10.77.77.1/32,192.0.2.9/32
check "telefono: il PC non fa da ponte verso altri indirizzi" '! reach 192.0.2.9 8022'
in_peer ip addr add 10.77.77.99/32 dev wgp
in_peer ip route replace 10.77.77.1/32 dev wgp src 10.77.77.99
check "indirizzo di un altro dispositivo: rifiutato"     '! reach 10.77.77.1 8022'
leave

"$WG" add tablet 8080 192.0.2.1 > "$T/tablet"
join tablet
check "tablet aggiunto a tunnel acceso: la sua porta va" 'reach 10.77.77.1 8080'
check "tablet: non eredita le porte del telefono"        '! reach 10.77.77.1 8022 && ! reach 10.77.77.1 5100'
"$WG" remove tablet >/dev/null
check "tablet tolto: non entra piu'"                     '! reach 10.77.77.1 8080'
check "il telefono resta in elenco"                      '"$WG" list | grep -q "telefono  10.77.77.2  porte 8022,5100"'
leave

in_peer ip route add 10.77.77.1/32 via 192.0.2.1
check "dalla rete locale l'indirizzo del tunnel e' chiuso" '! reach 10.77.77.1 8022'
check "il resto della rete non cambia"                     'reach 192.0.2.1 8080'

"$WG" down
check "spento: nessuna tabella rimasta, quella altrui intatta" '[ "$(nft list tables)" = "table ip fakedocker" ]'

echo "$PASS ok, $FAIL falliti"
[ "$FAIL" -eq 0 ]
