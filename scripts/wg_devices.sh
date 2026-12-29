#!/bin/bash
# Copyright (c) 2026 ZioZoni95
# SPDX-License-Identifier: MIT
# Dispositivi fidati via WireGuard: ogni dispositivo ha una chiave sua e raggiunge solo le porte che gli dai
# (vedi docs/DISPOSITIVI.md).
#
# Uso: sudo wg_devices.sh add <nome> <porta[,porta...]> [IPv4 di questo PC]
#      sudo wg_devices.sh remove <nome>
#      sudo wg_devices.sh list
#      sudo wg_devices.sh on | off        (anche ai prossimi avvii; up | down solo adesso)
#
# Perche' WireGuard e non «porta@indirizzo»: un indirizzo si puo' falsificare, una chiave no. WireGuard lega ogni chiave a
# un solo indirizzo del tunnel, quindi qui l'indirizzo sorgente e' davvero il dispositivo.
#
# Lo script possiede solo: /etc/wireguard/zt-wg0.conf, l'interfaccia zt-wg0, la tabella "inet zt-devices" e, se ufw e'
# attivo, due sue regole (tolte da 'off'). La chiave privata del dispositivo viene mostrata una volta e non salvata.
#
# Niente wg-quick: su Ubuntu recente il suo profilo AppArmor puo' impedirgli di partire (visto dal vivo). Bastano ip e wg.
set -euo pipefail
umask 077
export LC_ALL=C

IFACE="zt-wg0"
PORT=51871
NET="10.77.77"
CONF="/etc/wireguard/$IFACE.conf"
UNIT="zeroshield-devices.service"

die() { echo "❌ $*" >&2; exit 1; }
usage() { sed -n '/^# Uso:/,/^#$/s/^# \?//p' "$0" >&2; exit 1; }

[ $# -gt 0 ] || usage
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"
for c in wg nft ip; do
    command -v "$c" >/dev/null || die "manca $c: sudo apt install wireguard-tools nftables iproute2"
done

is_up() { ip link show "$IFACE" >/dev/null 2>&1; }
# «nome porte indirizzo» per riga, letti dal config: una sola fonte, anche per le regole nft.
devices() {
    [ -f "$CONF" ] || return 0
    awk '/^# zt-device /{n=$3; p=$4} /^AllowedIPs/{sub(/\/32$/,"",$3); print n, p, $3}' "$CONF"
}

init() {
    [ -f "$CONF" ] && return 0
    [ -z "$(ip -4 route show root "$NET.0/24")" ] || die "la rete $NET.0/24 e' gia' usata su questo PC: cambia NET in $0"
    mkdir -p /etc/wireguard
    printf '[Interface]\nListenPort = %s\nPrivateKey = %s\n' "$PORT" "$(wg genkey)" > "$CONF.new"
    mv "$CONF.new" "$CONF"
}

render_rules() {
    echo "add table inet zt-devices"
    echo "delete table inet zt-devices"
    echo "table inet zt-devices {"
    # Prima del DNAT (dstnat = -100): cosi' vale anche per le porte pubblicate da Docker. Dopo conntrack (-200).
    echo "  chain in { type filter hook prerouting priority -150; policy accept;"
    # L'indirizzo del tunnel si raggiunge solo dal tunnel, non da chi lo scrive a mano sulla rete locale.
    echo "    iifname != { \"$IFACE\", \"lo\" } ip daddr $NET.1 drop"
    echo "    iifname != \"$IFACE\" accept"
    echo "    ct state established,related accept"
    # Solo verso questo PC: un dispositivo non lo usa come ponte verso il resto della rete.
    echo "    ip daddr != $NET.1 drop"
    echo "    icmp type echo-request accept"
    local n p a
    while read -r n p a; do
        echo "    ip saddr $a tcp dport { $p } accept comment \"$n\""
    done < <(devices)
    echo "    drop"
    echo "  }"
    echo "}"
}

# A tunnel acceso: nuove regole e chiavi senza far cadere gli altri dispositivi.
reload() {
    is_up || return 0
    render_rules | nft -f -
    wg syncconf "$IFACE" "$CONF"
}

valid_name() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,19}$ ]] || die "nome non valido: $1 (lettere minuscole, cifre, -; massimo 20)"; }
valid_ports() {
    local p
    [[ "$1" =~ ^[1-9][0-9]{0,4}(,[1-9][0-9]{0,4})*$ ]] || die "porte non valide: $1 (es. 22,8080)"
    for p in ${1//,/ }; do
        [ "$p" -le 65535 ] || die "porta non valida: $p"
    done
}

cmd_add() {
    [ $# -ge 2 ] || usage
    local name="$1" ports="$2" host="${3:-}" i addr="" priv pub psk
    valid_name "$name"; valid_ports "$ports"
    [ -n "$host" ] || host="$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
    [[ "$host" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "indirizzo di questo PC non trovato: passalo come terzo argomento"
    init
    devices | grep -q "^$name " && die "$name esiste gia': toglilo prima con 'remove $name'"
    for i in $(seq 2 254); do
        devices | grep -q " $NET.$i\$" || { addr="$NET.$i"; break; }
    done
    [ -n "$addr" ] || die "massimo 253 dispositivi"
    priv="$(wg genkey)"; pub="$(wg pubkey <<<"$priv")"; psk="$(wg genpsk)"
    cat >> "$CONF" <<CONF

# zt-device $name $ports
[Peer]
PublicKey = $pub
PresharedKey = $psk
AllowedIPs = $addr/32
CONF
    reload
    local client
    client="[Interface]
PrivateKey = $priv
Address = $addr/32

[Peer]
PublicKey = $(sed -n 's/^PrivateKey = //p' "$CONF" | wg pubkey)
PresharedKey = $psk
AllowedIPs = $NET.1/32
Endpoint = $host:$PORT
PersistentKeepalive = 25"
    echo "✅ $name aggiunto: raggiunge $NET.1 solo sulle porte $ports."
    echo "   Config del dispositivo (contiene la sua chiave: si vede solo ora, non e' salvata):"
    echo
    echo "$client"
    echo
    if command -v qrencode >/dev/null; then qrencode -t ansiutf8 <<<"$client"
    else echo "   Per il codice QR da leggere con l'app WireGuard: sudo apt install qrencode"; fi
    is_up || echo "   Il tunnel e' spento: accendilo con 'on'."
}

cmd_remove() {
    [ $# -eq 1 ] || usage
    valid_name "$1"
    devices | grep -q "^$1 " || die "$1 non c'e'"
    # Un blocco va dal suo commento al commento successivo (o alla fine).
    awk -v n="$1" '/^# zt-device /{skip=($3==n)} !skip' "$CONF" > "$CONF.new"
    mv "$CONF.new" "$CONF"
    reload
    echo "✅ $1 tolto: la sua chiave non vale piu'."
}

cmd_list() {
    local n p a seen
    is_up && echo "🔒 Tunnel acceso ($NET.1, UDP $PORT)" || echo "🔓 Tunnel spento"
    while read -r n p a; do
        seen="$(wg show "$IFACE" dump 2>/dev/null | awk -v a="$a/32" '$4==a && $5>0{print strftime("%d/%m %H:%M",$5)}' || true)"
        echo "   $n  $a  porte $p  ultimo contatto: ${seen:-mai}"
    done < <(devices)
}

# Le regole entrano PRIMA dell'interfaccia; a ogni errore si torna a spento: mai un tunnel senza filtro.
cmd_up() {
    [ -n "$(devices)" ] || die "nessun dispositivo: prima 'add'"
    is_up && return 0
    trap 'cmd_down; die "tunnel non partito"' ERR
    render_rules | nft -f -
    ip link add "$IFACE" type wireguard
    wg setconf "$IFACE" "$CONF"
    ip addr add "$NET.1/24" dev "$IFACE"
    ip link set "$IFACE" up
    trap - ERR
}

cmd_down() {
    ip link del "$IFACE" 2>/dev/null || true
    nft delete table inet zt-devices 2>/dev/null || true
}

ufw_active() { command -v ufw >/dev/null && ufw status | grep -q "^Status: active"; }

cmd_on() {
    systemctl cat "$UNIT" >/dev/null 2>&1 || die "servizio $UNIT assente: installa il pacchetto, oppure usa 'up'"
    [ -n "$(devices)" ] || die "nessun dispositivo: prima 'add'"
    if ufw_active; then
        ufw allow "$PORT/udp" comment "ZeroShield dispositivi" >/dev/null
        # Sul tunnel decide zt-devices, che viene prima di ufw: qui si lascia passare cio' che ha gia' ammesso.
        ufw allow in on "$IFACE" comment "ZeroShield dispositivi" >/dev/null
        echo "ℹ️  ufw: aggiunte 2 regole (UDP $PORT e $IFACE). 'off' le toglie."
    fi
    systemctl enable --now "$UNIT" || die "tunnel non partito: journalctl -u $UNIT -n 20"
    echo "✅ Tunnel acceso, anche dopo un riavvio."
}

cmd_off() {
    systemctl disable --now "$UNIT" 2>/dev/null || cmd_down
    if ufw_active; then
        ufw delete allow "$PORT/udp" >/dev/null || true
        ufw delete allow in on "$IFACE" >/dev/null || true
    fi
    echo "✅ Tunnel spento. I dispositivi restano in $CONF."
}

CMD="$1"; shift
case "$CMD" in
    add) cmd_add "$@" ;;
    remove) cmd_remove "$@" ;;
    list) cmd_list ;;
    on) cmd_on ;;
    off) cmd_off ;;
    up) cmd_up ;;
    down) cmd_down ;;
    *) usage ;;
esac
