#!/bin/bash
# Copyright (c) 2026 ZioZoni95
# SPDX-License-Identifier: MIT
# Test di harden_system.sh con comandi finti (ufw, systemctl, sysctl, ss): nessun
# privilegio, nessuna modifica al sistema. Copre: il dry-run non tocca nulla e mostra il
# diff, nessun `ufw allow OpenSSH` (che con set -e abortiva l'hardening senza il profilo),
# la porta di sshd rilevata davvero, idempotenza delle modifiche a resolved.conf.
# shellcheck disable=SC2016,SC2034  # i comandi dei check sono stringhe valutate da eval
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"
if [ -z "$T" ] || [ ! -d "$T" ]; then echo "ERRORE: mktemp fallito"; exit 2; fi
trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/bin"

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ✅ $1"; }
ko() { FAIL=$((FAIL + 1)); echo "  ❌ $1"; }
check() { if eval "$2"; then ok "$1"; else ko "$1   [$2]"; fi; }

# Ogni comando finto registra la chiamata in $T/calls.
for c in ufw systemctl sysctl; do
    cat > "$T/bin/$c" <<STUB
#!/bin/sh
echo "$c \$*" >> "$T/calls"
exit 0
STUB
    chmod +x "$T/bin/$c"
done
# ss finto: elenca sshd sulla porta scritta in $T/sshd_port (se il file esiste).
cat > "$T/bin/ss" <<STUB
#!/bin/sh
[ -f "$T/sshd_port" ] && printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n' "\$(cat "$T/sshd_port")"
exit 0
STUB
chmod +x "$T/bin/ss"
# nmcli finto: una VPN PPTP e una OpenVPN, solo se il test crea $T/vpn. getent finto: due
# indirizzi per il server PPTP, nessuno per i nomi che iniziano con "ignoto".
cat > "$T/bin/nmcli" <<STUB
#!/bin/sh
[ -f "$T/vpn" ] || exit 0
case "\$*" in
    "-t -f UUID,TYPE connection show") printf 'aaa:vpn\nbbb:vpn\nccc:802-3-ethernet\n' ;;
    "-g vpn.service-type connection show aaa") echo org.freedesktop.NetworkManager.pptp ;;
    "-g vpn.service-type connection show bbb") echo org.freedesktop.NetworkManager.openvpn ;;
    "-g vpn.data connection show aaa") echo "domain = esempio, gateway = \$(cat "$T/vpn"), user = u" ;;
    "-g vpn.data connection show bbb") echo "remote = openvpn.example.com" ;;
esac
STUB
cat > "$T/bin/getent" <<'STUB'
#!/bin/sh
case "$2" in ignoto*) exit 2 ;; esac
printf '192.0.2.10 STREAM %s\n192.0.2.10 DGRAM\n192.0.2.11 STREAM\n' "$2"
STUB
chmod +x "$T/bin/nmcli" "$T/bin/getent"

# Rete di sicurezza: se per qualunque motivo i finti non sono i primi nel PATH, il test si
# ferma PRIMA di toccare il sistema (harden_system.sh, da root, modificherebbe UFW e DNS veri).
assert_stubs() {
    local c
    for c in ufw systemctl sysctl ss nmcli getent; do
        if [ "$(PATH="$T/bin:$PATH" command -v "$c")" != "$T/bin/$c" ]; then
            echo "ERRORE: $c non e' il comando finto: rifiuto di proseguire"; exit 2
        fi
    done
}
assert_stubs

fresh() {
    rm -f "$T/calls" "$T/sshd_port" "$T/sysctl.conf" "$T/vpn" "$T/state" "$T/ufw.conf" "$T/ufw.defaults" "$T/resolved.conf.zt-backup"
    printf '[Resolve]\n#LLMNR=yes\n#MulticastDNS=yes\n#DNS=\n' > "$T/resolved.conf"
}
harden() {
    env PATH="$T/bin:$PATH" ZT_RESOLVED_CONF="$T/resolved.conf" ZT_SYSCTL_FILE="$T/sysctl.conf" \
        ZT_STATE_FILE="$T/state" ZT_UFW_CONF="$T/ufw.conf" ZT_UFW_DEFAULTS="$T/ufw.defaults" \
        "$HERE/harden_system.sh" "$@" 2>&1
}

echo "== dry-run"
fresh
before="$(cat "$T/resolved.conf")"
out="$(harden public-wifi --dry-run)"; rc=$?
check "esce 0 senza root" '[ $rc -eq 0 ]'
check "non modifica resolved.conf" '[ "$(cat "$T/resolved.conf")" = "$before" ]'
check "non crea il file sysctl" '[ ! -e "$T/sysctl.conf" ]'
# Solo interrogazioni di sola lettura (ss per le porte di sshd, systemctl is-enabled).
check "non esegue nessun comando che modifica" '! grep -vE "^(ss -|systemctl is-enabled)" "$T/calls" 2>/dev/null'
check "stampa i comandi come [dry-run]" 'echo "$out" | grep -q "\[dry-run\] ufw --force enable"'
check "mostra il diff di resolved.conf" 'echo "$out" | grep -q "^+LLMNR=no" && echo "$out" | grep -q "^+DNSOverTLS=opportunistic"'
check "mostra il nuovo contenuto sysctl" 'echo "$out" | grep -q "net.ipv4.conf.all.accept_redirects = 0"'
check "dice che non ha modificato nulla" 'echo "$out" | grep -q "nessuna modifica fatta"'
check "ZT_DRY_RUN=1 equivale a --dry-run" '(fresh; ZT_DRY_RUN=1 harden home >/dev/null; ! grep -vE "^(ss -|systemctl is-enabled)" "$T/calls" 2>/dev/null)'

echo "== VPN PPTP (dry-run)"
fresh; echo vpn.example.com > "$T/vpn"
out="$(harden home --dry-run)"; rc=$?
check "esce 0" '[ $rc -eq 0 ]'
check "consente il GRE da tutti gli indirizzi del server" 'echo "$out" | grep -q "ufw allow proto gre from 192.0.2.10 to any" && echo "$out" | grep -q "ufw allow proto gre from 192.0.2.11 to any"'
check "una regola per indirizzo, nessuna per OpenVPN" '[ "$(echo "$out" | grep -c "ufw allow proto gre")" -eq 2 ] && ! echo "$out" | grep -q "openvpn.example.com"'
check "le regole GRE vengono prima di accendere il firewall" '[ "$(echo "$out" | grep -n "proto gre" | tail -1 | cut -d: -f1)" -lt "$(echo "$out" | grep -n "ufw --force enable" | cut -d: -f1)" ]'
fresh; echo ignoto.example.com > "$T/vpn"
out="$(harden home --dry-run)"; rc=$?
check "server non risolto: avvisa e prosegue" '[ $rc -eq 0 ] && echo "$out" | grep -q "NON si collegherà" && ! echo "$out" | grep -q "proto gre"'
fresh
out="$(harden home --dry-run)"
check "senza VPN PPTP nessuna regola GRE" '! echo "$out" | grep -q "proto gre"'
out="$(harden public-wifi --dry-run)"
check "i profili con DNS pubblico avvisano per le VPN" 'echo "$out" | grep -q "nomi interni raggiunti tramite VPN"'

echo "== annulla (dry-run)"
fresh
out="$(harden --undo --dry-run)"; rc=$?
check "mai applicato: non spegne niente" '[ $rc -eq 0 ] && echo "$out" | grep -q "Niente da annullare" && ! echo "$out" | grep -q "ufw disable"'
fresh; echo ufw=off > "$T/state"; : > "$T/sysctl.conf"; : > "$T/resolved.conf.zt-backup"
out="$(harden --undo --dry-run)"
check "ufw era spento: lo spegne e ripristina il resolver" 'echo "$out" | grep -q "ufw disable" && echo "$out" | grep -q "mv .*resolved.conf.zt-backup"'
check "il dry-run non cancella nulla" '[ -e "$T/state" ] && [ -e "$T/sysctl.conf" ] && [ -e "$T/resolved.conf.zt-backup" ]'
fresh; echo ufw=on > "$T/state"; echo vpn.example.com > "$T/vpn"
out="$(harden --undo --dry-run)"
check "ufw era acceso: resta acceso, toglie le regole GRE" '! echo "$out" | grep -q "ufw disable" && echo "$out" | grep -q "ufw delete allow proto gre from 192.0.2.10"'
fresh; printf 'ufw=on\nincoming=allow\noutgoing=allow\n' > "$T/state"
out="$(harden --undo --dry-run)"
check "ufw acceso: rimette le politiche di prima" 'echo "$out" | grep -q "ufw default allow incoming"'
fresh; : > "$T/sysctl.conf"
out="$(harden --undo --dry-run)"
check "senza stato salvato: avvisa e spegne" 'echo "$out" | grep -q "Non so com" && echo "$out" | grep -q "ufw disable"'

echo "== esecuzione reale (comandi finti)"
# Solo da root: da utente normale harden_system.sh fa `exec sudo`, e sudo azzera PATH e le
# variabili ZT_*, cioe' scarta i comandi finti ed esegue l'hardening VERO sul sistema.
# Il controllo sta PRIMA di qualunque chiamata (in CI e' successo: DNS del runner rotto).
if [ "$(id -u)" -ne 0 ]; then
    echo "  ⏭️  non root: sezione saltata (si esegue con sudo, sempre con comandi finti)"
else
    fresh
    out="$(harden paranoid)"; rc=$?
    check "esce 0" '[ $rc -eq 0 ]'
    check "non invoca mai 'ufw allow OpenSSH'" '! grep -q "OpenSSH" "$T/calls" 2>/dev/null'
    check "senza sshd non apre nessuna porta in ingresso" '! grep -q "ufw allow" "$T/calls" 2>/dev/null'
    check "abilita ufw con deny incoming" 'grep -q "ufw default deny incoming" "$T/calls" && grep -q "ufw --force enable" "$T/calls" 2>/dev/null'
    check "scrive LLMNR=no e MulticastDNS=no" 'grep -q "^LLMNR=no" "$T/resolved.conf" && grep -q "^MulticastDNS=no" "$T/resolved.conf"'
    check "paranoid forza DNSOverTLS=yes" 'grep -q "^DNSOverTLS=yes" "$T/resolved.conf"'
    check "backup di resolved.conf creato una volta" '[ -f "$T/resolved.conf.zt-backup" ]'
    sums="$(md5sum < "$T/resolved.conf")"
    harden paranoid >/dev/null
    check "idempotente: la seconda esecuzione non cambia resolved.conf" '[ "$(md5sum < "$T/resolved.conf")" = "$sums" ]'
    check "...e non duplica le chiavi" '[ "$(grep -c "^LLMNR=" "$T/resolved.conf")" -eq 1 ]'

    fresh; original="$(cat "$T/resolved.conf")"
    printf 'DEFAULT_INPUT_POLICY="ACCEPT"\nDEFAULT_OUTPUT_POLICY="DROP"\n' > "$T/ufw.defaults"
    harden home >/dev/null
    check "alla prima applicazione annota lo stato di ufw" 'grep -q "^ufw=off" "$T/state"'
    check "annota le politiche di ufw" 'grep -q "^incoming=allow" "$T/state" && grep -q "^outgoing=deny" "$T/state"'
    harden --undo >/dev/null
    check "annulla: resolved.conf come prima, niente sysctl ne' stato" '[ "$(cat "$T/resolved.conf")" = "$original" ] && [ ! -e "$T/sysctl.conf" ] && [ ! -e "$T/state" ]'

    fresh; echo 2222 > "$T/sshd_port"
    harden home >/dev/null
    check "con sshd sulla 2222 apre esattamente 2222/tcp" 'grep -q "ufw allow 2222/tcp" "$T/calls" && [ "$(grep -c "ufw allow" "$T/calls")" -eq 1 ]'
    check "il profilo home non forza DNS" '! grep -q "^DNS=" "$T/resolved.conf"'
fi

echo "== argomenti"
out="$(harden profilo-inventato --dry-run)"; rc=$?
check "profilo sconosciuto: errore" '[ $rc -eq 1 ] && echo "$out" | grep -q "Uso:"'

echo
echo "Risultato: $PASS ok, $FAIL falliti"
[ "$FAIL" -eq 0 ]
