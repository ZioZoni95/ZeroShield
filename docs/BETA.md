# Verso la beta

La versione resta **alpha** (nessun tag `beta`) finché i bloccanti non sono chiusi. Il collaudo si fa su un PC reale
(scelta del 2026-11-26): senza snapshot, quindi solo prove su file finti o reversibili.

## Bloccanti

- [x] `scripts/collaudo_hooks.sh` tutto verde (2026-12-01), con e senza `deny_write`
- [x] «Annulla hardening» provato dal vivo (2026-12-01; il salvataggio dello stato di partenza non ancora)
- [ ] Installazione da zero, aggiornamento e disinstallazione su un secondo PC o VM usa e getta
- [x] Via d'uscita senza GUI (2026-12-01): audit da terminale, arresto e riavvio del demone. Non provato con un demone che non parte
- [ ] Due o tre settimane in enforce senza riavvii anomali né falsi blocchi, sospensione compresa

## Prova di un'altra persona

Dare solo il `.deb` e il [README](../README.md), senza aiutare. Annotare dove si ferma:

1. installazione del pacchetto e primo avvio (kernel senza `bpf` in `lsm=`: il messaggio si capisce?);
2. apre la GUI e capisce se è protetto o no;
3. passa un giorno in «Solo osserva» e autorizza un programma segnalato;
4. passa in «Blocca» e torna indietro;
5. applica l'hardening (anteprima), controlla rete e VPN, poi «Annulla hardening»;
6. disinstalla: la rete e i suoi file sono come prima?

## Tag

`v0.1.0-beta` solo a bloccanti chiusi e su richiesta esplicita.
