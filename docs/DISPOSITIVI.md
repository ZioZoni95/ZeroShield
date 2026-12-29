# Dispositivi fidati (WireGuard)

Fa entrare un tuo telefono o portatile in questo PC, **solo sulle porte che gli dai**, e chiude fuori gli altri.

| | `allow_inbound: ["22@192.0.2.5"]` | Dispositivi fidati |
|---|---|---|
| Riconosce | l'indirizzo, che si può falsificare o cambiare | la chiave del dispositivo |
| Traffico | com'è (dipende dal servizio) | cifrato |
| Sul dispositivo serve | niente | l'app WireGuard |

## Uso

```bash
W=/usr/share/zeroshield/scripts/wg_devices.sh
sudo bash $W add telefono 22,8080      # stampa la config del dispositivo (con QR, se c'è qrencode)
sudo bash $W on                        # accende il tunnel, anche ai prossimi avvii
sudo bash $W list                      # chi c'è e quando si è collegato
sudo bash $W remove telefono           # da subito non entra più
sudo bash $W off
```

Sul dispositivo importa la config nell'app WireGuard, attivala e collegati a `10.77.77.1`. Con `block_inbound` acceso la porta resta
chiusa per tutti gli altri.

La config contiene la chiave privata del dispositivo: si vede **una volta sola** e non resta sul PC. Trattala come una password.

## Come funziona

- WireGuard associa ogni chiave a un solo indirizzo del tunnel: chi usa quello di un altro viene scartato.
- La tabella nftables `inet zt-devices` ammette solo le porte del dispositivo e scarta il resto, prima di Docker e di ufw.
- Le regole entrano prima dell'interfaccia. Se non si caricano, il tunnel non parte.
- Con ufw attivo, `on` aggiunge due regole (UDP 51871 e l'interfaccia `zt-wg0`); `off` le toglie.

## Limiti

- Solo TCP (più il ping) verso questo PC. Il dispositivo non lo usa per uscire su Internet né per raggiungere il resto della rete.
- Il dispositivo deve raggiungere il PC: stessa rete, oppure una porta UDP aperta sul router. Alcune reti isolano i dispositivi tra loro.
- La config contiene l'indirizzo del PC: se cambia, va corretto `Endpoint` nell'app.
- Chi ha in mano il dispositivo sbloccato ha la sua chiave: se lo perdi, `remove`.
- Provato con traffico vero tra reti isolate (`scripts/test_wg_devices.sh`). **Non** ancora con un telefono, né con ufw attivo.
