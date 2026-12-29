// Nomi leggibili per le protezioni predefinite: nei log e nel config restano quelli tecnici
// (ssh-keys, cloud-creds...), le schermate mostrano questi. Per le regole personali vale il nome scelto.
export const FRIENDLY_RULE = {
    'ssh-keys': 'Chiavi SSH',
    'cloud-creds': 'Kubernetes e cloud',
    'dev-tokens': 'Token degli strumenti di sviluppo',
    'gpg-keys': 'Chiavi GPG',
    'browser-secrets': 'Cookie e password dei browser',
    // Segnali dalla rete (internal/netwatch): viaggiano nello stesso campo delle protezioni.
    'port-scan': 'Scansione di porte',
    'gateway-mac': 'Gateway sostituito',
    'new-port': 'Porta aperta',
    'inbound-blocked': 'Connessione in ingresso',
    'inbound-allowed': 'Connessione ammessa',
    'source-mac': 'Possibile indirizzo rubato',
    'source-dropped': 'Traffico di rete',
};
// Cosa fare davanti a un segnale dalla rete. Le porte aperte da un programma locale non sono un allarme.
export const NET_ADVICE = {
    'port-scan': 'Qualcuno cerca servizi aperti su questo PC. In ufficio può essere un controllo di sicurezza: chiedi all’IT. Su una rete pubblica, scollegati.',
    'gateway-mac': 'Un altro dispositivo potrebbe essersi messo in mezzo per leggere il tuo traffico. Se nessuno ha sostituito il router, scollegati o usa la VPN.',
    'inbound-blocked': 'Fermata: non serve fare niente. Se era un tuo dispositivo, aggiungilo in Funzioni, «Chi può entrare».',
    'inbound-allowed': 'Entrata perché l’hai permesso in «Chi può entrare». Se non eri tu, togli la regola.',
    'source-mac': 'Due dispositivi usano lo stesso indirizzo. Se è in «Chi può entrare», togli la regola finché non sai chi è. Succede anche se hai cambiato scheda o rete al dispositivo.',
    'source-dropped': 'Di solito stampanti, telefoni e PC che si annunciano. Dettaglio per indirizzo nel Radar.',
    'new-port': 'Normale se hai appena avviato un server o un container. Se non riconosci il programma, chiudilo.',
};
export const isIntrusion = e => e.action === 'net' && (['port-scan', 'gateway-mac', 'source-mac'].includes(e.rule));
// Una connessione dalla rete fermata: in Eventi conta come un blocco, non come un allarme (il blocco ha funzionato).
export const isInboundBlock = e => e.action === 'net' && e.rule === 'inbound-blocked';
// Dopo un giorno un segnale resta in Eventi ma non tiene piu' in allarme Stato e Rete.
export const recentIntrusions = events => (events || []).filter(e => isIntrusion(e) && Date.now() - Date.parse(e.time) < 864e5);
export const friendlyRule = n => FRIENDLY_RULE[n] || n;
