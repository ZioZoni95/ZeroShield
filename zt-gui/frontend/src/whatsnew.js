// Novità per versione, mostrate in un popup al primo avvio dopo un aggiornamento.
//
// REGOLA: a ogni versione che si rilascia si aggiunge qui la voce (la chiave e' la versione senza
// il suffisso ~dev+commit). Un test controlla che il file VERSION abbia la sua voce: senza, chi
// aggiorna non vedrebbe cosa e' cambiato. Il testo e' per chi non conosce il progetto: cosa puoi
// fare ora, non cosa e' stato modificato nel codice.
export const WHATS_NEW = {
    '0.0.48': {
        title: 'Novità della versione 0.0.48',
        items: [
            ['Chi bussa: più indizi', 'Blocchi in ingresso e scansioni mostrano anche la scheda di rete (indirizzo MAC) e il produttore.'],
            ['Vedi anche chi entra', 'Le connessioni ammesse da «Chi può entrare» compaiono in Eventi.'],
            ['Possibile indirizzo rubato', 'Se lo stesso indirizzo arriva da un’altra scheda di rete entro un’ora, ricevi un avviso.'],
        ],
        note: 'Sono indizi: anche il MAC si può falsificare. Solo una chiave (Dispositivi fidati) dimostra chi è.',
    },
    '0.0.47': {
        title: 'Novità della versione 0.0.47',
        items: [
            ['Dispositivi fidati', 'Un tuo telefono o portatile può entrare in questo PC con una chiave sua, solo sulle porte che gli dai. Si prepara da terminale: le istruzioni sono in Funzioni, «Dispositivi fidati».'],
        ],
        note: 'Spento finché non lo accendi tu.',
    },
    '0.0.46': {
        title: 'Novità della versione 0.0.46',
        items: [
            ['Uscite previste', 'Per ogni programma puoi dire dove è normale che si colleghi dopo aver letto un tuo segreto. Se va altrove ricevi un avviso. In Eventi basta «Segna come prevista…».'],
        ],
        note: 'Solo avvisi: nessuna connessione in uscita viene bloccata.',
    },
    '0.0.45': {
        title: 'Novità della versione 0.0.45',
        items: [
            ['Decidi chi può entrare, non solo da quale porta', 'In Funzioni puoi scrivere 22@192.0.2.5: la porta 22 si apre solo a quell’indirizzo. Vale anche per una rete intera (22@192.0.2.0/24).'],
        ],
        note: 'Un indirizzo si può falsificare: è un filtro, non un documento d’identità.',
    },
    '0.0.44': {
        title: 'Novità della versione 0.0.44',
        items: [
            ['Blocco delle connessioni in ingresso', 'Da Funzioni puoi impedire a chiunque sulla rete di collegarsi a questo PC, container Docker compresi. Scegli tu le porte da lasciare aperte.'],
            ['I blocchi di rete si vedono in Eventi', 'Una riga dice chi ha provato a collegarsi e su quale porta, e quali nuove sorgenti sono state scartate.'],
            ['Radar: compaiono anche le sorgenti nuove', 'Prima mostrava solo le 12 con più pacchetti: chi era appena arrivato restava invisibile.'],
        ],
        note: 'Il blocco in ingresso è spento finché non lo accendi e agisce solo in Blocca.',
    },
    '0.0.43': {
        title: 'Novità della versione 0.0.43',
        items: [
            ['Avvisi di intrusione dalla rete', 'ZeroShield ti avvisa se qualcuno scansiona le porte del PC, se il gateway viene sostituito da un altro dispositivo o se un programma apre una porta verso la rete. Avvisa soltanto, non blocca.'],
            ['Pagina Rete più leggibile', 'In alto i segnali sospetti con cosa fare; le porte aperte sono raggruppate per programma e in vista restano solo quelle raggiungibili da fuori.'],
            ['Blocchi spiegati meglio', 'In Eventi ogni blocco dice per quale protezione il programma non è autorizzato. C’è il filtro «Rete».'],
        ],
        note: 'In ufficio una scansione può essere un controllo dell’IT.',
    },
    '0.0.42': {
        title: 'Novità della versione 0.0.42',
        items: [
            ['Meno falsi blocchi per i tuoi programmi', 'In Regole un programma tuo (che ricompili o che si aggiorna da solo) ha il pulsante «Fidati del file»; «Consenti…» in Eventi lo propone da solo. Resta valido dopo una ricompilazione.'],
        ],
        note: 'È una fiducia più debole di un programma di root. Se avevi scritto `allow_dirs` a mano nel config, spostala nel blocco gestito.',
    },
    '0.0.41': {
        title: 'Novità della versione 0.0.41',
        items: [
            ['Progetti che ricompili', 'Puoi dire a ZeroShield di fidarsi degli eseguibili di una tua cartella di progetto: dopo ogni ricompilazione continuano a funzionare, senza rifare «Consenti».'],
        ],
        note: 'Per ora si scrive a mano nel config (`allow_dirs`, vedi il README). È una fiducia più debole di un programma di root.',
    },
    '0.0.40': {
        title: 'Novità della versione 0.0.40',
        items: [
            ['Cosa fare davanti a un blocco', 'In Eventi, accanto a ogni blocco, «Consenti…» fa tutto: copia protetta del programma, autorizzazione e applicazione. Ti chiede solo le conferme e la password.'],
        ],
    },
    '0.0.39': {
        title: 'Novità della versione 0.0.39',
        items: [
            ['Chiusi due modi di aggirare la protezione', 'Non basta più rinominare la cartella dei segreti, né far caricare codice proprio a un programma autorizzato.'],
        ],
        note: 'In Blocca controlla gli Eventi nei primi giorni: un programma autorizzato che carica librerie dalla tua home verrà fermato.',
    },
    '0.0.38': {
        title: 'Novità della versione 0.0.38',
        items: [
            ['Pulizia interna', 'Tolto codice che non veniva mai usato. Per te non cambia niente.'],
        ],
    },
    '0.0.37': {
        title: 'Novità della versione 0.0.37',
        items: [
            ['Anti-ransomware più robusto', 'Se un file esca viene cancellato, ZeroShield lo rimette e torna a sorvegliarlo.'],
            ['Niente notifiche ripetute', 'Aprendo la finestra non vieni più avvisato di nuovo di blocchi già visti.'],
            ['Profili condivisi più sicuri', 'Un profilo importato non può più autorizzare programmi che aprirebbero i tuoi segreti a chiunque.'],
        ],
        note: 'Serve il demone nuovo: il servizio si riavvia con l\'aggiornamento.',
    },
    '0.0.36': {
        title: 'Novità della versione 0.0.36',
        items: [
            ['Altre prove su un computer vero', '«Annulla hardening» e il ritorno in Solo osserva senza la finestra sono stati provati. Il programma non cambia.'],
        ],
    },
    '0.0.35': {
        title: 'Novità della versione 0.0.35',
        items: [
            ['Programmi generici rifiutati meglio', 'Non si possono più autorizzare i comandi di base che, con un altro nome, avrebbero lasciato leggere i segreti a chiunque.'],
        ],
    },
    '0.0.34': {
        title: 'Novità della versione 0.0.34',
        items: [
            ['Annulla hardening', 'Nella pagina Funzioni puoi rimettere firewall, resolver e parametri di rete com\'erano, vedendo prima cosa cambia.'],
        ],
    },
    '0.0.33': {
        title: 'Novità della versione 0.0.33',
        items: [
            ['L\'hardening non blocca più le VPN PPTP', 'Prima di accendere il firewall, lascia passare il ritorno del tunnel dai server delle tue VPN PPTP. Nell\'anteprima vedi le regole aggiunte.'],
        ],
        note: 'Se l\'avevi disattivato, guarda l\'anteprima prima di riapplicarlo e poi prova a collegare la VPN.',
    },
    '0.0.32': {
        title: 'Novità della versione 0.0.32',
        items: [
            ['Hardening di sistema provato', 'La scheda in Funzioni non è più segnata come sperimentale: il profilo «home» è stato provato su un computer vero. Dice anche cosa controllare dopo e come tornare indietro.'],
        ],
    },
    '0.0.31': {
        title: 'Novità della versione 0.0.31',
        items: [
            ['Anti-ransomware provato in Blocca', 'Il file esca è stato toccato con il servizio in modalità Blocca: il programma è stato fermato subito e l\'evento è registrato.'],
        ],
    },
    '0.0.30': {
        title: 'Novità della versione 0.0.30',
        items: [
            ['Eventi completi anche se apri la finestra dopo', 'Se un blocco o un allarme canary arrivava mentre la finestra era chiusa, aprendola la tabella Eventi poteva restare vuota. Ora compaiono gli ultimi eventi che il servizio ricorda.'],
            ['Niente più riavvii dopo la sospensione', 'Quando chiudevi il coperchio per un po\', alla ripresa il servizio poteva essere riavviato da solo per un errore nel controllo di salute. Ora la sospensione non conta più.'],
        ],
        note: 'Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento.',
    },
    '0.0.29': {
        title: 'Novità della versione 0.0.29',
        items: [
            ['Docker Buildx tra i programmi', 'Nella pagina Regole puoi autorizzare Docker Buildx con un clic: legge il kubeconfig e la configurazione di Docker quando elenca i builder e, in modalità Solo osserva, generava la maggior parte degli avvisi.'],
        ],
    },
    '0.0.28': {
        title: 'Novità della versione 0.0.28',
        items: [
            ['Configurazione con i comandi veri', 'L\'avvio all\'accensione e l\'icona nella barra sono interruttori. Interfacce, filtro di rete, canary e regole hanno il collegamento alla pagina dove si cambiano, invece del rimando al file.'],
            ['Guida e Radar più leggibili', 'Le schede della Guida sono un unico selettore e c\'è la voce per la pagina Funzioni; nel Radar la spiegazione usa lo spazio a fianco del grafico.'],
            ['Rifacimento completato', 'Tutte le otto pagine usano ora lo stesso stile, in chiaro e in scuro.'],
        ],
        note: 'Profilo, utente protetto, subnet bloccate e VPN si cambiano ancora solo nel file: un editor a campi arriverà dopo il collaudo in macchina virtuale.',
    },
    '0.0.27': {
        title: 'Novità della versione 0.0.27',
        items: [
            ['Funzioni come nelle Impostazioni', 'Ogni funzione è una riga con il suo interruttore a destra, in tre gruppi: Protezione, Comportamento, Strumenti avanzati. La modalità (Solo osserva / Blocca) è un unico selettore.'],
            ['Elenchi più ordinati in Rete e Regole', 'Le interfacce e i programmi sono righe di uno stesso riquadro invece di tante schede separate.'],
        ],
        note: 'Terzo passo del rifacimento dell\'interfaccia. Le funzioni e i pulsanti sono gli stessi di prima.',
    },
    '0.0.26': {
        title: 'Novità della versione 0.0.26',
        items: [
            ['Stato più chiaro', 'In cima vedi subito se sei protetto, con un simbolo e un solo pulsante. In «Da fare» le cose che mancano vengono per prime, con una barra di avanzamento, e i comandi da terminale hanno il pulsante «copia».'],
            ['Eventi più leggibili', 'Quattro colonne invece di sei: tipo, ora, protezione (con il nome in chiaro, per esempio «Chiavi SSH») e programma con il percorso sotto. Il filtro per tipo è un unico controllo.'],
        ],
        note: 'Secondo passo del rifacimento dell\'interfaccia. La ricerca negli eventi trova sia il nome in chiaro sia quello tecnico della protezione.',
    },
    '0.0.25': {
        title: 'Novità della versione 0.0.25',
        items: [
            ['Nuovo aspetto in stile macOS', 'Barra laterale, barra in alto, pulsanti, interruttori, tabelle e finestre di conferma sono stati ridisegnati: testo più leggibile, riquadri più puliti, tema scuro con colori più chiari da leggere.'],
            ['Avvisi che non coprono più la modalità', 'I messaggi a comparsa ora escono sotto la barra in alto e non nascondono più l\'indicatore Audit/Enforce.'],
        ],
        note: 'È il primo passo del rifacimento dell\'interfaccia: le pagine verranno riorganizzate una alla volta nelle prossime versioni.',
    },
    '0.0.24': {
        title: 'Novità della versione 0.0.24',
        items: [
            ['Avvisi più affidabili', 'Se in una tua regola scrivi un programma che non si trova (per esempio un refuso in «aws»), il registro ora te lo segnala come errore. Prima poteva sembrare un semplice programma non installato.'],
        ],
        note: 'Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento.',
    },
    '0.0.23': {
        title: 'Novità della versione 0.0.23',
        items: [
            ['Meno rumore nelle uscite', 'Le connessioni verso questo stesso computer (0.0.0.0) non compaiono più come «rete locale» in Eventi → uscita.'],
            ['Meno avvisi nel registro', 'I programmi della lista di base che non hai installato (aws, glab, cargo…) sono ora una sola riga informativa invece di un avviso ciascuno a ogni avvio.'],
        ],
        note: 'Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento.',
    },
    '0.0.22': {
        title: 'Novità della versione 0.0.22',
        items: [
            ['Profilo condiviso', 'In Configurazione puoi esportare le tue scelte (programmi autorizzati, protezioni, regole personali, canary) in un file e importarle su un altro computer, per esempio per usare la stessa lista in ufficio. Prima di importare vedi cosa cambierebbe.'],
            ['Più sicuro di default', 'L\'importazione porta le protezioni in sola osservazione, scarta i programmi che non sono di root e applica solo il file che hai visto. Dal terminale: zt-shield profile export / import.'],
        ],
        note: 'Il file non contiene utente, rete, VPN né programmi nelle tue cartelle, ma elenca i programmi che usi: rileggilo prima di condividerlo. Nessuna firma per ora (docs/PROFILO.md).',
    },
    '0.0.21': {
        title: 'Novità della versione 0.0.21',
        items: [
            ['Due falle del sistema ora si vedono', 'Nella pagina Stato, sotto «Da fare», compaiono due controlli: se un programma può leggere la memoria di ssh (ptrace) e se esiste il percorso io_uring che aggira il blocco dei file. Se uno è aperto trovi il comando da copiare in un terminale per chiuderlo.'],
        ],
        note: 'ZeroShield non cambia nulla da solo: ti dice cosa è aperto e come chiuderlo. Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento.',
    },
    '0.0.20': {
        title: 'Novità della versione 0.0.20',
        items: [
            ['Chi manda dove, dopo aver letto un segreto', 'In Eventi trovi le connessioni in uscita dei programmi che hanno appena letto un tuo segreto: programma, destinazione e se è la rete locale o Internet. Si segnala la prima volta che compare una destinazione nuova. Usa il filtro «uscita».'],
        ],
        note: 'È solo un registro: non blocca niente e non vede il contenuto. Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento.',
    },
    '0.0.19': {
        title: 'Novità della versione 0.0.19',
        items: [
            ['Hardening dalla GUI, con anteprima', 'Nella pagina Funzioni scegli il profilo e vedi esattamente cosa cambierebbe (firewall, resolver, parametri di rete) prima di applicare. Annullare non cambia nulla.'],
            ['Kill-switch VPN con un pulsante', 'Se nel file hai configurato la VPN, lo accendi e lo spegni da Funzioni. Ti avvisa che, se il tunnel cade, la rete si ferma.'],
            ['Chiave FIDO2', 'Una scheda ti dice come configurarla dal terminale (serve la chiave fisica, il PIN e un tocco).'],
        ],
        note: 'Hardening e kill-switch sono sperimentali: gli script non sono mai stati provati su un sistema vero. Provali in una macchina virtuale.',
    },
    '0.0.18': {
        title: 'Novità della versione 0.0.18',
        items: [
            ['Nuova pagina «Funzioni»', 'Un pulsante per ogni funzione, da accendere o spegnere una per una: protezione dei segreti (solo osserva o blocca), filtro di rete, anti-ransomware, avvio all\'accensione e icona nella barra. Ogni scheda spiega cosa fa e mostra lo stato reale del demone.'],
            ['Anti-ransomware dalla GUI', 'Il canary si accende scegliendo le cartelle (Documenti, Scrivania…) e parte da solo avvisando: l\'aggiornamento prepara anche il permesso di sistema che gli serve per creare le esche.'],
            ['Scorciatoie 1-8', 'Con la nuova pagina Funzioni (tasto 4) Regole passa a 5, Rete a 6, Configurazione a 7, Guida a 8.'],
        ],
        note: 'Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento. Il canary conviene lasciarlo una settimana in «Solo osserva».',
    },
    '0.0.17': {
        title: 'Novità della versione 0.0.17',
        items: [
            ['Filtro di rete: IPv6 con extension header', 'I pacchetti IPv6 di poisoning con una o più intestazioni aggiuntive (hop-by-hop, routing, frammento, AH) non passano più senza controllo.'],
            ['Procedura di collaudo per la VM', 'Nuovo documento con i comandi e gli esiti attesi per provare sul kernel rename, scritture, truncate, frammenti e descrittori ereditati.'],
        ],
        note: 'Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento.',
    },
    '0.0.16': {
        title: 'Novità della versione 0.0.16',
        items: [
            ['Rinominare un file sopra un altro segreto', 'Spostare un file sopra un segreto protetto da un\'altra regola ora viene controllato anche sulla destinazione: prima bastava il permesso sul file di partenza.'],
            ['Errori sulle mappe del kernel non più nascosti', 'Se qualche voce non viene scritta, il demone lo dice e i numeri mostrati sono quelli davvero attivi (protezione parziale invece di «attiva»).'],
        ],
        note: 'Serve il demone nuovo: riavvia il servizio dopo l\'aggiornamento.',
    },
    '0.0.15': {
        title: 'Novità della versione 0.0.15',
        items: [
            ['Niente più falsi blocchi dalle app di GNOME', '«Password e chiavi» (seahorse) e l\'agente SSH del portachiavi non vengono più bloccati quando leggono le tue chiavi: sono nella lista di base della protezione SSH.'],
            ['Gli eventi non si perdono più', 'Se ricevi una notifica di blocco a finestra chiusa, aprendo la GUI trovi l\'evento in Eventi (il demone ricorda gli ultimi 200). Gli eventi riletti non rinotificano.'],
        ],
        note: 'Serve il demone nuovo: dopo l\'aggiornamento riavvia il servizio (si riavvia da solo se ZeroShield era già configurato).',
    },
    '0.0.14': {
        title: 'Novità della versione 0.0.14',
        items: [
            ['Agente SSH di GNOME nel catalogo', 'In Regole trovi «Agente SSH di GNOME (gcr-ssh-agent)»: se in Blocca le tue chiavi non si caricavano più nell\'agente (ssh-add -l vuoto) basta un clic su Autorizza e Applica.'],
        ],
        note: 'Dopo Applica riavvia l\'agente: systemctl --user restart gcr-ssh-agent.',
    },
    '0.0.13': {
        title: 'Novità della versione 0.0.13',
        items: [
            ['I riquadri restano come li lasci', 'Le sezioni a tendina (Guida, Configurazione, Regole…) non si richiudono più da sole quando la pagina si aggiorna: restano aperte o chiuse come le hai messe.'],
        ],
        note: 'Solo la finestra cambia: il demone resta quello della 0.0.12.',
    },
    '0.0.12': {
        title: 'Novità della versione 0.0.12',
        items: [
            ['Filtro di rete più difficile da aggirare', 'Un pacchetto frammentato di proposito non passa più: il primo frammento viene controllato come gli altri.'],
            ['Protezione dei file più reattiva', 'Se un programma sostituisce un file protetto, la nuova copia viene protetta in circa un decimo di secondo (prima fino a 3 secondi).'],
            ['La GUI avvisa quando lanci la copia sbagliata', 'In Regole, se hai autorizzato la copia protetta di un programma ma il terminale ne lancia un\'altra, lo vedi subito e ti viene proposto l\'alias.'],
            ['Finestra adattiva', 'Tutti i componenti seguono la dimensione della finestra: a finestra stretta la barra laterale mostra solo le icone, a finestra larga il contenuto si allarga.'],
            ['Testi più chiari su «Blocca le scritture»', 'Dice che la scrittura è consentita solo ai programmi in lista.'],
        ],
        note: 'Il filtro di rete e il controllo dei file richiedono il demone nuovo: l\'aggiornamento lo riavvia da solo se ZeroShield era già configurato.',
    },
    '0.0.11': {
        title: 'Novità della versione 0.0.11',
        items: [
            ['Avvio all\'accensione', 'In Configurazione c\'è un interruttore: il demone parte da solo a ogni accensione. Se avevi già configurato ZeroShield, l\'aggiornamento lo attiva da solo e riavvia il demone col programma nuovo.'],
            ['Icona più affidabile', 'L\'icona nella barra si rinfresca ogni 30 secondi: non resta più invisibile se la barra la registra in ritardo.'],
        ],
        note: 'Se prima eri alla 0.0.10 non serve altro: dopo l\'aggiornamento il demone si riavvia da solo.',
    },
    '0.0.10': {
        title: 'Novità della versione 0.0.10',
        items: [
            ['Icona blu in enforce', 'L\'icona nella barra è blu quando ZeroShield blocca davvero (enforce) e arancione in audit, quando registra soltanto: la distingui a colpo d\'occhio.'],
        ],
        note: 'Per vedere il nuovo colore riavvia l\'icona: systemctl --user restart zeroshield-tray.',
    },
    '0.0.9': {
        title: 'Novità della versione 0.0.9',
        items: [
            ['Radar più vivo, anche IPv6', 'Si aggiorna ogni 5 secondi (prima 30) e mostra anche le sorgenti IPv6. Provato con 250 pacchetti a se stessi: compare come «da verificare» (pallino ambra).'],
            ['Il programma bloccato ha sempre un nome', 'Nei blocchi vedi quale programma è stato fermato anche se è già terminato (prima il campo poteva restare vuoto).'],
            ['Più difficile aggirare un file protetto', 'Non si può più creare un secondo nome (hard link) di un file protetto con un programma non autorizzato.'],
            ['Il filtro di rete si aggancia subito', 'Collegando un adattatore USB o accendendo il Wi-Fi, il filtro parte subito, non dopo qualche secondo.'],
            ['Indicizzatore suggerito', 'Quando proteggi una cartella di documenti, un clic autorizza l\'indicizzatore di GNOME (localsearch) che la scansiona in background.'],
        ],
        note: 'Il blocco sugli hard link e il nome dei programmi bloccati richiedono il demone nuovo: dopo l\'aggiornamento riavvia il servizio.',
    },
    '0.0.8': {
        title: 'Novità della versione 0.0.8',
        items: [
            ['Il filtro segue la rete, senza riavviare', 'Se colleghi un adattatore USB, accendi il Wi-Fi o ricolleghi un cavo mentre ZeroShield è in funzione, viene filtrato da solo nel giro di un paio di secondi. Prima restava scoperto fino al riavvio.'],
            ['Automatica ora protegge di più', 'In modalità automatica il filtro copre tutte le reti fisiche accese (cavo, USB, Wi-Fi) e quella in uso, non solo quella con cui hai avviato il servizio.'],
            ['Interfacce scelte ma non collegate', 'Se scegli un adattatore USB e lo scolleghi, resta nell\'elenco e si aggancia da solo quando lo rimetti.'],
        ],
        note: 'Serve il demone nuovo: dopo l\'aggiornamento riavvia il servizio.',
    },
    '0.0.7': {
        title: 'Novità della versione 0.0.7',
        items: [
            ['Scegli le interfacce da proteggere', 'Nella scheda Rete vedi cavo, USB, Wi-Fi e VPN, quali sono filtrate e quali no, e scegli tu: anche il Wi-Fi spento ora, così è già coperto quando lo accendi.'],
            ['Meno avvisi inutili', 'Il log non elenca più decine di interfacce di container e bridge: ti avvisa solo se una rete fisica o una VPN è accesa e non filtrata.'],
        ],
        note: 'La scelta delle interfacce richiede il demone nuovo: dopo l\'aggiornamento riavvia il servizio.',
    },
    '0.0.6': {
        title: 'Novità della versione 0.0.6',
        items: [
            ['Applica chiede di nuovo la password', 'Se aprivi la finestra dall\'icona nella barra, Applica, Installa e il cambio modalità fallivano con «pkexec must be setuid root». Ora funzionano.'],
        ],
        note: 'Per aggiornare anche l\'icona: systemctl --user restart zeroshield-tray, poi riapri la finestra.',
    },
    '0.0.5': {
        title: 'Novità della versione 0.0.5',
        items: [
            ['Una modalità per ogni protezione', 'Non devi più scegliere tutto o niente: metti in Blocca le chiavi SSH e lascia il resto in sola osservazione, e passa alle altre quando sei pronto.'],
            ['Proteggi un tuo file', 'Scegli un file o una cartella (anche con *.kdbx), vedi quanti file protegge prima di salvare e decidi quali programmi possono usarli.'],
            ['Togli programmi dalle liste', 'Ogni protezione ti fa togliere (e rimettere) i programmi autorizzati di base, non solo aggiungerne.'],
            ['Una nuova pagina Stato', 'Una frase sul tuo stato, un solo pulsante con la cosa da fare adesso, una lista «Da fare» e gli ultimi eventi in italiano. I dettagli tecnici sono ripiegati.'],
            ['Avviso sulle versioni', 'Se il demone e la finestra sono di versioni diverse dopo un aggiornamento, lo vedi subito nello Stato.'],
        ],
        note: 'Le modalità per protezione richiedono il demone nuovo: dopo l\'aggiornamento riavvia il servizio. ZeroShield resta in alpha.',
    },
    '0.0.4': {
        title: 'Novità della versione 0.0.4',
        items: [
            ['Icona nella barra di sistema', 'Verde se sei protetto, gialla in audit, rossa se il demone è spento. Parte da sola al login e ti avvisa anche a finestra chiusa.'],
            ['Regole guidate, senza file da scrivere', 'Nella scheda Regole scegli cosa proteggere e autorizzi i programmi che usi (k3d, helm, k9s, oh-my-posh…). Un indicatore ti dice quando sei pronto per Enforce.'],
            ['Radar più chiaro', 'Distingue il rumore normale di rete da ciò che va verificato, con la spiegazione e i comandi per controllare.'],
            ['Schermate riordinate', 'Stato con verdetto in cima, Configurazione a sezioni, scorciatoie da tastiera 1–7, orari nel tuo fuso.'],
            ['Un solo pacchetto', 'Demone, terminale, finestra e icona stanno in un unico .deb.'],
        ],
        note: 'ZeroShield è ancora in alpha: lascialo in Audit finché non hai controllato che i tuoi programmi risultino autorizzati.',
    },
};

// "0.0.4~dev+abc123" -> "0.0.4"; "v0.1.0" -> "0.1.0".
export function baseVersion(v) {
    return String(v || '').replace(/^v/, '').split(/[~+-]/)[0];
}

// Confronto numerico X.Y.Z (le stringhe "0.0.10" e "0.0.9" non si ordinano bene alfabeticamente).
export function cmpVersion(a, b) {
    const pa = baseVersion(a).split('.').map(n => parseInt(n, 10) || 0), pb = baseVersion(b).split('.').map(n => parseInt(n, 10) || 0);
    for (let i = 0; i < 3; i++) { if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0); }
    return 0;
}

// Le voci da mostrare: tutte quelle piu' nuove dell'ultima versione vista, fino a quella in uso (la piu'
// recente per prima). Chi salta una versione (0.0.4 -> 0.0.6) non perde le novita' di quella di mezzo.
export function entriesSince(version, lastSeen) {
    const cur = baseVersion(version);
    return Object.keys(WHATS_NEW)
        .filter(v => cmpVersion(v, cur) <= 0 && (!lastSeen || cmpVersion(v, lastSeen) > 0))
        .sort((a, b) => cmpVersion(b, a))
        .map(v => [v, WHATS_NEW[v]]);
}

// Decide se mostrare le novita'. lastSeen: ultima versione di cui l'utente le ha viste ('' = mai).
// Prima installazione (mai visto nulla e mai fatto l'onboarding): niente popup, ci pensa il
// benvenuto; si segna solo la versione. Chi aveva gia' la GUI prima di questa funzione vede la voce corrente.
export function pickWhatsNew(version, lastSeen, onboarded) {
    const base = baseVersion(version);
    if (!base || lastSeen === base) return {show: null, remember: false};
    if (!lastSeen && !onboarded) return {show: null, remember: true, base};
    const list = lastSeen ? entriesSince(version, lastSeen) : (WHATS_NEW[base] ? [[base, WHATS_NEW[base]]] : []);
    return {show: list.length ? list : null, remember: true, base};
}
