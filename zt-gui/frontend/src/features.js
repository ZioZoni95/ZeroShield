// Pagina «Funzioni»: un pulsante per attivare o spegnere ogni funzione di ZeroShield, una per una.
//
// Ogni scheda dice in parole semplici cosa fa la funzione, in che stato e' ADESSO (letto dal demone, non solo
// dal file) e cosa succede se la accendi o la spegni. Le funzioni che toccano il config lo riscrivono con
// config-apply (password di sistema, backup, ripristino se il servizio non riparte); l'avvio all'accensione e
// l'icona nella barra sono servizi e si cambiano senza toccare il config.

// Controllo rapido prima della password: quello vero lo fa il demone (config.ParseAccess).
export function validAccess(x) {
    const m = /^(\d{1,5})(?:@([0-9a-fA-F.:]+(?:\/\d{1,3})?))?$/.exec(x);
    return !!m && +m[1] >= 1 && +m[1] <= 65535;
}

// Uscite previste come testo: una riga per programma, «/percorso porta@indirizzo porta…». Il percorso puo' avere spazi.
export const egressText = m => Object.entries(m || {}).sort().map(([exe, l]) => [exe, ...l].join(' ')).join('\n');
export function parseEgress(text) {
    const out = {};
    for (const line of text.split('\n').map(l => l.trim()).filter(Boolean)) {
        const words = line.split(/\s+/), dests = [];
        while (words.length && validAccess(words[words.length - 1])) dests.unshift(words.pop());
        const exe = words.join(' ');
        if (!exe.startsWith('/') || !dests.length) throw new Error(`Riga non valida: «${line}». Serve /percorso/programma seguito da porta o porta@indirizzo.`);
        out[exe] = [...(out[exe] || []), ...dests];
    }
    return out;
}

export function createFeaturesView(d) {
    const {content, esc, api, getStatus, confirmDialog, toast, goto, switchMode} = d;
    let model = null, boot = null, tray = null, loading = false, busy = '';
    let dirs = new Set();      // cartelle scelte per il canary (bozza finche' non si preme Attiva)
    let dirsInit = false;
    let egress = null;         // uscite previste (testo in bozza; null = quelle del config)
    let ports = null;          // porte aperte in ingresso (testo in bozza; null = quelle del config)
    let hardProfile = '';      // profilo scelto per l'hardening (vuoto = quello del config)

    async function load() {
        if (loading) return;
        loading = true;
        try {
            model = await api.RulesModel();
            try { const b = await api.BootEnabled(); boot = typeof b === 'boolean' ? b : null; } catch (_) { boot = null; }
            try { const t = await api.TrayEnabled(); tray = typeof t === 'boolean' ? t : null; } catch (_) { tray = null; }
            if (!dirsInit && model && model.features) {
                const f = model.features;
                dirs = new Set(f.canary_enabled && (f.canary_dirs || []).length ? f.canary_dirs : (f.canary_candidates || []).slice(0, 1));
                dirsInit = true;
            }
        } catch (e) { model = null; }
        loading = false;
        paint();
    }

    // Interruttore in stile macOS: un pulsante con ruolo «switch»; il testo (Attivo/Spento) resta per chi usa uno screen reader
    // e accanto alla levetta, cosi' lo stato non dipende solo dal colore.
    const toggle = (id, on, labels, disabled) =>
        `<button class="swb${on ? ' on' : ''}" id="${id}" role="switch" aria-checked="${on}" aria-pressed="${on}" ${disabled ? 'disabled' : ''}><span class="swb-l">${on ? labels[0] : labels[1]}</span><span class="swb-t" aria-hidden="true"></span></button>`;

    // Una riga per funzione, come nelle Impostazioni: a sinistra nome, stato e spiegazione; a destra il comando.
    function card(title, state, stateCls, body, action) {
        return `<div class="fn-card"><div class="fn-main"><div class="fn-head"><b>${title}</b><span class="fn-state ${stateCls}">${state}</span></div>
            <div class="fn-body">${body}</div></div>${action ? `<div class="fn-act">${action}</div>` : ''}</div>`;
    }

    function paint() {
        if (!content || !document.getElementById('fn-root')) return;
        // Ogni stato del demone ridisegna la pagina: non mentre si scrivono le porte, o il campo perde il cursore.
        if (!busy && document.activeElement && document.activeElement.id === 'fn-ports') return;
        const st = getStatus() || {};
        const f = (model && model.features) || {};
        const mode = st.mode || '?';
        const manualPoison = !!f.manual_block_poisoning, manualCanary = !!f.manual_canary;
        const canary = st.canary || {};
        const cards = [];

        // 1. Protezione dei segreti (hook LSM): sempre attiva, la modalita' si sceglie qui
        cards.push(card('Protezione dei segreti',
            mode === 'enforce' ? 'Blocca' : 'Solo osserva', mode === 'enforce' ? 'on' : 'warn',
            `Controlla chi legge le tue chiavi SSH, le credenziali cloud, i token e le chiavi GPG. In <b>Solo osserva</b> registra senza bloccare nulla; in <b>Blocca</b> nega a chi non è nella lista. <span class="rl-d">Le singole protezioni e i programmi autorizzati si scelgono in Regole.</span>`,
            `<div class="seg" role="group" aria-label="Modalità"><button class="seg-b${mode === 'enforce' ? '' : ' on'}" id="fn-mode-audit" ${mode === 'enforce' ? '' : 'disabled'}>Solo osserva</button><button class="seg-b${mode === 'enforce' ? ' on enf' : ''}" id="fn-mode-enforce" ${mode === 'enforce' ? 'disabled' : ''}>Blocca</button></div>
             <button class="linklike" data-go="rules">Scegli le protezioni →</button>`));

        // 2. Filtro di rete (anti-poisoning)
        const poisonOn = st.block_poisoning !== undefined ? !!st.block_poisoning : f.block_poisoning !== false;
        cards.push(card('Filtro di rete (anti-poisoning)', poisonOn ? 'Attivo' : 'Spento', poisonOn ? 'on' : 'off',
            `Scarta in ingresso le richieste e le risposte false di LLMNR, mDNS e NetBIOS: è come un attaccante su una rete Wi-Fi o di ufficio cerca di rubare le credenziali. Spegnerlo non rompe nulla, ma ti lascia scoperto su reti non fidate.
             ${manualPoison ? '<div class="rl-help">Nel config <code>block_poisoning</code> è scritto a mano: il pulsante è spento. Modificalo lì.</div>' : ''}`,
            toggle('fn-poison', poisonOn, ['Attivo', 'Spento'], manualPoison || !model) +
            ` <button class="linklike" data-go="net">Scegli le interfacce →</button>`));

        // 3. Connessioni in ingresso
        const inWant = !!f.block_inbound, inOn = !!st.block_inbound, manualIn = !!f.manual_inbound;
        const saved = (f.allow_inbound || []).join(', ');
        cards.push(card('Blocca connessioni in ingresso', inOn ? 'Attivo' : inWant ? 'In pausa: sei in Solo osserva' : 'Spento', inOn ? 'on' : inWant ? 'warn' : 'off',
            `Scarta chi prova a collegarsi a questo PC dalla rete, anche ai container Docker. Quello che apri tu (siti, VPN, SSH verso altri) continua a funzionare. Copre il TCP sulle interfacce filtrate; non l’UDP né il traffico che arriva dentro una VPN.
             <div class="fn-dirs"><label for="fn-ports">Chi può entrare:</label> <input type="text" id="fn-ports" placeholder="nessuno, oppure 22@192.0.2.5, 8080" value="${esc(ports === null ? saved : ports)}" ${manualIn || !model ? 'disabled' : ''}>${inWant && !manualIn ? ' <button class="chip" id="fn-ports-save">Salva</button>' : ''}</div>
             <div class="rl-help"><code>22@192.0.2.5</code> apre la porta 22 solo a quell’indirizzo, <code>22@192.0.2.0/24</code> a quella rete, <code>22</code> da solo a chiunque. Un indirizzo si può falsificare: riduce chi può bussare, non dimostra chi è.</div>
             ${manualIn ? '<div class="rl-help">Nel config <code>block_inbound</code> o <code>allow_inbound</code> è scritto a mano: il pulsante è spento. Modificalo lì.</div>' : ''}`,
            toggle('fn-inbound', inWant, ['Attivo', 'Spento'], manualIn || !model)));

        // Uscite previste (solo avvisi)
        const eg = f.expect_egress || {}, nEg = Object.keys(eg).length, manualEg = !!f.manual_egress;
        cards.push(card('Uscite previste', nEg ? `Avvisa per ${nEg} programm${nEg === 1 ? 'a' : 'i'}` : 'Nessun elenco', nEg ? 'on' : 'off',
            `Dove può collegarsi un programma dopo aver letto un tuo segreto. Se va altrove ricevi un avviso: <b>non viene bloccato</b>. Chi non è in elenco resta solo registrato in Eventi.
             <textarea id="fn-egress" rows="3" spellcheck="false" aria-label="Uscite previste, una riga per programma" placeholder="/usr/bin/kubectl 6443@192.0.2.0/24 443" ${manualEg || !model ? 'disabled' : ''}>${esc(egress === null ? egressText(eg) : egress)}</textarea>
             <div class="rl-help">Una riga per programma: percorso, poi <code>porta@indirizzo</code>, <code>porta@rete</code> o solo <code>porta</code> (ovunque). Più comodo: in Eventi, su un’uscita, «Segna come prevista…».</div>
             ${manualEg ? '<div class="rl-help">Nel config <code>expect_egress</code> è scritto a mano: modificalo lì.</div>' : ''}`,
            `<button class="chip" id="fn-egress-save" ${manualEg || !model ? 'disabled' : ''}>Salva elenco</button>`));

        // 4. Anti-ransomware (canary)
        const cOn = !!canary.active;
        const cWant = !!(canary.enabled || f.canary_enabled);
        const cState = cOn ? 'Attivo' : cWant ? 'Voluto ma non partito' : 'Spento';
        const cCls = cOn ? 'on' : cWant ? 'warn' : 'off';
        const cands = f.canary_candidates || [];
        const chips = cands.length
            ? cands.map(c => `<label class="fn-dir"><input type="checkbox" data-dir="${esc(c)}" ${dirs.has(c) ? 'checked' : ''} ${manualCanary || cOn ? 'disabled' : ''}> ${esc(c)}</label>`).join('')
            : '<span class="rl-d">Nessuna cartella comune trovata nella tua home: il canary userà <code>Documents</code>.</span>';
        cards.push(card('Anti-ransomware (canary)', cState, cCls,
            `Mette file esca nascosti nelle cartelle che scegli. Se un programma li tocca, o inizia a cancellare o rinominare molti file di fila, ZeroShield avvisa; in <b>Blocca</b> uccide anche il programma. Conviene lasciarlo una settimana in <b>Solo osserva</b> per vedere cosa lo fa scattare.
             <div class="fn-dirs">${cOn ? '<span class="rl-d">Cartelle protette:</span> ' + (f.canary_dirs || []).map(esc).join(', ') : chips}</div>
             ${cWant && !cOn ? '<div class="rl-help warn">Il config lo chiede ma il demone non l’ha avviato: guarda <code>journalctl -u zt-shield -n 30</code>.</div>' : ''}
             ${manualCanary ? '<div class="rl-help">Nel config <code>canary</code> è scritto a mano: il pulsante è spento. Modificalo lì.</div>' : ''}`,
            toggle('fn-canary', cOn || cWant, ['Attivo', 'Spento'], manualCanary || !model) +
            (cOn ? ` <span class="rl-d">${mode === 'enforce' ? 'Uccide i programmi che toccano le esche.' : 'Solo avvisi (Solo osserva).'}</span>` : '')));

        // 5. Avvio all'accensione
        cards.push(card('Avvio all’accensione', boot === null ? 'Non disponibile' : boot ? 'Attivo' : 'Spento', boot ? 'on' : 'off',
            `Il demone parte da solo a ogni accensione del computer. Se lo spegni, dopo un riavvio il PC resta <b>senza protezione</b> finché non lo avvii tu.`,
            boot === null ? '' : toggle('fn-boot', boot, ['Attivo', 'Spento'], false)));

        // 6. Icona nella barra
        cards.push(card('Icona nella barra', tray === null ? 'Non disponibile' : tray ? 'Attiva' : 'Spenta', tray ? 'on' : 'off',
            `Mostra lo stato in alto (blu = blocca, arancione = solo osserva, rossa = demone spento) e ti avvisa dei blocchi anche a finestra chiusa. Chiuderla non ferma la protezione.`,
            tray === null ? '' : toggle('fn-tray', tray, ['Attiva', 'Spenta'], false)));

        // 7. Hardening del sistema (script harden_system.sh: sempre con anteprima prima)
        const profiles = ['home', 'corporate', 'public-wifi', 'paranoid'];
        const hp = hardProfile || (model && profiles.includes(model.profile) ? model.profile : 'home');
        cards.push(card('Hardening del sistema', 'Manuale', 'warn',
            `Chiude l’ingresso con il firewall (UFW), spegne LLMNR/mDNS nel resolver, irrigidisce i parametri di rete e, sulle reti ostili, spegne avahi. Prima ti mostro <b>esattamente cosa cambierebbe</b>, poi decidi. Si torna indietro con <b>Annulla hardening</b>. <span class="rl-d">Per le VPN <b>PPTP</b> di NetworkManager apre il ritorno GRE solo dai loro server (nell’anteprima vedi le righe <code>proto gre</code>); PPTP configurate a mano o altri tunnel che ricevono connessioni vanno controllati. Profilo <b>home</b> provato su un PC reale: la prima versione bloccava una VPN PPTP; corretto e riprovato dal vivo. Controlla dopo: VPN, container che parlano con l’host, dispositivi <code>.local</code>. Con public-wifi e paranoid i nomi interni della VPN possono non risolversi.</span>`,
            `<select id="fn-hprof" aria-label="Profilo di hardening">${profiles.map(p => `<option value="${p}"${p === hp ? ' selected' : ''}>${p}</option>`).join('')}</select>
             <button class="chip" id="fn-harden">Vedi cosa cambierebbe…</button>
             <button class="linklike" id="fn-unharden">Annulla hardening…</button>`));

        // 8. VPN: monitor (sempre) e kill-switch (se il tunnel e' configurato nel file)
        const vpn = st.vpn || {};
        const vpnCfg = !!(vpn.enabled && vpn.endpoint && vpn.tunnel);
        const ks = !!vpn.killswitch;
        cards.push(card('VPN: monitor e kill-switch', !vpnCfg ? 'Non configurata' : ks ? 'Kill-switch attivo' : 'Kill-switch spento', !vpnCfg ? 'off' : ks ? 'on' : 'warn',
            vpnCfg
                ? `Tunnel <code>${esc(vpn.tunnel)}</code> verso <code>${esc(vpn.endpoint)}</code>: ${vpn.up ? 'su' : '<b>giù</b>'}. Il <b>kill-switch</b> fa uscire solo il traffico del tunnel: se la VPN cade la rete <b>si ferma</b> invece di passare in chiaro. Si toglie da qui o con <code>vpn_killswitch.sh off</code>.`
                : `Il demone osserva tunnel e kill-switch, ma non c’è una VPN configurata. Aggiungi nel file <code>vpn:</code> con <code>endpoint</code> (IP:porta, mai un nome host) e <code>tunnel</code> per poter gestire il kill-switch da qui. <span class="rl-d">Provato solo in un namespace, mai su una rete vera.</span>`,
            vpnCfg ? toggle('fn-ks', ks, ['Attivo', 'Spento'], false) + ` <button class="linklike" data-go="net">Stato della rete →</button>`
                   : `<button class="linklike" data-go="net">Vedi lo stato della rete →</button>`));

        // Dispositivi fidati: da terminale (la chiave del dispositivo si mostra una volta sola)
        cards.push(card('Dispositivi fidati (WireGuard)', 'Da terminale', 'off',
            `Un tuo telefono o portatile entra con una <b>chiave sua</b> e raggiunge solo le porte che gli dai; chi non ha la chiave non vede nulla. <code>sudo bash /usr/share/zeroshield/scripts/wg_devices.sh add telefono 22</code>, poi <code>on</code>. <span class="rl-d">Provato con traffico vero in reti isolate, non ancora con un telefono.</span>`,
            ''));

        // 9. FIDO2: interattivo (chiave fisica, PIN, tocco): solo da terminale
        cards.push(card('Chiave FIDO2 (firma dei commit)', 'Da terminale', 'off',
            `Crea una chiave SSH legata alla tua chiave fisica (serve il PIN e un tocco) e configura git per firmare i commit. È interattiva, quindi non si può fare da qui: lancia nel terminale <code>bash /usr/share/zeroshield/scripts/setup_fido2.sh</code>. <span class="rl-d">Mai eseguito su un sistema vero.</span>`,
            ''));

        const root = document.getElementById('fn-root');
        // Tre gruppi, nell'ordine in cui servono: cosa protegge, come si comporta il programma, strumenti avanzati.
        const group = (t, list) => `<h3 class="sec">${t}</h3><div class="fn-grid">${list.join('')}</div>`;
        root.innerHTML = group('Protezione', cards.slice(0, 5)) + group('Comportamento', cards.slice(5, 7)) + group('Strumenti avanzati', cards.slice(7))
            + (busy ? `<div class="rl-bar">${esc(busy)}</div>` : '');
        bind();
    }

    function bind() {
        const $ = id => document.getElementById(id);
        document.querySelectorAll('#fn-root [data-go]').forEach(b => { b.onclick = () => goto(b.dataset.go); });
        document.querySelectorAll('#fn-root [data-dir]').forEach(c => { c.onchange = () => { if (c.checked) dirs.add(c.dataset.dir); else dirs.delete(c.dataset.dir); }; });
        const bm = (id, next) => { const b = $(id); if (b) b.onclick = () => switchMode(next); };
        bm('fn-mode-audit', 'audit'); bm('fn-mode-enforce', 'enforce');

        const run = async (label, fn, okMsg) => {
            busy = label; paint();
            try { await fn(); toast(okMsg); } catch (e) { toast(String((e && e.message) || e), true); }
            busy = '';
            await refreshAll();
        };
        const p = $('fn-poison');
        if (p) p.onclick = async () => {
            const f = model.features, on = !(getStatus() && getStatus().block_poisoning);
            if (!on && !await confirmDialog({title: 'Spegnere il filtro di rete?', body: 'Su una rete Wi-Fi o di ufficio non fidata un attaccante potrebbe rubare credenziali con LLMNR, mDNS o NetBIOS. Il servizio si riavvia (password di sistema).', ok: 'Spegni', danger: true})) return;
            run(on ? 'Accendo il filtro…' : 'Spengo il filtro…',
                () => api.ApplyFeatures(on, !!(f.canary_enabled), [...dirs]), on ? 'Filtro di rete acceso.' : 'Filtro di rete spento.');
        };
        const applyInbound = async on => {
            const list = ($('fn-ports').value || '').split(/[\s,;]+/).filter(Boolean);
            const bad = list.find(x => !validAccess(x));
            if (bad) { toast(`«${bad}» non è valido: scrivi porta oppure porta@indirizzo, separati da virgola.`, true); return; }
            if (on && !await confirmDialog({title: 'Bloccare le connessioni in ingresso?', body: `Dalla rete nessuno potrà aprire una connessione TCP verso questo PC${list.length ? `, tranne <b>${esc(list.join(', '))}</b>` : ''}. Se usi questo PC come server, o ci entri via SSH, aggiungi prima la porta. Il servizio si riavvia (password di sistema).`, ok: 'Blocca'})) return;
            if (!on && !await confirmDialog({title: 'Togliere il blocco in ingresso?', body: 'I servizi in ascolto su questo PC torneranno raggiungibili dalla rete, se il firewall lo permette. Il servizio si riavvia (password di sistema).', ok: 'Togli il blocco', danger: true})) return;
            await run(on ? 'Blocco le connessioni in ingresso…' : 'Tolgo il blocco…', async () => { await api.ApplyInbound(on, list); ports = null; }, on ? 'Connessioni in ingresso bloccate.' : 'Blocco in ingresso tolto.');
        };
        const pi = $('fn-ports');
        if (pi) pi.oninput = () => { ports = pi.value; };
        const bi = $('fn-inbound');
        if (bi) bi.onclick = () => applyInbound(!model.features.block_inbound);
        const ps = $('fn-ports-save');
        if (ps) ps.onclick = () => applyInbound(true);
        const et = $('fn-egress');
        if (et) et.oninput = () => { egress = et.value; };
        const es = $('fn-egress-save');
        if (es) es.onclick = async () => {
            let next;
            try { next = parseEgress(et.value); } catch (e) { toast(e.message, true); return; }
            await run('Salvo le uscite previste…', async () => { await api.ApplyEgress(next); egress = null; }, 'Uscite previste salvate.');
        };
        const c = $('fn-canary');
        if (c) c.onclick = async () => {
            const f = model.features, st = getStatus() || {}, wantOn = !((st.canary && st.canary.active) || f.canary_enabled);
            const list = [...dirs];
            if (wantOn) {
                const ok = await confirmDialog({title: 'Accendere l’anti-ransomware?',
                    body: `ZeroShield metterà file esca nascosti in: <b>${(list.length ? list : ['Documents']).map(esc).join(', ')}</b>. Parte in base alla modalità globale (<b>${esc(st.mode || '?')}</b>): finché sei in <b>Solo osserva</b> ti avvisa e basta. Il servizio si riavvia (password di sistema).`,
                    ok: 'Accendi'});
                if (!ok) return;
            } else if (!await confirmDialog({title: 'Spegnere l’anti-ransomware?', body: 'Le esche non saranno più sorvegliate. Il servizio si riavvia (password di sistema).', ok: 'Spegni', danger: true})) return;
            run(wantOn ? 'Accendo il canary…' : 'Spengo il canary…',
                () => api.ApplyFeatures(st.block_poisoning !== false, wantOn, list), wantOn ? 'Canary acceso.' : 'Canary spento.');
        };
        const b = $('fn-boot');
        if (b) b.onclick = async () => {
            const want = !boot;
            if (!want && !await confirmDialog({title: 'Spegnere l’avvio all’accensione?', body: 'Dopo il prossimo riavvio il PC resterà <b>senza protezione</b> finché non avvii tu il demone.', ok: 'Spegni', danger: true})) return;
            run(want ? 'Attivo l’avvio…' : 'Spengo l’avvio…', () => api.SetBootEnabled(want), want ? 'Il demone partirà a ogni accensione.' : 'Avvio all’accensione spento.');
        };
        const hs = $('fn-hprof');
        if (hs) hs.onchange = () => { hardProfile = hs.value; };
        const hb = $('fn-harden');
        if (hb) hb.onclick = async () => {
            const prof = ($('fn-hprof') || {}).value || 'home';
            hb.disabled = true; hb.textContent = 'Calcolo…';
            let text = '', err = '';
            try { text = await api.HardenPreview(prof); } catch (e) { err = String((e && e.message) || e); }
            hb.disabled = false; hb.textContent = 'Vedi cosa cambierebbe…';
            if (err && !text) { toast(err, true); return; }
            const ok = await confirmDialog({
                title: `Hardening «${esc(prof)}»: anteprima`,
                body: `<div class="fn-pre">${esc(text || '(nessuna modifica)')}</div>${err ? `<p class="warn">${esc(err)}</p>` : ''}
                       Questa è solo l’anteprima: <b>non è stato cambiato nulla</b>. Se premi <b>Applica</b> lo script modifica firewall, resolver e parametri di rete (password di sistema). Meglio provarlo prima in una macchina virtuale.`,
                ok: 'Applica', danger: true});
            if (!ok) return;
            run('Applico l’hardening…', () => api.HardenApply(prof), `Hardening «${prof}» applicato.`);
        };
        const ub = $('fn-unharden');
        if (ub) ub.onclick = async () => {
            let text;
            try { text = await api.HardenPreview('undo'); } catch (e) { toast(String((e && e.message) || e), true); return; }
            const ok = await confirmDialog({title: 'Annullare l’hardening?',
                body: `<div class="fn-pre">${esc(text)}</div>Questa è solo l’anteprima: <b>non è stato cambiato nulla</b>. <b>Annulla hardening</b> rimette firewall, resolver e parametri di rete com’erano (password di sistema).`,
                ok: 'Annulla hardening', danger: true});
            if (!ok) return;
            run('Annullo l’hardening…', () => api.HardenApply('undo'), 'Hardening annullato.');
        };
        const kb = $('fn-ks');
        if (kb) kb.onclick = async () => {
            const v = (getStatus() || {}).vpn || {}, want = !v.killswitch;
            const ok = await confirmDialog(want
                ? {title: 'Accendere il kill-switch?', body: `Da ora esce <b>solo</b> il traffico del tunnel <b>${esc(v.tunnel || '')}</b> verso <b>${esc(v.endpoint || '')}</b>, il DHCP e la rete locale. Se la VPN cade, la rete <b>si ferma</b> finché non torna su o non lo spegni. Password di sistema richiesta.`, ok: 'Accendi', danger: true}
                : {title: 'Spegnere il kill-switch?', body: 'Il traffico tornerà a uscire anche fuori dalla VPN. Password di sistema richiesta.', ok: 'Spegni', danger: true});
            if (!ok) return;
            run(want ? 'Accendo il kill-switch…' : 'Spengo il kill-switch…',
                () => want ? api.KillSwitchOn(v.endpoint, v.tunnel) : api.KillSwitchOff(), want ? 'Kill-switch acceso.' : 'Kill-switch spento.');
        };
        const t = $('fn-tray');
        if (t) t.onclick = () => {
            const want = !tray;
            run(want ? 'Accendo l’icona…' : 'Spengo l’icona…', () => api.SetTrayEnabled(want), want ? 'Icona nella barra accesa.' : 'Icona nella barra spenta.');
        };
    }

    async function refreshAll() { model = null; await load(); }

    function render() {
        // Lo scheletro si crea una volta; i dati si ridisegnano dentro (gli aggiornamenti di stato non lo ricostruiscono).
        if (!document.getElementById('fn-root')) {
            content.innerHTML = `<h2><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 2.6v5.2c0 4.4-3 8.2-7 9.7-4-1.5-7-5.3-7-9.7V5.6L12 3z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M9 12l2.2 2.2L15 10.4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>Funzioni</h2>
            <p class="sub">Accendi o spegni ogni funzione una per una. Quello che vedi è lo stato <b>reale</b> del demone in questo momento.</p>
            <div id="fn-root"><p class="sub">Carico…</p></div>`;
            if (!model) load(); else paint();
            return;
        }
        paint();
        if (!model) load();
    }

    // Dagli Eventi: aggiunge «porta@indirizzo» alle uscite previste del programma.
    async function expectEgress(exe, dest) {
        exe = exe.replace(/ \(deleted\)$/, '');
        const m = /^\[?(.*?)\]?:(\d+)$/.exec(dest), entry = m && `${m[2]}@${m[1]}`;
        if (!m || !validAccess(entry)) { toast('Destinazione non riconosciuta: ' + dest, true); return; }
        const f = (await api.RulesModel()).features;
        if (f.manual_egress) { toast('Nel config expect_egress è scritto a mano: modificalo lì.', true); return; }
        const all = f.expect_egress || {}, have = all[exe] || [];
        const first = have.length ? '' : ' È la prima per questo programma: da ora le <b>altre</b> destinazioni daranno un avviso, finché non aggiungi anche quelle.';
        if (!await confirmDialog({title: 'Destinazione prevista?', body: `<span class="rl-mono">${esc(exe)}</span> → <b>${esc(dest)}</b>.${first} Nessuna connessione viene bloccata. Il servizio si riavvia (password di sistema).`, ok: 'Prevista'})) return;
        await api.ApplyEgress({...all, [exe]: [...have, entry]});
        model = null; egress = null;
        toast('Destinazione aggiunta alle uscite previste.');
    }

    return {render, expectEgress, reset: () => { model = null; dirsInit = false; }};
}
