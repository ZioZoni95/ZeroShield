// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

// Codice kernel-space di zt-shield.
//
// Due programmi eBPF, caricati in un unico oggetto:
//
//   1. SEC("xdp")          - gira nel contesto del driver di rete, alla RICEZIONE,
//                            prima dello stack TCP/IP e prima di netfilter. Vede solo
//                            i pacchetti in ingresso e puo' scartarli senza allocare.
//   2. SEC("lsm/file_open") - invocato dal kernel per OGNI open() di OGNI processo del
//                            sistema. Restituire un errno negativo nega l'operazione.
//
// I programmi non possono chiamare funzioni libc: solo helper BPF e accesso diretto
// alla memoria del kernel tramite BPF_CORE_READ (CO-RE, rilocato a runtime via BTF,
// quindi lo stesso oggetto resta valido tra versioni diverse di kernel).
//
// Compilazione e link con il Go: gestiti da bpf2go (vedi bpf/gen.go).
//
// Nota: `//go:build ignore` qui sotto e' rumore. I build tag sono un concetto del
// toolchain Go, che non compila mai i .c.

//go:build ignore
// vmlinux.h e' generato da bpftool dal BTF del kernel di build (non versionato) e, con i kernel recenti,
// contiene dichiarazioni anticipate come `struct aes_enckey;` che clang segnala (-Wmissing-declarations).
// Il rumore non e' nostro e nasconderebbe un warning vero in questo file: si silenzia solo per l'include.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

// EtherType IPv4 e IPv6, anche dietro uno o due tag VLAN (802.1Q / QinQ 802.1ad).
// Il resto (ARP, PPPoE) esce dal confronto: coperto da resolved/UFW, non da XDP.
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define MAX_V6_EXT 6 // extension header IPv6 attraversate prima di rinunciare (il verifier vuole un limite)
#define ETH_P_8021Q 0x8100 // VLAN singola
#define ETH_P_8021AD 0x88A8 // QinQ: tag esterno S-VLAN, poi (di solito) un 802.1Q interno

// FMODE_READ per struct file->f_mode: se un open e' write-only (creazione chiave,
// truncate log, backup in scrittura) non contiene dati da esfiltrare in lettura.
// Bloccare anche O_WRONLY rompe ssh-keygen e i backup senza aggiungere sicurezza.
#define FMODE_READ 0x1

// O_TRUNC per struct file->f_flags (octal 01000). Il kernel lo azzera solo DOPO
// security_file_open (do_dentry_open), quindi qui e' ancora visibile.
// Un open write-only CON truncate distrugge il segreto (`: > ~/.ssh/id_ed25519`):
// passa dalla whitelist anche senza deny_write.
#define O_TRUNC 01000

// Valore di protected_files: bit31 = deny_write, bit30 = e' una cartella che contiene segreti (si puo' aprire,
// non rinominare), bit0-29 = id regola.
#define PROT_DIR     (1u << 30)
#define RULE_ID_MASK 0x3FFFFFFF
#define PROT_EXEC_BIT 4
#define ACTION_LIB   2 // bit di audit_event.action: l'evento riguarda una libreria, non un segreto

// Errno restituito all'utente quando l'accesso e' negato. Deve essere NEGATIVO:
// il contratto degli hook LSM e' "0 = consenti, <0 = nega con errno".
// (Restituirlo positivo e' un errore classico: l'utente vede successo e nessun errore.)
#define EACCES   13

// Famiglie di indirizzi per l'audit delle connessioni in uscita (vmlinux.h non porta le macro).
#define AF_INET  2
#define AF_INET6 10
// Un processo che ha letto un segreto e' "sospetto" per questo tempo: le sue connessioni in uscita si segnalano.
#define EGRESS_WINDOW_NS (60ULL * 1000000000ULL)

// Indici nella mappa `settings`. Chiavi intere perche' sono gli unici indici
// di array semplici usabili in BPF senza costruire struct.
#define SETTING_ENFORCE 0 // 1 = nega l'accesso, 0 = solo audit (logga e lascia passare)
#define SETTING_POISON  1 // 1 = drop LLMNR/mDNS/NBT-NS in ingresso
#define SETTING_INBOUND 2 // 1 = drop delle nuove connessioni TCP in ingresso (tranne allow_inbound)

// Obbligatoria: senza, il kernel non autorizza gli helper GPL-only e i programmi
// che usano BPF_CORE_READ vengono rifiutati dal loader.
char LICENSE[] SEC("license") = "GPL";

// ---------------------------------------------------------------------------
// Layout delle chiavi
// ---------------------------------------------------------------------------
//
// Regola generale: il layout C deve essere IDENTICO a quello Go
// (internal/lsm/lsm.go, internal/xdp/xdp.go). Se divergono, i campi vengono letti
// sfalsati o i match falliscono in silenzio. I `pad` espliciti servono a due
// motivi: allineare la struct ai requisiti del tipo di mappa, e occupare i byte di
// padding che il compilatore inserirebbe comunque, rendendoli espliciti.

// Chiave della trie LPM: lunghezza del prefisso in bit + indirizzo IPv4.
// I bit di host dell'indirizzo devono essere ZERO, altrimenti la lookup non
// matcha: per questo Go usa l'indirizzo gia' mascherato di ParseCIDR.
struct lpm_key {
    __u32 prefixlen;
    __u8  addr[4]; // network byte order, copiato grezzo da __be32
};

// Identita' di un file: inode + device, con padding esplicito per allineare a 16 byte.
// L'inode da solo non e' univoco: lo stesso numero su due filesystem sono due file
// diversi. `dev` e' i_sb->s_dev, il device del superblocco.
struct file_key {
    __u64 ino;
    __u32 dev;
    __u32 pad;
};

// Coppia (regola, binario autorizzato). Layout identico a file_key: il terzo campo
// e' l'id della regola invece del padding, cosi' la whitelist e' per regola.
// Chiave tripla: la stessa chiave privata puo' valere per piu' regole senza conflitti.
struct allow_key {
    __u64 ino;
    __u32 dev;
    __u32 rule;
};

// ---------------------------------------------------------------------------
// Mappe
// ---------------------------------------------------------------------------

// Impostazioni lette dai programmi a ogni invocazione. Array invece che hash: le
// chiavi sono due interi costanti, quindi lookup O(1) senza hash.
// La mappa vive in userspace: Go la aggiorna, il kernel la legge.
// ATTENZIONE: in un ARRAY le voci esistono sempre e partono da 0, quindi il
// `def` di setting() non scatta mai: senza le Put del demone enforce=0 (audit) e
// poisoning=0 (spento). Verificato con zt-probe su kernel reale (2026-10-02).
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u32);
} settings SEC(".maps");

// Modalita' per singola regola, indicizzata dall'id regola (>= 1). Valori: 0 = eredita la
// modalita' globale (settings[SETTING_ENFORCE]), 1 = solo audit, 2 = enforce. Il default 0 di
// un ARRAY rende il comportamento identico a prima se il demone non la riempie.
// 256 voci: il config rifiuta piu' di 255 regole (vedi config.MaxRules).
#define RULE_MODE_INHERIT 0
#define RULE_MODE_AUDIT   1
#define RULE_MODE_ENFORCE 2
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} rule_modes SEC(".maps");

// Subnet da scartare in XDP, in Longest Prefix Match.
// NO_PREALLOC: le chiavi hanno lunghezza variabile, la preallocazione non ha senso.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 256);
    __type(key, struct lpm_key);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} infected_subnets SEC(".maps");

// File protetti -> id regola (>= 1). Valore 0 significa "non protetto".
// 16384 entry perche' le regole sui browser possono coprire centinaia di profili e
// database di login senza saturare la mappa.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct file_key);
    __type(value, __u32);
} protected_files SEC(".maps");

// Binari autorizzati per regola -> 1. La chiave (dev, ino, rule) e' il cuore della
// sicurezza di questo programma: vedi la sezione dell'hook LSM.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct allow_key);
    __type(value, __u32);
} allowed_exes SEC(".maps");

// Statistiche drop XDP per IP sorgente: il radar delle UI.
// LRU da 1024: gli IP vecchi escono da soli, niente reconcile userspace.
// Chiave = saddr grezzo (__be32 in network order, copiato con memcpy).
// Valore: contatori separati per motivo + ultimo drop (ns ktime).
// Aggiornata su OGNI drop: costo una lookup+update in hash, trascurabile vs XDP.
struct xdp_stat {
    __u32 poison_drops;
    __u32 subnet_drops;
    __u64 last_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct xdp_stat);
} xdp_stats SEC(".maps");

// Helper: registra un drop per (saddr, motivo). reason: 0=poisoning, 1=subnet.
// __always_inline: niente chiamate esterne in BPF.
static __always_inline void count_drop(__u32 saddr, int reason) {
    struct xdp_stat *st = bpf_map_lookup_elem(&xdp_stats, &saddr);
    __u64 now = bpf_ktime_get_ns();
    if (st) {
        if (reason == 0)
            st->poison_drops++;
        else
            st->subnet_drops++;
        st->last_ns = now;
    } else {
        struct xdp_stat init = {};
        if (reason == 0)
            init.poison_drops = 1;
        else
            init.subnet_drops = 1;
        init.last_ns = now;
        bpf_map_update_elem(&xdp_stats, &saddr, &init, BPF_ANY);
    }
}

// Sonde TCP in arrivo per sorgente IPv4 (rilevamento delle scansioni di porte). Solo conteggio: una sorgente
// non finisce mai in una lista nera, perche' l'IP di un SYN si falsifica e chiunque potrebbe farti chiudere fuori il
// gateway. Lo scarto delle connessioni in ingresso (drop_inbound) guarda il pacchetto, non la reputazione di chi lo manda.
// ports = 64 bit, uno per gruppo di porte: i bit accesi sono il numero MINIMO di porte diverse toccate nella finestra.
#define SCAN_WINDOW_NS (60ULL * 1000000000ULL)
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_ACK 0x10
struct scan_stat {
    __u64 start_ns;
    __u64 ports;
    __u8  mac[6]; // scheda da cui arriva l'ultima sonda (il router, se la sorgente e' su un'altra rete)
    __u16 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct scan_stat);
} xdp_scan SEC(".maps");

static __always_inline void count_probe(__u32 saddr, __u16 dport, struct ethhdr *eth) {
    __u64 now = bpf_ktime_get_ns();
    __u64 bit = 1ULL << (((__u32)dport * 2654435761U) >> 26); // 6 bit alti: porte vicine finiscono in bit diversi
    struct scan_stat *st = bpf_map_lookup_elem(&xdp_scan, &saddr);
    if (st && now - st->start_ns < SCAN_WINDOW_NS) {
        st->ports |= bit;
        __builtin_memcpy(st->mac, eth->h_source, 6);
        return;
    }
    struct scan_stat init = { .start_ns = now, .ports = bit };
    __builtin_memcpy(init.mac, eth->h_source, 6);
    bpf_map_update_elem(&xdp_scan, &saddr, &init, BPF_ANY);
}

// Drop del poisoning su IPv6: solo un totale. Il radar delle UI e' IPv4 (chiave a 4
// byte); un contatore aggregato dice comunque che sta succedendo, senza cambiare il
// formato di xdp_stats. Valore u64 incrementato in modo atomico.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} xdp_v6_drops SEC(".maps");

static __always_inline void count_v6_drop(void) {
    __u32 k = 0;
    __u64 *v = bpf_map_lookup_elem(&xdp_v6_drops, &k);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// Radar IPv6: stesso schema di xdp_stats ma con chiave a 16 byte (saddr grezzo). LRU da 1024: gli indirizzi
// vecchi escono da soli. Serve perche' su una LAN reale il rumore mDNS/LLMNR arriva molto spesso su IPv6
// (fe80::...) e un radar solo IPv4 non lo mostrava.
struct v6_key {
    __u8 addr[16];
};
struct xdp_stat6 {
    __u32 poison_drops;
    __u32 pad;
    __u64 last_ns;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct v6_key);
    __type(value, struct xdp_stat6);
} xdp_stats6 SEC(".maps");

static __always_inline void count_drop6(const struct in6_addr *saddr) {
    struct v6_key k = {};
    __builtin_memcpy(k.addr, saddr, 16);
    struct xdp_stat6 *st = bpf_map_lookup_elem(&xdp_stats6, &k);
    __u64 now = bpf_ktime_get_ns();
    if (st) {
        st->poison_drops++;
        st->last_ns = now;
    } else {
        struct xdp_stat6 init = {};
        init.poison_drops = 1;
        init.last_ns = now;
        bpf_map_update_elem(&xdp_stats6, &k, &init, BPF_ANY);
    }
}

// Porte di poisoning: LLMNR (5355), mDNS (5353), NBT-NS (137), NetBIOS-DGM (138).
// Condiviso da IPv4 e IPv6. sport E dport: la risposta avvelenata viaggia con
// sport=5355 e dport effimera.
static __always_inline int is_poison_port(__u16 sport, __u16 dport) {
    return sport == 5355 || dport == 5355 ||
           sport == 5353 || dport == 5353 ||
           sport == 137 || dport == 137 ||
           sport == 138 || dport == 138;
}

// ---------------------------------------------------------------------------
// Eventi verso userspace
// ---------------------------------------------------------------------------
//
// Il layout DEVE combaciare con audit.Event in internal/audit/audit.go.
// Offsets: pid@0, comm@4, rule@20, ino@24, action@32, pad@36, sizeof=40.
// `action` distingue bloccato (1) da solo-audit (0): in audit si osserva cosa
// sarebbe successo senza rompere nulla.

struct audit_event {
    __u32 pid;
    char  comm[16]; // TASK_COMM_LEN: troncato dal kernel, non null-terminato
    __u32 rule;
    __u64 ino;
    __u32 action; // 1 = bloccato, 0 = solo audit
    __u32 pad;    // allinea a 8
    // Identita' del binario che ha aperto il file (0 se il kernel non l'ha potuta leggere). Il demone la usa
    // per ricavare il percorso anche quando il processo e' gia' uscito (un `cat` negato sparisce prima che
    // userspace legga /proc/PID/exe). Layout: ... pad@36, exe_ino@40, exe_dev@48, sizeof=56.
    __u64 exe_ino;
    __u64 exe_dev;
};

// Ring buffer: coda circolare lock-free tra producer (il kernel) e consumer (Go).
// Se e' pieno, reserve restituisce NULL e l'evento viene perso: corretto, un audit
// log non deve mai bloccare il sistema.
// 256 KB: abbastanza per non perdere eventi in raffica, non abbastanza da pesare
// sulla memoria.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} audit_logs SEC(".maps");

// ---------------------------------------------------------------------------
// Audit delle connessioni in uscita dei programmi che toccano i segreti (solo registro, mai blocco)
// ---------------------------------------------------------------------------
//
// `touched`: tgid -> ultimo accesso consentito a un file protetto (e la regola). Lo scrive check_access.
// L'hook socket_connect guarda questa mappa: se il processo ha letto un segreto da meno di
// EGRESS_WINDOW_NS e si collega a un indirizzo che non e' loopback, emette un evento. Non vede il
// contenuto (traffico cifrato) ne' i byte: dice solo «questo programma ha letto la regola R e poi si e'
// collegato a IP:porta». Limite: valgono i processi, non i loro figli (un `git` che lancia `ssh` e' un altro tgid).
struct touch {
    __u64 ts;
    __u32 rule;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct touch);
} touched SEC(".maps");

// Layout identico a audit.EgressEvent (Go): pid@0 comm@4 rule@20 family@24 port@26 addr@28 pad@44 exe_ino@48 exe_dev@56 = 64 byte.
struct egress_event {
    __u32 pid;
    char  comm[16];
    __u32 rule;
    __u16 family; // AF_INET o AF_INET6
    __u16 port;   // network byte order, copiata grezza
    __u8  addr[16]; // IPv4 nei primi 4 byte
    __u32 pad;
    __u64 exe_ino;
    __u64 exe_dev;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024);
} egress_logs SEC(".maps");

// Binari autorizzati (di qualunque regola) -> id della regola piu' severa. Serve a zt_mmap_file: sapere in
// fretta se il processo corrente e' uno di quelli che possono leggere segreti.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct file_key);
    __type(value, __u32);
} guarded_exes SEC(".maps");

// Helper: legge un'impostazione con fallback. __always_inline perche' una funzione
// esterna non e' ammessa in BPF e il verifier la richiede sempre inlined.
static __always_inline __u32 setting(__u32 key, __u32 def) {
    __u32 *v = bpf_map_lookup_elem(&settings, &key);
    return v ? *v : def;
}

// Blocco delle connessioni in ingresso (block_inbound). Chi entra lo stesso: porta + sorgente. Una sola trie: la porta sta
// prima dell'indirizzo, quindi un prefisso di 32 bit vuol dire «questa porta, chiunque» e uno piu' lungo «solo da qui».
struct inbound_allow {
    __u32 prefixlen;
    __u16 zone; // sempre 0
    __u16 port; // host order: conta solo intera, mai a pezzi
    __u8  addr[16]; // IPv4 come ::ffff:a.b.c.d
};
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 512);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct inbound_allow);
    __type(value, __u32);
} allow_inbound SEC(".maps");

// Chi ha bussato con il blocco attivo e su quale porta: fermato, o entrato grazie ad allow_inbound (chi ruba un indirizzo
// ammesso passa, quindi deve almeno lasciare traccia). IPv4 come ::ffff:a.b.c.d: una mappa sola per le due famiglie.
struct inbound_key {
    __u8  addr[16];
    __u16 port; // host order
    __u16 allowed; // 1 = ammesso da allow_inbound
};
struct inbound_stat {
    __u64 count;
    __u64 last_ns;
    __u8  mac[6];
    __u16 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct inbound_key);
    __type(value, struct inbound_stat);
} xdp_inbound SEC(".maps");

// 1 = la connessione va scartata (e contata). Chiamare solo per un TCP senza ACK ne' RST: e' chi bussa da fuori, mai la
// risposta a una connessione aperta da questo PC. Non serve quindi tenere lo stato delle connessioni.
static __always_inline int drop_inbound(struct inbound_key *k, struct ethhdr *eth) {
    if (!setting(SETTING_INBOUND, 0))
        return 0;
    struct inbound_allow who = { .prefixlen = 32 + 128, .port = k->port };
    __builtin_memcpy(who.addr, k->addr, 16);
    k->allowed = bpf_map_lookup_elem(&allow_inbound, &who) ? 1 : 0;
    __u64 now = bpf_ktime_get_ns();
    struct inbound_stat *st = bpf_map_lookup_elem(&xdp_inbound, k);
    if (st) {
        __sync_fetch_and_add(&st->count, 1);
        st->last_ns = now;
        __builtin_memcpy(st->mac, eth->h_source, 6);
    } else {
        struct inbound_stat init = { .count = 1, .last_ns = now };
        __builtin_memcpy(init.mac, eth->h_source, 6);
        bpf_map_update_elem(&xdp_inbound, k, &init, BPF_ANY);
    }
    return !k->allowed;
}

// Prototipo: check_access e' definito dopo file_open ma usato da esso.
// Senza, clang fallisce (niente dichiarazioni implicite in BPF).
static __always_inline int check_access(struct file_key fk, __u32 rule);

// ---------------------------------------------------------------------------
// 1. XDP: protocolli di poisoning + subnet ostili
// ---------------------------------------------------------------------------
//
// Punto di osservazione: driver di rete, in ricezione. Da qui due vantaggi: nessuna
// allocazione e nessun percorso nel kernel, quindi il drop e' a costo ~null. Il
// rovescio e' che questo e' XDP in *generic mode* (vedi internal/xdp), che si inserisce
// nel percorso software e non in quello hardware del driver.
//
// Bounds checking: in BPF non esiste la segnalazione di errori. Ogni dereferenziatura
// deve essere preceduta da un confronto esplicito con data_end, altrimenti il verifier
// rifiuta il programma. Il pattern e' sempre lo stesso: calcolare il puntatore
// all'elemento successivo e verificare che non superi data_end PRIMA di leggerlo.
SEC("xdp")
int xdp_shield(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Header Ethernet: 14 byte (mac dst, mac src, ethertype).
    // VLAN: ogni tag 802.1Q/802.1ad aggiunge 4 byte. Senza unwrap tutto il traffico
    // su LAN taggate (aziendale tipica) passava senza alcun controllo. Si scartano fino
    // a DUE tag (QinQ): un attaccante che incapsula il poisoning in un doppio tag non
    // aggira il filtro. Piu' di due tag restano PASS (non esiste su una workstation).
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS; // pacchetto troncato: lascialo allo stack
    __u16 proto = bpf_ntohs(eth->h_proto);
    void *nh = (void *)(eth + 1);
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (proto != ETH_P_8021Q && proto != ETH_P_8021AD)
            break;
        struct vlan_hdr *vh = nh;
        if ((void *)(vh + 1) > data_end)
            return XDP_PASS;
        proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
        nh = (void *)(vh + 1);
    }

    // IPv6: stessi protocolli di poisoning (mDNS ff02::fb, LLMNR ff02::1:3, Responder
    // risponde anche su v6). Si attraversano fino a MAX_V6_EXT extension header noti (hop-by-hop,
    // routing, destination options, fragment (solo primo frammento), AH) per arrivare all'UDP: prima
    // un pacchetto con una extension header passava senza controllo (aggirabile di proposito, revisione
    // 2026-11-05). ESP, header sconosciuti, catene piu' lunghe del limite o frammenti non-primi: PASS
    // (non si puo' leggere l'header UDP). Niente blocco subnet su v6.
    if (proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6 = nh;
        if ((void *)(ip6 + 1) > data_end)
            return XDP_PASS;
        __u8 nexthdr = ip6->nexthdr;
        void *cur = (void *)(ip6 + 1);
#pragma unroll
        for (int i = 0; i < MAX_V6_EXT; i++) {
            if (nexthdr == IPPROTO_UDP || nexthdr == IPPROTO_TCP)
                break;
            struct ipv6_opt_hdr *eh = cur;
            if ((void *)(eh + 1) > data_end)
                return XDP_PASS;
            if (nexthdr == 0 || nexthdr == 43 || nexthdr == 60) {
                // hop-by-hop, routing, destination options: (hdrlen + 1) * 8 byte
                cur += ((__u32)eh->hdrlen + 1) * 8;
                nexthdr = eh->nexthdr;
            } else if (nexthdr == 44) {
                // fragment header: 8 byte fissi; offset nei 13 bit alti del campo a 16 bit
                struct frag_hdr *fh = cur;
                if ((void *)(fh + 1) > data_end)
                    return XDP_PASS;
                if (bpf_ntohs(fh->frag_off) & 0xFFF8)
                    return XDP_PASS; // frammento non-primo: niente header UDP
                cur += 8;
                nexthdr = fh->nexthdr;
            } else if (nexthdr == 51) {
                // authentication header: (hdrlen + 2) * 4 byte
                cur += ((__u32)eh->hdrlen + 2) * 4;
                nexthdr = eh->nexthdr;
            } else {
                return XDP_PASS; // ESP (cifrato), header sconosciuto o protocollo non UDP/TCP
            }
        }
        if (nexthdr == IPPROTO_TCP) {
            __u8 *tcp6 = cur;
            if ((void *)(tcp6 + 14) > data_end) // header spezzato apposta per nascondere porta e flag
                return setting(SETTING_INBOUND, 0) ? XDP_DROP : XDP_PASS;
            if (tcp6[13] & (TCP_FLAG_ACK | TCP_FLAG_RST))
                return XDP_PASS;
            struct inbound_key k6 = {};
            __builtin_memcpy(k6.addr, &ip6->saddr, 16);
            k6.port = ((__u16)tcp6[2] << 8) | tcp6[3];
            return drop_inbound(&k6, eth) ? XDP_DROP : XDP_PASS;
        }
        if (nexthdr != IPPROTO_UDP) // catena oltre il limite: con il blocco attivo non deve essere una scappatoia
            return setting(SETTING_INBOUND, 0) ? XDP_DROP : XDP_PASS;
        if (!setting(SETTING_POISON, 1))
            return XDP_PASS;
        struct udphdr *udp6 = cur;
        if ((void *)(udp6 + 1) > data_end)
            return XDP_PASS;
        if (is_poison_port(bpf_ntohs(udp6->source), bpf_ntohs(udp6->dest))) {
            count_v6_drop();
            count_drop6(&ip6->saddr);
            return XDP_DROP;
        }
        return XDP_PASS;
    }
    if (proto != ETH_P_IP)
        return XDP_PASS; // ARP/PPPoE: niente da fare qui

    // Header IP: variabile (20 + opzioni). Pacchetti troncati o malformi
    // passano oltre e li gestira' il kernel.
    struct iphdr *ip = nh;
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // -- Drop dei protocolli di poisoning -------------------------------------------------
    // LLMNR (5355), mDNS (5353), NBT-NS (137), NetBIOS-DGM (138).
    if (ip->protocol == IPPROTO_UDP && setting(SETTING_POISON, 1)) {
        // Solo i frammenti NON primi (offset > 0) non contengono l'header UDP: li' sport/dport
        // sarebbero payload a caso (falso drop o mancato drop), quindi si salta il check L4.
        // Il PRIMO frammento (offset 0, anche con MF=1) ha l'header UDP e va ispezionato:
        // una risposta di poisoning frammentata di proposito altrimenti passerebbe (ZS-001).
        // frag_off in network order: 0x4000 DF, 0x2000 MF, 0x1FFF offset. Si maschera SOLO
        // l'offset (0x1FFF); la maschera 0x3FFF, usata prima, includeva MF e saltava il primo frammento.
        __u16 frag = bpf_ntohs(ip->frag_off);
        if ((frag & 0x1FFF) == 0) {
            __u32 ihl = ip->ihl * 4; // IHL e' espresso in word da 32 bit
            if (ihl >= sizeof(*ip)) { // header senza opzioni o piu': non puo' andare in underflow
                struct udphdr *udp = (void *)ip + ihl;
                if ((void *)(udp + 1) <= data_end) { // 8 byte: sport + dport + len + checksum
                    __u16 sport = bpf_ntohs(udp->source);
                    __u16 dport = bpf_ntohs(udp->dest);

                    // FIX: si controllano SIA sport SIA dport. La risposta avvelenata
                    // di Responder/Inveigh viaggia con sport=5355 e dport effimera:
                    // guardare solo dport intercettava le query altrui, non l'attacco.
                    if (is_poison_port(sport, dport)) {
                        // Radar eBPF: conta il drop per IP sorgente prima di scartare.
                        // saddr copiato grezzo: la chiave resta in network order.
                        __u32 src;
                        __builtin_memcpy(&src, &ip->saddr, 4);
                        count_drop(src, 0);
                        return XDP_DROP;
                    }
                }
            }
        }
    }

    // -- Drop delle subnet ostili --------------------------------------------------------
    // Lookup a /32: con la LPM una ricerca a /32 trova anche le entry piu' corte,
    // quindi basta inserire /24 e interrogare con /32.
    struct lpm_key key = { .prefixlen = 32 };
    // __be32 -> 4 byte grezzi = network byte order, l'ordine atteso dalla trie.
    // Non usare bpf_ntohl qui: la chiave deve restare in network order.
    __builtin_memcpy(key.addr, &ip->saddr, 4);

    __u32 *blocked = bpf_map_lookup_elem(&infected_subnets, &key);
    if (blocked && *blocked == 1) {
        // Radar eBPF: anche i drop da subnet alimentano le statistiche.
        __u32 src;
        __builtin_memcpy(&src, &ip->saddr, 4);
        count_drop(src, 1);
        return XDP_DROP;
    }

    // -- Sonde TCP (scansione di porte) ---------------------------------------------------
    // Pacchetto senza ACK e senza RST = qualcuno di fuori che bussa: SYN, ma anche FIN/NULL/XMAS. Le risposte alle
    // connessioni aperte da questo PC hanno sempre ACK o RST, quindi navigare non conta. Solo primo frammento.
    if (ip->protocol == IPPROTO_TCP && (bpf_ntohs(ip->frag_off) & 0x1FFF) == 0) {
        __u32 ihl = ip->ihl * 4;
        if (ihl >= sizeof(*ip)) {
            __u8 *tcp = (void *)ip + ihl;
            if ((void *)(tcp + 14) > data_end) // header spezzato apposta per nascondere porta e flag
                return setting(SETTING_INBOUND, 0) ? XDP_DROP : XDP_PASS;
            if (!(tcp[13] & (TCP_FLAG_ACK | TCP_FLAG_RST))) {
                struct inbound_key k4 = {};
                k4.addr[10] = k4.addr[11] = 0xff;
                __builtin_memcpy(k4.addr + 12, &ip->saddr, 4);
                k4.port = ((__u16)tcp[2] << 8) | tcp[3];
                __u32 src;
                __builtin_memcpy(&src, &ip->saddr, 4);
                count_probe(src, k4.port, eth); // prima del blocco: una scansione si segnala anche se viene fermata
                if (drop_inbound(&k4, eth))
                    return XDP_DROP;
            }
        }
    }

    // Nota: il drop e' su saddr, quindi scarta il traffico PROVENIENTE dalle subnet
    // bloccate, risposte comprese. Dopo una compromissione di rete l'attaccante e' gia'
    // nella tua stessa LAN, quindi questa regola non lo raggiunge: serve a filtrare
    // scansioni da reti note, non a fermare un host interno.
    return XDP_PASS;
}

// ---------------------------------------------------------------------------
// 2. LSM: isolamento dei segreti
// ---------------------------------------------------------------------------
//
// lsm/file_open viene chiamato dal kernel per ogni open() di tutto il sistema:
// systemd, dbus, container, tutto. Il costo percorso e' UNA lookup in una hash map
// da 8 byte, trascurabile.
//
// Regola implementata: "un file e' segreto se e' in protected_files; puo' aprirlo solo
// il binario la cui immagine eseguibile e' in allowed_exes per la stessa regola".
//
// Perche' exe_file e non comm: `comm` e' il nome del thread e puo' essere cambiato da
// QUALSIASI processo senza privilegi con prctl(PR_SET_NAME). exe_file e' l'inode
// dell'immagine eseguibile, che un processo utente non puo' spoofare.
//
// Limite noto e strutturale: i binari in whitelist sono lettori di file con opzioni
// controllate dall'utente. `git hash-object ~/.kube/config` apre quel file con
// exe_file=/usr/bin/git, che e' in whitelist: la verifica regge, ma "chi apre" e'
// scelto da chiunque passi per git o aws. Non e' un bug implementabile via patch:
// e' una conseguenza di mettere in whitelist binari che leggono file.
SEC("lsm/file_open")
int BPF_PROG(zt_file_open, struct file *file) {
    // Il file che sta per essere aperto (serve prima del check f_mode perche'
    // il flag deny_write e' codificato nel valore della mappa: vedi sotto).
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0; // impossibile in pratica: fail-open

    // Chiave del file target. i_sb->s_dev e' il device del superblocco: corrisponde
    // a st_dev in userspace su ext4/xfs, ma DIVERGE su btrfs (subvolume) e overlayfs
    // (Docker). Su questi filesystem la chiave non matcha e la protezione e' silenziosamente
    // inerte. Se stai su Docker o btrfs, verifica con il test 1 di TESTING.md.
    struct file_key fk = {};
    fk.ino = BPF_CORE_READ(inode, i_ino);
    fk.dev = BPF_CORE_READ(inode, i_sb, s_dev);

    __u32 *rp = bpf_map_lookup_elem(&protected_files, &fk);
    if (!rp)
        return 0; // file non protetto: percorso caldo, esce subito
    // Valore: bit31 = deny_write della regola, bit0-30 = id regola.
    // Cosi' niente nuova mappa: una lookup sola resta una lookup sola.
    if (*rp & PROT_DIR)
        return 0; // elencare ~/.ssh resta libero: la cartella e' in mappa solo per non poterla rinominare
    __u32 rule = *rp & RULE_ID_MASK;
    int deny_write = (*rp >> 31) & 1;

    // Write-only open: passa, A MENO che la regola abbia deny_write.
    // Default (deny_write=0): creazione chiavi e backup funzionano.
    // Con deny_write=1: la scrittura passa dalla stessa whitelist della lettura: un programma
    // NON autorizzato per questa regola (ssh-keygen, un backup, anche root) viene negato; uno
    // autorizzato scrive normalmente. Non e' "nessuno scrive": e' "scrive solo chi puo' leggere".
    // Usalo solo su segreti che non cambiano mai (es. root CA offline).
    // FIX: O_TRUNC non passa piu' come semplice scrittura: svuotare la chiave e'
    // un wipe, non un backup. Va in whitelist come la lettura.
    fmode_t fmode = BPF_CORE_READ(file, f_mode);
    unsigned int fflags = BPF_CORE_READ(file, f_flags);
    if (!(fmode & FMODE_READ) && !(fflags & O_TRUNC) && !deny_write)
        return 0;

    // -- Identita' del processo chiamante -------------------------------------------------
    // exe_file e' l'immagine eseguibile del processo (per uno script e' l'interprete).
    // Lettura a stadi con null-check: il verifier rifiuta la catena singola
    // task->mm->exe_file->f_inode e i kernel thread hanno mm=NULL.
    // Senza stadi, rischio di reject al load o fault su thread kernel.
    // Helper condiviso con unlink/rename qui sotto: stessa whitelist, stesso audit.
    return check_access(fk, rule);
}

// mark_touch: ricorda che questo processo ha appena letto un segreto (vedi `touched`). Costa una update, e si
// arriva qui solo per i file protetti: il percorso caldo degli altri open non cambia.
static __always_inline void mark_touch(__u32 rule) {
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct touch t = {};
    t.ts = bpf_ktime_get_ns();
    t.rule = rule;
    bpf_map_update_elem(&touched, &tgid, &t, BPF_ANY);
}

// rule_enforced: la modalita' della singola regola, se impostata, sovrascrive quella globale.
static __always_inline __u32 rule_enforced(__u32 rule) {
    __u32 enforce = setting(SETTING_ENFORCE, 1);
    __u32 rkey = rule;
    __u32 *rmode = bpf_map_lookup_elem(&rule_modes, &rkey);
    if (rmode) {
        if (*rmode == RULE_MODE_AUDIT)
            enforce = 0;
        else if (*rmode == RULE_MODE_ENFORCE)
            enforce = 1;
    }
    return enforce;
}

// emit_audit: reserve + submit, cosi' con il buffer pieno non si scrive nulla e non si blocca mai.
static __always_inline void emit_audit(__u32 rule, __u64 ino, __u32 action, __u64 exe_ino, __u64 exe_dev) {
    struct audit_event *event = bpf_ringbuf_reserve(&audit_logs, sizeof(*event), 0);
    if (!event)
        return;
    event->pid = bpf_get_current_pid_tgid() >> 32; // i bit alti sono il tgid
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    event->rule = rule;
    event->ino = ino;
    event->action = action; // bit0: 1 = bloccato; bit1: libreria
    event->pad = 0;
    event->exe_ino = exe_ino;
    event->exe_dev = exe_dev;
    bpf_ringbuf_submit(event, 0);
}

// check_access: cuore comune di file_open/unlink/rename. 0 = consenti,
// -EACCES = nega in enforce (in audit logga e consente).
// NOTA (io_uring): le open via IORING_OP_OPENAT girano in un worker il cui mm
// puo' essere NULL o diverso dal richiedente. Un worker senza mm passa in
// fail-open (accesso consentito + nessun evento): falso NEGATIVO mirato,
// preferito al falso positivo di blocco (tool legittimi con EACCES inspiegabile).
//
// NOTA (uid): non c'e' un controllo sull'uid del chiamante, di proposito. Il demone
// gira come root e l'hook e' globale, quindi anche root e' vincolato. Effetto
// collaterale: se un binario legittimo non finisce in whitelist, nemmeno root
// riesce piu' a leggere quel file (backup, rsync, recovery).
static __always_inline int check_access(struct file_key fk, __u32 rule) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task)
        return 0;
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (!mm)
        return 0; // kernel thread / io_uring worker senza mm: fail-open, non blocco
    struct file *exe_file = BPF_CORE_READ(mm, exe_file);
    if (!exe_file)
        return 0;
    struct inode *exe = BPF_CORE_READ(exe_file, f_inode);
    __u64 exe_ino = 0, exe_dev = 0;
    if (exe) {
        struct allow_key ak = {};
        ak.ino = BPF_CORE_READ(exe, i_ino);
        ak.dev = BPF_CORE_READ(exe, i_sb, s_dev);
        ak.rule = rule; // la stessa chiave privata puo' valere solo per regole diverse
        if (bpf_map_lookup_elem(&allowed_exes, &ak)) {
            mark_touch(rule);
            return 0; // binario autorizzato per questa regola
        }
        exe_ino = ak.ino;
        exe_dev = ak.dev;
    }

    // -- Audit + decisione ----------------------------------------------------------------
    __u32 enforce = rule_enforced(rule);
    emit_audit(rule, fk.ino, enforce ? 1 : 0, exe_ino, exe_dev);

    if (!enforce)
        mark_touch(rule); // in audit il processo legge davvero il segreto: anche lui e' da seguire
    // In audit si restituisce 0: l'accesso passa e l'utente non se ne accorge.
    // In enforce si nega. Gli open write-only passano salvo deny_write=1
    // (vedi testa funzione): creazione chiavi e backup funzionano di default.
    return enforce ? -EACCES : 0;
}
// ---------------------------------------------------------------------------
// 3. LSM: anti-cancellazione e anti-rename dei segreti
// ---------------------------------------------------------------------------
//
// Ransomware e wiper non leggono: cifrano altrove, poi unlink/rename
// dell'originale. Senza questi hook la protezione dei segreti copriva solo
// la lettura. Ora unlink e rename di un file protetto passano dalla stessa
// whitelist di file_open: `rm ~/.ssh/id_ed25519` da shell non whitelistata
// viene negato in enforce.
//
// Anche le cartelle che contengono segreti sono in mappa (PROT_DIR): rinominarne una porterebbe i file fuori
// dai percorsi della regola. La rmdir non serve coprirla: riesce solo su cartelle vuote.
SEC("lsm/inode_unlink")
int BPF_PROG(zt_file_unlink, struct inode *dir, struct dentry *dentry) {
    struct inode *victim = BPF_CORE_READ(dentry, d_inode);
    if (!victim)
        return 0;
    struct file_key fk = {};
    fk.ino = BPF_CORE_READ(victim, i_ino);
    fk.dev = BPF_CORE_READ(victim, i_sb, s_dev);
    __u32 *rp = bpf_map_lookup_elem(&protected_files, &fk);
    if (!rp)
        return 0;
    return check_access(fk, *rp & RULE_ID_MASK);
}

// Creare un hard link a un file protetto con un altro nome: il file resterebbe leggibile dall'alias se il nome originale
// sparisce (un programma autorizzato lo cancella o lo rimpiazza) e il rescan lo toglie dalla mappa. Si nega la creazione del
// link con la stessa whitelist delle altre operazioni: `ln ~/.ssh/id_ed25519 /tmp/x` da un programma non autorizzato
// viene negato in enforce. old_dentry e' il file esistente, new_dentry il nome da creare.
SEC("lsm/inode_link")
int BPF_PROG(zt_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry) {
    struct inode *victim = BPF_CORE_READ(old_dentry, d_inode);
    if (!victim)
        return 0;
    struct file_key fk = {};
    fk.ino = BPF_CORE_READ(victim, i_ino);
    fk.dev = BPF_CORE_READ(victim, i_sb, s_dev);
    __u32 *rp = bpf_map_lookup_elem(&protected_files, &fk);
    if (!rp)
        return 0;
    return check_access(fk, *rp & RULE_ID_MASK);
}

SEC("lsm/inode_rename")
int BPF_PROG(zt_file_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry) {
    struct file_key fk = {};
    __u32 *rp;

    struct inode *victim = BPF_CORE_READ(old_dentry, d_inode);
    if (victim) {
        fk.ino = BPF_CORE_READ(victim, i_ino);
        fk.dev = BPF_CORE_READ(victim, i_sb, s_dev);
        rp = bpf_map_lookup_elem(&protected_files, &fk);
        if (rp) {
            // Il sorgente e' protetto: se NON e' autorizzato si nega subito. Se lo e' NON si esce:
            // la destinazione puo' appartenere a un'altra regola (ZS-005, revisione 2026-11-05), per
            // cui il processo potrebbe non essere autorizzato. Prima qui c'era `return check_access(...)`
            // e un rename A -> B passava con il solo permesso per A.
            int ret = check_access(fk, *rp & RULE_ID_MASK);
            if (ret)
                return ret;
        }
    }

    // FIX: anche la DESTINAZIONE. `mv junk ~/.ssh/id_ed25519` sostituisce il
    // segreto (il vecchio inode viene sganciato) senza passare da inode_unlink.
    // new_dentry->d_inode e' non-NULL solo se il target esiste gia'. Ha il suo controllo indipendente:
    // identita' e regola della destinazione, autorizzazione del processo per QUELLA regola.
    struct inode *target = BPF_CORE_READ(new_dentry, d_inode);
    if (!target)
        return 0;
    fk.ino = BPF_CORE_READ(target, i_ino);
    fk.dev = BPF_CORE_READ(target, i_sb, s_dev);
    rp = bpf_map_lookup_elem(&protected_files, &fk);
    if (!rp)
        return 0;
    return check_access(fk, *rp & RULE_ID_MASK);
}

// truncate(2)/ftruncate(2) su un segreto: stesso wipe di O_TRUNC ma senza open
// in scrittura con flag. path_truncate copre truncate(2) (e ftruncate sui kernel
// < 6.2). Dal 6.2 ftruncate(fd) passa da security_file_truncate: un processo che ha
// aperto un segreto in sola scrittura (consentito, senza deny_write) potrebbe
// azzerarlo con ftruncate. Per questo c'e' anche lsm/file_truncate (sotto).
SEC("lsm/path_truncate")
int BPF_PROG(zt_path_truncate, const struct path *path) {
    struct inode *victim = BPF_CORE_READ(path, dentry, d_inode);
    if (!victim)
        return 0;
    struct file_key fk = {};
    fk.ino = BPF_CORE_READ(victim, i_ino);
    fk.dev = BPF_CORE_READ(victim, i_sb, s_dev);
    __u32 *rp = bpf_map_lookup_elem(&protected_files, &fk);
    if (!rp)
        return 0;
    return check_access(fk, *rp & RULE_ID_MASK);
}

// ftruncate(2) su un fd gia' aperto (kernel >= 6.2). OPZIONALE: sui kernel che non hanno
// security_file_truncate il simbolo bpf_lsm_file_truncate non esiste e il programma non si
// carica; bpf/load.go lo esclude prima del caricamento. Stessa regola di path_truncate.
SEC("lsm/file_truncate")
int BPF_PROG(zt_file_truncate, struct file *file) {
    struct inode *victim = BPF_CORE_READ(file, f_inode);
    if (!victim)
        return 0;
    struct file_key fk = {};
    fk.ino = BPF_CORE_READ(victim, i_ino);
    fk.dev = BPF_CORE_READ(victim, i_sb, s_dev);
    __u32 *rp = bpf_map_lookup_elem(&protected_files, &fk);
    if (!rp)
        return 0;
    return check_access(fk, *rp & RULE_ID_MASK);
}

// ---------------------------------------------------------------------------
// 3b. LSM: niente codice di altri dentro i programmi autorizzati
// ---------------------------------------------------------------------------
//
// La whitelist riconosce il programma, non cio' che ci gira dentro: con LD_PRELOAD (o `ssh -I lib.so`) il codice di
// chiunque diventava "ssh" e leggeva le chiavi. Un programma autorizzato non puo' mappare come eseguibile un file che
// non e' di root. Le librerie di sistema sono di root, quindi il percorso caldo esce al secondo controllo.
// Limite: codice in memoria anonima (JIT) e ptrace non passano di qui.
SEC("lsm/mmap_file")
int BPF_PROG(zt_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags) {
    if (!file || !(prot & PROT_EXEC_BIT))
        return 0;
    if (BPF_CORE_READ(file, f_inode, i_uid.val) == 0)
        return 0;
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task)
        return 0;
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (!mm)
        return 0;
    struct file *exe_file = BPF_CORE_READ(mm, exe_file);
    if (!exe_file)
        return 0;
    struct inode *exe = BPF_CORE_READ(exe_file, f_inode);
    if (!exe)
        return 0;
    struct file_key ek = {};
    ek.ino = BPF_CORE_READ(exe, i_ino);
    ek.dev = BPF_CORE_READ(exe, i_sb, s_dev);
    __u32 *rule = bpf_map_lookup_elem(&guarded_exes, &ek);
    if (!rule)
        return 0;
    __u32 enforce = rule_enforced(*rule);
    emit_audit(*rule, BPF_CORE_READ(file, f_inode, i_ino), ACTION_LIB | (enforce ? 1 : 0), ek.ino, ek.dev);
    return enforce ? -EACCES : 0;
}

// ---------------------------------------------------------------------------
// 4. LSM: connessioni in uscita di chi ha toccato un segreto (solo audit)
// ---------------------------------------------------------------------------
//
// Restituisce SEMPRE 0: non nega mai una connessione. E' un registro per capire "chi manda dove" dopo aver
// letto un segreto, non un firewall. La prima volta che una coppia (programma, destinazione) compare la
// segnala userspace; qui si filtra solo cio' che non serve a niente (loopback, famiglie diverse da IP).
SEC("lsm/socket_connect")
int BPF_PROG(zt_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct touch *t = bpf_map_lookup_elem(&touched, &tgid);
    if (!t)
        return 0; // percorso caldo: quasi ogni connect() esce qui con una lookup
    if (bpf_ktime_get_ns() - t->ts > EGRESS_WINDOW_NS)
        return 0;

    __u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family);
    if (family != AF_INET && family != AF_INET6)
        return 0; // AF_UNIX e il resto: niente rete

    struct egress_event *e = bpf_ringbuf_reserve(&egress_logs, sizeof(*e), 0);
    if (!e)
        return 0; // pieno: si perde l'evento, mai il sistema
    __builtin_memset(e, 0, sizeof(*e));
    e->pid = tgid;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->rule = t->rule;
    e->family = family;

    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        if (addrlen < (int)sizeof(sin)) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }
        bpf_probe_read_kernel(&sin, sizeof(sin), address);
        if ((sin.sin_addr.s_addr & 0xff) == 127) { // 127.0.0.0/8 (primo byte in network order)
            bpf_ringbuf_discard(e, 0);
            return 0;
        }
        e->port = sin.sin_port;
        __builtin_memcpy(e->addr, &sin.sin_addr.s_addr, 4);
    } else {
        struct sockaddr_in6 sin6 = {};
        if (addrlen < (int)sizeof(sin6)) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }
        bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
        __u8 *a = sin6.sin6_addr.in6_u.u6_addr8;
        int loop = 1;
#pragma unroll
        for (int i = 0; i < 15; i++)
            if (a[i] != 0)
                loop = 0;
        if (loop && a[15] == 1) { // ::1
            bpf_ringbuf_discard(e, 0);
            return 0;
        }
        e->port = sin6.sin6_port;
        __builtin_memcpy(e->addr, a, 16);
    }

    // Identita' del binario (come in check_access): serve a risalire al percorso se il processo e' gia' uscito.
    struct task_struct *task = bpf_get_current_task_btf();
    if (task) {
        struct mm_struct *mm = BPF_CORE_READ(task, mm);
        if (mm) {
            struct file *exe_file = BPF_CORE_READ(mm, exe_file);
            if (exe_file) {
                struct inode *exe = BPF_CORE_READ(exe_file, f_inode);
                if (exe) {
                    e->exe_ino = BPF_CORE_READ(exe, i_ino);
                    e->exe_dev = BPF_CORE_READ(exe, i_sb, s_dev);
                }
            }
        }
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}
