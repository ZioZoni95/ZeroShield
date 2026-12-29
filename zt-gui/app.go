// Copyright (c) 2026 ZioZoni95
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gen2brain/beeep"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"zt-shield/pkg/ipc"
	"zt-shield/pkg/rules"
	"zt-shield/pkg/svc"
)

// App struct: backend GUI sopra lo stesso socket IPC della TUI.
// Nessun privilegio qui: legge stato/eventi, non tocca eBPF né mappe.
type App struct {
	ctx  context.Context
	once sync.Once // le sottoscrizioni al demone partono una volta sola (vedi FrontendReady)
}

// NewApp creates a new App application struct
func NewApp() *App {
	return &App{}
}

// startup salva il contesto. Le sottoscrizioni al demone NON partono qui: partono quando la pagina ha registrato i suoi
// ascoltatori (FrontendReady). Il demone rilegge lo storico appena qualcuno si collega; se la GUI si collegava prima
// che la pagina fosse pronta, gli eventi riletti andavano persi (visto il 2026-11-25: allarme canary notificato
// dall'icona, GUI aperta 28 secondi dopo, tabella Eventi vuota). Dopo 10 s partono comunque (frontend vecchio, dev).
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	time.AfterFunc(10*time.Second, a.begin)
}

// FrontendReady: la pagina ha registrato gli ascoltatori; da qui in poi gli eventi del demone (anche quelli riletti
// dallo storico) arrivano a qualcuno. Idempotente.
func (a *App) FrontendReady() { a.begin() }

func (a *App) begin() { a.once.Do(a.run) }

// run lancia i poll verso il demone: stato ogni 2s + stream eventi live.
// Se il demone non gira, il frontend riceve errori e mostra la diagnosi.
func (a *App) run() {
	ctx := a.ctx

	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		push := func() {
			st, err := ipc.GetStatus()
			if err != nil {
				runtime.EventsEmit(a.ctx, "shield:status-error", err.Error())
				return
			}
			runtime.EventsEmit(a.ctx, "shield:status", st)
		}
		push()
		for range ticker.C {
			select {
			case <-ctx.Done():
				return
			default:
			}
			push()
		}
	}()

	go func() {
		// Notifiche desktop sui blocchi (non sugli audit: troppo rumore).
		// Throttle 1/10s con conteggio soppressi: senza, un flood di open()
		// riempie il centro notifiche come riempiva i log prima del rate-limit.
		var last time.Time
		suppressed := 0
		notify := func(ev ipc.WireEvent) {
			// Segnali dalla rete: pochi per costruzione (netwatch li limita), senza freno.
			if title, ok := ev.NetNotice(); ok {
				_ = beeep.Notify(title, notifyText(ev.Dest)+" "+notifyText(ev.Detail), "")
				return
			}
			if ev.Replay || ev.Action != "blocked" {
				return
			}
			now := time.Now()
			if now.Sub(last) < 10*time.Second {
				suppressed++
				return
			}
			// notifyText: exe scelto dal processo osservato; i server di notifica
			// con body-markup interpretano <a href>/<img>, quindi escape HTML.
			msg := fmt.Sprintf("%s (pid %d) negato su %s", notifyText(ev.Exe), ev.PID, notifyText(ev.Rule))
			if suppressed > 0 {
				msg += fmt.Sprintf(" (+%d altri)", suppressed)
				suppressed = 0
			}
			last = now
			// Errore ignorato: su server senza notify-send non c'e' centro
			// notifiche, la tabella Eventi resta la fonte primaria.
			_ = beeep.Notify("ZeroShield — accesso bloccato", msg, "")
		}
		for {
			err := ipc.Subscribe(ctx, func(ev ipc.WireEvent) {
				runtime.EventsEmit(a.ctx, "shield:event", ev)
				notify(ev)
			})
			if ctx.Err() != nil {
				return
			}
			// Demone assente: riprova ogni 3s senza morire.
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			_ = err
		}
	}()

	// Canary: stesso retry, evento dedicato + notifica desktop sempre
	// (anche in audit: un tocco esca merita attenzione anche solo loggato).
	go func() {
		for {
			err := ipc.SubscribeCanary(ctx, func(al ipc.CanaryAlert) {
				runtime.EventsEmit(a.ctx, "shield:canary", al)
				if al.Replay {
					return
				}
				title := "ZeroShield — esca canary toccata"
				if al.Action != "killed" {
					title += " (audit)"
				}
				_ = beeep.Notify(title,
					fmt.Sprintf("pid %d (%s) %s %s — %s", al.PID, notifyText(al.Exe), notifyText(al.Kind), notifyText(al.Path), notifyText(al.Reason)), "")
			})
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			_ = err
		}
	}()
}

// GetStatus per il primo paint sincrono (poi arrivano gli eventi push).
func (a *App) GetStatus() (ipc.Status, error) {
	return ipc.GetStatus()
}

// Version e' la versione del binario, valorizzata dal build (non scritta a mano nel JS).
func (a *App) Version() string {
	return version
}

// SocketPath dice al frontend dove guarda (debug finestre offline).
func (a *App) SocketPath() string {
	return ipc.SocketPath
}

// ServiceState per la UI: active/inactive/missing/unknown. Mai root richiesto.
func (a *App) ServiceState() string {
	return svc.State()
}

// ServiceInstall esegue install_service.sh via pkexec (dialogo di sistema).
// Dopo l'installazione il servizio parte in audit: mai enforce di default.
func (a *App) ServiceInstall() error {
	return svc.Install(svc.CurrentUser(), "home")
}

// ServiceInstallAs come sopra ma con utente e profilo espliciti (wizard).
func (a *App) ServiceInstallAs(user, profile string) error {
	if profile == "" {
		profile = "home"
	}
	return svc.Install(user, profile)
}

// ServiceStart abilita+avvia via pkexec (dialogo di sistema, mai password nostre).
func (a *App) ServiceStart() error {
	return svc.Start()
}

// TrayEnabled: l'icona nella barra parte da sola a ogni sessione?
func (a *App) TrayEnabled() bool {
	return svc.TrayEnabled()
}

// SetTrayEnabled accende o spegne l'icona nella barra (servizio utente, senza password).
func (a *App) SetTrayEnabled(on bool) error {
	return svc.SetTrayEnabled(on)
}

// BootEnabled: il demone parte da solo all'accensione?
func (a *App) BootEnabled() bool {
	return svc.BootEnabled()
}

// SetBootEnabled attiva/disattiva l'avvio all'accensione (pkexec, dialogo di sistema).
func (a *App) SetBootEnabled(on bool) error {
	return svc.SetBootEnabled(on)
}

// ServiceStop ferma il servizio. La UI deve mostrare l'avviso: protezione spenta.
func (a *App) ServiceStop() error {
	return svc.Stop()
}

// ConfigMode legge mode: dal config di sistema ("" se illeggibile).
func (a *App) ConfigMode() string {
	return svc.ReadMode()
}

// Preflight per l'out-of-box: semafori prerequisiti prima di installare.
func (a *App) Preflight() []svc.Check {
	return svc.Preflight()
}

// SetConfigMode cambia audit|enforce + restart via pkexec. La UI conferma prima:
// enforce con log sporchi blocca i tool legittimi.
func (a *App) SetConfigMode(mode string) error {
	return svc.SetMode(mode)
}

// ConfigText rende il config di sistema (sola lettura qui; la scrittura passa
// da SetConfigMode con auth). Persiste su disco: ogni boot lo rilegge.
func (a *App) ConfigText() string {
	return svc.ReadConfig()
}

// RulesModel: gruppi di segreti, programmi noti e scelte correnti, dal config di sistema.
func (a *App) RulesModel() rules.Model {
	home, _ := os.UserHomeDir()
	return rules.BuildModel(svc.ReadConfig(), home)
}

// CheckProgram dice se un programma (nome o percorso) si puo' autorizzare e, se no, perche'.
func (a *App) CheckProgram(input string) rules.Program {
	home, _ := os.UserHomeDir()
	return rules.Check(home, input)
}

// ApplyRules scrive le scelte nel blocco gestito del config e riavvia il servizio (auth di
// sistema). Il testo risultante e' validato qui e di nuovo dal demone prima di sostituire il file.
func (a *App) ApplyRules(c rules.Choice) error {
	cur := svc.ReadConfig()
	if _, err := os.Stat(svc.ConfigPath); err != nil {
		return fmt.Errorf("config di sistema assente: installa prima il servizio")
	}
	// La scelta delle interfacce non e' di questa schermata: si conserva quella gia' salvata.
	// Stesso discorso per le funzioni accese dalla pagina Funzioni (filtro di rete, canary).
	if have, perr := rules.Parse(cur); perr == nil {
		c.Interface = have.Interface
		c.BlockPoisoning, c.Canary = have.BlockPoisoning, have.Canary
		c.BlockInbound, c.AllowInbound = have.BlockInbound, have.AllowInbound
		c.ExpectEgress = have.ExpectEgress
	}
	next, err := rules.Apply(cur, c)
	if err != nil {
		return err
	}
	if err := rules.Validate(next); err != nil {
		return fmt.Errorf("il demone rifiuterebbe questa configurazione: %w", err)
	}
	return svc.ApplyConfig(next)
}

// ApplyInterfaces salva le interfacce su cui filtrare (vuoto = automatica) e riavvia il servizio (auth di
// sistema). Le altre scelte (regole, modalita') restano com'erano.
// ProfileExport: esito dell'esportazione del profilo condivisibile.
type ProfileExport struct {
	Path      string   `json:"path"`      // dove e' stato scritto
	Left      []string `json:"left"`      // cio' che non si esporta e perche'
	Cancelled bool     `json:"cancelled"` // l'utente ha chiuso la finestra di salvataggio
}

// ExportProfile scrive le scelte della GUI in un file da portare su un'altra macchina (utente, interfaccia, VPN e
// percorsi nelle cartelle di un utente restano fuori). Non serve nessun privilegio.
func (a *App) ExportProfile(name, note string) (ProfileExport, error) {
	if _, err := os.Stat(svc.ConfigPath); err != nil {
		return ProfileExport{}, fmt.Errorf("config di sistema assente: installa prima il servizio")
	}
	data, left, err := rules.Export(svc.ReadConfig(), rules.ExportOptions{Name: name, Note: note, Version: version, Now: time.Now()})
	if err != nil {
		return ProfileExport{}, err
	}
	home, _ := os.UserHomeDir()
	p, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title: "Salva il profilo", DefaultDirectory: home, DefaultFilename: "zeroshield-profilo.yaml",
		Filters: []runtime.FileFilter{{DisplayName: "Profilo ZeroShield (*.yaml)", Pattern: "*.yaml;*.yml"}},
	})
	if err != nil {
		return ProfileExport{}, err
	}
	if p == "" {
		return ProfileExport{Cancelled: true, Left: left}, nil
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return ProfileExport{}, err
	}
	return ProfileExport{Path: p, Left: left}, nil
}

// ChooseProfile apre il selettore di file per scegliere un profilo da importare ("" se l'utente annulla).
func (a *App) ChooseProfile() (string, error) {
	home, _ := os.UserHomeDir()
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Scegli il profilo da importare", DefaultDirectory: home,
		Filters: []runtime.FileFilter{{DisplayName: "Profilo ZeroShield (*.yaml)", Pattern: "*.yaml;*.yml"}},
	})
}

// PreviewProfile mostra cosa cambierebbe importando il file. Non scrive niente. L'impronta (sha256) nel risultato
// serve ad ApplyProfile per applicare solo il file che si e' visto.
func (a *App) PreviewProfile(path string, replace, asAudit bool) (rules.ImportResult, error) {
	data, err := rules.ReadProfileFile(path)
	if err != nil {
		return rules.ImportResult{}, err
	}
	return rules.PreviewImport(svc.ReadConfig(), data, rules.ImportOptions{Replace: replace, AsAudit: asAudit})
}

// ApplyProfile importa il profilo (password di sistema, backup, ripristino se il servizio non riparte). Rilegge il
// file e rifiuta se non e' piu' quello dell'anteprima.
func (a *App) ApplyProfile(path, sha string, replace, asAudit bool) error {
	if _, err := os.Stat(svc.ConfigPath); err != nil {
		return fmt.Errorf("config di sistema assente: installa prima il servizio")
	}
	data, err := rules.ReadProfileFile(path)
	if err != nil {
		return err
	}
	next, err := rules.ApplyPlan(svc.ReadConfig(), data, rules.ImportOptions{Replace: replace, AsAudit: asAudit}, sha)
	if err != nil {
		return err
	}
	return svc.ApplyConfig(next)
}

// HardenPreview mostra cosa cambierebbe harden_system.sh per un profilo (dry-run, senza privilegi).
func (a *App) HardenPreview(profile string) (string, error) {
	return svc.HardenPreview(profile)
}

// HardenApply applica l'hardening del sistema (pkexec). La UI deve aver mostrato prima l'anteprima.
func (a *App) HardenApply(profile string) error {
	return svc.HardenApply(profile)
}

// KillSwitchOn accende il kill-switch VPN (pkexec). Endpoint e tunnel li valida svc.
func (a *App) KillSwitchOn(endpoint, tunnel string) error {
	return svc.KillSwitchOn(endpoint, tunnel, nil)
}

// KillSwitchOff toglie il kill-switch VPN (pkexec).
func (a *App) KillSwitchOff() error {
	return svc.KillSwitchOff()
}

// ApplyFeatures accende o spegne le funzioni della pagina Funzioni: filtro anti-poisoning e canary anti-ransomware
// (con le cartelle delle esche). Scrive il config con config-apply (pkexec): backup, riavvio e ripristino se non riparte.
func (a *App) ApplyFeatures(blockPoisoning bool, canary bool, canaryDirs []string) error {
	cur := svc.ReadConfig()
	if _, err := os.Stat(svc.ConfigPath); err != nil {
		return fmt.Errorf("config di sistema assente: installa prima il servizio")
	}
	have, err := rules.Parse(cur)
	if err != nil {
		return err
	}
	if blockPoisoning {
		have.BlockPoisoning = nil // acceso = default del demone
	} else {
		off := false
		have.BlockPoisoning = &off
	}
	if canary {
		have.Canary = &rules.CanaryChoice{Enabled: true, Dirs: canaryDirs}
	} else {
		have.Canary = nil
	}
	next, err := rules.Apply(cur, have)
	if err != nil {
		return err
	}
	if err := rules.Validate(next); err != nil {
		return fmt.Errorf("il demone rifiuterebbe questa configurazione: %w", err)
	}
	return svc.ApplyConfig(next)
}

// ApplyInbound accende o spegne il blocco delle connessioni TCP in ingresso e salva chi entra lo stesso.
func (a *App) ApplyInbound(block bool, allow []string) error {
	cur := svc.ReadConfig()
	if _, err := os.Stat(svc.ConfigPath); err != nil {
		return fmt.Errorf("config di sistema assente: installa prima il servizio")
	}
	have, err := rules.Parse(cur)
	if err != nil {
		return err
	}
	have.BlockInbound, have.AllowInbound = block, allow
	next, err := rules.Apply(cur, have)
	if err != nil {
		return err
	}
	if err := rules.Validate(next); err != nil {
		return fmt.Errorf("il demone rifiuterebbe questa configurazione: %w", err)
	}
	return svc.ApplyConfig(next)
}

// ApplyEgress salva le uscite previste (programma -> «porta» o «porta@indirizzo»). Solo avvisi, nessun blocco.
func (a *App) ApplyEgress(expect map[string][]string) error {
	cur := svc.ReadConfig()
	if _, err := os.Stat(svc.ConfigPath); err != nil {
		return fmt.Errorf("config di sistema assente: installa prima il servizio")
	}
	have, err := rules.Parse(cur)
	if err != nil {
		return err
	}
	have.ExpectEgress = expect
	next, err := rules.Apply(cur, have)
	if err != nil {
		return err
	}
	if err := rules.Validate(next); err != nil {
		return fmt.Errorf("il demone rifiuterebbe questa configurazione: %w", err)
	}
	return svc.ApplyConfig(next)
}

func (a *App) ApplyInterfaces(names []string) error {
	cur := svc.ReadConfig()
	if _, err := os.Stat(svc.ConfigPath); err != nil {
		return fmt.Errorf("config di sistema assente: installa prima il servizio")
	}
	have, err := rules.Parse(cur)
	if err != nil {
		return err
	}
	have.Interface = strings.Join(names, ",")
	next, err := rules.Apply(cur, have)
	if err != nil {
		return err
	}
	if err := rules.Validate(next); err != nil {
		return fmt.Errorf("il demone rifiuterebbe questa configurazione: %w", err)
	}
	return svc.ApplyConfig(next)
}

// PreviewPaths: cosa proteggerebbe una regola con questi percorsi (file trovati, avvisi, errori).
func (a *App) PreviewPaths(paths []string) rules.PreviewResult {
	home, _ := os.UserHomeDir()
	return rules.Preview(home, paths)
}

// PickPath apre il selettore di file (kind "file") o di cartelle (kind "dir") del sistema. Restituisce
// il percorso relativo alla home se sta li' dentro, altrimenti assoluto; "" se l'utente annulla.
func (a *App) PickPath(kind string) (string, error) {
	home, _ := os.UserHomeDir()
	var p string
	var err error
	if kind == "dir" {
		p, err = runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "Scegli la cartella da proteggere", DefaultDirectory: home})
	} else {
		p, err = runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Scegli il file da proteggere", DefaultDirectory: home})
	}
	if err != nil || p == "" {
		return "", err
	}
	if rel, e := filepath.Rel(home, p); e == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		return rel, nil
	}
	return p, nil
}

// MakeTrusted rende affidabile un programma (copia di root in /usr/local/bin) solo se il
// controllo lo ritiene sensato: la GUI non puo' farlo per shell, interpreti o lettori generici.
func (a *App) MakeTrusted(input string) (rules.Program, error) {
	home, _ := os.UserHomeDir()
	p := rules.Check(home, input)
	if !p.Found || p.Fix == "" {
		return p, fmt.Errorf("questo programma non si può rendere affidabile da qui")
	}
	if err := svc.InstallTrusted(p.Path, p.Name); err != nil {
		return p, err
	}
	return rules.Check(home, "/usr/local/bin/"+p.Name), nil
}

// notifyText rende innocua una stringa esterna per il corpo della notifica:
// niente sequenze di controllo, niente markup interpretato dal notification server.
func notifyText(s string) string { return html.EscapeString(ipc.SafeText(s)) }
