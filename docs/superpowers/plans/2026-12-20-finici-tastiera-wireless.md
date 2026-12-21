# Finisci Tastiera Wireless Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rendere avviabile e utilizzabile l'app Rust Linux che condivide la tastiera fisica di un PC con gli altri PC della LAN tramite quadratino cliccabile e codice di accoppiamento monouso a 6 cifre.

**Architecture:** Si completa il progetto esistente in `<workspace>`: si riparano i difetti del backend bozzetto (task 12), poi si implementano UI e widget (task 13/14 del piano originale) e infine installer/docs (task 15). La libreria di crittografia/rete (task 1-11) resta invariata. Host = PC con tastiera fisica (evdev grab → TLS 1.3 pinned → client); client = PC ricevitore che inietta con uinput.

**Tech Stack:** Rust 2024, eframe/egui 0.35, tokio, evdev, rustls+rcgen (provider `ring`), SPAKE2, postcard, tracing.

**Spec:** `docs/PLAN.md` (design approvato e task 1-15); approvazione conversazione 2026-12-20: approccio A, codice monouso 6 cifre, Linux-only.

## Global Constraints

- Solo Linux, desktop X11/Wayland; tutto il codice resta sulla macchina di sviluppo, build/test su `<build-host>` <build-host-ip> con `CARGO_TARGET_DIR=~/.cache/compila/tastierawireless` e mount `~/mnt/<dev-host>/tw2`.
- Porte: UDP discovery `47820`, TCP sessione TLS `47821`, TCP pairing `47822`.
- Codice pairing: 6 cifre, monouso, TTL 120 s, max 5 tentativi; mai nei log.
- Sicurezza invariata: SPAKE2 + TLS 1.3 mutuo con certificati pinnati per fingerprint SHA-256, nessun fallback; config `0700`/`0600`; nessun segreto nei log.
- UI in italiano, tema scuro; quadratino 64×64 trascinabile, sempre in primo piano (limitsu Wayland documentato).
- A fine lavoro: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` su 122.

## Review Focus

- Discovery che restituisce solo l'annuncio e non l'IP sorgente → l'app si collegherebbe sempre a `127.0.0.1` invece che al PC in LAN. Test: `discover_with_addr_returns_sender_addr`.
- Clic sul quadratino lato client che non invia `FocusRequest` perché il canale comandi viene ricreato. Verifica nel task 3 con smoke test su due PC.
- Tasti premuti quando si cambia PC / si perde la connessione / si scollegata la tastiera → `Release` e `release_all` (già coperto dai test esistenti, non toccare).
- `/dev/uinput` o `/dev/input` non accessibili → regola udev + `NullSink` di fallback (già presente); il README deve spiegarlo.
- Pairing con più host in discovery: la UI deve mostrare la lista con indirizzi e permettere la scelta, non collegarsi a caso.

---

### Task 1: Discovery con indirizzo sorgente

**Files:**
- Modify: `src/discovery.rs`
- Test: `src/discovery.rs` (modulo tests)

**Interfaces:**
- Consumes: `HostAnnounce`, `discover`, `run_responder` (già presenti).
- Produces: `pub async fn discover_with_addr(socket: UdpSocket, target: SocketAddr, timeout: Duration) -> std::io::Result<Vec<(SocketAddr, HostAnnounce)>>`; `discover` resta invariato e può essere implementato riutilizzando il nuovo helper.

- [ ] **Step 1: Test che l'indirizzo sorgente viene restituito**

```rust
#[tokio::test]
async fn discover_with_addr_returns_sender_addr() {
    let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = responder.local_addr().unwrap();
    tokio::spawn(run_responder(responder, || announce("Host", &"a".repeat(64))));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let found = discover_with_addr(client, addr, Duration::from_millis(300)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, addr);
}
```
(riutilizzare l'helper `announce` dei test esistenti; adattare il fingerprint se necessario).

- [ ] **Step 2: `cargo test discovery` su 122 → FAIL** (funzione mancante).
- [ ] **Step 3: Implementare `discover_with_addr`**: stessa logica di `discover` ma `recv_from` restituisce `from`; raccogliere `(from, announce)`, dedupe per fingerprint, filtro `is_valid`. Rifattorizzare `discover` per mappare il risultato ai soli announce.
- [ ] **Step 4: `cargo test discovery` → PASS.**
- [ ] **Step 5: Commit** `git add src/discovery.rs && git commit -m "add discovery with source address"`.

### Task 2: Backend — usare l'IP reale e togliere i duplicati

**Files:**
- Modify: `src/backend.rs`, `tests/e2e_local.rs` se serve
- Test: `src/backend.rs` (modulo tests)

**Interfaces:**
- Consumes: `discover_with_addr` (Task 1), `HostAnnounce`, `BackendEvent`, `UiCommand`.
- Produces: `pub struct HostCandidate { pub addr: SocketAddr, pub announce: HostAnnounce }`; `BackendEvent::HostsFound(Vec<HostCandidate>)`; `resolve_host_addr(config: &Config) -> Option<SocketAddr>` corretto.

- [ ] **Step 1: Test di regressione sull'indirizzo risolto**

```rust
#[tokio::test]
async fn resolve_host_addr_uses_discovered_ip() {
    // responder loopback con fingerprint F; config con host_fingerprint=F e host_addr=None
    // let addr = resolve_host_addr(&config).await.unwrap();
    // assert_eq!(addr.ip(), responder_ip); assert_eq!(addr.port(), 47821);
}
```

- [ ] **Step 2: `cargo test backend` → FAIL.**
- [ ] **Step 3: Implementare**:
  - `resolve_host_addr`: `discover_with_addr` su broadcast `255.255.255.255:47820`, trova per `host_fingerprint`, restituisce `SocketAddr::new(from.ip(), host.session_port)` — **mai** `127.0.0.1` fisso.
  - `find_pairing_host`: stessa cosa, `.retain(|(_, a)| a.pairing)`; 0 host → `PairingFinished{ok:false,"Nessun host in attesa"}`; 1 → `SocketAddr::new(from.ip(), PAIRING_PORT)`; >1 → `BackendEvent::HostsFound(Vec<HostCandidate>)`.
  - `StartClient`: rimuovere la riga che assegna `client_cmd_rx = mpsc::channel::<ClientCmd>(4).1;` (scarta il sender); non riavviare il client se già in esecuzione.
  - Aggiungere `servers_started: bool` nel supervisor: `start_host_servers` una sola volta. Tenere `watcher: Option<JoinHandle<()>>` e fare `abort()` del precedente prima di lanciare un nuovo `watcher_task` su `StartHost`.
  - Test flaky: timeout di `start_host_saves_role_and_waits_for_missing_device` da 3 a 5 s.
- [ ] **Step 4: `cargo test backend` e `cargo test` → PASS.**
- [ ] **Step 5: Commit** `git commit -am "fix backend discovery address and client commands"`.

### Task 3: Tema e wizard (task 13 di docs/PLAN.md)

**Files:** Create `src/ui/mod.rs`, `src/ui/theme.rs`, `src/ui/setup.rs`; Modify `src/lib.rs`.

**Interfaces:**
- Consumes: `StatusSnapshot`, `BackendEvent`, `SavedDevice`, `PairedClient`, `HostCandidate` (Task 2), `KeyboardInfo`.
- Produces: `theme::apply`, `Screen`, `SetupAction`, `is_valid_code`, `format_countdown`, `status_widget_color`, `setup::show` con `SetupModel`.

- [ ] **Step 1-4:** Seguire letteralmente i passi del **Task 13 in `docs/PLAN.md`** (test helper → FAIL → implementazione → PASS), con l'adattamento `hosts: Vec<HostCandidate>` e la lista host cliccabile che emette `PairClient { code, host_addr: Some(addr.to_string()) }`.
- [ ] **Step 5: Commit** `git commit -am "add theme and setup wizard ui"`.

### Task 4: Quadratino, app eframe e main (task 14 di docs/PLAN.md)

**Files:** Create `src/ui/widget.rs`, `src/app.rs`; Modify `src/main.rs`, `src/ui/mod.rs`, `src/lib.rs`.

**Interfaces:**
- Consumes: `Backend`, `UiCommand`, `BackendEvent`, `StatusSnapshot`, `setup::show`, `theme::apply`.
- Produces: `WidgetAction`, `widget::show`, `app::App: eframe::App`, `main()` avviabile.

- [ ] **Step 1-4:** Seguire letteralmente i passi del **Task 14 in `docs/PLAN.md`**, incluso smoke test manuale su KDE Wayland e verifica che il log non contenga codice/fingerprint/chiavi. Verificare le API eframe 0.35 (`ViewportCommand`, `show_viewport_immediate`, `WindowLevel`).
- [ ] **Step 5: Commit** `git commit -am "add widget, eframe app and main entry"`.

### Task 5: Installer, packaging, release, README (task 15 di docs/PLAN.md)

**Files:** Create `install.sh`, `packaging/60-tastiera-wireless.rules`, `packaging/tastiera-wireless.desktop`, `.github/workflows/release.yml`, `README.md`, `LICENSE`; Modify `.gitignore`.

- [ ] **Step 1-4:** Seguire letteralmente i passi del **Task 15 in `docs/PLAN.md`**. Non pubblicare su GitHub: lasciare il repo segnaposto con nota nel README.
- [ ] **Step 5: Commit** `git commit -am "add installer, packaging, release workflow and readme"`.

### Task 6: Verifica finale su due PC

- [ ] Su 11 e 122: build release, wizard host/client, pairing con codice monouso, clic sul quadratino del 122 → la tastiera scrive sul 122; clic sul 11 → ritorno a locale; tasti premuti rilasciati; scollegamento/ricollegamento tastiera; riconnessione automatica dopo riavvio.
- [ ] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` su 122.
