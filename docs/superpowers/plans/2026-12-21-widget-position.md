# Ripristino posizione quadratino Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Il quadratino 64×64 ricorda dove l'utente lo lascia e al riavvio torna in quella posizione, con fallback in alto a destra al primo avvio o se la posizione non è più visibile.

**Architecture:** La posizione vive in un file dedicato `widget-position.json` nella cartella di configurazione, letto e scritto solo dalla UI (il `config.json` resta di esclusiva proprietà del backend). `App::logic()` applica la posizione salvata una sola volta e poi sorveglia `outer_position()`, salvando con un debounce di 500 ms. Una funzione pura decide se la posizione salvata cade dentro i monitor correnti.

**Tech Stack:** Rust 2024, eframe/egui 0.35, winit 0.30 (via eframe), serde/serde_json, anyhow, tracing; test con `tempfile`. Nessuna dipendenza nuova.

**Spec:** `docs/superpowers/specs/2026-12-21-widget-position-design.md`

## Global Constraints

- Linux, desktop X11 o Wayland; su Wayland il ripristino della posizione è best-effort (il compositor può ignorarlo) — va documentato nel README.
- Cartella configurazione `0700`, file `0600`, scrittura atomica tmp+rename; errori di I/O mai panic, solo `warn!` nel log.
- `config.json` **non viene modificato** né riscritto da questa feature: resta gestito solo dal backend (`src/backend.rs`).
- Nessun nuovo `UiCommand`, nessun nuovo crate.
- Coordinate salvate come pixel fisici interi (`PhysicalPosition<i32>`); `ViewportCommand::OuterPosition` riceve punti logici egui, convertiti con lo scale factor del monitor che contiene il punto.
- UI in italiano.
- A fine piano: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` devono passare.

## Review Focus

- **`widget-position.json` corrotto** → nessun crash, si comporta come primo avvio; pin: `widget_position_invalid_json_is_none` (Task 1).
- **Coordinate assurde/fuori intervallo** → rifiutate in save e ignorate in load, mai ripristinate; pin: `widget_position_out_of_range_rejected_on_save_and_load` (Task 1).
- **Monitor staccato: posizione salvata fuori da tutti i monitor** → fallback in alto a destra, quadratino non perso; pin: `saved_position_outside_all_monitors_is_not_visible` (Task 2).
- **Scrittura su disco che fallisce durante il drag** → `Err`, nessun panic, nessun file tmp residuo; pin: `widget_position_save_error_is_err_not_panic` (Task 1).
- **Primo avvio, file assente** → `None`, nessun warn, nessuna creazione anticipata; pin: `widget_position_missing_file_is_none` (Task 1).

---

## Struttura file

- `src/config.rs` (modifica) — tipo `WidgetPosition`, validazione, load/save del file dedicato; fattorizzazione degli helper I/O già usati per `config.json`; test.
- `src/app.rs` (modifica) — helper puro di visibilità + test; integrazione ripristino/salvataggio; nuovi campi dello stato.
- `README.md` (modifica) — una riga sul comportamento e il limite Wayland.
- Nessun file sorgente nuovo.

---

### Task 1: Persistenza della posizione in `config.rs`

**Files:**
- Modify: `src/config.rs`

**Interfaces:**
- Consumes: `validate_dir_for_io`, `open_dirfd`, `open_config_json`, `save_config_to` già presenti in `src/config.rs`.
- Produces (tutto `pub` tranne gli helper privati):
  - `pub struct WidgetPosition { pub x: i32, pub y: i32 }` — deriva `Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize`, con `#[serde(default)]` sullo struct.
  - `impl WidgetPosition { pub fn is_valid(&self) -> bool }` — vero se entrambe le coordinate sono in `[-100_000, 100_000]`; usa la costante privata `const MAX_WIDGET_POS: i32 = 100_000;` e confronti con `>=`/`<=` (non `abs()`, che overflowa su `i32::MIN`).
  - `pub fn load_widget_position_from(dir: &Path) -> Option<WidgetPosition>`
  - `pub fn save_widget_position_to(dir: &Path, pos: WidgetPosition) -> Result<(), anyhow::Error>`
  - `pub fn load_widget_position() -> Option<WidgetPosition>` e `pub fn save_widget_position(pos: WidgetPosition) -> Result<(), anyhow::Error>` — usano `try_config_dir()` come i wrapper esistenti.
  - Helper privati (riutilizzati da config e posizione): `open_json_file(dir_fd: i32, name: &str) -> Result<i32, anyhow::Error>`, `read_json_from_dir(dir: &Path, name: &str, max_bytes: u64) -> Result<Vec<u8>, anyhow::Error>`, `write_private_file(dir: &Path, name: &str, data: &[u8]) -> Result<(), anyhow::Error>`.

- [ ] **Step 1: Scrivere i test che falliscono**, in coda al modulo `tests` di `src/config.rs`:

```rust
#[test]
fn widget_position_roundtrip_in_tempdir() {
    let d = tempfile::tempdir().unwrap();
    let pos = WidgetPosition { x: 1234, y: -567 };
    save_widget_position_to(d.path(), pos).unwrap();
    assert_eq!(load_widget_position_from(d.path()), Some(pos));
}

#[test]
fn widget_position_missing_file_is_none() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(load_widget_position_from(d.path()), None);
}

#[test]
fn widget_position_invalid_json_is_none() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("widget-position.json"), b"{not json").unwrap();
    assert_eq!(load_widget_position_from(d.path()), None);
}

#[test]
fn widget_position_out_of_range_rejected_on_save_and_load() {
    let d = tempfile::tempdir().unwrap();
    let bad = WidgetPosition { x: 100_001, y: 0 };
    assert!(save_widget_position_to(d.path(), bad).is_err());
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0); // niente tmp
    std::fs::write(
        d.path().join("widget-position.json"),
        serde_json::to_vec(&bad).unwrap(),
    )
    .unwrap();
    assert_eq!(load_widget_position_from(d.path()), None);
}

#[test]
fn widget_position_boundary_valid() {
    let d = tempfile::tempdir().unwrap();
    let pos = WidgetPosition { x: -100_000, y: 100_000 };
    assert!(pos.is_valid());
    save_widget_position_to(d.path(), pos).unwrap();
    assert_eq!(load_widget_position_from(d.path()), Some(pos));
}

#[cfg(unix)]
#[test]
fn widget_position_saved_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    save_widget_position_to(d.path(), WidgetPosition { x: 10, y: 20 }).unwrap();
    assert_eq!(
        std::fs::metadata(d.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let f = d.path().join("widget-position.json");
    assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    let names: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("widget-position.json")]);
}

#[cfg(unix)]
#[test]
fn widget_position_symlink_is_none() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("widget-position.json");
    std::fs::write(&target, br#"{"x":1,"y":2}"#).unwrap();
    symlink(&target, d.path().join("widget-position.json")).unwrap();
    assert_eq!(load_widget_position_from(d.path()), None);
    assert!(target.is_file()); // nessuna scrittura fuori dalla dir
}

#[test]
fn widget_position_save_error_is_err_not_panic() {
    let d = tempfile::tempdir().unwrap();
    let blocked = d.path().join("bloccata"); // file normale usato come directory
    std::fs::write(&blocked, b"x").unwrap();
    assert!(save_widget_position_to(&blocked, WidgetPosition { x: 1, y: 2 }).is_err());
}
```

- [ ] **Step 2: Verificare che falliscano**

Run: `cargo test widget_position`
Expected: FAIL — `WidgetPosition` e le funzioni non esistono.

- [ ] **Step 3: Fattorizzare la lettura sicura in `src/config.rs`**

Generalizzare `open_config_json` in `open_json_file(dir_fd, name: &str)` (nome passato a `CString::new`, messaggi d'errore con `name`). Estrarre da `load_config_from` un `read_json_from_dir(dir, name, max_bytes)` che faccia: `validate_dir_for_io`, `open_dirfd`, `open_json_file`, `fstat` (solo file regolari, size entro il cap), loop di lettura con lo stesso limite e messaggi sanitizzati di `serde_json`. `load_config_from` lo chiami con `name = "config.json"`, mantenendo identici validazione e comportamento (i test esistenti di config sono la rete di sicurezza).

- [ ] **Step 4: Fattorizzare la scrittura sicura in `src/config.rs`**

Estrarre da `save_config_to` un `write_private_file(dir, name, data)` che faccia: creazione dir ricorsiva a `0700`, `fchmod` 0700 su fd, tmp `.{name}.tmp.{pid}.{seq}` a `0600`, `write_all`+`sync_all`, `renameat` atomico sul nome `name`, `sync_all` della dir, cleanup del tmp su errore. `save_config_to` lo chiami con `name = "config.json"`, senza cambiare validazione né comportamento.

- [ ] **Step 5: Aggiungere il tipo e le funzioni in `src/config.rs`**

Implementare le firme dell'Interfaces block. Dettagli fissati:
  - `load_widget_position_from`: se `dir` non è una directory → `None` (primo avvio); `NotFound` sul file → `None` senza log; altri errori → `warn!` e `None`. Su JSON valido, `is_valid() == false` → `warn!` e `None`.
  - `save_widget_position_to`: rifiuta posizione non valida **prima** di ogni I/O; serializza con `serde_json::to_vec`, poi `write_private_file(dir, "widget-position.json", &data)`.
  - Cap di lettura: `const MAX_WIDGET_POSITION_BYTES: u64 = 4096;`.
  - Wrapper reali: `try_config_dir()` → `None` se ambiente non determinabile.

- [ ] **Step 6: Verificare test nuovi e regressione**

Run: `cargo test widget_position && cargo test config`
Expected: PASS (nuovi test + tutti i test preesistenti di `config.rs`, invariati).

- [ ] **Step 7: Commit**

```bash
git add src/config.rs
git commit -m "config: persistenza dedicata della posizione del quadratino"
```

---

### Task 2: Ripristino e salvataggio della posizione in `App`

**Files:**
- Modify: `src/app.rs`
- Modify: `README.md`

**Interfaces:**
- Consumes: da Task 1 — `WidgetPosition { x, y }`, `is_valid()`, `load_widget_position()`, `save_widget_position(pos)`.
- Produces: `fn is_position_visible(pos: (i32, i32), monitors: &[MonitorRect]) -> bool` e `struct MonitorRect { x: i32, y: i32, width: i32, height: i32 }` privati in `src/app.rs`; nessuna API pubblica nuova.

- [ ] **Step 1: Scrivere i test che falliscono**, nel modulo `tests` di `src/app.rs`:

```rust
#[test]
fn saved_position_visible_inside_a_monitor() {
    let monitors = [MonitorRect { x: 0, y: 0, width: 1920, height: 1080 }];
    assert!(is_position_visible((1500, 900), &monitors));
    assert!(is_position_visible((0, 0), &monitors));
}

#[test]
fn saved_position_visible_on_second_monitor() {
    let monitors = [
        MonitorRect { x: 0, y: 0, width: 1920, height: 1080 },
        MonitorRect { x: 1920, y: 0, width: 1280, height: 800 },
    ];
    assert!(is_position_visible((2000, 100), &monitors));
    assert!(is_position_visible((1920, 100), &monitors)); // bordo inclusivo
}

#[test]
fn saved_position_outside_all_monitors_is_not_visible() {
    let monitors = [MonitorRect { x: 0, y: 0, width: 1920, height: 1080 }];
    assert!(!is_position_visible((2100, 100), &monitors));
    assert!(!is_position_visible((100, -50), &monitors));
    assert!(!is_position_visible((1920, 100), &monitors)); // bordo esclusivo in alto a destra
    assert!(!is_position_visible((100, 100), &[]));
}
```

- [ ] **Step 2: Verificare che falliscano**

Run: `cargo test is_position_visible && cargo test saved_position`
Expected: FAIL — `MonitorRect` e `is_position_visible` non esistono.

- [ ] **Step 3: Implementare l'helper puro in `src/app.rs`**

`MonitorRect` deriva `Debug, Clone, Copy, PartialEq, Eq`; semantica: `x <= pos.0 < x + width` e `y <= pos.1 < y + height`. `is_position_visible` è vero se almeno un rettangolo contiene il punto; con lista vuota è falso. Usa addizioni `i64` o `saturating_add` per evitare overflow sui bordi.

- [ ] **Step 4: Verificare l'helper**

Run: `cargo test is_position_visible && cargo test saved_position`
Expected: PASS.

- [ ] **Step 5: Integrare ripristino e salvataggio in `src/app.rs`**

Aggiungere import `crate::config::{load_widget_position, save_widget_position, WidgetPosition}` e `tracing::warn`. Aggiungere campi ad `App`:

```rust
/// Posizione letta all'avvio, usata al primo frame.
saved_position: Option<WidgetPosition>,
/// Ultima posizione scritta su disco.
last_saved: Option<WidgetPosition>,
/// Cambio in attesa di debounce: (posizione, istante dell'ultimo cambio).
pending_position: Option<(WidgetPosition, Instant)>,
```

In `App::new`: `let saved_position = load_widget_position();`, `last_saved: saved_position`, `pending_position: None`. `Instant` e `Duration` sono già importati.

Riscrivere `logic()` mantenendo un solo `let Some(window) = frame.winit_window() else { return; };` e questa sequenza:

1. Se `!self.positioned`: costruire `monitors: Vec<MonitorRect>` da `window.available_monitors()` (`monitor.position()` → `.x/.y`, `monitor.size()` → `.width/.height` come `i32`). Se `self.saved_position` è `Some(pos)`, `pos.is_valid()` e `is_position_visible((pos.x, pos.y), &monitors)`, trovare il monitor che contiene il punto, prendere `scale = monitor.scale_factor()` e inviare `ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(pos.x as f32 / scale as f32, pos.y as f32 / scale as f32)))`; altrimenti eseguire il fallback alto a destra attuale (codice oggi in `logic()`, con `current_monitor()`). Poi `self.positioned = true`.
2. Sorveglianza posizione (ogni frame, anche dopo il posizionamento): `window.outer_position()` → `Ok(PhysicalPosition { x, y })`; costruire `cur = WidgetPosition { x, y }`; se `!cur.is_valid()` uscire; se `Some(cur) == self.last_saved`, azzerare `pending_position`; altrimenti impostare/resettare `pending_position = Some((cur, Instant::now()))` quando il punto cambia, e quando `elapsed() >= Duration::from_millis(POSITION_SAVE_DEBOUNCE_MS)` (costante `= 500`) chiamare `save_widget_position(cur)`, loggare eventuale errore con `warn!(%e, ...)`, aggiornare `last_saved = Some(cur)` e azzerare `pending_position`. Su `outer_position()` `Err` (tipico su Wayland) uscire senza salvare.

Non inviare mai `OuterPosition` più di una volta: il flag `positioned` resta il guard.

- [ ] **Step 6: Verificare build e test**

Run: `cargo test app && cargo build`
Expected: PASS.

- [ ] **Step 7: Aggiornare `README.md`**

Nel paragrafo che dice «È trascinabile» (riga ~24), aggiungere una frase: «Ricorda la posizione in cui lo lasci: al riavvio torna lì (`~/.config/tastiera-wireless/widget-position.json`). Su Wayland il ripristino dipende dal compositor e può non essere rispettato.»

- [ ] **Step 8: Verifica finale completa**

Run (tutti e tre devono passare):
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
Expected: PASS. Se `fmt` propone modifiche, applicarle e rieseguire i tre comandi.

- [ ] **Step 9: Commit**

```bash
git add src/app.rs README.md
git commit -m "ui: ripristina la posizione del quadratino al riavvio"
```
