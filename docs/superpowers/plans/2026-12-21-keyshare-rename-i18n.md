# KeyShare rename e UI bilingue Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rinominare l'app in KeyShare, rendere bilingue l'interfaccia (inglese di default, italiano selezionabile e persistente) e pubblicare due README utente nelle due lingue.

**Architecture:** `Language` vive in `config.rs` con un file dedicato `language.json` (la UI è l'unica writer, come per `widget-position.json`). `src/ui/i18n.rs` espone due tabelle statiche `EN`/`IT` indicizzate da `Language`. La scelta è gestita come `SetupAction::SetLanguage` e salvata da `App`. Il rename riguarda nome visibile, comando e file di packaging/release; crate Rust, cartella config e identificatori di protocollo restano invariati per compatibilità.

**Tech Stack:** Rust 2024, eframe/egui 0.35, serde/serde_json, anyhow; bash per packaging; nessuna dipendenza nuova.

**Spec:** `docs/superpowers/specs/2026-12-21-keyshare-rename-i18n-design.md`

## Global Constraints

- Nome: **KeyShare**, comando e binario `keyshare`; titoli, messaggi, pacchetti e asset release coerenti.
- Nome pacchetto Cargo `keyshare`; **`[lib] name = "tastiera_wireless"` resta invariato** (evita di riscrivere gli `use` dei test).
- Cartella configurazione **`~/.config/tastiera-wireless`** resta invariata.
- `SPAKE_ID = b"tastiera-wireless-pair-v1"` e `CERT_NAME = "tastiera-wireless"` in `src/crypto.rs` restano invariati: cambiarli rompe il pairing esistente.
- Lingua di default: **`Language::En`**; valori serializzati `"en"` / `"it"`.
- File `language.json`: stessa politica di `widget-position.json` — dir 0700, file 0600, tmp+rename atomico, cap 4096 byte, errori solo `warn!`, mai panic.
- Documentazione utente: `README.md` in inglese, `README.it.md` in italiano, con link reciproci; documenti interni non tradotti.
- Build/test su jan con `CARGO_TARGET_DIR=~/.cache/compila/tastierawireless`, mount `~/mnt/<dev-host>/tastierawireless` (convenzione `compila-122`).
- A fine piano: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` verdi.

## Review Focus

- **Lingua scelta non sopravvive al riavvio** → file `language.json` letto in `App::new`; pin: `language_roundtrip_in_tempdir` (Task 1).
- **`language.json` corrotto o manomesso** → default inglese, nessun crash; pin: `language_invalid_json_is_en` e `language_symlink_is_en` (Task 1).
- **Traduzioni con placeholder disallineati** → format! panica o stampa male; pin: `translations_have_same_placeholders` (Task 2).
- **Lingua cambiata ma tooltip/titoli restano italiani** → l'utente vede un mix; pin: `status_tooltip_uses_selected_language` (Task 3).
- **Rename che rompe pairing/config esistente** → utente perde i PC accoppiati; pin: `compatibility_identifiers_unchanged` (Task 4).

---

## Struttura file

- `src/config.rs` (modifica) — `Language`, load/save di `language.json`.
- `src/ui/i18n.rs` (nuovo) — tabelle `EN`/`IT` e `strings(lang)`.
- `src/ui/mod.rs` (modifica) — `pub mod i18n;`, `status_tooltip` bilingue.
- `src/ui/setup.rs` (modifica) — tutte le stringhe via `Strings`, selettore lingua.
- `src/ui/widget.rs` (modifica) — tooltip bilingue.
- `src/app.rs` (modifica) — stato lingua, `SetLanguage`, titoli.
- `src/main.rs` (modifica) — `--version` e titolo.
- `src/inject.rs` (modifica) — nome dispositivo virtuale.
- `Cargo.toml`, `packaging/`, `install.sh`, `.github/workflows/release.yml` (modifica/rinomina) — nome KeyShare.
- `README.md` (riscritto in inglese), `README.it.md` (nuovo, italiano).

---

### Task 1: Persistenza della lingua in `config.rs`

**Files:**
- Modify: `src/config.rs`

**Interfaces:**
- Consumes: `read_json_from_dir`, `write_private_file`, `try_config_dir` già in `config.rs`.
- Produces: `pub enum Language { En, It }` (`Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize`, `#[serde(rename_all = "lowercase")]`, `Default` = `En`); `pub fn load_language_from(dir: &Path) -> Language`; `pub fn save_language_to(dir: &Path, lang: Language) -> Result<(), anyhow::Error>`; `pub fn load_language() -> Language`; `pub fn save_language(lang: Language) -> Result<(), anyhow::Error>`.

- [ ] **Step 1: Scrivere i test che falliscono**, in coda al modulo `tests` di `src/config.rs`:

```rust
#[test]
fn language_roundtrip_in_tempdir() {
    let d = tempfile::tempdir().unwrap();
    save_language_to(d.path(), Language::It).unwrap();
    assert_eq!(load_language_from(d.path()), Language::It);
}

#[test]
fn language_missing_file_is_en() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(load_language_from(d.path()), Language::En);
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn language_invalid_json_is_en() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("language.json"), b"{not json").unwrap();
    assert_eq!(load_language_from(d.path()), Language::En);
}

#[cfg(unix)]
#[test]
fn language_symlink_is_en() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("language.json");
    std::fs::write(&target, br#""it""#).unwrap();
    symlink(&target, d.path().join("language.json")).unwrap();
    assert_eq!(load_language_from(d.path()), Language::En);
    assert!(target.is_file());
}

#[cfg(unix)]
#[test]
fn language_saved_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    save_language_to(d.path(), Language::It).unwrap();
    assert_eq!(
        std::fs::metadata(d.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let f = d.path().join("language.json");
    assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::read_to_string(&f).unwrap().trim(),
        r#""it""#
    );
}

#[test]
fn language_serialization_is_lowercase() {
    assert_eq!(serde_json::to_string(&Language::En).unwrap(), r#""en""#);
    assert_eq!(serde_json::to_string(&Language::It).unwrap(), r#""it""#);
    assert_eq!(Language::default(), Language::En);
}
```

- [ ] **Step 2: Verificare che falliscano**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test language'`
Expected: FAIL — `Language` e le funzioni non esistono.

- [ ] **Step 3: Implementare il tipo e le funzioni in `src/config.rs`**

Dettagli fissati: `const MAX_LANGUAGE_BYTES: u64 = 4096;` e `const LANGUAGE_FILE: &str = "language.json";`. `load_language_from`: `dir` non directory → `En`; `NotFound` → `En` senza log; altri errori I/O o JSON non valido → `warn!` e `En`. `save_language_to`: `serde_json::to_vec(&lang)` poi `write_private_file(dir, LANGUAGE_FILE, &data)`. Wrapper reali via `try_config_dir()`; `save_language` ritorna `Err` se l'ambiente non è determinabile.

- [ ] **Step 4: Verificare test nuovi e regressione**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test language && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test config'`
Expected: PASS (nuovi test + config esistenti).

- [ ] **Step 5: Commit**

```bash
git add src/config.rs
git commit -m "config: persisted language preference"
```

---

### Task 2: Tabelle di traduzione in `src/ui/i18n.rs`

**Files:**
- Create: `src/ui/i18n.rs`
- Modify: `src/ui/mod.rs` (solo `pub mod i18n;`)

**Interfaces:**
- Consumes: `crate::config::Language` (Task 1).
- Produces: `pub struct Strings { ... }` con un campo `&'static str` per ogni stringa visibile dell'app; `pub fn strings(lang: Language) -> &'static Strings`; costanti `EN` e `IT` private nel modulo.

- [ ] **Step 1: Scrivere i test che falliscono**, in coda a `src/ui/i18n.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_translations() {
        assert_eq!(strings(Language::En).settings, "Settings");
        assert_eq!(strings(Language::It).settings, "Impostazioni");
        assert_eq!(strings(Language::En).pair_new, "Pair a new PC");
        assert_eq!(strings(Language::It).pair_new, "Accoppia nuovo PC");
        assert_eq!(strings(Language::En).no_keyboard, "No keyboard configured.");
    }

    #[test]
    fn translations_have_same_placeholders() {
        fn count(s: &str) -> usize {
            s.matches("{}").count()
        }
        let en = strings(Language::En);
        let it = strings(Language::It);
        for (a, b) in [
            (en.keyboard_configured, it.keyboard_configured),
            (en.connected_clients, it.connected_clients),
            (en.paired_clients, it.paired_clients),
            (en.host_configured, it.host_configured),
            (en.valid_for, it.valid_for),
            (en.widget_tooltip, it.widget_tooltip),
        ] {
            assert_eq!(count(a), count(b), "placeholder disallineati: {a} / {b}");
        }
    }
}
```

- [ ] **Step 2: Verificare che falliscano**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test anchor_translations'`
Expected: FAIL — `strings`, `Strings` non esistono.

- [ ] **Step 3: Creare `src/ui/i18n.rs` con le due tabelle**

`pub struct Strings` con un campo per ciascuna stringa visibile censita in `src/ui/setup.rs`, `src/ui/mod.rs`, `src/ui/widget.rs`, `src/app.rs`, `src/main.rs` (nomi campo snake_case: `settings`, `host_shares`, `keyboard_configured`, `detected`, `not_detected`, `no_keyboard`, `change_keyboard`, `connected_clients`, `no_clients`, `using_keyboard`, `remove_client`, `paired_clients`, `no_paired`, `online`, `offline`, `remove_paired`, `pair_new`, `change_role`, `client_receives`, `host_configured`, `client_using`, `client_online`, `client_offline`, `reconfigure_host`, `no_config`, `configure`, `close`, `quit_app`, `role_question`, `host_desc`, `client_desc`, `keyboard_question`, `no_keyboards`, `bluetooth_usb`, `usb`, `refresh`, `continue_button`, `pair_another`, `valid_for`, `code_hint`, `cancel`, `pairing`, `paired_list`, `remove`, `connect_this`, `code_prompt`, `pair`, `advanced`, `host_addr`, `multiple_hosts`, `connect`, `none`, `failed`, `choose_host`, `choose_client`, `back`, `quit`, `st_unconfigured`, `st_keyboard_missing`, `st_host_local`, `st_host_remote`, `st_waiting`, `st_client_active`, `st_error`, `widget_tooltip`, `settings_title`). Tradurre in inglese naturale e copiare l'italiano esistente; i segnaposto `{}` devono restare negli stessi numeri. Dichiarare `pub mod i18n;` in `src/ui/mod.rs`.

- [ ] **Step 4: Verificare**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test anchor_translations && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test translations_have_same_placeholders'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/ui/i18n.rs src/ui/mod.rs
git commit -m "ui: translation tables for English and Italian"
```

---

### Task 3: Collegare la lingua alla UI e al selettore nelle Impostazioni

**Files:**
- Modify: `src/ui/mod.rs`, `src/ui/setup.rs`, `src/ui/widget.rs`, `src/app.rs`, `src/main.rs`

**Interfaces:**
- Consumes: `Language`, `load_language`, `save_language` (Task 1); `strings`, `Strings` (Task 2).
- Produces: `SetupAction::SetLanguage(Language)`; `status_tooltip(&StatusSnapshot, Language) -> &'static str`; `widget::show(ui, status, lang)`; `setup::show(ui, screen, model, lang)`.

- [ ] **Step 1: Scrivere il test che fallisce**, in `src/ui/mod.rs`:

```rust
#[test]
fn status_tooltip_uses_selected_language() {
    assert_eq!(
        status_tooltip(&StatusSnapshot::HostLocal, Language::En),
        "Typing here"
    );
    assert_eq!(
        status_tooltip(&StatusSnapshot::HostLocal, Language::It),
        "Scrive qui"
    );
}
```

Aggiornare il test esistente `tooltip_is_static_text` passando `Language::En` a `status_tooltip`.

- [ ] **Step 2: Verificare che fallisca**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test status_tooltip_uses_selected_language'`
Expected: FAIL — `status_tooltip` non accetta ancora la lingua.

- [ ] **Step 3: Aggiornare firme e chiamate**

- `src/ui/mod.rs`: `pub fn status_tooltip(status: &StatusSnapshot, lang: Language) -> &'static str` restituisce i campi di `strings(lang)`; aggiornare i test.
- `src/ui/widget.rs`: `pub fn show(ui: &mut egui::Ui, status: &StatusSnapshot, lang: Language) -> Option<WidgetAction>`; tooltip da `strings(lang).widget_tooltip`.
- `src/ui/setup.rs`: `pub fn show(ui: &mut Ui, screen: &mut Screen, model: &mut SetupModel, lang: Language) -> Option<SetupAction>`; sostituire **tutti** i letterali visibili con i campi di `strings(lang)`; nella schermata `Impostazioni` aggiungere una riga con due pulsanti `English` e `Italiano`, con indicatore sul selezionato, che restituiscono `SetupAction::SetLanguage(Language::En/It)`; aggiungere la variante a `SetupAction` in `src/ui/mod.rs`.
- `src/app.rs`: campo `language: Language` inizializzato con `load_language()`; passare `self.language` a `setup::show`, `widget::show` e `status_tooltip`; in `handle_setup_action`, braccio `SetLanguage(lang)` che aggiorna il campo e chiama `save_language(lang)` loggando errori con `warn!`.
- `src/main.rs`: per ora lasciare il titolo italiano (viene cambiato nel Task 4).

- [ ] **Step 4: Verificare build e test**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test ui && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo build'`
Expected: PASS. Controllo aggiuntivo: `grep -nE '"[A-Z][a-z]+ '` su `src/ui/` non deve mostrare stringhe UI italiane fuori da `i18n.rs` (i commenti non contano).

- [ ] **Step 5: Commit**

```bash
git add src/ui/mod.rs src/ui/setup.rs src/ui/widget.rs src/app.rs
git commit -m "ui: language selector and translated interface"
```

---

### Task 4: Rename KeyShare, README bilingue e verifica finale

**Files:**
- Modify: `Cargo.toml`, `src/main.rs`, `src/app.rs`, `src/inject.rs`, `install.sh`, `.github/workflows/release.yml`
- Rename: `packaging/tastiera-wireless.rules` → `packaging/60-keyshare.rules`; `packaging/tastiera-wireless.service` → `packaging/keyshare.service`; `packaging/tastiera-wireless.desktop` → `packaging/keyshare.desktop`
- Modify: `README.md` (riscritto), Create: `README.it.md`

**Interfaces:**
- Consumes: tutto il lavoro precedente.
- Produces: nome `keyshare` in comando, pacchetto, artifact e servizio; README nelle due lingue.

- [ ] **Step 1: Scrivere il test che fallisce**, in coda al modulo `tests` di `src/config.rs` (o in `src/crypto.rs` se più naturale):

```rust
#[test]
fn compatibility_identifiers_unchanged() {
    assert_eq!(crate::config::try_config_dir().unwrap().file_name().unwrap(), "tastiera-wireless");
    assert_eq!(crate::crypto::SPAKE_ID, b"tastiera-wireless-pair-v1");
    assert_eq!(crate::crypto::CERT_NAME, "tastiera-wireless");
}
```

Se `SPAKE_ID`/`CERT_NAME` non sono `pub(crate)`, renderli tali senza cambiarne il valore.

- [ ] **Step 2: Verificare che fallisca**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test compatibility_identifiers_unchanged'`
Expected: FAIL — visibilità o test mancante.

- [ ] **Step 3: Implementare il rename nel codice Rust**

- `Cargo.toml`: `name = "keyshare"`, mantenendo `[lib] name = "tastiera_wireless"`.
- `src/main.rs`: `--version` stampa `keyshare`; titolo `KeyShare`.
- `src/app.rs`: viewport id `keyshare-setup`; titolo wizard da `strings(self.language).settings_title`.
- `src/inject.rs`: `VIRTUAL_NAME = "KeyShare Virtual Keyboard"`.

- [ ] **Step 4: Implementare il rename nei file di packaging e nella release**

- `packaging/`: `git mv` dei tre file; aggiornare `Name`, `Description`, `Exec`, `ExecStart` a `keyshare`.
- `install.sh`: binario `keyshare`, regola `60-keyshare.rules`, servizio `keyshare.service`, tarball `keyshare-$TARGET.tar.gz`, REPO default `giannizacchia/keyshare`, messaggi e nome visualizzato `KeyShare`.
- `.github/workflows/release.yml`: artifact e tarball `keyshare-…`, binario estratto `keyshare`.

- [ ] **Step 5: Scrivere i due README**

`README.md` in inglese e `README.it.md` in italiano, entrambi con link reciproci all'inizio e le stesse sezioni: cos'è, come funziona (host/client, quadratino trascinabile, codice di pairing a 6 cifre, riconnessione automatica, un solo client attivo), installazione (`install.sh` e `.deb` quando disponibile), primo avvio, sicurezza (SPAKE2, TLS 1.3 con pinning), disinstallazione, build da sorgente, risoluzione problemi. Spiegare che la configurazione resta in `~/.config/tastiera-wireless/` per compatibilità e che la lingua si cambia dalle Impostazioni.

- [ ] **Step 6: Verificare il test e l'intera suite**

Run: `ssh <build-host> 'cd ~/mnt/<dev-host>/tastierawireless && CARGO_TARGET_DIR=~/.cache/compila/tastierawireless cargo test compatibility_identifiers_unchanged'`
Expected: PASS.
Poi: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` — tutti PASS.

- [ ] **Step 7: Commit**

```bash
git add -A Cargo.toml src README.md README.it.md install.sh packaging .github/workflows/release.yml
git commit -m "rename: KeyShare, bilingual UI and user docs"
```
