# Design: rename in KeyShare e interfaccia bilingue

Data: 2026-12-21 · Stato: approvato in conversazione

## Intent / why

L'app si chiama "Tastiera Wireless", un nome poco esplicativo per chi la scopre su GitHub. L'utente vuole un nome inglese che renda l'idea della condivisione della tastiera, la documentazione utente in inglese e italiano, e un'interfaccia bilingue che parta in inglese ma ricordi la lingua scelta nelle Impostazioni.

## Goals

- Nome **KeyShare**, comando/binario `keyshare`, titoli e descrizioni coerenti.
- `README.md` in inglese (default su GitHub) e `README.it.md` in italiano: entrambi spiegano come funziona e come si installa, con link reciproci.
- UI in inglese di default; nelle Impostazioni un selettore **English / Italiano**; la scelta sopravvive al riavvio.
- Nessuna perdita di pairing/configurazione esistente.

## Non-goals / anti-goals

- Non tradurre i documenti interni (`docs/PLAN.md`, design e piani).
- Non cambiare la struttura della configurazione esistente né la cartella `~/.config/tastiera-wireless`.
- Non cambiare `SPAKE_ID` (`tastiera-wireless-pair-v1`) né `CERT_NAME` (`tastiera-wireless`) in `src/crypto.rs`: sono identificatori di protocollo/certificato; cambiarli romperebbe il pairing con client già accoppiati.
- Non cambiare il comportamento funzionale dell'app.
- Non pubblicare su GitHub in questo intervento: la bozza `.deb` non committata resta tale e verrà aggiornata al nome nuovo quando si riprenderà quel lavoro.

## Constraints

- 72 stringhe visibili in `src/ui/setup.rs`, `src/ui/mod.rs`, `src/ui/widget.rs`, `src/app.rs`, `src/main.rs`.
- `config.json` è scritto dal backend (`src/backend.rs`): la lingua va salvata in un file dedicato della UI, come `widget-position.json`.
- `Cargo.toml`: pacchetto `tastiera-wireless`, libreria `tastiera_wireless`. Per evitare di riscrivere tutti gli `use` dei test, si cambia solo il nome del **pacchetto** in `keyshare`, mantenendo `[lib] name = "tastiera_wireless"`.
- File di packaging e asset release contengono il vecchio nome (`packaging/`, `install.sh`, `.github/workflows/release.yml`).

## Approaches

1. **Rename solo visivo** (titoli/testi): nessuna rottura, ma il comando resta `tastiera-wireless`. Scartato: l'utente vuole il nome nuovo anche da riga di comando.
2. **Rename visivo + comando + packaging/release**, mantenendo crate Rust, cartella config e identificatori di protocollo: coerente per l'utente, zero migrazioni. **Scelto.**
3. **Rename totale** anche di crate, cartella config e protocollo: massima coerenza interna, ma richiede migrazione della config e rompe il pairing esistente. Scartato.

Per le traduzioni: tabelle statiche in un modulo dedicato, indicizzate da un enum, invece di sostituire le stringhe sparse con condizionali. Per la persistenza: file JSON dedicato con la stessa scrittura atomica/0600 già usata per `widget-position.json`, invece di un comando backend.

## How (deciso)

- `src/config.rs`: `pub enum Language { En, It }` con serde `en`/`it` e `Default = En`; `load_language_from(dir) -> Language`, `save_language_to(dir, Language) -> Result<()>`, wrapper reali; file `language.json`. File mancante o JSON corrotto → `En`, con `warn!` solo in caso di corruzione. Riusa `read_json_from_dir`/`write_private_file`.
- `src/ui/i18n.rs` (nuovo): `pub struct Strings { ... }` con un campo per ogni stringa visibile; due costanti statiche `EN` e `IT`; `pub fn strings(lang: Language) -> &'static Strings`. I format placeholders restano nelle stringhe e vengono risolti con `format!` nei call site.
- `src/ui/setup.rs`, `src/ui/mod.rs`, `src/ui/widget.rs`, `src/app.rs`, `src/main.rs`: sostituire i letterali visibili con i campi di `Strings`. `SetupAction::SetLanguage(Language)` nuovo; la schermata Impostazioni mostra due pulsanti **English** / **Italiano** con indicatore di selezione. `App` conserva `language: Language`, lo passa a `setup::show`, `widget::show` e `status_tooltip`, e al cambio chiama `save_language` (errori solo `warn!`).
- `inject.rs`: nome dispositivo virtuale → `KeyShare Virtual Keyboard`.
- `Cargo.toml` nome pacchetto `keyshare`; `main.rs`: `--version` stampa `keyshare`, titolo finestra `KeyShare`; `app.rs`: viewport id `keyshare-setup`, titolo wizard `KeyShare Settings`.
- `packaging/`: rinominare i tre file in `60-keyshare.rules`, `keyshare.service`, `keyshare.desktop`; aggiornare `ExecStart`/`Exec`, `Name` e `Description`. `install.sh`: nome binario, regola, servizio, tarball, messaggi e repo default `giannizacchia/keyshare`. `.github/workflows/release.yml`: artifact e tarball `keyshare-…`.
- `README.md` (inglese) e `README.it.md` (italiano): panoramica, come funziona (host/client, quadratino, codice di pairing, riconnessione), installazione (installer e `.deb` quando disponibile), primo avvio, sicurezza, disinstallazione, build da sorgente, risoluzione problemi. Link reciproci in cima.
- `~/.config/tastiera-wireless` resta la cartella config: va spiegato nel README perché il nome è diverso.

## Tests

- Config: `language` roundtrip save→load, file assente → `En`, JSON corrotto → `En`, permessi 0700/0600, nessun tmp residuo.
- i18n: le due tabelle hanno gli stessi campi (garanzia strutturale) e nessun placeholder disallineato; verifica che `EN` non contenga stringhe italiane note.
- UI: `SetupAction::SetLanguage` produce il salvataggio e aggiorna lo stato (test dell'azione pura dove possibile).
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` verdi; controllo manuale che non restino stringhe visibili italiane fuori dalla tabella IT.

## Left to the builder

- Inventario esatto dei 72 letterali e mapping EN/IT (le traduzioni devono essere naturali, non letterali).
- Dettaglio del selettore nella schermata Impostazioni e della rimappatura dei file di packaging.
