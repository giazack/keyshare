# Tastiera Wireless Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** App Linux in Rust che condivide la tastiera BT collegata all'host con infiniti PC client in rete: quadratino sempre in primo piano, clic sul quadratino del PC per fargli scrivere la tastiera, accoppiamento con codice monouso di 6 cifre.

**Architecture:** Un singolo binario Rust/eframe egui fa da host (PC con la tastiera fisica) o client. L'host legge gli eventi dalla tastiera scelta via evdev, li invia in TLS mutuo (certificati pinnati) al client attivo, che li ricrea con `/dev/uinput`. Accoppiamento: SPAKE2 sul codice, poi scambio e pin dei certificati. Discovery: UDP unicast/broadcast. Config JSON in `~/.config/tastiera-wireless/`. Installazione via `install.sh` + release GitHub Actions.

**Tech Stack:** Rust 2024, eframe/egui, tokio, evdev, tokio-rustls + rustls + rcgen, spake2, postcard + serde, sha2/hmac/hex, rand, tracing. Test: cargo test, tempfile.

**Spec:** design approvato in conversazione il 2026-12-20 (requisiti riassunti in Architettura, Global Constraints, Review Focus).

## Global Constraints

- Linux only, desktop X11/Wayland; un solo binario `tastiera-wireless`; a runtime servono solo librerie grafiche di sistema (OpenGL/EGL, xkbcommon, Wayland/X11).
- Nessuna tastiera cablata: l'host identifica la tastiera per `name` + `vendor` + `product` salvati in config; l'utente la sceglie nel wizard.
- Porte: UDP discovery `47820`, TCP sessione TLS `47821`, TCP accoppiamento `47822` (costanti in `protocol.rs`; nei test si bindano porte `0`/socket espliciti).
- Codice accoppiamento: 6 cifre (`%06d`), monouso, valido 120 s, max 5 tentativi errati poi invalidato (il contatore è globale per la sessione di pairing dell'host, non per IP sorgente). Codici e materiale chiave non vanno mai nei log.
- Sicurezza: SPAKE2 sul codice; dopo il pairing TLS 1.3 mutuo con certificati self-signed pinnati per fingerprint SHA-256 completo, nessun fallback non verificato; config dir `0700`, file chiavi `0600`; il server ignora messaggi `Key` dai client; frame max 64 KiB; i nomi ricevuti via rete (nome client, nome host) non sono mai usati come percorsi di file su disco. Il canale di sessione è autenticato dal pin reciproco e c'è un solo client attivo alla volta: replay/iniezione intra-sessione da peer non pinnati è impossibile, l'ordine si basa sul singolo stream TCP. Le risposte di errore verso i peer non contengono mai fingerprint, materiale chiave o dettagli interni; nessuna funzione registra in log codici di accoppiamento, certificati o chiavi private.
- Keepalive: il client invia `Ping` ogni 5 s; se l'host non riceve nulla per 15 s sulla sessione chiude la connessione ed emette `Disconnected`. Il client rileva le cadute anche dal timeout di lettura (60 s, Task 11).
- I tasti viaggiano come keycode fisici evdev; ogni PC li traduce con il proprio mappaggio, quindi la disposizione (layout) di ogni client segue le sue impostazioni locali.
- Latenza: percorso tasto = evdev grab → thread capture → `tokio::sync::mpsc` → frame TLS con `TCP_NODELAY` e scrittura immediata → `uinput`. Nessun polling nel percorso caldo (device watcher 1 s e riconnessione con backoff sono fuori dal percorso tasti).
- UI in italiano, tema scuro: BG `#14161D`, CARD `#1E2230`, ACCENT `#6C8CFF`, ACTIVE `#3DDC97`, REMOTE `#FFB454`, INACTIVE `#5B6478`, DANGER `#F87171`.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` devono passare a fine piano.

## Review Focus

- Tasto ancora premuto quando si cambia PC o il client si disconnette: il client rilascia tutti i tasti sintetici (`Release` → `release_all`), nessun tasto bloccato. Test in Task 7, 8, 11.
- Tastiera fisica scollegata mentre un client è attivo: l'host torna locale, avvisa il client e resta in attesa; al ritorno della tastiera riparte. Test in Task 8 e 12.
- Codice sbagliato, scaduto, riusato o tentativi ripetuti: rifiutato senza rivelare nulla; dopo 5 errori il codice si invalida; un solo uso. Test in Task 10.
- Frame malformato/troncato/troppo grande e client non accoppiato: connessione chiusa, nessun crash, nessuna allocazione enorme. Test in Task 2 e 9.
- Due client cliccano quasi insieme / richieste ripetute: resta attivo solo l'ultimo, il precedente riceve `Release`. Test in Task 8 e 9.
- Rimozione di un PC accoppiato mentre è connesso/attivo: prima `Release` poi chiusura sessione, mai lasciato sospeso. Test in Task 12.
- Annuncio discovery falsificato (spoofing): non provoca connessioni né pairing automatici; si connette solo se il fingerprint coincide con quello salvato e l'accoppiamento richiede il codice inserito sul PC host. Documentato nel README.
- Il client non deve mai panicare/crashare per errori di rete o input malformato: ogni errore chiude la connessione in stato pulito.

## Requisiti di sicurezza adottati dalla revisione pre-codice (2026-12-20, @design_security)

Incorporati: C1 separazione dei piani (discovery/pairing non trasportano mai tasti o comandi; già nel contratto dei Task 9/10), C2 lockout globale sul codice + monouso atomico (Task 10), C3 pinning fail-closed senza fallback (Global Constraints + Task 4), C4 le operazioni distruttive (`RemoveClient`) sono solo della UI locale, nessun comando di controllo remoto nel protocollo `SessionMsg`, C5 fail-safe tasti (Release su ogni cambio peer/disconnessione/rimozione, `release_all` al drop del sink), A7 anti-spoofing discovery (filtro fingerprint + pairing solo con codice visto sul PC host), A8 validazione frame (MAX_FRAME + deserializzazione che chiude la connessione su errore), M10-M15 (segreti fuori dai log, config 0700/0600, install.sh idempotente e checksum, `cargo audit` in CI, revoca immediate dei pin).

Non adottati (con motivazione): A9 nonce/seq intra-sessione — il canale è TLS 1.3 con MutualAuth+pinned cert e single-writer, un replay richiederebbe la rottura del MAC a valle; A6 bind restrittivo di default su tailscale0 — i dati passano solo dopo SPAKE2+pin, il brute force del codice è limitato dal lockout globale (5 tentativi/codice) e dal fatto che nessun endpoint remoto può mutare stato senza autenticazione; la documentazione nel README resta.

Aggiornamento (stessa sessione, verifica puntuale del piano contro le due review): cap di 8 connessioni simultanee sul pairing server; validazione del formato `REPO` in `install.sh`; nota su semantica `uaccess` e su chi ne beneficia; richiesta che i log non contengano codici/fingerprint/chiavi (verificata nello smoke test Task 14); voce `Cambia tastiera` nel menu del widget per riassegnare la tastiera condivisa dopo la configurazione; nota esplicita sull'uscita d'emergenza dalla sessione remota.

## Struttura file

```
Cargo.toml, Cargo.lock, .gitignore, LICENSE, README.md
install.sh
packaging/60-tastiera-wireless.rules
packaging/tastiera-wireless.desktop
.github/workflows/release.yml
src/main.rs            — entry, args (--autostart), logging, avvio eframe
src/lib.rs             — dichiarazione moduli
src/config.rs          — Config, ruoli, load/save atomico, permessi
src/protocol.rs        — costanti, SessionMsg, framing postcard
src/crypto.rs          — identità/certificati, pairing SPAKE2, TLS pinnato
src/discovery.rs       — annuncio/ricerca host UDP
src/devices.rs         — elenco tastiere, matching tastiera salvata
src/capture.rs         — grab evdev + traduzione eventi
src/inject.rs          — KeySink trait + tastiera virtuale uinput
src/state.rs           — HostFocus, PressedKeys (logica pura testabile)
src/net/mod.rs
src/net/host.rs        — server sessione TLS, HostEvent
src/net/pairing.rs     — server accoppiamento, ActiveCode
src/net/client.rs      — connessione client (TLS + hello + messaggi)
src/backend.rs         — runtime tokio, UiCommand/BackendEvent, orchestrazione
src/ui/mod.rs          — theme, SetupAction, helper testabili
src/ui/theme.rs        — colori e stile egui
src/ui/setup.rs        — wizard: ruolo, tastiera, codice, gestione PC
src/ui/widget.rs       — quadratino 64×64 trascinabile
src/app.rs             — eframe::App, due viewport, stato UI
tests/e2e_local.rs     — integrazione loopback tra net host/client/pairing
```

---

### Task 1: Scaffolding progetto, git, config

**Files:**
- Create: `Cargo.toml`, `.gitignore`, `src/lib.rs`, `src/config.rs`, `src/main.rs`

**Interfaces:**
- Produce: `config::{Role, SavedDevice, PairedClient, Config, config_dir, load_config, save_config, load_config_from, save_config_to}`; `main.rs` stampa `--version` e termina.

- [x] **Step 1:** `git init`, `.gitignore` con `/target`; `cargo init --name tastiera-wireless`; in `Cargo.toml` aggiungere `[lib] name = "tastiera_wireless" path = "src/lib.rs"` ed `edition = "2024"`.
- [x] **Step 2:** Aggiungere le dipendenze: `cargo add anyhow thiserror serde --features serde/derive serde_json postcard tokio --features tokio/rt-multi-thread,tokio/macros,tokio/net,tokio/io-util,tokio/sync,tokio/time,tokio/signal eframe evdev tokio-rustls rustls rustls-pki-types rcgen spake2 sha2 hmac hex rand dirs tracing tracing-subscriber --features tracing-subscriber/env-filter` e `cargo add --dev tempfile`. Se `cargo add` segnala feature/versione diverse, adattare le feature ai nomi correnti.
- [x] **Step 3:** Scrivere i test in coda a `src/config.rs`:

```rust
#[test] fn default_config_is_unconfigured() { assert_eq!(Config::default().role, None); }
#[test] fn roundtrip_config_in_tempdir() {
    let d = tempfile::tempdir().unwrap();
    let mut c = Config::default(); c.role = Some(Role::Host);
    c.shared_keyboard = Some(SavedDevice { name: "Keyboard K780 Keyboard".into(), vendor: 0x046d, product: 0xb35b });
    save_config_to(d.path(), &c).unwrap();
    assert_eq!(load_config_from(d.path()).unwrap(), c);
}
```
(`Config`, `Role`, `SavedDevice`, `PairedClient` derivano `Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default` dove sensato.)

- [x] **Step 4:** `cargo test config` → FAIL (tipi mancanti).
- [x] **Step 5:** Implementare `src/config.rs`:

```rust
pub enum Role { Host, Client }
pub struct SavedDevice { pub name: String, pub vendor: u16, pub product: u16 }
pub struct PairedClient { pub name: String, pub fingerprint: String }
pub struct Config {
    pub role: Option<Role>, pub shared_keyboard: Option<SavedDevice>,
    pub host_name: Option<String>, pub host_addr: Option<String>,
    pub host_fingerprint: Option<String>, pub paired_clients: Vec<PairedClient>,
}
pub fn config_dir() -> PathBuf; // $XDG_CONFIG_HOME/tastiera-wireless oppure ~/.config/tastiera-wireless
pub fn load_config_from(dir: &Path) -> Result<Config>; // file assente => default
pub fn save_config_to(dir: &Path, cfg: &Config) -> Result<()>; // create_dir_all + permessi 0700, tmp+rename, file 0600 (PermissionsExt)
pub fn load_config() -> Result<Config>; pub fn save_config(cfg: &Config) -> Result<()>; // usano config_dir()
```
`src/lib.rs` dichiara `pub mod config;`. `main.rs` minimale: `fn main() {}`.
- [x] **Step 6:** `cargo test config` → PASS (20/20); `git commit`.

**Implementato — hardening applicato in questa sessione (decisioni da non riaprire):**
- Risoluzione directory senza panica: `config_dir_from(xdg, home)` pura e testabile; `try_config_dir() -> Option<PathBuf>` per la libreria (`load_config`/`save_config` propagano `Err`, mai fallback alla cwd); `config_dir()` resta API del piano ma con `expect` documentato (solo ambiente garantito GUI).
- Validazione path prima di ogni I/O su load E save (`validate_dir_for_io`: vuoto, relativo, radice `/`, componenti `..`/`.` rifiutati). Nessuna scrittura fuori dalla dir target.
- Symlink: load usa Lstat e rifiuta symlink/dir/FIFO/socket (solo file regolari); save rifiuta dir via symlink e non tocca mai il target; tmp creato nella stessa dir del target con `create_new` + mode 0600, nome `.config.json.tmp.{pid}.{seq}` con retry loop (max 16) su `AlreadyExists`.
- Cap `MAX_CONFIG_BYTES = 4 MiB` applicato in entrambi le direzioni; config oversized rifiutata a load e prima di ogni I/O in save (nessun file né tmp residuo).
- `validate_config` condivisa tra load e save: fingerprint = hex minuscolo di esattamente 64 caratteri, dedupe SOLO dentro `paired_clients` (host_fingerprint uguale a un fingerprint client è legittimo: cert diversi).
- Errori sanitizzati ovunque: messaggi con solo path/indice/classe/riga/colonna, mai il valore grezzo; JSON corrotto = `Err`, MAI default silenzioso. Forward-compat al load (campi sconosciuti tollerati, campi mancanti = default) ma fail-closed su enum/shape invalidi.
- Permessi: dir creata già 0700 (`DirBuilderExt::mode`) e sempre stringata a 0700; file tmp + `write_all` + `sync_all` + rename atomico, fsync dir best-effort, cleanup tmp best-effort su errore.
- Dipendenze allineate: rimosso `dirs`; direct deps `rustls = "0.23.49"`, `tracing = "0.1"`, `sha2 = "0.10.9"`, `hmac = "0.12.1"`; crypto provider `ring` usato ovunque (`rustls::crypto::ring::default_provider()`); `eframe` bloccato a 0.35.0 (0.38 richiede rustc ≥ 1.95).
- Nota test: anyhow non ha `Error::chained()` — il helper `full_chain` dei test segue `&**err` (Deref in `&dyn StdError`) poi `.source()` per coprire l'intera catena; nessun unit test manipulateva env (`set_var` unsafe in edition 2024 e racea): la logica ambiente è coperta da `config_dir_from`.
- Commit locale Task 1 su `main` (nessun push).

### Task 2: Protocollo e framming

**Files:** Create/Modify: `src/protocol.rs`, `src/lib.rs`

**Interfaces:**
- Produce: costanti `DEFAULT_UDP_PORT=47820`, `SESSION_PORT=47821`, `PAIRING_PORT=47822`, `MAX_FRAME=64*1024`; `SessionMsg`; `encode_frame<T: Serialize>(&T) -> Result<Vec<u8>>`; `async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T>`; errore `ProtocolError::TooLarge` via `thiserror`.

- [ ] **Step 1:** Test (modulo `#[cfg(test)]` in `protocol.rs`, runtime `#[tokio::test]`):

```rust
#[tokio::test] async fn frame_roundtrip() {
    let msg = SessionMsg::Key { code: 30, value: 1 };
    let bytes = encode_frame(&msg).unwrap();
    let (mut a, mut b) = tokio::io::duplex(1024);
    a.write_all(&bytes).await.unwrap();
    assert_eq!(read_frame::<_, SessionMsg>(&mut b).await.unwrap(), msg);
}
#[tokio::test] async fn oversized_frame_rejected() {
    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&((MAX_FRAME as u32) + 1).to_be_bytes()).await.unwrap();
    assert!(matches!(read_frame::<_, SessionMsg>(&mut b).await, Err(e) if e.to_string().contains("too large")));
}
#[tokio::test] async fn truncated_frame_is_error() { /* len=10, 3 byte poi EOF => Err */ }
```
- [ ] **Step 2:** `cargo test protocol` → FAIL.
- [ ] **Step 3:** Implementare: `SessionMsg { Hello { version: u16, name: String }, FocusRequest, FocusGranted, Release, Key { code: u16, value: i32 }, Ping, Pong }` con `serde`; frame = 4 byte BE lunghezza + payload `postcard::to_allocvec`; `read_frame` legge 4 byte, rifiuta > `MAX_FRAME`, legge esattamente la lunghezza, deserializza.
- [ ] **Step 4:** `cargo test protocol` → PASS; commit `"add binary protocol framing"`.

### Task 3: Identità, certificati e pairing SPAKE2

**Files:** Create: `src/crypto.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produce: `Identity` (campi privati `cert_der`/`key_der`, accessori `fingerprint()`, `certificate_pki()`, `private_key_pki()`, nessun `Debug`/`Clone`, `Drop` azzera la chiave); `load_or_create_identity(dir: &Path) -> Result<Identity, CryptoError>` (file `cert.der`, `key.der`, `.identity.lock` 0600; directory identità 0700 creata se manca, genitori devono esistere); `fingerprint_hex(cert_der: &[u8]) -> String`; `PeerInfo { pub name: String, pub fingerprint: String }` (dati del peer per entrambi i lati, mai i propri); `CryptoError`; `PAIRING_TIMEOUT`; `pub async fn pair_client<S: AsyncRead + AsyncWrite + Unpin>(stream: S, code: &str, client_name: &str, identity: &Identity) -> Result<PeerInfo, CryptoError>`; `pub async fn accept_pairing<S: AsyncRead + AsyncWrite + Unpin>(stream: S, identity: &Identity, host_name: &str, code: &str) -> Result<PeerInfo, CryptoError>`; `pub async fn accept_pairing_with_deadline<S: AsyncRead + AsyncWrite + Unpin>(stream: S, identity: &Identity, host_name: &str, code: &str, deadline: tokio::time::Instant) -> Result<PeerInfo, CryptoError>` (cap `min(deadline, now + PAIRING_TIMEOUT)`, scadenza controllata prima di ogni validazione/I/O/crypto).

- [ ] **Step 1:** Test in `crypto.rs` (loopback `TcpListener::bind("127.0.0.1:0")` + `tokio::spawn` per l'host):
  - `identity_created_once`: due chiamate `load_or_create_identity` sullo stesso tempdir danno stesso `cert_der`; fingerprint = 64 hex.
  - `pairing_with_right_code_pins_both`: client ottiene `PeerInfo { fingerprint == fingerprint_hex(host.cert_der), name }`, host ottiene `PeerInfo { fingerprint == fingerprint_hex(client.cert_der), name: client_name }`.
  - `pairing_with_wrong_code_fails_on_both`: codice client `"123456"`, host `"654321"` → entrambe le future ritornano `Err`.
- [ ] **Step 2:** `cargo test crypto` → FAIL.
- [ ] **Step 3:** Implementare:
  - Generazione: `rcgen::generate_simple_self_signed(vec!["tastiera-wireless".into()])` (ECDSA P-256, default di rcgen 0.14 — il pinning è a fingerprint e non dipende dallo schema; usare comunque lo stesso algoritmo in modo esplicito o documentare la scelta) → PEM → DER (`rustls_pki_types::CertificateDer`, `PrivateKeyDer`); salvare bytes DER.
  - Atomicità di `load_or_create_identity`: `cert.der` e `key.der` si scrivono prima come due tmp (stessa dir, `create_new(true)` + mode 0o600) poi `rename` di entrambi; se il load trova cert senza key o disallineati, rigenerare la coppia completa. Mai loggare `key_der`, `cert_der` o fingerprint; niente `Debug` derivato su `Identity`.
  - Fingerprint: SHA-256 dei bytes DER, hex minuscolo.
  - Handshake pairing su stream TCP (frame postcard, `tokio::io::{AsyncReadExt, AsyncWriteExt}`):
    1. client → host `PairHello { version: 1, name, cert_der, spake_msg }`; validazione prima di deserializzare: leggere la lunghezza con cap 16 KiB, rifiutare `cert_der` vuoto/oversized e `spake_msg` di lunghezza sbagliata (nessun unchecked indexing). `name` è solo display, MAI usato in path.
    2. host → client `PairReply { name: host_name, cert_der, spake_msg }`. **SPAKE2 simmetrico su entrambi i lati** (API 0.4: `start_a`/`start_b` non prendono slice): usare `Spake2::<Ed25519Group>::start_symmetric(&Password::new(code.as_bytes()), &Identity::new(b"tastiera-wireless-pair-v1"))` su client e host — il `code` viaggia SOLO come password, mai loggato né incluso in messaggi/errori. Verificare l'API esatta di `spake2 0.4.0` prima di scrivere (tipi `Password`/`Identity`, `finish`).
    3. Entrambi `finish()` → chiave condivisa K (32 byte); su errore SPAKE2 restituire `"wrong code"` generico senza riflettere l'input. `client_fp`, `host_fp` dai cert ricevuti/inviati.
       `client_mac = HMAC-SHA256(K, b"tw-pair-client" || host_fp || client_fp)`, `host_mac = HMAC-SHA256(K, b"tw-pair-host" || host_fp || client_fp)`.
    4. client → host `PairConfirm { mac: client_mac }`; host verifica in tempo costante (`hmac::Mac::verify_slice`); se errato → `Err` con messaggio `"wrong code"`.
    5. host → client `PairAccept { mac: host_mac }`; client verifica; se errato → `Err`.
    `accept_pairing` limita i frame a 16 KiB (cert + spake) e fa timeout 10 s sulla lettura.
- [ ] **Step 4:** `cargo test crypto` → PASS; commit `"add identity and SPAKE2 pairing"`.

### Task 4: TLS mutuo con certificati pinnati

**Files:** Modify: `src/crypto.rs`

**Interfaces:**
- Produce: `server_tls_config(identity: &Identity, paired: &[PairedClient]) -> Result<Arc<rustls::ServerConfig>>`; `client_tls_config(identity: &Identity, expected_host_fp: &str) -> Result<Arc<rustls::ClientConfig>>`.

- [ ] **Step 1:** Test in `crypto.rs`:
  - `pinned_tls_connects_and_exchanges`: avvia listener loopback con acceptor da `server_tls_config(host_id, &[client_paired])`, client con `client_tls_config(client_id, &host_fp)`; handshake ok, scrive `Ping`, server legge.
  - `client_rejects_wrong_host_fingerprint`: `expected_host_fp = "00"*32` → handshake `Err`.
  - `server_rejects_unpaired_client`: `paired = []` → handshake `Err` lato server (e client).
- [ ] **Step 2:** `cargo test crypto` → FAIL.
- [ ] **Step 3:** Implementare verifier custom rustls 0.23:
  - `PinnedServerVerifier { expected_fp }` implementa `ServerCertVerifier`: `verify_server_cert` confronta `fingerprint_hex(end_entity.as_ref()) == expected_fp`; **fail-closed**: se `expected_fp` non è hex minuscolo di 64 caratteri → errore. Confronto SOLO sull'end-entity ricevuto. `verify_tls12_signature`/`verify_tls13_signature` delegano a `rustls::crypto::verify_tls12_signature`/`verify_tls13_signature` con gli algoritmi di firma del provider (non si salta la verifica della CertificateVerify); `requires_raw_public_keys() -> false`; `supported_verify_schemes` = schemi supportati dal provider ring.
  - `PinnedClientVerifier { allowed_fps }` implementa `ClientCertVerifier` (metodi: `client_auth_mandatory -> true`, `root_hint_subjects -> &[]`, `verify_client_cert` controlla fingerprint in lista, `verify_tls12_signature`, `verify_tls13_signature`, `supported_verify_schemes`, `offer_client_auth -> true`).
  - Costruire `ServerConfig::builder().with_client_cert_verifier(Arc::new(PinnedClientVerifier…)).with_single_cert(vec![cert_der.into()], key_der_into_private_key)` e `ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(PinnedServerVerifier…)).with_client_auth_cert(...)`. **Provider crittografico: SIEMPRE `ring`** (già nelle feature di `rustls`/`tokio-rustls` in Cargo.toml; mai mescolare backend): chiamare `rustls::crypto::ring::default_provider().install_default()` una sola volta all'avvio del runtime (backend spawn/main), così non ci sia ambiguità globale.
  - **TLS 1.3 obbligatorio e revoca immediata** (requisito M11 della revisione pre-codice): `versions = vec![&rustls::version::TLS13]` in entrambi i config; disattivare il resumption del server (`send_tls13_tickets = 0`, nessun ticketer) e nessun ticket/session store persistente sul client, così una sessione rimosso da `allowed` non può riprendere senza passare dal verifier. `PinnedClientVerifier` legge `allowed` a OGNI handshake.
- [ ] **Step 4:** `cargo test crypto` → PASS; `cargo test` → PASS; commit `"add pinned mutual TLS configs"`.

### Task 5: Discovery UDP

**Files:** Create: `src/discovery.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produce: `HostAnnounce { pub version: u16, pub name: String, pub session_port: u16, pub fingerprint: String, pub pairing: bool }`; `run_responder(socket: UdpSocket, announce: impl Fn() -> HostAnnounce + Send + Sync + 'static) -> Result<()>`; `discover(socket: UdpSocket, target: SocketAddr, timeout: Duration) -> Result<Vec<HostAnnounce>>`.

- [ ] **Step 1:** Test tokio in `discovery.rs`:
  - `discover_finds_responder_on_loopback`: socket0 bind `127.0.0.1:0`, spawn responder con announce fisso; socket1 bind `127.0.0.1:0`, `discover(socket1, socket0.local_addr(), 300ms)` → contiene l'announce.
  - `duplicate_announces_deduped_by_fingerprint`: due risposte stesso fp → `len() == 1`.
  - `discover_timeout_returns_empty`: nessun responder → `Ok(vec![])`.
- [ ] **Step 2:** `cargo test discovery` → FAIL.
- [ ] **Step 3:** Implementare: richiesta = bytes `b"TW1-DISCOVER"`; il responder risponde a ogni datagramma uguale con JSON di `HostAnnounce` al mittente; `discover` invia a `target` e raccoglie fino a `timeout` (poi filtra magic/JSON validi, dedupe per `fingerprint`). Timeout letture con `tokio::time::timeout`.
- [ ] **Step 4:** `cargo test discovery` → PASS; commit `"add UDP discovery"`.

### Task 6: Tastiere rilevate, matching e traduzione eventi

**Files:** Create: `src/devices.rs`, `src/capture.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produce (`devices.rs`): `KeyboardInfo { pub path: PathBuf, pub name: String, pub vendor: u16, pub product: u16 }`; `looks_like_keyboard(name: &str, has_typing_keys: bool) -> bool`; `list_keyboards() -> Vec<KeyboardInfo>`; `match_saved(list: &[KeyboardInfo], saved: &SavedDevice) -> Option<KeyboardInfo>`.
- Produce (`capture.rs`): `KeyEvent { pub code: u16, pub value: i32 }`; `translate_event(ev: &evdev::InputEvent) -> Option<KeyEvent>`; `start_capture(info: &KeyboardInfo, tx: tokio::sync::mpsc::Sender<KeyEvent>) -> Result<CaptureHandle>`; `CaptureHandle` con `Drop` che ferma il thread e fa join (max ~10 ms).

- [ ] **Step 1:** Test:
```rust
// devices.rs
#[test] fn filters_non_keyboards() {
    assert!(looks_like_keyboard("Keyboard K780 Keyboard", true));
    assert!(!looks_like_keyboard("Power Button", true));
    assert!(!looks_like_keyboard("Video Bus", true));
    assert!(!looks_like_keyboard("Sleep Button", true));
    assert!(!looks_like_keyboard("Logitech USB Optical Mouse", false));
}
#[test] fn match_prefers_name_vendor_product_then_name() { /* lista finta, saved uguale; saved con vendor diverso ma nome uguale => trova per nome */ }
// capture.rs
#[test] fn only_key_events_pass() {
    assert_eq!(translate_event(&InputEvent::new(EventType::KEY, 30, 1)), Some(KeyEvent { code: 30, value: 1 }));
    assert_eq!(translate_event(&InputEvent::new(EventType::REL, 0, 1)), None);
}
```
- [ ] **Step 2:** `cargo test devices capture` → FAIL.
- [ ] **Step 3:** Implementare:
  - `list_keyboards`: `evdev::enumerate()`, per ciascun device nome = `device.name().unwrap_or("")`, `input_id()` → vendor/product, `supported_keys()` contiene `KEY_A`, `KEY_Z`, `KEY_SPACE`, `KEY_ENTER`; filtrare con `looks_like_keyboard`; ordinare per nome.
  - `match_saved`: exact (name+vendor+product) → fallback name → fallback vendor+product.
  - `translate_event`: `EventType::KEY` → `Some(KeyEvent { code: ev.code(), value: ev.value() })`, altrimenti `None`.
  - `start_capture`: thread `std::thread` che apre `evdev::Device::open(&info.path)` poi `grab()`, imposta nonblocking/poll sul fd (timeout 10 ms per controllare `stop: Arc<AtomicBool>`), legge eventi con `fetch_events()`, invia `tx.blocking_send(key_event)` per ogni `translate_event` `Some`, su errore/stop esce, in ogni caso `ungrab()` (se il device è sparito ignorare l'errore). `CaptureHandle::drop` setta `stop` e joinna (senza panic se il thread è già morto).
- [ ] **Step 4:** `cargo test devices capture` → PASS; commit `"add keyboard enumeration and evdev capture"`.

### Task 7: Iniezione uinput e stato tasti premuti

**Files:** Create: `src/inject.rs`, `src/state.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produce (`inject.rs`): `pub trait KeySink: Send { fn key(&mut self, code: u16, value: i32) -> Result<()>; fn release_all(&mut self, pressed: &BTreeSet<u16>) -> Result<()>; }`; `UinputKeyboard` con `pub fn new() -> Result<Self>` e impl `KeySink`.
- Produce (`state.rs`): `PressedKeys` con `pub fn apply(&mut self, code: u16, value: i32)` (value 1 o 2 inserisce/aggiorna, value 0 rimuove), `pub fn set(&self) -> &BTreeSet<u16>`, `pub fn clear(&mut self)`.

- [ ] **Step 1:** Test:
```rust
// state.rs
#[test] fn tracks_press_repeat_release() {
    let mut p = PressedKeys::default();
    p.apply(42, 1); p.apply(42, 2); assert!(p.set().contains(&42));
    p.apply(42, 0); assert!(p.set().is_empty());
}
// inject.rs
struct FakeSink { events: Vec<(u16, i32)> }
impl KeySink for FakeSink { /* registra (code, value) */ }
#[test] fn release_all_releases_each_pressed_key_once_and_syn() {
    let mut s = FakeSink::default(); let mut p = BTreeSet::from([42, 57]);
    s.release_all(&p).unwrap();
    assert_eq!(s.events.iter().filter(|(c, v)| *v == 0 && (*c == 42 || *c == 57)).count(), 2);
}
#[test] #[ignore = "richiede /dev/uinput"] fn uinput_device_created() {
    assert!(UinputKeyboard::new().is_ok());
}
```
(`FakeSink` implementa anche `key`; `release_all` di default nel trait se utile.)
- [ ] **Step 2:** `cargo test state inject` → FAIL.
- [ ] **Step 3:** Implementare: `UinputKeyboard::new` con `evdev::uinput::VirtualDeviceBuilder::new()?.name("Tastiera Wireless Virtual")` + `AttributeSet<Key>` contenente `KeyCode::new(c)` per `c` in `1..=248` più `0x160..=0x18f` (multimedia), `with_keys(&keys)?.build()?`; `key` scrive `[InputEvent::new(EventType::KEY, code, value), InputEvent::new(EventType::SYN, 0, 0)]` con `dev.emit(...)`; `release_all` invia value 0 per ogni tasto premuto in un'unica `emit` terminata da `SYN_REPORT`.
- [ ] **Step 4:** `cargo test state inject` → PASS; `cargo test -- --ignored uinput_device_created` su questa macchina → PASS (se /dev/uinput non è accessibile, riportarlo e verificare dopo l'installer); commit `"add uinput injector and pressed key state"`.

### Task 8: Macchina a stati del focus host

**Files:** Modify: `src/state.rs`

**Interfaces:**
- Produce: `HostFocus` (default) con `request_focus(&mut self, client_id: u64) -> FocusOutcome { pub grant_to: u64, pub release_previous: Option<u64> }`, `set_local(&mut self) -> Option<u64>`, `client_disconnected(&mut self, client_id: u64) -> bool`, `keyboard_lost(&mut self) -> Option<u64>`, `active(&self) -> Option<u64>`.

- [ ] **Step 1:** Test:
  - `focus_requests_switch_active`: `request_focus(1)` → `{1, None}`; `request_focus(2)` → `{2, Some(1)}`; `active() == Some(2)`.
  - `repeat_same_client_no_release`: secondo `request_focus(2)` → `{2, None}`.
  - `set_local_releases_active`: `active` → `Some(2)`, poi `active() == None`, seconda chiamata `None`.
  - `disconnect_active_returns_true_and_clears`; `disconnect_non_active_false`.
  - `keyboard_lost_releases_active_and_goes_local`.
- [ ] **Step 2:** `cargo test state` → FAIL.
- [ ] **Step 3:** Implementare `HostFocus` con `active: Option<u64>` secondo i test.
- [ ] **Step 4:** `cargo test state` → PASS; commit `"add host focus state machine"`.

### Task 9: Server sessione TLS

**Files:** Create: `src/net/mod.rs`, `src/net/host.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produce: `net::host::HostEvent { Connected { id: u64, name: String, out: tokio::sync::mpsc::Sender<SessionMsg> }, FocusRequest { id: u64 }, Disconnected { id: u64 } }`; `run_session_server(listener: TcpListener, tls: Arc<rustls::ServerConfig>, allowed: Arc<tokio::sync::RwLock<Vec<PairedClient>>>, events: tokio::sync::mpsc::Sender<HostEvent>) -> Result<()>`.
- Contratto: per ogni connessione accettata fa TLS acceptor (timeout 5 s); dopo handshake legge `Hello { version: 1, name }` (timeout 5 s), verifica che il fingerprint del cert client sia in `allowed` (se no chiude). Poi loop lettura: `FocusRequest` → evento; `Ping` → risponde `Pong`; `Key` o altro dai client → ignorato/loggato; EOF/errore → `Disconnected`. Un task writer dedicato consuma `out` e scrive frame con `write_all`+`flush` immediati (`TCP_NODELAY` su accepted stream). `Hello` viene verificato anche contro il nome noto: si usa il nome dal Hello solo se il fingerprint è autorizzato. Keepalive: il client invia `Ping` ogni 5 s; se l'host resta senza dati per 15 s sulla lettura della sessione, la chiude ed emette `Disconnected { id }` (niente nuovo accept prima che chiuda).

- [ ] **Step 1:** Test di integrazione in `tests/e2e_local.rs` (helper `pair_two_identities()` in comune con Task 10/11):
  - `paired_client_connects_and_requests_focus`: server su `127.0.0.1:0` con `allowed = [client_paired]`, client TLS pinned, invia `Hello`, riceve `Connected`, invia `FocusRequest` → evento `FocusRequest { id }`; server invia `Pong`/`Release` tramite `out` → client li legge.
  - `unpaired_client_cert_is_rejected`: identity client diversa da quella pinnata → handshake fallisce e nessun evento `Connected`.
  - `disconnect_emits_event`: chiusura client → evento `Disconnected { id }` entro 1 s.
- [ ] **Step 2:** `cargo test --test e2e_local` → FAIL.
- [ ] **Step 3:** Implementare `src/net/host.rs`; in `net/mod.rs` `pub mod host;`. `src/lib.rs`: `pub mod net;`.
- [ ] **Step 4:** `cargo test --test e2e_local` → PASS; commit `"add TLS session server"`.

### Task 10: Server e flusso di accoppiamento

**Files:** Create: `src/net/pairing.rs`; Modify: `src/net/mod.rs`, `tests/e2e_local.rs`

**Interfaces:**
- Produce: `ActiveCode { pub code: String, pub expires_at: Instant, pub attempts: u8 }`; `PairingSlot = Arc<tokio::sync::Mutex<Option<ActiveCode>>>`; `PairingEvent { Paired(PairedClient), Failed { reason: String } }`; `run_pairing_server(listener: TcpListener, identity: Arc<Identity>, host_name: String, slot: PairingSlot, events: tokio::sync::mpsc::Sender<PairingEvent>) -> Result<()>`.
- Contratto: su connessione si usa un `Semaphore` da 8 per le connessioni simultanee (`try_acquire`: le additionali vengono chiuse subito, niente code/contatore manuale) e poi si **tiene il mutex dello slot per l'intera durata di `accept_pairing`** (timeout ≤ 10 s), usando `try_lock`: se lo slot è già occupato da un'altra connessione la nuova viene chiusta (niente coda). Sotto lock: verifica che ci sia `Some(code)` e `expires_at > now` (se scaduto: `take()` e chiudi senza pairing); esegui `crypto::accept_pairing`; su successo `slot.take()` **prima** di emettere `Paired(client)` (monouso atomico, niente doppie sessioni con lo stesso codice); su fallimento incrementa `attempts`, a `>= 5` svuota lo slot ed emette `Failed { reason: "troppi tentativi" }` — motivo sempre generico, mai fingerprint/chiamate interne. Timeout 10 s per connessione. Il server limita a 8 connessioni simultanee di pairing (le additionali vengono chiuse subito) per tenere sotto controllo il DoS.

- [ ] **Step 1:** Test in `tests/e2e_local.rs`:
  - `pairing_happy_path_emits_paired`: slot con codice `"042917"` non scaduto; client `crypto::pair_client` → ok; evento `Paired` con fingerprint del client; slot ora `None` (monouso).
  - `pairing_wrong_code_increments_attempts_and_invalidates_after_five`: 5 connessioni con codice errato → `attempts` cresce, al 5° `Failed` e slot `None`.
  - `expired_code_rejected`: `expires_at = Instant::now() - 1s` → `pair_client` fallisce.
- [ ] **Step 2:** `cargo test --test e2e_local` → FAIL.
- [ ] **Step 3:** Implementare `src/net/pairing.rs`; aggiornare `net/mod.rs`.
- [ ] **Step 4:** `cargo test --test e2e_local` → PASS; commit `"add pairing server"`.

### Task 11: Connessione client

**Files:** Create: `src/net/client.rs`; Modify: `src/net/mod.rs`, `tests/e2e_local.rs`

**Interfaces:**
- Produce: `ClientConn { .. }` con `pub async fn connect(addr: SocketAddr, tls: Arc<rustls::ClientConfig>, name: &str) -> Result<Self>` (TCP connect timeout 3 s, `set_nodelay(true)`, TLS, invia `Hello { version: 1, name }`), `pub async fn send(&mut self, msg: &SessionMsg) -> Result<()>` (frame + `flush`), `pub async fn recv(&mut self) -> Result<SessionMsg>` (timeout 60 s; EOF/errore → `Err`); `pub fn release_after_release_msg(sink: &mut dyn KeySink, pressed: &BTreeSet<u16>)`.

- [ ] **Step 1:** Test in `tests/e2e_local.rs`:
  - `client_connects_lists_and_reads_release`: avvia server Task 9, `ClientConn::connect` → ok; server manda `Release`, `conn.recv()` == `Release`.
  - `client_receives_key_and_releases_on_release`: con `FakeSink`, riceve `Key { code: 30, value: 1 }` → sink registra (30,1), `PressedKeys` contiene 30; poi `Release` → `release_all` genera (30,0) e `PressedKeys` vuoto.
  - `focus_roundtrip`: client manda `FocusRequest`, server risponde `FocusGranted` → `recv()` == `FocusGranted`.
- [ ] **Step 2:** `cargo test --test e2e_local` → FAIL.
- [ ] **Step 3:** Implementare `src/net/client.rs`; aggiornare `net/mod.rs`. (Il loop di riconnessione con backoff 1→2→5 s e la gestione di `Release`/disconnessione stanno nel backend, Task 12.)
- [ ] **Step 4:** `cargo test --test e2e_local` → PASS; commit `"add client session connection"`.

### Task 12: Backend — runtime, orchestrazione host/client, comandi UI

**Files:** Create: `src/backend.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produce:
```rust
pub enum UiCommand {
    StartHost { device: SavedDevice }, PairNewClient, CancelPairing,
    RemoveClient { fingerprint: String }, StartClient,
    PairClient { code: String, host_addr: Option<String> },
    ClickWidget, Quit,
}
pub enum StatusSnapshot {
    Unconfigured, HostWaitingDevice, HostLocal, HostRemote { client: String },
    ClientConnecting, ClientIdle { host: String }, ClientActive, ClientError(String),
}
pub enum BackendEvent {
    Status(StatusSnapshot),
    PairingCode { code: String, expires_at: std::time::Instant },
    PairingFinished { ok: bool, message: String },
    PairedClients(Vec<PairedClient>),
    HostsFound(Vec<HostAnnounce>),
}
pub struct Backend { .. }
impl Backend {
    pub fn spawn(wake: impl Fn() + Send + Sync + 'static) -> Self; // usa config_dir()
    pub fn spawn_in(dir: PathBuf, wake: impl Fn() + Send + Sync + 'static) -> Self; // test
    pub fn send(&self, cmd: UiCommand);
    pub fn poll_events(&self) -> Vec<BackendEvent>;
}
```
- Contratto host: identità in `dir`; discovery responder sempre attivo (announce con `pairing = slot.is_some()`; nome = `host_name` o hostname da `/proc/sys/kernel/hostname` fallback `"PC"`; fingerprint = proprio); server sessione su `0.0.0.0:47821`, pairing su `0.0.0.0:47822`; watcher tastiera ogni 1 s (`match_saved` su `list_keyboards`): aggiorna `HostWaitingDevice`/`HostLocal`; se non c'è tastiera mentre un client è attivo → `focus.keyboard_lost()` → `Release` al client e stato `HostWaitingDevice`. Un `StartHost` con tastiera diversa da quella salvata sovrascrive `shared_keyboard` in config e riparte la ricerca della nuova tastiera. `FocusRequest { id }`: se tastiera presente → `focus.request_focus(id)`, invia `Release` al precedente, ferma la capture precedente, avvia `start_capture` con un canale verso un task che inoltra `SessionMsg::Key { code, value }` al client attivo, invia `FocusGranted`, stato `HostRemote { client }`. `ClickWidget` in host → `focus.set_local()` → `Release`, ferma capture, stato `HostLocal`. `Disconnected` attivo → come locale. `PairNewClient` → codice random 6 cifre con CSPRNG uniforme `rand::rng().random_range(0..1_000_000u32)` formattato `format!("{:06}", n)` (MAI `random::<u32>() % 1_000_000`, introduce bias; niente `OsRng.try_next_u64` + modulo), slot `ActiveCode { expires_at: now+120s, attempts: 0 }`, emette `PairingCode` e task timer che alla scadenza svuota slot **solo se lo slot contiene ancora QUELLO stesso codice** (confronto per generazione/identificatore del code, non per tempo): evita che un timer vecchio di `PairNewClient`/`CancelPairing` cancelli un codice nuovo. Il codice NON va mai nei log né in `PairingFinished`/messaggi di errore: viaggia solo sul canale UI. `PairingEvent::Paired` → aggiunge/aggiorna `paired_clients` in config (dedupe per fingerprint), salva, aggiorna `allowed`, emette `PairedClients` + `PairingFinished { ok: true, message: "PC accoppiato" }`. `RemoveClient` → rimuove, salva, emette `PairedClients`. Se quel client è connesso o attivo: gli si invia prima `Release` e la sessione viene chiusa, poi si rimuove da config.
- Contratto client: all'avvio (o `StartClient`) loop di connessione: indirizzo = `config.host_addr` se presente e raggiungibile, altrimenti `discover` filtrando `fingerprint == host_fingerprint`; connect con `client_tls_config`; stato `ClientConnecting` → `ClientIdle { host }`; task select su messaggi in arrivo (`Key` → sink.key + `PressedKeys`, `FocusGranted` → `ClientActive`, `Release` → `release_all` + `ClientIdle`, `Ping` → `Pong`) e comandi UI (`ClickWidget` in client conn → invia `FocusRequest`); su errore/EOF → `release_all`, stato `ClientConnecting`, backoff 1/2/5 s e ritenta (ricalcolando l'indirizzo). `PairClient { code, host_addr: None }` → `discover` filtrando `pairing == true`: 0 → `PairingFinished { ok:false, message:"Nessun host in attesa" }`; 1 → pari subito; >1 → emette `HostsFound` e attende il comando successivo con `host_addr: Some`. Con `host_addr: Some` → `pair_client` TCP su `47822`; successo → salva `host_fingerprint/host_name/host_addr`, emette `PairingFinished { ok:true,.. }` e avvia loop client; errore → `PairingFinished { ok:false, message: <errore> }`.
- `wake()` va chiamata dopo ogni evento inviato e dopo ogni `Status` cambiato.

- [ ] **Step 1:** Test in `backend.rs` (`#[tokio::test]` o test normale con attese brevi su `poll_events`):
  - `initial_status_unconfigured` con tempdir e `Config::default()` → primo evento `Status(Unconfigured)`.
  - `start_host_saves_role_and_waits_for_missing_device`: `StartHost { device: SavedDevice{ name:"Non Esiste", ..} }` → config persa con `role = Some(Host)` e `shared_keyboard` salvato; evento `Status(HostWaitingDevice)`.
  - `pair_new_client_emits_six_digit_code`: con config host, `PairNewClient` → `PairingCode` con `code.len()==6 && code.chars().all(|c| c.is_ascii_digit())` e `expires_at` tra 100 e 125 s.
  - `client_role_starts_connecting`: config con `role=Some(Client), host_fingerprint=Some("00"*32), host_addr=Some("127.0.0.1:1")` → entro 2 s evento `Status(ClientConnecting)` e `ClientError`/nessun panic.
- [ ] **Step 2:** `cargo test backend` → FAIL.
- [ ] **Step 3:** Implementare `src/backend.rs`: un thread dedicato con `tokio::runtime::Builder::new_multi_thread().enable_all().build()`; canali `tokio::sync::mpsc::unbounded_channel<UiCommand>` per i comandi e `std::sync::mpsc::channel<BackendEvent>` verso la UI; supervisor con `tokio::select!` su comandi, eventi di rete e tick watcher (`tokio::time::interval(1s)`). Log via `tracing`.
- [ ] **Step 4:** `cargo test backend` → PASS; `cargo test` → PASS; commit `"add backend orchestration"`.

### Task 13: Tema e wizard di configurazione

**Files:** Create: `src/ui/mod.rs`, `src/ui/theme.rs`, `src/ui/setup.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produce (`theme.rs`): costanti colori `BG, CARD, CARD_HOVER, ACCENT, ACTIVE, REMOTE, INACTIVE, DANGER, TEXT, MUTED: Color32`; `apply(ctx: &egui::Context)` (visuals dark, rounding 12, spacing 12, font heading 26).
- Produce (`ui/mod.rs`): `enum Screen { RoleChoice, KeyboardChoice, HostPairing, HostManage, ClientPair, Widget }`; `enum SetupAction { ChooseHost, ChooseClient, SelectDevice(SavedDevice), Refresh, Continue, PairNew, CancelPair, RemoveClient(String), PairClient { code: String, host_addr: Option<String> }, Back, Quit }`; helper testabili `pub fn is_valid_code(s: &str) -> bool` (6 cifre ASCII), `pub fn format_countdown(secs: u64) -> String` (`"1:59"`), `pub fn status_widget_color(s: &StatusSnapshot) -> Color32`.
- Produce (`setup.rs`): `pub fn show(ui: &mut egui::Ui, screen: &mut Screen, model: &SetupModel) -> Option<SetupAction>` dove `SetupModel { keyboards: Vec<KeyboardInfo>, selected: Option<SavedDevice>, code: Option<String>, code_remaining_secs: u64, paired_clients: Vec<PairedClient>, hosts: Vec<HostAnnounce>, code_input: String, advanced_open: bool, advanced_addr: String, busy: bool, message: Option<String> }`.

- [ ] **Step 1:** Test unitari in `ui/mod.rs`:
```rust
#[test] fn code_validation() { assert!(is_valid_code("012345")); assert!(!is_valid_code("12345")); assert!(!is_valid_code("12a456")); }
#[test] fn countdown_format() { assert_eq!(format_countdown(119), "1:59"); assert_eq!(format_countdown(0), "0:00"); }
#[test] fn widget_colors_by_status() { /* HostLocal => ACCENT; HostRemote => REMOTE; ClientActive => ACTIVE; ClientIdle/Connecting => INACTIVE; ClientError => DANGER */ }
```
- [ ] **Step 2:** `cargo test ui` → FAIL.
- [ ] **Step 3:** Implementare `theme.rs` e `ui/mod.rs` helper + `setup.rs` con le schermate (finestra wizard ~520×640, non ridimensionabile):
  - `RoleChoice`: titolo "Da dove vuoi condividere la tastiera?", due card cliccabili grandi "Questo PC ha la tastiera" / "Questo PC la riceve", una riga di spiegazione ciascuna.
  - `KeyboardChoice`: "Quale tastiera vuoi condividere?", card per ogni `KeyboardInfo` con nome, badge "Bluetooth" (vendor/product del device) o "USB" — stringa mostrata: nome device e stato; card selezionata evidenziata; pulsante "Aggiorna" (`Refresh`), "Continua" (`SelectDevice` + `Continue`: emettere `SelectDevice` al click card e `Continue` al pulsante; disabilitato senza selezione), link "Indietro".
  - `HostPairing`: se `code` presente mostra codice in grande (font monospace 44, spaziatura), countdown `format_countdown`, testo "Sull'altro PC apri l'app e inserisci questo codice", pulsante "Annulla"; se assente pulsante grande "Accoppia un altro PC" (`PairNew`). Sotto: sezione "PC accoppiati" con nome + bottone "Rimuovi" (`RemoveClient`), e `message` se presente. Link "Gestisci PC" non serve: la lista è già qui. `Back` verso `Widget` ("Chiudi").
  - `ClientPair`: sei caselle grandi per il codice (un `TextEdit` centrato con font 32, filtro `is_valid_code`/solo cifre, max 6), pulsante "Accoppia" abilitato a 6 cifre (`PairClient { code, host_addr: advanced_addr if compilato }`), sezione chiusa "Opzioni avanzate" con campo "Indirizzo host (ip:porta)"; se `hosts.len() > 1` mostra la lista di card host cliccabili che emettono `PairClient { host_addr: Some(addr) }`; spinner + `message`; "Indietro" solo se già configurato altrimenti "Esci" (`Quit`).
  - `HostManage`: lista PC accoppiati con "Rimuovi"; "Accoppia un altro PC" (`PairNew`); "Chiudi" (`Back`).
- [ ] **Step 4:** `cargo test ui` → PASS e `cargo build` compila; commit `"add theme and setup wizard ui"`.

### Task 14: Quadratino, app eframe e main

**Files:** Create: `src/ui/widget.rs`, `src/app.rs`; Modify: `src/main.rs`, `src/ui/mod.rs`, `src/lib.rs`

**Interfaces:**
- Produce (`widget.rs`): `enum WidgetAction { Click, PairNew, Manage, ChangeKeyboard, Quit }`; `pub fn show(ctx: &egui::Context, status: &StatusSnapshot) -> Option<WidgetAction>` — disegna il quadratino nel viewport principale (64×64): rettangolo arrotondato 16 px colorato con `status_widget_color`, bordo morbido, piccolo indicatore; tooltip con stato in italiano ("Scrive qui", "Attiva su: <PC>", "In attesa", "Non connesso", "Tastiera non trovata"); trascinamento con `ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag)` quando `response.dragged()`; click sinistro → `Click`; menu contestuale (tasto destro) con "Accoppia nuovo PC" (`PairNew`, solo host), "PC accoppiati" (`Manage`, solo host), "Cambia tastiera" (`ChangeKeyboard`, solo host), "Esci" (`Quit`).
- Produce (`app.rs`): `pub struct App` che implementa `eframe::App`; possiede `Backend`, `Screen`, `SetupModel`, `StatusSnapshot`, timer per countdown; in `update`: drena `backend.poll_events()` aggiornando modello/schermo (`PairingCode` → `Screen::HostPairing` con codice e scadenza; `PairedClients` → lista; `PairingFinished ok` → messaggio e torna a `Widget` se era un pairing di un nuovo client? per host resta in `HostPairing` con messaggio; per client ok → `Widget`; `HostsFound` → lista host), poi se `screen != Widget` mostra viewport wizard con `ctx.show_viewport_immediate(ViewportId::from_hash_of("setup"), ViewportBuilder::default().with_title("Tastiera Wireless").with_inner_size([520.0, 640.0]).with_resizable(false), |ctx, _| ...)` e nasconde il widget (`ViewportCommand::Visible(false)`); altrimenti rende visibile il widget e chiama `widget::show`, traducendo `WidgetAction` in `UiCommand`: `Click` → `UiCommand::ClickWidget`, `PairNew` → `Screen::HostPairing` + `PairNewClient`, `ChangeKeyboard` → `Screen::KeyboardChoice`, `Manage` → `Screen::HostManage`, `Quit` → `ctx.send_viewport_cmd(Close)`.
  - Screens iniziali: config `role == None` → `RoleChoice`; `Host` → `Widget` (se `host_name` mancante lo imposta e salva) ; `Client` → se `host_fingerprint` mancante → `ClientPair` altrimenti `Widget`.
  - `ChooseHost` → `KeyboardChoice` (chiama `list_keyboards()`); `SelectDevice` + `Continue` → `UiCommand::StartHost { device }`, salva `host_name` = hostname PC, `Screen::HostPairing` e invia `PairNewClient`; `ChooseClient` → `Screen::ClientPair` + `UiCommand::StartClient`.
  - `ctx.request_repaint_after(Duration::from_millis(200))` per aggiornare countdown/stato; il backend chiama `wake` = `ctx.request_repaint()`.
- `main.rs`: parse `--autostart` (ignorato salvo log), `--version` stampa versione ed esce; init `tracing_subscriber` su stderr con `RUST_LOG` default `info`; carica config per scegliere schermo iniziale; `eframe::run_native("Tastiera Wireless", ViewportBuilder::default().with_inner_size([64.0, 64.0]).with_decorations(false).with_resizable(false).with_window_level(WindowLevel::AlwaysOnTop).with_transparent(true), Box::new(|cc| Ok(Box::new(App::new(cc)))))`. `lib.rs` dichiara `pub mod ui; pub mod app; pub mod backend; pub mod devices; pub mod capture; pub mod inject; pub mod state; pub mod discovery; pub mod crypto; pub mod protocol;`.

- [ ] **Step 1:** Implementare `widget.rs`, `app.rs`, `main.rs` collegando `Backend` (Task 12) e setup (Task 13). Verificare i nomi delle API eframe del crate scaricato (0.3x): `ViewportCommand::StartDrag/Visible/Close`, `ViewportBuilder::with_inner_size/with_decorations/with_window_level/with_transparent`, `egui::ViewportId`, `show_viewport_immediate`. NotaWayland: su Wayland winit non garantisce always-on-top né posizione fissa; il quadratino resta trascinabile con egui e il README documenta il workaround per KDE (regola finestra KWin con classe "Tastiera Wireless"). Esci di emergenza dalla sessione remota: basta un clic sul quadratino (il mouse non viene mai catturato dalla grab); in caso di perdita della connessione il client rilascia da solo tutti i tasti premuti.
- [ ] **Step 2:** `cargo build` → compila; `cargo clippy --all-targets -- -D warnings` → pulito.
- [ ] **Step 3:** Smoke test manuale su questo PC (KDE Wayland): spostare `~/.config/tastiera-wireless` (se esiste) in backup; `cargo run` → appare il wizard "Da dove vuoi condividere la tastiera?"; scegliere "Questo PC ha la tastiera" → lista contiene "Keyboard K780 Keyboard" e la tastiera USB; selezionarla → Continua → schermo con codice a 6 cifre e countdown; chiudere → il wizard si chiude e resta il quadratino 64×64 trascinabile; tasto destro → menu. Poi ripristinare/rimuovere la config di test. Verificare inoltre che il log (RUST_LOG=debug) non contenga il codice a 6 cifre emesso, né fingerprint delle identità o materiale chiave.
- [ ] **Step 4:** commit `"add widget, eframe app and main entry"`.

### Task 15: Installer, packaging, release GitHub, README

**Files:** Create: `install.sh`, `packaging/60-tastiera-wireless.rules`, `packaging/tastiera-wireless.desktop`, `.github/workflows/release.yml`, `README.md`, `LICENSE` (MIT); Modify: `.gitignore`

**Interfaces:**
- `packaging/60-tastiera-wireless.rules`:
```
KERNEL=="uinput", SUBSYSTEM=="misc", TAG+="uaccess", OPTIONS+="static_node=uinput"
SUBSYSTEM=="input", KERNEL=="event*", TAG+="uaccess"
```
(verificato su questo PC: `/dev/input/event14` della K780 oggi non è leggibile dall'utente, il TAG uaccess risolve al login sulla sessione attiva; `/dev/uinput` ha già l'ACL.) `TAG+=uaccess` concede accesso ai soli utenti con sessione locale attiva (non a un uid fissato): è lo standard delle distro e la revoca è banale togliendo la regola; il README esplicita chi ne beneficia.
- `install.sh` (bash, `set -euo pipefail`, eseguibile): variabili `REPO="${TW_REPO:-gianni/tastiera-wireless}"`, `BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"`, `RULE=/etc/udev/rules.d/60-tastiera-wireless.rules`, `AUTOSTART="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/tastiera-wireless.desktop"`. Flag: nessuno = installa; `--uninstall` = rimuove binario, regola udev (sudo), autostart (lascia la config; `--purge` rimuove anche `~/.config/tastiera-wireless`); `--dry-run` = stampa le azioni senza eseguirle. Architettura: `uname -m` → `x86_64` → target `x86_64-unknown-linux-gnu`, `aarch64` → `aarch64-unknown-linux-gnu`, altro → errore chiaro. Scarica `https://github.com/$REPO/releases/latest/download/tastiera-wireless-$TARGET.tar.gz` e `SHA256SUMS` in una dir temporanea (`mktemp -d`, trap cleanup), verifica `sha256sum -c` della riga del tarball, estrae il binario in `$BIN_DIR` con `install -m 755`. Copia la regola udev con `sudo install -m 644` (conferma visibile) e `sudo udevadm control --reload-rules && sudo udevadm trigger --subsystem-match=misc --subsystem-match=input`. Crea il file autostart con `Exec=$BIN_DIR/tastiera-wireless --autostart` e `X-GNOME-Autostart-enabled=true`. `check_deps()`: se `ldconfig -p` non trova `libGL.so.1`/`libEGL.so.1`/`libxkbcommon.so.0` stampa avviso con suggerimento pacchetti per Arch (`libglvnd libxkbcommon`), Debian/Ubuntu (`libgl1 libegl1 libxkbcommon0`), Fedora (`mesa-libGL mesa-libEGL libxkbcommon`). A fine install: messaggio "Installa completato: avvia 'tastiera-wireless' dal menu o rilogga per l'avvio automatico". Nessun `sudo` oltre a udev. `REPO` viene validato con `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$` prima dell'uso; `TW_REPO` sovrascrive il repo solo per test/fork e la fiducia è quella di chi lo ospita (notato nel README). L'installer è idempotente: riavviarlo non crea duplicati né rompe la configurazione.
- `packaging/tastiera-wireless.desktop`: modello con `Type=Application`, `Name=Tastiera Wireless`, `Exec=tastiera-wireless --autostart`, `X-GNOME-Autostart-enabled=true`, `NoDisplay=true` (usato da `--dry-run`/documentazione; l'installer scrive il path assoluto).
- `.github/workflows/release.yml`: trigger `push: tags: ['v*']`; permessi `contents: write`; job `build` matrix: `x86_64-unknown-linux-gnu` (runner `ubuntu-22.04`), `aarch64-unknown-linux-gnu` (runner `ubuntu-24.04-arm` se disponibile, altrimenti `cross` su ubuntu-latest); `cargo build --release --locked --target $TARGET`; per aarch64 su runner x86 usare `cross`; esegue `cargo audit` prima di caricare l'artifact (fallisce su advisory critiche); carica artifact `tastiera-wireless-$TARGET`. Job `release` necesita `build`: scarica artifact, crea tarball `tastiera-wireless-$TARGET.tar.gz` con dentro il binario (gia nominato `tastiera-wireless`), genera `SHA256SUMS` (una riga per tarball, formato `sha256  nome`), `gh release create "$GITHUB_REF_NAME" --generate-notes --title "$GITHUB_REF_NAME" *.tar.gz SHA256SUMS`.
- `README.md` (italiano): descrizione, come funziona (host/client, quadratino, codice 6 cifre), installazione con `curl -fsSL https://raw.githubusercontent.com/gianni/tastiera-wireless/main/install.sh | bash` (nota: sostituire `gianni/tastiera-wireless` col repo reale prima di pubblicare), primo avvio host/client, sicurezza (SPAKE2, TLS pinnato, codice monouso), disinstallazione, build da sorgente (`cargo build --release`), requisiti (Linux + systemd-logind/udev; desktop X11/Wayland), risoluzione problemi (tastiera non visibile → controllare `ls /dev/input/by-id`, permessi udev; broadcast bloccato → usare "Opzioni avanzate" con IP host).

- [ ] **Step 1:** Creare i file; `chmod +x install.sh`. Rendere `REPO` e i link del README coerenti con il futuro repo GitHub (se l'utente comunica il nome, usarlo; altrimenti lasciare `gianni/tastiera-wireless` con nota in README).
- [ ] **Step 2:** Verificare: `bash -n install.sh`; `shellcheck install.sh` se installato; `./install.sh --dry-run` stampa download/verifica/install/udev/autostart e termina 0 senza modifiche; `./install.sh --uninstall --dry-run` idem; `cargo build --release --locked` ok.
- [ ] **Step 3:** Testare la regola udev su questo PC: `sudo install -m 644 packaging/60-tastiera-wireless.rules /etc/udev/rules.d/60-tastiera-wireless.rules && sudo udevadm control --reload-rules && sudo udevadm trigger --subsystem-match=misc --subsystem-match=input`, poi `test -r /dev/input/event14` (o l'eventN attuale della K780) → leggibile; `cargo test -- --ignored uinput_device_created` → PASS.
- [ ] **Step 4:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` → tutti PASS; commit `"add installer, packaging, release workflow and readme"`.

---

## Verifica finale (manuale, due PC)

1. Su questo PC: `cargo build --release` e avvio del binario (oppure `install.sh` da release); wizard → "Questo PC ha la tastiera" → selezionare "Keyboard K780 Keyboard" → codice a 6 cifre.
2. Sul PC `192.168.1.122`: stesso binario (release/installer) → "Questo PC la riceve" → inserire il codice → "Trovato: gianni ✓" → compare il quadratino grigio.
3. Cliccare il quadratino sul 122: diventa verde; la K780 scrive sul 122 (accenti/layout italiano compresi) e non su questo PC; misura a occhio: nessun ritardo percepibile.
4. Cliccare il quadratino qui: torna blu, la K780 riscrive in locale; il quadratino sul 122 torna grigio.
5. Tenere premuto Shift sul 122 mentre si clicca il quadratino qui → il 122 non ha Shift bloccato.
6. Scollegare/riconnettere la K780 mentre il 122 è attivo → dopo ≤ 2 s il 122 torna grigio e qui si scrive in locale; al ritorno della K780 il quadratino qui torna blu.
7. Riavviare entrambi i PC → i quadratini riappaiono e il 122 si riconnette da solo senza codice.
8. Aggiungere un terzo PC (o simulare con un altro utente/VM in LAN) → ripetere l'accoppiamento; verificare che i 3 PC siano indipendenti e che solo uno alla volta sia verde.

## Self-review del piano

- Copertura: requisiti (Rust, quadratino, clic per attivare, PC infiniti, codice 6 cifre, SPAKE2+TLS, installer per tutti, wizard gradevole con scelta tastiera, GitHub Actions, README) mappati nei Task 1–15.
- Tipi: `SavedDevice`/`PairedClient`/`HostAnnounce`/`StatusSnapshot`/`UiCommand`/`BackendEvent` usati coerentemente tra Task 1, 5, 12, 13, 14; `SessionMsg` tra Task 2, 9, 11, 12; `KeySink` tra Task 7 e 11.
- Step: ogni test ha nome e asserzioni; ogni implementazione ha firma e file; nessun "TBD".

