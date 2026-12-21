//! Identità locale, certificati e pairing SPAKE2 con conferma MAC direzionale.
//!
//! Task 3 del piano [`docs/PLAN.md`]. Modulo Linux-only (usa `libc` per la
//! disciplina anti-TOCTOU dell'identità, come `config.rs`) e pensato per essere
//! usato da una sola istanza dell'app: la serializzazione cross-process è data
//! da un `flock(LOCK_EX)` su `.identity.lock` nella directory dell'identità.
//!
//! # SECURITY (SEC-01 / TS3-11)
//! `pair_client`/`accept_pairing*` sono PRIMITIVE stateless: non contano tentativi,
//! non scadono codici, non serializzano lockout e non mantengono stato tra chiamate.
//! Vanno esposte SOLO al Task 10, che deve applicarci sopra rate-limit globale
//! (5 tentativi), scadenza breve del codice (~120 s) e monouso atomico, limite di
//! connessioni concorrenti e mutex dello slot prima di ogni accept; il listener di
//! pairing è vincolato a LAN/loopback, mai esposto su `0.0.0.0` pubblico. Chiamare
//! [`load_or_create_identity`] (sincrono, può bloccare sul lock) in `spawn_blocking`,
//! mai dentro l'handshake di pairing.
//!
//! ## Verdetti di sicurezza conciliati (stage 2, due revisioni indipendenti)
//! Il piano è stato approvato da due sessioni security senza finding bloccanti; i
//! contrasti sono stati risolti così:
//! - `O_NOFOLLOW` obbligatorio su file identità/lock/tmp e componente finale della
//!   walk; sui componenti intermedi il symlink è ammesso SOLO se l'fd risolto passa
//!   i controlli owner/permessi (`st_uid == geteuid()` non scrivibile da group/other,
//!   oppure root con 0755 o sticky), altrimenti fail-closed su `ELOOP` (compatibilità
//!   `$HOME` symlinkato senza rompere gli ambienti validi);
//! - una sola deadline per handshake, che avvolge l'intera operazione in `timeout_at`;
//!   ricontrollo esplicito prima di ogni scrittura (`PairReply` e `PairAccept`) oltre
//!   ai timeout per frame;
//! - zeroization best-effort senza nuove dipendenze (`write_volatile`): il segreto
//!   SPAKE2 è azzerato dopo la copia nel buffer target, `K` è tenuto in un guard RAII
//!   con wipe in `Drop` (copre anche gli early-return) e `Identity` azzera `key_der`
//!   nel proprio `Drop`; residui su heap interno, swap o core dump restano rischio
//!   documentato;
//! - domain separation dei MAC: label direzionali + `PAIRING_VERSION` nel transcript +
//!   `SPAKE_ID` fisso; nessun prefisso letterale aggiuntivo per preservare i vettori
//!   golden del piano (il transcript è usato exclusively dai MAC di pairing).
//!
//! ## Modello di sicurezza restante (requisiti TS3/S1-S15)
//! - il codice di pairing viaggia SOLO come password SPAKE2: mai in frame wire, log,
//!   `Display`/`Debug` di errori o nomi file; nessun confronto diretto del codice,
//!   solo `hmac::Mac::verify_slice` sui MAC a lunghezza esatta;
//! - nessun frame d'errore verso il peer su fallimento (codice errato, MAC non valido,
//!   messaggio malformato, scadenza): chiusura silenziosa. Niente error oracle né
//!   distinzione tra "codice sbagliato" e "protocollo";
//! - i MAC coprono un transcript canonico completo (versione + nomi length-prefixed +
//!   fingerprint dei due certificati + messaggi SPAKE2) con label direzionali:
//!   antifrode/MITM, nessuna sostituzione di certificato, nessuna riflessione del
//!   transcript né role-swap;
//! - validazione fail-closed prima della crittografia e dell'allocazione: cap frame
//!   16 KiB via [`crate::protocol::read_frame_with_limit`], bounds su certificati,
//!   messaggi SPAKE2 (lunghezza esatta 33) e MAC; versione nel `Hello` E nel `Reply`
//!   (nessuna negoziazione); nessun indexing non controllato su input del peer;
//! - `CryptoError` ha sempre `Display` a stringa fissa: mai dati del peer, mai segreti
//!   locali. Errori di rcgen/spake2/postcard mappati scartando la sorgente (nessun
//!   `#[from]`/`#[source]` verso quelle crate);
//! - reset dell'identità = cancellazione manuale di `cert.der` + `key.der` (ed
//!   eventuali `*.tmp.*` residui di un crash): dopo il reset cambia il fingerprint host,
//!   servono ri-pairing e rimozione dei pin vecchi (Task 12). Il certificato è
//!   self-signed long-lived, autenticato solo da fingerprint pinnati (Task 9): nessuna
//!   PKI e nessuna validità temporale come controllo.
//! - la directory dell'identità viene creata (0700) se manca; i suoi GENITORI devono
//!   esistere già: la walk non crea directory intermedie (mai 0700 impliciti in $HOME).
//! - lo stream di pairing è monouso: il chiamante lo droppa a ogni esito, mai riusato.

use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hmac::{Hmac, Mac};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity as SpakeIdentity, Password, Spake2};

#[cfg(target_os = "linux")]
use libc::{
    AT_FDCWD, EEXIST, EINTR, EINVAL, ELOOP, ENOENT, ENOSYS, EOPNOTSUPP, LOCK_EX, O_CLOEXEC,
    O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY, S_IFDIR,
    S_IFMT, S_IFREG, close, fchmod, flock, fstat, fsync, geteuid, mkdirat, openat, read, renameat2,
    unlinkat, write,
};

/// Timeout complessivo dell'handshake di pairing (pubblico; Task 10 passa la
/// scadenza reale del codice con [`accept_pairing_with_deadline`]).
pub const PAIRING_TIMEOUT: Duration = Duration::from_secs(10);

const PAIRING_VERSION: u16 = 1;
/// Cap dei frame di pairing prima di qualsiasi allocazione (TS3-01/SEC-03).
const MAX_PAIR_FRAME: usize = 16 * 1024;
/// Bound sui certificati DER scambiati sul wire e sugli file su disco.
const MAX_CERT_DER: usize = 8 * 1024;
/// Bound sulla chiave privata PKCS#8 su disco (il certificato non viaggia mai).
const MAX_KEY_DER: usize = 8 * 1024;
/// Lunghezza esatta del messaggio SPAKE2 Ed25519Group: 1 byte di lato + l'elemento.
/// Verificata a runtime anche dopo `start_symmetric` (SEC-10): non fidarsi della sola costante.
const SPAKE_MSG_LEN: usize = 33;
/// Lunghezza del segreto SPAKE2 (e quindi dei MAC direzionali).
const SPAKE_SECRET_LEN: usize = 32;
const MAC_LEN: usize = 32;
/// Contesto SPAKE2 fisso: mai i nomi host/client (varierebbero per peer e renderebbero
/// la chiave condivisa non deterministica tra le due parti). Domain separation.
pub(crate) const SPAKE_ID: &[u8] = b"tastiera-wireless-pair-v1";
/// Etichette dei MAC: direzionali, impediscono riflessione/role-swap (TS3-03/SEC-04).
const LABEL_CLIENT: &[u8] = b"tw-pair-client";
const LABEL_HOST: &[u8] = b"tw-pair-host";
/// Common name del certificato identità self-signed. Constante, mai derivata dai nomi
/// peer (che possono essere vuoti/Unicode e far fallire la generazione; SEC-05).
pub(crate) const CERT_NAME: &str = "tastiera-wireless";

const IDENTITY_CERT: &str = "cert.der";
const IDENTITY_KEY: &str = "key.der";
const IDENTITY_LOCK: &str = ".identity.lock";
/// Tentativi di creazione tmp prima di rinunciare (come in `config.rs`). I nomi tmp
/// contengono pid+seq e mai input esterni (TS3-12/SUG-08).
const MAX_TMP_ATTEMPTS: u32 = 16;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Directory dell'identità non valida (relativa, radice, con `..`/`.`): Display
    /// fisso, mai path nel messaggio.
    #[error("invalid identity directory")]
    IdentityDirInvalid,
    /// Symlink, FIFO, directory, socket o altro file non regolari al posto di
    /// `cert.der`/`key.der`/lock/tmp: fail-closed, mai seguiti né sovrascritti.
    #[error("unsafe identity file")]
    UnsafeIdentityFile,
    /// Coppia identità incomplete (uno dei due file manca) o disallineata tra chiave
    /// e certificato: niente rigenerazione silenziosa; reset = cancellazione manuale.
    #[error("inconsistent identity pair")]
    InconsistentPair,
    /// File identità corrotto, troncato, vuoto o fuori bounds su disco: fail-closed,
    /// mai riparato né rigenerato in silenzio (TS3/S1).
    #[error("corrupt identity")]
    IdentityCorrupt,
    /// Generazione della coppia identità fallita (rcgen): sorgente scartata.
    #[error("identity generation failed")]
    IdentityGenerateFailed,
    /// `renameat2(RENAME_NOREPLACE)` non supportato dal filesystem sottostante
    /// (ENOSYS/EINVAL/EOPNOTSUPP): nessun fallback a `rename` — il no-clobber vale
    /// più della disponibilità (R2/SEC-07); Linux ≥ 3.15 con ext4/btrfs/xfs/tmpfs.
    #[error("atomic rename unsupported")]
    AtomicRenameUnsupported,
    /// Input locale non valido (codice malformato, nome oltre la policy, bounds
    /// dell'identità propria): nessun byte scritto sul wire.
    #[error("invalid input")]
    InvalidInput,
    /// Messaggio di pairing ricevuto ma invalido (versione, nome, bounds, MAC a
    /// lunghezza errata): nessun frame d'errore verso il peer, chiusura silenziosa.
    #[error("invalid pairing message")]
    InvalidPairMessage,
    /// Codice sbagliato o conferma MAC non valida: nessuna informazione extra.
    #[error("wrong code")]
    WrongCode,
    /// Scadenza del codice o dell'handshake (ricontrollata anche subito prima di
    /// scrivere `PairAccept`, SEC-02/TS3-10).
    #[error("pairing timeout")]
    Timeout,
    /// Fallimento interno del handshake (stato SPAKE2 inatteso, bound interno violato).
    #[error("pairing failed")]
    PairingFailed,
    /// I/O locale sull'identità o sul socket: variante unitaria, la fonte OS è
    /// scartata di proposito (`Display` fisso, mai path né valori OS nel messaggio);
    /// la distinzione resta programmatica. Mappato dagli errori OS con
    /// `map_err(|_| CryptoError::Io)`.
    #[error("i/o error")]
    Io,
}

/// Identità locale a lungo termine (SEC-05/SEC-09): campi privati — si costruisce
/// solo via [`load_or_create_identity`] — e nessun `Debug`/`Clone`/`Serialize`:
/// `key_der` è un segreto che non deve mai finire in log o struttura salvata.
pub struct Identity {
    /// Certificato X.509 self-signed, DER (ECDSA P-256, CN fisso). Dati pubblici.
    cert_der: Vec<u8>,
    /// Chiave privata PKCS#8 DER. Segreto assoluto.
    key_der: Vec<u8>,
}

impl Identity {
    /// SHA-256 hex minuscolo del certificato (64 caratteri): unico dato pubblico da
    /// persistere per il pinning (Task 9). Nessuna copia della chiave qui.
    pub fn fingerprint(&self) -> String {
        fingerprint_hex(&self.cert_der)
    }

    /// Certificato come `CertificateDer<'static>` per rustls (Task 4). In pki-types
    /// 1.16 il `From<&[u8]>` è infallibile (la validazione DER è a valle in rustls);
    /// `into_owned()` produce l'owned `'static`.
    pub(crate) fn certificate_pki(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.cert_der.as_slice()).into_owned()
    }

    /// Chiave privata come `PrivateKeyDer` PKCS#8 esplicito per rustls (Task 4). Solo
    /// formato PKCS#8, mai autodetect di altri formati (SEC-05).
    pub(crate) fn private_key_pki(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key_der.clone()).into()
    }

    /// Costruzione interna, solo dentro crypto.rs: usata da load_or_create_identity e
    /// dalla verifica di coerenza chiave/certificato. Nessun costruttore pubblico.
    pub(crate) fn from_der(cert_der: Vec<u8>, key_der: Vec<u8>) -> Self {
        Self { cert_der, key_der }
    }
}

impl Drop for Identity {
    /// Wipe best-effort della chiave privata alla distruzione (SEC-09): `cert_der` è
    /// pubblico, `key_der` non deve sopravvivere all'identità in memoria.
    fn drop(&mut self) {
        unsafe { zeroize_slice(&mut self.key_der) };
    }
}

/// Dati del PEER restituiti da entrambe le primitive (client e host): `name` e
/// `fingerprint` sono sempre quelli dell'altro lato, mai i propri. Niente
/// `Debug`/`Clone`: fingerprint mai in log, confronti via `.fingerprint`. `name` è già
/// conforme a [`crate::protocol::validate_peer_name`] e non va mai usato come path (SEC-13).
pub struct PeerInfo {
    /// Nome del peer (validato dalla policy dei nomi).
    pub name: String,
    /// SHA-256 hex minuscolo del certificato del peer (Task 9 pinna questo).
    pub fingerprint: String,
}

/// SHA-256 dei byte DER del certificato in hex minuscolo (64 caratteri): unica
/// composizione condivisa con Task 4/9/12 per non divergere sui pin salvati. Calcolato
/// solo dopo il check di dimensione, su i byte DER esatti scambiati (SEC-05).
pub fn fingerprint_hex(cert_der: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(cert_der);
    hex::encode(h.finalize())
}

/// Wipe best-effort di materiale segreto in memoria (SEC-09): `write_volatile` impedisce
/// l'optimizzazione dei dead-store, nessuna dipendenza esterna aggiunta. I residui su
/// heap interno, swap o core dump restano rischio documentato (R4).
unsafe fn zeroize_slice(s: &mut [u8]) {
    for b in s.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0u8) }; // edition 2024: blocco esplicito richiesto
    }
}

/// Transcript canonico, non ambiguo e identico su entrambi i lati (TS3-08/SEC-04):
/// versione `u16` BE + campi length-prefixed `u32` BE nell'ordine fisso: nome host,
/// nome client, fingerprint host, fingerprint client, messaggio SPAKE2 dell'iniziante
/// e del rispondente. Precondizione: tutti i campi già validati e limitati; il chiamante
/// non può qui causare panick né ambiguità di parsing. Il prefisso di dominio è garantito
/// da label direzionali + versione nel transcript + [`SPAKE_ID`] fisso (domain separation).
struct TranscriptInput<'a> {
    version: u16,
    host_name: &'a str,
    client_name: &'a str,
    host_fp: &'a str,
    client_fp: &'a str,
    initiator_spake: &'a [u8],
    responder_spake: &'a [u8],
}

fn build_transcript(t: &TranscriptInput<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4 * (4 + MAX_PAIR_FRAME / 16)); // stima conservativa, poi append
    out.extend_from_slice(&t.version.to_be_bytes());
    for n in [t.host_name, t.client_name, t.host_fp, t.client_fp] {
        out.extend_from_slice(&(n.len() as u32).to_be_bytes());
        out.extend_from_slice(n.as_bytes());
    }
    for m in [t.initiator_spake, t.responder_spake] {
        let len = (m.len() as u32).to_be_bytes();
        out.extend_from_slice(&len);
        out.extend_from_slice(m);
    }
    out
}

/// Segreto SPAKE2 `K` con wipe in `Drop` (SEC-09): copre anche gli early-return `?`
/// tra `finish()` e il termine dell'handshake, senza wipe duplicati per ramo.
struct PairKey([u8; SPAKE_SECRET_LEN]);

impl PairKey {
    fn new(key: [u8; SPAKE_SECRET_LEN]) -> Self {
        Self(key)
    }

    fn bytes(&self) -> &[u8; SPAKE_SECRET_LEN] {
        &self.0
    }
}

impl Drop for PairKey {
    fn drop(&mut self) {
        unsafe { zeroize_slice(&mut self.0) };
    }
}

/// MAC direzionale su HMAC-SHA256(K, label || transcript) (TS3-09/SEC-04). Unica fonte
/// di verità condivisa da client e host per evitare divergenze. `K` è il segreto SPAKE2
/// a lunghezza fissa [`SPAKE_SECRET_LEN`] (garantita dal tipo, fail-closed su mismatch).
fn pairing_mac(
    key: &[u8; SPAKE_SECRET_LEN],
    label: &[u8],
    transcript: &[u8],
) -> Result<[u8; MAC_LEN], CryptoError> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).map_err(|_| CryptoError::PairingFailed)?; // chiave a lunghezza fissa garantita dal tipo
    h.update(label);
    h.update(transcript);
    let mut out = [0u8; MAC_LEN];
    let mac_bytes = h.finalize().into_bytes(); // hmac 0.12: CtOutput -> owned bytes
    out.copy_from_slice(&mac_bytes); // nessuna copia in grado di introdurre early-exit
    Ok(out)
}

/// Verifica in tempo costante (TS3-11/SEC-04): solo `verify_slice`, mai confronto `==`,
/// mai early-exit basato sul valore del MAC.
fn verify_mac(
    key: &[u8; SPAKE_SECRET_LEN],
    label: &[u8],
    transcript: &[u8],
    expected: &[u8],
) -> Result<(), CryptoError> {
    if expected.len() != MAC_LEN {
        return Err(CryptoError::InvalidPairMessage); // già validato a monte, qui fail-closed
    }
    let mut h = Hmac::<Sha256>::new_from_slice(key).map_err(|_| CryptoError::PairingFailed)?; // chiave a lunghezza fissa garantita dal tipo
    h.update(label);
    h.update(transcript);
    h.verify_slice(expected).map_err(|_| CryptoError::WrongCode) // mai `==` sui byte MAC
}

/// Wrapper SPAKE2: il codice è SOLO la password; l'identità SPAKE2 è il contesto fisso
/// [`SPAKE_ID`]. Ogni pairing crea una nuova istanza effimera con RNG di sistema (mai riuso).
struct SpakeState(Spake2<Ed25519Group>);

fn spake_start(code: &str) -> Result<(SpakeState, Vec<u8>), CryptoError> {
    let (state, msg) = Spake2::<Ed25519Group>::start_symmetric(
        &Password::new(code.as_bytes()),
        &SpakeIdentity::new(SPAKE_ID),
    );
    if msg.len() != SPAKE_MSG_LEN {
        return Err(CryptoError::PairingFailed); // bound interno del crate; fail-closed mai fidarsi (SEC-10)
    }
    Ok((SpakeState(state), msg))
}

fn spake_finish(state: SpakeState, peer_msg: &[u8]) -> Result<[u8; SPAKE_SECRET_LEN], CryptoError> {
    if peer_msg.len() != SPAKE_MSG_LEN {
        return Err(CryptoError::InvalidPairMessage); // TS3-01/SEC-03: prima di finish(), evita errori interni al crate
    }
    let mut secret = state
        .0
        .finish(peer_msg)
        .map_err(|_| CryptoError::WrongCode)?; // sorgente scartata, Display fisso
    if secret.len() != SPAKE_SECRET_LEN {
        unsafe { zeroize_slice(&mut secret) }; // nessun segreto residuo neanche sul ramo d'errore
        return Err(CryptoError::PairingFailed); // bound fail-closed sul segreto SPAKE2 (SEC-10)
    }
    let mut key = [0u8; SPAKE_SECRET_LEN];
    key.copy_from_slice(&secret); // copia in array prima del wipe della sorgente
    unsafe { zeroize_slice(&mut secret) }; // wipe del vettore sorgente prima del drop (SEC-09)
    Ok(key)
}

/// Codice di pairing valido: esattamente 6 byte ASCII `'0'..='9'`, nessuna normalizzazione
/// (niente trim, niente Unicode/whitespace; TS3-14/SEC-01). Il codice non è mai loggato
/// né incluso in errori, frame o transcript.
fn validate_code(code: &str) -> Result<(), CryptoError> {
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(CryptoError::InvalidInput) // mai riflettere il valore invalido nel messaggio
    }
}

/// Policy dei nomi condivisa con `config.rs`/`protocol.rs`: nessun'altra copia che
/// potrebbe divergere (TS3-14). Nome vuoto ammesso dalla policy, ma mai usato come path.
fn validate_peer_name_local(name: &str) -> Result<(), CryptoError> {
    crate::protocol::validate_peer_name(name).map_err(|_| CryptoError::InvalidInput)
}

/// Validazione dell'identità PROPRIA locale (bounds + coppia consistente con provider
/// `ring` esplicito) prima di qualsiasi I/O o crypto sul wire (TS3-02/SEC-02/SEC-05).
/// La chiave non viene mai modificata; `CertifiedKey::from_der` + corrispondenza catena
/// sono la verifica strutturale, nessun'altra autodetect di formato.
#[allow(deprecated)] // provider ring esplicito richiesto da Task 9; nessuna variante
// post-quantum in gioco qui (SEC-10)
fn validate_identity_local(identity: &Identity) -> Result<(), CryptoError> {
    if identity.cert_der.is_empty() || identity.cert_der.len() > MAX_CERT_DER {
        return Err(CryptoError::InvalidInput);
    }
    if identity.key_der.is_empty() || identity.key_der.len() > MAX_KEY_DER {
        return Err(CryptoError::InvalidInput);
    }
    let provider = rustls::crypto::ring::default_provider(); // ring esplicito, mai mescolare backend (SEC-10)
    match rustls::sign::CertifiedKey::from_der(
        vec![identity.certificate_pki()],
        identity.private_key_pki(),
        &provider,
    ) {
        Ok(_) => Ok(()), // keys_match garantito a valle del parsing della chain sulla stessa coppia
        Err(_) => Err(CryptoError::InvalidInput), // sorgente rustls scartata, Display fisso
    }
}

/// Frame privati del pairing (TS3-06): nessuna transizione verso `SessionMsg`. Solo
/// dati pubblici sul wire: nessun fingerprint client/chiave/K/codice in nessun frame.
#[derive(serde::Serialize, serde::Deserialize)]
struct PairHello {
    version: u16,
    name: String,
    cert_der: Vec<u8>,
    spake_msg: Vec<u8>,
}

/// S4/TS3-14: la versione è presente anche nel `Reply` e verificata su entrambi i lati.
#[derive(serde::Serialize, serde::Deserialize)]
struct PairReply {
    version: u16,
    name: String,
    cert_der: Vec<u8>,
    spake_msg: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PairConfirm {
    mac: Vec<u8>, // lunghezza fissa validata dal campo MAC_LEN a valle; niente campi extra da interpretare
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PairAccept {
    mac: Vec<u8>,
}

/// Lunghezza DER definita (forma breve o lunga canonica): `(valore, byte di testa)`.
/// Le lunghezze indefinite (BER/streaming) e quelle non canoniche sono rifiutate.
fn der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > std::mem::size_of::<usize>() || bytes.len() < 1 + n {
        return None; // 0x80 = indefinita; troppi byte di lunghezza
    }
    let mut value = 0usize;
    for &b in &bytes[1..=n] {
        value = value.checked_mul(256)?.checked_add(b as usize)?;
    }
    if value < 0x80 {
        return None; // non canonica: la forma breve sarebbe bastata
    }
    Some((value, 1 + n))
}

/// Validazione STRUTTURALE minima del certificato DER del peer prima di calcolarne il
/// fingerprint e di pinnarlo (TS3-02/SEC-03/SEC-05): sequenza DER con lunghezza definita
/// esattamente pari al buffer e algoritmo di firma `ecdsa-with-SHA256` (lo stesso emesso
/// da [`generate_identity`]). Il parsing è volutamente minimale e senza nuove dipendenze:
/// l'autenticazione resta a fingerprint pinnati (nessuna PKI, nessuna validazione di
/// catena o di validità temporale).
fn validate_peer_cert_der(der: &[u8]) -> Result<(), CryptoError> {
    if der.is_empty() || der.len() > MAX_CERT_DER || der[0] != 0x30 {
        return Err(CryptoError::InvalidPairMessage); // non una SEQUENCE DER
    }
    let (len, hdr) = der_length(&der[1..]).ok_or(CryptoError::InvalidPairMessage)?;
    if len != der.len() - 1 - hdr {
        return Err(CryptoError::InvalidPairMessage); // troncato o con byte di coda
    }
    // OID DER di ecdsa-with-SHA256 (1.2.840.10045.4.3.2): unico algoritmo accettato.
    const ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    if !der
        .windows(ECDSA_WITH_SHA256.len())
        .any(|w| w == ECDSA_WITH_SHA256)
    {
        return Err(CryptoError::InvalidPairMessage);
    }
    Ok(())
}

/// Validazione fail-closed comune a `Hello` e `Reply` (TS3-04/SEC-03): tutto prima di
/// `finish()`, mai indicizzare né invocare crypto su input del peer non verificato.
fn validate_versioned_fields(
    version: u16,
    name: &str,
    cert_der: &[u8],
    spake_msg: &[u8],
) -> Result<(), CryptoError> {
    if version != PAIRING_VERSION {
        return Err(CryptoError::InvalidPairMessage); // niente downgrade/negoziazione
    }
    crate::protocol::validate_peer_name(name).map_err(|_| CryptoError::InvalidPairMessage)?;
    validate_peer_cert_der(cert_der)?; // bounds + DER + algoritmo, prima di ogni crypto
    if spake_msg.len() != SPAKE_MSG_LEN {
        return Err(CryptoError::InvalidPairMessage); // prima di finish(), evita errori interni al crate
    }
    Ok(())
}

fn validate_hello(h: &PairHello) -> Result<(), CryptoError> {
    validate_versioned_fields(h.version, &h.name, &h.cert_der, &h.spake_msg)
}

fn validate_reply(r: &PairReply) -> Result<(), CryptoError> {
    validate_versioned_fields(r.version, &r.name, &r.cert_der, &r.spake_msg)
}

fn validate_confirm(c: &PairConfirm) -> Result<(), CryptoError> {
    if c.mac.len() != MAC_LEN {
        return Err(CryptoError::InvalidPairMessage); // prima di verify_slice (SEC-03)
    }
    Ok(())
}

fn validate_accept(a: &PairAccept) -> Result<(), CryptoError> {
    if a.mac.len() != MAC_LEN {
        return Err(CryptoError::InvalidPairMessage); // prima di verify_slice (SEC-03)
    }
    Ok(())
}
// ---------------------------------------------------------------------------
// Filesystem dell'identità (TS3-12..TS3-18; SEC-06/SEC-07/SEC-08)
// ---------------------------------------------------------------------------

/// `RENAME_NOREPLACE` di `renameat2` (Linux ≥ 3.15). Nessun fallback a `rename`: il
/// no-clobber vale più della disponibilità (R2/SEC-07).
const RENAME_NOREPLACE: u32 = 1;

/// RAII su un fd: `close` garantito al drop, un solo proprietario per fd, mai doppio
/// close. Il campo è interno al modulo, così le funzioni del modulo lo usano per le
/// syscall prima che il guard si scade.
struct FdGuard(i32);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { close(self.0) };
        }
    }
}

/// errno immediately after the failed syscall; mai path, nome o valore nel messaggio
/// d'errore rivolto al chiamante (SEC-09).
fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `openat` con retry su EINTR (un segnale non deve produrre un `Io` spurio): ritorna il
/// fd oppure l'errno dell'ultimo tentativo, così i chiamanti distinguono ENOENT/ELOOP.
fn openat_retry(dirfd: i32, name: &CStr, flags: i32, mode: libc::mode_t) -> Result<i32, i32> {
    loop {
        let fd = unsafe { openat(dirfd, name.as_ptr(), flags, mode as libc::c_uint) };
        if fd >= 0 {
            return Ok(fd);
        }
        let err = last_errno();
        if err != EINTR {
            return Err(err);
        }
    }
}

/// `mkdirat` con retry su EINTR: fd creato o errno (EEXIST/ENOENT gestiti dal chiamante).
fn mkdirat_retry(dirfd: i32, name: &CStr, mode: libc::mode_t) -> Result<(), i32> {
    loop {
        let r = unsafe { mkdirat(dirfd, name.as_ptr(), mode as libc::c_uint) };
        if r == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err != EINTR {
            return Err(err);
        }
    }
}

/// `fstat` con retry su EINTR.
fn fstat_retry(fd: i32, st: *mut libc::stat) -> Result<(), CryptoError> {
    loop {
        let r = unsafe { fstat(fd, st) };
        if r == 0 {
            return Ok(());
        }
        if last_errno() != EINTR {
            return Err(CryptoError::Io);
        }
    }
}

/// `fchmod` con retry su EINTR.
fn fchmod_retry(fd: i32, mode: libc::mode_t) -> Result<(), CryptoError> {
    loop {
        let r = unsafe { fchmod(fd, mode as libc::c_uint) };
        if r == 0 {
            return Ok(());
        }
        if last_errno() != EINTR {
            return Err(CryptoError::Io);
        }
    }
}

/// `fsync` con retry su EINTR.
fn fsync_retry(fd: i32) -> Result<(), CryptoError> {
    loop {
        let r = unsafe { fsync(fd) };
        if r == 0 {
            return Ok(());
        }
        if last_errno() != EINTR {
            return Err(CryptoError::Io);
        }
    }
}

/// Lista dei componenti della directory identità come `CString` C-safe: path assoluto,
/// non radice, nessun segmento vuoto/`.`, `..` o con NUL (validazione su byte grezzi,
/// non su soli component normalizzati — SEC-06). Un solo `/` finale è tollerato.
fn collect_components(dir: &Path) -> Result<Vec<CString>, CryptoError> {
    if !dir.is_absolute() {
        return Err(CryptoError::IdentityDirInvalid);
    }
    let bytes = dir.as_os_str().as_bytes();
    if bytes.contains(&0) {
        return Err(CryptoError::IdentityDirInvalid); // NUL rifiutato, mai reinterpretato
    }
    // Un "/" finale è una forma legittima di directory; i vuoti interni restano errori.
    let body = match bytes.split_last() {
        Some((b'/', head)) if !head.is_empty() => head,
        _ => bytes,
    };
    let mut out = Vec::new();
    for (i, comp) in body.split(|b| *b == b'/').enumerate() {
        if i == 0 {
            continue; // '/' iniziale, già garantito da `is_absolute()`
        }
        if comp.is_empty() || comp == b"." || comp == b".." {
            return Err(CryptoError::IdentityDirInvalid); // vuoto interno, "." o ".." espliciti
        }
        out.push(CString::new(comp).map_err(|_| CryptoError::IdentityDirInvalid)?);
    }
    if out.is_empty() {
        return Err(CryptoError::IdentityDirInvalid); // radice o vuota
    }
    Ok(out)
}

/// Apertura di fd "/" con `openat(AT_FDCWD, ...)`: anchor della walk fd-per-componente
/// (SEC-06; niente `AT_FDCWD` sul path intero come in `config.rs`).
fn open_root_fd() -> Result<FdGuard, CryptoError> {
    let root = CString::new("/").unwrap(); // costante, senza NUL interni
    let fd = openat_retry(
        AT_FDCWD,
        &root,
        O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC,
        0,
    )
    .map_err(|_| CryptoError::Io)?;
    Ok(FdGuard(fd))
}

/// Check di ownership/permessi su un fd directory appena ottenuto (SEC-06): deve essere
/// directory; se owned euid non scrivibile da group/other, se root con permessi 0755 o
/// sticky. Fallisce chiuso su ogni altro caso.
fn check_dir_fd(g: &FdGuard) -> Result<(), CryptoError> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    fstat_retry(g.0, stat.as_mut_ptr())?;
    let st = unsafe { stat.assume_init_ref() };
    if (st.st_mode & S_IFMT) != S_IFDIR {
        return Err(CryptoError::UnsafeIdentityFile); // FIFO/dir/symlink/socket al posto di dir
    }
    let euid = unsafe { geteuid() };
    let mode = st.st_mode;
    let group_or_other_write = (mode & 0o022) != 0; // bit group/other write
    let sticky = (mode & 0o1_000) != 0; // S_ISVTX: world-writable ma sticky ok per root
    if st.st_uid == euid && !group_or_other_write {
        return Ok(());
    }
    if st.st_uid == 0 && (!group_or_other_write || sticky) {
        return Ok(()); // root: 0755 o sticky (es. /tmp per tempdir)
    }
    Err(CryptoError::UnsafeIdentityFile)
}

/// Directory della walk intermediaria: `O_NOFOLLOW` obbligatorio, ELOOP ritentato SENZA
/// no-follow solo se il fd risolto passa il check SEC-06 (compatibilità symlink intermedi,
/// es. `$HOME`/`.config` linkati; altrimenti fail-closed).
fn open_intermediate(comp: &CString, parent: &FdGuard) -> Result<FdGuard, CryptoError> {
    match openat_retry(
        parent.0,
        comp,
        O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC,
        0,
    ) {
        Ok(fd) => return Ok(FdGuard(fd)),
        // I genitori della directory identità devono esistere già (mai 0700 impliciti).
        Err(ENOENT) => return Err(CryptoError::IdentityDirInvalid),
        Err(ELOOP) => {}
        Err(_) => return Err(CryptoError::UnsafeIdentityFile),
    }
    // symlink intermediario: ammesso solo dopo verifica completa del target risolto
    let fd2 = openat_retry(
        parent.0,
        comp,
        O_RDONLY | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC,
        0,
    )
    .map_err(|_| CryptoError::UnsafeIdentityFile)?;
    let g = FdGuard(fd2);
    check_dir_fd(&g)?; // directory + ownership/permessi SEC-06, fail-closed
    Ok(g)
}

/// Directory identità garantita: walk component-per-componente da fd di "/", `O_NOFOLLOW`
/// obbligatorio sul componente finale (la directory identità stessa), `mkdirat` 0700 su
/// ENOENT, EEXIST tollerato solo riaprendo con `O_NOFOLLOW|O_DIRECTORY` e verificando il
/// fd, `fchmod(final_fd, 0700)` fail-closed (SEC-06). Ritorna il guard della directory.
fn ensure_identity_dir(dir: &Path) -> Result<FdGuard, CryptoError> {
    let comps = collect_components(dir)?;
    let last = comps.len() - 1;
    let mut cur = open_root_fd()?;
    for (i, comp) in comps.iter().enumerate() {
        if i != last {
            cur = open_intermediate(comp, &cur)?; // guard vecchio si chiude al replace
        } else {
            // Componente finale: la directory identità stessa. NOFOLLOW obbligatorio su di
            // essa (R1/SEC-06): mai seguire symlink verso un'identità condivisa o altrui.
            cur = match openat_retry(cur.0, comp, O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC, 0) {
                Ok(fd) => FdGuard(fd),
                Err(ENOENT) => {
                    match mkdirat_retry(cur.0, comp, 0o700) {
                        Ok(()) => {}
                        Err(EEXIST) => {} // creata in concorrenza: la riapro e la verifico
                        Err(_) => return Err(CryptoError::Io),
                    }
                    // Riapertura verificata: directory reale, non symlink, ownership ok.
                    let fd2 = openat_retry(cur.0, comp, O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC, 0)
                        .map_err(|_| CryptoError::UnsafeIdentityFile)?;
                    FdGuard(fd2)
                }
                Err(_) => return Err(CryptoError::UnsafeIdentityFile),
            };
        }
        check_dir_fd(&cur)?;
    }
    // Stringenza dei permessi della directory finale a 0700 via fd (fail-closed, SEC-06).
    fchmod_retry(cur.0, 0o700)?;
    Ok(cur)
}

/// Lettura fail-closed di un file dell'identità dalla directory già validata (SEC-08):
/// `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`; ENOENT → None; ELOOP/oversize/non regulare
/// → errore esplicito. Lettura a lunghezza esatta da `fstat`, retry EINTR, controllo del
/// byte di coda (crescita oltre size o cap → corruzione), `fchmod 0600` solo dopo verifica
/// regular/owner/nlink==1.
fn read_identity_file(dirfd: i32, name: &str) -> Result<Option<Vec<u8>>, CryptoError> {
    let cname = CString::new(name).unwrap(); // nome file costante, mai input esterno
    let fd = match openat_retry(
        dirfd,
        &cname,
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(ENOENT) => return Ok(None), // stato mancante: la coppia si decide in load_or_create
        Err(_) => return Err(CryptoError::UnsafeIdentityFile), // ELOOP etc.: fail-closed
    };
    let guard = FdGuard(fd);
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    fstat_retry(guard.0, stat.as_mut_ptr())?;
    let st = unsafe { stat.assume_init_ref() };
    if (st.st_mode & S_IFMT) != S_IFREG {
        return Err(CryptoError::UnsafeIdentityFile); // FIFO/dir/symlink/socket: mai letti
    }
    let euid = unsafe { geteuid() };
    if st.st_uid != euid || st.st_nlink != 1 {
        return Err(CryptoError::UnsafeIdentityFile); // hard link o proprietario estraneo
    }
    let cap = if name == IDENTITY_CERT {
        MAX_CERT_DER
    } else {
        MAX_KEY_DER
    };
    let size = usize::try_from(st.st_size).unwrap_or(usize::MAX);
    if size == 0 || size > cap {
        return Err(CryptoError::IdentityCorrupt); // vuoto, oversize o negativo: fail-closed
    }
    // Lettura a lunghezza esatta con retry EINTR; il buffer è già delimitato dalla
    // dimensione verificata sopra, niente allocazione illimitata da parte del chiamante.
    let mut buf = vec![0u8; size];
    let mut off = 0usize;
    while off < size {
        let n = unsafe {
            read(
                guard.0,
                buf.as_mut_ptr().add(off).cast::<libc::c_void>(),
                size - off,
            )
        };
        if n <= 0 {
            if n < 0 && last_errno() == EINTR {
                continue;
            }
            return Err(CryptoError::IdentityCorrupt); // EOF prematuro: troncato o in crescita
        }
        off += n as usize;
    }
    // Controllo del byte di coda in uno scratch (mai dentro `buf`): la lettura extra deve
    // essere 0, altrimenti il file è cresciuto oltre st_size o ha byte di coda (SEC-08).
    let mut tail = [0u8; 1];
    loop {
        let n = unsafe { read(guard.0, tail.as_mut_ptr().cast::<libc::c_void>(), 1) };
        if n == 0 {
            break;
        }
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(CryptoError::Io); // errore reale: mai trattato come EOF
        }
        return Err(CryptoError::IdentityCorrupt); // n > 0: byte oltre st_size
    }
    // fchmod 0600 solo dopo verifica regular/owner/nlink==1 (accettato in R6): il
    // tightening dei metadati non tocca il contenuto e mai su file altrui.
    fchmod_retry(guard.0, 0o600)?;
    Ok(Some(buf))
}

/// Lock su .identity.lock (SEC-07): O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK mode
/// 0600, fstat regular + owner euid, flock(LOCK_EX) con retry EINTR. Il guard tiene il fd
/// vivo per tutta l'operazione e chiude al drop (rilascio del lock); mai cancellare il file.
fn lock_identity(dirfd: &FdGuard) -> Result<FdGuard, CryptoError> {
    let cname = CString::new(IDENTITY_LOCK).unwrap(); // nome costante, no NUL interni
    let fd = match openat_retry(
        dirfd.0,
        &cname,
        O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
        0o600,
    ) {
        Ok(fd) => fd,
        Err(ELOOP) => return Err(CryptoError::UnsafeIdentityFile), // lock symlink: mai seguito
        Err(_) => return Err(CryptoError::Io),
    };
    let guard = FdGuard(fd);
    // Regular + owner euid + nessun hard link PRIMA di toccare i permessi (stessa
    // disciplina dei file identità): mai un fchmod su un file altrui o speciale.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    fstat_retry(guard.0, stat.as_mut_ptr())?;
    let st = unsafe { stat.assume_init_ref() };
    let euid = unsafe { geteuid() };
    if (st.st_mode & S_IFMT) != S_IFREG || st.st_uid != euid || (st.st_nlink as i64) != 1 {
        return Err(CryptoError::UnsafeIdentityFile);
    }
    fchmod_retry(guard.0, 0o600)?;
    // flock LOCK_EX cooperativo con retry EINTR; nessun altro processo dello stesso utente
    // dovrebbe toccare la stessa identità (threat model R5).
    loop {
        let r = unsafe { flock(guard.0, LOCK_EX) };
        if r == 0 {
            break;
        }
        if last_errno() != EINTR {
            return Err(CryptoError::Io);
        }
    }
    Ok(guard)
}

/// Generazione della coppia identità self-signed ECDSA P-256 (SEC-05): CN costante, mai
/// derivata dai nomi peer; chiave PKCS#8 DER. Errori di rcgen mappati scartando la fonte.
fn generate_identity() -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|_| CryptoError::IdentityGenerateFailed)?;
    let mut params = CertificateParams::new(vec![CERT_NAME.to_string()])
        .map_err(|_| CryptoError::IdentityGenerateFailed)?; // rcgen 0.14: new è fallibile
    // Parametri FISSI, mai ereditati dai default di rcgen (SEC-05): finestra di validità
    // ampia (l'autenticazione è a fingerprint, non a data), solo digitalSignature, EKU
    // client+server (l'identità serve sia da server TLS sia da client) e mai CA.
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(9999, 12, 31);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.is_ca = rcgen::IsCa::NoCa;
    let cert = params
        .self_signed(&kp)
        .map_err(|_| CryptoError::IdentityGenerateFailed)?;
    Ok((cert.der().to_vec(), kp.serialize_der())) // der(): &CertificateDer<'static> -> owned
}

/// Seq globale dei nomi tmp: univoci entro la vita del processo, mai basati su input
/// esterno (SEC-07/SUG-08); insieme al pid non collidono con altre run.
static WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Scrittura di un tmp nel dirfd già validato (SEC-07): nome `prefisso.pid.seq` rigenerato
/// a OGNI tentativo (mai retry dello stesso nome), `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|
/// O_CLOEXEC` mode 0600, `fchmod` PRIMA della scrittura del materiale, write completo con
/// retry EINTR, fsync e close prima del rename. Su qualunque errore dopo la creazione il
/// tmp viene rimosso (mai segreti orfani). Ritorna il nome effettivamente creato.
fn write_tmp_named(dirfd: i32, prefix: &str, bytes: &[u8]) -> Result<String, CryptoError> {
    let pid = std::process::id();
    for _ in 0..MAX_TMP_ATTEMPTS {
        let seq = WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}.tmp.{}.{}", prefix, pid, seq);
        let cname = CString::new(name.as_str()).map_err(|_| CryptoError::Io)?;
        let fd = match openat_retry(
            dirfd,
            &cname,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0o600,
        ) {
            Ok(fd) => fd,
            Err(EEXIST) => continue, // nome già preso: ne genero un altro (bounded)
            Err(_) => return Err(CryptoError::Io),
        };
        let guard = FdGuard(fd);
        let written = (|| -> Result<(), CryptoError> {
            fchmod_retry(guard.0, 0o600)?; // prima ancora della scrittura del segreto
            let mut off = 0usize;
            while off < bytes.len() {
                let n = unsafe {
                    write(
                        guard.0,
                        bytes.as_ptr().add(off).cast::<libc::c_void>(),
                        bytes.len() - off,
                    )
                };
                if n <= 0 {
                    if n < 0 && last_errno() == EINTR {
                        continue;
                    }
                    return Err(CryptoError::Io);
                }
                off += n as usize;
            }
            fsync_retry(guard.0)
        })();
        if let Err(e) = written {
            // Close (drop) + unlink del tmp: nessun file, e nessun segreto, resta orfano.
            drop(guard);
            unsafe { unlinkat(dirfd, cname.as_ptr(), 0) };
            return Err(e);
        }
        drop(guard); // close(fd) prima del rename (SEC-07)
        return Ok(name);
    }
    Err(CryptoError::Io) // tmp EEXIST oltre i tentativi: fail-closed, mai sovrascrivere
}

/// renameat2(RENAME_NOREPLACE), nessun fallback a rename (R2/SEC-07): il no-clobber vale
/// più della disponibilità. Linux >= 3.15 con ext4/btrfs/xfs/tmpfs è il target.
fn rename_noclobber(dirfd: i32, src: &str, dst: &str) -> Result<(), CryptoError> {
    let csrc = CString::new(src).unwrap();
    let cdst = CString::new(dst).unwrap();
    let r = unsafe { renameat2(dirfd, csrc.as_ptr(), dirfd, cdst.as_ptr(), RENAME_NOREPLACE) };
    if r == 0 {
        return Ok(());
    }
    match last_errno() {
        e if e == ENOSYS || e == EINVAL || e == EOPNOTSUPP => {
            Err(CryptoError::AtomicRenameUnsupported)
        }
        // EEXIST = target già esistente: il no-clobber è enforce, non si sovrascrive (R2).
        _ => Err(CryptoError::Io),
    }
}

/// Rollback best-effort: unlink SOLO gli artefatti creati da questa chiamata. Mai
/// unlinkare un target il cui rename è fallito; mai rollback quando entrambi i rename sono
/// riusciti (SEC-07/R8): la coppia è allora già persistente e coerente.
fn cleanup_tmps(dirfd: i32, names: &[&str]) {
    for &name in names {
        let cname = CString::new(name).unwrap(); // nomi interni con pid+seq, mai input esterno
        unsafe { unlinkat(dirfd, cname.as_ptr(), 0) }; // errori best-effort; fail-closed a valle
    }
}

/// Scrittura atomica della coppia identità (SEC-07/TS3-17): tmp 0600 O_EXCL -> fsync ->
/// close -> renameat2 NOREPLACE per entrambi, nessun fallback, rollback solo degli artefatti
/// nostri su fallimento del secondo rename, fsync finale della directory. Stato parziale a
/// crash tra i due rename è accettato fail-closed (InconsistentPair a load, reset manuale).
fn write_identity_pair(dirfd: i32, cert: &[u8], key: &[u8]) -> Result<(), CryptoError> {
    let tmp_cert = write_tmp_named(dirfd, IDENTITY_CERT, cert)?;
    let tmp_key = match write_tmp_named(dirfd, IDENTITY_KEY, key) {
        Ok(name) => name,
        Err(e) => {
            // Nessun tmp deve restare orfano se il secondo fallisce (in particolare il
            // certificato già scritto: il segreto non è ancora su disco).
            cleanup_tmps(dirfd, &[tmp_cert.as_str()]);
            return Err(e);
        }
    };
    if let Err(e) = rename_noclobber(dirfd, &tmp_cert, IDENTITY_CERT) {
        // Il target non è stato toccato da questa chiamata: ripulisco solo i miei tmp.
        cleanup_tmps(dirfd, &[&tmp_cert, &tmp_key]);
        return Err(e);
    }
    if let Err(e) = rename_noclobber(dirfd, &tmp_key, IDENTITY_KEY) {
        // Il primo rename è riuscito: cert.der è stato creato DA NOI, rollback consentito su
        // quello e sui tmp residui; mai touchare key.der (non esiste o era altrui); nessun
        // rollback quando entrambi i rename sono riusciti.
        cleanup_tmps(dirfd, &[&tmp_key]);
        let cname = CString::new(IDENTITY_CERT).unwrap();
        unsafe { unlinkat(dirfd, cname.as_ptr(), 0) };
        return Err(e);
    }
    if unsafe { fsync(dirfd) } < 0 {
        // Entrambi i rename sono riusciti: coppia valida e persistente, NO rollback (R8).
        return Err(CryptoError::Io);
    }
    Ok(())
}

/// Carica la coppia identità locale o ne genera una nuova (TS3-16/S1-S8):
/// - coppia completa e coerente -> restituita così com'è, NESSUNA riscrittura;
/// - coppia incompleta o disallineata -> InconsistentPair: nessuna scrittura, nessuna
///   rigenerazione silenziosa; reset = cancellazione manuale di cert.der+key.der dopo cui
///   cambia il fingerprint host e servono ri-pairing/rimozione pin (Task 12);
/// - coppia assente -> genera, valida IN MEMORIA prima di persistere (SEC-05), poi scrive.
///
/// Sincrono e può bloccare sul lock: chiamarlo in spawn_blocking, mai dentro l'handshake di
/// pairing (SEC-07/SUG-07). Il lock è tenuto per tutta l'operazione.
pub fn load_or_create_identity(dir: &Path) -> Result<Identity, CryptoError> {
    let dirfd = ensure_identity_dir(dir)?;
    let _lock = lock_identity(&dirfd)?; // vive fino al return: il fd tiene il flock
    let cert_opt = read_identity_file(dirfd.0, IDENTITY_CERT)?;
    let key_opt = read_identity_file(dirfd.0, IDENTITY_KEY)?;
    match (cert_opt, key_opt) {
        (Some(cert), Some(key)) => {
            let id = Identity::from_der(cert, key);
            // Bounds e DER sono già validati in lettura: qui resta la coerenza
            // chiave/certificato, cioè un disallineamento della coppia (TS3-16).
            validate_identity_local(&id).map_err(|_| CryptoError::InconsistentPair)?;
            Ok(id)
        }
        (None, None) => {
            let (cert, mut key) = generate_identity()?;
            let id = Identity::from_der(cert.clone(), key.clone());
            validate_identity_local(&id)?; // nessuna scrittura se la coppia non è coerente
            let written = write_identity_pair(dirfd.0, &cert, &key);
            unsafe { zeroize_slice(&mut key) }; // copia locale del segreto non resta in memoria
            written?;
            Ok(id)
        }
        _ => Err(CryptoError::InconsistentPair), // parziale/mismatch: niente scrive, niente rigenera
    }
}

// ---------------------------------------------------------------------------
// TLS mutuo con certificati pinnati (Task 4; SEC TLS/M11)
// ---------------------------------------------------------------------------

use std::sync::{Arc, RwLock};

use rustls::pki_types::{ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

/// Fingerprint hex minuscolo di 64 caratteri (SHA-256 del DER): formato dei pin.
fn is_hex_fp(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Provider crittografico unico del progetto: SEMPRE `ring`, mai mescolare backend
/// (decisione fissata dal piano). `install_default()` è chiamato una volta sola
/// all'avvio del runtime ([`install_default_provider`]); i config usano
/// `builder_with_provider` così non dipendono dallo stato globale.
#[allow(deprecated)] // provider ring richiesto esplicitamente (SEC-10), nessuna variante PQ
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Installa il provider `ring` come default di processo, una sola volta all'avvio
/// (backend/main). Gli errori "già installato" sono tollerati: l'importante è che non
/// ci sia ambiguità globale sul backend crittografico.
#[allow(deprecated)] // provider ring richiesto dal piano (SEC-10)
pub fn install_default_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Algoritmi di firma accettati: quelli dichiarati dal provider `ring`, in ordine di
/// preferenza. Unica fonte per `supported_verify_schemes` e per la verifica delle
/// firme di handshake (mai saltare `CertificateVerify`).
fn signature_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    crypto_provider().signature_verification_algorithms
}

/// Verifier lato CLIENT: accetta SOLO il certificato end-entity il cui fingerprint è
/// quello pinnato. Nessuna PKI, nessuna catena, nessuna validità temporale: l'autentic
/// azione è il pin (Task 9). Fail-closed su pin malformato.
#[derive(Debug)]
struct PinnedServerVerifier {
    expected_fp: String,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, Error> {
        // Pin malformato: errore di configurazione, mai acceptare per indecisione.
        if !is_hex_fp(&self.expected_fp) {
            return Err(Error::General("invalid pinned fingerprint".into()));
        }
        // Confronto SOLO sull'end-entity ricevuto (mai su intermedi o su catene).
        if fingerprint_hex(end_entity.as_ref()) != self.expected_fp {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        false
    }
}

/// Verifier lato SERVER: accetta solo i certificati client il cui fingerprint è in
/// `allowed`. La lista è letta a OGNI handshake (mai una copia congelata), così un
/// client rimosso dalla config non può riaprire sessioni (M11).
#[derive(Debug)]
struct PinnedClientVerifier {
    allowed: Arc<RwLock<Vec<String>>>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl PinnedClientVerifier {
    /// Snapshot della lista al momento della creazione del config.
    fn from_slice(paired: &[crate::config::PairedClient]) -> Result<Self, CryptoError> {
        let mut fps = Vec::with_capacity(paired.len());
        for p in paired {
            if !is_hex_fp(&p.fingerprint) {
                return Err(CryptoError::InvalidInput); // pin malformato: fail-closed
            }
            fps.push(p.fingerprint.clone());
        }
        Ok(Self {
            allowed: Arc::new(RwLock::new(fps)),
            algs: signature_algorithms(),
        })
    }

    /// Versione condivisa: Task 9 passa la lista viva della config, aggiornata a caldo.
    fn from_shared(allowed: Arc<RwLock<Vec<String>>>) -> Result<Self, CryptoError> {
        for fp in allowed
            .read()
            .map_err(|_| CryptoError::PairingFailed)?
            .iter()
        {
            if !is_hex_fp(fp) {
                return Err(CryptoError::InvalidInput);
            }
        }
        Ok(Self {
            allowed,
            algs: signature_algorithms(),
        })
    }
}

impl rustls::server::danger::ClientCertVerifier for PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true // il client certificato è obbligatorio: nessuna sessione senza pair
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[] // nessuna PKI: il client non ha un store di root da hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, Error> {
        let fp = fingerprint_hex(end_entity.as_ref());
        let allowed = self
            .allowed
            .read()
            .map_err(|_| Error::General("pin list poisoned".into()))?;
        // I fingerprint sono valori pubblici (non segreti): confronto diretto ok.
        if allowed.contains(&fp) {
            return Ok(rustls::server::danger::ClientCertVerified::assertion());
        }
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        false
    }
}

/// TLS 1.3 obbligatorio, nessuna negoziazione di versioni inferiori (M11).
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn tls_versions() -> &'static [&'static rustls::SupportedProtocolVersion] {
    TLS13_ONLY
}

/// Config server per la sessione: identità propria + client autorizzati per fingerprint.
/// `paired` è lo snapshot dei pin al momento della creazione; per una lista viva usare
/// [`server_tls_config_with_shared`].
pub fn server_tls_config(
    identity: &Identity,
    paired: &[crate::config::PairedClient],
) -> Result<Arc<rustls::ServerConfig>, CryptoError> {
    let verifier = PinnedClientVerifier::from_slice(paired)?;
    server_tls_config_inner(identity, verifier)
}

/// Come [`server_tls_config`] ma con la lista dei pin condivisa e aggiornabile a caldo
/// (Task 9: la config vive in un `Arc` e i pin seguono la config salvata su disco).
pub fn server_tls_config_with_shared(
    identity: &Identity,
    allowed: Arc<RwLock<Vec<String>>>,
) -> Result<Arc<rustls::ServerConfig>, CryptoError> {
    let verifier = PinnedClientVerifier::from_shared(allowed)?;
    server_tls_config_inner(identity, verifier)
}

fn server_tls_config_inner(
    identity: &Identity,
    verifier: PinnedClientVerifier,
) -> Result<Arc<rustls::ServerConfig>, CryptoError> {
    validate_identity_local(identity)?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(tls_versions())
        .map_err(|_| CryptoError::PairingFailed)?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(vec![identity.certificate_pki()], identity.private_key_pki())
        .map_err(|_| CryptoError::PairingFailed)?;
    // Nessun resumption: un client rimosso dai pin non può riprendere una sessione
    // (M11). Nessun ticket e nessuno storage di sessione sul server.
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Config client per la sessione: identità propria + fingerprint host atteso (pin).
/// Verifier custom (mai `WebPkiServerVerifier`: non c'è PKI), resumption disattivato.
pub fn client_tls_config(
    identity: &Identity,
    expected_host_fp: &str,
) -> Result<Arc<rustls::ClientConfig>, CryptoError> {
    validate_identity_local(identity)?;
    if !is_hex_fp(expected_host_fp) {
        return Err(CryptoError::InvalidInput); // pin malformato: fail-closed
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(tls_versions())
        .map_err(|_| CryptoError::PairingFailed)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier {
            expected_fp: expected_host_fp.to_string(),
            algs: signature_algorithms(),
        }))
        .with_client_auth_cert(vec![identity.certificate_pki()], identity.private_key_pki())
        .map_err(|_| CryptoError::PairingFailed)?;
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
} // ---------------------------------------------------------------------------
// Handshake di pairing (TS3-04..TS3-11; SEC-02/SEC-03/SEC-12)
// ---------------------------------------------------------------------------

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// La scadenza del pairing è un clock di tokio: nel toolchain installato il tipo non
/// coincide con std::time::Instant, quindi lo si importa esplicitamente qui (SEC-02).
use tokio::time::Instant;

/// Ricontrollo esplicito della scadenza prima di ogni scrittura sul wire (SEC-02): dopo la
/// scadenza nessun byte viene scritto e lo stream si chiude silenziosamente.
fn past_deadline(deadline: Instant) -> bool {
    Instant::now() >= deadline
}

/// Invia un frame già encodato, flush incluso. Un errore di scrittura o flush è un
/// fallimento del pairing senza mai esporre dettagli (i frame non contengono dati).
async fn send_pair_frame<W>(w: &mut W, frame: &[u8]) -> Result<(), CryptoError>
where
    W: AsyncWrite + Unpin,
{
    w.write_all(frame)
        .await
        .map_err(|_| CryptoError::PairingFailed)?;
    w.flush().await.map_err(|_| CryptoError::PairingFailed)
}

/// Client (TS3-04..TS3-07): invia `PairHello` con la propria identità, riceve e valida
/// `PairReply`, completa SPAKE2, conferma col MAC direzionale, attende `PairAccept`.
/// Una SOLE deadline avvolge l'intera operazione in `timeout_at` (SEC-02); i frame sono
/// letti con cap [`MAX_PAIR_FRAME`] prima di qualsiasi allocazione (TS3-01/SEC-03). Lo
/// stream è monouso: consumato dal chiamante, mai riusato dopo un esito.
pub async fn pair_client<S>(
    stream: S,
    code: &str,
    client_name: &str,
    identity: &Identity,
) -> Result<PeerInfo, CryptoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Validazione locale prima di ogni I/O o crypto sul wire (SEC-03/TS3-14): codice e
    // nome invalidi non toccano mai la rete; errore a stringa fissa, mai i valori.
    validate_code(code)?;
    validate_peer_name_local(client_name)?;
    validate_identity_local(identity)?;

    let deadline = Instant::now() + PAIRING_TIMEOUT; // una sola scadenza per l'intero handshake
    match tokio::time::timeout_at(
        deadline,
        inner_pair_client(stream, code, client_name, identity, deadline),
    )
    .await
    {
        Ok(Ok(info)) => Ok(info),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(CryptoError::Timeout), // scadenza del timeout di tokio
    }
}

/// Inner del client: tutti gli I/O e la crittografia dell'handshake, sotto il timeout
/// esterno e con ricontrolli espliciti prima di ogni scrittura.
async fn inner_pair_client<S>(
    mut stream: S,
    code: &str,
    client_name: &str,
    identity: &Identity,
    deadline: Instant,
) -> Result<PeerInfo, CryptoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Nuova istanza effimera SPAKE2 per ogni pairing con RNG di sistema (SEC-10): mai riuso,
    // mai lo stesso messaggio riproposto. Il codice è SOLO la password.
    let (client_state, our_msg) = spake_start(code)?;

    let hello = PairHello {
        version: PAIRING_VERSION,
        name: client_name.to_string(),
        cert_der: identity.cert_der.clone(),
        spake_msg: our_msg.clone(), // copia da 33 byte per il transcript, niente movimento
    };
    let frame = crate::protocol::encode_frame(&hello).map_err(|_| CryptoError::PairingFailed)?;

    if past_deadline(deadline) {
        return Err(CryptoError::Timeout); // nessun byte scritto dopo la scadenza (SEC-02)
    }
    send_pair_frame(&mut stream, &frame).await?;

    let reply = crate::protocol::read_frame_with_limit::<_, PairReply>(&mut stream, MAX_PAIR_FRAME)
        .await
        .map_err(|_| CryptoError::InvalidPairMessage)?; // cap prima di ogni allocazione
    validate_reply(&reply)?; // version + nome policy + cert bounds + spake length: prima di finish()

    // K in guard RAII: wipe garantito al drop anche su early-return (SEC-09).
    let key = PairKey::new(spake_finish(client_state, &reply.spake_msg)?); // messaggio del peer (host)

    let host_fp = fingerprint_hex(&reply.cert_der); // SHA-256 su i byte DER esatti ricevuti (SEC-05)
    let client_fp = identity.fingerprint();
    let transcript = build_transcript(&TranscriptInput {
        version: PAIRING_VERSION,
        host_name: &reply.name, // già conforme alla policy dei nomi (validate_reply)
        client_name,
        host_fp: &host_fp,
        client_fp: &client_fp,
        initiator_spake: &our_msg, // il client è l'iniziante: invia per primo
        responder_spake: &reply.spake_msg,
    });

    // MAC direzionale del client sul transcript (SEC-04): label di dominio separata, mai
    // riflessione del transcript né role-swap; confronto a lunghezza esatta già validato.
    let confirm_mac = pairing_mac(key.bytes(), LABEL_CLIENT, &transcript)?;

    if past_deadline(deadline) {
        return Err(CryptoError::Timeout); // nessun PairConfirm dopo la scadenza (SEC-02)
    }
    let confirm_frame = crate::protocol::encode_frame(&PairConfirm {
        mac: confirm_mac.to_vec(),
    })
    .map_err(|_| CryptoError::PairingFailed)?;
    send_pair_frame(&mut stream, &confirm_frame).await?;

    let accept =
        crate::protocol::read_frame_with_limit::<_, PairAccept>(&mut stream, MAX_PAIR_FRAME)
            .await
            .map_err(|_| CryptoError::InvalidPairMessage)?;
    validate_accept(&accept)?; // mac.len() == MAC_LEN prima di verify_slice (SEC-03)

    // Verifica del MAC dell'host sul transcript: solo verify_slice in tempo costante, mai
    // confronto diretto, mai early-exit basato sul valore (TS3-11/SEC-04).
    verify_mac(key.bytes(), LABEL_HOST, &transcript, &accept.mac)?;

    Ok(PeerInfo {
        name: reply.name, // già validato dalla policy dei nomi; mai usato come path (SEC-13)
        fingerprint: host_fp, // 64 hex minuscoli sul cert del peer (Task 9 pinna questo)
    })
}

/// API pubblica del Task 10 per l'accept lato host: deadline fissa [`PAIRING_TIMEOUT`].
/// SECURITY (SEC-01): primitiva stateless — nessun lockout, nessun codice consumato, niente
/// stato tra le chiamate. Va applicata SOLO dentro un wrapper di Task 10 con rate-limit
/// globale, scadenza breve del codice e monouso atomico prima di ogni accept; mai esposta
/// grezza su un listener, che è vincolato a LAN/loopback.
pub async fn accept_pairing<S>(
    stream: S,
    identity: &Identity,
    host_name: &str,
    code: &str,
) -> Result<PeerInfo, CryptoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let now = Instant::now();
    accept_pairing_with_deadline(stream, identity, host_name, code, now + PAIRING_TIMEOUT).await
}

/// Variante interna del Task 10: la scadenza reale del codice (breve, ~120 s) è passata in
/// ingresso. Cap fail-safe sempre applicato — `deadline.min(now + PAIRING_TIMEOUT)` —; se la
/// deadline è già scaduta si ritorna `Timeout` prima di ogni I/O e di ogni crypto (SEC-02),
/// utile nei test per non attendere i 10 s. Ricontrollo esplicito prima sia del `PairReply`
/// che del `PairAccept`.
pub async fn accept_pairing_with_deadline<S>(
    stream: S,
    identity: &Identity,
    host_name: &str,
    code: &str,
    deadline: Instant,
) -> Result<PeerInfo, CryptoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Scadenza già passata: nessun byte, nessuna validazione e nessuna crypto (SEC-02).
    if Instant::now() >= deadline {
        return Err(CryptoError::Timeout);
    }
    // Validazione locale prima di ogni I/O o crypto (SEC-03/TS3-14).
    validate_code(code)?;
    validate_peer_name_local(host_name)?;
    validate_identity_local(identity)?;

    let effective = deadline.min(Instant::now() + PAIRING_TIMEOUT); // cap fail-safe, SEC-02

    match tokio::time::timeout_at(
        effective,
        inner_accept_pairing(stream, identity, host_name, code, effective),
    )
    .await
    {
        Ok(Ok(info)) => Ok(info),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(CryptoError::Timeout),
    }
}

/// Inner dell'host: legge e valida `PairHello` prima di qualsiasi crypto, completa SPAKE2 e
/// scrive `PairReply` SOLO dopo finish riuscita (SEC-12); un protocollo invalido chiude
/// silenziosamente senza scrivere nulla. Con codice sbagliato SPAKE2 simmetrico riesce
/// comunque (con K diverso): l'host invia il `PairReply` (solo dati pubblici: cert e
/// messaggio SPAKE2, necessari al client per derivare K) e poi NON invia mai il
/// `PairAccept`, perché il MAC di conferma del client fallisce. Poi verifica il
/// `PairConfirm`, ricontrolla la scadenza e scrive `PairAccept`. Nessun frame d'errore.
async fn inner_accept_pairing<S>(
    mut stream: S,
    identity: &Identity,
    host_name: &str,
    code: &str,
    deadline: Instant,
) -> Result<PeerInfo, CryptoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Leggere il PairHello con cap prima di qualsiasi allocazione (SEC-03/TS3-01).
    let hello = crate::protocol::read_frame_with_limit::<_, PairHello>(&mut stream, MAX_PAIR_FRAME)
        .await
        .map_err(|_| CryptoError::InvalidPairMessage)?;
    validate_hello(&hello)?; // version + nome policy + cert bounds + spake len 33: prima di finish()

    // Nuova istanza effimera SPAKE2 per ogni pairing con RNG di sistema (SEC-10).
    let (host_state, host_msg) = spake_start(code)?;
    // K in guard RAII: wipe garantito al drop anche su early-return (SEC-09).
    let key = PairKey::new(spake_finish(host_state, &hello.spake_msg)?); // completata PRIMA di scrivere nulla

    let client_fp = fingerprint_hex(&hello.cert_der); // SHA-256 su i byte DER esatti ricevuti
    let host_fp = identity.fingerprint();
    let transcript = build_transcript(&TranscriptInput {
        version: PAIRING_VERSION,
        host_name, // già conforme alla policy dei nomi (validate_peer_name_local a monte)
        client_name: &hello.name, // già validato dalla policy dei nomi (validate_hello)
        host_fp: &host_fp,
        client_fp: &client_fp,
        initiator_spake: &hello.spake_msg, // il client è l'iniziante: invia per primo
        responder_spake: &host_msg,        // copia della risposta SPAKE2 che invieremo nel Reply
    });

    if past_deadline(deadline) {
        return Err(CryptoError::Timeout); // nessun PairReply dopo la scadenza (SEC-02)
    }
    let reply_frame = crate::protocol::encode_frame(&PairReply {
        version: PAIRING_VERSION,
        name: host_name.to_string(),
        cert_der: identity.cert_der.clone(),
        spake_msg: host_msg, // solo dati pubblici sul wire (SEC-12): niente fingerprint client/codice/K
    })
    .map_err(|_| CryptoError::PairingFailed)?;
    send_pair_frame(&mut stream, &reply_frame).await?;

    let confirm =
        crate::protocol::read_frame_with_limit::<_, PairConfirm>(&mut stream, MAX_PAIR_FRAME)
            .await
            .map_err(|_| CryptoError::InvalidPairMessage)?;
    validate_confirm(&confirm)?; // mac.len() == MAC_LEN prima di verify_slice (SEC-03)

    // Il codice è sbagliato o il transcript è stato alterato: la verifica del MAC direzionale
    // fallisce e chiudiamo silenziosamente senza PairAccept (niente error oracle, TS3-10).
    verify_mac(key.bytes(), LABEL_CLIENT, &transcript, &confirm.mac)?;

    if past_deadline(deadline) {
        return Err(CryptoError::Timeout); // nessun PairAccept dopo la scadenza (SEC-02)
    }
    let accept_mac = pairing_mac(key.bytes(), LABEL_HOST, &transcript)?; // MAC direzionale dell'host sul transcript
    let accept_frame = crate::protocol::encode_frame(&PairAccept {
        mac: accept_mac.to_vec(),
    })
    .map_err(|_| CryptoError::PairingFailed)?;
    send_pair_frame(&mut stream, &accept_frame).await?;

    Ok(PeerInfo {
        name: hello.name, // già validato dalla policy dei nomi; mai usato come path (SEC-13)
        fingerprint: client_fp, // il Task 10 pinna questo lato host/client
    })
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use tempfile::tempdir;

    /// Identità effimera valida per i test (generata in memoria, mai persistita).
    fn test_identity() -> Identity {
        let (cert, key) = generate_identity().expect("generazione identità");
        Identity::from_der(cert, key)
    }

    /// Hex minuscolo locale per vettori golden e fingerprint dei test.
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    // ---------------------------------------------------------------------
    // Vettori golden del transcript e dei MAC direzionali (TS3-08/TS3-09)
    // ---------------------------------------------------------------------

    #[test]
    fn golden_transcript_and_directional_macs() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let init_spake: Vec<u8> = (0x42..=0x62).map(|v| v as u8).collect(); // messaggi SPAKE2 dell'iniziante (33 byte)
        let resp_spake: Vec<u8> = (0x41..=0x61).map(|v| v as u8).collect(); // messaggio SPAKE2 del rispondente (33 byte)
        let t = build_transcript(&TranscriptInput {
            version: 1,
            host_name: "HOST",
            client_name: "CLI",
            host_fp: &"a".repeat(64),
            client_fp: &"b".repeat(64),
            initiator_spake: &init_spake,
            responder_spake: &resp_spake,
        });

        assert_eq!(
            hex(&t),
            "000100000004484f535400000003434c49000000406161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616100000040626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262620000002142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162000000214142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f6061"
        ); // version + nomi/fp length-prefixed + slot SPAKE2 da 33 byte
        assert_eq!(
            hex(&pairing_mac(&key, LABEL_CLIENT, &t).unwrap()),
            "9fefb38bb452bfff4fca605585d4a4643754070dd13382542a28a97a3ca4d237"
        ); // HMAC-SHA256(K, label || transcript)
        assert_eq!(
            hex(&pairing_mac(&key, LABEL_HOST, &t).unwrap()),
            "3cf78798ea8e983a9f70f7beb49f5d11577fb6bafe8f15f103706a5a2b8b439d"
        ); // HMAC-SHA256(K, label || transcript)
    }

    // ---------------------------------------------------------------------
    // MAC direzionali: reflection, tampering e determinismo (TS3-09/SEC-04)
    // ---------------------------------------------------------------------

    #[test]
    fn mac_labels_are_directional_and_reflection_fails() {
        let key = [1u8; 32];
        let t = b"transcript".to_vec();
        let m_c = pairing_mac(&key, LABEL_CLIENT, &t).expect("MAC client generato"); // key fissa: errore impossibile
        let m_h = pairing_mac(&key, LABEL_HOST, &t).expect("MAC host generato");

        assert_ne!(m_c, m_h); // label distinte: MAC diversi (reflection impossibile)
        assert!(verify_mac(&key, LABEL_HOST, &t, &m_c).is_err()); // il MAC del client non è mai accettato come Accept
        assert!(verify_mac(&key, LABEL_CLIENT, &t, &m_h).is_err());

        let mut t2 = t.clone();
        t2[0] ^= 1; // un bit di transcript alterato deve fallire
        assert!(verify_mac(&key, LABEL_CLIENT, &t2, &m_c).is_err());

        assert_eq!(pairing_mac(&key, LABEL_CLIENT, &t).unwrap(), m_c); // determinismo
    }

    #[test]
    fn spake_messages_are_fresh_and_bounded() {
        let (_, m1) = spake_start("123456").expect("start");
        let (_, m2) = spake_start("123456").expect("start");
        assert_eq!(m1.len(), SPAKE_MSG_LEN); // bound runtime di SEC-10, non solo costante
        assert_eq!(m2.len(), SPAKE_MSG_LEN);
        assert_ne!(m1, m2); // RNG di sistema fresco per ogni pairing: mai riuso
    }

    #[test]
    fn spake_wrong_code_derives_different_key() {
        // SPAKE2 simmetrico "riesce" anche con password diverse ma deriva K diversi:
        // l'errore emerge solo alla verifica del MAC di conferma.
        let (a, a_msg) = spake_start("123456").expect("start A");
        let (b, b_msg) = spake_start("987654").expect("start B");
        let k_a = spake_finish(a, &b_msg).expect("finish A");
        let k_b = spake_finish(b, &a_msg).expect("finish B");
        assert_ne!(k_a, k_b);
    }

    #[test]
    fn spake_finish_gates_wrong_lengths() {
        let (state, _msg) = spake_start("123456").expect("start");
        let peer_short = vec![0u8; SPAKE_MSG_LEN - 1];
        spake_finish(state, &peer_short).unwrap_err(); // prima di finish(), mai input del crate non validato
        let (state, _msg) = spake_start("123456").expect("start");
        let peer_long = vec![0u8; SPAKE_MSG_LEN + 1];
        spake_finish(state, &peer_long).unwrap_err();
    }

    // ---------------------------------------------------------------------
    // Validazione locale degli input (TS3-14/SEC-01/SEC-03)
    // ---------------------------------------------------------------------

    #[test]
    fn code_validation_is_exact_ascii_digits() {
        assert!(validate_code("123456").is_ok());
        assert!(validate_code("000000").is_ok());
        for bad in [
            "",
            "1",
            "12345",
            "1234567",
            "12a456",
            "abc123",
            " 123456",
            "12345 6",
            "١٢٣٤٥٦",
        ] {
            validate_code(bad).unwrap_err(); // mai trim, mai Unicode, mai whitespace
        }
    }

    #[test]
    fn peer_name_policy_is_shared_with_protocol() {
        assert!(validate_peer_name_local("PC-1").is_ok());
        assert!(validate_peer_name_local("").is_ok()); // nome vuoto ammesso dalla policy (mai usato come path)
        validate_peer_name_local("\u{1b}name").unwrap_err(); // control character vietato
        validate_peer_name_local(&"x".repeat(300)).unwrap_err(); // oltre la policy dei nomi
    }

    /// Certificato DER valido (ECDSA P-256) per i test di validazione: generato una volta.
    fn good_cert_der() -> Vec<u8> {
        static CERT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        CERT.get_or_init(|| generate_identity().expect("certificato di test").0)
            .clone()
    }

    fn good_hello() -> PairHello {
        PairHello {
            version: PAIRING_VERSION,
            name: "PC-1".to_string(),
            cert_der: good_cert_der(),
            spake_msg: vec![0u8; SPAKE_MSG_LEN],
        }
    }

    #[test]
    fn frame_validation_is_fail_closed() {
        assert!(validate_hello(&good_hello()).is_ok());

        // versione errata: niente downgrade/negoziazione
        let mut h = good_hello();
        h.version = 2;
        validate_hello(&h).unwrap_err();

        // nome con control character (policy condivisa)
        let mut h = good_hello();
        h.name = "\u{1b}".to_string();
        validate_hello(&h).unwrap_err();

        // certificato vuoto o oltre l'8 KiB: prima di ogni crypto
        let mut h = good_hello();
        h.cert_der.clear();
        validate_hello(&h).unwrap_err();
        h.cert_der = vec![0u8; MAX_CERT_DER + 1];
        validate_hello(&h).unwrap_err();

        // certificato che non è una SEQUENCE DER, o DER troncato: mai pinnato
        let mut h = good_hello();
        h.cert_der = vec![1u8; 64];
        validate_hello(&h).unwrap_err();
        let mut h = good_hello();
        h.cert_der.truncate(h.cert_der.len() - 1);
        validate_hello(&h).unwrap_err();

        // messaggio SPAKE2 di lunghezza errata: prima di finish()
        let mut h = good_hello();
        h.spake_msg = vec![0u8; SPAKE_MSG_LEN - 1];
        validate_hello(&h).unwrap_err();
        h.spake_msg = vec![0u8; SPAKE_MSG_LEN + 1];
        validate_hello(&h).unwrap_err();

        // MAC a lunghezza errata: prima di verify_slice
        let mut c = PairConfirm {
            mac: vec![0u8; MAC_LEN],
        };
        assert!(validate_confirm(&c).is_ok());
        c.mac.push(0u8);
        validate_confirm(&c).unwrap_err();
        c.mac.pop();
        c.mac.truncate(MAC_LEN - 1);
        validate_confirm(&c).unwrap_err();

        let mut a = PairAccept {
            mac: vec![0u8; MAC_LEN],
        };
        assert!(validate_accept(&a).is_ok());
        a.mac.push(0u8);
        validate_accept(&a).unwrap_err();
        a.mac.pop();
        a.mac.truncate(MAC_LEN - 1);
        validate_accept(&a).unwrap_err();
    }

    #[test]
    fn error_display_is_fixed_and_leaks_nothing() {
        assert_eq!(
            CryptoError::IdentityDirInvalid.to_string(),
            "invalid identity directory"
        );
        assert_eq!(
            CryptoError::UnsafeIdentityFile.to_string(),
            "unsafe identity file"
        );
        assert_eq!(
            CryptoError::InconsistentPair.to_string(),
            "inconsistent identity pair"
        );
        assert_eq!(CryptoError::IdentityCorrupt.to_string(), "corrupt identity");
        assert_eq!(
            CryptoError::IdentityGenerateFailed.to_string(),
            "identity generation failed"
        );
        assert_eq!(
            CryptoError::AtomicRenameUnsupported.to_string(),
            "atomic rename unsupported"
        );
        assert_eq!(CryptoError::InvalidInput.to_string(), "invalid input");
        assert_eq!(
            CryptoError::InvalidPairMessage.to_string(),
            "invalid pairing message"
        );
        assert_eq!(CryptoError::WrongCode.to_string(), "wrong code");
        assert_eq!(CryptoError::Timeout.to_string(), "pairing timeout");
        assert_eq!(CryptoError::PairingFailed.to_string(), "pairing failed");
        assert_eq!(CryptoError::Io.to_string(), "i/o error");
    }

    // ---------------------------------------------------------------------
    // Filesystem dell'identità (SEC-06/SEC-07/SEC-08; TS3-24 a-f)
    // ---------------------------------------------------------------------

    #[test]
    fn identity_dir_policy_rejects_bad_paths() {
        assert!(ensure_identity_dir(Path::new("rel")).is_err()); // relativo
        assert!(ensure_identity_dir(Path::new("/")).is_err()); // radice
        assert!(ensure_identity_dir(Path::new("/a/../b")).is_err()); // ".." esplicito
        assert!(ensure_identity_dir(Path::new("/a/./b")).is_err()); // "." esplicito
        assert!(ensure_identity_dir(Path::new("/a//b")).is_err()); // vuoto interno
        // NUL: rifiutato subito, mai reinterpretato come separatore.
        assert!(ensure_identity_dir(Path::new(std::ffi::OsStr::from_bytes(b"/a\0b"))).is_err());
        // Un solo "/" finale è una forma legittima di directory.
        assert_eq!(collect_components(Path::new("/a/b/")).unwrap().len(), 2);
    }

    #[test]
    fn missing_intermediate_dir_is_rejected_without_creation() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("missing/sub");
        // I genitori della directory identità non vengono creati (mai 0700 impliciti).
        assert!(matches!(
            load_or_create_identity(&nested),
            Err(CryptoError::IdentityDirInvalid)
        ));
        assert!(!dir.path().join("missing").exists());
    }

    #[test]
    fn misaligned_pair_is_inconsistent_and_untouched() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let id_a = load_or_create_identity(dir_a.path()).expect("identità A");
        let _id_b = load_or_create_identity(dir_b.path()).expect("identità B");
        // Certificato di A + chiave di B: coppia disallineata, nessuna riscrittura.
        let dir_c = tempdir().unwrap();
        fs::copy(
            dir_a.path().join(IDENTITY_CERT),
            dir_c.path().join(IDENTITY_CERT),
        )
        .unwrap();
        fs::copy(
            dir_b.path().join(IDENTITY_KEY),
            dir_c.path().join(IDENTITY_KEY),
        )
        .unwrap();
        let cert_before = fs::read(dir_c.path().join(IDENTITY_CERT)).unwrap();
        let key_before = fs::read(dir_c.path().join(IDENTITY_KEY)).unwrap();
        assert!(matches!(
            load_or_create_identity(dir_c.path()),
            Err(CryptoError::InconsistentPair)
        ));
        assert_eq!(
            fs::read(dir_c.path().join(IDENTITY_CERT)).unwrap(),
            cert_before
        );
        assert_eq!(
            fs::read(dir_c.path().join(IDENTITY_KEY)).unwrap(),
            key_before
        );
        assert_eq!(id_a.fingerprint().len(), 64);
    }

    #[test]
    fn load_or_create_makes_and_reuses_same_identity() {
        let dir = tempdir().unwrap();
        let id1 = load_or_create_identity(dir.path()).expect("prima generazione");
        assert!(!id1.certificate_pki().as_ref().is_empty());
        assert_eq!(id1.fingerprint().len(), 64); // SHA-256 hex minuscolo

        // Seconda chiamata: la coppia valida NON viene riscritta (byte identici sul disco,
        // fingerprint invariato; lock e file presenti).
        let id2 = load_or_create_identity(dir.path()).expect("seconda lettura");
        assert_eq!(id2.fingerprint(), id1.fingerprint());

        for f in [IDENTITY_CERT, IDENTITY_KEY, IDENTITY_LOCK] {
            assert!(
                dir.path().join(f).exists(),
                "file identità/lock presente: {}",
                f
            );
        }
    }

    #[test]
    fn permissions_are_0700_and_0600() {
        let dir = tempdir().unwrap();
        load_or_create_identity(dir.path()).expect("creazione");
        let md = fs::metadata(dir.path()).unwrap();
        assert_eq!(
            md.permissions().mode() & 0o777,
            0o700,
            "directory identità: 0700"
        );
        for f in [IDENTITY_CERT, IDENTITY_KEY, IDENTITY_LOCK] {
            let md = fs::metadata(dir.path().join(f)).unwrap();
            assert_eq!(md.permissions().mode() & 0o777, 0o600, "{}: 0600", f);
        }
    }

    #[test]
    fn inconsistent_pair_does_not_write_or_regenerate() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(IDENTITY_CERT), vec![7u8; 64]).unwrap(); // solo il cert: stato parziale
        assert!(matches!(
            load_or_create_identity(dir.path()),
            Err(CryptoError::InconsistentPair)
        ));
        // nessuna rigenerazione silenziosa, nessuna scrittura oltre al file preesistente
        assert!(!dir.path().join(IDENTITY_KEY).exists());
        assert_eq!(
            fs::metadata(dir.path().join(IDENTITY_CERT)).unwrap().len(),
            64
        );
    }

    #[test]
    fn oversize_and_symlink_identity_files_are_rejected() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(IDENTITY_CERT), vec![0u8; MAX_CERT_DER + 1]).unwrap();
        assert!(matches!(
            load_or_create_identity(dir.path()),
            Err(CryptoError::IdentityCorrupt)
        )); // fail-closed

        let dir2 = tempdir().unwrap();
        std::os::unix::fs::symlink("/non-existent-target", dir2.path().join(IDENTITY_CERT))
            .unwrap();
        assert!(matches!(
            load_or_create_identity(dir2.path()),
            Err(CryptoError::UnsafeIdentityFile)
        ));
    }

    #[test]
    fn concurrent_load_creates_one_identity() {
        let dir = tempdir().unwrap();
        let p1 = dir.path().to_path_buf();
        let p2 = dir.path().to_path_buf(); // stesse directory: due istanze concorrenti, stesso lock
        let a = std::thread::spawn(move || {
            load_or_create_identity(&p1)
                .map(|id| id.fingerprint())
                .map_err(|e| e.to_string())
        });
        let b = std::thread::spawn(move || {
            load_or_create_identity(&p2)
                .map(|id| id.fingerprint())
                .map_err(|e| e.to_string())
        });
        let fp_a = a.join().unwrap().expect("thread A non panicare"); // String: Debug ok, errori già mappati
        let fp_b = b.join().unwrap().expect("thread B non panicare");
        assert_eq!(fp_a, fp_b); // stesso lock, una sola identità (flock + O_EXCL)
    }

    // ---------------------------------------------------------------------
    // Handshake su duplex (SEC-02/SEC-12; TS3-24 g-k)
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn pairing_loopback_happy_path() {
        // Due identità DISTINTE: se i call-site scambiassero host/client il test fallisce.
        let client_id = test_identity();
        let host_id = test_identity();
        let code = "123456";
        let (ca, hb) = tokio::io::duplex(8 * 1024);

        let (cres, hres) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(5),
                pair_client(ca, code, "PC-1", &client_id)
            ),
            tokio::time::timeout(
                Duration::from_secs(5),
                accept_pairing(hb, &host_id, "HOST-A", code)
            ),
        );
        let client_info = match cres {
            Ok(Ok(info)) => info,
            Ok(Err(e)) => panic!("client errore: {e}"), // Display fisso, mai i dati
            Err(_) => panic!("client in timeout"),
        };
        let host_info = match hres {
            Ok(Ok(info)) => info,
            Ok(Err(e)) => panic!("host errore: {e}"),
            Err(_) => panic!("host in timeout"),
        };

        assert_ne!(client_id.fingerprint(), host_id.fingerprint()); // identità davvero diverse
        assert_eq!(client_info.name, "HOST-A");
        assert_eq!(client_info.fingerprint, host_id.fingerprint()); // cert HOST, non il proprio
        assert_eq!(host_info.name, "PC-1");
        assert_eq!(host_info.fingerprint, client_id.fingerprint()); // cert CLIENT, non il proprio
    }

    #[tokio::test]
    async fn wrong_code_fails_on_both_sides_without_accept() {
        let identity = test_identity();
        let (ca, hb) = tokio::io::duplex(8 * 1024);

        let (cres, hres) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(5),
                pair_client(ca, "123456", "PC-1", &identity)
            ),
            tokio::time::timeout(
                Duration::from_secs(5),
                accept_pairing(hb, &identity, "HOST-A", "987654")
            ),
        );
        // L'host: MAC di conferma del client errato => WrongCode e mai PairAccept.
        match hres {
            Ok(Err(CryptoError::WrongCode)) => {}
            Ok(Err(e)) => panic!("host: atteso WrongCode, ottenuto {e}"),
            Ok(Ok(_)) => panic!("host non deve completare il pairing col codice sbagliato"),
            Err(_) => panic!("host in timeout"),
        }
        // Il client: nessun PairAccept (stream chiuso) => Ok(Err(_)), mai PeerInfo.
        match cres {
            Ok(Err(_)) => {} // errore del client, nessun PeerInfo
            Ok(Ok(_)) => panic!("il client non deve mai ricevere PeerInfo con codice sbagliato"),
            Err(_) => panic!("client in timeout"),
        }
    }

    #[tokio::test]
    async fn deadline_passed_returns_timeout_before_any_io() {
        let identity = test_identity();
        let (_, hb) = tokio::io::duplex(64); // il peer non scrive: nessun I/O prima della scadenza
        let err = accept_pairing_with_deadline(
            hb,
            &identity,
            "HOST-A",
            "123456",
            Instant::now() - Duration::from_secs(1), // già scaduta
        )
        .await;
        assert!(matches!(err, Err(CryptoError::Timeout)), "deadline passata"); // nessun I/O prima della scadenza
    }

    #[tokio::test]
    async fn deadline_passed_wins_over_invalid_identity() {
        // Identità volutamente invalida: la scadenza è controllata PRIMA di ogni
        // validazione/crypto, quindi l'esito è Timeout e non InvalidInput (SEC-02).
        let bad = Identity::from_der(vec![1u8; 64], vec![2u8; 64]);
        let (_keep, hb) = tokio::io::duplex(64);
        let err = accept_pairing_with_deadline(
            hb,
            &bad,
            "HOST-A",
            "123456",
            Instant::now() - Duration::from_secs(1),
        )
        .await;
        assert!(matches!(err, Err(CryptoError::Timeout)));
    }

    #[tokio::test]
    async fn pairing_timeout_wraps_whole_operation() {
        let identity = test_identity();
        let (_keep, hb) = tokio::io::duplex(64); // il client non invierà mai l'hello in tempo (connessione tenuta aperta)
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            accept_pairing_with_deadline(
                hb,
                &identity,
                "HOST-A",
                "123456",
                Instant::now() + Duration::from_millis(20), // deadline interna breve
            ),
        )
        .await;
        match outcome {
            Ok(Err(CryptoError::Timeout)) => (), // l'intera Operazione è sotto una sola scadenza (SEC-02)
            Err(_) => panic!("il timeout esterno non deve mai scattare per primo"),
            Ok(Ok(_)) => panic!("host completato con deadline interna breve"),
            Ok(Err(e)) => panic!("atteso un timeout interno, ottenuto: {e}"), // Display fisso
        }
    }

    #[tokio::test]
    async fn invalid_code_rejected_before_network_on_host() {
        let identity = test_identity();
        let (_, hb) = tokio::io::duplex(64);
        assert!(matches!(
            accept_pairing(hb, &identity, "HOST-A", "12345").await,
            Err(CryptoError::InvalidInput)
        ));
    }

    #[tokio::test]
    async fn malformed_hello_with_huge_declared_length_is_rejected_fast() {
        // SEC-11: length prefix enorme dichiarata ma payload minimo — il decoder deve
        // fallire rapidamente, senza hang né allocazione prima dei bounds.
        let varint64 = |v: u64| -> Vec<u8> {
            let mut out = vec![];
            let mut v = v;
            loop {
                let b = (v & 0x7f) as u8;
                if v > 0x7f {
                    out.push(b | 0x80);
                    v >>= 7;
                } else {
                    out.push(b);
                    break;
                }
            }
            out
        };
        let mut payload = vec![1u8]; // version varint (postcard encode u16 come varint)
        payload.extend(varint64(1u64 << 28)); // length del nome String dichiarata enorme

        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);

        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024); // scrittura prima della lettura
        let outcome = tokio::time::timeout(Duration::from_secs(2), async move {
            let _ = writer.write_all(&frame).await; // il writer si chiude di lì a poco via drop
            crate::protocol::read_frame_with_limit::<_, PairHello>(&mut reader, MAX_PAIR_FRAME)
                .await
        })
        .await;
        let res = outcome.expect("il frame malformed non deve hangare (SEC-11)");
        assert!(
            res.is_err(),
            "length dichiarata enorme deve essere rifiutata"
        );
    }

    #[tokio::test]
    async fn malformed_hello_with_huge_cert_length_is_rejected_fast() {
        // SEC-11 sul campo `cert_der` (Vec<u8>): versione e nome validi, poi una length
        // dichiarata enorme dentro un frame che resta sotto il cap di 16 KiB.
        let mut payload = vec![1u8]; // version = 1 (varint)
        payload.push(3); // lunghezza del nome
        payload.extend_from_slice(b"PC1");
        payload.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x01]); // varint(1 << 28)
        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);

        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        let outcome = tokio::time::timeout(Duration::from_secs(2), async move {
            let _ = writer.write_all(&frame).await;
            crate::protocol::read_frame_with_limit::<_, PairHello>(&mut reader, MAX_PAIR_FRAME)
                .await
        })
        .await;
        let res = outcome.expect("il frame malformed non deve hangare (SEC-11)");
        assert!(
            res.is_err(),
            "length enorme di cert_der deve essere rifiutata"
        );
    }

    // ---------------------------------------------------------------------
    // TLS mutuo con pin (Task 4; M11)
    // ---------------------------------------------------------------------

    /// Due identità distinte + la lista dei pin del client per il server.
    fn tls_pair() -> (Identity, Identity, Vec<crate::config::PairedClient>) {
        let host = test_identity();
        let client = test_identity();
        let paired = vec![crate::config::PairedClient {
            name: "PC-1".to_string(),
            fingerprint: client.fingerprint(),
        }];
        (host, client, paired)
    }

    #[tokio::test]
    async fn pinned_tls_connects_and_exchanges() {
        let (host, client, paired) = tls_pair();
        let server_cfg = server_tls_config(&host, &paired).expect("server config");
        let client_cfg = client_tls_config(&client, &host.fingerprint()).expect("client config");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
            let mut tls = acceptor.accept(stream).await.expect("accept TLS");
            let msg = crate::protocol::read_session_frame(&mut tls)
                .await
                .expect("read frame");
            assert!(matches!(msg, crate::protocol::SessionMsg::Ping));
            tls.write_all(
                &crate::protocol::encode_session_frame(&crate::protocol::SessionMsg::Pong).unwrap(),
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(client_cfg)
            .connect(name, tcp)
            .await
            .expect("handshake client");
        tls.write_all(
            &crate::protocol::encode_session_frame(&crate::protocol::SessionMsg::Ping).unwrap(),
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let reply = crate::protocol::read_session_frame(&mut tls)
            .await
            .expect("pong");
        assert!(matches!(reply, crate::protocol::SessionMsg::Pong));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_rejects_wrong_host_fingerprint() {
        let (host, client, _paired) = tls_pair();
        let client_cfg = client_tls_config(&client, &"0".repeat(64)).expect("client config");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_cfg = server_tls_config(&host, &[]).expect("server config");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
            // Client non pinnato (lista vuota): il server chiude in handshake.
            assert!(acceptor.accept(stream).await.is_err());
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let res = tokio_rustls::TlsConnector::from(client_cfg)
            .connect(name, tcp)
            .await;
        assert!(
            res.is_err(),
            "fingerprint host errato deve fallire il handshake"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn server_rejects_unpaired_client() {
        let (host, client, _paired) = tls_pair();
        let client_cfg = client_tls_config(&client, &host.fingerprint()).expect("client config");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_cfg = server_tls_config(&host, &[]).expect("server config"); // nessun pin
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
            assert!(acceptor.accept(stream).await.is_err());
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        // In TLS 1.3 il client può completare localmente prima che il server verifichi
        // il certificato client: la garanzia vera è che il server rifiuta (assert nel
        // task qui sopra) e che comunque nessuna comunicazione di sessione è possibile.
        match tokio_rustls::TlsConnector::from(client_cfg)
            .connect(name, tcp)
            .await
        {
            Err(_) => {} // rifiuto in handshake: atteso
            Ok(mut tls) => {
                let got = tokio::time::timeout(
                    Duration::from_secs(2),
                    crate::protocol::read_session_frame(&mut tls),
                )
                .await;
                assert!(
                    matches!(got, Err(_) | Ok(Err(_))),
                    "il client non pinnato non deve ottenere nulla dal server"
                );
            }
        }
        server.await.unwrap();
    }

    #[test]
    fn malformed_pin_is_rejected_before_config() {
        let id = test_identity();
        // Pin non hex/64 caratteri: fail-closed sia lato client sia lato server.
        assert!(client_tls_config(&id, "zz").is_err());
        assert!(client_tls_config(&id, &"a".repeat(63)).is_err());
        let bad = vec![crate::config::PairedClient {
            name: "x".into(),
            fingerprint: "ABC".into(),
        }];
        assert!(server_tls_config(&id, &bad).is_err());
    }
}
