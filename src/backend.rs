//! Backend: runtime, orchestrazione host/client e comandi dalla UI (Task 12).
//!
//! Un thread dedicato con un runtime tokio multi-thread: i comandi arrivano dalla UI
//! su un canale unbounded, gli eventi tornano su un canale `std::sync::mpsc` (la UI
//! fa `poll_events` nel proprio loop). Il supervisor è un `select!` su comandi,
//! eventi di rete e il tick del watcher tastiera (1 s).
//!
//! SECURITY: il codice di pairing viaggia SOLO sul canale UI (mai nei log, mai in
//! `PairingFinished`/messaggi di errore); i fingerprint non vengono loggati; gli
//! errori di rete hanno messaggi generici. Il client rilascia sempre i tasti premuti
//! quando perde la connessione (mai tasti "appesi" su un altro PC).

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rand::RngExt;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::capture::{CaptureHandle, KeyEvent, start_capture};
use crate::config::{Config, PairedClient, Role, SavedDevice, load_config_from, save_config_to};
use crate::crypto::{self, Identity};
use crate::devices::{KeyboardInfo, list_keyboards, match_saved};
use crate::discovery::{HostAnnounce, discover_with_addr, run_responder};
use crate::inject::{KeySink, UinputKeyboard};
use crate::net::client::{ClientConn, release_after_release_msg};
use crate::net::host::{HostEvent, run_session_server};
use crate::net::pairing::{ActiveCode, PairingEvent, PairingSlot, run_pairing_server};
use crate::protocol::SessionMsg;
use crate::state::{HostFocus, PressedKeys};

/// Porta del server di sessione TLS (fissa nel piano).
pub const SESSION_PORT: u16 = 47821;
/// Porta del server di pairing (fissa nel piano).
pub const PAIRING_PORT: u16 = 47822;
/// Porta del discovery UDP.
pub const DISCOVERY_PORT: u16 = 47820;
/// Durata del codice di pairing.
const CODE_TTL: Duration = Duration::from_secs(120);
/// Intervallo del watcher tastiera.
const WATCH_INTERVAL: Duration = Duration::from_secs(1);
/// Backoff di riconnessione del client: 1 s, 2 s, 5 s (poi resta 5 s).
const BACKOFF: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
];

/// Comandi dalla UI al backend.
#[derive(Debug, Clone)]
pub enum UiCommand {
    /// Diventa host con la tastiera scelta nel wizard.
    StartHost { device: SavedDevice },
    /// Genera un nuovo codice di pairing (host).
    PairNewClient,
    /// Annulla il pairing in corso (host).
    CancelPairing,
    /// Rimuove un client accoppiato (host).
    RemoveClient { fingerprint: String },
    /// Avvia la modalità client.
    StartClient,
    /// Accoppia verso un host con il codice indicato (client).
    PairClient {
        code: String,
        host_addr: Option<String>,
    },
    /// Clic sul quadratino: in host prende la tastiera locale, in client chiede il focus.
    ClickWidget,
    /// Chiude il backend.
    Quit,
}

/// Stato mostrato dalla UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusSnapshot {
    /// Wizard non completato.
    Unconfigured,
    /// Host in attesa della tastiera salvata.
    HostWaitingDevice,
    /// Host con tastiera locale (nessun client attivo).
    HostLocal,
    /// Host con un client che ha il focus.
    HostRemote { client: String },
    /// Client in (ri)connessione.
    ClientConnecting,
    /// Client connesso e inattivo.
    ClientIdle { host: String },
    /// Client con il focus della tastiera.
    ClientActive,
    /// Errore del client (messaggio generico).
    ClientError(String),
}

/// Eventi dal backend alla UI.
#[derive(Debug)]
pub enum BackendEvent {
    /// Nuovo stato da mostrare.
    Status(StatusSnapshot),
    /// Codice di pairing appena generato (host): monouso e con scadenza.
    PairingCode { code: String, expires_at: Instant },
    /// Esito del pairing: messaggio SEMPRE generico, mai il codice.
    PairingFinished { ok: bool, message: String },
    /// Lista aggiornata dei client accoppiati.
    PairedClients(Vec<PairedClient>),
    /// Host trovati dal discovery (per la scelta in UI), con l'IP sorgente.
    HostsFound(Vec<HostCandidate>),
    /// Stato live dell'host per le impostazioni: client connessi (nomi e
    /// fingerprint) e chi ha il focus.
    HostClients {
        connected: Vec<String>,
        connected_fps: Vec<String>,
        focus: Option<String>,
    },
}

/// Host trovato via discovery: annuncio + indirizzo IP reale del responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCandidate {
    /// Indirizzo sorgente dell'annuncio (IP della macchina in LAN).
    pub addr: SocketAddr,
    /// Dati annunciati (nome, pin, porta sessione).
    pub announce: HostAnnounce,
}

/// Handle del backend per la UI: se ne tiene uno per app.
pub struct Backend {
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
    events: Mutex<std::sync::mpsc::Receiver<BackendEvent>>,
    joiner: Option<std::thread::JoinHandle<()>>,
}

impl Backend {
    /// Backend sul config dir reale (`crate::config::config_dir()`).
    pub fn spawn(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self::spawn_in(crate::config::config_dir(), wake)
    }

    /// Backend su una directory di config arbitraria (test e installer).
    pub fn spawn_in(dir: PathBuf, wake: impl Fn() + Send + Sync + 'static) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = std::sync::mpsc::channel();
        let joiner = std::thread::Builder::new()
            .name("tw-backend".to_string())
            .spawn(move || {
                // Provider crittografico unico: sempre ring, mai ambiguità globale.
                crypto::install_default_provider();
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        warn!(%e, "runtime tokio non avviabile");
                        return;
                    }
                };
                rt.block_on(supervisor(dir, cmd_rx, event_tx, wake));
            });
        match joiner {
            Ok(j) => Self {
                cmd_tx,
                events: Mutex::new(event_rx),
                joiner: Some(j),
            },
            Err(e) => {
                // Thread non avviabile: il backend resta muto, la UI lo segnala.
                warn!(%e, "thread backend non avviabile");
                let (tx, _rx) = mpsc::unbounded_channel();
                let (_keep_tx, rx) = std::sync::mpsc::channel();
                Self {
                    cmd_tx: tx,
                    events: Mutex::new(rx),
                    joiner: None,
                }
            }
        }
    }

    /// Invia un comando (mai bloccante; se il backend è morto il comando si perde).
    pub fn send(&self, cmd: UiCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// Drena gli eventi prodotti dal backend (la UI lo chiama nel suo loop).
    pub fn poll_events(&self) -> Vec<BackendEvent> {
        let Ok(events) = self.events.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(ev) = events.try_recv() {
            out.push(ev);
        }
        out
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(UiCommand::Quit);
        if let Some(j) = self.joiner.take() {
            let _ = j.join();
        }
    }
}

/// Stato dell'host dentro il supervisor.
struct HostState {
    identity: Arc<Identity>,
    keyboard: Option<KeyboardInfo>,
    capture: Option<CaptureHandle>,
    /// Task che inoltra i tasti catturati al client attivo (abortito con la cattura).
    forward: Option<tokio::task::JoinHandle<()>>,
    /// Client connessi: id -> canale di scrittura verso il client.
    sessions: HashMap<u64, mpsc::Sender<SessionMsg>>,
    session_names: HashMap<u64, String>,
    /// id -> fingerprint del client: serve per chiudere solo il PC rimosso.
    session_fps: HashMap<u64, String>,
    /// id -> revoca della sessione TLS attiva (chiusa alla rimozione del client).
    session_cancel: HashMap<u64, Arc<tokio::sync::Notify>>,
    focus: HostFocus,
}

/// Comandi verso il task client.
enum ClientCmd {
    ///Il client chiede il focus all'host.
    FocusRequest,
    /// Chiudi la connessione client.
    Quit,
}

/// Eventi del task client verso il supervisor.
enum ClientEvent {
    /// Nuovo stato da propagare alla UI.
    Status(StatusSnapshot),
}

/// Sink finto usato se `/dev/uinput` non è accessibile: la UI resta viva, i tasti
/// non vengono injectati (lo stato dei premuti resta tracciato per il rilascio).
struct NullSink;

impl KeySink for NullSink {
    fn key(&mut self, _code: u16, _value: i32) -> std::io::Result<()> {
        Ok(())
    }
    fn release_all(&mut self, _pressed: &BTreeSet<u16>) -> std::io::Result<()> {
        Ok(())
    }
}

fn new_sink() -> Box<dyn KeySink> {
    match UinputKeyboard::new() {
        Ok(k) => Box::new(k),
        Err(e) => {
            warn!(%e, "/dev/uinput non accessibile: tasti non injectati");
            Box::new(NullSink)
        }
    }
}

/// Supervisor: un solo `select!` su comandi, eventi di rete e watcher.
async fn supervisor(
    dir: PathBuf,
    mut cmd_rx: mpsc::UnboundedReceiver<UiCommand>,
    event_tx: std::sync::mpsc::Sender<BackendEvent>,
    wake: impl Fn() + Send + Sync + 'static,
) {
    let mut config = load_config_from(&dir).unwrap_or_default();
    // Lista viva dei pin: stessa `Arc` del verifier TLS e del server di sessione.
    let allowed: Arc<RwLock<Vec<String>>> =
        Arc::new(RwLock::new(fingerprints(&config.paired_clients)));
    let slot: PairingSlot = Arc::new(tokio::sync::Mutex::new(None));
    let mut host: Option<HostState> = None;

    let (host_ev_tx, mut host_ev_rx) = mpsc::channel::<HostEvent>(32);
    let (pair_ev_tx, mut pair_ev_rx) = mpsc::channel::<PairingEvent>(32);
    let (watch_tx, mut watch_rx) = mpsc::channel::<Option<KeyboardInfo>>(4);
    let (client_ev_tx, mut client_ev_rx) = mpsc::channel::<ClientEvent>(16);
    let (mut client_cmd_tx, client_cmd_rx) = mpsc::channel::<ClientCmd>(4);
    let mut client_running = false;
    let mut client_handle: Option<tokio::task::JoinHandle<()>> = None;
    // I server di sessione/pairing/discovery si avviano una sola volta:
    // `StartHost` può arrivare più volte (cambio tastiera) senza ri-bindare le porte.
    let mut servers_started = false;
    // Un solo watcher tastiera alla volta; il precedente viene abortito.
    let mut watcher: Option<tokio::task::JoinHandle<()>> = None;

    let emit = |ev: BackendEvent| {
        if event_tx.send(ev).is_err() {
            return;
        }
        wake();
    };

    emit(BackendEvent::Status(status_from_config(&config)));
    if config.role == Some(Role::Host) {
        host = load_host_identity(&dir).await;
        if let Some(h) = host.as_ref() {
            if !servers_started {
                start_host_servers(
                    h.identity.clone(),
                    config.host_name.clone(),
                    Arc::clone(&allowed),
                    Arc::clone(&slot),
                    host_ev_tx.clone(),
                    pair_ev_tx.clone(),
                );
                servers_started = true;
            }
            emit(BackendEvent::Status(StatusSnapshot::HostWaitingDevice));
            let saved = config.shared_keyboard.clone();
            if let Some(w) = watcher.take() {
                w.abort();
            }
            watcher = Some(tokio::spawn(watcher_task(saved, watch_tx.clone())));
        }
    }
    if config.role == Some(Role::Client) {
        client_running = true;
        client_handle = Some(spawn_client(
            dir.clone(),
            config.clone(),
            client_ev_tx.clone(),
            client_cmd_rx,
        ));
    }

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    None => break,
                    Some(UiCommand::Quit) => break,
                    Some(UiCommand::StartHost { device }) => {
                        config.role = Some(Role::Host);
                        config.shared_keyboard = Some(device.clone());
                        save(&dir, &config);
                        if host.is_none() {
                            host = load_host_identity(&dir).await;
                        }
                        if let Some(h) = host.as_mut() {
                            // Cambio periferica come perdita della tastiera: il client
                            // attivo riceve Release e torna in attesa, non resta "verde".
                            release_focus_on_keyboard_change(h);
                            h.keyboard = find_keyboard(Some(&device));
                            stop_capture(h);
                            emit(BackendEvent::Status(host_status(h)));
                            emit_host_clients(h, &emit);
                        }
                        if let Some(h) = host.as_ref() {
                            if !servers_started {
                                start_host_servers(
                                    h.identity.clone(),
                                    config.host_name.clone(),
                                    Arc::clone(&allowed),
                                    Arc::clone(&slot),
                                    host_ev_tx.clone(),
                                    pair_ev_tx.clone(),
                                );
                                servers_started = true;
                            }
                            if let Some(w) = watcher.take() {
                                w.abort();
                            }
                            watcher = Some(tokio::spawn(watcher_task(Some(device), watch_tx.clone())));
                        }
                    }
                    Some(UiCommand::PairNewClient) => {
                        if host.is_some() {
                            // CSPRNG uniforme: mai modulo su un u32 (introduce bias).
                            let mut rng = rand::rng();
                            let n: u32 = rng.random_range(0..1_000_000u32);
                            let code = format!("{n:06}");
                            let expires = Instant::now() + CODE_TTL;
                            *slot.lock().await = Some(ActiveCode {
                                code: code.clone(),
                                expires_at: std::time::Instant::now() + CODE_TTL,
                                attempts: 0,
                            });
                            emit(BackendEvent::PairingCode { code: code.clone(), expires_at: expires });
                            let slot = Arc::clone(&slot);
                            tokio::spawn(async move {
                                tokio::time::sleep(CODE_TTL).await;
                                let mut guard = slot.lock().await;
                                // Svuota solo se il codice è ancora quello e scaduto:
                                // un timer vecchio non cancella un codice nuovo.
                                if guard.as_ref().map(|a| a.expires_at <= std::time::Instant::now()).unwrap_or(false) {
                                    *guard = None;
                                }
                            });
                        }
                    }
                    Some(UiCommand::CancelPairing) => {
                        *slot.lock().await = None;
                        emit(BackendEvent::PairingFinished { ok: false, message: "pairing annullato".to_string() });
                    }
                    Some(UiCommand::RemoveClient { fingerprint }) => {
                        config.paired_clients.retain(|p| p.fingerprint != fingerprint);
                        *allowed.write().unwrap_or_else(|e| e.into_inner()) = fingerprints(&config.paired_clients);
                        save(&dir, &config);
                        if let Some(h) = host.as_mut() {
                            // Solo il PC rimosso: ferma la cattura, Release, poi chiusura
                            // della sessione TLS attiva (revoca effettiva).
                            let ids = session_ids_for_fingerprint(&h.session_fps, &fingerprint);
                            for id in ids {
                                if h.focus.active() == Some(id) {
                                    stop_capture(h);
                                }
                                if let Some(tx) = h.sessions.get(&id) {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        tx.send(SessionMsg::Release),
                                    )
                                    .await;
                                }
                                if let Some(cancel) = h.session_cancel.remove(&id) {
                                    cancel.notify_one();
                                }
                                h.sessions.remove(&id);
                                h.session_names.remove(&id);
                                h.session_fps.remove(&id);
                                h.focus.client_disconnected(id);
                            }
                            emit(BackendEvent::Status(host_status(h)));
                            emit_host_clients(h, &emit);
                        }
                        emit(BackendEvent::PairedClients(config.paired_clients.clone()));
                    }
                    Some(UiCommand::StartClient) => {
                        // Ricrea SENDER e receiver insieme e interrompe il vecchio task:
                        // sostituire solo il receiver lascerebbe il sender senza lettore.
                        if let Some(h) = client_handle.take() {
                            h.abort();
                        }
                        let (tx, rx) = mpsc::channel::<ClientCmd>(4);
                        client_cmd_tx = tx;
                        client_handle = Some(spawn_client(
                            dir.clone(),
                            config.clone(),
                            client_ev_tx.clone(),
                            rx,
                        ));
                        client_running = true;
                        emit(BackendEvent::Status(StatusSnapshot::ClientConnecting));
                    }
                    Some(UiCommand::PairClient { code, host_addr }) => {
                        let target: Option<SocketAddr> = match host_addr {
                            Some(a) => match a.parse::<SocketAddr>() {
                                Ok(addr) => Some(addr),
                                Err(_) => {
                                    emit(BackendEvent::PairingFinished {
                                        ok: false,
                                        message: "indirizzo host non valido".to_string(),
                                    });
                                    None
                                }
                            },
                            None => match find_pairing_host().await {
                                Ok(v) if v.is_empty() => {
                                    emit(BackendEvent::PairingFinished { ok: false, message: "Nessun host in attesa".to_string() });
                                    None
                                }
                                Ok(v) if v.len() == 1 => {
                                    let fp = &v[0].1.fingerprint;
                                    discovered_addr_for(&v, fp, PAIRING_PORT)
                                }
                                Ok(v) => { emit(BackendEvent::HostsFound(discovered_candidates(v))); None }
                                Err(_) => {
                                    emit(BackendEvent::PairingFinished {
                                        ok: false,
                                        message: "ricerca host non riuscita".to_string(),
                                    });
                                    None
                                }
                            },
                        };
                        if let Some(target) = target {
                            match do_pair_client(&dir, &mut config, target, &code).await {
                                Ok(()) => {
                                    // Il client è configurato solo ora: avvia il loop di
                                    // connessione (quello Partito all'avvio era uscito
                                    // perché non aveva ancora il pin dell'host).
                                    if let Some(h) = client_handle.take() {
                                        h.abort();
                                    }
                                    let (tx, rx) = mpsc::channel::<ClientCmd>(4);
                                    client_cmd_tx = tx;
                                    client_handle = Some(spawn_client(
                                        dir.clone(),
                                        config.clone(),
                                        client_ev_tx.clone(),
                                        rx,
                                    ));
                                    client_running = true;
                                    emit(BackendEvent::PairingFinished {
                                        ok: true,
                                        message: "PC accoppiato".to_string(),
                                    });
                                    emit(BackendEvent::Status(StatusSnapshot::ClientConnecting));
                                }
                                Err(message) => emit(BackendEvent::PairingFinished {
                                    ok: false,
                                    message,
                                }),
                            }
                        }
                    }
                    Some(UiCommand::ClickWidget) => {
                        if let Some(h) = host.as_mut() {
                            if let Some(prev) = h.focus.set_local() {
                                // Prima ferma cattura/forwarder: nessun Key in coda
                                // può essere inviato dopo il Release.
                                stop_capture(h);
                                if let Some(tx) = h.sessions.get(&prev) {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        tx.send(SessionMsg::Release),
                                    )
                                    .await;
                                }
                            }
                            emit(BackendEvent::Status(host_status(h)));
                            emit_host_clients(h, &emit);
                        } else if client_running {
                            let _ = client_cmd_tx.send(ClientCmd::FocusRequest).await;
                        }
                    }
                }
            }
            ev = host_ev_rx.recv() => {
                if let (Some(ev), Some(h)) = (ev, host.as_mut()) {
                    handle_host_event(ev, h, &mut config, &allowed, &dir, &emit);
                }
            }
            ev = pair_ev_rx.recv() => {
                match ev {
                    Some(PairingEvent::Paired(client)) => {
                        // Dedupe per fingerprint e salvataggio immediato.
                        match config.paired_clients.iter_mut().find(|p| p.fingerprint == client.fingerprint) {
                            Some(existing) => existing.name = client.name.clone(),
                            None => config.paired_clients.push(client),
                        }
                        *allowed.write().unwrap_or_else(|e| e.into_inner()) = fingerprints(&config.paired_clients);
                        save(&dir, &config);
                        emit(BackendEvent::PairedClients(config.paired_clients.clone()));
                        emit(BackendEvent::PairingFinished { ok: true, message: "PC accoppiato".to_string() });
                    }
                    Some(PairingEvent::Failed { reason }) => {
                        emit(BackendEvent::PairingFinished { ok: false, message: reason });
                    }
                    None => {}
                }
            }
            kb = watch_rx.recv() => {
                let (Some(kb), Some(h)) = (kb, host.as_mut()) else { continue };
                let changed = h.keyboard.as_ref().map(|k| k.path.clone())
                    != kb.as_ref().map(|k| k.path.clone());
                if !changed {
                    continue;
                }
                let had_keyboard = h.keyboard.is_some();
                h.keyboard = kb;
                stop_capture(h);
                // Tastiera sparita con un client attivo: il focus torna alla tastiera locale.
                if had_keyboard
                    && h.keyboard.is_none()
                    && let Some(prev) = h.focus.keyboard_lost()
                    && let Some(tx) = h.sessions.get(&prev)
                {
                    let _ = tx.send(SessionMsg::Release).await;
                }
                emit(BackendEvent::Status(host_status(h)));
            }
            ev = client_ev_rx.recv() => {
                if let Some(ClientEvent::Status(s)) = ev {
                    emit(BackendEvent::Status(s));
                }
            }
        }
    }

    if client_running {
        let _ = client_cmd_tx.send(ClientCmd::Quit).await;
    }
    info!("backend terminato");
}

fn save(dir: &Path, config: &Config) {
    if let Err(e) = save_config_to(dir, config) {
        warn!(%e, "config non salvabile");
    }
}

fn fingerprints(paired: &[PairedClient]) -> Vec<String> {
    paired.iter().map(|p| p.fingerprint.clone()).collect()
}

fn status_from_config(config: &Config) -> StatusSnapshot {
    match config.role {
        None => StatusSnapshot::Unconfigured,
        Some(Role::Host) => StatusSnapshot::HostWaitingDevice,
        Some(Role::Client) => StatusSnapshot::ClientConnecting,
    }
}

/// Notifica alla UI l'elenco dei client connessi e chi ha il focus.
fn emit_host_clients(h: &HostState, emit: &dyn Fn(BackendEvent)) {
    // Coppie (nome, fingerprint) allineate e ordinate per nome.
    let mut pairs: Vec<(String, String)> = h
        .sessions
        .keys()
        .filter_map(|id| {
            let name = h.session_names.get(id)?.clone();
            let fp = h.session_fps.get(id).cloned().unwrap_or_default();
            Some((name, fp))
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let connected = pairs.iter().map(|(n, _)| n.clone()).collect();
    let connected_fps = pairs.into_iter().map(|(_, f)| f).collect();
    let focus = h
        .focus
        .active()
        .and_then(|id| h.session_names.get(&id).cloned());
    emit(BackendEvent::HostClients {
        connected,
        connected_fps,
        focus,
    });
}

fn host_status(h: &HostState) -> StatusSnapshot {
    // Senza tastiera l'host è in attesa, anche se nessun client ha il focus.
    if h.keyboard.is_none() {
        return StatusSnapshot::HostWaitingDevice;
    }
    match h.focus.active() {
        None => StatusSnapshot::HostLocal,
        Some(id) => StatusSnapshot::HostRemote {
            client: h.session_names.get(&id).cloned().unwrap_or_default(),
        },
    }
}

fn stop_capture(h: &mut HostState) {
    // Prima il forwarder: abortito lui, il canale capture si chiude e il thread
    // di cattura non può più restare bloccato in `blocking_send` (e non può
    // inviare Key in coda dopo il Release).
    if let Some(f) = h.forward.take() {
        f.abort();
    }
    h.capture = None; // il Drop del handle ferma il thread di cattura
}

/// Id delle sessioni appartenenti al fingerprint indicato (per rimozione mirata).
fn session_ids_for_fingerprint(map: &HashMap<u64, String>, fp: &str) -> Vec<u64> {
    map.iter()
        .filter(|(_, f)| f.as_str() == fp)
        .map(|(id, _)| *id)
        .collect()
}

/// Cambio tastiera con un client attivo: rilascia i tasti e torna locale.
/// Prima ferma cattura/forwarder, poi invia `Release`: nessun `Key` può seguirlo.
fn release_focus_on_keyboard_change(h: &mut HostState) -> Option<u64> {
    let prev = h.focus.set_local()?;
    stop_capture(h);
    if let Some(tx) = h.sessions.get(&prev) {
        let _ = tx.try_send(SessionMsg::Release);
    }
    Some(prev)
}

async fn load_host_identity(dir: &Path) -> Option<HostState> {
    let d = dir.to_path_buf();
    match tokio::task::spawn_blocking(move || crypto::load_or_create_identity(&d)).await {
        Ok(Ok(id)) => Some(HostState {
            identity: Arc::new(id),
            keyboard: None,
            capture: None,
            forward: None,
            sessions: HashMap::new(),
            session_names: HashMap::new(),
            session_fps: HashMap::new(),
            session_cancel: HashMap::new(),
            focus: HostFocus::default(),
        }),
        Ok(Err(e)) => {
            warn!(%e, "identità non caricabile");
            None
        }
        Err(e) => {
            warn!(%e, "carimento identità interrotto");
            None
        }
    }
}

fn find_keyboard(saved: Option<&SavedDevice>) -> Option<KeyboardInfo> {
    let list = list_keyboards();
    match saved {
        Some(s) => match_saved(&list, s),
        None => list.first().cloned(),
    }
}

/// Watcher tastiera: un tick al secondo, notifica solo i cambi (anche a `None`).
async fn watcher_task(saved: Option<SavedDevice>, tx: mpsc::Sender<Option<KeyboardInfo>>) {
    let mut tick = tokio::time::interval(WATCH_INTERVAL);
    let mut last: Option<PathBuf> = None;
    loop {
        tick.tick().await;
        let found = find_keyboard(saved.as_ref());
        let path = found.as_ref().map(|k| k.path.clone());
        if path != last {
            last = path;
            if tx.send(found).await.is_err() {
                break;
            }
        }
    }
}

fn handle_host_event(
    ev: HostEvent,
    h: &mut HostState,
    config: &mut Config,
    allowed: &Arc<RwLock<Vec<String>>>,
    dir: &Path,
    emit: &dyn Fn(BackendEvent),
) {
    match ev {
        HostEvent::Connected {
            id,
            name,
            fingerprint,
            out,
            cancel,
        } => {
            h.sessions.insert(id, out);
            h.session_names.insert(id, name.clone());
            h.session_fps.insert(id, fingerprint.clone());
            h.session_cancel.insert(id, cancel);
            // Tiene allineato il nome salvato (es. vecchio "PC") al nome reale
            // annunciato dal client connesso.
            if let Some(paired) = config
                .paired_clients
                .iter_mut()
                .find(|p| p.fingerprint == fingerprint)
                && paired.name != name
            {
                paired.name = name.clone();
                save(dir, config);
                emit(BackendEvent::PairedClients(config.paired_clients.clone()));
            }
            emit_host_clients(h, emit);
        }
        HostEvent::FocusRequest { id } => {
            if h.keyboard.is_none() {
                return; // nessuna tastiera: niente focus concesso
            }
            let outcome = h.focus.request_focus(id);
            if let Some(prev) = outcome.release_previous {
                // Prima ferma cattura/forwarder, poi il Release al precedente:
                // nessun Key in coda può arrivare dopo il Release.
                stop_capture(h);
                if let Some(tx) = h.sessions.get(&prev) {
                    let _ = tx.try_send(SessionMsg::Release);
                }
            } else {
                // Richiesta ripetuta dallo stesso client: niente doppia cattura.
                stop_capture(h);
            }
            if let Some(kb) = h.keyboard.clone() {
                let (tx, mut rx) = mpsc::channel::<KeyEvent>(256);
                let out = h.sessions.get(&id).cloned();
                let forward = tokio::spawn(async move {
                    let Some(out) = out else { return };
                    while let Some(key) = rx.recv().await {
                        if out
                            .send(SessionMsg::Key {
                                code: key.code,
                                value: key.value,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                h.forward = Some(forward);
                if let Ok(handle) = start_capture(&kb, tx) {
                    h.capture = Some(handle);
                }
            }
            if let Some(tx) = h.sessions.get(&id) {
                let _ = tx.try_send(SessionMsg::FocusGranted);
            }
            emit(BackendEvent::Status(host_status(h)));
            emit_host_clients(h, emit);
            let _ = (config, allowed, dir);
        }
        HostEvent::Disconnected { id } => {
            h.sessions.remove(&id);
            h.session_names.remove(&id);
            h.session_fps.remove(&id);
            h.session_cancel.remove(&id);
            if h.focus.client_disconnected(id) {
                stop_capture(h);
            }
            emit(BackendEvent::Status(host_status(h)));
            emit_host_clients(h, emit);
        }
    }
}

/// Avvia i server di sessione, pairing e discovery (task separati).
fn start_host_servers(
    identity: Arc<Identity>,
    host_name: Option<String>,
    allowed: Arc<RwLock<Vec<String>>>,
    slot: PairingSlot,
    host_ev_tx: mpsc::Sender<HostEvent>,
    pair_ev_tx: mpsc::Sender<PairingEvent>,
) {
    let name = host_name.unwrap_or_else(hostname_fallback);
    let identity_pairing = Arc::clone(&identity);
    let slot_pairing = Arc::clone(&slot);
    let name_pairing = name.clone();
    let name_discovery = name.clone();
    match crypto::server_tls_config_with_shared(&identity, Arc::clone(&allowed)) {
        Ok(cfg) => {
            let slot_disc = Arc::clone(&slot);
            tokio::spawn(async move {
                let listener = match tokio::net::TcpListener::bind(("0.0.0.0", SESSION_PORT)).await
                {
                    Ok(l) => l,
                    Err(e) => {
                        warn!(%e, "listener sessione non avviabile");
                        return;
                    }
                };
                let _ = run_session_server(listener, cfg, allowed, host_ev_tx).await;
                let _ = slot_disc;
            });
        }
        Err(e) => warn!(%e, "config TLS host non creabile"),
    }
    tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::bind(("0.0.0.0", PAIRING_PORT)).await {
            Ok(l) => l,
            Err(e) => {
                warn!(%e, "listener pairing non avviabile");
                return;
            }
        };
        let _ = run_pairing_server(
            listener,
            identity_pairing,
            name_pairing,
            slot_pairing,
            pair_ev_tx,
        )
        .await;
    });
    // Responder di discovery: announce con pairing = slot occupato.
    let fp = identity.fingerprint();
    let slot_announce = Arc::clone(&slot);
    tokio::spawn(async move {
        let socket = match tokio::net::UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT)).await {
            Ok(s) => s,
            Err(e) => {
                warn!(%e, "socket discovery non avviabile");
                return;
            }
        };
        let _ = run_responder(socket, move || HostAnnounce {
            version: 1,
            name: name_discovery.clone(),
            session_port: SESSION_PORT,
            fingerprint: fp.clone(),
            pairing: slot_announce
                .try_lock()
                .map(|g| g.is_some())
                .unwrap_or(false),
        })
        .await;
    });
}

fn hostname_fallback() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && crate::config::name_issue(s).is_none())
        .unwrap_or_else(|| "PC".to_string())
}

/// Host in attesa di pairing trovati via discovery, con l'IP sorgente.
async fn find_pairing_host() -> std::io::Result<Vec<(SocketAddr, HostAnnounce)>> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let broadcast: SocketAddr = format!("255.255.255.255:{DISCOVERY_PORT}")
        .parse()
        .expect("addr valido");
    let mut found = discover_with_addr(socket, broadcast, Duration::from_millis(600)).await?;
    found.retain(|(_, h)| h.pairing);
    Ok(found)
}

/// Annuncio che corrisponde al pin salvato (fail-closed: pin diverso => None).
fn discovered_host<'a>(
    found: &'a [(SocketAddr, HostAnnounce)],
    fp: &str,
) -> Option<&'a (SocketAddr, HostAnnounce)> {
    found.iter().find(|(_, a)| a.fingerprint == fp)
}

/// Indirizzo TCP di un host scoperto: IP del mittente dell'annuncio, mai loopback.
fn discovered_addr_for(
    found: &[(SocketAddr, HostAnnounce)],
    fp: &str,
    port: u16,
) -> Option<SocketAddr> {
    discovered_host(found, fp).map(|(from, _)| SocketAddr::new(from.ip(), port))
}

/// Converti gli annunci in candidati per la UI (con IP cliccabile).
fn discovered_candidates(found: Vec<(SocketAddr, HostAnnounce)>) -> Vec<HostCandidate> {
    found
        .into_iter()
        .map(|(addr, announce)| HostCandidate { addr, announce })
        .collect()
}

/// Pairing del client verso `target`: salva host_name/fingerprint/addr in config.
async fn do_pair_client(
    dir: &Path,
    config: &mut Config,
    target: std::net::SocketAddr,
    code: &str,
) -> Result<(), String> {
    let d = dir.to_path_buf();
    let identity = tokio::task::spawn_blocking(move || crypto::load_or_create_identity(&d))
        .await
        .map_err(|_| "identità non disponibile".to_string())?
        .map_err(|_| "identità non disponibile".to_string())?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(target),
    )
    .await
    .map_err(|_| "host non raggiungibile".to_string())?
    .map_err(|_| "host non raggiungibile".to_string())?;
    // Nome del client = hostname locale, non "PC" né il nome dell'host.
    let client_name = hostname_fallback();
    let info = crypto::pair_client(tcp, code, &client_name, &identity)
        .await
        .map_err(|e| e.to_string())?;
    config.role = Some(Role::Client);
    config.host_fingerprint = Some(info.fingerprint.clone());
    // `target` è la porta di PAIRING: la sessione TLS usa una porta diversa.
    // Salvare la porta sbagliata farebbe fallire ogni riconnessione per sempre.
    config.host_addr = Some(SocketAddr::new(target.ip(), SESSION_PORT).to_string());
    config.host_name = Some(info.name.clone());
    save(dir, config);
    Ok(())
}

/// Task client: connessione con backoff, iniezione tasti e stati verso la UI.
fn spawn_client(
    dir: PathBuf,
    mut config: Config,
    ev_tx: mpsc::Sender<ClientEvent>,
    mut cmd_rx: mpsc::Receiver<ClientCmd>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sink = new_sink();
        let mut pressed = PressedKeys::default();
        let mut backoff = 0usize;
        // Nome con cui il client si presenta all'host = hostname della sua macchina.
        let client_name = hostname_fallback();
        // Alterna indirizzo salvato e discovery finché uno dei due funziona.
        let mut force_discovery = false;
        loop {
            let host_name = config
                .host_name
                .clone()
                .unwrap_or_else(|| "host".to_string());
            let addr = match resolve_host_addr_with(&config, force_discovery).await {
                Some(a) => a,
                None => {
                    let _ = ev_tx
                        .send(ClientEvent::Status(StatusSnapshot::ClientError(
                            "host non trovato".into(),
                        )))
                        .await;
                    tokio::time::sleep(next_backoff(&mut backoff)).await;
                    continue;
                }
            };
            let identity = match tokio::task::spawn_blocking({
                let d = dir.clone();
                move || crypto::load_or_create_identity(&d)
            })
            .await
            {
                Ok(Ok(id)) => id,
                _ => {
                    let _ = ev_tx
                        .send(ClientEvent::Status(StatusSnapshot::ClientError(
                            "identità non disponibile".into(),
                        )))
                        .await;
                    tokio::time::sleep(next_backoff(&mut backoff)).await;
                    continue;
                }
            };
            let fp = match &config.host_fingerprint {
                Some(fp) if fp.len() == 64 => fp.clone(),
                _ => {
                    let _ = ev_tx
                        .send(ClientEvent::Status(StatusSnapshot::ClientError(
                            "pin host mancante".into(),
                        )))
                        .await;
                    break;
                }
            };
            let tls = match crypto::client_tls_config(&identity, &fp) {
                Ok(cfg) => cfg,
                Err(_) => {
                    let _ = ev_tx
                        .send(ClientEvent::Status(StatusSnapshot::ClientError(
                            "config TLS non valida".into(),
                        )))
                        .await;
                    break;
                }
            };
            let mut conn = match ClientConn::connect(addr, tls, &client_name).await {
                Ok(c) => c,
                Err(_) => {
                    // L'IP salvato può essere cambiato (DHCP): al prossimo giro
                    // prova il discovery filtrato per pin, poi ritenta il salvato
                    // (chi usa "Opzioni avanzate" con broadcast bloccato non perde
                    // per sempre il proprio indirizzo).
                    if config.host_addr.is_some() {
                        force_discovery = !force_discovery;
                    }
                    let _ = ev_tx
                        .send(ClientEvent::Status(StatusSnapshot::ClientConnecting))
                        .await;
                    tokio::time::sleep(next_backoff(&mut backoff)).await;
                    continue;
                }
            };
            // Connesso via discovery: memorizza l'IP trovato per i prossimi giri.
            if force_discovery {
                config.host_addr = Some(addr.to_string());
                force_discovery = false;
            }
            backoff = 0;
            let _ = ev_tx
                .send(ClientEvent::Status(StatusSnapshot::ClientIdle {
                    host: host_name.clone(),
                }))
                .await;

            // Keepalive: l'host chiude la sessione dopo 15 s senza dati.
            // Il primo tick di `interval` è immediato: consumarlo qui.
            let mut keepalive = tokio::time::interval(Duration::from_secs(5));
            keepalive.tick().await;

            loop {
                tokio::select! {
                    msg = conn.recv() => {
                        match msg {
                            Ok(SessionMsg::Key { code, value }) => {
                                pressed.apply(code, value);
                                if sink.key(code, value).is_err() {
                                    break;
                                }
                            }
                            Ok(SessionMsg::FocusGranted) => {
                                let _ = ev_tx.send(ClientEvent::Status(StatusSnapshot::ClientActive)).await;
                            }
                            Ok(SessionMsg::Release) => {
                                release_after_release_msg(sink.as_mut(), pressed.set());
                                pressed.clear();
                                let _ = ev_tx.send(ClientEvent::Status(StatusSnapshot::ClientIdle { host: host_name.clone() })).await;
                            }
                            Ok(SessionMsg::Ping) => {
                                let _ = conn.send(&SessionMsg::Pong).await;
                            }
                            Ok(SessionMsg::Pong) => {
                                // Risposta al nostro keepalive: resta connesso.
                                // Senza questo ramo il Pong cadeva in `Ok(_)` e il
                                // client si scollegava dopo pochi secondi.
                            }
                            Ok(_) | Err(_) => break, // chiusura o messaggio inatteso
                        }
                    }
                    _ = keepalive.tick() => {
                        if conn.send(&SessionMsg::Ping).await.is_err() {
                            break;
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ClientCmd::FocusRequest) => {
                                let _ = conn.send(&SessionMsg::FocusRequest).await;
                            }
                            Some(ClientCmd::Quit) | None => {
                                release_after_release_msg(sink.as_mut(), pressed.set());
                                pressed.clear();
                                return;
                            }
                        }
                    }
                }
            }
            // Connection persa: rilascia tutto e ritenta con backoff.
            release_after_release_msg(sink.as_mut(), pressed.set());
            pressed.clear();
            let _ = ev_tx
                .send(ClientEvent::Status(StatusSnapshot::ClientConnecting))
                .await;
            tokio::time::sleep(next_backoff(&mut backoff)).await;
        }
    })
}

fn next_backoff(backoff: &mut usize) -> Duration {
    let d = BACKOFF[(*backoff).min(BACKOFF.len() - 1)];
    *backoff = (*backoff + 1).min(BACKOFF.len() - 1);
    d
}

/// Indirizzo dell'host: `host_addr` se configurato, altrimenti discovery per pin.
#[cfg(test)]
async fn resolve_host_addr(config: &Config) -> Option<SocketAddr> {
    resolve_host_addr_with(config, false).await
}

/// Come [`resolve_host_addr`], ma con `skip_saved` salta l'indirizzo salvato e
/// forza il discovery (fallback se l'IP salvato non risponde più).
async fn resolve_host_addr_with(config: &Config, skip_saved: bool) -> Option<SocketAddr> {
    if !skip_saved
        && let Some(addr) = config
            .host_addr
            .as_deref()
            .and_then(|a| a.parse::<SocketAddr>().ok())
    {
        // Config vecchie (o indirizzo inserito a mano) possono contenere la porta
        // di pairing: la sessione TLS è sempre su SESSION_PORT.
        if addr.port() == PAIRING_PORT {
            return Some(SocketAddr::new(addr.ip(), SESSION_PORT));
        }
        return Some(addr);
    }
    let fp = config.host_fingerprint.as_deref()?;
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let broadcast: SocketAddr = format!("255.255.255.255:{DISCOVERY_PORT}").parse().ok()?;
    let found = discover_with_addr(socket, broadcast, Duration::from_millis(600))
        .await
        .ok()?;
    let (from, announce) = discovered_host(&found, fp)?;
    Some(SocketAddr::new(from.ip(), announce.session_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn backend_in(dir: &Path) -> Backend {
        Backend::spawn_in(dir.to_path_buf(), || {})
    }

    #[test]
    fn discovered_addr_uses_source_ip_not_loopback() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let fp = "a".repeat(64);
        let announce = HostAnnounce {
            version: 1,
            name: "HOST-LAN".into(),
            session_port: SESSION_PORT,
            fingerprint: fp.clone(),
            pairing: true,
        };
        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 47820);
        let found = vec![(from, announce)];

        let session = discovered_addr_for(&found, &fp, SESSION_PORT).expect("indirizzo sessione");
        assert_eq!(session.ip(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(session.port(), SESSION_PORT);

        let pairing = discovered_addr_for(&found, &fp, PAIRING_PORT).expect("indirizzo pairing");
        assert_eq!(pairing.ip(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(pairing.port(), PAIRING_PORT);

        assert!(discovered_addr_for(&found, &"b".repeat(64), SESSION_PORT).is_none());
    }

    #[test]
    fn discovered_candidates_carry_source_address() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)), 47820);
        let announce = HostAnnounce {
            version: 1,
            name: "HOST-B".into(),
            session_port: SESSION_PORT,
            fingerprint: "c".repeat(64),
            pairing: true,
        };
        let candidates = discovered_candidates(vec![(from, announce)]);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].addr, from);
        assert_eq!(candidates[0].announce.name, "HOST-B");
    }

    /// Attende un evento che soddisfa `pred`, entro `timeout`.
    async fn wait_for_event<F>(
        backend: &Backend,
        timeout: Duration,
        pred: F,
    ) -> Option<BackendEvent>
    where
        F: Fn(&BackendEvent) -> bool,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(ev) = backend.poll_events().into_iter().find(&pred) {
                return Some(ev);
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn initial_status_unconfigured() {
        let dir = tempdir().unwrap();
        let backend = backend_in(dir.path());
        let ev = wait_for_event(&backend, Duration::from_secs(2), |e| {
            matches!(e, BackendEvent::Status(StatusSnapshot::Unconfigured))
        })
        .await;
        assert!(ev.is_some(), "atteso lo stato iniziale Unconfigured");
    }

    #[tokio::test]
    async fn start_host_saves_role_and_waits_for_missing_device() {
        let dir = tempdir().unwrap();
        let backend = backend_in(dir.path());
        backend.send(UiCommand::StartHost {
            device: SavedDevice {
                name: "Non Esiste".to_string(),
                vendor: 0xdead,
                product: 0xbeef,
            },
        });
        let ev = wait_for_event(&backend, Duration::from_secs(5), |e| {
            matches!(e, BackendEvent::Status(StatusSnapshot::HostWaitingDevice))
        })
        .await;
        assert!(ev.is_some(), "atteso HostWaitingDevice");
        let cfg = load_config_from(dir.path()).expect("config salvata");
        assert_eq!(cfg.role, Some(Role::Host));
        assert_eq!(
            cfg.shared_keyboard.as_ref().map(|d| d.name.clone()),
            Some("Non Esiste".to_string())
        );
    }

    #[tokio::test]
    async fn pair_new_client_emits_six_digit_code() {
        let dir = tempdir().unwrap();
        let cfg = Config {
            role: Some(Role::Host),
            shared_keyboard: Some(SavedDevice {
                name: "K".to_string(),
                vendor: 1,
                product: 2,
            }),
            ..Default::default()
        };
        save_config_to(dir.path(), &cfg).unwrap();
        let backend = backend_in(dir.path());
        // Attende che l'identità sia caricata prima di chiedere il codice.
        tokio::time::sleep(Duration::from_millis(400)).await;
        backend.send(UiCommand::PairNewClient);
        let ev = wait_for_event(&backend, Duration::from_secs(3), |e| {
            matches!(e, BackendEvent::PairingCode { .. })
        })
        .await;
        match ev {
            Some(BackendEvent::PairingCode { code, expires_at }) => {
                assert_eq!(code.len(), 6);
                assert!(
                    code.chars().all(|c| c.is_ascii_digit()),
                    "codice solo cifre"
                );
                let left = expires_at.saturating_duration_since(Instant::now());
                assert!(
                    left >= Duration::from_secs(100) && left <= Duration::from_secs(125),
                    "scadenza tra 100 e 125 s, ottenuti {left:?}"
                );
            }
            other => panic!("atteso PairingCode, ottenuto {other:?}"),
        }
    }

    #[tokio::test]
    async fn client_pairing_success_emits_finished_and_saves_config() {
        let dir = tempdir().unwrap();
        let identity = Arc::new(crypto::load_or_create_identity(dir.path()).unwrap());
        let code = "123456".to_string();
        let slot: PairingSlot = Arc::new(tokio::sync::Mutex::new(Some(ActiveCode {
            code: code.clone(),
            expires_at: Instant::now() + Duration::from_secs(120),
            attempts: 0,
        })));
        let (pair_ev_tx, _pair_ev_rx) = mpsc::channel::<PairingEvent>(4);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let id = Arc::clone(&identity);
        tokio::spawn(async move {
            let _ = run_pairing_server(listener, id, "HOST".into(), slot, pair_ev_tx).await;
        });

        let backend = backend_in(dir.path());
        backend.send(UiCommand::PairClient {
            code,
            host_addr: Some(addr.to_string()),
        });

        let mut ok = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if backend
                .poll_events()
                .into_iter()
                .any(|e| matches!(e, BackendEvent::PairingFinished { ok: true, .. }))
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ok, "atteso PairingFinished ok dopo l'accoppiamento client");
        let cfg = load_config_from(dir.path()).expect("config salvata");
        assert_eq!(cfg.role, Some(Role::Client));
        assert_eq!(
            cfg.host_addr,
            Some(SocketAddr::new(addr.ip(), SESSION_PORT).to_string()),
            "l'indirizzo salvato è quello della sessione, non del pairing"
        );
    }

    #[tokio::test]
    async fn client_role_starts_connecting() {
        let dir = tempdir().unwrap();
        // Porta chiusa: il client deve fallire pulito, senza panic.
        let cfg = Config {
            role: Some(Role::Client),
            host_fingerprint: Some("0".repeat(64)),
            host_addr: Some("127.0.0.1:1".to_string()),
            ..Default::default()
        };
        save_config_to(dir.path(), &cfg).unwrap();
        let backend = backend_in(dir.path());
        let ev = wait_for_event(&backend, Duration::from_secs(2), |e| {
            matches!(e, BackendEvent::Status(StatusSnapshot::ClientConnecting))
        })
        .await;
        assert!(ev.is_some(), "atteso ClientConnecting (nessun panic)");
    }

    #[tokio::test]
    async fn resolve_host_addr_rewrites_pairing_port() {
        let cfg = Config {
            host_addr: Some(format!("127.0.0.1:{PAIRING_PORT}")),
            ..Default::default()
        };
        let addr = resolve_host_addr(&cfg).await.expect("indirizzo risolto");
        assert_eq!(
            addr.port(),
            SESSION_PORT,
            "la sessione NON usa la porta pairing"
        );
    }

    #[test]
    fn session_ids_for_fingerprint_selects_only_that_client() {
        let mut map = HashMap::new();
        map.insert(1u64, "fp-A".to_string());
        map.insert(2u64, "fp-B".to_string());
        assert_eq!(session_ids_for_fingerprint(&map, "fp-A"), vec![1]);
        assert!(session_ids_for_fingerprint(&map, "fp-C").is_empty());
    }

    #[tokio::test]
    async fn keyboard_change_releases_active_client() {
        let dir = tempdir().unwrap();
        let mut h = load_host_identity(dir.path()).await.expect("identità host");
        let (tx, mut rx) = mpsc::channel::<SessionMsg>(4);
        h.sessions.insert(7, tx);
        h.focus.request_focus(7);

        let released = release_focus_on_keyboard_change(&mut h);
        assert_eq!(released, Some(7));
        assert!(h.focus.active().is_none());
        assert!(matches!(rx.try_recv(), Ok(SessionMsg::Release)));
    }

    #[tokio::test]
    async fn client_stays_connected_after_pong() {
        use crate::protocol::encode_session_frame;
        use tokio::io::AsyncWriteExt;

        let host_dir = tempdir().unwrap();
        let client_dir = tempdir().unwrap();
        let host_id = Arc::new(crypto::load_or_create_identity(host_dir.path()).unwrap());
        let client_id = crypto::load_or_create_identity(client_dir.path()).unwrap();
        let allowed = Arc::new(RwLock::new(vec![client_id.fingerprint()]));
        let tls = crypto::server_tls_config_with_shared(&host_id, allowed).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (ping_tx, mut ping_rx) = mpsc::channel::<()>(4);
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            let _ = crate::protocol::read_session_frame(&mut tls).await; // Hello
            loop {
                match crate::protocol::read_session_frame(&mut tls).await {
                    Ok(SessionMsg::Ping) => {
                        let bytes = encode_session_frame(&SessionMsg::Pong).unwrap();
                        if tls.write_all(&bytes).await.is_err() {
                            break;
                        }
                        let _ = ping_tx.send(()).await;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });

        let cfg = Config {
            role: Some(Role::Client),
            host_fingerprint: Some(host_id.fingerprint()),
            host_addr: Some(addr.to_string()),
            host_name: Some("HOST".into()),
            ..Default::default()
        };
        save_config_to(client_dir.path(), &cfg).unwrap();
        let _backend = backend_in(client_dir.path());

        // Un Pong non deve chiudere la sessione: dopo il primo Ping arriva
        // il secondo (~5 s più tardi). Con il bug il client si scollegherebbe.
        let mut pongs = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(14);
        while tokio::time::Instant::now() < deadline && pongs < 2 {
            if tokio::time::timeout(Duration::from_secs(7), ping_rx.recv())
                .await
                .ok()
                .flatten()
                .is_some()
            {
                pongs += 1;
            } else {
                break;
            }
        }
        assert_eq!(
            pongs, 2,
            "il client deve restare connesso dopo aver ricevuto Pong"
        );
    }

    #[tokio::test]
    async fn client_sends_keepalive_ping() {
        use crate::protocol::read_session_frame;

        let host_dir = tempdir().unwrap();
        let client_dir = tempdir().unwrap();
        let host_id = Arc::new(crypto::load_or_create_identity(host_dir.path()).unwrap());
        let client_id = crypto::load_or_create_identity(client_dir.path()).unwrap();
        let allowed = Arc::new(RwLock::new(vec![client_id.fingerprint()]));
        let tls = crypto::server_tls_config_with_shared(&host_id, allowed).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (ping_tx, mut ping_rx) = mpsc::channel::<()>(1);
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            loop {
                match read_session_frame(&mut tls).await {
                    Ok(SessionMsg::Ping) => {
                        let _ = ping_tx.send(()).await;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });

        let cfg = Config {
            role: Some(Role::Client),
            host_fingerprint: Some(host_id.fingerprint()),
            host_addr: Some(addr.to_string()),
            host_name: Some("HOST".into()),
            ..Default::default()
        };
        save_config_to(client_dir.path(), &cfg).unwrap();
        let _backend = backend_in(client_dir.path());

        let got = tokio::time::timeout(Duration::from_secs(8), ping_rx.recv()).await;
        assert!(
            got.is_ok() && got.unwrap().is_some(),
            "atteso Ping di keepalive entro 8 s"
        );
    }
}
