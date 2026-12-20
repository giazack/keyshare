//! Server e flusso di accoppiamento (Task 10).
//!
//! Una sola connessione alla volta (mutex dello slot), massimo 8 connessioni
//! simultanee (semaphore, le extra vengono chiuse subito), codice monouso: al primo
//! pairing riuscito lo slot si svuota PRIMA di emettere `Paired`. Nessun log del
//! codice, nessun motivo specifico negli errori (sempre generico).
//!
//! SECURITY: il codice viaggia solo come password SPAKE2 dentro `crypto::accept_pairing`;
//! qui non viene mai stampato, confrontato o incluso negli eventi.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tracing::debug;

use crate::config::PairedClient;
use crate::crypto::{self, Identity, PAIRING_TIMEOUT};

/// Tentativi consecutivi oltre i quali lo slot viene invalidato.
const MAX_ATTEMPTS: u8 = 5;
/// Connessioni di pairing simultanee (le oltre vengono chiuse subito, niente coda).
const MAX_CONNECTIONS: usize = 8;

/// Codice di pairing attivo in uno slot.
#[derive(Debug, Clone)]
pub struct ActiveCode {
    /// Codice a 6 cifre: NON va mai loggato né incluso in eventi/errori.
    pub code: String,
    /// Scadenza del codice (Task 12: ~120 s dalla generazione).
    pub expires_at: Instant,
    /// Tentativi consecutivi falliti (invalida lo slot a [`MAX_ATTEMPTS`]).
    pub attempts: u8,
}

/// Slot condiviso con il backend: `None` = nessun pairing in corso.
pub type PairingSlot = Arc<tokio::sync::Mutex<Option<ActiveCode>>>;

/// Eventi emessi verso il backend (Task 12).
#[derive(Debug)]
pub enum PairingEvent {
    /// Pairing riuscito: il client va aggiunto alla config (dedupe per fingerprint).
    Paired(PairedClient),
    /// Flusso interrotto: motivo SEMPRE generico, mai fingerprint o dettagli interni.
    Failed { reason: String },
}

/// Server di pairing: accetta connessioni fino alla chiusura del listener.
pub async fn run_pairing_server(
    listener: TcpListener,
    identity: Arc<Identity>,
    host_name: String,
    slot: PairingSlot,
    events: mpsc::Sender<PairingEvent>,
) -> std::io::Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = listener.accept().await?;
        let permit = match Arc::clone(&permits).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                //troppe connessioni: chiudi subito (niente coda/contatore manuale).
                debug!(%peer, "connessioni di pairing sature");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(handle_connection(
            stream,
            Arc::clone(&identity),
            host_name.clone(),
            Arc::clone(&slot),
            events.clone(),
            permit,
        ));
    }
}

/// Una connessione: mutex dello slot per tutta la durata, codice monouso.
async fn handle_connection(
    stream: tokio::net::TcpStream,
    identity: Arc<Identity>,
    host_name: String,
    slot: PairingSlot,
    events: mpsc::Sender<PairingEvent>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    // try_lock: se un'altra connessione sta già paired, questa si chiude (niente coda).
    let Ok(mut guard) = slot.try_lock() else {
        debug!("slot di pairing occupato: connessione chiusa");
        return;
    };
    let Some(active) = guard.as_mut() else {
        return; // nessuno slot attivo: chiusura silenziosa
    };
    let now = Instant::now();
    if active.expires_at <= now {
        guard.take(); // codice scaduto: svuota lo slot e chiudi senza pairing
        debug!("codice scaduto: slot svuotato");
        return;
    }
    let code = active.code.clone();
    // La deadline è il minimo tra la vita residua del codice e il cap della primitiva.
    let remaining = active.expires_at.saturating_duration_since(now);
    let deadline = tokio::time::Instant::now() + remaining.min(PAIRING_TIMEOUT);

    match crypto::accept_pairing_with_deadline(stream, &identity, &host_name, &code, deadline).await
    {
        Ok(info) => {
            // Monouso atomico: lo slot si svuota PRIMA di emettere l'evento.
            guard.take();
            if events
                .send(PairingEvent::Paired(PairedClient {
                    name: info.name,
                    fingerprint: info.fingerprint,
                }))
                .await
                .is_err()
            {
                debug!("backend chiuso: evento Paired perso");
            }
        }
        Err(e) => {
            // Motivo generico: mai fingerprint, mai il codice, mai dettagli interni.
            debug!(%e, "pairing fallito");
            if let Some(a) = guard.as_mut() {
                a.attempts = a.attempts.saturating_add(1);
                if a.attempts >= MAX_ATTEMPTS {
                    guard.take();
                    let _ = events
                        .send(PairingEvent::Failed {
                            reason: "troppi tentativi".to_string(),
                        })
                        .await;
                }
            }
        }
    }
}

/// Costruttore dello slot vuoto (usato dal backend e dai test).
pub fn new_slot() -> PairingSlot {
    Arc::new(tokio::sync::Mutex::new(None))
}

/// Codice appena generato: valida, con scadenza e tentativi azzerati.
pub fn active_code(code: String, ttl: Duration) -> ActiveCode {
    ActiveCode {
        code,
        expires_at: Instant::now() + ttl,
        attempts: 0,
    }
}
