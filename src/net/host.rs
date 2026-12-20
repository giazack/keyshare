//! Server di sessione TLS per l'host (Task 9).
//!
//! Per ogni connessione: accept TLS con timeout 5 s, `Hello` con timeout 5 s,
//! verifica del fingerprint del certificato client contro la lista viva `allowed`,
//! poi loop di lettura con inattività massima 15 s (il client invia `Ping` ogni 5 s).
//! Un task writer dedicato consuma il canale `out` e scrive i frame con
//! `write_all`+`flush` immediati.
//!
//! SECURITY: i dati del peer sono non fidati — frame limitati a `MAX_FRAME`, `Hello`
//! validato (versione + policy dei nomi), il nome del peer è usato solo se il
//! fingerprint è autorizzato, nessun log di fingerprint/payload, chiusura silenziosa
//! su ogni anomalia (niente error oracle verso il client).

use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncWriteExt, split};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::crypto::fingerprint_hex;
use crate::protocol::{SessionMsg, read_session_frame};

/// Timeout dell'handshake TLS e della lettura dell'`Hello`.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Inattività oltre la quale la sessione viene chiusa (il client invia Ping ogni 5 s).
const SESSION_IDLE: Duration = Duration::from_secs(15);
/// Capienza del canale di scrittura verso il client.
const OUT_CHANNEL: usize = 32;

/// Eventi emessi dal server verso il backend (Task 12).
#[derive(Debug)]
pub enum HostEvent {
    /// Nuova sessione autenticata: `out` scrive verso il client.
    Connected {
        id: u64,
        name: String,
        /// Fingerprint del certificato client (per rimuovere solo quel PC).
        fingerprint: String,
        out: mpsc::Sender<SessionMsg>,
        /// Revoca della sessione: `notify_one()` chiude la connessione TLS attiva.
        /// Un semplice drop (es. backend/test che non lo usano) non revoca nulla.
        cancel: Arc<tokio::sync::Notify>,
    },
    /// Il client chiede il focus della tastiera.
    FocusRequest { id: u64 },
    /// Sessione chiusa (EOF, errore o inattività).
    Disconnected { id: u64 },
}

/// Server di sessione: accetta connessioni TLS fino alla chiusura del listener.
/// Gli errori per singola connessione non fermano il server (chiusura silenziosa).
pub async fn run_session_server(
    listener: tokio::net::TcpListener,
    tls: Arc<rustls::ServerConfig>,
    allowed: Arc<RwLock<Vec<String>>>,
    events: mpsc::Sender<HostEvent>,
) -> std::io::Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let mut next_id: u64 = 1;
    loop {
        let (stream, peer) = listener.accept().await?;
        // Latenza minima per i frame di sessione (tastiera).
        let _ = stream.set_nodelay(true);
        let id = next_id;
        next_id = next_id.wrapping_add(1);
        debug!(id, %peer, "connessione accepted");
        tokio::spawn(handle_connection(
            id,
            acceptor.clone(),
            stream,
            Arc::clone(&allowed),
            events.clone(),
        ));
    }
}

/// Una singola sessione: handshake, verifica pin, Hello, loop di lettura.
async fn handle_connection(
    id: u64,
    acceptor: tokio_rustls::TlsAcceptor,
    stream: TcpStream,
    allowed: Arc<RwLock<Vec<String>>>,
    events: mpsc::Sender<HostEvent>,
) {
    let tls_stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            debug!(id, %e, "handshake TLS fallito");
            return;
        }
        Err(_) => {
            debug!(id, "handshake TLS in timeout");
            return;
        }
    };

    // Fingerprint del certificato client: la verifica è contro la lista viva `allowed`
    // (il verifier TLS usa la stessa lista, qui è la seconda difesa e dà il nome).
    let Some(peer_cert) = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .cloned()
    else {
        debug!(id, "client senza certificato");
        return;
    };
    let peer_fp = fingerprint_hex(&peer_cert);
    let authorized = allowed
        .read()
        .map(|list| list.contains(&peer_fp))
        .unwrap_or(false);
    if !authorized {
        // Chiusura silenziosa: nessun errore rivolto al peer (niente error oracle).
        debug!(id, "certificato client non autorizzato");
        return;
    }

    // Metà di lettura/scrittura separate: il writer possiede la scrittura, il loop
    // di lettura resta in questo task (niente lock sulla TlsStream).
    let (mut read_half, write_half) = split(tls_stream);
    let (out_tx, out_rx) = mpsc::channel::<SessionMsg>(OUT_CHANNEL);
    let writer = tokio::spawn(writer_task(out_rx, write_half));

    // Hello: deve essere il primo frame e essere valido (versione + policy dei nomi).
    let name =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_session_frame(&mut read_half)).await {
            Ok(Ok(SessionMsg::Hello { name, .. })) => name,
            _ => {
                debug!(id, "Hello mancante o non valido");
                return;
            }
        };

    let cancel = Arc::new(tokio::sync::Notify::new());
    if events
        .send(HostEvent::Connected {
            id,
            name,
            fingerprint: peer_fp,
            out: out_tx.clone(),
            cancel: Arc::clone(&cancel),
        })
        .await
        .is_err()
    {
        return; // backend chiuso: niente sessione
    }

    loop {
        let msg = tokio::select! {
            // Revoca (es. RemoveClient): chiudiamo la connessione e usciamo.
            _ = cancel.notified() => {
                debug!(id, "sessione revocata dal backend");
                break;
            }
            res = tokio::time::timeout(SESSION_IDLE, read_session_frame(&mut read_half)) => {
                match res {
                    Ok(Ok(m)) => m,
                    Ok(Err(e)) => {
                        debug!(id, %e, "lettura sessione terminata");
                        break;
                    }
                    Err(_) => {
                        debug!(id, "sessione inattiva: chiusura");
                        break;
                    }
                }
            }
        };
        match msg {
            SessionMsg::FocusRequest => {
                if events.send(HostEvent::FocusRequest { id }).await.is_err() {
                    break;
                }
            }
            SessionMsg::Ping => {
                // Keepalive: rispondiamo subito, il writer fa il flush immediato.
                if out_tx.send(SessionMsg::Pong).await.is_err() {
                    break;
                }
            }
            // Key/Hello/Release/FocusGranted/Pong in ingresso non hanno senso da un
            // client: ignorati (nessun log del contenuto).
            _ => debug!(id, "messaggio client ignorato"),
        }
    }

    let _ = events.send(HostEvent::Disconnected { id }).await;
    drop(out_tx);
    let _ = writer.await;
}

/// Task writer: consuma il canale `out` e scrive frame con flush immediato.
async fn writer_task(
    mut rx: mpsc::Receiver<SessionMsg>,
    mut write_half: tokio::io::WriteHalf<tokio_rustls::server::TlsStream<TcpStream>>,
) {
    while let Some(msg) = rx.recv().await {
        let frame = match crate::protocol::encode_session_frame(&msg) {
            Ok(f) => f,
            Err(e) => {
                warn!(%e, "frame non serializzabile");
                continue;
            }
        };
        // Un client che smette di leggere non deve bloccare il writer per sempre.
        let wrote = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            write_half.write_all(&frame).await?;
            write_half.flush().await
        })
        .await;
        if !matches!(wrote, Ok(Ok(()))) {
            break;
        }
    }
}
