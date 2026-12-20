//! Connessione client verso un host (Task 11).
//!
//! `ClientConn` incapsula TCP+TLS+frame: connect con timeout 3 s, `TCP_NODELAY`,
//! TLS con il pin dell'host, `Hello` iniziale, `send`/`recv` con timeout. Il loop di
//! riconnessione (backoff 1→2→5 s) e la gestione di `Release`/disconnessione stanno
//! nel backend (Task 12), qui c'è solo la singola connessione.
//!
//! SECURITY: i frame in ingresso sono validati (`read_session_frame`), i timeout sono
//! fissi, gli errori hanno `Display` fisso e non contengono mai dati del peer.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tracing::debug;

use crate::inject::KeySink;
use crate::protocol::{SessionMsg, encode_session_frame, read_session_frame};

/// Timeout della connessione TCP e del primo `Hello`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Timeout inattivo su `recv` (il client invia Ping ogni 5 s, l'host risponde Pong).
const RECV_TIMEOUT: Duration = Duration::from_secs(60);

/// Errori della connessione client: `Display` fisso, mai dati del peer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// Connessione TCP/TLS impossibile o rifiutata.
    #[error("connection failed")]
    Connect,
    /// Operazione oltre la scadenza fissata.
    #[error("timeout")]
    Timeout,
    /// Errore di I/O sullo stream.
    #[error("i/o error")]
    Io,
    /// Frame malformato o messaggio non valido.
    #[error("protocol error")]
    Protocol,
    /// Handshake TLS fallito (pin non corrisposto, certificato, ecc.).
    #[error("tls error")]
    Tls,
}

/// Connessione di sessione verso un host: una sola alla volta, monouso.
pub struct ClientConn {
    stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
}

impl ClientConn {
    /// Connette all'host, fa il handshake TLS con il pin e invia `Hello`.
    pub async fn connect(
        addr: SocketAddr,
        tls: Arc<rustls::ClientConfig>,
        name: &str,
    ) -> Result<Self, ClientError> {
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::Connect)?;
        let _ = tcp.set_nodelay(true);
        // Il nome del peer è sempre "host": il pin è sull'indirizzo, non sul DNS.
        let server_name = ServerName::try_from("host").map_err(|_| ClientError::Tls)?;
        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_rustls::TlsConnector::from(tls).connect(server_name, tcp),
        )
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|e| {
            debug!(%e, "handshake TLS fallito");
            ClientError::Tls
        })?;
        let mut conn = Self { stream };
        conn.send(&SessionMsg::Hello {
            version: crate::protocol::PROTOCOL_VERSION,
            name: name.to_string(),
        })
        .await?;
        Ok(conn)
    }

    /// Invia un frame (validato) con flush immediato.
    pub async fn send(&mut self, msg: &SessionMsg) -> Result<(), ClientError> {
        let frame = encode_session_frame(msg).map_err(|_| ClientError::Protocol)?;
        self.stream
            .write_all(&frame)
            .await
            .map_err(|_| ClientError::Io)?;
        self.stream.flush().await.map_err(|_| ClientError::Io)
    }

    /// Legge un frame validato, con timeout inattivo. EOF/errore -> `Err`.
    pub async fn recv(&mut self) -> Result<SessionMsg, ClientError> {
        match tokio::time::timeout(RECV_TIMEOUT, read_session_frame(&mut self.stream)).await {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(e)) => {
                debug!(%e, "lettura sessione terminata");
                Err(ClientError::Protocol)
            }
            Err(_) => Err(ClientError::Timeout),
        }
    }
}

/// Dopo un `Release` dell'host il client rilascia tutti i tasti che aveva premuto:
/// un'unica emissione `release_all` seguita dall'azzeramento dello stato locale.
pub fn release_after_release_msg(sink: &mut dyn KeySink, pressed: &BTreeSet<u16>) {
    if pressed.is_empty() {
        return;
    }
    if let Err(e) = sink.release_all(pressed) {
        debug!(%e, "rilascio tasti fallito");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_after_release_msg_is_noop_without_pressed_keys() {
        // Nessun tasto premuto: nessuna emissione (il sink non viene called).
        struct CountingSink(std::cell::Cell<usize>);
        impl KeySink for CountingSink {
            fn key(&mut self, _code: u16, _value: i32) -> std::io::Result<()> {
                self.0.set(self.0.get() + 1);
                Ok(())
            }
            fn release_all(&mut self, _pressed: &BTreeSet<u16>) -> std::io::Result<()> {
                self.0.set(self.0.get() + 100);
                Ok(())
            }
        }
        let mut sink = CountingSink(std::cell::Cell::new(0));
        release_after_release_msg(&mut sink, &BTreeSet::new());
        assert_eq!(sink.0.get(), 0);
    }
}
