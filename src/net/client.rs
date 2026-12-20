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
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tracing::debug;

use crate::inject::KeySink;
use crate::protocol::{SessionMsg, encode_session_frame, read_session_frame};

/// Timeout della connessione TCP e del primo `Hello`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Timeout inattivo su `recv` (il client invia Ping ogni 5 s, l'host risponde Pong).
const RECV_TIMEOUT: Duration = Duration::from_secs(60);
/// Timeout di ogni scrittura: un host che non legge non deve bloccare il client.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Capacità del canale di frame dal lettore al loop client.
const FRAMES_CHANNEL: usize = 64;

type TlsStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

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
///
/// La lettura avviene in un task dedicato che possiede la metà di lettura:
/// così `recv()` è cancel-safe (consuma un canale mpsc) e un `select!` che
/// annulla `recv()` non può lasciare il framing TLS a metà frame.
pub struct ClientConn {
    writer: WriteHalf<TlsStream>,
    frames: mpsc::Receiver<Result<SessionMsg, ClientError>>,
    reader: tokio::task::JoinHandle<()>,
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
        let mut stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_rustls::TlsConnector::from(tls).connect(server_name, tcp),
        )
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|e| {
            debug!(%e, "handshake TLS fallito");
            ClientError::Tls
        })?;

        let hello = encode_session_frame(&SessionMsg::Hello {
            version: crate::protocol::PROTOCOL_VERSION,
            name: name.to_string(),
        })
        .map_err(|_| ClientError::Protocol)?;
        tokio::time::timeout(SEND_TIMEOUT, async {
            stream.write_all(&hello).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|_| ClientError::Io)?;

        let (mut read_half, write_half) = tokio::io::split(stream);
        let (tx, rx) = mpsc::channel::<Result<SessionMsg, ClientError>>(FRAMES_CHANNEL);
        let reader = tokio::spawn(async move {
            let _: ReadHalf<TlsStream> = read_half;
            loop {
                let res =
                    match tokio::time::timeout(RECV_TIMEOUT, read_session_frame(&mut read_half))
                        .await
                    {
                        Ok(Ok(msg)) => Ok(msg),
                        Ok(Err(e)) => {
                            debug!(%e, "lettura sessione terminata");
                            Err(ClientError::Protocol)
                        }
                        Err(_) => Err(ClientError::Timeout),
                    };
                let failed = res.is_err();
                if tx.send(res).await.is_err() || failed {
                    break;
                }
            }
        });
        Ok(Self {
            writer: write_half,
            frames: rx,
            reader,
        })
    }

    /// Invia un frame (validato) con flush immediato e timeout.
    pub async fn send(&mut self, msg: &SessionMsg) -> Result<(), ClientError> {
        let frame = encode_session_frame(msg).map_err(|_| ClientError::Protocol)?;
        tokio::time::timeout(SEND_TIMEOUT, async {
            self.writer.write_all(&frame).await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|_| ClientError::Io)
    }

    /// Riceve il prossimo frame dal lettore dedicato. Cancel-safe.
    pub async fn recv(&mut self) -> Result<SessionMsg, ClientError> {
        match self.frames.recv().await {
            Some(res) => res,
            None => Err(ClientError::Io),
        }
    }
}

impl Drop for ClientConn {
    fn drop(&mut self) {
        self.reader.abort();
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
