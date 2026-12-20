//! Discovery UDP degli host (Task 5 del piano).
//!
//! Protocollo volutamente minimale: richiesta = 11 byte ASCII `TW1-DISCOVER`,
//! risposta = JSON di [`HostAnnounce`] inviata al mittente. Nessun stato, nessuna
//! autenticazione a questo livello (l'autenticazione vera è il fingerprint pinnato
//! nel certificato TLS, Task 4/9): il discovery è solo un hint per la UI.
//!
//! SECURITY: i dati ricevuti sono non fidati — magic esatto, JSON validato,
//! fingerprint in formato atteso, dedupe per fingerprint e nessun logging del
//! contenuto oltre al nome (già conforme alla policy dei nomi di `crate::config`).

use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

/// Magic della richiesta di discovery: confronto esatto, nessun parsing lasco.
const MAGIC: &[u8] = b"TW1-DISCOVER";
/// Cap del buffer di lettura: l'announce è piccolo, niente allocazioni guidate
/// dalla dimensione dichiarata (il JSON non dichiara lunghezze, ma meglio limitare).
const MAX_DATAGRAM: usize = 2048;

/// Annuncio di un host trovato via discovery. Dati pubblici per definizione: il
/// fingerprint serve solo come hint per la UI e come chiave di dedupe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAnnounce {
    /// Versione del protocollo di discovery (1).
    pub version: u16,
    /// Nome host mostrato nella UI (policy dei nomi di [`crate::config`]).
    pub name: String,
    /// Porta del server di sessione TLS.
    pub session_port: u16,
    /// SHA-256 hex minuscolo del certificato host (pin per il Task 9/11).
    pub fingerprint: String,
    /// `true` se c'è un codice di pairing attivo (lo slot è occupato).
    pub pairing: bool,
}

impl HostAnnounce {
    /// Validazione fail-closed dei campi ricevuti: versione, nome conforme alla
    /// policy, fingerprint hex minuscolo di 64 caratteri. La porta 0 è ammessa
    /// ("non disponibile") e la UI la mostra come tale.
    fn is_valid(&self) -> bool {
        self.version == 1
            && crate::config::name_issue(&self.name).is_none()
            && self.fingerprint.len() == 64
            && self
                .fingerprint
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

/// Responder: risponde a ogni datagramma uguale al magic con l'JSON dell'announce
/// fornito dalla closure (chiamata a ogni risposta, così i campi sono sempre vivi).
/// Loop infinito: termina solo quando il socket si chiude (drop del task).
pub async fn run_responder(
    socket: UdpSocket,
    announce: impl Fn() -> HostAnnounce + Send + Sync + 'static,
) -> std::io::Result<()> {
    let mut buf = [0u8; MAX_DATAGRAM];
    loop {
        let (n, from) = socket.recv_from(&mut buf).await?;
        if buf[..n] != *MAGIC {
            continue; // richiesta non riconosciuta: nessun byte in risposta
        }
        let bytes = serde_json::to_vec(&announce())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        socket.send_to(&bytes, from).await?;
    }
}

/// Client di discovery: invia la richiesta a `target` e raccoglie gli announce
/// validi fino a `timeout`, deduplicati per fingerprint. Nessun responder
/// all'indirizzo -> `Ok(vec![])` (non un errore: la UI mostra "nessun host").
pub async fn discover(
    socket: UdpSocket,
    target: SocketAddr,
    timeout: Duration,
) -> std::io::Result<Vec<HostAnnounce>> {
    Ok(discover_with_addr(socket, target, timeout)
        .await?
        .into_iter()
        .map(|(_, announce)| announce)
        .collect())
}

/// Come [`discover`], ma conserva l'indirizzo sorgente di ogni annuncio.
/// Serve per collegarsi all'IP reale dell'host in LAN: la risposta UDP arriva
/// dallo stesso socket che fa da responder, quindi `from` è l'indirizzo utile.
/// Abilita `SO_BROADCAST`: senza questo flag `sendto` a `255.255.255.255`
/// fallisce con `PermissionDenied` su Linux e il discovery non parte.
pub fn configure_discovery_socket(socket: &UdpSocket) -> std::io::Result<()> {
    socket.set_broadcast(true)
}

pub async fn discover_with_addr(
    socket: UdpSocket,
    target: SocketAddr,
    timeout: Duration,
) -> std::io::Result<Vec<(SocketAddr, HostAnnounce)>> {
    configure_discovery_socket(&socket)?;
    socket.send_to(MAGIC, target).await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut out: Vec<(SocketAddr, HostAnnounce)> = Vec::new();
    let mut buf = [0u8; MAX_DATAGRAM];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                // Solo JSON valido e campi conformi; il magic non viaggia nella risposta.
                let Ok(announce) = serde_json::from_slice::<HostAnnounce>(&buf[..n]) else {
                    continue;
                };
                if !announce.is_valid() {
                    continue;
                }
                if !out.iter().any(|(_, a): &(SocketAddr, HostAnnounce)| {
                    a.fingerprint == announce.fingerprint
                }) {
                    out.push((from, announce));
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => break, // timeout: restituisci quello che c'è
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn announce(name: &str, fp: &str) -> HostAnnounce {
        HostAnnounce {
            version: 1,
            name: name.to_string(),
            session_port: 47821,
            fingerprint: fp.to_string(),
            pairing: true,
        }
    }

    #[tokio::test]
    async fn discover_finds_responder_on_loopback() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = responder.local_addr().unwrap();
        let fixed = announce("HOST-A", &"a".repeat(64));
        let clone = fixed.clone();
        tokio::spawn(async move {
            let _ = run_responder(responder, move || clone.clone()).await;
        });

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let found = discover(socket, addr, Duration::from_millis(300))
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "HOST-A");
        assert!(found[0].pairing);
    }

    #[tokio::test]
    async fn discovery_socket_enables_broadcast() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(
            !socket.broadcast().unwrap(),
            "default: broadcast disabilitato"
        );
        configure_discovery_socket(&socket).unwrap();
        assert!(
            socket.broadcast().unwrap(),
            "serve SO_BROADCAST per 255.255.255.255"
        );
    }

    #[tokio::test]
    async fn discover_with_addr_returns_sender_addr() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = responder.local_addr().unwrap();
        let fixed = announce("HOST-A", &"d".repeat(64));
        tokio::spawn(async move {
            let _ = run_responder(responder, move || fixed.clone()).await;
        });

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let found = discover_with_addr(socket, addr, Duration::from_millis(300))
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].0, addr,
            "l'indirizzo sorgente dell'annuncio è quello del responder"
        );
        assert_eq!(found[0].1.name, "HOST-A");
    }

    #[tokio::test]
    async fn duplicate_announces_deduped_by_fingerprint() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let dup = announce("HOST-A", &"b".repeat(64));
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let body = serde_json::to_vec(&dup).unwrap();
        tokio::spawn(async move {
            // Due risposte identiche (stesso fingerprint): dedupe obbligatorio.
            for _ in 0..2 {
                let _ = sender.send_to(&body, addr).await;
            }
        });
        let found = discover(socket, addr, Duration::from_millis(300))
            .await
            .unwrap();
        assert_eq!(
            found.len(),
            1,
            "stesso fingerprint deve comparire una volta"
        );
    }

    #[tokio::test]
    async fn discover_timeout_returns_empty() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap(); // nessun responder
        let addr = silent.local_addr().unwrap();
        drop(silent); // porta senza reader: la richiesta non ottiene risposta
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let found = discover(socket, addr, Duration::from_millis(120))
            .await
            .unwrap();
        assert!(found.is_empty());
    }

    #[tokio::test]
    async fn invalid_announces_are_ignored() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // JSON non valido, versione errata, fingerprint malformato: tutti scartati.
        for bad in [
            b"not json".to_vec(),
            serde_json::to_vec(&HostAnnounce {
                version: 2,
                ..announce("H", &"c".repeat(64))
            })
            .unwrap(),
            serde_json::to_vec(&announce("H", &"z".repeat(64))).unwrap(),
        ] {
            let _ = sender.send_to(&bad, addr).await;
        }
        let found = discover(socket, addr, Duration::from_millis(200))
            .await
            .unwrap();
        assert!(
            found.is_empty(),
            "annunci non validi devono essere ignorati"
        );
    }
}
