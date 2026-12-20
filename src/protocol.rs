//! Protocollo binario di sessione: frame `[u32 BE len][payload postcard]` su
//! canali affidabili (TCP/TLS).
//!
//! Il framing presuppone un trasporto a flusso e non è pensato per datagrammi:
//! la discovery UDP usa JSON su un formato proprio (Task 5).
//!
//! ## Invarianti per i chiamanti (obbligatori)
//! - `read_frame` / `read_frame_with_limit` / `read_session_frame` NON sono
//!   cancel-safe: non vanno interrotte a metà (drop, `select!`, ecc.). Il
//!   timeout deve avvolgere l'**intera** chiamata, mai le singole letture
//!   (Task 3: 10 s sul pairing; Task 9: 5 s sull'Hello con cap piccolo e poi
//!   15 s di inattività; Task 11: 60 s).
//! - Dopo qualunque `ProtocolError` o timeout lo stream è irrecuperabile:
//!   chiusura immediata, nessuna risincronizzazione, nessun salto del frame.
//! - Su ogni errore si chiude **senza scrivere nulla** al peer (nessun frame di
//!   errore, nessuna eco): evita error-oracle e reflection.
//! - Un solo task scrittore per canale di sessione (Task 9): i frame in uscita
//!   passano da encode_session_frame (valida il messaggio prima di serializzare);
//!   encode_frame resta pubblica e generica ma non garantisce il dominio.
//! - Validare prima di loggare o stampare: i `Display` di [`ProtocolError`] non
//!   contengono mai dati del peer; mai loggare un [`SessionMsg`] deserializzato
//!   prima di `.validate()`.
//! - Nessun segreto (codici di pairing, fingerprint) viaggia in [`SessionMsg`]:
//!   il materiale SPAKE2 passa solo nel canale di pairing (Task 3/10).

use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::ErrorKind;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Porta UDP della discovery dei peer.
pub const DEFAULT_UDP_PORT: u16 = 47820;
/// Porta TCP dei canali di sessione TLS (host ↔ client già accoppiati).
pub const SESSION_PORT: u16 = 47821;
/// Porta TCP del canale temporaneo di pairing prima di TLS.
pub const PAIRING_PORT: u16 = 47822;
/// Dimensione massima del SOLO payload serializzato; l'header di 4 byte è
/// escluso. Un frame che lo supera viene rifiutato prima di qualsiasi
/// allocazione o lettura del body.
pub const MAX_FRAME: usize = 64 * 1024;

/// Versione del protocollo sulla rete. In v1 non c'è negoziazione: un `Hello`
/// con versione diversa è rifiutato in modo fail-closed (nessun downgrade).
pub const PROTOCOL_VERSION: u16 = 1;

/// Linux `KEY_RESERVED` (`<linux/input.h>`): scartato già sul wire.
const KEY_RESERVED: u16 = 0;
/// Linux `KEY_MAX` (`<linux/input.h>`): oltre, il valore non è una chiave.
const KEY_MAX_LINUX: u16 = 0x2FF;

/// Valore massimo di [`SessionMsg::Key::value`] (0=rilascio, 1=premuto,
/// 2=ripetizione). Oltre è fuori dominio.
pub const MAX_KEY_VALUE: i32 = 2;

/// Messaggi di sessione sul canale TLS accoppiato.
///
/// Append-only: le varianti si aggiungono solo in coda, mai riordinate, rimosse
/// o con attributi serde aggiuntivi (cambiano il wire silenziosamente). L'unica
/// meccanismo di evoluzione è `Hello.version` con [`PROTOCOL_VERSION`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionMsg {
    /// Handshake iniziale del client: versione del protocollo e nome del
    /// dispositivo peer (validato da [`validate_peer_name`]).
    Hello { version: u16, name: String },
    /// Richiesta di focus dal client (il backend decide se gratificarlo).
    FocusRequest,
    /// Focus concesso dall'host al client.
    FocusGranted,
    /// L'host richiede il rilascio dei tasti premuti dal client (fine del
    /// focus, disconnessione o passaggio a un altro client).
    Release,
    /// Pressione tastiera: codice fisico Linux e stato del tasto.
    Key { code: u16, value: i32 },
    /// Keep-alive host→client.
    Ping,
    /// Risposta a [`Ping`].
    Pong,
}

/// Errori del protocollo. Ogni variante ha un `Display` fisso e non contiene
/// mai dati del peer (né payload, né lunghezze ricevute, né nomi): l'errore è
/// solo locale per log e gestione della chiusura.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// Dimensione dichiarata o da inviare oltre il cap del frame.
    #[error("frame too large")]
    TooLarge,
    /// EOF a metà header (1-3 byte) o a metà body: dati parziali sul wire.
    #[error("frame truncated")]
    Truncated,
    /// Chiusura pulita al confine tra due frame (0 byte di header letti): i
    /// loop di sessione la trattano come disconnessione ordinata.
    #[error("connection closed")]
    Closed,
    /// Frame non decodificabile in ingresso (lunghezza 0, postcard invalido o
    /// byte di coda non consumati) o non serializzabile in uscita (encode_frame).
    /// La sorgente è stata scartata deliberatamente e non viaggia nel Display.
    #[error("frame malformed")]
    Malformed,
    /// Messaggio valido a livello di wire ma fuori dominio semantico
    /// (`validate()`): versione errata, nome con caratteri proibiti, chiave
    /// fuori range.
    #[error("invalid message")]
    InvalidMessage,
    /// Errore I/O sottostante (solo locale; la causa OS resta accessibile via
    /// `Debug`/`source()`, mai inviati al peer).
    #[error("i/o error")]
    Io(#[source] std::io::Error),
}

impl From<std::io::Error> for ProtocolError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Serializza un [`SessionMsg`] (o qualsiasi tipo `Serialize`) nel frame wire
/// completo `[u32 BE len][payload]` in un singolo buffer. Rifiuta payload vuoti
/// o troppo grandi; non tronca mai silenziosamente. Un errore di serializzazione
/// locale è mappato a [`Malformed`]: l'errore d'uscita ha la stessa superficie
/// chiusa e senza dati del peer di quello in ingresso.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    // Buffer unico header+payload: 4 byte di riserva per la lunghezza BE, il
    // serializzatore scrive subito dopo (nessuna seconda allocazione o copia).
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&[0u8; 4]);
    let mut out = postcard::to_extend(value, out).map_err(|_| ProtocolError::Malformed)?;

    let payload_len = out.len() - 4;
    if payload_len == 0 {
        return Err(ProtocolError::Malformed);
    }
    if payload_len > MAX_FRAME {
        return Err(ProtocolError::TooLarge);
    }
    out[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(out)
}

/// encode_frame con la validazione semantica obbligatoria: un Hello con versione
/// errata, nome proibito o una Key fuori dominio viene rifiutato **prima** di
/// produrre byte (simmetrico all'ingresso, dove read_session_frame applica gli
/// stessi controlli). I canali di sessione del piano (Task 9/11) devono usarla;
/// encode_frame resta pubblica e generica (wire test, golden, fuzz) ma non
/// garantisce il dominio semantico.
pub fn encode_session_frame(msg: &SessionMsg) -> Result<Vec<u8>, ProtocolError> {
    msg.validate()?;
    encode_frame(msg)
}

/// Legge un frame dal reader e lo deserializza in `T`, con cap di dimensione
/// [`MAX_FRAME`]. Vedi il modulo per gli invarianti (non cancel-safe, timeout
/// sull'intera chiamata, stream irrecuperabile dopo errore).
pub async fn read_frame<R, T>(r: &mut R) -> Result<T, ProtocolError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_with_limit(r, MAX_FRAME).await
}

/// Come [`read_frame`] ma con cap esplicito su `max` (usato dal pairing con un
/// limite più piccolo, prima dell'autenticazione). Il cap effettivo è sempre
/// `min(max, MAX_FRAME)`: `max` può solo restringere il tetto globale, mai
/// allargarlo — nessun chiamante può far allocare oltre [`MAX_FRAME`] byte.
/// La validazione semantica è a carico del chiamante (vedi [`read_session_frame`]).
pub async fn read_frame_with_limit<R, T>(r: &mut R, max: usize) -> Result<T, ProtocolError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    // Header: 4 byte BE letti manualmente. `read_exact` non distingue EOF
    // pulito da dati parziali e non conta i byte già arrivati, qui invece sì.
    let mut hdr = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        match r.read(&mut hdr[filled..]).await {
            Ok(0) if filled == 0 => return Err(ProtocolError::Closed),
            Ok(0) => return Err(ProtocolError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let len_u32 = u32::from_be_bytes(hdr);
    // Cap prima di qualsiasi allocazione o lettura del body: la lunghezza è
    // controllata dal peer, quindi va rifiutata prima di allocare `vec![0u8; len]`.
    if len_u32 == 0 {
        return Err(ProtocolError::Malformed);
    }
    let cap = max.min(MAX_FRAME); // il tetto globale non è mai aggirabile da `max`
    let len = match usize::try_from(len_u32) {
        Ok(v) if v <= cap => v,
        _ => return Err(ProtocolError::TooLarge),
    };

    // Body: esattamente `len` byte con lo stesso loop dell'header (retry su
    // EINTR, EOF a metà = Truncated). `read_exact` di tokio non li distingue
    // né tratterebbe coerentemente l'interruzione.
    let mut payload = vec![0u8; len];
    let mut got = 0;
    while got < len {
        match r.read(&mut payload[got..]).await {
            Ok(0) => return Err(ProtocolError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }

    // take_from_bytes + verifica di coda vuota: `from_bytes` da sola ignora i
    // byte di coda non consumati e questo permette a un peer di ingannare il
    // parser con payload valido seguiti da dati extra.
    let (msg, rest) =
        postcard::take_from_bytes::<T>(&payload).map_err(|_| ProtocolError::Malformed)?;
    if !rest.is_empty() {
        return Err(ProtocolError::Malformed);
    }
    Ok(msg)
}

/// Legge e valida un [`SessionMsg`]: il risultato è già conforme a [`validate`]
/// e al dominio dei campi. Task 9/11 devono usare questa funzione, non
/// [`read_frame`] generica.
pub async fn read_session_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<SessionMsg, ProtocolError> {
    let msg = read_frame::<_, SessionMsg>(r).await?;
    msg.validate()?; // fail-closed: mai usare un messaggio non validato
    Ok(msg)
}

/// Nome peer conforme alla policy dei nomi condivisa con [`crate::config`]
/// (limite in byte UTF-8, nessun controllo/bidi/formato). Usato per i `Hello`
/// in ingresso e va usato anche per i nomi in uscita prima di loggarli.
pub fn validate_peer_name(name: &str) -> Result<(), ProtocolError> {
    // Una sola composizione della policy dei nomi (config.rs): nessuna copia
    // che potrebbe divergere in futuro.
    if crate::config::name_issue(name).is_some() {
        return Err(ProtocolError::InvalidMessage);
    }
    Ok(())
}

impl SessionMsg {
    /// Validazione semantica fail-closed: la deserializzazione postcard garantisce
    /// solo la forma binaria, qui i campi sono ancora input non fidato. Nessun
    /// messaggio con questi controlli esce dal canale di sessione.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Hello { version, name } => {
                if *version != PROTOCOL_VERSION {
                    // Nessuna negoziazione in v1: versione ignara = chiusura.
                    return Err(ProtocolError::InvalidMessage);
                }
                validate_peer_name(name)?;
            }
            Self::Key { code, value } => {
                if *code == KEY_RESERVED || *code > KEY_MAX_LINUX {
                    return Err(ProtocolError::InvalidMessage);
                }
                if !(*value >= 0 && *value <= MAX_KEY_VALUE) {
                    return Err(ProtocolError::InvalidMessage);
                }
            }
            Self::FocusRequest | Self::FocusGranted | Self::Release | Self::Ping | Self::Pong => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    /// Timeout di sicurezza per ogni lettura asincrona dei test: una regressione
    /// (es. leggere il body dopo un `TooLarge`) fa fallire il test invece di
    /// appendere la CI.
    const TIMEOUT: Duration = Duration::from_secs(1);

    /// Coppia duplex con writer e reader; il writer viene tenuto vivo dal chiamante
    /// (o droppato esplicitamente per produrre EOF).
    fn pair(capacity: usize) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        tokio::io::duplex(capacity)
    }

    /// Legge un frame `SessionMsg` dentro il timeout, e restituisce l'errore.
    async fn read_err(b: &mut tokio::io::DuplexStream) -> ProtocolError {
        timeout(TIMEOUT, read_frame::<_, SessionMsg>(b))
            .await
            .expect("la lettura non deve pendere")
            .unwrap_err()
    }

    /// Legge un frame `SessionMsg` dentro il timeout e restituisce il valore.
    async fn read_ok(b: &mut tokio::io::DuplexStream) -> SessionMsg {
        timeout(TIMEOUT, read_frame::<_, SessionMsg>(b))
            .await
            .expect("la lettura non deve pendere")
            .unwrap()
    }

    #[test]
    fn encode_session_frame_validates_before_encoding() {
        // Ogni messaggio fuori dominio viene rifiutato con InvalidMessage prima
        // di produrre qualsiasi byte sul wire.
        let bad_msgs = [
            SessionMsg::Hello {
                version: 0,
                name: "pc".into(),
            },
            SessionMsg::Hello {
                version: PROTOCOL_VERSION,
                name: "a\nb".into(),
            },
            SessionMsg::Key {
                code: KEY_RESERVED,
                value: 0,
            },
            SessionMsg::Key {
                code: KEY_MAX_LINUX + 1,
                value: 1,
            },
            SessionMsg::Key {
                code: 30,
                value: -1,
            },
            SessionMsg::Key {
                code: 30,
                value: MAX_KEY_VALUE + 1,
            },
        ];
        for msg in bad_msgs {
            assert!(
                matches!(
                    encode_session_frame(&msg),
                    Err(ProtocolError::InvalidMessage)
                ),
                "fuori dominio: atteso InvalidMessage prima di serializzare, got {:?}",
                encode_session_frame(&msg)
            );
        }

        // Precedenza della validazione rispetto al cap di dimensione: un nome oltre il limite (anche con caratteri proibiti) è InvalidMessage, non TooLarge.
        let long_bad = SessionMsg::Hello {
            version: PROTOCOL_VERSION,
            name: "\u{1b}".repeat(MAX_FRAME),
        };
        assert!(
            matches!(
                encode_session_frame(&long_bad),
                Err(ProtocolError::InvalidMessage)
            ),
            "la policy dei nomi è applicata prima del cap"
        );

        // Caso valido: byte identici a encode_frame (nessuna doppia serializzazione).
        let ok_msg = SessionMsg::Key { code: 30, value: 1 };
        assert_eq!(
            encode_session_frame(&ok_msg).unwrap(),
            encode_frame(&ok_msg).unwrap()
        );
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let msg = SessionMsg::Key { code: 30, value: 1 };
        let bytes = encode_frame(&msg).unwrap();
        let (mut a, mut b) = pair(1024);
        a.write_all(&bytes).await.unwrap();
        assert_eq!(read_ok(&mut b).await, msg);
    }

    #[tokio::test]
    async fn all_variants_roundtrip() {
        let msgs = [
            SessionMsg::Hello {
                version: PROTOCOL_VERSION,
                name: "PC".into(),
            },
            SessionMsg::FocusRequest,
            SessionMsg::FocusGranted,
            SessionMsg::Release,
            SessionMsg::Key { code: 30, value: 1 },
            SessionMsg::Key {
                code: 30,
                value: -1,
            }, // fuori dominio per validate(), qui solo il wire
            SessionMsg::Ping,
            SessionMsg::Pong,
        ];
        for msg in msgs {
            let bytes = encode_frame(&msg).unwrap();
            let (mut a, mut b) = pair(1024);
            a.write_all(&bytes).await.unwrap();
            assert_eq!(read_ok(&mut b).await, msg);
        }
    }

    #[tokio::test]
    async fn oversized_frame_rejected() {
        // Solo l'header: il body non viene mai letto, `a` resta vivo.
        let (mut a, mut b) = pair(64);
        a.write_all(&((MAX_FRAME as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let err = read_err(&mut b).await;
        assert!(matches!(err, ProtocolError::TooLarge));
        assert!(err.to_string().contains("too large"));
    }

    #[tokio::test]
    async fn u32_max_header_rejected() {
        // Lunghezza dichiarata al massimo di u32: rifiutata senza allocare.
        let (mut a, mut b) = pair(64);
        a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        assert!(matches!(read_err(&mut b).await, ProtocolError::TooLarge));
    }

    #[tokio::test]
    async fn truncated_body_is_error() {
        let (mut a, mut b) = pair(64);
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        a.write_all(&[0u8; 3]).await.unwrap();
        drop(a);
        assert!(matches!(read_err(&mut b).await, ProtocolError::Truncated));
    }

    #[tokio::test]
    async fn header_eof_is_truncated() {
        let (mut a, mut b) = pair(64);
        a.write_all(&[0u8, 1]).await.unwrap();
        drop(a);
        assert!(matches!(read_err(&mut b).await, ProtocolError::Truncated));
    }

    #[tokio::test]
    async fn clean_eof_is_closed() {
        let (a, mut b) = pair(64);
        drop(a);
        assert!(matches!(read_err(&mut b).await, ProtocolError::Closed));
    }

    #[tokio::test]
    async fn zero_length_frame_rejected() {
        let (mut a, mut b) = pair(64);
        a.write_all(&0u32.to_be_bytes()).await.unwrap();
        assert!(matches!(read_err(&mut b).await, ProtocolError::Malformed));
    }

    #[tokio::test]
    async fn malformed_payload_leaks_nothing() {
        // Marcatore univoco nel payload che fallisce la deserializzazione: il
        // messaggio d'errore non deve contenerlo (M1 della security review).
        let (mut a, mut b) = pair(256);
        let payload = b"MARKER_LEAK_9f3";
        a.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        a.write_all(payload).await.unwrap();
        let err = read_err(&mut b).await;
        assert!(matches!(err, ProtocolError::Malformed));
        assert!(!err.to_string().to_lowercase().contains("marker_leak"));
    }

    #[tokio::test]
    async fn trailing_bytes_in_frame_rejected() {
        // Payload valido di `Ping` (1 byte) ma header che dichiara len+2: i due
        // byte extra devono essere rifiutati, non ignorati silenziosamente.
        let (mut a, mut b) = pair(64);
        let bytes = encode_frame(&SessionMsg::Ping).unwrap();
        let payload_len = bytes[4..].len() as u32; // len + 2 dichiarati sull'header
        a.write_all(&(payload_len + 2).to_be_bytes()).await.unwrap();
        a.write_all(&bytes[4..]).await.unwrap();
        a.write_all(&[0xAAu8, 0xBB]).await.unwrap();
        assert!(matches!(read_err(&mut b).await, ProtocolError::Malformed));
    }

    #[tokio::test]
    async fn parametric_limit_enforced() {
        // Cap esplicito di 16 byte: una lunghezza dichiarata 17 è rifiutata
        // prima di allocare o leggere il body.
        let max = 16;
        let (mut a, mut b) = pair(64);
        a.write_all(&17u32.to_be_bytes()).await.unwrap();
        drop(a);
        assert!(matches!(
            timeout(TIMEOUT, read_frame_with_limit::<_, SessionMsg>(&mut b, max))
                .await
                .expect("la lettura non deve pendere")
                .unwrap_err(),
            ProtocolError::TooLarge
        ));

        // Lunghezza esattamente pari al cap: supera il gate di dimensione (il
        // body qui non è un frame valido, quindi ci si aspetta Malformed dal
        // decoder, non TooLarge).
        let (mut a, mut b) = pair(64);
        a.write_all(&16u32.to_be_bytes()).await.unwrap();
        a.write_all(&[0u8; 16]).await.unwrap();
        drop(a);
        let err = timeout(TIMEOUT, read_frame_with_limit::<_, SessionMsg>(&mut b, max))
            .await
            .expect("la lettura non deve pendere")
            .unwrap_err();
        assert!(
            matches!(err, ProtocolError::Malformed),
            "len == max deve passare il gate: atteso Malformed dal decode, got {err:?}"
        );
    }

    #[test]
    fn encode_oversized_rejected() {
        // Nome oltre il cap del frame: TooLarge dopo la serializzazione locale (il
        // controllo pre-allocazione è solo lato ricezione, vedi read_frame_with_limit).
        let msg = SessionMsg::Hello {
            version: PROTOCOL_VERSION,
            name: "x".repeat(MAX_FRAME),
        };
        assert!(matches!(encode_frame(&msg), Err(ProtocolError::TooLarge)));
    }

    #[test]
    fn validate_hello_ok_and_rejected() {
        // Name vuoto è ammesso (come in config).
        SessionMsg::Hello {
            version: PROTOCOL_VERSION,
            name: String::new(),
        }
        .validate()
        .unwrap();
        SessionMsg::Hello {
            version: PROTOCOL_VERSION,
            name: "PC-1".into(),
        }
        .validate()
        .unwrap();

        let bad_names: Vec<String> = vec![
            "a\nb".to_string(),                          // newline
            "\x1bb".to_string(),                         // escape ANSI
            "\u{061C}nome".to_string(),                  // ALM arabico (Bidi_Control)
            "\u{202E}nome".to_string(),                  // RLO (bidi)
            "\u{FEFF}nome".to_string(),                  // BOM
            "\u{180E}nome".to_string(),                  // MONGOLIAN COMMA (formato)
            "\u{206F}nome".to_string(),                  // N-RO DIRECTIONAL FORMAT (deprecato)
            "x".repeat(crate::config::MAX_NAME_LEN + 1), // oltre il limite condiviso
        ];
        for name in bad_names {
            assert!(
                SessionMsg::Hello {
                    version: PROTOCOL_VERSION,
                    name: name.clone()
                }
                .validate()
                .is_err(),
                "nome proibito deve essere rifiutato: {name:?}"
            );
        }

        // Confine esatto della policy condivisa con config.rs: esattamente il
        // limite è accettato, un byte oltre è rifiutato.
        let limit = crate::config::MAX_NAME_LEN;
        SessionMsg::Hello {
            version: PROTOCOL_VERSION,
            name: "x".repeat(limit),
        }
        .validate()
        .unwrap();

        // Versione errata: nessuna negoziazione in v1.
        assert!(
            SessionMsg::Hello {
                version: PROTOCOL_VERSION + 1,
                name: "pc".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            SessionMsg::Hello {
                version: PROTOCOL_VERSION - 1,
                name: "pc".into()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn validate_key_ranges() {
        // Chiavi valide.
        SessionMsg::Key { code: 30, value: 0 }.validate().unwrap();
        SessionMsg::Key {
            code: KEY_MAX_LINUX,
            value: MAX_KEY_VALUE,
        }
        .validate()
        .unwrap();

        let bad = [
            (0u16, 0i32),            // KEY_RESERVED
            (KEY_MAX_LINUX + 1, 0),  // oltre KEY_MAX
            (30, -1),                // value negativo
            (30, MAX_KEY_VALUE + 1), // value fuori dominio
        ];
        for (code, value) in bad {
            assert!(
                SessionMsg::Key { code, value }.validate().is_err(),
                "chiave fuori dominio: code={code} value={value}"
            );
        }
    }

    #[tokio::test]
    async fn read_session_frame_validates_hello() {
        // Hello con versione errata: il frame passa il wire ma viene rifiutato
        // dalla validazione prima di arrivare al chiamante.
        let (mut a, mut b) = pair(256);
        let bytes = encode_frame(&SessionMsg::Hello {
            version: PROTOCOL_VERSION + 1,
            name: "pc".into(),
        })
        .unwrap();
        a.write_all(&bytes).await.unwrap();
        assert!(matches!(
            timeout(TIMEOUT, read_session_frame(&mut b))
                .await
                .expect("la lettura non deve pendere")
                .unwrap_err(),
            ProtocolError::InvalidMessage
        ));

        // Hello valido: round-trip completo con validazione.
        let hello = SessionMsg::Hello {
            version: PROTOCOL_VERSION,
            name: "PC".into(),
        };
        let bytes = encode_frame(&hello).unwrap();
        let (mut a, mut b) = pair(256);
        a.write_all(&bytes).await.unwrap();
        assert_eq!(
            timeout(TIMEOUT, read_session_frame(&mut b))
                .await
                .expect("la lettura non deve pendere")
                .unwrap(),
            hello
        );
    }

    #[tokio::test]
    async fn read_session_frame_validates_key_and_name() {
        // La validazione si applica a ogni messaggio, non solo all'Hello:
        // nome proibito e chiave fuori dominio arrivano come InvalidMessage.
        let bad_msgs = [
            SessionMsg::Hello {
                version: PROTOCOL_VERSION,
                name: "a\nb".into(),
            },
            SessionMsg::Key { code: 0, value: 0 }, // KEY_RESERVED
            SessionMsg::Key {
                code: 30,
                value: -1,
            }, // value negativo
        ];
        for msg in bad_msgs {
            let (mut a, mut b) = pair(256);
            a.write_all(&encode_frame(&msg).unwrap()).await.unwrap();
            drop(a);
            let err = timeout(TIMEOUT, read_session_frame(&mut b))
                .await
                .expect("la lettura non deve pendere")
                .unwrap_err();
            assert!(
                matches!(err, ProtocolError::InvalidMessage),
                "messaggio fuori dominio deve essere rifiutato sul wire: {msg:?} got {err:?}"
            );
        }

        // Chiave valida e in dominio: passa la validazione.
        let ok_msg = SessionMsg::Key { code: 30, value: 1 };
        let (mut a, mut b) = pair(256);
        a.write_all(&encode_frame(&ok_msg).unwrap()).await.unwrap();
        assert_eq!(
            timeout(TIMEOUT, read_session_frame(&mut b))
                .await
                .expect("la lettura non deve pendere")
                .unwrap(),
            ok_msg
        );
    }

    struct XorShift32(u32);

    impl XorShift32 {
        fn next_u32(&mut self) -> u32 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.0 = x;
            x
        }

        fn byte(&mut self) -> u8 {
            (self.next_u32() & 0xFF) as u8
        }
    }

    /// Invia `bytes` su un duplex con cap garantita ≥ input (nessun blocco in
    /// scrittura), chiude il writer e legge dentro il timeout, restituendo il frame.
    /// Panic se la lettura pendesse oltre il timeout: conta sempre la terminazione rapida.
    async fn feed_and_read_result(bytes: &[u8]) -> Result<SessionMsg, ProtocolError> {
        let (mut a, mut b) = tokio::io::duplex(bytes.len() + 16);
        a.write_all(bytes).await.unwrap();
        drop(a); // writer chiuso: ogni lettura termina con EOF.
        timeout(TIMEOUT, read_frame::<_, SessionMsg>(&mut b))
            .await
            .expect("la lettura non deve pendere")
    }

    /// Come feed_and_read_result ma scarta il risultato: i call-site del fuzz che non verificano l'errore specifico restano invariati.
    async fn feed_and_read(bytes: &[u8]) {
        let _ = feed_and_read_result(bytes).await;
    }

    #[tokio::test]
    async fn fuzz_structured_and_arbitrary_no_hang() {
        // Byte arbitrari deterministici (PRNG a seme fisso, nessuna dipendenza):
        // il parser non deve mai panicare né pendere su input malformati. La
        // copertura è strutturata: i primi byte casuali di un frame sono quasi
        // sempre una lunghezza enorme, quindi senza mutazioni su frame validi
        // il decoder postcard e il body non vengono mai esercitati davvero.
        let mut rng = XorShift32(0xDEADBEEF);

        // Frame validi di tutte le varianti + mutazioni strutturate.
        let valid_frames: Vec<Vec<u8>> = [
            SessionMsg::Hello {
                version: PROTOCOL_VERSION,
                name: "PC".into(),
            },
            SessionMsg::FocusRequest,
            SessionMsg::FocusGranted,
            SessionMsg::Release,
            SessionMsg::Key { code: 30, value: 1 },
            SessionMsg::Ping,
            SessionMsg::Pong,
        ]
        .iter()
        .map(|m| encode_frame(m).unwrap())
        .collect();

        for frame in &valid_frames {
            // Troncato a ogni prefisso: esercita Truncated/Closed/Malformed.
            for cut in 0..frame.len() {
                feed_and_read(&frame[..cut]).await;
            }
            // Flip di un bit alla volta per ogni byte: Malformed/InvalidMessage.
            for i in 0..frame.len() {
                let mut f = frame.clone();
                f[i] ^= 0x01;
                feed_and_read(&f).await;
            }
            // Byte di coda spuri con header aggiornato alla nuova lunghezza: il
            // decoder legge tutto il payload dichiarato, trova i 2 byte residui dopo
            // il messaggio e li rifiuta con Malformed (coda non consumata).
            let mut tail = frame.clone();
            let declared = (tail.len() - 4 + 2) as u32;
            tail[..4].copy_from_slice(&declared.to_be_bytes());
            tail.extend_from_slice(&[rng.byte(), rng.byte()]);
            assert!(
                matches!(
                    feed_and_read_result(&tail).await,
                    Err(ProtocolError::Malformed)
                ),
                "coda non consumata dopo il messaggio: atteso Malformed"
            );
        }

        // Lunghezze dichiarate esplicite con corpo casuale completo.
        for declared in [0u32, 1, 4, 16, 255] {
            let mut body = vec![0u8; declared as usize];
            for b in body.iter_mut() {
                *b = rng.byte();
            }
            let mut f = declared.to_be_bytes().to_vec();
            f.extend_from_slice(&body);
            feed_and_read(&f).await;
        }

        // Lunghezze grandi o oltre il cap: corpo troncato (il duplex non
        // potrebbe reggere 64 KiB scritti prima della lettura) e header a
        // u32::MAX per il ramo TooLarge immediato.
        for declared in [MAX_FRAME as u32, (MAX_FRAME as u32) + 1, u32::MAX] {
            let body_len = usize::min(declared as usize, 400);
            let mut body = vec![0u8; body_len];
            for b in body.iter_mut() {
                *b = rng.byte();
            }
            let mut f = declared.to_be_bytes().to_vec();
            f.extend_from_slice(&body);
            feed_and_read(&f).await;
        }

        // Byte completamente arbitrari (copertura degli header casuali).
        for _ in 0..2000 {
            let len = (rng.next_u32() % 257) as usize;
            let mut buf = vec![0u8; len];
            for b in buf.iter_mut() {
                *b = rng.byte();
            }
            feed_and_read(&buf).await;
        }
    }

    /// Reader di test che restituisce std::io::ErrorKind::Interrupted alla poll n-esima indicata e poi i byte come al solito. Serve a esercitare il retry su EINTR dei loop header/body di read_frame_with_limit: un DuplexStream non genera mai quel ramo, quindi senza questo le due righe continue non sarebbero coperte da nessun test.
    struct InterruptibleReader {
        data: Vec<u8>,
        pos: usize,
        polls: usize,
        /// Numero di poll (1-based) che restituisce EINTR invece di dati.
        interrupt_on_poll: usize,
    }

    impl tokio::io::AsyncRead for InterruptibleReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            // Il tipo è Unpin (solo Vec/usize): Pin::get_mut richiede Unpin garantito dal compilatore, niente unsafe.
            let me = self.get_mut();
            me.polls += 1;
            if me.polls == me.interrupt_on_poll {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR simulata",
                )));
            }
            let n = buf.remaining().min(me.data.len() - me.pos);
            if n > 0 {
                buf.put_slice(&me.data[me.pos..me.pos + n]); // put_slice non richiede unsafe in tokio 1.54.
                me.pos += n;
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn eintr_in_header_is_retried() {
        // Prima poll = EINTR: il loop dell'header riprova, poi legge il frame.
        let msg = SessionMsg::Ping;
        let mut r = InterruptibleReader {
            data: encode_frame(&msg).unwrap(),
            pos: 0,
            polls: 0,
            interrupt_on_poll: 1,
        };
        let got = timeout(TIMEOUT, read_frame::<_, SessionMsg>(&mut r))
            .await
            .expect("la lettura non deve pendere")
            .unwrap();
        assert_eq!(got, msg);
        assert!(r.polls >= 3, "header + EINTR + body = almeno 3 poll");
    }

    #[tokio::test]
    async fn eintr_in_body_is_retried() {
        // Header completato senza errori alla prima poll (4 byte), poi la prima poll del body restituisce EINTR: il loop del body riprova e legge.
        let msg = SessionMsg::Ping;
        let mut r = InterruptibleReader {
            data: encode_frame(&msg).unwrap(),
            pos: 0,
            polls: 0,
            interrupt_on_poll: 2,
        };
        let got = timeout(TIMEOUT, read_frame::<_, SessionMsg>(&mut r))
            .await
            .expect("la lettura non deve pendere")
            .unwrap();
        assert_eq!(got, msg);
        assert!(r.polls >= 3, "header + EINTR nel body + riprovazione");
    }

    /// Tipo di test con dimensione controllabile: così il confine esatto del cap
    /// in encode è verificato senza dipendere dalla formattazione interna di
    /// postcard (che va comunque misurata a runtime, non assunta).
    #[derive(Serialize, Deserialize)]
    struct Blob(Vec<u8>);

    /// Numero di byte di Blob che produce esattamente MAX_FRAME byte di payload postcard: la length prefix è un varint la cui dimensione varia con n, quindi l'overhead non è costante e va misurato a runtime (bisezione).
    fn blob_len_at_max_frame() -> usize {
        let size_of = |n: usize| postcard::to_allocvec(&Blob(vec![0u8; n])).unwrap().len();
        let mut lo = 0; // f(0) sempre conforme al gate
        let mut hi = MAX_FRAME + 1; // f(hi) certamente oltre il cap
        while lo < hi {
            let mid = (lo + hi) / 2;
            if size_of(mid) <= MAX_FRAME {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let n = lo - 1; // maggior contenuto che passa il gate di dimensione
        assert_eq!(
            size_of(n),
            MAX_FRAME,
            "il confine esatto deve essere raggiungibile"
        );
        n
    }

    /// Confine di lettura a esattamente MAX_FRAME byte di payload: il gate è accetto (simmetrico a encode_boundary_exact_max_frame), nessuna allocazione extra e nessun troncamento silenzioso. Il frame è composto raw (header BE + payload) senza passare da encode_frame, per isolare il decoder lato ricezione.
    #[tokio::test]
    async fn read_accepts_exactly_max_frame_payload() {
        let n = blob_len_at_max_frame();
        let payload = postcard::to_allocvec(&Blob(vec![0u8; n])).unwrap();
        assert_eq!(payload.len(), MAX_FRAME);
        let mut frame = Vec::with_capacity(MAX_FRAME + 4);
        frame.extend_from_slice(&(MAX_FRAME as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        // Cap del duplex ≥ frame intero: nessuna deadlock di write_all prima della lettura.
        let (mut a, mut b) = tokio::io::duplex(MAX_FRAME + 64);
        a.write_all(&frame).await.unwrap();
        drop(a);
        let decoded: Blob = timeout(TIMEOUT, read_frame::<_, Blob>(&mut b))
            .await
            .expect("la lettura non deve pendere")
            .unwrap();
        assert_eq!(
            decoded.0,
            vec![0u8; n],
            "payload integro, nessun troncamento"
        );
    }

    #[tokio::test]
    async fn parametric_limit_cannot_exceed_max_frame() {
        // `max` più grande di MAX_FRAME non deve aggirare il tetto globale: una
        // lunghezza oltre MAX_FRAME resta TooLarge anche con cap enorme.
        let (mut a, mut b) = pair(64);
        a.write_all(&((MAX_FRAME as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        drop(a);
        let err = timeout(
            TIMEOUT,
            read_frame_with_limit::<_, SessionMsg>(&mut b, usize::MAX),
        )
        .await
        .expect("la lettura non deve pendere")
        .unwrap_err();
        assert!(matches!(err, ProtocolError::TooLarge));
    }

    #[test]
    fn encode_boundary_exact_max_frame() {
        // La ricerca del confine esatto è condivisa con il test simmetrico lato lettura (read_accepts_exactly_max_frame_payload).
        let n = blob_len_at_max_frame();
        assert!(
            encode_frame(&Blob(vec![0u8; n])).is_ok(),
            "payload esatto a MAX_FRAME deve passare"
        );
        assert!(
            matches!(
                encode_frame(&Blob(vec![0u8; n + 1])),
                Err(ProtocolError::TooLarge)
            ),
            "un byte oltre MAX_FRAME deve essere rifiutato"
        );
    }

    /// Golden vector: byte esatti del frame wire (header BE + payload postcard)
    /// per ogni variante, fissati eseguendo i test con postcard pinnato in
    /// Cargo.lock. Protegge da regressioni di versione/flavor/ordine delle
    /// varianti e della codifica stringhe. Nota: postcard codifica con varint,
    /// zigzag solo per gli interi **firmati** (`Key.value`), quindi `value: 1`
    /// arriva sul wire come byte `0x02` mentre `Hello.version` (u16) come byte
    /// `0x01`; le varianti unit viaggiano come un singolo byte di
    /// discriminante (Hello=0 … Pong=6). Il decode bidirezionale verifica che
    /// gli stessi byte riletti tornino esattamente al messaggio originale.
    #[test]
    fn golden_wire_vectors() {
        let cases: Vec<(Vec<u8>, SessionMsg)> = vec![
            (
                vec![0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x02, b'P', b'C'],
                SessionMsg::Hello {
                    version: PROTOCOL_VERSION,
                    name: "PC".into(),
                },
            ),
            (vec![0x00, 0x00, 0x00, 0x01, 0x01], SessionMsg::FocusRequest),
            (vec![0x00, 0x00, 0x00, 0x01, 0x02], SessionMsg::FocusGranted),
            (vec![0x00, 0x00, 0x00, 0x01, 0x03], SessionMsg::Release),
            (
                vec![0x00, 0x00, 0x00, 0x03, 0x04, 0x1E, 0x02],
                SessionMsg::Key { code: 30, value: 1 },
            ),
            (vec![0x00, 0x00, 0x00, 0x01, 0x05], SessionMsg::Ping),
            (vec![0x00, 0x00, 0x00, 0x01, 0x06], SessionMsg::Pong),
        ];
        for (frame, msg) in cases {
            // Encode: il frame deve uscire esattamente con questi byte.
            assert_eq!(encode_frame(&msg).unwrap(), frame, "encoding di {msg:?}");
            // Decode bidirezionale: gli stessi byte riletti tornano al messaggio.
            let (decoded, rest) = postcard::take_from_bytes::<SessionMsg>(&frame[4..])
                .expect("il golden vector deve decodificare");
            assert!(rest.is_empty(), "decode senza coda sporcante per {msg:?}");
            assert_eq!(decoded, msg);
        }
    }
}
