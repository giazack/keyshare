//! Test di integrazione locale (Task 9-11): pairing reale + sessioni TLS su loopback.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use tastiera_wireless::{
    crypto::{self, Identity},
    net::host::{HostEvent, run_session_server},
    net::pairing::PairingSlot,
    protocol::{SessionMsg, read_session_frame},
};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// Due identità distinte accoppiate con il vero handshake SPAKE2 su duplex.
/// Restituisce (client, host, fingerprint host, fingerprint client): helper comune
/// ai test del Task 9/10/11, così la preparazione non è duplicata.
async fn pair_two_identities() -> (Identity, Identity, String, String) {
    let root = std::env::temp_dir();
    let host_id = crypto::load_or_create_identity(&root.join("tw-test-host")).expect("host id");
    let client_id =
        crypto::load_or_create_identity(&root.join("tw-test-client")).expect("client id");
    let (ca, hb) = tokio::io::duplex(64 * 1024);
    let code = "123456";
    let (cres, hres) = tokio::join!(
        crypto::pair_client(ca, code, "PC-1", &client_id),
        crypto::accept_pairing(hb, &host_id, "HOST-A", code),
    );
    let host_info = cres.expect("client pairing ok");
    let client_info = hres.expect("host pairing ok");
    assert_eq!(host_info.fingerprint, host_id.fingerprint());
    assert_eq!(client_info.fingerprint, client_id.fingerprint());
    (
        client_id,
        host_id,
        host_info.fingerprint,
        client_info.fingerprint,
    )
}

/// Server di sessione di test: listener su loopback + config TLS con la lista dei
/// pin condivisa (stessa lista vista dal verifier TLS e dall'handler).
async fn test_server(
    host_id: &Identity,
    client_fps: Vec<String>,
) -> (
    tokio::net::TcpListener,
    Arc<RwLock<Vec<String>>>,
    Arc<rustls::ServerConfig>,
) {
    let allowed = Arc::new(RwLock::new(client_fps));
    let cfg = crypto::server_tls_config_with_shared(host_id, Arc::clone(&allowed))
        .expect("server config");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    (listener, allowed, cfg)
}

#[tokio::test]
async fn paired_client_connects_and_requests_focus() {
    let (client_id, host_id, _host_fp, client_fp) = pair_two_identities().await;
    let (listener, allowed, cfg) = test_server(&host_id, vec![client_fp.clone()]).await;
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        let _ = run_session_server(listener, cfg, allowed, events_tx).await;
    });

    let client_cfg =
        crypto::client_tls_config(&client_id, &host_id.fingerprint()).expect("client config");
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(client_cfg)
        .connect(name, tcp)
        .await
        .unwrap();

    // Hello: il nome è usato solo perché il fingerprint è autorizzato.
    tls.write_all(
        &tastiera_wireless::protocol::encode_session_frame(&SessionMsg::Hello {
            version: 1,
            name: "PC-1".to_string(),
        })
        .unwrap(),
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();

    let HostEvent::Connected { id, name, out, .. } =
        tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("Connected in tempo")
            .expect("evento")
    else {
        panic!("atteso Connected");
    };
    assert_eq!(name, "PC-1");

    // FocusRequest -> evento.
    tls.write_all(
        &tastiera_wireless::protocol::encode_session_frame(&SessionMsg::FocusRequest).unwrap(),
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), events_rx.recv()).await,
        Ok(Some(HostEvent::FocusRequest { id: got })) if got == id
    ));

    // Ping -> Pong dal server.
    tls.write_all(&tastiera_wireless::protocol::encode_session_frame(&SessionMsg::Ping).unwrap())
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(2), read_session_frame(&mut tls))
        .await
        .expect("pong in tempo")
        .expect("frame valido");
    assert!(matches!(msg, SessionMsg::Pong));

    // Il backend può scrivere verso il client tramite `out`.
    out.send(SessionMsg::Release).await.unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(2), read_session_frame(&mut tls))
        .await
        .expect("release in tempo")
        .expect("frame valido");
    assert!(matches!(msg, SessionMsg::Release));
}

#[tokio::test]
async fn unpaired_client_cert_is_rejected() {
    let (_client_id, host_id, _host_fp, _client_fp) = pair_two_identities().await;
    // Client con un'identità diversa da quella pinnata: nessuna lista di pin.
    let other = crypto::load_or_create_identity(&std::env::temp_dir().join("tw-test-other"))
        .expect("other id");
    let (listener, allowed, cfg) = test_server(&host_id, vec![]).await;
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        let _ = run_session_server(listener, cfg, allowed, events_tx).await;
    });

    let client_cfg =
        crypto::client_tls_config(&other, &host_id.fingerprint()).expect("client config");
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let _ = tokio_rustls::TlsConnector::from(client_cfg)
        .connect(name, tcp)
        .await;
    // Nessun evento Connected: il certificato non è autorizzato.
    let got = tokio::time::timeout(Duration::from_millis(500), events_rx.recv()).await;
    assert!(
        matches!(got, Err(_) | Ok(None)),
        "nessun Connected per client non pinnato"
    );
}

#[tokio::test]
async fn disconnect_emits_event() {
    let (client_id, host_id, _host_fp, client_fp) = pair_two_identities().await;
    let (listener, allowed, cfg) = test_server(&host_id, vec![client_fp]).await;
    let addr = listener.local_addr().unwrap();
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        let _ = run_session_server(listener, cfg, allowed, events_tx).await;
    });

    let client_cfg =
        crypto::client_tls_config(&client_id, &host_id.fingerprint()).expect("client config");
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(client_cfg)
        .connect(name, tcp)
        .await
        .unwrap();
    tls.write_all(
        &tastiera_wireless::protocol::encode_session_frame(&SessionMsg::Hello {
            version: 1,
            name: "PC-1".to_string(),
        })
        .unwrap(),
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), events_rx.recv()).await;

    drop(tls); // chiusura client
    let ev = tokio::time::timeout(Duration::from_secs(1), events_rx.recv())
        .await
        .expect("Disconnected entro 1 s");
    assert!(matches!(ev, Some(HostEvent::Disconnected { .. })));
}

// ---------------------------------------------------------------------------
// Task 10: server di pairing
// ---------------------------------------------------------------------------

use tastiera_wireless::net::pairing::{ActiveCode, PairingEvent, new_slot, run_pairing_server};

/// Avvia il server di pairing su loopback con lo slot fornito: restituisce
/// l'indirizzo e il canale degli eventi.
async fn spawn_pairing_server(
    identity: Arc<Identity>,
    slot: PairingSlot,
) -> (std::net::SocketAddr, mpsc::Receiver<PairingEvent>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (events_tx, events_rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let _ = run_pairing_server(listener, identity, "HOST-A".to_string(), slot, events_tx).await;
    });
    (addr, events_rx)
}

#[tokio::test]
async fn pairing_happy_path_emits_paired() {
    let root = std::env::temp_dir();
    let host_id =
        Arc::new(crypto::load_or_create_identity(&root.join("tw-pair-host")).expect("host id"));
    let client_id =
        crypto::load_or_create_identity(&root.join("tw-pair-client2")).expect("client id");
    let slot = new_slot();
    *slot.lock().await = Some(ActiveCode {
        code: "042917".to_string(),
        expires_at: std::time::Instant::now() + Duration::from_secs(120),
        attempts: 0,
    });
    let (addr, mut events) = spawn_pairing_server(Arc::clone(&host_id), Arc::clone(&slot)).await;

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let info = crypto::pair_client(tcp, "042917", "PC-1", &client_id)
        .await
        .expect("pairing riuscito");
    assert_eq!(info.name, "HOST-A");
    assert_eq!(info.fingerprint, host_id.fingerprint());

    match tokio::time::timeout(Duration::from_secs(2), events.recv()).await {
        Ok(Some(PairingEvent::Paired(client))) => {
            assert_eq!(client.fingerprint, client_id.fingerprint());
        }
        other => panic!("atteso Paired, ottenuto {other:?}"),
    }
    // Monouso atomico: lo slot è vuoto prima/indipendentemente dall'evento.
    assert!(
        slot.lock().await.is_none(),
        "codice monouso: lo slot va svuotato"
    );
}

#[tokio::test]
async fn pairing_wrong_code_increments_attempts_and_invalidates_after_five() {
    let root = std::env::temp_dir();
    let host_id =
        Arc::new(crypto::load_or_create_identity(&root.join("tw-pair-host2")).expect("host id"));
    let client_id =
        crypto::load_or_create_identity(&root.join("tw-pair-client3")).expect("client id");
    let slot = new_slot();
    *slot.lock().await = Some(ActiveCode {
        code: "042917".to_string(),
        expires_at: std::time::Instant::now() + Duration::from_secs(120),
        attempts: 0,
    });
    let (addr, mut events) = spawn_pairing_server(Arc::clone(&host_id), Arc::clone(&slot)).await;

    for i in 0..5u8 {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let res = crypto::pair_client(tcp, "654321", "PC-1", &client_id).await;
        assert!(
            res.is_err(),
            "codice sbagliato deve fallire (tentativo {})",
            i + 1
        );
        // Il server ha il lock solo durante l'accept: attendiamo che liberi.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let attempts = slot.lock().await.as_ref().map(|a| a.attempts);
        if i + 1 < 5 {
            assert_eq!(attempts, Some(i + 1), "tentativi crescono a {0}", i + 1);
        }
    }
    // Al quinto tentativo: evento generico e slot svuotato.
    match tokio::time::timeout(Duration::from_secs(2), events.recv()).await {
        Ok(Some(PairingEvent::Failed { reason })) => assert_eq!(reason, "troppi tentativi"),
        other => panic!("atteso Failed, ottenuto {other:?}"),
    }
    assert!(
        slot.lock().await.is_none(),
        "slot invalidato dopo 5 tentativi"
    );
}

#[tokio::test]
async fn expired_code_rejected() {
    let root = std::env::temp_dir();
    let host_id =
        Arc::new(crypto::load_or_create_identity(&root.join("tw-pair-host3")).expect("host id"));
    let client_id =
        crypto::load_or_create_identity(&root.join("tw-pair-client4")).expect("client id");
    let slot = new_slot();
    *slot.lock().await = Some(ActiveCode {
        code: "042917".to_string(),
        expires_at: std::time::Instant::now() - Duration::from_secs(1), // già scaduto
        attempts: 0,
    });
    let (addr, _events) = spawn_pairing_server(Arc::clone(&host_id), Arc::clone(&slot)).await;

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        crypto::pair_client(tcp, "042917", "PC-1", &client_id),
    )
    .await
    .expect("il server chiude subito, niente hang");
    assert!(res.is_err(), "codice scaduto: il client deve fallire");
    assert!(slot.lock().await.is_none(), "slot svuotato alla scadenza");
}

// ---------------------------------------------------------------------------
// Task 11: connessione client
// ---------------------------------------------------------------------------

use tastiera_wireless::{
    inject::KeySink,
    net::client::{ClientConn, release_after_release_msg},
    state::PressedKeys,
};

/// Sink finto per i test client (registra le pressioni, nessun `/dev/uinput`).
#[derive(Default)]
struct RecordSink(Vec<(u16, i32)>);

impl KeySink for RecordSink {
    fn key(&mut self, code: u16, value: i32) -> std::io::Result<()> {
        self.0.push((code, value));
        Ok(())
    }
}

/// Server di sessione + canale eventi, comune ai test client.
async fn spawn_session_server(
    host_id: &Identity,
    client_fp: String,
) -> (std::net::SocketAddr, mpsc::Receiver<HostEvent>) {
    let (listener, allowed, cfg) = test_server(host_id, vec![client_fp]).await;
    let addr = listener.local_addr().unwrap();
    let (events_tx, events_rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let _ = run_session_server(listener, cfg, allowed, events_tx).await;
    });
    (addr, events_rx)
}

#[tokio::test]
async fn client_connects_and_reads_release() {
    let (client_id, host_id, _host_fp, client_fp) = pair_two_identities().await;
    let (addr, mut events) = spawn_session_server(&host_id, client_fp).await;
    let client_cfg =
        crypto::client_tls_config(&client_id, &host_id.fingerprint()).expect("client config");
    let mut conn = ClientConn::connect(addr, client_cfg, "PC-1")
        .await
        .expect("connect");

    let HostEvent::Connected { out, name, .. } =
        tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("in tempo")
            .expect("evento")
    else {
        panic!("atteso Connected");
    };
    assert_eq!(name, "PC-1");
    out.send(SessionMsg::Release).await.unwrap();
    assert!(matches!(
        conn.recv().await.expect("release"),
        SessionMsg::Release
    ));
}

#[tokio::test]
async fn client_receives_key_and_releases_on_release() {
    let (client_id, host_id, _host_fp, client_fp) = pair_two_identities().await;
    let (addr, mut events) = spawn_session_server(&host_id, client_fp).await;
    let client_cfg =
        crypto::client_tls_config(&client_id, &host_id.fingerprint()).expect("client config");
    let mut conn = ClientConn::connect(addr, client_cfg, "PC-1")
        .await
        .expect("connect");
    let HostEvent::Connected { out, .. } =
        tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("in tempo")
            .expect("evento")
    else {
        panic!("atteso Connected");
    };

    // Pressione remota: il client la applica al proprio sink e allo stato dei tasti.
    out.send(SessionMsg::Key { code: 30, value: 1 })
        .await
        .unwrap();
    let mut sink = RecordSink::default();
    let mut pressed = PressedKeys::default();
    if let SessionMsg::Key { code, value } = conn.recv().await.expect("key") {
        pressed.apply(code, value);
        sink.key(code, value).unwrap();
    } else {
        panic!("atteso Key");
    }
    assert!(pressed.set().contains(&30));
    assert_eq!(sink.0, vec![(30, 1)]);

    // Release: rilascio di tutti i tasti premuti, una sola volta ciascuno.
    out.send(SessionMsg::Release).await.unwrap();
    assert!(matches!(
        conn.recv().await.expect("release"),
        SessionMsg::Release
    ));
    release_after_release_msg(&mut sink, pressed.set());
    assert!(sink.0.contains(&(30, 0)), "il tasto premuto va rilasciato");
    pressed.clear();
    assert!(pressed.set().is_empty());
}

#[tokio::test]
async fn focus_roundtrip() {
    let (client_id, host_id, _host_fp, client_fp) = pair_two_identities().await;
    let (addr, mut events) = spawn_session_server(&host_id, client_fp).await;
    let client_cfg =
        crypto::client_tls_config(&client_id, &host_id.fingerprint()).expect("client config");
    let mut conn = ClientConn::connect(addr, client_cfg, "PC-1")
        .await
        .expect("connect");
    let HostEvent::Connected { out, .. } =
        tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("in tempo")
            .expect("evento")
    else {
        panic!("atteso Connected");
    };

    conn.send(&SessionMsg::FocusRequest)
        .await
        .expect("focus request");
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), events.recv()).await,
        Ok(Some(HostEvent::FocusRequest { .. }))
    ));
    out.send(SessionMsg::FocusGranted).await.unwrap();
    assert!(matches!(
        conn.recv().await.expect("granted"),
        SessionMsg::FocusGranted
    ));
}

#[tokio::test]
async fn client_recv_is_cancel_safe_mid_frame() {
    use tastiera_wireless::net::client::ClientConn;

    let (client_id, host_id, _host_fp, client_fp) = pair_two_identities().await;
    let (listener, _allowed, cfg) = test_server(&host_id, vec![client_fp]).await;
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        // Hello
        let _ = read_session_frame(&mut tls).await.unwrap();
        // Frame completo (Release) spedito a metà: header, pausa, corpo.
        let full = tastiera_wireless::protocol::encode_session_frame(&SessionMsg::Release).unwrap();
        let (header, body) = full.split_at(4);
        tls.write_all(header).await.unwrap();
        tls.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        tls.write_all(body).await.unwrap();
        tls.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let client_cfg =
        crypto::client_tls_config(&client_id, &host_id.fingerprint()).expect("client config");
    let mut conn = ClientConn::connect(addr, client_cfg, "PC-1")
        .await
        .expect("connect");
    // Primo tentativo cancellato a metà frame (dopo l'header): non deve
    // desincronizzare lo stream TLS.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), conn.recv())
            .await
            .is_err()
    );
    let msg = tokio::time::timeout(Duration::from_secs(2), conn.recv())
        .await
        .expect("secondo recv in tempo")
        .expect("frame valido");
    assert!(matches!(msg, SessionMsg::Release));
}
