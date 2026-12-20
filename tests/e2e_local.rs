//! Test di integrazione locale (Task 9-11): pairing reale + sessioni TLS su loopback.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use tastiera_wireless::{
    config::PairedClient,
    crypto::{self, Identity},
    net::host::{HostEvent, run_session_server},
    protocol::{SessionMsg, read_session_frame},
};
use tokio::io::AsyncWriteExt;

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
    Arc<RwLock<Vec<PairedClient>>>,
    Arc<rustls::ServerConfig>,
) {
    let allowed = Arc::new(RwLock::new(
        client_fps
            .iter()
            .enumerate()
            .map(|(i, fp)| PairedClient {
                name: format!("PC-{i}"),
                fingerprint: fp.clone(),
            })
            .collect::<Vec<_>>(),
    ));
    let shared = Arc::new(RwLock::new(client_fps));
    let cfg =
        crypto::server_tls_config_with_shared(host_id, Arc::clone(&shared)).expect("server config");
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

    let HostEvent::Connected { id, name, out } =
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
