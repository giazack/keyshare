//! `tastiera_wireless` — condivide una tastiera Bluetooth del PC host
//! con altri PC di rete tramite un quadratino sempre in primo piano.
pub mod config;
/// Identità locale, certificati e pairing SPAKE2.
pub mod crypto;

/// Discovery UDP degli host: richiesta TW1-DISCOVER, risposta JSON con il pin host.
pub mod discovery;

/// Cattura evdev degli eventi tastiera in un thread dedicato.
pub mod capture;
/// Enumerazione tastiere e matching con la config salvata.
pub mod devices;

/// Iniezione eventi tastiera su uinput virtuale.
pub mod inject;
/// Stato tasti premuti e macchina a stati del focus host.
pub mod state;

/// Rete: server di sessione, pairing e client TLS.
pub mod net;

/// Backend: runtime, orchestrazione host/client e comandi UI.
pub mod backend;

/// Protocollo binario di sessione: framing, messaggi e validazione fail-closed.
pub mod protocol;

/// UI: tema, wizard di configurazione e quadratino (Task 13-14).
pub mod ui;

/// App eframe: due viewport e traduzione comandi/eventi (Task 14).
pub mod app;
