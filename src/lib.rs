//! `tastiera_wireless` — condivide una tastiera Bluetooth del PC host
//! con altri PC di rete tramite un quadratino sempre in primo piano.
pub mod config;
/// Identità locale, certificati e pairing SPAKE2.
pub mod crypto;

/// Protocollo binario di sessione: framing, messaggi e validazione fail-closed.
pub mod protocol;
