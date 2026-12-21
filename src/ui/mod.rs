//! Interfaccia: tema, wizard di configurazione, quadratino e schermate (Task 13-14).

pub mod i18n;
pub mod setup;
pub mod theme;
pub mod widget;

use egui::Color32;

use crate::backend::{HostCandidate, StatusSnapshot};
use crate::config::{Language, Role, SavedDevice};
use crate::devices::KeyboardInfo;

/// Schermata mostrata dal wizard (o il quadratino).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Screen {
    /// Impostazioni: stato attuale, tastiera, client collegati/accoppiati.
    Settings,
    /// Scelta del ruolo (host/client).
    RoleChoice,
    /// Scelta della tastiera da condividere.
    KeyboardChoice,
    /// Host: codice di pairing e PC accoppiati.
    HostPairing,
    /// Host: gestione dei PC accoppiati.
    HostManage,
    /// Client: inserimento del codice.
    ClientPair,
    /// Solo il quadratino (nessuna finestra di setup).
    #[default]
    Widget,
}

/// Azioni del wizard tradotte in comandi backend dalla UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupAction {
    /// "Questo PC ha la tastiera".
    ChooseHost,
    /// "Questo PC la riceve".
    ChooseClient,
    /// Tastiera scelta nella lista.
    SelectDevice(SavedDevice),
    /// Riscanifica le tastiere.
    Refresh,
    /// Conferma della scelta.
    Continue,
    /// Genera un nuovo codice di pairing.
    PairNew,
    /// Annulla il pairing in corso.
    CancelPair,
    /// Rimuove un PC accoppiato.
    RemoveClient(String),
    /// Accoppia verso un host con il codice indicato.
    PairClient {
        code: String,
        host_addr: Option<String>,
    },
    /// Torna indietro.
    Back,
    /// Chiude solo la finestra di configurazione (torna al quadratino).
    Quit,
    /// Termina tutta l'app (chiude anche il quadratino).
    QuitApp,
    /// Dalle impostazioni: torna alla scelta del ruolo (cambio ruolo).
    ChangeRole,
    /// Dalle impostazioni: apre la scelta della tastiera.
    OpenKeyboardChoice,
    /// Dalle impostazioni: apre la schermata di pairing host.
    OpenHostPairing,
    /// Dalle impostazioni: apre la schermata di pairing client.
    OpenClientPair,
    /// Cambia la lingua dell'interfaccia (salvata da `App`).
    SetLanguage(Language),
}

/// Modello del wizard: stato che la UI leggiuca e aggiorna dagli eventi backend.
#[derive(Debug, Clone, Default)]
pub struct SetupModel {
    /// Tastiere rilevate (schermata di scelta).
    pub keyboards: Vec<KeyboardInfo>,
    /// Tastiera selezionata nella lista.
    pub selected: Option<SavedDevice>,
    /// Codice di pairing attivo (host).
    pub code: Option<String>,
    /// Secondi residui del codice.
    pub code_remaining_secs: u64,
    /// PC accoppiati (host).
    pub paired_clients: Vec<crate::config::PairedClient>,
    /// Host trovati dal discovery (client), con IP sorgente per il pairing.
    pub hosts: Vec<HostCandidate>,
    /// Codice inserito dal client.
    pub code_input: String,
    /// Sezione opzioni avanzate aperta.
    pub advanced_open: bool,
    /// Indirizzo host forzato (opzioni avanzate).
    pub advanced_addr: String,
    /// Operazione in corso (spinner).
    pub busy: bool,
    /// Messaggio da mostrare.
    pub message: Option<String>,
    /// Configurazione già completata (decide tra "Indietro" e "Esci").
    pub configured: bool,
    /// Ruolo configurato (None = non configurato).
    pub role: Option<Role>,
    /// Tastiera salvata in configurazione (host).
    pub shared_keyboard: Option<SavedDevice>,
    /// La tastiera condivisa è attualmente rilevata dal sistema.
    pub host_keyboard_found: bool,
    /// Nome dell'host configurato (client).
    pub host_name: Option<String>,
    /// Client attualmente connessi all'host (nomi, allineati a `connected_fps`).
    pub connected_clients: Vec<String>,
    /// Fingerprint dei client connessi (stesso ordine di `connected_clients`).
    pub connected_fps: Vec<String>,
    /// Client che in questo momento ha il focus della tastiera.
    pub focus_client: Option<String>,
    /// Client connesso all'host.
    pub client_online: bool,
    /// Client con il focus della tastiera.
    pub client_active: bool,
}

/// Codice di pairing valido: esattamente 6 cifre ASCII (mai trim/Unicode).
pub fn is_valid_code(s: &str) -> bool {
    s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Countdown `m:ss` (es. 119 -> "1:59").
pub fn format_countdown(secs: u64) -> String {
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// Colore del quadratino in base allo stato.
pub fn status_widget_color(status: &StatusSnapshot) -> Color32 {
    match status {
        StatusSnapshot::Unconfigured | StatusSnapshot::HostWaitingDevice => theme::INACTIVE,
        StatusSnapshot::HostLocal => theme::ACCENT,
        StatusSnapshot::HostRemote { .. } => theme::REMOTE,
        StatusSnapshot::ClientConnecting | StatusSnapshot::ClientIdle { .. } => theme::INACTIVE,
        StatusSnapshot::ClientActive => theme::ACTIVE,
        StatusSnapshot::ClientError(_) => theme::DANGER,
    }
}

/// Testo del tooltip del quadratino nella lingua scelta (senza dati sensibili).
pub fn status_tooltip(status: &StatusSnapshot, lang: Language) -> &'static str {
    let s = i18n::strings(lang);
    match status {
        StatusSnapshot::Unconfigured => s.st_unconfigured,
        StatusSnapshot::HostWaitingDevice => s.st_keyboard_missing,
        StatusSnapshot::HostLocal => s.st_host_local,
        StatusSnapshot::HostRemote { .. } => s.st_host_remote,
        StatusSnapshot::ClientConnecting | StatusSnapshot::ClientIdle { .. } => s.st_waiting,
        StatusSnapshot::ClientActive => s.st_client_active,
        StatusSnapshot::ClientError(_) => s.st_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_validation() {
        assert!(is_valid_code("012345"));
        assert!(!is_valid_code("12345"));
        assert!(!is_valid_code("12a456"));
        assert!(!is_valid_code("1234567"));
        assert!(!is_valid_code(" 12345"));
    }

    #[test]
    fn countdown_format() {
        assert_eq!(format_countdown(119), "1:59");
        assert_eq!(format_countdown(0), "0:00");
        assert_eq!(format_countdown(60), "1:00");
        assert_eq!(format_countdown(9), "0:09");
    }

    #[test]
    fn widget_colors_by_status() {
        assert_eq!(
            status_widget_color(&StatusSnapshot::HostLocal),
            theme::ACCENT
        );
        assert_eq!(
            status_widget_color(&StatusSnapshot::HostRemote {
                client: "PC".into()
            }),
            theme::REMOTE
        );
        assert_eq!(
            status_widget_color(&StatusSnapshot::ClientActive),
            theme::ACTIVE
        );
        assert_eq!(
            status_widget_color(&StatusSnapshot::ClientIdle { host: "H".into() }),
            theme::INACTIVE
        );
        assert_eq!(
            status_widget_color(&StatusSnapshot::ClientConnecting),
            theme::INACTIVE
        );
        assert_eq!(
            status_widget_color(&StatusSnapshot::ClientError("x".into())),
            theme::DANGER
        );
        assert_eq!(
            status_widget_color(&StatusSnapshot::HostWaitingDevice),
            theme::INACTIVE
        );
    }

    #[test]
    fn tooltip_is_static_text() {
        assert!(!status_tooltip(&StatusSnapshot::HostLocal, Language::En).is_empty());
        assert!(
            !status_tooltip(
                &StatusSnapshot::ClientError("dettaglio".into()),
                Language::En
            )
            .contains("dettaglio")
        );
    }

    #[test]
    fn status_tooltip_uses_selected_language() {
        assert_eq!(
            status_tooltip(&StatusSnapshot::HostLocal, Language::En),
            "Typing here"
        );
        assert_eq!(
            status_tooltip(&StatusSnapshot::HostLocal, Language::It),
            "Scrive qui"
        );
    }
}
