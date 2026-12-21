//! Tabelle di traduzione per l'interfaccia (inglese di default, italiano).
//!
//! Ogni stringa visibile ha un campo in [`Strings`]; le due tabelle statiche
//! garantiscono a compile-time che le lingue abbiano la stessa forma.

use std::borrow::Cow;

use crate::config::Language;

/// Tutte le stringhe visibili dell'app. I segnaposto `{}` vengono risolti
/// con `format!` nei punti di uso.
pub struct Strings {
    pub settings: &'static str,
    pub language: &'static str,
    pub host_shares: &'static str,
    pub keyboard_configured: &'static str,
    pub detected: &'static str,
    pub not_detected: &'static str,
    pub no_keyboard: &'static str,
    pub change_keyboard: &'static str,
    pub connected_clients: &'static str,
    pub no_clients: &'static str,
    pub using_keyboard: &'static str,
    pub remove_client: &'static str,
    pub paired_clients: &'static str,
    pub no_paired: &'static str,
    pub online: &'static str,
    pub offline: &'static str,
    pub remove_paired: &'static str,
    pub pair_new: &'static str,
    pub change_role: &'static str,
    pub client_receives: &'static str,
    pub host_configured: &'static str,
    pub client_using: &'static str,
    pub client_online: &'static str,
    pub client_offline: &'static str,
    pub reconfigure_host: &'static str,
    pub no_config: &'static str,
    pub configure: &'static str,
    pub close: &'static str,
    pub quit_app: &'static str,
    pub role_question: &'static str,
    pub host_desc: &'static str,
    pub client_desc: &'static str,
    pub keyboard_question: &'static str,
    pub no_keyboards: &'static str,
    pub bluetooth_usb: &'static str,
    pub usb: &'static str,
    pub refresh: &'static str,
    pub continue_button: &'static str,
    pub pair_another: &'static str,
    pub valid_for: &'static str,
    pub code_hint: &'static str,
    pub cancel: &'static str,
    pub pairing: &'static str,
    pub paired_list: &'static str,
    pub remove: &'static str,
    pub connect_this: &'static str,
    pub code_prompt: &'static str,
    pub pair: &'static str,
    pub advanced: &'static str,
    pub host_addr: &'static str,
    pub multiple_hosts: &'static str,
    pub connect: &'static str,
    pub choose_host: &'static str,
    pub choose_client: &'static str,
    pub back: &'static str,
    pub quit: &'static str,
    pub st_unconfigured: &'static str,
    pub st_keyboard_missing: &'static str,
    pub st_host_local: &'static str,
    pub st_host_remote: &'static str,
    pub st_waiting: &'static str,
    pub st_client_active: &'static str,
    pub st_error: &'static str,
    pub widget_tooltip: &'static str,
    pub settings_title: &'static str,
    pub msg_pairing_cancelled: &'static str,
    pub msg_invalid_host_addr: &'static str,
    pub msg_no_host_waiting: &'static str,
    pub msg_discovery_failed: &'static str,
    pub msg_paired: &'static str,
}

static EN: Strings = Strings {
    settings: "Settings",
    language: "Language",
    host_shares: "This PC shares the keyboard",
    keyboard_configured: "Configured keyboard: {}",
    detected: "● detected",
    not_detected: "○ not found (connect the keyboard)",
    no_keyboard: "No keyboard configured.",
    change_keyboard: "Change keyboard",
    connected_clients: "Connected clients ({})",
    no_clients: "No client connected.",
    using_keyboard: "is using the keyboard",
    remove_client: "Remove this client",
    paired_clients: "Paired PCs ({})",
    no_paired: "No paired PC.",
    online: "● connected",
    offline: "○ not connected",
    remove_paired: "Remove this paired PC",
    pair_new: "Pair a new PC",
    change_role: "Change role",
    client_receives: "This PC receives the keyboard",
    host_configured: "Configured host: {host}",
    client_using: "● connected — using the keyboard",
    client_online: "● connected",
    client_offline: "○ not connected (auto-reconnecting)",
    reconfigure_host: "Reconfigure host",
    no_config: "No saved configuration.",
    configure: "Configure",
    close: "Close",
    quit_app: "Exit app",
    role_question: "Where do you want to share the keyboard from?",
    host_desc: "The Bluetooth keyboard stays on this PC and is shared.",
    client_desc: "Use another PC's keyboard on this network.",
    keyboard_question: "Which keyboard do you want to share?",
    no_keyboards: "No keyboard detected: connect it or press Refresh.",
    bluetooth_usb: "Bluetooth/USB",
    usb: "USB",
    refresh: "Refresh",
    continue_button: "Continue",
    pair_another: "Pair another PC",
    valid_for: "Valid for {}",
    code_hint: "On the other PC, open the app and enter this code.",
    cancel: "Cancel",
    pairing: "Pairing",
    paired_list: "Paired PCs",
    remove: "Remove",
    connect_this: "Connect this PC",
    code_prompt: "Enter the 6-digit code shown on the other PC.",
    pair: "Pair",
    advanced: "Advanced options",
    host_addr: "Host address (ip:port)",
    multiple_hosts: "Several hosts are waiting: choose which one.",
    connect: "Connect",
    choose_host: "This PC has the keyboard",
    choose_client: "This PC receives the keyboard",
    back: "Back",
    quit: "Exit",
    st_unconfigured: "Not configured",
    st_keyboard_missing: "Keyboard not found",
    st_host_local: "Typing here",
    st_host_remote: "Active on: remote PC",
    st_waiting: "Waiting",
    st_client_active: "Typing on: remote PC",
    st_error: "Not connected",
    widget_tooltip: "{} — right-click: settings",
    settings_title: "KeyShare Settings",
    msg_pairing_cancelled: "Pairing cancelled",
    msg_invalid_host_addr: "Invalid host address",
    msg_no_host_waiting: "No host waiting",
    msg_discovery_failed: "Host search failed",
    msg_paired: "PC paired",
};

static IT: Strings = Strings {
    settings: "Impostazioni",
    language: "Lingua",
    host_shares: "Questo PC condivide la tastiera",
    keyboard_configured: "Tastiera configurata: {}",
    detected: "● rilevata",
    not_detected: "○ non trovata (collega la tastiera)",
    no_keyboard: "Nessuna tastiera configurata.",
    change_keyboard: "Cambia tastiera",
    connected_clients: "Client connessi ({})",
    no_clients: "Nessun client collegato.",
    using_keyboard: "sta usando la tastiera",
    remove_client: "Rimuovi questo client",
    paired_clients: "PC accoppiati ({})",
    no_paired: "Nessun PC accoppiato.",
    online: "● connesso",
    offline: "○ non connesso",
    remove_paired: "Rimuovi questo PC accoppiato",
    pair_new: "Accoppia nuovo PC",
    change_role: "Cambia ruolo",
    client_receives: "Questo PC riceve la tastiera",
    host_configured: "Host configurato: {host}",
    client_using: "● collegato — sta usando la tastiera",
    client_online: "● collegato",
    client_offline: "○ non collegato (riconnessione automatica)",
    reconfigure_host: "Riconfigura host",
    no_config: "Nessuna configurazione salvata.",
    configure: "Configura",
    close: "Chiudi",
    quit_app: "Esci app",
    role_question: "Da dove vuoi condividere la tastiera?",
    host_desc: "La tastiera Bluetooth resta su questo PC e viene condivisa.",
    client_desc: "Usi la tastiera di un altro PC di questa rete.",
    keyboard_question: "Quale tastiera vuoi condividere?",
    no_keyboards: "Nessuna tastiera rilevata: collegala o premi Aggiorna.",
    bluetooth_usb: "Bluetooth/USB",
    usb: "USB",
    refresh: "Aggiorna",
    continue_button: "Continua",
    pair_another: "Accoppia un altro PC",
    valid_for: "Valido per {}",
    code_hint: "Sull'altro PC apri l'app e inserisci questo codice.",
    cancel: "Annulla",
    pairing: "Accoppiamento",
    paired_list: "PC accoppiati",
    remove: "Rimuovi",
    connect_this: "Collega questo PC",
    code_prompt: "Inserisci il codice a 6 cifre mostrato sull'altro PC.",
    pair: "Accoppia",
    advanced: "Opzioni avanzate",
    host_addr: "Indirizzo host (ip:porta)",
    multiple_hosts: "Più host in attesa: scegli quale.",
    connect: "Collega",
    choose_host: "Questo PC ha la tastiera",
    choose_client: "Questo PC la riceve",
    back: "Indietro",
    quit: "Esci",
    st_unconfigured: "Non configurato",
    st_keyboard_missing: "Tastiera non trovata",
    st_host_local: "Scrive qui",
    st_host_remote: "Attiva su: PC remoto",
    st_waiting: "In attesa",
    st_client_active: "Scrive su: PC remoto",
    st_error: "Non connesso",
    widget_tooltip: "{} — tasto destro: configura",
    settings_title: "Impostazioni KeyShare",
    msg_pairing_cancelled: "pairing annullato",
    msg_invalid_host_addr: "indirizzo host non valido",
    msg_no_host_waiting: "Nessun host in attesa",
    msg_discovery_failed: "ricerca host non riuscita",
    msg_paired: "PC accoppiato",
};

/// Tabelle per la lingua scelta.
pub fn strings(lang: Language) -> &'static Strings {
    match lang {
        Language::En => &EN,
        Language::It => &IT,
    }
}

/// I messaggi di stato del backend arrivano come testo italiano: qui vengono
/// tradotti al momento del rendering. I messaggi non noti restano invariati.
pub fn localize_message(msg: &str, lang: Language) -> Cow<'_, str> {
    match (msg, lang) {
        ("pairing annullato", Language::En) => Cow::Borrowed("Pairing cancelled"),
        ("indirizzo host non valido", Language::En) => Cow::Borrowed("Invalid host address"),
        ("Nessun host in attesa", Language::En) => Cow::Borrowed("No host waiting"),
        ("ricerca host non riuscita", Language::En) => Cow::Borrowed("Host search failed"),
        ("PC accoppiato", Language::En) => Cow::Borrowed("PC paired"),
        _ => Cow::Borrowed(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_translations() {
        assert_eq!(strings(Language::En).settings, "Settings");
        assert_eq!(strings(Language::It).settings, "Impostazioni");
        assert_eq!(strings(Language::En).pair_new, "Pair a new PC");
        assert_eq!(strings(Language::It).pair_new, "Accoppia nuovo PC");
        assert_eq!(strings(Language::En).no_keyboard, "No keyboard configured.");
    }

    #[test]
    fn translations_have_same_placeholders() {
        fn count(s: &str) -> usize {
            s.matches("{}").count()
        }
        let en = strings(Language::En);
        let it = strings(Language::It);
        for (a, b) in [
            (en.keyboard_configured, it.keyboard_configured),
            (en.connected_clients, it.connected_clients),
            (en.paired_clients, it.paired_clients),
            (en.host_configured, it.host_configured),
            (en.valid_for, it.valid_for),
            (en.widget_tooltip, it.widget_tooltip),
        ] {
            assert_eq!(count(a), count(b), "placeholder disallineati: {a} / {b}");
        }
    }

    #[test]
    fn backend_messages_are_localized() {
        assert_eq!(
            localize_message("Nessun host in attesa", Language::En),
            "No host waiting"
        );
        assert_eq!(
            localize_message("Nessun host in attesa", Language::It),
            "Nessun host in attesa"
        );
        assert_eq!(
            localize_message("dettaglio tecnico", Language::En),
            "dettaglio tecnico"
        );
    }
}
