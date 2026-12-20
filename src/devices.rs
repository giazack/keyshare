//! Enumerazione tastiere e matching con la config salvata (Task 6 del piano).
//!
//! SECURITY: i nomi dei device sono input del sistema (non del peer) ma vengono
//! mostrati in UI: la policy dei nomi di `crate::config` resta l'unica fonte per i
//! nomi peer; qui i path non escono mai dal processo e non vengono mai loggati.

use std::path::PathBuf;

use evdev::KeyCode;

use crate::config::SavedDevice;

/// Tastiera rilevata: path evdev, nome, vendor e product (per il matching).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboardInfo {
    /// Path del device evdev (es. `/dev/input/event14`). Mai salvato in config.
    pub path: PathBuf,
    /// Nome dichiarato dal driver (es. "Keyboard K780 Keyboard").
    pub name: String,
    /// Vendor USB/bus.
    pub vendor: u16,
    /// Product USB/bus.
    pub product: u16,
}

/// Suggerimenti che escludono un device dal ruolo di tastiera condivisa: sono
/// sottogiri/bottoni/specchi, non tastiere (i test del piano li coprono).
const NON_KEYBOARD_HINTS: &[&str] = &[
    "power button",
    "video bus",
    "sleep button",
    "mouse",
    "touchpad",
    "trackpoint",
    "headset",
    "headphone",
    "audio",
    "hdmi",
    "display",
    "consumer control",
    "system control",
    "dock",
    "wlan",
    "wifi",
    "bluetooth",
    "camera",
    "webcam",
    "joystick",
    "gamepad",
    "scanner",
    "tablet",
    "monitors",
];

/// Una tastiera condivisibile DEVE avere i tasti di digitazione E non deve essere
/// uno dei sottogiri/bottoni esclusi. `has_typing_keys` viene calcolatore da
/// [`list_keyboards`] sul keymap reale del device.
pub fn looks_like_keyboard(name: &str, has_typing_keys: bool) -> bool {
    if !has_typing_keys {
        return false;
    }
    let lower = name.to_lowercase();
    !NON_KEYBOARD_HINTS.iter().any(|hint| lower.contains(hint))
}

/// Le quattro chiavi che distinguono una tastiera da un sottomultiplo di eventi.
fn has_typing_keys(device: &evdev::Device) -> bool {
    let Some(keys) = device.supported_keys() else {
        return false;
    };
    [
        KeyCode::KEY_A,
        KeyCode::KEY_Z,
        KeyCode::KEY_SPACE,
        KeyCode::KEY_ENTER,
    ]
    .iter()
    .all(|k| keys.contains(*k))
}

/// Tastiere attualmente rilevate: enumera i device evdev, tiene solo quelli che
/// sembrano tastiere, ordinati per nome (UI stabile tra le run).
pub fn list_keyboards() -> Vec<KeyboardInfo> {
    let mut out = Vec::new();
    for (path, device) in evdev::enumerate() {
        let name = device.name().unwrap_or("").to_string();
        let id = device.input_id();
        if !looks_like_keyboard(&name, has_typing_keys(&device)) {
            continue;
        }
        out.push(KeyboardInfo {
            path,
            name,
            vendor: id.vendor(),
            product: id.product(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Matching della tastiera salvata: prima identità esatta (nome+vendor+product),
/// poi solo il nome, poi solo vendor+product. Il path NON è un criterio (cambia
/// al riavvio/ricollegamento).
pub fn match_saved(list: &[KeyboardInfo], saved: &SavedDevice) -> Option<KeyboardInfo> {
    list.iter()
        .find(|k| k.name == saved.name && k.vendor == saved.vendor && k.product == saved.product)
        .or_else(|| list.iter().find(|k| k.name == saved.name))
        .or_else(|| {
            list.iter()
                .find(|k| k.vendor == saved.vendor && k.product == saved.product)
        })
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(name: &str, vendor: u16, product: u16) -> KeyboardInfo {
        KeyboardInfo {
            path: PathBuf::from("/dev/input/eventX"),
            name: name.to_string(),
            vendor,
            product,
        }
    }

    #[test]
    fn filters_non_keyboards() {
        assert!(looks_like_keyboard("Keyboard K780 Keyboard", true));
        assert!(!looks_like_keyboard("Power Button", true));
        assert!(!looks_like_keyboard("Video Bus", true));
        assert!(!looks_like_keyboard("Sleep Button", true));
        assert!(!looks_like_keyboard("Logitech USB Optical Mouse", false));
        // Senha tasti di digitazione non è una tastiera condivisibile.
        assert!(!looks_like_keyboard("Keyboard K780 Keyboard", false));
    }

    #[test]
    fn match_prefers_name_vendor_product_then_name() {
        let list = vec![
            info("Other Keyboard", 0x046d, 0xc52b),
            info("Keyboard K780 Keyboard", 0x046d, 0xc52b),
            info("Keyboard K780 Keyboard", 0x0926, 0x3333), // stesso nome, vendor diverso
        ];
        let saved = SavedDevice {
            name: "Keyboard K780 Keyboard".into(),
            vendor: 0x046d,
            product: 0xc52b,
        };
        let m = match_saved(&list, &saved).expect("match esatto");
        assert_eq!((m.vendor, m.product), (0x046d, 0xc52b));

        // Vendor/product cambiati ma stesso nome: fallback sul nome.
        let saved2 = SavedDevice {
            name: "Keyboard K780 Keyboard".into(),
            vendor: 0xffff,
            product: 0x0001,
        };
        let m2 = match_saved(&list, &saved2).expect("match per nome");
        assert_eq!(m2.name, "Keyboard K780 Keyboard");

        // Nome cambiato ma stesso hardware: fallback su vendor+product.
        let saved3 = SavedDevice {
            name: "Tastiera nuova".into(),
            vendor: 0x046d,
            product: 0xc52b,
        };
        let m3 = match_saved(&list, &saved3).expect("match per id");
        assert_eq!((m3.vendor, m3.product), (0x046d, 0xc52b));

        assert!(match_saved(&[], &saved).is_none());
    }
}
