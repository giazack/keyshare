//! Iniezione degli eventi tastiera su un device uinput virtuale (Task 7).
//!
//! `KeySink` è l'interfaccia usata dal backend (Task 12): `UinputKeyboard` è
//! l'implementazione reale, un sink finto nei test rende la logica verificabile senza
//! `/dev/uinput`. Ogni pressione è seguita da un `SYN_REPORT`, così il kernel non vede
//! mai eventi parziali.

use std::collections::BTreeSet;
use std::io;

use evdev::uinput::VirtualDevice;
use evdev::{AttributeSet, EventType, InputEvent, KeyCode};

/// Nome del device virtuale mostrato nel sistema.
const VIRTUAL_NAME: &str = "Tastiera Wireless Virtual";

/// Destinatario degli eventi tastiera: implementato da `UinputKeyboard` (reale) e dai
/// fake dei test. `Send` per poter vivere nel task del backend.
pub trait KeySink: Send {
    /// Invia un evento: `value` 1 press, 2 repeat, 0 release.
    fn key(&mut self, code: u16, value: i32) -> io::Result<()>;

    /// Rilascia tutti i tasti premuti (default: un evento per tasto, così un sink
    /// semplice resta corretto; `UinputKeyboard` fa un'unica emissione con SYN).
    fn release_all(&mut self, pressed: &BTreeSet<u16>) -> io::Result<()> {
        for &code in pressed {
            self.key(code, 0)?;
        }
        Ok(())
    }
}

/// Tastiera virtuale uinput: crea il device alla costruzione (richiede `/dev/uinput`
/// e i permessi del gruppo `input`, vedi `packaging/60-tastiera-wireless.rules`).
pub struct UinputKeyboard {
    dev: VirtualDevice,
}

impl UinputKeyboard {
    /// Crea il device virtuale con i tasti standard `1..=248` più i tasti
    /// multimediali `0x160..=0x18f` (volume, mute, play/pause, brightness).
    pub fn new() -> io::Result<Self> {
        let mut keys = AttributeSet::<KeyCode>::new();
        for code in 1..=248u16 {
            keys.insert(KeyCode::new(code));
        }
        for code in 0x160..=0x18fu16 {
            keys.insert(KeyCode::new(code));
        }
        let dev = VirtualDevice::builder()?
            .name(VIRTUAL_NAME)
            .with_keys(&keys)?
            .build()?;
        Ok(Self { dev })
    }
}

impl KeySink for UinputKeyboard {
    fn key(&mut self, code: u16, value: i32) -> io::Result<()> {
        self.dev.emit(&[
            InputEvent::new(EventType::KEY.0, code, value),
            InputEvent::new(EventType::SYNCHRONIZATION.0, 0, 0),
        ])
    }

    fn release_all(&mut self, pressed: &BTreeSet<u16>) -> io::Result<()> {
        let mut events: Vec<InputEvent> = pressed
            .iter()
            .map(|&c| InputEvent::new(EventType::KEY.0, c, 0))
            .collect();
        events.push(InputEvent::new(EventType::SYNCHRONIZATION.0, 0, 0));
        self.dev.emit(&events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sink finto per i test della logica (nessun `/dev/uinput` richiesto).
    #[derive(Default)]
    struct FakeSink {
        events: Vec<(u16, i32)>,
    }

    impl KeySink for FakeSink {
        fn key(&mut self, code: u16, value: i32) -> io::Result<()> {
            self.events.push((code, value));
            Ok(())
        }

        fn release_all(&mut self, pressed: &BTreeSet<u16>) -> io::Result<()> {
            for &code in pressed {
                self.key(code, 0)?;
            }
            let _ = self.key(0, 0); // SYN_REPORT simulato: evento di sincronizzazione
            Ok(())
        }
    }

    #[test]
    fn release_all_releases_each_pressed_key_once() {
        let mut s = FakeSink::default();
        let pressed = BTreeSet::from([42u16, 57]);
        s.release_all(&pressed).unwrap();
        let releases = s
            .events
            .iter()
            .filter(|(c, v)| *v == 0 && (*c == 42 || *c == 57))
            .count();
        assert_eq!(releases, 2, "ogni tasto premuto va rilasciato una volta");
    }

    #[test]
    #[ignore = "richiede /dev/uinput accessibile"]
    fn uinput_device_created() {
        assert!(UinputKeyboard::new().is_ok());
    }
}
