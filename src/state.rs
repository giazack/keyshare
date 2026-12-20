//! Stato dei tasti premuti e macchina a stati del focus host (Task 7 e 8).
//!
//! [`PressedKeys`] traccia quali tasti sono giù sul client remoto, per poterli
//! rilasciare tutti quando il focus cambia o la connessione cade (mai lasciare tasti
//! "appesi" su un altro PC). [`HostFocus`] decide a chi appartiene la tastiera locale.

use std::collections::BTreeSet;

/// Tasti attualmente premuti (codici fisici Linux), ordinati per rilascio stabile.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PressedKeys(BTreeSet<u16>);

impl PressedKeys {
    /// Applica un evento: `value` 1 o 2 inserisce/aggiorna il tasto, 0 lo rimuove.
    /// Ogni altro valore è ignorato (fail-closed: niente stati inventati).
    pub fn apply(&mut self, code: u16, value: i32) {
        match value {
            0 => {
                self.0.remove(&code);
            }
            1 | 2 => {
                self.0.insert(code);
            }
            _ => {}
        }
    }

    /// Insieme dei tasti premuti (per `crate::inject::KeySink::release_all`).
    pub fn set(&self) -> &BTreeSet<u16> {
        &self.0
    }

    /// Svuota lo stato (usato dopo il rilascio completo).
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Vero se nessun tasto è premuto.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Esito di una richiesta di focus: a chi gratificare e a chi rilasciare (se diverso).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusOutcome {
    /// Client che ottiene il focus.
    pub grant_to: u64,
    /// Client precedente da cui prendere la tastiera (None se non c'era nessuno).
    pub release_previous: Option<u64>,
}

/// Macchina a stati del focus: un solo client attivo alla volta, o la tastiera locale.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostFocus {
    active: Option<u64>,
}

impl HostFocus {
    /// Richiesta di focus: gratifica il richiedente e segnala il precedente da
    /// rilasciare. Richieste ripetute dello stesso client non rilasciano nulla.
    pub fn request_focus(&mut self, client_id: u64) -> FocusOutcome {
        let previous = if self.active == Some(client_id) {
            None
        } else {
            self.active
        };
        self.active = Some(client_id);
        FocusOutcome {
            grant_to: client_id,
            release_previous: previous,
        }
    }

    /// La tastiera torna al PC locale: rilascia il client attivo, se ce n'era uno.
    pub fn set_local(&mut self) -> Option<u64> {
        self.active.take()
    }

    /// Un client si è disconnesso: vero se era quello attivo (in tal caso il focus
    /// torna alla tastiera locale).
    pub fn client_disconnected(&mut self, client_id: u64) -> bool {
        if self.active == Some(client_id) {
            self.active = None;
            true
        } else {
            false
        }
    }

    /// La tastiera locale è sparita (scollegata): il client attivo perde il focus e
    /// la tastiera non è più condivisibile finché non torna.
    pub fn keyboard_lost(&mut self) -> Option<u64> {
        self.active.take()
    }

    /// Client attualmente attivo (None = tastiera locale).
    pub fn active(&self) -> Option<u64> {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_press_repeat_release() {
        let mut p = PressedKeys::default();
        p.apply(42, 1);
        p.apply(42, 2);
        assert!(p.set().contains(&42));
        p.apply(42, 0);
        assert!(p.set().is_empty());
        // Valori fuori dominio ignorati: mai stati inventati.
        p.apply(7, -1);
        p.apply(7, 3);
        assert!(p.set().is_empty());
        p.clear();
        assert!(p.is_empty());
    }

    #[test]
    fn focus_requests_switch_active() {
        let mut f = HostFocus::default();
        assert_eq!(
            f.request_focus(1),
            FocusOutcome {
                grant_to: 1,
                release_previous: None
            }
        );
        assert_eq!(
            f.request_focus(2),
            FocusOutcome {
                grant_to: 2,
                release_previous: Some(1)
            }
        );
        assert_eq!(f.active(), Some(2));
    }

    #[test]
    fn repeat_same_client_no_release() {
        let mut f = HostFocus::default();
        f.request_focus(2);
        assert_eq!(
            f.request_focus(2),
            FocusOutcome {
                grant_to: 2,
                release_previous: None
            }
        );
    }

    #[test]
    fn set_local_releases_active() {
        let mut f = HostFocus::default();
        f.request_focus(2);
        assert_eq!(f.set_local(), Some(2));
        assert_eq!(f.active(), None);
        assert_eq!(f.set_local(), None);
    }

    #[test]
    fn disconnect_only_affects_active_client() {
        let mut f = HostFocus::default();
        f.request_focus(1);
        f.request_focus(2);
        assert!(
            !f.client_disconnected(1),
            "client non attivo: nessun rilascio"
        );
        assert!(f.client_disconnected(2));
        assert_eq!(f.active(), None);
    }

    #[test]
    fn keyboard_lost_releases_active_and_goes_local() {
        let mut f = HostFocus::default();
        f.request_focus(5);
        assert_eq!(f.keyboard_lost(), Some(5));
        assert_eq!(f.active(), None);
        assert_eq!(f.keyboard_lost(), None);
    }
}
