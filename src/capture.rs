//! Cattura degli eventi da un device evdev in un thread dedicato (Task 6).
//!
//! Il thread legge con `fetch_events()` in modalità non-blocking e inoltra solo gli
//! eventi `KEY` (tradotti in [`KeyEvent`]): niente RELATIVE/MISC, che non hanno
//! significato per una tastiera condivisa. `grab()` esclude gli altri reader; il
//! device viene sempre liberato (`ungrab`) all'uscita, anche in caso di errore.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use tokio::sync::mpsc::Sender;

use crate::devices::KeyboardInfo;

/// Pressione tastiera tradotta: codice fisico Linux e stato (1 press, 2 repeat, 0 release).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEvent {
    /// Codice fisico (`input-event-codes.h`).
    pub code: u16,
    /// Stato del tasto: 1 premuto, 2 ripetizione, 0 rilascio.
    pub value: i32,
}

/// Traduzione fail-closed: passa solo gli eventi `KEY`, tutto il resto è ignorato.
pub fn translate_event(ev: &evdev::InputEvent) -> Option<KeyEvent> {
    match ev.event_type() {
        evdev::EventType::KEY => Some(KeyEvent {
            code: ev.code(),
            value: ev.value(),
        }),
        _ => None,
    }
}

/// Handle della cattura: il drop ferma il thread e ne attende la fine (il poll del
/// thread è da 5 ms, quindi il drop è rapido). Niente panic se il thread è morto.
pub struct CaptureHandle {
    stop: Arc<AtomicBool>,
    joiner: Option<JoinHandle<()>>,
}

impl CaptureHandle {
    /// Chiede al thread di fermarsi (idempotente).
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        self.stop();
        if let Some(j) = self.joiner.take() {
            let _ = j.join();
        }
    }
}

/// Avvia la cattura in un thread dedicato: apre il device, lo grab, legge in
/// non-blocking e inoltra i [`KeyEvent`] su `tx`. Il thread esce quando il canale si
/// chiude, quando il device va in errore o quando [`CaptureHandle`] viene droppato.
pub fn start_capture(info: &KeyboardInfo, tx: Sender<KeyEvent>) -> std::io::Result<CaptureHandle> {
    let path = info.path.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let joiner = std::thread::Builder::new()
        .name("tw-capture".to_string())
        .spawn(move || {
            let mut dev = match evdev::Device::open(&path) {
                Ok(d) => d,
                Err(_) => return, // device sparito: il canale si chiude da solo
            };
            // Se il grab esclusivo fallisce (es. altro lettore) la cattura non
            // parte: meglio nessun tasto che doppia digitazione locale+remota.
            if dev.grab().is_err() {
                return;
            }
            let _ = dev.set_nonblocking(true);
            let mut closed = false;
            while !stop_thread.load(Ordering::SeqCst) && !closed {
                // I chiavi sono raccolte in un vec: il iterator di `fetch_events`
                // tiene `dev` borrowato, quindi ungrab/send vanno fuori dal match.
                let keys: Vec<KeyEvent> = match dev.fetch_events() {
                    Ok(events) => events.filter_map(|ev| translate_event(&ev)).collect(),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break, // device rimosso o errore fatale
                };
                for key in keys {
                    // Se il ricevitore ha chiuso, la cattura non ha più senso.
                    if tx.blocking_send(key).is_err() {
                        closed = true;
                        break;
                    }
                }
            }
            let _ = dev.ungrab();
        })?;
    Ok(CaptureHandle {
        stop,
        joiner: Some(joiner),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use evdev::{EventType, InputEvent};

    #[test]
    fn only_key_events_pass() {
        let key = InputEvent::new(EventType::KEY.0, 30, 1);
        assert_eq!(translate_event(&key), Some(KeyEvent { code: 30, value: 1 }));
        let rel = InputEvent::new(EventType::RELATIVE.0, 0, 1);
        assert_eq!(translate_event(&rel), None);
        let msc = InputEvent::new(EventType::MISC.0, 0x150, 1);
        assert_eq!(translate_event(&msc), None);
    }

    #[tokio::test]
    async fn start_capture_on_missing_device_closes_channel() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let info = KeyboardInfo {
            path: std::path::PathBuf::from("/dev/input/definitely-not-here"),
            name: "nope".into(),
            vendor: 0,
            product: 0,
        };
        let handle = start_capture(&info, tx).expect("thread avviato");
        // Il thread non trova il device: esce e chiude il canale.
        assert!(rx.recv().await.is_none());
        drop(handle); // drop senza panic anche se il thread è già morto
    }
}
