//! App eframe: quadratino sempre in primo piano + wizard di configurazione.
//!
//! Due viewport: il root 64×64 trasparente con il quadratino, e una finestra
//! di setup 520×640 mostrata finché la configurazione non è completata (o quando
//! l'utente apre il menu del quadratino). Il backend gira su un thread proprio e
//! sveglia la UI con `request_repaint` a ogni evento.

use std::time::{Duration, Instant};

use eframe::egui;

use crate::backend::{Backend, BackendEvent, StatusSnapshot, UiCommand};
use crate::config::{
    Config, Language, Role, WidgetPosition, load_config, load_language, load_widget_position,
    save_language, save_widget_position,
};
use crate::devices::list_keyboards;
use crate::ui::i18n;
use crate::ui::widget::WidgetAction;
use crate::ui::{Screen, SetupAction, SetupModel, setup, theme, widget};
use tracing::warn;

/// Debounce del salvataggio: durante il drag non scriviamo a ogni frame.
const POSITION_SAVE_DEBOUNCE_MS: u64 = 500;

/// Il quadratino è visibile solo quando non c'è una schermata di setup aperta.
fn widget_visible_for(screen: &Screen) -> bool {
    matches!(screen, Screen::Widget)
}

/// Quando l'utente chiude la finestra del wizard con la X, si torna al
/// quadratino invece di lasciare la schermata bloccata.
fn apply_close_request(close_requested: bool, screen: &mut Screen) {
    if close_requested {
        *screen = Screen::Widget;
    }
}

/// Rettangolo di un monitor in pixel fisici: usato per decidere se una
/// posizione salvata è ancora visibile dopo un cambio di monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MonitorRect {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

impl MonitorRect {
    /// Bordo sinistro/inferiore inclusivo, destro/superiore esclusivo.
    fn contains(&self, pos: (i32, i32)) -> bool {
        let right = self.x.saturating_add(self.width);
        let bottom = self.y.saturating_add(self.height);
        pos.0 >= self.x && pos.0 < right && pos.1 >= self.y && pos.1 < bottom
    }
}

/// Vero se la posizione cade dentro almeno uno dei monitor correnti.
fn is_position_visible(pos: (i32, i32), monitors: &[MonitorRect]) -> bool {
    monitors.iter().any(|m| m.contains(pos))
}

/// Stato iniziale derivato dalla config salvata (Uguale a `backend::status_from_config`).
fn initial_status(config: &Config) -> StatusSnapshot {
    match config.role {
        None => StatusSnapshot::Unconfigured,
        Some(Role::Host) => StatusSnapshot::HostWaitingDevice,
        Some(Role::Client) => StatusSnapshot::ClientConnecting,
    }
}

/// Applicazione eframe (Task 14).
pub struct App {
    backend: Backend,
    screen: Screen,
    model: SetupModel,
    status: StatusSnapshot,
    /// Scadenza del codice di pairing ricevuta dal backend.
    code_deadline: Option<Instant>,
    /// Ruolo salvato, usato per decidere dove tornare dopo il wizard.
    role: Option<Role>,
    /// Posizione iniziale già impostata (una sola volta, per non bloccare il drag).
    positioned: bool,
    /// Posizione letta all'avvio, usata al primo frame.
    saved_position: Option<WidgetPosition>,
    /// Ultima posizione scritta su disco.
    last_saved: Option<WidgetPosition>,
    /// Cambio in attesa di debounce: (posizione, istante dell'ultimo cambio).
    pending_position: Option<(WidgetPosition, Instant)>,
    /// Lingua scelta dall'utente, salvata in `language.json`.
    language: Language,
    /// Livello "sempre in primo piano" riapplicato dopo il primo frame.
    window_level_applied: bool,
}

impl App {
    /// Crea l'app: tema, backend con wake, schermata iniziale dalla config.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let backend = Backend::spawn(move || ctx.request_repaint());

        let config = load_config().unwrap_or_default();
        let saved_position = load_widget_position();
        let language = load_language();
        let role = config.role;
        let screen = match &role {
            None => Screen::RoleChoice,
            Some(Role::Host) => Screen::Widget,
            Some(Role::Client) if config.host_fingerprint.is_none() => Screen::ClientPair,
            Some(Role::Client) => Screen::Widget,
        };
        let status = initial_status(&config);
        let model = SetupModel {
            paired_clients: config.paired_clients.clone(),
            configured: role.is_some(),
            role,
            shared_keyboard: config.shared_keyboard.clone(),
            host_keyboard_found: matches!(
                status,
                StatusSnapshot::HostLocal | StatusSnapshot::HostRemote { .. }
            ),
            host_name: config.host_name.clone(),
            ..Default::default()
        };

        Self {
            backend,
            screen,
            model,
            status,
            code_deadline: None,
            role,
            positioned: false,
            saved_position,
            last_saved: saved_position,
            pending_position: None,
            language,
            window_level_applied: false,
        }
    }

    /// Drena gli eventi del backend aggiornando modello e schermata.
    fn drain_events(&mut self) {
        for ev in self.backend.poll_events() {
            match ev {
                BackendEvent::Status(s) => {
                    self.model.host_keyboard_found = matches!(
                        s,
                        StatusSnapshot::HostLocal | StatusSnapshot::HostRemote { .. }
                    );
                    self.model.client_online = matches!(
                        s,
                        StatusSnapshot::ClientIdle { .. } | StatusSnapshot::ClientActive
                    );
                    self.model.client_active = matches!(s, StatusSnapshot::ClientActive);
                    self.status = s;
                }
                BackendEvent::HostClients {
                    connected,
                    connected_fps,
                    focus,
                } => {
                    self.model.connected_clients = connected;
                    self.model.connected_fps = connected_fps;
                    self.model.focus_client = focus;
                }
                BackendEvent::PairingCode { code, expires_at } => {
                    self.model.code = Some(code);
                    self.code_deadline = Some(expires_at);
                    self.model.message = None;
                    self.screen = Screen::HostPairing;
                }
                BackendEvent::PairingFinished { ok, message } => {
                    self.model.busy = false;
                    self.model.message = Some(message);
                    if ok {
                        self.model.code = None;
                        self.code_deadline = None;
                        if self.role == Some(Role::Client) {
                            self.screen = Screen::Widget;
                        }
                    }
                }
                BackendEvent::PairedClients(list) => self.model.paired_clients = list,
                BackendEvent::HostsFound(hosts) => self.model.hosts = hosts,
            }
        }
    }

    /// Aggiorna il countdown del codice monouso.
    fn tick_countdown(&mut self) {
        let Some(deadline) = self.code_deadline else {
            return;
        };
        let left = deadline.saturating_duration_since(Instant::now()).as_secs();
        self.model.code_remaining_secs = left;
        if left == 0 {
            self.model.code = None;
            self.code_deadline = None;
        }
    }

    /// Traduce un'azione del wizard in comandi backend / cambi di schermata.
    fn handle_setup_action(&mut self, action: SetupAction, ctx: &egui::Context) {
        match action {
            SetupAction::ChooseHost => {
                self.role = Some(Role::Host);
                self.model.role = Some(Role::Host);
                self.model.keyboards = list_keyboards();
                self.screen = Screen::KeyboardChoice;
            }
            SetupAction::ChooseClient => {
                self.role = Some(Role::Client);
                self.model.role = Some(Role::Client);
                self.screen = Screen::ClientPair;
                self.backend.send(UiCommand::StartClient);
            }
            SetupAction::SelectDevice(device) => self.model.selected = Some(device),
            SetupAction::Refresh => self.model.keyboards = list_keyboards(),
            SetupAction::Continue => {
                if let Some(device) = self.model.selected.clone() {
                    self.role = Some(Role::Host);
                    self.model.role = Some(Role::Host);
                    self.model.shared_keyboard = Some(device.clone());
                    self.backend.send(UiCommand::StartHost { device });
                    self.screen = Screen::HostPairing;
                    self.backend.send(UiCommand::PairNewClient);
                }
            }
            SetupAction::PairNew => {
                self.screen = Screen::HostPairing;
                self.backend.send(UiCommand::PairNewClient);
            }
            SetupAction::CancelPair => {
                self.model.code = None;
                self.code_deadline = None;
                self.backend.send(UiCommand::CancelPairing);
            }
            SetupAction::RemoveClient(fingerprint) => {
                self.backend.send(UiCommand::RemoveClient { fingerprint });
            }
            SetupAction::PairClient { code, host_addr } => {
                self.model.busy = true;
                self.model.message = None;
                self.backend.send(UiCommand::PairClient { code, host_addr });
            }
            SetupAction::Back => {
                self.screen = match self.screen {
                    // Dalla scelta tastiera si torna alle impostazioni se già configurato.
                    Screen::KeyboardChoice if self.role.is_some() => Screen::Settings,
                    _ if self.role.is_none() => Screen::RoleChoice,
                    _ => Screen::Widget,
                };
            }
            SetupAction::ChangeRole => self.screen = Screen::RoleChoice,
            SetupAction::OpenKeyboardChoice => {
                self.model.keyboards = list_keyboards();
                self.screen = Screen::KeyboardChoice;
            }
            SetupAction::OpenHostPairing => {
                self.screen = Screen::HostPairing;
                self.backend.send(UiCommand::PairNewClient);
            }
            SetupAction::OpenClientPair => self.screen = Screen::ClientPair,
            SetupAction::Quit => {
                // Chiude solo la finestra di configurazione: torna al quadratino.
                // Cambiare screen è essenziale: altrimenti il frame dopo il wizard
                // verrebbe ricreato da `show_viewport_immediate`.
                self.screen = Screen::Widget;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            SetupAction::QuitApp => {
                // Chiudere il viewport root termina eframe e tutte le finestre.
                ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close);
            }
            SetupAction::SetLanguage(lang) => {
                self.language = lang;
                if let Err(e) = save_language(lang) {
                    warn!(%e, "lingua non salvata");
                }
            }
        }
    }

    /// Traduce un clic sul quadratino.
    fn handle_widget_action(&mut self, action: WidgetAction, _ctx: &egui::Context) {
        match action {
            WidgetAction::Click => self.backend.send(UiCommand::ClickWidget),
            WidgetAction::Configure => {
                // Tasto destro: apre le Impostazioni con lo stato attuale.
                self.screen = Screen::Settings;
            }
        }
    }
}

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        // Trasparente: il viewport root ospita il quadratino (senza sfondo
        // dietro gli angoli arrotondati) e il wizard disegna la propria
        // finestra; evita il quadrato scuro residuo quando il wizard è aperto.
        [0.0, 0.0, 0.0, 0.0]
    }

    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        let Some(window) = frame.winit_window() else {
            return;
        };
        let was_positioned = self.positioned;

        if !self.positioned {
            // Monitor correnti in pixel fisici, con il loro scale factor.
            let monitors: Vec<(MonitorRect, f64)> = window
                .available_monitors()
                .map(|m| {
                    let p = m.position();
                    let s = m.size();
                    (
                        MonitorRect {
                            x: p.x,
                            y: p.y,
                            width: s.width as i32,
                            height: s.height as i32,
                        },
                        m.scale_factor(),
                    )
                })
                .collect();
            let rects: Vec<MonitorRect> = monitors.iter().map(|(r, _)| *r).collect();

            // Ripristina la posizione salvata solo se è ancora visibile: un
            // monitor staccato non deve lasciare il quadratino fuori schermo.
            let restored = self
                .saved_position
                .filter(|p| p.is_valid())
                .filter(|p| is_position_visible((p.x, p.y), &rects))
                .and_then(|pos| {
                    monitors
                        .iter()
                        .find(|(r, _)| r.contains((pos.x, pos.y)))
                        .map(|(_, scale)| {
                            egui::pos2(pos.x as f32 / *scale as f32, pos.y as f32 / *scale as f32)
                        })
                });

            if let Some(pos) = restored {
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
            } else {
                // Fallback storico: alto a destra del monitor corrente.
                let pos = window.current_monitor().map(|monitor| {
                    let size = monitor.size();
                    let scale = monitor.scale_factor();
                    let width = 64.0_f64 / scale;
                    egui::pos2((size.width as f64 / scale - width - 8.0) as f32, 8.0)
                });
                if let Some(pos) = pos {
                    ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
                }
            }
            self.positioned = true;
        }

        // Il livello richiesto alla creazione può essere ignorato prima del map
        // (osservato con KWin/X11): lo riapplichiamo al frame successivo.
        if was_positioned && !self.window_level_applied {
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                egui::WindowLevel::AlwaysOnTop,
            ));
            self.window_level_applied = true;
        }

        // Sorveglianza posizione: salva dopo che il movimento si è fermato, non
        // a ogni frame del drag. Su Wayland `outer_position()` può fallire: in
        // quel caso non salvare nulla.
        let Ok(phys) = window.outer_position() else {
            return;
        };
        let cur = WidgetPosition {
            x: phys.x,
            y: phys.y,
        };
        if !cur.is_valid() {
            return;
        }
        if Some(cur) == self.last_saved {
            self.pending_position = None;
            return;
        }
        match self.pending_position {
            None => self.pending_position = Some((cur, Instant::now())),
            Some((pending, _)) if pending != cur => {
                self.pending_position = Some((cur, Instant::now()));
            }
            Some((_, since))
                if since.elapsed() >= Duration::from_millis(POSITION_SAVE_DEBOUNCE_MS) =>
            {
                if let Err(e) = save_widget_position(cur) {
                    warn!(%e, "posizione del quadratino non salvata");
                }
                self.last_saved = Some(cur);
                self.pending_position = None;
            }
            Some(_) => {}
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_events();
        self.tick_countdown();
        ctx.request_repaint_after(Duration::from_millis(200));

        // NON nascondere mai il viewport root: se nascosto, eframe smette di
        // chiamare `ui` e il viewport del wizard non verrebbe più creato.
        let show_widget = widget_visible_for(&self.screen);

        if !show_widget {
            let id = egui::ViewportId::from_hash_of("keyshare-setup");
            let this = &mut *self;
            let title = i18n::strings(this.language).settings_title.to_string();
            let builder = egui::ViewportBuilder::default()
                .with_title(title)
                .with_inner_size([520.0, 640.0])
                .with_resizable(false);
            ctx.show_viewport_immediate(id, builder, |ui, _class| {
                let close_requested = ui.input(|i| i.viewport().close_requested());
                apply_close_request(close_requested, &mut this.screen);
                if close_requested {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
                // L'Ui del viewport è grezza: senza un pannello i controlli si
                // accatastano in alto a sinistra senza margini né sfondo.
                egui::CentralPanel::default().show(ui, |ui| {
                    if let Some(action) =
                        setup::show(ui, &mut this.screen, &mut this.model, this.language)
                    {
                        this.handle_setup_action(action, ui.ctx());
                    }
                });
            });
        } else if show_widget && let Some(action) = widget::show(ui, &self.status, self.language) {
            self.handle_widget_action(action, &ctx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widget_hidden_while_wizard_is_open() {
        assert!(!widget_visible_for(&Screen::RoleChoice));
        assert!(!widget_visible_for(&Screen::ClientPair));
        assert!(widget_visible_for(&Screen::Widget));
    }

    #[test]
    fn closing_settings_window_returns_to_widget() {
        let mut s = Screen::Settings;
        apply_close_request(false, &mut s);
        assert_eq!(s, Screen::Settings);

        apply_close_request(true, &mut s);
        assert_eq!(s, Screen::Widget);

        let mut s = Screen::RoleChoice;
        apply_close_request(false, &mut s);
        assert_eq!(s, Screen::RoleChoice);
    }

    #[test]
    fn saved_position_visible_inside_a_monitor() {
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(is_position_visible((1500, 900), &monitors));
        assert!(is_position_visible((0, 0), &monitors));
    }

    #[test]
    fn saved_position_visible_on_second_monitor() {
        let monitors = [
            MonitorRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
            MonitorRect {
                x: 1920,
                y: 0,
                width: 1280,
                height: 800,
            },
        ];
        assert!(is_position_visible((2000, 100), &monitors));
        assert!(is_position_visible((1920, 100), &monitors)); // bordo inclusivo
    }

    #[test]
    fn saved_position_outside_all_monitors_is_not_visible() {
        let monitors = [MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        }];
        assert!(!is_position_visible((2100, 100), &monitors));
        assert!(!is_position_visible((100, -50), &monitors));
        assert!(!is_position_visible((1920, 100), &monitors)); // bordo esclusivo in alto a destra
        assert!(!is_position_visible((100, 100), &[]));
    }
}
