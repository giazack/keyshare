//! Wizard di configurazione: scelta ruolo, tastiera, pairing host/client (Task 13).
//!
//! Finestra ~520x640 non ridimensionabile. Nessuna azione tocca la rete o il disco:
//! il wizard restituisce [`SetupAction`] e la UI (Task 14) le traduce in comandi
//! backend. Il codice di pairing qui è SOLO mostrato/inserito: mai loggato.

use std::net::SocketAddr;

use egui::{Align, RichText, Ui};

use crate::backend::{HostCandidate, PAIRING_PORT, StatusSnapshot};
use crate::config::{Language, Role, SavedDevice};
use crate::ui::{
    Screen, SetupAction, SetupModel, format_countdown, i18n, is_valid_code, status_widget_color,
    theme,
};

/// Mostra la schermata corrente e restituisce l'azione scelta (None = niente).
pub fn show(
    ui: &mut Ui,
    screen: &mut Screen,
    model: &mut SetupModel,
    lang: Language,
) -> Option<SetupAction> {
    match screen {
        Screen::Settings => settings(ui, model, lang),
        Screen::RoleChoice => role_choice(ui, lang),
        Screen::KeyboardChoice => keyboard_choice(ui, model, lang),
        Screen::HostPairing => host_pairing(ui, model, lang),
        Screen::HostManage => host_manage(ui, model, lang),
        Screen::ClientPair => client_pair(ui, model, lang),
        Screen::Widget => None,
    }
}

fn title(ui: &mut Ui, text: &str) {
    ui.horizontal(|ui| {
        ui.heading(RichText::new(text).color(theme::TEXT));
    });
    ui.add_space(8.0);
}

fn muted(ui: &mut Ui, text: &str) {
    ui.colored_label(theme::MUTED, text);
}

fn card(ui: &mut Ui, text: &str, sub: &str) -> bool {
    // egui 0.35: `Response::inner_rect` non esiste; una card cliccabile è un Button.
    let label = RichText::new(format!("{}\n{}", text, sub))
        .color(theme::TEXT)
        .size(16.0);
    ui.add_sized(
        [ui.available_width(), 62.0],
        egui::Button::new(label).fill(theme::CARD),
    )
    .clicked()
}

/// Schermata Impostazioni: stato reale di questo PC e azioni principali.
fn settings(ui: &mut Ui, model: &SetupModel, lang: Language) -> Option<SetupAction> {
    let s = i18n::strings(lang);
    title(ui, s.settings);
    let mut action = None;

    match model.role {
        Some(Role::Host) => {
            ui.colored_label(theme::TEXT, RichText::new(s.host_shares).strong());
            ui.add_space(6.0);
            match &model.shared_keyboard {
                Some(kb) => {
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            theme::TEXT,
                            s.keyboard_configured.replace("{}", &kb.name),
                        );
                    });
                    let (colore, stato) = if model.host_keyboard_found {
                        (theme::ACTIVE, s.detected)
                    } else {
                        (theme::DANGER, s.not_detected)
                    };
                    ui.colored_label(colore, stato);
                }
                None => muted(ui, s.no_keyboard),
            }
            ui.add_space(6.0);
            if ui.button(s.change_keyboard).clicked() {
                action = Some(SetupAction::OpenKeyboardChoice);
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(4.0);
            ui.colored_label(
                theme::TEXT,
                RichText::new(format!(
                    "{}",
                    s.connected_clients
                        .replace("{}", &model.connected_clients.len().to_string())
                ))
                .strong(),
            );
            if model.connected_clients.is_empty() {
                muted(ui, s.no_clients);
            } else {
                for (i, name) in model.connected_clients.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.colored_label(theme::ACTIVE, "●");
                        ui.colored_label(theme::TEXT, name.clone());
                        if model.focus_client.as_deref() == Some(name.as_str()) {
                            ui.colored_label(theme::REMOTE, s.using_keyboard);
                        }
                        if let Some(fp) = model.connected_fps.get(i)
                            && ui.button("🗑").on_hover_text(s.remove_client).clicked()
                        {
                            action = Some(SetupAction::RemoveClient(fp.clone()));
                        }
                    });
                }
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(4.0);
            ui.colored_label(
                theme::TEXT,
                RichText::new(format!(
                    "{}",
                    s.paired_clients
                        .replace("{}", &model.paired_clients.len().to_string())
                ))
                .strong(),
            );
            if model.paired_clients.is_empty() {
                muted(ui, s.no_paired);
            }
            for client in model.paired_clients.clone() {
                // Confronto per fingerprint: il nome può cambiare tra un avvio e l'altro.
                let online = model
                    .connected_fps
                    .iter()
                    .any(|fp| fp == &client.fingerprint);
                ui.horizontal(|ui| {
                    if online {
                        ui.colored_label(theme::ACTIVE, s.online);
                    } else {
                        ui.colored_label(theme::INACTIVE, s.offline);
                    }
                    ui.colored_label(theme::TEXT, client.name.clone());
                    if ui.button("🗑").on_hover_text(s.remove_paired).clicked() {
                        action = Some(SetupAction::RemoveClient(client.fingerprint));
                    }
                });
            }
            ui.add_space(8.0);
            if ui.button(s.pair_new).clicked() {
                action = Some(SetupAction::OpenHostPairing);
            }
            ui.add_space(12.0);
            if ui.button(s.change_role).clicked() {
                action = Some(SetupAction::ChangeRole);
            }
        }
        Some(Role::Client) => {
            ui.colored_label(theme::TEXT, RichText::new(s.client_receives).strong());
            ui.add_space(6.0);
            let host = model.host_name.clone().unwrap_or_else(|| "host".into());
            ui.colored_label(theme::TEXT, s.host_configured.replace("{host}", &host));
            let (colore, stato) = if model.client_active {
                (theme::ACTIVE, s.client_using)
            } else if model.client_online {
                (theme::ACTIVE, s.client_online)
            } else {
                (theme::INACTIVE, s.client_offline)
            };
            ui.colored_label(colore, stato);
            ui.add_space(8.0);
            if ui.button(s.reconfigure_host).clicked() {
                action = Some(SetupAction::OpenClientPair);
            }
            ui.add_space(12.0);
            if ui.button(s.change_role).clicked() {
                action = Some(SetupAction::ChangeRole);
            }
        }
        None => {
            muted(ui, s.no_config);
            if ui.button(s.configure).clicked() {
                action = Some(SetupAction::ChangeRole);
            }
        }
    }

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.colored_label(theme::MUTED, s.language);
        if ui
            .selectable_label(lang == Language::En, "English")
            .clicked()
        {
            action = Some(SetupAction::SetLanguage(Language::En));
        }
        if ui
            .selectable_label(lang == Language::It, "Italiano")
            .clicked()
        {
            action = Some(SetupAction::SetLanguage(Language::It));
        }
    });

    ui.add_space(16.0);
    ui.horizontal(|ui| {
        if ui.button(s.close).clicked() {
            action = Some(SetupAction::Quit);
        }
        if ui.button(s.quit_app).clicked() {
            action = Some(SetupAction::QuitApp);
        }
    });
    action
}

fn role_choice(ui: &mut Ui, lang: Language) -> Option<SetupAction> {
    let s = i18n::strings(lang);
    title(ui, s.role_question);
    ui.add_space(12.0);
    let mut action = None;
    if card(ui, s.choose_host, s.host_desc) {
        action = Some(SetupAction::ChooseHost);
    }
    ui.add_space(8.0);
    if card(ui, s.choose_client, s.client_desc) {
        action = Some(SetupAction::ChooseClient);
    }
    ui.add_space(16.0);
    ui.horizontal(|ui| {
        if ui.button(s.close).clicked() {
            action = Some(SetupAction::Quit);
        }
        if ui.button(s.quit_app).clicked() {
            action = Some(SetupAction::QuitApp);
        }
    });
    action
}

fn keyboard_choice(ui: &mut Ui, model: &mut SetupModel, lang: Language) -> Option<SetupAction> {
    let s = i18n::strings(lang);
    title(ui, s.keyboard_question);
    ui.add_space(8.0);
    if model.keyboards.is_empty() {
        muted(ui, s.no_keyboards);
    }
    let mut action = None;
    for kb in model.keyboards.clone() {
        let saved = SavedDevice {
            name: kb.name.clone(),
            vendor: kb.vendor,
            product: kb.product,
        };
        let selected = model.selected.as_ref() == Some(&saved);
        let badge = if kb.vendor != 0 {
            s.bluetooth_usb
        } else {
            s.usb
        };
        ui.horizontal(|ui| {
            let label = RichText::new(format!("{}  ·  {}", kb.name, badge)).color(if selected {
                theme::ACCENT
            } else {
                theme::TEXT
            });
            if ui.selectable_label(selected, label).clicked() {
                model.selected = Some(saved.clone());
                action = Some(SetupAction::SelectDevice(saved));
            }
        });
    }
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button(s.refresh).clicked() {
            action = Some(SetupAction::Refresh);
        }
        ui.add_enabled_ui(model.selected.is_some(), |ui| {
            if ui
                .button(RichText::new(s.continue_button).strong())
                .clicked()
            {
                action = Some(SetupAction::Continue);
            }
        });
        if ui.button(s.back).clicked() {
            action = Some(SetupAction::Back);
        }
    });
    action
}

fn host_pairing(ui: &mut Ui, model: &mut SetupModel, lang: Language) -> Option<SetupAction> {
    let s = i18n::strings(lang);
    let mut action = None;
    match model.code.as_ref() {
        Some(code) => {
            title(ui, s.pair_another);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add_space(12.0);
                ui.colored_label(theme::TEXT, RichText::new(code).monospace().size(44.0));
            });
            ui.add_space(6.0);
            muted(
                ui,
                &s.valid_for
                    .replace("{}", &format_countdown(model.code_remaining_secs)),
            );
            muted(ui, s.code_hint);
            ui.add_space(12.0);
            if ui.button(s.cancel).clicked() {
                action = Some(SetupAction::CancelPair);
            }
        }
        None => {
            title(ui, s.pairing);
            ui.add_space(12.0);
            if ui
                .add_sized(
                    [ui.available_width(), 48.0],
                    egui::Button::new(RichText::new(s.pair_new).size(18.0)),
                )
                .clicked()
            {
                action = Some(SetupAction::PairNew);
            }
        }
    }

    ui.add_space(16.0);
    ui.separator();
    ui.colored_label(theme::TEXT, RichText::new(s.paired_list).strong());
    if model.paired_clients.is_empty() {
        muted(ui, s.no_paired);
    }
    for client in model.paired_clients.clone() {
        ui.horizontal(|ui| {
            ui.colored_label(theme::TEXT, client.name.clone());
            if ui.button(s.remove).clicked() {
                action = Some(SetupAction::RemoveClient(client.fingerprint));
            }
        });
    }

    if let Some(msg) = model.message.clone() {
        ui.add_space(8.0);
        muted(ui, &i18n::localize_message(&msg, lang));
    }
    if model.busy {
        ui.spinner();
    }
    ui.add_space(12.0);
    if ui.button(s.close).clicked() {
        action = Some(SetupAction::Back);
    }
    let _ = status_widget_color(&StatusSnapshot::HostLocal);
    action
}

fn host_manage(ui: &mut Ui, model: &mut SetupModel, lang: Language) -> Option<SetupAction> {
    let s = i18n::strings(lang);
    title(ui, s.paired_list);
    ui.add_space(8.0);
    let mut action = None;
    if model.paired_clients.is_empty() {
        muted(ui, s.no_paired);
    }
    for client in model.paired_clients.clone() {
        ui.horizontal(|ui| {
            ui.colored_label(theme::TEXT, client.name);
            if ui.button(s.remove).clicked() {
                action = Some(SetupAction::RemoveClient(client.fingerprint));
            }
        });
    }
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button(s.pair_another).clicked() {
            action = Some(SetupAction::PairNew);
        }
        if ui.button(s.close).clicked() {
            action = Some(SetupAction::Back);
        }
    });
    action
}

fn client_pair(ui: &mut Ui, model: &mut SetupModel, lang: Language) -> Option<SetupAction> {
    let s = i18n::strings(lang);
    title(ui, s.connect_this);
    ui.add_space(8.0);
    muted(ui, s.code_prompt);
    ui.add_space(12.0);

    ui.horizontal(|ui| {
        ui.add_space(12.0);
        ui.add(
            egui::TextEdit::singleline(&mut model.code_input)
                .font(egui::TextStyle::Monospace)
                .text_color(theme::TEXT)
                .desired_width(200.0),
        );
    });
    // Solo cifre, massimo 6: il codice non passa mai da log o frame prima di qui.
    model.code_input.retain(|c| c.is_ascii_digit());
    model.code_input.truncate(6);

    ui.add_space(12.0);
    let addr = if model.advanced_addr.trim().is_empty() {
        None
    } else {
        Some(model.advanced_addr.trim().to_string())
    };
    let mut action = None;
    ui.add_enabled_ui(is_valid_code(&model.code_input), |ui| {
        if ui
            .add_sized(
                [ui.available_width(), 44.0],
                egui::Button::new(RichText::new(s.pair).size(17.0)),
            )
            .clicked()
        {
            action = Some(SetupAction::PairClient {
                code: model.code_input.clone(),
                host_addr: addr.clone(),
            });
        }
    });

    ui.add_space(12.0);
    ui.collapsing(s.advanced, |ui| {
        ui.horizontal(|ui| {
            ui.colored_label(theme::MUTED, s.host_addr);
            ui.text_edit_singleline(&mut model.advanced_addr);
        });
    });

    if model.hosts.len() > 1 {
        ui.add_space(8.0);
        muted(ui, s.multiple_hosts);
        for host in model.hosts.clone() {
            ui.horizontal(|ui| {
                ui.colored_label(theme::TEXT, host.announce.name.clone());
                ui.add_enabled_ui(is_valid_code(&model.code_input), |ui| {
                    if ui.button(s.connect).clicked() {
                        action = Some(SetupAction::PairClient {
                            code: model.code_input.clone(),
                            host_addr: Some(pairing_addr_for(&host)),
                        });
                    }
                });
            });
        }
    }

    if model.busy {
        ui.spinner();
    }
    if let Some(msg) = model.message.clone() {
        ui.add_space(8.0);
        ui.colored_label(
            if msg.contains("Nessun") || msg.contains("non riuscita") {
                theme::DANGER
            } else {
                theme::TEXT
            },
            i18n::localize_message(&msg, lang),
        );
    }
    ui.with_layout(egui::Layout::bottom_up(Align::Center), |ui| {
        // Al primo avvio non c'è una schermata a cui tornare: l'unica uscita
        // è terminare l'app. Se è già configurato, torna al quadratino.
        let label = if model.configured { s.back } else { s.quit_app };
        if ui.button(label).clicked() {
            action = Some(if model.configured {
                SetupAction::Back
            } else {
                SetupAction::QuitApp
            });
        }
    });
    action
}

/// Indirizzo TCP di pairing di un host scoperto: IP del responder + porta fissa.
/// Usare l'IP sorgente dell'annuncio, mai `127.0.0.1`.
pub fn pairing_addr_for(host: &HostCandidate) -> String {
    SocketAddr::new(host.addr.ip(), PAIRING_PORT).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::HostCandidate;
    use crate::discovery::HostAnnounce;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn pairing_target_uses_discovered_ip() {
        let host = HostCandidate {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 47820),
            announce: HostAnnounce {
                version: 1,
                name: "HOST-LAN".into(),
                session_port: 47821,
                fingerprint: "a".repeat(64),
                pairing: true,
            },
        };
        let target = pairing_addr_for(&host);
        assert_eq!(target, "192.168.1.50:47822");
        assert!(!target.starts_with("127.0.0.1"));
    }
}
