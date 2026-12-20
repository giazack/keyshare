//! Wizard di configurazione: scelta ruolo, tastiera, pairing host/client (Task 13).
//!
//! Finestra ~520x640 non ridimensionabile. Nessuna azione tocca la rete o il disco:
//! il wizard restituisce [`SetupAction`] e la UI (Task 14) le traduce in comandi
//! backend. Il codice di pairing qui è SOLO mostrato/inserito: mai loggato.

use std::net::SocketAddr;

use egui::{Align, RichText, Ui};

use crate::backend::{HostCandidate, PAIRING_PORT, StatusSnapshot};
use crate::config::{Role, SavedDevice};
use crate::ui::{
    Screen, SetupAction, SetupModel, format_countdown, is_valid_code, status_widget_color, theme,
};

/// Mostra la schermata corrente e restituisce l'azione scelta (None = niente).
pub fn show(ui: &mut Ui, screen: &mut Screen, model: &mut SetupModel) -> Option<SetupAction> {
    match screen {
        Screen::Settings => settings(ui, model),
        Screen::RoleChoice => role_choice(ui),
        Screen::KeyboardChoice => keyboard_choice(ui, model),
        Screen::HostPairing => host_pairing(ui, model),
        Screen::HostManage => host_manage(ui, model),
        Screen::ClientPair => client_pair(ui, model),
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
fn settings(ui: &mut Ui, model: &SetupModel) -> Option<SetupAction> {
    title(ui, "Impostazioni");
    let mut action = None;

    match model.role {
        Some(Role::Host) => {
            ui.colored_label(
                theme::TEXT,
                RichText::new("Questo PC condivide la tastiera").strong(),
            );
            ui.add_space(6.0);
            match &model.shared_keyboard {
                Some(kb) => {
                    ui.horizontal(|ui| {
                        ui.colored_label(theme::TEXT, format!("Tastiera configurata: {}", kb.name));
                    });
                    let (colore, stato) = if model.host_keyboard_found {
                        (theme::ACTIVE, "● rilevata")
                    } else {
                        (theme::DANGER, "○ non trovata (collega la tastiera)")
                    };
                    ui.colored_label(colore, stato);
                }
                None => muted(ui, "Nessuna tastiera configurata."),
            }
            ui.add_space(6.0);
            if ui.button("Cambia tastiera").clicked() {
                action = Some(SetupAction::OpenKeyboardChoice);
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(4.0);
            ui.colored_label(
                theme::TEXT,
                RichText::new(format!(
                    "Client connessi ({})",
                    model.connected_clients.len()
                ))
                .strong(),
            );
            if model.connected_clients.is_empty() {
                muted(ui, "Nessun client collegato.");
            } else {
                for (i, name) in model.connected_clients.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.colored_label(theme::ACTIVE, "●");
                        ui.colored_label(theme::TEXT, name.clone());
                        if model.focus_client.as_deref() == Some(name.as_str()) {
                            ui.colored_label(theme::REMOTE, "sta usando la tastiera");
                        }
                        if let Some(fp) = model.connected_fps.get(i)
                            && ui
                                .button("🗑")
                                .on_hover_text("Rimuovi questo client")
                                .clicked()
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
                RichText::new(format!("PC accoppiati ({})", model.paired_clients.len())).strong(),
            );
            if model.paired_clients.is_empty() {
                muted(ui, "Nessun PC accoppiato.");
            }
            for client in model.paired_clients.clone() {
                // Confronto per fingerprint: il nome può cambiare tra un avvio e l'altro.
                let online = model
                    .connected_fps
                    .iter()
                    .any(|fp| fp == &client.fingerprint);
                ui.horizontal(|ui| {
                    if online {
                        ui.colored_label(theme::ACTIVE, "● connesso");
                    } else {
                        ui.colored_label(theme::INACTIVE, "○ non connesso");
                    }
                    ui.colored_label(theme::TEXT, client.name.clone());
                    if ui
                        .button("🗑")
                        .on_hover_text("Rimuovi questo PC accoppiato")
                        .clicked()
                    {
                        action = Some(SetupAction::RemoveClient(client.fingerprint));
                    }
                });
            }
            ui.add_space(8.0);
            if ui.button("Accoppia nuovo PC").clicked() {
                action = Some(SetupAction::OpenHostPairing);
            }
            ui.add_space(12.0);
            if ui.button("Cambia ruolo").clicked() {
                action = Some(SetupAction::ChangeRole);
            }
        }
        Some(Role::Client) => {
            ui.colored_label(
                theme::TEXT,
                RichText::new("Questo PC riceve la tastiera").strong(),
            );
            ui.add_space(6.0);
            let host = model.host_name.clone().unwrap_or_else(|| "host".into());
            ui.colored_label(theme::TEXT, format!("Host configurato: {host}"));
            let (colore, stato) = if model.client_active {
                (theme::ACTIVE, "● collegato — sta usando la tastiera")
            } else if model.client_online {
                (theme::ACTIVE, "● collegato")
            } else {
                (
                    theme::INACTIVE,
                    "○ non collegato (riconnessione automatica)",
                )
            };
            ui.colored_label(colore, stato);
            ui.add_space(8.0);
            if ui.button("Riconfigura host").clicked() {
                action = Some(SetupAction::OpenClientPair);
            }
            ui.add_space(12.0);
            if ui.button("Cambia ruolo").clicked() {
                action = Some(SetupAction::ChangeRole);
            }
        }
        None => {
            muted(ui, "Nessuna configurazione salvata.");
            if ui.button("Configura").clicked() {
                action = Some(SetupAction::ChangeRole);
            }
        }
    }

    ui.add_space(16.0);
    ui.horizontal(|ui| {
        if ui.button("Chiudi").clicked() {
            action = Some(SetupAction::Quit);
        }
        if ui.button("Esci app").clicked() {
            action = Some(SetupAction::QuitApp);
        }
    });
    action
}

fn role_choice(ui: &mut Ui) -> Option<SetupAction> {
    title(ui, "Da dove vuoi condividere la tastiera?");
    ui.add_space(12.0);
    let mut action = None;
    if card(
        ui,
        "Questo PC ha la tastiera",
        "La tastiera Bluetooth resta su questo PC e viene condivisa.",
    ) {
        action = Some(SetupAction::ChooseHost);
    }
    ui.add_space(8.0);
    if card(
        ui,
        "Questo PC la riceve",
        "Usi la tastiera di un altro PC di questa rete.",
    ) {
        action = Some(SetupAction::ChooseClient);
    }
    ui.add_space(16.0);
    ui.horizontal(|ui| {
        if ui.button("Chiudi").clicked() {
            action = Some(SetupAction::Quit);
        }
        if ui.button("Esci app").clicked() {
            action = Some(SetupAction::QuitApp);
        }
    });
    action
}

fn keyboard_choice(ui: &mut Ui, model: &mut SetupModel) -> Option<SetupAction> {
    title(ui, "Quale tastiera vuoi condividere?");
    ui.add_space(8.0);
    if model.keyboards.is_empty() {
        muted(ui, "Nessuna tastiera rilevata: collegala o premi Aggiorna.");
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
            "Bluetooth/USB"
        } else {
            "USB"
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
        if ui.button("Aggiorna").clicked() {
            action = Some(SetupAction::Refresh);
        }
        ui.add_enabled_ui(model.selected.is_some(), |ui| {
            if ui.button(RichText::new("Continua").strong()).clicked() {
                action = Some(SetupAction::Continue);
            }
        });
        if ui.button("Indietro").clicked() {
            action = Some(SetupAction::Back);
        }
    });
    action
}

fn host_pairing(ui: &mut Ui, model: &mut SetupModel) -> Option<SetupAction> {
    let mut action = None;
    match model.code.as_ref() {
        Some(code) => {
            title(ui, "Accoppia un altro PC");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add_space(12.0);
                ui.colored_label(theme::TEXT, RichText::new(code).monospace().size(44.0));
            });
            ui.add_space(6.0);
            muted(
                ui,
                &format!("Valido per {}", format_countdown(model.code_remaining_secs)),
            );
            muted(ui, "Sull'altro PC apri l'app e inserisci questo codice.");
            ui.add_space(12.0);
            if ui.button("Annulla").clicked() {
                action = Some(SetupAction::CancelPair);
            }
        }
        None => {
            title(ui, "Accoppiamento");
            ui.add_space(12.0);
            if ui
                .add_sized(
                    [ui.available_width(), 48.0],
                    egui::Button::new(RichText::new("Accoppia un altro PC").size(18.0)),
                )
                .clicked()
            {
                action = Some(SetupAction::PairNew);
            }
        }
    }

    ui.add_space(16.0);
    ui.separator();
    ui.colored_label(theme::TEXT, RichText::new("PC accoppiati").strong());
    if model.paired_clients.is_empty() {
        muted(ui, "Nessun PC accoppiato.");
    }
    for client in model.paired_clients.clone() {
        ui.horizontal(|ui| {
            ui.colored_label(theme::TEXT, client.name.clone());
            if ui.button("Rimuovi").clicked() {
                action = Some(SetupAction::RemoveClient(client.fingerprint));
            }
        });
    }

    if let Some(msg) = model.message.clone() {
        ui.add_space(8.0);
        muted(ui, &msg);
    }
    if model.busy {
        ui.spinner();
    }
    ui.add_space(12.0);
    if ui.button("Chiudi").clicked() {
        action = Some(SetupAction::Back);
    }
    let _ = status_widget_color(&StatusSnapshot::HostLocal);
    action
}

fn host_manage(ui: &mut Ui, model: &mut SetupModel) -> Option<SetupAction> {
    title(ui, "PC accoppiati");
    ui.add_space(8.0);
    let mut action = None;
    if model.paired_clients.is_empty() {
        muted(ui, "Nessun PC accoppiato.");
    }
    for client in model.paired_clients.clone() {
        ui.horizontal(|ui| {
            ui.colored_label(theme::TEXT, client.name);
            if ui.button("Rimuovi").clicked() {
                action = Some(SetupAction::RemoveClient(client.fingerprint));
            }
        });
    }
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button("Accoppia un altro PC").clicked() {
            action = Some(SetupAction::PairNew);
        }
        if ui.button("Chiudi").clicked() {
            action = Some(SetupAction::Back);
        }
    });
    action
}

fn client_pair(ui: &mut Ui, model: &mut SetupModel) -> Option<SetupAction> {
    title(ui, "Collega questo PC");
    ui.add_space(8.0);
    muted(ui, "Inserisci il codice a 6 cifre mostrato sull'altro PC.");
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
                egui::Button::new(RichText::new("Accoppia").size(17.0)),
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
    ui.collapsing("Opzioni avanzate", |ui| {
        ui.horizontal(|ui| {
            ui.colored_label(theme::MUTED, "Indirizzo host (ip:porta)");
            ui.text_edit_singleline(&mut model.advanced_addr);
        });
    });

    if model.hosts.len() > 1 {
        ui.add_space(8.0);
        muted(ui, "Più host in attesa: scegli quale.");
        for host in model.hosts.clone() {
            ui.horizontal(|ui| {
                ui.colored_label(theme::TEXT, host.announce.name.clone());
                ui.add_enabled_ui(is_valid_code(&model.code_input), |ui| {
                    if ui.button("Collega").clicked() {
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
            msg,
        );
    }
    ui.with_layout(egui::Layout::bottom_up(Align::Center), |ui| {
        // Al primo avvio non c'è una schermata a cui tornare: l'unica uscita
        // è terminare l'app. Se è già configurato, torna al quadratino.
        let label = if model.configured {
            "Indietro"
        } else {
            "Esci app"
        };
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
