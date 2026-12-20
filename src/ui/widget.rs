//! Quadratino sempre in primo piano (Task 14).
//!
//! 64x64 trascinabile: colore di stato, tooltip in italiano, click sinistro per
//! prendere/restuire la tastiera e menu contestuale (host: accoppia, gestisci,
//! cambia tastiera, esci). Il mouse NON viene mai catturato dalla grab: un clic sul
//! quadratino basta sempre per uscire da una sessione remota.

use egui::{Color32, Id, Rect, RichText, Sense, StrokeKind, Vec2, ViewportCommand};

use crate::backend::StatusSnapshot;
use crate::config::Role;
use crate::ui::{status_tooltip, status_widget_color, theme};

/// Le voci di gestione PC/tastiera valgono solo per l'host.
pub fn host_only_menu(role: Option<Role>) -> bool {
    matches!(role, Some(Role::Host))
}

/// Azioni del quadratino.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidgetAction {
    /// Clic sinistro: prendi/restituisci la tastiera.
    Click,
    /// Host: accoppia un nuovo PC.
    PairNew,
    /// Host: gestisci i PC accoppiati.
    Manage,
    /// Host: cambia tastiera.
    ChangeKeyboard,
    /// Esci dall'app.
    Quit,
}

const SIZE: [f32; 2] = [56.0, 56.0];

/// Disegna il quadratino nel viewport principale e restituisce l'azione scelta.
pub fn show(
    ui: &mut egui::Ui,
    status: &StatusSnapshot,
    role: Option<Role>,
) -> Option<WidgetAction> {
    let mut action = None;
    let menu_id = Id::new("tw_widget_menu");
    // eframe 0.35: il contesto arriva dall'Ui, i pannelli si mostrano dentro l'Ui.
    let ctx = ui.ctx().clone();

    egui::CentralPanel::default()
        .frame(
            egui::Frame::NONE
                .fill(Color32::TRANSPARENT)
                .inner_margin(egui::Margin::same(4)),
        )
        .show(ui, |ui| {
            let (rect, response) =
                ui.allocate_at_least(egui::vec2(SIZE[0], SIZE[1]), Sense::click_and_drag());
            let center = rect.center();
            let box_rect = Rect::from_center_size(center, egui::vec2(SIZE[0], SIZE[1]));
            let color = status_widget_color(status);
            let painter = ui.painter();
            painter.rect_filled(box_rect, 16.0, color);
            painter.rect_stroke(
                box_rect,
                16.0,
                egui::Stroke::new(1.5, Color32::from_black_alpha(140)),
                StrokeKind::Inside,
            );
            // Indicatore di stato: pallino in basso a destra.
            painter.circle_filled(
                box_rect.right_bottom() - Vec2::splat(10.0),
                4.0,
                Color32::from_white_alpha(220),
            );

            if response.dragged() {
                ctx.send_viewport_cmd(ViewportCommand::StartDrag);
            }
            if response.clicked() {
                action = Some(WidgetAction::Click);
            }
            if response.secondary_clicked() {
                ctx.data_mut(|d| d.insert_temp(menu_id, true));
            }
            response.on_hover_text(status_tooltip(status));
        });

    let menu_open = ctx
        .data_mut(|d| d.get_temp::<bool>(menu_id))
        .unwrap_or(false);
    if menu_open {
        let mut close = false;
        let mut picked = None;
        egui::Area::new(menu_id)
            .order(egui::Order::Tooltip)
            .fixed_pos(egui::pos2(8.0, 8.0))
            .show(&ctx, |ui| {
                egui::Frame::NONE
                    .fill(theme::CARD)
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.colored_label(theme::TEXT, RichText::new("Tastiera Wireless").strong());
                        if host_only_menu(role) {
                            if ui.button("Accoppia nuovo PC").clicked() {
                                picked = Some(WidgetAction::PairNew);
                            }
                            if ui.button("PC accoppiati").clicked() {
                                picked = Some(WidgetAction::Manage);
                            }
                            if ui.button("Cambia tastiera").clicked() {
                                picked = Some(WidgetAction::ChangeKeyboard);
                            }
                            ui.separator();
                        }
                        if ui.button("Esci").clicked() {
                            picked = Some(WidgetAction::Quit);
                        }
                        close = true;
                    });
            });
        ctx.data_mut(|d| d.insert_temp(menu_id, false));
        action = picked.or(if close { action } else { None });
    }
    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Role;

    #[test]
    fn host_only_menu_respects_role() {
        assert!(host_only_menu(Some(Role::Host)));
        assert!(!host_only_menu(Some(Role::Client)));
        assert!(!host_only_menu(None));
    }
}
