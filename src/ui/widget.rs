//! Quadratino sempre in primo piano (Task 14).
//!
//! 64×64 trascinabile: colore di stato, tooltip in italiano.
//! Clic sinistro = prendi/restituisci la tastiera; clic destro = apri la
//! finestra di configurazione (scegli se questo PC condivide o riceve).
//! Il mouse NON viene mai catturato dalla grab: un clic sul quadratino
//! basta sempre per uscire da una sessione remota.

use egui::{Color32, Rect, Sense, StrokeKind, Vec2, ViewportCommand};

use crate::backend::StatusSnapshot;
use crate::config::Language;
use crate::ui::{i18n, status_tooltip, status_widget_color};

/// Azioni del quadratino.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidgetAction {
    /// Clic sinistro: prendi/restituisci la tastiera.
    Click,
    /// Clic destro: apri il wizard di configurazione (scelta del ruolo).
    Configure,
}

const SIZE: [f32; 2] = [56.0, 56.0];

/// Disegna il quadratino nel viewport principale e restituisce l'azione scelta.
pub fn show(ui: &mut egui::Ui, status: &StatusSnapshot, lang: Language) -> Option<WidgetAction> {
    let mut action = None;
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

            if response.drag_started() {
                // Una sola volta: inviarlo a ogni frame riavvia la cattura del
                // puntatore e il quadratino non si stacca più dal mouse.
                ctx.send_viewport_cmd(ViewportCommand::StartDrag);
            }
            if response.clicked() {
                action = Some(WidgetAction::Click);
            }
            if response.secondary_clicked() {
                action = Some(WidgetAction::Configure);
            }
            response.on_hover_text(
                i18n::strings(lang)
                    .widget_tooltip
                    .replace("{}", status_tooltip(status, lang)),
            );
        });

    action
}
