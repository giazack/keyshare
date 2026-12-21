//! Tema chiaro condiviso da widget e wizard: sfondo grigio chiaro, card bianche,
//! bordi sottili e accento blu. Professionale e leggibile.

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, TextStyle,
    Visuals,
};

/// Sfondo della finestra wizard (grigio chiaro, mai nero).
pub const BG: Color32 = Color32::from_rgb(243, 245, 248);
/// Superficie delle card (bianco).
pub const CARD: Color32 = Color32::from_rgb(255, 255, 255);
/// Card/bottone al passaggio del mouse.
pub const CARD_HOVER: Color32 = Color32::from_rgb(236, 241, 247);
/// Bordi e separatori.
pub const BORDER: Color32 = Color32::from_rgb(214, 222, 232);
/// Accento (host con tastiera locale).
pub const ACCENT: Color32 = Color32::from_rgb(37, 99, 235);
/// Client attivo (sta scrivendo).
pub const ACTIVE: Color32 = Color32::from_rgb(22, 163, 74);
/// Host con un client remoto attivo.
pub const REMOTE: Color32 = Color32::from_rgb(124, 58, 237);
/// Inattivo / in attesa.
pub const INACTIVE: Color32 = Color32::from_rgb(148, 163, 184);
/// Errore / destructive.
pub const DANGER: Color32 = Color32::from_rgb(220, 38, 38);
/// Testo principale.
pub const TEXT: Color32 = Color32::from_rgb(15, 23, 42);
/// Testo secondario.
pub const MUTED: Color32 = Color32::from_rgb(100, 116, 139);

/// Applica il tema: visuals chiari, angoli 12, spacing ordinato, heading 24.
pub fn apply(ctx: &Context) {
    use std::sync::Arc;

    let mut visuals = Visuals::light();
    visuals.window_fill = BG;
    visuals.panel_fill = BG;
    visuals.faint_bg_color = CARD;
    visuals.extreme_bg_color = CARD;
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);

    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.weak_bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);

    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.weak_bg_fill = CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);

    visuals.widgets.hovered.bg_fill = CARD_HOVER;
    visuals.widgets.hovered.weak_bg_fill = CARD_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);

    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.weak_bg_fill = ACCENT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);

    visuals.widgets.open.bg_fill = CARD_HOVER;
    visuals.widgets.open.weak_bg_fill = CARD_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);

    ctx.set_visuals(visuals);

    // egui 0.35: `ctx.style()`/`set_style` sono stati sostituiti da `all_styles_mut`.
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(10.0, 10.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.window_margin = egui::Margin::same(16);
        style.visuals.window_corner_radius = CornerRadius::same(12);
        style.visuals.menu_corner_radius = CornerRadius::same(10);
        style
            .text_styles
            .insert(TextStyle::Heading, egui::FontId::proportional(24.0));
        style
            .text_styles
            .insert(TextStyle::Body, egui::FontId::proportional(14.5));
        style
            .text_styles
            .insert(TextStyle::Button, egui::FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Small, egui::FontId::proportional(12.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, egui::FontId::monospace(15.0));
    });

    // Font monospace esplicito per il codice di pairing (se disponibile).
    let mut fonts = FontDefinitions::default();
    if let Ok(data) = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf") {
        fonts.font_data.insert(
            "tw_mono".to_string(),
            Arc::new(FontData::from_static(Box::leak(data.into_boxed_slice()))),
        );
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "tw_mono".to_string());
    }
    ctx.set_fonts(fonts);
}
