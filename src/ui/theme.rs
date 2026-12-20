//! Tema scuro condiviso da widget e wizard (Task 13).

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, TextStyle, Visuals,
};

/// Sfondo della finestra widget.
pub const BG: Color32 = Color32::from_rgb(24, 24, 27);
/// Superficie delle card.
pub const CARD: Color32 = Color32::from_rgb(39, 39, 42);
/// Card al passaggio del mouse.
pub const CARD_HOVER: Color32 = Color32::from_rgb(52, 52, 58);
/// Accento (host con tastiera locale).
pub const ACCENT: Color32 = Color32::from_rgb(59, 130, 246);
/// Client attivo (sta scrivendo).
pub const ACTIVE: Color32 = Color32::from_rgb(34, 197, 94);
/// Host con un client remoto attivo.
pub const REMOTE: Color32 = Color32::from_rgb(168, 85, 247);
/// Inattivo / in attesa.
pub const INACTIVE: Color32 = Color32::from_rgb(113, 113, 122);
/// Errore / destructive.
pub const DANGER: Color32 = Color32::from_rgb(239, 68, 68);
/// Testo principale.
pub const TEXT: Color32 = Color32::from_rgb(244, 244, 245);
/// Testo secondario.
pub const MUTED: Color32 = Color32::from_rgb(161, 161, 170);

/// Applica il tema: visuals scuri, angoli 12, spacing 12, heading 26.
pub fn apply(ctx: &Context) {
    use std::sync::Arc;

    let mut visuals = Visuals::dark();
    visuals.override_text_color = Some(TEXT);
    visuals.window_fill = BG;
    visuals.panel_fill = BG;
    visuals.faint_bg_color = CARD;
    visuals.extreme_bg_color = CARD;
    visuals.selection.bg_fill = ACCENT;
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.weak_bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke.color = Color32::TRANSPARENT;
    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.weak_bg_fill = CARD;
    visuals.widgets.inactive.bg_stroke.color = Color32::TRANSPARENT;
    visuals.widgets.hovered.bg_fill = CARD_HOVER;
    visuals.widgets.hovered.weak_bg_fill = CARD_HOVER;
    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.weak_bg_fill = ACCENT;
    visuals.selection.stroke.color = ACCENT;
    ctx.set_visuals(visuals);

    // egui 0.35: `ctx.style()`/`set_style` sono stati sostituiti da `all_styles_mut`.
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(12.0, 12.0);
        style.spacing.window_margin = egui::Margin::same(16);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        style.visuals.window_corner_radius = CornerRadius::same(12);
        style.visuals.menu_corner_radius = CornerRadius::same(12);
        style
            .text_styles
            .insert(TextStyle::Heading, egui::FontId::proportional(26.0));
        style
            .text_styles
            .insert(TextStyle::Body, egui::FontId::proportional(15.0));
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
