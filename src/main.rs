//! Punto d'ingresso binario: avvia l'app con il quadratino sempre in primo piano.

use std::ffi::OsStr;

use eframe::egui;
use tastiera_wireless::app::App;
use tracing_subscriber::EnvFilter;

/// Vero se siamo in una sessione Wayland con XWayland disponibile: il protocollo
/// Wayland non permette di imporre "sempre in primo piano" né una posizione
/// fissa, mentre sotto XWayland (X11) funzionano entrambi.
fn prefer_x11(wayland_display: Option<&OsStr>, display: Option<&OsStr>) -> bool {
    wayland_display.is_some_and(|v| !v.is_empty()) && display.is_some_and(|v| !v.is_empty())
}

fn main() -> eframe::Result<()> {
    // `args_os()` non panica su argomenti non-UTF-8 (launcher/script con path strani).
    if std::env::args_os()
        .skip(1)
        .any(|a| a == "--version" || a == "-V")
    {
        println!("keyshare {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    // Su Wayland con XWayland presente preferiamo il backend X11: è l'unico
    // modo per avere davvero "sempre in primo piano" e posizione ripristinata.
    if prefer_x11(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        std::env::var_os("DISPLAY").as_deref(),
    ) {
        // SAFETY: siamo all'avvio, prima di creare thread o event loop; winit
        // sceglie il backend leggendo queste variabili.
        unsafe {
            std::env::remove_var("WAYLAND_DISPLAY");
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([64.0, 64.0])
            .with_decorations(false)
            .with_resizable(false)
            .with_window_level(egui::WindowLevel::AlwaysOnTop)
            .with_transparent(true),
        ..Default::default()
    };

    eframe::run_native(
        "KeyShare",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn prefers_x11_when_xwayland_available() {
        assert!(prefer_x11(
            Some(OsStr::new("wayland-1")),
            Some(OsStr::new(":1"))
        ));
        assert!(!prefer_x11(Some(OsStr::new("wayland-1")), None));
        assert!(!prefer_x11(
            Some(OsStr::new("wayland-1")),
            Some(OsStr::new(""))
        ));
        assert!(!prefer_x11(None, Some(OsStr::new(":0"))));
    }
}
