//! Punto d'ingresso binario: avvia l'app con il quadratino sempre in primo piano.

use eframe::egui;
use tastiera_wireless::app::App;
use tracing_subscriber::EnvFilter;

fn main() -> eframe::Result<()> {
    // `args_os()` non panica su argomenti non-UTF-8 (launcher/script con path strani).
    if std::env::args_os()
        .skip(1)
        .any(|a| a == "--version" || a == "-V")
    {
        println!("tastiera-wireless {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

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
        "Tastiera Wireless",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
