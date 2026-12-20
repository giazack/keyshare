//! Punto d'ingresso binario.
fn main() {
    // TODO Task 14: avvia l'app eframe con il Backend. Per ora: --version.
    // `args_os()` non panica su argomenti non-UTF-8 (launcher/script con path strani).
    if std::env::args_os()
        .skip(1)
        .any(|a| a == "--version" || a == "-V")
    {
        println!("tastiera-wireless {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    eprintln!("tastiera-wireless: nessuna interfaccia ancora disponibile (sviluppo).");
}
