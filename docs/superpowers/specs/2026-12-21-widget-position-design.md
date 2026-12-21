# Design: il quadratino ricorda la posizione

Data: 2026-12-21 · Stato: approvato in conversazione

## Intent / why

Il quadratino (viewport root 64×64) oggi viene piazzato in alto a destra a ogni
avvio da `App::logic()` (`src/app.rs:236-253`) ed è trascinabile con
`ViewportCommand::StartDrag` (`src/ui/widget.rs:58-62`). L'utente vuole che, dopo
un riavvio, il quadratino torni dove lo ha lasciato.

## Goals

- Salvare la posizione del quadratino e ripristinarla all'avvio successivo.
- Primo avvio (nessuna posizione salvata): alto a destra come oggi.
- Posizione salvata non più visibile (monitor staccato / resolution cambiata):
  ricadere in alto a destra invece di perdere il quadratino fuori schermo.
- Nessuna modifica al backend e nessuna dipendenza nuova.

## Non-goals / anti-goals

- Non salvare la posizione della finestra di configurazione.
- Non toccare `config.json`: è scritto dal thread backend e una scrittura
  parallela della UI potrebbe sovrascrivere pairing/ruolo/tastiera.
- Non introdurre comandi backend nuovi.

## Constraints

- La cartella di configurazione è `~/.config/tastiera-wireless/` (0700); i file
  sono 0600 e scritti in modo atomico (tmp + rename) — stessa politica di
  `src/config.rs`.
- Coordinate fisiche in pixel (`winit::Window::outer_position()` → `PhysicalPosition<i32>`);
  `ViewportCommand::OuterPosition` si aspetta punti logici egui, quindi conversione
  con lo scale factor del monitor.
- Wayland: i compositori non consentono a un'app di impostare la propria posizione;
  il ripristino resta best-effort e va documentato nel README.

## Approaches

1. **File dedicato `widget-position.json`** nella cartella di configurazione,
   letto/scritto solo dalla UI. Isola una questione puramente UI, nessun conflitto
   col backend, riutilizza la scrittura atomica già presente. **Scelto.**
2. Campo `widget_position` in `config.json` + `UiCommand::SetWidgetPosition`
   gestito dal backend: file unico e writer unico, ma più plumbing e riscrittura
   della config a ogni spostamento. Scartato: tocca il backend per una feature UI.
3. Feature `persistence` di eframe: quasi zero codice, ma salva in
   `~/.local/share/...` fuori dalla cartella di configurazione del progetto.
   Scartato: posizione di archiviazione non controllata e comportamento Wayland
   non meglio di (1).

## How (deciso)

- In `src/config.rs`:
  - `WidgetPosition { x: i32, y: i32 }` con validazione `x/y` entro
    `±100_000` (valori assurdi = posizione non valida).
  - `load_widget_position_from(dir) -> Option<WidgetPosition>`: file assente →
    `None`; JSON corrotto o fuori intervallo → `warn!` nel log e `None` (al
    salvataggio successivo il file viene riscritto; nessun dato prezioso perso).
  - `save_widget_position_to(dir, pos) -> Result<()>`: JSON, tmp+rename atomico,
    file 0600, dir 0700. Fattorizzare l'helper di scrittura privata già usato per
    `config.json` senza alterarne il comportamento.
  - wrapper reali `load_widget_position()` / `save_widget_position()`.
- In `src/app.rs`:
  - `App::new` carica la posizione salvata.
  - `logic()` (una sola volta): se la posizione salvata esiste ed è dentro
    l'unione dei rettangoli dei monitor correnti (`Window::available_monitors()`,
    `monitor.position()`/`size()` in pixel fisici), invia `OuterPosition` con le
    coordinate convertite in punti logici; altrimenti usa il fallback alto a
    destra attuale. In entrambi i casi `@positioned = true`.
  - Dopo il posizionamento iniziale, legge `outer_position()` a ogni frame: se
    cambia, debounce ~500 ms e poi salva con `save_widget_position()`; errori di
    I/O solo loggati, mai panic. Evita scritture a ogni frame durante il drag.
- In `README.md`: una riga sul ripristino della posizione e il limite Wayland.

## Tests

- Config: roundtrip save→load, file assente → `None`, JSON corrotto → `None`,
  coordinate fuori intervallo rifiutate, permessi 0700/0600 e nessun tmp residuo.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.

## Left to the builder

- Fattorizzazione esatta dell'helper di scrittura atomica in `config.rs`.
- Dettaglio del debounce e gestione dello scale factor (usare lo scale del
  monitor che contiene il punto, coerente col codice di posizionamento esistente).
