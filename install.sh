#!/usr/bin/env bash
# Installa Tastiera Wireless da una release GitHub (o la rimuove).
set -euo pipefail

REPO="${TW_REPO:-gianni/tastiera-wireless}"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
RULE="/etc/udev/rules.d/60-tastiera-wireless.rules"
AUTOSTART="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/tastiera-wireless.desktop"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/tastiera-wireless"

DRY_RUN=false
UNINSTALL=false
PURGE=false

usage() {
    cat <<'EOF'
Uso: install.sh [opzioni]

  (nessuna opzione)  installa il binario, la regola udev e l'autostart
  --uninstall        rimuove binario, regola udev e autostart (tiene la config)
  --purge            con --uninstall, rimuove anche la configurazione
  --dry-run          stampa le azioni senza eseguirle
  -h, --help         mostra questo aiuto

TW_REPO=owner/repo permette di installare da un fork (la fiducia è di chi lo ospita).
EOF
}

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=true ;;
        --uninstall) UNINSTALL=true ;;
        --purge) PURGE=true ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Opzione sconosciuta: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

if ! [[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    echo "REPO non valido (atteso owner/repo): $REPO" >&2
    exit 2
fi

# Esegue un comando, o lo stampa soltanto in --dry-run.
act() {
    if $DRY_RUN; then
        printf '+'; printf ' %q' "$@"; printf '\n'
    else
        "$@"
    fi
}

note() { printf '%s\n' "$*"; }

case "$(uname -m)" in
    x86_64) TARGET="x86_64-unknown-linux-gnu" ;;
    aarch64) TARGET="aarch64-unknown-linux-gnu" ;;
    *) echo "Architettura non supportata: $(uname -m)" >&2; exit 2 ;;
esac

TARBALL="tastiera-wireless-$TARGET.tar.gz"

check_deps() {
    for lib in libGL.so.1 libEGL.so.1 libxkbcommon.so.0; do
        if ! ldconfig -p 2>/dev/null | grep -q "$lib"; then
            note "ATTENZIONE: libreria mancante $lib."
            note "  Arch: sudo pacman -S libglvnd libxkbcommon"
            note "  Debian/Ubuntu: sudo apt install libgl1 libegl1 libxkbcommon0"
            note "  Fedora: sudo dnf install mesa-libGL mesa-libEGL libxkbcommon"
        fi
    done
}

RULE_CONTENT='KERNEL=="uinput", SUBSYSTEM=="misc", TAG+="uaccess", OPTIONS+="static_node=uinput"
SUBSYSTEM=="input", KERNEL=="event*", TAG+="uaccess"'

if $UNINSTALL; then
    note "Rimozione di Tastiera Wireless ($(if $DRY_RUN; then echo 'simulata'; else echo 'reale'; fi)):"
    act rm -f "$BIN_DIR/tastiera-wireless"
    act sudo rm -f "$RULE"
    act sudo udevadm control --reload-rules
    act sudo udevadm trigger --subsystem-match=misc --subsystem-match=input
    act rm -f "$AUTOSTART"
    if $PURGE; then
        act rm -rf "$CONFIG_DIR"
    else
        note "Configurazione lasciata in $CONFIG_DIR (usare --purge per rimuoverla)."
    fi
    note "Disinstallazione completata."
    exit 0
fi

note "Installazione di Tastiera Wireless per $TARGET da github.com/$REPO"
note "  binario:   $BIN_DIR/tastiera-wireless"
note "	regola:    $RULE"
note "  autostart: $AUTOSTART"

if $DRY_RUN; then
    note "Scarica https://github.com/$REPO/releases/latest/download/$TARBALL"
    note "Scarica https://github.com/$REPO/releases/latest/download/SHA256SUMS"
    note "Verifica sha256sum -c della riga $TARBALL"
    note "Estrae il binario e lo installa con install -m 755"
    note "Installa la regola udev con sudo, poi udevadm control --reload-rules && udevadm trigger"
    note "Crea $AUTOSTART con Exec=$BIN_DIR/tastiera-wireless --autostart"
    check_deps
    note "Dry-run completato: nessuna modifica effettuata."
    exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BASE="https://github.com/$REPO/releases/latest/download"
curl -fsSL -o "$TMP/$TARBALL" "$BASE/$TARBALL"
curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
(cd "$TMP" && grep -F "  $TARBALL" SHA256SUMS | sha256sum -c -)
tar -xzf "$TMP/$TARBALL" -C "$TMP"

act mkdir -p "$BIN_DIR"
act install -m 755 "$TMP/tastiera-wireless" "$BIN_DIR/tastiera-wireless"

note "Installazione della regola udev (richiede sudo, conferma visibile):"
printf '%s\n' "$RULE_CONTENT" > "$TMP/tastiera-wireless.rules"
act sudo install -m 644 "$TMP/tastiera-wireless.rules" "$RULE"
act sudo udevadm control --reload-rules
act sudo udevadm trigger --subsystem-match=misc --subsystem-match=input

act mkdir -p "$(dirname "$AUTOSTART")"
cat > "$TMP/tastiera-wireless.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Tastiera Wireless
Comment=Condividi la tastiera con gli altri PC della rete locale
Exec=$BIN_DIR/tastiera-wireless --autostart
X-GNOME-Autostart-enabled=true
NoDisplay=true
EOF
act install -m 644 "$TMP/tastiera-wireless.desktop" "$AUTOSTART"

check_deps
note "Installazione completata: avvia 'tastiera-wireless' dal menu o rilogga per l'avvio automatico."
