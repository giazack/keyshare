#!/usr/bin/env bash
# Installa Tastiera Wireless da una release GitHub (o la rimuove).
set -euo pipefail

REPO="${TW_REPO:-gianni/tastiera-wireless}"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
RULE="/etc/udev/rules.d/60-tastiera-wireless.rules"
SERVICE="$HOME/.config/systemd/user/tastiera-wireless.service"
OLD_AUTOSTART="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/tastiera-wireless.desktop"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/tastiera-wireless"

DRY_RUN=false
UNINSTALL=false
PURGE=false

usage() {
    cat <<'EOF'
Uso: install.sh [opzioni]

  (nessuna opzione)  installa binario, regola udev e servizio systemd utente (avvio automatico)
  --uninstall        rimuove binario, regola udev e servizio (tiene la config)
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

# I percorsi usati per installare/rimuovere devono essere assoluti.
case "$BIN_DIR|$CONFIG_DIR" in
    /*\|/*) ;;
    *) echo "BIN_DIR e CONFIG_DIR devono essere percorsi assoluti (BIN_DIR=$BIN_DIR, CONFIG_DIR=$CONFIG_DIR)" >&2; exit 2 ;;
esac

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
    act systemctl --user disable --now tastiera-wireless.service
    act rm -f "$SERVICE"
    act rm -f "$OLD_AUTOSTART"
    act systemctl --user daemon-reload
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
note "  servizio:  $SERVICE (avvio automatico alla sessione grafica)"

if $DRY_RUN; then
    note "Scarica https://github.com/$REPO/releases/latest/download/$TARBALL"
    note "Scarica https://github.com/$REPO/releases/latest/download/SHA256SUMS"
    note "Verifica sha256sum -c della riga $TARBALL"
    note "Estrae il binario e lo installa con install -m 755"
    note "Installa la regola udev con sudo, poi udevadm control --reload-rules && udevadm trigger"
    note "Crea $SERVICE e lo abilita con systemctl --user enable --now"
    check_deps
    note "Dry-run completato: nessuna modifica effettuata."
    exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BASE="https://github.com/$REPO/releases/latest/download"
curl --proto '=https' --fail --silent --show-error --location -o "$TMP/$TARBALL" "$BASE/$TARBALL"
curl --proto '=https' --fail --silent --show-error --location -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS"
(cd "$TMP" && grep -F "  $TARBALL" SHA256SUMS | sha256sum -c -)
# Il tarball contiene solo il binario: estrazione senza privilegi/owner remoti.
tar --no-same-owner -xzf "$TMP/$TARBALL" -C "$TMP" tastiera-wireless

act mkdir -p "$BIN_DIR"
act install -m 755 "$TMP/tastiera-wireless" "$BIN_DIR/tastiera-wireless"

note "Installazione della regola udev (richiede sudo, conferma visibile):"
printf '%s\n' "$RULE_CONTENT" > "$TMP/tastiera-wireless.rules"
act sudo install -m 644 "$TMP/tastiera-wireless.rules" "$RULE"
act sudo udevadm control --reload-rules
act sudo udevadm trigger --subsystem-match=misc --subsystem-match=input

act mkdir -p "$(dirname "$SERVICE")"
EXEC_PATH="${BIN_DIR//%/%%}/tastiera-wireless"
cat > "$TMP/tastiera-wireless.service" <<EOF
[Unit]
Description=Tastiera Wireless - condivisione tastiera in rete locale
After=graphical-session.target
PartOf=graphical-session.target

[Service]
Type=simple
ExecStart="$EXEC_PATH" --autostart
Restart=on-failure
RestartSec=3

[Install]
WantedBy=graphical-session.target
EOF
act install -m 644 "$TMP/tastiera-wireless.service" "$SERVICE"
# Evita due istanze: chiunque abbia una versione precedente con il file autostart.
act rm -f "$OLD_AUTOSTART"
act systemctl --user daemon-reload
act systemctl --user enable --now tastiera-wireless.service

check_deps
note "Installazione completata: l'app si avvia da sola alla sessione grafica. Avvia 'tastiera-wireless' dal menu per usarla subito."
