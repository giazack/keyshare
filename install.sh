#!/usr/bin/env bash
# Installa KeyShare da una release GitHub (o la rimuove).
set -euo pipefail

REPO="${TW_REPO:-giannizacchia/keyshare}"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
RULE="/etc/udev/rules.d/60-keyshare.rules"
SERVICE="$HOME/.config/systemd/user/keyshare.service"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/tastiera-wireless"

# Artifact della vecchia installazione ("Tastiera Wireless"): vanno rimossi
# quando si passa a KeyShare, altrimenti restano due servizi che condividono
# la stessa configurazione e gli stessi device di input.
LEGACY_BIN="$BIN_DIR/tastiera-wireless"
LEGACY_RULE="/etc/udev/rules.d/60-tastiera-wireless.rules"
LEGACY_SERVICE="$HOME/.config/systemd/user/tastiera-wireless.service"
LEGACY_AUTOSTART="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/tastiera-wireless.desktop"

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

# Come `act`, ma tollera il comando già assente (servizio/rule non installati).
act_soft() {
    if $DRY_RUN; then
        printf '+'; printf ' %q' "$@"; printf '\n'
    else
        "$@" || true
    fi
}

note() { printf '%s\n' "$*"; }

# Rimuove gli artifact della versione precedente, disabilitando prima il
# servizio vecchio per evitare due istanze in simultanea.
remove_legacy() {
    act_soft systemctl --user disable --now tastiera-wireless.service
    act rm -f "$LEGACY_BIN"
    act_soft sudo rm -f "$LEGACY_RULE"
    act rm -f "$LEGACY_SERVICE"
    act rm -f "$LEGACY_AUTOSTART"
    act_soft systemctl --user daemon-reload
}

case "$(uname -m)" in
    x86_64) TARGET="x86_64-unknown-linux-gnu" ;;
    aarch64) TARGET="aarch64-unknown-linux-gnu" ;;
    *) echo "Architettura non supportata: $(uname -m)" >&2; exit 2 ;;
esac

TARBALL="keyshare-$TARGET.tar.gz"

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
    note "Rimozione di KeyShare ($(if $DRY_RUN; then echo 'simulata'; else echo 'reale'; fi)):"
    act rm -f "$BIN_DIR/keyshare"
    act sudo rm -f "$RULE"
    act sudo udevadm control --reload-rules
    act sudo udevadm trigger --subsystem-match=misc --subsystem-match=input
    act systemctl --user disable --now keyshare.service
    act rm -f "$SERVICE"
    remove_legacy
    act systemctl --user daemon-reload
    if $PURGE; then
        act rm -rf "$CONFIG_DIR"
    else
        note "Configurazione lasciata in $CONFIG_DIR (usare --purge per rimuoverla)."
    fi
    note "Disinstallazione completata."
    exit 0
fi

note "Installazione di KeyShare per $TARGET da github.com/$REPO"
note "  binario:   $BIN_DIR/keyshare"
note "	regola:    $RULE"
note "  servizio:  $SERVICE (avvio automatico alla sessione grafica)"
remove_legacy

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
tar --no-same-owner -xzf "$TMP/$TARBALL" -C "$TMP" keyshare

act mkdir -p "$BIN_DIR"
act install -m 755 "$TMP/keyshare" "$BIN_DIR/keyshare"

note "Installazione della regola udev (richiede sudo, conferma visibile):"
printf '%s\n' "$RULE_CONTENT" > "$TMP/keyshare.rules"
act sudo install -m 644 "$TMP/keyshare.rules" "$RULE"
act sudo udevadm control --reload-rules
act sudo udevadm trigger --subsystem-match=misc --subsystem-match=input

act mkdir -p "$(dirname "$SERVICE")"
EXEC_PATH="${BIN_DIR//%/%%}/keyshare"
cat > "$TMP/keyshare.service" <<EOF
[Unit]
Description=KeyShare - keyboard sharing over the local network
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
act install -m 644 "$TMP/keyshare.service" "$SERVICE"
# I vecchi artifact sono già stati rimossi da `remove_legacy` all'inizio.
act systemctl --user daemon-reload
act systemctl --user enable --now keyshare.service

check_deps
note "Installazione completata: l'app si avvia da sola alla sessione grafica. Avvia 'keyshare' dal menu per usarla subito."
