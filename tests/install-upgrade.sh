#!/usr/bin/env bash
# Verifica che l'installer ripulisca gli artifact della vecchia installazione:
# senza questa pulizia restano due servizi/binary che condividono config e input.
set -euo pipefail
cd "$(dirname "$0")/.."

out="$(bash install.sh --dry-run 2>&1)"

for pat in \
    'disable --now tastiera-wireless\.service' \
    '/etc/udev/rules\.d/60-tastiera-wireless\.rules' \
    'autostart/tastiera-wireless\.desktop' \
    'bin/tastiera-wireless' \
    'rm -f .*tastiera-wireless\.service'
do
    if ! grep -Eq -- "$pat" <<<"$out"; then
        echo "MANCA NEL DRY-RUN: $pat" >&2
        exit 1
    fi
done

echo "legacy cleanup presente nel dry-run"
