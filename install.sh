#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DEST="${HOME}/.local/bin"
mkdir -p "$DEST"
cargo install --path "$ROOT" --root "${HOME}/.local"
printf '\nGateShell installed at %s/gateshell\n' "$DEST"
printf 'Next: %s/gateshell setup\n' "$DEST"
printf 'This installer does not change your login shell or Terminal profile.\n'
