#!/bin/sh
set -eu

BIN="${HOME}/.local/bin/gateshell"
CONFIG="${HOME}/.config/gateshell/config.json"
AUDIT="${HOME}/.local/share/gateshell/audit.log"

if [ -x "$BIN" ]; then
  rm "$BIN"
fi
printf 'Removed GateShell binary if it was installed.\n'
printf 'Config and audit log were preserved:\n  %s\n  %s\n' "$CONFIG" "$AUDIT"
printf 'Remove those files manually only if you no longer need them.\n'
