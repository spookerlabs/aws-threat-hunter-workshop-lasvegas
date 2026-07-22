#!/usr/bin/env bash
# Unlock the workshop material. Run this in class once you have the password.
# Extracts ctf/workshop-secure.zip into place: the CTF, the dataset, and the
# lab datasets. After this, ctf/operation-meridian-drift.html and
# ctf/ctf-dataset.json.gz exist and the pipeline can run.
#
#   bash unlock.sh              # prompts for password
#   bash unlock.sh PASSWORD     # non-interactive
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SECURE="$ROOT/ctf/workshop-secure.zip"

[ -f "$SECURE" ] || { echo "error: ctf/workshop-secure.zip not found"; exit 1; }

PW="${1:-}"
if [ -z "$PW" ]; then
  read -rsp "Workshop password (from your instructor): " PW; echo
fi

echo "Unlocking..."
if unzip -o -P "$PW" -q "$SECURE" -d "$ROOT"; then
  echo
  echo "[ok] Unlocked. You now have:"
  echo "     ctf/operation-meridian-drift.html   <- open this in your browser"
  echo "     ctf/ctf-dataset.json.gz             <- gunzip -k it, then run the pipeline"
  echo
  echo "Next: gunzip -k ctf/ctf-dataset.json.gz  &&  see ctf/START_HERE.md"
else
  echo
  echo "error: wrong password, or the zip is corrupted."
  exit 1
fi
