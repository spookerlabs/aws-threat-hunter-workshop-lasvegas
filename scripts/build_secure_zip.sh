#!/usr/bin/env bash
# INSTRUCTOR ONLY. Rebuilds ctf/workshop-secure.zip from the current sensitive
# files, then removes the open copies so nothing leaks into the public repo.
#
# Run this whenever you edit the CTF, the dataset, or the lab data.
#
#   bash scripts/build_secure_zip.sh              # prompts for password
#   bash scripts/build_secure_zip.sh PASSWORD
#
# The sensitive files are expected to exist (unlocked) when you run this:
#   ctf/operation-meridian-drift.html, ctf/README.{html,md}, ctf/ctf-dataset.json.gz
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PW="${1:-}"
if [ -z "$PW" ]; then
  read -rsp "Password for workshop-secure.zip: " PW; echo
  read -rsp "Confirm: " PW2; echo
  [ "$PW" = "$PW2" ] || { echo "passwords differ"; exit 1; }
fi

# valida o CTF antes de empacotar — não tranca material quebrado
if [ -f ctf/operation-meridian-drift.html ]; then
  python3 scripts/check_ctf.py || { echo "abortado: corrija o CTF antes de empacotar"; exit 1; }
fi

STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/ctf"

# collect the sensitive files that currently exist
copied=0
for f in ctf/operation-meridian-drift.html ctf/README.html ctf/README.md \
         ctf/ctf-dataset.json.gz ctf/LAB_GUIDE_INSTRUCTOR.html; do
  [ -f "$f" ] && { mkdir -p "$STAGE/$(dirname "$f")"; cp "$f" "$STAGE/$f"; copied=$((copied+1)); }
done

# sensitive scripts — generators/attacks that reveal the CTF story. Locked.
mkdir -p "$STAGE/scripts"
for s in make_dataset_ladder.py make_apt_dataset.py gen_chain_carol_guivil.py \
         gen_guivil_on_persistence.py gen_guivil_2phase.py gen_scenario.py \
         build_ctf_from_capture.py trace_back.py build_lab_guide.py \
         stratus_capture.py scenario_live.py seed_live.py; do
  [ -f "scripts/$s" ] && cp "scripts/$s" "$STAGE/scripts/"
done
[ -d scripts/attacks ] && cp -r scripts/attacks "$STAGE/scripts/"

[ "$copied" -gt 0 ] || { echo "error: no sensitive files found — did you unlock first?"; exit 1; }

# build the encrypted zip
rm -f ctf/workshop-secure.zip
( cd "$STAGE" && zip -qr -P "$PW" "$ROOT/ctf/workshop-secure.zip" . )

# now remove the OPEN copies so they never hit the public repo
rm -f ctf/operation-meridian-drift.html ctf/README.html ctf/README.md \
      ctf/ctf-dataset.json.gz ctf/LAB_GUIDE_INSTRUCTOR.html
for s in make_dataset_ladder.py make_apt_dataset.py gen_chain_carol_guivil.py \
         gen_guivil_on_persistence.py gen_guivil_2phase.py gen_scenario.py \
         build_ctf_from_capture.py trace_back.py build_lab_guide.py \
         stratus_capture.py scenario_live.py seed_live.py; do
  rm -f "scripts/$s"
done
rm -rf scripts/attacks

echo "[ok] ctf/workshop-secure.zip rebuilt ($(du -h ctf/workshop-secure.zip | cut -f1))."
echo "     open copies removed from disk — safe to commit & push."
echo "     students run:  bash unlock.sh"
