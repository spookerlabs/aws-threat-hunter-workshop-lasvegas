#!/usr/bin/env bash
# INSTRUCTOR ONLY. Rebuilds the two encrypted bundles, then removes the open
# copies so nothing leaks into the public repo.
#
#   ctf/workshop-secure.zip     STUDENT tier  — password handed out in class
#   ctf/instructor-secure.zip   INSTRUCTOR tier — password NEVER shared
#
# The student tier must never contain the answer key or the generators: the
# students get its password, so anything inside it is effectively public.
#
#   bash scripts/build_secure_zip.sh                        # prompts for both
#   bash scripts/build_secure_zip.sh STUDENT_PW INSTR_PW
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# ---- the two tiers. Edit here, not below. ------------------------------------
STUDENT_FILES=(
  ctf/operation-meridian-drift.html
  ctf/README.html
  ctf/README.md
  ctf/ctf-dataset.json.gz
)
INSTRUCTOR_FILES=(
  ctf/LAB_GUIDE_INSTRUCTOR.html
)
INSTRUCTOR_SCRIPTS=(
  make_dataset_ladder.py make_apt_dataset.py gen_chain_carol_guivil.py
  gen_guivil_on_persistence.py gen_guivil_2phase.py gen_scenario.py
  build_ctf_from_capture.py trace_back.py build_lab_guide.py
  stratus_capture.py scenario_live.py seed_live.py
)
# -----------------------------------------------------------------------------

PW="${1:-}"; IPW="${2:-}"
if [ -z "$PW" ]; then
  read -rsp "STUDENT password (handed out in class): " PW; echo
  read -rsp "Confirm: " PW2; echo
  [ "$PW" = "$PW2" ] || { echo "passwords differ"; exit 1; }
fi
if [ -z "$IPW" ]; then
  read -rsp "INSTRUCTOR password (never shared): " IPW; echo
  read -rsp "Confirm: " IPW2; echo
  [ "$IPW" = "$IPW2" ] || { echo "passwords differ"; exit 1; }
fi
[ "$PW" != "$IPW" ] || { echo "error: the two passwords must differ — that is the whole point"; exit 1; }

# validate the CTF before packaging — never lock broken material
if [ -f ctf/operation-meridian-drift.html ]; then
  python3 scripts/check_ctf.py || { echo "aborted: fix the CTF before packaging"; exit 1; }
fi

# the dataset must carry no lab annotations: _lab tags mark the attack events
# and hand the flag to anyone running grep.
if [ -f ctf/ctf-dataset.json.gz ]; then
  if zcat ctf/ctf-dataset.json.gz | grep -q '"_lab"'; then
    echo "aborted: ctf/ctf-dataset.json.gz still carries _lab annotations."
    echo "         regenerate with --no-annotate, or strip them before packaging."
    exit 1
  fi
fi

stage_into() {  # $1=stage dir, then file list on stdin
  local stage="$1"
  while read -r f; do
    [ -f "$f" ] || continue
    mkdir -p "$stage/$(dirname "$f")"
    cp "$f" "$stage/$f"
    echo "$f"
  done
}

# ---- student bundle ----------------------------------------------------------
SSTAGE="$(mktemp -d)"; trap 'rm -rf "$SSTAGE" "${ISTAGE:-}"' EXIT
copied=$(printf '%s\n' "${STUDENT_FILES[@]}" | stage_into "$SSTAGE" | wc -l)
[ "$copied" -gt 0 ] || { echo "error: no student files found — did you unlock first?"; exit 1; }

rm -f ctf/workshop-secure.zip
( cd "$SSTAGE" && zip -qr -P "$PW" "$ROOT/ctf/workshop-secure.zip" . )

# ---- instructor bundle -------------------------------------------------------
ISTAGE="$(mktemp -d)"
printf '%s\n' "${INSTRUCTOR_FILES[@]}" | stage_into "$ISTAGE" >/dev/null
mkdir -p "$ISTAGE/scripts"
for s in "${INSTRUCTOR_SCRIPTS[@]}"; do
  [ -f "scripts/$s" ] && cp "scripts/$s" "$ISTAGE/scripts/"
done
[ -d scripts/attacks ] && cp -r scripts/attacks "$ISTAGE/scripts/"

rm -f ctf/instructor-secure.zip
( cd "$ISTAGE" && zip -qr -P "$IPW" "$ROOT/ctf/instructor-secure.zip" . )

# ---- remove the open copies --------------------------------------------------
rm -f "${STUDENT_FILES[@]}" "${INSTRUCTOR_FILES[@]}"
for s in "${INSTRUCTOR_SCRIPTS[@]}"; do rm -f "scripts/$s"; done
rm -rf scripts/attacks

# ---- prove the student bundle is clean --------------------------------------
python3 scripts/check_student_repo.py || {
  echo "aborted: the student bundle failed its own guard — see above."
  exit 1
}

echo "[ok] ctf/workshop-secure.zip    ($(du -h ctf/workshop-secure.zip | cut -f1))  student tier"
echo "[ok] ctf/instructor-secure.zip  ($(du -h ctf/instructor-secure.zip | cut -f1))  instructor tier — do NOT ship"
echo
echo "     Students run:  bash unlock.sh"
echo "     instructor-secure.zip is gitignored. Keep your own copy."
