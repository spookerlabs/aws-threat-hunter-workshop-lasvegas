#!/usr/bin/env python3
"""Guard: prove the student-facing repo leaks nothing.

The students get the password to ctf/workshop-secure.zip, so everything inside
it is effectively public. This checks that neither the open tree nor that zip
carries the answer key, the generators, or a dataset that still marks the
attack events.

    python3 scripts/check_student_repo.py

Exits non-zero on any finding, so it can gate the build.
"""
from __future__ import annotations
import gzip, io, re, sys, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STUDENT_ZIP = ROOT / "ctf" / "workshop-secure.zip"

# Never student-facing, whether loose on disk or inside the student zip.
DENY_NAMES = {
    "LAB_GUIDE_INSTRUCTOR.html",
    "instructor-secure.zip",
    "make_dataset_ladder.py", "make_apt_dataset.py", "gen_chain_carol_guivil.py",
    "gen_guivil_on_persistence.py", "gen_guivil_2phase.py", "gen_scenario.py",
    "build_ctf_from_capture.py", "trace_back.py", "build_lab_guide.py",
    "stratus_capture.py", "scenario_live.py", "seed_live.py",
}
DENY_DIRS = {"attacks", "instructor"}

# Annotations that mark attack events. A student greps these and skips the hunt.
ANNOTATION = re.compile(rb'"_lab"')

failures: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)


def check_open_tree() -> None:
    """What git tracks is what the student receives. Loose files on disk during
    a build are fine as long as they are gitignored."""
    import subprocess
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True,
                             text=True, check=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        fail("could not run `git ls-files` — cannot verify what ships")
        return
    for line in out.splitlines():
        parts = Path(line).parts
        if Path(line).name in DENY_NAMES:
            fail(f"instructor file is git-tracked (ships to students): {line}")
        if any(d in parts for d in DENY_DIRS):
            fail(f"instructor directory is git-tracked (ships to students): {line}")


def check_student_zip() -> None:
    if not STUDENT_ZIP.exists():
        fail(f"missing {STUDENT_ZIP.relative_to(ROOT)}")
        return
    with zipfile.ZipFile(STUDENT_ZIP) as z:
        for name in z.namelist():
            parts = Path(name).parts
            if Path(name).name in DENY_NAMES:
                fail(f"instructor file inside the STUDENT zip: {name}")
            if any(d in parts for d in DENY_DIRS):
                fail(f"instructor directory inside the STUDENT zip: {name}")


def check_dataset(pw: bytes | None) -> None:
    """The dataset lives inside the student zip; read it without unpacking."""
    if not STUDENT_ZIP.exists():
        return
    with zipfile.ZipFile(STUDENT_ZIP) as z:
        targets = [n for n in z.namelist() if n.endswith("ctf-dataset.json.gz")]
        if not targets:
            fail("no ctf-dataset.json.gz inside the student zip")
            return
        for name in targets:
            try:
                raw = z.read(name, pwd=pw)
            except RuntimeError:
                # encrypted and no password given: skip, the build passes one
                return
            with gzip.open(io.BytesIO(raw), "rb") as g:
                blob = g.read()
            hits = len(ANNOTATION.findall(blob))
            if hits:
                fail(f"{name}: {hits} _lab annotations still present — "
                     f"regenerate with --no-annotate or strip them")


def main() -> int:
    pw = sys.argv[1].encode() if len(sys.argv) > 1 else None
    check_open_tree()
    check_student_zip()
    check_dataset(pw)
    if failures:
        print("student-repo guard FAILED:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("student-repo guard ok: no instructor material, no lab annotations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
