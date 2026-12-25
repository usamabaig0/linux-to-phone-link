#!/usr/bin/env python3
"""Verify zero forbidden third-party brand labels appear in the repository."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Case-insensitive forbidden tokens (proprietary third-party labels and legacy identifiers)
FORBIDDEN_PATTERNS = [
    r"\bmicrosoft\b",
    r"\bphone[\s_-]?link\b(?!.*)",
    r"\blink[\s_-]+to[\s_-]+windows\b",
    r"\byour[\s_-]?phone\b",
    r"\bms-phone\b",
    r"\bcom\.microsoft\b",
    r"\bappmanager\b",
    r"\boneauth\b",
    r"\blibnano\b",
    r"\bphoneexperiencehost\b",
    r"\bwindows\b",
    r"\bypp\b",
    r"\bsccd\b",
    r"\bwinui\b",
    r"\bwinrt\b",
    r"\bmsal\b",
    r"\bwekyb3d8bbwe\b",
]
# Wait: "Linux to Phone Link" intentionally contains "Phone Link", so check specifically
# for standalone "Phone Link" NOT preceded by "Linux to "!
COMBINED_PATTERNS = [
    ("microsoft", re.compile(r"microsoft", re.IGNORECASE)),
    ("link_to_windows", re.compile(r"link[\s_-]+to[\s_-]+windows", re.IGNORECASE)),
    ("yourphone", re.compile(r"\byour[_-]?phone\b", re.IGNORECASE)),
    ("ms-phone", re.compile(r"ms-phone", re.IGNORECASE)),
    ("appmanager", re.compile(r"appmanager", re.IGNORECASE)),
    ("oneauth", re.compile(r"oneauth", re.IGNORECASE)),
    ("libnano", re.compile(r"libnano", re.IGNORECASE)),
    ("phoneexperiencehost", re.compile(r"phoneexperiencehost", re.IGNORECASE)),
    ("standalone_windows", re.compile(r"\bwindows\b", re.IGNORECASE)),
    ("ypp", re.compile(r"\bypp\b", re.IGNORECASE)),
    ("sccd", re.compile(r"\bsccd\b", re.IGNORECASE)),
    ("winui", re.compile(r"\bwinui\b", re.IGNORECASE)),
    ("winrt", re.compile(r"\bwinrt\b", re.IGNORECASE)),
    ("msal", re.compile(r"\bmsal\b", re.IGNORECASE)),
    ("wekyb3d8bbwe", re.compile(r"wekyb3d8bbwe", re.IGNORECASE)),
    (
        "bare_phone_link",
        re.compile(r"(?<!linux to )\bphone[\s_-]+link\b", re.IGNORECASE),
    ),
]

SKIP_DIRS = {".git", ".gradle", "build", ".planning", "__pycache__", "dist"}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".jar", ".jks", ".apk", ".pyc", ".ico", ".zip"}
# Stock Gradle wrapper scripts carry generic multi-OS shell/batch comments
SKIP_FILES = {"gradlew", "gradlew.bat", "audit_brand.py"}
# Ignore explicit negative-assertion lines inside tests checking forbidden strings are absent
IGNORE_LINE_SUBSTRINGS = ('"link to " + "windows"',)


def scan_repo() -> list[tuple[str, int, str, str]]:
    hits: list[tuple[str, int, str, str]] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = set(path.relative_to(ROOT).parts)
        if rel_parts & SKIP_DIRS:
            continue
        if path.name in SKIP_FILES or path.suffix.lower() in SKIP_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        rel = str(path.relative_to(ROOT))
        for lineno, line in enumerate(text.splitlines(), 1):
            if any(tok in line for tok in IGNORE_LINE_SUBSTRINGS):
                continue
            for label, pat in COMBINED_PATTERNS:
                if pat.search(line):
                    hits.append((rel, lineno, label, line.strip()[:120]))
    return hits


def main() -> int:
    hits = scan_repo()
    if hits:
        print(f"FAIL: {len(hits)} forbidden label match(es) found:")
        for rel, lineno, label, snippet in hits[:50]:
            print(f"  {rel}:{lineno} [{label}] {snippet}")
        return 1
    print("PASS: 0 forbidden third-party brand labels found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
