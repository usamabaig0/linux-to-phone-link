"""Strict canonical path validation blocking traversal and symlink escapes."""

from __future__ import annotations

import os
import re
from pathlib import Path

_MALICIOUS_SEGMENTS = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.IGNORECASE)
_DRIVE_PREFIX = re.compile(r"^[a-zA-Z]:")


class PathRejectedError(ValueError):
    """Raised when a peer-supplied path violates containment rules."""


def sanitize_relative_path(raw: str) -> str:
    """Validate and normalize a peer-supplied relative path using POSIX slashes."""
    if not isinstance(raw, str) or not raw:
        raise PathRejectedError("Empty path")
    if "\x00" in raw:
        raise PathRejectedError("Null byte in path")
    if any(ord(c) < 0x20 for c in raw):
        raise PathRejectedError("Control character in path")
    if raw.startswith("/") or raw.startswith("\\"):
        raise PathRejectedError("Absolute path not allowed")
    if _DRIVE_PREFIX.match(raw):
        raise PathRejectedError("Drive prefix not allowed")
    # Reject raw backslashes and URL-encoded traversal tricks
    lower = raw.lower()
    if "%2e" in lower or "%2f" in lower or "%5c" in lower or "%00" in lower:
        raise PathRejectedError("Encoded traversal token not allowed")
    normalized = raw.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        raise PathRejectedError("Path resolves to empty")
    for part in parts:
        if part == "..":
            raise PathRejectedError("Parent directory traversal not allowed")
        if _MALICIOUS_SEGMENTS.match(part):
            raise PathRejectedError(f"Reserved filename not allowed: {part}")
    return "/".join(parts)


def resolve_safe_path(root: str | Path, relative_path: str) -> Path:
    """Resolve relative_path inside root and reject symlink escapes."""
    clean = sanitize_relative_path(relative_path)
    root_real = Path(root).resolve(strict=False)
    candidate = root_real / clean
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise PathRejectedError(f"Path escapes allowed root: {relative_path}") from exc
    # Double-check symlink chain components that exist
    cur = root_real
    for part in clean.split("/"):
        cur = cur / part
        if os.path.islink(cur):
            target_real = cur.resolve(strict=False)
            try:
                target_real.relative_to(root_real)
            except ValueError as exc:
                raise PathRejectedError(f"Symlink escapes allowed root: {relative_path}") from exc
    return resolved
