"""Sanitizer that redacts sensitive fields before exporting diagnostic logs."""

from __future__ import annotations

import re

_PATTERNS = [
    # Key/value secrets (passphrase, password, token, secret, authorization)
    (
        re.compile(
            r"(?i)\b(passphrase|password|psk|token|secret|auth_key|api_key|bearer|cookie|session_key)"
            r"(\s*[:=]\s*|\s+)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    # Authorization Bearer header
    (
        re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        r"\1[REDACTED]",
    ),
    # Email addresses
    (
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    # Phone numbers (international or 10+ digits with separators)
    (
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{3}\)?[\s.\-])\d{3}[\s.\-]\d{4}(?!\w)|\+\d{8,15}"),
        "[REDACTED_PHONE]",
    ),
    # IPv4 addresses
    (
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        "[REDACTED_IP]",
    ),
    # IPv6 addresses (full/compressed)
    (
        re.compile(
            r"(?i)(?:(?<![:\w])(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?(?![:\w])"
            r"|(?<![:\w])::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4}\b"
            r"|\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b)"
        ),
        "[REDACTED_IPV6]",
    ),
    # User home paths
    (
        re.compile(r"/home/[^/\s]+"),
        "/home/[USER]",
    ),
    # SSID hints
    (
        re.compile(r"(?i)\b(ssid\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"),
        r"\1[REDACTED_SSID]",
    ),
]


class DiagnosticTextSanitizer:
    """Redacts PII, network addresses, credentials, and home paths from logs."""

    @staticmethod
    def sanitize(text: str) -> str:
        out = text
        for pattern, replacement in _PATTERNS:
            out = pattern.sub(replacement, out)
        return out
