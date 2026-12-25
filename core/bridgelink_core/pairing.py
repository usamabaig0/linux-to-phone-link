"""Pairing payload builder/parser and rate-limited 6-digit PIN manager."""

from __future__ import annotations

import hmac
import json
import secrets
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Dict, List

from .crypto import b64d, b64e


def build_pairing_uri(
    scheme: str,
    device_name: str,
    os_family: str,
    public_key_spki_b64: str,
    endpoints: List[str],
    pairing_token: bytes,
    ttl_sec: int = 300,
    bt_address: str = "",
) -> str:
    payload = {
        "v": 1,
        "token": b64e(pairing_token),
        "pk": public_key_spki_b64,
        "ep": endpoints,
        "name": device_name,
        "os": os_family,
        "exp": int(time.time()) + ttl_sec,
    }
    if bt_address:
        payload["bt"] = bt_address
    encoded = b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    base = scheme if "://" in scheme else f"{scheme}://pair"
    return f"{base}?d={urllib.parse.quote(encoded, safe='')}"


def parse_pairing_uri(uri: str, expected_scheme: str = "bridgelink") -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(uri.strip())
    if parsed.scheme != expected_scheme:
        raise ValueError(f"Unexpected pairing scheme: {parsed.scheme}")
    qs = urllib.parse.parse_qs(parsed.query)
    if "d" not in qs or not qs["d"]:
        raise ValueError("Pairing URI missing payload parameter 'd'")
    raw = b64d(qs["d"][0])
    doc = json.loads(raw.decode("utf-8"))
    if doc.get("v") != 1:
        raise ValueError(f"Unsupported pairing version: {doc.get('v')}")
    for required in ("token", "pk", "ep", "exp"):
        if required not in doc:
            raise ValueError(f"Pairing payload missing field: {required}")
    return doc


@dataclass
class PinState:
    pin: str
    token: bytes
    expires_at: float
    attempts: int = 0
    max_attempts: int = 5
    locked_until: float = 0.0


class PairingPinManager:
    """One-time 6-digit PIN with TTL and exponential failure backoff."""

    def __init__(
        self,
        ttl_sec: float = 300.0,
        max_attempts: int = 5,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._ttl = ttl_sec
        self._max_attempts = max_attempts
        self._clock = clock or time.monotonic
        self._state: PinState | None = None

    def issue(self) -> PinState:
        now = self._clock()
        pin = f"{secrets.randbelow(1_000_000):06d}"
        token = secrets.token_bytes(16)
        self._state = PinState(
            pin=pin,
            token=token,
            expires_at=now + self._ttl,
            max_attempts=self._max_attempts,
        )
        return self._state

    @property
    def current(self) -> PinState | None:
        if self._state and self._clock() > self._state.expires_at:
            self._state = None
        return self._state

    def verify(self, candidate: str) -> bool:
        st = self.current
        if st is None:
            return False
        now = self._clock()
        if now < st.locked_until:
            return False
        if st.attempts >= st.max_attempts:
            return False
        if hmac.compare_digest(st.pin, candidate.strip()):
            self._state = None
            return True
        st.attempts += 1
        backoff = min(60.0, 2.0 ** st.attempts)
        st.locked_until = now + backoff
        return False

    def clear(self) -> None:
        self._state = None
