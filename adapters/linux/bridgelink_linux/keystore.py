"""Linux identity and per-device key storage with optional Secret Service hook."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from bridgelink_core.crypto import DeviceIdentityKeys, b64d, b64e

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_safe_id(value: str, label: str = "identifier") -> str:
    """Validate an identifier used in filenames/paths, rejecting '.', '..', and leading '-'."""
    if not isinstance(value, str) or not value or ".." in value or not _SAFE_ID_RE.match(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


def _validate_device_id(device_id: str) -> str:
    return validate_safe_id(device_id, "device_id")


def _write_private_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class LinuxIdentityStore:
    """Stores persistent P-256 identity keys and per-device 32-byte DB keys.

    Uses Secret Service (`secret-tool`) when a session bus is active and falls
    back cleanly to 0600 files under `<data_dir>/keys/`.
    """

    def __init__(
        self,
        data_dir: str | Path,
        service_name: str = "bridgelink.keys",
        use_secret_service: bool = True,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass
        self.keys_dir = self.data_dir / "keys"
        self.keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.keys_dir, 0o700)
        except OSError:
            pass
        self.identity_path = self.data_dir / "identity.pkcs8"
        self.service_name = service_name
        self._use_secret_service = use_secret_service

    def _secret_tool_available(self) -> bool:
        if not self._use_secret_service:
            return False
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return False
        return shutil.which("secret-tool") is not None

    def _ss_lookup(self, device_id: str) -> Optional[bytes]:
        if not self._secret_tool_available():
            return None
        try:
            res = subprocess.run(
                [
                    "secret-tool",
                    "lookup",
                    "service",
                    self.service_name,
                    "device_id",
                    device_id,
                ],
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            if res.returncode != 0:
                return None
            text = res.stdout.decode("ascii", errors="strict").strip()
            if not text:
                return None
            raw = b64d(text)
            return raw if len(raw) == 32 else None
        except Exception:
            return None

    def _ss_store(self, device_id: str, key: bytes) -> bool:
        if not self._secret_tool_available():
            return False
        try:
            res = subprocess.run(
                [
                    "secret-tool",
                    "store",
                    f"--label=BridgeLink DB Key ({device_id})",
                    "service",
                    self.service_name,
                    "device_id",
                    device_id,
                ],
                input=b64e(key).encode("ascii"),
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            return res.returncode == 0
        except Exception:
            return False

    def _ss_clear(self, device_id: str) -> bool:
        if not self._secret_tool_available():
            return False
        try:
            res = subprocess.run(
                [
                    "secret-tool",
                    "clear",
                    "service",
                    self.service_name,
                    "device_id",
                    device_id,
                ],
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            return res.returncode == 0
        except Exception:
            return False

    def device_key_path(self, device_id: str) -> Path:
        safe_id = _validate_device_id(device_id)
        return self.keys_dir / f"{safe_id}.key"

    def load_or_create_identity(self) -> DeviceIdentityKeys:
        if self.identity_path.is_file():
            data = self.identity_path.read_bytes()
            return DeviceIdentityKeys.from_pkcs8_der(data)
        keys = DeviceIdentityKeys.generate()
        _write_private_file(self.identity_path, keys.to_pkcs8_der())
        return keys

    def get_or_create_device_key(self, device_id: str) -> bytes:
        safe_id = _validate_device_id(device_id)
        key_path = self.device_key_path(safe_id)

        if key_path.is_file():
            raw = key_path.read_bytes()
            if len(raw) == 32:
                return raw

        ss_key = self._ss_lookup(safe_id)
        if ss_key is not None:
            return ss_key

        new_key = secrets.token_bytes(32)
        if not self._ss_store(safe_id, new_key):
            _write_private_file(key_path, new_key)
        return new_key

    def delete_device_key(self, device_id: str) -> bool:
        safe_id = _validate_device_id(device_id)
        removed = self._ss_clear(safe_id)
        key_path = self.device_key_path(safe_id)
        if key_path.exists():
            try:
                key_path.unlink()
                removed = True
            except OSError:
                pass
        return removed
