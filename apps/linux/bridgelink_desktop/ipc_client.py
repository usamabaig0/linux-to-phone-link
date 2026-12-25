"""Authenticated Unix-socket IPC client for the BridgeLink Linux daemon."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from typing import Any, Dict, Optional

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CORE_DIR = str(_REPO_ROOT / "core")
if _CORE_DIR not in sys.path and (_REPO_ROOT / "core").is_dir():
    sys.path.insert(0, _CORE_DIR)

from bridgelink_core.config import BrandConfig, load_brand_config


class IpcError(RuntimeError):
    """Base error for BridgeLink daemon IPC failures."""


class DaemonNotRunningError(IpcError):
    """Raised when the daemon Unix socket or auth token cannot be reached."""


class IpcCommandError(IpcError):
    """Raised when the daemon rejects or fails an IPC command."""

    def __init__(self, message: str, response: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.response = response or {}


class BridgeIpcClient:
    """Connects to `<runtime_dir>/bridgelink-ipc.sock` using `<runtime_dir>/ipc.token`."""

    _MAX_RESPONSE_BYTES = 8 * 1024 * 1024

    def __init__(
        self,
        runtime_dir: str | Path | None = None,
        timeout: float = 5.0,
        brand_config_path: str | Path | None = None,
    ) -> None:
        self.config: BrandConfig = load_brand_config(brand_config_path)
        self.runtime_dir: Path = self._resolve_runtime_dir(runtime_dir)
        self.socket_path: Path = self.runtime_dir / self.config.ipc_socket_name
        self.token_path: Path = self.runtime_dir / "ipc.token"
        self.timeout: float = float(timeout)

    def _resolve_runtime_dir(self, override: str | Path | None) -> Path:
        if override is not None:
            return Path(override)
        return self.config.runtime_dir()

    def _read_token(self) -> str:
        if not self.token_path.is_file():
            raise DaemonNotRunningError(
                f"BridgeLink daemon token not found at {self.token_path}. "
                "Start bridgelink-daemon first."
            )
        try:
            token = self.token_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise DaemonNotRunningError(
                f"Unable to read BridgeLink IPC token at {self.token_path}: {exc}"
            ) from exc
        if not token:
            raise DaemonNotRunningError(
                f"BridgeLink IPC token at {self.token_path} is empty."
            )
        return token

    def call(self, cmd: str, args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Send a single authenticated newline-delimited JSON IPC request.

        Returns the parsed response dict (`{"ok": True, "data": ...}`).
        Raises `DaemonNotRunningError` if the socket or token is unreachable,
        or `IpcCommandError` if the daemon returns `ok: False`.
        """
        if not isinstance(cmd, str) or not cmd:
            raise ValueError("IPC command name must be a non-empty string")
        token = self._read_token()
        if not self.socket_path.exists():
            raise DaemonNotRunningError(
                f"BridgeLink daemon socket not found at {self.socket_path}. "
                "Start bridgelink-daemon first."
            )

        payload = {
            "token": token,
            "cmd": cmd,
            "args": dict(args) if args else {},
        }
        wire = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            try:
                sock.connect(str(self.socket_path))
            except OSError as exc:
                raise DaemonNotRunningError(
                    f"Cannot connect to BridgeLink daemon at {self.socket_path}: {exc}"
                ) from exc

            try:
                sock.sendall(wire)
                buf = bytearray()
                while len(buf) < self._MAX_RESPONSE_BYTES:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b"\n" in chunk:
                        break
            except socket.timeout as exc:
                raise IpcError(f"Timed out waiting for daemon response to '{cmd}'") from exc
            except OSError as exc:
                raise DaemonNotRunningError(
                    f"Lost connection to BridgeLink daemon at {self.socket_path}: {exc}"
                ) from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

        raw_line = bytes(buf).split(b"\n", 1)[0].strip()
        if not raw_line:
            raise DaemonNotRunningError(
                "BridgeLink daemon closed the IPC connection without responding."
            )
        try:
            resp = json.loads(raw_line.decode("utf-8"))
        except Exception as exc:
            raise IpcError(f"Invalid JSON response from daemon for '{cmd}': {exc}") from exc

        if not isinstance(resp, dict):
            raise IpcError(f"Unexpected IPC response type for '{cmd}'")

        if not resp.get("ok", False):
            err = str(resp.get("error", "unknown_error"))
            raise IpcCommandError(f"IPC command '{cmd}' failed: {err}", response=resp)
        return resp

    def is_running(self) -> bool:
        try:
            self.status()
            return True
        except IpcError:
            return False

    # -- Convenience helpers matching daemon._dispatch_ipc verbatim --

    def status(self) -> Dict[str, Any]:
        return self.call("status")["data"]

    def pair_info(self) -> Dict[str, Any]:
        return self.call("pair_info")["data"]

    def new_pin(self) -> Dict[str, Any]:
        return self.call("new_pin")["data"]

    def notifications(
        self,
        device_id: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"limit": int(limit)}
        if device_id:
            args["device_id"] = device_id
        return self.call("notifications", args)["data"]

    def messages(
        self,
        thread_id: Optional[str] = None,
        device_id: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"limit": int(limit)}
        if thread_id:
            args["thread_id"] = thread_id
        if device_id:
            args["device_id"] = device_id
        return self.call("messages", args)["data"]

    def send_sms(
        self,
        to: str,
        body: str,
        thread_id: Optional[str] = None,
        device_id: Optional[str] = None,
        transport: str = "sms",
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {
            "to": to,
            "thread_id": thread_id or to,
            "body": body,
            "transport": transport,
        }
        if device_id:
            args["device_id"] = device_id
        return self.call("send_sms", args)["data"]

    def calls(
        self,
        device_id: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"limit": int(limit)}
        if device_id:
            args["device_id"] = device_id
        return self.call("calls", args)["data"]

    def ring(
        self,
        action: str = "start",
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"action": action}
        if device_id:
            args["device_id"] = device_id
        return self.call("ring", args)["data"]

    def clipboard_push(
        self,
        text: str,
        device_id: Optional[str] = None,
        is_sensitive_flagged: bool = False,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {
            "text": text,
            "is_sensitive_flagged": bool(is_sensitive_flagged),
        }
        if device_id:
            args["device_id"] = device_id
        return self.call("clipboard_push", args)["data"]

    def share_url(
        self,
        uri: str,
        title: str = "",
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"uri": uri, "title": title}
        if device_id:
            args["device_id"] = device_id
        return self.call("share_url", args)["data"]

    def list_files(self, path: str = "") -> Dict[str, Any]:
        return self.call("list_files", {"path": path})["data"]

    def export_diagnostics(self) -> Dict[str, Any]:
        return self.call("export_diagnostics")["data"]

    def unpair(self, device_id: Optional[str] = None) -> Dict[str, Any]:
        args: Dict[str, Any] = {}
        if device_id:
            args["device_id"] = device_id
        return self.call("unpair", args)["data"]

    def shutdown(self) -> Dict[str, Any]:
        return self.call("shutdown")["data"]
