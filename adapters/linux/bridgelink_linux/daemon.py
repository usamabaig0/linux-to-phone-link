"""BridgeLink encrypted Linux daemon and authenticated Unix-socket IPC server."""

from __future__ import annotations

import base64
import collections
import concurrent.futures
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from bridgelink_core.config import BrandConfig, load_brand_config
from bridgelink_core.crypto import b64e
from bridgelink_core.pairing import PairingPinManager, build_pairing_uri
from bridgelink_core.paths import PathRejectedError, resolve_safe_path, sanitize_relative_path
from bridgelink_core.protocol import (
    Envelope,
    EnvelopeType,
    FeatureDomain,
    ScenarioResult,
)
from bridgelink_core.sanitizer import DiagnosticTextSanitizer
from bridgelink_core.session import (
    EncryptedSession,
    make_pairing_verifier,
    perform_server_handshake,
)
from bridgelink_core.storage import DeviceStore, TrustStore
from bridgelink_core.throttle import NotificationThrottleManager, ThrottleDecision

from .adapters import (
    BluetoothAdapter,
    ClipboardAdapter,
    MdnsAdapter,
    MediaControlAdapter,
    NetworkAdapter,
    NotificationAdapter,
)
from .keystore import LinuxIdentityStore, validate_safe_id

_MAX_FILE_READ_BYTES = 8 * 1024 * 1024  # 8 MiB safety cap
_ALLOWED_URI_SCHEMES = {"http", "https", "mailto", "tel", "bridgelink"}
_QUOTED_SECRET_KV_RE = re.compile(
    r'(?i)"(passphrase|password|psk|token|secret|auth_key|api_key|bearer|cookie|session_key)"\s*:\s*"[^"]*"'
)
_QUOTED_SSID_KV_RE = re.compile(r'(?i)"ssid"\s*:\s*"[^"]*"')


def _safe_id(value: Any) -> str:
    return validate_safe_id(value, "identifier")


def _opt_str(payload: Dict[str, Any], key: str, default: str = "") -> str:
    if key not in payload or payload[key] is None:
        return default
    val = payload[key]
    if not isinstance(val, str):
        raise ValueError(f"Field '{key}' must be a string")
    return val


def _opt_int(payload: Dict[str, Any], key: str, default: int = 0) -> int:
    if key not in payload or payload[key] is None:
        return default
    val = payload[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Field '{key}' must be an integer")
    return val


class BridgeLinkDaemon:
    """Headless-safe encrypted peer server with 0600 token-authenticated IPC."""

    APP_VERSION = "0.1.0"

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: Optional[int] = None,
        data_dir: str | Path | None = None,
        runtime_dir: str | Path | None = None,
        share_dir: str | Path | None = None,
        enable_mdns: bool = True,
        brand_config_path: str | Path | None = None,
        device_name: Optional[str] = None,
        throttle_manager: Optional[NotificationThrottleManager] = None,
        use_secret_service: bool = True,
    ) -> None:
        self.config: BrandConfig = load_brand_config(brand_config_path)
        self.host = host
        self._requested_port = self.config.default_port if port is None else int(port)
        self.bound_port = 0
        self.enable_mdns = enable_mdns
        self.device_name = device_name or socket.gethostname() or self.config.app_name

        self.data_dir = self.config.data_dir(override=data_dir)
        self.runtime_dir = self.config.runtime_dir(override=runtime_dir)
        self.share_dir = Path(share_dir) if share_dir is not None else (self.data_dir / "shared_files")
        self.share_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.recycle_bin_dir = self.data_dir / "recycle_bin"
        self.recycle_bin_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.devices_dir = self.data_dir / "devices"
        self.devices_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        self.ipc_socket_path = self.runtime_dir / self.config.ipc_socket_name
        self.ipc_token_path = self.runtime_dir / "ipc.token"
        self._ipc_token = secrets.token_urlsafe(32)

        keychain_svc = self.config.raw.get("storage_and_ipc", {}).get(
            "keychain_service_name", "bridgelink.keys"
        )
        self.identity_store = LinuxIdentityStore(
            self.data_dir,
            service_name=keychain_svc,
            use_secret_service=use_secret_service,
        )
        self.identity = self.identity_store.load_or_create_identity()
        self.trust_store = TrustStore(self.data_dir)
        self.pin_manager = PairingPinManager()
        self.throttle = throttle_manager or NotificationThrottleManager()

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._started = False
        self._stopped = False
        self._stopping = False
        self._unpairing: set[str] = set()
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="bl-fx"
        )

        self._qr_token = secrets.token_bytes(16)
        self._active_qr_tokens: List[bytes] = [self._qr_token]

        # Platform adapters (all degrade gracefully when headless)
        self.mdns = MdnsAdapter(self.config.mdns_service_type)
        self.notifications = NotificationAdapter(app_name=self.config.app_name)
        self.clipboard = ClipboardAdapter()
        self.media_control = MediaControlAdapter()
        self.network = NetworkAdapter()
        self.bluetooth = BluetoothAdapter()

        # Runtime state
        self._sessions: Dict[str, EncryptedSession] = {}
        self._device_stores: Dict[str, DeviceStore] = {}
        self._device_statuses: Dict[str, Dict[str, Any]] = {}
        self._contacts: Dict[str, List[Dict[str, Any]]] = {}
        self._photos: Dict[str, List[Dict[str, Any]]] = {}
        self._call_states: Dict[tuple[str, str], Dict[str, Any]] = {}
        self._clipboard_history: Deque[Dict[str, Any]] = collections.deque(maxlen=50)
        self._ring_state: Dict[str, Any] = {"ringing": False, "updated_ms": int(time.time() * 1000)}
        self._control_events: Deque[Dict[str, Any]] = collections.deque(maxlen=50)
        self._throttle_events: Deque[Dict[str, Any]] = collections.deque(maxlen=200)
        self._diag_logs: Deque[str] = collections.deque(maxlen=500)
        self._transfer_paths: Dict[tuple[str, str], Path] = {}

        # Sockets and threads
        self._tcp_sock: Optional[socket.socket] = None
        self._ipc_sock: Optional[socket.socket] = None
        self._tcp_thread: Optional[threading.Thread] = None
        self._ipc_thread: Optional[threading.Thread] = None
        self._worker_threads: List[threading.Thread] = []

    def _log(self, msg: str) -> None:
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            self._diag_logs.append(f"{ts} {msg}")

    def _get_device_store(self, device_id: str) -> DeviceStore:
        safe = validate_safe_id(device_id, "device_id")
        with self._lock:
            if self._stopping or safe in self._unpairing:
                raise PermissionError(f"Peer unavailable: {safe}")
            existing = self._device_stores.get(safe)
            if existing is not None:
                return existing
        # Fetch/create key outside self._lock so optional secret-tool calls never stall daemon state.
        key = self.identity_store.get_or_create_device_key(safe)
        db_path = self.devices_dir / safe / self.config.db_filename
        with self._lock:
            if self._stopping or safe in self._unpairing:
                raise PermissionError(f"Peer unavailable: {safe}")
            existing = self._device_stores.get(safe)
            if existing is not None:
                return existing
            store = DeviceStore(db_path=db_path, device_id=safe, encryption_key=key)
            self._device_stores[safe] = store
            return store

    def _active_peer_id(self, requested: Optional[str] = None) -> Optional[str]:
        with self._lock:
            if requested:
                return requested
            if self._sessions:
                return next(reversed(self._sessions.keys()))
            if self._device_stores:
                return next(reversed(self._device_stores.keys()))
        peers = self.trust_store.list_peers()
        return peers[0]["device_id"] if peers else None

    def _active_session(self, device_id: Optional[str] = None) -> Optional[EncryptedSession]:
        with self._lock:
            if device_id:
                return self._sessions.get(device_id)
            if self._sessions:
                return next(reversed(self._sessions.values()))
        return None

    def _write_ipc_token(self) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.ipc_token_path.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(self._ipc_token)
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
        tmp.replace(self.ipc_token_path)
        try:
            os.chmod(self.ipc_token_path, 0o600)
        except OSError:
            pass

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
            self._stopped = False
            self._stopping = False
            self._stop_event.clear()

        if self.pin_manager.current is None:
            self.pin_manager.issue()

        tcp: Optional[socket.socket] = None
        ipc: Optional[socket.socket] = None
        try:
            # Bind TCP server
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((self.host, self._requested_port))
            tcp.listen(16)
            tcp.settimeout(0.25)
            self._tcp_sock = tcp
            self.bound_port = tcp.getsockname()[1]

            # Bind Unix IPC socket (0600)
            if self.ipc_socket_path.exists():
                try:
                    self.ipc_socket_path.unlink()
                except OSError:
                    pass
            self._write_ipc_token()
            ipc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ipc.bind(str(self.ipc_socket_path))
            try:
                os.chmod(self.ipc_socket_path, 0o600)
            except OSError:
                pass
            ipc.listen(16)
            ipc.settimeout(0.25)
            self._ipc_sock = ipc
        except Exception:
            for sock in (tcp, ipc):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            for p in (self.ipc_socket_path, self.ipc_token_path):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
            with self._lock:
                self._tcp_sock = None
                self._ipc_sock = None
                self._started = False
            raise

        self._tcp_thread = threading.Thread(target=self._tcp_accept_loop, name="bl-tcp", daemon=True)
        self._ipc_thread = threading.Thread(target=self._ipc_accept_loop, name="bl-ipc", daemon=True)
        self._tcp_thread.start()
        self._ipc_thread.start()

        if self.enable_mdns:
            self.mdns.start_advertising(
                name=self.device_name,
                port=self.bound_port,
                txt_records={
                    "v": "1",
                    "id": self.identity.device_id[:12],
                    "os": "linux",
                },
            )
        self._log(f"daemon started port={self.bound_port} device_id={self.identity.device_id}")

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopping = True
            self._stopped = True
            self._stop_event.set()
            sessions = list(self._sessions.values())
            self._sessions.clear()
            stores = list(self._device_stores.values())
            self._device_stores.clear()
            workers = list(self._worker_threads)
            self._worker_threads.clear()
            tcp = self._tcp_sock
            self._tcp_sock = None
            ipc = self._ipc_sock
            self._ipc_sock = None

        self.mdns.stop_advertising()

        for sess in sessions:
            sess.close("daemon_shutdown")

        for sock in (tcp, ipc):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

        for t in (self._tcp_thread, self._ipc_thread):
            if t is not None and t is not threading.current_thread():
                t.join(timeout=2.0)

        for w in workers:
            if w is not threading.current_thread():
                w.join(timeout=1.5)

        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass

        for store in stores:
            try:
                store.close()
            except Exception:
                pass

        for p in (self.ipc_socket_path, self.ipc_token_path):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
        self._log("daemon stopped")

    def get_pairing_info(self) -> Dict[str, Any]:
        st = self.pin_manager.current
        if st is None:
            st = self.pin_manager.issue()
        lan_ips = self.network.list_ipv4_addresses()
        port = self.bound_port or self._requested_port
        endpoints = [f"{ip}:{port}" for ip in lan_ips]
        if self.host in ("127.0.0.1", "localhost") or not endpoints:
            endpoints.insert(0, f"{self.host}:{port}")
        uri = build_pairing_uri(
            scheme=self.config.pairing_qr_scheme,
            device_name=self.device_name,
            os_family="linux",
            public_key_spki_b64=self.identity.public_spki_b64(),
            endpoints=endpoints,
            pairing_token=self._qr_token,
            ttl_sec=300,
        )
        return {
            "device_id": self.identity.device_id,
            "device_name": self.device_name,
            "host": self.host,
            "port": port,
            "endpoints": endpoints,
            "pin": st.pin,
            "qr_token_b64": b64e(self._qr_token),
            "pairing_uri": uri,
        }

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            sessions = [
                {
                    "session_id": s.session_id,
                    "peer_device_id": s.peer_device_id,
                    "peer_name": s.peer_name,
                    "peer_os": s.peer_os,
                    "peer_addr": s.peer_addr,
                    "sas_code": s.sas_code,
                    "rtt_ms": s.last_rtt_ms,
                    "messages_sent": s.messages_sent,
                    "messages_received": s.messages_received,
                }
                for s in self._sessions.values()
            ]
            device_statuses = dict(self._device_statuses)
            ring = dict(self._ring_state)
            throttle_count = len(self._throttle_events)
        return {
            "app_name": self.config.app_name,
            "app_version": self.APP_VERSION,
            "device_id": self.identity.device_id,
            "device_name": self.device_name,
            "host": self.host,
            "port": self.bound_port,
            "mdns_advertising": self.mdns.is_advertising,
            "trusted_peers": self.trust_store.list_peers(),
            "sessions": sessions,
            "device_statuses": device_statuses,
            "ring_state": ring,
            "throttle_event_count": throttle_count,
            "bluetooth_available": self.bluetooth.is_available(),
            "notifications_available": self.notifications.is_available(),
            "clipboard_available": self.clipboard.is_available(),
        }

    def unpair_peer(self, device_id: str) -> bool:
        safe = validate_safe_id(device_id, "device_id")
        with self._lock:
            self._unpairing.add(safe)
            sess = self._sessions.pop(safe, None)
            store = self._device_stores.pop(safe, None)
            self._device_statuses.pop(safe, None)
            self._contacts.pop(safe, None)
            self._photos.pop(safe, None)
            for k in [k for k in self._call_states if k[0] == safe]:
                self._call_states.pop(k, None)
            for k in [k for k in self._transfer_paths if k[0] == safe]:
                self._transfer_paths.pop(k, None)
            self._clipboard_history = collections.deque(
                (e for e in self._clipboard_history if e.get("origin_device_id") != safe),
                maxlen=self._clipboard_history.maxlen,
            )
            self._throttle_events = collections.deque(
                (e for e in self._throttle_events if e.get("peer_id") != safe),
                maxlen=self._throttle_events.maxlen,
            )
        try:
            if sess is not None:
                sess.close("unpaired")
            if store is not None:
                store.wipe()
            dev_dir = (self.devices_dir / safe).resolve(strict=False)
            devices_root = self.devices_dir.resolve(strict=False)
            if dev_dir != devices_root:
                try:
                    dev_dir.relative_to(devices_root)
                    if dev_dir.exists():
                        shutil.rmtree(dev_dir, ignore_errors=True)
                except ValueError:
                    pass
            key_removed = self.identity_store.delete_device_key(safe)
            peer_removed = self.trust_store.remove_peer(safe)
            self._log(f"unpaired peer={safe} key_removed={key_removed} peer_removed={peer_removed}")
            return bool(key_removed or peer_removed or store is not None)
        finally:
            with self._lock:
                self._unpairing.discard(safe)

    # -- TCP accept & handshake --
    def _tcp_accept_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._tcp_sock
            if sock is None:
                break
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle_tcp_client,
                args=(conn, addr),
                daemon=True,
            )
            with self._lock:
                self._worker_threads = [w for w in self._worker_threads if w.is_alive()]
                self._worker_threads.append(t)
            t.start()

    def _handle_tcp_client(self, conn: socket.socket, addr: Any) -> None:
        peer_addr = f"{addr[0]}:{addr[1]}" if isinstance(addr, tuple) and len(addr) >= 2 else str(addr)
        if self._stop_event.is_set() or self._stopping:
            try:
                conn.close()
            except OSError:
                pass
            return
        try:
            conn.settimeout(10.0)
            verifier = make_pairing_verifier(
                self.pin_manager,
                lambda: list(self._active_qr_tokens),
            )
            cipher, info = perform_server_handshake(
                conn,
                identity=self.identity,
                device_name=self.device_name,
                os_family="linux",
                app_version=self.APP_VERSION,
                trust_store=self.trust_store,
                verify_pairing_proof=verifier,
                alpn=self.config.alpn_protocol_id,
            )
            conn.settimeout(None)
            peer_id = validate_safe_id(str(info["peer_device_id"]), "peer_device_id")
            self._get_device_store(peer_id)
            self.trust_store.touch_peer(peer_id)

            old: Optional[EncryptedSession] = None
            with self._lock:
                if self._stopping or peer_id in self._unpairing:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    return
                old = self._sessions.pop(peer_id, None)
                sess = EncryptedSession(
                    sock=conn,
                    cipher=cipher,
                    session_id=info["session_id"],
                    peer_device_id=peer_id,
                    peer_name=info["peer_name"],
                    peer_os=info["peer_os"],
                    peer_addr=peer_addr,
                    sas_code=info["sas"],
                    on_envelope=self._handle_envelope,
                    on_close=self._on_session_close,
                )
                self._sessions[peer_id] = sess
        except Exception as exc:
            self._log(f"handshake failed addr={peer_addr} err={type(exc).__name__}")
            try:
                conn.close()
            except OSError:
                pass
            return

        if old is not None:
            old.close("replaced_by_new_session")
        self._log(f"session connected peer={peer_id} name={info['peer_name']}")

    def _on_session_close(self, sess: EncryptedSession, reason: str) -> None:
        with self._lock:
            cur = self._sessions.get(sess.peer_device_id)
            if cur is sess:
                self._sessions.pop(sess.peer_device_id, None)
        self._log(f"session closed peer={sess.peer_device_id} reason={reason}")

    # -- Encrypted envelope dispatcher --
    def _send_response(
        self,
        sess: EncryptedSession,
        req: Envelope,
        command: str,
        payload: Optional[Dict[str, Any]] = None,
        binary_payload_b64: Optional[str] = None,
    ) -> None:
        sess.send(
            Envelope(
                type=EnvelopeType.RESPONSE,
                domain=req.domain,
                command=command,
                reply_to_id=req.message_id,
                payload=payload or {},
                binary_payload_b64=binary_payload_b64,
            )
        )

    def _send_error(
        self,
        sess: EncryptedSession,
        req: Envelope,
        code: ScenarioResult,
        message: str,
        retryable: bool = False,
    ) -> None:
        sess.send(
            Envelope.make_error(
                code=code,
                message=message,
                reply_to_id=req.message_id,
                retryable=retryable,
            )
        )

    def _submit_effect(self, fn: Any, *args: Any, **kwargs: Any) -> None:
        if self._stopping:
            return
        try:
            self._executor.submit(fn, *args, **kwargs)
        except RuntimeError:
            pass

    def _handle_envelope(self, sess: EncryptedSession, env: Envelope) -> None:
        with self._lock:
            if self._stopping or sess.peer_device_id in self._unpairing:
                return
        try:
            self._dispatch_envelope(sess, env)
        except PathRejectedError as exc:
            self._send_error(sess, env, ScenarioResult.PATH_REJECTED, str(exc))
        except ValueError as exc:
            self._send_error(sess, env, ScenarioResult.INVALID_ARGUMENT, str(exc))
        except PermissionError as exc:
            self._send_error(sess, env, ScenarioResult.AUTH_FAILED, str(exc))
        except Exception as exc:
            self._log(f"envelope error cmd={env.command} err={type(exc).__name__}")
            self._send_error(
                sess,
                env,
                ScenarioResult.INTERNAL_ERROR,
                DiagnosticTextSanitizer.sanitize(str(exc)),
            )

    def _dispatch_envelope(self, sess: EncryptedSession, env: Envelope) -> None:
        domain = env.domain
        cmd = env.command
        payload = env.payload or {}
        peer_id = sess.peer_device_id
        store = self._get_device_store(peer_id)

        # CORE
        if domain == FeatureDomain.CORE:
            if cmd == "core.hello":
                self._send_response(
                    sess,
                    env,
                    "core.hello_ack",
                    {
                        "device_id": self.identity.device_id,
                        "name": self.device_name,
                        "os": "linux",
                        "app_version": self.APP_VERSION,
                        "capabilities": self.config.feature_flags,
                    },
                )
                return
            if cmd == "core.unpair":
                with self._lock:
                    self._unpairing.add(peer_id)
                self._send_response(sess, env, "core.unpair_ack", {"unpaired": True})
                self._submit_effect(self.unpair_peer, peer_id)
                return

        # DEVICE_INFO
        if domain == FeatureDomain.DEVICE_INFO and cmd == "device.status":
            with self._lock:
                self._device_statuses[peer_id] = {
                    **payload,
                    "updated_ms": int(time.time() * 1000),
                }
            self._send_response(sess, env, "device.status_ack", {"ok": True})
            return

        # NOTIFICATIONS
        if domain == FeatureDomain.NOTIFICATIONS:
            if cmd == "notif.posted":
                nid = _opt_str(payload, "id") or str(uuid.uuid4())
                pkg = _opt_str(payload, "package_id", "unknown")
                app_name = _opt_str(payload, "app_name") or pkg
                title = _opt_str(payload, "title")
                body = _opt_str(payload, "body")
                priority = _opt_int(payload, "priority", 0)
                category = _opt_str(payload, "category")

                decision, suppressed_count = self.throttle.evaluate(
                    pkg, priority=priority, category=category
                )
                record = dict(payload)
                record["id"] = nid
                record["package_id"] = pkg
                record["app_name"] = app_name
                store.upsert_notification(record)

                with self._lock:
                    self._throttle_events.append(
                        {
                            "peer_id": peer_id,
                            "id": nid,
                            "package_id": pkg,
                            "decision": decision.value,
                            "suppressed_count": suppressed_count,
                            "ts_ms": int(time.time() * 1000),
                        }
                    )

                self._send_response(
                    sess,
                    env,
                    "notif.posted_ack",
                    {
                        "id": nid,
                        "decision": decision.value,
                        "suppressed_count": suppressed_count,
                    },
                )

                # Dispatch desktop toast on bounded executor so slow notification
                # services never stall the encrypted session or skew throttle intervals.
                if decision == ThrottleDecision.ALLOW:
                    urgency = "critical" if priority >= 2 else ("low" if priority < 0 else "normal")
                    self._submit_effect(
                        self.notifications.send,
                        summary=title or app_name,
                        body=body,
                        urgency=urgency,
                    )
                elif decision == ThrottleDecision.SUMMARY:
                    self._submit_effect(
                        self.notifications.send,
                        summary=f"{app_name}: {suppressed_count} additional notification(s)",
                        body="Burst notifications throttled temporarily",
                        urgency="low",
                    )
                # SUPPRESS: stored encrypted, no toast emitted.
                return
            if cmd in ("notif.removed", "notif.dismiss"):
                nid = str(payload.get("id", ""))
                if nid:
                    store.dismiss_notification(nid)
                self._send_response(sess, env, f"{cmd}_ack", {"id": nid, "ok": True})
                return
            if cmd == "notif.action_invoke":
                self._log(f"notif action id={payload.get('id', '')} action={payload.get('action_id', '')}")
                self._send_response(
                    sess,
                    env,
                    "notif.action_ack",
                    {
                        "id": str(payload.get("id", "")),
                        "action_id": str(payload.get("action_id", "")),
                        "ok": True,
                    },
                )
                return

        # MESSAGING
        if domain == FeatureDomain.MESSAGING:
            if cmd == "sms.incoming":
                msg = dict(payload)
                msg.setdefault("msg_id", str(uuid.uuid4()))
                msg.setdefault("thread_id", str(msg.get("sender", "default")))
                msg["direction"] = "in"
                store.upsert_message(msg)
                self._send_response(sess, env, "sms.incoming_ack", {"msg_id": msg["msg_id"], "ok": True})
                return
            if cmd == "sms.history":
                items = payload.get("messages", [])
                count = 0
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict):
                            msg = dict(item)
                            msg.setdefault("msg_id", str(uuid.uuid4()))
                            msg.setdefault("thread_id", str(msg.get("sender", "default")))
                            store.upsert_message(msg)
                            count += 1
                self._send_response(sess, env, "sms.history_ack", {"count": count, "ok": True})
                return
            if cmd == "sms.send":
                msg = dict(payload)
                msg.setdefault("msg_id", str(uuid.uuid4()))
                msg.setdefault("thread_id", str(msg.get("to") or msg.get("recipient") or "default"))
                msg["direction"] = "out"
                msg.setdefault("status", "queued")
                store.upsert_message(msg)
                self._send_response(sess, env, "sms.send_ack", {"msg_id": msg["msg_id"], "status": msg["status"]})
                return
            if cmd == "sms.status":
                msg_id = str(payload.get("msg_id", ""))
                if msg_id and payload.get("thread_id"):
                    store.upsert_message(
                        {
                            "msg_id": msg_id,
                            "thread_id": str(payload["thread_id"]),
                            "body": str(payload.get("body", "")),
                            "direction": str(payload.get("direction", "out")),
                            "status": str(payload.get("status", "delivered")),
                        }
                    )
                self._send_response(sess, env, "sms.status_ack", {"msg_id": msg_id, "ok": True})
                return

        # CALLING
        if domain == FeatureDomain.CALLING:
            if cmd == "call.state":
                cid = _opt_str(payload, "call_id") or str(uuid.uuid4())
                call_rec = dict(payload)
                call_rec["call_id"] = cid
                with self._lock:
                    self._call_states[(peer_id, cid)] = {
                        **call_rec,
                        "peer_device_id": peer_id,
                        "updated_ms": int(time.time() * 1000),
                    }
                store.upsert_call(call_rec)
                self._send_response(sess, env, "call.state_ack", {"call_id": cid, "ok": True})
                return
            if cmd == "call.history":
                items = payload.get("calls", [])
                count = 0
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict):
                            rec = dict(item)
                            rec.setdefault("call_id", str(uuid.uuid4()))
                            store.upsert_call(rec)
                            count += 1
                self._send_response(sess, env, "call.history_ack", {"count": count, "ok": True})
                return
            if cmd == "call.command":
                action = str(payload.get("action", "")).lower()
                if action not in {"answer", "decline", "hangup", "dial", "dtmf", "mute", "route"}:
                    self._send_error(sess, env, ScenarioResult.INVALID_ARGUMENT, f"Unknown call action: {action}")
                    return
                self._log(f"call.command action={action}")
                self._send_response(sess, env, "call.command_ack", {"action": action, "ok": True})
                return

        # CONTACTS
        if domain == FeatureDomain.CONTACTS and cmd == "contacts.sync":
            contacts = payload.get("contacts", [])
            if not isinstance(contacts, list):
                contacts = []
            with self._lock:
                self._contacts[peer_id] = list(contacts)
            self._send_response(sess, env, "contacts.sync_ack", {"count": len(contacts), "ok": True})
            return

        # MEDIA_CONTROL
        if domain == FeatureDomain.MEDIA_CONTROL:
            if cmd == "media.command":
                action = _opt_str(payload, "action")
                value = payload.get("value")

                def _run_media_cmd() -> None:
                    res = self.media_control.command(action, value)
                    try:
                        self._send_response(sess, env, "media.command_ack", res)
                    except Exception:
                        pass

                self._submit_effect(_run_media_cmd)
                return
            if cmd == "media.status":
                def _run_media_status() -> None:
                    res = self.media_control.get_status()
                    try:
                        self._send_response(sess, env, "media.status_response", res)
                    except Exception:
                        pass

                self._submit_effect(_run_media_status)
                return

        # PHOTOS
        if domain == FeatureDomain.PHOTOS and cmd == "photos.list":
            if "items" in payload and isinstance(payload["items"], list):
                with self._lock:
                    self._photos[peer_id] = list(payload["items"])
            with self._lock:
                items = list(self._photos.get(peer_id, []))
            self._send_response(sess, env, "photos.list_response", {"items": items})
            return

        # FILES
        if domain == FeatureDomain.FILES:
            self._handle_files_command(sess, env, cmd, payload)
            return

        # FILE_TRANSFER
        if domain == FeatureDomain.FILE_TRANSFER:
            self._handle_transfer_command(sess, env, store, cmd, payload)
            return

        # SHARED_CONTENT
        if domain == FeatureDomain.SHARED_CONTENT:
            if cmd == "clipboard.update":
                if bool(payload.get("is_sensitive_flagged", False)):
                    # Never store, log, or forward flagged sensitive clipboard entries.
                    self._send_response(
                        sess,
                        env,
                        "clipboard.update_ack",
                        {"accepted": False, "reason": "sensitive_dropped"},
                    )
                    return
                text = _opt_str(payload, "text")
                if not text and "content_b64" in payload and payload["content_b64"] is not None:
                    raw_b64 = _opt_str(payload, "content_b64")
                    try:
                        text = base64.b64decode(raw_b64, validate=True).decode("utf-8", errors="replace")
                    except Exception as exc:
                        raise ValueError(f"Invalid content_b64: {exc}") from exc
                change_id = _opt_str(payload, "change_id") or str(uuid.uuid4())
                entry = {
                    "change_id": change_id,
                    "mime_type": _opt_str(payload, "mime_type", "text/plain"),
                    "text": text,
                    "origin_device_id": peer_id,
                    "ts_ms": int(time.time() * 1000),
                }
                with self._lock:
                    self._clipboard_history.append(entry)
                available = self.clipboard.is_available()
                if available:
                    self._submit_effect(self.clipboard.write, text, is_sensitive=False)
                self._send_response(
                    sess,
                    env,
                    "clipboard.update_ack",
                    {"accepted": True, "change_id": change_id, "applied_to_system": available},
                )
                return
            if cmd == "uri.share":
                uri = str(payload.get("uri", "")).strip()
                scheme = uri.split(":", 1)[0].lower() if ":" in uri else ""
                if not uri or scheme not in _ALLOWED_URI_SCHEMES:
                    self._send_error(sess, env, ScenarioResult.INVALID_ARGUMENT, f"Disallowed URI scheme: {scheme}")
                    return
                uri_id = str(payload.get("uri_id") or uuid.uuid4())
                store.add_shared_uri(
                    uri_id=uri_id,
                    uri=uri,
                    title=str(payload.get("title", "")),
                    source_app_id=str(payload.get("source_app_id", "")),
                    direction="in",
                )
                self._send_response(sess, env, "uri.share_ack", {"uri_id": uri_id, "ok": True})
                return

        # HOTSPOT
        if domain == FeatureDomain.HOTSPOT and cmd == "hotspot.creds":
            # Never log SSID or passphrase.
            band = str(payload.get("band", ""))
            status = str(payload.get("status", "received"))
            self._log(f"hotspot.creds status={status} band={band}")
            self._send_response(
                sess,
                env,
                "hotspot.creds_ack",
                {"received": True, "status": status, "band": band},
            )
            return

        # RING_MY_PHONE
        if domain == FeatureDomain.RING_MY_PHONE:
            now_ms = int(time.time() * 1000)
            if cmd == "ring.start":
                with self._lock:
                    self._ring_state = {"ringing": True, "updated_ms": now_ms}
            elif cmd == "ring.stop":
                with self._lock:
                    self._ring_state = {"ringing": False, "updated_ms": now_ms}
            with self._lock:
                state = dict(self._ring_state)
            self._send_response(sess, env, "ring.status", state)
            return

        # REMOTE_CONTROL
        if domain == FeatureDomain.REMOTE_CONTROL and cmd == "control.command":
            action = str(payload.get("action") or payload.get("type") or "")
            if not action:
                self._send_error(sess, env, ScenarioResult.INVALID_ARGUMENT, "Missing control action")
                return
            with self._lock:
                self._control_events.append({"action": action, "ts_ms": int(time.time() * 1000)})
            self._send_response(sess, env, "control.command_ack", {"action": action, "ok": True})
            return

        # DIAGNOSTICS
        if domain == FeatureDomain.DIAGNOSTICS and cmd == "diag.export":
            sanitized = self.export_diagnostics()
            self._send_response(
                sess,
                env,
                "diag.export_response",
                {"sanitized_log": sanitized},
            )
            return

        self._send_error(
            sess,
            env,
            ScenarioResult.UNSUPPORTED,
            f"Unsupported command {domain.name}:{cmd}",
        )

    def _list_share_dir(self, raw_path: str) -> List[Dict[str, Any]]:
        root_real = self.share_dir.resolve(strict=False)
        if raw_path in ("", "."):
            target = root_real
            base_rel = ""
        else:
            base_rel = sanitize_relative_path(raw_path)
            target = resolve_safe_path(self.share_dir, base_rel)
        if not target.exists():
            raise FileNotFoundError(f"Directory not found: {raw_path}")
        if not target.is_dir():
            raise ValueError(f"Not a directory: {raw_path}")
        entries: List[Dict[str, Any]] = []
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            try:
                if child.is_symlink():
                    resolved = child.resolve(strict=True)
                    resolved.relative_to(root_real)
                st = child.stat()
            except (OSError, ValueError):
                # Skip dangling symlinks or symlinks escaping the allowed share root.
                continue
            rel = f"{base_rel}/{child.name}" if base_rel else child.name
            mime = mimetypes.guess_type(child.name)[0] or "application/octet-stream"
            entries.append(
                {
                    "name": child.name,
                    "relative_path": rel,
                    "is_dir": child.is_dir(),
                    "size_bytes": st.st_size,
                    "modified_ms": int(st.st_mtime * 1000),
                    "mime_type": mime if not child.is_dir() else "inode/directory",
                }
            )
        return entries

    def _handle_files_command(
        self,
        sess: EncryptedSession,
        env: Envelope,
        cmd: str,
        payload: Dict[str, Any],
    ) -> None:
        if cmd == "files.list":
            raw_path = str(payload.get("path", ""))
            try:
                entries = self._list_share_dir(raw_path)
            except FileNotFoundError as exc:
                self._send_error(sess, env, ScenarioResult.NOT_FOUND, str(exc))
                return
            self._send_response(sess, env, "files.list_response", {"path": raw_path, "entries": entries})
            return

        if cmd == "files.mkdir":
            raw_path = str(payload.get("path", ""))
            clean_rel = sanitize_relative_path(raw_path)
            target = resolve_safe_path(self.share_dir, clean_rel)
            target.mkdir(parents=True, exist_ok=True)
            self._send_response(sess, env, "files.mkdir_ack", {"path": clean_rel, "ok": True})
            return

        if cmd == "files.write":
            raw_path = _opt_str(payload, "path")
            clean_rel = sanitize_relative_path(raw_path)
            target = resolve_safe_path(self.share_dir, clean_rel)
            if env.binary_payload_b64:
                data = env.get_binary_bytes()
            elif "data_b64" in payload:
                if not isinstance(payload["data_b64"], str):
                    raise ValueError("Field 'data_b64' must be a base64 string")
                try:
                    data = base64.b64decode(payload["data_b64"], validate=True)
                except Exception as exc:
                    raise ValueError(f"Invalid base64 data: {exc}") from exc
            else:
                data = _opt_str(payload, "content").encode("utf-8")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            self._send_response(
                sess,
                env,
                "files.write_ack",
                {"path": clean_rel, "size_bytes": len(data), "ok": True},
            )
            return

        if cmd == "files.read":
            raw_path = str(payload.get("path", ""))
            clean_rel = sanitize_relative_path(raw_path)
            target = resolve_safe_path(self.share_dir, clean_rel)
            if not target.is_file():
                self._send_error(sess, env, ScenarioResult.NOT_FOUND, f"File not found: {clean_rel}")
                return
            size = target.stat().st_size
            if size > _MAX_FILE_READ_BYTES:
                self._send_error(sess, env, ScenarioResult.INVALID_ARGUMENT, "File exceeds single-read cap")
                return
            raw = target.read_bytes()
            self._send_response(
                sess,
                env,
                "files.read_response",
                {"path": clean_rel, "size_bytes": len(raw)},
                binary_payload_b64=base64.b64encode(raw).decode("ascii"),
            )
            return

        if cmd == "files.rename":
            src_rel = sanitize_relative_path(str(payload.get("path", "")))
            dst_rel = sanitize_relative_path(str(payload.get("new_path", "")))
            src = resolve_safe_path(self.share_dir, src_rel)
            dst = resolve_safe_path(self.share_dir, dst_rel)
            if not src.exists():
                self._send_error(sess, env, ScenarioResult.NOT_FOUND, f"Source not found: {src_rel}")
                return
            dst.parent.mkdir(parents=True, exist_ok=True)
            src.rename(dst)
            self._send_response(
                sess,
                env,
                "files.rename_ack",
                {"path": src_rel, "new_path": dst_rel, "ok": True},
            )
            return

        if cmd == "files.trash":
            src_rel = sanitize_relative_path(str(payload.get("path", "")))
            src = resolve_safe_path(self.share_dir, src_rel)
            if not src.exists():
                self._send_error(sess, env, ScenarioResult.NOT_FOUND, f"Not found: {src_rel}")
                return
            trash_id = str(uuid.uuid4())
            trash_item = self.recycle_bin_dir / trash_id
            meta_path = self.recycle_bin_dir / f"{trash_id}.meta.json"
            shutil.move(str(src), str(trash_item))
            meta_path.write_text(
                json.dumps(
                    {
                        "trash_id": trash_id,
                        "original_path": src_rel,
                        "trashed_ms": int(time.time() * 1000),
                    }
                ),
                encoding="utf-8",
            )
            self._send_response(
                sess,
                env,
                "files.trash_ack",
                {"trash_id": trash_id, "original_path": src_rel, "ok": True},
            )
            return

        if cmd == "files.restore":
            trash_id = str(payload.get("trash_id", ""))
            if not trash_id and "path" in payload:
                wanted = sanitize_relative_path(str(payload["path"]))
                for mp in self.recycle_bin_dir.glob("*.meta.json"):
                    try:
                        meta = json.loads(mp.read_text(encoding="utf-8"))
                        if meta.get("original_path") == wanted:
                            trash_id = str(meta.get("trash_id", ""))
                            break
                    except Exception:
                        continue
            safe_tid = _safe_id(trash_id)
            trash_item = self.recycle_bin_dir / safe_tid
            meta_path = self.recycle_bin_dir / f"{safe_tid}.meta.json"
            if not trash_item.exists() or not meta_path.is_file():
                self._send_error(sess, env, ScenarioResult.NOT_FOUND, "Recycle bin entry not found")
                return
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            orig_rel = sanitize_relative_path(str(meta.get("original_path", "")))
            dst = resolve_safe_path(self.share_dir, orig_rel)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(trash_item), str(dst))
            try:
                meta_path.unlink()
            except OSError:
                pass
            self._send_response(
                sess,
                env,
                "files.restore_ack",
                {"trash_id": safe_tid, "restored_path": orig_rel, "ok": True},
            )
            return

        self._send_error(sess, env, ScenarioResult.UNSUPPORTED, f"Unsupported files command: {cmd}")

    def _handle_transfer_command(
        self,
        sess: EncryptedSession,
        env: Envelope,
        store: DeviceStore,
        cmd: str,
        payload: Dict[str, Any],
    ) -> None:
        peer_id = sess.peer_device_id
        if cmd == "transfer.meta":
            tid_raw = _opt_str(payload, "transfer_id") or str(uuid.uuid4())
            tid = _safe_id(tid_raw)
            filename = sanitize_relative_path(_opt_str(payload, "filename"))
            total_bytes = _opt_int(payload, "total_bytes", 0)
            target = resolve_safe_path(self.share_dir, f"transfers/{peer_id}/{filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"")
            with self._lock:
                self._transfer_paths[(peer_id, tid)] = target
            tr = {
                "transfer_id": tid,
                "direction": _opt_str(payload, "direction", "receive"),
                "filename": filename,
                "mime_type": _opt_str(payload, "mime_type", "application/octet-stream"),
                "total_bytes": total_bytes,
                "transferred_bytes": 0,
                "local_path": f"transfers/{peer_id}/{filename}",
                "state": "in_progress",
            }
            store.upsert_transfer(tr)
            self._send_response(sess, env, "transfer.meta_ack", {"transfer_id": tid, "ok": True})
            return

        if cmd == "transfer.chunk":
            tid = _safe_id(_opt_str(payload, "transfer_id"))
            with self._lock:
                target = self._transfer_paths.get((peer_id, tid))
            if target is None:
                self._send_error(sess, env, ScenarioResult.NOT_FOUND, f"Unknown transfer: {tid}")
                return
            if env.binary_payload_b64:
                chunk = env.get_binary_bytes()
            elif "data_b64" in payload:
                if not isinstance(payload["data_b64"], str):
                    raise ValueError("Field 'data_b64' must be a base64 string")
                try:
                    chunk = base64.b64decode(payload["data_b64"], validate=True)
                except Exception as exc:
                    raise ValueError(f"Invalid base64 chunk: {exc}") from exc
            else:
                chunk = b""
            with target.open("ab") as fh:
                fh.write(chunk)
            total_written = target.stat().st_size
            done = bool(payload.get("is_last", False))
            store.upsert_transfer(
                {
                    "transfer_id": tid,
                    "filename": target.name,
                    "transferred_bytes": total_written,
                    "state": "completed" if done else "in_progress",
                }
            )
            self._send_response(
                sess,
                env,
                "transfer.chunk_ack",
                {"transfer_id": tid, "transferred_bytes": total_written, "done": done},
            )
            return

        if cmd == "transfer.status":
            items = store.list_transfers(limit=50)
            tid = payload.get("transfer_id")
            if tid:
                items = [x for x in items if x["transfer_id"] == tid]
            self._send_response(sess, env, "transfer.status_response", {"transfers": items})
            return

        self._send_error(sess, env, ScenarioResult.UNSUPPORTED, f"Unsupported transfer command: {cmd}")

    def export_diagnostics(self) -> str:
        with self._lock:
            lines = list(self._diag_logs)
            lines.append(f"device_id={self.identity.device_id}")
            lines.append(f"share_dir={self.share_dir}")
            lines.append(f"sessions={len(self._sessions)}")
            lines.append(f"throttle_events={len(self._throttle_events)}")
            for tid, st in self._device_statuses.items():
                lines.append(f"peer={tid} status={json.dumps(st, sort_keys=True)}")
        raw = "\n".join(lines)
        raw = _QUOTED_SECRET_KV_RE.sub(r'"\1": "[REDACTED]"', raw)
        raw = _QUOTED_SSID_KV_RE.sub('"ssid": "[REDACTED_SSID]"', raw)
        return DiagnosticTextSanitizer.sanitize(raw)

    # -- Authenticated Unix domain socket IPC server --
    def _ipc_accept_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._ipc_sock
            if sock is None:
                break
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_ipc_client, args=(conn,), daemon=True)
            t.start()

    def _handle_ipc_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            buf = bytearray()
            while len(buf) < 1024 * 1024:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
            line = bytes(buf).split(b"\n", 1)[0].strip()
            if not line:
                resp = {"ok": False, "error": "empty_request"}
            else:
                req = json.loads(line.decode("utf-8"))
                if not isinstance(req, dict):
                    resp = {"ok": False, "error": "invalid_request"}
                else:
                    token = req.get("token")
                    if not isinstance(token, str) or not hmac.compare_digest(
                        token.encode("utf-8"), self._ipc_token.encode("utf-8")
                    ):
                        resp = {"ok": False, "error": "unauthorized"}
                    else:
                        cmd = req.get("cmd")
                        args = req.get("args") if isinstance(req.get("args"), dict) else {}
                        if not isinstance(cmd, str) or not cmd:
                            resp = {"ok": False, "error": "missing_command"}
                        else:
                            resp = self._dispatch_ipc(cmd, args)
            conn.sendall((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
        except Exception as exc:
            try:
                err = {"ok": False, "error": DiagnosticTextSanitizer.sanitize(str(exc))}
                conn.sendall((json.dumps(err, separators=(",", ":")) + "\n").encode("utf-8"))
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch_ipc(self, cmd: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if cmd == "status":
            return {"ok": True, "data": self.get_status()}

        if cmd == "pair_info":
            return {"ok": True, "data": self.get_pairing_info()}

        if cmd == "new_pin":
            st = self.pin_manager.issue()
            self._qr_token = secrets.token_bytes(16)
            with self._lock:
                self._active_qr_tokens.append(self._qr_token)
                if len(self._active_qr_tokens) > 5:
                    self._active_qr_tokens = self._active_qr_tokens[-5:]
            return {"ok": True, "data": self.get_pairing_info()}

        if cmd == "notifications":
            peer_id = self._active_peer_id(args.get("device_id"))
            if not peer_id:
                return {"ok": True, "data": {"notifications": [], "throttle_events": []}}
            store = self._get_device_store(peer_id)
            limit = int(args.get("limit", 100))
            with self._lock:
                th_events = list(self._throttle_events)
            return {
                "ok": True,
                "data": {
                    "device_id": peer_id,
                    "notifications": store.list_notifications(limit=limit),
                    "throttle_events": th_events,
                },
            }

        if cmd == "messages":
            peer_id = self._active_peer_id(args.get("device_id"))
            if not peer_id:
                return {"ok": True, "data": {"conversations": [], "messages": []}}
            store = self._get_device_store(peer_id)
            thread_id = args.get("thread_id")
            if thread_id:
                msgs = store.list_messages(str(thread_id), limit=int(args.get("limit", 100)))
            else:
                msgs = []
            return {
                "ok": True,
                "data": {
                    "device_id": peer_id,
                    "conversations": store.list_conversations(limit=50),
                    "messages": msgs,
                },
            }

        if cmd == "send_sms":
            peer_id = self._active_peer_id(args.get("device_id"))
            if not peer_id:
                return {"ok": False, "error": "no_paired_device"}
            thread_id = str(args.get("thread_id") or args.get("to") or "").strip()
            body = str(args.get("body", ""))
            if not thread_id or not body:
                return {"ok": False, "error": "missing_thread_or_body"}
            msg_id = str(args.get("msg_id") or uuid.uuid4())
            msg = {
                "msg_id": msg_id,
                "thread_id": thread_id,
                "sender": "local",
                "direction": "out",
                "transport": str(args.get("transport", "sms")),
                "body": body,
                "status": "queued",
                "ts_ms": int(time.time() * 1000),
            }
            store = self._get_device_store(peer_id)
            store.upsert_message(msg)
            forwarded = False
            sess = self._active_session(peer_id)
            if sess is not None:
                try:
                    sess.send(
                        Envelope(
                            type=EnvelopeType.REQUEST,
                            domain=FeatureDomain.MESSAGING,
                            command="sms.send",
                            payload=msg,
                        )
                    )
                    forwarded = True
                except Exception:
                    pass
            return {"ok": True, "data": {"msg_id": msg_id, "thread_id": thread_id, "forwarded": forwarded}}

        if cmd == "calls":
            peer_id = self._active_peer_id(args.get("device_id"))
            if not peer_id:
                return {"ok": True, "data": {"calls": [], "active": {}}}
            store = self._get_device_store(peer_id)
            with self._lock:
                active = {
                    cid: rec for (pid, cid), rec in self._call_states.items() if pid == peer_id
                }
            return {
                "ok": True,
                "data": {
                    "device_id": peer_id,
                    "calls": store.list_calls(limit=int(args.get("limit", 100))),
                    "active": active,
                },
            }

        if cmd == "ring":
            action = str(args.get("action", "start")).lower()
            now_ms = int(time.time() * 1000)
            if action == "start":
                with self._lock:
                    self._ring_state = {"ringing": True, "updated_ms": now_ms}
            elif action == "stop":
                with self._lock:
                    self._ring_state = {"ringing": False, "updated_ms": now_ms}
            sess = self._active_session(args.get("device_id"))
            forwarded = False
            if sess is not None and action in ("start", "stop", "status"):
                try:
                    sess.send(
                        Envelope(
                            type=EnvelopeType.REQUEST,
                            domain=FeatureDomain.RING_MY_PHONE,
                            command=f"ring.{action}",
                            payload={},
                        )
                    )
                    forwarded = True
                except Exception:
                    pass
            with self._lock:
                st = dict(self._ring_state)
            return {"ok": True, "data": {**st, "forwarded": forwarded}}

        if cmd == "clipboard_push":
            if bool(args.get("is_sensitive_flagged", False)):
                return {"ok": True, "data": {"accepted": False, "reason": "sensitive_dropped"}}
            text = str(args.get("text", ""))
            sess = self._active_session(args.get("device_id"))
            forwarded = False
            if sess is not None:
                try:
                    sess.send(
                        Envelope(
                            type=EnvelopeType.EVENT,
                            domain=FeatureDomain.SHARED_CONTENT,
                            command="clipboard.update",
                            payload={"text": text, "mime_type": "text/plain", "is_sensitive_flagged": False},
                        )
                    )
                    forwarded = True
                except Exception:
                    pass
            return {"ok": True, "data": {"accepted": True, "forwarded": forwarded}}

        if cmd == "share_url":
            uri = str(args.get("uri", "")).strip()
            scheme = uri.split(":", 1)[0].lower() if ":" in uri else ""
            if not uri or scheme not in _ALLOWED_URI_SCHEMES:
                return {"ok": False, "error": "invalid_uri"}
            peer_id = self._active_peer_id(args.get("device_id"))
            uri_id = str(uuid.uuid4())
            if peer_id:
                store = self._get_device_store(peer_id)
                store.add_shared_uri(uri_id, uri, title=str(args.get("title", "")), direction="out")
            sess = self._active_session(peer_id)
            forwarded = False
            if sess is not None:
                try:
                    sess.send(
                        Envelope(
                            type=EnvelopeType.EVENT,
                            domain=FeatureDomain.SHARED_CONTENT,
                            command="uri.share",
                            payload={"uri_id": uri_id, "uri": uri, "title": str(args.get("title", ""))},
                        )
                    )
                    forwarded = True
                except Exception:
                    pass
            return {"ok": True, "data": {"uri_id": uri_id, "forwarded": forwarded}}

        if cmd == "list_files":
            raw_path = str(args.get("path", ""))
            try:
                entries = self._list_share_dir(raw_path)
            except PathRejectedError as exc:
                return {"ok": False, "error": f"PATH_REJECTED: {exc}"}
            except FileNotFoundError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "data": {"path": raw_path, "entries": entries}}

        if cmd == "export_diagnostics":
            return {"ok": True, "data": {"sanitized_log": self.export_diagnostics()}}

        if cmd == "unpair":
            target = args.get("device_id") or self._active_peer_id()
            if not target:
                return {"ok": False, "error": "no_paired_device"}
            removed = self.unpair_peer(str(target))
            return {"ok": True, "data": {"device_id": str(target), "removed": removed}}

        if cmd == "shutdown":
            threading.Thread(target=self.stop, daemon=True).start()
            return {"ok": True, "data": {"stopping": True}}

        return {"ok": False, "error": f"unknown_command:{cmd}"}
