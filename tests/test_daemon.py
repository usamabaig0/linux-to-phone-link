"""Automated integration tests for BridgeLink Linux adapters, daemon, and IPC."""

from __future__ import annotations

import base64
import json
import os
import queue
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
for subdir in ("core", "adapters/linux"):
    p = str(REPO_ROOT / subdir)
    if p not in sys.path:
        sys.path.insert(0, p)

from bridgelink_core.crypto import DeviceIdentityKeys, b64d
from bridgelink_core.protocol import (
    Envelope,
    EnvelopeType,
    FeatureDomain,
    ScenarioResult,
)
from bridgelink_core.session import EncryptedSession, perform_client_handshake
from bridgelink_core.storage import TrustStore
from bridgelink_linux.adapters import (
    ClipboardAdapter,
    MdnsAdapter,
    MediaStreamBuilders,
    NetworkAdapter,
)
from bridgelink_linux.daemon import BridgeLinkDaemon
from bridgelink_linux.keystore import LinuxIdentityStore


def _ipc_call(
    sock_path: Path,
    token: str,
    cmd: str,
    args: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect(str(sock_path))
        req = {"token": token, "cmd": cmd, "args": args or {}}
        sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
        buf = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in chunk:
                break
        return json.loads(bytes(buf).decode("utf-8"))
    finally:
        sock.close()


class _TestClient:
    """Loopback encrypted test client wrapping EncryptedSession."""

    def __init__(
        self,
        host: str,
        port: int,
        identity: DeviceIdentityKeys,
        trust_store: TrustStore,
        name: str = "TestPhone",
        pairing_token: Optional[bytes] = None,
        pairing_pin: Optional[str] = None,
    ) -> None:
        self.identity = identity
        self.trust_store = trust_store
        self.responses: "queue.Queue[Envelope]" = queue.Queue()
        self.sock = socket.create_connection((host, port), timeout=5.0)
        cipher, info = perform_client_handshake(
            self.sock,
            identity=identity,
            device_name=name,
            os_family="android",
            app_version="0.1.0",
            trust_store=trust_store,
            pairing_token=pairing_token,
            pairing_pin=pairing_pin,
        )
        self.info = info
        self.session = EncryptedSession(
            sock=self.sock,
            cipher=cipher,
            session_id=info["session_id"],
            peer_device_id=info["peer_device_id"],
            peer_name=info["peer_name"],
            peer_os=info["peer_os"],
            peer_addr=f"{host}:{port}",
            sas_code=info["sas"],
            on_envelope=self._on_env,
        )

    def _on_env(self, _sess: EncryptedSession, env: Envelope) -> None:
        self.responses.put(env)

    def request(
        self,
        domain: FeatureDomain,
        command: str,
        payload: Optional[Dict[str, Any]] = None,
        binary_bytes: Optional[bytes] = None,
        timeout: float = 5.0,
    ) -> Envelope:
        b64_bin = base64.b64encode(binary_bytes).decode("ascii") if binary_bytes is not None else None
        env = Envelope(
            type=EnvelopeType.REQUEST,
            domain=domain,
            command=command,
            payload=payload or {},
            binary_payload_b64=b64_bin,
        )
        mid = self.session.next_message_id()
        env.message_id = mid
        self.session.send(env)

        deadline = time.monotonic() + timeout
        buffered: List[Envelope] = []
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Timed out waiting for reply to {command} (id={mid})")
                got = self.responses.get(timeout=remaining)
                if got.reply_to_id == mid:
                    return got
                buffered.append(got)
        finally:
            for item in buffered:
                self.responses.put(item)

    def wait_for_command(self, command: str, timeout: float = 5.0) -> Envelope:
        deadline = time.monotonic() + timeout
        buffered: List[Envelope] = []
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Timed out waiting for incoming {command}")
                got = self.responses.get(timeout=remaining)
                if got.command == command:
                    return got
                buffered.append(got)
        finally:
            for item in buffered:
                self.responses.put(item)

    def close(self) -> None:
        self.session.close("test_done")


class TestAdaptersAndKeystore(unittest.TestCase):
    def test_identity_store_permissions_and_key_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = LinuxIdentityStore(tmp, use_secret_service=False)
            id1 = store.load_or_create_identity()
            id2 = store.load_or_create_identity()
            self.assertEqual(id1.device_id, id2.device_id)
            mode = stat.S_IMODE(store.identity_path.stat().st_mode)
            self.assertEqual(mode, 0o600)

            dev_id = "peer-1234"
            k1 = store.get_or_create_device_key(dev_id)
            k2 = store.get_or_create_device_key(dev_id)
            self.assertEqual(len(k1), 32)
            self.assertEqual(k1, k2)
            key_mode = stat.S_IMODE(store.device_key_path(dev_id).stat().st_mode)
            self.assertEqual(key_mode, 0o600)

            self.assertTrue(store.delete_device_key(dev_id))
            self.assertFalse(store.device_key_path(dev_id).exists())
            self.assertFalse(store.delete_device_key(dev_id))

            with self.assertRaises(ValueError):
                store.get_or_create_device_key("../escape")

    def test_mdns_parse_browse_output(self) -> None:
        sample = (
            "+;eth0;IPv4;Laptop;_bridgelink._tcp;local\n"
            '=;eth0;IPv4;Workstation;_bridgelink._tcp;local;workstation.local;192.168.1.42;47210;"v=1" "os=linux" "id=abc123"\n'
        )
        parsed = MdnsAdapter.parse_browse_output(sample)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["name"], "Workstation")
        self.assertEqual(parsed[0]["address"], "192.168.1.42")
        self.assertEqual(parsed[0]["port"], 47210)
        self.assertEqual(parsed[0]["txt"]["os"], "linux")
        self.assertEqual(parsed[0]["txt"]["id"], "abc123")

    def test_clipboard_sensitive_never_writes_or_reads(self) -> None:
        clip = ClipboardAdapter()
        self.assertFalse(clip.write("top-secret-password", is_sensitive=True))
        self.assertIsNone(clip.read(is_sensitive=True))

    def test_media_stream_builders_and_network(self) -> None:
        mirror = MediaStreamBuilders.build_mirror_receiver_cmd(5000, codec="h264")
        self.assertEqual(mirror[0], "gst-launch-1.0")
        self.assertIn("port=5000", mirror)
        cam = MediaStreamBuilders.build_webcam_v4l2_cmd(5002, device="/dev/video10", codec="vp8")
        self.assertIn("device=/dev/video10", cam)
        self.assertIn("rtpvp8depay", cam)
        with self.assertRaises(ValueError):
            MediaStreamBuilders.build_webcam_v4l2_cmd(5002, device="/dev/sda")
        with self.assertRaises(ValueError):
            MediaStreamBuilders.build_mirror_receiver_cmd(70000)

        net = NetworkAdapter()
        for ip in net.list_ipv4_addresses():
            self.assertFalse(ip.startswith("127."))


class TestBridgeLinkDaemonIntegration(unittest.TestCase):
    def _make_daemon(self, tmp: str) -> BridgeLinkDaemon:
        d = BridgeLinkDaemon(
            host="127.0.0.1",
            port=0,
            data_dir=Path(tmp) / "data",
            runtime_dir=Path(tmp) / "run",
            share_dir=Path(tmp) / "shared",
            enable_mdns=False,
            device_name="TestDesktop",
            use_secret_service=False,
        )
        d.start()
        return d

    def test_ipc_auth_and_pair_info_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon = self._make_daemon(tmp)
            try:
                self.assertGreater(daemon.bound_port, 0)
                self.assertEqual(stat.S_IMODE(daemon.ipc_socket_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(daemon.ipc_token_path.stat().st_mode), 0o600)
                token = daemon.ipc_token_path.read_text(encoding="utf-8")

                bad = _ipc_call(daemon.ipc_socket_path, "wrong-token", "status")
                self.assertFalse(bad["ok"])
                self.assertEqual(bad["error"], "unauthorized")

                st = _ipc_call(daemon.ipc_socket_path, token, "status")
                self.assertTrue(st["ok"])
                self.assertEqual(st["data"]["port"], daemon.bound_port)
                self.assertEqual(st["data"]["device_name"], "TestDesktop")

                pi = _ipc_call(daemon.ipc_socket_path, token, "pair_info")
                self.assertTrue(pi["ok"])
                self.assertEqual(len(pi["data"]["pin"]), 6)
                self.assertTrue(pi["data"]["pairing_uri"].startswith("bridgelink://pair"))

                # Rotate PIN
                pi2 = _ipc_call(daemon.ipc_socket_path, token, "new_pin")
                self.assertTrue(pi2["ok"])
                self.assertEqual(len(pi2["data"]["pin"]), 6)
            finally:
                daemon.stop()
            self.assertFalse(daemon.ipc_socket_path.exists())
            self.assertFalse(daemon.ipc_token_path.exists())

    def test_full_encrypted_flows_throttle_files_sanitizer_and_unpair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon = self._make_daemon(tmp)
            token = daemon.ipc_token_path.read_text(encoding="utf-8")
            cli_id = DeviceIdentityKeys.generate()
            cli_trust = TrustStore(Path(tmp) / "cli_trust")
            client: Optional[_TestClient] = None
            try:
                pi = _ipc_call(daemon.ipc_socket_path, token, "pair_info")["data"]
                client = _TestClient(
                    "127.0.0.1",
                    daemon.bound_port,
                    cli_id,
                    cli_trust,
                    pairing_pin=pi["pin"],
                )

                # CORE hello
                hello = client.request(FeatureDomain.CORE, "core.hello")
                self.assertEqual(hello.command, "core.hello_ack")
                self.assertEqual(hello.payload["device_id"], daemon.identity.device_id)

                # DEVICE_INFO status
                st_ack = client.request(
                    FeatureDomain.DEVICE_INFO,
                    "device.status",
                    {"battery_pct": 87, "charging": True, "network": "wifi"},
                )
                self.assertTrue(st_ack.payload["ok"])

                # Burst of 8 notifications -> first 5 ALLOW, 6th SUMMARY, 7th & 8th SUPPRESS
                sent_toasts: List[Dict[str, Any]] = []
                toast_lock = threading.Lock()
                orig_send = daemon.notifications.send

                def _record_toast(**kwargs: Any) -> bool:
                    with toast_lock:
                        sent_toasts.append(kwargs)
                    return True

                daemon.notifications.send = _record_toast  # type: ignore[method-assign]
                try:
                    decisions: List[str] = []
                    for i in range(8):
                        ack = client.request(
                            FeatureDomain.NOTIFICATIONS,
                            "notif.posted",
                            {
                                "id": f"n-{i}",
                                "package_id": "com.noisy.chat",
                                "app_name": "NoisyChat",
                                "title": f"Msg {i}",
                                "body": f"Burst body {i}",
                            },
                        )
                        decisions.append(ack.payload["decision"])
                    self.assertEqual(decisions[:5], ["allow"] * 5)
                    self.assertEqual(decisions[5], "summary")
                    self.assertEqual(decisions[6:], ["suppress", "suppress"])

                    # Wait briefly for async toast threads to record all 6 toasts (5 allow + 1 summary).
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        with toast_lock:
                            if len(sent_toasts) >= 6:
                                break
                        time.sleep(0.02)
                    with toast_lock:
                        self.assertEqual(len(sent_toasts), 6)
                        self.assertTrue(
                            any("additional notification" in str(t.get("summary", "")) for t in sent_toasts)
                        )
                finally:
                    daemon.notifications.send = orig_send  # type: ignore[method-assign]

                notif_ipc = _ipc_call(daemon.ipc_socket_path, token, "notifications")
                self.assertTrue(notif_ipc["ok"])
                self.assertEqual(len(notif_ipc["data"]["notifications"]), 8)

                # SMS incoming + IPC messages + IPC send_sms
                sms_ack = client.request(
                    FeatureDomain.MESSAGING,
                    "sms.incoming",
                    {
                        "msg_id": "m-in-1",
                        "thread_id": "+15551234567",
                        "sender": "+15551234567",
                        "body": "Hey from phone",
                    },
                )
                self.assertTrue(sms_ack.payload["ok"])

                msgs_ipc = _ipc_call(
                    daemon.ipc_socket_path,
                    token,
                    "messages",
                    {"thread_id": "+15551234567"},
                )
                self.assertTrue(msgs_ipc["ok"])
                self.assertEqual(len(msgs_ipc["data"]["messages"]), 1)
                self.assertEqual(msgs_ipc["data"]["messages"][0]["body"], "Hey from phone")

                sent_ipc = _ipc_call(
                    daemon.ipc_socket_path,
                    token,
                    "send_sms",
                    {"thread_id": "+15551234567", "body": "Reply from desktop"},
                )
                self.assertTrue(sent_ipc["ok"])
                self.assertTrue(sent_ipc["data"]["forwarded"])
                fwd = client.wait_for_command("sms.send")
                self.assertEqual(fwd.payload["body"], "Reply from desktop")

                msgs_after = _ipc_call(
                    daemon.ipc_socket_path,
                    token,
                    "messages",
                    {"thread_id": "+15551234567"},
                )
                self.assertEqual(len(msgs_after["data"]["messages"]), 2)

                # Calling state
                call_ack = client.request(
                    FeatureDomain.CALLING,
                    "call.state",
                    {
                        "call_id": "c-1",
                        "remote_number": "+15559876543",
                        "contact_name": "Alice",
                        "direction": "incoming",
                        "state": "ringing",
                    },
                )
                self.assertTrue(call_ack.payload["ok"])
                calls_ipc = _ipc_call(daemon.ipc_socket_path, token, "calls")
                self.assertEqual(len(calls_ipc["data"]["calls"]), 1)

                # URI share
                uri_ack = client.request(
                    FeatureDomain.SHARED_CONTENT,
                    "uri.share",
                    {"uri": "https://bridgelink.org/docs", "title": "Docs"},
                )
                self.assertTrue(uri_ack.payload["ok"])

                # Sensitive clipboard DROP vs normal clipboard ACCEPT
                drop_ack = client.request(
                    FeatureDomain.SHARED_CONTENT,
                    "clipboard.update",
                    {"text": "ULTRA_SENSITIVE_OTP_9911", "is_sensitive_flagged": True},
                )
                self.assertFalse(drop_ack.payload["accepted"])
                self.assertEqual(drop_ack.payload["reason"], "sensitive_dropped")
                self.assertEqual(len(daemon._clipboard_history), 0)

                ok_clip = client.request(
                    FeatureDomain.SHARED_CONTENT,
                    "clipboard.update",
                    {"text": "Hello public clipboard", "is_sensitive_flagged": False},
                )
                self.assertTrue(ok_clip.payload["accepted"])
                self.assertEqual(len(daemon._clipboard_history), 1)
                self.assertEqual(daemon._clipboard_history[0]["text"], "Hello public clipboard")

                # Remote file operations: mkdir, write, list, read, rename, trash, restore
                self.assertEqual(
                    client.request(FeatureDomain.FILES, "files.mkdir", {"path": "docs"}).command,
                    "files.mkdir_ack",
                )
                self.assertEqual(
                    client.request(
                        FeatureDomain.FILES,
                        "files.write",
                        {"path": "docs/note.txt"},
                        binary_bytes=b"hello bridgelink",
                    ).command,
                    "files.write_ack",
                )
                listed = client.request(FeatureDomain.FILES, "files.list", {"path": "docs"})
                self.assertEqual([e["name"] for e in listed.payload["entries"]], ["note.txt"])

                read_back = client.request(FeatureDomain.FILES, "files.read", {"path": "docs/note.txt"})
                self.assertEqual(read_back.get_binary_bytes(), b"hello bridgelink")

                renamed = client.request(
                    FeatureDomain.FILES,
                    "files.rename",
                    {"path": "docs/note.txt", "new_path": "docs/note_renamed.txt"},
                )
                self.assertEqual(renamed.command, "files.rename_ack")
                self.assertTrue((daemon.share_dir / "docs" / "note_renamed.txt").exists())

                trashed = client.request(FeatureDomain.FILES, "files.trash", {"path": "docs/note_renamed.txt"})
                self.assertEqual(trashed.command, "files.trash_ack")
                trash_id = trashed.payload["trash_id"]
                self.assertFalse((daemon.share_dir / "docs" / "note_renamed.txt").exists())

                restored = client.request(FeatureDomain.FILES, "files.restore", {"trash_id": trash_id})
                self.assertEqual(restored.command, "files.restore_ack")
                self.assertEqual(
                    (daemon.share_dir / "docs" / "note_renamed.txt").read_bytes(),
                    b"hello bridgelink",
                )

                # Path traversal rejections with PATH_REJECTED
                for bad_path in ("../secret", "/etc/passwd", "a/../b", "docs/bad\x00name"):
                    for cmd in ("files.list", "files.write", "files.read", "files.mkdir", "files.trash"):
                        err = client.request(FeatureDomain.FILES, cmd, {"path": bad_path})
                        self.assertEqual(err.type, EnvelopeType.ERROR, f"Expected ERROR for {cmd} {bad_path!r}")
                        self.assertEqual(
                            err.payload["code"],
                            ScenarioResult.PATH_REJECTED.name,
                            f"Expected PATH_REJECTED for {cmd} {bad_path!r}, got {err.payload}",
                        )

                # Hotspot creds (never logs passphrase)
                hs_ack = client.request(
                    FeatureDomain.HOTSPOT,
                    "hotspot.creds",
                    {"status": "ready", "band": "5GHz", "passphrase": "NEVER_LOG_THIS_PASSWORD"},
                )
                self.assertTrue(hs_ack.payload["received"])

                # Diagnostics export sanitizes secrets/PII/paths/IPs
                daemon._log(
                    "debug passphrase=SuperSecret99 token=tok123 email=alice@example.com "
                    "ip=192.168.10.5 path=/home/alice/secret"
                )
                diag = client.request(FeatureDomain.DIAGNOSTICS, "diag.export")
                log_text = diag.payload["sanitized_log"]
                for leaked in ("SuperSecret99", "tok123", "alice@example.com", "192.168.10.5", "/home/alice", "NEVER_LOG_THIS_PASSWORD"):
                    self.assertNotIn(leaked, log_text)
                self.assertIn("[REDACTED]", log_text)
                self.assertIn("[REDACTED_EMAIL]", log_text)
                self.assertIn("[REDACTED_IP]", log_text)
                self.assertIn("/home/[USER]", log_text)

                # Unpair wipes trust store, per-device DB directory, and key file
                peer_id = cli_id.device_id
                dev_dir = daemon.devices_dir / peer_id
                key_path = daemon.identity_store.device_key_path(peer_id)
                self.assertTrue(dev_dir.exists())
                self.assertTrue(key_path.exists())
                self.assertIsNotNone(daemon.trust_store.get_peer(peer_id))

                unpair_res = _ipc_call(daemon.ipc_socket_path, token, "unpair", {"device_id": peer_id})
                self.assertTrue(unpair_res["ok"])
                self.assertTrue(unpair_res["data"]["removed"])
                self.assertIsNone(daemon.trust_store.get_peer(peer_id))
                self.assertFalse(dev_dir.exists())
                self.assertFalse(key_path.exists())
            finally:
                if client is not None:
                    client.close()
                daemon.stop()

    def test_qr_token_pairing_and_core_unpair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon = self._make_daemon(tmp)
            token = daemon.ipc_token_path.read_text(encoding="utf-8")
            cli_id = DeviceIdentityKeys.generate()
            cli_trust = TrustStore(Path(tmp) / "cli_qr_trust")
            client: Optional[_TestClient] = None
            try:
                pi = _ipc_call(daemon.ipc_socket_path, token, "pair_info")["data"]
                qr_token = b64d(pi["qr_token_b64"])
                client = _TestClient(
                    "127.0.0.1",
                    daemon.bound_port,
                    cli_id,
                    cli_trust,
                    pairing_token=qr_token,
                )
                ack = client.request(FeatureDomain.CORE, "core.unpair")
                self.assertTrue(ack.payload["unpaired"])

                peer_id = cli_id.device_id
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and daemon.trust_store.get_peer(peer_id) is not None:
                    time.sleep(0.05)
                self.assertIsNone(daemon.trust_store.get_peer(peer_id))
                self.assertFalse((daemon.devices_dir / peer_id).exists())
                self.assertFalse(daemon.identity_store.device_key_path(peer_id).exists())
            finally:
                if client is not None:
                    client.close()
                daemon.stop()

    def test_security_regressions_ids_symlinks_transfers_ipc_and_sanitizer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemon = self._make_daemon(tmp)
            token = daemon.ipc_token_path.read_text(encoding="utf-8")
            client_a: Optional[_TestClient] = None
            client_b: Optional[_TestClient] = None
            try:
                # 1. ID validation: reject '.', '..', leading '-' and never delete devices_dir
                for bad_id in (".", "..", "-foo", ""):
                    with self.assertRaises(ValueError):
                        daemon.unpair_peer(bad_id)
                self.assertTrue(daemon.devices_dir.exists())

                # Adapter leading-dash guards
                mdns = MdnsAdapter()
                self.assertFalse(mdns.start_advertising("-bad", 47210))
                net = NetworkAdapter()
                self.assertEqual(net.join_wifi("-bad", "pw")["error"], "invalid_ssid")
                self.assertEqual(net.join_wifi("GoodSsid", "pw", interface="-eth0")["error"], "invalid_interface")

                # 2. Non-dict IPC JSON and non-ASCII token rejected cleanly
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    sock.connect(str(daemon.ipc_socket_path))
                    sock.sendall(b'["not", "a", "dict"]\n')
                    raw = sock.recv(4096)
                    resp = json.loads(raw.decode("utf-8"))
                    self.assertFalse(resp["ok"])
                    self.assertEqual(resp["error"], "invalid_request")
                finally:
                    sock.close()

                non_ascii = _ipc_call(daemon.ipc_socket_path, "tökén-✓", "status")
                self.assertFalse(non_ascii["ok"])
                self.assertEqual(non_ascii["error"], "unauthorized")

                # 3. Dangling and escaping symlinks skipped safely in files.list
                outside = Path(tmp) / "outside.txt"
                outside.write_text("secret", encoding="utf-8")
                (daemon.share_dir / "good.txt").write_text("ok", encoding="utf-8")
                (daemon.share_dir / "dangling").symlink_to(Path(tmp) / "does_not_exist")
                (daemon.share_dir / "escape").symlink_to(outside)

                pi = _ipc_call(daemon.ipc_socket_path, token, "pair_info")["data"]
                qr_token = b64d(pi["qr_token_b64"])
                client_a = _TestClient(
                    "127.0.0.1",
                    daemon.bound_port,
                    DeviceIdentityKeys.generate(),
                    TrustStore(Path(tmp) / "trust_a"),
                    name="PhoneA",
                    pairing_token=qr_token,
                )
                client_b = _TestClient(
                    "127.0.0.1",
                    daemon.bound_port,
                    DeviceIdentityKeys.generate(),
                    TrustStore(Path(tmp) / "trust_b"),
                    name="PhoneB",
                    pairing_token=qr_token,
                )

                listed = client_a.request(FeatureDomain.FILES, "files.list", {"path": ""})
                names = [e["name"] for e in listed.payload["entries"]]
                self.assertEqual(names, ["good.txt"])

                # 4. Null/non-string data_b64 rejected with INVALID_ARGUMENT
                bad_write = client_a.request(
                    FeatureDomain.FILES,
                    "files.write",
                    {"path": "bad.bin", "data_b64": None},
                )
                self.assertEqual(bad_write.type, EnvelopeType.ERROR)
                self.assertEqual(bad_write.payload["code"], ScenarioResult.INVALID_ARGUMENT.name)

                # 5. Cross-peer transfer ID isolation + data_b64: null rejection
                self.assertEqual(
                    client_a.request(
                        FeatureDomain.FILE_TRANSFER,
                        "transfer.meta",
                        {"transfer_id": "shared-tid", "filename": "payload.bin", "total_bytes": 5},
                    ).command,
                    "transfer.meta_ack",
                )
                self.assertEqual(
                    client_b.request(
                        FeatureDomain.FILE_TRANSFER,
                        "transfer.meta",
                        {"transfer_id": "shared-tid", "filename": "payload.bin", "total_bytes": 5},
                    ).command,
                    "transfer.meta_ack",
                )
                bad_chunk = client_a.request(
                    FeatureDomain.FILE_TRANSFER,
                    "transfer.chunk",
                    {"transfer_id": "shared-tid", "data_b64": None},
                )
                self.assertEqual(bad_chunk.type, EnvelopeType.ERROR)
                self.assertEqual(bad_chunk.payload["code"], ScenarioResult.INVALID_ARGUMENT.name)

                self.assertEqual(
                    client_a.request(
                        FeatureDomain.FILE_TRANSFER,
                        "transfer.chunk",
                        {"transfer_id": "shared-tid", "is_last": True},
                        binary_bytes=b"AAAAA",
                    ).command,
                    "transfer.chunk_ack",
                )
                self.assertEqual(
                    client_b.request(
                        FeatureDomain.FILE_TRANSFER,
                        "transfer.chunk",
                        {"transfer_id": "shared-tid", "is_last": True},
                        binary_bytes=b"BBBBB",
                    ).command,
                    "transfer.chunk_ack",
                )
                file_a = daemon.share_dir / "transfers" / client_a.identity.device_id / "payload.bin"
                file_b = daemon.share_dir / "transfers" / client_b.identity.device_id / "payload.bin"
                self.assertEqual(file_a.read_bytes(), b"AAAAA")
                self.assertEqual(file_b.read_bytes(), b"BBBBB")

                # 6. Quoted JSON secrets & SSID redacted in export_diagnostics
                client_a.request(
                    FeatureDomain.DEVICE_INFO,
                    "device.status",
                    {"ssid": "MyPrivateWifi", "passphrase": "SecretJsonPass"},
                )
                diag = _ipc_call(daemon.ipc_socket_path, token, "export_diagnostics")
                self.assertTrue(diag["ok"])
                log_text = diag["data"]["sanitized_log"]
                self.assertNotIn("MyPrivateWifi", log_text)
                self.assertNotIn("SecretJsonPass", log_text)
                self.assertIn("[REDACTED_SSID]", log_text)
                self.assertIn("[REDACTED]", log_text)

                # Unpair clears peer-scoped transfer path entries without touching other peer
                daemon.unpair_peer(client_a.identity.device_id)
                self.assertIn((client_b.identity.device_id, "shared-tid"), daemon._transfer_paths)
                self.assertNotIn((client_a.identity.device_id, "shared-tid"), daemon._transfer_paths)
            finally:
                for c in (client_a, client_b):
                    if c is not None:
                        c.close()
                daemon.stop()


if __name__ == "__main__":
    unittest.main()
