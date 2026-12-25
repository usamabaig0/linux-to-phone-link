"""Comprehensive unit and encrypted loopback integration tests for bridgelink_core."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List

from cryptography.exceptions import InvalidTag

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = REPO_ROOT / "core"
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

from bridgelink_core.config import load_brand_config
from bridgelink_core.crypto import (
    DeviceIdentityKeys,
    SessionCipher,
    b64e,
    compute_device_id,
    compute_sas_code,
    decrypt_bytes,
    encrypt_bytes,
    hkdf_sha256,
    open_blob,
    seal_blob,
)
from bridgelink_core.pairing import (
    PairingPinManager,
    build_pairing_uri,
    parse_pairing_uri,
)
from bridgelink_core.paths import (
    PathRejectedError,
    resolve_safe_path,
    sanitize_relative_path,
)
from bridgelink_core.protocol import (
    MAX_FRAME_SIZE,
    Envelope,
    EnvelopeType,
    FeatureDomain,
    ProtocolError,
    ScenarioResult,
    decode_frame,
    encode_frame,
    read_frame,
    write_frame,
)
from bridgelink_core.sanitizer import DiagnosticTextSanitizer
from bridgelink_core.session import (
    EncryptedSession,
    make_pairing_verifier,
    perform_client_handshake,
    perform_server_handshake,
)
from bridgelink_core.storage import DeviceStore, TrustStore
from bridgelink_core.throttle import NotificationThrottleManager, ThrottleDecision


class FakeClock:
    """Deterministic injectable clock for testing TTLs, backoffs, and throttles."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class TestConfig(unittest.TestCase):
    def test_load_brand_config(self) -> None:
        cfg = load_brand_config(REPO_ROOT / "brand_config.json")
        self.assertEqual(cfg.app_name, "Linux to Phone Link")
        self.assertEqual(cfg.short_name, "Linux to Phone Link")
        self.assertEqual(cfg.mobile_app_name, "Link to Linux")
        self.assertEqual(cfg.android_package, "org.bridgelink.mobile.android")
        self.assertEqual(cfg.uri_scheme, "bridgelink")
        self.assertEqual(cfg.pairing_qr_scheme, "bridgelink://pair")
        self.assertEqual(cfg.alpn_protocol_id, "bridgelink-v1")
        self.assertEqual(cfg.default_port, 47210)
        self.assertTrue(cfg.feature_flags.get("pairing_qr"))

    def test_config_directories_override(self) -> None:
        cfg = load_brand_config()
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = cfg.data_dir(override=Path(tmp) / "data")
            runtime_dir = cfg.runtime_dir(override=Path(tmp) / "run")
            sock_path = cfg.ipc_socket_path(override_dir=runtime_dir)
            self.assertTrue(data_dir.is_dir())
            self.assertTrue(runtime_dir.is_dir())
            self.assertEqual(sock_path.parent, runtime_dir)
            self.assertEqual(sock_path.name, cfg.ipc_socket_name)


class TestCrypto(unittest.TestCase):
    def test_ecdsa_p256_sign_verify_and_tamper_reject(self) -> None:
        keys = DeviceIdentityKeys.generate()
        other = DeviceIdentityKeys.generate()
        spki = keys.public_spki_der()
        pkcs8 = keys.to_pkcs8_der()
        reloaded = DeviceIdentityKeys.from_pkcs8_der(pkcs8)
        self.assertEqual(reloaded.public_spki_der(), spki)

        msg = b"bridgelink-handshake-transcript"
        sig = keys.sign(msg)
        self.assertTrue(DeviceIdentityKeys.verify_signature(spki, msg, sig))
        self.assertFalse(DeviceIdentityKeys.verify_signature(spki, msg + b"!", sig))
        tampered_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        self.assertFalse(DeviceIdentityKeys.verify_signature(spki, msg, tampered_sig))
        self.assertFalse(DeviceIdentityKeys.verify_signature(other.public_spki_der(), msg, sig))

    def test_compute_device_id_deterministic(self) -> None:
        k1 = DeviceIdentityKeys.generate()
        k2 = DeviceIdentityKeys.generate()
        d1 = compute_device_id(k1.public_spki_der())
        self.assertEqual(d1, compute_device_id(k1.public_spki_der()))
        self.assertEqual(d1, k1.device_id)
        self.assertNotEqual(d1, k2.device_id)

    def test_hkdf_sha256_rfc5869_vectors_and_determinism(self) -> None:
        # RFC 5869 Appendix A.1 (Test Case 1)
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        expected_okm = bytes.fromhex(
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        )
        okm = hkdf_sha256(ikm, salt, info, length=42)
        self.assertEqual(okm, expected_okm)
        self.assertEqual(okm, hkdf_sha256(ikm, salt, info, length=42))

        # RFC 5869 Appendix A.3 (Test Case 3: zero-length salt and info)
        expected_tc3 = bytes.fromhex(
            "8da4e775a563c18f715f802a063c5a31"
            "b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8"
        )
        self.assertEqual(hkdf_sha256(ikm, b"", b"", length=42), expected_tc3)

    def test_encrypt_decrypt_and_seal_open_with_aad(self) -> None:
        key = secrets.token_bytes(32)
        aad = b"device-42"
        pt = b"sensitive local payload"
        nonce, ct = encrypt_bytes(key, pt, aad=aad)
        self.assertEqual(decrypt_bytes(key, nonce, ct, aad=aad), pt)
        with self.assertRaises(InvalidTag):
            decrypt_bytes(key, nonce, ct, aad=b"wrong-aad")

        blob = seal_blob(key, pt, aad=aad)
        self.assertEqual(open_blob(key, blob, aad=aad), pt)
        with self.assertRaises(InvalidTag):
            open_blob(key, blob, aad=b"tampered-aad")
        with self.assertRaises(InvalidTag):
            open_blob(secrets.token_bytes(32), blob, aad=aad)
        with self.assertRaises(ValueError):
            open_blob(key, b"short")

    def test_session_cipher_bidirectional_replay_and_tamper(self) -> None:
        alice = DeviceIdentityKeys.generate()
        bob = DeviceIdentityKeys.generate()
        secret_ab = alice.derive_shared_secret(bob.public_spki_der())
        secret_ba = bob.derive_shared_secret(alice.public_spki_der())
        self.assertEqual(secret_ab, secret_ba)

        salt = secrets.token_bytes(64)
        c_init = SessionCipher.from_handshake(secret_ab, salt, is_initiator=True)
        c_resp = SessionCipher.from_handshake(secret_ba, salt, is_initiator=False)

        pkt0 = c_init.seal(b"hello responder", aad=b"hdr")
        pkt1 = c_init.seal(b"second msg", aad=b"hdr")

        # Out-of-order: open pkt1 first, then pkt0 must be rejected
        self.assertEqual(c_resp.open(pkt1, aad=b"hdr"), b"second msg")
        with self.assertRaises(ValueError):
            c_resp.open(pkt0, aad=b"hdr")
        # Replay of pkt1 must also be rejected
        with self.assertRaises(ValueError):
            c_resp.open(pkt1, aad=b"hdr")

        # Reverse direction (responder -> initiator)
        rpkt = c_resp.seal(b"hello initiator")
        self.assertEqual(c_init.open(rpkt), b"hello initiator")

        # Tampered ciphertext rejection
        pkt2 = c_init.seal(b"authentic payload")
        tampered = pkt2[:-1] + bytes([pkt2[-1] ^ 0x01])
        with self.assertRaises(InvalidTag):
            c_resp.open(tampered)

    def test_compute_sas_code_symmetry(self) -> None:
        secret = secrets.token_bytes(32)
        a = DeviceIdentityKeys.generate().public_spki_der()
        b = DeviceIdentityKeys.generate().public_spki_der()
        sas_ab = compute_sas_code(secret, a, b)
        sas_ba = compute_sas_code(secret, b, a)
        self.assertEqual(sas_ab, sas_ba)
        self.assertEqual(len(sas_ab), 6)
        self.assertTrue(sas_ab.isdigit())


class TestProtocol(unittest.TestCase):
    def test_envelope_roundtrip_with_binary_payload(self) -> None:
        raw_bin = os.urandom(64)
        env = Envelope(
            domain=FeatureDomain.FILES,
            command="files.chunk",
            type=EnvelopeType.STREAM_CHUNK,
            message_id=42,
            reply_to_id=41,
            payload={"path": "docs/report.pdf", "offset": 0},
            headers={"x-trace": "t1"},
            binary_payload_b64=base64.b64encode(raw_bin).decode("ascii"),
        )
        decoded = Envelope.from_bytes(env.to_bytes())
        self.assertEqual(decoded.domain, FeatureDomain.FILES)
        self.assertEqual(decoded.command, "files.chunk")
        self.assertEqual(decoded.type, EnvelopeType.STREAM_CHUNK)
        self.assertEqual(decoded.message_id, 42)
        self.assertEqual(decoded.reply_to_id, 41)
        self.assertEqual(decoded.payload, {"path": "docs/report.pdf", "offset": 0})
        self.assertEqual(decoded.headers, {"x-trace": "t1"})
        self.assertEqual(decoded.get_binary_bytes(), raw_bin)

    def test_encode_decode_frame_and_socket_pair(self) -> None:
        f1 = encode_frame(b"alpha")
        f2 = encode_frame(b"beta")
        body1, rest = decode_frame(f1 + f2)
        self.assertEqual(body1, b"alpha")
        body2, rem = decode_frame(rest)
        self.assertEqual(body2, b"beta")
        self.assertEqual(rem, b"")

        s1, s2 = socket.socketpair()
        try:
            write_frame(s1, b"stream-frame")
            self.assertEqual(read_frame(s2), b"stream-frame")
        finally:
            s1.close()
            s2.close()

    def test_max_frame_size_rejection(self) -> None:
        with self.assertRaises(ProtocolError):
            encode_frame(b"x" * (MAX_FRAME_SIZE + 1))

        oversized_header = struct.pack(">I", MAX_FRAME_SIZE + 1) + b"abcd"
        with self.assertRaises(ProtocolError):
            decode_frame(oversized_header)

        with self.assertRaises(ProtocolError):
            decode_frame(b"\x00\x01")
        with self.assertRaises(ProtocolError):
            decode_frame(struct.pack(">I", 10) + b"short")

    def test_make_error_payload(self) -> None:
        err_env = Envelope.make_error(
            code=ScenarioResult.PATH_REJECTED,
            message="Path escapes root",
            reply_to_id=99,
            retryable=False,
        )
        self.assertEqual(err_env.type, EnvelopeType.ERROR)
        self.assertEqual(err_env.domain, FeatureDomain.CORE)
        self.assertEqual(err_env.command, "error")
        self.assertEqual(err_env.reply_to_id, 99)
        self.assertEqual(err_env.payload["code"], "PATH_REJECTED")
        self.assertEqual(err_env.payload["code_num"], int(ScenarioResult.PATH_REJECTED))
        self.assertEqual(err_env.payload["message"], "Path escapes root")
        self.assertFalse(err_env.payload["retryable"])


class TestPairing(unittest.TestCase):
    def test_pairing_uri_roundtrip_and_rejections(self) -> None:
        keys = DeviceIdentityKeys.generate()
        tok = secrets.token_bytes(16)
        uri = build_pairing_uri(
            scheme="bridgelink",
            device_name="Workstation",
            os_family="linux",
            public_key_spki_b64=keys.public_spki_b64(),
            endpoints=["192.168.1.10:47210"],
            pairing_token=tok,
            ttl_sec=120,
            bt_address="AA:BB:CC:DD:EE:FF",
        )
        parsed = parse_pairing_uri(uri, expected_scheme="bridgelink")
        self.assertEqual(parsed["name"], "Workstation")
        self.assertEqual(parsed["os"], "linux")
        self.assertEqual(parsed["pk"], keys.public_spki_b64())
        self.assertEqual(parsed["ep"], ["192.168.1.10:47210"])
        self.assertEqual(parsed["bt"], "AA:BB:CC:DD:EE:FF")

        with self.assertRaises(ValueError):
            parse_pairing_uri("other://pair?d=abc", expected_scheme="bridgelink")

        with self.assertRaises(ValueError):
            parse_pairing_uri("bridgelink://pair?x=1", expected_scheme="bridgelink")

        incomplete = b64e(json.dumps({"v": 1, "token": "abc"}).encode("utf-8"))
        with self.assertRaises(ValueError):
            parse_pairing_uri(f"bridgelink://pair?d={incomplete}", expected_scheme="bridgelink")

    def test_pin_manager_issue_verify_expire_and_backoff(self) -> None:
        clock = FakeClock(100.0)
        mgr = PairingPinManager(ttl_sec=60.0, max_attempts=3, clock=clock)

        # Success flow (one-time)
        st = mgr.issue()
        self.assertEqual(len(st.pin), 6)
        self.assertTrue(st.pin.isdigit())
        self.assertTrue(mgr.verify(st.pin))
        self.assertIsNone(mgr.current)
        self.assertFalse(mgr.verify(st.pin))

        # Expiry flow
        st2 = mgr.issue()
        clock.advance(61.0)
        self.assertIsNone(mgr.current)
        self.assertFalse(mgr.verify(st2.pin))

        # Backoff & max_attempts flow
        st3 = mgr.issue()
        wrong = "000000" if st3.pin != "000000" else "999999"
        self.assertFalse(mgr.verify(wrong))  # attempts=1, locked_until=+2s
        self.assertFalse(mgr.verify(st3.pin))  # blocked during backoff even with right PIN
        clock.advance(2.5)
        self.assertFalse(mgr.verify(wrong))  # attempts=2, locked_until=+4s
        clock.advance(4.5)
        self.assertFalse(mgr.verify(wrong))  # attempts=3 == max_attempts
        clock.advance(100.0)  # wait well past backoff; still locked out by max_attempts
        self.assertFalse(mgr.verify(st3.pin))


class TestPaths(unittest.TestCase):
    def test_sanitize_relative_path_valid_and_rejected(self) -> None:
        self.assertEqual(sanitize_relative_path("Photos/2026/img.jpg"), "Photos/2026/img.jpg")
        self.assertEqual(sanitize_relative_path("./docs/./notes.txt"), "docs/notes.txt")

        bad_inputs = [
            "",
            "../",
            "a/../b",
            "..\\x",
            "/etc/passwd",
            "C:\\win",
            "D:/secret",
            "file\x00name.txt",
            "line\nbreak.txt",
            "ctrl\x1fchar.txt",
            "%2e%2e/secret",
            "a/%2e%2e/b",
            "CON",
            "NUL.txt",
            "sub/prn.log",
            "COM1",
            "LPT2.bin",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(PathRejectedError):
                    sanitize_relative_path(bad)

    def test_resolve_safe_path_rejects_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = Path(outer)
            root = outer_path / "sandbox"
            outside = outer_path / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "secret.txt").write_text("nope", encoding="utf-8")
            (root / "safe.txt").write_text("ok", encoding="utf-8")

            resolved_safe = resolve_safe_path(root, "safe.txt")
            self.assertEqual(resolved_safe, (root / "safe.txt").resolve())

            escape_link = root / "escape"
            escape_link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(PathRejectedError):
                resolve_safe_path(root, "escape/secret.txt")

            file_link = root / "file_escape.txt"
            file_link.symlink_to(outside / "secret.txt")
            with self.assertRaises(PathRejectedError):
                resolve_safe_path(root, "file_escape.txt")


class TestSanitizer(unittest.TestCase):
    def test_diagnostic_text_sanitizer_redacts_all_sensitive_classes(self) -> None:
        sample = (
            "passphrase=superSecret99 token: tok_abc123XYZ "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
            "email=alice.dev+test@bridgelink.org "
            "phone=+1 555-234-5678 alt=(555) 876-5432 intl=+441234567890 "
            "ipv4=192.168.10.25 ipv6_full=2001:0db8:85a3:0000:0000:8a2e:0370:7334 "
            "ipv6_loop=::1 ipv6_comp=fe80::1 ipv6_mid=2001:db8::1 "
            "ipv6_unspec=:: ipv6_v4=::ffff:192.0.2.128 "
            "path=/home/alice/.local/share/bridgelink/key "
            'ssid=MyPrivateSSID SSID: "Guest Network"'
        )
        out = DiagnosticTextSanitizer.sanitize(sample)
        for leaked in (
            "superSecret99",
            "tok_abc123XYZ",
            "eyJhbGciOiJIUzI1NiJ9",
            "alice.dev+test@bridgelink.org",
            "555-234-5678",
            "876-5432",
            "+441234567890",
            "192.168.10.25",
            "2001:0db8:85a3",
            "fe80",
            "2001:db8",
            "192.0.2.128",
            "/home/alice",
            "MyPrivateSSID",
            "Guest Network",
        ):
            self.assertNotIn(leaked, out, f"Leaked token {leaked!r} in {out!r}")

        self.assertIn("ipv6_unspec=[REDACTED_IPV6]", out)
        self.assertIn("ipv6_v4=[REDACTED_IPV6]", out)
        self.assertIn("[REDACTED]", out)
        self.assertIn("[REDACTED_EMAIL]", out)
        self.assertIn("[REDACTED_PHONE]", out)
        self.assertIn("[REDACTED_IP]", out)
        self.assertIn("[REDACTED_IPV6]", out)
        self.assertIn("/home/[USER]", out)
        self.assertIn("[REDACTED_SSID]", out)

    def test_diagnostic_text_sanitizer_preserves_non_ipv6_colons(self) -> None:
        line = "2026-12-25 12:34:56 INFO [12:34:56] mac=AA:BB:CC:DD:EE:FF symbol=std::vector"
        self.assertEqual(DiagnosticTextSanitizer.sanitize(line), line)


class TestThrottle(unittest.TestCase):
    def test_burst_summary_suppress_reset_and_bypasses(self) -> None:
        clock = FakeClock(500.0)
        mgr = NotificationThrottleManager(
            window_sec=10.0,
            burst_threshold=3,
            cooldown_sec=30.0,
            bypass_packages={"org.example.urgent"},
            clock=clock,
        )

        # Up to burst_threshold allowed
        for _ in range(3):
            dec, count = mgr.evaluate("com.chat.app")
            self.assertEqual(dec, ThrottleDecision.ALLOW)
            self.assertEqual(count, 0)
            clock.advance(1.0)

        # Exceeding threshold emits SUMMARY once, then SUPPRESS during cooldown
        dec, count = mgr.evaluate("com.chat.app")
        self.assertEqual(dec, ThrottleDecision.SUMMARY)
        self.assertEqual(count, 1)

        clock.advance(5.0)
        dec, count = mgr.evaluate("com.chat.app")
        self.assertEqual(dec, ThrottleDecision.SUPPRESS)
        self.assertEqual(count, 2)

        dec, count = mgr.evaluate("com.chat.app")
        self.assertEqual(dec, ThrottleDecision.SUPPRESS)
        self.assertEqual(count, 3)

        # Reset after cooldown expires
        clock.advance(26.0)
        dec, count = mgr.evaluate("com.chat.app")
        self.assertEqual(dec, ThrottleDecision.ALLOW)
        self.assertEqual(count, 0)

        # Bypasses: call, alarm, otp, high priority (>=2), bypass_packages
        for _ in range(10):
            self.assertEqual(mgr.evaluate("com.chat.app", category="call")[0], ThrottleDecision.ALLOW)
            self.assertEqual(mgr.evaluate("com.chat.app", category="alarm")[0], ThrottleDecision.ALLOW)
            self.assertEqual(mgr.evaluate("com.chat.app", category="otp")[0], ThrottleDecision.ALLOW)
            self.assertEqual(mgr.evaluate("com.chat.app", priority=2)[0], ThrottleDecision.ALLOW)
            self.assertEqual(mgr.evaluate("org.example.urgent")[0], ThrottleDecision.ALLOW)


class TestStorage(unittest.TestCase):
    def _exercise_device_store(self, store: DeviceStore, raw_conn: sqlite3.Connection | None = None) -> None:
        events: List[tuple[str, str, str, List[str]]] = []
        store.add_listener(lambda t, d, op, ids: events.append((t, d, op, ids)))

        secret_notif_title = "SECRET_NOTIF_TITLE_991"
        secret_notif_body = "SECRET_NOTIF_BODY_882"
        store.upsert_notification(
            {
                "id": "n1",
                "package_id": "org.msg.app",
                "app_name": "Messenger",
                "title": secret_notif_title,
                "body": secret_notif_body,
                "timestamp_ms": 1000,
                "actions": [{"id": "reply", "label": "Reply"}],
            }
        )
        notifs = store.list_notifications()
        self.assertEqual(len(notifs), 1)
        self.assertEqual(notifs[0]["title"], secret_notif_title)
        self.assertEqual(notifs[0]["body"], secret_notif_body)

        secret_sms = "CONFIDENTIAL_SMS_TEXT_773"
        store.upsert_message(
            {
                "msg_id": "m1",
                "thread_id": "t1",
                "sender": "+15550001111",
                "direction": "in",
                "transport": "sms",
                "body": secret_sms,
                "ts_ms": 2000,
            }
        )
        convs = store.list_conversations()
        self.assertEqual(len(convs), 1)
        self.assertEqual(convs[0]["snippet"], secret_sms)
        msgs = store.list_messages("t1")
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["body"], secret_sms)

        # Verify encrypted at rest in raw SQLite columns
        conn = raw_conn if raw_conn is not None else store._conn
        nrow = conn.execute("SELECT title_enc, body_enc FROM notifications WHERE id='n1'").fetchone()
        self.assertIsInstance(bytes(nrow[0]), bytes)
        self.assertNotIn(secret_notif_title.encode("utf-8"), bytes(nrow[0]))
        self.assertNotIn(secret_notif_body.encode("utf-8"), bytes(nrow[1]))

        mrow = conn.execute("SELECT body_enc FROM messages WHERE msg_id='m1'").fetchone()
        self.assertNotIn(secret_sms.encode("utf-8"), bytes(mrow[0]))
        crow = conn.execute("SELECT snippet_enc FROM conversations WHERE thread_id='t1'").fetchone()
        self.assertNotIn(secret_sms.encode("utf-8"), bytes(crow[0]))

        # Calls, shared URIs, transfers
        store.upsert_call(
            {"call_id": "c1", "remote_number": "+15550002222", "contact_name": "Bob", "direction": "missed", "started_ms": 3000}
        )
        self.assertEqual(len(store.list_calls()), 1)

        store.add_shared_uri("u1", "https://bridgelink.org", title="Home")
        self.assertEqual(store.list_shared_uris()[0]["uri"], "https://bridgelink.org")

        store.upsert_transfer(
            {"transfer_id": "tr1", "direction": "receive", "filename": "photo.jpg", "total_bytes": 1024, "state": "done"}
        )
        self.assertEqual(store.list_transfers()[0]["filename"], "photo.jpg")

        # Dismiss notification
        store.dismiss_notification("n1")
        self.assertEqual(store.list_notifications(), [])

        # Listener fired for all writes
        tables = [e[0] for e in events]
        self.assertIn("notifications", tables)
        self.assertIn("messages", tables)
        self.assertIn("call_history", tables)
        self.assertIn("shared_uris", tables)
        self.assertIn("transfer_queue", tables)

    def test_device_store_in_memory(self) -> None:
        key = secrets.token_bytes(32)
        store = DeviceStore(":memory:", device_id="dev-mem", encryption_key=key, in_memory=True)
        try:
            self._exercise_device_store(store)
        finally:
            store.wipe()

    def test_device_store_disk_and_wipe(self) -> None:
        key = secrets.token_bytes(32)
        tmpdir = tempfile.mkdtemp(prefix="bl_store_")
        try:
            dev_dir = Path(tmpdir) / "dev-disk"
            db_path = dev_dir / "bridgelink_device.db"
            store = DeviceStore(db_path, device_id="dev-disk", encryption_key=key, in_memory=False)
            raw_conn = sqlite3.connect(str(db_path))
            try:
                self._exercise_device_store(store, raw_conn=raw_conn)
            finally:
                raw_conn.close()
            self.assertTrue(dev_dir.exists())
            store.wipe()
            self.assertFalse(dev_dir.exists())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_trust_store_crud_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ts = TrustStore(Path(tmp))
            k = DeviceIdentityKeys.generate()
            ts.add_peer(k.device_id, "Pixel", "android", k.public_spki_der())
            peer = ts.get_peer(k.device_id)
            self.assertIsNotNone(peer)
            self.assertEqual(peer["display_name"], "Pixel")
            self.assertEqual(ts.get_peer_spki(k.device_id), k.public_spki_der())
            self.assertEqual(len(ts.list_peers()), 1)

            ts.touch_peer(k.device_id)
            ts2 = TrustStore(Path(tmp))
            self.assertEqual(ts2.get_peer_spki(k.device_id), k.public_spki_der())
            self.assertTrue(ts2.remove_peer(k.device_id))
            self.assertFalse(ts2.remove_peer(k.device_id))
            self.assertIsNone(ts2.get_peer(k.device_id))


class TestLoopbackSession(unittest.TestCase):
    def _run_handshake(
        self,
        server_id: DeviceIdentityKeys,
        server_trust: TrustStore,
        client_id: DeviceIdentityKeys,
        client_trust: TrustStore,
        verifier: Any,
        pairing_token: bytes | None = None,
        pairing_pin: str | None = None,
    ) -> tuple[SessionCipher, Dict[str, Any], SessionCipher, Dict[str, Any], socket.socket, socket.socket]:
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        port = srv_sock.getsockname()[1]

        srv_res: Dict[str, Any] = {}
        accepted: List[socket.socket] = []

        def _server_worker() -> None:
            conn, _ = srv_sock.accept()
            accepted.append(conn)
            try:
                cipher, info = perform_server_handshake(
                    conn,
                    identity=server_id,
                    device_name="LinuxHost",
                    os_family="linux",
                    app_version="1.0.0",
                    trust_store=server_trust,
                    verify_pairing_proof=verifier,
                )
                srv_res["cipher"] = cipher
                srv_res["info"] = info
            except Exception as exc:
                srv_res["error"] = exc

        t = threading.Thread(target=_server_worker, daemon=True)
        t.start()

        cli_conn = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            cli_cipher, cli_info = perform_client_handshake(
                cli_conn,
                identity=client_id,
                device_name="AndroidPhone",
                os_family="android",
                app_version="1.0.0",
                trust_store=client_trust,
                pairing_token=pairing_token,
                pairing_pin=pairing_pin,
            )
        except Exception:
            cli_conn.close()
            t.join(timeout=2.0)
            for s in accepted:
                s.close()
            srv_sock.close()
            raise

        t.join(timeout=5.0)
        srv_sock.close()
        if "error" in srv_res:
            cli_conn.close()
            for s in accepted:
                s.close()
            raise srv_res["error"]
        return srv_res["cipher"], srv_res["info"], cli_cipher, cli_info, accepted[0], cli_conn

    def test_qr_token_pairing_reconnect_envelope_and_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv_id = DeviceIdentityKeys.generate()
            cli_id = DeviceIdentityKeys.generate()
            srv_trust = TrustStore(Path(tmp) / "srv")
            cli_trust = TrustStore(Path(tmp) / "cli")
            pin_mgr = PairingPinManager()
            qr_token = secrets.token_bytes(16)
            verifier = make_pairing_verifier(pin_mgr, lambda: [qr_token])

            # 1. Pair via QR token
            s_cipher, s_info, c_cipher, c_info, s_conn, c_conn = self._run_handshake(
                srv_id, srv_trust, cli_id, cli_trust, verifier, pairing_token=qr_token
            )
            try:
                self.assertEqual(s_info["sas"], c_info["sas"])
                self.assertEqual(s_info["peer_device_id"], cli_id.device_id)
                self.assertEqual(c_info["peer_device_id"], srv_id.device_id)
                self.assertEqual(srv_trust.get_peer_spki(cli_id.device_id), cli_id.public_spki_der())
                self.assertEqual(cli_trust.get_peer_spki(srv_id.device_id), srv_id.public_spki_der())
            finally:
                s_conn.close()
                c_conn.close()

            # 2. Reconnect with pinned keys (no token/PIN) + Envelope roundtrip + Heartbeat RTT
            s_cipher, s_info, c_cipher, c_info, s_conn, c_conn = self._run_handshake(
                srv_id, srv_trust, cli_id, cli_trust, verifier
            )
            srv_received: List[Envelope] = []
            cli_received: List[Envelope] = []
            srv_got_ev = threading.Event()
            cli_got_ev = threading.Event()

            def on_srv_env(sess: EncryptedSession, env: Envelope) -> None:
                srv_received.append(env)
                srv_got_ev.set()
                sess.send(
                    Envelope(
                        domain=env.domain,
                        command="device.pong_info",
                        type=EnvelopeType.RESPONSE,
                        reply_to_id=env.message_id,
                        payload={"status": "ok"},
                    )
                )

            def on_cli_env(sess: EncryptedSession, env: Envelope) -> None:
                cli_received.append(env)
                cli_got_ev.set()

            srv_sess = EncryptedSession(
                s_conn,
                s_cipher,
                s_info["session_id"],
                s_info["peer_device_id"],
                s_info["peer_name"],
                s_info["peer_os"],
                "127.0.0.1",
                s_info["sas"],
                on_envelope=on_srv_env,
            )
            cli_sess = EncryptedSession(
                c_conn,
                c_cipher,
                c_info["session_id"],
                c_info["peer_device_id"],
                c_info["peer_name"],
                c_info["peer_os"],
                "127.0.0.1",
                c_info["sas"],
                on_envelope=on_cli_env,
            )
            try:
                req = Envelope(
                    domain=FeatureDomain.DEVICE_INFO,
                    command="device.get_info",
                    type=EnvelopeType.REQUEST,
                    payload={"battery": 88},
                )
                cli_sess.send(req)
                self.assertTrue(srv_got_ev.wait(timeout=3.0))
                self.assertTrue(cli_got_ev.wait(timeout=3.0))
                self.assertEqual(srv_received[0].command, "device.get_info")
                self.assertEqual(srv_received[0].payload["battery"], 88)
                self.assertEqual(cli_received[0].command, "device.pong_info")
                self.assertEqual(cli_received[0].reply_to_id, srv_received[0].message_id)

                # Heartbeat ping/pong RTT update
                ping_id = cli_sess.send_ping()
                deadline = 3.0
                elapsed = 0.0
                while ping_id in cli_sess._pending_pings and elapsed < deadline:
                    threading.Event().wait(0.01)
                    elapsed += 0.01
                self.assertNotIn(ping_id, cli_sess._pending_pings)
                self.assertGreaterEqual(cli_sess.last_rtt_ms, 0.0)
            finally:
                cli_sess.close()
                srv_sess.close()

    def test_pin_pairing_and_wrong_pin_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv_id = DeviceIdentityKeys.generate()
            cli_id = DeviceIdentityKeys.generate()
            srv_trust = TrustStore(Path(tmp) / "srv")
            cli_trust = TrustStore(Path(tmp) / "cli")
            pin_mgr = PairingPinManager()
            st = pin_mgr.issue()
            verifier = make_pairing_verifier(pin_mgr, lambda: [])

            wrong_pin = "000000" if st.pin != "000000" else "999999"
            with self.assertRaises(PermissionError):
                self._run_handshake(
                    srv_id, srv_trust, cli_id, cli_trust, verifier, pairing_pin=wrong_pin
                )

            # Re-issue fresh PIN (previous wrong attempt activated backoff) and pair
            st = pin_mgr.issue()
            s_cipher, s_info, c_cipher, c_info, s_conn, c_conn = self._run_handshake(
                srv_id, srv_trust, cli_id, cli_trust, verifier, pairing_pin=st.pin
            )
            try:
                self.assertEqual(s_info["sas"], c_info["sas"])
                self.assertIsNone(pin_mgr.current)
            finally:
                s_conn.close()
                c_conn.close()

    def test_untrusted_peer_and_changed_key_mitm_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv_id = DeviceIdentityKeys.generate()
            cli_id = DeviceIdentityKeys.generate()
            stranger_id = DeviceIdentityKeys.generate()
            mitm_srv_id = DeviceIdentityKeys.generate()

            srv_trust = TrustStore(Path(tmp) / "srv")
            cli_trust = TrustStore(Path(tmp) / "cli")
            stranger_trust = TrustStore(Path(tmp) / "stranger")
            pin_mgr = PairingPinManager()
            qr_token = secrets.token_bytes(16)
            verifier = make_pairing_verifier(pin_mgr, lambda: [qr_token])

            # Pair legitimate client and server first
            _, _, _, _, s_conn, c_conn = self._run_handshake(
                srv_id, srv_trust, cli_id, cli_trust, verifier, pairing_token=qr_token
            )
            try:
                pass
            finally:
                s_conn.close()
                c_conn.close()

            # Untrusted stranger attempts reconnect
            with self.assertRaises(PermissionError):
                self._run_handshake(srv_id, srv_trust, stranger_id, stranger_trust, verifier)

            # Changed-key MITM: client pinned srv_id, but an impostor server answers
            mitm_trust = TrustStore(Path(tmp) / "mitm")
            mitm_trust.add_peer(cli_id.device_id, "AndroidPhone", "android", cli_id.public_spki_der())
            with self.assertRaises(PermissionError):
                self._run_handshake(mitm_srv_id, mitm_trust, cli_id, cli_trust, verifier)

            # Changed-key MITM on existing device_id mapping
            tampered_trust = TrustStore(Path(tmp) / "tampered_cli")
            tampered_trust.add_peer(srv_id.device_id, "LinuxHost", "linux", mitm_srv_id.public_spki_der())
            with self.assertRaises(PermissionError):
                self._run_handshake(srv_id, srv_trust, cli_id, tampered_trust, verifier)


if __name__ == "__main__":
    unittest.main()
