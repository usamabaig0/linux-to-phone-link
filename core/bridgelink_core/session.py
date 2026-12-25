"""Encrypted peer-to-peer session transport (ECDH P-256 + ECDSA + AES-256-GCM)."""

from __future__ import annotations

import enum
import hmac
import json
import os
import secrets
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

from .crypto import (
    DeviceIdentityKeys,
    SessionCipher,
    b64d,
    b64e,
    compute_device_id,
    compute_sas_code,
    hkdf_sha256,
)
from .protocol import (
    PROTOCOL_VERSION,
    Envelope,
    EnvelopeType,
    FeatureDomain,
    ScenarioResult,
    read_frame,
    write_frame,
)
from .storage import TrustStore


class SessionState(enum.Enum):
    UNPAIRED = "unpaired"
    PAIRING = "pairing"
    PAIRED_IDLE = "paired_idle"
    DISCOVERING = "discovering"
    CONNECTING = "connecting"
    HANDSHAKING = "handshaking"
    CONNECTED = "connected"
    RECONNECTING = "reconnecting"
    OFFLINE = "offline"
    BACKOFF = "backoff"


@dataclass
class PeerDiagnostics:
    state: SessionState = SessionState.UNPAIRED
    transport: str = "lan"
    peer_device_id: str = ""
    peer_name: str = ""
    peer_os: str = ""
    peer_addr: str = ""
    session_id: str = ""
    rtt_ms: float = 0.0
    last_error: str = ""
    connected_at_ms: int = 0
    messages_sent: int = 0
    messages_received: int = 0
    extra: Dict[str, Any] = field(default_factory=dict)


def _send_json_frame(sock: socket.socket, obj: Dict[str, Any]) -> None:
    write_frame(sock, json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def _recv_json_frame(sock: socket.socket) -> Dict[str, Any]:
    raw = read_frame(sock)
    return json.loads(raw.decode("utf-8"))


class EncryptedSession:
    """Active mutually-authenticated encrypted session over a TCP socket."""

    def __init__(
        self,
        sock: socket.socket,
        cipher: SessionCipher,
        session_id: str,
        peer_device_id: str,
        peer_name: str,
        peer_os: str,
        peer_addr: str,
        sas_code: str,
        on_envelope: Callable[["EncryptedSession", Envelope], None],
        on_close: Callable[["EncryptedSession", str], None] | None = None,
    ) -> None:
        self.sock = sock
        self.cipher = cipher
        self.session_id = session_id
        self.peer_device_id = peer_device_id
        self.peer_name = peer_name
        self.peer_os = peer_os
        self.peer_addr = peer_addr
        self.sas_code = sas_code
        self._on_envelope = on_envelope
        self._on_close = on_close
        self._send_lock = threading.Lock()
        self._msg_id = 0
        self._closed = False
        self.connected_at_ms = int(time.time() * 1000)
        self.last_rtt_ms = 0.0
        self.messages_sent = 0
        self.messages_received = 0
        self._pending_pings: Dict[int, float] = {}
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def next_message_id(self) -> int:
        with self._send_lock:
            self._msg_id += 1
            return self._msg_id

    def send(self, env: Envelope) -> None:
        if self._closed:
            raise ConnectionError("Session is closed")
        with self._send_lock:
            if env.message_id == 0:
                self._msg_id += 1
                env.message_id = self._msg_id
            sealed = self.cipher.seal(env.to_bytes())
            write_frame(self.sock, sealed)
            self.messages_sent += 1

    def send_ping(self) -> int:
        env = Envelope(
            type=EnvelopeType.HEARTBEAT_PING,
            domain=FeatureDomain.CORE,
            command="core.ping",
        )
        mid = self.next_message_id()
        env.message_id = mid
        self._pending_pings[mid] = time.monotonic()
        self.send(env)
        return mid

    def _read_loop(self) -> None:
        reason = "closed"
        try:
            while not self._closed:
                sealed = read_frame(self.sock)
                plain = self.cipher.open(sealed)
                env = Envelope.from_bytes(plain)
                self.messages_received += 1
                if env.type == EnvelopeType.HEARTBEAT_PING:
                    pong = Envelope(
                        type=EnvelopeType.HEARTBEAT_PONG,
                        domain=FeatureDomain.CORE,
                        command="core.pong",
                        reply_to_id=env.message_id,
                    )
                    try:
                        self.send(pong)
                    except Exception:
                        break
                    continue
                if env.type == EnvelopeType.HEARTBEAT_PONG:
                    sent_t = self._pending_pings.pop(env.reply_to_id, None)
                    if sent_t is not None:
                        self.last_rtt_ms = (time.monotonic() - sent_t) * 1000.0
                    continue
                self._on_envelope(self, env)
        except EOFError:
            reason = "peer_disconnected"
        except Exception as exc:
            reason = f"error:{exc}"
        finally:
            self.close(reason)

    def close(self, reason: str = "local_close") -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        if self._on_close:
            try:
                self._on_close(self, reason)
            except Exception:
                pass


def perform_client_handshake(
    sock: socket.socket,
    identity: DeviceIdentityKeys,
    device_name: str,
    os_family: str,
    app_version: str,
    trust_store: TrustStore,
    pairing_token: bytes | None = None,
    pairing_pin: str | None = None,
    alpn: str = "bridgelink-v1",
) -> tuple[SessionCipher, Dict[str, Any]]:
    """Client side of mutual ECDH-P256 + ECDSA authenticated handshake."""
    eph = DeviceIdentityKeys.generate()
    client_nonce = secrets.token_bytes(32)
    client_hello = {
        "alpn": alpn,
        "v": PROTOCOL_VERSION,
        "mode": "pair" if (pairing_token or pairing_pin) else "reconnect",
        "device_id": identity.device_id,
        "name": device_name,
        "os": os_family,
        "app_version": app_version,
        "id_pk": identity.public_spki_b64(),
        "eph_pk": eph.public_spki_b64(),
        "nonce": b64e(client_nonce),
    }
    _send_json_frame(sock, client_hello)

    server_hello = _recv_json_frame(sock)
    if "error" in server_hello:
        raise PermissionError(f"Server rejected handshake: {server_hello['error']}")

    srv_id_pk = b64d(server_hello["id_pk"])
    srv_eph_pk = b64d(server_hello["eph_pk"])
    srv_nonce = b64d(server_hello["nonce"])
    srv_sig = b64d(server_hello["sig"])
    srv_device_id = compute_device_id(srv_id_pk)

    if srv_device_id != server_hello.get("device_id"):
        raise PermissionError("Server device_id mismatch")

    transcript = (
        alpn.encode("utf-8")
        + b"|"
        + client_nonce
        + b"|"
        + srv_nonce
        + b"|"
        + eph.public_spki_der()
        + b"|"
        + srv_eph_pk
        + b"|"
        + identity.public_spki_der()
        + b"|"
        + srv_id_pk
    )
    if not DeviceIdentityKeys.verify_signature(srv_id_pk, transcript, srv_sig):
        raise PermissionError("Server ECDSA transcript signature invalid")

    if client_hello["mode"] == "reconnect":
        pinned = trust_store.get_peer_spki(srv_device_id)
        if pinned is None or not hmac.compare_digest(pinned, srv_id_pk):
            raise PermissionError("Untrusted or changed server identity key")

    shared = eph.derive_shared_secret(srv_eph_pk)
    salt = client_nonce + srv_nonce
    sas = compute_sas_code(shared, eph.public_spki_der(), srv_eph_pk)

    cli_sig = identity.sign(transcript)
    auth_doc: Dict[str, Any] = {
        "sig": b64e(cli_sig),
    }
    if pairing_token is not None:
        proof = hkdf_sha256(shared, salt, b"pair-token-proof", 32)
        auth_doc["pair_mac"] = b64e(
            hmac.new(pairing_token, proof + srv_id_pk, "sha256").digest()
        )
    elif pairing_pin is not None:
        proof = hkdf_sha256(shared, salt, b"pair-pin-proof", 32)
        auth_doc["pin_mac"] = b64e(
            hmac.new(pairing_pin.encode("utf-8"), proof + srv_id_pk, "sha256").digest()
        )
    _send_json_frame(sock, auth_doc)

    ack = _recv_json_frame(sock)
    if not ack.get("ok"):
        raise PermissionError(f"Server denied auth: {ack.get('error', 'unknown')}")

    trust_store.add_peer(
        device_id=srv_device_id,
        display_name=str(server_hello.get("name", "Desktop")),
        os_family=str(server_hello.get("os", "linux")),
        spki_der=srv_id_pk,
    )
    cipher = SessionCipher.from_handshake(shared, salt, is_initiator=True, info_prefix=alpn.encode("utf-8"))
    return cipher, {
        "session_id": ack["session_id"],
        "peer_device_id": srv_device_id,
        "peer_name": str(server_hello.get("name", "")),
        "peer_os": str(server_hello.get("os", "")),
        "sas": sas,
    }


def perform_server_handshake(
    sock: socket.socket,
    identity: DeviceIdentityKeys,
    device_name: str,
    os_family: str,
    app_version: str,
    trust_store: TrustStore,
    verify_pairing_proof: Callable[[bytes, bytes, bytes, Dict[str, Any]], bool],
    alpn: str = "bridgelink-v1",
) -> tuple[SessionCipher, Dict[str, Any]]:
    """Server side of mutual ECDH-P256 + ECDSA authenticated handshake."""
    client_hello = _recv_json_frame(sock)
    if client_hello.get("alpn") != alpn:
        _send_json_frame(sock, {"error": "alpn_mismatch"})
        raise PermissionError("ALPN mismatch")

    mode = str(client_hello.get("mode", "reconnect"))
    cli_id_pk = b64d(client_hello["id_pk"])
    cli_eph_pk = b64d(client_hello["eph_pk"])
    cli_nonce = b64d(client_hello["nonce"])
    cli_device_id = compute_device_id(cli_id_pk)
    if cli_device_id != client_hello.get("device_id"):
        _send_json_frame(sock, {"error": "device_id_mismatch"})
        raise PermissionError("Client device_id mismatch")

    if mode == "reconnect":
        pinned = trust_store.get_peer_spki(cli_device_id)
        if pinned is None or not hmac.compare_digest(pinned, cli_id_pk):
            _send_json_frame(sock, {"error": "untrusted_peer"})
            raise PermissionError("Untrusted client identity")

    eph = DeviceIdentityKeys.generate()
    srv_nonce = secrets.token_bytes(32)
    transcript = (
        alpn.encode("utf-8")
        + b"|"
        + cli_nonce
        + b"|"
        + srv_nonce
        + b"|"
        + cli_eph_pk
        + b"|"
        + eph.public_spki_der()
        + b"|"
        + cli_id_pk
        + b"|"
        + identity.public_spki_der()
    )
    srv_sig = identity.sign(transcript)
    _send_json_frame(
        sock,
        {
            "alpn": alpn,
            "v": PROTOCOL_VERSION,
            "device_id": identity.device_id,
            "name": device_name,
            "os": os_family,
            "app_version": app_version,
            "id_pk": identity.public_spki_b64(),
            "eph_pk": eph.public_spki_b64(),
            "nonce": b64e(srv_nonce),
            "sig": b64e(srv_sig),
        },
    )

    auth_doc = _recv_json_frame(sock)
    cli_sig = b64d(auth_doc["sig"])
    if not DeviceIdentityKeys.verify_signature(cli_id_pk, transcript, cli_sig):
        _send_json_frame(sock, {"ok": False, "error": "invalid_signature"})
        raise PermissionError("Client ECDSA transcript signature invalid")

    shared = eph.derive_shared_secret(cli_eph_pk)
    salt = cli_nonce + srv_nonce
    sas = compute_sas_code(shared, cli_eph_pk, eph.public_spki_der())

    if mode == "pair":
        if not verify_pairing_proof(shared, salt, identity.public_spki_der(), auth_doc):
            _send_json_frame(sock, {"ok": False, "error": "pairing_auth_failed"})
            raise PermissionError("Pairing proof verification failed")

    trust_store.add_peer(
        device_id=cli_device_id,
        display_name=str(client_hello.get("name", "Android")),
        os_family=str(client_hello.get("os", "android")),
        spki_der=cli_id_pk,
    )
    session_id = str(uuid.uuid4())
    _send_json_frame(sock, {"ok": True, "session_id": session_id, "sas": sas})

    cipher = SessionCipher.from_handshake(shared, salt, is_initiator=False, info_prefix=alpn.encode("utf-8"))
    return cipher, {
        "session_id": session_id,
        "peer_device_id": cli_device_id,
        "peer_name": str(client_hello.get("name", "")),
        "peer_os": str(client_hello.get("os", "")),
        "sas": sas,
    }


def make_pairing_verifier(pin_manager: Any, active_tokens: Callable[[], list[bytes]]):
    """Build pairing proof verifier accepting either active QR token or PIN."""

    def _verify(shared: bytes, salt: bytes, srv_id_pk: bytes, auth_doc: Dict[str, Any]) -> bool:
        if "pair_mac" in auth_doc:
            candidate = auth_doc["pair_mac"]
            proof = hkdf_sha256(shared, salt, b"pair-token-proof", 32)
            for tok in active_tokens():
                expected = b64e(hmac.new(tok, proof + srv_id_pk, "sha256").digest())
                if hmac.compare_digest(expected, candidate):
                    return True
        if "pin_mac" in auth_doc and pin_manager.current is not None:
            pin = pin_manager.current.pin
            proof = hkdf_sha256(shared, salt, b"pair-pin-proof", 32)
            expected = b64e(hmac.new(pin.encode("utf-8"), proof + srv_id_pk, "sha256").digest())
            if hmac.compare_digest(expected, auth_doc["pin_mac"]):
                pin_manager.clear()
                return True
            pin_manager.verify("000000" if pin != "000000" else "999999")
        return False

    return _verify
