"""Canonical wire protocol envelope and 4-byte BE length-prefixed framing."""

from __future__ import annotations

import base64
import enum
import json
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict

PROTOCOL_VERSION = 1
MAX_FRAME_SIZE = 16 * 1024 * 1024  # 16 MiB cap


class ProtocolError(Exception):
    """Raised on framing or envelope decode violations."""


class EnvelopeType(enum.IntEnum):
    UNSPECIFIED = 0
    REQUEST = 1
    RESPONSE = 2
    EVENT = 3
    STREAM_OPEN = 4
    STREAM_CHUNK = 5
    STREAM_CLOSE = 6
    STREAM_ACK = 7
    HEARTBEAT_PING = 8
    HEARTBEAT_PONG = 9
    ERROR = 10


class FeatureDomain(enum.IntEnum):
    UNSPECIFIED = 0
    CORE = 1
    DEVICE_INFO = 2
    PERMISSIONS = 3
    NOTIFICATIONS = 4
    MESSAGING = 5
    CALLING = 6
    CONTACTS = 7
    MEDIA_CONTROL = 8
    PHOTOS = 9
    FILES = 10
    FILE_TRANSFER = 11
    SHARED_CONTENT = 12
    SCREEN_MIRRORING = 13
    APP_REMOTING = 14
    CAMERA_WEBCAM = 15
    HOTSPOT = 16
    CONTINUITY = 17
    RING_MY_PHONE = 18
    REMOTE_CONTROL = 19
    DIAGNOSTICS = 20


class ScenarioResult(enum.IntEnum):
    """Append-only canonical scenario result codes."""

    OK = 0
    UNSUPPORTED = 1
    PERMISSION_DENIED = 2
    USER_DISABLED = 3
    OFFLINE = 4
    TIMEOUT = 5
    AUTH_FAILED = 6
    RATE_LIMITED = 7
    INVALID_ARGUMENT = 8
    NOT_FOUND = 9
    STORAGE_FULL = 10
    PATH_REJECTED = 11
    CODEC_UNAVAILABLE = 12
    BLUETOOTH_UNAVAILABLE = 13
    WIFI_REQUIRED = 14
    BUSY = 15
    CANCELLED = 16
    INTERNAL_ERROR = 17


@dataclass
class Envelope:
    domain: FeatureDomain
    command: str
    payload: Dict[str, Any] = field(default_factory=dict)
    type: EnvelopeType = EnvelopeType.EVENT
    message_id: int = 0
    reply_to_id: int = 0
    protocol_version: int = PROTOCOL_VERSION
    timestamp_unix_ms: int = field(default_factory=lambda: int(time.time() * 1000))
    headers: Dict[str, str] = field(default_factory=dict)
    binary_payload_b64: str | None = None

    def to_bytes(self) -> bytes:
        doc: Dict[str, Any] = {
            "v": self.protocol_version,
            "id": self.message_id,
            "reply_to": self.reply_to_id,
            "type": int(self.type),
            "domain": int(self.domain),
            "cmd": self.command,
            "ts": self.timestamp_unix_ms,
            "payload": self.payload,
            "headers": self.headers,
        }
        if self.binary_payload_b64 is not None:
            doc["bin"] = self.binary_payload_b64
        return json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @classmethod
    def from_bytes(cls, data: bytes) -> "Envelope":
        try:
            doc = json.loads(data.decode("utf-8"))
        except Exception as exc:
            raise ProtocolError(f"Invalid envelope JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise ProtocolError("Envelope root must be an object")
        return cls(
            protocol_version=int(doc.get("v", PROTOCOL_VERSION)),
            message_id=int(doc.get("id", 0)),
            reply_to_id=int(doc.get("reply_to", 0)),
            type=EnvelopeType(int(doc.get("type", 0))),
            domain=FeatureDomain(int(doc.get("domain", 0))),
            command=str(doc.get("cmd", "")),
            timestamp_unix_ms=int(doc.get("ts", 0)),
            payload=doc.get("payload") if isinstance(doc.get("payload"), dict) else {},
            headers=doc.get("headers") if isinstance(doc.get("headers"), dict) else {},
            binary_payload_b64=doc.get("bin"),
        )

    def get_binary_bytes(self) -> bytes:
        if not self.binary_payload_b64:
            return b""
        return base64.b64decode(self.binary_payload_b64)

    @classmethod
    def make_error(
        cls,
        code: ScenarioResult,
        message: str,
        reply_to_id: int = 0,
        retryable: bool = False,
    ) -> "Envelope":
        return cls(
            type=EnvelopeType.ERROR,
            domain=FeatureDomain.CORE,
            command="error",
            reply_to_id=reply_to_id,
            payload={
                "code": code.name,
                "code_num": int(code),
                "message": message,
                "retryable": retryable,
            },
        )


def encode_frame(data: bytes) -> bytes:
    if len(data) > MAX_FRAME_SIZE:
        raise ProtocolError(f"Frame exceeds maximum size ({len(data)} > {MAX_FRAME_SIZE})")
    return struct.pack(">I", len(data)) + data


def decode_frame(buf: bytes) -> tuple[bytes, bytes]:
    """Decode one frame from buf; returns (frame_bytes, remaining_bytes)."""
    if len(buf) < 4:
        raise ProtocolError("Incomplete frame header")
    length = struct.unpack(">I", buf[:4])[0]
    if length > MAX_FRAME_SIZE:
        raise ProtocolError(f"Declared frame length exceeds cap: {length}")
    if len(buf) < 4 + length:
        raise ProtocolError("Incomplete frame body")
    return buf[4 : 4 + length], buf[4 + length :]


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        chunk = sock.recv(n - len(chunks))
        if not chunk:
            raise EOFError("Socket closed while reading frame")
        chunks.extend(chunk)
    return bytes(chunks)


def read_frame(sock: socket.socket) -> bytes:
    header = _recv_exact(sock, 4)
    length = struct.unpack(">I", header)[0]
    if length > MAX_FRAME_SIZE:
        raise ProtocolError(f"Declared frame length exceeds cap: {length}")
    if length == 0:
        return b""
    return _recv_exact(sock, length)


def write_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(encode_frame(data))
