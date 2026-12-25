"""Cross-platform cryptography (ECDSA/ECDH P-256 + HKDF-SHA256 + AES-256-GCM).

Uses standard secp256r1 (P-256), X.509 SPKI public keys, PKCS#8 private keys,
RFC 5869 HKDF-SHA256, and AES-256-GCM so Python Linux and native Kotlin/Java
Android Keystore implementations interoperate byte-for-byte with zero extra
native crypto dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import threading
import uuid
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def compute_device_id(spki_der: bytes) -> str:
    """Deterministic UUID derived from SHA-256(SPKI public key bytes)."""
    digest = hashlib.sha256(spki_der).digest()
    return str(uuid.UUID(bytes=digest[:16]))


def compute_sas_code(shared_secret: bytes, pub_a_der: bytes, pub_b_der: bytes) -> str:
    """Symmetric 6-digit Short Authentication String (order-independent)."""
    pair = sorted([pub_a_der, pub_b_der])
    h = hashlib.sha256(shared_secret + pair[0] + pair[1]).digest()
    val = int.from_bytes(h[:4], "big") % 1_000_000
    return f"{val:06d}"


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM; returns (nonce_12B, ciphertext_with_tag)."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad or None)
    return nonce, ct


def decrypt_bytes(key: bytes, nonce: bytes, ciphertext_with_tag: bytes, aad: bytes = b"") -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(nonce) != 12:
        raise ValueError("AES-256-GCM requires a 12-byte nonce")
    return AESGCM(key).decrypt(nonce, ciphertext_with_tag, aad or None)


def seal_blob(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Pack nonce (12B) + ciphertext+tag into a single blob."""
    nonce, ct = encrypt_bytes(key, plaintext, aad)
    return nonce + ct


def open_blob(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 12 + 16:
        raise ValueError("Encrypted blob too short")
    return decrypt_bytes(key, blob[:12], blob[12:], aad)


@dataclass
class DeviceIdentityKeys:
    private_key: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls) -> "DeviceIdentityKeys":
        return cls(private_key=ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_pkcs8_der(cls, data: bytes) -> "DeviceIdentityKeys":
        key = serialization.load_der_private_key(data, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise TypeError("Expected EC P-256 private key")
        return cls(private_key=key)

    def to_pkcs8_der(self) -> bytes:
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_spki_der(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_spki_b64(self) -> str:
        return b64e(self.public_spki_der())

    @property
    def device_id(self) -> str:
        return compute_device_id(self.public_spki_der())

    def sign(self, data: bytes) -> bytes:
        return self.private_key.sign(data, ec.ECDSA(hashes.SHA256()))

    @staticmethod
    def verify_signature(peer_spki_der: bytes, data: bytes, signature: bytes) -> bool:
        try:
            pub = serialization.load_der_public_key(peer_spki_der)
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                return False
            pub.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False

    def derive_shared_secret(self, peer_spki_der: bytes) -> bytes:
        peer_pub = serialization.load_der_public_key(peer_spki_der)
        if not isinstance(peer_pub, ec.EllipticCurvePublicKey):
            raise TypeError("Expected EC P-256 public key")
        return self.private_key.exchange(ec.ECDH(), peer_pub)


class SessionCipher:
    """Directional AES-256-GCM AEAD stream cipher with monotonic 64-bit counters."""

    def __init__(self, send_key: bytes, recv_key: bytes, salt_prefix: bytes = b"BLNK") -> None:
        if len(send_key) != 32 or len(recv_key) != 32:
            raise ValueError("Session keys must be 32 bytes")
        if len(salt_prefix) != 4:
            raise ValueError("salt_prefix must be 4 bytes")
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._prefix = salt_prefix
        self._send_seq = 0
        self._recv_seq_max = -1
        self._lock = threading.Lock()

    @classmethod
    def from_handshake(
        cls,
        shared_secret: bytes,
        salt: bytes,
        is_initiator: bool,
        info_prefix: bytes = b"bridgelink-v1",
    ) -> "SessionCipher":
        c2s = hkdf_sha256(shared_secret, salt, info_prefix + b":c2s", 32)
        s2c = hkdf_sha256(shared_secret, salt, info_prefix + b":s2c", 32)
        if is_initiator:
            return cls(send_key=c2s, recv_key=s2c)
        return cls(send_key=s2c, recv_key=c2s)

    def _make_nonce(self, seq: int) -> bytes:
        return self._prefix + struct.pack(">Q", seq)

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        with self._lock:
            seq = self._send_seq
            self._send_seq += 1
        nonce = self._make_nonce(seq)
        ct = self._send.encrypt(nonce, plaintext, aad or None)
        return struct.pack(">Q", seq) + ct

    def open(self, packet: bytes, aad: bytes = b"") -> bytes:
        if len(packet) < 8 + 16:
            raise ValueError("Encrypted packet too short")
        seq = struct.unpack(">Q", packet[:8])[0]
        with self._lock:
            if seq <= self._recv_seq_max:
                raise ValueError(f"Replayed or out-of-order sequence number: {seq}")
        nonce = self._make_nonce(seq)
        plaintext = self._recv.decrypt(nonce, packet[8:], aad or None)
        with self._lock:
            if seq > self._recv_seq_max:
                self._recv_seq_max = seq
        return plaintext
