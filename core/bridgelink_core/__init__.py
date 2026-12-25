"""BridgeLink shared core engine."""

from .config import BrandConfig, load_brand_config
from .crypto import (
    DeviceIdentityKeys,
    SessionCipher,
    compute_device_id,
    compute_sas_code,
    decrypt_bytes,
    encrypt_bytes,
    hkdf_sha256,
)
from .pairing import PairingPinManager, build_pairing_uri, parse_pairing_uri
from .paths import PathRejectedError, resolve_safe_path, sanitize_relative_path
from .protocol import (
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
from .sanitizer import DiagnosticTextSanitizer
from .storage import DeviceStore, TrustStore
from .throttle import NotificationThrottleManager, ThrottleDecision

__all__ = [
    "BrandConfig",
    "load_brand_config",
    "DeviceIdentityKeys",
    "SessionCipher",
    "compute_device_id",
    "compute_sas_code",
    "encrypt_bytes",
    "decrypt_bytes",
    "hkdf_sha256",
    "PairingPinManager",
    "build_pairing_uri",
    "parse_pairing_uri",
    "PathRejectedError",
    "sanitize_relative_path",
    "resolve_safe_path",
    "Envelope",
    "EnvelopeType",
    "FeatureDomain",
    "ScenarioResult",
    "ProtocolError",
    "encode_frame",
    "decode_frame",
    "read_frame",
    "write_frame",
    "DiagnosticTextSanitizer",
    "DeviceStore",
    "TrustStore",
    "NotificationThrottleManager",
    "ThrottleDecision",
]
