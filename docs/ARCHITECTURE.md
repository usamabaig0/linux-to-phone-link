# Linux to Phone Link & Link to Linux — Architecture Overview

**Linux to Phone Link** (Linux desktop) and **Link to Linux** (Android companion) form a clean-room, local-first device companion suite built around a unified, brand-configurable core (internal protocol slug: `bridgelink`). Zero cloud account is required, and all peer traffic is end-to-end encrypted.

## 7-Layer Design

1. **Native UI Shell & OS Surfaces (`apps/linux/`, `apps/android/`)** — GTK3 desktop app with tray/notifications, CLI (`bridgelink-cli`), and native Kotlin Android companion app with Quick Settings tile and Share Sheet support.
2. **Feature Modules** — Pairing, live device status, notifications with inline reply & burst throttling, SMS/MMS messaging, calls & history, contacts, media playback remote, photos browser, remote file explorer with recycle bin, file transfer queue, shared clipboard (sensitive-entry aware), URL share, screen mirroring & app remoting hooks, webcam bridge (`v4l2loopback`/Camera2), instant hotspot (AES-256-GCM credentials), Ring My Phone, remote control, and sanitized diagnostics.
3. **Encrypted Local Storage (`core/bridgelink_core/storage.py` & Android SQLite)** — Per-device isolated SQLite databases with AES-256-GCM encryption for sensitive fields, row-update event bus, LRU cache management, and immediate wipe on unpair.
4. **Canonical Wire Protocol (`proto/companion/v1/` & `protocol.py`)** — 4-byte big-endian length-prefixed `Envelope` framing carrying typed commands across 20 feature domains with append-only `ScenarioResult` error codes.
5. **Encrypted Transport & Pairing (`crypto.py`, `transport.py`, `pairing.py`)** —
   - Device Identity: ECDSA P-256 (`secp256r1`) long-term keypair; `device_id` derived deterministically from `SHA-256(public_key)`.
   - Session Handshake: Ephemeral ECDH P-256 key exchange → HKDF-SHA256 directional session keys (`c2s`/`s2c` AES-256-GCM) + ECDSA transcript signature + mutual identity pinning.
   - Pairing Flows: QR payload (`bridgelink://pair?...`) and 6-digit one-time PIN with rate-limiting & SAS confirmation code.
   - Discovery: mDNS/DNS-SD (`_bridgelink._tcp.local.`) via Avahi on Linux and `NsdManager` on Android.
6. **Security Controls** —
   - Mandatory canonical path validation (`sanitize_relative_path`) blocking traversal, null bytes, reserved names, and symlink escapes.
   - Notification burst throttle engine (`NotificationThrottleManager`) suppressing spam while delivering summaries.
   - Clipboard sensitive-content guard skipping password-manager / OTP flagged entries.
   - `DiagnosticTextSanitizer` redacting phone numbers, tokens, passphrases, emails, and user home paths from exported logs.
   - `0600` Unix domain socket IPC with per-session random bearer token authentication.
7. **Platform Adapter Contracts (`adapters/linux/`, Android services)** — Decoupled wrappers for Avahi, D-Bus/Secret Service, `notify-send`/freedesktop notifications, BlueZ, NetworkManager, clipboard (`wl-clipboard`/`xclip`), MPRIS media control, `v4l2loopback` webcam, and systemd user units.

## Directory Layout

- `brand_config.json` — Single source of truth for name, IDs, URIs, UUIDs, theme, and feature flags.
- `brand/` — Clean-room flagship PNG icon sets (`linux_to_phone_link_*.png`, `link_to_linux_*.png`) and vector SVG fallbacks (`icon_master.svg`, `tray_icon.svg`).
- `proto/companion/v1/` — Canonical Protocol Buffers v3 schemas.
- `core/bridgelink_core/` — Pure core library (config, crypto, pairing, protocol, storage, sanitizer, throttle, paths, transfer).
- `adapters/linux/bridgelink_linux/` — Thin Linux system adapters + daemon service.
- `apps/linux/` — GTK3 desktop application, CLI, `.desktop` entry, and systemd user unit.
- `apps/android/` — Native Kotlin Android companion application (`org.bridgelink.mobile.android`).
- `tests/` — Automated unit & end-to-end integration tests.
- `scripts/` — Build, packaging, install, and brand-audit scripts.
