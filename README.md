# Linux to Phone Link and Link to Linux

<p>
  <img src="brand/linux_to_phone_link_128.png" alt="Linux to Phone Link icon" width="88">
  &nbsp;&nbsp;
  <img src="brand/link_to_linux_128.png" alt="Link to Linux icon" width="88">
</p>

> **Status: under development and still needs testing.**
> Automated unit, IPC, and loopback checks pass, and the signed Android APK builds. End-to-end testing on real hardware between a Linux desktop and a physical Android phone has not been completed yet. Expect bugs, rough edges, and missing UI controls until those tests happen.

Linux to Phone Link (desktop) and Link to Linux (Android) connect a Linux computer and an Android phone over your local network. You do not need a cloud account. Both apps share one brand config (`brand_config.json`) and use the `bridgelink` wire slug internally.

## What is built today

Pairing and transport:
- You pair over LAN using a `bridgelink://pair?...` URI or a 6-digit PIN with rate limiting and expiry.
- Both sides discover peers over mDNS (`_bridgelink._tcp.local.`), run ephemeral ECDH P-256 with HKDF-SHA256, and encrypt traffic with directional AES-256-GCM frames that reject replayed sequence numbers.
- Each device keeps an ECDSA P-256 identity key and pins peer keys after pairing. Android confirms deep-link pairing URIs with a dialog before connecting.

Desktop and mobile features:
- Device status syncs battery level, charging state, Wi-Fi, signal, ringer mode, DND, volume, Bluetooth, hotspot, and lock state.
- Android mirrors notifications from an isolated `:pnsvc` process to Linux desktop notifications. A burst throttle engine groups noisy apps into summary alerts.
- Messaging covers SMS/MMS thread storage, outbound send requests, and `sms:` links.
- Calling tracks call state, call history, and `tel:` links.
- Clipboard sync skips entries marked sensitive by the OS. URL sharing stores recent links.
- Remote file commands validate every path inside a configured share directory, block traversal and symlink escapes, and support a recycle bin.
- Ring My Phone plays an alarm sound on the target device until you stop it.
- Exported diagnostics strip emails, phone numbers, IPv4/IPv6 addresses, home paths, tokens, passphrases, and SSIDs.
- Unpairing removes the trusted peer and deletes its per-device database and key.

Still partial or awaiting hardware testing:
- Screen mirroring, app remoting, and phone-as-webcam have protocol schemas, Android service hooks (`:accsvc` accessibility service), and Linux GStreamer/`v4l2loopback` command builders. Full live streaming UI is not finished.
- Live Bluetooth (`bluetoothctl`), Secret Service (`secret-tool`), Avahi advertising on a multi-device LAN, hotspot switching (`nmcli`), and Android `NotificationListenerService` need real-device runs.
- Desktop daemon IPC does not yet expose dedicated endpoints for remote call dial/hangup, remote DND toggles, notification dismissal on the phone, or listing persisted shared URLs from disk.

## Repo layout

| Path | Contents |
| --- | --- |
| `brand_config.json` | Single source of truth for app names, identifiers, URIs, UUIDs, colors, and default feature flags |
| `brand/` | Vector and PNG icons for both apps (`48` to `1024` px) |
| `proto/companion/v1/` | Protocol Buffers v3 schemas for envelopes, core handshake, and feature payloads |
| `core/bridgelink_core/` | Shared Python crypto, framing, pairing, path validation, sanitizer, throttle, and encrypted SQLite store |
| `adapters/linux/bridgelink_linux/` | Linux system adapters (Avahi, notifications, clipboard, MPRIS, NetworkManager, BlueZ, keystore) and background daemon |
| `apps/linux/` | GTK3 desktop app (`bridgelink-desktop`), CLI (`bridgelink-cli`), daemon launcher, `.desktop` entry, and systemd user unit |
| `apps/android/` | Native Kotlin Android project (`org.bridgelink.mobile.android`, minSdk 26, targetSdk 34) |
| `scripts/` | Linux installer (`install_linux.sh`) and brand-label audit (`audit_brand.py`) |
| `tests/` | Unit, IPC, loopback session, security regression, CLI, and headless GTK3 tests |

## Run tests and checks

```bash
python3 -m unittest discover -s tests -v
./scripts/audit_brand.py
```

The last test run passed 43 of 43 tests. The brand audit checks for forbidden third-party names and exits 0 when it finds none.

## Install and run on Linux

Prerequisites on Linux: Python 3, PyGObject with GTK 3, `python3-cryptography`, and SQLite 3. Optional tools add desktop features: `avahi-utils`, `libnotify-bin`, `wl-clipboard` or `xclip`, `playerctl`, `network-manager`, `bluez`, `libsecret-tools`, and GStreamer.

```bash
# Preview what the installer touches
./scripts/install_linux.sh --dry-run

# Symlink install (or add --copy for a standalone bundle under ~/.local/share/bridgelink/app)
./scripts/install_linux.sh

# Start the background daemon and desktop app
systemctl --user enable --now bridgelink-daemon.service
bridgelink-desktop
```

Or run them from the repo without installing:

```bash
python3 apps/linux/bridgelink-daemon
python3 apps/linux/bridgelink-desktop
python3 apps/linux/bridgelink-cli status
python3 apps/linux/bridgelink-cli pair-info
```

The daemon keeps its Unix IPC socket and per-session bearer token inside the runtime directory with `0600` permissions.

## Build the Android app

Open `apps/android/` in Android Studio, or build from the shell with JDK 17 and Android SDK 34:

```bash
cd apps/android
./gradlew assembleDebug --no-daemon
```

The debug APK goes to `apps/android/app/build/outputs/apk/debug/app-debug.apk`. Set up your own release keystore if you build `assembleRelease`. Do not commit `.jks` files or `local.properties`.

Android permissions stay opt-in. Notification access, accessibility input control, and Quick Settings tile activation live behind standard Android system settings.

## Privacy and security notes

- Pairing, discovery, and feature traffic stay on your local network.
- Sensitive fields in per-device SQLite databases use AES-256-GCM encryption keyed per device.
- `apps/android/app/src/main/res/xml/network_security_config.xml` blocks cleartext traffic, and `allowBackup` is off.
- Keystores, build outputs, `dist/`, `.planning/`, and `local.properties` stay out of git.

## License and notices

Original implementation written from scratch for Linux and Android. See `THIRD_PARTY_NOTICES.txt` for open-source runtime dependencies.
