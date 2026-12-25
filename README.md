# Linux to Phone Link & Link to Linux

**Private, local-first companion suite connecting `Linux to Phone Link` (Linux desktop) and `Link to Linux` (Android).**

Pair your Android phone running **Link to Linux** with your Linux desktop running **Linux to Phone Link** directly over your local network with end-to-end encryption — no mandatory cloud accounts, no vendor lock-in, and full control from a single `brand_config.json`. (Wire protocol/package slug remains `bridgelink` for compatibility.)

## Features

- **Encrypted Pairing & Discovery:** QR code & 6-digit PIN pairing over LAN using mDNS (`_bridgelink._tcp.local.`), ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM encrypted sessions, and ECDSA P-256 pinned device identities.
- **Live Device Status:** Real-time battery, charging state, Wi-Fi, signal bars, DND, ringer mode, volume, Bluetooth, hotspot, and lock state.
- **Notifications & Anti-Spam Throttling:** Real-time notification mirroring to Linux desktop notifications with inline reply hooks and per-app burst throttling.
- **SMS / MMS Messaging:** Thread list, message history, idempotent outbound send, status tracking, and `sms:` deep-link support.
- **Calls & Contacts:** Call state events, dial/answer/reject/hangup/DTMF commands, call history, contacts sync, and `tel:` handler.
- **Media Remote Control:** Play/pause/next/previous/seek and volume control via Linux MPRIS / Android MediaSession.
- **Photos & Remote Files:** Paginated photo browser, safe remote file explorer with canonical path containment & recycle bin, and resumable two-way file transfers.
- **Clipboard & URL Sharing:** Bidirectional clipboard sync that respects sensitive/password-manager flags, plus shared URL history.
- **Screen Mirroring, App Remoting & Webcam:** Protocol & Linux GStreamer/`v4l2loopback` + Android service hooks ready for low-latency mirroring and phone-as-webcam.
- **Instant Hotspot:** One-tap tethering trigger with AES-256-GCM encrypted credential exchange.
- **Ring My Phone & Remote Controls:** Remote ringer trigger, DND, ringer mode, and volume controls.
- **Diagnostics & Privacy:** Local sanitized log bundle export (`DiagnosticTextSanitizer`), per-feature consent toggles, and one-click unpair with database wipe.

## Quick Start (Linux)

```bash
# Run automated unit + end-to-end tests
python3 -m unittest discover -s tests -v

# Start the background daemon
python3 apps/linux/bridgelink-daemon

# Launch the GTK3 desktop app
python3 apps/linux/bridgelink-desktop

# Use the CLI
python3 apps/linux/bridgelink-cli status
python3 apps/linux/bridgelink-cli pair-info
```

## Quick Start (Android)

The Android companion app **Link to Linux** (`org.bridgelink.mobile.android`) is located in `apps/android/`.

```bash
cd apps/android
./gradlew assembleRelease --no-daemon
```

The built APK is written to `apps/android/app/build/outputs/apk/release/app-release.apk`.

## Branding & Icons

Edit `brand_config.json` to customize the app name, package IDs, URI scheme, UUIDs, colors, and default feature flags.

Clean-room flagship icons are stored in `brand/`:
- Desktop (`Linux to Phone Link`): `brand/linux_to_phone_link_{1024,512,256,128,64,48}.png`
- Android (`Link to Linux`): `brand/link_to_linux_{1024,512,256,128,64,48}.png` (and Android mipmap/adaptive icon drawables in `apps/android/app/src/main/res/`)

## License

Clean-room original implementation. See `THIRD_PARTY_NOTICES.txt` for open-source runtime dependencies.
