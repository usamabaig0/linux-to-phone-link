"""Resilient Linux system adapters with safe headless degradation."""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import shutil
import socket
import subprocess
from typing import Any, Dict, List, Optional

_VALID_URGENCIES = {"low", "normal", "critical"}
_VALID_CODECS = {"h264", "h265", "hevc", "vp8"}
_VIDEO_DEV_RE = re.compile(r"^/dev/video\d+$")
_BT_DEV_RE = re.compile(r"^Device\s+([0-9A-Fa-f:]{17})\s*(.*)$")


def _run(
    args: List[str],
    input_bytes: bytes | None = None,
    timeout: float = 3.0,
) -> Optional[subprocess.CompletedProcess[bytes]]:
    if not args or shutil.which(args[0]) is None:
        return None
    try:
        return subprocess.run(
            args,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except Exception:
        return None


def _normalize_mdns_type(service_type: str) -> str:
    s = service_type.strip()
    if s.endswith(".local."):
        s = s[: -len(".local.")]
    elif s.endswith(".local"):
        s = s[: -len(".local")]
    return s.rstrip(".") or "_bridgelink._tcp"


class MdnsAdapter:
    """Publishes and discovers `_bridgelink._tcp` via Avahi CLI tools."""

    def __init__(self, service_type: str = "_bridgelink._tcp") -> None:
        self.service_type = _normalize_mdns_type(service_type)
        self._proc: Optional[subprocess.Popen[bytes]] = None

    @property
    def is_advertising(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start_advertising(
        self,
        name: str,
        port: int,
        txt_records: Optional[Dict[str, str]] = None,
    ) -> bool:
        self.stop_advertising()
        if not isinstance(name, str) or not name or name.startswith("-"):
            return False
        exe = shutil.which("avahi-publish-service")
        if not exe:
            return False
        cmd = [exe, name, self.service_type, str(int(port))]
        if txt_records:
            for k, v in txt_records.items():
                cmd.append(f"{k}={v}")
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            self._proc = None
            return False

    def stop_advertising(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass

    @staticmethod
    def parse_browse_output(output: str) -> List[Dict[str, Any]]:
        """Parse `avahi-browse -r -t -p` semicolon-delimited output."""
        results: List[Dict[str, Any]] = []
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line.startswith("="):
                continue
            parts = line.split(";")
            if len(parts) < 9:
                continue
            iface, proto, name, stype, domain, hostname, address, port_str = parts[1:9]
            try:
                port = int(port_str)
            except ValueError:
                continue
            txt_raw = ";".join(parts[9:]) if len(parts) > 9 else ""
            txt: Dict[str, str] = {}
            if txt_raw:
                try:
                    tokens = shlex.split(txt_raw)
                except ValueError:
                    tokens = txt_raw.split()
                for tok in tokens:
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        txt[k] = v
            results.append(
                {
                    "interface": iface,
                    "protocol": proto,
                    "name": name,
                    "service_type": stype,
                    "domain": domain,
                    "hostname": hostname,
                    "address": address,
                    "port": port,
                    "txt": txt,
                }
            )
        return results

    def discover(self, timeout: float = 3.0) -> List[Dict[str, Any]]:
        res = _run(["avahi-browse", "-r", "-t", "-p", self.service_type], timeout=timeout)
        if res is None or res.returncode != 0:
            return []
        return self.parse_browse_output(res.stdout.decode("utf-8", errors="replace"))


class NotificationAdapter:
    """Sends desktop notifications via `notify-send` when available."""

    def __init__(self, app_name: str = "BridgeLink") -> None:
        self.app_name = app_name

    def is_available(self) -> bool:
        return bool(shutil.which("notify-send") and os.environ.get("DBUS_SESSION_BUS_ADDRESS"))

    def send(
        self,
        summary: str,
        body: str = "",
        urgency: str = "normal",
        expire_ms: Optional[int] = None,
        icon: Optional[str] = None,
    ) -> bool:
        if not self.is_available():
            return False
        urg = urgency if urgency in _VALID_URGENCIES else "normal"
        args = ["notify-send", "-a", self.app_name, "-u", urg]
        if expire_ms is not None and expire_ms > 0:
            args.extend(["-t", str(int(expire_ms))])
        if icon:
            args.extend(["-i", icon])
        args.append("--")
        args.append(summary)
        if body:
            args.append(body)
        res = _run(args, timeout=1.5)
        return res is not None and res.returncode == 0


class ClipboardAdapter:
    """Reads/writes desktop clipboard via wl-clipboard or xclip.

    Never syncs or reads when `is_sensitive=True`.
    """

    def _backend(self) -> Optional[str]:
        if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy") and shutil.which("wl-paste"):
            return "wayland"
        if os.environ.get("DISPLAY") and shutil.which("xclip"):
            return "xclip"
        return None

    def is_available(self) -> bool:
        return self._backend() is not None

    def write(self, text: str, is_sensitive: bool = False) -> bool:
        if is_sensitive:
            return False
        backend = self._backend()
        if backend == "wayland":
            res = _run(["wl-copy"], input_bytes=text.encode("utf-8"), timeout=2.0)
            return res is not None and res.returncode == 0
        if backend == "xclip":
            res = _run(["xclip", "-selection", "clipboard"], input_bytes=text.encode("utf-8"), timeout=2.0)
            return res is not None and res.returncode == 0
        return False

    def read(self, is_sensitive: bool = False) -> Optional[str]:
        if is_sensitive:
            return None
        backend = self._backend()
        if backend == "wayland":
            res = _run(["wl-paste", "--no-newline"], timeout=2.0)
            if res is not None and res.returncode == 0:
                return res.stdout.decode("utf-8", errors="replace")
        elif backend == "xclip":
            res = _run(["xclip", "-selection", "clipboard", "-o"], timeout=2.0)
            if res is not None and res.returncode == 0:
                return res.stdout.decode("utf-8", errors="replace")
        return None


class MediaControlAdapter:
    """Controls media players via MPRIS (`playerctl` or `dbus-send`)."""

    _DBUS_METHODS = {
        "play": "org.mpris.MediaPlayer2.Player.Play",
        "pause": "org.mpris.MediaPlayer2.Player.Pause",
        "play_pause": "org.mpris.MediaPlayer2.Player.PlayPause",
        "next": "org.mpris.MediaPlayer2.Player.Next",
        "previous": "org.mpris.MediaPlayer2.Player.Previous",
        "stop": "org.mpris.MediaPlayer2.Player.Stop",
    }

    _PLAYERCTL_CMDS = {
        "play": ["play"],
        "pause": ["pause"],
        "play_pause": ["play-pause"],
        "next": ["next"],
        "previous": ["previous"],
        "stop": ["stop"],
    }

    def _find_mpris_dest(self) -> Optional[str]:
        res = _run(
            [
                "dbus-send",
                "--session",
                "--print-reply",
                "--dest=org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus.ListNames",
            ],
            timeout=2.0,
        )
        if res is None or res.returncode != 0:
            return None
        text = res.stdout.decode("utf-8", errors="replace")
        for match in re.finditer(r'"(org\.mpris\.MediaPlayer2\.[^"]+)"', text):
            return match.group(1)
        return None

    def get_status(self) -> Dict[str, Any]:
        if shutil.which("playerctl"):
            res = _run(
                [
                    "playerctl",
                    "metadata",
                    "--format",
                    "{{status}}\t{{artist}}\t{{title}}\t{{album}}",
                ],
                timeout=2.0,
            )
            if res is not None and res.returncode == 0:
                parts = res.stdout.decode("utf-8", errors="replace").strip().split("\t")
                parts += [""] * max(0, 4 - len(parts))
                return {
                    "available": True,
                    "backend": "playerctl",
                    "status": parts[0].lower() or "unknown",
                    "artist": parts[1],
                    "title": parts[2],
                    "album": parts[3],
                }
        dest = self._find_mpris_dest()
        if dest:
            res = _run(
                [
                    "dbus-send",
                    "--session",
                    "--print-reply",
                    f"--dest={dest}",
                    "/org/mpris/MediaPlayer2",
                    "org.freedesktop.DBus.Properties.Get",
                    "string:org.mpris.MediaPlayer2.Player",
                    "string:PlaybackStatus",
                ],
                timeout=2.0,
            )
            status = "unknown"
            if res is not None and res.returncode == 0:
                m = re.search(r'string\s+"([^"]+)"', res.stdout.decode("utf-8", errors="replace"))
                if m:
                    status = m.group(1).lower()
            return {"available": True, "backend": "dbus", "dest": dest, "status": status}
        return {"available": False, "status": "unavailable"}

    def command(self, action: str, value: Any = None) -> Dict[str, Any]:
        act = action.strip().lower().replace("-", "_")
        if act not in self._PLAYERCTL_CMDS and act not in ("volume", "seek"):
            return {"ok": False, "error": f"unsupported_action:{act}"}

        if shutil.which("playerctl"):
            if act in self._PLAYERCTL_CMDS:
                args = ["playerctl", *self._PLAYERCTL_CMDS[act]]
            elif act == "volume":
                try:
                    vol = max(0.0, min(1.0, float(value)))
                except (TypeError, ValueError):
                    return {"ok": False, "error": "invalid_volume"}
                args = ["playerctl", "volume", f"{vol:.2f}"]
            else:
                try:
                    offset = float(value)
                except (TypeError, ValueError):
                    return {"ok": False, "error": "invalid_seek"}
                suffix = "+" if offset >= 0 else "-"
                args = ["playerctl", "position", f"{abs(offset):.2f}{suffix}"]
            res = _run(args, timeout=2.0)
            if res is not None and res.returncode == 0:
                return {"ok": True, "backend": "playerctl", "action": act}

        if act in self._DBUS_METHODS:
            dest = self._find_mpris_dest()
            if dest:
                res = _run(
                    [
                        "dbus-send",
                        "--session",
                        "--type=method_call",
                        f"--dest={dest}",
                        "/org/mpris/MediaPlayer2",
                        self._DBUS_METHODS[act],
                    ],
                    timeout=2.0,
                )
                if res is not None and res.returncode == 0:
                    return {"ok": True, "backend": "dbus", "action": act}

        return {"ok": False, "error": "no_media_player"}


class NetworkAdapter:
    """Enumerates LAN IPv4 addresses and Wi-Fi controls via `nmcli`."""

    def list_ipv4_addresses(self) -> List[str]:
        addrs: List[str] = []
        res = _run(["ip", "-4", "-o", "addr", "show", "scope", "global"], timeout=2.0)
        if res is not None and res.returncode == 0:
            text = res.stdout.decode("utf-8", errors="replace")
            for m in re.finditer(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", text):
                ip_str = m.group(1)
                try:
                    ip_obj = ipaddress.IPv4Address(ip_str)
                    if not ip_obj.is_loopback and ip_str not in addrs:
                        addrs.append(ip_str)
                except ValueError:
                    continue
        if not addrs:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    sock.connect(("10.255.255.255", 1))
                    candidate = sock.getsockname()[0]
                    ip_obj = ipaddress.IPv4Address(candidate)
                    if not ip_obj.is_loopback and not ip_obj.is_unspecified:
                        addrs.append(candidate)
                finally:
                    sock.close()
            except OSError:
                pass
        return addrs

    def get_wifi_info(self) -> Dict[str, Any]:
        if shutil.which("nmcli") is None:
            return {"available": False, "connected": False, "ssid": "", "networks": []}
        res = _run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,DEVICE", "dev", "wifi"], timeout=4.0)
        if res is None or res.returncode != 0:
            return {"available": False, "connected": False, "ssid": "", "networks": []}
        active_ssid = ""
        active_dev = ""
        networks: List[Dict[str, Any]] = []
        for line in res.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) < 4:
                continue
            active, ssid, signal_str, dev = parts[0], parts[1], parts[2], parts[3]
            try:
                signal = int(signal_str)
            except ValueError:
                signal = 0
            is_active = active.lower() == "yes"
            if is_active:
                active_ssid = ssid
                active_dev = dev
            networks.append({"ssid": ssid, "signal": signal, "device": dev, "active": is_active})
        return {
            "available": True,
            "connected": bool(active_ssid),
            "ssid": active_ssid,
            "device": active_dev,
            "networks": networks,
        }

    def join_wifi(
        self,
        ssid: str,
        passphrase: str,
        interface: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Connect to a Wi-Fi network via `nmcli` without logging or exposing passphrase in argv."""
        if not isinstance(ssid, str) or not ssid or ssid.startswith("-"):
            return {"ok": False, "error": "invalid_ssid"}
        if interface is not None and (not isinstance(interface, str) or interface.startswith("-")):
            return {"ok": False, "error": "invalid_interface"}
        if shutil.which("nmcli") is None:
            return {"ok": False, "error": "nmcli_unavailable"}
        args = ["nmcli", "-w", "15"]
        input_bytes: Optional[bytes] = None
        if passphrase:
            args.extend(["--ask", "dev", "wifi", "connect", ssid])
            input_bytes = (passphrase + "\n").encode("utf-8")
        else:
            args.extend(["dev", "wifi", "connect", ssid])
        if interface:
            args.extend(["ifname", interface])
        res = _run(args, input_bytes=input_bytes, timeout=20.0)
        if res is None:
            return {"ok": False, "error": "nmcli_failed"}
        if res.returncode == 0:
            return {"ok": True, "interface": interface or ""}
        # Do not echo stderr verbatim in case an external tool echoes credentials.
        return {"ok": False, "error": f"nmcli_exit_{res.returncode}"}


class BluetoothAdapter:
    """Queries paired Bluetooth devices via `bluetoothctl` gracefully."""

    def is_available(self) -> bool:
        return shutil.which("bluetoothctl") is not None

    def list_paired_devices(self) -> List[Dict[str, str]]:
        if not self.is_available():
            return []
        res = _run(["bluetoothctl", "devices", "Paired"], timeout=3.0)
        if res is None or res.returncode != 0:
            res = _run(["bluetoothctl", "paired-devices"], timeout=3.0)
        if res is None or res.returncode != 0:
            return []
        devices: List[Dict[str, str]] = []
        for line in res.stdout.decode("utf-8", errors="replace").splitlines():
            m = _BT_DEV_RE.match(line.strip())
            if m:
                devices.append({"address": m.group(1).upper(), "name": m.group(2).strip()})
        return devices


class MediaStreamBuilders:
    """Constructs safe GStreamer / v4l2loopback argument arrays (no shell=True)."""

    @staticmethod
    def _decoder_elements(codec: str) -> List[str]:
        c = codec.strip().lower()
        if c not in _VALID_CODECS:
            raise ValueError(f"Unsupported codec: {codec}")
        if c == "h264":
            return ["rtph264depay", "!", "h264parse", "!", "avdec_h264"]
        if c in ("h265", "hevc"):
            return ["rtph265depay", "!", "h265parse", "!", "avdec_h265"]
        return ["rtpvp8depay", "!", "vp8dec"]

    @staticmethod
    def _validate_port(port: int) -> int:
        p = int(port)
        if not (1 <= p <= 65535):
            raise ValueError(f"Invalid UDP port: {port}")
        return p

    @classmethod
    def build_mirror_receiver_cmd(
        cls,
        port: int,
        codec: str = "h264",
        window_title: str = "BridgeLink Screen",
    ) -> List[str]:
        p = cls._validate_port(port)
        c = codec.strip().lower()
        encoding = "H264" if c == "h264" else ("H265" if c in ("h265", "hevc") else "VP8")
        caps = f"application/x-rtp,media=video,encoding-name={encoding}"
        return [
            "gst-launch-1.0",
            "-q",
            "udpsrc",
            f"port={p}",
            f"caps={caps}",
            "!",
            *cls._decoder_elements(c),
            "!",
            "videoconvert",
            "!",
            "autovideosink",
            "sync=false",
            f"name={re.sub(r'[^A-Za-z0-9_]', '_', window_title)[:32] or 'bridgelink_screen'}",
        ]

    @classmethod
    def build_webcam_v4l2_cmd(
        cls,
        port: int,
        device: str = "/dev/video10",
        codec: str = "h264",
        width: int = 1280,
        height: int = 720,
        fps: int = 30,
    ) -> List[str]:
        p = cls._validate_port(port)
        if not _VIDEO_DEV_RE.match(device):
            raise ValueError(f"Invalid v4l2 device path: {device}")
        w = max(160, min(3840, int(width)))
        h = max(120, min(2160, int(height)))
        f = max(1, min(120, int(fps)))
        c = codec.strip().lower()
        encoding = "H264" if c == "h264" else ("H265" if c in ("h265", "hevc") else "VP8")
        caps = f"application/x-rtp,media=video,encoding-name={encoding}"
        raw_caps = f"video/x-raw,format=YUY2,width={w},height={h},framerate={f}/1"
        return [
            "gst-launch-1.0",
            "-q",
            "udpsrc",
            f"port={p}",
            f"caps={caps}",
            "!",
            *cls._decoder_elements(c),
            "!",
            "videoconvert",
            "!",
            "videoscale",
            "!",
            "videorate",
            "!",
            raw_caps,
            "!",
            "v4l2sink",
            f"device={device}",
        ]
