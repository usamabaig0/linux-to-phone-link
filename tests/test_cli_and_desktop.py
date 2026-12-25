"""Automated tests for BridgeLink IPC client, CLI, GTK3 desktop app, and packaging."""

from __future__ import annotations

import configparser
import json
import os
import py_compile
import queue
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
for _subdir in ("core", "adapters/linux", "apps/linux"):
    _p = str(REPO_ROOT / _subdir)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from bridgelink_core.crypto import DeviceIdentityKeys, b64d
from bridgelink_core.protocol import Envelope, EnvelopeType, FeatureDomain
from bridgelink_core.session import EncryptedSession, perform_client_handshake
from bridgelink_core.storage import TrustStore
from bridgelink_desktop.ipc_client import (
    BridgeIpcClient,
    DaemonNotRunningError,
    IpcCommandError,
)
from bridgelink_linux.daemon import BridgeLinkDaemon

CLI_PATH = REPO_ROOT / "apps" / "linux" / "bridgelink-cli"
DESKTOP_LAUNCHER = REPO_ROOT / "apps" / "linux" / "bridgelink-desktop"
DESKTOP_ENTRY = REPO_ROOT / "apps" / "linux" / "packaging" / "org.bridgelink.desktop.linux.desktop"
SYSTEMD_UNIT = REPO_ROOT / "apps" / "linux" / "packaging" / "bridgelink-daemon.service"
INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install_linux.sh"

_FORBIDDEN_BRAND_SUBSTRINGS = (
    "micro" + "soft",
    "phone " + "link",
    "link to " + "windows",
    "your" + "phone",
    "ms-" + "phone",
    "app" + "manager",
    "one" + "auth",
    "lib" + "nano",
    "win" + "dows",
)


class _LoopbackPhone:
    """Minimal paired encrypted peer so daemon IPC commands have realistic state."""

    def __init__(self, daemon: BridgeLinkDaemon) -> None:
        self.responses: "queue.Queue[Envelope]" = queue.Queue()
        self.tmp = tempfile.TemporaryDirectory(prefix="bl_phone_")
        self.identity = DeviceIdentityKeys.generate()
        self.trust = TrustStore(Path(self.tmp.name))
        pair = daemon.get_pairing_info()
        token = b64d(pair["qr_token_b64"])
        self.sock = socket.create_connection((daemon.host, daemon.bound_port), timeout=5.0)
        cipher, info = perform_client_handshake(
            self.sock,
            identity=self.identity,
            device_name="UnitTestPhone",
            os_family="android",
            app_version="0.1.0",
            trust_store=self.trust,
            pairing_token=token,
        )
        self.session = EncryptedSession(
            sock=self.sock,
            cipher=cipher,
            session_id=info["session_id"],
            peer_device_id=info["peer_device_id"],
            peer_name=info["peer_name"],
            peer_os=info["peer_os"],
            peer_addr=f"{daemon.host}:{daemon.bound_port}",
            sas_code=info["sas"],
            on_envelope=lambda _s, env: self.responses.put(env),
        )

    def request(
        self,
        domain: FeatureDomain,
        command: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: float = 5.0,
    ) -> Envelope:
        env = Envelope(
            type=EnvelopeType.REQUEST,
            domain=domain,
            command=command,
            payload=payload or {},
        )
        self.session.send(env)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for response to {command}")
            resp = self.responses.get(timeout=remaining)
            if resp.reply_to_id == env.message_id:
                return resp

    def close(self) -> None:
        self.session.close("test_done")
        self.tmp.cleanup()


class TestIpcClientAndCliEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="bl_t3_")
        root = Path(self.tmp.name)
        self.data_dir = root / "data"
        self.runtime_dir = root / "runtime"
        self.share_dir = root / "share"
        self.share_dir.mkdir(parents=True, exist_ok=True)
        (self.share_dir / "hello.txt").write_text("bridge-test", encoding="utf-8")
        (self.share_dir / "subdir").mkdir()
        (self.share_dir / "subdir" / "note.md").write_text("notes", encoding="utf-8")

        self.daemon = BridgeLinkDaemon(
            host="127.0.0.1",
            port=0,
            data_dir=self.data_dir,
            runtime_dir=self.runtime_dir,
            share_dir=self.share_dir,
            enable_mdns=False,
            device_name="TestDesktop",
            use_secret_service=False,
        )
        self.daemon.start()
        self.phone = _LoopbackPhone(self.daemon)

        # Seed realistic peer data
        self.phone.request(
            FeatureDomain.NOTIFICATIONS,
            "notif.posted",
            {
                "id": "n-1",
                "package_id": "org.example.chat",
                "app_name": "Chat",
                "title": "Alice",
                "body": "Hello from phone",
                "priority": 0,
            },
        )
        self.phone.request(
            FeatureDomain.MESSAGING,
            "sms.incoming",
            {
                "msg_id": "m-1",
                "thread_id": "+15550001111",
                "sender": "+15550001111",
                "body": "Ping!",
            },
        )
        self.phone.request(
            FeatureDomain.CALLING,
            "call.history",
            {
                "calls": [
                    {
                        "call_id": "c-1",
                        "remote_number": "+15550001111",
                        "contact_name": "Alice",
                        "direction": "incoming",
                        "duration_sec": 42,
                    }
                ]
            },
        )
        self.client = BridgeIpcClient(runtime_dir=self.runtime_dir)

    def tearDown(self) -> None:
        self.phone.close()
        self.daemon.stop()
        self.tmp.cleanup()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(CLI_PATH), "--runtime-dir", str(self.runtime_dir), *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_ipc_offline_raises_clear_error(self) -> None:
        offline = BridgeIpcClient(runtime_dir=Path(self.tmp.name) / "missing")
        with self.assertRaises(DaemonNotRunningError):
            offline.status()

    def test_ipc_client_and_cli_full_flow(self) -> None:
        # status
        st_proc = self._run_cli("status", "--json")
        self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
        st = json.loads(st_proc.stdout)
        self.assertEqual(st["device_name"], "TestDesktop")
        self.assertEqual(len(st["sessions"]), 1)
        self.assertEqual(self.client.status()["device_id"], st["device_id"])

        # pair-info + new-pin
        pi_proc = self._run_cli("pair-info", "--json")
        self.assertEqual(pi_proc.returncode, 0, pi_proc.stderr)
        pi = json.loads(pi_proc.stdout)
        self.assertTrue(pi["pairing_uri"].startswith("bridgelink://pair"))
        self.assertEqual(len(pi["pin"]), 6)

        np_proc = self._run_cli("new-pin", "--json")
        self.assertEqual(np_proc.returncode, 0, np_proc.stderr)
        np_data = json.loads(np_proc.stdout)
        self.assertEqual(len(np_data["pin"]), 6)
        self.assertNotEqual(np_data["qr_token_b64"], pi["qr_token_b64"])

        # notifications
        n_proc = self._run_cli("notifications", "--json")
        self.assertEqual(n_proc.returncode, 0, n_proc.stderr)
        n_data = json.loads(n_proc.stdout)
        self.assertEqual(len(n_data["notifications"]), 1)
        self.assertEqual(n_data["notifications"][0]["title"], "Alice")

        # send-sms + messages
        sms_proc = self._run_cli("send-sms", "--to", "+15550001111", "--body", "Reply OK", "--json")
        self.assertEqual(sms_proc.returncode, 0, sms_proc.stderr)
        sms = json.loads(sms_proc.stdout)
        self.assertTrue(sms["forwarded"])

        msg_proc = self._run_cli("messages", "--thread", "+15550001111", "--json")
        self.assertEqual(msg_proc.returncode, 0, msg_proc.stderr)
        msgs = json.loads(msg_proc.stdout)
        bodies = [m["body"] for m in msgs["messages"]]
        self.assertIn("Ping!", bodies)
        self.assertIn("Reply OK", bodies)

        # calls
        c_proc = self._run_cli("calls", "--json")
        self.assertEqual(c_proc.returncode, 0, c_proc.stderr)
        calls = json.loads(c_proc.stdout)
        self.assertEqual(len(calls["calls"]), 1)
        self.assertEqual(calls["calls"][0]["contact_name"], "Alice")

        # ring start / stop
        r_on = self._run_cli("ring", "--json")
        self.assertEqual(r_on.returncode, 0, r_on.stderr)
        self.assertTrue(json.loads(r_on.stdout)["ringing"])
        r_off = self._run_cli("ring", "--stop", "--json")
        self.assertEqual(r_off.returncode, 0, r_off.stderr)
        self.assertFalse(json.loads(r_off.stdout)["ringing"])

        # clipboard-push
        cb_proc = self._run_cli("clipboard-push", "hello-clip", "--json")
        self.assertEqual(cb_proc.returncode, 0, cb_proc.stderr)
        self.assertTrue(json.loads(cb_proc.stdout)["accepted"])

        # share-url
        u_proc = self._run_cli("share-url", "https://bridgelink.org", "--title", "Home", "--json")
        self.assertEqual(u_proc.returncode, 0, u_proc.stderr)
        self.assertTrue(json.loads(u_proc.stdout)["forwarded"])

        # list-files + traversal rejection
        lf_proc = self._run_cli("list-files", "--json")
        self.assertEqual(lf_proc.returncode, 0, lf_proc.stderr)
        names = [e["relative_path"] for e in json.loads(lf_proc.stdout)["entries"]]
        self.assertIn("hello.txt", names)
        self.assertIn("subdir", names)

        lf_sub = self._run_cli("list-files", "--path", "subdir", "--json")
        self.assertEqual(lf_sub.returncode, 0, lf_sub.stderr)
        self.assertEqual(json.loads(lf_sub.stdout)["entries"][0]["relative_path"], "subdir/note.md")

        with self.assertRaises(IpcCommandError):
            self.client.list_files("../outside")

        # export-diagnostics (stdout and --out)
        d_proc = self._run_cli("export-diagnostics", "--json")
        self.assertEqual(d_proc.returncode, 0, d_proc.stderr)
        self.assertIn("device_id=", json.loads(d_proc.stdout)["sanitized_log"])

        diag_out = Path(self.tmp.name) / "diag.txt"
        diag_out.write_text("stale", encoding="utf-8")
        os.chmod(diag_out, 0o644)
        d_file = self._run_cli("export-diagnostics", "--out", str(diag_out))
        self.assertEqual(d_file.returncode, 0, d_file.stderr)
        self.assertTrue(diag_out.is_file())
        self.assertEqual(stat.S_IMODE(diag_out.stat().st_mode), 0o600)
        self.assertIn("device_id=", diag_out.read_text(encoding="utf-8"))

        # shutdown
        sd_proc = self._run_cli("shutdown", "--json")
        self.assertEqual(sd_proc.returncode, 0, sd_proc.stderr)
        self.assertTrue(json.loads(sd_proc.stdout)["stopping"])
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not self.daemon._stopped:
            time.sleep(0.05)
        self.assertTrue(self.daemon._stopped)


class TestPackagingAndDesktop(unittest.TestCase):
    def test_executables_are_executable(self) -> None:
        for path in (CLI_PATH, DESKTOP_LAUNCHER, INSTALL_SCRIPT):
            self.assertTrue(path.is_file(), f"Missing {path}")
            self.assertTrue(os.access(path, os.X_OK), f"Not executable: {path}")

    def test_install_script_dry_run(self) -> None:
        res = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout
        for needle in (
            ".local/bin/bridgelink-daemon",
            ".local/bin/bridgelink-cli",
            ".local/bin/bridgelink-desktop",
            "icons/hicolor/48x48/apps/org.bridgelink.desktop.linux.png",
            "icons/hicolor/64x64/apps/org.bridgelink.desktop.linux.png",
            "icons/hicolor/128x128/apps/org.bridgelink.desktop.linux.png",
            "icons/hicolor/256x256/apps/org.bridgelink.desktop.linux.png",
            "icons/hicolor/512x512/apps/org.bridgelink.desktop.linux.png",
            "icons/hicolor/scalable/apps/org.bridgelink.desktop.linux.svg",
            "applications/org.bridgelink.desktop.linux.desktop",
            "systemd/user/bridgelink-daemon.service",
            "[dry-run]",
        ):
            self.assertIn(needle, out)

    def test_desktop_entry_and_systemd_unit_valid(self) -> None:
        desktop_text = DESKTOP_ENTRY.read_text(encoding="utf-8")
        dp = configparser.ConfigParser(interpolation=None)
        dp.read_string(desktop_text)
        self.assertIn("Desktop Entry", dp.sections())
        de = dp["Desktop Entry"]
        self.assertEqual(de["Type"], "Application")
        self.assertEqual(de["Name"], "Linux to Phone Link")
        self.assertEqual(de["GenericName"], "Android Companion")
        self.assertEqual(de["Icon"], "org.bridgelink.desktop.linux")
        self.assertIn("Network", de["Categories"])
        self.assertIn("Utility", de["Categories"])
        self.assertIn("Telephony", de["Categories"])
        for mime in (
            "x-scheme-handler/bridgelink",
            "x-scheme-handler/tel",
            "x-scheme-handler/sms",
        ):
            self.assertIn(mime, de["MimeType"])

        unit_text = SYSTEMD_UNIT.read_text(encoding="utf-8")
        up = configparser.ConfigParser(interpolation=None)
        up.read_string(unit_text)
        self.assertIn("Unit", up.sections())
        self.assertIn("Service", up.sections())
        self.assertIn("Install", up.sections())
        self.assertEqual(up["Service"]["Restart"], "on-failure")
        self.assertEqual(up["Service"]["NoNewPrivileges"], "true")
        self.assertEqual(up["Service"]["PrivateTmp"], "true")

    def test_no_forbidden_brand_labels(self) -> None:
        files_to_scan = [
            REPO_ROOT / "apps" / "linux" / "bridgelink_desktop" / "__init__.py",
            REPO_ROOT / "apps" / "linux" / "bridgelink_desktop" / "ipc_client.py",
            REPO_ROOT / "apps" / "linux" / "bridgelink_desktop" / "app.py",
            CLI_PATH,
            DESKTOP_LAUNCHER,
            DESKTOP_ENTRY,
            SYSTEMD_UNIT,
            INSTALL_SCRIPT,
        ]
        for path in files_to_scan:
            low = path.read_text(encoding="utf-8").lower()
            # Permit the explicit user-chosen app name "Linux to Phone Link" while
            # still rejecting standalone third-party brand labels anywhere else.
            scrubbed = low.replace("linux to phone link", "")
            for label in _FORBIDDEN_BRAND_SUBSTRINGS:
                self.assertNotIn(label, scrubbed, f"Forbidden label found in {path}")

    def test_py_compile_and_gtk_module_import(self) -> None:
        py_files = [
            REPO_ROOT / "apps" / "linux" / "bridgelink_desktop" / "__init__.py",
            REPO_ROOT / "apps" / "linux" / "bridgelink_desktop" / "ipc_client.py",
            REPO_ROOT / "apps" / "linux" / "bridgelink_desktop" / "app.py",
            CLI_PATH,
            DESKTOP_LAUNCHER,
            Path(__file__).resolve(),
        ]
        for f in py_files:
            py_compile.compile(str(f), doraise=True)

        import bridgelink_desktop.app as desktop_app

        self.assertTrue(hasattr(desktop_app, "BridgeLinkWindow"))
        self.assertTrue(callable(desktop_app.is_display_available))

    def test_fmt_size_units(self) -> None:
        from importlib.machinery import SourceFileLoader
        from importlib.util import module_from_spec, spec_from_loader

        loader = SourceFileLoader("bridgelink_cli_mod", str(CLI_PATH))
        spec = spec_from_loader("bridgelink_cli_mod", loader)
        assert spec is not None
        mod = module_from_spec(spec)
        loader.exec_module(mod)
        self.assertEqual(mod._fmt_size(0), "0 B")
        self.assertEqual(mod._fmt_size(512), "512 B")
        self.assertEqual(mod._fmt_size(1024), "1.0 KiB")
        self.assertEqual(mod._fmt_size(2048), "2.0 KiB")
        self.assertEqual(mod._fmt_size(1048576), "1.0 MiB")
        self.assertEqual(mod._fmt_size(1073741824), "1.0 GiB")

    def test_install_script_copy_bundle_in_temp_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bl_home_") as fake_home:
            home = Path(fake_home)
            env = {
                **os.environ,
                "HOME": str(home),
                "XDG_BIN_HOME": str(home / ".local" / "bin"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_CONFIG_HOME": str(home / ".config"),
            }
            res = subprocess.run(
                [str(INSTALL_SCRIPT), "--copy"],
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            bundle = home / ".local" / "share" / "bridgelink" / "app"
            for rel in (
                "brand_config.json",
                "brand/icon_master.svg",
                "brand/linux_to_phone_link_512.png",
                "brand/link_to_linux_512.png",
                "core/bridgelink_core/config.py",
                "adapters/linux/bridgelink_linux/daemon.py",
                "apps/linux/bridgelink-cli",
                "apps/linux/bridgelink-daemon",
                "apps/linux/bridgelink-desktop",
                "apps/linux/bridgelink_desktop/app.py",
            ):
                self.assertTrue((bundle / rel).is_file(), f"Missing bundled file: {rel}")
            for exe in ("bridgelink-daemon", "bridgelink-cli", "bridgelink-desktop"):
                wrapper = home / ".local" / "bin" / exe
                self.assertTrue(wrapper.is_file(), f"Missing wrapper: {wrapper}")
                self.assertTrue(os.access(wrapper, os.X_OK), f"Wrapper not executable: {wrapper}")
            cli_help = subprocess.run(
                [str(home / ".local" / "bin" / "bridgelink-cli"), "--help"],
                capture_output=True,
                text=True,
                timeout=10,
                env=env,
                check=False,
            )
            self.assertEqual(cli_help.returncode, 0, cli_help.stderr)
            self.assertIn("bridgelink-cli", cli_help.stdout)
            self.assertIn("Linux to Phone Link CLI", cli_help.stdout)

    def test_gtk_window_constructs_under_xvfb(self) -> None:
        script = (
            "import sys; "
            f"sys.path[:0] = [{str(REPO_ROOT / 'core')!r}, {str(REPO_ROOT / 'adapters/linux')!r}, {str(REPO_ROOT / 'apps/linux')!r}]; "
            "from gi.repository import GLib; "
            "from bridgelink_desktop.app import BridgeLinkWindow; "
            "w = BridgeLinkWindow(runtime_dir='/tmp/bl-nonexistent-test', poll_enabled=False); "
            "assert GLib.get_prgname() == 'org.bridgelink.desktop.linux', f'prgname={GLib.get_prgname()}'; "
            "assert w.get_title() == 'Linux to Phone Link', f'title={w.get_title()}'; "
            "w.show_all(); "
            "w.ov_battery_val.set_text('88%'); "
            "w.ov_wifi_val.set_text('Connected'); "
            "w.ov_ringer_val.set_text('Normal'); "
            "w.ov_daemon_val.set_text('127.0.0.1:47210'); "
            "w._set_online(False); "
            "assert w.ov_battery_val.get_text() == '—'; "
            "assert w.ov_wifi_val.get_text() == '—'; "
            "assert w.ov_ringer_val.get_text() == '—'; "
            "assert w.ov_daemon_val.get_text() == '—'; "
            "w.handle_uri('bridgelink://pair'); "
            "assert w.stack.get_visible_child_name() == 'pair', f'got {w.stack.get_visible_child_name()}'; "
            "w.handle_uri('tel:+15551234567'); "
            "assert w.stack.get_visible_child_name() == 'calls'; "
            "w.handle_uri('sms:+15551234567?body=Hello'); "
            "assert w.stack.get_visible_child_name() == 'messages'; "
            "assert w.sms_body_entry.get_text() == 'Hello'; "
            "w.cleanup(); w.destroy(); "
            "print('GTK_WINDOW_OK')"
        )
        res = subprocess.run(
            ["xvfb-run", "-a", sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("GTK_WINDOW_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
