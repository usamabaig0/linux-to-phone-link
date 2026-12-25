"""Native GTK3 desktop companion window for Linux to Phone Link."""

from __future__ import annotations

import concurrent.futures
import glob
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[3]
for _subdir in ("core", "adapters/linux", "apps/linux"):
    _p = str(_REPO_ROOT / _subdir)
    if _p not in sys.path and (_REPO_ROOT / _subdir).is_dir():
        sys.path.insert(0, _p)

import gi

gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, Pango

from bridgelink_core.config import BrandConfig, load_brand_config
from bridgelink_linux.adapters import MediaControlAdapter, MediaStreamBuilders

from .ipc_client import (
    BridgeIpcClient,
    DaemonNotRunningError,
    IpcCommandError,
    IpcError,
)

_POLL_INTERVAL_MS = 2500

_APP_CSS = b"""
window.bl-window {
    background-color: #f8fafc;
    color: #0f172a;
}

headerbar.bl-header {
    background-color: #0b1220;
    background-image: none;
    color: #f8fafc;
    border-bottom: 1px solid #1e293b;
}

headerbar.bl-header label {
    color: #f8fafc;
}

headerbar.bl-header button {
    background-color: #1e293b;
    background-image: none;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: 6px;
}

headerbar.bl-header button:hover {
    background-color: #334155;
}

.bl-sidebar {
    background-color: #0b1220;
    border-right: 1px solid #1e293b;
}

.bl-brand-box {
    padding: 16px 14px 12px 14px;
    border-bottom: 1px solid #1e293b;
}

.bl-brand-title {
    color: #f8fafc;
    font-size: 14px;
    font-weight: 700;
}

.bl-brand-sub {
    color: #34d399;
    font-size: 11px;
}

list.bl-nav {
    background-color: #0b1220;
    color: #cbd5e1;
}

list.bl-nav row {
    padding: 9px 14px;
    margin: 2px 8px;
    border-radius: 6px;
    color: #cbd5e1;
}

list.bl-nav row:hover {
    background-color: #1e293b;
    color: #f8fafc;
}

list.bl-nav row:selected {
    background-color: #06b6d4;
    color: #0b1220;
    font-weight: 600;
}

.bl-content {
    padding: 20px 24px;
    background-color: #f8fafc;
}

.bl-page-title {
    font-size: 20px;
    font-weight: 700;
    color: #0f172a;
}

.bl-page-sub {
    font-size: 12px;
    color: #475569;
}

.bl-card {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    padding: 16px;
}

.bl-card-title {
    font-size: 13px;
    font-weight: 700;
    color: #0f172a;
}

.bl-metric-value {
    font-size: 18px;
    font-weight: 700;
    color: #0f172a;
}

.bl-metric-label {
    font-size: 11px;
    color: #64748b;
}

.bl-pin {
    font-family: monospace;
    font-size: 32px;
    font-weight: 700;
    letter-spacing: 6px;
    color: #06b6d4;
}

.bl-mono {
    font-family: monospace;
    font-size: 12px;
}

.bl-badge-online {
    background-color: #dcfce7;
    color: #166534;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 700;
}

.bl-badge-waiting {
    background-color: #e0f2fe;
    color: #075985;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 700;
}

.bl-badge-offline {
    background-color: #fee2e2;
    color: #991b1b;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 700;
}

.bl-offline-banner {
    background-color: #fef3c7;
    border-bottom: 1px solid #f59e0b;
    color: #78350f;
    padding: 8px 16px;
}

.bl-accent-btn {
    background-color: #06b6d4;
    background-image: none;
    color: #0b1220;
    border: 1px solid #0891b2;
    border-radius: 6px;
    font-weight: 600;
}

.bl-accent-btn:hover {
    background-color: #0891b2;
    color: #ffffff;
}

.bl-danger-btn {
    background-color: #ef4444;
    background-image: none;
    color: #ffffff;
    border: 1px solid #dc2626;
    border-radius: 6px;
    font-weight: 600;
}

.bl-danger-btn:hover {
    background-color: #dc2626;
}

.bl-muted {
    color: #64748b;
    font-size: 12px;
}

.bl-notif-row {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
    padding: 10px 12px;
}

.bl-msg-in {
    background-color: #e2e8f0;
    color: #0f172a;
    border-radius: 10px;
    padding: 8px 12px;
}

.bl-msg-out {
    background-color: #06b6d4;
    color: #0b1220;
    border-radius: 10px;
    padding: 8px 12px;
}
"""

_NAV_PAGES: List[Tuple[str, str]] = [
    ("overview", "Overview"),
    ("pair", "Pair Phone"),
    ("notifications", "Notifications"),
    ("messages", "Messages"),
    ("calls", "Calls"),
    ("files", "Files & Photos"),
    ("clipboard", "Clipboard & Links"),
    ("media", "Media & Control"),
    ("mirror", "Mirror & Webcam"),
    ("diagnostics", "Diagnostics"),
]


def is_display_available() -> bool:
    """Return True if an X11 or Wayland display environment variable is set."""
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def can_init_gtk() -> bool:
    """Return True if GTK3 can initialize safely in the current environment."""
    if not is_display_available():
        return False
    try:
        ok, _ = Gtk.init_check([])
        return bool(ok)
    except Exception:
        return False


def _fmt_ts(ms: Any) -> str:
    try:
        val = int(ms)
        if val <= 0:
            return "—"
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(val / 1000.0))
    except (TypeError, ValueError):
        return "—"


def _fmt_size(num_bytes: Any) -> str:
    try:
        n = float(num_bytes)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024.0 or unit == "GiB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{num_bytes} B"


def _make_label(
    text: str,
    *,
    css_class: Optional[str] = None,
    xalign: float = 0.0,
    wrap: bool = False,
    selectable: bool = False,
) -> Gtk.Label:
    lbl = Gtk.Label(label=text)
    lbl.set_xalign(xalign)
    lbl.set_line_wrap(wrap)
    if wrap:
        lbl.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lbl.set_selectable(selectable)
    if css_class:
        for cls in css_class.split():
            lbl.get_style_context().add_class(cls)
    return lbl


def _make_card(title: Optional[str] = None) -> Gtk.Box:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    box.get_style_context().add_class("bl-card")
    if title:
        box.pack_start(_make_label(title, css_class="bl-card-title"), False, False, 0)
    return box


def _page_shell(title: str, subtitle: str) -> Tuple[Gtk.Box, Gtk.Box]:
    outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
    outer.get_style_context().add_class("bl-content")

    hdr = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
    hdr.pack_start(_make_label(title, css_class="bl-page-title"), False, False, 0)
    hdr.pack_start(_make_label(subtitle, css_class="bl-page-sub", wrap=True), False, False, 0)
    outer.pack_start(hdr, False, False, 0)

    body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    outer.pack_start(body, True, True, 0)
    return outer, body


def _wrap_scrolled(widget: Gtk.Widget) -> Gtk.ScrolledWindow:
    sw = Gtk.ScrolledWindow()
    sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
    sw.set_shadow_type(Gtk.ShadowType.NONE)
    sw.add(widget)
    return sw


class BridgeLinkWindow(Gtk.Window):
    """Main GTK3 companion window backed by non-blocking Unix-socket IPC."""

    def __init__(
        self,
        runtime_dir: str | Path | None = None,
        brand_config_path: str | Path | None = None,
        initial_uri: Optional[str] = None,
        poll_enabled: bool = True,
    ) -> None:
        self.config: BrandConfig = load_brand_config(brand_config_path)
        self.client = BridgeIpcClient(
            runtime_dir=runtime_dir,
            brand_config_path=brand_config_path,
        )
        self.media_adapter = MediaControlAdapter()
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="bl-ui"
        )
        self._destroyed = False
        self._poll_in_flight = False
        self._poll_timer_id: Optional[int] = None

        self._daemon_online = False
        self._last_status: Dict[str, Any] = {}
        self._last_pair_info: Dict[str, Any] = {}
        self._active_peer_id: Optional[str] = None
        self._selected_thread_id: Optional[str] = None
        self._dismissed_notif_ids: set[str] = set()
        self._recent_urls: List[Dict[str, str]] = []
        self._dnd_enabled = False
        self._diagnostics_text = ""

        GLib.set_prgname(self.config.desktop_app_id)
        super().__init__(title=self.config.app_name)
        try:
            self.set_wmclass(self.config.desktop_app_id, self.config.desktop_app_id)
        except Exception:
            pass
        self.set_default_size(1060, 680)
        self.set_size_request(780, 520)
        self.get_style_context().add_class("bl-window")
        self._apply_css()
        self._set_window_icon()

        # Header bar
        header = Gtk.HeaderBar()
        header.set_show_close_button(True)
        header.set_title(self.config.app_name)
        header.set_subtitle(self.config.raw["brand"].get("tagline", ""))
        header.get_style_context().add_class("bl-header")
        self.hdr_refresh_btn = Gtk.Button(label="Refresh")
        self.hdr_refresh_btn.connect("clicked", lambda _b: self.refresh_all())
        header.pack_end(self.hdr_refresh_btn)
        self.set_titlebar(header)

        # Root layout
        root_vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(root_vbox)

        # Offline banner
        self.offline_banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.offline_banner.get_style_context().add_class("bl-offline-banner")
        self.offline_label = _make_label(
            "Daemon offline — start bridgelink-daemon to enable live sync.",
            wrap=True,
        )
        self.offline_banner.pack_start(self.offline_label, True, True, 0)
        retry_btn = Gtk.Button(label="Retry")
        retry_btn.connect("clicked", lambda _b: self.refresh_all())
        self.offline_banner.pack_end(retry_btn, False, False, 0)
        self.offline_banner.set_no_show_all(True)
        self.offline_banner.hide()
        root_vbox.pack_start(self.offline_banner, False, False, 0)

        # Main split: sidebar + stack
        main_hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        root_vbox.pack_start(main_hbox, True, True, 0)

        main_hbox.pack_start(self._build_sidebar(), False, False, 0)

        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.stack.set_transition_duration(120)
        main_hbox.pack_start(self.stack, True, True, 0)

        self._build_pages()

        # Select initial page
        first_row = self.nav_list.get_row_at_index(0)
        if first_row is not None:
            self.nav_list.select_row(first_row)

        self.connect("destroy", self._on_destroy)

        if initial_uri:
            self.handle_uri(initial_uri)

        if poll_enabled:
            self.refresh_all()
            self._poll_timer_id = GLib.timeout_add(_POLL_INTERVAL_MS, self._on_poll_tick)

    def _apply_css(self) -> None:
        provider = Gtk.CssProvider()
        provider.load_from_data(_APP_CSS)
        screen = Gdk.Screen.get_default()
        if screen is not None:
            Gtk.StyleContext.add_provider_for_screen(
                screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

    def _set_window_icon(self) -> None:
        pixbufs = []
        for rel in (
            "brand/linux_to_phone_link_128.png",
            "brand/linux_to_phone_link_64.png",
            "brand/linux_to_phone_link_48.png",
            "brand/linux_to_phone_link_256.png",
        ):
            icon_path = _REPO_ROOT / rel
            if icon_path.is_file():
                try:
                    pixbufs.append(GdkPixbuf.Pixbuf.new_from_file(str(icon_path)))
                except Exception:
                    pass
        if pixbufs:
            try:
                self.set_icon_list(pixbufs)
                return
            except Exception:
                pass
        icon_rel = self.config.raw.get("theme", {}).get("icon_master_svg", "brand/icon_master.svg")
        icon_path = _REPO_ROOT / icon_rel
        if icon_path.is_file():
            try:
                self.set_icon_from_file(str(icon_path))
            except Exception:
                pass

    def _build_sidebar(self) -> Gtk.Box:
        sidebar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        sidebar.set_size_request(240, -1)
        sidebar.get_style_context().add_class("bl-sidebar")

        brand_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        brand_box.get_style_context().add_class("bl-brand-box")

        emblem_path = _REPO_ROOT / "brand/linux_to_phone_link_128.png"
        if not emblem_path.is_file():
            emblem_path = _REPO_ROOT / "brand/linux_to_phone_link_64.png"
        if emblem_path.is_file():
            try:
                pb = GdkPixbuf.Pixbuf.new_from_file_at_scale(
                    str(emblem_path), 40, 40, True
                )
                emblem = Gtk.Image.new_from_pixbuf(pb)
                emblem.set_valign(Gtk.Align.CENTER)
                brand_box.pack_start(emblem, False, False, 0)
            except Exception:
                pass

        brand_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        brand_text.set_valign(Gtk.Align.CENTER)
        brand_text.pack_start(
            _make_label(self.config.app_name, css_class="bl-brand-title", wrap=True),
            False,
            False,
            0,
        )
        brand_text.pack_start(
            _make_label(f"Companion: {self.config.mobile_app_name}", css_class="bl-brand-sub", wrap=True),
            False,
            False,
            0,
        )
        brand_box.pack_start(brand_text, True, True, 0)
        sidebar.pack_start(brand_box, False, False, 0)

        self.nav_list = Gtk.ListBox()
        self.nav_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.nav_list.get_style_context().add_class("bl-nav")
        self._nav_rows: Dict[str, Gtk.ListBoxRow] = {}
        for page_id, label in _NAV_PAGES:
            row = Gtk.ListBoxRow()
            row.page_id = page_id  # type: ignore[attr-defined]
            row.add(_make_label(label))
            self.nav_list.add(row)
            self._nav_rows[page_id] = row
        self.nav_list.connect("row-selected", self._on_nav_selected)
        sidebar.pack_start(self.nav_list, True, True, 6)

        self.sidebar_status = _make_label("Checking daemon…", css_class="bl-brand-sub", wrap=True)
        status_wrap = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        status_wrap.set_margin_start(14)
        status_wrap.set_margin_end(14)
        status_wrap.set_margin_bottom(12)
        status_wrap.pack_start(self.sidebar_status, False, False, 0)
        sidebar.pack_end(status_wrap, False, False, 0)
        return sidebar

    def _on_nav_selected(self, _listbox: Gtk.ListBox, row: Optional[Gtk.ListBoxRow]) -> None:
        if row is None:
            return
        page_id = getattr(row, "page_id", None)
        if page_id:
            self.stack.set_visible_child_name(page_id)

    def select_page(self, page_id: str) -> None:
        row = self._nav_rows.get(page_id)
        if row is not None:
            self.nav_list.select_row(row)
            self.stack.set_visible_child_name(page_id)

    def _build_pages(self) -> None:
        self.stack.add_named(self._build_overview_page(), "overview")
        self.stack.add_named(self._build_pair_page(), "pair")
        self.stack.add_named(self._build_notifications_page(), "notifications")
        self.stack.add_named(self._build_messages_page(), "messages")
        self.stack.add_named(self._build_calls_page(), "calls")
        self.stack.add_named(self._build_files_page(), "files")
        self.stack.add_named(self._build_clipboard_page(), "clipboard")
        self.stack.add_named(self._build_media_page(), "media")
        self.stack.add_named(self._build_mirror_page(), "mirror")
        self.stack.add_named(self._build_diagnostics_page(), "diagnostics")

    # -- Page 1: Overview --
    def _build_overview_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Overview",
            "Live status for your local-first companion daemon and paired device.",
        )

        status_card = _make_card()
        top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.ov_peer_title = _make_label("No phone connected", css_class="bl-metric-value")
        top_row.pack_start(self.ov_peer_title, True, True, 0)
        self.ov_badge = _make_label("Offline", css_class="bl-badge-offline")
        top_row.pack_end(self.ov_badge, False, False, 0)
        status_card.pack_start(top_row, False, False, 0)
        self.ov_peer_meta = _make_label("Waiting for daemon status…", css_class="bl-muted", wrap=True)
        status_card.pack_start(self.ov_peer_meta, False, False, 0)
        body.pack_start(status_card, False, False, 0)

        grid = Gtk.Grid()
        grid.set_column_spacing(12)
        grid.set_row_spacing(12)
        grid.set_column_homogeneous(True)

        self.ov_battery_val = _make_label("—", css_class="bl-metric-value")
        self.ov_wifi_val = _make_label("—", css_class="bl-metric-value")
        self.ov_ringer_val = _make_label("—", css_class="bl-metric-value")
        self.ov_daemon_val = _make_label("—", css_class="bl-metric-value")

        for col, (lbl, val_w) in enumerate(
            [
                ("BATTERY", self.ov_battery_val),
                ("WI-FI", self.ov_wifi_val),
                ("DND / RINGER", self.ov_ringer_val),
                ("DAEMON PORT", self.ov_daemon_val),
            ]
        ):
            card = _make_card()
            card.pack_start(_make_label(lbl, css_class="bl-metric-label"), False, False, 0)
            card.pack_start(val_w, False, False, 0)
            grid.attach(card, col % 2, col // 2, 1, 1)
        body.pack_start(grid, False, False, 0)

        actions_card = _make_card("Quick Actions")
        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        ring_btn = Gtk.Button(label="Ring Phone")
        ring_btn.get_style_context().add_class("bl-accent-btn")
        ring_btn.connect("clicked", lambda _b: self._do_ring("start"))
        btn_row.pack_start(ring_btn, False, False, 0)

        refresh_btn = Gtk.Button(label="Refresh")
        refresh_btn.connect("clicked", lambda _b: self.refresh_all())
        btn_row.pack_start(refresh_btn, False, False, 0)

        reconnect_btn = Gtk.Button(label="Reconnect")
        reconnect_btn.connect("clicked", lambda _b: self._do_reconnect())
        btn_row.pack_start(reconnect_btn, False, False, 0)

        self.ov_unpair_btn = Gtk.Button(label="Unpair")
        self.ov_unpair_btn.get_style_context().add_class("bl-danger-btn")
        self.ov_unpair_btn.connect("clicked", lambda _b: self._do_unpair())
        btn_row.pack_end(self.ov_unpair_btn, False, False, 0)

        actions_card.pack_start(btn_row, False, False, 0)
        self.ov_feedback = _make_label("", css_class="bl-muted", wrap=True)
        actions_card.pack_start(self.ov_feedback, False, False, 0)
        body.pack_start(actions_card, False, False, 0)
        return _wrap_scrolled(page)

    # -- Page 2: Pair Phone --
    def _build_pair_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Pair Phone",
            "Connect your Android device on the same LAN using the pairing URI or 6-digit PIN.",
        )

        pin_card = _make_card("Verification PIN")
        pin_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        self.pair_pin_label = _make_label("------", css_class="bl-pin", selectable=True)
        pin_row.pack_start(self.pair_pin_label, False, False, 0)
        new_pin_btn = Gtk.Button(label="Generate New PIN")
        new_pin_btn.get_style_context().add_class("bl-accent-btn")
        new_pin_btn.connect("clicked", lambda _b: self._do_new_pin())
        pin_row.pack_end(new_pin_btn, False, False, 0)
        pin_card.pack_start(pin_row, False, False, 0)
        body.pack_start(pin_card, False, False, 0)

        uri_card = _make_card("Pairing URI")
        uri_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.pair_uri_entry = Gtk.Entry()
        self.pair_uri_entry.set_editable(False)
        self.pair_uri_entry.get_style_context().add_class("bl-mono")
        uri_row.pack_start(self.pair_uri_entry, True, True, 0)
        copy_btn = Gtk.Button(label="Copy URI")
        copy_btn.connect("clicked", lambda _b: self._copy_text(self.pair_uri_entry.get_text(), self.pair_feedback))
        uri_row.pack_end(copy_btn, False, False, 0)
        uri_card.pack_start(uri_row, False, False, 0)
        self.pair_endpoints_label = _make_label("LAN endpoints: —", css_class="bl-muted", wrap=True, selectable=True)
        uri_card.pack_start(self.pair_endpoints_label, False, False, 0)
        self.pair_feedback = _make_label("", css_class="bl-muted")
        uri_card.pack_start(self.pair_feedback, False, False, 0)
        body.pack_start(uri_card, False, False, 0)

        guide = _make_card("Android Setup Instructions")
        steps = (
            f"1. Install {self.config.mobile_app_name} on your Android device.\n"
            "2. Connect both devices to the same local Wi-Fi network.\n"
            "3. Open the app, tap Pair Computer, and paste/scan the pairing URI above\n"
            "   (or select this computer via mDNS and enter the 6-digit PIN).\n"
            "4. Confirm the matching verification code on both devices."
        )
        guide.pack_start(_make_label(steps, wrap=True), False, False, 0)
        body.pack_start(guide, False, False, 0)
        return _wrap_scrolled(page)

    # -- Page 3: Notifications --
    def _build_notifications_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Notifications",
            "Mirrored notifications stored in your per-device encrypted database.",
        )

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        refresh_btn = Gtk.Button(label="Refresh")
        refresh_btn.connect("clicked", lambda _b: self.refresh_all())
        toolbar.pack_start(refresh_btn, False, False, 0)
        restore_btn = Gtk.Button(label="Show Dismissed")
        restore_btn.connect("clicked", lambda _b: self._restore_dismissed_notifications())
        toolbar.pack_start(restore_btn, False, False, 0)
        self.notif_count_label = _make_label("0 notifications", css_class="bl-muted")
        toolbar.pack_end(self.notif_count_label, False, False, 0)
        body.pack_start(toolbar, False, False, 0)

        self.notif_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.pack_start(_wrap_scrolled(self.notif_list_box), True, True, 0)
        return page

    # -- Page 4: Messages --
    def _build_messages_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Messages",
            "Browse SMS conversations and send replies via your paired phone.",
        )

        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        paned.set_position(250)

        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        left.pack_start(_make_label("Threads", css_class="bl-card-title"), False, False, 0)
        self.thread_list = Gtk.ListBox()
        self.thread_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.thread_list.connect("row-selected", self._on_thread_selected)
        left.pack_start(_wrap_scrolled(self.thread_list), True, True, 0)
        paned.pack1(left, False, False)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        right.set_margin_start(12)
        self.msg_thread_header = _make_label("Select a thread or compose below", css_class="bl-card-title")
        right.pack_start(self.msg_thread_header, False, False, 0)

        self.msg_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        right.pack_start(_wrap_scrolled(self.msg_list_box), True, True, 0)

        composer = _make_card("Compose SMS")
        row_to = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        row_to.pack_start(_make_label("To:"), False, False, 0)
        self.sms_to_entry = Gtk.Entry()
        self.sms_to_entry.set_placeholder_text("+15551234567 or thread ID")
        row_to.pack_start(self.sms_to_entry, True, True, 0)
        composer.pack_start(row_to, False, False, 0)

        row_body = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.sms_body_entry = Gtk.Entry()
        self.sms_body_entry.set_placeholder_text("Write a message…")
        self.sms_body_entry.connect("activate", lambda _e: self._do_send_sms())
        row_body.pack_start(self.sms_body_entry, True, True, 0)
        send_btn = Gtk.Button(label="Send")
        send_btn.get_style_context().add_class("bl-accent-btn")
        send_btn.connect("clicked", lambda _b: self._do_send_sms())
        row_body.pack_end(send_btn, False, False, 0)
        composer.pack_start(row_body, False, False, 0)
        self.sms_feedback = _make_label("", css_class="bl-muted")
        composer.pack_start(self.sms_feedback, False, False, 0)
        right.pack_start(composer, False, False, 0)
        paned.pack2(right, True, False)

        body.pack_start(paned, True, True, 0)
        return page

    # -- Page 5: Calls --
    def _build_calls_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Calls",
            "Inspect synced call history and launch quick call controls.",
        )

        dialer = _make_card("Dialer")
        drow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.dialer_entry = Gtk.Entry()
        self.dialer_entry.set_placeholder_text("Enter phone number…")
        drow.pack_start(self.dialer_entry, True, True, 0)
        call_btn = Gtk.Button(label="Call")
        call_btn.get_style_context().add_class("bl-accent-btn")
        call_btn.connect("clicked", lambda _b: self._do_call_action("dial"))
        drow.pack_start(call_btn, False, False, 0)
        hangup_btn = Gtk.Button(label="Hangup")
        hangup_btn.get_style_context().add_class("bl-danger-btn")
        hangup_btn.connect("clicked", lambda _b: self._do_call_action("hangup"))
        drow.pack_start(hangup_btn, False, False, 0)
        dialer.pack_start(drow, False, False, 0)
        self.call_feedback = _make_label("", css_class="bl-muted", wrap=True)
        dialer.pack_start(self.call_feedback, False, False, 0)
        body.pack_start(dialer, False, False, 0)

        self.calls_store = Gtk.ListStore(str, str, str, str, str)
        tv = Gtk.TreeView(model=self.calls_store)
        for idx, title in enumerate(("Time", "Direction", "Contact", "Number", "Duration")):
            renderer = Gtk.CellRendererText()
            col = Gtk.TreeViewColumn(title, renderer, text=idx)
            col.set_resizable(True)
            col.set_expand(idx in (2, 3))
            tv.append_column(col)
        body.pack_start(_wrap_scrolled(tv), True, True, 0)
        return page

    # -- Page 6: Files & Photos --
    def _build_files_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Files & Photos",
            "Browse the sandboxed shared directory exposed to your paired device.",
        )

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.files_path_label = _make_label("Shared folder", css_class="bl-muted", wrap=True)
        toolbar.pack_start(self.files_path_label, True, True, 0)
        refresh_btn = Gtk.Button(label="Refresh")
        refresh_btn.connect("clicked", lambda _b: self.refresh_all())
        toolbar.pack_start(refresh_btn, False, False, 0)
        open_btn = Gtk.Button(label="Open Shared Folder")
        open_btn.get_style_context().add_class("bl-accent-btn")
        open_btn.connect("clicked", lambda _b: self._open_shared_folder())
        toolbar.pack_end(open_btn, False, False, 0)
        body.pack_start(toolbar, False, False, 0)

        self.files_store = Gtk.ListStore(str, str, str, str)
        tv = Gtk.TreeView(model=self.files_store)
        for idx, title in enumerate(("Relative Path", "Type", "Size", "Modified")):
            renderer = Gtk.CellRendererText()
            col = Gtk.TreeViewColumn(title, renderer, text=idx)
            col.set_resizable(True)
            col.set_expand(idx == 0)
            tv.append_column(col)
        body.pack_start(_wrap_scrolled(tv), True, True, 0)
        self.files_feedback = _make_label("", css_class="bl-muted")
        body.pack_start(self.files_feedback, False, False, 0)
        return page

    # -- Page 7: Clipboard & Links --
    def _build_clipboard_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Clipboard & Links",
            "Push text or share safe URLs directly to your connected phone.",
        )

        clip_card = _make_card("Push Text to Phone Clipboard")
        self.clip_entry = Gtk.Entry()
        self.clip_entry.set_placeholder_text("Text to copy to your phone…")
        clip_card.pack_start(self.clip_entry, False, False, 0)
        clip_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        push_btn = Gtk.Button(label="Push to Phone")
        push_btn.get_style_context().add_class("bl-accent-btn")
        push_btn.connect("clicked", lambda _b: self._do_clipboard_push())
        clip_row.pack_start(push_btn, False, False, 0)
        self.clip_feedback = _make_label("", css_class="bl-muted", wrap=True)
        clip_row.pack_start(self.clip_feedback, True, True, 0)
        clip_card.pack_start(clip_row, False, False, 0)
        body.pack_start(clip_card, False, False, 0)

        url_card = _make_card("Share URL to Phone")
        self.url_entry = Gtk.Entry()
        self.url_entry.set_placeholder_text("https://example.org")
        url_card.pack_start(self.url_entry, False, False, 0)
        self.url_title_entry = Gtk.Entry()
        self.url_title_entry.set_placeholder_text("Optional title")
        url_card.pack_start(self.url_title_entry, False, False, 0)
        url_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        share_btn = Gtk.Button(label="Share URL")
        share_btn.get_style_context().add_class("bl-accent-btn")
        share_btn.connect("clicked", lambda _b: self._do_share_url())
        url_row.pack_start(share_btn, False, False, 0)
        self.url_feedback = _make_label("", css_class="bl-muted", wrap=True)
        url_row.pack_start(self.url_feedback, True, True, 0)
        url_card.pack_start(url_row, False, False, 0)
        body.pack_start(url_card, False, False, 0)

        recent_card = _make_card("Recent Shared URLs (This Session)")
        self.recent_urls_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.recent_urls_box.pack_start(
            _make_label("No URLs shared yet.", css_class="bl-muted"), False, False, 0
        )
        recent_card.pack_start(self.recent_urls_box, False, False, 0)
        body.pack_start(recent_card, True, True, 0)
        return _wrap_scrolled(page)

    # -- Page 8: Media & Control --
    def _build_media_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Media & Control",
            "Local MPRIS media playback controls, Ring My Phone, and DND trigger.",
        )

        media_card = _make_card("Media Playback (MPRIS)")
        self.media_status_label = _make_label("Status: idle", css_class="bl-muted", wrap=True)
        media_card.pack_start(self.media_status_label, False, False, 0)
        mrow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        for label, action in (
            ("Prev", "previous"),
            ("Play / Pause", "play_pause"),
            ("Next", "next"),
        ):
            btn = Gtk.Button(label=label)
            if action == "play_pause":
                btn.get_style_context().add_class("bl-accent-btn")
            btn.connect("clicked", lambda _b, a=action: self._do_media_cmd(a))
            mrow.pack_start(btn, False, False, 0)
        media_card.pack_start(mrow, False, False, 0)
        body.pack_start(media_card, False, False, 0)

        ring_card = _make_card("Ring My Phone")
        rrow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        rstart = Gtk.Button(label="Start Ringing")
        rstart.get_style_context().add_class("bl-accent-btn")
        rstart.connect("clicked", lambda _b: self._do_ring("start"))
        rrow.pack_start(rstart, False, False, 0)
        rstop = Gtk.Button(label="Stop Ringing")
        rstop.connect("clicked", lambda _b: self._do_ring("stop"))
        rrow.pack_start(rstop, False, False, 0)
        self.media_ring_state = _make_label("Idle", css_class="bl-muted")
        rrow.pack_end(self.media_ring_state, False, False, 0)
        ring_card.pack_start(rrow, False, False, 0)
        body.pack_start(ring_card, False, False, 0)

        dnd_card = _make_card("Do Not Disturb Trigger")
        drow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.dnd_toggle_btn = Gtk.ToggleButton(label="Toggle DND")
        self.dnd_toggle_btn.connect("toggled", self._on_dnd_toggled)
        drow.pack_start(self.dnd_toggle_btn, False, False, 0)
        self.dnd_feedback = _make_label(
            "Local alert suppression state: Off (remote phone DND requires active control channel).",
            css_class="bl-muted",
            wrap=True,
        )
        drow.pack_start(self.dnd_feedback, True, True, 0)
        dnd_card.pack_start(drow, False, False, 0)
        body.pack_start(dnd_card, False, False, 0)
        return _wrap_scrolled(page)

    # -- Page 9: Mirror & Webcam --
    def _build_mirror_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Mirror & Webcam",
            "GStreamer and v4l2loopback readiness with safe receive command previews.",
        )

        gst_ok = shutil.which("gst-launch-1.0") is not None
        video_devs = sorted(glob.glob("/dev/video*"))
        v4l2_ok = bool(video_devs) or os.path.isdir("/sys/module/v4l2loopback")

        status_card = _make_card("Local Media Pipeline Status")
        status_card.pack_start(
            _make_label(
                f"GStreamer (gst-launch-1.0): {'Available' if gst_ok else 'Not found'}\n"
                f"v4l2loopback / video devices: {'Available' if v4l2_ok else 'Not detected'}"
                + (f" ({', '.join(video_devs[:4])})" if video_devs else ""),
                wrap=True,
            ),
            False,
            False,
            0,
        )
        body.pack_start(status_card, False, False, 0)

        mirror_cmd = shlex.join(
            MediaStreamBuilders.build_mirror_receiver_cmd(port=47212, codec="h264")
        )
        mirror_card = _make_card("Android Screen Mirroring Receiver")
        mirror_buf = Gtk.TextBuffer()
        mirror_buf.set_text(mirror_cmd)
        mirror_view = Gtk.TextView(buffer=mirror_buf)
        mirror_view.set_editable(False)
        mirror_view.set_wrap_mode(Gtk.WrapMode.CHAR)
        mirror_view.get_style_context().add_class("bl-mono")
        mirror_card.pack_start(mirror_view, False, False, 0)
        m_copy_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        m_copy = Gtk.Button(label="Copy Mirror Command")
        m_copy.connect("clicked", lambda _b: self._copy_text(mirror_cmd, self.mirror_feedback))
        m_copy_row.pack_start(m_copy, False, False, 0)
        mirror_card.pack_start(m_copy_row, False, False, 0)
        mirror_card.pack_start(
            _make_label(
                f"On Android, open {self.config.mobile_app_name} -> Screen Mirroring, grant capture consent, "
                "and target this computer's LAN IP on UDP port 47212.",
                css_class="bl-muted",
                wrap=True,
            ),
            False,
            False,
            0,
        )
        body.pack_start(mirror_card, False, False, 0)

        cam_dev = video_devs[0] if video_devs else "/dev/video10"
        webcam_cmd = shlex.join(
            MediaStreamBuilders.build_webcam_v4l2_cmd(
                port=47214, device=cam_dev, codec="h264", width=1280, height=720, fps=30
            )
        )
        webcam_card = _make_card("Phone as Webcam (v4l2loopback)")
        webcam_buf = Gtk.TextBuffer()
        webcam_buf.set_text(webcam_cmd)
        webcam_view = Gtk.TextView(buffer=webcam_buf)
        webcam_view.set_editable(False)
        webcam_view.set_wrap_mode(Gtk.WrapMode.CHAR)
        webcam_view.get_style_context().add_class("bl-mono")
        webcam_card.pack_start(webcam_view, False, False, 0)
        w_copy_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        w_copy = Gtk.Button(label="Copy Webcam Command")
        w_copy.connect("clicked", lambda _b: self._copy_text(webcam_cmd, self.mirror_feedback))
        w_copy_row.pack_start(w_copy, False, False, 0)
        webcam_card.pack_start(w_copy_row, False, False, 0)
        webcam_card.pack_start(
            _make_label(
                "Load v4l2loopback (e.g. modprobe v4l2loopback video_nr=10 exclusive_caps=1), "
                f"run the command above, then start Webcam streaming in {self.config.mobile_app_name}.",
                css_class="bl-muted",
                wrap=True,
            ),
            False,
            False,
            0,
        )
        body.pack_start(webcam_card, False, False, 0)
        self.mirror_feedback = _make_label("", css_class="bl-muted")
        body.pack_start(self.mirror_feedback, False, False, 0)
        return _wrap_scrolled(page)

    # -- Page 10: Diagnostics --
    def _build_diagnostics_page(self) -> Gtk.Widget:
        page, body = _page_shell(
            "Diagnostics",
            "Export sanitized logs with credentials, tokens, and SSIDs automatically redacted.",
        )

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        export_btn = Gtk.Button(label="Export Sanitized Diagnostics")
        export_btn.get_style_context().add_class("bl-accent-btn")
        export_btn.connect("clicked", lambda _b: self._do_export_diagnostics())
        toolbar.pack_start(export_btn, False, False, 0)

        save_btn = Gtk.Button(label="Save to File…")
        save_btn.connect("clicked", lambda _b: self._do_save_diagnostics())
        toolbar.pack_start(save_btn, False, False, 0)

        self.diag_feedback = _make_label("", css_class="bl-muted", wrap=True)
        toolbar.pack_end(self.diag_feedback, False, False, 0)
        body.pack_start(toolbar, False, False, 0)

        self.diag_buffer = Gtk.TextBuffer()
        self.diag_view = Gtk.TextView(buffer=self.diag_buffer)
        self.diag_view.set_editable(False)
        self.diag_view.set_monospace(True)
        self.diag_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.diag_view.get_style_context().add_class("bl-mono")
        body.pack_start(_wrap_scrolled(self.diag_view), True, True, 0)
        return page

    # -- Async execution & polling --
    def _run_bg(
        self,
        fn: Callable[[], Any],
        on_ok: Optional[Callable[[Any], None]] = None,
        on_err: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        if self._destroyed:
            return

        def _worker() -> None:
            try:
                res = fn()
            except Exception as exc:
                if on_err is not None and not self._destroyed:
                    GLib.idle_add(self._safe_ui, on_err, exc)
                return
            if on_ok is not None and not self._destroyed:
                GLib.idle_add(self._safe_ui, on_ok, res)

        try:
            self._executor.submit(_worker)
        except RuntimeError:
            pass

    def _safe_ui(self, callback: Callable[[Any], None], value: Any) -> bool:
        if not self._destroyed:
            callback(value)
        return False

    def _on_poll_tick(self) -> bool:
        if self._destroyed:
            return False
        if not self._poll_in_flight:
            self.refresh_all()
        return True

    def refresh_all(self) -> None:
        if self._destroyed or self._poll_in_flight:
            return
        self._poll_in_flight = True
        selected_thread_id = self._selected_thread_id

        def _fetch() -> Dict[str, Any]:
            status = self.client.status()
            pair = self.client.pair_info()
            notifs = self.client.notifications(limit=100)
            msgs = self.client.messages(thread_id=selected_thread_id, limit=100)
            calls = self.client.calls(limit=100)
            files = self.client.list_files("")
            return {
                "status": status,
                "pair": pair,
                "notifications": notifs,
                "messages": msgs,
                "calls": calls,
                "files": files,
            }

        def _done(snapshot: Dict[str, Any]) -> None:
            self._poll_in_flight = False
            self._set_online(True)
            self._apply_snapshot(snapshot)

        def _fail(exc: Exception) -> None:
            self._poll_in_flight = False
            if isinstance(exc, DaemonNotRunningError):
                self._set_online(False, str(exc))
            else:
                self.sidebar_status.set_text(f"IPC warning: {exc}")

        self._run_bg(_fetch, _done, _fail)

    def _set_online(self, online: bool, detail: str = "") -> None:
        self._daemon_online = online
        if online:
            self.offline_banner.hide()
        else:
            msg = "Daemon offline — start bridgelink-daemon to enable live sync."
            if detail:
                msg = f"Daemon offline — {detail}"
            self.offline_label.set_text(msg)
            self.offline_banner.show()
            self.sidebar_status.set_text("Daemon offline")
            self._set_badge("Offline", "bl-badge-offline")
            self.ov_peer_title.set_text("Daemon offline")
            self.ov_peer_meta.set_text("Start bridgelink-daemon or systemctl --user start bridgelink-daemon.service")
            self.ov_battery_val.set_text("—")
            self.ov_wifi_val.set_text("—")
            self.ov_ringer_val.set_text("—")
            self.ov_daemon_val.set_text("—")

    def _set_badge(self, text: str, css_class: str) -> None:
        ctx = self.ov_badge.get_style_context()
        for cls in ("bl-badge-online", "bl-badge-waiting", "bl-badge-offline"):
            ctx.remove_class(cls)
        ctx.add_class(css_class)
        self.ov_badge.set_text(text)

    def _apply_snapshot(self, snap: Dict[str, Any]) -> None:
        status = snap.get("status") or {}
        pair = snap.get("pair") or {}
        self._last_status = status
        self._last_pair_info = pair

        # Overview
        sessions = status.get("sessions") or []
        trusted = status.get("trusted_peers") or []
        dev_statuses = status.get("device_statuses") or {}
        self.ov_daemon_val.set_text(f"{status.get('host', '—')}:{status.get('port', '—')}")

        if sessions:
            s = sessions[-1]
            self._active_peer_id = s.get("peer_device_id")
            self.ov_peer_title.set_text(str(s.get("peer_name") or "Paired Device"))
            self.ov_peer_meta.set_text(
                f"{s.get('peer_os', '?')} • {s.get('peer_addr', '?')} • SAS {s.get('sas_code', '—')}"
            )
            self._set_badge("Connected", "bl-badge-online")
            self.sidebar_status.set_text(f"Connected: {s.get('peer_name', 'Device')}")
        elif trusted:
            p = trusted[0]
            self._active_peer_id = p.get("device_id")
            self.ov_peer_title.set_text(str(p.get("display_name") or "Paired Device"))
            self.ov_peer_meta.set_text(f"{p.get('os_family', '?')} • Paired, awaiting connection")
            self._set_badge("Waiting", "bl-badge-waiting")
            self.sidebar_status.set_text("Paired (disconnected)")
        else:
            self._active_peer_id = None
            self.ov_peer_title.set_text("No phone paired")
            self.ov_peer_meta.set_text(
                f"Open Pair Phone to connect an Android device running {self.config.mobile_app_name}."
            )
            self._set_badge("Ready to pair", "bl-badge-waiting")
            self.sidebar_status.set_text("Daemon online (unpaired)")

        st_peer = dev_statuses.get(self._active_peer_id or "", {})
        batt = st_peer.get("battery_pct")
        if batt is None:
            batt = st_peer.get("battery")
        if batt is not None:
            charging = " (charging)" if st_peer.get("charging") else ""
            self.ov_battery_val.set_text(f"{batt}%{charging}")
        else:
            self.ov_battery_val.set_text("—")

        wifi = st_peer.get("wifi_connected")
        if wifi is None:
            wifi_text = str(st_peer.get("network") or "—")
        else:
            wifi_text = "Connected" if wifi else "Off"
        self.ov_wifi_val.set_text(wifi_text)

        dnd = st_peer.get("dnd")
        ringer = st_peer.get("ringer_mode")
        if dnd:
            self.ov_ringer_val.set_text("DND On")
        elif ringer:
            self.ov_ringer_val.set_text(str(ringer).title())
        else:
            self.ov_ringer_val.set_text("—")

        ring_state = status.get("ring_state") or {}
        self.media_ring_state.set_text("Ringing" if ring_state.get("ringing") else "Idle")

        # Pair Phone
        self.pair_pin_label.set_text(str(pair.get("pin") or "------"))
        self.pair_uri_entry.set_text(str(pair.get("pairing_uri") or ""))
        endpoints = pair.get("endpoints") or []
        self.pair_endpoints_label.set_text(
            "LAN endpoints: " + (", ".join(endpoints) if endpoints else "none detected")
        )

        # Notifications
        self._render_notifications(snap.get("notifications") or {})

        # Messages
        self._render_messages(snap.get("messages") or {})

        # Calls
        self._render_calls(snap.get("calls") or {})

        # Files
        self._render_files(snap.get("files") or {})

    def _clear_children(self, container: Gtk.Container) -> None:
        for child in list(container.get_children()):
            container.remove(child)

    def _render_notifications(self, data: Dict[str, Any]) -> None:
        self._clear_children(self.notif_list_box)
        items = [
            n
            for n in (data.get("notifications") or [])
            if str(n.get("id", "")) not in self._dismissed_notif_ids
        ]
        self.notif_count_label.set_text(f"{len(items)} notification{'s' if len(items) != 1 else ''}")
        if not items:
            self.notif_list_box.pack_start(
                _make_label("No notifications to display.", css_class="bl-muted"),
                False,
                False,
                4,
            )
            self.notif_list_box.show_all()
            return
        for n in items:
            nid = str(n.get("id", ""))
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.get_style_context().add_class("bl-notif-row")
            text_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            app_name = n.get("app_name") or n.get("package_id") or "App"
            hdr = f"{app_name}  •  {_fmt_ts(n.get('timestamp_ms'))}"
            text_col.pack_start(_make_label(hdr, css_class="bl-metric-label"), False, False, 0)
            if n.get("title"):
                text_col.pack_start(_make_label(str(n["title"]), css_class="bl-card-title", wrap=True), False, False, 0)
            if n.get("body"):
                text_col.pack_start(_make_label(str(n["body"]), wrap=True), False, False, 0)
            row.pack_start(text_col, True, True, 0)

            dismiss_btn = Gtk.Button(label="Dismiss")
            dismiss_btn.connect("clicked", lambda _b, x=nid: self._dismiss_notification(x))
            row.pack_end(dismiss_btn, False, False, 0)
            self.notif_list_box.pack_start(row, False, False, 0)
        self.notif_list_box.show_all()

    def _dismiss_notification(self, notif_id: str) -> None:
        if notif_id:
            self._dismissed_notif_ids.add(notif_id)
        self.refresh_all()

    def _restore_dismissed_notifications(self) -> None:
        self._dismissed_notif_ids.clear()
        self.refresh_all()

    def _render_messages(self, data: Dict[str, Any]) -> None:
        convs = data.get("conversations") or []
        msgs = data.get("messages") or []

        self._clear_children(self.thread_list)
        selected_row: Optional[Gtk.ListBoxRow] = None
        for c in convs:
            tid = str(c.get("thread_id", ""))
            row = Gtk.ListBoxRow()
            row.thread_id = tid  # type: ignore[attr-defined]
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            box.set_margin_start(8)
            box.set_margin_end(8)
            box.set_margin_top(6)
            box.set_margin_bottom(6)
            box.pack_start(_make_label(str(c.get("title") or tid), css_class="bl-card-title"), False, False, 0)
            box.pack_start(_make_label(str(c.get("snippet") or ""), css_class="bl-muted", wrap=True), False, False, 0)
            row.add(box)
            self.thread_list.add(row)
            if tid == self._selected_thread_id:
                selected_row = row
        self.thread_list.show_all()
        if selected_row is not None:
            self.thread_list.select_row(selected_row)

        self._clear_children(self.msg_list_box)
        if not msgs:
            placeholder = (
                "No messages in this thread yet."
                if self._selected_thread_id
                else "Select a conversation thread or send a new SMS below."
            )
            self.msg_list_box.pack_start(_make_label(placeholder, css_class="bl-muted"), False, False, 4)
        else:
            for m in msgs:
                is_out = m.get("direction") == "out"
                outer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
                bubble = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                bubble.get_style_context().add_class("bl-msg-out" if is_out else "bl-msg-in")
                bubble.pack_start(_make_label(str(m.get("body", "")), wrap=True, selectable=True), False, False, 0)
                meta = f"{_fmt_ts(m.get('ts_ms'))} • {m.get('status', '')}"
                bubble.pack_start(_make_label(meta, css_class="bl-metric-label"), False, False, 0)
                if is_out:
                    outer.pack_end(bubble, False, False, 0)
                else:
                    outer.pack_start(bubble, False, False, 0)
                self.msg_list_box.pack_start(outer, False, False, 0)
        self.msg_list_box.show_all()

    def _on_thread_selected(self, _listbox: Gtk.ListBox, row: Optional[Gtk.ListBoxRow]) -> None:
        if row is None:
            return
        tid = getattr(row, "thread_id", None)
        if not tid or tid == self._selected_thread_id:
            return
        self._selected_thread_id = tid
        self.msg_thread_header.set_text(f"Thread: {tid}")
        if not self.sms_to_entry.get_text().strip():
            self.sms_to_entry.set_text(tid)
        self._run_bg(
            lambda: self.client.messages(thread_id=tid, limit=100),
            lambda d: self._render_messages(d),
            lambda e: self.sms_feedback.set_text(str(e)),
        )

    def _render_calls(self, data: Dict[str, Any]) -> None:
        self.calls_store.clear()
        for c in data.get("calls") or []:
            self.calls_store.append(
                [
                    _fmt_ts(c.get("started_ms")),
                    str(c.get("direction") or "—"),
                    str(c.get("contact_name") or "—"),
                    str(c.get("remote_number") or "—"),
                    f"{int(c.get('duration_sec', 0))}s",
                ]
            )

    def _render_files(self, data: Dict[str, Any]) -> None:
        self.files_store.clear()
        entries = data.get("entries") or []
        self.files_path_label.set_text(f"Shared root • {len(entries)} item{'s' if len(entries) != 1 else ''}")
        for e in entries:
            kind = "Folder" if e.get("is_dir") else str(e.get("mime_type") or "File")
            size = "—" if e.get("is_dir") else _fmt_size(e.get("size_bytes", 0))
            self.files_store.append(
                [
                    str(e.get("relative_path") or e.get("name") or "—"),
                    kind,
                    size,
                    _fmt_ts(e.get("modified_ms")),
                ]
            )

    # -- Actions --
    def _copy_text(self, text: str, feedback: Gtk.Label) -> None:
        if not text:
            feedback.set_text("Nothing to copy.")
            return
        try:
            cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            cb.set_text(text, -1)
            cb.store()
            feedback.set_text("Copied to clipboard.")
        except Exception as exc:
            feedback.set_text(f"Copy failed: {exc}")

    def _do_ring(self, action: str) -> None:
        def _ok(res: Dict[str, Any]) -> None:
            state = "Ringing" if res.get("ringing") else "Idle"
            fwd = "sent to phone" if res.get("forwarded") else "recorded locally (no live phone session)"
            self.ov_feedback.set_text(f"Ring state: {state} ({fwd}).")
            self.media_ring_state.set_text(state)

        self._run_bg(
            lambda: self.client.ring(action=action),
            _ok,
            lambda e: self.ov_feedback.set_text(f"Ring failed: {e}"),
        )

    def _do_reconnect(self) -> None:
        self.ov_feedback.set_text("Refreshing daemon & peer state…")
        self.refresh_all()

    def _do_unpair(self) -> None:
        peer_id = self._active_peer_id
        if not peer_id:
            self.ov_feedback.set_text("No paired device to unpair.")
            return

        def _ok(res: Dict[str, Any]) -> None:
            self.ov_feedback.set_text(f"Unpaired {res.get('device_id')}.")
            self._selected_thread_id = None
            self.refresh_all()

        self._run_bg(
            lambda: self.client.unpair(peer_id),
            _ok,
            lambda e: self.ov_feedback.set_text(f"Unpair failed: {e}"),
        )

    def _do_new_pin(self) -> None:
        def _ok(pair: Dict[str, Any]) -> None:
            self._last_pair_info = pair
            self.pair_pin_label.set_text(str(pair.get("pin") or "------"))
            self.pair_uri_entry.set_text(str(pair.get("pairing_uri") or ""))
            endpoints = pair.get("endpoints") or []
            self.pair_endpoints_label.set_text(
                "LAN endpoints: " + (", ".join(endpoints) if endpoints else "none detected")
            )
            self.pair_feedback.set_text("Generated a fresh pairing PIN and QR token.")

        self._run_bg(
            self.client.new_pin,
            _ok,
            lambda e: self.pair_feedback.set_text(f"Failed to rotate PIN: {e}"),
        )

    def _do_send_sms(self) -> None:
        to = self.sms_to_entry.get_text().strip()
        body = self.sms_body_entry.get_text().strip()
        if not to or not body:
            self.sms_feedback.set_text("Enter both recipient and message body.")
            return
        self._selected_thread_id = to

        def _ok(res: Dict[str, Any]) -> None:
            self.sms_body_entry.set_text("")
            fwd = "forwarded to phone" if res.get("forwarded") else "queued locally"
            self.sms_feedback.set_text(f"Message {res.get('msg_id', '')} {fwd}.")
            self.refresh_all()

        self._run_bg(
            lambda: self.client.send_sms(to=to, body=body, thread_id=to),
            _ok,
            lambda e: self.sms_feedback.set_text(f"Send failed: {e}"),
        )

    def _do_call_action(self, action: str) -> None:
        number = self.dialer_entry.get_text().strip()
        if action == "dial":
            if not number:
                self.call_feedback.set_text("Enter a phone number to dial.")
                return
            self.call_feedback.set_text(
                f"Prepared call to {number}. Direct call-control IPC is not active on this daemon build."
            )
        else:
            self.call_feedback.set_text(
                "Hangup requested. Use your paired phone to end the call when direct call-control IPC is unavailable."
            )

    def _open_shared_folder(self) -> None:
        share_dir = self.config.data_dir() / "shared_files"
        share_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if shutil.which("xdg-open"):
            try:
                subprocess.Popen(
                    ["xdg-open", str(share_dir)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                self.files_feedback.set_text(f"Opened {share_dir}")
            except Exception as exc:
                self.files_feedback.set_text(f"Failed to open folder: {exc}")
        else:
            self.files_feedback.set_text(f"Shared folder path: {share_dir}")

    def _do_clipboard_push(self) -> None:
        text = self.clip_entry.get_text()
        if not text:
            self.clip_feedback.set_text("Enter text to push.")
            return

        def _ok(res: Dict[str, Any]) -> None:
            fwd = "forwarded to phone" if res.get("forwarded") else "accepted (no active phone session)"
            self.clip_feedback.set_text(f"Clipboard update {fwd}.")

        self._run_bg(
            lambda: self.client.clipboard_push(text),
            _ok,
            lambda e: self.clip_feedback.set_text(f"Push failed: {e}"),
        )

    def _do_share_url(self) -> None:
        uri = self.url_entry.get_text().strip()
        title = self.url_title_entry.get_text().strip()
        if not uri:
            self.url_feedback.set_text("Enter a URL to share.")
            return

        def _ok(res: Dict[str, Any]) -> None:
            self._recent_urls.insert(0, {"uri": uri, "title": title})
            self._recent_urls = self._recent_urls[:10]
            self._render_recent_urls()
            self.url_entry.set_text("")
            self.url_title_entry.set_text("")
            fwd = "forwarded to phone" if res.get("forwarded") else "saved locally"
            self.url_feedback.set_text(f"URL {fwd}.")

        self._run_bg(
            lambda: self.client.share_url(uri=uri, title=title),
            _ok,
            lambda e: self.url_feedback.set_text(f"Share failed: {e}"),
        )

    def _render_recent_urls(self) -> None:
        self._clear_children(self.recent_urls_box)
        if not self._recent_urls:
            self.recent_urls_box.pack_start(
                _make_label("No URLs shared yet.", css_class="bl-muted"), False, False, 0
            )
        else:
            for item in self._recent_urls:
                label = f"{item['title']} — {item['uri']}" if item["title"] else item["uri"]
                self.recent_urls_box.pack_start(
                    _make_label(label, css_class="bl-mono", wrap=True, selectable=True),
                    False,
                    False,
                    0,
                )
        self.recent_urls_box.show_all()

    def _do_media_cmd(self, action: str) -> None:
        def _run() -> Dict[str, Any]:
            res = self.media_adapter.command(action)
            st = self.media_adapter.get_status()
            return {"res": res, "status": st}

        def _ok(data: Dict[str, Any]) -> None:
            res = data["res"]
            st = data["status"]
            if res.get("ok"):
                title = st.get("title") or ""
                artist = st.get("artist") or ""
                extra = f" — {artist}: {title}" if (artist or title) else ""
                self.media_status_label.set_text(f"Status: {st.get('status', 'ok')}{extra}")
            else:
                self.media_status_label.set_text(f"Media control unavailable ({res.get('error', 'unknown')}).")

        self._run_bg(_run, _ok, lambda e: self.media_status_label.set_text(str(e)))

    def _on_dnd_toggled(self, btn: Gtk.ToggleButton) -> None:
        self._dnd_enabled = btn.get_active()
        state = "On" if self._dnd_enabled else "Off"
        self.dnd_feedback.set_text(
            f"Local alert suppression state: {state} (remote phone DND requires active control channel)."
        )

    def _do_export_diagnostics(self) -> None:
        self.diag_feedback.set_text("Exporting…")

        def _ok(res: Dict[str, Any]) -> None:
            text = str(res.get("sanitized_log", ""))
            self._diagnostics_text = text
            self.diag_buffer.set_text(text)
            self.diag_feedback.set_text(f"Exported {len(text)} sanitized characters.")

        self._run_bg(
            self.client.export_diagnostics,
            _ok,
            lambda e: self.diag_feedback.set_text(f"Export failed: {e}"),
        )

    def _do_save_diagnostics(self) -> None:
        text = self._diagnostics_text or self.diag_buffer.get_text(
            self.diag_buffer.get_start_iter(), self.diag_buffer.get_end_iter(), True
        )
        if not text:
            self.diag_feedback.set_text("Export diagnostics first before saving.")
            return
        dialog = Gtk.FileChooserDialog(
            title="Save Sanitized Diagnostics",
            parent=self,
            action=Gtk.FileChooserAction.SAVE,
        )
        dialog.add_buttons(
            Gtk.STOCK_CANCEL,
            Gtk.ResponseType.CANCEL,
            Gtk.STOCK_SAVE,
            Gtk.ResponseType.ACCEPT,
        )
        dialog.set_do_overwrite_confirmation(True)
        dialog.set_current_name("bridgelink-diagnostics.txt")
        response = dialog.run()
        filename = dialog.get_filename()
        dialog.destroy()
        if response == Gtk.ResponseType.ACCEPT and filename:
            try:
                fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(text)
                    if not text.endswith("\n"):
                        fh.write("\n")
                self.diag_feedback.set_text(f"Saved to {filename}")
            except OSError as exc:
                self.diag_feedback.set_text(f"Save failed: {exc}")

    # -- URI handling --
    def handle_uri(self, uri: str) -> None:
        """Route `bridgelink://`, `tel:`, or `sms:` URIs to the matching page."""
        parsed = urllib.parse.urlparse(uri.strip())
        scheme = parsed.scheme.lower()
        if scheme == "tel":
            number = urllib.parse.unquote(parsed.path or parsed.netloc)
            self.dialer_entry.set_text(number)
            self.select_page("calls")
        elif scheme == "sms":
            recipient = urllib.parse.unquote(parsed.path or parsed.netloc)
            qs = urllib.parse.parse_qs(parsed.query)
            self.sms_to_entry.set_text(recipient)
            if "body" in qs and qs["body"]:
                self.sms_body_entry.set_text(qs["body"][0])
            self.select_page("messages")
        elif scheme == "bridgelink":
            target = (parsed.netloc or parsed.path.strip("/")).lower()
            if target in ("pair",):
                self.select_page("pair")
            elif target in ("notifications", "notifs"):
                self.select_page("notifications")
            elif target in ("messages", "sms"):
                self.select_page("messages")
            elif target in ("calls",):
                self.select_page("calls")
            elif target in ("files", "photos"):
                self.select_page("files")
            elif target in ("clipboard", "links"):
                self.select_page("clipboard")
            elif target in ("media",):
                self.select_page("media")
            elif target in ("mirror", "webcam"):
                self.select_page("mirror")
            elif target in ("diagnostics", "settings"):
                self.select_page("diagnostics")
            else:
                self.select_page("overview")

    def _on_destroy(self, *_args: Any) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        if self._destroyed:
            return
        self._destroyed = True
        if self._poll_timer_id is not None:
            try:
                GLib.source_remove(self._poll_timer_id)
            except Exception:
                pass
            self._poll_timer_id = None
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


def run_desktop_app(
    runtime_dir: str | Path | None = None,
    initial_uri: Optional[str] = None,
) -> int:
    """Launch the GTK3 desktop window main loop."""
    if not can_init_gtk():
        return 1
    GLib.set_prgname(load_brand_config().desktop_app_id)
    win = BridgeLinkWindow(runtime_dir=runtime_dir, initial_uri=initial_uri, poll_enabled=True)
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()
    return 0
