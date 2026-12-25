"""Central brand configuration loader — single source of truth."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict


def _find_repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in (here.parent, *here.parents):
        if (parent / "brand_config.json").is_file():
            return parent
    return Path.cwd()


@dataclass(frozen=True)
class BrandConfig:
    raw: Dict[str, Any]

    @property
    def app_name(self) -> str:
        return self.raw["brand"]["app_name"]

    @property
    def short_name(self) -> str:
        return self.raw["brand"]["short_name"]

    @property
    def mobile_app_name(self) -> str:
        return self.raw["brand"]["companion_mobile_name"]

    @property
    def app_slug(self) -> str:
        return self.raw["identifiers"]["app_slug"]

    @property
    def desktop_app_id(self) -> str:
        return self.raw["identifiers"]["desktop_linux_app_id"]

    @property
    def android_package(self) -> str:
        return self.raw["identifiers"]["mobile_android_package"]

    @property
    def daemon_service_name(self) -> str:
        return self.raw["identifiers"]["core_daemon_service_name"]

    @property
    def uri_scheme(self) -> str:
        return self.raw["protocol_and_uris"]["custom_uri_scheme"]

    @property
    def pairing_qr_scheme(self) -> str:
        return self.raw["protocol_and_uris"]["pairing_qr_scheme"]

    @property
    def mdns_service_type(self) -> str:
        return self.raw["protocol_and_uris"]["mdns_service_type"]

    @property
    def alpn_protocol_id(self) -> str:
        return self.raw["protocol_and_uris"]["alpn_protocol_id"]

    @property
    def default_port(self) -> int:
        return int(self.raw["protocol_and_uris"].get("default_port", 47210))

    @property
    def ble_service_uuid(self) -> str:
        return self.raw["protocol_and_uris"]["ble_service_uuid"]

    @property
    def rfcomm_service_uuid(self) -> str:
        return self.raw["protocol_and_uris"]["rfcomm_service_uuid"]

    @property
    def db_filename(self) -> str:
        return self.raw["storage_and_ipc"]["db_filename"]

    @property
    def ipc_socket_name(self) -> str:
        return self.raw["storage_and_ipc"]["ipc_socket_name"]

    @property
    def config_dir_name(self) -> str:
        return self.raw["storage_and_ipc"]["config_dir_name"]

    @property
    def primary_accent_hex(self) -> str:
        return self.raw["theme"]["primary_accent_hex"]

    @property
    def feature_flags(self) -> Dict[str, bool]:
        return dict(self.raw.get("feature_flags_default", {}))

    def data_dir(self, override: str | Path | None = None) -> Path:
        if override is not None:
            p = Path(override)
        elif os.environ.get("BRIDGELINK_DATA_DIR"):
            p = Path(os.environ["BRIDGELINK_DATA_DIR"])
        else:
            xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
            p = Path(xdg) / self.config_dir_name
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
        return p

    def runtime_dir(self, override: str | Path | None = None) -> Path:
        if override is not None:
            p = Path(override)
        elif os.environ.get("BRIDGELINK_RUNTIME_DIR"):
            p = Path(os.environ["BRIDGELINK_RUNTIME_DIR"])
        else:
            xdg = os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/{self.config_dir_name}-{os.getuid()}"
            p = Path(xdg) / self.config_dir_name
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
        return p

    def ipc_socket_path(self, override_dir: str | Path | None = None) -> Path:
        return self.runtime_dir(override_dir) / self.ipc_socket_name


def load_brand_config(path: str | Path | None = None) -> BrandConfig:
    if path is None:
        cfg_path = _find_repo_root() / "brand_config.json"
    else:
        cfg_path = Path(path)
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    return BrandConfig(raw=data)
