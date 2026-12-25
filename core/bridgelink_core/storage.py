"""Per-device isolated encrypted SQLite storage and paired trust store."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .crypto import b64d, b64e, open_blob, seal_blob

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  os_family TEXT NOT NULL,
  os_version TEXT,
  app_version TEXT,
  hardware_model TEXT,
  public_key BLOB NOT NULL,
  paired_at_ms INTEGER NOT NULL,
  last_seen_ms INTEGER,
  is_selected INTEGER DEFAULT 0,
  capabilities_json TEXT NOT NULL,
  consent_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  package_id TEXT NOT NULL,
  app_name TEXT,
  title_enc BLOB,
  body_enc BLOB,
  sub_text TEXT,
  group_key TEXT,
  timestamp_ms INTEGER NOT NULL,
  is_ongoing INTEGER DEFAULT 0,
  priority INTEGER DEFAULT 0,
  actions_json TEXT,
  inline_reply_key TEXT,
  is_dismissed INTEGER DEFAULT 0,
  synced_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notif_ts ON notifications(timestamp_ms DESC);
CREATE INDEX IF NOT EXISTS idx_notif_pkg ON notifications(package_id);

CREATE TABLE IF NOT EXISTS conversations (
  thread_id TEXT PRIMARY KEY,
  transport TEXT NOT NULL,
  title TEXT,
  snippet_enc BLOB,
  unread_count INTEGER DEFAULT 0,
  last_message_ms INTEGER,
  is_pinned INTEGER DEFAULT 0,
  is_muted INTEGER DEFAULT 0,
  is_hidden INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages (
  msg_id TEXT PRIMARY KEY,
  client_idempotency_id TEXT UNIQUE,
  thread_id TEXT NOT NULL,
  sender_address TEXT,
  direction TEXT NOT NULL,
  transport TEXT NOT NULL,
  body_enc BLOB,
  status TEXT NOT NULL,
  timestamp_ms INTEGER NOT NULL,
  FOREIGN KEY (thread_id) REFERENCES conversations(thread_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_msg_thread_ts ON messages(thread_id, timestamp_ms DESC);

CREATE TABLE IF NOT EXISTS call_history (
  call_id TEXT PRIMARY KEY,
  remote_number TEXT NOT NULL,
  contact_id TEXT,
  contact_name TEXT,
  direction TEXT NOT NULL,
  started_ms INTEGER NOT NULL,
  duration_sec INTEGER DEFAULT 0,
  is_read INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_calls_started ON call_history(started_ms DESC);

CREATE TABLE IF NOT EXISTS contacts (
  contact_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  phones_json TEXT,
  emails_json TEXT,
  avatar_hash TEXT,
  is_starred INTEGER DEFAULT 0,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS media_items (
  media_id TEXT PRIMARY KEY,
  media_type TEXT NOT NULL,
  display_name TEXT,
  mime_type TEXT,
  size_bytes INTEGER,
  width INTEGER,
  height INTEGER,
  duration_ms INTEGER,
  created_ms INTEGER,
  modified_ms INTEGER,
  thumb_blob_path TEXT,
  full_blob_path TEXT,
  is_favorite INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_media_created ON media_items(created_ms DESC);

CREATE TABLE IF NOT EXISTS shared_uris (
  uri_id TEXT PRIMARY KEY,
  uri TEXT NOT NULL,
  title TEXT,
  source_app_id TEXT,
  direction TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  opened_ms INTEGER
);

CREATE TABLE IF NOT EXISTS transfer_queue (
  transfer_id TEXT PRIMARY KEY,
  direction TEXT NOT NULL,
  filename TEXT NOT NULL,
  mime_type TEXT,
  total_bytes INTEGER NOT NULL,
  transferred_bytes INTEGER DEFAULT 0,
  local_path TEXT,
  remote_ref TEXT,
  sha256 TEXT,
  state TEXT NOT NULL,
  error_code TEXT,
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_state (
  namespace TEXT PRIMARY KEY,
  cursor TEXT,
  updated_at_ms INTEGER NOT NULL
);
"""

RowListener = Callable[[str, str, str, List[str]], None]


class DeviceStore:
    """Per-device encrypted SQLite data store with row-update notifications."""

    def __init__(
        self,
        db_path: str | Path,
        device_id: str,
        encryption_key: bytes,
        in_memory: bool = False,
    ) -> None:
        if len(encryption_key) != 32:
            raise ValueError("Encryption key must be 32 bytes")
        self.device_id = device_id
        self._key = encryption_key
        self._in_memory = in_memory
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._listeners: List[RowListener] = []
        if in_memory:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def add_listener(self, fn: RowListener) -> None:
        with self._lock:
            self._listeners.append(fn)

    def _emit(self, table: str, op: str, row_ids: List[str]) -> None:
        for fn in list(self._listeners):
            try:
                fn(table, self.device_id, op, row_ids)
            except Exception:
                pass

    def _enc(self, value: str | None) -> bytes | None:
        if value is None:
            return None
        return seal_blob(self._key, value.encode("utf-8"), aad=self.device_id.encode("utf-8"))

    def _dec(self, blob: bytes | None) -> str:
        if blob is None:
            return ""
        return open_blob(self._key, bytes(blob), aad=self.device_id.encode("utf-8")).decode("utf-8")

    # -- Notifications --
    def upsert_notification(self, notif: Dict[str, Any]) -> None:
        now_ms = int(time.time() * 1000)
        nid = str(notif["id"])
        with self._lock:
            self._conn.execute(
                """INSERT INTO notifications
                   (id, package_id, app_name, title_enc, body_enc, sub_text, group_key,
                    timestamp_ms, is_ongoing, priority, actions_json, inline_reply_key,
                    is_dismissed, synced_at_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                     title_enc=excluded.title_enc,
                     body_enc=excluded.body_enc,
                     timestamp_ms=excluded.timestamp_ms,
                     is_dismissed=excluded.is_dismissed,
                     synced_at_ms=excluded.synced_at_ms""",
                (
                    nid,
                    str(notif.get("package_id", "")),
                    str(notif.get("app_name", "")),
                    self._enc(str(notif.get("title", ""))),
                    self._enc(str(notif.get("body", ""))),
                    str(notif.get("sub_text", "")),
                    str(notif.get("group_key", "")),
                    int(notif.get("timestamp_ms", now_ms)),
                    1 if notif.get("is_ongoing") else 0,
                    int(notif.get("priority", 0)),
                    json.dumps(notif.get("actions", [])),
                    str(notif.get("inline_reply_key", "")),
                    1 if notif.get("is_dismissed") else 0,
                    now_ms,
                ),
            )
            self._conn.commit()
        self._emit("notifications", "upsert", [nid])

    def list_notifications(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM notifications WHERE is_dismissed=0 ORDER BY timestamp_ms DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "id": r["id"],
                    "package_id": r["package_id"],
                    "app_name": r["app_name"],
                    "title": self._dec(r["title_enc"]),
                    "body": self._dec(r["body_enc"]),
                    "timestamp_ms": r["timestamp_ms"],
                    "priority": r["priority"],
                    "actions": json.loads(r["actions_json"] or "[]"),
                    "inline_reply_key": r["inline_reply_key"],
                }
            )
        return out

    def dismiss_notification(self, notif_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE notifications SET is_dismissed=1 WHERE id=?", (notif_id,))
            self._conn.commit()
        self._emit("notifications", "update", [notif_id])

    # -- Messages --
    def upsert_message(self, msg: Dict[str, Any]) -> None:
        now_ms = int(time.time() * 1000)
        thread_id = str(msg["thread_id"])
        msg_id = str(msg["msg_id"])
        body = str(msg.get("body", ""))
        ts = int(msg.get("ts_ms", now_ms))
        transport = str(msg.get("transport", "sms"))
        with self._lock:
            self._conn.execute(
                """INSERT INTO conversations (thread_id, transport, title, snippet_enc, last_message_ms)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(thread_id) DO UPDATE SET
                     snippet_enc=excluded.snippet_enc,
                     last_message_ms=MAX(COALESCE(last_message_ms,0), excluded.last_message_ms)""",
                (thread_id, transport, str(msg.get("thread_title") or msg.get("sender") or thread_id), self._enc(body[:140]), ts),
            )
            self._conn.execute(
                """INSERT INTO messages
                   (msg_id, client_idempotency_id, thread_id, sender_address, direction,
                    transport, body_enc, status, timestamp_ms)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(msg_id) DO UPDATE SET
                     status=excluded.status,
                     body_enc=excluded.body_enc""",
                (
                    msg_id,
                    msg.get("client_idempotency_id"),
                    thread_id,
                    str(msg.get("sender", "")),
                    str(msg.get("direction", "in")),
                    transport,
                    self._enc(body),
                    str(msg.get("status", "delivered")),
                    ts,
                ),
            )
            self._conn.commit()
        self._emit("messages", "upsert", [msg_id])

    def list_conversations(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM conversations WHERE is_hidden=0 ORDER BY is_pinned DESC, last_message_ms DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "thread_id": r["thread_id"],
                "transport": r["transport"],
                "title": r["title"],
                "snippet": self._dec(r["snippet_enc"]),
                "unread_count": r["unread_count"],
                "last_message_ms": r["last_message_ms"],
                "is_pinned": bool(r["is_pinned"]),
                "is_muted": bool(r["is_muted"]),
            }
            for r in rows
        ]

    def list_messages(self, thread_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM messages WHERE thread_id=? ORDER BY timestamp_ms ASC LIMIT ?",
                (thread_id, limit),
            ).fetchall()
        return [
            {
                "msg_id": r["msg_id"],
                "thread_id": r["thread_id"],
                "sender": r["sender_address"],
                "direction": r["direction"],
                "transport": r["transport"],
                "body": self._dec(r["body_enc"]),
                "status": r["status"],
                "ts_ms": r["timestamp_ms"],
            }
            for r in rows
        ]

    # -- Calls --
    def upsert_call(self, call: Dict[str, Any]) -> None:
        cid = str(call["call_id"])
        with self._lock:
            self._conn.execute(
                """INSERT INTO call_history
                   (call_id, remote_number, contact_id, contact_name, direction, started_ms, duration_sec, is_read)
                   VALUES (?,?,?,?,?,?,?,?)
                   ON CONFLICT(call_id) DO UPDATE SET
                     duration_sec=excluded.duration_sec,
                     is_read=excluded.is_read""",
                (
                    cid,
                    str(call.get("remote_number", "")),
                    call.get("contact_id"),
                    call.get("contact_name", ""),
                    str(call.get("direction", "incoming")),
                    int(call.get("started_ms", int(time.time() * 1000))),
                    int(call.get("duration_sec", 0)),
                    1 if call.get("is_read") else 0,
                ),
            )
            self._conn.commit()
        self._emit("call_history", "upsert", [cid])

    def list_calls(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM call_history ORDER BY started_ms DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # -- Shared URIs & Transfers --
    def add_shared_uri(self, uri_id: str, uri: str, title: str = "", source_app_id: str = "", direction: str = "in") -> None:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO shared_uris (uri_id, uri, title, source_app_id, direction, created_ms)
                   VALUES (?,?,?,?,?,?)""",
                (uri_id, uri, title, source_app_id, direction, now_ms),
            )
            self._conn.commit()
        self._emit("shared_uris", "upsert", [uri_id])

    def list_shared_uris(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM shared_uris ORDER BY created_ms DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def upsert_transfer(self, tr: Dict[str, Any]) -> None:
        now_ms = int(time.time() * 1000)
        tid = str(tr["transfer_id"])
        with self._lock:
            self._conn.execute(
                """INSERT INTO transfer_queue
                   (transfer_id, direction, filename, mime_type, total_bytes, transferred_bytes,
                    local_path, remote_ref, sha256, state, error_code, created_ms, updated_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(transfer_id) DO UPDATE SET
                     transferred_bytes=excluded.transferred_bytes,
                     state=excluded.state,
                     error_code=excluded.error_code,
                     updated_ms=excluded.updated_ms""",
                (
                    tid,
                    str(tr.get("direction", "receive")),
                    str(tr.get("filename", "")),
                    tr.get("mime_type", "application/octet-stream"),
                    int(tr.get("total_bytes", 0)),
                    int(tr.get("transferred_bytes", 0)),
                    tr.get("local_path"),
                    tr.get("remote_ref"),
                    tr.get("sha256"),
                    str(tr.get("state", "queued")),
                    tr.get("error_code"),
                    int(tr.get("created_ms", now_ms)),
                    now_ms,
                ),
            )
            self._conn.commit()
        self._emit("transfer_queue", "upsert", [tid])

    def list_transfers(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM transfer_queue ORDER BY updated_ms DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def wipe(self) -> None:
        """Close and delete the per-device DB directory securely."""
        self.close()
        if not self._in_memory and self.db_path.parent.exists():
            shutil.rmtree(self.db_path.parent, ignore_errors=True)


class TrustStore:
    """Persists paired device public keys and local identity metadata (0600)."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._path = self.data_dir / "trusted_peers.json"
        self._lock = threading.Lock()
        self._peers: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if self._path.is_file():
            try:
                self._peers = json.loads(self._path.read_text(encoding="utf-8"))
            except Exception:
                self._peers = {}

    def _save(self) -> None:
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._peers, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(self._path)

    def add_peer(self, device_id: str, display_name: str, os_family: str, spki_der: bytes) -> None:
        with self._lock:
            self._peers[device_id] = {
                "device_id": device_id,
                "display_name": display_name,
                "os_family": os_family,
                "public_key_spki_b64": b64e(spki_der),
                "paired_at_ms": int(time.time() * 1000),
                "last_seen_ms": int(time.time() * 1000),
            }
            self._save()

    def get_peer(self, device_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            p = self._peers.get(device_id)
            return dict(p) if p else None

    def get_peer_spki(self, device_id: str) -> Optional[bytes]:
        p = self.get_peer(device_id)
        if not p:
            return None
        return b64d(p["public_key_spki_b64"])

    def touch_peer(self, device_id: str) -> None:
        with self._lock:
            if device_id in self._peers:
                self._peers[device_id]["last_seen_ms"] = int(time.time() * 1000)
                self._save()

    def remove_peer(self, device_id: str) -> bool:
        with self._lock:
            existed = self._peers.pop(device_id, None) is not None
            if existed:
                self._save()
            return existed

    def list_peers(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._peers.values()]
