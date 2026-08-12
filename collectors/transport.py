"""Crash-safe capture queue. One sender per source and enrollment."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import threading
import time
from urllib.parse import urlsplit
import uuid

from cryptography.fernet import Fernet
import requests


class Sender:
    def __init__(self, source, *, background=True):
        self.source = source
        self.api = os.getenv("THAP_API_URL", "http://localhost:8000").rstrip("/")
        parsed = urlsplit(self.api)
        if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in ("localhost", "::1", "127.0.0.1")):
            raise ValueError("Remote collectors require HTTPS")
        key = os.environ["THAP_INGEST_KEY"]
        if not key:
            raise ValueError("Missing ingestion credential")
        self.http = requests.Session()
        self.http.headers["X-Ingest-Key"] = key
        root = Path(os.environ.get("THAP_SPOOL", Path(__file__).resolve().parents[1] / ".spool"))
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        identity = hashlib.sha256((self.api + key).encode()).hexdigest()[:16]
        self.path = root / f"{source}-{identity}.sqlite"
        self.cipher = Fernet(base64.urlsafe_b64encode(hashlib.sha256(("spool-v1:" + key).encode()).digest()))
        self.db = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
        self.lock = threading.Lock()
        with self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB NOT NULL, rejected INTEGER DEFAULT 0)")
            self.db.execute("CREATE TABLE IF NOT EXISTS offsets (name TEXT PRIMARY KEY, position INTEGER)")
        self.enabled = True
        self.next_beat = self.next_control = 0
        self.batch = 32
        self.stop = threading.Event()
        if background:
            threading.Thread(target=self._loop, daemon=True).start()

    def offset(self, name):
        with self.lock:
            result = self.db.execute("SELECT position FROM offsets WHERE name=?", (name,)).fetchone()
        return result[0] if result else None

    def save(self, events, checkpoint=None):
        rows = []
        for event in events:
            if event is None or not self.enabled:
                continue
            data = dict(event)
            data.setdefault("original_timestamp", datetime.now(timezone.utc).isoformat())
            data.setdefault("capture_id", str(uuid.uuid4()))
            data.setdefault("source_event_id", data["capture_id"])
            data.setdefault("channel", self.source)
            if os.environ.get("THAP_HOST_ALIAS") and self.source != "syslog":
                data["host_name"] = os.environ["THAP_HOST_ALIAS"]
            rows.append((self.cipher.encrypt(json.dumps(data).encode()),))
        with self.lock, self.db:
            self.db.executemany("INSERT INTO queue(payload) VALUES (?)", rows)
            if checkpoint:
                self.db.execute("INSERT OR REPLACE INTO offsets VALUES (?,?)", checkpoint)

    def post(self, endpoint, data):
        response = self.http.post(self.api + "/api/events/" + endpoint, json=data, timeout=(2, 5), allow_redirects=False)
        if response.status_code != 200:
            raise requests.HTTPError(response=response)
        return response.json()

    def flush(self):
        if time.monotonic() >= self.next_beat:
            self.enabled = self.post("heartbeat/" + self.source, {})["enabled"]
            self.next_beat = time.monotonic() + 30
            self.next_control = time.monotonic() + 2
        elif self.source == "process_monitor" and time.monotonic() >= self.next_control:
            self.next_control = time.monotonic() + 2
            response = self.http.get(self.api + "/api/events/control/" + self.source,
                                     timeout=(2, 5), allow_redirects=False)
            if response.status_code == 200:
                self.enabled = response.json()["enabled"]
        if not self.enabled:
            return False
        with self.lock:
            rows = self.db.execute("SELECT id,payload FROM queue WHERE rejected=0 ORDER BY id LIMIT ?", (self.batch,)).fetchall()
        if not rows:
            return False
        try:
            result = self.post("ingest-batch", [json.loads(self.cipher.decrypt(blob)) for _, blob in rows])
            if result.get("accepted") != len(rows):
                return False
        except requests.HTTPError as exc:
            if exc.response.status_code not in (413, 422):
                raise
            if len(rows) > 1:
                self.batch = 1
                return True
            with self.lock, self.db:
                self.db.execute("UPDATE queue SET rejected=1 WHERE id=?", (rows[0][0],))
            logging.error("Quarantined invalid local record %d", rows[0][0])
            return True
        with self.lock, self.db:
            self.db.execute("DELETE FROM queue WHERE rejected=0 AND id<=?", (rows[-1][0],))
        self.batch = 32
        return True

    def _loop(self):
        while not self.stop.is_set():
            try:
                if not self.flush():
                    self.stop.wait(.35)
            except Exception as exc:
                logging.warning("Delivery deferred (%s)", type(exc).__name__)
                self.stop.wait(2)
