#!/usr/bin/env python3
"""
KESCO WFM Shared Sync Server (Zero-Dependency Python 3 Stdlib)
---------------------------------------------------------------
Hosts index.html AND stores the latest uploaded snapshot permanently on disk
so EVERY teammate on your LAN/network sees the complete data and can export
everything until someone with UPLOAD_PASSWORD publishes fresh files.

Quick Start (Windows PowerShell):
    $env:UPLOAD_PASSWORD = "ChooseYourStrongPassword"
    python server.py

Optional env vars:
    PORT=8080
    HOST=0.0.0.0
    ALLOWED_ORIGIN=*       # Set to https://psxlabs.github.io for strict CORS
    MAX_UPLOAD_MB=120
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import socket
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
SNAP_PATH = DATA_DIR / "snapshot.bin"
META_PATH = DATA_DIR / "snapshot_meta.json"
INDEX_PATH = BASE_DIR / "index.html"

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "*")
MAX_UPLOAD_BYTES = int(float(os.environ.get("MAX_UPLOAD_MB", "120")) * 1024 * 1024)

_LOCK = threading.Lock()
_PW_HASH = ""


def _sha256_bytes(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def _verify_bearer(auth_header: str | None) -> bool:
    if not _PW_HASH or not auth_header:
        return False
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    candidate = parts[1].strip()
    if not candidate:
        return False
    return hmac.compare_digest(hashlib.sha256(candidate.encode("utf-8")).hexdigest(), _PW_HASH)


def _read_meta() -> dict | None:
    if not META_PATH.exists() or not SNAP_PATH.exists():
        return None
    try:
        return json.loads(META_PATH.read_text(encoding="utf-8"))
    except Exception:
        return None


def _get_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _is_valid_snapshot_prefix(head: bytes) -> bool:
    if len(head) >= 2 and head[0] == 0x1F and head[1] == 0x8B:
        return True  # gzipped KBN1 or JSON
    if len(head) >= 4 and head[:4] == b"KBN1":
        return True  # raw KBN1
    stripped = head.lstrip()
    if stripped.startswith(b"{"):
        return True  # raw summary JSON
    return False


class PortalHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sys.stdout.write(f"[{ts}] {self.client_address[0]} {fmt % args}\n")
        sys.stdout.flush()

    def _add_cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, DELETE, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Snapshot-Mode, X-Source-Label",
        )
        self.send_header(
            "Access-Control-Expose-Headers",
            "ETag, X-Snapshot-Mode, X-Snapshot-Version, X-Updated-At, X-Source-Label",
        )

    def _send_json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self._add_cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._add_cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _serve_snapshot(self, send_body: bool) -> None:
        with _LOCK:
            meta = _read_meta()
            if not meta or not SNAP_PATH.exists():
                self._send_json(404, {"ok": False, "error": "No snapshot published yet."})
                return
            size = SNAP_PATH.stat().st_size
            etag = f"\"{meta.get('version', str(size))}\""
            self.send_response(200)
            self._add_cors()
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("ETag", etag)
            self.send_header("X-Snapshot-Mode", str(meta.get("mode", "full")))
            self.send_header("X-Snapshot-Version", str(meta.get("version", "")))
            self.send_header("X-Updated-At", str(meta.get("updatedAt", "")))
            self.send_header("X-Source-Label", str(meta.get("sourceLabel", "Shared Snapshot")))
            self.send_header("Content-Length", str(size))
            self.end_headers()
            if send_body:
                with open(SNAP_PATH, "rb") as fp:
                    while True:
                        chunk = fp.read(65536)
                        if not chunk:
                            break
                        self.wfile.write(chunk)

    def do_HEAD(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/snapshot":
            self._serve_snapshot(send_body=False)
            return
        if path in ("/", "/index.html") and INDEX_PATH.exists():
            size = INDEX_PATH.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/status":
            with _LOCK:
                meta = _read_meta()
            if meta:
                self._send_json(200, {
                    "ok": True,
                    "hasSnapshot": True,
                    "mode": meta.get("mode", "full"),
                    "size": meta.get("size", 0),
                    "version": meta.get("version", ""),
                    "updatedAt": meta.get("updatedAt", ""),
                    "sourceLabel": meta.get("sourceLabel", "Shared Snapshot"),
                    "authRequired": True,
                })
            else:
                self._send_json(200, {
                    "ok": True,
                    "hasSnapshot": False,
                    "authRequired": True,
                })
            return

        if path == "/api/snapshot":
            self._serve_snapshot(send_body=True)
            return

        if path in ("/", "/index.html"):
            if not INDEX_PATH.exists():
                self._send_json(404, {"ok": False, "error": "index.html missing next to server.py"})
                return
            data = INDEX_PATH.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/verify-password":
            if not _verify_bearer(self.headers.get("Authorization")):
                time.sleep(0.4)
                self._send_json(401, {"ok": False, "error": "Invalid password"})
                return
            self._send_json(200, {"ok": True})
            return

        if path != "/api/snapshot":
            self._send_json(404, {"ok": False, "error": "Not found"})
            return

        if not _verify_bearer(self.headers.get("Authorization")):
            time.sleep(0.4)
            self._send_json(401, {"ok": False, "error": "Unauthorized: invalid upload password"})
            return

        cl_raw = self.headers.get("Content-Length")
        if not cl_raw or not cl_raw.isdigit():
            self._send_json(411, {"ok": False, "error": "Missing Content-Length"})
            return
        total = int(cl_raw)
        if total <= 0:
            self._send_json(400, {"ok": False, "error": "Empty upload"})
            return
        if total > MAX_UPLOAD_BYTES:
            self._send_json(413, {"ok": False, "error": f"Upload exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit"})
            return

        mode = self.headers.get("X-Snapshot-Mode", "full").strip().lower()
        if mode not in ("full", "summary"):
            mode = "full"
        source_label = (self.headers.get("X-Source-Label", "Shared Snapshot") or "Shared Snapshot")[:120]

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp_fd, tmp_name = tempfile.mkstemp(dir=str(DATA_DIR), prefix="upload_", suffix=".tmp")
        hasher = hashlib.sha256()
        head_sample = bytearray()
        remaining = total
        written = 0

        try:
            with os.fdopen(tmp_fd, "wb") as tmp_fp:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    if len(head_sample) < 32:
                        head_sample.extend(chunk[: 32 - len(head_sample)])
                    tmp_fp.write(chunk)
                    hasher.update(chunk)
                    remaining -= len(chunk)
                    written += len(chunk)

            if written != total:
                os.unlink(tmp_name)
                self._send_json(400, {"ok": False, "error": "Incomplete upload received"})
                return

            if not _is_valid_snapshot_prefix(bytes(head_sample)):
                os.unlink(tmp_name)
                self._send_json(400, {"ok": False, "error": "Invalid snapshot payload"})
                return

            version = hasher.hexdigest()[:16]
            updated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            meta = {
                "mode": mode,
                "size": written,
                "version": version,
                "updatedAt": updated_at,
                "sourceLabel": source_label,
            }

            with _LOCK:
                os.replace(tmp_name, SNAP_PATH)
                meta_tmp = META_PATH.with_suffix(".tmp")
                meta_tmp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
                os.replace(meta_tmp, META_PATH)

            self._send_json(200, {"ok": True, **meta})
        except Exception as exc:
            try:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
            except OSError:
                pass
            self._send_json(500, {"ok": False, "error": str(exc)})

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        if path != "/api/snapshot":
            self._send_json(404, {"ok": False, "error": "Not found"})
            return
        if not _verify_bearer(self.headers.get("Authorization")):
            time.sleep(0.4)
            self._send_json(401, {"ok": False, "error": "Unauthorized: invalid upload password"})
            return
        with _LOCK:
            for p in (SNAP_PATH, META_PATH):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
        self._send_json(200, {"ok": True})


def main() -> None:
    global _PW_HASH
    pw = os.environ.get("UPLOAD_PASSWORD", "").strip()
    if not pw:
        print("=== KESCO WFM Shared Sync Server ===")
        pw = getpass.getpass("Set UPLOAD_PASSWORD for publishing fresh files (input hidden): ").strip()
    if not pw:
        print("ERROR: UPLOAD_PASSWORD cannot be empty (fail-closed protection).", file=sys.stderr)
        sys.exit(1)
    _PW_HASH = hashlib.sha256(pw.encode("utf-8")).hexdigest()
    del pw

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    lan_ip = _get_lan_ip()
    srv = ThreadingHTTPServer((HOST, PORT), PortalHandler)
    print(f"Serving KESCO WFM Portal v9:")
    print(f"  Local PC:   http://127.0.0.1:{PORT}/")
    print(f"  Teammates:  http://{lan_ip}:{PORT}/")
    print(f"  Data file:  {SNAP_PATH}")
    print(f"  CORS:       {ALLOWED_ORIGIN}")
    print(f"  Max upload: {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
    print("Press Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        srv.server_close()


if __name__ == "__main__":
    main()
