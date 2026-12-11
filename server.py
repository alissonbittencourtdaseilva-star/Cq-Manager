#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CQ Manager — Real-Time Multi-Computer Local Server (SQLite + HTTP + SSE)
With username/password authentication, HttpOnly sessions and external CORS blocking.
Zero external dependencies (uses only the Python 3 standard library).
"""

import hashlib
import hmac
import json
import os
import queue
import secrets
import socket
import sqlite3
import threading
import urllib.parse
import webbrowser
from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("CQ_PORT", "8080"))
DEFAULT_PASSWORD = os.environ.get("CQ_DEFAULT_PASSWORD", "demo@123")
SESSION_TTL_HOURS = 12
COOKIE_NAME = "cq_session"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "cq_manager.db")
HTML_PATH = os.path.join(BASE_DIR, "index.html")


def hash_password(password: str, salt: str = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100_000,
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, expected_digest = stored_hash.split("$", 1)
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, f"{salt}${expected_digest}")


def make_default_config():
    return {
        "years": ["2027"],
        "deadlineTime": "10:00",
        "collaborators": [
            {"id": "c1", "name": "Analyst 1", "color": "#2563eb", "passwordHash": hash_password(DEFAULT_PASSWORD)},
            {"id": "c2", "name": "Analyst 2", "color": "#7c3aed", "passwordHash": hash_password(DEFAULT_PASSWORD)},
            {"id": "c3", "name": "Collaborator 3", "color": "#ea580c", "passwordHash": hash_password(DEFAULT_PASSWORD)},
        ],
    }


def sanitize_collaborator(c: dict) -> dict:
    return {
        "id": c.get("id", ""),
        "name": c.get("name", ""),
        "color": c.get("color", "#64748b"),
    }


def ensure_collaborator_passwords(cfg: dict) -> bool:
    changed = False
    collabs = cfg.get("collaborators")
    if not isinstance(collabs, list) or not collabs:
        cfg["collaborators"] = make_default_config()["collaborators"]
        return True
    for c in collabs:
        if not c.get("passwordHash"):
            c["passwordHash"] = hash_password(DEFAULT_PASSWORD)
            changed = True
    return changed


DB_LOCK = threading.Lock()
SSE_LOCK = threading.Lock()
SSE_CLIENTS = []


def broadcast_version(ver):
    with SSE_LOCK:
        dead = []
        for q in SSE_CLIENTS:
            try:
                q.put_nowait(ver)
            except Exception:
                dead.append(q)
        for q in dead:
            if q in SSE_CLIENTS:
                SSE_CLIENTS.remove(q)


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


# Field names and status values used by the original (Portuguese) version of CQ Manager.
# Items saved with those names are converted to the current English schema on startup.
LEGACY_FIELD_MAP = {
    "numNf": "invoiceNumber",
    "dtEmisNf": "invoiceDate",
    "pedido": "orderNumber",
    "ordemCpr": "purchaseOrder",
    "nitemped": "orderItem",
    "cdItem": "itemCode",
    "descricao": "description",
    "liga": "alloy",
    "qtdePdv": "orderedQty",
    "qtdeNf": "invoicedQty",
    "referencia": "reference",
    "cliente": "client",
    "obsPedido": "orderNotes",
    "codEspecial": "specialCode",
    "pronto": "ready",
    "responsavelId": "assigneeId",
    "responsavelNome": "assigneeName",
    "dataInicio": "startDate",
    "dataEnvio": "sentDate",
    "obsCq": "qcNotes",
    "motivoNaoCert": "noCertReason",
}
LEGACY_STATUS_MAP = {
    "Pendente": "Pending",
    "Em andamento": "In progress",
    "Finalizado": "Completed",
    "Cancelado": "Canceled",
    "Não exige certificado": "Certificate not required",
}
LEGACY_READY_MAP = {"PRONTO": "READY"}


def migrate_legacy_items(conn):
    rows = conn.execute("SELECT id, data FROM items").fetchall()
    for r in rows:
        item = json.loads(r["data"])
        changed = False
        for old, new in LEGACY_FIELD_MAP.items():
            if old in item:
                if new not in item:
                    item[new] = item[old]
                del item[old]
                changed = True
        if item.get("status") in LEGACY_STATUS_MAP:
            item["status"] = LEGACY_STATUS_MAP[item["status"]]
            changed = True
        if item.get("ready") in LEGACY_READY_MAP:
            item["ready"] = LEGACY_READY_MAP[item["ready"]]
            changed = True
        if changed:
            conn.execute(
                "UPDATE items SET data = ?, updated_at = ? WHERE id = ?",
                (json.dumps(item, ensure_ascii=False), datetime.now().isoformat(), r["id"]),
            )


def init_db():
    with DB_LOCK:
        conn = get_conn()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS items (
                    id TEXT PRIMARY KEY,
                    sort_order INTEGER NOT NULL DEFAULT 0,
                    data TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS import_history (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    data TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            cur = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
            if not cur:
                conn.execute("INSERT INTO meta (key, value) VALUES ('version', '1')")
            cur_cfg = conn.execute("SELECT value FROM meta WHERE key = 'config'").fetchone()
            if not cur_cfg:
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('config', ?)",
                    (json.dumps(make_default_config(), ensure_ascii=False),),
                )
            else:
                cfg = json.loads(cur_cfg["value"])
                if ensure_collaborator_passwords(cfg):
                    conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('config', ?)",
                        (json.dumps(cfg, ensure_ascii=False),),
                    )
            migrate_legacy_items(conn)
            conn.commit()
        finally:
            conn.close()


def bump_version(conn):
    cur = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
    ver = int(cur["value"]) + 1 if cur else 1
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('version', ?)",
        (str(ver),),
    )
    return ver


def read_version():
    with DB_LOCK:
        conn = get_conn()
        try:
            cur = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
            return int(cur["value"]) if cur else 1
        finally:
            conn.close()


def read_full_state(current_user=None):
    with DB_LOCK:
        conn = get_conn()
        try:
            ver_row = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
            version = int(ver_row["value"]) if ver_row else 1

            cfg_row = conn.execute("SELECT value FROM meta WHERE key = 'config'").fetchone()
            config = json.loads(cfg_row["value"]) if cfg_row else make_default_config()
            collabs = [sanitize_collaborator(c) for c in config.get("collaborators", [])]

            item_rows = conn.execute(
                "SELECT data FROM items ORDER BY sort_order DESC, rowid DESC"
            ).fetchall()
            items = [json.loads(r["data"]) for r in item_rows]

            hist_rows = conn.execute(
                "SELECT data FROM import_history ORDER BY created_at DESC, rowid DESC"
            ).fetchall()
            import_history = [json.loads(r["data"]) for r in hist_rows]

            payload = {
                "version": version,
                "years": config.get("years", ["2027"]),
                "deadlineTime": config.get("deadlineTime", "10:00"),
                "collaborators": collabs,
                "items": items,
                "importHistory": import_history,
            }
            if current_user is not None:
                payload["currentUser"] = current_user
            return payload
        finally:
            conn.close()


def authenticate_user(username: str, password: str):
    uname = (username or "").strip().lower()
    if not uname or not password:
        return None
    with DB_LOCK:
        conn = get_conn()
        try:
            cfg_row = conn.execute("SELECT value FROM meta WHERE key = 'config'").fetchone()
            cfg = json.loads(cfg_row["value"]) if cfg_row else make_default_config()
            if ensure_collaborator_passwords(cfg):
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('config', ?)",
                    (json.dumps(cfg, ensure_ascii=False),),
                )
                conn.commit()
            for c in cfg.get("collaborators", []):
                if str(c.get("name", "")).strip().lower() == uname:
                    if verify_password(password, c.get("passwordHash", "")):
                        return sanitize_collaborator(c)
                    return None
            return None
        finally:
            conn.close()


def create_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now()
    expires = now + timedelta(hours=SESSION_TTL_HOURS)
    with DB_LOCK:
        conn = get_conn()
        try:
            conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?",
                (now.isoformat(),),
            )
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (token, user_id, now.isoformat(), expires.isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
    return token


def get_session_user(token: str):
    if not token:
        return None
    now_iso = datetime.now().isoformat()
    with DB_LOCK:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT user_id, expires_at FROM sessions WHERE token = ?",
                (token,),
            ).fetchone()
            if not row:
                return None
            if row["expires_at"] <= now_iso:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()
                return None

            cfg_row = conn.execute("SELECT value FROM meta WHERE key = 'config'").fetchone()
            cfg = json.loads(cfg_row["value"]) if cfg_row else make_default_config()
            for c in cfg.get("collaborators", []):
                if c.get("id") == row["user_id"]:
                    return sanitize_collaborator(c)

            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            return None
        finally:
            conn.close()


def delete_session(token: str):
    if not token:
        return
    with DB_LOCK:
        conn = get_conn()
        try:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
        finally:
            conn.close()


class CQRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _get_session_token(self):
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:
            return None
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _require_auth(self):
        token = self._get_session_token()
        user = get_session_user(token)
        if not user:
            self._send_json(401, {"error": "Not authenticated"})
            return None
        return user

    def _send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            if not os.path.exists(HTML_PATH):
                self._send_json(404, {"error": "index.html not found"})
                return
            with open(HTML_PATH, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.end_headers()
            self.wfile.write(content)
            return

        if path == "/api/me":
            user = self._require_auth()
            if not user:
                return
            self._send_json(200, {"user": user})
            return

        if path == "/api/version":
            if not self._require_auth():
                return
            self._send_json(200, {"version": read_version()})
            return

        if path == "/api/state":
            user = self._require_auth()
            if not user:
                return
            self._send_json(200, read_full_state(current_user=user))
            return

        if path == "/api/events":
            if not self._require_auth():
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            q = queue.Queue(maxsize=50)
            with SSE_LOCK:
                SSE_CLIENTS.append(q)

            try:
                initial_ver = read_version()
                self.wfile.write(f"data: {json.dumps({'version': initial_ver})}\n\n".encode("utf-8"))
                self.wfile.flush()

                while True:
                    try:
                        ver = q.get(timeout=15)
                        msg = f"data: {json.dumps({'version': ver})}\n\n".encode("utf-8")
                        self.wfile.write(msg)
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
            except Exception:
                pass
            finally:
                with SSE_LOCK:
                    if q in SSE_CLIENTS:
                        SSE_CLIENTS.remove(q)
            return

        self._send_json(404, {"error": "Route not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON: {exc}"})
            return

        if path == "/api/login":
            username = body.get("username", "")
            password = body.get("password", "")
            user = authenticate_user(username, password)
            if not user:
                self._send_json(401, {"error": "Invalid username or password."})
                return
            token = create_session(user["id"])
            max_age = SESSION_TTL_HOURS * 3600
            cookie_val = f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"
            self._send_json(200, {"ok": True, "user": user}, extra_headers=[("Set-Cookie", cookie_val)])
            return

        if path == "/api/logout":
            token = self._get_session_token()
            delete_session(token)
            cookie_val = f"{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
            self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie_val)])
            return

        if not self._require_auth():
            return

        if path == "/api/items":
            item = body.get("item") if "item" in body else body
            item_id = str(item.get("id", "")).strip()
            if not item_id:
                self._send_json(400, {"error": "Field 'id' is required"})
                return

            now = datetime.now().isoformat()
            with DB_LOCK:
                conn = get_conn()
                try:
                    max_row = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM items").fetchone()
                    next_order = int(max_row["m"]) + 1
                    conn.execute(
                        "INSERT OR REPLACE INTO items (id, sort_order, data, updated_at) VALUES (?, ?, ?, ?)",
                        (item_id, next_order, json.dumps(item, ensure_ascii=False), now),
                    )
                    if body.get("years"):
                        cfg_row = conn.execute("SELECT value FROM meta WHERE key = 'config'").fetchone()
                        cfg = json.loads(cfg_row["value"]) if cfg_row else make_default_config()
                        cfg["years"] = sorted(list(set(cfg.get("years", []) + body["years"])))
                        conn.execute(
                            "INSERT OR REPLACE INTO meta (key, value) VALUES ('config', ?)",
                            (json.dumps(cfg, ensure_ascii=False),),
                        )
                    ver = bump_version(conn)
                    conn.commit()
                finally:
                    conn.close()

            broadcast_version(ver)
            self._send_json(200, {"ok": True, "version": ver, "item": item})
            return

        if path == "/api/items/batch":
            new_items = body.get("items", [])
            import_record = body.get("importRecord")
            extra_years = body.get("years", [])
            now = datetime.now().isoformat()

            with DB_LOCK:
                conn = get_conn()
                try:
                    max_row = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM items").fetchone()
                    order = int(max_row["m"])
                    for item in new_items:
                        order += 1
                        item_id = str(item.get("id", "")).strip()
                        if item_id:
                            conn.execute(
                                "INSERT OR REPLACE INTO items (id, sort_order, data, updated_at) VALUES (?, ?, ?, ?)",
                                (item_id, order, json.dumps(item, ensure_ascii=False), now),
                            )

                    if import_record and import_record.get("id"):
                        conn.execute(
                            "INSERT OR REPLACE INTO import_history (id, created_at, data) VALUES (?, ?, ?)",
                            (
                                str(import_record["id"]),
                                str(import_record.get("isoTimestamp", now)),
                                json.dumps(import_record, ensure_ascii=False),
                            ),
                        )

                    if extra_years:
                        cfg_row = conn.execute("SELECT value FROM meta WHERE key = 'config'").fetchone()
                        cfg = json.loads(cfg_row["value"]) if cfg_row else make_default_config()
                        cfg["years"] = sorted(list(set(cfg.get("years", []) + extra_years)))
                        conn.execute(
                            "INSERT OR REPLACE INTO meta (key, value) VALUES ('config', ?)",
                            (json.dumps(cfg, ensure_ascii=False),),
                        )

                    ver = bump_version(conn)
                    conn.commit()
                finally:
                    conn.close()

            broadcast_version(ver)
            self._send_json(200, {"ok": True, "version": ver, "added": len(new_items)})
            return

        if path == "/api/reset":
            with DB_LOCK:
                conn = get_conn()
                try:
                    conn.execute("DELETE FROM items")
                    conn.execute("DELETE FROM import_history")
                    conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('config', ?)",
                        (json.dumps(make_default_config(), ensure_ascii=False),),
                    )
                    ver = bump_version(conn)
                    conn.commit()
                finally:
                    conn.close()

            broadcast_version(ver)
            self._send_json(200, {"ok": True, "version": ver})
            return

        self._send_json(404, {"error": "Route not found"})

    def do_PUT(self):
        if not self._require_auth():
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON: {exc}"})
            return

        if path.startswith("/api/items/"):
            item_id = urllib.parse.unquote(path[len("/api/items/"):]).strip()
            if not item_id:
                self._send_json(400, {"error": "Invalid ID"})
                return

            item = body.get("item") if "item" in body else body
            item["id"] = item_id
            now = datetime.now().isoformat()

            with DB_LOCK:
                conn = get_conn()
                try:
                    existing = conn.execute(
                        "SELECT sort_order FROM items WHERE id = ?", (item_id,)
                    ).fetchone()
                    if existing:
                        sort_order = existing["sort_order"]
                    else:
                        max_row = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM items").fetchone()
                        sort_order = int(max_row["m"]) + 1

                    conn.execute(
                        "INSERT OR REPLACE INTO items (id, sort_order, data, updated_at) VALUES (?, ?, ?, ?)",
                        (item_id, sort_order, json.dumps(item, ensure_ascii=False), now),
                    )
                    ver = bump_version(conn)
                    conn.commit()
                finally:
                    conn.close()

            broadcast_version(ver)
            self._send_json(200, {"ok": True, "version": ver, "item": item})
            return

        if path == "/api/config":
            with DB_LOCK:
                conn = get_conn()
                try:
                    cfg_row = conn.execute("SELECT value FROM meta WHERE key = 'config'").fetchone()
                    cfg = json.loads(cfg_row["value"]) if cfg_row else make_default_config()

                    if "years" in body:
                        cfg["years"] = body["years"]
                    if "deadlineTime" in body:
                        cfg["deadlineTime"] = body["deadlineTime"]
                    if "collaborators" in body and isinstance(body["collaborators"], list) and body["collaborators"]:
                        old_hashes = {
                            c.get("id"): c.get("passwordHash")
                            for c in cfg.get("collaborators", [])
                            if c.get("id") and c.get("passwordHash")
                        }
                        new_collabs = []
                        valid_ids = set()
                        for c in body["collaborators"]:
                            cid = str(c.get("id", "")).strip()
                            cname = str(c.get("name", "")).strip()
                            ccolor = str(c.get("color", "#64748b")).strip()
                            if not cid or not cname:
                                continue
                            valid_ids.add(cid)
                            new_collabs.append({
                                "id": cid,
                                "name": cname,
                                "color": ccolor,
                                "passwordHash": old_hashes.get(cid) or hash_password(DEFAULT_PASSWORD),
                            })

                        if new_collabs:
                            cfg["collaborators"] = new_collabs
                            collab_map = {c["id"]: c["name"] for c in new_collabs}

                            # Invalidate sessions of removed collaborators
                            sess_rows = conn.execute("SELECT token, user_id FROM sessions").fetchall()
                            for sr in sess_rows:
                                if sr["user_id"] not in valid_ids:
                                    conn.execute("DELETE FROM sessions WHERE token = ?", (sr["token"],))

                            rows = conn.execute("SELECT id, data FROM items").fetchall()
                            now = datetime.now().isoformat()
                            for r in rows:
                                it = json.loads(r["data"])
                                rid = it.get("assigneeId")
                                if rid and rid in collab_map and it.get("assigneeName") != collab_map[rid]:
                                    it["assigneeName"] = collab_map[rid]
                                    conn.execute(
                                        "UPDATE items SET data = ?, updated_at = ? WHERE id = ?",
                                        (json.dumps(it, ensure_ascii=False), now, r["id"]),
                                    )

                    conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('config', ?)",
                        (json.dumps(cfg, ensure_ascii=False),),
                    )
                    ver = bump_version(conn)
                    conn.commit()
                finally:
                    conn.close()

            broadcast_version(ver)
            self._send_json(200, {"ok": True, "version": ver})
            return

        self._send_json(404, {"error": "Route not found"})


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def main():
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), CQRequestHandler)
    local_ip = get_local_ip()
    print("=" * 60)
    print("  CQ Manager - Secure Real-Time Local Server Started!")
    print("=" * 60)
    print(f"  Database: {DB_PATH}")
    print(f"  On this computer:       http://localhost:{PORT}")
    print(f"  Other computers:        http://{local_ip}:{PORT}")
    print(f"  Default password:       {DEFAULT_PASSWORD}")
    print("=" * 60)
    print(f"  IMPORTANT: Always use http://localhost:{PORT} on this PC")
    print("  (do not open index.html directly from the folder).")
    print("  Keep this window open while the team is using the system.")
    print("=" * 60)

    if os.environ.get("CQ_NO_BROWSER") != "1":
        threading.Timer(0.8, lambda: webbrowser.open(f"http://localhost:{PORT}")).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        server.server_close()


if __name__ == "__main__":
    main()