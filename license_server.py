import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import base64
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = os.getenv("LICENSE_HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", os.getenv("LICENSE_PORT", "8080")))
LEGACY_DATABASE = os.path.join(os.path.dirname(__file__), "licenses.sqlite3")
PERSISTENT_DATABASE = "/var/data/licenses.sqlite3"
DATABASE = os.getenv(
    "LICENSE_DATABASE",
    PERSISTENT_DATABASE if os.path.isdir("/var/data") else LEGACY_DATABASE,
)
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
GITHUB_DATABASE_REPO = os.getenv(
    "GITHUB_DATABASE_REPO", "rufydamunmun984-ctrl/public"
)
GITHUB_DATABASE_PATH = os.getenv("GITHUB_DATABASE_PATH", "licenses.sqlite3")
GITHUB_LOCAL_DATABASE = "/tmp/licenses-github.sqlite3"
GITHUB_DATABASE_ENABLED = bool(GITHUB_TOKEN and GITHUB_DATABASE_REPO)
if GITHUB_DATABASE_ENABLED:
    DATABASE = GITHUB_LOCAL_DATABASE
GITHUB_LOCK = threading.Lock()
ADMIN_KEY = os.getenv("LICENSE_ADMIN_KEY", "")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def key_hash(key: str) -> str:
    return hashlib.sha256(key.strip().encode("utf-8")).hexdigest()


def connect():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


class GitHubStorageError(Exception):
    pass


def github_headers():
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


def download_database_from_github():
    if not GITHUB_DATABASE_ENABLED:
        return
    url = (
        "https://api.github.com/repos/"
        f"{GITHUB_DATABASE_REPO}/contents/{GITHUB_DATABASE_PATH}"
    )
    request = urllib.request.Request(url, headers=github_headers())
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8"))
        content = payload.get("content", "")
        data = base64.b64decode(content.replace("\n", ""))
        os.makedirs(os.path.dirname(GITHUB_LOCAL_DATABASE), exist_ok=True)
        with open(GITHUB_LOCAL_DATABASE, "wb") as database_file:
            database_file.write(data)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return
        raise GitHubStorageError(f"GitHub database download failed ({error.code})") from error
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise GitHubStorageError("GitHub database download failed") from error


def push_database_to_github():
    if not GITHUB_DATABASE_ENABLED:
        return
    checkpoint_database()
    url = (
        "https://api.github.com/repos/"
        f"{GITHUB_DATABASE_REPO}/contents/{GITHUB_DATABASE_PATH}"
    )
    sha = None
    get_request = urllib.request.Request(url, headers=github_headers())
    try:
        with urllib.request.urlopen(get_request, timeout=30) as response:
            sha = json.loads(response.read().decode("utf-8")).get("sha")
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise GitHubStorageError(f"GitHub database lookup failed ({error.code})") from error
    with GITHUB_LOCK:
        with open(GITHUB_LOCAL_DATABASE, "rb") as database_file:
            encoded = base64.b64encode(database_file.read()).decode("ascii")
        body = {
            "message": "Update license database",
            "content": encoded,
        }
        if sha:
            body["sha"] = sha
        put_request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={**github_headers(), "Content-Type": "application/json"},
            method="PUT",
        )
        try:
            with urllib.request.urlopen(put_request, timeout=30):
                return
        except urllib.error.HTTPError as error:
            raise GitHubStorageError(f"GitHub database upload failed ({error.code})") from error
        except urllib.error.URLError as error:
            raise GitHubStorageError("GitHub database upload unreachable") from error


def checkpoint_database():
    if not GITHUB_DATABASE_ENABLED:
        return
    for attempt in range(5):
        connection = sqlite3.connect(DATABASE, timeout=10)
        connection.execute("PRAGMA busy_timeout = 10000")
        result = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        connection.close()
        if result and result[0] == 0:
            return
        if attempt < 4:
            time.sleep(0.2)
    raise GitHubStorageError("Database checkpoint busy; GitHub upload skipped")


def persist_database():
    if GITHUB_DATABASE_ENABLED:
        push_database_to_github()


def initialize():
    if GITHUB_DATABASE_ENABLED:
        download_database_from_github()
    if DATABASE != LEGACY_DATABASE and not os.path.exists(DATABASE) and os.path.exists(LEGACY_DATABASE):
        os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
        shutil.copy2(LEGACY_DATABASE, DATABASE)
    with connect() as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS licenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT,
                device_limit INTEGER NOT NULL DEFAULT 1,
                product TEXT NOT NULL DEFAULT '',
                key_preview TEXT NOT NULL DEFAULT '',
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activations (
                license_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                activated_at TEXT NOT NULL,
                platform TEXT NOT NULL DEFAULT 'unknown',
                FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE,
                UNIQUE (license_id, device_id)
            );
            """
        )
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(licenses)").fetchall()
        }
        if "product" not in columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN product TEXT NOT NULL DEFAULT ''"
            )
        if "key_preview" not in columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN key_preview TEXT NOT NULL DEFAULT ''"
            )
        if "note" not in columns:
            connection.execute(
                "ALTER TABLE licenses ADD COLUMN note TEXT NOT NULL DEFAULT ''"
            )
        activation_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(activations)").fetchall()
        }
        if "platform" not in activation_columns:
            connection.execute(
                "ALTER TABLE activations ADD COLUMN platform TEXT NOT NULL DEFAULT 'unknown'"
            )
    if GITHUB_DATABASE_ENABLED:
        push_database_to_github()


def authorized(headers) -> bool:
    if not ADMIN_KEY:
        return False
    provided = headers.get("Authorization", "")
    return provided == f"Bearer {ADMIN_KEY}"


class LicenseHandler(BaseHTTPRequestHandler):
    def send_json(self, status: int, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            return None

    def do_OPTIONS(self):
        self.send_json(200, {"ok": True})

    def do_POST(self):
        path = urlparse(self.path).path
        payload = self.read_json()
        if payload is None:
            self.send_json(400, {"valid": False, "error": "Invalid JSON"})
            return

        if path == "/api/activate":
            self.activate(payload)
        elif path == "/api/admin/keys":
            self.create_key(payload)
        elif path == "/api/admin/revoke":
            self.revoke_key(payload)
        elif path == "/api/admin/reset-device":
            self.reset_device(payload)
        elif path == "/api/admin/licenses":
            self.list_licenses(payload)
        elif path == "/api/admin/status":
            self.admin_status(payload)
        elif path == "/api/admin/note":
            self.update_note(payload)
        elif path == "/api/admin/add-device":
            self.add_device(payload)
        elif path == "/api/admin/delete-key":
            self.delete_key(payload)
        elif path == "/api/admin/storage":
            self.storage_status(payload)
        else:
            self.send_json(404, {"valid": False, "error": "Not found"})

    def do_GET(self):
        path = urlparse(self.path).path
        if path != "/api/status":
            self.send_json(404, {"valid": False, "error": "Not found"})
            return

        query = parse_qs(urlparse(self.path).query)
        key = (query.get("key") or [""])[0]
        device_id = (query.get("deviceId") or [""])[0]
        self.check_status(key, device_id)

    def activate(self, payload):
        key = str(payload.get("key", "")).strip()
        device_id = str(payload.get("deviceId", "")).strip()
        if not key or not device_id:
            self.send_json(400, {"valid": False, "error": "Key and deviceId are required"})
            return

        with connect() as connection:
            license = connection.execute(
                "SELECT * FROM licenses WHERE key_hash = ?", (key_hash(key),)
            ).fetchone()
            if license is None:
                self.send_json(401, {"valid": False, "error": "Invalid license key"})
                return
            if license["revoked"]:
                self.send_json(403, {"valid": False, "error": "License revoked"})
                return

            if license["expires_at"]:
                expires_at = datetime.fromisoformat(license["expires_at"])
                if expires_at <= utc_now():
                    self.send_json(403, {"valid": False, "error": "License expired"})
                    return

            existing = connection.execute(
                "SELECT 1 FROM activations WHERE license_id = ? AND device_id = ?",
                (license["id"], device_id),
            ).fetchone()
            if existing is None:
                count = connection.execute(
                    "SELECT COUNT(*) AS count FROM activations WHERE license_id = ?",
                    (license["id"],),
                ).fetchone()["count"]
                if count >= license["device_limit"]:
                    self.send_json(403, {"valid": False, "error": "Device limit reached"})
                    return
                connection.execute(
                    "INSERT INTO activations (license_id, device_id, activated_at) VALUES (?, ?, ?)",
                    (license["id"], device_id, iso(utc_now())),
                )
        try:
            persist_database()
        except GitHubStorageError as error:
            self.send_json(500, {"valid": False, "error": str(error)})
            return

        expires_at = license["expires_at"]
        self.send_json(200, {
            "valid": True,
            "expiresAt": expires_at,
            "product": license["product"],
        })

    def check_status(self, key: str, device_id: str):
        if not key or not device_id:
            self.send_json(400, {"valid": False, "error": "Key and deviceId are required"})
            return
        with connect() as connection:
            license = connection.execute(
                "SELECT * FROM licenses WHERE key_hash = ?", (key_hash(key),)
            ).fetchone()
            if license is None:
                self.send_json(401, {"valid": False, "error": "Invalid license key"})
                return
            active = connection.execute(
                "SELECT 1 FROM activations WHERE license_id = ? AND device_id = ?",
                (license["id"], device_id),
            ).fetchone()
            if license["revoked"] or active is None:
                self.send_json(403, {"valid": False, "error": "License inactive"})
                return
            if license["expires_at"] and datetime.fromisoformat(license["expires_at"]) <= utc_now():
                self.send_json(403, {"valid": False, "error": "License expired"})
                return
            self.send_json(200, {
                "valid": True,
                "expiresAt": license["expires_at"],
                "product": license["product"],
            })

    def create_key(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        try:
            device_limit = int(payload.get("deviceLimit", 1))
        except (TypeError, ValueError):
            device_limit = 1
        days = payload.get("days")
        product = str(payload.get("product", "")).strip()
        expires_at = None
        if days is not None:
            try:
                expires_at = iso(utc_now() + timedelta(days=max(1, int(days))))
            except (TypeError, ValueError):
                expires_at = None
        key = payload.get("key") or "-".join(
            secrets.token_hex(4).upper() for _ in range(3)
        )
        with connect() as connection:
            try:
                connection.execute(
                    """
                    INSERT INTO licenses (
                        key_hash, expires_at, device_limit, product, key_preview, revoked, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        key_hash(key),
                        expires_at,
                        max(1, device_limit),
                        product,
                        key[-12:],
                        iso(utc_now()),
                    ),
                )
            except sqlite3.IntegrityError:
                self.send_json(409, {"error": "Key already exists"})
                return
        try:
            persist_database()
        except GitHubStorageError as error:
            self.send_json(500, {"error": str(error)})
            return
        self.send_json(201, {
            "key": key,
            "expiresAt": expires_at,
            "deviceLimit": device_limit,
            "product": product,
        })

    def admin_status(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        key = str(payload.get("key", "")).strip()
        license_id = payload.get("licenseId")
        if not key and license_id is None:
            self.send_json(400, {"error": "Key or licenseId is required"})
            return
        with connect() as connection:
            if license_id is not None:
                license = connection.execute(
                    "SELECT * FROM licenses WHERE id = ?", (int(license_id),)
                ).fetchone()
            else:
                license = connection.execute(
                    "SELECT * FROM licenses WHERE key_hash = ?", (key_hash(key),)
                ).fetchone()
            if license is None:
                self.send_json(404, {"status": "unknown", "error": "Key not found"})
                return
            if license["revoked"]:
                status = "revoked"
            elif license["expires_at"] and datetime.fromisoformat(license["expires_at"]) <= utc_now():
                status = "expired"
            else:
                active = connection.execute(
                    "SELECT 1 FROM activations WHERE license_id = ? LIMIT 1",
                    (license["id"],),
                ).fetchone()
                status = "active" if active else "inactive"
            device_count = connection.execute(
                "SELECT COUNT(*) FROM activations WHERE license_id = ?",
                (license["id"],),
            ).fetchone()[0]
            self.send_json(200, {
                "status": status,
                "expiresAt": license["expires_at"],
                "product": license["product"],
                "deviceCount": device_count,
            })

    def list_licenses(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        with connect() as connection:
            licenses = connection.execute(
                """
                SELECT l.id, l.key_preview, l.expires_at, l.device_limit, l.product,
                       l.revoked, l.created_at, l.note,
                       COUNT(a.device_id) AS device_count
                FROM licenses l
                LEFT JOIN activations a ON a.license_id = l.id
                GROUP BY l.id
                ORDER BY l.id DESC
                """
            ).fetchall()
            items = []
            for license in licenses:
                devices = connection.execute(
                    """
                    SELECT device_id, activated_at, platform
                    FROM activations
                    WHERE license_id = ?
                    ORDER BY activated_at DESC
                    """,
                    (license["id"],),
                ).fetchall()
                if license["revoked"]:
                    status = "revoked"
                elif license["expires_at"] and datetime.fromisoformat(license["expires_at"]) <= utc_now():
                    status = "expired"
                elif license["device_count"] > 0:
                    status = "active"
                else:
                    status = "inactive"
                items.append({
                    "id": license["id"],
                    "keyPreview": license["key_preview"],
                    "expiresAt": license["expires_at"],
                    "deviceLimit": license["device_limit"],
                    "product": license["product"],
                    "revoked": bool(license["revoked"]),
                    "createdAt": license["created_at"],
                    "note": license["note"],
                    "status": status,
                    "deviceCount": license["device_count"],
                    "devices": [
                        {"deviceId": row["device_id"], "activatedAt": row["activated_at"], "platform": row["platform"]}
                        for row in devices
                    ],
                })
        self.send_json(200, {"licenses": items})

    def update_note(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        license_id = payload.get("licenseId")
        if license_id is None:
            self.send_json(400, {"error": "licenseId is required"})
            return
        note = str(payload.get("note", "")).strip()
        with connect() as connection:
            cursor = connection.execute(
                "UPDATE licenses SET note = ? WHERE id = ?", (note, int(license_id))
            )
        try:
            persist_database()
        except GitHubStorageError as error:
            self.send_json(500, {"error": str(error)})
            return
        self.send_json(200, {"updated": cursor.rowcount == 1})

    def add_device(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        license_id = payload.get("licenseId")
        device_id = str(payload.get("deviceId", "")).strip()
        if license_id is None or not device_id:
            self.send_json(400, {"error": "licenseId and deviceId are required"})
            return
        platform = str(payload.get("platform", "android")).strip().lower()
        if platform not in {"android", "ios", "unknown"}:
            platform = "unknown"
        with connect() as connection:
            license = connection.execute(
                "SELECT device_limit FROM licenses WHERE id = ?", (int(license_id),)
            ).fetchone()
            if license is None:
                self.send_json(404, {"error": "License not found"})
                return
            count = connection.execute(
                "SELECT COUNT(*) FROM activations WHERE license_id = ?",
                (int(license_id),),
            ).fetchone()[0]
            existing = connection.execute(
                "SELECT 1 FROM activations WHERE license_id = ? AND device_id = ?",
                (int(license_id), device_id),
            ).fetchone()
            if existing is None and count >= license["device_limit"]:
                self.send_json(403, {"error": "Device limit reached"})
                return
            try:
                connection.execute(
                    "INSERT INTO activations (license_id, device_id, activated_at, platform) VALUES (?, ?, ?, ?)",
                    (int(license_id), device_id, iso(utc_now()), platform),
                )
            except sqlite3.IntegrityError:
                self.send_json(409, {"error": "Device already exists"})
                return
        try:
            persist_database()
        except GitHubStorageError as error:
            self.send_json(500, {"error": str(error)})
            return
        self.send_json(201, {"added": True})

    def delete_key(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        license_id = payload.get("licenseId")
        if license_id is None:
            self.send_json(400, {"error": "licenseId is required"})
            return
        with connect() as connection:
            cursor = connection.execute(
                "DELETE FROM licenses WHERE id = ?", (int(license_id),)
            )
        try:
            persist_database()
        except GitHubStorageError as error:
            self.send_json(500, {"error": str(error)})
            return
        self.send_json(200, {"deleted": cursor.rowcount == 1})

    def storage_status(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        github = GITHUB_DATABASE_ENABLED
        persistent = os.path.isdir("/var/data")
        writable = False
        if persistent:
            test_path = "/var/data/.license-write-test"
            try:
                with open(test_path, "w") as test_file:
                    test_file.write("ok")
                os.remove(test_path)
                writable = True
            except OSError:
                writable = False
        self.send_json(200, {
            "github": github,
            "persistent": persistent,
            "writable": writable or github,
            "database": DATABASE,
            "legacyFallback": DATABASE == LEGACY_DATABASE and not github,
        })

    def revoke_key(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        key = str(payload.get("key", "")).strip()
        license_id = payload.get("licenseId")
        if not key and license_id is None:
            self.send_json(400, {"error": "Key is required"})
            return
        with connect() as connection:
            if license_id is not None:
                cursor = connection.execute(
                    "UPDATE licenses SET revoked = 1 WHERE id = ?",
                    (int(license_id),),
                )
            else:
                cursor = connection.execute(
                    "UPDATE licenses SET revoked = 1 WHERE key_hash = ?",
                    (key_hash(key),),
                )
        try:
            persist_database()
        except GitHubStorageError as error:
            self.send_json(500, {"error": str(error)})
            return
        self.send_json(200, {"revoked": cursor.rowcount == 1})

    def reset_device(self, payload):
        if not authorized(self.headers):
            self.send_json(401, {"error": "Unauthorized"})
            return
        key = str(payload.get("key", "")).strip()
        device_id = str(payload.get("deviceId", "")).strip()
        license_id = payload.get("licenseId")
        if not key and license_id is None:
            self.send_json(400, {"error": "Key is required"})
            return
        with connect() as connection:
            if license_id is not None:
                license = connection.execute(
                    "SELECT id FROM licenses WHERE id = ?",
                    (int(license_id),),
                ).fetchone()
            else:
                license = connection.execute(
                    "SELECT id FROM licenses WHERE key_hash = ?",
                    (key_hash(key),),
                ).fetchone()
            if license is None:
                self.send_json(404, {"reset": False, "error": "Key not found"})
                return
            if device_id:
                cursor = connection.execute(
                    "DELETE FROM activations WHERE license_id = ? AND device_id = ?",
                    (license["id"], device_id),
                )
                removed = cursor.rowcount
                try:
                    persist_database()
                except GitHubStorageError as error:
                    self.send_json(500, {"error": str(error)})
                    return
                self.send_json(200, {"reset": True, "removed": removed})
                return
            cursor = connection.execute(
                "DELETE FROM activations WHERE license_id = ?",
                (license["id"],),
            )
            try:
                persist_database()
            except GitHubStorageError as error:
                self.send_json(500, {"error": str(error)})
                return
            self.send_json(200, {"reset": True, "removed": cursor.rowcount})

    def log_message(self, format, *args):
        return


def main():
    if not ADMIN_KEY:
        raise SystemExit("Set LICENSE_ADMIN_KEY before starting the server")
    initialize()
    server = ThreadingHTTPServer((HOST, PORT), LicenseHandler)
    print(f"License server listening on http://{HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
