import base64
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime
from typing import Optional

import edge_tts
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fpdf import FPDF
from PIL import Image, ImageDraw
from pydantic import BaseModel

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None

app = FastAPI(title="Yagona Bank — Enterprise Security FinTech")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "bank.db")
INDEX_PATH = os.path.join(BASE_DIR, "index.html")
ENV_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()

RAW_DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if RAW_DATABASE_URL.startswith("postgres://"):
    RAW_DATABASE_URL = "postgresql://" + RAW_DATABASE_URL[len("postgres://"):]
USE_POSTGRES = bool(RAW_DATABASE_URL and psycopg2 is not None)

SESSION_TTL_SECONDS = 900
PBKDF2_ITERATIONS = 260_000
WEAK_PINS = {
    "0000", "1111", "2222", "3333", "4444", "5555",
    "6666", "7777", "8888", "9999", "1234", "4321", "1212", "2026",
}

UZ_BIN_PREFIXES = {
    "986012": ("Xalq banki", "Humo"),
    "986001": ("Agrobank", "Humo"),
    "986003": ("Ipoteka-bank", "Humo"),
    "986004": ("Asakabank", "Humo"),
    "986008": ("Hamkorbank", "Humo"),
    "986016": ("Kapitalbank", "Humo"),
    "986017": ("Ipak Yo'li Banki", "Humo"),
    "986019": ("Trastbank", "Humo"),
    "986020": ("Aloqabank", "Humo"),
    "986023": ("Turonbank", "Humo"),
    "986024": ("BRB (Qishloq Qurilish)", "Humo"),
    "986026": ("Mikrokreditbank", "Humo"),
    "986027": ("Orient Finans Bank", "Humo"),
    "986035": ("TBC Bank / Payme", "Humo"),
    "860049": ("Kapitalbank", "Uzcard"),
    "860002": ("O'zmilliybank (NBU)", "Uzcard"),
    "860003": ("SQB (Sanoat Qurilish)", "Uzcard"),
    "860004": ("Agrobank", "Uzcard"),
    "860005": ("Mikrokreditbank", "Uzcard"),
    "860006": ("Xalq banki", "Uzcard"),
    "860012": ("Ipoteka-bank", "Uzcard"),
    "860013": ("Asakabank", "Uzcard"),
    "860014": ("Aloqabank", "Uzcard"),
    "860031": ("Hamkorbank", "Uzcard"),
    "860033": ("Ipak Yo'li Banki", "Uzcard"),
    "860057": ("Anorbank / Uzum Bank", "Uzcard"),
}

tx_lock = threading.Lock()
active_sessions: dict[str, dict] = {}
ip_requests: dict[str, list[float]] = defaultdict(list)
login_failures: dict[str, dict] = defaultdict(lambda: {"count": 0, "locked_until": 0.0})
pending_otps: dict[int, dict] = {}
bio_reg_challenges: dict[int, dict] = {}
bio_login_challenges: dict[str, dict] = {}
autopay_low_bal_notified: set[tuple[int, str]] = set()

TABLES_WITH_SERIAL_ID = {
    "users",
    "user_biometrics",
    "user_cards",
    "user_templates",
    "user_autopays",
    "user_transactions",
    "user_orders",
    "user_audit_logs",
}


class DBCursorWrapper:
    def __init__(self, cur, lastrowid=None):
        self._cur = cur
        self.lastrowid = lastrowid if lastrowid is not None else getattr(cur, "lastrowid", None)

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()


class DBConnectionWrapper:
    def __init__(self):
        self.in_transaction = False
        if USE_POSTGRES:
            conn_str = RAW_DATABASE_URL
            if "sslmode=" not in conn_str and "localhost" not in conn_str and "127.0.0.1" not in conn_str:
                sep = "&" if "?" in conn_str else "?"
                conn_str = f"{conn_str}{sep}sslmode=require"
            self._conn = psycopg2.connect(conn_str)
            self._conn.autocommit = True
        else:
            self._conn = sqlite3.connect(DB_PATH, timeout=20.0, isolation_level=None)
            self._conn.row_factory = sqlite3.Row

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            if exc_type and self.in_transaction:
                self.execute("ROLLBACK")
        except Exception:
            pass
        self._conn.close()

    def execute(self, sql: str, params: tuple = ()):
        clean_sql = sql.strip()
        upper_sql = clean_sql.upper()

        if upper_sql in ("BEGIN", "BEGIN IMMEDIATE"):
            if USE_POSTGRES:
                self._conn.autocommit = False
            else:
                self._conn.execute("BEGIN IMMEDIATE")
            self.in_transaction = True
            return DBCursorWrapper(None)

        if upper_sql == "COMMIT":
            if USE_POSTGRES:
                self._conn.commit()
                self._conn.autocommit = True
            else:
                self._conn.execute("COMMIT")
            self.in_transaction = False
            return DBCursorWrapper(None)

        if upper_sql == "ROLLBACK":
            if USE_POSTGRES:
                self._conn.rollback()
                self._conn.autocommit = True
            else:
                self._conn.execute("ROLLBACK")
            self.in_transaction = False
            return DBCursorWrapper(None)

        if USE_POSTGRES:
            pg_sql = clean_sql.replace("?", "%s")
            last_id = None
            if upper_sql.startswith("INSERT INTO ") and "RETURNING" not in upper_sql:
                parts = pg_sql.split()
                if len(parts) >= 3:
                    tbl = parts[2].split("(")[0].strip('"')
                    if tbl in TABLES_WITH_SERIAL_ID:
                        pg_sql = pg_sql.rstrip(";") + " RETURNING id"
                        cur = self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                        cur.execute(pg_sql, params)
                        row = cur.fetchone()
                        if row and "id" in row:
                            last_id = row["id"]
                        return DBCursorWrapper(cur, last_id)

            cur = self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
            cur.execute(pg_sql, params)
            return DBCursorWrapper(cur, last_id)

        cur = self._conn.execute(clean_sql, params)
        return DBCursorWrapper(cur)

    def executemany(self, sql: str, seq_of_params):
        for p in seq_of_params:
            self.execute(sql, p)


def get_db():
    return DBConnectionWrapper()


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(val: str) -> bytes:
    s = val.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode("ascii"))


def load_or_create_master_key() -> bytes:
    env_secret = os.environ.get("APP_SECRET_KEY", "").strip()
    if env_secret:
        digest = hashlib.sha256(env_secret.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest)

    key_file = os.path.join(BASE_DIR, ".master.key")
    if os.path.exists(key_file):
        try:
            with open(key_file, "rb") as f:
                raw = f.read().strip()
                if len(raw) == 44:
                    return raw
        except Exception:
            pass

    generated = Fernet.generate_key()
    try:
        with open(key_file, "wb") as f:
            f.write(generated)
    except Exception:
        pass
    return generated


MASTER_KEY = load_or_create_master_key()
CIPHER = Fernet(MASTER_KEY)


def encrypt_sensitive(plain_text: str) -> str:
    t = plain_text.strip()
    if not t:
        return ""
    if t.startswith("gAAAAA"):
        return t
    return CIPHER.encrypt(t.encode("utf-8")).decode("utf-8")


def decrypt_sensitive(cipher_text: str) -> str:
    t = cipher_text.strip()
    if not t:
        return ""
    if not t.startswith("gAAAAA"):
        return t
    try:
        return CIPHER.decrypt(t.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def blind_index_hash(value: str) -> str:
    clean = "".join(ch for ch in value if ch.isdigit())
    return hmac.new(MASTER_KEY, clean.encode("utf-8"), hashlib.sha256).hexdigest()


def identify_card_bin(digits: str) -> tuple[str, str]:
    d = "".join(ch for ch in digits if ch.isdigit())
    if len(d) >= 6 and d[:6] in UZ_BIN_PREFIXES:
        return UZ_BIN_PREFIXES[d[:6]]
    if d.startswith("9860"):
        return ("O'zbekiston banki", "Humo")
    if d.startswith("8600") or d.startswith("5614"):
        return ("O'zbekiston banki", "Uzcard")
    if d.startswith("4"):
        return ("Xalqaro karta", "Visa")
    if d.startswith("5"):
        return ("Xalqaro karta", "Mastercard")
    return ("Tijorat banki", "Karta")


def mask_holder_name(full_name: str) -> str:
    parts = [p for p in full_name.strip().split() if p]
    if not parts:
        return "Mijoz"
    if len(parts) == 1:
        return parts[0].upper()
    return f"{parts[0].upper()} {parts[1][0].upper()}."


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    client_ip = (
        request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown")
        .split(",")[0]
        .strip()
    )

    if request.url.path.startswith("/api/"):
        now = time.time()
        recent = [t for t in ip_requests[client_ip] if now - t < 60.0]
        if len(recent) >= 90:
            return Response(
                content=json.dumps({"detail": "Juda ko'p so'rov yuborildi. 1 daqiqa kuting."}),
                status_code=429,
                media_type="application/json",
            )
        recent.append(now)
        ip_requests[client_ip] = recent

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "frame-ancestors 'self' https://web.telegram.org https://*.telegram.org"
    )
    response.headers["Permissions-Policy"] = (
        "publickey-credentials-get=(self), publickey-credentials-create=(self)"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def get_client_ip(request: Request) -> str:
    return (
        request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown")
        .split(",")[0]
        .strip()
    )


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_public_base_url(request: Request) -> str:
    host = request.headers.get("host", "")
    if not host or host.startswith("localhost") or host.startswith("127.0.0.1"):
        return f"http://{get_local_ip()}:8000"
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return f"{proto}://{host}"


def hash_pin(pin: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return "pbkdf2$" + dk.hex()


def verify_pin(pin: str, salt: str, stored_hash: str) -> bool:
    if stored_hash.startswith("pbkdf2$"):
        return hmac.compare_digest(hash_pin(pin, salt), stored_hash)
    legacy = hashlib.sha256((salt + ":" + pin).encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored_hash)


def ua_fingerprint(request: Request) -> str:
    ua = request.headers.get("user-agent", "unknown")
    return hmac.new(MASTER_KEY, ua.encode("utf-8"), hashlib.sha256).hexdigest()[:20]


def mask_secret_token(token: str) -> str:
    t = token.strip()
    if not t:
        return ""
    if len(t) <= 12:
        return "*" * len(t)
    return f"{t[:9]}...{t[-4:]}"


def sanitize_text(val: str, max_len: int = 120) -> str:
    cleaned = " ".join(val.strip().split())[:max_len]
    return html.escape(cleaned, quote=True)


def normalize_phone(phone: str) -> str:
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) == 9:
        digits = "998" + digits
    if len(digits) == 12 and digits.startswith("998"):
        return f"+{digits[:3]} {digits[3:5]} {digits[5:8]}-{digits[8:10]}-{digits[10:12]}"
    return phone.strip()


def format_card_mask(digits16: str) -> str:
    d = "".join(ch for ch in digits16 if ch.isdigit())
    if len(d) == 16:
        return f"{d[:4]} {d[4:6]}** **** {d[12:]}"
    return digits16


def format_card_full(digits16: str) -> str:
    d = "".join(ch for ch in digits16 if ch.isdigit())
    if len(d) == 16:
        return f"{d[:4]} {d[4:8]} {d[8:12]} {d[12:]}"
    return digits16


def format_balance(amount: int) -> str:
    return f"{amount:,}".replace(",", " ") + " so'm"


def calculate_transfer_economics(amount: int) -> tuple[int, int]:
    fee = 0 if amount <= 100_000 else round(amount * 0.005)
    cashback = max(100, round(amount * 0.002)) if amount >= 10_000 else 0
    return fee, cashback


def calculate_payment_economics(category: str, amount: int) -> tuple[int, int]:
    fee = 0
    rate = 0.02 if category in ("electric", "gas", "water") else 0.015
    cashback = round(amount * rate)
    return fee, cashback


def clean_latin(text: str) -> str:
    replacements = {
        "‘": "'",
        "’": "'",
        "`": "'",
        "ʻ": "'",
        "ʼ": "'",
        "—": "-",
        "–": "-",
        "№": "No.",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def telegram_api_post(bot_token: str, method: str, payload_dict: dict) -> tuple[bool, str]:
    token = decrypt_sensitive(bot_token).strip()
    if not token:
        return False, "Markaziy Bot Token ulanmagan"

    url = f"https://api.telegram.org/bot{token}/{method}"
    payload = json.dumps(payload_dict).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=7) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("ok"):
                return True, "OK"
            return False, data.get("description", "Telegram xatosi")
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="ignore")
        try:
            desc = json.loads(err_body).get("description", f"HTTP {e.code}")
        except Exception:
            desc = f"Telegram API xatosi ({e.code})"
        return False, desc
    except Exception as e:
        return False, f"Ulanish xatosi: {str(e)}"


def send_telegram_message(bot_token: str, chat_id: str, text: str) -> tuple[bool, str]:
    cid = chat_id.strip()
    if not cid:
        return False, "Telegram Chat ID ulanmagan"
    return telegram_api_post(bot_token, "sendMessage", {"chat_id": cid, "text": text})


def get_central_bot_token() -> str:
    if ENV_BOT_TOKEN:
        return ENV_BOT_TOKEN
    with get_db() as conn:
        row = conn.execute("SELECT value FROM platform_config WHERE key = 'central_bot_token'").fetchone()
        if row and row["value"].strip():
            return decrypt_sensitive(row["value"].strip())
        u = conn.execute("SELECT tg_bot_token FROM users WHERE tg_bot_token != '' LIMIT 1").fetchone()
        return decrypt_sensitive(u["tg_bot_token"].strip()) if u else ""


def set_central_bot_token(token: str):
    t = token.strip()
    if not t or "..." in t:
        return
    enc = encrypt_sensitive(t)
    with get_db() as conn:
        if USE_POSTGRES:
            conn.execute(
                """INSERT INTO platform_config (key, value) VALUES (?, ?)
                   ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value""",
                ("central_bot_token", enc),
            )
        else:
            conn.execute(
                "INSERT OR REPLACE INTO platform_config (key, value) VALUES (?, ?)",
                ("central_bot_token", enc),
            )


def log_audit(user_id: int, event: str, detail: str, ip: str = "127.0.0.1", level: str = "info"):
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    with get_db() as conn:
        conn.execute(
            "INSERT INTO user_audit_logs (user_id, event, detail, ip, level, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, sanitize_text(event, 80), sanitize_text(detail, 200), sanitize_text(ip, 64), level, now_str),
        )


def init_db():
    pk_col = "SERIAL PRIMARY KEY" if USE_POSTGRES else "INTEGER PRIMARY KEY AUTOINCREMENT"
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS platform_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS users (
                id {pk_col},
                phone TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                pin_salt TEXT NOT NULL,
                pin_hash TEXT NOT NULL,
                guardian_name TEXT NOT NULL DEFAULT 'Yaqin qarindosh',
                guardian_phone TEXT NOT NULL DEFAULT '',
                guardian_enabled INTEGER NOT NULL DEFAULT 1,
                tg_bot_token TEXT NOT NULL DEFAULT '',
                tg_chat_id TEXT NOT NULL DEFAULT '',
                transfer_limit INTEGER NOT NULL DEFAULT 500000,
                cashback_balance INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
        """)
        if USE_POSTGRES:
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS cashback_balance INTEGER NOT NULL DEFAULT 0")
        else:
            try:
                conn.execute("ALTER TABLE users ADD COLUMN cashback_balance INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass

        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS user_biometrics (
                id {pk_col},
                user_id INTEGER NOT NULL,
                credential_id TEXT UNIQUE NOT NULL,
                public_key_b64 TEXT NOT NULL DEFAULT '',
                device_label TEXT NOT NULL DEFAULT 'Telefon',
                created_at TEXT NOT NULL
            )
        """)

        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS user_cards (
                id {pk_col},
                user_id INTEGER NOT NULL,
                bank TEXT NOT NULL,
                card_type TEXT NOT NULL,
                card_digits TEXT NOT NULL DEFAULT '',
                card_encrypted TEXT NOT NULL DEFAULT '',
                card_hash TEXT NOT NULL DEFAULT '',
                card_masked TEXT NOT NULL,
                balance INTEGER NOT NULL DEFAULT 0,
                theme TEXT NOT NULL DEFAULT 'blue',
                frozen INTEGER NOT NULL DEFAULT 0
            )
        """)
        if USE_POSTGRES:
            conn.execute("ALTER TABLE user_cards ADD COLUMN IF NOT EXISTS card_encrypted TEXT NOT NULL DEFAULT ''")
            conn.execute("ALTER TABLE user_cards ADD COLUMN IF NOT EXISTS card_hash TEXT NOT NULL DEFAULT ''")
        else:
            for col_sql in [
                "ALTER TABLE user_cards ADD COLUMN card_encrypted TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE user_cards ADD COLUMN card_hash TEXT NOT NULL DEFAULT ''",
            ]:
                try:
                    conn.execute(col_sql)
                except sqlite3.OperationalError:
                    pass

        legacy_rows = conn.execute(
            "SELECT id, card_digits FROM user_cards WHERE card_digits != '' AND card_digits != 'ENCRYPTED'"
        ).fetchall()
        for r in legacy_rows:
            raw_digits = r["card_digits"]
            conn.execute(
                "UPDATE user_cards SET card_encrypted = ?, card_hash = ?, card_digits = 'ENCRYPTED' WHERE id = ?",
                (encrypt_sensitive(raw_digits), blind_index_hash(raw_digits), r["id"]),
            )

        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS user_templates (
                id {pk_col},
                user_id INTEGER NOT NULL,
                alias TEXT NOT NULL,
                icon TEXT NOT NULL DEFAULT '👤',
                target_type TEXT NOT NULL DEFAULT 'transfer',
                card_encrypted TEXT NOT NULL DEFAULT '',
                card_masked TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '',
                provider TEXT NOT NULL DEFAULT '',
                account TEXT NOT NULL DEFAULT '',
                default_amount INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
        """)

        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS user_autopays (
                id {pk_col},
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                card_id INTEGER NOT NULL,
                category TEXT NOT NULL DEFAULT 'mobile',
                provider TEXT NOT NULL DEFAULT '',
                account TEXT NOT NULL DEFAULT '',
                amount INTEGER NOT NULL DEFAULT 0,
                day_of_month INTEGER NOT NULL DEFAULT 1,
                active INTEGER NOT NULL DEFAULT 1,
                last_paid_ym TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)

        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS user_transactions (
                id {pk_col},
                user_id INTEGER NOT NULL,
                tx_type TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                card_info TEXT NOT NULL,
                amount INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS user_orders (
                id {pk_col},
                user_id INTEGER NOT NULL,
                bank TEXT NOT NULL,
                address TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS user_certificates (
                cert_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                doc_type TEXT NOT NULL,
                holder_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS user_audit_logs (
                id {pk_col},
                user_id INTEGER NOT NULL,
                event TEXT NOT NULL,
                detail TEXT NOT NULL,
                ip TEXT NOT NULL,
                level TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        if cnt_row["cnt"] == 0:
            now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
            salt = secrets.token_hex(16)
            cur = conn.execute(
                """INSERT INTO users (phone, full_name, pin_salt, pin_hash, guardian_name, guardian_phone, guardian_enabled, transfer_limit, cashback_balance, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, 1, 500000, 14500, ?)""",
                (
                    "+998 90 123-45-67",
                    "Abdusalomov Muslimbek",
                    salt,
                    hash_pin("1234", salt),
                    "Oila nazorati (Vasiy)",
                    "+998 91 987-65-43",
                    now_str,
                ),
            )
            demo_uid = cur.lastrowid
            card1_id = None
            for bank_name, c_type, digits, bal, theme in [
                ("Xalq banki (Pensiya)", "Humo", "9860120145894521", 1450000, "emerald"),
                ("Kapitalbank", "Uzcard", "8600490277311094", 620000, "blue"),
            ]:
                c_cur = conn.execute(
                    """INSERT INTO user_cards (user_id, bank, card_type, card_digits, card_encrypted, card_hash, card_masked, balance, theme, frozen)
                       VALUES (?, ?, ?, 'ENCRYPTED', ?, ?, ?, ?, ?, 0)""",
                    (
                        demo_uid,
                        bank_name,
                        c_type,
                        encrypt_sensitive(digits),
                        blind_index_hash(digits),
                        format_card_mask(digits),
                        bal,
                        theme,
                    ),
                )
                if card1_id is None:
                    card1_id = c_cur.lastrowid

            conn.execute(
                """INSERT INTO user_templates (user_id, alias, icon, target_type, card_encrypted, card_masked, default_amount, created_at)
                   VALUES (?, 'Kapitalbank kartam', '💳', 'transfer', ?, '8600 49** **** 1094', 100000, ?)""",
                (demo_uid, encrypt_sensitive("8600490277311094"), now_str),
            )
            conn.execute(
                """INSERT INTO user_templates (user_id, alias, icon, target_type, category, provider, account, default_amount, created_at)
                   VALUES (?, 'Uy sveti', '⚡', 'pay', 'electric', 'Hududiy elektr tarmoqlari', '01234567', 50000, ?)""",
                (demo_uid, now_str),
            )
            if card1_id:
                conn.execute(
                    """INSERT INTO user_autopays (user_id, title, card_id, category, provider, account, amount, day_of_month, active, last_paid_ym, created_at)
                       VALUES (?, 'Uy interneti (Oylik)', ?, 'internet', 'Uzonline', '712004589', 99000, 10, 1, ?, ?)""",
                    (demo_uid, card1_id, datetime.now().strftime("%Y-%m"), now_str),
                )
            conn.execute(
                """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                   VALUES (?, 'in', 'pension', 'Pensiya jamg''armasi (Oylik)', 'Xalq banki (Pensiya)', 1450000, ?)""",
                (demo_uid, now_str),
            )


init_db()


def get_current_user_id(x_token: Optional[str], request: Request) -> int:
    if not x_token or x_token not in active_sessions:
        raise HTTPException(status_code=401, detail="Sessiya faol emas. Qayta kiring.")

    sess = active_sessions[x_token]
    now = time.time()
    if now > sess["expires"]:
        active_sessions.pop(x_token, None)
        raise HTTPException(status_code=401, detail="Sessiya vaqti tugadi. Qayta kiring.")

    if not hmac.compare_digest(sess["ua_hash"], ua_fingerprint(request)):
        uid = sess["user_id"]
        active_sessions.pop(x_token, None)
        log_audit(uid, "Xavfsizlik ogohlantirishi", "Token boshqa brauzerdan ishlatilishiga urinildi", get_client_ip(request), "danger")
        raise HTTPException(status_code=401, detail="Qurilma mos kelmadi. Qayta kiring.")

    sess["expires"] = now + SESSION_TTL_SECONDS
    return sess["user_id"]


def notify_user_tg(user_id: int, title: str, body: str):
    with get_db() as conn:
        u = conn.execute(
            "SELECT guardian_enabled, tg_bot_token, tg_chat_id FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    user_tok = decrypt_sensitive(u["tg_bot_token"]) if u and u["tg_bot_token"] else ""
    bot_token = user_tok or get_central_bot_token()
    if u and u["guardian_enabled"] and bot_token and u["tg_chat_id"]:
        now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
        send_telegram_message(bot_token, u["tg_chat_id"], f"{title}\n\n{body}\nVaqt: {now_str}")


# --- Pydantic modellari ---

class RegisterReq(BaseModel):
    full_name: str
    phone: str
    pin: str


class LoginReq(BaseModel):
    phone: str
    pin: str


class BioRegisterReq(BaseModel):
    credential_id: str
    public_key_b64: str = ""
    device_label: str = "Telefon"


class BioLoginOptsReq(BaseModel):
    phone: str
    credential_id: str


class BioLoginVerifyReq(BaseModel):
    credential_id: str
    authenticator_data_b64: str
    client_data_b64: str
    signature_b64: str


class AddCardReq(BaseModel):
    bank: str
    card_type: str
    card_number: str
    theme: str = "blue"
    initial_balance: int = 0


class LookupCardReq(BaseModel):
    card_number: str


class AddTemplateReq(BaseModel):
    alias: str
    icon: str = "👤"
    target_type: str = "transfer"
    card_number: str = ""
    category: str = ""
    provider: str = ""
    account: str = ""
    default_amount: int = 0


class AddAutopayReq(BaseModel):
    title: str
    card_id: int
    category: str
    provider: str
    account: str
    amount: int
    day_of_month: int = 1


class TopupReq(BaseModel):
    amount: int
    source_card_id: Optional[int] = None


class RedeemCashbackReq(BaseModel):
    card_id: int


class TransferReq(BaseModel):
    from_card_id: int
    to_card: str
    amount: int


class PayReq(BaseModel):
    from_card_id: int
    category: str
    provider: str
    account: str
    amount: int


class OtpReq(BaseModel):
    action: str
    card_id: Optional[int] = None
    bank: Optional[str] = None
    address: Optional[str] = None


class OtpVerifyReq(BaseModel):
    code: str


class SettingsReq(BaseModel):
    full_name: str
    guardian_name: str
    guardian_phone: str
    guardian_enabled: bool
    tg_bot_token: str = ""
    tg_chat_id: str = ""
    transfer_limit: int = 500000
    new_pin: Optional[str] = None


class TgLinkReq(BaseModel):
    chat_id: str


class TgDetectReq(BaseModel):
    bot_token: str = ""


class TgTestReq(BaseModel):
    bot_token: str = ""
    chat_id: str


class VoiceReq(BaseModel):
    text: str


class CertReq(BaseModel):
    doc_type: str
    holder_name: str


# --- PWA, Haqiqiy O'zbekcha Neural TTS va Frontend ---

def render_app_icon(size: int) -> bytes:
    img = Image.new("RGBA", (size, size), (26, 115, 232, 255))
    draw = ImageDraw.Draw(img)
    pad = int(size * 0.14)
    draw.rounded_rectangle([pad, pad, size - pad, size - pad], radius=int(size * 0.2), fill=(255, 255, 255, 255))
    inner = int(size * 0.28)
    draw.rounded_rectangle([inner, inner, size - inner, size - inner], radius=int(size * 0.12), fill=(15, 23, 42, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@app.get("/icon-192.png")
def get_icon_192():
    return Response(content=render_app_icon(192), media_type="image/png")


@app.get("/icon-512.png")
def get_icon_512():
    return Response(content=render_app_icon(512), media_type="image/png")


@app.get("/manifest.json")
def get_manifest():
    return JSONResponse(
        content={
            "name": "Yagona Bank — Raqamli Bank",
            "short_name": "Yagona Bank",
            "description": "Keksalar va oilalar uchun o'zbekcha ovozli AI raqamli bank",
            "start_url": "/",
            "display": "standalone",
            "background_color": "#f1f5f9",
            "theme_color": "#1a73e8",
            "orientation": "portrait",
            "icons": [
                {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
                {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
            ],
        }
    )


@app.get("/sw.js")
def get_service_worker():
    sw_code = """
    self.addEventListener('install', (e) => { self.skipWaiting(); });
    self.addEventListener('activate', (e) => { e.waitUntil(clients.claim()); });
    self.addEventListener('fetch', (e) => {
      if (e.request.method !== 'GET') return;
      e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
    });
    """
    return Response(content=sw_code, media_type="application/javascript")


@app.get("/api/tts")
async def uzbek_tts_audio(text: str):
    clean = " ".join(text.strip().split())[:260]
    if not clean:
        raise HTTPException(status_code=400, detail="Matn bo'sh")

    try:
        communicate = edge_tts.Communicate(clean, "uz-UZ-MadinaNeural")
        mp3_bytes = bytearray()
        async for chunk in communicate.stream():
            if chunk["type"] == "audio":
                mp3_bytes.extend(chunk["data"])
        if not mp3_bytes:
            raise RuntimeError("Audio oqimi bo'sh")
        return Response(content=bytes(mp3_bytes), media_type="audio/mpeg")
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"O'zbekcha TTS xatosi: {str(e)}")


@app.get("/")
def serve_frontend():
    if not os.path.exists(INDEX_PATH):
        return HTMLResponse(content="<h3>Serverda index.html topilmadi.</h3>", status_code=500)
    return FileResponse(INDEX_PATH)


# --- Auth: Ro'yxatdan o'tish va Kirish (PBKDF2-HMAC-SHA256 + WebAuthn Biometrics) ---

@app.post("/api/register")
def register_user(data: RegisterReq, request: Request):
    client_ip = get_client_ip(request)
    full_name = sanitize_text(data.full_name, 70)
    if len(full_name) < 3:
        raise HTTPException(status_code=400, detail="Ism va familiyangizni to'liq kiriting")

    phone = normalize_phone(data.phone)
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) < 9:
        raise HTTPException(status_code=400, detail="Telefon raqamini to'g'ri kiriting (masalan: 90 123 45 67)")

    pin_clean = "".join(ch for ch in data.pin if ch.isdigit())
    if len(pin_clean) != 4:
        raise HTTPException(status_code=400, detail="PIN-kod aniq 4 ta raqam bo'lishi kerak")
    if pin_clean in WEAK_PINS:
        raise HTTPException(status_code=400, detail="Juda oddiy PIN (1234, 1111) mumkin emas! Boshqa kod tanlang.")

    salt = secrets.token_hex(16)
    pin_h = hash_pin(pin_clean, salt)
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")

    with tx_lock, get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            exists = conn.execute("SELECT id FROM users WHERE phone = ?", (phone,)).fetchone()
            if exists:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Bu telefon raqami allaqachon ro'yxatdan o'tgan. Kirish oynasidan kiring.")

            cur = conn.execute(
                """INSERT INTO users (phone, full_name, pin_salt, pin_hash, guardian_name, guardian_phone, guardian_enabled, transfer_limit, cashback_balance, created_at)
                   VALUES (?, ?, ?, ?, 'Yaqin qarindosh', '', 1, 500000, 5000, ?)""",
                (phone, full_name, salt, pin_h, now_str),
            )
            uid = cur.lastrowid

            rand_mid = f"{secrets.randbelow(8999)+1000}{secrets.randbelow(8999)+1000}"
            card_digits = f"9860{rand_mid}2026"
            conn.execute(
                """INSERT INTO user_cards (user_id, bank, card_type, card_digits, card_encrypted, card_hash, card_masked, balance, theme, frozen)
                   VALUES (?, 'Yagona Virtual', 'Humo', 'ENCRYPTED', ?, ?, ?, 250000, 'indigo', 0)""",
                (uid, encrypt_sensitive(card_digits), blind_index_hash(card_digits), format_card_mask(card_digits)),
            )
            conn.execute(
                """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                   VALUES (?, 'in', 'bonus', 'Yangi mijoz bonusi + 5 000 keshbek', 'Yagona Virtual (Humo)', 250000, ?)""",
                (uid, now_str),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    token = secrets.token_urlsafe(32)
    active_sessions[token] = {
        "user_id": uid,
        "expires": time.time() + SESSION_TTL_SECONDS,
        "ua_hash": ua_fingerprint(request),
    }
    log_audit(uid, "Yangi akkaunt ochildi (AES-256)", f"{full_name} ({phone})", client_ip, "success")
    return {"ok": True, "token": token, "phone": phone, "full_name": full_name}


@app.post("/api/login")
def login_user(data: LoginReq, request: Request):
    client_ip = get_client_ip(request)
    now = time.time()
    fail_info = login_failures[client_ip]
    if now < fail_info["locked_until"]:
        rem = int(fail_info["locked_until"] - now)
        raise HTTPException(status_code=429, detail=f"Tizim bloklangan. {rem} soniya kuting.")

    phone = normalize_phone(data.phone)
    pin_clean = "".join(ch for ch in data.pin if ch.isdigit())

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE phone = ?", (phone,)).fetchone()

    if not user:
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")

    if not verify_pin(pin_clean, user["pin_salt"], user["pin_hash"]):
        fail_info["count"] += 1
        if fail_info["count"] >= 3:
            fail_info["locked_until"] = now + 30
            log_audit(user["id"], "Tizim bloklandi", "3 marta xato PIN terildi (30s blok)", client_ip, "danger")
            raise HTTPException(status_code=429, detail="3 marta xato terildi. 30 soniya kuting.")
        log_audit(user["id"], "Xato PIN urinishi", f"Noto'g'ri kod ({fail_info['count']}/3)", client_ip, "warning")
        raise HTTPException(
            status_code=401,
            detail=f"PIN-kod noto'g'ri! Qolgan urinish: {3 - fail_info['count']}",
        )

    fail_info["count"] = 0
    token = secrets.token_urlsafe(32)
    active_sessions[token] = {
        "user_id": user["id"],
        "expires": now + SESSION_TTL_SECONDS,
        "ua_hash": ua_fingerprint(request),
    }
    log_audit(user["id"], "Tizimga kirildi", f"{user['phone']} muvaffaqiyatli kirdi", client_ip, "success")
    return {"ok": True, "token": token, "phone": user["phone"], "full_name": user["full_name"]}


# --- Biometrik Autentifikatsiya (WebAuthn: Barmoq izi / FaceID) ---

@app.post("/api/biometric/register-options")
def biometric_register_options(request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    with get_db() as conn:
        u = conn.execute("SELECT phone, full_name FROM users WHERE id = ?", (uid,)).fetchone()
    if not u:
        raise HTTPException(status_code=404, detail="Foydalanuvchi topilmadi")

    challenge = secrets.token_bytes(32)
    bio_reg_challenges[uid] = {"challenge": challenge, "expires": time.time() + 120}
    user_id_bytes = f"yb-user-{uid}".encode("utf-8")

    return {
        "challenge_b64": b64url_encode(challenge),
        "user_id_b64": b64url_encode(user_id_bytes),
        "user_name": u["phone"],
        "user_display_name": u["full_name"],
    }


@app.post("/api/biometric/register")
def biometric_register_complete(data: BioRegisterReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    rec = bio_reg_challenges.pop(uid, None)
    if not rec or time.time() > rec["expires"]:
        raise HTTPException(status_code=400, detail="Biometrik tasdiqlash vaqti tugadi. Qayta urining.")

    cred_id = data.credential_id.strip()
    if not cred_id:
        raise HTTPException(status_code=400, detail="Biometrik kalit olinmadi")

    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    with get_db() as conn:
        conn.execute("DELETE FROM user_biometrics WHERE credential_id = ?", (cred_id,))
        conn.execute(
            """INSERT INTO user_biometrics (user_id, credential_id, public_key_b64, device_label, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (uid, cred_id, data.public_key_b64.strip(), sanitize_text(data.device_label, 40), now_str),
        )

    log_audit(uid, "Biometrik himoya ulandi", "Barmoq izi / FaceID muvaffaqiyatli faollashtirildi", client_ip, "success")
    return {"ok": True}


@app.delete("/api/biometric/disable")
def biometric_disable(request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    with get_db() as conn:
        conn.execute("DELETE FROM user_biometrics WHERE user_id = ?", (uid,))
    log_audit(uid, "Biometrik kirish o'chirildi", "Barmoq izi / FaceID olib tashlandi", get_client_ip(request), "warning")
    return {"ok": True}


@app.post("/api/biometric/login-options")
def biometric_login_options(data: BioLoginOptsReq):
    phone = normalize_phone(data.phone)
    cred_id = data.credential_id.strip()
    with get_db() as conn:
        u = conn.execute("SELECT id FROM users WHERE phone = ?", (phone,)).fetchone()
        if not u:
            raise HTTPException(status_code=404, detail="USER_NOT_FOUND")
        bio = conn.execute(
            "SELECT id FROM user_biometrics WHERE user_id = ? AND credential_id = ?",
            (u["id"], cred_id),
        ).fetchone()
        if not bio:
            raise HTTPException(status_code=404, detail="BIO_NOT_REGISTERED")

    challenge = secrets.token_bytes(32)
    bio_login_challenges[cred_id] = {
        "challenge": challenge,
        "user_id": u["id"],
        "expires": time.time() + 120,
    }
    return {"challenge_b64": b64url_encode(challenge), "credential_id": cred_id}


@app.post("/api/biometric/login")
def biometric_login_verify(data: BioLoginVerifyReq, request: Request):
    client_ip = get_client_ip(request)
    cred_id = data.credential_id.strip()
    rec = bio_login_challenges.pop(cred_id, None)
    if not rec or time.time() > rec["expires"]:
        raise HTTPException(status_code=400, detail="Biometrik sessiya muddati tugadi. Qayta urining.")

    try:
        client_data_bytes = b64url_decode(data.client_data_b64)
        client_data = json.loads(client_data_bytes.decode("utf-8"))
        if client_data.get("type") != "webauthn.get":
            raise ValueError("Noto'g'ri WebAuthn turi")
        if not hmac.compare_digest(client_data.get("challenge", ""), b64url_encode(rec["challenge"])):
            raise ValueError("Challenge mos kelmadi")

        auth_data = b64url_decode(data.authenticator_data_b64)
        if len(auth_data) < 37:
            raise ValueError("Authenticator ma'lumoti qisqa")
        flags = auth_data[32]
        if not (flags & 0x01):
            raise ValueError("Foydalanuvchi tasdig'i aniqlanmadi")

        with get_db() as conn:
            bio = conn.execute(
                "SELECT * FROM user_biometrics WHERE user_id = ? AND credential_id = ?",
                (rec["user_id"], cred_id),
            ).fetchone()
            user = conn.execute("SELECT * FROM users WHERE id = ?", (rec["user_id"],)).fetchone()

        if not bio or not user:
            raise HTTPException(status_code=404, detail="Biometrik yozuv topilmadi")

        if bio["public_key_b64"]:
            pub_bytes = b64url_decode(bio["public_key_b64"])
            pub_key = serialization.load_der_public_key(pub_bytes)
            sig_bytes = b64url_decode(data.signature_b64)
            signed_payload = auth_data + hashlib.sha256(client_data_bytes).digest()
            if isinstance(pub_key, ec.EllipticCurvePublicKey):
                pub_key.verify(sig_bytes, signed_payload, ec.ECDSA(hashes.SHA256()))
            else:
                pub_key.verify(sig_bytes, signed_payload, padding.PKCS1v15(), hashes.SHA256())
    except HTTPException:
        raise
    except Exception as e:
        log_audit(rec["user_id"], "Biometrik kirish xatosi", str(e)[:120], client_ip, "danger")
        raise HTTPException(status_code=401, detail="Biometrik imzo tasdiqlanmadi")

    token = secrets.token_urlsafe(32)
    active_sessions[token] = {
        "user_id": user["id"],
        "expires": time.time() + SESSION_TTL_SECONDS,
        "ua_hash": ua_fingerprint(request),
    }
    log_audit(user["id"], "Barmoq izi / FaceID kirish", f"{user['phone']} biometrik kirdi", client_ip, "success")
    return {"ok": True, "token": token, "phone": user["phone"], "full_name": user["full_name"]}


@app.post("/api/logout")
def logout_user(request: Request, x_token: Optional[str] = Header(None)):
    if x_token and x_token in active_sessions:
        uid = active_sessions[x_token]["user_id"]
        active_sessions.pop(x_token, None)
        log_audit(uid, "Tizimdan chiqildi", "Sessiya yakunlandi", get_client_ip(request), "info")
    return {"ok": True}


# --- Oylik Avtoto'lovlar (Autopayments) ---

def process_due_autopays_for_user(uid: int) -> list[str]:
    now = datetime.now()
    current_ym = now.strftime("%Y-%m")
    today_day = now.day
    paid_titles = []

    with get_db() as conn:
        due_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM user_autopays WHERE user_id = ? AND active = 1 AND day_of_month <= ? AND last_paid_ym != ?",
                (uid, today_day, current_ym),
            ).fetchall()
        ]

    for ap in due_rows:
        try:
            execute_payment_db(
                uid,
                ap["card_id"],
                ap["category"],
                ap["provider"],
                ap["account"],
                ap["amount"],
                "autopay-system",
                title_prefix=f"Avtoto'lov ({ap['title']}): ",
            )
            with get_db() as conn:
                conn.execute("UPDATE user_autopays SET last_paid_ym = ? WHERE id = ?", (current_ym, ap["id"]))
            paid_titles.append(ap["title"])
        except HTTPException:
            key = (ap["id"], current_ym)
            if key not in autopay_low_bal_notified:
                autopay_low_bal_notified.add(key)
                log_audit(uid, "Avtoto'lov kechiktirildi", f"{ap['title']}: kartada mablag' yetarli emas", "autopay-system", "warning")
                notify_user_tg(
                    uid,
                    "⚠️ YAGONA BANK — AVTOTO'LOV ESLATMASI",
                    f"Oylik avtoto'lov ({ap['title']} — {format_balance(ap['amount'])}) uchun kartada mablag' yetarli bo'lmadi.",
                )

    return paid_titles


@app.post("/api/autopays/add")
def add_autopay(data: AddAutopayReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    title = sanitize_text(data.title, 45)
    if len(title) < 2:
        raise HTTPException(status_code=400, detail="Avtoto'lov nomini kiriting (masalan: Uy interneti)")
    if not data.account.strip():
        raise HTTPException(status_code=400, detail="Telefon raqami yoki hisob raqamini kiriting")
    if data.amount < 1000:
        raise HTTPException(status_code=400, detail="Minimal summa: 1 000 so'm")
    if data.day_of_month < 1 or data.day_of_month > 28:
        raise HTTPException(status_code=400, detail="To'lov kuni 1 dan 28 gacha bo'lishi kerak")

    with get_db() as conn:
        c = conn.execute("SELECT id FROM user_cards WHERE id = ? AND user_id = ?", (data.card_id, uid)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Tanlangan karta topilmadi")

        now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
        conn.execute(
            """INSERT INTO user_autopays (user_id, title, card_id, category, provider, account, amount, day_of_month, active, last_paid_ym, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, '', ?)""",
            (
                uid,
                title,
                data.card_id,
                sanitize_text(data.category, 20) or "mobile",
                sanitize_text(data.provider, 45) or "Uzmobile",
                sanitize_text(data.account, 40),
                data.amount,
                data.day_of_month,
                now_str,
            ),
        )

    log_audit(uid, "Avtoto'lov qo'shildi", f"{title}: {format_balance(data.amount)} (har oy {data.day_of_month}-sana)", get_client_ip(request), "success")
    return {"ok": True}


@app.post("/api/autopays/{ap_id}/toggle")
def toggle_autopay(ap_id: int, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    with get_db() as conn:
        row = conn.execute("SELECT active FROM user_autopays WHERE id = ? AND user_id = ?", (ap_id, uid)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Avtoto'lov topilmadi")
        new_state = 0 if row["active"] else 1
        conn.execute("UPDATE user_autopays SET active = ? WHERE id = ? AND user_id = ?", (new_state, ap_id, uid))
    return {"ok": True, "active": bool(new_state)}


@app.post("/api/autopays/{ap_id}/run-now")
def run_autopay_now(ap_id: int, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)
    with get_db() as conn:
        ap = conn.execute("SELECT * FROM user_autopays WHERE id = ? AND user_id = ?", (ap_id, uid)).fetchone()
    if not ap:
        raise HTTPException(status_code=404, detail="Avtoto'lov topilmadi")

    _, cashback = calculate_payment_economics(ap["category"], ap["amount"])
    execute_payment_db(
        uid,
        ap["card_id"],
        ap["category"],
        ap["provider"],
        ap["account"],
        ap["amount"],
        client_ip,
        title_prefix=f"Avtoto'lov ({ap['title']}): ",
    )
    current_ym = datetime.now().strftime("%Y-%m")
    with get_db() as conn:
        conn.execute("UPDATE user_autopays SET last_paid_ym = ? WHERE id = ?", (current_ym, ap_id))
    return {"ok": True, "cashback": cashback}


@app.delete("/api/autopays/{ap_id}")
def delete_autopay(ap_id: int, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    with get_db() as conn:
        conn.execute("DELETE FROM user_autopays WHERE id = ? AND user_id = ?", (ap_id, uid))
    return {"ok": True}


# --- Foydalanuvchi holati, Kartalar, Shablonlar va Karta egasini aniqlash ---

@app.get("/api/state")
def get_state(request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    auto_paid_now = process_due_autopays_for_user(uid)
    central_token = get_central_bot_token()

    with get_db() as conn:
        u = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        cards_raw = [dict(r) for r in conn.execute("SELECT * FROM user_cards WHERE user_id = ? ORDER BY id ASC", (uid,)).fetchall()]
        tpl_raw = [dict(r) for r in conn.execute("SELECT * FROM user_templates WHERE user_id = ? ORDER BY id ASC", (uid,)).fetchall()]
        ap_raw = [dict(r) for r in conn.execute("SELECT * FROM user_autopays WHERE user_id = ? ORDER BY id DESC", (uid,)).fetchall()]
        txs = [dict(r) for r in conn.execute("SELECT * FROM user_transactions WHERE user_id = ? ORDER BY id DESC LIMIT 25", (uid,)).fetchall()]
        orders = [dict(r) for r in conn.execute("SELECT * FROM user_orders WHERE user_id = ? ORDER BY id DESC", (uid,)).fetchall()]
        bio_cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM user_biometrics WHERE user_id = ?", (uid,)).fetchone()
        bio_count = bio_cnt_row["cnt"] if bio_cnt_row else 0

    card_map = {}
    cards = []
    for c in cards_raw:
        decrypted_digits = decrypt_sensitive(c.get("card_encrypted", "")) or c.get("card_digits", "")
        c["card_digits"] = decrypted_digits
        c["card_full"] = format_card_full(decrypted_digits)
        c.pop("card_encrypted", None)
        c.pop("card_hash", None)
        cards.append(c)
        card_map[c["id"]] = c["bank"]

    autopays = []
    for ap in ap_raw:
        ap["card_name"] = card_map.get(ap["card_id"], "Karta")
        autopays.append(ap)

    templates = []
    for t in tpl_raw:
        t["card_digits"] = decrypt_sensitive(t.get("card_encrypted", ""))
        t.pop("card_encrypted", None)
        templates.append(t)

    total_balance = sum(c["balance"] for c in cards if not c["frozen"])
    user_tok = decrypt_sensitive(u["tg_bot_token"]) if u["tg_bot_token"] else ""
    effective_token = user_tok or central_token
    tg_connected = bool(effective_token and u["tg_chat_id"].strip())

    return {
        "user": {
            "id": u["id"],
            "full_name": u["full_name"],
            "phone": u["phone"],
            "guardian_name": u["guardian_name"],
            "guardian_phone": u["guardian_phone"],
            "guardian_enabled": bool(u["guardian_enabled"]),
            "tg_bot_token_masked": mask_secret_token(effective_token),
            "central_bot_ready": bool(central_token),
            "tg_chat_id": u["tg_chat_id"],
            "tg_connected": tg_connected,
            "transfer_limit": u["transfer_limit"],
            "cashback_balance": u["cashback_balance"],
            "biometric_count": bio_count,
            "db_engine": "postgresql" if USE_POSTGRES else "sqlite",
        },
        "total_balance": total_balance,
        "cards": cards,
        "templates": templates,
        "autopays": autopays,
        "auto_paid_now": auto_paid_now,
        "transactions": txs,
        "orders": orders,
        "mobile_url": get_public_base_url(request),
    }


@app.post("/api/cards/lookup")
def lookup_card_holder(data: LookupCardReq, request: Request, x_token: Optional[str] = Header(None)):
    get_current_user_id(x_token, request)
    digits = "".join(ch for ch in data.card_number if ch.isdigit())
    if len(digits) < 4:
        return {"found": False, "bank": "", "card_type": "", "owner_masked": ""}

    bank_name, card_type = identify_card_bin(digits)
    if len(digits) < 16:
        return {
            "found": False,
            "bank": bank_name,
            "card_type": card_type,
            "owner_masked": "",
        }

    c_hash = blind_index_hash(digits)
    with get_db() as conn:
        row = conn.execute(
            """SELECT u.full_name, c.bank, c.card_type, c.frozen
               FROM user_cards c
               JOIN users u ON c.user_id = u.id
               WHERE c.card_hash = ?""",
            (c_hash,),
        ).fetchone()

    if row:
        return {
            "found": True,
            "bank": row["bank"],
            "card_type": row["card_type"],
            "owner_masked": mask_holder_name(row["full_name"]),
            "frozen": bool(row["frozen"]),
        }

    return {
        "found": False,
        "bank": bank_name,
        "card_type": card_type,
        "owner_masked": "Tashqi karta (Uzcard/Humo tarmog'i)",
        "frozen": False,
    }


@app.post("/api/templates/add")
def add_template(data: AddTemplateReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    alias = sanitize_text(data.alias, 32)
    if len(alias) < 2:
        raise HTTPException(status_code=400, detail="Shablon nomini kiriting (masalan: O'g'lim yoki Uy sveti)")

    icon = sanitize_text(data.icon, 8) or "👤"
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")

    if data.target_type == "pay":
        if not data.account.strip():
            raise HTTPException(status_code=400, detail="Hisob raqami yoki telefon raqamini kiriting")
        with get_db() as conn:
            conn.execute(
                """INSERT INTO user_templates (user_id, alias, icon, target_type, category, provider, account, default_amount, created_at)
                   VALUES (?, ?, ?, 'pay', ?, ?, ?, ?, ?)""",
                (
                    uid,
                    alias,
                    icon,
                    sanitize_text(data.category, 20) or "mobile",
                    sanitize_text(data.provider, 45) or "Uzmobile",
                    sanitize_text(data.account, 40),
                    max(0, data.default_amount),
                    now_str,
                ),
            )
        return {"ok": True}

    digits = "".join(ch for ch in data.card_number if ch.isdigit())
    if len(digits) != 16:
        raise HTTPException(status_code=400, detail="Qabul qiluvchi karta raqami 16 ta raqam bo'lishi kerak")

    with get_db() as conn:
        conn.execute(
            """INSERT INTO user_templates (user_id, alias, icon, target_type, card_encrypted, card_masked, default_amount, created_at)
               VALUES (?, ?, ?, 'transfer', ?, ?, ?, ?)""",
            (uid, alias, icon, encrypt_sensitive(digits), format_card_mask(digits), max(0, data.default_amount), now_str),
        )
    return {"ok": True}


@app.delete("/api/templates/{tpl_id}")
def delete_template(tpl_id: int, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    with get_db() as conn:
        conn.execute("DELETE FROM user_templates WHERE id = ? AND user_id = ?", (tpl_id, uid))
    return {"ok": True}


@app.post("/api/cashback/redeem")
def redeem_cashback(data: RedeemCashbackReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")

    with tx_lock, get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            u = conn.execute("SELECT cashback_balance FROM users WHERE id = ?", (uid,)).fetchone()
            cb = u["cashback_balance"] if u else 0
            if cb < 1000:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Keshbekni o'tkazish uchun kamida 1 000 so'm yig'ilishi kerak")

            c = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (data.card_id, uid)).fetchone()
            if not c:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=404, detail="Karta topilmadi")
            if c["frozen"]:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Muzlatilgan kartaga keshbek o'tkazib bo'lmaydi")

            conn.execute("UPDATE users SET cashback_balance = 0 WHERE id = ?", (uid,))
            conn.execute("UPDATE user_cards SET balance = balance + ? WHERE id = ?", (cb, data.card_id))
            conn.execute(
                """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                   VALUES (?, 'in', 'cashback', 'Jamg''arilgan keshbek o''tkazildi', ?, ?, ?)""",
                (uid, c["bank"], cb, now_str),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    log_audit(uid, "Keshbek kartaga o'tkazildi", f"+{format_balance(cb)} -> {c['bank']}", client_ip, "success")
    return {"ok": True, "redeemed": cb}


@app.post("/api/cards/add")
def add_card(data: AddCardReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    digits = "".join(ch for ch in data.card_number if ch.isdigit())
    if len(digits) != 16:
        raise HTTPException(status_code=400, detail="Karta raqami aniq 16 ta raqamdan iborat bo'lishi kerak")
    if data.initial_balance < 0 or data.initial_balance > 500_000_000:
        raise HTTPException(status_code=400, detail="Boshlang'ich balans noto'g'ri")

    auto_bank, auto_type = identify_card_bin(digits)
    safe_bank = sanitize_text(data.bank, 45) or auto_bank
    safe_type = sanitize_text(data.card_type, 20) or auto_type
    allowed_themes = {"blue", "emerald", "indigo", "amber", "dark"}
    theme = data.theme if data.theme in allowed_themes else "blue"
    c_hash = blind_index_hash(digits)

    with tx_lock, get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            dup = conn.execute("SELECT id FROM user_cards WHERE card_hash = ?", (c_hash,)).fetchone()
            if dup:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Bu karta raqami tizimda allaqachon mavjud")

            conn.execute(
                """INSERT INTO user_cards (user_id, bank, card_type, card_digits, card_encrypted, card_hash, card_masked, balance, theme, frozen)
                   VALUES (?, ?, ?, 'ENCRYPTED', ?, ?, ?, ?, ?, 0)""",
                (uid, safe_bank, safe_type, encrypt_sensitive(digits), c_hash, format_card_mask(digits), data.initial_balance, theme),
            )
            if data.initial_balance > 0:
                now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
                conn.execute(
                    """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                       VALUES (?, 'in', 'topup', 'Karta qo''shildi (Boshlang''ich balans)', ?, ?, ?)""",
                    (uid, safe_bank, data.initial_balance, now_str),
                )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    log_audit(uid, "Yangi karta ulandi (AES-256)", f"{safe_bank} ({format_card_mask(digits)})", client_ip, "success")
    return {"ok": True}


@app.post("/api/cards/{card_id}/topup")
def topup_card(card_id: int, data: TopupReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    if data.amount < 1000 or data.amount > 100_000_000:
        raise HTTPException(status_code=400, detail="To'ldirish summasi 1 000 dan 100 000 000 so'mgacha")

    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    with tx_lock, get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            target = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (card_id, uid)).fetchone()
            if not target:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=404, detail="Karta topilmadi")
            if target["frozen"]:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Muzlatilgan kartani to'ldirib bo'lmaydi")

            if data.source_card_id:
                if data.source_card_id == card_id:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="Bir xil kartadan o'ziga o'tkazib bo'lmaydi")
                src = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (data.source_card_id, uid)).fetchone()
                if not src:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=404, detail="Manba karta topilmadi")
                if src["frozen"]:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail="Manba karta muzlatilgan")
                if data.amount > src["balance"]:
                    conn.execute("ROLLBACK")
                    raise HTTPException(status_code=400, detail=f"{src['bank']} kartasida mablag' yetarli emas")

                conn.execute("UPDATE user_cards SET balance = balance - ? WHERE id = ?", (data.amount, data.source_card_id))
                conn.execute("UPDATE user_cards SET balance = balance + ? WHERE id = ?", (data.amount, card_id))
                conn.execute(
                    """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                       VALUES (?, 'out', 'transfer', ?, ?, ?, ?)""",
                    (uid, f"O'z kartasiga o'tkazma ({target['bank']})", src["bank"], data.amount, now_str),
                )
                conn.execute(
                    """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                       VALUES (?, 'in', 'topup', ?, ?, ?, ?)""",
                    (uid, f"Kartadan to'ldirildi ({src['bank']})", target["bank"], data.amount, now_str),
                )
                conn.execute("COMMIT")
                log_audit(uid, "Kartalararo to'ldirish", f"{src['bank']} -> {target['bank']}: {format_balance(data.amount)}", client_ip, "success")
                return {"ok": True, "mode": "card_to_card"}

            conn.execute("UPDATE user_cards SET balance = balance + ? WHERE id = ?", (data.amount, card_id))
            conn.execute(
                """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                   VALUES (?, 'in', 'topup', 'Sinov balansi to''ldirildi', ?, ?, ?)""",
                (uid, target["bank"], data.amount, now_str),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    log_audit(uid, "Sinov hisob to'ldirildi", f"{target['bank']}: +{format_balance(data.amount)}", client_ip, "info")
    return {"ok": True, "mode": "demo"}


@app.post("/api/cards/{card_id}/freeze")
def freeze_card(card_id: int, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)
    with get_db() as conn:
        c = conn.execute("SELECT bank FROM user_cards WHERE id = ? AND user_id = ?", (card_id, uid)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Karta topilmadi")
        conn.execute("UPDATE user_cards SET frozen = 1 WHERE id = ? AND user_id = ?", (card_id, uid))

    log_audit(uid, "SOS: Karta muzlatildi", f"{c['bank']} kartasi bloklandi", client_ip, "danger")
    notify_user_tg(
        uid,
        "🚨 YAGONA BANK — SOS OGOHLANTIRISH!",
        f"Karta zudlik bilan muzlatildi: {c['bank']}\nKartani qayta faollashtirish uchun 2FA tasdig'ingiz talab qilinadi.",
    )
    return {"ok": True}


@app.delete("/api/cards/{card_id}")
def delete_card(card_id: int, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)
    with get_db() as conn:
        c = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (card_id, uid)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Karta topilmadi")
        conn.execute("DELETE FROM user_cards WHERE id = ? AND user_id = ?", (card_id, uid))
        conn.execute("DELETE FROM user_autopays WHERE card_id = ? AND user_id = ?", (card_id, uid))

    log_audit(uid, "Karta o'chirildi", f"{c['bank']} ({c['card_masked']})", client_ip, "warning")
    return {"ok": True}


# --- O'tkazmalar (P2P) va To'lovlar ---

def execute_transfer_db(uid: int, from_card_id: int, to_card: str, amount: int, client_ip: str):
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    masked_to = format_card_mask(to_card)
    to_hash = blind_index_hash(to_card)
    fee, cashback = calculate_transfer_economics(amount)
    total_debit = amount + fee

    with tx_lock, get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            sender_user = conn.execute("SELECT full_name FROM users WHERE id = ?", (uid,)).fetchone()
            c = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (from_card_id, uid)).fetchone()
            if not c:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=404, detail="Karta topilmadi")
            if c["frozen"]:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Muzlatilgan kartadan pul o'tkazib bo'lmaydi")
            if total_debit > c["balance"]:
                conn.execute("ROLLBACK")
                raise HTTPException(
                    status_code=400,
                    detail=f"Mablag' yetarli emas (Summa + komissiya: {format_balance(total_debit)})",
                )

            conn.execute("UPDATE user_cards SET balance = balance - ? WHERE id = ?", (total_debit, from_card_id))
            if cashback > 0:
                conn.execute("UPDATE users SET cashback_balance = cashback_balance + ? WHERE id = ?", (cashback, uid))

            recipient_card = conn.execute("SELECT * FROM user_cards WHERE card_hash = ?", (to_hash,)).fetchone()
            fee_note = f" • Komissiya: {format_balance(fee)}" if fee > 0 else " • 0% komissiya"
            cb_note = f" (+{format_balance(cashback)} keshbek)" if cashback > 0 else ""
            title_out = f"O'tkazma ({masked_to}){fee_note}{cb_note}"

            if recipient_card:
                rec_user = conn.execute("SELECT full_name FROM users WHERE id = ?", (recipient_card["user_id"],)).fetchone()
                rec_name = mask_holder_name(rec_user["full_name"]) if rec_user else "Mijoz"
                title_out = f"O'tkazma: {rec_name} ({masked_to}){fee_note}{cb_note}"
                conn.execute("UPDATE user_cards SET balance = balance + ? WHERE id = ?", (amount, recipient_card["id"]))
                conn.execute(
                    """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                       VALUES (?, 'in', 'transfer', ?, ?, ?, ?)""",
                    (
                        recipient_card["user_id"],
                        f"Kirim: {mask_holder_name(sender_user['full_name'])}",
                        recipient_card["bank"],
                        amount,
                        now_str,
                    ),
                )

            conn.execute(
                """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                   VALUES (?, 'out', 'transfer', ?, ?, ?, ?)""",
                (uid, title_out, c["bank"], total_debit, now_str),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    log_audit(
        uid,
        "P2P o'tkazma bajarildi",
        f"{c['bank']} -> {masked_to}: {format_balance(amount)} (Komissiya: {format_balance(fee)}, Keshbek: +{format_balance(cashback)})",
        client_ip,
        "success",
    )
    notify_user_tg(
        uid,
        "💸 YAGONA BANK — O'TKAZMA KVITANSIYASI",
        f"Kartadan: {c['bank']}\nQabul qiluvchi: {masked_to}\nSumma: {format_balance(amount)}\nKomissiya: {format_balance(fee)}\nKeshbek: +{format_balance(cashback)}",
    )


def execute_payment_db(
    uid: int,
    from_card_id: int,
    category: str,
    provider: str,
    account: str,
    amount: int,
    client_ip: str,
    title_prefix: str = "",
):
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    safe_prov = sanitize_text(provider, 50)
    safe_acc = sanitize_text(account, 40)
    fee, cashback = calculate_payment_economics(category, amount)
    total_debit = amount + fee

    with tx_lock, get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            c = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (from_card_id, uid)).fetchone()
            if not c:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=404, detail="Karta topilmadi")
            if c["frozen"]:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Muzlatilgan kartadan to'lov qilib bo'lmaydi")
            if total_debit > c["balance"]:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="Kartada mablag' yetarli emas")

            conn.execute("UPDATE user_cards SET balance = balance - ? WHERE id = ?", (total_debit, from_card_id))
            if cashback > 0:
                conn.execute("UPDATE users SET cashback_balance = cashback_balance + ? WHERE id = ?", (cashback, uid))

            cb_note = f" • +{format_balance(cashback)} keshbek" if cashback > 0 else ""
            tx_title = f"{title_prefix}{safe_prov} ({safe_acc}){cb_note}"
            conn.execute(
                """INSERT INTO user_transactions (user_id, tx_type, category, title, card_info, amount, created_at)
                   VALUES (?, 'out', ?, ?, ?, ?, ?)""",
                (uid, sanitize_text(category, 20), tx_title, c["bank"], total_debit, now_str),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    log_audit(
        uid,
        "Avtoto'lov bajarildi" if title_prefix else "To'lov bajarildi",
        f"{safe_prov} [{safe_acc}]: {format_balance(amount)} (Keshbek: +{format_balance(cashback)})",
        client_ip,
        "success",
    )
    notify_user_tg(
        uid,
        "🧾 YAGONA BANK — TO'LOV KVITANSIYASI",
        f"Xizmat: {title_prefix}{safe_prov}\nHisob raqam: {safe_acc}\nSumma: {format_balance(amount)}\nKomissiya: {format_balance(fee)}\nKeshbek: +{format_balance(cashback)}",
    )


def create_user_otp(uid: int, reason: str, payload: dict, client_ip: str, u: sqlite3.Row):
    code = str(secrets.randbelow(9000) + 1000)
    pending_otps[uid] = {
        "code": code,
        "expires": time.time() + 180,
        "attempts": 0,
        "payload": payload,
    }

    user_tok = decrypt_sensitive(u["tg_bot_token"]) if u["tg_bot_token"] else ""
    bot_token = user_tok or get_central_bot_token()
    tg_msg = (
        f"🔐 YAGONA BANK — TASDIQLASH KODI (2FA)\n\n"
        f"Amal: {reason}\n"
        f"Tasdiqlash kodi: {code}\n\n"
        f"⚠️ Agar bu amalni yaqiningiz bajarmayotgan bo'lsa, kodni HECH KIMGA BERMANG!"
    )
    tg_ok, tg_err = send_telegram_message(bot_token, u["tg_chat_id"], tg_msg)

    if tg_ok:
        log_audit(uid, "Telegram 2FA yuborildi", f"{reason} -> Chat ID: {u['tg_chat_id']}", client_ip, "warning")
        return {
            "require_otp": True,
            "tg_sent": True,
            "reason": f"{reason}. Tasdiqlash kodi {u['guardian_name']} ning Telegramiga yuborildi!",
            "sms_preview": None,
        }

    log_audit(uid, "2FA kodi yaratildi (Sinov)", f"{reason} ({tg_err})", client_ip, "warning")
    return {
        "require_otp": True,
        "tg_sent": False,
        "reason": f"{reason}. Telegram ulanmagan — sinov kodi ekranga chiqarildi.",
        "sms_preview": f"{reason}. Tasdiqlash kodi: {code}",
    }


@app.post("/api/transfer/initiate")
def initiate_transfer(data: TransferReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    clean_to = "".join(ch for ch in data.to_card if ch.isdigit())
    if len(clean_to) != 16:
        raise HTTPException(status_code=400, detail="Qabul qiluvchi karta raqami 16 ta raqam bo'lishi kerak")
    if data.amount < 1000:
        raise HTTPException(status_code=400, detail="Minimal o'tkazma summasi: 1 000 so'm")

    fee, cashback = calculate_transfer_economics(data.amount)
    total_debit = data.amount + fee

    with get_db() as conn:
        c = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (data.from_card_id, uid)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Karta topilmadi")
        if c["frozen"]:
            raise HTTPException(status_code=400, detail="Bu karta muzlatilgan! Avval kartani faollashtiring.")
        if total_debit > c["balance"]:
            raise HTTPException(
                status_code=400,
                detail=f"Mablag' yetarli emas (Jami: {format_balance(total_debit)}, Balans: {format_balance(c['balance'])})",
            )
        u = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    masked_to = format_card_mask(clean_to)
    amount_fmt = format_balance(data.amount)

    if u["guardian_enabled"] and data.amount > u["transfer_limit"]:
        reason = f"Katta summa o'tkazmasi ({amount_fmt} -> {masked_to})"
        payload = {
            "action": "transfer",
            "from_card_id": data.from_card_id,
            "to_card": clean_to,
            "amount": data.amount,
        }
        return create_user_otp(uid, reason, payload, client_ip, u)

    execute_transfer_db(uid, data.from_card_id, clean_to, data.amount, client_ip)
    return {"require_otp": False, "fee": fee, "cashback": cashback}


@app.post("/api/pay")
def initiate_payment(data: PayReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    if not data.account.strip():
        raise HTTPException(status_code=400, detail="Telefon raqami yoki hisob raqamini kiriting")
    if data.amount < 1000:
        raise HTTPException(status_code=400, detail="Minimal to'lov summasi: 1 000 so'm")

    fee, cashback = calculate_payment_economics(data.category, data.amount)

    with get_db() as conn:
        c = conn.execute("SELECT * FROM user_cards WHERE id = ? AND user_id = ?", (data.from_card_id, uid)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Karta topilmadi")
        if c["frozen"]:
            raise HTTPException(status_code=400, detail="Bu karta muzlatilgan!")
        if data.amount + fee > c["balance"]:
            raise HTTPException(status_code=400, detail=f"Mablag' yetarli emas (Balans: {format_balance(c['balance'])})")
        u = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    if u["guardian_enabled"] and data.amount > u["transfer_limit"]:
        reason = f"Katta to'lov: {sanitize_text(data.provider, 40)} ({format_balance(data.amount)})"
        payload = {
            "action": "pay",
            "from_card_id": data.from_card_id,
            "category": data.category,
            "provider": data.provider,
            "account": data.account,
            "amount": data.amount,
        }
        return create_user_otp(uid, reason, payload, client_ip, u)

    execute_payment_db(uid, data.from_card_id, data.category, data.provider, data.account, data.amount, client_ip)
    return {"require_otp": False, "fee": fee, "cashback": cashback}


@app.post("/api/otp/request")
def request_otp(data: OtpReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    with get_db() as conn:
        u = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        reason = ""
        if data.action == "unfreeze":
            c = conn.execute("SELECT bank FROM user_cards WHERE id = ? AND user_id = ?", (data.card_id, uid)).fetchone()
            if not c:
                raise HTTPException(status_code=404, detail="Karta topilmadi")
            reason = f"{c['bank']} kartasini blokdan chiqarish"
        elif data.action == "order_card":
            reason = f"{sanitize_text(data.bank or '', 60)} uchun yangi karta buyurtmasi"

    if not u["guardian_enabled"]:
        execute_sensitive_action(uid, data.model_dump(), client_ip)
        return {"require_otp": False}

    return create_user_otp(uid, reason, data.model_dump(), client_ip, u)


def execute_sensitive_action(uid: int, action_data: dict, client_ip: str):
    act = action_data["action"]
    if act == "unfreeze":
        with get_db() as conn:
            c = conn.execute("SELECT bank FROM user_cards WHERE id = ? AND user_id = ?", (action_data["card_id"], uid)).fetchone()
            conn.execute("UPDATE user_cards SET frozen = 0 WHERE id = ? AND user_id = ?", (action_data["card_id"], uid))
        log_audit(uid, "Karta faollashtirildi", f"{c['bank'] if c else ''} kartasi blokdan chiqarildi", client_ip, "success")
    elif act == "order_card":
        now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
        safe_bank = sanitize_text(action_data["bank"], 60)
        safe_addr = sanitize_text(action_data["address"], 140)
        with get_db() as conn:
            conn.execute(
                "INSERT INTO user_orders (user_id, bank, address, status, created_at) VALUES (?, ?, ?, ?, ?)",
                (uid, safe_bank, safe_addr, "Kuryerga topshirildi", now_str),
            )
        log_audit(uid, "Yangi karta buyurtmasi", f"{safe_bank} ({safe_addr})", client_ip, "info")
    elif act == "transfer":
        execute_transfer_db(
            uid,
            action_data["from_card_id"],
            action_data["to_card"],
            action_data["amount"],
            client_ip,
        )
    elif act == "pay":
        execute_payment_db(
            uid,
            action_data["from_card_id"],
            action_data["category"],
            action_data["provider"],
            action_data["account"],
            action_data["amount"],
            client_ip,
        )


@app.post("/api/otp/verify")
def verify_otp(data: OtpVerifyReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    otp_rec = pending_otps.get(uid)
    if not otp_rec or time.time() > otp_rec["expires"]:
        pending_otps.pop(uid, None)
        raise HTTPException(status_code=400, detail="Kod muddati tugagan")

    if not hmac.compare_digest(data.code.strip(), otp_rec["code"]):
        otp_rec["attempts"] += 1
        rem = 3 - otp_rec["attempts"]
        if rem <= 0:
            pending_otps.pop(uid, None)
            log_audit(uid, "2FA kodi bloklandi", "3 marta xato 2FA kod kiritildi", client_ip, "danger")
            notify_user_tg(
                uid,
                "⚠️ YAGONA BANK — XAVFSIZLIK OGOHLANTIRISHI!",
                "Kimdir 2FA tasdiqlash kodini 3 marta noto'g'ri kiritdi va amal bloklandi!",
            )
            raise HTTPException(status_code=400, detail="3 marta xato kod kiritildi! Amal bekor qilindi.")

        log_audit(uid, "Xato 2FA kodi", f"Tasdiqlash kodi noto'g'ri ({otp_rec['attempts']}/3)", client_ip, "warning")
        raise HTTPException(status_code=400, detail=f"Tasdiqlash kodi noto'g'ri! Qolgan urinish: {rem}")

    execute_sensitive_action(uid, otp_rec["payload"], client_ip)
    pending_otps.pop(uid, None)
    return {"ok": True}


# --- Telegram 1-bosishda ulash va Markaziy Bot ---

@app.post("/api/telegram/link-self")
def link_telegram_self(data: TgLinkReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    cid = data.chat_id.strip()
    if not cid:
        raise HTTPException(status_code=400, detail="Telegram Chat ID topilmadi")

    with get_db() as conn:
        conn.execute("UPDATE users SET tg_chat_id = ? WHERE id = ?", (cid, uid))

    bot_token = get_central_bot_token()
    if bot_token:
        send_telegram_message(bot_token, cid, "✅ Yagona Bank: Telegram 2FA nazorati 1 bosishda muvaffaqiyatli ulandi!")
    log_audit(uid, "Telegram 2FA ulandi", f"Chat ID: {cid}", get_client_ip(request), "success")
    return {"ok": True}


@app.post("/api/telegram/detect-chat")
def detect_telegram_chat(data: TgDetectReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    token = data.bot_token.strip()
    if not token or "..." in token:
        token = get_central_bot_token()
    if not token:
        raise HTTPException(status_code=400, detail="Markaziy Bot Token hali sozlanmagan")

    url = f"https://api.telegram.org/bot{token}/getUpdates"
    try:
        with urllib.request.urlopen(url, timeout=6) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail="Bot Token noto'g'ri")

        for item in reversed(res.get("result", [])):
            msg = item.get("message") or item.get("edited_message")
            if msg and "chat" in msg:
                chat = msg["chat"]
                return {"chat_id": str(chat["id"]), "name": chat.get("first_name", "Vasiy")}

        raise HTTPException(
            status_code=404,
            detail="Xabar topilmadi. Telegramda rasmiy botga /start yuboring va qayta bosing.",
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Telegramga ulanib bo'lmadi: {str(e)}")


@app.post("/api/telegram/test")
def test_telegram_connection(data: TgTestReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    token = data.bot_token.strip()
    if not token or "..." in token:
        token = get_central_bot_token()
    ok, err = send_telegram_message(
        token,
        data.chat_id,
        "✅ Yagona Bank: Telegram bildirishnomalari va 2FA nazorati muvaffaqiyatli ulandi!",
    )
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True}


@app.post("/api/telegram/setup-miniapp")
def setup_telegram_miniapp(data: TgTestReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)
    token = data.bot_token.strip()
    if not token or "..." in token:
        token = get_central_bot_token()
    else:
        set_central_bot_token(token)

    if not token:
        raise HTTPException(status_code=400, detail="Avval Admin bo'limida Markaziy Bot Tokenni kiriting")

    app_url = get_public_base_url(request)
    if not app_url.startswith("https://"):
        raise HTTPException(
            status_code=400,
            detail="Telegram Mini App faqat HTTPS manzilda ishlaydi. Ilovani Render.com havolasidan oching.",
        )

    menu_ok, menu_err = telegram_api_post(
        token,
        "setChatMenuButton",
        {
            "menu_button": {
                "type": "web_app",
                "text": "🏦 Yagona Bank",
                "web_app": {"url": app_url},
            }
        },
    )
    if not menu_ok:
        raise HTTPException(status_code=400, detail=f"Mini App menyusi xatosi: {menu_err}")

    cid = data.chat_id.strip()
    if cid:
        telegram_api_post(
            token,
            "sendMessage",
            {
                "chat_id": cid,
                "text": "📲 Yagona Bank mobil ilovasi tayyor! Quyidagi tugmani bosib ilovani to'g'ridan-to'g'ri Telegram ichida oching:",
                "reply_markup": {
                    "inline_keyboard": [
                        [{"text": "🏦 Yagona Bankni ochish", "web_app": {"url": app_url}}]
                    ]
                },
            },
        )

    log_audit(uid, "Markaziy Telegram Mini App ulandi", f"URL: {app_url}", client_ip, "success")
    return {"ok": True, "url": app_url}


@app.post("/api/settings")
def update_settings(data: SettingsReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)
    pin_changed = False

    if data.transfer_limit < 0:
        raise HTTPException(status_code=400, detail="Limit manfiy bo'lishi mumkin emas")

    safe_full = sanitize_text(data.full_name, 70)
    safe_gname = sanitize_text(data.guardian_name, 60)
    safe_gphone = sanitize_text(data.guardian_phone, 30)

    incoming_token = data.tg_bot_token.strip()
    if incoming_token and "..." not in incoming_token:
        set_central_bot_token(incoming_token)

    with get_db() as conn:
        existing = conn.execute("SELECT tg_bot_token, pin_salt FROM users WHERE id = ?", (uid,)).fetchone()
        final_token = existing["tg_bot_token"] if "..." in incoming_token else encrypt_sensitive(incoming_token)

        conn.execute(
            """UPDATE users
               SET full_name = ?, guardian_name = ?, guardian_phone = ?, guardian_enabled = ?,
                   tg_bot_token = ?, tg_chat_id = ?, transfer_limit = ?
               WHERE id = ?""",
            (
                safe_full or "Mijoz",
                safe_gname,
                safe_gphone,
                1 if data.guardian_enabled else 0,
                final_token,
                data.tg_chat_id.strip(),
                data.transfer_limit,
                uid,
            ),
        )
        if data.new_pin:
            pin_clean = "".join(ch for ch in data.new_pin if ch.isdigit())
            if len(pin_clean) != 4:
                raise HTTPException(status_code=400, detail="PIN aniq 4 raqam bo'lishi kerak")
            if pin_clean in WEAK_PINS:
                raise HTTPException(status_code=400, detail="Juda oddiy PIN (1111, 1234) mumkin emas!")
            conn.execute(
                "UPDATE users SET pin_hash = ? WHERE id = ?",
                (hash_pin(pin_clean, existing["pin_salt"]), uid),
            )
            pin_changed = True

    if pin_changed:
        log_audit(uid, "PIN-kod yangilandi", "Shaxsiy kirish PIN-kodi o'zgartirildi", client_ip, "warning")
    log_audit(uid, "Profil saqlandi", f"Limit: {format_balance(data.transfer_limit)}", client_ip, "info")
    return {"ok": True}


# --- Aqlli Ovozli AI-Bankir (NLU + Yaqinlarim shablonlari + Avtoto'lovlar) ---

def extract_uzbek_amount(text: str) -> Optional[int]:
    m_mln = re.search(r"(\d+(?:[.,]\d+)?)\s*(?:million|mln)", text)
    if m_mln:
        return int(float(m_mln.group(1).replace(",", ".")) * 1_000_000)
    m_ming = re.search(r"(\d+(?:[.,]\d+)?)\s*ming", text)
    if m_ming:
        return int(float(m_ming.group(1).replace(",", ".")) * 1_000)
    nums = [int(n) for n in re.findall(r"\b\d{4,9}\b", text.replace(" ", ""))]
    return nums[0] if nums else None


@app.post("/api/voice-command")
def process_voice_command(data: VoiceReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)
    raw = data.text.strip()
    text = raw.lower()
    compact_digits = re.sub(r"\s+", "", text)

    if any(w in text for w in ["tungi", "qora fon", "qorong'i", "qorongi", "dark"]):
        return {"action": "theme_dark", "reply": "Tungi rejim yoqildi."}
    if any(w in text for w in ["kunduzgi", "oq fon", "yorug'", "yorug", "light"]):
        return {"action": "theme_light", "reply": "Kunduzgi rejim yoqildi."}

    if any(w in text for w in ["avtoto'lov", "avtotolov", "avto to'lov", "avto tolov"]):
        return {"action": "tab_payments", "reply": "To'lovlar va oylik avtoto'lovlar bo'limi ochildi."}

    if any(w in text for w in ["keshbek", "cashback", "bonus"]):
        with get_db() as conn:
            u = conn.execute("SELECT cashback_balance FROM users WHERE id = ?", (uid,)).fetchone()
        cb = u["cashback_balance"] if u else 0
        return {
            "action": "speak",
            "reply": f"Sizda jami {format_balance(cb)} keshbek yig'ilgan. Uni asosiy ekrandan kartangizga o'tkazib olishingiz mumkin.",
        }

    if any(w in text for w in ["balans", "pensiya", "qancha", "hisob", "mablag", "pulim"]):
        with get_db() as conn:
            cards = conn.execute("SELECT bank, balance, frozen FROM user_cards WHERE user_id = ?", (uid,)).fetchall()
        if not cards:
            return {"action": "speak", "reply": "Sizda hali ulangan bank kartalari yo'q."}
        details = [
            f"{c['bank']} kartasida {format_balance(c['balance'])}" + (" (muzlatilgan)" if c["frozen"] else "")
            for c in cards
        ]
        return {"action": "speak", "reply": "Hisobingiz holati: " + ". ".join(details) + "."}

    if any(w in text for w in ["muzlat", "blok", "yo'qol", "yoqol", "yop"]):
        with get_db() as conn:
            cards = [dict(r) for r in conn.execute("SELECT * FROM user_cards WHERE user_id = ?", (uid,)).fetchall()]
            target = next((c for c in cards if not c["frozen"]), None)
            if not target:
                return {"action": "speak", "reply": "Barcha kartalaringiz allaqachon muzlatilgan."}
            conn.execute("UPDATE user_cards SET frozen = 1 WHERE id = ?", (target["id"],))

        log_audit(uid, "Ovozli AI: SOS muzlatish", f"{target['bank']} ovozli buyruq orqali bloklandi", client_ip, "danger")
        notify_user_tg(uid, "🚨 YAGONA BANK — SOS OGOHLANTIRISH!", f"Karta ovozli buyruq orqali muzlatildi: {target['bank']}")
        return {"action": "refresh", "reply": f"Xavfsizlik uchun {target['bank']} kartasi zudlik bilan muzlatildi!"}

    with get_db() as conn:
        user_tpls = [dict(r) for r in conn.execute("SELECT * FROM user_templates WHERE user_id = ?", (uid,)).fetchall()]
    for tpl in user_tpls:
        alias_low = tpl["alias"].lower().strip()
        if len(alias_low) >= 3 and alias_low in text:
            amount = extract_uzbek_amount(text) or tpl["default_amount"] or ""
            if tpl["target_type"] == "transfer":
                to_card = decrypt_sensitive(tpl.get("card_encrypted", ""))
                return {
                    "action": "fill_transfer",
                    "params": {"to_card": to_card, "amount": amount},
                    "reply": f"{tpl['alias']} uchun o'tkazma oynasi to'ldirildi. Tekshirib tasdiqlang.",
                }
            return {
                "action": "fill_payment",
                "params": {
                    "category": tpl["category"],
                    "provider": tpl["provider"],
                    "account": tpl["account"],
                    "amount": amount,
                },
                "reply": f"{tpl['alias']} uchun to'lov oynasi to'ldirildi.",
            }

    if any(w in text for w in ["o'tkaz", "otkaz", "yubor", "perevod"]):
        card_match = re.search(r"\d{16}", compact_digits)
        amount = extract_uzbek_amount(text)
        to_card = card_match.group(0) if card_match else ""
        msg = "O'tkazmalar bo'limi ochildi."
        if to_card and amount:
            msg = f"{format_card_mask(to_card)} kartasiga {format_balance(amount)} o'tkazish tayyorlandi. Tasdiqlash tugmasini bosing."
        elif amount:
            msg = f"{format_balance(amount)} o'tkazish uchun qabul qiluvchi karta raqamini kiriting."
        return {
            "action": "fill_transfer",
            "params": {"to_card": to_card, "amount": amount or ""},
            "reply": msg,
        }

    if any(w in text for w in ["to'lov", "tolov", "to'la", "tola", "tashla", "svet", "elektr", "gaz", "beeline", "ucell", "uzmobile", "mobiuz", "internet"]):
        cat = "mobile"
        prov = "Uzmobile"
        if any(w in text for w in ["svet", "elektr"]):
            cat, prov = "electric", "Hududiy elektr tarmoqlari"
        elif "gaz" in text:
            cat, prov = "gas", "Hududgazta'minot"
        elif "internet" in text:
            cat, prov = "internet", "Uzonline"
        elif "beeline" in text or "bilayn" in text:
            cat, prov = "mobile", "Beeline"
        elif "ucell" in text or "yusel" in text:
            cat, prov = "mobile", "Ucell"
        elif "mobiuz" in text:
            cat, prov = "mobile", "Mobiuz"

        phone_match = re.search(r"(?:998)?(9\d{8}|88\d{7}|33\d{7}|77\d{7})", compact_digits)
        account = phone_match.group(0) if phone_match else ""
        amount = extract_uzbek_amount(text)
        return {
            "action": "fill_payment",
            "params": {"category": cat, "provider": prov, "account": account, "amount": amount or ""},
            "reply": f"{prov} uchun to'lov oynasi ochildi. Ma'lumotlarni tekshirib tasdiqlang.",
        }

    if any(w in text for w in ["ma'lumotnoma", "malumotnoma", "spravka", "hujjat", "qr"]):
        return {"action": "tab_qr", "reply": "QR va Elektron ma'lumotnomalar bo'limi ochildi."}

    if any(w in text for w in ["oson", "katta"]):
        return {"action": "easy_mode", "reply": "Keksalar uchun Oson rejim yoqildi."}

    return {
        "action": "speak",
        "reply": "Buyruqni tushunmadim. Masalan: 'Balansim qancha', '50 ming so'm o'tkazish', 'Avtoto'lovlar' yoki saqlangan yaqiningiz ismini ayting.",
    }


@app.get("/api/audit-logs")
def get_audit_logs(request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    with get_db() as conn:
        logs = [
            dict(r)
            for r in conn.execute("SELECT * FROM user_audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT 30", (uid,)).fetchall()
        ]
    return {"logs": logs}


@app.post("/api/certificates/generate")
def generate_certificate(data: CertReq, request: Request, x_token: Optional[str] = Header(None)):
    uid = get_current_user_id(x_token, request)
    client_ip = get_client_ip(request)

    try:
        cert_id = f"UZ-2026-{secrets.randbelow(9000) + 1000}"
        now_str = datetime.now().strftime("%d.%m.%Y %H:%M")

        with get_db() as conn:
            u = conn.execute("SELECT full_name FROM users WHERE id = ?", (uid,)).fetchone()
            cards = [dict(r) for r in conn.execute("SELECT * FROM user_cards WHERE user_id = ?", (uid,)).fetchall()]
            holder_raw = data.holder_name.strip() or u["full_name"]
            doc_raw = data.doc_type.strip()
            conn.execute(
                "INSERT INTO user_certificates (cert_id, user_id, doc_type, holder_name, created_at) VALUES (?, ?, ?, ?, ?)",
                (cert_id, uid, sanitize_text(doc_raw, 100), sanitize_text(holder_raw, 80), now_str),
            )

        holder = clean_latin(holder_raw)
        doc_type = clean_latin(doc_raw)
        base_url = get_public_base_url(request)
        verify_url = f"{base_url}/verify/{cert_id}"

        qr_img = qrcode.make(verify_url).get_image()
        qr_buf = io.BytesIO()
        qr_img.save(qr_buf, format="PNG")
        qr_buf.seek(0)

        pdf = FPDF()
        pdf.add_page()

        pdf.set_fill_color(26, 115, 232)
        pdf.rect(10, 10, 190, 22, "F")
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 15)
        pdf.set_xy(15, 16)
        pdf.cell(0, 10, clean_latin("YAGONA BANK - ELEKTRON MA'LUMOTNOMA"))

        pdf.set_text_color(20, 20, 20)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_xy(15, 40)
        pdf.cell(0, 8, clean_latin(f"Hujjat raqami: {cert_id}"))
        pdf.set_xy(15, 48)
        pdf.set_font("Helvetica", "", 11)
        pdf.cell(0, 8, clean_latin(f"Berilgan sana: {now_str}"))
        pdf.set_xy(15, 56)
        pdf.cell(0, 8, clean_latin(f"Mijoz (F.I.Sh.): {holder}"))

        pdf.image(qr_buf, x=155, y=38, w=38)
        pdf.line(15, 82, 195, 82)

        pdf.set_xy(15, 88)
        pdf.set_font("Helvetica", "B", 13)
        pdf.cell(0, 10, doc_type)

        pdf.set_xy(15, 102)
        pdf.set_font("Helvetica", "", 11)
        if "Kredit" in doc_type:
            body_text = (
                "Ushbu ma'lumotnoma egasi Yagona Bank tizimiga ulangan tijorat banklari "
                "oldida muddati o'tgan kredit qarzdorligiga ega emasligini tasdiqlaydi."
            )
        else:
            body_text = (
                "Ushbu ma'lumotnoma mijozning pensiya va shaxsiy bank kartalari "
                "hamda hisob raqamlari faol holatda ekanligini tasdiqlaydi."
            )
        pdf.multi_cell(180, 7, clean_latin(body_text))

        y_pos = 126
        pdf.set_xy(15, y_pos)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 8, clean_latin("Ulangan bank kartalari va hisoblar:"))
        y_pos += 9

        pdf.set_font("Helvetica", "", 10)
        for c in cards:
            status_str = "Muzlatilgan" if c["frozen"] else "Faol"
            line = clean_latin(f"- {c['bank']} ({c['card_type']}): {c['card_masked']} | Holati: {status_str}")
            pdf.set_xy(18, y_pos)
            pdf.cell(0, 7, line)
            y_pos += 7

        y_pos += 10
        pdf.set_draw_color(24, 128, 56)
        pdf.set_line_width(0.6)
        pdf.rect(15, y_pos, 180, 24)
        pdf.set_text_color(24, 128, 56)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_xy(20, y_pos + 4)
        pdf.cell(0, 6, clean_latin("RAQAMLI IMZO BILAN TASDIQLANGAN (QR-KOD ORQALI TEKSHIRILADI)"))
        pdf.set_font("Helvetica", "", 9)
        pdf.set_xy(20, y_pos + 12)
        pdf.cell(0, 6, clean_latin(f"Tekshirish manzili: {verify_url}"))

        log_audit(uid, "PDF ma'lumotnoma yaratildi", f"{cert_id} ({holder})", client_ip, "info")

        pdf_bytes = bytes(pdf.output())
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{cert_id}.pdf"',
                "X-Cert-Id": cert_id,
            },
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"PDF xatosi: {str(e)}")


@app.get("/verify/{cert_id}", response_class=HTMLResponse)
def verify_certificate_page(cert_id: str):
    safe_id = sanitize_text(cert_id, 32)
    with get_db() as conn:
        cert = conn.execute("SELECT * FROM user_certificates WHERE cert_id = ?", (safe_id,)).fetchone()

    if not cert:
        return """
        <html><body style="font-family:sans-serif; padding:40px; text-align:center;">
          <h2 style="color:#d93025;">Hujjat topilmadi!</h2>
          <p>Ushbu QR-kod noto'g'ri yoki tizimda ro'yxatdan o'tmagan.</p>
        </body></html>
        """

    return f"""
    <html>
    <head><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Hujjatni tekshirish</title></head>
    <body style="font-family:system-ui,sans-serif; background:#f4f6f9; padding:24px; display:flex; justify-content:center;">
      <div style="background:#fff; max-width:440px; width:100%; padding:24px; border-radius:16px; box-shadow:0 4px 16px rgba(0,0,0,0.08);">
        <div style="background:#e6f4ea; color:#188038; padding:10px 14px; border-radius:10px; font-weight:700; margin-bottom:16px;">
          ✓ HUJJAT HAQIQIY (TASDIQLANGAN)
        </div>
        <h3 style="margin-bottom:12px;">Yagona Bank Elektron Ma'lumotnomasi</h3>
        <p><strong>Hujjat raqami:</strong> {cert['cert_id']}</p>
        <p><strong>Turi:</strong> {cert['doc_type']}</p>
        <p><strong>Mijoz:</strong> {cert['holder_name']}</p>
        <p><strong>Berilgan vaqti:</strong> {cert['created_at']}</p>
      </div>
    </body>
    </html>
    """