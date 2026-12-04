import hashlib
import html
import io
import json
import os
import secrets
import socket
import sqlite3
import time
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime
from typing import Optional

import qrcode
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from fpdf import FPDF
from pydantic import BaseModel

app = FastAPI(title="Yagona Bank API — Telegram Mini App")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "bank.db")
INDEX_PATH = os.path.join(BASE_DIR, "index.html")

SALT = "yagona_bank_2026_sec"
SESSION_TTL_SECONDS = 600
WEAK_PINS = {"0000", "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999", "1234", "4321", "1212", "2026"}

active_sessions: dict[str, dict] = {}
ip_requests: dict[str, list[float]] = defaultdict(list)

failed_attempts = 0
locked_until = 0.0
pending_otp: Optional[dict] = None


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()

    if request.url.path.startswith("/api/"):
        now = time.time()
        recent = [t for t in ip_requests[client_ip] if now - t < 60.0]
        if len(recent) >= 30:
            return Response(
                content=json.dumps({"detail": "Juda ko'p so'rov yuborildi. 1 daqiqa kuting."}),
                status_code=429,
                media_type="application/json",
            )
        recent.append(now)
        ip_requests[client_ip] = recent

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'self' https://web.telegram.org https://*.telegram.org"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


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


def hash_pin(pin: str) -> str:
    return hashlib.sha256((SALT + pin).encode("utf-8")).hexdigest()


def ua_fingerprint(request: Request) -> str:
    ua = request.headers.get("user-agent", "unknown")
    return hashlib.sha256(ua.encode("utf-8")).hexdigest()[:16]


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


def parse_balance(bal_str: str) -> int:
    digits = "".join(ch for ch in bal_str if ch.isdigit())
    return int(digits) if digits else 0


def format_balance(amount: int) -> str:
    return f"{amount:,}".replace(",", " ") + " so'm"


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
    token = bot_token.strip()
    if not token:
        return False, "Bot Token kiritilmagan"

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
        return False, "Chat ID kiritilmagan"
    return telegram_api_post(bot_token, "sendMessage", {"chat_id": cid, "text": text})


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def log_audit(event: str, detail: str, ip: str = "127.0.0.1", level: str = "info"):
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    with get_db() as conn:
        conn.execute(
            "INSERT INTO audit_logs (event, detail, ip, level, created_at) VALUES (?, ?, ?, ?, ?)",
            (sanitize_text(event, 80), sanitize_text(detail, 200), sanitize_text(ip, 64), level, now_str),
        )


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS cards (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bank TEXT NOT NULL,
                type TEXT NOT NULL,
                number TEXT NOT NULL,
                balance TEXT NOT NULL,
                frozen INTEGER NOT NULL DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                pin_hash TEXT NOT NULL,
                guardian_name TEXT NOT NULL,
                guardian_phone TEXT NOT NULL,
                guardian_enabled INTEGER NOT NULL DEFAULT 1,
                tg_bot_token TEXT NOT NULL DEFAULT '',
                tg_chat_id TEXT NOT NULL DEFAULT '',
                transfer_limit INTEGER NOT NULL DEFAULT 500000
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bank TEXT NOT NULL,
                address TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tx_type TEXT NOT NULL,
                title TEXT NOT NULL,
                card_info TEXT NOT NULL,
                amount_str TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS certificates (
                cert_id TEXT PRIMARY KEY,
                doc_type TEXT NOT NULL,
                holder_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event TEXT NOT NULL,
                detail TEXT NOT NULL,
                ip TEXT NOT NULL,
                level TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        for col_sql in [
            "ALTER TABLE settings ADD COLUMN tg_bot_token TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE settings ADD COLUMN tg_chat_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE settings ADD COLUMN transfer_limit INTEGER NOT NULL DEFAULT 500000",
        ]:
            try:
                conn.execute(col_sql)
            except sqlite3.OperationalError:
                pass

        if conn.execute("SELECT COUNT(*) FROM cards").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO cards (bank, type, number, balance, frozen) VALUES (?, ?, ?, ?, ?)",
                [
                    ("Xalq banki (Pensiya)", "Humo", "9860 **** **** 4521", "1 450 000 so'm", 0),
                    ("Kapitalbank", "Uzcard", "8600 **** **** 1094", "620 000 so'm", 0),
                ],
            )

        if conn.execute("SELECT COUNT(*) FROM settings").fetchone()[0] == 0:
            conn.execute(
                """INSERT INTO settings (id, pin_hash, guardian_name, guardian_phone, guardian_enabled, tg_bot_token, tg_chat_id, transfer_limit)
                   VALUES (1, ?, ?, ?, 1, '', '', 500000)""",
                (hash_pin("1234"), "Alisher (O'g'li)", "+998 90 123-45-67"),
            )

        if conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 0:
            conn.execute(
                """INSERT INTO transactions (tx_type, title, card_info, amount_str, created_at)
                   VALUES ('in', 'Pensiya jamg''armasi (Oylik to''lov)', 'Xalq banki (Pensiya)', '+ 1 450 000 so''m', '01.12.2026 09:30')"""
            )


init_db()


def verify_session(x_token: Optional[str], request: Request):
    if not x_token or x_token not in active_sessions:
        raise HTTPException(status_code=401, detail="Sessiya faol emas. Qayta kiring.")

    sess = active_sessions[x_token]
    now = time.time()
    if now > sess["expires"]:
        del active_sessions[x_token]
        raise HTTPException(status_code=401, detail="Sessiya vaqti tugadi (10 daqiqa). Qayta kiring.")

    if sess["ua_hash"] != ua_fingerprint(request):
        del active_sessions[x_token]
        client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown")
        log_audit("Xavfsizlik ogohlantirishi", "Token boshqa brauzerdan ishlatilishiga urinildi", client_ip, "danger")
        raise HTTPException(status_code=401, detail="Qurilma mos kelmadi. Qayta kiring.")

    sess["expires"] = now + SESSION_TTL_SECONDS


def resolve_bot_token(incoming_token: str) -> str:
    t = incoming_token.strip()
    if "..." in t or not t:
        with get_db() as conn:
            row = conn.execute("SELECT tg_bot_token FROM settings WHERE id = 1").fetchone()
            return row["tg_bot_token"].strip() if row else ""
    return t


class LoginReq(BaseModel):
    pin: str


class OtpReq(BaseModel):
    action: str
    card_id: Optional[int] = None
    bank: Optional[str] = None
    address: Optional[str] = None


class TransferReq(BaseModel):
    from_card_id: int
    to_card: str
    amount: int


class OtpVerifyReq(BaseModel):
    code: str


class SettingsReq(BaseModel):
    guardian_name: str
    guardian_phone: str
    guardian_enabled: bool
    tg_bot_token: str = ""
    tg_chat_id: str = ""
    transfer_limit: int = 500000
    new_pin: Optional[str] = None


class TgDetectReq(BaseModel):
    bot_token: str


class TgTestReq(BaseModel):
    bot_token: str
    chat_id: str


class VoiceReq(BaseModel):
    text: str


class CertReq(BaseModel):
    doc_type: str
    holder_name: str


@app.get("/")
def serve_frontend():
    if not os.path.exists(INDEX_PATH):
        return HTMLResponse(
            content="<h3>Xato: Serverda index.html fayli topilmadi.</h3><p>GitHub repozitoriysiga index.html faylini yuklang.</p>",
            status_code=500,
        )
    return FileResponse(INDEX_PATH)


@app.post("/api/login")
def login(data: LoginReq, request: Request):
    global failed_attempts, locked_until
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()

    now = time.time()
    if now < locked_until:
        rem = int(locked_until - now)
        raise HTTPException(status_code=429, detail=f"Tizim bloklangan. {rem} soniya kuting.")

    with get_db() as conn:
        row = conn.execute("SELECT pin_hash FROM settings WHERE id = 1").fetchone()

    if hash_pin(data.pin) == row["pin_hash"]:
        failed_attempts = 0
        token = secrets.token_urlsafe(24)
        active_sessions[token] = {
            "expires": now + SESSION_TTL_SECONDS,
            "ua_hash": ua_fingerprint(request),
            "ip": client_ip,
        }
        log_audit("Muvaffaqiyatli kirish", "PIN-kod tasdiqlandi (10 daqiqalik sessiya)", client_ip, "success")
        return {"ok": True, "token": token}

    failed_attempts += 1
    if failed_attempts >= 3:
        locked_until = now + 30
        log_audit("Tizim bloklandi", "3 marta noto'g'ri PIN terildi (30s blok)", client_ip, "danger")
        raise HTTPException(status_code=429, detail="3 marta xato terildi. 30 soniya kuting.")

    log_audit("Xato PIN urinishi", f"Noto'g'ri kod kiritildi ({failed_attempts}/3)", client_ip, "warning")
    raise HTTPException(
        status_code=401,
        detail=f"Xato PIN! Qolgan urinishlar: {3 - failed_attempts}",
    )


@app.post("/api/logout")
def logout(request: Request, x_token: Optional[str] = Header(None)):
    if x_token and x_token in active_sessions:
        del active_sessions[x_token]
        client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
        log_audit("Tizimdan chiqildi", "Sessiya xavfsiz yakunlandi", client_ip, "info")
    return {"ok": True}


@app.get("/api/state")
def get_state(request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    with get_db() as conn:
        cards = [dict(r) for r in conn.execute("SELECT * FROM cards").fetchall()]
        s = conn.execute(
            """SELECT guardian_name, guardian_phone, guardian_enabled, tg_bot_token, tg_chat_id, transfer_limit
               FROM settings WHERE id = 1"""
        ).fetchone()
        orders = [dict(r) for r in conn.execute("SELECT * FROM orders ORDER BY id DESC").fetchall()]
        txs = [dict(r) for r in conn.execute("SELECT * FROM transactions ORDER BY id DESC LIMIT 15").fetchall()]

    tg_connected = bool(s["tg_bot_token"].strip() and s["tg_chat_id"].strip())
    return {
        "cards": cards,
        "guardian": {
            "name": s["guardian_name"],
            "phone": s["guardian_phone"],
            "enabled": bool(s["guardian_enabled"]),
            "tg_bot_token_masked": mask_secret_token(s["tg_bot_token"]),
            "tg_chat_id": s["tg_chat_id"],
            "tg_connected": tg_connected,
            "transfer_limit": s["transfer_limit"],
        },
        "orders": orders,
        "transactions": txs,
        "mobile_url": get_public_base_url(request),
    }


@app.get("/api/audit-logs")
def get_audit_logs(request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    with get_db() as conn:
        logs = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30").fetchall()]
    return {"logs": logs}


def notify_guardian_alert(title: str, body: str):
    with get_db() as conn:
        s = conn.execute(
            "SELECT guardian_enabled, tg_bot_token, tg_chat_id FROM settings WHERE id = 1"
        ).fetchone()
    if s and s["guardian_enabled"] and s["tg_bot_token"] and s["tg_chat_id"]:
        now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
        send_telegram_message(s["tg_bot_token"], s["tg_chat_id"], f"{title}\n\n{body}\nVaqt: {now_str}")


@app.post("/api/cards/{card_id}/freeze")
def freeze_card(card_id: int, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    with get_db() as conn:
        c = conn.execute("SELECT bank FROM cards WHERE id = ?", (card_id,)).fetchone()
        conn.execute("UPDATE cards SET frozen = 1 WHERE id = ?", (card_id,))
    bank_name = c["bank"] if c else f"ID:{card_id}"
    log_audit("SOS: Karta muzlatildi", f"{bank_name} kartasi bloklandi", client_ip, "danger")
    notify_guardian_alert(
        "🚨 YAGONA BANK — SOS OGOHLANTIRISH!",
        f"Karta zudlik bilan muzlatildi: {bank_name}\nUsul: SOS tugmasi orqali\nKartani qayta faollashtirish uchun 2FA tasdig'ingiz talab qilinadi.",
    )
    return {"ok": True}


def execute_transfer_db(from_card_id: int, to_card: str, amount: int, client_ip: str):
    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    masked_to = f"{to_card[:4]} **** **** {to_card[-4:]}" if len(to_card) >= 8 else to_card
    amount_fmt = format_balance(amount)

    with get_db() as conn:
        c = conn.execute("SELECT * FROM cards WHERE id = ?", (from_card_id,)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Karta topilmadi")
        if c["frozen"]:
            raise HTTPException(status_code=400, detail="Muzlatilgan kartadan pul o'tkazib bo'lmaydi")
        cur_bal = parse_balance(c["balance"])
        if amount > cur_bal:
            raise HTTPException(status_code=400, detail="Kartada mablag' yetarli emas")

        new_bal_str = format_balance(cur_bal - amount)
        conn.execute("UPDATE cards SET balance = ? WHERE id = ?", (new_bal_str, from_card_id))
        conn.execute(
            "INSERT INTO transactions (tx_type, title, card_info, amount_str, created_at) VALUES (?, ?, ?, ?, ?)",
            ("out", f"P2P o'tkazma ({masked_to})", c["bank"], f"- {amount_fmt}", now_str),
        )
        s = conn.execute("SELECT guardian_enabled, tg_bot_token, tg_chat_id FROM settings WHERE id = 1").fetchone()

    log_audit("Pul o'tkazmasi bajarildi", f"{c['bank']} -> {masked_to}: {amount_fmt}", client_ip, "success")
    if s and s["guardian_enabled"] and s["tg_bot_token"] and s["tg_chat_id"]:
        send_telegram_message(
            s["tg_bot_token"],
            s["tg_chat_id"],
            f"💸 YAGONA BANK — O'TKAZMA XABARNOMASI\n\nKartadan: {c['bank']}\nQabul qiluvchi: {masked_to}\nSumma: {amount_fmt}\nVaqt: {now_str}",
        )


def execute_sensitive_action(action_data: dict, client_ip: str):
    if action_data["action"] == "unfreeze":
        with get_db() as conn:
            c = conn.execute("SELECT bank FROM cards WHERE id = ?", (action_data["card_id"],)).fetchone()
            conn.execute("UPDATE cards SET frozen = 0 WHERE id = ?", (action_data["card_id"],))
        bank_name = c["bank"] if c else ""
        log_audit("Karta faollashtirildi", f"{bank_name} kartasi blokdan chiqarildi", client_ip, "success")
    elif action_data["action"] == "order_card":
        now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
        safe_bank = sanitize_text(action_data["bank"], 60)
        safe_addr = sanitize_text(action_data["address"], 140)
        with get_db() as conn:
            conn.execute(
                "INSERT INTO orders (bank, address, status, created_at) VALUES (?, ?, ?, ?)",
                (safe_bank, safe_addr, "Kuryerga topshirildi", now_str),
            )
        log_audit("Yangi karta buyurtmasi", f"{safe_bank} ({safe_addr})", client_ip, "info")
    elif action_data["action"] == "transfer":
        execute_transfer_db(
            action_data["from_card_id"],
            action_data["to_card"],
            action_data["amount"],
            client_ip,
        )


def create_otp_response(reason: str, payload: dict, client_ip: str, s: sqlite3.Row):
    global pending_otp
    code = str(secrets.randbelow(9000) + 1000)
    pending_otp = {
        "code": code,
        "expires": time.time() + 180,
        "attempts": 0,
        "payload": payload,
    }

    tg_msg = (
        f"🔐 YAGONA BANK — TASDIQLASH KODI (2FA)\n\n"
        f"Amal: {reason}\n"
        f"Tasdiqlash kodi: {code}\n\n"
        f"⚠️ Agar bu amalni yaqiningiz bajarmayotgan bo'lsa yoki firibgarlar qo'ng'iroq qilayotgan bo'lsa, kodni HECH KIMGA BERMANG!"
    )
    tg_ok, tg_err = send_telegram_message(s["tg_bot_token"], s["tg_chat_id"], tg_msg)

    if tg_ok:
        log_audit("Telegram 2FA yuborildi", f"{reason} -> Chat ID: {s['tg_chat_id']}", client_ip, "warning")
        return {
            "require_otp": True,
            "tg_sent": True,
            "reason": f"{reason}. Tasdiqlash kodi {s['guardian_name']} ning Telegramiga yuborildi!",
            "sms_preview": None,
        }

    log_audit("2FA kodi yaratildi (Simulyatsiya)", f"{reason} ({tg_err})", client_ip, "warning")
    return {
        "require_otp": True,
        "tg_sent": False,
        "reason": f"{reason}. Telegram ulanmagan ({tg_err}) — sinov kodi ekranga chiqarildi.",
        "sms_preview": f"{reason}. Tasdiqlash kodi: {code}",
    }


@app.post("/api/transfer/initiate")
def initiate_transfer(data: TransferReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()

    clean_to = "".join(ch for ch in data.to_card if ch.isdigit())
    if len(clean_to) != 16:
        raise HTTPException(status_code=400, detail="Qabul qiluvchi karta raqami 16 ta raqam bo'lishi kerak")
    if data.amount < 1000:
        raise HTTPException(status_code=400, detail="Minimal o'tkazma summasi: 1 000 so'm")

    with get_db() as conn:
        c = conn.execute("SELECT * FROM cards WHERE id = ?", (data.from_card_id,)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Karta topilmadi")
        if c["frozen"]:
            raise HTTPException(status_code=400, detail="Bu karta muzlatilgan! Avval kartani faollashtiring.")
        cur_bal = parse_balance(c["balance"])
        if data.amount > cur_bal:
            raise HTTPException(status_code=400, detail=f"Mablag' yetarli emas (Balans: {c['balance']})")
        s = conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()

    masked_to = f"{clean_to[:4]} **** **** {clean_to[-4:]}"
    amount_fmt = format_balance(data.amount)

    if s["guardian_enabled"] and data.amount > s["transfer_limit"]:
        reason = f"Katta summa o'tkazmasi ({amount_fmt} -> {masked_to})"
        payload = {
            "action": "transfer",
            "from_card_id": data.from_card_id,
            "to_card": clean_to,
            "amount": data.amount,
        }
        return create_otp_response(reason, payload, client_ip, s)

    execute_transfer_db(data.from_card_id, clean_to, data.amount, client_ip)
    return {"require_otp": False}


@app.post("/api/otp/request")
def request_otp(data: OtpReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()

    with get_db() as conn:
        s = conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()
        reason = ""
        if data.action == "unfreeze":
            c = conn.execute("SELECT bank FROM cards WHERE id = ?", (data.card_id,)).fetchone()
            reason = f"{c['bank']} kartasini blokdan chiqarish"
        elif data.action == "order_card":
            reason = f"{sanitize_text(data.bank or '', 60)} uchun yangi karta buyurtmasi"

    if not s["guardian_enabled"]:
        execute_sensitive_action(data.model_dump(), client_ip)
        return {"require_otp": False}

    return create_otp_response(reason, data.model_dump(), client_ip, s)


@app.post("/api/otp/verify")
def verify_otp(data: OtpVerifyReq, request: Request, x_token: Optional[str] = Header(None)):
    global pending_otp
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()

    if not pending_otp or time.time() > pending_otp["expires"]:
        pending_otp = None
        raise HTTPException(status_code=400, detail="Kod muddati tugagan")

    if data.code.strip() != pending_otp["code"]:
        pending_otp["attempts"] += 1
        rem = 3 - pending_otp["attempts"]
        if rem <= 0:
            pending_otp = None
            log_audit("2FA kodi bloklandi (Brute-force)", "3 marta xato 2FA kod kiritildi", client_ip, "danger")
            notify_guardian_alert(
                "⚠️ YAGONA BANK — XAVFSIZLIK OGOHLANTIRISHI!",
                "Kimdir 2FA tasdiqlash kodini 3 marta noto'g'ri kiritdi va amal bloklandi!",
            )
            raise HTTPException(status_code=400, detail="3 marta xato kod kiritildi! Amal bekor qilindi.")

        log_audit("Xato 2FA kodi", f"Vasiy tasdiqlash kodi noto'g'ri ({pending_otp['attempts']}/3)", client_ip, "warning")
        raise HTTPException(status_code=400, detail=f"Tasdiqlash kodi noto'g'ri! Qolgan urinish: {rem}")

    execute_sensitive_action(pending_otp["payload"], client_ip)
    pending_otp = None
    return {"ok": True}


@app.post("/api/telegram/detect-chat")
def detect_telegram_chat(data: TgDetectReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    token = resolve_bot_token(data.bot_token)
    if not token:
        raise HTTPException(status_code=400, detail="Avval Bot Tokenni kiriting")

    url = f"https://api.telegram.org/bot{token}/getUpdates"
    try:
        with urllib.request.urlopen(url, timeout=6) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail="Bot Token noto'g'ri")

        updates = res.get("result", [])
        for item in reversed(updates):
            msg = item.get("message") or item.get("edited_message")
            if msg and "chat" in msg:
                chat = msg["chat"]
                return {
                    "chat_id": str(chat["id"]),
                    "name": chat.get("first_name", "Vasiy"),
                }

        raise HTTPException(
            status_code=404,
            detail="Xabar topilmadi. Telegramda botingizga /start yuboring va qayta bosing.",
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Telegramga ulanib bo'lmadi: {str(e)}")


@app.post("/api/telegram/test")
def test_telegram_connection(data: TgTestReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    token = resolve_bot_token(data.bot_token)
    ok, err = send_telegram_message(
        token,
        data.chat_id,
        "✅ Yagona Bank: Vasiy Telegram nazorati muvaffaqiyatli ulandi!",
    )
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True}


@app.post("/api/telegram/setup-miniapp")
def setup_telegram_miniapp(data: TgTestReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()

    token = resolve_bot_token(data.bot_token)
    if not token:
        raise HTTPException(status_code=400, detail="Avval Bot Tokenni kiriting")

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
                "text": "📲 Yagona Bank Mini App tayyor! Quyidagi tugmani bosib ilovani to'g'ridan-to'g'ri Telegram ichida oching:",
                "reply_markup": {
                    "inline_keyboard": [
                        [{"text": "🏦 Yagona Bankni ochish", "web_app": {"url": app_url}}]
                    ]
                },
            },
        )

    log_audit("Telegram Mini App ulandi", f"URL: {app_url}", client_ip, "success")
    return {"ok": True, "url": app_url}


@app.post("/api/settings")
def update_settings(data: SettingsReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    pin_changed = False

    if data.transfer_limit < 0:
        raise HTTPException(status_code=400, detail="Limit manfiy bo'lishi mumkin emas")

    safe_name = sanitize_text(data.guardian_name, 60)
    safe_phone = sanitize_text(data.guardian_phone, 30)

    with get_db() as conn:
        existing = conn.execute("SELECT tg_bot_token FROM settings WHERE id = 1").fetchone()
        incoming_token = data.tg_bot_token.strip()
        final_token = existing["tg_bot_token"] if "..." in incoming_token else incoming_token

        conn.execute(
            """UPDATE settings
               SET guardian_name = ?, guardian_phone = ?, guardian_enabled = ?,
                   tg_bot_token = ?, tg_chat_id = ?, transfer_limit = ?
               WHERE id = 1""",
            (
                safe_name,
                safe_phone,
                1 if data.guardian_enabled else 0,
                final_token,
                data.tg_chat_id.strip(),
                data.transfer_limit,
            ),
        )
        if data.new_pin:
            if len(data.new_pin) != 4 or not data.new_pin.isdigit():
                raise HTTPException(status_code=400, detail="PIN aniq 4 raqam bo'lishi kerak")
            if data.new_pin in WEAK_PINS:
                raise HTTPException(status_code=400, detail="Juda oddiy PIN (masalan, 1111 yoki 1234) mumkin emas!")
            conn.execute("UPDATE settings SET pin_hash = ? WHERE id = 1", (hash_pin(data.new_pin),))
            pin_changed = True

    if pin_changed:
        log_audit("PIN-kod o'zgartirildi", "Foydalanuvchi kirish PIN-kodini yangiladi", client_ip, "warning")
    log_audit("Sozlamalar yangilandi", f"Vasiy: {safe_name}, Limit: {format_balance(data.transfer_limit)}", client_ip, "info")
    return {"ok": True}


@app.post("/api/voice-command")
def process_voice_command(data: VoiceReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    text = data.text.lower().strip()

    if any(w in text for w in ["balans", "pensiya", "qancha", "hisob", "mablag"]):
        with get_db() as conn:
            cards = conn.execute("SELECT bank, balance, frozen FROM cards").fetchall()
        details = [
            f"{c['bank']}: {c['balance']}" + (" (muzlatilgan)" if c["frozen"] else "")
            for c in cards
        ]
        reply = "Hisobingiz holati: " + ". ".join(details) + "."
        return {"action": "speak", "reply": reply}

    if any(w in text for w in ["o'tkaz", "otkaz", "yubor", "perevod", "pul o"]):
        return {
            "action": "open_transfer",
            "reply": "Pul o'tkazish oynasi ochildi. Qabul qiluvchi kartasi va summani kiriting.",
        }

    if any(w in text for w in ["muzlat", "blok", "yo'qol", "yoqol", "yop", "o'chir", "ochir"]):
        with get_db() as conn:
            cards = [dict(r) for r in conn.execute("SELECT * FROM cards").fetchall()]
            target = None

            if "kapital" in text:
                target = next((c for c in cards if "kapital" in c["bank"].lower()), None)
            elif "xalq" in text or "pensiya" in text:
                target = next((c for c in cards if "xalq" in c["bank"].lower()), None)

            if not target:
                target = next((c for c in cards if not c["frozen"]), None)

            if not target:
                return {"action": "speak", "reply": "Barcha kartalaringiz allaqachon muzlatilgan."}

            if target["frozen"]:
                return {"action": "speak", "reply": f"{target['bank']} kartasi allaqachon muzlatilgan."}

            conn.execute("UPDATE cards SET frozen = 1 WHERE id = ?", (target["id"],))

        log_audit("Ovozli AI: SOS muzlatish", f"{target['bank']} ovozli buyruq orqali bloklandi", client_ip, "danger")
        notify_guardian_alert(
            "🚨 YAGONA BANK — SOS OGOHLANTIRISH!",
            f"Karta zudlik bilan muzlatildi: {target['bank']}\nUsul: Ovozli AI buyrug'i orqali",
        )
        return {
            "action": "refresh",
            "reply": f"Xavfsizlik uchun {target['bank']} kartasi zudlik bilan muzlatildi!",
        }

    if any(w in text for w in ["yangi karta", "buyurtma", "karta och", "zakaz"]):
        return {
            "action": "open_order",
            "reply": "Yangi karta buyurtma qilish oynasi ochildi. Bank va manzilni kiriting.",
        }

    if any(w in text for w in ["ma'lumotnoma", "malumotnoma", "spravka", "hujjat", "rekvizit"]):
        return {
            "action": "open_cert",
            "reply": "Elektron ma'lumotnoma oynasi ochildi.",
        }

    if any(w in text for w in ["oson", "katta"]):
        return {
            "action": "easy_mode",
            "reply": "Keksalar uchun Oson rejim yoqildi.",
        }

    return {
        "action": "speak",
        "reply": "Buyruqni tushunmadim. Masalan: 'Balansim qancha', 'Pul o'tkazish' yoki 'Kartamni muzlat' deb ayting.",
    }


@app.post("/api/certificates/generate")
def generate_certificate(data: CertReq, request: Request, x_token: Optional[str] = Header(None)):
    verify_session(x_token, request)
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()

    try:
        cert_id = f"UZ-2026-{secrets.randbelow(9000) + 1000}"
        now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
        holder_raw = data.holder_name.strip() or "Mijoz"
        doc_raw = data.doc_type.strip()

        with get_db() as conn:
            cards = [dict(r) for r in conn.execute("SELECT * FROM cards").fetchall()]
            conn.execute(
                "INSERT INTO certificates (cert_id, doc_type, holder_name, created_at) VALUES (?, ?, ?, ?)",
                (cert_id, sanitize_text(doc_raw, 100), sanitize_text(holder_raw, 80), now_str),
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
            line = clean_latin(f"- {c['bank']} ({c['type']}): {c['number']} | Holati: {status_str}")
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

        log_audit("PDF ma'lumotnoma yaratildi", f"{cert_id} ({holder})", client_ip, "info")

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
        cert = conn.execute(
            "SELECT * FROM certificates WHERE cert_id = ?", (safe_id,)
        ).fetchone()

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