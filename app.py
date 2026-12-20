import hashlib
import asyncio
import datetime
import ipaddress
import json
import logging
import os
from pathlib import Path
import platform
import random
import re
import secrets
import requests
import smtplib
import sqlite3
import subprocess
import shutil
import uuid
import threading
import time
from email.mime.text import MIMEText
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
import paramiko
import redis
from telegram import InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, MessageHandler, filters
from werkzeug.security import check_password_hash, generate_password_hash

import socket
import esxi_manager
from hypervisor_adapter import get_hypervisor_adapter

# بارگذاری متغیرهای محیطی
load_dotenv()

app = Flask(__name__)
try:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
except Exception:
    pass
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


def to_jalali_str(date_str: str) -> str:
    """Converts YYYY-MM-DD (or ISO timestamp) to Jalali YYYY/MM/DD without external libraries."""
    if not date_str or date_str in ("نامحدود", "None", ""):
        return date_str or "نامحدود"
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", str(date_str).strip())
    if not m:
        return str(date_str)
    gy, gm, gd = int(m.group(1)), int(m.group(2)), int(m.group(3))
    g_d_m = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    gy2 = (gy + 1) if gm > 2 else gy
    days = 355666 + (365 * gy) + ((gy2 + 3) // 4) - ((gy2 + 99) // 100) + ((gy2 + 399) // 400) + gd + g_d_m[gm - 1]
    jy = -1595 + (33 * (days // 12053))
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        jm = 1 + (days // 31)
        jd = 1 + (days % 31)
    else:
        jm = 7 + ((days - 186) // 30)
        jd = 1 + ((days - 186) % 30)
    return f"{jy:04d}/{jm:02d}/{jd:02d}"


app.jinja_env.filters["jalali"] = to_jalali_str

RECEIPT_UPLOAD_DIR = os.path.join("static", "uploads", "receipts")
os.makedirs(RECEIPT_UPLOAD_DIR, exist_ok=True)
DEFAULT_TELEGRAM_PROXY = os.getenv("TELEGRAM_PROXY", "").strip()

# تنظیمات لاگ
logging.basicConfig(
    filename="app.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s: %(message)s",
)

RESET_DATE_RE = re.compile(r"^\d{4}-\d{2}$")
IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]+$")

# Redis cache
cache = redis.Redis(host=os.getenv("REDIS_HOST", "localhost"), port=int(os.getenv("REDIS_PORT", "6379")), db=0)


def invalidate_servers_cache():
    """Remove all cached server lists for all users/roles."""
    try:
        for key in cache.scan_iter("servers:*"):
            cache.delete(key)
    except Exception:
        pass


DEFAULT_ENV = {
    "SECRET_KEY": "",
    "OWNER_USERNAME": "owner_admin",
    "OWNER_INITIAL_PASSWORD": "",
    "OWNER_PASSWORD_HASH": "",
    "TELEGRAM_TOKEN": "",
    "ADMIN_CHAT_ID": "",
    "TELEGRAM_PROXY": "",
    "SSH_KNOWN_HOSTS_PATH": "/etc/ironcore/known_hosts",
    "HYPERVISOR_PROVIDER": "esxi",
    "EMAIL_FROM": "",
    "EMAIL_PASSWORD": "",
    "SMTP_SERVER": "smtp.mailersend.net",
    "SMTP_PORT": "587",
    "DB_PASSWORD": "",
}

if not os.path.exists(".env"):
    with open(".env", "w", encoding="utf-8") as f:
        for key, value in DEFAULT_ENV.items():
            eff_val = secrets.token_hex(32) if key == "SECRET_KEY" else value
            f.write(f"{key}={eff_val}\n")
    try:
        os.chmod(".env", 0o600)
    except OSError:
        pass
    logging.info("فایل .env با کلید امنیتی تصادفی ساخته شد.")

load_dotenv()

def _load_or_create_secret_key() -> str:
    env_key = (os.getenv("SECRET_KEY") or "").strip()
    if env_key and env_key != "change_this_secret_key_in_production" and len(env_key) >= 24:
        return env_key
    secret_file = ".flask_secret"
    if os.path.exists(secret_file):
        try:
            with open(secret_file, "r", encoding="utf-8") as sf:
                saved = sf.read().strip()
                if len(saved) >= 32:
                    return saved
        except Exception:
            pass
    new_key = secrets.token_hex(32)
    try:
        with open(secret_file, "w", encoding="utf-8") as sf:
            sf.write(new_key)
        os.chmod(secret_file, 0o600)
    except Exception:
        pass
    return new_key


app.secret_key = _load_or_create_secret_key()
app.config["SESSION_COOKIE_NAME"] = "ironcore_sid"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
ADMIN_CHAT_ID = str(os.getenv("ADMIN_CHAT_ID", "")).strip()
EMAIL_FROM = os.getenv("EMAIL_FROM", "")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD", "")
SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.mailersend.net")
try:
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587") or 587)
except ValueError:
    SMTP_PORT = 587
CONFIG_FILE = "config.json"
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
OWNER_USERNAME = (os.getenv("OWNER_USERNAME") or "owner_admin").strip() or "owner_admin"


def needs_password_rehash(stored_password: str) -> bool:
    """Returns True if stored_password is still legacy plain-text and must be migrated to a secure hash."""
    if not stored_password:
        return True
    return not str(stored_password).startswith(("scrypt:", "pbkdf2:"))


def _resolve_owner_initial_password_hash() -> str:
    """
    Resolves initial owner password hash strictly from environment variables:
      1. OWNER_PASSWORD_HASH (pre-hashed scrypt:/pbkdf2: string)
      2. OWNER_INITIAL_PASSWORD (hashed securely via Werkzeug)
      3. Fallback: generates a one-time random strong password (never hardcoded in source).
    """
    pre_hash = (os.getenv("OWNER_PASSWORD_HASH") or "").strip()
    if pre_hash.startswith(("scrypt:", "pbkdf2:")):
        return pre_hash
    init_plain = (os.getenv("OWNER_INITIAL_PASSWORD") or "").strip()
    if init_plain:
        return generate_password_hash(init_plain)
    generated = secrets.token_urlsafe(18)
    logging.warning(
        "OWNER_INITIAL_PASSWORD/OWNER_PASSWORD_HASH not set; created owner '%s' with a random unrecoverable password. "
        "Set OWNER_INITIAL_PASSWORD in .env and reset via CLI/DB if needed.",
        OWNER_USERNAME,
    )
    return generate_password_hash(generated)


def verify_password(stored_password: str, provided_password: str) -> bool:
    """Constant-time verification supporting scrypt/pbkdf2 hashes and safe legacy plain-text migration."""
    if not stored_password or provided_password is None:
        return False
    if stored_password.startswith("pbkdf2:sha256:"):
        try:
            parts = stored_password.split("$")
            if len(parts) == 3:
                iters = int(parts[0].split(":")[2])
                salt = parts[1]
                expected_hex = parts[2]
                calc_hex = hashlib.pbkdf2_hmac("sha256", provided_password.encode("utf-8"), salt.encode("utf-8"), iters).hex()
                return secrets.compare_digest(calc_hex, expected_hex)
        except (ValueError, TypeError):
            pass
    if stored_password.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_password, provided_password)
    # Legacy plain-text fallback (upgraded to secure hash immediately on login)
    return secrets.compare_digest(str(stored_password), str(provided_password))


def detect_iface(ssh) -> str:
    try:
        _, stdout, _ = ssh.exec_command("ip -o -4 route show to default | awk '{print $5}'")
        nic = stdout.read().decode().strip().splitlines()[0] if stdout else ""
        if nic and IFACE_RE.match(nic):
            return nic
        return "ens34"
    except Exception:
        return "ens34"


def build_vnstat_monthly_cmd(nic: str, reset_date: str | None, billing_mode: str = "download") -> str:
    safe_nic = nic if IFACE_RE.match(nic or "") else "ens34"
    # Use pipe-separated fields so both vnstat 1.x and 2.x parse identically:
    # $1 = "<date> <rx_val> <rx_unit>", $2 = "<tx_val> <tx_unit>", $3 = "<total_val> <total_unit>"
    if billing_mode == "download":
        field_expr = 's=$1; sub(/^[ \t]+/,"",s); sub(/[ \t]+$/,"",s); n=split(s,a,/[ \t]+/); v=a[n-1]+0; u=a[n]'
    elif billing_mode == "upload":
        field_expr = 's=$2; sub(/^[ \t]+/,"",s); sub(/[ \t]+$/,"",s); n=split(s,a,/[ \t]+/); v=a[n-1]+0; u=a[n]'
    else:
        field_expr = 's=$3; sub(/^[ \t]+/,"",s); sub(/[ \t]+$/,"",s); n=split(s,a,/[ \t]+/); v=a[n-1]+0; u=a[n]'

    body_expr = (
        f'{field_expr}; '
        'if (u=="TiB"||u=="TB") sum+=v*1024; '
        'else if (u=="MiB"||u=="MB") sum+=v/1024.0; '
        'else if (u=="KiB"||u=="KB") sum+=v/(1024.0*1024.0); '
        'else sum+=v'
    )

    if reset_date and RESET_DATE_RE.match(str(reset_date).strip()):
        clean_date = str(reset_date).strip()
        return (
            f"vnstat -m -i {safe_nic} | awk -F'|' "
            f"'/[0-9][0-9][0-9][0-9]-[0-9][0-9]/ && !/estimated/ {{dt=$1; sub(/^[ \\t]+/,\"\",dt); split(dt,d,/[ \\t]+/); if (d[1] >= \"{clean_date}\") {{{body_expr}}}}} "
            f"END {{printf \"%.4f\\n\", sum+0}}'"
        )
    return (
        f"vnstat -m -i {safe_nic} | awk -F'|' "
        f"'/[0-9][0-9][0-9][0-9]-[0-9][0-9]/ && !/estimated/ {{{body_expr}}} "
        f"END {{printf \"%.4f\\n\", sum+0}}'"
    )

def get_local_host_download_gib() -> float:
    """Reads Download (RX) bytes directly from the main panel server's /proc/net/dev (excludes loopback)."""
    try:
        total_rx = 0
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                if iface.strip() == "lo":
                    continue
                cols = rest.split()
                if cols:
                    total_rx += int(cols[0])
        return round(total_rx / (1024.0 ** 3), 2)
    except Exception:
        return 0.0


def send_hourly_traffic_report_to_admin() -> tuple[bool, str]:
    """Builds and sends the hourly Download/Usage report for Main Server + ESXi Hosts to Admin Telegram."""
    cfg = get_system_settings()
    admin_chat = (cfg.get("admin_chat_id") or "").strip()
    if not admin_chat or admin_chat == "YOUR_CHAT_ID":
        return False, "چت‌آیدی مدیر در تنظیمات ثبت نشده است."

    main_dl_gib = get_local_host_download_gib()
    mode = cfg.get("traffic_billing_mode", "download")
    mode_fa = {"download": "فقط دانلود (آپلود رایگان)", "upload": "فقط آپلود", "both": "دانلود + آپلود"}.get(mode, "فقط دانلود")

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, name, ip FROM esxi_hosts ORDER BY id ASC")
    hosts = c.fetchall()

    lines = [
        "📊 *گزارش ساعتی مصرف حجم آیرون کور کلود*",
        f"⚙️ *معیار محاسبه فعلی:* {mode_fa}",
        f"🖥️ *سرور اصلی پنل (دانلود کل):* `{main_dl_gib:.2f} GiB`",
        "",
    ]

    total_esxi_all = 0.0
    for hid, hname, hip in hosts:
        c.execute("SELECT COALESCE(SUM(traffic_usage), 0), COUNT(*) FROM servers WHERE esxi_host_id=? AND active=1", (hid,))
        hr = c.fetchone()
        h_sum = float(hr[0] or 0.0) if hr else 0.0
        h_cnt = int(hr[1] or 0) if hr else 0
        total_esxi_all += h_sum
        lines.append(f"🏢 *هاست ESXi ({hname} - {hip}):* `{h_sum:.2f} GiB` ({h_cnt} سرور)")

    c.execute("SELECT COALESCE(SUM(traffic_usage), 0), COUNT(*) FROM servers WHERE esxi_host_id IS NULL AND active=1")
    non_esxi = c.fetchone()
    if non_esxi and int(non_esxi[1] or 0) > 0:
        lines.append(f"🌐 *سرورهای مستقل:* `{float(non_esxi[0] or 0.0):.2f} GiB` ({non_esxi[1]} سرور)")

    lines.append(f"\n📈 *مجموع کل مصرف سرورهای مجازی:* `{(total_esxi_all + float((non_esxi[0] if non_esxi else 0) or 0)):.2f} GiB`")
    conn.close()

    res = tg_api_request("sendMessage", data={"chat_id": admin_chat, "text": "\n".join(lines), "parse_mode": "Markdown"})
    if res.get("ok"):
        set_system_setting("last_hourly_traffic_report_at", datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
        return True, "گزارش ساعتی مصرف حجم با موفقیت به تلگرام مدیر ارسال شد."
    return False, f"خطا در ارسال گزارش تلگرام: {res.get('description', 'نامشخص')}"


_WAL_INITIALIZED = False


def get_db_connection():
    global _WAL_INITIALIZED
    conn = sqlite3.connect("database.db", timeout=30.0, check_same_thread=False)
    if DB_PASSWORD:
        try:
            conn.execute("PRAGMA key = ?", (DB_PASSWORD,))
        except Exception:
            pass
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        if not _WAL_INITIALIZED:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            _WAL_INITIALIZED = True
    except Exception:
        pass
    return conn


def init_db():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT,
            telegram_chat_id TEXT,
            active INTEGER DEFAULT 1
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            code_hash TEXT NOT NULL,
            expires_at REAL NOT NULL,
            attempts INTEGER DEFAULT 0,
            used INTEGER DEFAULT 0,
            created_at TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS password_reset_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            new_password_hash TEXT NOT NULL,
            contact_info TEXT,
            request_ip TEXT,
            tracking_code TEXT UNIQUE,
            status TEXT DEFAULT 'pending',
            decided_by TEXT,
            decided_at TEXT,
            created_at TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS esxi_hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            ip TEXT,
            port INTEGER DEFAULT 22,
            username TEXT DEFAULT 'root',
            password TEXT,
            default_datastore TEXT DEFAULT 'datastore1',
            default_network TEXT DEFAULT 'VM Network',
            template_vmdk TEXT,
            created_at TEXT
        )"""
    )
    c.execute("PRAGMA table_info(esxi_hosts)")
    eh_cols = [info[1] for info in c.fetchall()]
    for eh_col, eh_type in [
        ("total_cpu_cores", "INTEGER DEFAULT 0"),
        ("total_ram_gb", "INTEGER DEFAULT 0"),
        ("total_disk_gb", "INTEGER DEFAULT 0"),
        ("reserved_cpu_cores", "INTEGER DEFAULT 0"),
        ("reserved_ram_gb", "INTEGER DEFAULT 0"),
        ("reserved_disk_gb", "INTEGER DEFAULT 0"),
        ("sales_enabled", "INTEGER DEFAULT 1"),
    ]:
        if eh_col not in eh_cols:
            try:
                c.execute(f"ALTER TABLE esxi_hosts ADD COLUMN {eh_col} {eh_type}")
            except Exception:
                pass
    c.execute(
        """CREATE TABLE IF NOT EXISTS ip_pool (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE,
            netmask TEXT DEFAULT '24',
            gateway TEXT,
            ipv6 TEXT DEFAULT NULL,
            ipv6_gateway TEXT DEFAULT NULL,
            mac_address TEXT DEFAULT NULL,
            is_allocated INTEGER DEFAULT 0,
            server_id INTEGER DEFAULT NULL,
            notes TEXT DEFAULT NULL,
            created_at TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS servers (
            id INTEGER PRIMARY KEY,
            name TEXT,
            ip TEXT,
            username TEXT,
            password TEXT,
            traffic_limit REAL DEFAULT 0,
            telegram_chat_id TEXT,
            active INTEGER DEFAULT 1,
            traffic_usage REAL DEFAULT 0,
            reset_date TEXT DEFAULT NULL,
            updated_at TEXT DEFAULT NULL,
            esxi_host_id INTEGER DEFAULT NULL,
            vmid INTEGER DEFAULT NULL,
            vm_name TEXT DEFAULT NULL,
            is_suspended INTEGER DEFAULT 0,
            netmask TEXT DEFAULT '24',
            gateway TEXT DEFAULT NULL,
            ipv6 TEXT DEFAULT NULL,
            ipv6_gateway TEXT DEFAULT NULL,
            extra_ips TEXT DEFAULT NULL,
            mac_address TEXT DEFAULT NULL
        )"""
    )
    c.execute("""CREATE TABLE IF NOT EXISTS user_servers (user_id INTEGER, server_id INTEGER, UNIQUE(user_id, server_id))""")
    c.execute(
        """CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY,
            license_key TEXT UNIQUE,
            expiry_date TEXT,
            trial_active INTEGER DEFAULT 0
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS telegram_users (
            chat_id TEXT PRIMARY KEY,
            first_name TEXT,
            username TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY,
            chat_id TEXT,
            message_id INTEGER,
            message_text TEXT,
            status TEXT DEFAULT 'open'
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS traffic_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER,
            usage_gib REAL,
            created_at TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER,
            level TEXT,
            message TEXT,
            created_at TEXT,
            notified INTEGER DEFAULT 0
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS os_templates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            code TEXT UNIQUE NOT NULL,
            vmdk_path TEXT NOT NULL,
            os_family TEXT DEFAULT 'ubuntu',
            active INTEGER DEFAULT 1
        )"""
    )
    default_os_list = [
        ("Ubuntu 22.04 LTS (Jammy)", "ubuntu22", "[datastore1] templates/ubuntu-22.04/ubuntu-22.04.vmdk", "ubuntu", 1),
        ("Ubuntu 24.04 LTS (Noble)", "ubuntu24", "[datastore1] templates/ubuntu-24.04/ubuntu-24.04.vmdk", "ubuntu", 1),
        ("Debian 12 (Bookworm)", "debian12", "[datastore1] templates/debian-12/debian-12.vmdk", "debian", 1),
        ("AlmaLinux 9 (Enterprise)", "almalinux9", "[datastore1] templates/almalinux-9/almalinux-9.vmdk", "rhel", 1),
    ]
    for oname, ocode, ovmdk, ofam, oact in default_os_list:
        c.execute(
            "INSERT OR IGNORE INTO os_templates (name, code, vmdk_path, os_family, active) VALUES (?, ?, ?, ?, ?)",
            (oname, ocode, ovmdk, ofam, oact),
        )
    c.execute(
        """CREATE TABLE IF NOT EXISTS vps_plans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE,
            name_fa TEXT,
            name_en TEXT,
            cpus INTEGER DEFAULT 1,
            ram_gb INTEGER DEFAULT 2,
            disk_gb INTEGER DEFAULT 20,
            traffic_gib REAL DEFAULT 1000,
            price_toman INTEGER DEFAULT 1190000,
            badge TEXT DEFAULT NULL,
            active INTEGER DEFAULT 1
        )"""
    )
    c.execute("PRAGMA table_info(vps_plans)")
    vp_cols = [info[1] for info in c.fetchall()]
    for col_n, col_t in [
        ("promo_price_toman", "INTEGER DEFAULT NULL"),
        ("promo_label", "TEXT DEFAULT 'تخفیف بلک فرایدی'"),
        ("promo_active", "INTEGER DEFAULT 0"),
    ]:
        if col_n not in vp_cols:
            try:
                c.execute(f"ALTER TABLE vps_plans ADD COLUMN {col_n} {col_t}")
            except Exception:
                pass
    c.execute(
        """CREATE TABLE IF NOT EXISTS web_tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            subject TEXT,
            message TEXT,
            admin_reply TEXT DEFAULT NULL,
            status TEXT DEFAULT 'open',
            created_at TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS ticket_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            sender_role TEXT NOT NULL DEFAULT 'user',
            sender_name TEXT NOT NULL,
            sender_badge TEXT DEFAULT NULL,
            message TEXT NOT NULL,
            attachment_filename TEXT DEFAULT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    c.execute("PRAGMA table_info(web_tickets)")
    wt_cols = [info[1] for info in c.fetchall()]
    for col_n, col_t in [
        ("department", "TEXT DEFAULT 'technical'"),
        ("priority", "TEXT DEFAULT 'medium'"),
        ("server_id", "INTEGER DEFAULT NULL"),
        ("internal_note", "TEXT DEFAULT NULL"),
        ("updated_at", "TEXT DEFAULT NULL"),
    ]:
        if col_n not in wt_cols:
            try:
                c.execute(f"ALTER TABLE web_tickets ADD COLUMN {col_n} {col_t}")
            except Exception:
                pass
    c.execute(
        """CREATE TABLE IF NOT EXISTS live_chat_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_token TEXT UNIQUE NOT NULL,
            user_id INTEGER DEFAULT NULL,
            visitor_name TEXT NOT NULL,
            visitor_contact TEXT DEFAULT NULL,
            visitor_ip TEXT DEFAULT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    c.execute("PRAGMA table_info(live_chat_sessions)")
    lcs_cols = [info[1] for info in c.fetchall()]
    if "visitor_ip" not in lcs_cols:
        try:
            c.execute("ALTER TABLE live_chat_sessions ADD COLUMN visitor_ip TEXT DEFAULT NULL")
        except Exception:
            pass
    c.execute(
        """CREATE TABLE IF NOT EXISTS banned_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT UNIQUE NOT NULL,
            reason TEXT DEFAULT NULL,
            banned_by TEXT DEFAULT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS live_chat_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            sender TEXT NOT NULL DEFAULT 'user',
            sender_name TEXT DEFAULT NULL,
            message_text TEXT NOT NULL,
            tg_message_id INTEGER DEFAULT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS coupons (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            discount_type TEXT NOT NULL DEFAULT 'percent',
            discount_value INTEGER NOT NULL DEFAULT 10,
            scope TEXT NOT NULL DEFAULT 'server',
            max_uses INTEGER NOT NULL DEFAULT 10,
            used_count INTEGER NOT NULL DEFAULT 0,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS system_settings (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated_at TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS payment_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            request_type TEXT NOT NULL,
            title TEXT NOT NULL,
            amount_toman INTEGER NOT NULL DEFAULT 0,
            receipt_filename TEXT NOT NULL,
            tracking_note TEXT DEFAULT NULL,
            payload_json TEXT DEFAULT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            reject_reason TEXT DEFAULT NULL,
            decided_by TEXT DEFAULT NULL,
            decided_at TEXT DEFAULT NULL,
            telegram_msg_id INTEGER DEFAULT NULL,
            fulfillment_note TEXT DEFAULT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    now_init = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    default_settings = [
        ("telegram_proxy", DEFAULT_TELEGRAM_PROXY, now_init),
        ("telegram_bot_token", TELEGRAM_TOKEN if TELEGRAM_TOKEN != "YOUR_BOT_TOKEN" else "", now_init),
        ("admin_chat_id", ADMIN_CHAT_ID if ADMIN_CHAT_ID != "YOUR_CHAT_ID" else "", now_init),
        ("bank_card_number", "6037-9975-0000-0000", now_init),
        ("bank_card_holder", "مدیریت آیرون کور کلود", now_init),
        ("bank_sheba", "IR000000000000000000000000", now_init),
        ("bank_name", "بانک ملی / ملت", now_init),
        ("require_kyc_global", "0", now_init),
        ("kyc_auto_approve", "1", now_init),
        ("upgrade_cpu_price", "250000", now_init),
        ("upgrade_ram_price", "180000", now_init),
        ("upgrade_disk_price", "25000", now_init),
        ("max_cpu_pool", "64", now_init),
        ("max_ram_gb_pool", "64", now_init),
        ("max_disk_gb_pool", "1000", now_init),
        ("last_db_backup_at", "", now_init),
        ("traffic_billing_mode", "download", now_init),
        ("last_hourly_traffic_report_at", "", now_init),
    ]
    for sk, sv, st in default_settings:
        c.execute("INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)", (sk, sv, st))

    c.execute("SELECT value FROM system_settings WHERE key='esxi_rx_tx_dir_fixed_v2'")
    if not c.fetchone():
        try:
            c.execute(
                "UPDATE servers SET last_esxi_rx_bytes = COALESCE(last_esxi_tx_bytes, 0), "
                "last_esxi_tx_bytes = COALESCE(last_esxi_rx_bytes, 0)"
            )
            c.execute(
                "INSERT OR REPLACE INTO system_settings (key, value, updated_at) VALUES ('esxi_rx_tx_dir_fixed_v2', '1', ?)",
                (now_init,),
            )
        except Exception as e:
            logging.warning(f"esxi_rx_tx_dir_fixed_v2 migration warning: {e}")

    c.execute("PRAGMA table_info(ip_pool)")
    ipp_cols = [info[1] for info in c.fetchall()]
    for col_n, col_t in [
        ("ip_status", "TEXT DEFAULT 'free'"),
        ("quarantine_reason", "TEXT DEFAULT NULL"),
    ]:
        if col_n not in ipp_cols:
            try:
                c.execute(f"ALTER TABLE ip_pool ADD COLUMN {col_n} {col_t}")
            except Exception:
                pass
    c.execute("PRAGMA table_info(servers)")
    cols = [info[1] for info in c.fetchall()]
    needed_cols = [
        ("reset_date", "TEXT DEFAULT NULL"),
        ("updated_at", "TEXT DEFAULT NULL"),
        ("esxi_host_id", "INTEGER DEFAULT NULL"),
        ("vmid", "INTEGER DEFAULT NULL"),
        ("vm_name", "TEXT DEFAULT NULL"),
        ("is_suspended", "INTEGER DEFAULT 0"),
        ("netmask", "TEXT DEFAULT '24'"),
        ("gateway", "TEXT DEFAULT NULL"),
        ("ipv6", "TEXT DEFAULT NULL"),
        ("ipv6_gateway", "TEXT DEFAULT NULL"),
        ("extra_ips", "TEXT DEFAULT NULL"),
        ("provisioning_status", "TEXT DEFAULT 'ready'"),
        ("power_state", "TEXT DEFAULT 'on'"),
        ("post_expiry_notified", "INTEGER DEFAULT 0"),
        ("billing_type", "TEXT DEFAULT 'monthly'"),
        ("hourly_rate_toman", "INTEGER DEFAULT 0"),
        ("last_billed_at", "TEXT DEFAULT NULL"),
        ("last_billed_traffic_gib", "REAL DEFAULT 0"),
        ("test_expires_at", "TEXT DEFAULT NULL"),
        ("min_delete_until", "TEXT DEFAULT NULL"),
        ("mac_address", "TEXT DEFAULT NULL"),
        ("plan_name", "TEXT DEFAULT NULL"),
        ("cpus", "INTEGER DEFAULT 2"),
        ("ram_mb", "INTEGER DEFAULT 2048"),
        ("disk_gb", "INTEGER DEFAULT 20"),
        ("expires_at", "TEXT DEFAULT NULL"),
        ("expiry_warned_at", "TEXT DEFAULT NULL"),
        ("monthly_price", "INTEGER DEFAULT 0"),
        ("os_name", "TEXT DEFAULT 'Ubuntu 22.04 LTS'"),
        ("template_vmdk", "TEXT DEFAULT NULL"),
        ("last_esxi_rx_bytes", "INTEGER DEFAULT 0"),
        ("last_esxi_tx_bytes", "INTEGER DEFAULT 0"),
    ]
    for col_name, col_type in needed_cols:
        if col_name not in cols:
            try:
                c.execute(f"ALTER TABLE servers ADD COLUMN {col_name} {col_type}")
                logging.info(f"Added column {col_name} to servers table.")
            except Exception as e:
                logging.error(f"Error adding column {col_name}: {e}")

        c.execute("PRAGMA table_info(users)")
    ucols = [info[1] for info in c.fetchall()]
    if "wallet_balance" not in ucols:
        try:
            c.execute("ALTER TABLE users ADD COLUMN wallet_balance INTEGER DEFAULT 0")
        except Exception:
            pass
    if "permissions" not in ucols:
        try:
            c.execute("ALTER TABLE users ADD COLUMN permissions TEXT DEFAULT NULL")
        except Exception:
            pass
    for k_col, k_type in [
        ("full_name", "TEXT DEFAULT NULL"),
        ("phone_number", "TEXT DEFAULT NULL"),
        ("national_id", "TEXT DEFAULT NULL"),
        ("kyc_status", "TEXT DEFAULT 'unverified'"),  # unverified, pending, verified, rejected
        ("kyc_required", "INTEGER DEFAULT 0"),        # 0 = optional, 1 = mandatory for this user
        ("kyc_reject_reason", "TEXT DEFAULT NULL"),
        ("kyc_submitted_at", "TEXT DEFAULT NULL"),
        ("gender", "TEXT DEFAULT NULL"),
        ("is_banned", "INTEGER DEFAULT 0"),
        ("ban_reason", "TEXT DEFAULT NULL"),
        ("banned_at", "TEXT DEFAULT NULL"),
    ]:
        if k_col not in ucols:
            try:
                c.execute(f"ALTER TABLE users ADD COLUMN {k_col} {k_type}")
            except Exception:
                pass

    default_plans = [
        ("bronze", "سرویس برنزی", "Bronze VPS", 1, 2, 20, 1000, 1190000, "اقتصادی", 1),
        ("silver", "سرویس نقره‌ای", "Silver VPS", 2, 2, 20, 1500, 1450000, "محبوب", 1),
        ("gold", "سرویس طلایی", "Gold VPS", 4, 4, 20, 2000, 2450000, "پرفروش‌ترین", 1),
        ("platinum", "سرویس پلاتینیوم", "Platinum VPS", 6, 6, 20, 3000, 3390000, "حرفه‌ای", 1),
    ]
    for dp in default_plans:
        c.execute(
            "INSERT OR IGNORE INTO vps_plans (code, name_fa, name_en, cpus, ram_gb, disk_gb, traffic_gib, price_toman, badge, active) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            dp,
        )

    default_admin_chat = ADMIN_CHAT_ID if ADMIN_CHAT_ID and ADMIN_CHAT_ID != "YOUR_CHAT_ID" else ""
    c.execute("SELECT id, password FROM users WHERE role='owner' OR username=? ORDER BY id ASC LIMIT 1", (OWNER_USERNAME,))
    m_row = c.fetchone()
    if not m_row:
        owner_pw_hash = _resolve_owner_initial_password_hash()
        c.execute(
            "INSERT OR IGNORE INTO users (username, password, role, telegram_chat_id, active) VALUES (?, ?, ?, ?, ?)",
            (OWNER_USERNAME, owner_pw_hash, "owner", default_admin_chat, 1),
        )
    elif not m_row[1]:
        c.execute(
            "UPDATE users SET password=?, role='owner', active=1 WHERE id=?",
            (_resolve_owner_initial_password_hash(), m_row[0]),
        )
    # Security: never auto-create a default admin/admin123 account.
    conn.commit()
    conn.close()


def init_default_license():
    if not os.path.exists(CONFIG_FILE):
        default_license_key = "DEFAULT_5_DAY_LICENSE"
        now = datetime.datetime.now()
        expiry_date = (now + datetime.timedelta(days=5)).strftime("%Y-%m-%d")
        conn = get_db_connection()
        c = conn.cursor()
        c.execute(
            "INSERT OR IGNORE INTO licenses (license_key, expiry_date, trial_active) VALUES (?, ?, 1)",
            (default_license_key, expiry_date),
        )
        conn.commit()
        conn.close()
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "license_key": default_license_key,
                    "register_date": now.strftime("%Y-%m-%d"),
                    "expiry_date": expiry_date,
                    "is_trial": True,
                },
                f,
            )
        logging.info("لایسنس 5 روزه پیش‌فرض ثبت شد.")


init_db()
init_default_license()


def send_email(subject, body, to_email="admin@example.com"):
    if not EMAIL_FROM or EMAIL_FROM == "YOUR_E-MAIL":
        return
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = EMAIL_FROM
    msg["To"] = to_email
    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(EMAIL_FROM, EMAIL_PASSWORD)
            server.send_message(msg)
        logging.info(f"Email sent to {to_email}: {subject}")
    except Exception as e:
        logging.error(f"Failed to send email: {str(e)}")



# ==============================================================================
# Granular Module-Based RBAC Engine (اکانتینگ و تعیین سطح دسترسی تک‌تک بخش‌های پنل)
# ==============================================================================
PANEL_MODULES = [
    # Staff / Admin / Support / Sales Modules
    ("tickets_reply", "پاسخگویی و مدیریت تیکت‌ها (پشتیبانی و فروش)", "staff"),
    ("kyc_manage", "مدیریت احراز هویت مشتریان (KYC)", "staff"),
    ("payments_manage", "بررسی و تایید/رد فیش‌های واریزی", "staff"),
    ("admin_stats", "مشاهده داشبورد آمار و چارت‌های مدیریتی", "staff"),
    ("servers_manage", "مدیریت، ویرایش و پاور تمام سرورها", "staff"),
    ("esxi_create_vm", "ساخت ماشین مجازی جدید در ESXi", "staff"),
    ("esxi_hosts", "مدیریت هاست‌های ESXi", "staff"),
    ("ip_pool", "مدیریت بانک آی‌پی (IP Pool)", "staff"),
    ("plans_manage", "مدیریت پلن‌ها و تعرفه‌های فروش", "staff"),
    ("assign_server", "اتصال سرور به کاربر", "staff"),
    ("users_manage", "اکانتینگ، ساخت کاربر و تعیین سطح دسترسی", "staff"),
    ("settings_manage", "تنظیمات کارت بانکی، توکن بات و پروکسی", "staff"),
    ("events_view", "مشاهده لاگ و گزارش رویدادها", "staff"),
    ("license_manage", "مدیریت و ثبت لایسنس", "staff"),
    # Customer / Client Modules
    ("client_dashboard", "داشبورد سرورهای شخصی و مانیتورینگ", "client"),
    ("client_order", "سفارش و خرید سرور مجازی", "client"),
    ("client_wallet", "کیف پول و ارسال فیش واریزی", "client"),
    ("client_tickets", "ارسال تیکت پشتیبانی (مشتری)", "client"),
]

ALL_MODULE_KEYS = [m[0] for m in PANEL_MODULES]

ROLE_DEFAULT_PERMS = {
    "owner": list(ALL_MODULE_KEYS),
    "admin": list(ALL_MODULE_KEYS),
    "support": [
        "tickets_reply",
        "kyc_manage",
        "servers_manage",
        "events_view",
        "client_dashboard",
    ],
    "sales": [
        "tickets_reply",
        "kyc_manage",
        "payments_manage",
        "plans_manage",
        "assign_server",
        "admin_stats",
        "client_dashboard",
    ],
    "user": [
        "client_dashboard",
        "client_order",
        "client_wallet",
        "client_tickets",
    ],
}

ROLE_LABELS_FA = {
    "owner": "مالک اصلی (Owner)",
    "admin": "مدیر کل (Admin)",
    "support": "پشتیبان فنی (Support)",
    "sales": "بخش فروش و مالی (Sales)",
    "user": "مشتری (User)",
}


def get_user_permissions_set(user_id: int | None, role: str | None = None) -> set[str]:
    if not user_id:
        return set()
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT username, role, permissions FROM users WHERE id=?", (user_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return set()
    uname, db_role, perms_raw = row[0], (row[1] or role or "user"), row[2]
    # Owner and default main admin ('marmmr' or 'admin' when no custom restriction is set)
    if db_role == "owner" or uname == OWNER_USERNAME:
        return set(ALL_MODULE_KEYS)
    if perms_raw:
        try:
            parsed = json.loads(perms_raw)
            if isinstance(parsed, list):
                return set(parsed)
        except Exception:
            pass
    return set(ROLE_DEFAULT_PERMS.get(db_role, ROLE_DEFAULT_PERMS["user"]))


def current_user_has_perm(perm_key: str) -> bool:
    if "user_id" not in session:
        return False
    perms = get_user_permissions_set(session["user_id"], session.get("role"))
    return perm_key in perms


def get_first_allowed_route(user_id: int, role: str) -> str:
    perms = get_user_permissions_set(user_id, role)
    priority_routes = [
        ("client_dashboard", "dashboard"),
        ("tickets_reply", "admin_tickets_page"),
        ("payments_manage", "admin_payments_page"),
        ("admin_stats", "admin_dashboard"),
        ("servers_manage", "manage_servers"),
        ("esxi_create_vm", "create_vm_page"),
        ("esxi_hosts", "esxi_hosts_page"),
        ("ip_pool", "ip_pool_page"),
        ("plans_manage", "manage_plans_page"),
        ("users_manage", "manage_users"),
        ("settings_manage", "admin_settings_page"),
        ("events_view", "events_page"),
        ("client_order", "order_vps_page"),
        ("client_wallet", "wallet_page"),
        ("client_tickets", "tickets_page"),
    ]
    for p_key, endpoint_name in priority_routes:
        if p_key in perms:
            return url_for(endpoint_name)
    return url_for("profile")


def perm_required(perm_key: str):
    def decorator(f):
        @wraps(f)
        @login_required
        def wrapped(*args, **kwargs):
            if not current_user_has_perm(perm_key):
                return redirect(get_first_allowed_route(session["user_id"], session.get("role", "user")))
            return f(*args, **kwargs)
        return wrapped
    return decorator


# ==============================================================================
# Iranian National ID (کد ملی) Checksum Algorithm & KYC Verification Engine
# ==============================================================================
PERSIAN_DIGITS_MAP = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def normalize_digits(val: str | None) -> str:
    if not val:
        return ""
    return str(val).translate(PERSIAN_DIGITS_MAP).strip()


def validate_iranian_national_id(code_raw: str | None) -> tuple[bool, str]:
    """
    Validates 10-digit Iranian National ID (کد ملی) using the official Modulo-11 algorithm:
    - Exactly 10 digits
    - Not all identical digits (e.g. 1111111111)
    - S = sum(digit[i] * (10 - i) for i in 0..8)
    - R = S % 11
    - Check digit C = digit[9] must equal R (if R < 2) or (11 - R) (if R >= 2).
    """
    code = re.sub(r"[\s\-]", "", normalize_digits(code_raw))
    if not re.match(r"^\d{10}$", code):
        return False, "کد ملی باید دقیقاً ۱۰ رقم عددی باشد."
    if len(set(code)) == 1:
        return False, "کد ملی واردشده نامعتبر است (ارقام تکراری)."
    digits = [int(ch) for ch in code]
    total = sum(digits[i] * (10 - i) for i in range(9))
    rem = total % 11
    check_digit = digits[9]
    valid = (check_digit == rem) if rem < 2 else (check_digit == (11 - rem))
    if not valid:
        return False, "کد ملی واردشده طبق الگوریتم صحت‌سنجی کد ملی معتبر نیست."
    return True, code


def validate_iranian_mobile(phone_raw: str | None) -> tuple[bool, str]:
    """Normalizes and validates Iranian mobile phone number (09XXXXXXXXX)."""
    p = re.sub(r"[\s\-()]", "", normalize_digits(phone_raw))
    if p.startswith("+98"):
        p = "0" + p[3:]
    elif p.startswith("0098"):
        p = "0" + p[4:]
    elif p.startswith("98") and len(p) == 12:
        p = "0" + p[2:]
    elif p.startswith("9") and len(p) == 10:
        p = "0" + p
    if not re.match(r"^09\d{9}$", p):
        return False, "شماره تلفن همراه باید ۱۱ رقم و با ۰۹ شروع شود (مثلاً 09123456789)."
    return True, p


def is_user_kyc_blocked(user_id: int, role: str) -> bool:
    """
    Returns True ONLY if:
    1. The user is a regular customer (not owner/admin and has no staff permissions), AND
    2. Management has enabled KYC requirement (either globally `require_kyc_global == '1'` OR specifically for this user `kyc_required == 1`), AND
    3. The user's `kyc_status` is not `'verified'`.
    """
    if role in ("owner", "admin"):
        return False
    perms = get_user_permissions_set(user_id, role)
    # Staff members (support/sales) are not blocked by customer KYC
    if any(k.startswith(("tickets_", "payments_", "servers_", "admin_", "users_", "kyc_")) for k in perms):
        return False

    cfg = get_system_settings()
    global_req = str(cfg.get("require_kyc_global", "0")) == "1"

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT kyc_status, COALESCE(kyc_required, 0) FROM users WHERE id=?", (user_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return False
    kyc_status = row[0] or "unverified"
    user_req = bool(row[1])
    if (global_req or user_req) and kyc_status != "verified":
        return True
    return False



def ban_or_unban_user(uid: int, ban: bool = True, reason: str = "", actor: str = "مدیریت"):
    """Bans or unbans a user account, updates DB, and notifies user via Telegram if linked."""
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, username, role, telegram_chat_id FROM users WHERE id=?", (uid,))
    u_row = c.fetchone()
    if not u_row:
        conn.close()
        return False, "کاربر یافت نشد."
    uname, urole, tg_cid = u_row[1], u_row[2], (u_row[3] or "").strip()
    if ban and (urole == "owner" or uname == OWNER_USERNAME):
        conn.close()
        return False, "امکان بن کردن مالک سیستم وجود ندارد."
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    clean_reason = (reason or "").strip()[:250] or "نقض قوانین سرویس / تصمیم مدیریت"
    if ban:
        c.execute(
            "UPDATE users SET is_banned=1, active=0, ban_reason=?, banned_at=? WHERE id=?",
            (clean_reason, now_str, uid),
        )
    else:
        c.execute(
            "UPDATE users SET is_banned=0, active=1, ban_reason=NULL, banned_at=NULL WHERE id=?",
            (uid,),
        )
    conn.commit()
    conn.close()

    if tg_cid:
        if ban:
            tg_msg = (
                f"🚫 *حساب کاربری شما مسدود (بن) شد*\n\n"
                f"👤 نام کاربری: `{uname}`\n"
                f"📝 علت: {clean_reason}\n\n"
                f"امکان ورود به پنل کاربری آیرون کور کلود برای این حساب غیرفعال شده است."
            )
        else:
            tg_msg = (
                f"✅ *مسدودیت حساب کاربری شما رفع شد*\n\n"
                f"👤 نام کاربری: `{uname}`\n"
                f"اکنون می‌توانید مجدداً وارد پنل آیرون کور کلود شوید."
            )
        tg_api_request("sendMessage", data={"chat_id": tg_cid, "text": tg_msg, "parse_mode": "Markdown"})

    if ban:
        return True, f"کاربر «{uname}» (#{uid}) بن شد و دسترسی ورود او مسدود گردید."
    return True, f"بن کاربر «{uname}» (#{uid}) برداشته شد."


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        try:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute(
                "SELECT username, role, COALESCE(is_banned, 0), COALESCE(active, 1) FROM users WHERE id=?",
                (session["user_id"],),
            )
            urow = c.fetchone()
            conn.close()
            if (
                not urow
                or int(urow[2] or 0) == 1
                or int(urow[3] or 0) != 1
                or urow[0] != session.get("username")
                or urow[1] != session.get("role")
            ):
                was_banned = bool(urow and int(urow[2] or 0) == 1)
                session.clear()
                return redirect(url_for("login", banned=1) if was_banned else url_for("login"))
        except Exception:
            session.clear()
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated_function


def admin_required(f):
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if session.get("role") not in ["admin", "owner"]:
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)

    return decorated_function


def owner_required(f):
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if session.get("role") != "owner" and session.get("username") != OWNER_USERNAME:
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)

    return decorated_function


def user_can_access_server(user_id: int, role: str, server_id: int) -> bool:
    if role in ["admin", "owner"] or "servers_manage" in get_user_permissions_set(user_id, role):
        return True
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT 1 FROM user_servers WHERE user_id=? AND server_id=?", (user_id, server_id))
    allowed = c.fetchone() is not None
    conn.close()
    return allowed


def telegram_user_can_access_server(chat_id: str | int, server_id: int) -> bool:
    chat_str = str(chat_id).strip()
    if ADMIN_CHAT_ID and chat_str == ADMIN_CHAT_ID:
        return True
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "SELECT 1 FROM servers s "
        "JOIN user_servers us ON s.id = us.server_id "
        "JOIN users u ON us.user_id = u.id "
        "WHERE u.telegram_chat_id=? AND s.id=? AND s.active=1 AND u.active=1",
        (chat_str, server_id),
    )
    allowed = c.fetchone() is not None
    conn.close()
    return allowed


def get_remaining_time():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                config = json.load(f)
            is_trial = bool(config.get("is_trial", False))
            if config.get("expiry_date"):
                expiry_date = datetime.datetime.strptime(config["expiry_date"], "%Y-%m-%d")
            else:
                register_date = datetime.datetime.strptime(config["register_date"], "%Y-%m-%d")
                days_total = 5 if is_trial else 30
                expiry_date = register_date + datetime.timedelta(days=days_total)
            time_left = expiry_date - datetime.datetime.now()
            if time_left.total_seconds() <= 0:
                return {"days": 0, "hours": 0, "minutes": 0, "seconds": 0}, is_trial
            days = time_left.days
            hours, remainder = divmod(time_left.seconds, 3600)
            minutes, seconds = divmod(remainder, 60)
            return {"days": days, "hours": hours, "minutes": minutes, "seconds": seconds}, is_trial
        except Exception as e:
            logging.error(f"Error reading license config: {e}")
    init_default_license()
    return {"days": 5, "hours": 0, "minutes": 0, "seconds": 0}, True


def is_license_expired() -> bool:
    time_left, _ = get_remaining_time()
    total_seconds = (
        time_left["days"] * 86400
        + time_left["hours"] * 3600
        + time_left["minutes"] * 60
        + time_left["seconds"]
    )
    return total_seconds <= 0


def startup_check():
    time_left, is_trial = get_remaining_time()
    if not is_license_expired():
        mode = "trial" if is_trial else "license"
        logging.info(f"زمان باقی‌مونده: {time_left['days']} روز ({mode})")
        return True
    return True


# ==============================================================================
# Dynamic System Settings, Proxy-Aware Telegram Client & Payment Receipt Engine
# ==============================================================================
def get_system_settings() -> dict:
    defaults = {
        "telegram_proxy": DEFAULT_TELEGRAM_PROXY,
        "telegram_bot_token": TELEGRAM_TOKEN if TELEGRAM_TOKEN != "YOUR_BOT_TOKEN" else "",
        "telegram_bot_username": "",
        "admin_chat_id": ADMIN_CHAT_ID if ADMIN_CHAT_ID != "YOUR_CHAT_ID" else "",
        "bank_card_number": "6037-9975-0000-0000",
        "bank_card_holder": "مدیریت آیرون کور کلود",
        "bank_sheba": "IR000000000000000000000000",
        "bank_name": "بانک ملی / ملت",
        "require_kyc_global": "0",
        "kyc_auto_approve": "1",
        "upgrade_cpu_price": "250000",
        "upgrade_ram_price": "180000",
        "upgrade_disk_price": "25000",
        "max_cpu_pool": "64",
        "max_ram_gb_pool": "64",
        "max_disk_gb_pool": "1000",
        "traffic_billing_mode": "download",
        "last_hourly_traffic_report_at": "",
        "capacity_enforce_stock": "1",
        "capacity_show_stock_count": "1",
        "capacity_reserved_ips": "0",
        "capacity_cpu_overcommit": "1.0",
        "capacity_sales_paused": "0",
        "vm_fallback_ssh_user": os.getenv("VM_FALLBACK_SSH_USER", "").strip(),
        "vm_fallback_ssh_password": os.getenv("VM_FALLBACK_SSH_PASSWORD", "").strip(),
    }
    try:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT key, value FROM system_settings")
        for k, v in c.fetchall():
            if v is not None:
                defaults[k] = v
        conn.close()
    except Exception:
        pass
    return defaults


def get_vm_fallback_creds() -> tuple[str, str]:
    """Returns configured fallback management SSH credentials (Settings > .env)."""
    cfg = get_system_settings()
    u = (cfg.get("vm_fallback_ssh_user") or os.getenv("VM_FALLBACK_SSH_USER", "")).strip()
    p = (cfg.get("vm_fallback_ssh_password") or os.getenv("VM_FALLBACK_SSH_PASSWORD", "")).strip()
    return u, p


def set_system_setting(key: str, value: str):
    now_s = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (key, value.strip(), now_s),
    )
    conn.commit()
    conn.close()


def normalize_proxy_for_requests(proxy_url: str | None) -> dict | None:
    if not proxy_url or not proxy_url.strip():
        return None
    p = proxy_url.strip()
    # Use socks5h:// so DNS resolution for api.telegram.org also routes over the SOCKS5 proxy in Iran
    if p.startswith("socks5://"):
        p_req = "socks5h://" + p[len("socks5://") :]
    else:
        p_req = p
    return {"http": p_req, "https": p_req}


def tg_api_request(method: str, data: dict | None = None, files: dict | None = None, timeout: int = 18) -> dict:
    cfg = get_system_settings()
    token = (cfg.get("telegram_bot_token") or "").strip()
    if not token or token == "YOUR_BOT_TOKEN":
        return {"ok": False, "description": "Telegram bot token not configured"}
    proxy_raw = cfg.get("telegram_proxy") or ""
    proxies = normalize_proxy_for_requests(proxy_raw)
    url = f"https://api.telegram.org/bot{token}/{method}"
    try:
        resp = requests.post(url, data=data or {}, files=files, proxies=proxies, timeout=(min(8, timeout), timeout))
        resp.raise_for_status()
        return resp.json()
    except requests.exceptions.Timeout:
        logging.warning("Telegram API timeout on method=%s (timeout=%ss)", method, timeout)
        return {"ok": False, "description": "Telegram API request timed out"}
    except requests.exceptions.ProxyError as exc:
        safe_err = esxi_manager.redact_secrets(exc, [token, proxy_raw])
        logging.error("Telegram proxy error on method=%s: %s", method, safe_err)
        return {"ok": False, "description": safe_err}
    except requests.exceptions.RequestException as exc:
        safe_err = esxi_manager.redact_secrets(exc, [token, proxy_raw])
        logging.error("Telegram API request error on method=%s: %s", method, safe_err)
        return {"ok": False, "description": safe_err}
    except ValueError as exc:
        logging.error("Telegram API invalid JSON response on method=%s: %s", method, exc)
        return {"ok": False, "description": "Invalid JSON from Telegram API"}


def save_validated_receipt(file_storage, user_id: int) -> tuple[bool, str]:
    """Validate receipt image extension and magic bytes, then save safely."""
    if not file_storage or not file_storage.filename:
        return False, "لطفاً تصویر فیش واریزی را انتخاب و بارگذاری کنید."
    orig_name = file_storage.filename.lower()
    ext = os.path.splitext(orig_name)[1]
    if ext not in {".jpg", ".jpeg", ".png", ".webp"}:
        return False, "فرمت فایل فیش باید یکی از فرمت‌های تصویری JPG، PNG یا WEBP باشد."
    header = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    is_jpeg = header.startswith(b"\xff\xd8\xff")
    is_png = header.startswith(b"\x89PNG\r\n\x1a\n")
    is_webp = header.startswith(b"RIFF") and b"WEBP" in header[:16]
    if not (is_jpeg or is_png or is_webp):
        return False, "فایل بارگذاری‌شده یک تصویر معتبر نیست."

    os.makedirs(RECEIPT_UPLOAD_DIR, exist_ok=True)
    safe_name = f"receipt_u{user_id}_{int(time.time())}_{secrets.token_hex(4)}{ext}"
    full_path = os.path.join(RECEIPT_UPLOAD_DIR, safe_name)
    file_storage.save(full_path)
    return True, safe_name


def format_payment_caption(req_id: int, username: str, title: str, amount_toman: int, tracking_note: str, status_line: str = "⏳ در انتظار بررسی و تایید مدیر") -> str:
    return (
        f"💳 *درخواست تراکنش و فیش واریزی #{req_id}*\n\n"
        f"👤 *کاربر:* `{username}`\n"
        f"📌 *نوع سفارش:* {title}\n"
        f"💰 *مبلغ:* `{amount_toman:,} تومان`\n"
        f"🧾 *کد پیگیری / توضیحات:* `{tracking_note or 'ثبت نشده'}`\n\n"
        f"📍 *وضعیت:* {status_line}"
    )


def notify_admin_new_receipt(req_id: int, username: str, title: str, amount_toman: int, tracking_note: str, receipt_filename: str):
    cfg = get_system_settings()
    admin_chat = (cfg.get("admin_chat_id") or "").strip()
    if not admin_chat:
        return
    caption = format_payment_caption(req_id, username, title, amount_toman, tracking_note)
    kb = {
        "inline_keyboard": [
            [
                {"text": f"✅ تایید و انجام خودکار (#{req_id})", "callback_data": f"pay_approve:{req_id}"},
                {"text": f"❌ رد درخواست با ذکر علت (#{req_id})", "callback_data": f"pay_reject:{req_id}"},
            ]
        ]
    }
    photo_path = os.path.join(RECEIPT_UPLOAD_DIR, receipt_filename)
    msg_id = None
    if os.path.exists(photo_path):
        try:
            with open(photo_path, "rb") as pf:
                res = tg_api_request(
                    "sendPhoto",
                    data={
                        "chat_id": admin_chat,
                        "caption": caption,
                        "parse_mode": "Markdown",
                        "reply_markup": json.dumps(kb),
                    },
                    files={"photo": pf},
                )
            if res.get("ok") and res.get("result"):
                msg_id = res["result"].get("message_id")
        except Exception as e:
            logging.error(f"Error sending receipt photo to Telegram: {e}")

    if not msg_id:
        res = tg_api_request(
            "sendMessage",
            data={
                "chat_id": admin_chat,
                "text": caption,
                "parse_mode": "Markdown",
                "reply_markup": json.dumps(kb),
            },
        )
        if res.get("ok") and res.get("result"):
            msg_id = res["result"].get("message_id")

    if msg_id:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("UPDATE payment_requests SET telegram_msg_id=? WHERE id=?", (msg_id, req_id))
        conn.commit()
        conn.close()


def _update_admin_telegram_receipt_status(req_row: dict, final_status_line: str):
    cfg = get_system_settings()
    admin_chat = (cfg.get("admin_chat_id") or "").strip()
    msg_id = req_row.get("telegram_msg_id")
    if not admin_chat or not msg_id:
        return
    new_caption = format_payment_caption(
        req_row["id"],
        req_row["username"],
        req_row["title"],
        req_row["amount_toman"],
        req_row["tracking_note"],
        status_line=final_status_line,
    )
    empty_kb = json.dumps({"inline_keyboard": []})
    res = tg_api_request(
        "editMessageCaption",
        data={
            "chat_id": admin_chat,
            "message_id": msg_id,
            "caption": new_caption,
            "parse_mode": "Markdown",
            "reply_markup": empty_kb,
        },
    )
    if not res.get("ok"):
        tg_api_request(
            "editMessageText",
            data={
                "chat_id": admin_chat,
                "message_id": msg_id,
                "text": new_caption,
                "parse_mode": "Markdown",
                "reply_markup": empty_kb,
            },
        )


def _execute_vps_provisioning(c, user_id: int, username: str, plan_id: int, vm_label: str, root_password: str, os_template_id: int | None = None, billing_type: str = 'monthly') -> str:
    c.execute(
        "SELECT id, code, name_fa, cpus, ram_gb, disk_gb, traffic_gib, "
        "CASE WHEN COALESCE(promo_active, 0)=1 AND promo_price_toman IS NOT NULL AND promo_price_toman > 0 AND promo_price_toman < price_toman "
        "THEN promo_price_toman ELSE price_toman END "
        "FROM vps_plans WHERE id=?",
        (plan_id,),
    )
    plan_row = c.fetchone()
    if not plan_row:
        return "پلن مورد نظر یافت نشد."
    _, p_code, p_name_fa, cpus, ram_gb, disk_gb, traffic_gib, plan_price = plan_row
    chosen_os_name = "Ubuntu 22.04 LTS"
    chosen_vmdk = None
    if os_template_id:
        c.execute("SELECT name, vmdk_path FROM os_templates WHERE id=? AND active=1", (int(os_template_id),))
        os_row = c.fetchone()
        if os_row:
            chosen_os_name, chosen_vmdk = os_row[0], os_row[1]
    ram_mb = int(ram_gb) * 1024
    clean_name = re.sub(r"[^a-zA-Z0-9_-]", "-", vm_label or "") or f"cc-{p_code}-{int(time.time()) % 10000}"

    c.execute(
        "SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' ORDER BY id ASC LIMIT 1"
    )
    pool_row = c.fetchone()
    if pool_row:
        pool_id, primary_ip, netmask, gateway, ipv6, ipv6_gw, mac_addr = pool_row
    else:
        pool_id, primary_ip, netmask, gateway, ipv6, ipv6_gw, mac_addr = (
            None,
            "در انتظار تخصیص IP",
            "25",
            "185.42.212.129",
            "",
            "",
            "",
        )

    req_cpus = 1 if billing_type == "test_1h" else int(cpus or 1)
    req_ram_gb = 2.0 if billing_type == "test_1h" else float(ram_gb or 1)
    req_disk_gb = 20 if billing_type == "test_1h" else int(disk_gb or 20)
    try:
        cap_snap_prov = get_capacity_snapshot(plans=[])
        best_host_id = esxi_manager.select_best_host_for_spec(
            cap_snap_prov["hosts"], req_cpus, req_ram_gb, req_disk_gb
        )
    except Exception:
        best_host_id = None
    if best_host_id:
        c.execute(
            "SELECT id, ip, port, username, password, default_datastore, default_network, template_vmdk FROM esxi_hosts WHERE id=?",
            (best_host_id,),
        )
        esxi_row = c.fetchone()
    else:
        c.execute(
            "SELECT id, ip, port, username, password, default_datastore, default_network, template_vmdk FROM esxi_hosts ORDER BY id ASC LIMIT 1"
        )
        esxi_row = c.fetchone()
    esxi_host_id = esxi_row[0] if esxi_row else None
    vmid = None

    init_prov_status = "provisioning" if (esxi_row and pool_row) else "ready"
    init_power_state = "off" if (esxi_row and pool_row) else "on"

    now_dt = datetime.datetime.utcnow()
    now_iso = now_dt.isoformat()
    init_min_del = None
    init_last_billed = None
    init_billed_gib = 0.0
    if billing_type == "test_1h":
        # Test server is strictly limited to base resources (1 Core, 2GB RAM, 20GB SSD, 50 GiB)
        cpus = 1
        ram_mb = 2048
        disk_gb = 20
        expires_at_str = now_dt.strftime("%Y-%m-%d")
        eff_traffic_limit = 50.0
        eff_hourly_rate = 0
        eff_monthly_price = 150000
        eff_plan_label = "سرور تست ۱ ساعته (امکانات پایه)"
        init_test_exp = (now_dt + datetime.timedelta(hours=1)).isoformat()
    elif billing_type == "hourly":
        expires_at_str = "ساعتی (پیش‌پرداخت ۱۲ساعت + ۱۰G)"
        eff_traffic_limit = traffic_gib
        eff_hourly_rate = int(round((plan_price / 720.0) * 1.20))
        eff_monthly_price = plan_price
        eff_plan_label = f"{p_name_fa} (ساعتی)"
        init_test_exp = None
        init_min_del = (now_dt + datetime.timedelta(hours=12)).isoformat()
        init_last_billed = (now_dt + datetime.timedelta(hours=12)).isoformat()
        init_billed_gib = 10.0
    else:
        expires_at_str = (now_dt + datetime.timedelta(days=30)).strftime("%Y-%m-%d")
        eff_traffic_limit = traffic_gib
        eff_hourly_rate = 0
        eff_monthly_price = plan_price
        eff_plan_label = p_name_fa
        init_test_exp = None

    c.execute(
        """INSERT INTO servers (
            name, ip, username, password, traffic_limit, active, traffic_usage,
            updated_at, esxi_host_id, vmid, vm_name, is_suspended,
            netmask, gateway, ipv6, ipv6_gateway, mac_address, plan_name, cpus, ram_mb, disk_gb,
            expires_at, monthly_price, os_name, template_vmdk, provisioning_status, power_state,
            billing_type, hourly_rate_toman, last_billed_at, last_billed_traffic_gib, test_expires_at, min_delete_until
        ) VALUES (?, ?, 'root', ?, ?, 1, 0, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            clean_name,
            primary_ip,
            root_password,
            eff_traffic_limit,
            now_iso,
            esxi_host_id,
            vmid,
            clean_name,
            netmask,
            gateway,
            ipv6,
            ipv6_gw,
            mac_addr,
            eff_plan_label,
            cpus,
            ram_mb,
            disk_gb,
            expires_at_str,
            eff_monthly_price,
            chosen_os_name,
            chosen_vmdk,
            init_prov_status,
            init_power_state,
            billing_type,
            eff_hourly_rate,
            init_last_billed,
            init_billed_gib,
            init_test_exp,
            init_min_del,
        ),
    )
    srv_id = c.lastrowid

    if esxi_row and pool_row:
        def _bg_provision(target_srv_id, e_row, p_ip, gw, nm, v6, v6gw, m_addr, c_name, r_pw, c_cpus, c_ram, c_disk, c_vmdk):
            try:
                netplan_yaml = esxi_manager.generate_netplan_yaml(
                    primary_ipv4=p_ip,
                    gateway_ipv4=gw,
                    netmask_or_prefix=nm or "25",
                    ipv6=v6,
                    ipv6_gateway=v6gw,
                )
                meta_d, user_d, net_d = esxi_manager.generate_cloud_init_configs(
                    vm_name=c_name,
                    ssh_user="root",
                    ssh_password=r_pw,
                    netplan_yaml=netplan_yaml,
                )
                seed_iso = esxi_manager.build_cloud_init_iso(meta_d, user_d, net_d)
                ok, created_vmid, detail_msg = esxi_manager.create_vm_on_esxi(
                    esxi_host=e_row[1],
                    esxi_port=e_row[2],
                    esxi_user=e_row[3],
                    esxi_password=e_row[4],
                    vm_name=c_name,
                    cpus=c_cpus,
                    ram_mb=c_ram,
                    disk_gb=c_disk,
                    datastore=e_row[5],
                    template_vmdk=c_vmdk or e_row[7],
                    network_name=e_row[6],
                    mac_address=m_addr,
                    seed_iso_bytes=seed_iso,
                )
                bg_conn = get_db_connection()
                bg_c = bg_conn.cursor()
                bg_now = datetime.datetime.utcnow().isoformat()
                if ok and created_vmid:
                    now_r_dt = datetime.datetime.utcnow()
                    test_exp_ready = (now_r_dt + datetime.timedelta(hours=1)).isoformat() if billing_type == "test_1h" else None
                    hr_12_ready = (now_r_dt + datetime.timedelta(hours=12)).isoformat() if billing_type == "hourly" else None
                    bg_c.execute(
                        "UPDATE servers SET vmid=?, provisioning_status='ready', power_state='on', updated_at=?, "
                        "test_expires_at=COALESCE(?, test_expires_at), "
                        "min_delete_until=COALESCE(?, min_delete_until), "
                        "last_billed_at=COALESCE(?, last_billed_at) WHERE id=?",
                        (created_vmid, bg_now, test_exp_ready, hr_12_ready, hr_12_ready, target_srv_id),
                    )
                    bg_c.execute(
                        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
                        (target_srv_id, f"سرور {c_name} ({p_ip}) با موفقیت روی ESXi ساخته و روشن شد (VMID: {created_vmid}).", bg_now),
                    )
                else:
                    bg_c.execute(
                        "UPDATE servers SET provisioning_status='failed', power_state='off', updated_at=? WHERE id=?",
                        (bg_now, target_srv_id),
                    )
                    bg_c.execute(
                        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)",
                        (target_srv_id, f"خطا در ساخت سرور {c_name}: {detail_msg}", bg_now),
                    )
                bg_conn.commit()
                bg_conn.close()
                invalidate_servers_cache()
            except Exception as bg_ex:
                logging.error(f"Background VM provisioning error for server {target_srv_id}: {bg_ex}")

        threading.Thread(
            target=_bg_provision,
            args=(srv_id, tuple(esxi_row), primary_ip, gateway, netmask, ipv6, ipv6_gw, mac_addr, clean_name, root_password, cpus, ram_mb, disk_gb, chosen_vmdk),
            daemon=True,
        ).start()
    if pool_id:
        c.execute("UPDATE ip_pool SET is_allocated=1, server_id=? WHERE id=?", (srv_id, pool_id))
    c.execute("INSERT OR IGNORE INTO user_servers (user_id, server_id) VALUES (?, ?)", (user_id, srv_id))
    c.execute(
        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
        (srv_id, f"سفارش {p_name_fa} ({clean_name}) برای کاربر {username} تایید و ساخته شد.", now_iso),
    )
    invalidate_servers_cache()
    return f"سرور {clean_name} با آی‌پی {primary_ip} ساخته و فعال شد."


def _execute_traffic_recharge(c, server_id: int, add_amount: float) -> str:
    c.execute(
        """SELECT s.traffic_limit, s.traffic_usage, s.is_suspended, s.vmid, s.name, h.ip, h.port, h.username, h.password
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if not row:
        return "سرور مورد نظر یافت نشد."
    curr_limit, _, is_suspended, vmid, srv_name, esxi_ip, esxi_port, esxi_user, esxi_pass = row
    new_limit = (curr_limit or 0.0) + float(add_amount)
    c.execute("UPDATE servers SET traffic_limit=? WHERE id=?", (new_limit, server_id))
    if is_suspended and vmid and esxi_ip:
        esxi_manager.set_vnic_connection(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, connected=True)
        c.execute("UPDATE servers SET is_suspended=0 WHERE id=?", (server_id,))
    now_iso = datetime.datetime.utcnow().isoformat()
    c.execute(
        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
        (server_id, f"ترافیک سرور {srv_name} به میزان {add_amount} GiB پس از تایید واریزی شارژ شد.", now_iso),
    )
    invalidate_servers_cache()
    return f"ترافیک سرور {srv_name} به میزان {add_amount:g} GiB افزایش یافت و پورت شبکه فعال شد."


def get_available_hardware_pool() -> dict:
    cfg = get_system_settings()
    try:
        max_cpu = max(1, int(cfg.get("max_cpu_pool", 64) or 64))
    except ValueError:
        max_cpu = 64
    try:
        max_ram_gb = max(1, int(cfg.get("max_ram_gb_pool", 64) or 64))
    except ValueError:
        max_ram_gb = 64
    try:
        max_disk_gb = max(10, int(cfg.get("max_disk_gb_pool", 1000) or 1000))
    except ValueError:
        max_disk_gb = 1000

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COALESCE(SUM(cpus), 0), COALESCE(SUM(ram_mb), 0), COALESCE(SUM(disk_gb), 0) FROM servers WHERE active=1")
    row = c.fetchone()
    conn.close()

    used_cpu = int(row[0] or 0) if row else 0
    used_ram_gb = int(round((row[1] or 0) / 1024.0)) if row else 0
    used_disk_gb = int(row[2] or 0) if row else 0

    return {
        "max_cpu": max_cpu,
        "max_ram_gb": max_ram_gb,
        "max_disk_gb": max_disk_gb,
        "used_cpu": used_cpu,
        "used_ram_gb": used_ram_gb,
        "used_disk_gb": used_disk_gb,
        "free_cpu": max(0, max_cpu - used_cpu),
        "free_ram_gb": max(0, max_ram_gb - used_ram_gb),
        "free_disk_gb": max(0, max_disk_gb - used_disk_gb),
    }


def _execute_vps_renewal(c, server_id: int, months: int = 1) -> str:
    c.execute(
        """SELECT s.id, s.name, s.expires_at, s.is_suspended, s.vmid, s.esxi_host_id,
                  h.ip, h.port, h.username, h.password
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if not row:
        return "سرور یافت نشد."
    _, srv_name, cur_exp, is_susp, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p = row
    today = datetime.datetime.utcnow().date()
    base_date = today
    if cur_exp:
        try:
            parsed = datetime.datetime.strptime(cur_exp, "%Y-%m-%d").date()
            if parsed > today:
                base_date = parsed
        except Exception:
            pass
    new_exp = (base_date + datetime.timedelta(days=30 * max(1, int(months)))).strftime("%Y-%m-%d")
    c.execute("UPDATE servers SET expires_at=?, expiry_warned_at=NULL, post_expiry_notified=0, active=1 WHERE id=?", (new_exp, server_id))

    if is_susp and host_id and vmid and esxi_ip:
        esxi_manager.set_vnic_connection(esxi_ip, esxi_port, esxi_u, esxi_p, vmid, connected=True)
        c.execute("UPDATE servers SET is_suspended=0 WHERE id=?", (server_id,))

    now_iso = datetime.datetime.utcnow().isoformat()
    c.execute(
        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
        (server_id, f"سرور {srv_name} به مدت {months} ماه تمدید شد (انقضای جدید: {new_exp}).", now_iso),
    )
    invalidate_servers_cache()
    return f"سرور {srv_name} تا تاریخ {new_exp} تمدید شد و شبکه در صورت قطع بودن مجدداً متصل گردید."


def _execute_vps_upgrade(c, server_id: int, add_cpu: int, add_ram_gb: int, add_disk_gb: int) -> str:
    c.execute(
        """SELECT s.id, s.name, s.vm_name, s.vmid, s.esxi_host_id, s.cpus, s.ram_mb, s.disk_gb,
                  s.ip, s.username, s.password,
                  h.ip, h.port, h.username, h.password, h.default_datastore
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if not row:
        return "سرور مورد نظر یافت نشد."

    _, srv_name, vm_name, vmid, host_id, cur_cpus, cur_ram_mb, cur_disk_gb, srv_ip, srv_u, srv_p, esxi_ip, esxi_port, esxi_u, esxi_p, datastore = row
    new_cpus = int(cur_cpus or 1) + int(add_cpu)
    new_ram_mb = int(cur_ram_mb or 2048) + (int(add_ram_gb) * 1024)
    new_disk_gb = int(cur_disk_gb or 20) + int(add_disk_gb)

    if host_id and vmid and esxi_ip:
        ok, msg = esxi_manager.upgrade_vm_resources_on_esxi(
            esxi_host=esxi_ip,
            esxi_port=esxi_port,
            esxi_user=esxi_u,
            esxi_password=esxi_p,
            vmid=vmid,
            vm_name=vm_name or srv_name,
            datastore=datastore or "datastore1",
            new_cpus=new_cpus,
            new_ram_mb=new_ram_mb,
            new_disk_gb=new_disk_gb,
            expand_disk=(add_disk_gb > 0),
        )
        if not ok:
            return f"خطا در ارتقای سخت‌افزار ESXi: {msg}"

    c.execute(
        "UPDATE servers SET cpus=?, ram_mb=?, disk_gb=? WHERE id=?",
        (new_cpus, new_ram_mb, new_disk_gb, server_id),
    )
    now_iso = datetime.datetime.utcnow().isoformat()
    c.execute(
        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
        (
            server_id,
            f"ارتقای خودکار سخت‌افزار سرور {srv_name}: {new_cpus} Core CPU | {int(new_ram_mb/1024)}GB RAM | {new_disk_gb}GB SSD",
            now_iso,
        ),
    )
    part_note = ""
    if add_disk_gb > 0 and srv_ip:
        ok_part, msg_part = esxi_manager.expand_linux_partition_via_ssh(srv_ip, srv_u or "root", srv_p or "")
        part_note = f" ({msg_part})"
    invalidate_servers_cache()
    return f"سخت‌افزار سرور {srv_name} به {new_cpus} هسته CPU، {int(new_ram_mb/1024)} گیگ رم و {new_disk_gb} گیگ SSD ارتقا یافت.{part_note}"


def _execute_ip_service(c, server_id: int, op_type: str) -> str:
    c.execute(
        "SELECT id, name, ip, netmask, gateway, ipv6, ipv6_gateway, extra_ips, username, password FROM servers WHERE id=?",
        (server_id,),
    )
    s_row = c.fetchone()
    if not s_row:
        return "سرور مورد نظر یافت نشد."
    srv_id, srv_name, old_ip, old_mask, old_gw, old_v6, old_v6gw, old_extras, ssh_u, ssh_p = s_row
    c.execute(
        "SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' ORDER BY id ASC LIMIT 1"
    )
    free_ip = c.fetchone()
    if not free_ip:
        return "هیچ آی‌پی آزادی در بانک آی‌پی موجود نیست."
    pool_id, new_ip, new_mask, new_gw, new_v6, new_v6gw = free_ip
    old_extras = old_extras or ""
    if op_type == "change_ip":
        # Always free old primary IP in ip_pool & mark new IP allocated, then commit BEFORE SSH!
        if old_ip and old_ip.strip() != new_ip.strip():
            c.execute(
                "UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE ip_address=?",
                (old_ip.strip(),),
            )
        c.execute(
            "UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated', quarantine_reason=NULL WHERE id=?",
            (server_id, pool_id),
        )
        c.execute(
            "UPDATE servers SET ip=?, netmask=?, gateway=?, ipv6=?, ipv6_gateway=? WHERE id=?",
            (new_ip, new_mask, new_gw, new_v6 or old_v6, new_v6gw or old_v6gw, server_id),
        )
        try:
            c.connection.commit()
        except Exception:
            pass
        invalidate_servers_cache()
        try:
            if new_ip:
                esxi_manager.remove_known_host_key(new_ip.strip(), port=22)
        except Exception:
            pass

        extra_list = [x.strip() for x in re.split(r"[,\n]", old_extras) if x.strip()]
        netplan_yaml = esxi_manager.generate_netplan_yaml(
            primary_ipv4=new_ip,
            gateway_ipv4=new_gw,
            netmask_or_prefix=new_mask,
            extra_ips=extra_list,
            ipv6=new_v6 or old_v6,
            ipv6_gateway=new_v6gw or old_v6gw,
        )
        try:
            fb_u, fb_p = get_vm_fallback_creds()
            ok_np, np_err = esxi_manager.apply_netplan_to_vm(
                old_ip, ssh_u, ssh_p, netplan_yaml, new_primary_ip=new_ip, fallback_user=fb_u, fallback_password=fb_p
            )
        except Exception as ex:
            ok_np, np_err = False, esxi_manager.redact_secrets(ex, [ssh_p or ""])
        if ok_np:
            return f"آی‌پی اصلی سرور {srv_name} به {new_ip} تغییر یافت و آی‌پی قبلی در بانک آی‌پی آزاد شد."
        logging.warning(f"apply_netplan_to_vm failed for change_ip on server {server_id} ({old_ip}): {np_err}")
        return f"آی‌پی اصلی سرور {srv_name} در پنل به {new_ip} تغییر یافت (و آی‌پی قبلی آزاد شد)، اما اعمال خودکار روی سیستم‌عامل با خطا مواجه شد ({np_err})."
    else:
        c.execute(
            "UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated', quarantine_reason=NULL WHERE id=?",
            (server_id, pool_id),
        )
        norm_new_prefix = esxi_manager._normalize_prefix(new_mask or old_mask or "25")
        new_extra_cidr = f"{new_ip.strip()}/{norm_new_prefix}"
        current_extras = [x.strip() for x in re.split(r"[,\n]", old_extras) if x.strip()]
        if new_extra_cidr not in current_extras:
            current_extras.append(new_extra_cidr)
        updated_extras = ", ".join(current_extras)
        c.execute("UPDATE servers SET extra_ips=? WHERE id=?", (updated_extras, server_id))
        try:
            c.connection.commit()
        except Exception:
            pass
        invalidate_servers_cache()

        netplan_yaml = esxi_manager.generate_netplan_yaml(
            primary_ipv4=old_ip,
            gateway_ipv4=old_gw or new_gw or "185.42.212.129",
            netmask_or_prefix=old_mask or new_mask or "25",
            extra_ips=current_extras,
            ipv6=old_v6,
            ipv6_gateway=old_v6gw,
        )
        try:
            ok_np, np_err = esxi_manager.apply_netplan_to_vm(
                old_ip,
                ssh_u,
                ssh_p,
                netplan_yaml,
                extra_cidrs_to_verify=[new_extra_cidr],
                fallback_user=get_vm_fallback_creds()[0],
                fallback_password=get_vm_fallback_creds()[1],
            )
        except Exception as ex:
            ok_np, np_err = False, esxi_manager.redact_secrets(ex, [ssh_p or ""])
        if ok_np:
            return f"آی‌پی اضافه {new_ip} به سرور {srv_name} متصل و در Netplan فعال شد."
        logging.warning(f"apply_netplan_to_vm failed for add_extra_ip on server {server_id} ({old_ip}): {np_err}")
        return f"آی‌پی اضافه {new_ip} در پنل به سرور {srv_name} اختصاص یافت، اما اعمال خودکار روی سیستم‌عامل با خطا مواجه شد ({np_err})."


def decide_payment_request(req_id: int, action: str, actor_label: str, reject_reason: str | None = None) -> tuple[bool, str]:
    """
    Atomic Single-Use Approval/Rejection Lock shared by Web Panel and Telegram Bot.
    1. Immediately locks and closes the request (`WHERE id=? AND status='pending'`).
    2. Prevents any second decision in either Bot or Panel.
    3. Requires a non-empty reject_reason on rejection.
    4. Runs the fulfillment action automatically on approval.
    """
    if action not in ("approve", "reject"):
        return False, "عملیات نامعتبر است."
    clean_reason = (reject_reason or "").strip()
    if action == "reject" and not clean_reason:
        return False, "وارد کردن علت رد شدن درخواست الزامی است."

    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    new_status = "approved" if action == "approve" else "rejected"

    conn = get_db_connection()
    c = conn.cursor()
    # Step 1: Atomic single-use lock!
    c.execute(
        """UPDATE payment_requests
           SET status=?, decided_by=?, decided_at=?, reject_reason=?
           WHERE id=? AND status='pending'""",
        (new_status, actor_label, now_str, clean_reason if action == "reject" else None, req_id),
    )
    if c.rowcount == 0:
        conn.close()
        return False, "این درخواست قبلاً تعیین تکلیف و بسته شده است و امکان تغییر مجدد آن وجود ندارد."
    conn.commit()

    # Step 2: Fetch request details to fulfill or notify
    c.execute(
        """SELECT p.id, p.user_id, p.username, p.request_type, p.title, p.amount_toman,
                  p.tracking_note, p.payload_json, p.telegram_msg_id, u.telegram_chat_id
           FROM payment_requests p
           LEFT JOIN users u ON p.user_id = u.id
           WHERE p.id=?""",
        (req_id,),
    )
    row = c.fetchone()
    if not row:
        conn.close()
        return False, "درخواست یافت نشد."

    req_info = {
        "id": row[0],
        "user_id": row[1],
        "username": row[2],
        "request_type": row[3],
        "title": row[4],
        "amount_toman": row[5],
        "tracking_note": row[6],
        "payload_json": row[7],
        "telegram_msg_id": row[8],
        "user_chat_id": row[9],
    }

    if action == "approve":
        rtype = req_info["request_type"]
        payload = {}
        try:
            payload = json.loads(req_info["payload_json"] or "{}")
        except Exception:
            payload = {}

        if rtype == "wallet_charge":
            c.execute(
                "UPDATE users SET wallet_balance = COALESCE(wallet_balance, 0) + ? WHERE id=?",
                (req_info["amount_toman"], req_info["user_id"]),
            )
            fulfillment_note = f"کیف پول کاربر {req_info['username']} به مبلغ {req_info['amount_toman']:,} تومان شارژ شد."
        elif rtype == "buy_vps":
            fulfillment_note = _execute_vps_provisioning(
                c,
                req_info["user_id"],
                req_info["username"],
                int(payload.get("plan_id", 1)),
                payload.get("vm_name", ""),
                payload.get("root_password", "Ubuntu@12345"),
                os_template_id=payload.get("os_template_id"), billing_type=payload.get("billing_type", "monthly"),
            )
        elif rtype == "renew_vps":
            fulfillment_note = _execute_vps_renewal(
                c,
                int(payload.get("server_id", 0)),
                int(payload.get("months", 1)),
            )
        elif rtype == "recharge_traffic":
            fulfillment_note = _execute_traffic_recharge(
                c,
                int(payload.get("server_id", 0)),
                float(payload.get("add_amount", 100)),
            )
        elif rtype in ("change_ip", "add_extra_ip"):
            fulfillment_note = _execute_ip_service(
                c,
                int(payload.get("server_id", 0)),
                rtype,
            )
        elif rtype == "upgrade_vps":
            fulfillment_note = _execute_vps_upgrade(
                c,
                int(payload.get("server_id", 0)),
                int(payload.get("add_cpu", 0)),
                int(payload.get("add_ram_gb", 0)),
                int(payload.get("add_disk_gb", 0)),
            )
        else:
            fulfillment_note = "تایید شد."

        c.execute("UPDATE payment_requests SET fulfillment_note=? WHERE id=?", (fulfillment_note, req_id))
        conn.commit()
        conn.close()

        status_line = f"✅ تایید و بسته شد توسط {actor_label}\n⚙️ نتیجه: {fulfillment_note}"
        _update_admin_telegram_receipt_status(req_info, status_line)

        if req_info["user_chat_id"]:
            tg_api_request(
                "sendMessage",
                data={
                    "chat_id": req_info["user_chat_id"],
                    "text": (
                        f"✅ *درخواست شماره #{req_id} شما تایید شد!*\n\n"
                        f"📌 *سفارش:* {req_info['title']}\n"
                        f"💰 *مبلغ:* `{req_info['amount_toman']:,} تومان`\n"
                        f"⚙️ *نتیجه عملیات:* {fulfillment_note}"
                    ),
                    "parse_mode": "Markdown",
                },
            )
        return True, f"درخواست #{req_id} بسته شد و عملیات انجام گردید: {fulfillment_note}"

    else:
        fulfillment_note = f"رد شده توسط {actor_label} — علت: {clean_reason}"
        c.execute("UPDATE payment_requests SET fulfillment_note=? WHERE id=?", (fulfillment_note, req_id))
        conn.commit()
        conn.close()

        status_line = f"❌ رد و بسته شد توسط {actor_label}\n📝 علت رد: {clean_reason}"
        _update_admin_telegram_receipt_status(req_info, status_line)

        if req_info["user_chat_id"]:
            tg_api_request(
                "sendMessage",
                data={
                    "chat_id": req_info["user_chat_id"],
                    "text": (
                        f"❌ *درخواست شماره #{req_id} شما رد شد.*\n\n"
                        f"📌 *سفارش:* {req_info['title']}\n"
                        f"💰 *مبلغ:* `{req_info['amount_toman']:,} تومان`\n"
                        f"📝 *علت رد شدن:* {clean_reason}"
                    ),
                    "parse_mode": "Markdown",
                },
            )
        return True, f"درخواست #{req_id} با ذکر علت رد و بسته شد."


@app.context_processor
def inject_user_wallet():
    balance = 0
    pending_payments_count = 0
    sys_cfg = get_system_settings()
    if "user_id" in session:
        try:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT wallet_balance FROM users WHERE id=?", (session["user_id"],))
            row = c.fetchone()
            if row and row[0] is not None:
                balance = int(row[0])
            open_tickets_count = 0
            user_perms = get_user_permissions_set(session["user_id"], session.get("role"))
            if "payments_manage" in user_perms:
                c.execute("SELECT COUNT(*) FROM payment_requests WHERE status='pending'")
                pending_payments_count = c.fetchone()[0] or 0
            pending_kyc_count = 0
            user_kyc_status = "unverified"
            user_kyc_must = False
            c.execute("SELECT kyc_status, COALESCE(kyc_required, 0) FROM users WHERE id=?", (session["user_id"],))
            kr = c.fetchone()
            if kr:
                user_kyc_status = kr[0] or "unverified"
                user_kyc_must = (str(sys_cfg.get("require_kyc_global", "0")) == "1" or bool(kr[1])) and (user_kyc_status != "verified")
            if "kyc_manage" in user_perms:
                c.execute("SELECT COUNT(*) FROM users WHERE kyc_status='pending'")
                pending_kyc_count = c.fetchone()[0] or 0
            if "tickets_reply" in user_perms:
                c.execute("SELECT COUNT(*) FROM web_tickets WHERE status IN ('open', 'pending')")
                open_tickets_count = c.fetchone()[0] or 0
            else:
                c.execute("SELECT COUNT(*) FROM web_tickets WHERE user_id=? AND status='answered'", (session["user_id"],))
                open_tickets_count = c.fetchone()[0] or 0
            conn.close()
        except Exception:
            open_tickets_count = 0
            pending_kyc_count = 0
            user_kyc_status = "unverified"
            user_kyc_must = False
            user_perms = set()
    else:
        open_tickets_count = 0
        pending_kyc_count = 0
        user_kyc_status = "unverified"
        user_kyc_must = False
        user_perms = set()
    return {
        "user_wallet": balance,
        "pending_payments_count": pending_payments_count,
        "open_tickets_count": open_tickets_count,
        "pending_kyc_count": pending_kyc_count,
        "user_kyc_status": user_kyc_status,
        "user_kyc_must": user_kyc_must,
        "user_perms": user_perms,
        "has_perm": lambda k: (k in user_perms),
        "panel_modules": PANEL_MODULES,
        "role_labels_fa": ROLE_LABELS_FA,
        "sys_cfg": sys_cfg,
        "brand_name": "آیرون کور کلود",
        "brand_en": "IronCore Cloud",
    }


def get_active_os_templates():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, name, code, vmdk_path, os_family, active FROM os_templates WHERE active=1 ORDER BY id ASC")
    rows = [
        {"id": r[0], "name": r[1], "code": r[2], "vmdk_path": r[3], "os_family": r[4], "active": bool(r[5])}
        for r in c.fetchall()
    ]
    conn.close()
    return rows


def send_database_backup_to_owner(force: bool = False) -> tuple[bool, str]:
    """Sends a consistent SQLite snapshot of database.db to Owner (marmmr) / Admin Telegram via SOCKS5 proxy."""
    cfg = get_system_settings()
    token = (cfg.get("telegram_bot_token") or "").strip()
    if not token or token == "YOUR_BOT_TOKEN":
        return False, "توکن ربات تلگرام تنظیم نشده است."

    # Find owner's telegram_chat_id (marmmr) first, fallback to admin_chat_id
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT telegram_chat_id FROM users WHERE role='owner' OR username=? ORDER BY id ASC LIMIT 1", (OWNER_USERNAME,))
    o_row = c.fetchone()
    conn.close()
    target_chat = (o_row[0].strip() if o_row and o_row[0] else "") or (cfg.get("admin_chat_id") or "").strip()
    if not target_chat or target_chat == "YOUR_CHAT_ID":
        return False, "چت‌آیدی تلگرام مالک یا ادمین تنظیم نشده است."

    # Create a safe consistent SQLite backup file
    backup_name = f"cloudcube_backup_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.db"
    backup_path = os.path.join("/tmp", backup_name) if os.path.exists("/tmp") else backup_name
    try:
        src_conn = get_db_connection()
        dst_conn = sqlite3.connect(backup_path)
        src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()

        caption = (
            f"💾 *بکاپ خودکار دیتابیس آیرون کور کلود*\n"
            f"📅 زمان: `{datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}`\n"
            f"🔒 شامل تمام کاربران، سرورها، فیش‌ها و تیکت‌ها"
        )
        with open(backup_path, "rb") as bf:
            res = tg_api_request(
                "sendDocument",
                data={"chat_id": target_chat, "caption": caption, "parse_mode": "Markdown"},
                files={"document": (backup_name, bf)},
                timeout=35,
            )
        if os.path.exists(backup_path):
            os.remove(backup_path)
        if res.get("ok"):
            set_system_setting("last_db_backup_at", datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
            return True, "فایل بکاپ دیتابیس با موفقیت به تلگرام مالک ارسال شد."
        return False, f"خطا در ارسال تلگرام: {res.get('description', 'نامشخص')}"
    except Exception as e:
        if os.path.exists(backup_path):
            try:
                os.remove(backup_path)
            except Exception:
                pass
        return False, str(e)




def get_effective_addon_tariffs() -> dict:
    """Returns base and promo-adjusted tariffs for CPU, RAM, SSD, 1TB Traffic, and Extra IP."""
    cfg = get_system_settings()
    promo_on = str(cfg.get("addon_promo_active", "0")).strip() == "1"
    promo_lbl = (cfg.get("addon_promo_label") or "تخفیف بلک فرایدی").strip()

    def _pair(base_key: str, promo_key: str, default_val: int) -> tuple[int, int]:
        try:
            base_v = int(cfg.get(base_key) or default_val)
        except Exception:
            base_v = default_val
        try:
            pr_raw = str(cfg.get(promo_key) or "").strip()
            pr_v = int(pr_raw) if pr_raw.isdigit() and int(pr_raw) > 0 else None
        except Exception:
            pr_v = None
        eff_v = pr_v if (promo_on and pr_v is not None and 0 < pr_v < base_v) else base_v
        return base_v, eff_v

    cpu_base, cpu_eff = _pair("upgrade_cpu_price", "upgrade_cpu_promo_price", 250000)
    ram_base, ram_eff = _pair("upgrade_ram_price", "upgrade_ram_promo_price", 180000)
    disk_base, disk_eff = _pair("upgrade_disk_price", "upgrade_disk_promo_price", 25000)
    tb_base, tb_eff = _pair("traffic_tb_price", "traffic_tb_promo_price", 750000)
    ip_base, ip_eff = _pair("extra_ip_price", "extra_ip_promo_price", 340000)

    return {
        "addon_promo_active": promo_on,
        "addon_promo_label": promo_lbl,
        "cpu_base": cpu_base, "cpu_eff": cpu_eff,
        "ram_base": ram_base, "ram_eff": ram_eff,
        "disk_base": disk_base, "disk_eff": disk_eff,
        "tb_base": tb_base, "tb_eff": tb_eff,
        "ip_base": ip_base, "ip_eff": ip_eff,
    }

def get_active_plans():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "SELECT id, code, name_fa, name_en, cpus, ram_gb, disk_gb, traffic_gib, price_toman, badge, active, "
        "promo_price_toman, COALESCE(promo_label, 'تخفیف بلک فرایدی'), COALESCE(promo_active, 0) "
        "FROM vps_plans WHERE active=1 ORDER BY price_toman ASC"
    )
    plans = []
    for r in c.fetchall():
        orig_p = int(r[8] or 0)
        p_price = int(r[11]) if r[11] is not None and str(r[11]).strip() != "" else None
        p_active = bool(r[13]) and p_price is not None and 0 < p_price < orig_p
        eff_p = p_price if p_active else orig_p
        disc_pct = int(round((1 - (eff_p / orig_p)) * 100)) if (p_active and orig_p > 0) else 0
        plans.append({
            "id": r[0],
            "code": r[1],
            "name_fa": r[2],
            "name_en": r[3],
            "cpus": r[4],
            "ram_gb": r[5],
            "disk_gb": r[6],
            "traffic_gib": r[7],
            "price_toman": orig_p,
            "badge": r[9],
            "active": bool(r[10]),
            "promo_price_toman": p_price,
            "promo_label": r[12] or "تخفیف بلک فرایدی",
            "promo_active": p_active,
            "effective_price": eff_p,
            "discount_pct": disc_pct,
            "hourly_price": int(round((eff_p / 720.0) * 1.20)),
        })
    conn.close()
    return plans


def get_capacity_snapshot(plans=None) -> dict:
    """Computes live ESXi hardware remaining capacity, IP pool availability, and per-plan sellable stock."""
    if plans is None:
        plans = get_active_plans()
    sys_cfg = get_system_settings()
    try:
        reserved_ips = max(0, int(sys_cfg.get("capacity_reserved_ips", "0") or 0))
    except ValueError:
        reserved_ips = 0
    try:
        cpu_overcommit = max(0.5, min(8.0, float(sys_cfg.get("capacity_cpu_overcommit", "1.0") or 1.0)))
    except ValueError:
        cpu_overcommit = 1.0
    sales_paused = str(sys_cfg.get("capacity_sales_paused", "0")).strip() == "1"
    enforce_stock = str(sys_cfg.get("capacity_enforce_stock", "1")).strip() == "1"
    show_stock_count = str(sys_cfg.get("capacity_show_stock_count", "1")).strip() == "1"

    conn = get_db_connection()
    c = conn.cursor()

    try:
        c.execute(
            """SELECT id, name, ip, port, default_datastore,
                      COALESCE(total_cpu_cores, 0), COALESCE(total_ram_gb, 0), COALESCE(total_disk_gb, 0),
                      COALESCE(reserved_cpu_cores, 0), COALESCE(reserved_ram_gb, 0), COALESCE(reserved_disk_gb, 0),
                      COALESCE(sales_enabled, 1)
               FROM esxi_hosts ORDER BY id ASC"""
        )
        host_rows = c.fetchall()
    except sqlite3.OperationalError:
        c.execute("PRAGMA table_info(esxi_hosts)")
        eh_cols = [info[1] for info in c.fetchall()]
        for eh_col, eh_type in [
            ("total_cpu_cores", "INTEGER DEFAULT 0"),
            ("total_ram_gb", "INTEGER DEFAULT 0"),
            ("total_disk_gb", "INTEGER DEFAULT 0"),
            ("reserved_cpu_cores", "INTEGER DEFAULT 0"),
            ("reserved_ram_gb", "INTEGER DEFAULT 0"),
            ("reserved_disk_gb", "INTEGER DEFAULT 0"),
            ("sales_enabled", "INTEGER DEFAULT 1"),
        ]:
            if eh_col not in eh_cols:
                try:
                    c.execute(f"ALTER TABLE esxi_hosts ADD COLUMN {eh_col} {eh_type}")
                except Exception:
                    pass
        conn.commit()
        c.execute(
            """SELECT id, name, ip, port, default_datastore,
                      COALESCE(total_cpu_cores, 0), COALESCE(total_ram_gb, 0), COALESCE(total_disk_gb, 0),
                      COALESCE(reserved_cpu_cores, 0), COALESCE(reserved_ram_gb, 0), COALESCE(reserved_disk_gb, 0),
                      COALESCE(sales_enabled, 1)
               FROM esxi_hosts ORDER BY id ASC"""
        )
        host_rows = c.fetchall()

    # Sum active server resources per ESXi host
    c.execute(
        """SELECT esxi_host_id,
                  COUNT(*),
                  COALESCE(SUM(COALESCE(cpus, 0)), 0),
                  COALESCE(SUM(COALESCE(ram_mb, 0)), 0),
                  COALESCE(SUM(COALESCE(disk_gb, 0)), 0)
           FROM servers
           WHERE COALESCE(active, 1) = 1
           GROUP BY esxi_host_id"""
    )
    usage_by_host = {}
    unassigned_servers = {"count": 0, "cpus": 0, "ram_gb": 0.0, "disk_gb": 0}
    for r in c.fetchall():
        hid, cnt, sum_cpu, sum_ram_mb, sum_disk = r
        if hid is None:
            unassigned_servers = {
                "count": int(cnt or 0),
                "cpus": int(sum_cpu or 0),
                "ram_gb": round(float(sum_ram_mb or 0) / 1024.0, 2),
                "disk_gb": int(sum_disk or 0),
            }
        else:
            usage_by_host[int(hid)] = {
                "vm_count": int(cnt or 0),
                "used_cpu_cores": int(sum_cpu or 0),
                "used_ram_gb": round(float(sum_ram_mb or 0) / 1024.0, 2),
                "used_disk_gb": int(sum_disk or 0),
            }

    # IP pool counts
    c.execute("SELECT COUNT(*) FROM ip_pool")
    total_ips = int((c.fetchone() or [0])[0] or 0)
    c.execute("SELECT COUNT(*) FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free'")
    free_ips = int((c.fetchone() or [0])[0] or 0)
    allocated_ips = max(0, total_ips - free_ips)
    conn.close()

    hosts_input = []
    for hr in host_rows:
        hid = int(hr[0])
        u = usage_by_host.get(hid, {"vm_count": 0, "used_cpu_cores": 0, "used_ram_gb": 0.0, "used_disk_gb": 0})
        hosts_input.append({
            "id": hid,
            "name": hr[1],
            "ip": hr[2],
            "port": hr[3],
            "default_datastore": hr[4],
            "total_cpu_cores": int(hr[5] or 0),
            "total_ram_gb": int(hr[6] or 0),
            "total_disk_gb": int(hr[7] or 0),
            "reserved_cpu_cores": int(hr[8] or 0),
            "reserved_ram_gb": int(hr[9] or 0),
            "reserved_disk_gb": int(hr[10] or 0),
            "sales_enabled": bool(hr[11]),
            **u,
        })

    snap = esxi_manager.calculate_plan_inventory(
        hosts=hosts_input,
        plans=plans,
        free_ips=free_ips,
        reserved_ips=reserved_ips,
        cpu_overcommit=cpu_overcommit,
        sales_paused=sales_paused,
    )
    snap["total_ips"] = total_ips
    snap["allocated_ips"] = allocated_ips
    snap["unassigned_servers"] = unassigned_servers
    snap["enforce_stock"] = enforce_stock
    snap["show_stock_count"] = show_stock_count
    return snap


def attach_stock_to_plans(plans: list, cap_snap: dict) -> list:
    """Attaches live stock_count, in_stock, and bottleneck_fa fields to each plan dict."""
    by_id = cap_snap.get("plans_by_id", {})
    for p in plans:
        inv = by_id.get(int(p["id"]), {})
        p["stock_count"] = int(inv.get("stock_count", 0))
        p["in_stock"] = bool(inv.get("in_stock", False))
        p["bottleneck"] = inv.get("bottleneck", "")
        p["bottleneck_fa"] = inv.get("bottleneck_fa", "")
        p["max_by_hw"] = int(inv.get("max_by_hw", 0))
        p["sellable_ips"] = int(inv.get("sellable_ips", 0))
    return plans



@app.route("/manifest.json")
def pwa_manifest():
    return jsonify({
        "name": "آیرون کور کلود | IronCore Cloud",
        "short_name": "IronCore",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#111127",
        "theme_color": "#8B5CF6",
        "lang": "fa",
        "dir": "rtl",
        "icons": [{"src": "/static/img/favicon.svg", "sizes": "any", "type": "image/svg+xml"}],
    })


@app.route("/robots.txt")
def robots_txt():
    base_url = request.url_root.rstrip("/")
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Allow: /login\n"
        "Allow: /register\n"
        "Allow: /static/\n"
        "Disallow: /admin\n"
        "Disallow: /server/\n"
        "Disallow: /dashboard\n"
        "Disallow: /api/\n"
        f"Sitemap: {base_url}/sitemap.xml\n"
    )
    return app.response_class(body, mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    base_url = request.url_root.rstrip("/")
    now_d = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    urls = [
        (f"{base_url}/", "1.0", "daily"),
        (f"{base_url}/register", "0.8", "weekly"),
        (f"{base_url}/login", "0.7", "weekly"),
    ]
    xml_items = "".join(
        f"<url><loc>{u}</loc><lastmod>{now_d}</lastmod><changefreq>{cf}</changefreq><priority>{pr}</priority></url>"
        for u, pr, cf in urls
    )
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{xml_items}</urlset>'
    return app.response_class(xml, mimetype="application/xml")


@app.route("/", methods=["GET", "POST"])
def landing():
    if request.method == "POST":
        return login()
    plans = get_active_plans()
    cap_snap = get_capacity_snapshot(plans=plans)
    attach_stock_to_plans(plans, cap_snap)
    return render_template(
        "landing.html",
        plans=plans,
        capacity_snap=cap_snap,
        addon_tariffs=get_effective_addon_tariffs(),
        logged_in=("user_id" in session),
        username=session.get("username", ""),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    error_msg = None
    if request.args.get("banned") == "1":
        error_msg = "🚫 حساب کاربری شما توسط مدیریت مسدود (بن) شده است و امکان ورود به پنل وجود ندارد."
    if request.method == "POST":
        login_ip = get_client_ip() or "unknown"
        if not _check_form_rate_limit(f"login:{login_ip}", max_hits=10, window_sec=600.0):
            error_msg = "⛔ تعداد تلاش‌های ورود از آی‌پی شما بیش از حد مجاز است. لطفاً ۱۰ دقیقه دیگر مجدداً تلاش کنید."
            return render_template("login.html", error_msg=error_msg)
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = get_db_connection()
        c = conn.cursor()
        c.execute(
            "SELECT id, username, password, role, active, COALESCE(is_banned, 0), ban_reason FROM users WHERE username=?",
            (username,),
        )
        user = c.fetchone()
        if user and verify_password(user[2], password):
            if int(user[5] or 0) == 1:
                reason_txt = (user[6] or "").strip()
                conn.close()
                error_msg = "🚫 حساب کاربری شما توسط مدیریت مسدود (بن) شده است و امکان ورود به پنل وجود ندارد."
                if reason_txt:
                    error_msg += f" (علت: {reason_txt})"
                return render_template("login.html", error_msg=error_msg)
            if int(user[4] or 0) != 1:
                conn.close()
                error_msg = "⛔ حساب کاربری شما غیرفعال است."
                return render_template("login.html", error_msg=error_msg)
            if needs_password_rehash(user[2]):
                c.execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(password), user[0]))
                conn.commit()
            conn.close()
            session["user_id"] = user[0]
            session["username"] = user[1]
            session["role"] = user[3]
            logging.info(f"کاربر {username} وارد شد.")
            return redirect(get_first_allowed_route(user[0], user[3]))
        conn.close()
        error_msg = "نام کاربری یا رمز عبور اشتباه است!"
    success_msg = "رمز عبور شما با موفقیت تغییر یافت. اکنون با رمز جدید وارد شوید." if request.args.get("reset") == "1" else None
    return render_template("login.html", error_msg=error_msg, success_msg=success_msg)


_ANTI_BOT_RATE_LOCK = threading.Lock()
_ANTI_BOT_RATE_WINDOW = {}
_CAPTCHA_CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_FA_AR_DIGIT_TRANS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def _check_form_rate_limit(bucket_key: str, max_hits: int = 6, window_sec: float = 600.0) -> bool:
    """Returns True if allowed, False if rate limit exceeded."""
    now_ts = time.time()
    with _ANTI_BOT_RATE_LOCK:
        hist = [t for t in _ANTI_BOT_RATE_WINDOW.get(bucket_key, []) if now_ts - t < window_sec]
        if len(hist) >= max_hits:
            _ANTI_BOT_RATE_WINDOW[bucket_key] = hist
            return False
        hist.append(now_ts)
        _ANTI_BOT_RATE_WINDOW[bucket_key] = hist
        return True


def _build_captcha_svg(code: str) -> str:
    w, h = 156, 48
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0%" stop-color="#0f172a"/><stop offset="100%" stop-color="#1e1b4b"/>'
        '</linearGradient></defs>',
        f'<rect width="{w}" height="{h}" rx="10" fill="url(#bg)"/>',
    ]
    noise_colors = ["#38bdf8", "#a78bfa", "#f472b6", "#34d399", "#fbbf24"]
    for _ in range(7):
        x1, y1 = random.randint(0, w), random.randint(0, h)
        x2, y2 = random.randint(0, w), random.randint(0, h)
        col = random.choice(noise_colors)
        parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-opacity="0.28" stroke-width="1.3"/>')
    for _ in range(24):
        cx, cy = random.randint(4, w - 4), random.randint(4, h - 4)
        col = random.choice(noise_colors)
        parts.append(f'<circle cx="{cx}" cy="{cy}" r="{random.uniform(0.8, 1.8):.1f}" fill="{col}" fill-opacity="0.32"/>')
    char_colors = ["#f8fafc", "#fde047", "#7dd3fc", "#c4b5fd", "#6ee7b7"]
    x_pos = 18
    for ch in code:
        y_pos = random.randint(30, 38)
        rot = random.randint(-18, 18)
        col = random.choice(char_colors)
        fsize = random.randint(23, 27)
        parts.append(
            f'<text x="{x_pos}" y="{y_pos}" fill="{col}" font-family="monospace, sans-serif" '
            f'font-size="{fsize}" font-weight="800" transform="rotate({rot} {x_pos} {y_pos})">{ch}</text>'
        )
        x_pos += 26
    parts.append("</svg>")
    return "".join(parts)


@app.route("/captcha/<scope>.svg")
def captcha_svg(scope):
    clean_scope = scope if scope in ("register", "ticket", "forgot") else "general"
    code = "".join(secrets.choice(_CAPTCHA_CHARS) for _ in range(5))
    session[f"captcha_{clean_scope}"] = {"code": code, "ts": time.time()}
    svg = _build_captcha_svg(code)
    return Response(
        svg,
        mimetype="image/svg+xml",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0", "Pragma": "no-cache"},
    )


def verify_captcha(scope: str, raw_input: str, honeypot_val: str = "") -> tuple[bool, str]:
    if (honeypot_val or "").strip():
        record_attack_strike(get_client_ip(), source=f"HoneypotForm:{scope}", immediate=True)
        return False, "درخواست نامعتبر شناسایی شد."
    saved = session.pop(f"captcha_{scope}", None)
    if not saved or not isinstance(saved, dict):
        return False, "کد امنیتی منقضی شده است؛ لطفاً روی دکمه نوسازی کلیک کرده و مجدداً وارد کنید."
    if (time.time() - float(saved.get("ts", 0))) > 600:
        return False, "زمان کد امنیتی به پایان رسیده است؛ لطفاً کد جدید را وارد کنید."
    user_code = (raw_input or "").strip().translate(_FA_AR_DIGIT_TRANS).upper()
    expected = str(saved.get("code", "")).upper()
    if not user_code or not expected or not secrets.compare_digest(user_code, expected):
        return False, "کد امنیتی (کپچا) اشتباه وارد شده است."
    return True, "OK"


def decide_password_reset_request(req_id: int, action: str, actor_label: str) -> tuple[bool, str]:
    """Atomic single-use approve/reject for admin-approved password reset requests (Web Panel + Admin Telegram)."""
    if action not in ("approve", "reject"):
        return False, "عملیات نامعتبر است."
    new_status = "approved" if action == "approve" else "rejected"
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "UPDATE password_reset_requests SET status=?, decided_by=?, decided_at=? WHERE id=? AND status='pending'",
        (new_status, actor_label, now_str, int(req_id)),
    )
    if c.rowcount == 0:
        conn.close()
        return False, "این درخواست قبلاً بررسی و بسته شده است."

    c.execute(
        "SELECT user_id, username, new_password_hash, tracking_code FROM password_reset_requests WHERE id=?",
        (int(req_id),),
    )
    row = c.fetchone()
    if not row:
        conn.commit()
        conn.close()
        return False, "درخواست یافت نشد."

    target_uid, target_uname, new_pw_hash, tcode = row
    if action == "approve":
        c.execute("SELECT role, telegram_chat_id FROM users WHERE id=?", (target_uid,))
        u_info = c.fetchone()
        if not u_info or u_info[0] != "user":
            c.execute("UPDATE password_reset_requests SET status='rejected' WHERE id=?", (int(req_id),))
            conn.commit()
            conn.close()
            return False, "تغییر رمز از این مسیر فقط برای کاربران عادی مجاز است."
        c.execute("UPDATE users SET password=? WHERE id=?", (new_pw_hash, target_uid))
        conn.commit()
        conn.close()
        if u_info[1] and str(u_info[1]).strip() != "YOUR_CHAT_ID":
            send_telegram_alert(
                str(u_info[1]).strip(),
                f"✅ درخواست بازیابی رمز عبور شما (`{tcode}`) توسط پشتیبانی تایید شد و رمز جدید شما اکنون فعال است.",
            )
        logging.info("Password reset request %s (%s) approved by %s", tcode, target_uname, actor_label)
        return True, f"✅ تغییر رمز عبور کاربر {target_uname} ({tcode}) با موفقیت تایید و فعال شد."

    conn.commit()
    conn.close()
    logging.info("Password reset request %s (%s) rejected by %s", tcode, target_uname, actor_label)
    return True, f"❌ درخواست تغییر رمز کاربر {target_uname} ({tcode}) رد شد."


@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    error_msg = None
    info_msg = None
    submitted_tracking = None
    mode = (request.args.get("mode") or "admin").strip().lower()
    if mode not in ("admin", "telegram"):
        mode = "admin"
    step = "request"
    username_val = (request.form.get("username") or "").strip()
    contact_val = (request.form.get("contact_info") or "").strip()

    if request.method == "POST":
        action = (request.form.get("action") or "admin_request").strip()
        client_ip = get_client_ip() or "unknown"

        if action == "admin_request":
            mode = "admin"
            captcha_in = request.form.get("captcha_code", "")
            hp_val = request.form.get("website_hp", "")
            new_pw = (request.form.get("new_password") or "").strip()
            confirm_pw = (request.form.get("confirm_password") or "").strip()

            ok_cap, cap_err = verify_captcha("forgot", captcha_in, hp_val)
            if not ok_cap:
                error_msg = cap_err
            elif not username_val:
                error_msg = "لطفاً نام کاربری خود را وارد کنید."
            elif not contact_val or len(contact_val) < 3:
                error_msg = "لطفاً نام، شماره تماس یا توضیح احراز هویت برای پشتیبانی را وارد کنید."
            elif len(new_pw) < 6:
                error_msg = "رمز عبور جدید باید حداقل ۶ کاراکتر باشد."
            elif new_pw != confirm_pw:
                error_msg = "رمز عبور جدید و تکرار آن یکسان نیستند."
            elif not _check_form_rate_limit(f"forgot_adm_ip:{client_ip}", max_hits=5, window_sec=600.0):
                error_msg = "تعداد درخواست‌های بازیابی رمز بیش از حد مجاز است؛ لطفاً ۱۰ دقیقه دیگر تلاش کنید."
            elif not _check_form_rate_limit(f"forgot_adm_u:{username_val.lower()}", max_hits=3, window_sec=600.0):
                error_msg = "برای این نام کاربری اخیراً درخواست ثبت شده است؛ لطفاً منتظر تایید پشتیبانی بمانید."
            else:
                tracking_code = f"PR-{secrets.randbelow(90000) + 10000}"
                conn = get_db_connection()
                c = conn.cursor()
                c.execute(
                    "SELECT id, username, role, active, COALESCE(is_banned, 0) FROM users WHERE username=?",
                    (username_val,),
                )
                u_row = c.fetchone()
                if u_row and u_row[2] == "user" and int(u_row[3] or 0) == 1 and int(u_row[4] or 0) == 0:
                    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
                    pw_hash = generate_password_hash(new_pw)
                    c.execute(
                        "UPDATE password_reset_requests SET status='rejected', decided_by='superseded' WHERE user_id=? AND status='pending'",
                        (u_row[0],),
                    )
                    c.execute(
                        "INSERT INTO password_reset_requests "
                        "(user_id, username, new_password_hash, contact_info, request_ip, tracking_code, status, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
                        (u_row[0], u_row[1], pw_hash, contact_val[:160], client_ip, tracking_code, now_str),
                    )
                    req_id = c.lastrowid
                    conn.commit()
                    cfg = get_system_settings()
                    admin_chat = (cfg.get("admin_chat_id") or "").strip()
                    if admin_chat and admin_chat != "YOUR_CHAT_ID":
                        tg_api_request(
                            "sendMessage",
                            data={
                                "chat_id": admin_chat,
                                "text": (
                                    f"🔑 *درخواست فراموشی رمز عبور ({tracking_code})*\n\n"
                                    f"👤 *نام کاربری:* `{u_row[1]}`\n"
                                    f"🧾 *اطلاعات احراز هویت:* `{contact_val[:140]}`\n"
                                    f"🌐 *IP:* `{client_ip}`\n\n"
                                    "پس از بررسی هویت کاربر، می‌توانید تغییر رمز را همینجا تایید یا رد کنید (یا از بخش مدیریت کاربران پنل اقدام نمایید)."
                                ),
                                "parse_mode": "Markdown",
                                "reply_markup": json.dumps(
                                    {
                                        "inline_keyboard": [
                                            [
                                                {"text": "✅ تایید تغییر رمز", "callback_data": f"pwreset_approve:{req_id}"},
                                                {"text": "❌ رد درخواست", "callback_data": f"pwreset_reject:{req_id}"},
                                            ]
                                        ]
                                    }
                                ),
                            },
                        )
                conn.close()
                submitted_tracking = tracking_code

        elif action == "request":
            mode = "telegram"
            captcha_in = request.form.get("captcha_code", "")
            hp_val = request.form.get("website_hp", "")
            ok_cap, cap_err = verify_captcha("forgot", captcha_in, hp_val)
            if not ok_cap:
                error_msg = cap_err
            elif not username_val:
                error_msg = "لطفاً نام کاربری خود را وارد کنید."
            elif not _check_form_rate_limit(f"forgot_ip:{client_ip}", max_hits=6, window_sec=600.0):
                error_msg = "تعداد درخواست‌های بازیابی رمز بیش از حد مجاز است؛ لطفاً ۱۰ دقیقه دیگر تلاش کنید."
            elif not _check_form_rate_limit(f"forgot_u:{username_val.lower()}", max_hits=4, window_sec=600.0):
                error_msg = "برای این نام کاربری اخیراً کد ارسال شده است؛ لطفاً چند دقیقه دیگر تلاش کنید."
            else:
                conn = get_db_connection()
                c = conn.cursor()
                c.execute(
                    "SELECT id, username, role, telegram_chat_id, active, COALESCE(is_banned, 0) FROM users WHERE username=?",
                    (username_val,),
                )
                u_row = c.fetchone()
                if u_row and u_row[2] == "user" and int(u_row[4] or 0) == 1 and int(u_row[5] or 0) == 0:
                    tg_chat = (u_row[3] or "").strip()
                    if tg_chat and tg_chat != "YOUR_CHAT_ID":
                        otp_code = f"{secrets.randbelow(900000) + 100000}"
                        code_hash = hashlib.sha256(otp_code.encode("utf-8")).hexdigest()
                        now_ts = time.time()
                        expires_at = now_ts + 600.0
                        now_iso = datetime.datetime.utcnow().isoformat()
                        c.execute("UPDATE password_reset_tokens SET used=1 WHERE user_id=? AND used=0", (u_row[0],))
                        c.execute(
                            "INSERT INTO password_reset_tokens (user_id, code_hash, expires_at, attempts, used, created_at) "
                            "VALUES (?, ?, ?, 0, 0, ?)",
                            (u_row[0], code_hash, expires_at, now_iso),
                        )
                        conn.commit()
                        send_telegram_alert(
                            tg_chat,
                            f"🔐 *کد بازیابی رمز عبور آیرون کور کلود*\n\n"
                            f"👤 نام کاربری: `{u_row[1]}`\n"
                            f"🔢 کد تایید یک‌بارمصرف: `{otp_code}`\n"
                            f"⏳ اعتبار: ۱۰ دقیقه\n\n"
                            f"اگر این درخواست از طرف شما نبوده، این پیام را نادیده بگیرید.",
                        )
                conn.close()
                step = "verify"
                info_msg = "اگر نام کاربری معتبر بوده و چت‌آیدی تلگرام در حساب شما ثبت شده باشد، کد تایید ۶ رقمی ارسال شد."

        elif action == "verify":
            mode = "telegram"
            step = "verify"
            otp_raw = (request.form.get("otp_code") or "").strip().translate(_FA_AR_DIGIT_TRANS)
            new_pw = (request.form.get("new_password") or "").strip()
            confirm_pw = (request.form.get("confirm_password") or "").strip()

            if not username_val or not otp_raw:
                error_msg = "لطفاً کد تایید ۶ رقمی را وارد کنید."
            elif len(new_pw) < 6:
                error_msg = "رمز عبور جدید باید حداقل ۶ کاراکتر باشد."
            elif new_pw != confirm_pw:
                error_msg = "رمز عبور جدید و تکرار آن یکسان نیستند."
            else:
                conn = get_db_connection()
                c = conn.cursor()
                c.execute(
                    "SELECT id, username, role, telegram_chat_id, active, COALESCE(is_banned, 0) FROM users WHERE username=?",
                    (username_val,),
                )
                u_row = c.fetchone()
                if not u_row or u_row[2] != "user" or int(u_row[4] or 0) != 1 or int(u_row[5] or 0) == 1:
                    conn.close()
                    error_msg = "کد تایید نامعتبر یا منقضی شده است."
                else:
                    c.execute(
                        "SELECT id, code_hash, expires_at, attempts FROM password_reset_tokens "
                        "WHERE user_id=? AND used=0 ORDER BY id DESC LIMIT 1",
                        (u_row[0],),
                    )
                    tok = c.fetchone()
                    now_ts = time.time()
                    if not tok or now_ts > float(tok[2]) or int(tok[3] or 0) >= 5:
                        if tok:
                            c.execute("UPDATE password_reset_tokens SET used=1 WHERE id=?", (tok[0],))
                            conn.commit()
                        conn.close()
                        error_msg = "کد تایید منقضی شده یا تعداد تلاش‌های مجاز تمام شده است؛ لطفاً کد جدید دریافت کنید."
                    else:
                        calc_hash = hashlib.sha256(otp_raw.encode("utf-8")).hexdigest()
                        if not secrets.compare_digest(calc_hash, tok[1]):
                            c.execute("UPDATE password_reset_tokens SET attempts = attempts + 1 WHERE id=?", (tok[0],))
                            conn.commit()
                            conn.close()
                            error_msg = "کد تایید واردشده اشتباه است."
                        else:
                            c.execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(new_pw), u_row[0]))
                            c.execute("UPDATE password_reset_tokens SET used=1 WHERE user_id=?", (u_row[0],))
                            conn.commit()
                            conn.close()
                            tg_chat = (u_row[3] or "").strip()
                            if tg_chat and tg_chat != "YOUR_CHAT_ID":
                                send_telegram_alert(tg_chat, f"✅ رمز عبور حساب کاربری `{u_row[1]}` در آیرون کور کلود با موفقیت تغییر یافت.")
                            logging.info("Password reset completed via Telegram OTP for user '%s'", u_row[1])
                            return redirect(url_for("login", reset="1"))

    cfg_fp = get_system_settings()
    bot_username = (cfg_fp.get("telegram_bot_username") or "").replace("https://t.me/", "").replace("t.me/", "").lstrip("@").strip()
    return render_template(
        "forgot_password.html",
        mode=mode,
        step=step,
        username_val=username_val,
        contact_val=contact_val,
        error_msg=error_msg,
        info_msg=info_msg,
        submitted_tracking=submitted_tracking,
        bot_username=bot_username,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    error_msg = None
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        gender = request.form.get("gender", "male").strip()
        if gender not in ("male", "female"):
            gender = "male"
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
        captcha_in = request.form.get("captcha_code", "")
        hp_val = request.form.get("website_hp", "")
        client_ip = get_client_ip() or "unknown"

        ok_cap, cap_err = verify_captcha("register", captcha_in, hp_val)
        if not ok_cap:
            error_msg = cap_err
        elif not _check_form_rate_limit(f"reg:{client_ip}", max_hits=5, window_sec=600.0):
            error_msg = "تعداد تلاش‌های ثبت‌نام از این آی‌پی بیش از حد مجاز است. لطفاً ۱۰ دقیقه دیگر تلاش کنید."
        elif contains_malicious_payload(full_name, username, telegram_chat_id):
            record_attack_strike(client_ip, source="register", immediate=True)
            error_msg = "ورودی شما حاوی کاراکتر یا اسکریپت غیرمجاز است."
        elif len(full_name) < 3:
            error_msg = "لطفاً نام و نام خانوادگی خود را به صورت کامل وارد کنید."
        elif not validate_public_username(username)[0]:
            error_msg = validate_public_username(username)[1]
        elif len(password) < 4:
            error_msg = "رمز عبور باید حداقل ۴ کاراکتر باشد."
        else:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT id FROM users WHERE LOWER(username)=LOWER(?)", (username,))
            if c.fetchone():
                conn.close()
                error_msg = "این نام کاربری قبلاً ثبت شده است."
            else:
                c.execute(
                    "INSERT INTO users (username, password, role, telegram_chat_id, active, wallet_balance, full_name, gender) "
                    "VALUES (?, ?, 'user', ?, 1, 0, ?, ?)",
                    (username, generate_password_hash(password), telegram_chat_id, full_name, gender),
                )
                uid = c.lastrowid
                conn.commit()
                conn.close()
                session["user_id"] = uid
                session["username"] = username
                session["role"] = "user"
                return redirect(url_for("dashboard"))
    return render_template("register.html", error_msg=error_msg)


@app.route("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("landing"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
        password = request.form.get("password", "").strip()
        if password:
            c.execute(
                "UPDATE users SET telegram_chat_id=?, password=? WHERE id=?",
                (telegram_chat_id, generate_password_hash(password), session["user_id"]),
            )
        else:
            c.execute("UPDATE users SET telegram_chat_id=? WHERE id=?", (telegram_chat_id, session["user_id"]))
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))

    c.execute("SELECT telegram_chat_id FROM users WHERE id=?", (session["user_id"],))
    row = c.fetchone()
    conn.close()
    current_chat_id = row[0] if row and row[0] else ""
    return render_template("profile.html", telegram_chat_id=current_chat_id)


@app.route("/dashboard")
@perm_required("client_dashboard")
def dashboard():
    if is_user_kyc_blocked(session["user_id"], session.get("role", "user")):
        return redirect(url_for("kyc_page"))
    time_left, is_trial = get_remaining_time()
    if is_license_expired() and session.get("role") != "owner":
        if session.get("role") == "admin":
            return render_template("admin_expired.html")
        return render_template("user_expired.html")

    conn = get_db_connection()
    c = conn.cursor()
    if session["role"] in ["admin", "owner"]:
        c.execute(
            "SELECT id, name, ip, traffic_limit, traffic_usage, is_suspended, esxi_host_id, vmid, active, plan_name, cpus, ram_mb, disk_gb, expires_at, monthly_price, os_name, COALESCE(provisioning_status, 'ready'), COALESCE(power_state, 'on') "
            "FROM servers ORDER BY id DESC"
        )
    else:
        c.execute(
            "SELECT s.id, s.name, s.ip, s.traffic_limit, s.traffic_usage, s.is_suspended, s.esxi_host_id, s.vmid, s.active, s.plan_name, s.cpus, s.ram_mb, s.disk_gb, s.expires_at, s.monthly_price, s.os_name, COALESCE(s.provisioning_status, 'ready'), COALESCE(s.power_state, 'on') "
            "FROM servers s JOIN user_servers us ON s.id = us.server_id "
            "WHERE us.user_id=? ORDER BY s.id DESC",
            (session["user_id"],),
        )
    servers = c.fetchall()

    c.execute(
        "SELECT id, title, amount_toman, status, reject_reason, fulfillment_note, created_at "
        "FROM payment_requests WHERE user_id=? ORDER BY id DESC LIMIT 8",
        (session["user_id"],),
    )
    my_requests = [
        {
            "id": r[0],
            "title": r[1],
            "amount_toman": r[2],
            "status": r[3],
            "reject_reason": r[4],
            "fulfillment_note": r[5],
            "created_at": r[6],
        }
        for r in c.fetchall()
    ]
    conn.close()
    plans = get_active_plans()
    cap_snap = get_capacity_snapshot(plans=plans)
    attach_stock_to_plans(plans, cap_snap)
    os_templates = get_active_os_templates()
    today_str = datetime.datetime.utcnow().strftime("%Y-%m-%d")

    return render_template(
        "dashboard.html",
        servers=servers,
        plans=plans,
        os_templates=os_templates,
        today_str=today_str,
        now_utc_iso=datetime.datetime.utcnow().isoformat(),
        addon_tariffs=get_effective_addon_tariffs(),
        my_requests=my_requests,
        role=session["role"],
        time_left=time_left,
        is_trial=is_trial,
    )


@app.route("/wallet", methods=["GET", "POST"])
@perm_required("client_wallet")
def wallet_page():
    if is_user_kyc_blocked(session["user_id"], session.get("role", "user")):
        return redirect(url_for("kyc_page"))
    conn = get_db_connection()
    c = conn.cursor()
    msg = None
    error_msg = None

    if request.method == "POST":
        try:
            amount = int(request.form.get("amount", 0) or 0)
        except ValueError:
            amount = 0
        tracking_note = request.form.get("tracking_note", "").strip()
        receipt_file = request.files.get("receipt_file")

        if amount < 50000:
            error_msg = "حداقل مبلغ شارژ کیف پول ۵۰,۰۰۰ تومان است."
        else:
            ok_file, file_or_err = save_validated_receipt(receipt_file, session["user_id"])
            if not ok_file:
                error_msg = file_or_err
            else:
                now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                title = f"شارژ کیف پول ({amount:,} تومان)"
                c.execute(
                    """INSERT INTO payment_requests (
                        user_id, username, request_type, title, amount_toman, receipt_filename,
                        tracking_note, payload_json, status, created_at
                    ) VALUES (?, ?, 'wallet_charge', ?, ?, ?, ?, '{}', 'pending', ?)""",
                    (session["user_id"], session.get("username", "user"), title, amount, file_or_err, tracking_note, now_str),
                )
                req_id = c.lastrowid
                conn.commit()
                notify_admin_new_receipt(req_id, session.get("username", "user"), title, amount, tracking_note, file_or_err)
                msg = f"فیش واریزی شما (کد درخواست #{req_id}) ثبت و برای مدیریت ارسال شد. پس از تایید، کیف پول شما شارژ خواهد شد."

    c.execute("SELECT wallet_balance FROM users WHERE id=?", (session["user_id"],))
    row = c.fetchone()
    balance = int(row[0] or 0) if row else 0

    c.execute(
        "SELECT id, request_type, title, amount_toman, receipt_filename, tracking_note, status, reject_reason, decided_at, fulfillment_note, created_at "
        "FROM payment_requests WHERE user_id=? ORDER BY id DESC LIMIT 20",
        (session["user_id"],),
    )
    history = [
        {
            "id": r[0],
            "request_type": r[1],
            "title": r[2],
            "amount_toman": r[3],
            "receipt_filename": r[4],
            "tracking_note": r[5],
            "status": r[6],
            "reject_reason": r[7],
            "decided_at": r[8],
            "fulfillment_note": r[9],
            "created_at": r[10],
        }
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("wallet.html", wallet_balance=balance, message=msg, error_msg=error_msg, history=history)


@app.route("/order_vps", methods=["GET", "POST"])
@perm_required("client_order")
def order_vps_page():
    if is_user_kyc_blocked(session["user_id"], session.get("role", "user")):
        return redirect(url_for("kyc_page"))
    plans = get_active_plans()
    cap_snap = get_capacity_snapshot(plans=plans)
    attach_stock_to_plans(plans, cap_snap)
    os_templates = get_active_os_templates()
    selected_code = request.args.get("plan", "gold")
    store_mode = request.args.get("mode", "monthly").strip()
    if store_mode not in ("monthly", "hourly"):
        store_mode = "monthly"
    error_msg = None
    success_msg = None

    if request.method == "POST":
        plan_id = int(request.form.get("plan_id", 0) or 0)
        vm_label = request.form.get("vm_name", "").strip()
        root_password = request.form.get("root_password", "").strip()
        os_tpl_raw = request.form.get("os_template_id", "").strip()
        os_template_id = int(os_tpl_raw) if os_tpl_raw.isdigit() else None
        billing_type = request.form.get("billing_type", "monthly").strip()
        if billing_type not in ("monthly", "hourly", "test_1h"):
            billing_type = "monthly"
        pay_method = request.form.get("pay_method", "receipt").strip()
        if billing_type == "hourly":
            pay_method = "wallet"
        tracking_note = request.form.get("tracking_note", "").strip()

        conn = get_db_connection()
        c = conn.cursor()
        c.execute(
            "SELECT id, code, name_fa, cpus, ram_gb, disk_gb, traffic_gib, "
            "CASE WHEN COALESCE(promo_active, 0)=1 AND promo_price_toman IS NOT NULL AND promo_price_toman > 0 AND promo_price_toman < price_toman "
            "THEN promo_price_toman ELSE price_toman END "
            "FROM vps_plans WHERE id=? AND active=1",
            (plan_id,),
        )
        plan_row = c.fetchone()
        c.execute("SELECT wallet_balance FROM users WHERE id=?", (session["user_id"],))
        u_row = c.fetchone()
        balance = int(u_row[0] or 0) if u_row else 0

        # Re-check live capacity & IP stock before accepting purchase
        stock_blocked_msg = None
        if cap_snap.get("sales_paused"):
            stock_blocked_msg = "فروش سرور جدید موقتاً توسط مدیریت متوقف شده است. لطفاً ساعاتی دیگر مجدداً تلاش کنید."
        elif cap_snap.get("enforce_stock"):
            if billing_type == "test_1h":
                if not cap_snap["test_1h"]["in_stock"]:
                    stock_blocked_msg = f"در حال حاضر موجودی سرور تست ۱ ساعته تکمیل است ({cap_snap['test_1h']['bottleneck_fa']})."
            elif plan_row:
                p_inv = cap_snap["plans_by_id"].get(int(plan_row[0]))
                if p_inv is not None and not p_inv["in_stock"]:
                    stock_blocked_msg = f"موجودی پلن انتخابی در حال حاضر تکمیل شده است ({p_inv['bottleneck_fa']}). لطفاً پلن دیگری انتخاب کنید یا با پشتیبانی تماس بگیرید."

        if not plan_row:
            conn.close()
            error_msg = "پلن انتخاب‌شده معتبر نیست."
        elif stock_blocked_msg:
            conn.close()
            error_msg = stock_blocked_msg
        elif len(root_password) < 6:
            conn.close()
            error_msg = "رمز عبور سرور باید حداقل ۶ کاراکتر باشد."
        else:
            _, p_code, p_name_fa, cpus, ram_gb, disk_gb, traffic_gib, price_toman = plan_row
            if billing_type == "test_1h":
                charge_now = 150000
                order_label = f"سرور تست ۱ ساعته ({p_name_fa})"
            elif billing_type == "hourly":
                if request.form.get("hourly_confirm") != "1":
                    conn.close()
                    error_msg = "برای خرید سرور ساعتی، باید تاییدیه کسر پیش‌پرداخت ۱۲ ساعت + ۱۰ گیگابایت ترافیک و محدودیت حذف ۱۲ ساعته را تیک بزنید."
                    return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), selected_code=selected_code, store_mode=store_mode, error_msg=error_msg)
                _ad_ord = get_effective_addon_tariffs()
                hr_base = int(round((price_toman / 720.0) * 1.20))
                gib_10_cost = int(round(10.0 * ((_ad_ord["tb_eff"] / 1000.0) * 1.20)))
                charge_now = (12 * hr_base) + gib_10_cost
                order_label = f"{p_name_fa} (ساعتی — پیش‌پرداخت ۱۲ساعت + ۱۰G)"
            else:
                charge_now = price_toman
                order_label = p_name_fa
            coupon_code = (request.form.get("coupon_code") or "").strip().upper()
            if coupon_code and billing_type == "monthly":
                ok_cpn, final_cpn_amt, disc_cpn_amt, msg_cpn = evaluate_coupon(c, coupon_code, charge_now, "server", consume=(pay_method == "wallet"))
                if not ok_cpn:
                    conn.close()
                    return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), selected_code=selected_code, store_mode=store_mode, error_msg=msg_cpn)
                charge_now = final_cpn_amt
                if disc_cpn_amt > 0:
                    order_label = f"{order_label} [کد تخفیف: {coupon_code}]"
            clean_name = re.sub(r"[^a-zA-Z0-9_-]", "-", vm_label) or f"cc-{p_code}-{int(time.time()) % 10000}"

            if pay_method == "wallet":
                c.execute(
                    "UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?",
                    (charge_now, session["user_id"], charge_now),
                )
                if c.rowcount == 0:
                    conn.close()
                    error_msg = f"موجودی کیف پول شما برای شروع ({charge_now:,} تومان) کافی نیست. لطفاً ابتدا کیف پول را شارژ کنید یا روش کارت به کارت را انتخاب نمایید."
                    return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), selected_code=selected_code, store_mode=store_mode, error_msg=error_msg)

                _execute_vps_provisioning(c, session["user_id"], session.get("username", "user"), plan_id, clean_name, root_password, os_template_id=os_template_id, billing_type=billing_type)
                conn.commit()
                conn.close()
                return redirect(url_for("dashboard"))
            else:
                receipt_file = request.files.get("receipt_file")
                ok_file, file_or_err = save_validated_receipt(receipt_file, session["user_id"])
                if not ok_file:
                    conn.close()
                    error_msg = file_or_err
                else:
                    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                    title = f"خرید {order_label} ({clean_name})"
                    payload = json.dumps({"plan_id": plan_id, "vm_name": clean_name, "root_password": root_password, "os_template_id": os_template_id, "billing_type": billing_type, "coupon_code": coupon_code})
                    c.execute(
                        """INSERT INTO payment_requests (
                            user_id, username, request_type, title, amount_toman, receipt_filename,
                            tracking_note, payload_json, status, created_at
                        ) VALUES (?, ?, 'buy_vps', ?, ?, ?, ?, ?, 'pending', ?)""",
                        (session["user_id"], session.get("username", "user"), title, charge_now, file_or_err, tracking_note, payload, now_str),
                    )
                    req_id = c.lastrowid
                    conn.commit()
                    conn.close()
                    notify_admin_new_receipt(req_id, session.get("username", "user"), title, charge_now, tracking_note, file_or_err)
                    success_msg = f"سفارش {p_name_fa} و فیش واریزی شما (#{req_id}) ثبت شد. به محض تایید ادمین، سرور به صورت خودکار ساخته و در پنل شما فعال می‌شود."

    return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), selected_code=selected_code, store_mode=store_mode, error_msg=error_msg, success_msg=success_msg)


@app.route("/server/<int:server_id>/power/<action>", methods=["POST"])
@login_required
def user_power_action(server_id, action):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    if action not in ["on", "off", "reboot"]:
        return redirect(url_for("dashboard"))

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "SELECT s.ip, s.username, s.password, s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password "
        "FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?",
        (server_id,),
    )
    row = c.fetchone()
    if row:
        srv_ip, ssh_u, ssh_p, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p = row
        if host_id and vmid and esxi_ip:
            hv = get_hypervisor_adapter(host=esxi_ip, port=esxi_port, username=esxi_u, password=esxi_p)
            hv.power_vm(vmid, action)
        elif action in ["reboot", "off"] and srv_ip:
            ssh = None
            try:
                ssh = esxi_manager.get_ssh_client(srv_ip, port=22, user=ssh_u, password=ssh_p, timeout=8)
                ssh.exec_command("sudo reboot" if action == "reboot" else "sudo shutdown -h now", timeout=8)
            except (paramiko.SSHException, socket.timeout, OSError) as exc:
                logging.warning("SSH power action '%s' failed on %s: %s", action, srv_ip, esxi_manager.redact_secrets(exc, [ssh_p or ""]))
            finally:
                if ssh is not None:
                    try:
                        ssh.close()
                    except OSError:
                        pass
        if action in ["on", "off"]:
            c.execute("UPDATE servers SET active=? WHERE id=?", (1 if action == "on" else 0, server_id))
            conn.commit()
            invalidate_servers_cache()
    conn.close()
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/server/<int:server_id>/user_rebuild", methods=["POST"])
@login_required
def user_rebuild_action(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403

    new_pass = request.form.get("new_password", "").strip()
    os_tpl_raw = request.form.get("os_template_id", "").strip()
    conn = get_db_connection()
    c = conn.cursor()
    chosen_os_name = None
    chosen_vmdk = None
    if os_tpl_raw.isdigit():
        c.execute("SELECT name, vmdk_path FROM os_templates WHERE id=? AND active=1", (int(os_tpl_raw),))
        osr = c.fetchone()
        if osr:
            chosen_os_name, chosen_vmdk = osr[0], osr[1]
    c.execute(
        """SELECT s.vm_name, s.vmid, s.esxi_host_id, s.ip, s.netmask, s.gateway, s.ipv6, s.ipv6_gateway, s.extra_ips,
                  s.username, s.password, h.ip, h.port, h.username, h.password, h.default_datastore, COALESCE(s.template_vmdk, h.template_vmdk)
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if row:
        (
            vm_name, vmid, host_id, srv_ip, netmask, gateway, ipv6, ipv6_gw, extra_ips,
            ssh_user, ssh_pass, esxi_ip, esxi_port, esxi_user, esxi_pass, datastore, template
        ) = row
        final_pass = new_pass if len(new_pass) >= 6 else ssh_pass
        if new_pass and len(new_pass) >= 6:
            c.execute("UPDATE servers SET password=? WHERE id=?", (final_pass, server_id))
        if chosen_os_name and chosen_vmdk:
            c.execute("UPDATE servers SET os_name=?, template_vmdk=? WHERE id=?", (chosen_os_name, chosen_vmdk, server_id))

        if host_id and vmid and esxi_ip and template:
            extra_list = [x.strip() for x in re.split(r"[,\n]", extra_ips or "") if x.strip()]
            netplan_yaml = esxi_manager.generate_netplan_yaml(
                primary_ipv4=srv_ip,
                gateway_ipv4=gateway or "185.42.212.129",
                netmask_or_prefix=netmask or "25",
                extra_ips=extra_list,
                ipv6=ipv6,
                ipv6_gateway=ipv6_gw,
            )
            meta_d, user_d, net_d = esxi_manager.generate_cloud_init_configs(
                vm_name=vm_name or f"vm-{server_id}",
                ssh_user=ssh_user or "root",
                ssh_password=final_pass,
                netplan_yaml=netplan_yaml,
            )
            seed_iso = esxi_manager.build_cloud_init_iso(meta_d, user_d, net_d)
            esxi_manager.rebuild_vm_on_esxi(
                esxi_host=esxi_ip,
                esxi_port=esxi_port,
                esxi_user=esxi_user,
                esxi_password=esxi_pass,
                vmid=vmid,
                vm_name=vm_name,
                datastore=datastore,
                template_vmdk=chosen_vmdk or template,
                seed_iso_bytes=seed_iso,
            )
        now_iso = datetime.datetime.utcnow().isoformat()
        c.execute(
            "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
            (server_id, f"ریبیلد خودکار اوبونتو برای سرور {vm_name or srv_ip} توسط کاربر انجام شد.", now_iso),
        )
        conn.commit()
    conn.close()
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/server/<int:server_id>/user_ip_service", methods=["GET", "POST"])
@login_required
def user_ip_service_page(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403

    _ad = get_effective_addon_tariffs()
    ip_service_fee = _ad["ip_eff"]
    ip_base_fee = _ad["ip_base"]
    addon_promo_active = _ad["addon_promo_active"] and ip_service_fee < ip_base_fee
    addon_promo_label = _ad["addon_promo_label"]
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = None
    success_msg = None

    c.execute(
        "SELECT id, name, ip, netmask, gateway, ipv6, ipv6_gateway, extra_ips, username, password FROM servers WHERE id=?",
        (server_id,),
    )
    s_row = c.fetchone()
    if not s_row:
        conn.close()
        return "Server not found", 404

    srv = {
        "id": s_row[0],
        "name": s_row[1],
        "ip": s_row[2],
        "netmask": s_row[3] or "25",
        "gateway": s_row[4] or "",
        "ipv6": s_row[5] or "",
        "ipv6_gateway": s_row[6] or "",
        "extra_ips": s_row[7] or "",
        "username": s_row[8],
        "password": s_row[9],
    }

    if request.method == "POST":
        op_type = request.form.get("op_type", "change_ip")
        if op_type not in ("change_ip", "add_extra_ip"):
            op_type = "change_ip"
        pay_method = request.form.get("pay_method", "receipt").strip()
        tracking_note = request.form.get("tracking_note", "").strip()

        if pay_method == "wallet":
            c.execute("SELECT id FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' LIMIT 1")
            if not c.fetchone():
                error_msg = "در حال حاضر آی‌پی آزادی در بانک آی‌پی موجود نیست."
            else:
                if session.get("role") not in ["admin", "owner"]:
                    c.execute(
                        "UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?",
                        (ip_service_fee, session["user_id"], ip_service_fee),
                    )
                    if c.rowcount == 0:
                        error_msg = f"موجودی کیف پول شما کافی نیست ({ip_service_fee:,} تومان). لطفاً فیش واریزی بارگذاری کنید."
                if not error_msg:
                    success_msg = _execute_ip_service(c, server_id, op_type)
                    conn.commit()
                    # Refresh srv display
                    c.execute("SELECT ip, netmask, gateway, extra_ips FROM servers WHERE id=?", (server_id,))
                    ur = c.fetchone()
                    if ur:
                        srv["ip"], srv["netmask"], srv["gateway"], srv["extra_ips"] = ur[0], ur[1], ur[2], ur[3] or ""
        else:
            receipt_file = request.files.get("receipt_file")
            ok_file, file_or_err = save_validated_receipt(receipt_file, session["user_id"])
            if not ok_file:
                error_msg = file_or_err
            else:
                now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                op_label = "تغییر آی‌پی اصلی" if op_type == "change_ip" else "خرید آی‌پی اضافه"
                title = f"{op_label} برای سرور {srv['name']}"
                payload = json.dumps({"server_id": server_id})
                c.execute(
                    """INSERT INTO payment_requests (
                        user_id, username, request_type, title, amount_toman, receipt_filename,
                        tracking_note, payload_json, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)""",
                    (session["user_id"], session.get("username", "user"), op_type, title, ip_service_fee, file_or_err, tracking_note, payload, now_str),
                )
                req_id = c.lastrowid
                conn.commit()
                notify_admin_new_receipt(req_id, session.get("username", "user"), title, ip_service_fee, tracking_note, file_or_err)
                success_msg = f"فیش واریزی شما (#{req_id}) برای «{title}» ثبت شد و پس از تایید ادمین به صورت خودکار روی سرور اعمال می‌شود."

    conn.close()
    return render_template(
        "user_ip_service.html",
        server=srv,
        ip_service_fee=ip_service_fee,
        error_msg=error_msg,
        success_msg=success_msg,
    )


# ==============================================================================
# Comprehensive Ticketing & CRM System (Customer + Admin / Support / Sales / Billing)
# ==============================================================================
DEPT_LABELS = {
    "technical": "پشتیبانی فنی و سرور",
    "sales": "بخش فروش و مشاوره",
    "billing": "امور مالی و فیش‌ها",
    "management": "مدیریت آیرون کور کلود",
}

PRIORITY_LABELS = {
    "low": "عادی",
    "medium": "متوسط",
    "high": "فوری",
    "urgent": "بحرانی (اورژانسی)",
}



# ==============================================================================
# Customer Identity Verification (/kyc) & Admin KYC Control Center (/admin_kyc)
# ==============================================================================
@app.route("/kyc", methods=["GET", "POST"])
@login_required
def kyc_page():
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = None
    success_msg = None

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        phone_raw = request.form.get("phone_number", "").strip()
        nid_raw = request.form.get("national_id", "").strip()

        ok_nid, nid_or_err = validate_iranian_national_id(nid_raw)
        ok_mob, mob_or_err = validate_iranian_mobile(phone_raw)

        if len(full_name) < 3:
            error_msg = "لطفاً نام و نام خانوادگی کامل خود را به صورت صحیح وارد کنید."
        elif not ok_mob:
            error_msg = mob_or_err
        elif not ok_nid:
            error_msg = nid_or_err
        else:
            cfg = get_system_settings()
            auto_approve = str(cfg.get("kyc_auto_approve", "1")) == "1"
            new_status = "verified" if auto_approve else "pending"
            now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")

            c.execute(
                """UPDATE users
                   SET full_name=?, phone_number=?, national_id=?, kyc_status=?, kyc_reject_reason=NULL, kyc_submitted_at=?
                   WHERE id=?""",
                (full_name, mob_or_err, nid_or_err, new_status, now_str, session["user_id"]),
            )
            conn.commit()

            if cfg.get("admin_chat_id"):
                st_label = "✅ تایید خودکار (کد ملی معتبر)" if new_status == "verified" else "⏳ در انتظار تایید مدیریت"
                kyc_uid = session["user_id"]
                kyc_buttons = []
                if new_status != "verified":
                    kyc_buttons.append({"text": "✅ تایید احراز", "callback_data": f"kyc_verify:{kyc_uid}"})
                kyc_buttons.append({"text": "🚫 بن کردن کاربر", "callback_data": f"kyc_ban:{kyc_uid}"})
                tg_api_request(
                    "sendMessage",
                    data={
                        "chat_id": cfg["admin_chat_id"],
                        "text": (
                            f"🪪 *ثبت اطلاعات احراز هویت مشتری*\n\n"
                            f"👤 *نام کاربری:* `{session.get('username')}` (UID #{kyc_uid})\n"
                            f"📝 *نام و نام خانوادگی:* {full_name}\n"
                            f"📱 *تلفن همراه:* `{mob_or_err}`\n"
                            f"🔢 *کد ملی:* `{nid_or_err}`\n"
                            f"📍 *وضعیت:* {st_label}"
                        ),
                        "parse_mode": "Markdown",
                        "reply_markup": json.dumps({"inline_keyboard": [kyc_buttons]}),
                    },
                )

            if new_status == "verified":
                success_msg = "اطلاعات هویتی و کد ملی شما با موفقیت اعتبارسنجی و تایید شد! اکنون به تمامی بخش‌های پنل دسترسی دارید."
            else:
                success_msg = "اطلاعات هویتی شما با موفقیت ثبت و برای تایید مدیریت ارسال شد."

    c.execute(
        "SELECT full_name, phone_number, national_id, kyc_status, COALESCE(kyc_required, 0), kyc_reject_reason, kyc_submitted_at "
        "FROM users WHERE id=?",
        (session["user_id"],),
    )
    row = c.fetchone()
    conn.close()
    cfg = get_system_settings()
    kyc_info = {
        "full_name": (row[0] or "") if row else "",
        "phone_number": (row[1] or "") if row else "",
        "national_id": (row[2] or "") if row else "",
        "kyc_status": (row[3] or "unverified") if row else "unverified",
        "kyc_required": bool(row[4]) if row else False,
        "global_required": str(cfg.get("require_kyc_global", "0")) == "1",
        "reject_reason": (row[5] or "") if row else "",
        "submitted_at": (row[6] or "") if row else "",
    }
    return render_template("kyc.html", kyc=kyc_info, error_msg=error_msg, success_msg=success_msg)


@app.route("/admin_kyc", methods=["GET", "POST"])
@perm_required("kyc_manage")
def admin_kyc_page():
    conn = get_db_connection()
    c = conn.cursor()
    msg = None
    err = None

    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "update_policy":
            req_global = "1" if request.form.get("require_kyc_global") == "1" else "0"
            auto_app = "1" if request.form.get("kyc_auto_approve") == "1" else "0"
            set_system_setting("require_kyc_global", req_global)
            set_system_setting("kyc_auto_approve", auto_app)
            msg = "سیاست احراز هویت با موفقیت به‌روزرسانی شد."
        elif action == "toggle_user_kyc":
            uid = int(request.form.get("user_id", 0) or 0)
            req_val = int(request.form.get("kyc_required", 0) or 0)
            c.execute("UPDATE users SET kyc_required=? WHERE id=?", (req_val, uid))
            conn.commit()
            msg = f"وضعیت الزام احراز هویت برای کاربر #{uid} تغییر یافت."
        elif action == "verify_user":
            uid = int(request.form.get("user_id", 0) or 0)
            c.execute("UPDATE users SET kyc_status='verified', kyc_reject_reason=NULL WHERE id=?", (uid,))
            conn.commit()
            msg = f"احراز هویت کاربر #{uid} تایید شد."
        elif action == "reject_user":
            uid = int(request.form.get("user_id", 0) or 0)
            reason = request.form.get("reject_reason", "اطلاعات واردشده نیازمند اصلاح است.").strip()
            c.execute("UPDATE users SET kyc_status='rejected', kyc_reject_reason=?, kyc_required=1 WHERE id=?", (reason, uid))
            conn.commit()
            msg = f"احراز هویت کاربر #{uid} رد شد و کاربر ملزم به ثبت مجدد اطلاعات گردید."
        elif action == "ban_user":
            uid = int(request.form.get("user_id", 0) or 0)
            reason = request.form.get("ban_reason", "").strip()
            ok_b, b_msg = ban_or_unban_user(uid, ban=True, reason=reason, actor=session.get("username", "مدیریت"))
            if ok_b:
                msg = b_msg
            else:
                err = b_msg
        elif action == "unban_user":
            uid = int(request.form.get("user_id", 0) or 0)
            ok_ub, ub_msg = ban_or_unban_user(uid, ban=False, actor=session.get("username", "مدیریت"))
            if ok_ub:
                msg = ub_msg
            else:
                err = ub_msg
        elif action == "edit_user_kyc":
            uid = int(request.form.get("user_id", 0) or 0)
            full_name = request.form.get("full_name", "").strip()
            phone_raw = request.form.get("phone_number", "").strip()
            nid_raw = request.form.get("national_id", "").strip()
            ok_nid, nid_clean = validate_iranian_national_id(nid_raw) if nid_raw else (True, "")
            ok_mob, mob_clean = validate_iranian_mobile(phone_raw) if phone_raw else (True, "")
            if not ok_nid:
                err = f"خطا در کد ملی کاربر #{uid}: {nid_clean}"
            elif not ok_mob:
                err = f"خطا در شماره همراه کاربر #{uid}: {mob_clean}"
            else:
                c.execute(
                    "UPDATE users SET full_name=?, phone_number=?, national_id=?, kyc_status='verified' WHERE id=?",
                    (full_name, mob_clean, nid_clean, uid),
                )
                conn.commit()
                msg = f"اطلاعات هویتی کاربر #{uid} ذخیره و تایید شد."

    c.execute(
        """SELECT id, username, role, full_name, phone_number, national_id,
                  COALESCE(kyc_status, 'unverified'), COALESCE(kyc_required, 0), kyc_reject_reason, kyc_submitted_at,
                  COALESCE(is_banned, 0), ban_reason
           FROM users WHERE role != 'owner'
           ORDER BY COALESCE(is_banned, 0) DESC, CASE WHEN kyc_status='pending' THEN 0 WHEN kyc_status='verified' THEN 1 ELSE 2 END ASC, id DESC"""
    )
    users_kyc = [
        {
            "id": r[0],
            "username": r[1],
            "role": r[2],
            "full_name": r[3] or "",
            "phone_number": r[4] or "",
            "national_id": r[5] or "",
            "kyc_status": r[6],
            "kyc_required": bool(r[7]),
            "reject_reason": r[8] or "",
            "submitted_at": r[9] or "",
            "is_banned": bool(r[10]),
            "ban_reason": r[11] or "",
        }
        for r in c.fetchall()
    ]
    conn.close()
    settings = get_system_settings()
    return render_template("admin_kyc.html", users_kyc=users_kyc, settings=settings, message=msg, error_msg=err)


@app.route("/server/<int:server_id>/upgrade", methods=["GET", "POST"])
@login_required
def upgrade_vps_page(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    if is_user_kyc_blocked(session["user_id"], session.get("role", "user")):
        return redirect(url_for("kyc_page"))

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, name, ip, plan_name, cpus, ram_mb, disk_gb FROM servers WHERE id=?", (server_id,))
    s_row = c.fetchone()
    if not s_row:
        conn.close()
        return "Server not found", 404

    srv = {
        "id": s_row[0],
        "name": s_row[1],
        "ip": s_row[2],
        "plan_name": s_row[3] or "Cloud VPS",
        "cpus": int(s_row[4] or 1),
        "ram_gb": max(1, int(round((s_row[5] or 2048) / 1024.0))),
        "disk_gb": int(s_row[6] or 20),
    }

    cfg = get_system_settings()
    cpu_price = int(cfg.get("upgrade_cpu_price", 250000) or 250000)
    ram_price = int(cfg.get("upgrade_ram_price", 180000) or 180000)
    disk_price = int(cfg.get("upgrade_disk_price", 25000) or 25000)
    pool = get_available_hardware_pool()

    error_msg = None
    success_msg = None

    if request.method == "POST":
        try:
            add_cpu = max(0, int(request.form.get("add_cpu", 0) or 0))
            add_ram = max(0, int(request.form.get("add_ram_gb", 0) or 0))
            add_disk = max(0, int(request.form.get("add_disk_gb", 0) or 0))
        except ValueError:
            add_cpu = add_ram = add_disk = 0

        pay_method = request.form.get("pay_method", "receipt").strip()
        tracking_note = request.form.get("tracking_note", "").strip()
        total_cost = (add_cpu * cpu_price) + (add_ram * ram_price) + (add_disk * disk_price)

        if add_cpu == 0 and add_ram == 0 and add_disk == 0:
            error_msg = "لطفاً حداقل یکی از منابع (CPU، رم یا هارد) را برای ارتقا افزایش دهید."
        elif add_cpu > pool["free_cpu"]:
            error_msg = f"ظرفیت آزاد CPU کافی نیست (موجودی آزاد: {pool['free_cpu']} هسته)."
        elif add_ram > pool["free_ram_gb"]:
            error_msg = f"ظرفیت آزاد رم (RAM) کافی نیست (موجودی آزاد: {pool['free_ram_gb']} گیگابایت)."
        elif add_disk > pool["free_disk_gb"]:
            error_msg = f"ظرفیت آزاد هارد (SSD) کافی نیست (موجودی آزاد: {pool['free_disk_gb']} گیگابایت)."
        elif pay_method == "wallet":
            if session.get("role") not in ["admin", "owner"]:
                c.execute(
                    "UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?",
                    (total_cost, session["user_id"], total_cost),
                )
                if c.rowcount == 0:
                    error_msg = f"موجودی کیف پول شما کافی نیست ({total_cost:,} تومان). لطفاً روش «کارت به کارت و آپلود فیش» را انتخاب کنید."
            if not error_msg:
                success_msg = _execute_vps_upgrade(c, server_id, add_cpu, add_ram, add_disk)
                conn.commit()
                srv["cpus"] += add_cpu
                srv["ram_gb"] += add_ram
                srv["disk_gb"] += add_disk
                pool = get_available_hardware_pool()
        else:
            receipt_file = request.files.get("receipt_file")
            ok_file, file_or_err = save_validated_receipt(receipt_file, session["user_id"])
            if not ok_file:
                error_msg = file_or_err
            else:
                now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                parts = []
                if add_cpu:
                    parts.append(f"+{add_cpu} Core")
                if add_ram:
                    parts.append(f"+{add_ram}GB RAM")
                if add_disk:
                    parts.append(f"+{add_disk}GB SSD")
                title = f"ارتقای منابع سرور {srv['name']} ({', '.join(parts)})"
                payload = json.dumps({
                    "server_id": server_id,
                    "add_cpu": add_cpu,
                    "add_ram_gb": add_ram,
                    "add_disk_gb": add_disk,
                })
                c.execute(
                    """INSERT INTO payment_requests (
                        user_id, username, request_type, title, amount_toman, receipt_filename,
                        tracking_note, payload_json, status, created_at
                    ) VALUES (?, ?, 'upgrade_vps', ?, ?, ?, ?, ?, 'pending', ?)""",
                    (session["user_id"], session.get("username", "user"), title, total_cost, file_or_err, tracking_note, payload, now_str),
                )
                req_id = c.lastrowid
                conn.commit()
                notify_admin_new_receipt(req_id, session.get("username", "user"), title, total_cost, tracking_note, file_or_err)
                success_msg = f"درخواست ارتقای منابع و فیش واریزی (#{req_id}) ثبت شد و پس از تایید ادمین به صورت خودکار روی سرور شما اعمال می‌شود."

    conn.close()
    return render_template(
        "upgrade_vps.html",
        server=srv,
        pool=pool,
        cpu_price=cpu_price,
        ram_price=ram_price,
        disk_price=disk_price,
        error_msg=error_msg,
        success_msg=success_msg,
    )


@app.route("/server/<int:server_id>/renew", methods=["POST"])
@login_required
def renew_vps_action(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403

    try:
        months = max(1, min(12, int(request.form.get("months", 1) or 1)))
    except ValueError:
        months = 1
    pay_method = request.form.get("pay_method", "receipt").strip()
    tracking_note = request.form.get("tracking_note", "").strip()

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name, COALESCE(monthly_price, 1450000) FROM servers WHERE id=?", (server_id,))
    s_row = c.fetchone()
    if not s_row:
        conn.close()
        return redirect(url_for("dashboard"))
    srv_name, monthly_price = s_row
    if monthly_price <= 0:
        monthly_price = 1450000
    total_cost = int(monthly_price) * months

    if rc_coupon:
        ok_rc_c, final_rc_amt, _, _ = evaluate_coupon(c, rc_coupon, cost_toman, "traffic", consume=(session.get("role") in ["admin", "owner"] or pay_method == "wallet"))
        if ok_rc_c:
            cost_toman = final_rc_amt
    if session.get("role") in ["admin", "owner"] or pay_method == "wallet":
        if session.get("role") not in ["admin", "owner"]:
            c.execute(
                "UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?",
                (total_cost, session["user_id"], total_cost),
            )
            if c.rowcount == 0:
                conn.close()
                return redirect(url_for("wallet_page"))
        _execute_vps_renewal(c, server_id, months)
        conn.commit()
        conn.close()
        return redirect(request.referrer or url_for("dashboard"))

    receipt_file = request.files.get("receipt_file")
    ok_file, file_or_err = save_validated_receipt(receipt_file, session["user_id"])
    if not ok_file:
        conn.close()
        return redirect(url_for("wallet_page"))

    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
    title = f"تمدید ماهانه سرور {srv_name} ({months} ماه)"
    payload = json.dumps({"server_id": server_id, "months": months})
    c.execute(
        """INSERT INTO payment_requests (
            user_id, username, request_type, title, amount_toman, receipt_filename,
            tracking_note, payload_json, status, created_at
        ) VALUES (?, ?, 'renew_vps', ?, ?, ?, ?, ?, 'pending', ?)""",
        (session["user_id"], session.get("username", "user"), title, total_cost, file_or_err, tracking_note, payload, now_str),
    )
    req_id = c.lastrowid
    conn.commit()
    conn.close()
    notify_admin_new_receipt(req_id, session.get("username", "user"), title, total_cost, tracking_note, file_or_err)
    return redirect(url_for("dashboard"))


@app.route("/os_templates", methods=["GET", "POST"])
@perm_required("esxi_hosts")
def os_templates_page():
    conn = get_db_connection()
    c = conn.cursor()
    msg = None
    if request.method == "POST":
        action = request.form.get("action", "add")
        if action == "add":
            name = request.form.get("name", "").strip()
            code_val = re.sub(r"[^a-zA-Z0-9_-]", "", request.form.get("code", "").strip().lower())
            vmdk_path = request.form.get("vmdk_path", "").strip()
            os_family = request.form.get("os_family", "ubuntu").strip()
            if name and code_val and vmdk_path:
                c.execute(
                    "INSERT OR REPLACE INTO os_templates (name, code, vmdk_path, os_family, active) VALUES (?, ?, ?, ?, 1)",
                    (name, code_val, vmdk_path, os_family),
                )
                conn.commit()
                msg = f"تمپلیت سیستم‌عامل «{name}» ذخیره شد."
        elif action == "toggle":
            tid = int(request.form.get("template_id", 0) or 0)
            c.execute("UPDATE os_templates SET active = CASE WHEN active=1 THEN 0 ELSE 1 END WHERE id=?", (tid,))
            conn.commit()
        elif action == "delete":
            tid = int(request.form.get("template_id", 0) or 0)
            c.execute("DELETE FROM os_templates WHERE id=?", (tid,))
            conn.commit()

    c.execute("SELECT id, name, code, vmdk_path, os_family, active FROM os_templates ORDER BY id ASC")
    templates_list = [
        {"id": r[0], "name": r[1], "code": r[2], "vmdk_path": r[3], "os_family": r[4], "active": bool(r[5])}
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("os_templates.html", os_templates=templates_list, message=msg)


@app.route("/tickets", methods=["GET", "POST"])
@login_required
def tickets_page():
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = None

    if request.method == "POST":
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()
        department = request.form.get("department", "technical").strip()
        if department not in DEPT_LABELS:
            department = "technical"
        priority = request.form.get("priority", "medium").strip()
        if priority not in PRIORITY_LABELS:
            priority = "medium"
        raw_srv = request.form.get("server_id", "").strip()
        server_id = int(raw_srv) if raw_srv.isdigit() else None

        attach_file = request.files.get("attachment_file")
        attach_name = None
        if attach_file and attach_file.filename:
            ok_f, res_f = save_validated_receipt(attach_file, session["user_id"])
            if ok_f:
                attach_name = res_f

        target_uid_raw = request.form.get("target_user_id", "").strip()
        is_staff_sender = current_user_has_perm("tickets_reply") and target_uid_raw.isdigit() and int(target_uid_raw) != session["user_id"]

        captcha_in = request.form.get("captcha_code", "")
        hp_val = request.form.get("website_hp", "")
        ok_cap, cap_err = verify_captcha("ticket", captcha_in, hp_val)
        tkt_rate_key = f"tkt:{session['user_id']}:{get_client_ip() or 'na'}"
        if not ok_cap:
            error_msg = cap_err
        elif not is_staff_sender and not _check_form_rate_limit(tkt_rate_key, max_hits=5, window_sec=600.0):
            error_msg = "تعداد تیکت‌های ثبت‌شده شما در ۱۰ دقیقه اخیر بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید."
        elif contains_malicious_payload(subject, message):
            record_attack_strike(get_client_ip(), source="ticket_create", immediate=True)
            error_msg = "⛔ عنوان یا متن تیکت حاوی کد یا اسکریپت غیرمجاز است و ثبت نشد."
        elif subject and message:
            now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
            if is_staff_sender:
                target_uid = int(target_uid_raw)
                c.execute("SELECT id, username, telegram_chat_id FROM users WHERE id=?", (target_uid,))
                tu = c.fetchone()
                t_uid = tu[0] if tu else target_uid
                t_uname = tu[1] if tu else f"user_{target_uid}"
                t_tg = tu[2] if tu else ""
                sender_badge = request.form.get("sender_badge", DEPT_LABELS.get(department, "پشتیبانی آیرون کور کلود")).strip()
                c.execute(
                    """INSERT INTO web_tickets (
                        user_id, username, subject, message, admin_reply, status, department, priority, server_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'answered', ?, ?, ?, ?, ?)""",
                    (t_uid, t_uname, subject, message, message, department, priority, server_id, now_iso, now_iso),
                )
                tid = c.lastrowid
                c.execute(
                    """INSERT INTO ticket_messages (
                        ticket_id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at
                    ) VALUES (?, 'admin', ?, ?, ?, ?, ?)""",
                    (tid, session.get("username", "admin"), sender_badge, message, attach_name, now_iso),
                )
                conn.commit()
                conn.close()
                if t_tg:
                    tg_api_request(
                        "sendMessage",
                        data={
                            "chat_id": t_tg,
                            "text": (
                                f"📩 *تیکت جدید #{tid} از طرف {sender_badge}*\n\n"
                                f"📌 *موضوع:* {subject}\n"
                                f"💬 *پیام:* {message}"
                            ),
                            "parse_mode": "Markdown",
                        },
                    )
                return redirect(url_for("ticket_detail_page", ticket_id=tid))

            c.execute(
                """INSERT INTO web_tickets (
                    user_id, username, subject, message, status, department, priority, server_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)""",
                (session["user_id"], session.get("username", "User"), subject, message, department, priority, server_id, now_iso, now_iso),
            )
            tid = c.lastrowid
            c.execute(
                """INSERT INTO ticket_messages (
                    ticket_id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at
                ) VALUES (?, 'user', ?, 'مشتری', ?, ?, ?)""",
                (tid, session.get("username", "User"), message, attach_name, now_iso),
            )
            conn.commit()
            conn.close()

            # Notify Admin on Telegram via Proxy
            cfg = get_system_settings()
            if cfg.get("admin_chat_id"):
                tg_api_request(
                    "sendMessage",
                    data={
                        "chat_id": cfg["admin_chat_id"],
                        "text": (
                            f"🎫 *تیکت جدید #{tid} ثبت شد*\n\n"
                            f"👤 *کاربر:* `{session.get('username')}`\n"
                            f"🏢 *واحد:* {DEPT_LABELS.get(department, department)}\n"
                            f"⚡ *اولویت:* {PRIORITY_LABELS.get(priority, priority)}\n"
                            f"📌 *موضوع:* {subject}\n"
                            f"💬 *پیام:* {message[:300]}"
                        ),
                        "parse_mode": "Markdown",
                    },
                )
            return redirect(url_for("ticket_detail_page", ticket_id=tid))

    # Fetch user's servers for the dropdown
    if session.get("role") in ["admin", "owner"]:
        c.execute("SELECT id, name, ip FROM servers ORDER BY id DESC")
    else:
        c.execute(
            "SELECT s.id, s.name, s.ip FROM servers s JOIN user_servers us ON s.id = us.server_id WHERE us.user_id=? ORDER BY s.id DESC",
            (session["user_id"],),
        )
    user_servers = [{"id": r[0], "name": r[1], "ip": r[2]} for r in c.fetchall()]

    if current_user_has_perm("tickets_reply"):
        c.execute(
            """SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status,
                      t.department, t.priority, t.server_id, t.created_at, t.updated_at, s.name, s.ip
               FROM web_tickets t LEFT JOIN servers s ON t.server_id = s.id
               ORDER BY CASE WHEN t.status IN ('open', 'pending') THEN 0 ELSE 1 END ASC, t.id DESC"""
        )
    else:
        c.execute(
            """SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status,
                      t.department, t.priority, t.server_id, t.created_at, t.updated_at, s.name, s.ip
               FROM web_tickets t LEFT JOIN servers s ON t.server_id = s.id
               WHERE t.user_id=? ORDER BY t.id DESC""",
            (session["user_id"],),
        )
    tickets = [
        {
            "id": r[0],
            "user_id": r[1],
            "username": r[2],
            "subject": r[3],
            "message": r[4],
            "admin_reply": r[5],
            "status": r[6],
            "department": r[7] or "technical",
            "dept_label": DEPT_LABELS.get(r[7] or "technical", "پشتیبانی فنی"),
            "priority": r[8] or "medium",
            "prio_label": PRIORITY_LABELS.get(r[8] or "medium", "متوسط"),
            "server_id": r[9],
            "created_at": r[10],
            "updated_at": r[11] or r[10],
            "server_name": r[12],
            "server_ip": r[13],
        }
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("tickets.html", tickets=tickets, user_servers=user_servers, error_msg=error_msg)


@app.route("/admin_tickets", methods=["GET", "POST"])
@perm_required("tickets_reply")
def admin_tickets_page():
    conn = get_db_connection()
    c = conn.cursor()
    flash_msg = request.args.get("msg")

    # Allow Admin / Sales / Support to open a new ticket directly to any customer
    if request.method == "POST":
        action = request.form.get("action", "create_to_user")
        if action == "create_to_user":
            target_user_id = int(request.form.get("user_id", 0) or 0)
            subject = request.form.get("subject", "").strip()
            message = request.form.get("message", "").strip()
            department = request.form.get("department", "sales").strip()
            priority = request.form.get("priority", "high").strip()
            sender_badge = request.form.get("sender_badge", "واحد فروش و پشتیبانی آیرون کور کلود").strip()

            c.execute("SELECT id, username, telegram_chat_id FROM users WHERE id=?", (target_user_id,))
            u_row = c.fetchone()
            if u_row and subject and message:
                now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                c.execute(
                    """INSERT INTO web_tickets (
                        user_id, username, subject, message, admin_reply, status, department, priority, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'answered', ?, ?, ?, ?)""",
                    (u_row[0], u_row[1], subject, message, message, department, priority, now_iso, now_iso),
                )
                tid = c.lastrowid
                c.execute(
                    """INSERT INTO ticket_messages (
                        ticket_id, sender_role, sender_name, sender_badge, message, created_at
                    ) VALUES (?, 'admin', ?, ?, ?, ?)""",
                    (tid, session.get("username", "admin"), sender_badge, message, now_iso),
                )
                conn.commit()
                if u_row[2]:
                    tg_api_request(
                        "sendMessage",
                        data={
                            "chat_id": u_row[2],
                            "text": (
                                f"📩 *تیکت جدید #{tid} از طرف {sender_badge}*\n\n"
                                f"📌 *موضوع:* {subject}\n"
                                f"💬 *پیام:* {message}"
                            ),
                            "parse_mode": "Markdown",
                        },
                    )
                conn.close()
                return redirect(url_for("ticket_detail_page", ticket_id=tid))

    # Filters
    f_status = request.args.get("status", "all").strip()
    f_dept = request.args.get("dept", "all").strip()
    f_prio = request.args.get("priority", "all").strip()
    search_q = request.args.get("q", "").strip()

    # KPI Counts
    c.execute("SELECT COUNT(*) FROM web_tickets")
    total_count = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM web_tickets WHERE status IN ('open', 'pending')")
    open_count = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM web_tickets WHERE department='technical'")
    tech_count = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM web_tickets WHERE department IN ('sales', 'billing')")
    sales_billing_count = c.fetchone()[0] or 0

    query = """SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status,
                      t.department, t.priority, t.server_id, t.internal_note, t.created_at, t.updated_at,
                      s.name, s.ip, u.wallet_balance
               FROM web_tickets t
               LEFT JOIN servers s ON t.server_id = s.id
               LEFT JOIN users u ON t.user_id = u.id
               WHERE 1=1"""
    params = []
    if f_status != "all":
        query += " AND t.status=?"
        params.append(f_status)
    if f_dept != "all":
        query += " AND t.department=?"
        params.append(f_dept)
    if f_prio != "all":
        query += " AND t.priority=?"
        params.append(f_prio)
    if search_q:
        query += " AND (t.username LIKE ? OR t.subject LIKE ? OR CAST(t.id AS TEXT) LIKE ? OR s.ip LIKE ?)"
        like_q = f"%{search_q}%"
        params.extend([like_q, like_q, like_q, like_q])

    query += " ORDER BY CASE WHEN t.status IN ('open', 'pending') THEN 0 WHEN t.status='answered' THEN 1 ELSE 2 END ASC, t.id DESC"
    c.execute(query, params)
    tickets = [
        {
            "id": r[0],
            "user_id": r[1],
            "username": r[2],
            "subject": r[3],
            "message": r[4],
            "admin_reply": r[5],
            "status": r[6],
            "department": r[7] or "technical",
            "dept_label": DEPT_LABELS.get(r[7] or "technical", "پشتیبانی فنی"),
            "priority": r[8] or "medium",
            "prio_label": PRIORITY_LABELS.get(r[8] or "medium", "متوسط"),
            "server_id": r[9],
            "internal_note": r[10] or "",
            "created_at": r[11],
            "updated_at": r[12] or r[11],
            "server_name": r[13],
            "server_ip": r[14],
            "user_wallet": r[15] or 0,
        }
        for r in c.fetchall()
    ]

    c.execute("SELECT id, username, COALESCE(wallet_balance, 0) FROM users WHERE role != 'owner' ORDER BY username ASC")
    all_users = [{"id": r[0], "username": r[1], "wallet": r[2]} for r in c.fetchall()]
    conn.close()

    return render_template(
        "admin_tickets.html",
        tickets=tickets,
        all_users=all_users,
        total_count=total_count,
        open_count=open_count,
        tech_count=tech_count,
        sales_billing_count=sales_billing_count,
        f_status=f_status,
        f_dept=f_dept,
        f_prio=f_prio,
        search_q=search_q,
        flash_msg=flash_msg,
    )


@app.route("/tickets/<int:ticket_id>", methods=["GET", "POST"])
@login_required
def ticket_detail_page(ticket_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status,
                  t.department, t.priority, t.server_id, t.internal_note, t.created_at, t.updated_at,
                  s.name, s.ip
           FROM web_tickets t LEFT JOIN servers s ON t.server_id = s.id
           WHERE t.id=?""",
        (ticket_id,),
    )
    row = c.fetchone()
    if not row:
        conn.close()
        return redirect(url_for("tickets_page"))

    is_staff = current_user_has_perm("tickets_reply")
    if not is_staff and row[1] != session["user_id"]:
        conn.close()
        return "Forbidden", 403

    ticket = {
        "id": row[0],
        "user_id": row[1],
        "username": row[2],
        "subject": row[3],
        "message": row[4],
        "admin_reply": row[5],
        "status": row[6],
        "department": row[7] or "technical",
        "dept_label": DEPT_LABELS.get(row[7] or "technical", "پشتیبانی فنی"),
        "priority": row[8] or "medium",
        "prio_label": PRIORITY_LABELS.get(row[8] or "medium", "متوسط"),
        "server_id": row[9],
        "internal_note": row[10] or "",
        "created_at": row[11],
        "updated_at": row[12] or row[11],
        "server_name": row[13],
        "server_ip": row[14],
    }

    if request.method == "POST":
        form_action = request.form.get("form_action", "reply")
        now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")

        if form_action == "update_meta" and is_staff:
            new_dept = request.form.get("department", ticket["department"]).strip()
            new_prio = request.form.get("priority", ticket["priority"]).strip()
            new_status = request.form.get("status", ticket["status"]).strip()
            internal_note = request.form.get("internal_note", "").strip()
            c.execute(
                "UPDATE web_tickets SET department=?, priority=?, status=?, internal_note=?, updated_at=? WHERE id=?",
                (new_dept, new_prio, new_status, internal_note, now_iso, ticket_id),
            )
            conn.commit()
            conn.close()
            return redirect(url_for("ticket_detail_page", ticket_id=ticket_id))

        elif form_action == "close_ticket":
            c.execute("UPDATE web_tickets SET status='closed', updated_at=? WHERE id=?", (now_iso, ticket_id))
            conn.commit()
            conn.close()
            return redirect(url_for("ticket_detail_page", ticket_id=ticket_id))

        elif form_action == "reopen_ticket":
            c.execute("UPDATE web_tickets SET status='open', updated_at=? WHERE id=?", (now_iso, ticket_id))
            conn.commit()
            conn.close()
            return redirect(url_for("ticket_detail_page", ticket_id=ticket_id))

        elif form_action == "reply":
            msg_text = request.form.get("message", "").strip()
            attach_file = request.files.get("attachment_file")
            attach_name = None
            if attach_file and attach_file.filename:
                ok_f, res_f = save_validated_receipt(attach_file, session["user_id"])
                if ok_f:
                    attach_name = res_f

            if msg_text and not is_staff and contains_malicious_payload(msg_text):
                record_attack_strike(get_client_ip(), source="ticket_reply", immediate=True)
                conn.close()
                return redirect(url_for("ticket_detail_page", ticket_id=ticket_id, err="xss"))
            if msg_text:
                if is_staff:
                    sender_role = "admin"
                    sender_badge = request.form.get("sender_badge", "پشتیبانی فنی آیرون کور کلود").strip()
                    next_status = request.form.get("next_status", "answered").strip()
                    c.execute(
                        "UPDATE web_tickets SET admin_reply=?, status=?, updated_at=? WHERE id=?",
                        (msg_text, next_status, now_iso, ticket_id),
                    )
                else:
                    sender_role = "user"
                    sender_badge = "مشتری"
                    c.execute(
                        "UPDATE web_tickets SET status='open', updated_at=? WHERE id=?",
                        (now_iso, ticket_id),
                    )

                c.execute(
                    """INSERT INTO ticket_messages (
                        ticket_id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (ticket_id, sender_role, session.get("username", "User"), sender_badge, msg_text, attach_name, now_iso),
                )
                conn.commit()

                # Send Telegram notification to the other party via SOCKS5 proxy
                if is_staff:
                    c.execute("SELECT telegram_chat_id FROM users WHERE id=?", (ticket["user_id"],))
                    ur = c.fetchone()
                    if ur and ur[0]:
                        tg_api_request(
                            "sendMessage",
                            data={
                                "chat_id": ur[0],
                                "text": (
                                    f"💬 *پاسخ جدید به تیکت #{ticket_id} ({ticket['subject']})*\n"
                                    f"👨‍💻 *پاسخ‌دهنده:* {sender_badge}\n\n"
                                    f"{msg_text}"
                                ),
                                "parse_mode": "Markdown",
                            },
                        )
                else:
                    cfg = get_system_settings()
                    if cfg.get("admin_chat_id"):
                        tg_api_request(
                            "sendMessage",
                            data={
                                "chat_id": cfg["admin_chat_id"],
                                "text": (
                                    f"📩 *پاسخ جدید مشتری در تیکت #{ticket_id}*\n"
                                    f"👤 *کاربر:* `{ticket['username']}`\n"
                                    f"📌 *موضوع:* {ticket['subject']}\n\n"
                                    f"{msg_text[:300]}"
                                ),
                                "parse_mode": "Markdown",
                            },
                        )
            conn.close()
            return redirect(url_for("ticket_detail_page", ticket_id=ticket_id))

    # Load all messages in thread (if legacy ticket has no rows in ticket_messages yet, synthesize initial messages)
    c.execute(
        "SELECT id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at "
        "FROM ticket_messages WHERE ticket_id=? ORDER BY id ASC",
        (ticket_id,),
    )
    msg_rows = c.fetchall()
    messages = [
        {
            "id": m[0],
            "sender_role": m[1],
            "sender_name": m[2],
            "sender_badge": m[3] or ("پشتیبانی" if m[1] == "admin" else "مشتری"),
            "message": m[4],
            "attachment_filename": m[5],
            "created_at": m[6],
        }
        for m in msg_rows
    ]
    if not messages:
        messages.append(
            {
                "id": 0,
                "sender_role": "user",
                "sender_name": ticket["username"],
                "sender_badge": "مشتری",
                "message": ticket["message"],
                "attachment_filename": None,
                "created_at": ticket["created_at"],
            }
        )
        if ticket["admin_reply"]:
            messages.append(
                {
                    "id": 0,
                    "sender_role": "admin",
                    "sender_name": "Admin",
                    "sender_badge": "پشتیبانی آیرون کور کلود",
                    "message": ticket["admin_reply"],
                    "attachment_filename": None,
                    "created_at": ticket["updated_at"],
                }
            )

    # Load 360-degree Customer CRM context for Admin / Support / Sales
    customer_crm = None
    if is_staff:
        c.execute("SELECT id, username, role, telegram_chat_id, active, COALESCE(wallet_balance, 0) FROM users WHERE id=?", (ticket["user_id"],))
        u_info = c.fetchone()
        c.execute(
            """SELECT s.id, s.name, s.ip, s.plan_name, s.traffic_usage, s.traffic_limit, s.active, s.is_suspended
               FROM servers s JOIN user_servers us ON s.id = us.server_id WHERE us.user_id=? ORDER BY s.id DESC""",
            (ticket["user_id"],),
        )
        c_servers = [
            {
                "id": sr[0],
                "name": sr[1],
                "ip": sr[2],
                "plan_name": sr[3] or "VPS",
                "usage": sr[4] or 0.0,
                "limit": sr[5] or 0.0,
                "active": bool(sr[6]),
                "is_suspended": bool(sr[7]),
            }
            for sr in c.fetchall()
        ]
        c.execute(
            "SELECT id, title, amount_toman, status, created_at FROM payment_requests WHERE user_id=? ORDER BY id DESC LIMIT 5",
            (ticket["user_id"],),
        )
        c_payments = [
            {"id": pr[0], "title": pr[1], "amount": pr[2], "status": pr[3], "created_at": pr[4]}
            for pr in c.fetchall()
        ]
        customer_crm = {
            "user_id": u_info[0] if u_info else ticket["user_id"],
            "username": u_info[1] if u_info else ticket["username"],
            "telegram_chat_id": u_info[3] if u_info else "",
            "active": bool(u_info[4]) if u_info else True,
            "wallet_balance": u_info[5] if u_info else 0,
            "servers": c_servers,
            "payments": c_payments,
        }

    conn.close()
    return render_template(
        "ticket_detail.html",
        ticket=ticket,
        messages=messages,
        is_staff=is_staff,
        customer_crm=customer_crm,
    )


@app.route("/tickets/<int:ticket_id>/reply", methods=["POST"])
@perm_required("tickets_reply")
def reply_web_ticket(ticket_id):
    reply_text = request.form.get("admin_reply", "").strip()
    sender_badge = request.form.get("sender_badge", "پشتیبانی آیرون کور کلود").strip()
    conn = get_db_connection()
    c = conn.cursor()
    if reply_text:
        now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
        c.execute("UPDATE web_tickets SET admin_reply=?, status='answered', updated_at=? WHERE id=?", (reply_text, now_iso, ticket_id))
        c.execute(
            """INSERT INTO ticket_messages (
                ticket_id, sender_role, sender_name, sender_badge, message, created_at
            ) VALUES (?, 'admin', ?, ?, ?, ?)""",
            (ticket_id, session.get("username", "admin"), sender_badge, reply_text, now_iso),
        )
        conn.commit()
    conn.close()
    return redirect(request.referrer or url_for("admin_tickets_page"))


@app.route("/admin_tickets/<int:ticket_id>/delete", methods=["POST"])
@perm_required("tickets_reply")
def delete_web_ticket(ticket_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM ticket_messages WHERE ticket_id=?", (ticket_id,))
    c.execute("DELETE FROM web_tickets WHERE id=?", (ticket_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin_tickets_page", msg=f"تیکت #{ticket_id} حذف شد."))


@app.route("/manage_plans", methods=["GET", "POST"])
@perm_required("plans_manage")
def manage_plans_page():
    conn = get_db_connection()
    c = conn.cursor()
    upgrade_msg = None
    if request.method == "POST":
        if request.form.get("form_type") == "upgrade_tariffs":
            for k in (
                "upgrade_cpu_price", "upgrade_ram_price", "upgrade_disk_price",
                "traffic_tb_price", "extra_ip_price",
                "upgrade_cpu_promo_price", "upgrade_ram_promo_price", "upgrade_disk_promo_price",
                "traffic_tb_promo_price", "extra_ip_promo_price", "addon_promo_label",
                "max_cpu_pool", "max_ram_gb_pool", "max_disk_gb_pool",
            ):
                if k in request.form:
                    set_system_setting(k, request.form.get(k, "").strip())
            set_system_setting("addon_promo_active", "1" if request.form.get("addon_promo_active") == "1" else "0")
            upgrade_msg = "تعرفه‌های ارتقا، ترافیک، آی‌پی و تخفیف‌های مناسبتی با موفقیت ذخیره شد."
        elif request.form.get("form_type") == "toggle_all_promo":
            set_state = 1 if request.form.get("promo_state") == "1" else 0
            c.execute("UPDATE vps_plans SET promo_active=?", (set_state,))
            conn.commit()
            upgrade_msg = "✅ تخفیف مناسبتی برای همه پلن‌ها فعال شد." if set_state else "تخفیف مناسبتی برای همه پلن‌ها غیرفعال شد."
        else:
            plan_id = request.form.get("plan_id")
            name_fa = request.form.get("name_fa", "").strip()
            cpus = int(request.form.get("cpus", 1) or 1)
            ram_gb = int(request.form.get("ram_gb", 2) or 2)
            disk_gb = int(request.form.get("disk_gb", 20) or 20)
            traffic_gib = float(request.form.get("traffic_gib", 1000) or 1000)
            price_toman = int(request.form.get("price_toman", 1190000) or 1190000)
            promo_raw = (request.form.get("promo_price_toman") or "").strip()
            promo_price = int(promo_raw) if promo_raw.isdigit() and int(promo_raw) > 0 else None
            promo_label = (request.form.get("promo_label") or "تخفیف بلک فرایدی").strip()
            promo_active = 1 if request.form.get("promo_active") == "1" else 0
            if plan_id:
                c.execute(
                    "UPDATE vps_plans SET name_fa=?, cpus=?, ram_gb=?, disk_gb=?, traffic_gib=?, price_toman=?, promo_price_toman=?, promo_label=?, promo_active=? WHERE id=?",
                    (name_fa, cpus, ram_gb, disk_gb, traffic_gib, price_toman, promo_price, promo_label, promo_active, int(plan_id)),
                )
                conn.commit()
                upgrade_msg = f"تغییرات پلن {name_fa} ذخیره شد."
    c.execute(
        "SELECT id, code, name_fa, name_en, cpus, ram_gb, disk_gb, traffic_gib, price_toman, badge, active, "
        "promo_price_toman, COALESCE(promo_label, 'تخفیف بلک فرایدی'), COALESCE(promo_active, 0) "
        "FROM vps_plans ORDER BY price_toman ASC"
    )
    plans = [
        {
            "id": r[0], "code": r[1], "name_fa": r[2], "name_en": r[3],
            "cpus": r[4], "ram_gb": r[5], "disk_gb": r[6], "traffic_gib": r[7],
            "price_toman": r[8], "badge": r[9], "active": bool(r[10]),
            "promo_price_toman": r[11], "promo_label": r[12] or "تخفیف بلک فرایدی", "promo_active": bool(r[13]),
        }
        for r in c.fetchall()
    ]
    conn.close()
    settings = get_system_settings()
    pool = get_available_hardware_pool()
    return render_template("manage_plans.html", plans=plans, settings=settings, pool=pool, upgrade_msg=upgrade_msg)


@app.route("/admin_payments")
@perm_required("payments_manage")
def admin_payments_page():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT id, user_id, username, request_type, title, amount_toman, receipt_filename,
                  tracking_note, status, reject_reason, decided_by, decided_at, fulfillment_note, created_at
           FROM payment_requests
           ORDER BY CASE WHEN status='pending' THEN 0 ELSE 1 END ASC, id DESC"""
    )
    requests_list = [
        {
            "id": r[0],
            "user_id": r[1],
            "username": r[2],
            "request_type": r[3],
            "title": r[4],
            "amount_toman": r[5],
            "receipt_filename": r[6],
            "tracking_note": r[7],
            "status": r[8],
            "reject_reason": r[9],
            "decided_by": r[10],
            "decided_at": r[11],
            "fulfillment_note": r[12],
            "created_at": r[13],
        }
        for r in c.fetchall()
    ]
    conn.close()
    flash_msg = request.args.get("msg")
    flash_err = request.args.get("err")
    return render_template("admin_payments.html", payment_requests=requests_list, flash_msg=flash_msg, flash_err=flash_err)


@app.route("/admin_payments/<int:req_id>/decide", methods=["POST"])
@perm_required("payments_manage")
def admin_decide_payment(req_id):
    action = request.form.get("action", "").strip()
    reject_reason = request.form.get("reject_reason", "").strip()
    actor = f"پنل مدیریت ({session.get('username', 'admin')})"
    ok, message = decide_payment_request(req_id, action, actor, reject_reason=reject_reason)
    if ok:
        return redirect(url_for("admin_payments_page", msg=message))
    return redirect(url_for("admin_payments_page", err=message))




def setup_domain_nginx_ssl(domain: str, ssl_email: str = "") -> tuple[bool, str]:
    """Configures Nginx Reverse Proxy on port 80/443 (no port in URL) and obtains Let's Encrypt SSL via Certbot."""
    domain = (domain or "").strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].split(":")[0].strip()
    if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", domain):
        return False, "فرمت دامنه وارد شده معتبر نیست (مثال صحیح: panel.example.com)."

    ssl_email = (ssl_email or "").strip()
    if not ssl_email or "@" not in ssl_email:
        ssl_email = f"admin@{domain}"

    panel_port = int(os.getenv("PORT", "5000"))
    logs = []

    try:
        # 1. Ensure nginx & certbot are installed
        if not shutil.which("nginx") or not shutil.which("certbot"):
            if shutil.which("apt-get"):
                inst = subprocess.run(
                    ["bash", "-lc", "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx certbot python3-certbot-nginx"],
                    capture_output=True, text=True, timeout=180
                )
                logs.append(inst.stdout + inst.stderr)
            elif shutil.which("dnf") or shutil.which("yum"):
                pm = "dnf" if shutil.which("dnf") else "yum"
                inst = subprocess.run(
                    ["bash", "-lc", f"{pm} install -y -q nginx certbot python3-certbot-nginx"],
                    capture_output=True, text=True, timeout=180
                )
                logs.append(inst.stdout + inst.stderr)

        if not shutil.which("nginx"):
            return False, "وب‌سرور Nginx روی سرور نصب نشد. لطفاً به صورت دستی nginx و certbot را نصب کنید."

        # 2. Write Nginx Reverse Proxy config
        nginx_conf = f"""server {{
    listen 80;
    listen [::]:80;
    server_name {domain};

    client_max_body_size 50M;

    location / {{
        proxy_pass http://127.0.0.1:{panel_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_connect_timeout 60s;
    }}
}}
"""
        sites_avail = Path("/etc/nginx/sites-available")
        sites_enabled = Path("/etc/nginx/sites-enabled")
        if sites_avail.exists() and sites_enabled.exists():
            conf_file = sites_avail / "cloudcube.conf"
            conf_file.write_text(nginx_conf, encoding="utf-8")
            link_file = sites_enabled / "cloudcube.conf"
            if link_file.exists() or link_file.is_symlink():
                link_file.unlink()
            link_file.symlink_to(conf_file)
        else:
            conf_file = Path("/etc/nginx/conf.d/cloudcube.conf")
            conf_file.write_text(nginx_conf, encoding="utf-8")

        # 3. Test & reload Nginx
        test_res = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=20)
        logs.append(test_res.stdout + test_res.stderr)
        if test_res.returncode != 0:
            set_system_setting("panel_domain", domain)
            set_system_setting("panel_ssl_email", ssl_email)
            set_system_setting("panel_ssl_status", "خطا در کانفیگ Nginx")
            set_system_setting("panel_ssl_log", "\n".join(logs)[-3000:])
            return False, f"خطا در تست پیکربندی Nginx: {test_res.stderr.strip()}"

        subprocess.run(["bash", "-lc", "systemctl enable nginx >/dev/null 2>&1 || true; systemctl reload nginx || systemctl restart nginx"], capture_output=True, text=True, timeout=25)

        if shutil.which("ufw"):
            subprocess.run(["bash", "-lc", "ufw allow 80/tcp >/dev/null 2>&1; ufw allow 443/tcp >/dev/null 2>&1 || true"], capture_output=True, text=True, timeout=15)

        # 4. Run Certbot for automatic SSL + HTTPS redirect
        cert_cmd = [
            "certbot", "--nginx",
            "-d", domain,
            "--non-interactive",
            "--agree-tos",
            "--email", ssl_email,
            "--redirect",
        ]
        cert_res = subprocess.run(cert_cmd, capture_output=True, text=True, timeout=120)
        logs.append(cert_res.stdout + cert_res.stderr)

        set_system_setting("panel_domain", domain)
        set_system_setting("panel_ssl_email", ssl_email)
        set_system_setting("panel_ssl_log", "\n".join(logs)[-3500:])

        if cert_res.returncode == 0:
            set_system_setting("panel_ssl_status", f"فعال (HTTPS روی {domain})")
            return True, f"✅ دامنه {domain} با موفقیت روی ریورس‌پروکسی Nginx تنظیم شد و گواهی SSL خودکار فعال گردید! اکنون می‌توانید بدون وارد کردن پورت از آدرس https://{domain} وارد پنل شوید."
        else:
            set_system_setting("panel_ssl_status", "Nginx فعال (دریافت SSL ناموفق — DNS را بررسی کنید)")
            err_tail = (cert_res.stderr or cert_res.stdout or "خطای نامشخص").strip()[-400:]
            return False, f"ریورس‌پروکسی Nginx برای {domain} تنظیم شد، اما دریافت گواهی SSL با خطا مواجه شد (مطمئن شوید رکورد A دامنه به IP سرور متصل است): {err_tail}"
    except Exception as ex:
        set_system_setting("panel_ssl_status", "خطا در اجرا")
        set_system_setting("panel_ssl_log", str(ex))
        return False, f"خطا در پیکربندی دامنه و SSL: {ex}"



_BANNED_IP_LOCK = threading.Lock()
_BANNED_IP_CACHE = set()
_BANNED_IP_LOADED = False
_LIVE_CHAT_RATE_LOCK = threading.Lock()
_LIVE_CHAT_RATE_WINDOW = {}

_SCANNER_PROBE_RE = re.compile(
    r"(?:"
    r"<\s*/?\s*(?:script|iframe|object|embed|applet|form|meta|link|style|svg|math)\b"
    r"|\bon(?:error|load|click|mouseover|mouseenter|focus|blur|input|change|submit|toggle|animationstart)\s*="
    r"|javascript\s*:|vbscript\s*:|data\s*:\s*text/html"
    r"|\b(?:document\.cookie|window\.location|eval\s*\(|alert\s*\(|prompt\s*\(|confirm\s*\()"
    r"""|'\s*or\s*'1'\s*=\s*'1|'\s*or\s*1\s*=\s*1|"\s*or\s*"1"\s*=\s*"1"""
    r"|\bunion\s+(?:all\s+)?select\b|\b(?:sleep|benchmark)\s*\(|\binformation_schema\b|\bsqlite_master\b"
    r"|\{\{.*?(?:7\s*\*\s*7|config|self|__class__|__mro__|__subclasses__|__globals__).*?\}\}"
    r"|\$\{\s*7\s*\*\s*7\s*\}|<%=\s*7\s*\*\s*7\s*%>|\.\./\.\./"
    r")",
    re.IGNORECASE | re.DOTALL,
)

_ATTACK_STRIKE_LOCK = threading.Lock()
_ATTACK_STRIKES = {}

_RESERVED_USERNAME_ROOTS = {
    "admin", "administrator", "marmmr", "root", "owner", "superuser", "supervisor",
    "support", "staff", "sales", "billing", "manager", "mod", "moderator",
    "system", "sysadmin", "security", "webmaster", "hostmaster", "postmaster",
    "operator", "official", "ironcore", "cloudcube", "xmonitor", "helpdesk",
    "noreply", "superuser", "panel", "server", "master", "ceo", "founder",
}
_LEET_TRANS = str.maketrans("013457@$", "oieastas")
_USERNAME_VALID_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9._-]{2,31}$")


def validate_public_username(username: str) -> tuple[bool, str]:
    """Blocks invalid, reserved, or lookalike usernames (admin, marmmr, root, ADM1N, etc.)."""
    u = (username or "").strip()
    if not _USERNAME_VALID_RE.match(u):
        return False, "نام کاربری باید با حرف انگلیسی شروع شود و فقط شامل حروف انگلیسی، عدد، نقطه، خط تیره یا آندرلاین (۳ تا ۳۲ کاراکتر) باشد."
    u_low = u.lower()
    u_norm = re.sub(r"[^a-z]", "", u_low.translate(_LEET_TRANS))
    for bad in _RESERVED_USERNAME_ROOTS:
        if u_low == bad or u_norm == bad or bad in u_norm:
            return False, "این نام کاربری جزو نام‌های رزرو شده و سیستمی است و امکان ثبت آن وجود ندارد."
    return True, "OK"


def contains_malicious_payload(*texts) -> bool:
    for t in texts:
        if t and _SCANNER_PROBE_RE.search(str(t)):
            return True
    return False


def record_attack_strike(ip_str: str, source: str = "WAF", immediate: bool = False) -> bool:
    """Records an attack strike for an IP; auto-bans immediately on high-confidence hits or after 2 strikes in 10m."""
    if not ip_str:
        return False
    now_ts = time.time()
    auto_ban = bool(immediate)
    if not auto_ban:
        with _ATTACK_STRIKE_LOCK:
            hist = [t for t in _ATTACK_STRIKES.get(ip_str, []) if now_ts - t < 600.0]
            hist.append(now_ts)
            _ATTACK_STRIKES[ip_str] = hist
            if len(hist) >= 2:
                auto_ban = True
                _ATTACK_STRIKES.pop(ip_str, None)
    if auto_ban:
        logging.warning(f"Auto-banning attacker IP={ip_str} triggered by {source}")
        ok_b, b_msg = ban_ip_on_server(ip_str, reason=f"بن خودکار سیستم ضدنفوذ ({source})", banned_by="Auto-WAF")
        if ok_b:
            try:
                cfg_w = get_system_settings()
                if cfg_w.get("admin_chat_id"):
                    tg_api_request(
                        "sendMessage",
                        data={
                            "chat_id": cfg_w["admin_chat_id"],
                            "text": (
                                f"🛡️ *مسدودسازی خودکار مهاجم (Auto-WAF)*\n\n"
                                f"🌐 *IP:* `{ip_str}`\n"
                                f"📍 *بخش:* `{source}`\n"
                                f"📌 *وضعیت:* {b_msg}\n\n"
                                f"برای رفع مسدودیت در صورت نیاز: `/unban {ip_str}`"
                            ),
                            "parse_mode": "Markdown",
                        },
                    )
            except Exception:
                pass
    return auto_ban


def get_client_ip() -> str:
    """Extracts and validates the real client IP address behind reverse proxies."""
    candidates = []
    for hdr in ("CF-Connecting-IP", "X-Real-IP"):
        val = (request.headers.get(hdr) or "").strip()
        if val:
            candidates.append(val)
    xff = (request.headers.get("X-Forwarded-For") or "").strip()
    if xff:
        for part in xff.split(","):
            p = part.strip()
            if p:
                candidates.append(p)
                break
    if request.remote_addr:
        candidates.append(str(request.remote_addr).strip())
    for cand in candidates:
        try:
            return str(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return ""


def _reload_banned_ips_cache():
    global _BANNED_IP_LOADED
    try:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT ip FROM banned_ips")
        rows = c.fetchall()
        conn.close()
        with _BANNED_IP_LOCK:
            _BANNED_IP_CACHE.clear()
            for r in rows:
                if r and r[0]:
                    _BANNED_IP_CACHE.add(str(r[0]).strip())
            _BANNED_IP_LOADED = True
    except Exception:
        pass


def ban_ip_on_server(ip_str: str, reason: str = "", banned_by: str = "Telegram Admin"):
    """Bans an IP in SQLite + in-memory cache + OS firewall (ufw/iptables) on the panel server."""
    raw = (ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return False, "آدرس IP معتبر نیست."
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        return False, f"امکان مسدودسازی آدرس داخلی ({ip_obj}) وجود ندارد."
    clean_ip = str(ip_obj)
    now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """INSERT INTO banned_ips (ip, reason, banned_by, created_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(ip) DO UPDATE SET
               reason=excluded.reason,
               banned_by=excluded.banned_by,
               created_at=excluded.created_at""",
        (clean_ip, (reason or "مسدودشده از طریق چت آنلاین")[:250], (banned_by or "Admin")[:100], now_iso),
    )
    conn.commit()
    conn.close()
    with _BANNED_IP_LOCK:
        _BANNED_IP_CACHE.add(clean_ip)

    fw_notes = []
    # 1. Try UFW if active
    ufw_bin = shutil.which("ufw")
    if ufw_bin:
        try:
            st = subprocess.run([ufw_bin, "status"], capture_output=True, text=True, timeout=5)
            if st.returncode == 0 and "Status: active" in (st.stdout or ""):
                res = subprocess.run(
                    [ufw_bin, "insert", "1", "deny", "from", clean_ip, "to", "any"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                if res.returncode == 0:
                    fw_notes.append("UFW")
        except Exception as e:
            logging.warning(f"UFW ban error for {clean_ip}: {e}")

    # 2. Apply iptables / ip6tables DROP rule directly on server
    ipt_bin = shutil.which("ip6tables" if ip_obj.version == 6 else "iptables")
    if ipt_bin:
        try:
            chk = subprocess.run([ipt_bin, "-C", "INPUT", "-s", clean_ip, "-j", "DROP"], capture_output=True, text=True, timeout=5)
            if chk.returncode != 0:
                ins = subprocess.run([ipt_bin, "-I", "INPUT", "1", "-s", clean_ip, "-j", "DROP"], capture_output=True, text=True, timeout=5)
                if ins.returncode == 0:
                    fw_notes.append(os.path.basename(ipt_bin))
            else:
                fw_notes.append(os.path.basename(ipt_bin))
        except Exception as e:
            logging.warning(f"iptables ban error for {clean_ip}: {e}")

    if fw_notes:
        return True, f"IP `{clean_ip}` هم در پنل (403) و هم در فایروال سرور ({', '.join(fw_notes)}) مسدود شد."
    return True, f"IP `{clean_ip}` در سطح پنل (403) مسدود شد (دسترسی روت برای UFW/iptables یافت نشد)."


def unban_ip_on_server(ip_str: str):
    """Removes an IP ban from SQLite + cache + OS firewall."""
    raw = (ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return False, "آدرس IP معتبر نیست."
    clean_ip = str(ip_obj)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM banned_ips WHERE ip=?", (clean_ip,))
    conn.commit()
    conn.close()
    with _BANNED_IP_LOCK:
        _BANNED_IP_CACHE.discard(clean_ip)

    ufw_bin = shutil.which("ufw")
    if ufw_bin:
        try:
            subprocess.run([ufw_bin, "--force", "delete", "deny", "from", clean_ip, "to", "any"], capture_output=True, text=True, timeout=8)
        except Exception:
            pass
    ipt_bin = shutil.which("ip6tables" if ip_obj.version == 6 else "iptables")
    if ipt_bin:
        try:
            while subprocess.run([ipt_bin, "-D", "INPUT", "-s", clean_ip, "-j", "DROP"], capture_output=True, text=True, timeout=5).returncode == 0:
                pass
        except Exception:
            pass
    return True, f"مسدودیت IP `{clean_ip}` از پنل و فایروال سرور برداشته شد."


@app.before_request
def block_banned_ips():
    if not _BANNED_IP_LOADED:
        _reload_banned_ips_cache()
    client_ip = get_client_ip()
    if client_ip:
        with _BANNED_IP_LOCK:
            if client_ip in _BANNED_IP_CACHE:
                return jsonify({"ok": False, "error": "Access denied."}), 403

    # Same-Origin CSRF guard for authenticated state-changing requests
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and session.get("user_id"):
        req_host = (request.host or "").split(":")[0].lower()
        origin_hdr = (request.headers.get("Origin") or "").strip()
        referer_hdr = (request.headers.get("Referer") or "").strip()
        check_url = origin_hdr or referer_hdr
        if check_url:
            m_host = re.match(r"^https?://([^/:]+)", check_url, re.IGNORECASE)
            if m_host and m_host.group(1).lower() != req_host:
                logging.warning(f"Blocked cross-origin CSRF POST from {check_url} to {req_host} (IP={client_ip})")
                return jsonify({"ok": False, "error": "درخواست بین‌دامنه‌ای (CSRF) مسدود شد."}), 403

    # Global lightweight WAF for query string & non-admin form/JSON probes
    path = request.path or ""
    path_low = path.lower()
    _HONEYPOT_PATHS = (
        "/.env", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin",
        "/pma", "/admin.php", "/config.php", "/shell.php", "/.git/config",
    )
    if any(path_low == hp or path_low.startswith(hp + "/") for hp in _HONEYPOT_PATHS):
        logging.warning(f"Honeypot trap triggered by IP={client_ip} path={path}")
        record_attack_strike(client_ip, source=f"Honeypot:{path}", immediate=True)
        return jsonify({"ok": False, "error": "Access denied."}), 403
    if not path.startswith("/static/"):
        qs = request.query_string.decode("utf-8", errors="ignore")
        if qs and contains_malicious_payload(qs):
            logging.warning(f"WAF blocked malicious query from IP={client_ip} path={path}")
            record_attack_strike(client_ip, source=f"Query:{path}")
            return jsonify({"ok": False, "error": "درخواست غیرمجاز امنیتی مسدود شد."}), 403
        if request.method in ("POST", "PUT", "PATCH") and session.get("role") not in ("admin", "owner"):
            vals = []
            if request.form:
                for k, v in request.form.items():
                    if k not in ("password", "new_password", "confirm_password"):
                        vals.append(v)
            elif request.is_json:
                jdata = request.get_json(silent=True)
                if isinstance(jdata, dict):
                    for k, v in jdata.items():
                        if k not in ("password", "new_password") and isinstance(v, str):
                            vals.append(v)
            if vals and contains_malicious_payload(*vals):
                logging.warning(f"WAF blocked malicious payload from IP={client_ip} path={path}")
                record_attack_strike(client_ip, source=f"POST:{path}")
                if request.is_json or path.startswith("/api/"):
                    return jsonify({"ok": False, "error": "درخواست شما حاوی کد یا اسکریپت غیرمجاز است و مسدود شد."}), 400
                return Response(
                    "<h3>⛔ درخواست شما حاوی کد یا اسکریپت غیرمجاز شناسایی شد و مسدود گردید.</h3>",
                    status=400,
                    mimetype="text/html; charset=utf-8",
                )


@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers.pop("Server", None)
    return response


@app.route("/api/live_chat/send", methods=["POST"])
def api_live_chat_send():
    visitor_ip = get_client_ip()
    if visitor_ip:
        now_ts = time.time()
        with _LIVE_CHAT_RATE_LOCK:
            hist = [t for t in _LIVE_CHAT_RATE_WINDOW.get(visitor_ip, []) if now_ts - t < 60.0]
            if len(hist) >= 12:
                _LIVE_CHAT_RATE_WINDOW[visitor_ip] = hist
                return jsonify({"ok": False, "error": "تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید."}), 429
            hist.append(now_ts)
            _LIVE_CHAT_RATE_WINDOW[visitor_ip] = hist

    data = request.get_json(silent=True) or {}
    msg_text = (data.get("message") or "").strip()
    if not msg_text:
        return jsonify({"ok": False, "error": "متن پیام نمی‌تواند خالی باشد."}), 400
    if len(msg_text) > 2000:
        msg_text = msg_text[:2000]

    token = (data.get("session_token") or "").strip()
    if not token or len(token) > 80:
        token = uuid.uuid4().hex

    user_id = session.get("user_id")
    if user_id:
        v_name = (session.get("full_name") or session.get("username") or "کاربر پنل").strip()
        v_contact = (data.get("visitor_contact") or f"User: {session.get('username', '')}").strip()
    else:
        v_name = (data.get("visitor_name") or "مهمان سایت").strip()[:60]
        v_contact = (data.get("visitor_contact") or "").strip()[:80]

    if contains_malicious_payload(msg_text, v_name, v_contact):
        logging.warning(f"Blocked live chat probe from IP={visitor_ip}: name={v_name!r}")
        record_attack_strike(visitor_ip, source="live_chat", immediate=True)
        return jsonify({"ok": False, "error": "پیام شما حاوی کد یا اسکریپت غیرمجاز است و ارسال نشد."}), 400

    now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, visitor_name, visitor_contact FROM live_chat_sessions WHERE session_token=?", (token,))
    srow = c.fetchone()
    if srow:
        sess_id = srow[0]
        c.execute(
            "UPDATE live_chat_sessions SET updated_at=?, user_id=COALESCE(user_id, ?), visitor_name=?, visitor_contact=COALESCE(NULLIF(?, ''), visitor_contact), visitor_ip=COALESCE(NULLIF(?, ''), visitor_ip) WHERE id=?",
            (now_iso, user_id, v_name, v_contact, visitor_ip, sess_id),
        )
    else:
        c.execute(
            "INSERT INTO live_chat_sessions (session_token, user_id, visitor_name, visitor_contact, visitor_ip, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (token, user_id, v_name, v_contact, visitor_ip, now_iso, now_iso),
        )
        sess_id = c.lastrowid

    c.execute(
        "INSERT INTO live_chat_messages (session_id, sender, sender_name, message_text, created_at) VALUES (?, 'user', ?, ?, ?)",
        (sess_id, v_name, msg_text, now_iso),
    )
    msg_id = c.lastrowid
    conn.commit()

    # Forward message to Telegram Support Group (or fallback to admin_chat_id)
    cfg = get_system_settings()
    target_group = (cfg.get("support_group_chat_id") or "").strip() or (cfg.get("admin_chat_id") or "").strip()
    if target_group:
        tg_text = (
            f"💬 پیام جدید چت آنلاین سایت [#CHAT-{sess_id}]\n"
            f"👤 نام: {v_name}\n"
            f"📱 تماس/شناسه: {v_contact or 'ثبت نشده'}\n"
            f"🌐 IP: {visitor_ip or 'نامشخص'}\n"
            f"───────────────\n"
            f"{msg_text}\n"
            f"───────────────\n"
            f"↩️ برای پاسخ روی پیام Reply کنید | برای مسدودسازی IP با /ban Reply کنید."
        )
        tg_res = tg_api_request("sendMessage", data={"chat_id": target_group, "text": tg_text})
        if tg_res.get("ok") and tg_res.get("result", {}).get("message_id"):
            tg_mid = int(tg_res["result"]["message_id"])
            c.execute("UPDATE live_chat_messages SET tg_message_id=? WHERE id=?", (tg_mid, msg_id))
            conn.commit()

    conn.close()
    return jsonify({
        "ok": True,
        "session_token": token,
        "session_id": sess_id,
        "message": {
            "id": msg_id,
            "sender": "user",
            "sender_name": v_name,
            "message_text": msg_text,
            "created_at": now_iso,
        },
    })


@app.route("/api/live_chat/messages", methods=["GET"])
def api_live_chat_messages():
    token = (request.args.get("token") or "").strip()
    try:
        after_id = int(request.args.get("after_id", 0) or 0)
    except (TypeError, ValueError):
        after_id = 0
    if not token:
        return jsonify({"ok": True, "messages": []})
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM live_chat_sessions WHERE session_token=?", (token,))
    srow = c.fetchone()
    if not srow:
        conn.close()
        return jsonify({"ok": True, "messages": []})
    sess_id = srow[0]
    c.execute(
        "SELECT id, sender, sender_name, message_text, created_at FROM live_chat_messages WHERE session_id=? AND id>? ORDER BY id ASC LIMIT 100",
        (sess_id, after_id),
    )
    rows = c.fetchall()
    conn.close()
    return jsonify({
        "ok": True,
        "messages": [
            {
                "id": r[0],
                "sender": r[1],
                "sender_name": r[2] or ("پشتیبانی آیرون کور کلود" if r[1] == "admin" else "شما"),
                "message_text": r[3],
                "created_at": r[4],
            }
            for r in rows
        ],
    })


DOMAIN_SSL_STATE = {
    "status": "idle",
    "percent": 0,
    "step_text": "",
    "error_simple": "",
    "domain": "",
    "log": "",
}


def _simplify_ssl_error(raw_err: str, domain: str) -> str:
    low = (raw_err or "").lower()
    if "nxdomain" in low or "dns problem" in low or "no valid a records" in low or "could not resolve" in low:
        return f"رکورد DNS (A Record) دامنه {domain} هنوز به آی‌پی این سرور متصل نشده است یا تغییر DNS هنوز منتشر نشده است."
    if "connection refused" in low or "timeout during connect" in low or "firewall" in low:
        return "پورت ۸۰ یا ۴۴۳ روی سرور یا فایروال (UFW / کلودفلر) بسته است و سرور Let's Encrypt نتوانست به دامنه متصل شود."
    if "too many certificates" in low or "rate limit" in low:
        return "محدودیت تعداد درخواست گواهی SSL از Let's Encrypt برای این دامنه موقتاً پر شده است. کمی بعد دوباره تلاش کنید."
    if "unauthorized" in low or "invalid response" in low:
        return f"دامنه {domain} به این سرور اشاره نمی‌کند یا پشت پروکسی/کلودفلر (ابر نارنجی) است؛ ابر کلودفلر را موقتاً خاکستری کنید و دوباره بزنید."
    if "nginx" in low and ("emerg" in low or "syntax" in low or "test failed" in low):
        return "خطا در پیکربندی وب‌سرور Nginx؛ لطفاً لاگ فنی را بررسی کنید."
    return f"دریافت گواهی SSL برای {domain} انجام نشد. لطفاً از اتصال دامنه به IP سرور و باز بودن پورت ۸۰ مطمئن شوید."


def _run_domain_ssl_job(domain: str, ssl_email: str):
    global DOMAIN_SSL_STATE
    logs = []
    panel_port = int(os.getenv("PORT", "5000"))

    def set_prog(pct: int, step: str, status: str = "running", err_simple: str = ""):
        DOMAIN_SSL_STATE.update({
            "status": status,
            "percent": pct,
            "step_text": step,
            "error_simple": err_simple,
            "domain": domain,
            "log": "\n".join(logs)[-3500:],
        })

    try:
        set_prog(15, "در حال بررسی پیش‌نیازها (Nginx و Certbot)...")
        if not shutil.which("nginx") or not shutil.which("certbot"):
            set_prog(24, "در حال به‌روزرسانی مخازن اوبونتو (IPv4 سریع)...")
            if shutil.which("apt-get"):
                apt_opts = "-o Acquire::ForceIPv4=true -o Acquire::http::Timeout=20 -o Acquire::Retries=2"
                upd = subprocess.run(
                    ["bash", "-lc", f"DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get {apt_opts} update -qq"],
                    capture_output=True, text=True, timeout=300
                )
                logs.append(upd.stdout + upd.stderr)
                set_prog(34, "در حال نصب Nginx و Certbot روی اوبونتو (ممکن است ۱ تا ۳ دقیقه طول بکشد)...")
                inst = subprocess.run(
                    ["bash", "-lc", f"DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get {apt_opts} install -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold nginx certbot python3-certbot-nginx"],
                    capture_output=True, text=True, timeout=600
                )
                logs.append(inst.stdout + inst.stderr)
            elif shutil.which("dnf") or shutil.which("yum"):
                pm = "dnf" if shutil.which("dnf") else "yum"
                inst = subprocess.run(
                    ["bash", "-lc", f"{pm} install -y -q nginx certbot python3-certbot-nginx"],
                    capture_output=True, text=True, timeout=180
                )
                logs.append(inst.stdout + inst.stderr)

        if not shutil.which("nginx"):
            set_prog(35, "نصب Nginx ناموفق بود", status="error", err_simple="وب‌سرور Nginx روی سرور نصب نشد. لطفاً دسترسی روت سرور را بررسی کنید.")
            return

        set_prog(50, f"در حال ساخت تنظیمات ریورس‌پروکسی Nginx برای {domain}...")
        nginx_conf = f"""server {{
    listen 80;
    listen [::]:80;
    server_name {domain};

    client_max_body_size 50M;

    location / {{
        proxy_pass http://127.0.0.1:{panel_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_connect_timeout 60s;
    }}
}}
"""
        sites_avail = Path("/etc/nginx/sites-available")
        sites_enabled = Path("/etc/nginx/sites-enabled")
        if sites_avail.exists() and sites_enabled.exists():
            conf_file = sites_avail / "cloudcube.conf"
            conf_file.write_text(nginx_conf, encoding="utf-8")
            link_file = sites_enabled / "cloudcube.conf"
            if link_file.exists() or link_file.is_symlink():
                link_file.unlink()
            link_file.symlink_to(conf_file)
        else:
            conf_file = Path("/etc/nginx/conf.d/cloudcube.conf")
            conf_file.write_text(nginx_conf, encoding="utf-8")

        set_prog(65, "در حال تست کانفیگ Nginx و باز کردن پورت‌های 80 و 443...")
        test_res = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=20)
        logs.append(test_res.stdout + test_res.stderr)
        if test_res.returncode != 0:
            set_system_setting("panel_domain", domain)
            set_system_setting("panel_ssl_email", ssl_email)
            set_system_setting("panel_ssl_status", "خطا در کانفیگ Nginx")
            set_system_setting("panel_ssl_log", "\n".join(logs)[-3000:])
            set_prog(65, "خطا در پیکربندی Nginx", status="error", err_simple=_simplify_ssl_error(test_res.stderr, domain))
            return

        subprocess.run(["bash", "-lc", "systemctl enable nginx >/dev/null 2>&1 || true; systemctl reload nginx || systemctl restart nginx"], capture_output=True, text=True, timeout=25)
        if shutil.which("ufw"):
            subprocess.run(["bash", "-lc", "ufw allow 80/tcp >/dev/null 2>&1; ufw allow 443/tcp >/dev/null 2>&1 || true"], capture_output=True, text=True, timeout=15)

        set_prog(82, f"در حال دریافت خودکار گواهی SSL (Let's Encrypt) برای {domain}...")
        cert_cmd = [
            "certbot", "--nginx",
            "-d", domain,
            "--non-interactive",
            "--agree-tos",
            "--email", ssl_email,
            "--redirect",
        ]
        cert_res = subprocess.run(cert_cmd, capture_output=True, text=True, timeout=120)
        logs.append(cert_res.stdout + cert_res.stderr)

        set_system_setting("panel_domain", domain)
        set_system_setting("panel_ssl_email", ssl_email)
        set_system_setting("panel_ssl_log", "\n".join(logs)[-3500:])

        if cert_res.returncode == 0:
            set_system_setting("panel_ssl_status", f"فعال (HTTPS روی {domain})")
            set_prog(100, f"✅ دامنه {domain} با SSL خودکار فعال شد!", status="success")
        else:
            set_system_setting("panel_ssl_status", "Nginx فعال (خطا در دریافت SSL)")
            simple_err = _simplify_ssl_error(cert_res.stderr + "\n" + cert_res.stdout, domain)
            set_prog(85, "دریافت گواهی SSL با خطا متوقف شد", status="error", err_simple=simple_err)
    except subprocess.TimeoutExpired:
        logs.append("TimeoutExpired during apt/certbot")
        set_system_setting("panel_ssl_status", "خطا (اتمام زمان نصب)")
        set_system_setting("panel_ssl_log", "\n".join(logs)[-3500:])
        set_prog(0, "زمان نصب به پایان رسید", status="error", err_simple="دانلود بسته‌ها از مخزن اوبونتو بیش از حد طول کشید. یک‌بار در SSH سرور دستور apt update && apt install -y nginx certbot python3-certbot-nginx را بزنید و سپس دوباره اینجا کلیک کنید.")
    except Exception as ex:
        logs.append(str(ex))
        set_system_setting("panel_ssl_status", "خطا در اجرا")
        set_system_setting("panel_ssl_log", str(ex))
        set_prog(0, "خطای سیستمی", status="error", err_simple=f"خطا در اجرای دستور روی سرور: {ex}")


@app.route("/api/admin/domain_ssl/start", methods=["POST"])
def api_domain_ssl_start():
    if session.get("role") != "owner" and session.get("username") != OWNER_USERNAME:
        return jsonify({"ok": False, "error": "این بخش فقط مخصوص مالک (Owner) سیستم است."}), 403
    data = request.get_json(silent=True) or {}
    domain = (data.get("panel_domain") or "").strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].split(":")[0].strip()
    if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", domain):
        return jsonify({"ok": False, "error": "فرمت دامنه وارد شده معتبر نیست (مثال صحیح: panel.example.com)."}), 400
    ssl_email = (data.get("panel_ssl_email") or "").strip()
    if not ssl_email or "@" not in ssl_email:
        ssl_email = f"admin@{domain}"
    if DOMAIN_SSL_STATE.get("status") == "running":
        return jsonify({"ok": False, "error": "یک عملیات تنظیم دامنه و SSL هم‌اکنون در حال اجرا است."}), 409

    DOMAIN_SSL_STATE.update({
        "status": "running",
        "percent": 5,
        "step_text": f"شروع پیکربندی دامنه {domain}...",
        "error_simple": "",
        "domain": domain,
        "log": "",
    })
    threading.Thread(target=_run_domain_ssl_job, args=(domain, ssl_email), daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/admin/domain_ssl/status", methods=["GET"])
def api_domain_ssl_status():
    if session.get("role") != "owner" and session.get("username") != OWNER_USERNAME:
        return jsonify({"ok": False, "error": "دسترسی غیرمجاز"}), 403
    return jsonify({"ok": True, **DOMAIN_SSL_STATE})


# =========================================================
# Per-Server Web Console (Interactive PTY SSH + ESXi VNC)
# =========================================================
WEB_CONSOLE_SESSIONS = {}
WEB_CONSOLE_LOCK = threading.Lock()


def _user_can_access_server(server_id: int) -> bool:
    if not session.get("user_id"):
        return False
    if session.get("role") in ("owner", "admin"):
        return True
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT 1 FROM user_servers WHERE user_id=? AND server_id=?", (session["user_id"], server_id))
    ok = c.fetchone() is not None
    conn.close()
    return ok


def _cleanup_expired_consoles():
    now_ts = time.time()
    with WEB_CONSOLE_LOCK:
        dead_keys = [k for k, v in WEB_CONSOLE_SESSIONS.items() if now_ts - v.get("last_used", 0) > 900]
        for k in dead_keys:
            sess_obj = WEB_CONSOLE_SESSIONS.pop(k, None)
            if sess_obj:
                try:
                    sess_obj["channel"].close()
                except Exception:
                    pass
                try:
                    sess_obj["ssh"].close()
                except Exception:
                    pass


def _console_reader_loop(csid: str):
    while True:
        with WEB_CONSOLE_LOCK:
            obj = WEB_CONSOLE_SESSIONS.get(csid)
        if not obj or obj.get("closed"):
            break
        chan = obj["channel"]
        try:
            if chan.recv_ready():
                chunk = chan.recv(8192).decode("utf-8", errors="replace")
                with WEB_CONSOLE_LOCK:
                    if csid in WEB_CONSOLE_SESSIONS:
                        WEB_CONSOLE_SESSIONS[csid]["buffer"].append(chunk)
            elif chan.exit_status_ready():
                with WEB_CONSOLE_LOCK:
                    if csid in WEB_CONSOLE_SESSIONS:
                        WEB_CONSOLE_SESSIONS[csid]["buffer"].append("\r\n[اتصال ترمینال بسته شد]\r\n")
                        WEB_CONSOLE_SESSIONS[csid]["closed"] = True
                break
            else:
                time.sleep(0.04)
        except Exception:
            break


@app.route("/server/<int:server_id>/console")
@login_required
def server_console_page(server_id):
    if not _user_can_access_server(server_id):
        return redirect(url_for("dashboard"))
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "SELECT id, name, ip, username, password, esxi_host_id, vmid, is_suspended, COALESCE(os_name, 'Ubuntu 22.04 LTS') FROM servers WHERE id=?",
        (server_id,),
    )
    srv = c.fetchone()
    conn.close()
    if not srv:
        return redirect(url_for("dashboard"))
    return render_template("server_console.html", srv=srv)


@app.route("/api/server/<int:server_id>/console/connect", methods=["POST"])
@login_required
def api_server_console_connect(server_id):
    if not _user_can_access_server(server_id):
        return jsonify({"ok": False, "error": "دسترسی غیرمجاز"}), 403
    _cleanup_expired_consoles()

    data = request.get_json(silent=True) or {}
    custom_pass = (data.get("ssh_password") or "").strip()
    cols = max(40, min(220, int(data.get("cols", 110) or 110)))
    rows = max(12, min(80, int(data.get("rows", 32) or 32)))

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT ip, username, password, is_suspended FROM servers WHERE id=?", (server_id,))
    srv = c.fetchone()
    conn.close()
    if not srv:
        return jsonify({"ok": False, "error": "سرور یافت نشد."}), 404
    ip, ssh_user, db_pass, is_susp = srv
    if is_susp:
        return jsonify({"ok": False, "error": "این سرور مسدود است؛ ابتدا سرویس را تمدید یا شارژ کنید."}), 400

    use_pass = custom_pass or db_pass
    try:
        ssh = esxi_manager.get_ssh_client(ip, port=22, user=ssh_user or "root", password=use_pass, timeout=12)
        chan = ssh.invoke_shell(term="xterm-256color", width=cols, height=rows)
        chan.settimeout(0.0)
    except paramiko.BadHostKeyException:
        return jsonify({"ok": False, "error": f"کلید میزبان (Host Key) سرور ({ip}) در known_hosts تایید نشد."}), 400
    except paramiko.AuthenticationException:
        return jsonify({"ok": False, "error": f"نام کاربری یا رمز عبور کنسول سرور ({ip}) اشتباه است."}), 400
    except (paramiko.SSHException, socket.timeout, OSError) as ex:
        safe_err = esxi_manager.redact_secrets(ex, [use_pass or ""])
        logging.warning("Web console SSH connect failed for %s: %s", ip, safe_err)
        return jsonify({"ok": False, "error": f"خطا در اتصال به کنسول سرور ({ip}): {safe_err}"}), 400

    csid = uuid.uuid4().hex
    with WEB_CONSOLE_LOCK:
        WEB_CONSOLE_SESSIONS[csid] = {
            "user_id": session["user_id"],
            "server_id": server_id,
            "ssh": ssh,
            "channel": chan,
            "buffer": [],
            "closed": False,
            "last_used": time.time(),
        }
    threading.Thread(target=_console_reader_loop, args=(csid,), daemon=True).start()
    return jsonify({"ok": True, "csid": csid})


@app.route("/api/server/<int:server_id>/console/io", methods=["POST"])
@login_required
def api_server_console_io(server_id):
    data = request.get_json(silent=True) or {}
    csid = (data.get("csid") or "").strip()
    inp = data.get("input")
    cols = data.get("cols")
    rows = data.get("rows")

    with WEB_CONSOLE_LOCK:
        obj = WEB_CONSOLE_SESSIONS.get(csid)
        if not obj or obj["server_id"] != server_id or (obj["user_id"] != session["user_id"] and session.get("role") not in ("owner", "admin")):
            return jsonify({"ok": False, "closed": True, "output": ""})
        obj["last_used"] = time.time()
        if cols and rows:
            try:
                obj["channel"].resize_pty(width=int(cols), height=int(rows))
            except Exception:
                pass
        if inp:
            try:
                obj["channel"].send(inp)
            except Exception:
                obj["closed"] = True
        out_text = "".join(obj["buffer"])
        obj["buffer"].clear()
        is_closed = obj.get("closed", False)

    return jsonify({"ok": True, "output": out_text, "closed": is_closed})


@app.route("/api/server/<int:server_id>/console/disconnect", methods=["POST"])
@login_required
def api_server_console_disconnect(server_id):
    data = request.get_json(silent=True) or {}
    csid = (data.get("csid") or "").strip()
    with WEB_CONSOLE_LOCK:
        obj = WEB_CONSOLE_SESSIONS.pop(csid, None)
    if obj:
        try:
            obj["channel"].close()
        except Exception:
            pass
        try:
            obj["ssh"].close()
        except Exception:
            pass
    return jsonify({"ok": True})


@app.route("/api/server/<int:server_id>/console/vnc_enable", methods=["POST"])
@login_required
def api_server_console_vnc_enable(server_id):
    if not _user_can_access_server(server_id):
        return jsonify({"ok": False, "error": "دسترسی غیرمجاز"}), 403
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    conn.close()
    if not row or not row[0] or not row[2]:
        return jsonify({"ok": False, "error": "این سرور به هاست ESXi متصل نیست."}), 400
    vmid, _, esxi_ip, esxi_port, esxi_user, esxi_pass = row
    vnc_port = 5900 + int(server_id)
    vnc_pass = uuid.uuid4().hex[:8]
    ok, msg = esxi_manager.enable_vm_vnc_on_esxi(esxi_ip, esxi_port, esxi_user, esxi_pass, int(vmid), vnc_port, vnc_pass)
    if not ok:
        return jsonify({"ok": False, "error": msg}), 400
    return jsonify({"ok": True, "vnc_host": esxi_ip, "vnc_port": vnc_port, "vnc_password": vnc_pass, "message": msg})



@app.route("/admin/server/<int:server_id>/terminate", methods=["POST"])
@perm_required("servers_manage")
def admin_terminate_server(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.name, s.vm_name, s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password, h.default_datastore
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if row:
        sname, vm_name, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p, ds_name = row
        if host_id and esxi_ip:
            esxi_manager.delete_vm_from_esxi(esxi_ip, esxi_port, esxi_u, esxi_p, vmid, vm_name or sname, ds_name or "datastore1")
    c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM user_servers WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM traffic_samples WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM events WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM servers WHERE id=?", (server_id,))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("manage_servers"))



@app.route("/ip_pool/verify/<int:ip_id>", methods=["POST"])
@perm_required("ip_pool")
def verify_ip_pool(ip_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE id=?",
        (ip_id,),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("ip_pool_page"))


@app.route("/server/<int:server_id>/user_delete", methods=["POST"])
@login_required
def user_delete_server(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    reason_code = request.form.get("delete_reason", "not_needed").strip()
    reason_labels = {
        "not_needed": "دیگر به کارم نمی‌آید",
        "ip_access": "اکسسی آی‌پی (فیلترینگ / اختلال دسترسی)",
        "other": "سایر موارد",
    }
    reason_fa = reason_labels.get(reason_code, "دیگر به کارم نمی‌آید")

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COALESCE(billing_type, 'monthly'), min_delete_until FROM servers WHERE id=?", (server_id,))
    lock_row = c.fetchone()
    if lock_row and lock_row[0] == "hourly" and lock_row[1]:
        try:
            lock_dt = datetime.datetime.fromisoformat(lock_row[1])
            if datetime.datetime.utcnow() < lock_dt:
                conn.close()
                return redirect(url_for("dashboard"))
        except Exception:
            pass
    c.execute(
        """SELECT s.name, s.ip, s.vm_name, s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password, h.default_datastore
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if row:
        sname, sip, vm_name, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p, ds_name = row
        if host_id and esxi_ip:
            esxi_manager.delete_vm_from_esxi(esxi_ip, esxi_port, esxi_u, esxi_p, vmid, vm_name or sname, ds_name or "datastore1")

        if reason_code == "ip_access":
            # Quarantine IP so it is NOT assigned to any other user until Admin verifies it!
            c.execute(
                "UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='quarantined', quarantine_reason=? WHERE server_id=?",
                (f"گزارش اکسسی توسط {session.get('username', 'user')}", server_id),
            )
            cfg = get_system_settings()
            adm_chat = (cfg.get("admin_chat_id") or "").strip()
            if adm_chat:
                send_telegram_alert(
                    adm_chat,
                    f"🚧 *قرنطینه IP به دلیل اکسسی:* کاربر `{session.get('username')}` سرور *{sname}* (`{sip}`) را به علت *اکسسی آی‌پی* حذف کرد. این IP تا زمان بررسی و تایید سلامت شما در بخش «بانک آی‌پی» به هیچ سرور دیگری تخصیص داده نخواهد شد.",
                )
        else:
            # Return IP directly back to free pool
            c.execute(
                "UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE server_id=?",
                (server_id,),
            )

    c.execute("DELETE FROM user_servers WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM traffic_samples WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM events WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM servers WHERE id=?", (server_id,))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("dashboard"))


def hourly_billing_and_test_worker():
    """
    Runs every 60s:
    1. Charges hourly servers every 3600s: (monthly_price/720)*1.20 + delta_gib*(tb_price/1000)*1.20.
       Suspends vNIC if wallet balance is insufficient.
    2. Powers off and permanently deletes 1-hour test servers when test_expires_at is reached,
       returning their IP back to ip_pool.
    """
    while True:
        try:
            now_dt = datetime.datetime.utcnow()
            now_iso = now_dt.isoformat()
            cfg = get_system_settings()
            admin_chat = (cfg.get("admin_chat_id") or "").strip()
            ad_tariffs = get_effective_addon_tariffs()
            hourly_gib_rate = (ad_tariffs["tb_eff"] / 1000.0) * 1.20

            conn = get_db_connection()
            c = conn.cursor()

            # 1. Process Hourly Servers
            c.execute(
                """SELECT s.id, s.name, s.ip, s.monthly_price, s.hourly_rate_toman, s.traffic_usage,
                          COALESCE(s.last_billed_traffic_gib, 0), s.last_billed_at, s.is_suspended,
                          s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password
                   FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id
                   WHERE s.active=1 AND COALESCE(s.billing_type, 'monthly')='hourly' AND COALESCE(s.provisioning_status, 'ready')='ready'"""
            )
            hr_rows = c.fetchall()
            for r in hr_rows:
                sid, sname, sip, m_price, h_rate, t_usage, last_t, last_b_at, is_susp, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p = r
                if is_susp:
                    continue
                try:
                    last_dt = datetime.datetime.fromisoformat(last_b_at) if last_b_at else now_dt
                except Exception:
                    last_dt = now_dt
                if (now_dt - last_dt).total_seconds() < 3600:
                    continue

                base_hr = int(h_rate or round(((m_price or 1190000) / 720.0) * 1.20))
                delta_gib = max(0.0, float(t_usage or 0.0) - float(last_t or 0.0))
                traffic_hr = int(round(delta_gib * hourly_gib_rate))
                total_charge = base_hr + traffic_hr

                c.execute("SELECT u.id, u.username, u.telegram_chat_id FROM users u JOIN user_servers us ON u.id=us.user_id WHERE us.server_id=? LIMIT 1", (sid,))
                urow = c.fetchone()
                if not urow:
                    continue
                uid, uname, u_tg = urow

                c.execute(
                    "UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?",
                    (total_charge, uid, total_charge),
                )
                if c.rowcount > 0:
                    c.execute(
                        "UPDATE servers SET last_billed_at=?, last_billed_traffic_gib=? WHERE id=?",
                        (now_iso, float(t_usage or 0.0), sid),
                    )
                    c.execute(
                        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
                        (sid, f"کسر ساعتی سرور {sname}: {base_hr:,} ت (پایه) + {traffic_hr:,} ت ({delta_gib:.2f} GiB) = {total_charge:,} تومان", now_iso),
                    )
                    conn.commit()
                else:
                    if host_id and vmid and esxi_ip:
                        get_hypervisor_adapter(host=esxi_ip, port=esxi_port, username=esxi_u, password=esxi_p).set_vnic_connection(vmid, connected=False)
                    c.execute("UPDATE servers SET is_suspended=1 WHERE id=?", (sid,))
                    msg = f"⛔ *اتمام موجودی کیف پول (سرور ساعتی):* سرور *{sname}* (`{sip}`) کاربر `{uname}` به دلیل کسری موجودی ({total_charge:,} ت) مسدود شد."
                    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)", (sid, msg, now_iso))
                    conn.commit()
                    if u_tg:
                        send_telegram_alert(u_tg, msg)
                    if admin_chat:
                        send_telegram_alert(admin_chat, msg)

            # 2. Process 1-Hour Test Servers
            c.execute(
                """SELECT s.id, s.name, s.ip, s.vm_name, s.vmid, s.esxi_host_id, s.test_expires_at,
                          h.ip, h.port, h.username, h.password, h.default_datastore
                   FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id
                   WHERE COALESCE(s.billing_type, 'monthly')='test_1h' AND COALESCE(s.provisioning_status, 'ready')='ready'
                     AND s.test_expires_at IS NOT NULL AND s.test_expires_at != ''"""
            )
            test_rows = c.fetchall()
            for tr in test_rows:
                sid, sname, sip, vm_name, vmid, host_id, t_exp, esxi_ip, esxi_port, esxi_u, esxi_p, ds_name = tr
                try:
                    exp_dt = datetime.datetime.fromisoformat(t_exp)
                except Exception:
                    continue
                if now_dt >= exp_dt:
                    c.execute("SELECT u.telegram_chat_id, u.username FROM users u JOIN user_servers us ON u.id=us.user_id WHERE us.server_id=? LIMIT 1", (sid,))
                    tu = c.fetchone()
                    if host_id and esxi_ip:
                        esxi_manager.delete_vm_from_esxi(esxi_ip, esxi_port, esxi_u, esxi_p, vmid, vm_name or sname, ds_name or "datastore1")
                    c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE server_id=?", (sid,))
                    c.execute("DELETE FROM user_servers WHERE server_id=?", (sid,))
                    c.execute("DELETE FROM traffic_samples WHERE server_id=?", (sid,))
                    c.execute("DELETE FROM events WHERE server_id=?", (sid,))
                    c.execute("DELETE FROM servers WHERE id=?", (sid,))
                    conn.commit()
                    invalidate_servers_cache()
                    end_msg = f"⏱️ *پایان مهلت سرور تست ۱ ساعته:* سرور *{sname}* (`{sip}`) پس از اتمام ۱ ساعت خاموش و حذف گردید و IP آن به بانک آی‌پی بازگشت."
                    if tu and tu[0]:
                        send_telegram_alert(tu[0], end_msg)
                    if admin_chat:
                        send_telegram_alert(admin_chat, end_msg)

            conn.close()
        except Exception as ex:
            logging.error(f"Hourly/Test billing worker error: {ex}")
        time.sleep(60)



def evaluate_coupon(c, code: str, base_amount: int, target_scope: str, consume: bool = False) -> tuple[bool, int, int, str]:
    """
    Validates a discount coupon for target_scope ('server' or 'traffic').
    Returns (ok, final_amount, discount_amount, message).
    """
    clean_code = (code or "").strip().upper()
    if not clean_code:
        return True, base_amount, 0, ""
    c.execute(
        "SELECT id, discount_type, discount_value, scope, max_uses, used_count, active FROM coupons WHERE UPPER(code)=?",
        (clean_code,),
    )
    row = c.fetchone()
    if not row:
        return False, base_amount, 0, "کد تخفیف وارد شده معتبر نیست."
    cid, d_type, d_val, scope, max_uses, used_count, active = row
    if not active:
        return False, base_amount, 0, "این کد تخفیف غیرفعال شده است."
    if int(used_count or 0) >= int(max_uses or 0):
        return False, base_amount, 0, "ظرفیت استفاده از این کد تخفیف به پایان رسیده است."
    if target_scope == "server" and scope not in ("server", "all"):
        return False, base_amount, 0, "این کد تخفیف فقط برای خرید ترافیک مجاز است."
    if target_scope == "traffic" and scope not in ("traffic", "all"):
        return False, base_amount, 0, "این کد تخفیف فقط برای خرید سرور مجاز است."

    if d_type == "percent":
        disc = int(round(base_amount * (min(100, max(1, int(d_val))) / 100.0)))
    else:
        disc = min(base_amount, max(0, int(d_val)))
    final_amt = max(0, base_amount - disc)

    if consume:
        c.execute(
            "UPDATE coupons SET used_count = used_count + 1 WHERE id=? AND used_count < max_uses",
            (cid,),
        )
        if c.rowcount == 0:
            return False, base_amount, 0, "ظرفیت استفاده از این کد تخفیف به پایان رسیده است."
    return True, final_amt, disc, f"کد تخفیف {clean_code} اعمال شد (-{disc:,} تومان)."


@app.route("/api/coupon/check", methods=["POST"])
@login_required
def api_coupon_check():
    data = request.get_json(silent=True) or {}
    code = (data.get("code") or "").strip()
    base_amount = int(data.get("base_amount", 0) or 0)
    target_scope = (data.get("target_scope") or "server").strip()
    if not code:
        return jsonify({"ok": False, "error": "لطفاً کد تخفیف را وارد کنید."}), 400
    conn = get_db_connection()
    c = conn.cursor()
    ok, final_amt, disc, msg = evaluate_coupon(c, code, base_amount, target_scope, consume=False)
    conn.close()
    if not ok:
        return jsonify({"ok": False, "error": msg}), 400
    return jsonify({"ok": True, "final_amount": final_amt, "discount_amount": disc, "message": msg})


@app.route("/admin_coupons", methods=["GET", "POST"])
@perm_required("plans_manage")
def admin_coupons_page():
    msg = None
    err = None
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        action = request.form.get("action", "create")
        if action == "create":
            code = (request.form.get("code") or "").strip().upper()
            d_type = request.form.get("discount_type", "percent")
            d_val = int(request.form.get("discount_value", 10) or 10)
            scope = request.form.get("scope", "server")
            max_uses = max(1, int(request.form.get("max_uses", 10) or 10))
            if not code or d_val <= 0:
                err = "کد تخفیف و مقدار تخفیف باید معتبر باشد."
            else:
                try:
                    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                    c.execute(
                        "INSERT INTO coupons (code, discount_type, discount_value, scope, max_uses, used_count, active, created_at) VALUES (?, ?, ?, ?, ?, 0, 1, ?)",
                        (code, d_type, d_val, scope, max_uses, now_str),
                    )
                    conn.commit()
                    msg = f"کد تخفیف {code} با ظرفیت {max_uses} بار استفاده ثبت شد."
                except Exception:
                    err = f"کد تخفیف {code} تکراری است."
        elif action == "toggle":
            cid = int(request.form.get("coupon_id", 0) or 0)
            c.execute("UPDATE coupons SET active = CASE WHEN active=1 THEN 0 ELSE 1 END WHERE id=?", (cid,))
            conn.commit()
            msg = "وضعیت کد تخفیف تغییر یافت."
        elif action == "delete":
            cid = int(request.form.get("coupon_id", 0) or 0)
            c.execute("DELETE FROM coupons WHERE id=?", (cid,))
            conn.commit()
            msg = "کد تخفیف حذف شد."

    c.execute("SELECT id, code, discount_type, discount_value, scope, max_uses, used_count, active, created_at FROM coupons ORDER BY id DESC")
    coupons = [
        {
            "id": r[0], "code": r[1], "discount_type": r[2], "discount_value": r[3],
            "scope": r[4], "max_uses": r[5], "used_count": r[6],
            "remaining": max(0, int(r[5] or 0) - int(r[6] or 0)),
            "active": bool(r[7]), "created_at": r[8],
        }
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("admin_coupons.html", coupons=coupons, message=msg, error_msg=err)



@app.route("/server/<int:server_id>/change_password", methods=["POST"])
@login_required
def user_change_server_password(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    new_password = (request.form.get("new_password") or "").strip()
    current_password_in = (request.form.get("current_password") or "").strip()

    if len(new_password) < 6:
        return redirect(url_for("dashboard", err="رمز عبور جدید باید حداقل ۶ کاراکتر باشد."))

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name, ip, username, password, is_suspended FROM servers WHERE id=?", (server_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return redirect(url_for("dashboard", err="سرور مورد نظر یافت نشد."))

    sname, sip, ssh_user, db_pass, is_susp = row
    if is_susp:
        conn.close()
        return redirect(url_for("dashboard", err="این سرور مسدود است؛ ابتدا سرویس را تمدید یا شارژ کنید."))

    use_cur_pw = current_password_in or db_pass or ""
    ok, msg = esxi_manager.change_linux_root_password_via_ssh(sip, ssh_user or "root", use_cur_pw, new_password)
    if ok:
        now_iso = datetime.datetime.utcnow().isoformat()
        c.execute("UPDATE servers SET password=?, updated_at=? WHERE id=?", (new_password, now_iso, server_id))
        c.execute(
            "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
            (server_id, f"رمز عبور سرور {sname} ({sip}) توسط {session.get('username')} تغییر یافت.", now_iso),
        )
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        return redirect(url_for("dashboard", msg=f"رمز عبور سرور {sname} با موفقیت تغییر یافت."))
    conn.close()
    return redirect(url_for("dashboard", err=msg))

@app.route("/admin_settings", methods=["GET", "POST"])
@perm_required("settings_manage")
def admin_settings_page():
    msg = None
    err = None
    if request.method == "POST":
        action = request.form.get("action", "save")
        if action == "save":
            fields = [
                "bank_card_number",
                "bank_card_holder",
                "bank_sheba",
                "bank_name",
                "telegram_bot_token",
                "telegram_bot_username",
                "admin_chat_id",
                "telegram_proxy",
                "traffic_billing_mode",
                "support_group_chat_id",
                "vm_fallback_ssh_user",
            ]
            for f_key in fields:
                if f_key in request.form:
                    val = request.form.get(f_key, "").strip()
                    if f_key == "telegram_bot_username":
                        val = val.replace("https://t.me/", "").replace("http://t.me/", "").replace("t.me/", "").lstrip("@").strip()
                    set_system_setting(f_key, val)
            fb_pw = (request.form.get("vm_fallback_ssh_password") or "").strip()
            if fb_pw:
                set_system_setting("vm_fallback_ssh_password", fb_pw)
            msg = "تنظیمات درگاه کارت‌به‌کارت، ربات تلگرام و پروکسی با موفقیت ذخیره و به صورت زنده اعمال شد."
        elif action == "setup_domain_ssl":
            if session.get("role") != "owner" and session.get("username") != OWNER_USERNAME:
                err = "⛔ این بخش فقط مخصوص مالک (Owner) سیستم است."
            else:
                dom_in = request.form.get("panel_domain", "")
                eml_in = request.form.get("panel_ssl_email", "")
                ok_ssl, msg_ssl = setup_domain_nginx_ssl(dom_in, eml_in)
                if ok_ssl:
                    msg = msg_ssl
                else:
                    err = msg_ssl
        elif action == "hourly_report_now":
            ok_hr, msg_hr = send_hourly_traffic_report_to_admin()
            if ok_hr:
                msg = msg_hr
            else:
                err = msg_hr
        elif action == "backup_now":
            ok_bk, msg_bk = send_database_backup_to_owner(force=True)
            if ok_bk:
                msg = msg_bk
            else:
                err = msg_bk
        elif action == "test_telegram":
            res = tg_api_request("getMe", timeout=12)
            if res.get("ok"):
                bot_u = res.get("result", {}).get("username", "Bot")
                if bot_u and bot_u != "Bot":
                    set_system_setting("telegram_bot_username", bot_u.lstrip("@"))
                cfg = get_system_settings()
                if cfg.get("admin_chat_id"):
                    tg_api_request(
                        "sendMessage",
                        data={
                            "chat_id": cfg["admin_chat_id"],
                            "text": f"✅ اتصال ربات @{bot_u} از طریق پروکسی با موفقیت برقرار شد!",
                        },
                    )
                msg = f"اتصال به تلگرام از طریق پروکسی موفقیت‌آمیز بود! نام کاربری ربات: @{bot_u}"
            else:
                err = f"خطا در اتصال به تلگرام: {res.get('description', 'نامشخص')}"

    settings = get_system_settings()
    return render_template("admin_settings.html", settings=settings, message=msg, error_msg=err)


@app.route("/admin_dashboard")
@perm_required("admin_stats")
def admin_dashboard():
    time_left, is_trial = get_remaining_time()
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM servers")
    total_servers = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM servers WHERE active=1")
    active_servers = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM users")
    total_users = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM users WHERE active=1")
    active_users = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free'")
    free_ips = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM ip_pool")
    total_ips = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM payment_requests WHERE status='pending'")
    pending_payments = c.fetchone()[0] or 0
    c.execute("SELECT COALESCE(SUM(amount_toman), 0) FROM payment_requests WHERE status='approved'")
    approved_revenue = c.fetchone()[0] or 0
    c.execute("SELECT COALESCE(SUM(traffic_usage), 0), COALESCE(SUM(traffic_limit), 0) FROM servers")
    tr_row = c.fetchone()
    total_traffic_used = round(float(tr_row[0] or 0), 2)
    total_traffic_limit = round(float(tr_row[1] or 0), 2)
    conn.close()

    return render_template(
        "admin_dashboard.html",
        time_left=time_left,
        is_trial=is_trial,
        total_servers=total_servers,
        active_servers=active_servers,
        total_users=total_users,
        active_users=active_users,
        free_ips=free_ips,
        total_ips=total_ips,
        pending_payments=pending_payments,
        approved_revenue=approved_revenue,
        total_traffic_used=total_traffic_used,
        total_traffic_limit=total_traffic_limit,
    )


# --- IP Pool Management ---
@app.route("/ip_pool", methods=["GET", "POST"])
@perm_required("ip_pool")
def ip_pool_page():
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = None

    if request.method == "POST":
        mode = request.form.get("mode", "single")
        netmask = request.form.get("netmask", "24").strip().lstrip("/")
        gateway = request.form.get("gateway", "").strip()
        ipv6 = request.form.get("ipv6", "").strip() or None
        ipv6_gateway = request.form.get("ipv6_gateway", "").strip() or None
        mac_address = request.form.get("mac_address", "").strip() or None
        notes = request.form.get("notes", "").strip() or None
        now_iso = datetime.datetime.utcnow().isoformat()

        if mode == "single":
            ip_addr = request.form.get("ip_address", "").strip()
            if ip_addr and gateway:
                try:
                    c.execute(
                        """INSERT INTO ip_pool (ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address, is_allocated, notes, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)""",
                        (ip_addr, netmask, gateway, ipv6, ipv6_gateway, mac_address, notes, now_iso),
                    )
                    conn.commit()
                except sqlite3.IntegrityError:
                    error_msg = f"آی‌پی {ip_addr} قبلاً در بانک ثبت شده است."
        elif mode == "range":
            start_ip_str = request.form.get("start_ip", "").strip()
            end_ip_str = request.form.get("end_ip", "").strip()
            try:
                start_ip = ipaddress.IPv4Address(start_ip_str)
                end_ip = ipaddress.IPv4Address(end_ip_str)
                if int(end_ip) < int(start_ip) or (int(end_ip) - int(start_ip)) > 1024:
                    error_msg = "بازه آی‌پی نامعتبر است یا بیش از ۱۰۲۴ آی‌پی دارد."
                else:
                    for ip_int in range(int(start_ip), int(end_ip) + 1):
                        ip_s = str(ipaddress.IPv4Address(ip_int))
                        c.execute(
                            """INSERT OR IGNORE INTO ip_pool (ip_address, netmask, gateway, ipv6_gateway, is_allocated, notes, created_at)
                               VALUES (?, ?, ?, ?, 0, ?, ?)""",
                            (ip_s, netmask, gateway, ipv6_gateway, notes, now_iso),
                        )
                    conn.commit()
            except ValueError:
                error_msg = "فرمت آی‌پی شروع یا پایان صحیح نیست."

        if not error_msg:
            conn.close()
            return redirect(url_for("ip_pool_page"))

    c.execute(
        """SELECT p.id, p.ip_address, p.netmask, p.gateway, p.ipv6, p.ipv6_gateway, p.mac_address,
                  p.is_allocated, p.server_id, p.notes, s.name
           FROM ip_pool p LEFT JOIN servers s ON p.server_id = s.id
           ORDER BY p.is_allocated ASC, p.id DESC"""
    )
    ips = [
        {
            "id": r[0],
            "ip_address": r[1],
            "netmask": r[2],
            "gateway": r[3],
            "ipv6": r[4],
            "ipv6_gateway": r[5],
            "mac_address": r[6],
            "is_allocated": bool(r[7]),
            "server_id": r[8],
            "notes": r[9],
            "server_name": r[10],
        }
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("ip_pool.html", ips=ips, error_msg=error_msg)


@app.route("/ip_pool/release/<int:ip_id>")
@perm_required("ip_pool")
def release_ip_pool(ip_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL WHERE id=?", (ip_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("ip_pool_page"))


@app.route("/ip_pool/delete/<int:ip_id>")
@perm_required("ip_pool")
def delete_ip_pool(ip_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM ip_pool WHERE id=?", (ip_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("ip_pool_page"))


# --- ESXi Hosts Management ---
@app.route("/esxi_hosts", methods=["GET", "POST"])
@perm_required("esxi_hosts")
def esxi_hosts_page():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            name = request.form.get("name", "").strip()
            ip = request.form.get("ip", "").strip()
            port = int(request.form.get("port", 22) or 22)
            username = request.form.get("username", "root").strip()
            password = request.form.get("password", "").strip()
            datastore = request.form.get("default_datastore", "datastore1").strip()
            network = request.form.get("default_network", "VM Network").strip()
            template_vmdk = request.form.get("template_vmdk", "").strip()
            now_iso = datetime.datetime.utcnow().isoformat()
            c.execute(
                "INSERT INTO esxi_hosts (name, ip, port, username, password, default_datastore, default_network, template_vmdk, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, ip, port, username, password, datastore, network, template_vmdk, now_iso),
            )
            conn.commit()
            conn.close()
            return redirect(url_for("esxi_hosts_page"))
        elif action == "edit":
            try:
                host_id = int(request.form.get("host_id", 0) or 0)
            except ValueError:
                host_id = 0
            if host_id > 0:
                name = request.form.get("name", "").strip()
                ip = request.form.get("ip", "").strip()
                try:
                    port = int(request.form.get("port", 22) or 22)
                except ValueError:
                    port = 22
                username = request.form.get("username", "root").strip() or "root"
                password = request.form.get("password", "").strip()
                datastore = request.form.get("default_datastore", "datastore1").strip() or "datastore1"
                network = request.form.get("default_network", "VM Network").strip() or "VM Network"
                template_vmdk = request.form.get("template_vmdk", "").strip()
                if password:
                    c.execute(
                        "UPDATE esxi_hosts SET name=?, ip=?, port=?, username=?, password=?, default_datastore=?, default_network=?, template_vmdk=? WHERE id=?",
                        (name, ip, port, username, password, datastore, network, template_vmdk, host_id),
                    )
                else:
                    c.execute(
                        "UPDATE esxi_hosts SET name=?, ip=?, port=?, username=?, default_datastore=?, default_network=?, template_vmdk=? WHERE id=?",
                        (name, ip, port, username, datastore, network, template_vmdk, host_id),
                    )
                conn.commit()
            conn.close()
            return redirect(url_for("esxi_hosts_page"))

    c.execute("SELECT id, name, ip, port, username, default_datastore, default_network, template_vmdk FROM esxi_hosts ORDER BY id DESC")
    hosts = [
        {
            "id": r[0],
            "name": r[1],
            "ip": r[2],
            "port": r[3],
            "username": r[4],
            "default_datastore": r[5],
            "default_network": r[6],
            "template_vmdk": r[7],
        }
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("esxi_hosts.html", esxi_hosts=hosts)


@app.route("/esxi_hosts/test/<int:host_id>")
@perm_required("esxi_hosts")
def test_esxi_host(host_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (host_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return jsonify({"success": False, "message": "Host not found"}), 404
    success, msg = esxi_manager.test_esxi_connection(row[0], row[1], row[2], row[3])
    return jsonify({"success": success, "message": msg})


@app.route("/esxi_hosts/reset_host_key/<int:host_id>", methods=["POST"])
@perm_required("esxi_hosts")
def reset_esxi_host_key(host_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (host_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return jsonify({"success": False, "message": "هاست یافت نشد."}), 404
    ip, port, username, password = row
    esxi_manager.remove_known_host_key(ip, port=int(port or 22))
    success, msg = esxi_manager.test_esxi_connection(ip, port, username, password)
    if success:
        return jsonify({"success": True, "message": f"کلید SSH بروزرسانی شد و اتصال برقرار شد ({msg})"})
    return jsonify({"success": False, "message": f"کلید قبلی پاک شد اما اتصال ناموفق بود: {msg}"})


@app.route("/esxi_hosts/delete/<int:host_id>")
@perm_required("esxi_hosts")
def delete_esxi_host(host_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM esxi_hosts WHERE id=?", (host_id,))
    c.execute("UPDATE servers SET esxi_host_id=NULL WHERE esxi_host_id=?", (host_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("esxi_hosts_page"))


@app.route("/admin/capacity", methods=["GET", "POST"])
@perm_required("esxi_hosts")
def admin_capacity_page():
    success_msg = None
    error_msg = None
    if request.method == "POST":
        action = (request.form.get("action") or "").strip()
        if action == "update_policy":
            set_system_setting("capacity_enforce_stock", "1" if request.form.get("capacity_enforce_stock") == "1" else "0")
            set_system_setting("capacity_show_stock_count", "1" if request.form.get("capacity_show_stock_count") == "1" else "0")
            set_system_setting("capacity_sales_paused", "1" if request.form.get("capacity_sales_paused") == "1" else "0")
            try:
                res_ips = max(0, int(request.form.get("capacity_reserved_ips", "0") or 0))
            except ValueError:
                res_ips = 0
            try:
                overcommit = max(0.5, min(8.0, float(request.form.get("capacity_cpu_overcommit", "1.0") or 1.0)))
            except ValueError:
                overcommit = 1.0
            set_system_setting("capacity_reserved_ips", str(res_ips))
            set_system_setting("capacity_cpu_overcommit", f"{overcommit:.2f}".rstrip("0").rstrip("."))
            success_msg = "تنظیمات سیاست فروش، رزرو آی‌پی و کنترل موجودی با موفقیت ذخیره شد."
        elif action == "update_host_capacity":
            try:
                host_id = int(request.form.get("host_id", 0) or 0)
            except ValueError:
                host_id = 0
            if host_id > 0:
                def _nonneg_int(field):
                    try:
                        return max(0, int(request.form.get(field, "0") or 0))
                    except ValueError:
                        return 0

                t_cpu = _nonneg_int("total_cpu_cores")
                t_ram = _nonneg_int("total_ram_gb")
                t_disk = _nonneg_int("total_disk_gb")
                r_cpu = _nonneg_int("reserved_cpu_cores")
                r_ram = _nonneg_int("reserved_ram_gb")
                r_disk = _nonneg_int("reserved_disk_gb")
                sales_en = 1 if request.form.get("sales_enabled") == "1" else 0

                conn = get_db_connection()
                c = conn.cursor()
                c.execute(
                    """UPDATE esxi_hosts
                       SET total_cpu_cores=?, total_ram_gb=?, total_disk_gb=?,
                           reserved_cpu_cores=?, reserved_ram_gb=?, reserved_disk_gb=?,
                           sales_enabled=?
                       WHERE id=?""",
                    (t_cpu, t_ram, t_disk, r_cpu, r_ram, r_disk, sales_en, host_id),
                )
                conn.commit()
                conn.close()
                success_msg = "ظرفیت سخت‌افزاری و تنظیمات فروش هاست ESXi با موفقیت بروزرسانی شد."
            else:
                error_msg = "شناسه هاست معتبر نیست."

    plans = get_active_plans()
    cap_snap = get_capacity_snapshot(plans=plans)
    sys_cfg = get_system_settings()
    return render_template(
        "admin_capacity.html",
        cap=cap_snap,
        sys_cfg=sys_cfg,
        success_msg=success_msg,
        error_msg=error_msg,
    )


@app.route("/admin/capacity/detect/<int:host_id>", methods=["POST"])
@perm_required("esxi_hosts")
def detect_esxi_host_capacity(host_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT ip, port, username, password, default_datastore FROM esxi_hosts WHERE id=?", (host_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "message": "هاست یافت نشد."}), 404
    ip, port, username, password, datastore = row
    ok, data = esxi_manager.get_esxi_host_capacity(ip, int(port or 22), username, password, datastore=datastore or "datastore1")
    if not ok:
        conn.close()
        return jsonify({"success": False, "message": data.get("error", "خطا در خواندن منابع ESXi")})

    t_cpu = int(data.get("total_cpu_cores") or 0)
    t_ram = int(data.get("total_ram_gb") or 0)
    t_disk = int(data.get("total_disk_gb") or 0)
    c.execute(
        "UPDATE esxi_hosts SET total_cpu_cores=?, total_ram_gb=?, total_disk_gb=? WHERE id=?",
        (t_cpu, t_ram, t_disk, host_id),
    )
    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "message": f"منابع با موفقیت خوانده و ذخیره شد: {t_cpu} هسته CPU، {t_ram} GB رم، {t_disk} GB دیسک",
        "data": data,
    })


# --- Automatic VM Creation on ESXi with IP Pool & Cloud-Init ---
@app.route("/create_vm", methods=["GET", "POST"])
@perm_required("esxi_create_vm")
def create_vm_page():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        esxi_host_id = int(request.form.get("esxi_host_id"))
        vm_name = request.form.get("vm_name", "").strip()
        datastore = request.form.get("datastore", "datastore1").strip()
        template_vmdk = request.form.get("template_vmdk", "").strip()
        network_name = request.form.get("network_name", "VM Network").strip()
        cpus = int(request.form.get("cpus", 2) or 2)
        ram_mb = int(request.form.get("ram_mb", 2048) or 2048)
        disk_gb = int(request.form.get("disk_gb", 30) or 30)

        ip_pool_choice = request.form.get("ip_pool_id", "manual").strip()
        selected_pool_id = None
        mac_address = request.form.get("mac_address", "").strip()
        primary_ip = request.form.get("primary_ip", "").strip()
        netmask = request.form.get("netmask", "25").strip()
        gateway = request.form.get("gateway", "").strip()
        ipv6 = request.form.get("ipv6", "").strip()
        ipv6_gateway = request.form.get("ipv6_gateway", "").strip()
        extra_ips = request.form.get("extra_ips", "").strip()

        if ip_pool_choice == "auto":
            c.execute(
                "SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' ORDER BY id ASC LIMIT 1"
            )
            pool_row = c.fetchone()
            if not pool_row:
                conn.close()
                return "هیچ آی‌پی آزادی در بانک آی‌پی وجود ندارد!", 400
            selected_pool_id, primary_ip, netmask, gateway, p_v6, p_v6gw, p_mac = pool_row
            ipv6 = ipv6 or (p_v6 or "")
            ipv6_gateway = ipv6_gateway or (p_v6gw or "")
            mac_address = mac_address or (p_mac or "")
        elif ip_pool_choice != "manual" and ip_pool_choice.isdigit():
            c.execute(
                "SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE id=? AND is_allocated=0",
                (int(ip_pool_choice),),
            )
            pool_row = c.fetchone()
            if not pool_row:
                conn.close()
                return "آی‌پی انتخاب‌شده در دسترس نیست!", 400
            selected_pool_id, primary_ip, netmask, gateway, p_v6, p_v6gw, p_mac = pool_row
            ipv6 = ipv6 or (p_v6 or "")
            ipv6_gateway = ipv6_gateway or (p_v6gw or "")
            mac_address = mac_address or (p_mac or "")

        if not primary_ip or not gateway:
            conn.close()
            return "آدرس IP و Gateway الزامی است.", 400

        ssh_user = request.form.get("username", "root").strip()
        ssh_password = request.form.get("password", "").strip()
        traffic_limit = float(request.form.get("traffic_limit", 1000) or 1000)
        user_id = request.form.get("user_id")

        c.execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (esxi_host_id,))
        esxi_row = c.fetchone()
        if not esxi_row:
            conn.close()
            return "ESXi Host not found", 404

        # Build Netplan & Cloud-Init seed.iso for automatic IP + password injection on first boot
        extra_list = [x.strip() for x in re.split(r"[,\n]", extra_ips) if x.strip()]
        netplan_yaml = esxi_manager.generate_netplan_yaml(
            primary_ipv4=primary_ip,
            gateway_ipv4=gateway,
            netmask_or_prefix=netmask,
            extra_ips=extra_list,
            ipv6=ipv6,
            ipv6_gateway=ipv6_gateway,
        )
        meta_data, user_data, net_cfg = esxi_manager.generate_cloud_init_configs(
            vm_name=vm_name,
            ssh_user=ssh_user,
            ssh_password=ssh_password,
            netplan_yaml=netplan_yaml,
        )
        seed_iso_bytes = esxi_manager.build_cloud_init_iso(meta_data, user_data, net_cfg)

        success, vmid, message = esxi_manager.create_vm_on_esxi(
            esxi_host=esxi_row[0],
            esxi_port=esxi_row[1],
            esxi_user=esxi_row[2],
            esxi_password=esxi_row[3],
            vm_name=vm_name,
            cpus=cpus,
            ram_mb=ram_mb,
            disk_gb=disk_gb,
            datastore=datastore,
            template_vmdk=template_vmdk,
            network_name=network_name,
            mac_address=mac_address,
            seed_iso_bytes=seed_iso_bytes,
        )

        if not success:
            conn.close()
            return f"خطا در ساخت ماشین در ESXi: {message}", 500

        now_iso = datetime.datetime.utcnow().isoformat()

        c.execute(
            """INSERT INTO servers (
                name, ip, username, password, traffic_limit, active, traffic_usage,
                updated_at, esxi_host_id, vmid, vm_name, is_suspended,
                netmask, gateway, ipv6, ipv6_gateway, extra_ips, mac_address
            ) VALUES (?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)""",
            (
                vm_name,
                primary_ip,
                ssh_user,
                ssh_password,
                traffic_limit,
                now_iso,
                esxi_host_id,
                vmid,
                vm_name,
                netmask,
                gateway,
                ipv6,
                ipv6_gateway,
                extra_ips,
                mac_address,
            ),
        )
        server_id = c.lastrowid

        if selected_pool_id:
            c.execute("UPDATE ip_pool SET is_allocated=1, server_id=? WHERE id=?", (server_id, selected_pool_id))

        if user_id:
            c.execute("INSERT OR IGNORE INTO user_servers (user_id, server_id) VALUES (?, ?)", (user_id, server_id))

        c.execute(
            "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
            (server_id, f"سرور مجازی {vm_name} با IP {primary_ip} از طریق Cloud-Init ایجاد شد.", now_iso),
        )
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        return redirect(url_for("manage_servers"))

    c.execute("SELECT id, name, ip, default_datastore, default_network, template_vmdk FROM esxi_hosts")
    hosts = [
        {
            "id": r[0],
            "name": r[1],
            "ip": r[2],
            "default_datastore": r[3],
            "default_network": r[4],
            "template_vmdk": r[5],
        }
        for r in c.fetchall()
    ]
    c.execute("SELECT id, username FROM users WHERE active=1 AND role != 'owner'")
    users = c.fetchall()
    c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE is_allocated=0 ORDER BY id ASC")
    free_ips = [
        {
            "id": r[0],
            "ip_address": r[1],
            "netmask": r[2],
            "gateway": r[3],
            "ipv6": r[4] or "",
            "ipv6_gateway": r[5] or "",
            "mac_address": r[6] or "",
        }
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("create_vm.html", esxi_hosts=hosts, users=users, free_ips=free_ips)


# --- Rebuild Server on ESXi (with Cloud-Init IP Re-injection) ---
@app.route("/server/<int:server_id>/rebuild", methods=["GET", "POST"])
@perm_required("servers_manage")
def rebuild_vm_action(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.vm_name, s.vmid, s.esxi_host_id, s.ip, s.netmask, s.gateway, s.ipv6, s.ipv6_gateway, s.extra_ips,
                  s.username, s.password, h.ip, h.port, h.username, h.password, h.default_datastore, h.template_vmdk
           FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if not row or not row[1]:
        conn.close()
        return "سرور مربوطه در ESXi پیکربندی نشده است.", 400

    (
        vm_name,
        vmid,
        _,
        srv_ip,
        netmask,
        gateway,
        ipv6,
        ipv6_gw,
        extra_ips,
        ssh_user,
        ssh_pass,
        esxi_ip,
        esxi_port,
        esxi_user,
        esxi_pass,
        datastore,
        template,
    ) = row

    seed_iso_bytes = None
    if srv_ip and gateway:
        extra_list = [x.strip() for x in re.split(r"[,\n]", extra_ips or "") if x.strip()]
        netplan_yaml = esxi_manager.generate_netplan_yaml(
            primary_ipv4=srv_ip,
            gateway_ipv4=gateway,
            netmask_or_prefix=netmask or "24",
            extra_ips=extra_list,
            ipv6=ipv6,
            ipv6_gateway=ipv6_gw,
        )
        meta_data, user_data, net_cfg = esxi_manager.generate_cloud_init_configs(
            vm_name=vm_name,
            ssh_user=ssh_user or "root",
            ssh_password=ssh_pass or "",
            netplan_yaml=netplan_yaml,
        )
        seed_iso_bytes = esxi_manager.build_cloud_init_iso(meta_data, user_data, net_cfg)

    success, msg = esxi_manager.rebuild_vm_on_esxi(
        esxi_host=esxi_ip,
        esxi_port=esxi_port,
        esxi_user=esxi_user,
        esxi_password=esxi_pass,
        vmid=vmid,
        vm_name=vm_name,
        datastore=datastore,
        template_vmdk=template,
        seed_iso_bytes=seed_iso_bytes,
    )

    now_iso = datetime.datetime.utcnow().isoformat()
    if success:
        c.execute(
            "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
            (server_id, f"ماشین مجازی {vm_name} با موفقیت ریبیلد و با آی‌پی {srv_ip} پیکربندی شد.", now_iso),
        )
        c.execute("UPDATE servers SET is_suspended=0 WHERE id=?", (server_id,))
        conn.commit()
    conn.close()
    return redirect(request.referrer or url_for("manage_servers"))


# --- Snapshot Management ---
@app.route("/server/<int:server_id>/snapshots", methods=["GET", "POST"])
@login_required
def snapshots_page(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.id, s.name, s.vmid, h.ip, h.port, h.username, h.password
           FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if not row or not row[2]:
        conn.close()
        return "این سرور به هاست ESXi متصل نیست.", 400

    srv_id, srv_name, vmid, esxi_ip, esxi_port, esxi_user, esxi_pass = row

    if request.method == "POST":
        snap_name = request.form.get("name", "").strip()
        snap_desc = request.form.get("description", "").strip()
        if snap_name:
            ok, msg = esxi_manager.create_snapshot(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, snap_name, snap_desc)
            now_iso = datetime.datetime.utcnow().isoformat()
            if ok:
                c.execute(
                    "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
                    (server_id, f"اسنپ‌شات '{snap_name}' برای سرور {srv_name} ایجاد شد.", now_iso),
                )
                conn.commit()
        conn.close()
        return redirect(url_for("snapshots_page", server_id=server_id))

    ok, snaps, err_msg = esxi_manager.list_snapshots(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid)
    conn.close()
    return render_template(
        "snapshots.html",
        server={"id": srv_id, "name": srv_name, "vmid": vmid},
        snapshots=snaps,
        error_msg=None if ok else err_msg,
    )


@app.route("/server/<int:server_id>/snapshots/revert/<int:snap_id>", methods=["POST"])
@login_required
def revert_snapshot_action(server_id, snap_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.vmid, s.name, h.ip, h.port, h.username, h.password
           FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if row and row[0]:
        vmid, srv_name, esxi_ip, esxi_port, esxi_user, esxi_pass = row
        ok, _ = esxi_manager.revert_snapshot(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, snap_id)
        if ok:
            now_iso = datetime.datetime.utcnow().isoformat()
            c.execute(
                "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'warning', ?, ?)",
                (server_id, f"سرور {srv_name} به اسنپ‌شات #{snap_id} بازگردانی شد.", now_iso),
            )
            conn.commit()
    conn.close()
    return redirect(url_for("snapshots_page", server_id=server_id))


@app.route("/server/<int:server_id>/snapshots/delete/<int:snap_id>", methods=["POST"])
@login_required
def delete_snapshot_action(server_id, snap_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.vmid, s.name, h.ip, h.port, h.username, h.password
           FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if row and row[0]:
        vmid, srv_name, esxi_ip, esxi_port, esxi_user, esxi_pass = row
        esxi_manager.remove_snapshot(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, snap_id)
    conn.close()
    return redirect(url_for("snapshots_page", server_id=server_id))


# --- Change IP & Add Secondary IP (supports IP Pool) ---
@app.route("/server/<int:server_id>/change_ip", methods=["GET", "POST"])
@perm_required("servers_manage")
def change_ip_page(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        pool_choice = request.form.get("ip_pool_id", "manual").strip()
        primary_ip = request.form.get("primary_ip", "").strip()
        netmask = request.form.get("netmask", "25").strip()
        gateway = request.form.get("gateway", "").strip()
        ipv6 = request.form.get("ipv6", "").strip()
        ipv6_gateway = request.form.get("ipv6_gateway", "").strip()
        extra_ips = request.form.get("extra_ips", "").strip()
        apply_remote = request.form.get("apply_remote") == "1"

        c.execute("SELECT ip, username, password FROM servers WHERE id=?", (server_id,))
        srv_cred = c.fetchone()
        old_ip = (srv_cred[0] or "").strip() if srv_cred else primary_ip
        selected_pool_id = None

        if pool_choice != "manual" and pool_choice.isdigit():
            c.execute(
                "SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway FROM ip_pool WHERE id=? AND is_allocated=0",
                (int(pool_choice),),
            )
            p_row = c.fetchone()
            if p_row:
                selected_pool_id, primary_ip, netmask, gateway, p_v6, p_v6gw = p_row
                primary_ip = (primary_ip or "").strip()
                ipv6 = ipv6 or (p_v6 or "")
                ipv6_gateway = ipv6_gateway or (p_v6gw or "")

        # Always keep ip_pool in sync BEFORE running SSH (release ONLY old primary IP, allocate new IP & any pool extra IPs)
        if old_ip and primary_ip and old_ip != primary_ip:
            c.execute(
                "UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE ip_address=?",
                (old_ip,),
            )
        if selected_pool_id:
            c.execute(
                "UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated', quarantine_reason=NULL WHERE id=?",
                (server_id, selected_pool_id),
            )
        elif primary_ip:
            c.execute(
                "UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated', quarantine_reason=NULL WHERE ip_address=?",
                (server_id, primary_ip),
            )

        extra_list = [x.strip() for x in re.split(r"[,\n]", extra_ips) if x.strip()]
        for ex_item in extra_list:
            ex_bare = ex_item.split("/")[0].strip()
            if ex_bare:
                c.execute(
                    "UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated', quarantine_reason=NULL WHERE ip_address=?",
                    (server_id, ex_bare),
                )

        c.execute(
            """UPDATE servers SET ip=?, netmask=?, gateway=?, ipv6=?, ipv6_gateway=?, extra_ips=? WHERE id=?""",
            (primary_ip, netmask, gateway, ipv6, ipv6_gateway, extra_ips, server_id),
        )
        now_iso = datetime.datetime.utcnow().isoformat()
        c.execute(
            "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
            (server_id, f"تنظیمات شبکه و آی‌پی سرور از {old_ip} به {primary_ip} به‌روزرسانی شد.", now_iso),
        )
        # Commit and release SQLite lock BEFORE slow remote SSH call!
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        try:
            if primary_ip:
                esxi_manager.remove_known_host_key(primary_ip.strip(), port=22)
        except Exception:
            pass

        if apply_remote and srv_cred:
            netplan_yaml = esxi_manager.generate_netplan_yaml(
                primary_ipv4=primary_ip,
                gateway_ipv4=gateway,
                netmask_or_prefix=netmask,
                extra_ips=extra_list,
                ipv6=ipv6,
                ipv6_gateway=ipv6_gateway,
            )
            try:
                ok_np, np_msg = esxi_manager.apply_netplan_to_vm(
                    old_ip,
                    srv_cred[1],
                    srv_cred[2],
                    netplan_yaml,
                    new_primary_ip=primary_ip,
                    fallback_user=get_vm_fallback_creds()[0],
                    fallback_password=get_vm_fallback_creds()[1],
                )
                if not ok_np:
                    logging.warning("change_ip_page apply_netplan_to_vm warning for server %s: %s", server_id, np_msg)
            except Exception as exc:
                logging.error(
                    "change_ip_page apply_netplan_to_vm error for server %s: %s",
                    server_id,
                    esxi_manager.redact_secrets(exc, [srv_cred[2] or ""]),
                )

        return redirect(url_for("manage_servers"))

    c.execute(
        "SELECT id, name, ip, netmask, gateway, ipv6, ipv6_gateway, extra_ips FROM servers WHERE id=?",
        (server_id,),
    )
    row = c.fetchone()
    if not row:
        conn.close()
        return "Server not found", 404
    srv = {
        "id": row[0],
        "name": row[1],
        "ip": row[2],
        "netmask": row[3],
        "gateway": row[4],
        "ipv6": row[5],
        "ipv6_gateway": row[6],
        "extra_ips": row[7],
    }
    c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway FROM ip_pool WHERE is_allocated=0 ORDER BY id ASC")
    free_ips = [
        {
            "id": r[0],
            "ip_address": r[1],
            "netmask": r[2],
            "gateway": r[3],
            "ipv6": r[4] or "",
            "ipv6_gateway": r[5] or "",
        }
        for r in c.fetchall()
    ]
    conn.close()
    return render_template("change_ip.html", server=srv, free_ips=free_ips)


# --- Toggle Network Suspension on ESXi ---
@app.route("/server/<int:server_id>/toggle_network")
@perm_required("servers_manage")
def toggle_network_action(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.vmid, s.is_suspended, s.name, h.ip, h.port, h.username, h.password 
           FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if row and row[0]:
        vmid, is_suspended, name, host_ip, host_port, host_user, host_pass = row
        new_state = not bool(is_suspended)
        connect = bool(is_suspended)
        esxi_manager.set_vnic_connection(host_ip, host_port, host_user, host_pass, vmid, connected=connect)
        c.execute("UPDATE servers SET is_suspended=? WHERE id=?", (1 if new_state else 0, server_id))
        conn.commit()
    conn.close()
    return redirect(request.referrer or url_for("manage_servers"))


# --- Traffic Recharge (Customer Receipt / Verified Wallet & Admin, 750,000 Toman per 1000 GiB) ---
@app.route("/server/<int:server_id>/recharge_traffic", methods=["POST"])
@login_required
def recharge_traffic_action(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403

    try:
        add_amount = float(request.form.get("add_amount", 1000) or 1000)
    except ValueError:
        add_amount = 1000.0
    if add_amount not in (1000.0, 2000.0, 3000.0, 5000.0, 10000.0):
        add_amount = 1000.0
    _ad_tb = get_effective_addon_tariffs()
    cost_toman = int((add_amount / 1000.0) * _ad_tb["tb_eff"])
    rc_coupon = (request.form.get("coupon_code") or "").strip().upper()
    pay_method = request.form.get("pay_method", "receipt").strip()
    tracking_note = request.form.get("tracking_note", "").strip()

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name FROM servers WHERE id=?", (server_id,))
    s_row = c.fetchone()
    if not s_row:
        conn.close()
        return redirect(url_for("dashboard"))
    srv_name = s_row[0]

    # Admin/Owner or Verified Wallet payment
    if session.get("role") in ["admin", "owner"] or pay_method == "wallet":
        if session.get("role") not in ["admin", "owner"]:
            c.execute(
                "UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?",
                (cost_toman, session["user_id"], cost_toman),
            )
            if c.rowcount == 0:
                conn.close()
                return redirect(url_for("wallet_page"))
        _execute_traffic_recharge(c, server_id, add_amount)
        conn.commit()
        conn.close()
        return redirect(request.referrer or url_for("dashboard"))

    # Receipt upload payment (requires Admin Approval)
    receipt_file = request.files.get("receipt_file")
    ok_file, file_or_err = save_validated_receipt(receipt_file, session["user_id"])
    if not ok_file:
        conn.close()
        return redirect(url_for("wallet_page"))

    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
    title = f"شارژ ترافیک +{add_amount:g} GiB برای سرور {srv_name}"
    payload = json.dumps({"server_id": server_id, "add_amount": add_amount})
    c.execute(
        """INSERT INTO payment_requests (
            user_id, username, request_type, title, amount_toman, receipt_filename,
            tracking_note, payload_json, status, created_at
        ) VALUES (?, ?, 'recharge_traffic', ?, ?, ?, ?, ?, 'pending', ?)""",
        (session["user_id"], session.get("username", "user"), title, cost_toman, file_or_err, tracking_note, payload, now_str),
    )
    req_id = c.lastrowid
    conn.commit()
    conn.close()
    notify_admin_new_receipt(req_id, session.get("username", "user"), title, cost_toman, tracking_note, file_or_err)
    return redirect(url_for("dashboard"))


@app.route("/add_server", methods=["GET", "POST"])
@perm_required("servers_manage")
def add_server_page():
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        ip = request.form.get("ip", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        try:
            traffic_limit = float(request.form.get("traffic_limit", 0) or 0)
        except ValueError:
            traffic_limit = 0.0
        telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
        now_str = datetime.datetime.utcnow().isoformat()
        conn = get_db_connection()
        c = conn.cursor()
        c.execute(
            "INSERT INTO servers (name, ip, username, password, traffic_limit, telegram_chat_id, active, traffic_usage, reset_date, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 1, 0, NULL, ?)",
            (name, ip, username, password, traffic_limit, telegram_chat_id, now_str),
        )
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        return redirect(url_for("admin_dashboard"))
    return render_template("add_server.html")


@app.route("/add_user", methods=["GET", "POST"])
@perm_required("users_manage")
def add_user_page():
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    error_msg = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        role = request.form.get("role", "user").strip()
        allowed_roles = ("user", "support", "sales", "admin") if session.get("role") == "owner" else ("user", "support", "sales")
        if role not in allowed_roles:
            role = "user"
        telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
        try:
            wallet_balance = int(request.form.get("wallet_balance", 0) or 0)
        except ValueError:
            wallet_balance = 0

        if "has_perm_matrix" in request.form:
            selected_perms = [p for p in request.form.getlist("perms") if p in ALL_MODULE_KEYS]
        else:
            selected_perms = list(ROLE_DEFAULT_PERMS.get(role, ROLE_DEFAULT_PERMS["user"]))
        perms_json = json.dumps(selected_perms)

        if username and password and username != OWNER_USERNAME:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT id FROM users WHERE LOWER(username)=LOWER(?)", (username,))
            if c.fetchone():
                conn.close()
                error_msg = "این نام کاربری قبلاً در سیستم ثبت شده است."
            else:
                c.execute(
                    "INSERT INTO users (username, password, role, telegram_chat_id, active, wallet_balance, permissions) "
                    "VALUES (?, ?, ?, ?, 1, ?, ?)",
                    (username, generate_password_hash(password), role, telegram_chat_id, wallet_balance, perms_json),
                )
                conn.commit()
                conn.close()
                if role in ("admin", "support", "sales"):
                    cfg_al = get_system_settings()
                    if cfg_al.get("admin_chat_id"):
                        tg_api_request(
                            "sendMessage",
                            data={
                                "chat_id": cfg_al["admin_chat_id"],
                                "text": (
                                    f"🛡️ *هشدار امنیتی: ساخت اکانت مدیریتی جدید*\n\n"
                                    f"👤 *نام کاربری جدید:* `{username}`\n"
                                    f"🔑 *نقش:* `{role}`\n"
                                    f"👨‍💻 *توسط:* `{session.get('username')}`\n"
                                    f"🌐 *IP:* `{get_client_ip() or 'نامشخص'}`"
                                ),
                                "parse_mode": "Markdown",
                            },
                        )
                return redirect(url_for("manage_users"))
    return render_template(
        "add_user.html",
        panel_modules=PANEL_MODULES,
        role_presets_json=json.dumps(ROLE_DEFAULT_PERMS),
        error_msg=error_msg,
    )


@app.route("/assign_server", methods=["GET", "POST"])
@perm_required("assign_server")
def assign_server_page():
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        user_id = request.form.get("user_id")
        server_id = request.form.get("server_id")
        if user_id and server_id:
            c.execute(
                "INSERT OR IGNORE INTO user_servers (user_id, server_id) VALUES (?, ?)",
                (user_id, server_id),
            )
            conn.commit()
            invalidate_servers_cache()
        conn.close()
        return redirect(url_for("assign_server_page"))

    c.execute("SELECT id, username FROM users WHERE active=1 AND role != 'owner'")
    users = c.fetchall()
    c.execute("SELECT id, name, ip FROM servers WHERE active=1 ORDER BY name ASC")
    servers = c.fetchall()
    c.execute(
        "SELECT us.user_id, u.username, us.server_id, s.name, s.ip "
        "FROM user_servers us JOIN users u ON us.user_id = u.id JOIN servers s ON us.server_id = s.id "
        "ORDER BY u.username ASC, s.name ASC"
    )
    assignments = c.fetchall()
    conn.close()
    return render_template("assign_server.html", users=users, servers=servers, assignments=assignments)


@app.route("/unassign_server/<int:user_id>/<int:server_id>")
@perm_required("assign_server")
def unassign_server(user_id, server_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM user_servers WHERE user_id=? AND server_id=?", (user_id, server_id))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("assign_server_page"))


@app.route("/delete_server/<int:server_id>")
@perm_required("servers_manage")
def delete_server(server_id):
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM user_servers WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM traffic_samples WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM events WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM servers WHERE id=?", (server_id,))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("manage_servers"))


@app.route("/manage_servers", methods=["GET", "POST"])
@perm_required("servers_manage")
def manage_servers():
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST" and "edit_server_id" in request.form:
        server_id = request.form["edit_server_id"]
        name = request.form.get("name", "").strip()
        ip = request.form.get("ip", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        try:
            traffic_limit = float(request.form.get("traffic_limit", 0) or 0)
        except ValueError:
            traffic_limit = 0.0
        traffic_usage_raw = (request.form.get("traffic_usage") or "").strip()
        telegram_chat_id = request.form.get("telegram_chat_id", "").strip()

        if password:
            c.execute(
                "UPDATE servers SET name=?, ip=?, username=?, password=?, traffic_limit=?, telegram_chat_id=? WHERE id=?",
                (name, ip, username, password, traffic_limit, telegram_chat_id, server_id),
            )
        else:
            c.execute(
                "UPDATE servers SET name=?, ip=?, username=?, traffic_limit=?, telegram_chat_id=? WHERE id=?",
                (name, ip, username, traffic_limit, telegram_chat_id, server_id),
            )
        if traffic_usage_raw != "":
            try:
                new_usage = max(0.0, float(traffic_usage_raw))
                now_iso = datetime.datetime.utcnow().isoformat()
                c.execute(
                    "UPDATE servers SET traffic_usage=?, last_billed_traffic_gib=?, updated_at=? WHERE id=?",
                    (new_usage, new_usage, now_iso, server_id),
                )
                c.execute(
                    "INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, ?, ?)",
                    (server_id, new_usage, now_iso),
                )
            except ValueError:
                pass
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        return redirect(url_for("manage_servers"))

    c.execute(
        """SELECT id, name, ip, username, password, traffic_limit, telegram_chat_id, active, traffic_usage, reset_date,
                  esxi_host_id, vmid, is_suspended, gateway, netmask, ipv6, extra_ips
           FROM servers ORDER BY name ASC"""
    )
    servers = c.fetchall()
    conn.close()
    return render_template("manage_servers.html", servers=servers)


@app.route("/admin/resync_esxi_traffic", methods=["POST"])
@admin_required
def admin_resync_esxi_traffic():
    conn = get_db_connection()
    c = conn.cursor()
    now_iso = datetime.datetime.utcnow().isoformat()
    reset_date = datetime.datetime.now().strftime("%Y-%m")
    c.execute(
        "UPDATE servers SET traffic_usage=0, last_esxi_rx_bytes=0, last_esxi_tx_bytes=0, last_billed_traffic_gib=0, reset_date=?, updated_at=?",
        (reset_date, now_iso),
    )
    c.execute("DELETE FROM traffic_samples")
    c.execute(
        """SELECT s.id, s.vm_name, s.name, h.ip, h.port, h.username, h.password
           FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id
           WHERE s.active=1"""
    )
    rows = c.fetchall()
    synced = 0
    for sid, vname, sname, e_ip, e_port, e_user, e_pass in rows:
        target_name = vname or sname
        if not target_name:
            continue
        ok_e, dl_b, ul_b, _ = esxi_manager.get_vm_network_stats_on_esxi(e_ip, e_port, e_user, e_pass, target_name)
        if ok_e:
            c.execute(
                "UPDATE servers SET last_esxi_rx_bytes=?, last_esxi_tx_bytes=?, updated_at=? WHERE id=?",
                (dl_b, ul_b, now_iso, sid),
            )
            synced += 1
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    logging.info(f"Admin resynced ESXi traffic baseline for {synced} servers.")
    return redirect(url_for("manage_servers", resync_ok=synced))


@app.route("/servers/<int:server_id>/traffic_usage", methods=["POST"])
@perm_required("servers_manage")
def update_server_traffic_usage(server_id):
    usage_raw = (request.form.get("traffic_usage") or "").strip()
    try:
        new_usage = float(usage_raw)
        if new_usage < 0:
            raise ValueError("negative usage")
    except (TypeError, ValueError):
        return redirect(request.referrer or url_for("manage_servers"))

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.traffic_limit, s.is_suspended, s.vmid, s.vm_name, s.name,
                  h.ip, h.port, h.username, h.password
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    if row:
        traffic_limit, is_suspended, vmid, vm_name, srv_name, esxi_ip, esxi_port, esxi_user, esxi_pass = row
        now_iso = datetime.datetime.utcnow().isoformat()
        # Snapshot current ESXi raw counters so future delta counting starts cleanly from this manual value
        if esxi_ip and (vm_name or srv_name):
            ok_e, dl_b, ul_b, _ = esxi_manager.get_vm_network_stats_on_esxi(
                esxi_ip, esxi_port, esxi_user, esxi_pass, vm_name or srv_name
            )
            if ok_e:
                c.execute(
                    "UPDATE servers SET traffic_usage=?, last_billed_traffic_gib=?, last_esxi_rx_bytes=?, last_esxi_tx_bytes=?, updated_at=? WHERE id=?",
                    (new_usage, new_usage, dl_b, ul_b, now_iso, server_id),
                )
            else:
                c.execute(
                    "UPDATE servers SET traffic_usage=?, last_billed_traffic_gib=?, updated_at=? WHERE id=?",
                    (new_usage, new_usage, now_iso, server_id),
                )
        else:
            c.execute(
                "UPDATE servers SET traffic_usage=?, last_billed_traffic_gib=?, updated_at=? WHERE id=?",
                (new_usage, new_usage, now_iso, server_id),
            )
        c.execute(
            "INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, ?, ?)",
            (server_id, new_usage, now_iso),
        )
        # Re-evaluate port suspend/unsuspend state against limit
        t_lim = float(traffic_limit or 0.0)
        if t_lim > 0 and is_suspended and new_usage <= t_lim and vmid and esxi_ip:
            esxi_manager.set_vnic_connection(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, connected=True)
            c.execute("UPDATE servers SET is_suspended=0 WHERE id=?", (server_id,))
        conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(request.referrer or url_for("manage_servers"))


@app.route("/servers/<int:server_id>/limit", methods=["POST"])
@owner_required
def update_server_limit(server_id):
    traffic_limit_raw = request.form.get("traffic_limit", "").strip()
    try:
        new_limit = float(traffic_limit_raw)
        if new_limit < 0:
            raise ValueError("negative limit")
    except (TypeError, ValueError):
        return redirect(request.referrer or url_for("manage_servers"))

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.traffic_usage, s.is_suspended, s.vmid, h.ip, h.port, h.username, h.password
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    row = c.fetchone()
    c.execute("UPDATE servers SET traffic_limit=? WHERE id=?", (new_limit, server_id))

    if row:
        usage, is_suspended, vmid, esxi_ip, esxi_port, esxi_user, esxi_pass = row
        if is_suspended and new_limit > (usage or 0.0) and vmid and esxi_ip:
            esxi_manager.set_vnic_connection(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, connected=True)
            c.execute("UPDATE servers SET is_suspended=0 WHERE id=?", (server_id,))

    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(request.referrer or url_for("manage_servers"))


@app.route("/reset_traffic/<int:server_id>")
@perm_required("servers_manage")
def reset_traffic(server_id):
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        """SELECT s.ip, s.username, s.password, s.vmid, s.is_suspended, h.ip, h.port, h.username, h.password
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (server_id,),
    )
    server = c.fetchone()
    if server:
        ip, username, password, vmid, is_suspended, esxi_ip, esxi_port, esxi_user, esxi_pass = server
        ssh = None
        fb_u, fb_p = get_vm_fallback_creds()
        try:
            ssh, _, _ = esxi_manager.connect_vm_with_fallback(
                ip,
                port=22,
                user=username,
                password=password,
                timeout=10,
                fallback_user=fb_u,
                fallback_password=fb_p,
                auto_heal_host_key=True,
            )
            nic = detect_iface(ssh)
            ssh.exec_command(f"vnstat -i {nic} --reset", timeout=10)
            logging.info("Traffic reset for server %s", ip)
        except (paramiko.SSHException, socket.timeout, OSError) as e:
            logging.error("Failed to reset traffic for %s: %s", ip, esxi_manager.redact_secrets(e, [password or ""]))
        finally:
            if ssh is not None:
                try:
                    ssh.close()
                except OSError:
                    pass

        reset_date = datetime.datetime.now().strftime("%Y-%m")
        new_rx, new_tx = 0, 0
        if esxi_ip and vmid:
            c.execute("SELECT vm_name, name FROM servers WHERE id=?", (server_id,))
            nm_row = c.fetchone()
            target_vname = (nm_row[0] or nm_row[1]) if nm_row else ""
            if target_vname:
                ok_r, r_dl, r_ul, _ = esxi_manager.get_vm_network_stats_on_esxi(
                    esxi_ip, esxi_port, esxi_user, esxi_pass, target_vname
                )
                if ok_r:
                    new_rx, new_tx = r_dl, r_ul
        c.execute(
            "UPDATE servers SET traffic_usage=0, last_esxi_rx_bytes=?, last_esxi_tx_bytes=?, reset_date=?, updated_at=? WHERE id=?",
            (new_rx, new_tx, reset_date, datetime.datetime.utcnow().isoformat(), server_id),
        )

        if is_suspended and vmid and esxi_ip:
            esxi_manager.set_vnic_connection(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, connected=True)
            c.execute("UPDATE servers SET is_suspended=0 WHERE id=?", (server_id,))

        conn.commit()
        invalidate_servers_cache()
    conn.close()
    return redirect(url_for("manage_servers"))


@app.route("/manage_users", methods=["GET", "POST"])
@perm_required("users_manage")
def manage_users():
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST" and "pwreset_req_id" in request.form:
        try:
            pr_id = int(request.form.get("pwreset_req_id", 0) or 0)
        except ValueError:
            pr_id = 0
        pr_action = request.form.get("pwreset_action", "").strip()
        if pr_id > 0 and pr_action in ("approve", "reject"):
            conn.close()
            decide_password_reset_request(pr_id, pr_action, f"پنل وب ({session.get('username', 'admin')})")
            return redirect(url_for("manage_users"))

    if request.method == "POST" and "edit_user_id" in request.form:
        user_id = int(request.form["edit_user_id"])
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        role = request.form.get("role", "user").strip()
        is_owner_actor = session.get("role") == "owner"
        allowed_roles = ("user", "support", "sales", "admin") if is_owner_actor else ("user", "support", "sales")
        if role not in allowed_roles:
            role = "user"
        telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
        try:
            wallet_balance = int(request.form.get("wallet_balance", 0) or 0)
        except ValueError:
            wallet_balance = 0

        if "has_perm_matrix" in request.form:
            selected_perms = [p for p in request.form.getlist("perms") if p in ALL_MODULE_KEYS]
        else:
            selected_perms = list(ROLE_DEFAULT_PERMS.get(role, ROLE_DEFAULT_PERMS["user"]))
        perms_json = json.dumps(selected_perms)

        c.execute("SELECT username, role FROM users WHERE id=?", (user_id,))
        target_u = c.fetchone()
        target_role = target_u[1] if target_u else "user"
        can_edit_target = target_u and target_u[0] != OWNER_USERNAME and target_role != "owner" and (is_owner_actor or target_role != "admin")

        if can_edit_target and role != "owner" and username.lower() != OWNER_USERNAME.lower():
            if password:
                c.execute(
                    "UPDATE users SET username=?, password=?, role=?, telegram_chat_id=?, wallet_balance=?, permissions=? WHERE id=?",
                    (username, generate_password_hash(password), role, telegram_chat_id, wallet_balance, perms_json, user_id),
                )
            else:
                c.execute(
                    "UPDATE users SET username=?, role=?, telegram_chat_id=?, wallet_balance=?, permissions=? WHERE id=?",
                    (username, role, telegram_chat_id, wallet_balance, perms_json, user_id),
                )
            conn.commit()
            if role == "admin" and target_role != "admin":
                cfg_al = get_system_settings()
                if cfg_al.get("admin_chat_id"):
                    tg_api_request(
                        "sendMessage",
                        data={
                            "chat_id": cfg_al["admin_chat_id"],
                            "text": (
                                f"🛡️ *هشدار امنیتی: ارتقای کاربر به ادمین*\n\n"
                                f"👤 *کاربر:* `{username}` (#{user_id})\n"
                                f"👨‍💻 *توسط:* `{session.get('username')}`\n"
                                f"🌐 *IP:* `{get_client_ip() or 'نامشخص'}`"
                            ),
                            "parse_mode": "Markdown",
                        },
                    )
        conn.close()
        return redirect(url_for("manage_users"))

    c.execute("SELECT id, username, role, telegram_chat_id, active, COALESCE(wallet_balance, 0), permissions FROM users WHERE role != 'owner' ORDER BY id ASC")
    raw_users = c.fetchall()
    c.execute(
        "SELECT id, username, contact_info, request_ip, tracking_code, created_at "
        "FROM password_reset_requests WHERE status='pending' ORDER BY id DESC"
    )
    pending_pw_resets = c.fetchall()
    conn.close()

    users = []
    for r in raw_users:
        uid, uname, urole, utg, uact, uwal, uperms_raw = r
        u_perm_set = get_user_permissions_set(uid, urole)
        users.append((uid, uname, urole, utg, uact, uwal, u_perm_set))

    return render_template(
        "manage_users.html",
        users=users,
        pending_pw_resets=pending_pw_resets,
        panel_modules=PANEL_MODULES,
        role_presets_json=json.dumps(ROLE_DEFAULT_PERMS),
    )


@app.route("/toggle_server/<int:server_id>")
@perm_required("servers_manage")
def toggle_server(server_id):
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT active, vmid, esxi_host_id FROM servers WHERE id=?", (server_id,))
    row = c.fetchone()
    if row is not None:
        new_status = 0 if row[0] == 1 else 1
        c.execute("UPDATE servers SET active=? WHERE id=?", (new_status, server_id))
        conn.commit()

        if row[1] and row[2]:
            c.execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (row[2],))
            h = c.fetchone()
            if h:
                action = "on" if new_status == 1 else "off"
                esxi_manager.power_vm(h[0], h[1], h[2], h[3], row[1], action)

        invalidate_servers_cache()
    conn.close()
    return redirect(url_for("manage_servers"))


@app.route("/delete_user/<int:user_id>")
@perm_required("users_manage")
def delete_user(user_id):
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT username FROM users WHERE id=?", (user_id,))
    user = c.fetchone()
    if user and user[0] != OWNER_USERNAME:
        c.execute("DELETE FROM users WHERE id=?", (user_id,))
        c.execute("DELETE FROM user_servers WHERE user_id=?", (user_id,))
        conn.commit()
        invalidate_servers_cache()
    conn.close()
    return redirect(url_for("manage_users"))


@app.route("/toggle_user/<int:user_id>")
@perm_required("users_manage")
def toggle_user(user_id):
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT active, username FROM users WHERE id=?", (user_id,))
    result = c.fetchone()
    if result and result[1] != "marmmr":
        new_status = 0 if result[0] == 1 else 1
        c.execute("UPDATE users SET active=? WHERE id=?", (new_status, user_id))
        conn.commit()
    conn.close()
    return redirect(url_for("manage_users"))


@app.route("/live/<int:server_id>")
@login_required
def live_port(server_id):
    if is_license_expired() and session.get("role") != "owner":
        if session.get("role") == "admin":
            return render_template("admin_expired.html")
        return render_template("user_expired.html")

    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return "Forbidden", 403

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM servers WHERE id=?", (server_id,))
    server = c.fetchone()
    conn.close()
    if server:
        return render_template("live_port.html", server_id=server_id)
    return "Server not found", 404


@app.route("/server/<int:server_id>")
@login_required
def server_detail(server_id):
    if is_license_expired() and session.get("role") != "owner":
        if session.get("role") == "admin":
            return render_template("admin_expired.html")
        return render_template("user_expired.html")

    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return "Forbidden", 403

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, name, ip, traffic_limit, traffic_usage, active FROM servers WHERE id=?", (server_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return "Server not found", 404
    server_obj = {
        "id": row[0],
        "name": row[1],
        "ip": row[2],
        "traffic_limit": row[3] or 0.0,
        "traffic_usage": row[4] or 0.0,
        "active": bool(row[5]),
    }
    return render_template("server.html", server=server_obj)


@app.route("/api/servers")
@login_required
def api_servers():
    conn = get_db_connection()
    c = conn.cursor()
    if session.get("role") in ["admin", "owner"]:
        c.execute("SELECT id, name, ip, traffic_usage, traffic_limit, active, updated_at FROM servers ORDER BY name ASC")
    else:
        c.execute(
            "SELECT s.id, s.name, s.ip, s.traffic_usage, s.traffic_limit, s.active, s.updated_at "
            "FROM servers s JOIN user_servers us ON s.id = us.server_id "
            "WHERE us.user_id=? ORDER BY s.name ASC",
            (session["user_id"],),
        )
    rows = c.fetchall()
    conn.close()
    return jsonify(
        [
            {
                "id": r[0],
                "name": r[1],
                "ip": r[2],
                "usage": r[3] or 0.0,
                "limit": r[4] or 0.0,
                "active": bool(r[5]),
                "updated_at": r[6],
            }
            for r in rows
        ]
    )


@app.route("/api/server/<int:server_id>/series")
@login_required
def api_server_series(server_id):
    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return jsonify({"error": "Forbidden"}), 403
    try:
        limit = min(int(request.args.get("limit", 3600)), 10000)
    except ValueError:
        limit = 3600
    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "SELECT created_at, usage_gib FROM traffic_samples WHERE server_id=? ORDER BY id DESC LIMIT ?",
        (server_id, limit),
    )
    rows = list(reversed(c.fetchall()))
    conn.close()
    return jsonify([{"t": r[0], "traffic_gb": r[1]} for r in rows])


@app.route("/events")
@perm_required("events_view")
def events_page():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT created_at, level, message FROM events ORDER BY id DESC LIMIT 200")
    rows = [{"created_at": r[0], "level": r[1], "message": r[2]} for r in c.fetchall()]
    conn.close()
    return render_template("events.html", events=rows)


@app.route("/monitor/<int:server_id>")
@login_required
def monitor_server(server_id):
    if is_license_expired() and session.get("role") != "owner":
        return jsonify({"error": "License expired", "server_status": "expired"}), 403

    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return jsonify({"error": "Forbidden", "server_status": "forbidden"}), 403

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        "SELECT ip, username, password, traffic_limit, telegram_chat_id, reset_date, name, COALESCE(traffic_usage, 0), esxi_host_id FROM servers WHERE id=?",
        (server_id,),
    )
    server = c.fetchone()
    if server:
        ip, username, password, traffic_limit, telegram_chat_id, reset_date, name, db_traffic_usage, esxi_host_id = server
        db_traffic_usage = float(db_traffic_usage or 0.0)
        traffic_limit = float(traffic_limit or 0.0)
        try:
            fb_u, fb_p = get_vm_fallback_creds()
            ssh, _, _ = esxi_manager.connect_vm_with_fallback(ip, port=22, user=username, password=password, timeout=10, fallback_user=fb_u, fallback_password=fb_p)
            nic = detect_iface(ssh)
            command = (
                "nproc; "
                "awk '/^cpu /{u=$2+$4; t=$2+$4+$5; if(t>0) printf \"%.1f\\n\", (u*100)/t; else print 0}' /proc/stat; "
                "free -m | awk '/Mem:/ {print $2}'; "
                "free -m | awk '/Mem:/ {if($2>0) printf \"%.1f\\n\", ($3*100)/$2; else print 0}'; "
                f"R1=$(cat /sys/class/net/{nic}/statistics/rx_bytes 2>/dev/null || echo 0); "
                f"T1=$(cat /sys/class/net/{nic}/statistics/tx_bytes 2>/dev/null || echo 0); "
                "sleep 1; "
                f"R2=$(cat /sys/class/net/{nic}/statistics/rx_bytes 2>/dev/null || echo 0); "
                f"T2=$(cat /sys/class/net/{nic}/statistics/tx_bytes 2>/dev/null || echo 0); "
                "awk -v r1=$R1 -v r2=$R2 'BEGIN{printf \"%.2f\\n\", ((r2-r1)*8)/1000000}'; "
                "awk -v t1=$T1 -v t2=$T2 'BEGIN{printf \"%.2f\\n\", ((t2-t1)*8)/1000000}'; "
                "df -BG / | awk 'NR==2 {gsub(\"G\",\"\",$2); print $2}'; "
                "echo 0; echo 0; echo 0"
            )
            _, stdout, _ = ssh.exec_command(command)
            raw_output = stdout.read().decode().strip()
            output = raw_output.split("\n")

            def safe_float(idx: int) -> float:
                try:
                    return float(output[idx].strip().rstrip("G")) if len(output) > idx and output[idx].strip() else 0.0
                except ValueError:
                    return 0.0

            total_cpu = int(safe_float(0))
            cpu_usage = safe_float(1)
            total_ram = int(safe_float(2))
            ram_usage = safe_float(3)
            download = safe_float(4)
            upload = safe_float(5)
            total_network = upload + download
            total_disk = safe_float(6)
            disk_read = safe_float(7) / 1024.0
            disk_write = safe_float(8) / 1024.0
            # Traffic usage is strictly measured from ESXi vSwitch by monitor_servers()
            traffic_usage = db_traffic_usage
            traffic_remaining = max(0.0, traffic_limit - traffic_usage) if traffic_limit > 0 else 0.0

            now_iso = datetime.datetime.utcnow().isoformat()
            ping_result = subprocess.run(["ping", "-c", "1", "-W", "2", ip], capture_output=True, text=True)
            ping_time = (
                float(ping_result.stdout.split("time=")[1].split()[0])
                if "time=" in ping_result.stdout
                else 0.0
            )
            ssh.close()
            conn.close()

            data = {
                "total_cpu": total_cpu,
                "cpu_usage": cpu_usage,
                "total_ram": total_ram,
                "ram_usage": ram_usage,
                "upload": upload,
                "download": download,
                "total_network": total_network,
                "total_disk": total_disk,
                "disk_read": disk_read,
                "disk_write": disk_write,
                "traffic_limit": traffic_limit,
                "traffic_usage": traffic_usage,
                "traffic_remaining": round(traffic_remaining, 2),
                "ping_time": ping_time,
                "ping_france_time": 0.0,
                "server_status": "active",
            }
            return jsonify(data)
        except paramiko.AuthenticationException:
            conn.close()
            return jsonify({
                "error": "رمز عبور SSH سرور با پنل مطابقت ندارد (اگر رمز root سرور را عوض کرده‌اید، از پنل هماهنگ کنید).",
                "server_status": "auth_error",
            }), 200
        except Exception as e:
            conn.close()
            safe_err = esxi_manager.redact_secrets(e, [password or ""])
            return jsonify({"error": safe_err, "server_status": "offline"}), 200
    conn.close()
    return jsonify({"error": "Server not found"}), 404


@app.route("/generate_license", methods=["GET", "POST"])
@owner_required
def generate_license():
    conn = get_db_connection()
    c = conn.cursor()
    license_key = None
    days_valid = None
    expiry_date = None
    if request.method == "POST":
        raw_days = request.form.get("days_valid") or request.form.get("days") or "30"
        try:
            days_valid = max(1, int(raw_days))
        except ValueError:
            days_valid = 30
        raw_chars = "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=16))
        license_key = f"CC-{raw_chars[:4]}-{raw_chars[4:8]}-{raw_chars[8:12]}-{raw_chars[12:16]}"
        expiry_date = (datetime.datetime.now() + datetime.timedelta(days=days_valid)).strftime("%Y-%m-%d")
        c.execute("INSERT INTO licenses (license_key, expiry_date, trial_active) VALUES (?, ?, 0)", (license_key, expiry_date))
        conn.commit()

    c.execute("SELECT id, license_key, expiry_date, trial_active FROM licenses ORDER BY id DESC LIMIT 30")
    all_licenses = [
        {"id": r[0], "license_key": r[1], "expiry_date": r[2], "is_trial": bool(r[3])}
        for r in c.fetchall()
    ]
    conn.close()
    return render_template(
        "generate_license.html",
        license_key=license_key,
        days_valid=days_valid,
        expiry_date=expiry_date,
        all_licenses=all_licenses,
    )


@app.route("/register_license", methods=["GET", "POST"])
@login_required
def register_license():
    if session.get("role") not in ["admin", "owner"]:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        license_key = request.form.get("license_key", "").strip()
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT license_key, expiry_date, trial_active FROM licenses WHERE license_key=?", (license_key,))
        result = c.fetchone()
        conn.close()
        if result:
            _, expiry_date, trial_active = result
            current_date = time.strftime("%Y-%m-%d")
            if expiry_date > current_date:
                with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "license_key": license_key,
                            "register_date": datetime.datetime.now().strftime("%Y-%m-%d"),
                            "expiry_date": expiry_date,
                            "is_trial": trial_active == 1,
                        },
                        f,
                    )
                return redirect(url_for("license_result", license_key=license_key, valid="True"))
        return redirect(url_for("license_result", license_key=license_key, valid="False"))
    return render_template("register_license.html")


@app.route("/license_result/<license_key>/")
@app.route("/license_result/<license_key>/<valid>")
@login_required
def license_result(license_key, valid=None):
    if valid is None:
        valid = request.args.get("valid", "False")
    is_valid = str(valid).lower() == "true"
    time_left, is_trial = get_remaining_time()
    return render_template(
        "license_result.html",
        license_key=license_key,
        valid=is_valid,
        time_left=time_left,
        days_left=time_left["days"],
        is_trial=is_trial,
    )


# ==============================================================================
# Proxy-Aware Dynamic Telegram Poller & Traffic Monitor Thread
# Supports configurable SOCKS5/HTTP proxy (TELEGRAM_PROXY env var) and live token updates
# ==============================================================================
ADMIN_REJECT_WAIT = {}  # {chat_id_str: payment_request_id}


def send_telegram_alert(chat_id: str | int, text: str):
    if not chat_id or str(chat_id) == "YOUR_CHAT_ID":
        return
    tg_api_request("sendMessage", data={"chat_id": str(chat_id), "text": text, "parse_mode": "Markdown"})


def _handle_tg_update(upd: dict):
    cfg = get_system_settings()
    admin_chat = (cfg.get("admin_chat_id") or "").strip()

    # 1. Handle Callback Queries (Approve / Reject Receipts & Server Menu)
    if "callback_query" in upd:
        cq = upd["callback_query"]
        cq_id = cq.get("id")
        data = cq.get("data", "")
        msg = cq.get("message", {})
        chat_id = str(msg.get("chat", {}).get("id", ""))
        message_id = msg.get("message_id")

        if data.startswith("pwreset_approve:") or data.startswith("pwreset_reject:"):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            act_part, req_part = data.split(":", 1)
            ok_pr, pr_msg = decide_password_reset_request(
                int(req_part),
                "approve" if act_part == "pwreset_approve" else "reject",
                "ربات تلگرام مدیر",
            )
            if message_id:
                tg_api_request(
                    "editMessageReplyMarkup",
                    data={"chat_id": chat_id, "message_id": message_id, "reply_markup": json.dumps({"inline_keyboard": []})},
                )
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": pr_msg[:190], "show_alert": True})
            send_telegram_alert(chat_id, pr_msg)
            return

        if data.startswith("kyc_ban:") or data.startswith("kyc_unban:") or data.startswith("kyc_verify:"):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            action_part, uid_part = data.split(":", 1)
            target_uid = int(uid_part)
            if action_part == "kyc_ban":
                ok_res, res_msg = ban_or_unban_user(target_uid, ban=True, reason="مسدودشده در بررسی احراز هویت", actor="ربات تلگرام")
                if ok_res and message_id:
                    tg_api_request(
                        "editMessageReplyMarkup",
                        data={
                            "chat_id": chat_id,
                            "message_id": message_id,
                            "reply_markup": json.dumps({"inline_keyboard": [[{"text": "✅ رفع بن کاربر", "callback_data": f"kyc_unban:{target_uid}"}]]}),
                        },
                    )
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": res_msg[:190], "show_alert": True})
                return
            if action_part == "kyc_unban":
                ok_res, res_msg = ban_or_unban_user(target_uid, ban=False, actor="ربات تلگرام")
                if ok_res and message_id:
                    tg_api_request(
                        "editMessageReplyMarkup",
                        data={
                            "chat_id": chat_id,
                            "message_id": message_id,
                            "reply_markup": json.dumps({"inline_keyboard": [[{"text": "🚫 بن کردن کاربر", "callback_data": f"kyc_ban:{target_uid}"}]]}),
                        },
                    )
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": res_msg[:190], "show_alert": True})
                return
            if action_part == "kyc_verify":
                conn = get_db_connection()
                c = conn.cursor()
                c.execute("UPDATE users SET kyc_status='verified', kyc_reject_reason=NULL WHERE id=?", (target_uid,))
                conn.commit()
                conn.close()
                if message_id:
                    tg_api_request(
                        "editMessageReplyMarkup",
                        data={
                            "chat_id": chat_id,
                            "message_id": message_id,
                            "reply_markup": json.dumps({"inline_keyboard": [[{"text": "🚫 بن کردن کاربر", "callback_data": f"kyc_ban:{target_uid}"}]]}),
                        },
                    )
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": f"✅ احراز هویت کاربر #{target_uid} تایید شد.", "show_alert": True})
                return

        if data.startswith("pay_approve:"):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            req_id = int(data.split(":")[1])
            ok, result_msg = decide_payment_request(req_id, "approve", "ربات تلگرام")
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": result_msg[:190], "show_alert": True})
            return

        if data.startswith("pay_reject:"):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            req_id = int(data.split(":")[1])
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT status FROM payment_requests WHERE id=?", (req_id,))
            r_st = c.fetchone()
            conn.close()
            if not r_st or r_st[0] != "pending":
                tg_api_request(
                    "answerCallbackQuery",
                    data={"callback_query_id": cq_id, "text": "⚠️ این درخواست قبلاً بسته شده است و قابل تغییر نیست.", "show_alert": True},
                )
                return
            ADMIN_REJECT_WAIT[chat_id] = req_id
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "لطفاً علت رد شدن را بنویسید."})
            tg_api_request(
                "sendMessage",
                data={
                    "chat_id": chat_id,
                    "text": f"📝 لطفاً *علت رد شدن درخواست شماره #{req_id}* را در قالب یک پیام متنی ارسال کنید (نوشتن علت الزامی است؛ برای انصراف `/cancel` را بفرستید):",
                    "parse_mode": "Markdown",
                },
            )
            return

        tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id})

        if data.startswith("list_servers"):
            conn = get_db_connection()
            c = conn.cursor()
            if admin_chat and chat_id == admin_chat:
                c.execute("SELECT id, ip, name, is_suspended, traffic_usage, traffic_limit FROM servers WHERE active=1 ORDER BY id DESC LIMIT 15")
            else:
                c.execute(
                    "SELECT s.id, s.ip, s.name, s.is_suspended, s.traffic_usage, s.traffic_limit FROM servers s "
                    "JOIN user_servers us ON s.id = us.server_id JOIN users u ON us.user_id = u.id "
                    "WHERE u.telegram_chat_id=? AND s.active=1 ORDER BY s.id DESC LIMIT 15",
                    (chat_id,),
                )
            rows = c.fetchall()
            conn.close()
            if not rows:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "text": "⚠️ هیچ سروری برای حساب شما ثبت نشده است."})
                return
            lines = ["🖥️ *لیست سرورهای فعال:*\n"]
            for r in rows:
                st = "🔴 مسدود" if r[3] else "🟢 آنلاین"
                lines.append(f"• *{r[2]}* (`{r[1]}`) — {st} | مصرف: `{(r[4] or 0):.1f}/{r[5] or 0:g} GiB`")
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": "\n".join(lines), "parse_mode": "Markdown"})
            return

    # 2. Handle Text Messages & Commands
    if "message" in upd:
        msg = upd["message"]
        chat_id = str(msg.get("chat", {}).get("id", ""))
        text = (msg.get("text") or "").strip()
        if not text:
            return

        # Auto-register Support Group with /set-pogroup (or /set_pogroup)
        if text.startswith("/set-pogroup") or text.startswith("/set_pogroup"):
            chat_type = msg.get("chat", {}).get("type", "")
            if chat_type not in ("group", "supergroup"):
                tg_api_request(
                    "sendMessage",
                    data={
                        "chat_id": chat_id,
                        "reply_to_message_id": msg.get("message_id"),
                        "text": "⚠️ این دستور را باید داخل **گروه پشتیبانی** (جایی که ربات ادمین است) ارسال کنید.",
                        "parse_mode": "Markdown",
                    },
                )
                return
            sender_id = msg.get("from", {}).get("id")
            is_grp_admin = False
            if admin_chat and str(sender_id) == str(admin_chat):
                is_grp_admin = True
            elif sender_id:
                mem_res = tg_api_request("getChatMember", data={"chat_id": chat_id, "user_id": sender_id})
                mem_status = (mem_res.get("result") or {}).get("status", "")
                if mem_status in ("creator", "administrator"):
                    is_grp_admin = True
            if not is_grp_admin:
                tg_api_request(
                    "sendMessage",
                    data={
                        "chat_id": chat_id,
                        "reply_to_message_id": msg.get("message_id"),
                        "text": "⛔ فقط ادمین‌های گروه یا مدیر کل پنل مجاز به ثبت گروه پشتیبانی هستند.",
                    },
                )
                return
            set_system_setting("support_group_chat_id", chat_id)
            grp_title = msg.get("chat", {}).get("title") or "گروه پشتیبانی"
            tg_api_request(
                "sendMessage",
                data={
                    "chat_id": chat_id,
                    "reply_to_message_id": msg.get("message_id"),
                    "text": (
                        f"✅ گروه *«{grp_title}»* با شناسه `{chat_id}` با موفقیت به عنوان **گروه پشتیبانی آنلاین سایت** ثبت شد!\n\n"
                        "از این پس پیام‌های چت آنلاین مشتریان مستقیماً به این گروه ارسال می‌شود و با Reply روی هر پیام، پاسخ در چت‌باکس سایت نمایش داده خواهد شد."
                    ),
                    "parse_mode": "Markdown",
                },
            )
            return

        # Command to reveal Group/Chat ID for Live Chat setup
        if text.startswith("/chatid"):
            tg_api_request(
                "sendMessage",
                data={
                    "chat_id": chat_id,
                    "reply_to_message_id": msg.get("message_id"),
                    "text": f"🆔 شناسه عددی این چت/گروه:\n`{chat_id}`\n\nاین شناسه را در بخش «تنظیمات ربات و چت آنلاین» پنل مدیریت وارد کنید.",
                    "parse_mode": "Markdown",
                },
            )
            return

        # Handle Admin /ban command (Reply on #CHAT-<id> message) -> Ban IP on server & panel
        reply_to = msg.get("reply_to_message")
        if reply_to and not msg.get("from", {}).get("is_bot", False) and re.match(r"^/ban(?:@\w+)?(?:\s|$)", text.strip()):
            sender_id = msg.get("from", {}).get("id")
            is_adm_ok = bool(admin_chat and str(sender_id) == str(admin_chat))
            if not is_adm_ok and sender_id:
                mem_res = tg_api_request("getChatMember", data={"chat_id": chat_id, "user_id": sender_id})
                if (mem_res.get("result") or {}).get("status", "") in ("creator", "administrator"):
                    is_adm_ok = True
            if not is_adm_ok:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": "⛔ فقط ادمین‌های مجاز می‌توانند IP را مسدود کنند."})
                return

            replied_tg_id = reply_to.get("message_id")
            replied_text = reply_to.get("text") or reply_to.get("caption") or ""
            sess_id = None
            target_ip = ""
            conn = get_db_connection()
            c = conn.cursor()
            if replied_tg_id:
                c.execute("SELECT session_id FROM live_chat_messages WHERE tg_message_id=? LIMIT 1", (int(replied_tg_id),))
                r_row = c.fetchone()
                if r_row:
                    sess_id = r_row[0]
            if not sess_id:
                m_chat = re.search(r"\[#CHAT-(\d+)\]", replied_text)
                if m_chat:
                    sess_id = int(m_chat.group(1))
            if sess_id:
                c.execute("SELECT visitor_ip FROM live_chat_sessions WHERE id=? LIMIT 1", (sess_id,))
                ip_row = c.fetchone()
                if ip_row and ip_row[0]:
                    target_ip = str(ip_row[0]).strip()
            conn.close()

            if not target_ip:
                m_ip = re.search(r"IP:\s*([0-9a-fA-F:\.]+)", replied_text)
                if m_ip:
                    target_ip = m_ip.group(1).strip()

            if not target_ip:
                tg_api_request(
                    "sendMessage",
                    data={
                        "chat_id": chat_id,
                        "reply_to_message_id": msg.get("message_id"),
                        "text": "⚠️ آدرس IP برای این پیام ثبت نشده است (مربوط به قبل از فعال‌سازی ثبت IP یا پیام نامعتبر است).",
                    },
                )
                return

            adm_from = msg.get("from", {})
            adm_name = f"{adm_from.get('first_name', '')} {adm_from.get('last_name', '')}".strip() or "Telegram Admin"
            ban_reason = re.sub(r"^/ban(?:@\w+)?\s*", "", text.strip()) or f"مسدودشده از چت #CHAT-{sess_id or '?'}"
            ok_ban, ban_msg = ban_ip_on_server(target_ip, reason=ban_reason, banned_by=adm_name)
            tg_api_request(
                "sendMessage",
                data={
                    "chat_id": chat_id,
                    "reply_to_message_id": msg.get("message_id"),
                    "text": f"{'🚫' if ok_ban else '⚠️'} {ban_msg}",
                    "parse_mode": "Markdown",
                },
            )
            return

        if not msg.get("from", {}).get("is_bot", False) and re.match(r"^/unban(?:@\w+)?\s+", text.strip()):
            sender_id = msg.get("from", {}).get("id")
            is_adm_ok = bool(admin_chat and str(sender_id) == str(admin_chat))
            if not is_adm_ok and sender_id:
                mem_res = tg_api_request("getChatMember", data={"chat_id": chat_id, "user_id": sender_id})
                if (mem_res.get("result") or {}).get("status", "") in ("creator", "administrator"):
                    is_adm_ok = True
            if not is_adm_ok:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": "⛔ دسترسی غیرمجاز."})
                return
            unban_ip = re.sub(r"^/unban(?:@\w+)?\s+", "", text.strip()).split()[0]
            ok_ub, ub_msg = unban_ip_on_server(unban_ip)
            tg_api_request(
                "sendMessage",
                data={
                    "chat_id": chat_id,
                    "reply_to_message_id": msg.get("message_id"),
                    "text": f"{'✅' if ok_ub else '⚠️'} {ub_msg}",
                    "parse_mode": "Markdown",
                },
            )
            return

        # Handle Admin Reply in Telegram Support Group -> Forward to Website Live Chatbox
        if reply_to and not msg.get("from", {}).get("is_bot", False) and not text.startswith("/"):
            replied_tg_id = reply_to.get("message_id")
            sess_id = None
            conn = get_db_connection()
            c = conn.cursor()
            if replied_tg_id:
                c.execute("SELECT session_id FROM live_chat_messages WHERE tg_message_id=? LIMIT 1", (int(replied_tg_id),))
                r_row = c.fetchone()
                if r_row:
                    sess_id = r_row[0]
            if not sess_id:
                replied_text = reply_to.get("text") or reply_to.get("caption") or ""
                m_chat = re.search(r"\[#CHAT-(\d+)\]", replied_text)
                if m_chat:
                    sess_id = int(m_chat.group(1))
            if sess_id:
                adm_from = msg.get("from", {})
                adm_name = (f"{adm_from.get('first_name', '')} {adm_from.get('last_name', '')}".strip() or "پشتیبانی آیرون کور کلود")
                now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
                c.execute(
                    "INSERT INTO live_chat_messages (session_id, sender, sender_name, message_text, tg_message_id, created_at) VALUES (?, 'admin', ?, ?, ?, ?)",
                    (sess_id, adm_name, text, msg.get("message_id"), now_iso),
                )
                c.execute("UPDATE live_chat_sessions SET updated_at=? WHERE id=?", (now_iso, sess_id))
                conn.commit()
                conn.close()
                tg_api_request(
                    "sendMessage",
                    data={
                        "chat_id": chat_id,
                        "reply_to_message_id": msg.get("message_id"),
                        "text": f"✅ پاسخ شما در چت آنلاین سایت برای مشتری (#CHAT-{sess_id}) ثبت شد.",
                    },
                )
                return
            conn.close()

        if text == "/cancel" and chat_id in ADMIN_REJECT_WAIT:
            ADMIN_REJECT_WAIT.pop(chat_id, None)
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": "✅ عملیات رد درخواست لغو شد."})
            return

        # If Admin is currently writing the mandatory rejection reason for a payment request
        if chat_id in ADMIN_REJECT_WAIT and not text.startswith("/"):
            req_id = ADMIN_REJECT_WAIT.pop(chat_id)
            ok, result_msg = decide_payment_request(req_id, "reject", "ربات تلگرام", reject_reason=text)
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": f"{'✅' if ok else '⚠️'} {result_msg}"})
            return

        if text.startswith("/start"):
            first_name = msg.get("from", {}).get("first_name", "کاربر")
            username = msg.get("from", {}).get("username", "")
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("INSERT OR IGNORE INTO telegram_users (chat_id, first_name, username) VALUES (?, ?, ?)", (chat_id, first_name, username))
            conn.commit()
            conn.close()
            kb = {
                "inline_keyboard": [
                    [{"text": "🖥️ مشاهده سرورها و مصرف حجم", "callback_data": "list_servers_1"}],
                ]
            }
            welcome = (
                f"✨ سلام *{first_name}* عزیز، به ربات رسمی *آیرون کور کلود (IronCore Cloud)* خوش آمدید!\n\n"
                f"🆔 چت آیدی شما: `{chat_id}`\n"
                "می‌توانید این شناسه را در بخش پروفایل پنل وب وارد کنید تا وضعیت فیش‌های واریزی و هشدارهای ترافیک برایتان ارسال شود."
            )
            if admin_chat and chat_id == admin_chat:
                welcome += "\n\n👑 *دسترسی مدیریت فعال است:* فیش‌های واریزی مشتریان به صورت آنی برای تایید یا رد به همین چت ارسال می‌شوند."
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": welcome, "parse_mode": "Markdown", "reply_markup": json.dumps(kb)})


def telegram_dynamic_poller():
    """Continuously polls Telegram updates using live token & SOCKS5 proxy from system_settings."""
    offset = 0
    while True:
        try:
            cfg = get_system_settings()
            token = (cfg.get("telegram_bot_token") or "").strip()
            if not token or token == "YOUR_BOT_TOKEN":
                time.sleep(5)
                continue
            res = tg_api_request("getUpdates", data={"offset": offset, "timeout": 10}, timeout=16)
            if res.get("ok") and isinstance(res.get("result"), list):
                for upd in res["result"]:
                    offset = max(offset, int(upd.get("update_id", 0)) + 1)
                    try:
                        _handle_tg_update(upd)
                    except Exception as he:
                        logging.error("Error handling Telegram update: %s", esxi_manager.redact_secrets(he, [token]))
            else:
                time.sleep(4)
        except Exception as e:
            logging.error("Telegram poller loop error: %s", esxi_manager.redact_secrets(e))
            time.sleep(5)


def monitor_servers():
    while True:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute(
            """SELECT s.id, s.ip, s.username, s.password, s.traffic_limit, s.telegram_chat_id, s.traffic_usage,
                      s.reset_date, s.name, s.esxi_host_id, s.vmid, s.vm_name, s.is_suspended,
                      COALESCE(s.last_esxi_rx_bytes, 0), COALESCE(s.last_esxi_tx_bytes, 0),
                      h.ip, h.port, h.username, h.password
               FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.active=1"""
        )
        servers = c.fetchall()
        conn.close()

        cfg = get_system_settings()
        admin_chat = (cfg.get("admin_chat_id") or "").strip()
        billing_mode = cfg.get("traffic_billing_mode", "download")

        for server in servers:
            (
                server_id,
                ip,
                username,
                password,
                traffic_limit,
                telegram_chat_id,
                traffic_usage,
                reset_date,
                name,
                esxi_host_id,
                vmid,
                vm_name,
                is_suspended,
                last_rx_bytes,
                last_tx_bytes,
                esxi_ip,
                esxi_port,
                esxi_user,
                esxi_pass,
            ) = server
            traffic_limit = float(traffic_limit or 0.0)
            curr_usage_gib = float(traffic_usage or 0.0)
            time.sleep(random.uniform(0.3, 1.2))
            conn = get_db_connection()
            c = conn.cursor()
            ssh = None
            try:
                now_iso = datetime.datetime.utcnow().isoformat()
                traffic_usage_new = curr_usage_gib

                # Read traffic strictly from ESXi vSwitch (never from inside the guest server)
                if esxi_host_id and esxi_ip and (vm_name or name):
                    ok_esxi, dl_bytes, ul_bytes, _ = esxi_manager.get_vm_network_stats_on_esxi(
                        esxi_ip, esxi_port, esxi_user, esxi_pass, vm_name or name
                    )
                    if ok_esxi:
                        # Ignore transient all-zero reads if VM previously had non-zero counters
                        if dl_bytes == 0 and ul_bytes == 0 and (last_rx_bytes > 0 or last_tx_bytes > 0):
                            logging.warning(f"Transient zero ESXi counters for server {server_id} ({ip}); keeping baseline.")
                        else:
                            # First poll of an already-running VM (no baseline yet): record baseline without billing old uptime
                            if last_rx_bytes == 0 and last_tx_bytes == 0 and curr_usage_gib == 0 and (dl_bytes + ul_bytes) > (50 * 1024 * 1024):
                                delta_bytes = 0
                            else:
                                # Handle VM reboot counter reset via Delta Accumulator
                                delta_dl = (dl_bytes - last_rx_bytes) if dl_bytes >= last_rx_bytes else dl_bytes
                                delta_ul = (ul_bytes - last_tx_bytes) if ul_bytes >= last_tx_bytes else ul_bytes

                                if billing_mode == "download":
                                    delta_bytes = max(0, delta_dl)
                                elif billing_mode == "upload":
                                    delta_bytes = max(0, delta_ul)
                                else:
                                    delta_bytes = max(0, delta_dl + delta_ul)

                                # Sanity cap: >50 GiB in a single ~10s poll (>40 Gbps) indicates counter desync; re-baseline
                                if delta_bytes > (50 * (1024 ** 3)):
                                    logging.warning(
                                        f"Anomalous ESXi delta ({delta_bytes} bytes) for server {server_id} ({ip}); re-baselining without billing spike."
                                    )
                                    delta_bytes = 0

                            traffic_usage_new = round(curr_usage_gib + (delta_bytes / (1024.0 ** 3)), 6)
                            c.execute(
                                "UPDATE servers SET last_esxi_rx_bytes=?, last_esxi_tx_bytes=? WHERE id=?",
                                (dl_bytes, ul_bytes, server_id),
                            )

                c.execute(
                    "UPDATE servers SET traffic_usage=?, updated_at=? WHERE id=?",
                    (traffic_usage_new, now_iso, server_id),
                )
                c.execute(
                    "INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, ?, ?)",
                    (server_id, traffic_usage_new, now_iso),
                )
                conn.commit()

                if traffic_limit > 0 and traffic_usage_new > traffic_limit:
                    if esxi_host_id and vmid and not is_suspended and esxi_ip:
                        esxi_manager.set_vnic_connection(
                            esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, connected=False
                        )
                        c.execute("UPDATE servers SET is_suspended=1 WHERE id=?", (server_id,))
                        conn.commit()
                        msg = (
                            f"🚨 *اتمام ترافیک:* پورت شبکه سرور {name} ({ip}) در ESXi مسدود شد "
                            f"({traffic_usage_new:.2f} GiB > {traffic_limit:.2f} GiB). برای اتصال مجدد، ترافیک را از پنل شارژ کنید."
                        )
                        c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)", (server_id, msg, now_iso))
                        conn.commit()
                        if telegram_chat_id:
                            send_telegram_alert(telegram_chat_id, msg)
                        if admin_chat:
                            send_telegram_alert(admin_chat, msg)
                    elif not is_suspended and ssh is not None:
                        ssh.exec_command("sudo shutdown -h now")

                elif is_suspended and traffic_usage_new <= traffic_limit and esxi_host_id and vmid and esxi_ip:
                    esxi_manager.set_vnic_connection(
                        esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, connected=True
                    )
                    c.execute("UPDATE servers SET is_suspended=0 WHERE id=?", (server_id,))
                    conn.commit()
                    msg = f"✅ *شارژ ترافیک:* پورت شبکه سرور {name} ({ip}) در ESXi مجدداً فعال گردید."
                    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (server_id, msg, now_iso))
                    conn.commit()
                    if telegram_chat_id:
                        send_telegram_alert(telegram_chat_id, msg)

                if ssh is not None:
                    ssh.close()
            except Exception as e:
                logging.error(f"Error monitoring {ip}: {e}")
            finally:
                conn.close()

        time.sleep(10)



_LAST_BACKUP_MEM_TS = 0.0
_LAST_HOURLY_MEM_TS = 0.0


def daily_lifecycle_and_backup_worker():
    """
    Runs in background:
    1. Sends database.db backup to Owner (marmmr) on Telegram every 24 hours.
    2. Sends hourly traffic report every 1 hour.
    3. Checks server expiration dates: sends 3-day warning and auto-suspends ESXi vNIC on expiry.
    """
    global _LAST_BACKUP_MEM_TS, _LAST_HOURLY_MEM_TS
    while True:
        try:
            cfg = get_system_settings()
            # 1. Check 24-hour Database Backup schedule
            last_bk_str = (cfg.get("last_db_backup_at") or "").strip()
            due_for_backup = False
            if not last_bk_str:
                due_for_backup = True
            else:
                try:
                    last_dt = datetime.datetime.strptime(last_bk_str, "%Y-%m-%d %H:%M:%S")
                    if (datetime.datetime.utcnow() - last_dt).total_seconds() >= 86400:
                        due_for_backup = True
                except Exception:
                    due_for_backup = True

            if due_for_backup and (time.time() - _LAST_BACKUP_MEM_TS) >= 86400:
                _LAST_BACKUP_MEM_TS = time.time()
                send_database_backup_to_owner(force=False)

            # 1b. Check 1-hour (3600s) Main Server + ESXi Hosts Traffic Report
            last_hr_str = (cfg.get("last_hourly_traffic_report_at") or "").strip()
            due_for_hourly = False
            if not last_hr_str:
                due_for_hourly = True
            else:
                try:
                    last_hr_dt = datetime.datetime.strptime(last_hr_str, "%Y-%m-%d %H:%M:%S")
                    if (datetime.datetime.utcnow() - last_hr_dt).total_seconds() >= 3600:
                        due_for_hourly = True
                except Exception:
                    due_for_hourly = True

            if due_for_hourly and (time.time() - _LAST_HOURLY_MEM_TS) >= 3600:
                _LAST_HOURLY_MEM_TS = time.time()
                send_hourly_traffic_report_to_admin()

            # 2. Check Server Expiration (3-day warning + Auto-Suspend on expiry)
            today_date = datetime.datetime.utcnow().date()
            today_str = today_date.strftime("%Y-%m-%d")
            warn_threshold = (today_date + datetime.timedelta(days=3)).strftime("%Y-%m-%d")
            admin_chat = (cfg.get("admin_chat_id") or "").strip()

            conn = get_db_connection()
            c = conn.cursor()
            c.execute(
                """SELECT s.id, s.name, s.ip, s.expires_at, s.expiry_warned_at, s.is_suspended,
                          s.vmid, s.esxi_host_id, s.telegram_chat_id, COALESCE(s.post_expiry_notified, 0),
                          h.ip, h.port, h.username, h.password
                   FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id
                   WHERE s.active=1 AND s.expires_at IS NOT NULL AND s.expires_at != ''"""
            )
            srv_rows = c.fetchall()

            for sr in srv_rows:
                sid, sname, sip, exp_at, warned_at, is_susp, vmid, host_id, srv_tg, post_notified, esxi_ip, esxi_port, esxi_u, esxi_p = sr
                # Find linked user telegram chat id & username
                c.execute(
                    "SELECT u.telegram_chat_id, u.username, COALESCE(u.full_name, u.username) FROM users u JOIN user_servers us ON u.id=us.user_id WHERE us.server_id=? LIMIT 1",
                    (sid,),
                )
                ur = c.fetchone()
                user_tg = (ur[0].strip() if ur and ur[0] else "") or (srv_tg or "").strip()
                owner_uname = ur[1] if ur else "نامشخص"
                owner_fname = ur[2] if ur else "مشتری"

                # Expired -> Auto-Suspend vNIC on ESXi & notify User + Management!
                if exp_at < today_str and not is_susp:
                    if host_id and vmid and esxi_ip:
                        get_hypervisor_adapter(host=esxi_ip, port=esxi_port, username=esxi_u, password=esxi_p).set_vnic_connection(vmid, connected=False)
                    c.execute("UPDATE servers SET is_suspended=1 WHERE id=?", (sid,))
                    now_iso = datetime.datetime.utcnow().isoformat()
                    user_msg = (
                        f"⛔ *سررسید ماهانه و تعلیق خودکار:* مهلت سرویس *{sname}* (`{sip}`) در تاریخ `{exp_at}` به پایان رسید و پورت شبکه مسدود شد. "
                        "جهت بازگشایی، از پنل کاربری اقدام به تمدید نمایید."
                    )
                    adm_msg = (
                        f"⛔ *پایان مهلت و مسدودسازی شبکه:* تاریخ سررسید سرور *{sname}* (`{sip}`) متعلق به کاربر *{owner_fname}* (`{owner_uname}`) "
                        f"در تاریخ `{exp_at}` به پایان رسید و شبکه آن ساسپند شد."
                    )
                    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)", (sid, adm_msg, now_iso))
                    conn.commit()
                    if user_tg:
                        send_telegram_alert(user_tg, user_msg)
                    if admin_chat:
                        send_telegram_alert(admin_chat, adm_msg)

                # 3 Days After Expiry -> Notify Management to Release IP & Delete VM from ESXi!
                elif exp_at < today_str and is_susp and not post_notified:
                    try:
                        exp_dt_obj = datetime.datetime.strptime(exp_at, "%Y-%m-%d").date()
                        if (today_date - exp_dt_obj).days >= 3:
                            c.execute("UPDATE servers SET post_expiry_notified=1 WHERE id=?", (sid,))
                            now_iso = datetime.datetime.utcnow().isoformat()
                            del_msg = (
                                f"🗑️ *هشدار ۳ روز پس از انقضا (آزادسازی IP و حذف سرور):*\n"
                                f"سرور *{sname}* (`{sip}`) متعلق به کاربر *{owner_fname}* (`{owner_uname}`) ۳ روز پیش در تاریخ `{exp_at}` منقضی شده و هنوز تمدید نشده است.\n"
                                "لطفاً از بخش «مدیریت سرورها» در پنل، دکمه **حذف کامل از ESXi و آزادسازی IP** را بزنید."
                            )
                            c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)", (sid, del_msg, now_iso))
                            conn.commit()
                            if admin_chat:
                                send_telegram_alert(admin_chat, del_msg)
                    except Exception:
                        pass

                # 3 Days or Less Remaining -> Send Renewal Warning
                elif today_str <= exp_at <= warn_threshold and not warned_at:
                    c.execute("UPDATE servers SET expiry_warned_at=? WHERE id=?", (today_str, sid))
                    now_iso = datetime.datetime.utcnow().isoformat()
                    warn_msg = (
                        f"⏳ *یادآوری تمدید سرویس:* سرویس *{sname}* (`{sip}`) در تاریخ `{exp_at}` منقضی می‌شود. "
                        "لطفاً پیش از سررسید از پنل کاربری اقدام به تمدید ماهانه کنید تا شبکه قطع نشود."
                    )
                    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'warning', ?, ?)", (sid, warn_msg, now_iso))
                    conn.commit()
                    if user_tg:
                        send_telegram_alert(user_tg, warn_msg)
                    if admin_chat:
                        send_telegram_alert(admin_chat, warn_msg)

            conn.close()
        except Exception as e:
            logging.error(f"Lifecycle/Backup worker error: {e}")

        time.sleep(300)  # Check every 5 minutes


def run_flask():
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False, use_reloader=False)


def main():
    init_db()
    init_default_license()
    startup_check()

    # Start dynamic Telegram poller thread (automatically uses proxy & live token from system_settings)
    tg_thread = threading.Thread(target=telegram_dynamic_poller, daemon=True)
    tg_thread.start()

    # Start background server traffic monitoring thread
    monitor_thread = threading.Thread(target=monitor_servers, daemon=True)
    lifecycle_thread = threading.Thread(target=daily_lifecycle_and_backup_worker, daemon=True)
    lifecycle_thread.start()
    hourly_thread = threading.Thread(target=hourly_billing_and_test_worker, daemon=True)
    hourly_thread.start()
    monitor_thread.start()

    run_flask()


if __name__ == "__main__":
    main()
