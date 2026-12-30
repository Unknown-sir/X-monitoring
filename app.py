import hashlib
import html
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

load_dotenv()

app = Flask(__name__)
try:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
except Exception:
    pass
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


def to_jalali_str(date_str: str) -> str:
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
        jm, jd = 1 + (days // 31), 1 + (days % 31)
    else:
        jm, jd = 7 + ((days - 186) // 30), 1 + ((days - 186) % 30)
    return f"{jy:04d}/{jm:02d}/{jd:02d}"


app.jinja_env.filters["jalali"] = to_jalali_str

RECEIPT_UPLOAD_DIR = os.path.join("static", "uploads", "receipts")
os.makedirs(RECEIPT_UPLOAD_DIR, exist_ok=True)
DEFAULT_TELEGRAM_PROXY = os.getenv("TELEGRAM_PROXY", "").strip()

logging.basicConfig(filename="app.log", level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")

RESET_DATE_RE = re.compile(r"^\d{4}-\d{2}$")
IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]+$")

cache = redis.Redis(host=os.getenv("REDIS_HOST", "localhost"), port=int(os.getenv("REDIS_PORT", "6379")), db=0)


def invalidate_servers_cache():
    try:
        for key in cache.scan_iter("servers:*"):
            cache.delete(key)
    except Exception:
        pass


DEFAULT_ENV = {
    "SECRET_KEY": "", "OWNER_USERNAME": "owner_admin", "OWNER_INITIAL_PASSWORD": "",
    "OWNER_PASSWORD_HASH": "", "TELEGRAM_TOKEN": "", "ADMIN_CHAT_ID": "", "TELEGRAM_PROXY": "",
    "SSH_KNOWN_HOSTS_PATH": "/etc/ironcore/known_hosts", "HYPERVISOR_PROVIDER": "esxi",
    "EMAIL_FROM": "", "EMAIL_PASSWORD": "", "SMTP_SERVER": "smtp.mailersend.net",
    "SMTP_PORT": "587", "DB_PASSWORD": "",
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

load_dotenv()


def _load_or_create_secret_key() -> str:
    env_key = (os.getenv("SECRET_KEY") or "").strip()
    if env_key and len(env_key) >= 24:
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
    return not stored_password or not str(stored_password).startswith(("scrypt:", "pbkdf2:"))


def _resolve_owner_initial_password_hash() -> str:
    pre_hash = (os.getenv("OWNER_PASSWORD_HASH") or "").strip()
    if pre_hash.startswith(("scrypt:", "pbkdf2:")):
        return pre_hash
    init_plain = (os.getenv("OWNER_INITIAL_PASSWORD") or "").strip()
    if init_plain:
        return generate_password_hash(init_plain)
    return generate_password_hash(secrets.token_urlsafe(18))


def verify_password(stored_password: str, provided_password: str) -> bool:
    if not stored_password or provided_password is None:
        return False
    if stored_password.startswith("pbkdf2:sha256:"):
        try:
            parts = stored_password.split("$")
            if len(parts) == 3:
                calc_hex = hashlib.pbkdf2_hmac("sha256", provided_password.encode("utf-8"), parts[1].encode("utf-8"), int(parts[0].split(":")[2])).hex()
                return secrets.compare_digest(calc_hex, parts[2])
        except (ValueError, TypeError):
            pass
    if stored_password.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_password, provided_password)
    return secrets.compare_digest(str(stored_password), str(provided_password))


def detect_iface(ssh) -> str:
    try:
        _, stdout, _ = ssh.exec_command("ip -o -4 route show to default | awk '{print $5}'")
        nic = stdout.read().decode().strip().splitlines()[0] if stdout else ""
        return nic if (nic and IFACE_RE.match(nic)) else "ens34"
    except Exception:
        return "ens34"


def build_vnstat_monthly_cmd(nic: str, reset_date: str | None, billing_mode: str = "download") -> str:
    safe_nic = nic if IFACE_RE.match(nic or "") else "ens34"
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
    try:
        total_rx = 0
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f.readlines()[2:]:
                if ":" in line:
                    iface, rest = line.split(":", 1)
                    if iface.strip() != "lo" and rest.split():
                        total_rx += int(rest.split()[0])
        return round(total_rx / (1024.0 ** 3), 2)
    except Exception:
        return 0.0


def send_hourly_traffic_report_to_admin() -> tuple[bool, str]:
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
    lines = ["📊 *گزارش ساعتی مصرف حجم آیرون کور کلود*", f"⚙️ *معیار محاسبه:* {mode_fa}", f"🖥️ *سرور پنل:* `{main_dl_gib:.2f} GiB`", ""]
    total_esxi_all = 0.0
    for hid, hname, hip in hosts:
        c.execute("SELECT COALESCE(SUM(traffic_usage), 0), COUNT(*) FROM servers WHERE esxi_host_id=? AND active=1", (hid,))
        hr = c.fetchone()
        h_sum, h_cnt = (float(hr[0] or 0.0), int(hr[1] or 0)) if hr else (0.0, 0)
        total_esxi_all += h_sum
        lines.append(f"🏢 *ESXi ({hname} - {hip}):* `{h_sum:.2f} GiB` ({h_cnt} سرور)")
    c.execute("SELECT COALESCE(SUM(traffic_usage), 0), COUNT(*) FROM servers WHERE esxi_host_id IS NULL AND active=1")
    non_esxi = c.fetchone()
    if non_esxi and int(non_esxi[1] or 0) > 0:
        lines.append(f"🌐 *سرورهای مستقل:* `{float(non_esxi[0] or 0.0):.2f} GiB` ({non_esxi[1]} سرور)")
    lines.append(f"\n📈 *مجموع مصرف:* `{(total_esxi_all + float((non_esxi[0] if non_esxi else 0) or 0)):.2f} GiB`")
    conn.close()
    res = tg_api_request("sendMessage", data={"chat_id": admin_chat, "text": "\n".join(lines), "parse_mode": "Markdown"})
    if res.get("ok"):
        set_system_setting("last_hourly_traffic_report_at", datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
        return True, "گزارش ساعتی مصرف حجم ارسال شد."
    return False, f"خطا در ارسال تلگرام: {res.get('description', 'نامشخص')}"


_WAL_INITIALIZED = False
DB_PATH = "database.db"


def get_db_connection():
    global _WAL_INITIALIZED
    conn = sqlite3.connect(DB_PATH, timeout=30.0, check_same_thread=False)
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
    c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, telegram_chat_id TEXT, active INTEGER DEFAULT 1)")
    c.execute("CREATE TABLE IF NOT EXISTS password_reset_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, expires_at REAL NOT NULL, attempts INTEGER DEFAULT 0, used INTEGER DEFAULT 0, created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS password_reset_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, username TEXT NOT NULL, new_password_hash TEXT NOT NULL, contact_info TEXT, request_ip TEXT, tracking_code TEXT UNIQUE, status TEXT DEFAULT 'pending', decided_by TEXT, decided_at TEXT, created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS esxi_hosts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, ip TEXT, port INTEGER DEFAULT 22, username TEXT DEFAULT 'root', password TEXT, default_datastore TEXT DEFAULT 'datastore1', default_network TEXT DEFAULT 'VM Network', template_vmdk TEXT, created_at TEXT)")
    c.execute("PRAGMA table_info(esxi_hosts)")
    eh_cols = [info[1] for info in c.fetchall()]
    for eh_col, eh_type in [("total_cpu_cores", "INTEGER DEFAULT 0"), ("total_ram_gb", "INTEGER DEFAULT 0"), ("total_disk_gb", "INTEGER DEFAULT 0"), ("reserved_cpu_cores", "INTEGER DEFAULT 0"), ("reserved_ram_gb", "INTEGER DEFAULT 0"), ("reserved_disk_gb", "INTEGER DEFAULT 0"), ("sales_enabled", "INTEGER DEFAULT 1")]:
        if eh_col not in eh_cols:
            try:
                c.execute(f"ALTER TABLE esxi_hosts ADD COLUMN {eh_col} {eh_type}")
            except Exception:
                pass
    c.execute("CREATE TABLE IF NOT EXISTS ip_pool (id INTEGER PRIMARY KEY AUTOINCREMENT, ip_address TEXT UNIQUE, netmask TEXT DEFAULT '24', gateway TEXT, ipv6 TEXT DEFAULT NULL, ipv6_gateway TEXT DEFAULT NULL, mac_address TEXT DEFAULT NULL, is_allocated INTEGER DEFAULT 0, server_id INTEGER DEFAULT NULL, notes TEXT DEFAULT NULL, created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS servers (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, username TEXT, password TEXT, traffic_limit REAL DEFAULT 0, telegram_chat_id TEXT, active INTEGER DEFAULT 1, traffic_usage REAL DEFAULT 0, reset_date TEXT DEFAULT NULL, updated_at TEXT DEFAULT NULL, esxi_host_id INTEGER DEFAULT NULL, vmid INTEGER DEFAULT NULL, vm_name TEXT DEFAULT NULL, is_suspended INTEGER DEFAULT 0, suspend_reason TEXT DEFAULT NULL, netmask TEXT DEFAULT '24', gateway TEXT DEFAULT NULL, ipv6 TEXT DEFAULT NULL, ipv6_gateway TEXT DEFAULT NULL, extra_ips TEXT DEFAULT NULL, mac_address TEXT DEFAULT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS user_servers (user_id INTEGER, server_id INTEGER, UNIQUE(user_id, server_id))")
    c.execute("CREATE TABLE IF NOT EXISTS licenses (id INTEGER PRIMARY KEY, license_key TEXT UNIQUE, expiry_date TEXT, trial_active INTEGER DEFAULT 0)")
    c.execute("CREATE TABLE IF NOT EXISTS telegram_users (chat_id TEXT PRIMARY KEY, first_name TEXT, username TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS tickets (id INTEGER PRIMARY KEY, chat_id TEXT, message_id INTEGER, message_text TEXT, status TEXT DEFAULT 'open')")
    c.execute("CREATE TABLE IF NOT EXISTS traffic_samples (id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, usage_gib REAL, created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, level TEXT, message TEXT, created_at TEXT, notified INTEGER DEFAULT 0)")
    c.execute("CREATE TABLE IF NOT EXISTS os_templates (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, code TEXT UNIQUE NOT NULL, vmdk_path TEXT NOT NULL, os_family TEXT DEFAULT 'ubuntu', active INTEGER DEFAULT 1)")
    for oname, ocode, ovmdk, ofam, oact in [
        ("Ubuntu 22.04 LTS (Jammy)", "ubuntu22", "[datastore1] templates/ubuntu-22.04/ubuntu-22.04.vmdk", "ubuntu", 1),
        ("Ubuntu 24.04 LTS (Noble)", "ubuntu24", "[datastore1] templates/ubuntu-24.04/ubuntu-24.04.vmdk", "ubuntu", 1),
        ("Debian 12 (Bookworm)", "debian12", "[datastore1] templates/debian-12/debian-12.vmdk", "debian", 1),
        ("AlmaLinux 9 (Enterprise)", "almalinux9", "[datastore1] templates/almalinux-9/almalinux-9.vmdk", "rhel", 1),
    ]:
        c.execute("INSERT OR IGNORE INTO os_templates (name, code, vmdk_path, os_family, active) VALUES (?, ?, ?, ?, ?)", (oname, ocode, ovmdk, ofam, oact))
    c.execute("CREATE TABLE IF NOT EXISTS vps_plans (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE, name_fa TEXT, name_en TEXT, cpus INTEGER DEFAULT 1, ram_gb INTEGER DEFAULT 2, disk_gb INTEGER DEFAULT 20, traffic_gib REAL DEFAULT 1000, price_toman INTEGER DEFAULT 1190000, badge TEXT DEFAULT NULL, active INTEGER DEFAULT 1)")
    c.execute("PRAGMA table_info(vps_plans)")
    vp_cols = [info[1] for info in c.fetchall()]
    for col_n, col_t in [("promo_price_toman", "INTEGER DEFAULT NULL"), ("promo_label", "TEXT DEFAULT 'تخفیف بلک فرایدی'"), ("promo_active", "INTEGER DEFAULT 0")]:
        if col_n not in vp_cols:
            try:
                c.execute(f"ALTER TABLE vps_plans ADD COLUMN {col_n} {col_t}")
            except Exception:
                pass
    c.execute("CREATE TABLE IF NOT EXISTS web_tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, subject TEXT, message TEXT, admin_reply TEXT DEFAULT NULL, status TEXT DEFAULT 'open', created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS ticket_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id INTEGER NOT NULL, sender_role TEXT NOT NULL DEFAULT 'user', sender_name TEXT NOT NULL, sender_badge TEXT DEFAULT NULL, message TEXT NOT NULL, attachment_filename TEXT DEFAULT NULL, created_at TEXT NOT NULL)")
    c.execute("PRAGMA table_info(web_tickets)")
    wt_cols = [info[1] for info in c.fetchall()]
    for col_n, col_t in [("department", "TEXT DEFAULT 'technical'"), ("priority", "TEXT DEFAULT 'medium'"), ("server_id", "INTEGER DEFAULT NULL"), ("internal_note", "TEXT DEFAULT NULL"), ("updated_at", "TEXT DEFAULT NULL"), ("stale_24h_notified_at", "TEXT DEFAULT NULL")]:
        if col_n not in wt_cols:
            try:
                c.execute(f"ALTER TABLE web_tickets ADD COLUMN {col_n} {col_t}")
            except Exception:
                pass
    c.execute("CREATE TABLE IF NOT EXISTS live_chat_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, session_token TEXT UNIQUE NOT NULL, user_id INTEGER DEFAULT NULL, visitor_name TEXT NOT NULL, visitor_contact TEXT DEFAULT NULL, visitor_ip TEXT DEFAULT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS banned_ips (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT UNIQUE NOT NULL, reason TEXT DEFAULT NULL, banned_by TEXT DEFAULT NULL, created_at TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS live_chat_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER NOT NULL, sender TEXT NOT NULL DEFAULT 'user', sender_name TEXT DEFAULT NULL, message_text TEXT NOT NULL, tg_message_id INTEGER DEFAULT NULL, created_at TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS coupons (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, discount_type TEXT NOT NULL DEFAULT 'percent', discount_value INTEGER NOT NULL DEFAULT 10, scope TEXT NOT NULL DEFAULT 'server', max_uses INTEGER NOT NULL DEFAULT 10, used_count INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT)")
    c.execute(
        "CREATE TABLE IF NOT EXISTS wallet_transactions ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, amount INTEGER NOT NULL, "
        "balance_after INTEGER NOT NULL DEFAULT 0, tx_type TEXT NOT NULL, server_id INTEGER DEFAULT NULL, "
        "description TEXT DEFAULT NULL, created_at TEXT NOT NULL)"
    )
    c.execute(
        "CREATE TABLE IF NOT EXISTS user_ssh_keys ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, label TEXT NOT NULL, "
        "public_key TEXT NOT NULL, fingerprint TEXT DEFAULT NULL, created_at TEXT NOT NULL)"
    )
    c.execute("CREATE TABLE IF NOT EXISTS payment_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, username TEXT NOT NULL, request_type TEXT NOT NULL, title TEXT NOT NULL, amount_toman INTEGER NOT NULL DEFAULT 0, receipt_filename TEXT NOT NULL, tracking_note TEXT DEFAULT NULL, payload_json TEXT DEFAULT NULL, status TEXT NOT NULL DEFAULT 'pending', reject_reason TEXT DEFAULT NULL, decided_by TEXT DEFAULT NULL, decided_at TEXT DEFAULT NULL, telegram_msg_id INTEGER DEFAULT NULL, fulfillment_note TEXT DEFAULT NULL, created_at TEXT NOT NULL)")

    now_init = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    for sk, sv in [
        ("telegram_proxy", DEFAULT_TELEGRAM_PROXY), ("telegram_bot_token", TELEGRAM_TOKEN if TELEGRAM_TOKEN != "YOUR_BOT_TOKEN" else ""),
        ("admin_chat_id", ADMIN_CHAT_ID if ADMIN_CHAT_ID != "YOUR_CHAT_ID" else ""),
        ("bank_card_number", "6037-9975-0000-0000"), ("bank_card_holder", "مدیریت آیرون کور کلود"),
        ("bank_sheba", "IR000000000000000000000000"), ("bank_name", "بانک ملی / ملت"),
        ("require_kyc_global", "0"), ("kyc_auto_approve", "1"),
        ("upgrade_cpu_price", "250000"), ("upgrade_ram_price", "180000"), ("upgrade_disk_price", "25000"),
        ("max_cpu_pool", "64"), ("max_ram_gb_pool", "64"), ("max_disk_gb_pool", "1000"),
        ("last_db_backup_at", ""), ("traffic_billing_mode", "download"), ("last_hourly_traffic_report_at", ""),
        ("hourly_markup_percent", "20"), ("hourly_traffic_gib_price", ""),
        ("hourly_upfront_hours", "12"), ("hourly_upfront_gib", "10"),
        ("low_wallet_alert_hours", "6"), ("low_wallet_alert_toman", "20000"),
        ("low_traffic_alert_pct", "85"),
    ]:
        c.execute("INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)", (sk, sv, now_init))

    c.execute("PRAGMA table_info(ip_pool)")
    ipp_cols = [info[1] for info in c.fetchall()]
    for col_n, col_t in [("ip_status", "TEXT DEFAULT 'free'"), ("quarantine_reason", "TEXT DEFAULT NULL")]:
        if col_n not in ipp_cols:
            try:
                c.execute(f"ALTER TABLE ip_pool ADD COLUMN {col_n} {col_t}")
            except Exception:
                pass

    c.execute("PRAGMA table_info(servers)")
    cols = [info[1] for info in c.fetchall()]
    for col_name, col_type in [
        ("reset_date", "TEXT DEFAULT NULL"), ("updated_at", "TEXT DEFAULT NULL"), ("esxi_host_id", "INTEGER DEFAULT NULL"),
        ("vmid", "INTEGER DEFAULT NULL"), ("vm_name", "TEXT DEFAULT NULL"), ("is_suspended", "INTEGER DEFAULT 0"),
        ("suspend_reason", "TEXT DEFAULT NULL"), ("netmask", "TEXT DEFAULT '24'"), ("gateway", "TEXT DEFAULT NULL"),
        ("ipv6", "TEXT DEFAULT NULL"), ("ipv6_gateway", "TEXT DEFAULT NULL"), ("extra_ips", "TEXT DEFAULT NULL"),
        ("provisioning_status", "TEXT DEFAULT 'ready'"), ("power_state", "TEXT DEFAULT 'on'"), ("post_expiry_notified", "INTEGER DEFAULT 0"),
        ("billing_type", "TEXT DEFAULT 'monthly'"), ("hourly_rate_toman", "INTEGER DEFAULT 0"),
        ("last_billed_at", "TEXT DEFAULT NULL"), ("last_billed_traffic_gib", "REAL DEFAULT 0"),
        ("test_expires_at", "TEXT DEFAULT NULL"), ("min_delete_until", "TEXT DEFAULT NULL"),
        ("mac_address", "TEXT DEFAULT NULL"), ("plan_name", "TEXT DEFAULT NULL"),
        ("cpus", "INTEGER DEFAULT 2"), ("ram_mb", "INTEGER DEFAULT 2048"), ("disk_gb", "INTEGER DEFAULT 20"),
        ("expires_at", "TEXT DEFAULT NULL"), ("expiry_warned_at", "TEXT DEFAULT NULL"), ("monthly_price", "INTEGER DEFAULT 0"),
        ("os_name", "TEXT DEFAULT 'Ubuntu 22.04 LTS'"), ("template_vmdk", "TEXT DEFAULT NULL"),
        ("last_esxi_rx_bytes", "INTEGER DEFAULT 0"), ("last_esxi_tx_bytes", "INTEGER DEFAULT 0"),
        ("low_traffic_ticket_sent_at", "TEXT DEFAULT NULL"),
        ("rdns_ptr", "TEXT DEFAULT NULL"),
        ("app_slug", "TEXT DEFAULT NULL"),
    ]:
        if col_name not in cols:
            try:
                c.execute(f"ALTER TABLE servers ADD COLUMN {col_name} {col_type}")
            except Exception:
                pass

    # Migration: ensure hourly servers NEVER have a fixed traffic limit (e.g. 50 GiB)
    try:
        c.execute("UPDATE servers SET traffic_limit = 0 WHERE COALESCE(billing_type, 'monthly') = 'hourly' AND COALESCE(traffic_limit, 0) > 0")
    except Exception:
        pass

    c.execute("PRAGMA table_info(users)")
    ucols = [info[1] for info in c.fetchall()]
    for k_col, k_type in [
        ("wallet_balance", "INTEGER DEFAULT 0"), ("permissions", "TEXT DEFAULT NULL"),
        ("full_name", "TEXT DEFAULT NULL"), ("phone_number", "TEXT DEFAULT NULL"), ("national_id", "TEXT DEFAULT NULL"),
        ("kyc_status", "TEXT DEFAULT 'unverified'"), ("kyc_required", "INTEGER DEFAULT 0"),
        ("kyc_reject_reason", "TEXT DEFAULT NULL"), ("kyc_submitted_at", "TEXT DEFAULT NULL"),
        ("gender", "TEXT DEFAULT NULL"), ("is_banned", "INTEGER DEFAULT 0"), ("ban_reason", "TEXT DEFAULT NULL"), ("banned_at", "TEXT DEFAULT NULL"),
        ("last_low_wallet_ticket_at", "TEXT DEFAULT NULL"),
    ]:
        if k_col not in ucols:
            try:
                c.execute(f"ALTER TABLE users ADD COLUMN {k_col} {k_type}")
            except Exception:
                pass

    for dp in [
        ("bronze", "سرویس برنزی", "Bronze VPS", 1, 2, 20, 1000, 1190000, "اقتصادی", 1),
        ("silver", "سرویس نقره‌ای", "Silver VPS", 2, 2, 20, 1500, 1450000, "محبوب", 1),
        ("gold", "سرویس طلایی", "Gold VPS", 4, 4, 20, 2000, 2450000, "پرفروش‌ترین", 1),
        ("platinum", "سرویس پلاتینیوم", "Platinum VPS", 6, 6, 20, 3000, 3390000, "حرفه‌ای", 1),
    ]:
        c.execute("INSERT OR IGNORE INTO vps_plans (code, name_fa, name_en, cpus, ram_gb, disk_gb, traffic_gib, price_toman, badge, active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", dp)

    default_admin_chat = ADMIN_CHAT_ID if ADMIN_CHAT_ID and ADMIN_CHAT_ID != "YOUR_CHAT_ID" else ""
    c.execute("SELECT id, password FROM users WHERE role='owner' OR username=? ORDER BY id ASC LIMIT 1", (OWNER_USERNAME,))
    m_row = c.fetchone()
    if not m_row:
        c.execute("INSERT OR IGNORE INTO users (username, password, role, telegram_chat_id, active) VALUES (?, ?, ?, ?, ?)", (OWNER_USERNAME, _resolve_owner_initial_password_hash(), "owner", default_admin_chat, 1))
    elif not m_row[1]:
        c.execute("UPDATE users SET password=?, role='owner', active=1 WHERE id=?", (_resolve_owner_initial_password_hash(), m_row[0]))
    conn.commit()
    conn.close()


def init_default_license():
    if not os.path.exists(CONFIG_FILE):
        default_license_key = "DEFAULT_5_DAY_LICENSE"
        now = datetime.datetime.now()
        expiry_date = (now + datetime.timedelta(days=5)).strftime("%Y-%m-%d")
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("INSERT OR IGNORE INTO licenses (license_key, expiry_date, trial_active) VALUES (?, ?, 1)", (default_license_key, expiry_date))
        conn.commit()
        conn.close()
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump({"license_key": default_license_key, "register_date": now.strftime("%Y-%m-%d"), "expiry_date": expiry_date, "is_trial": True}, f)


init_db()
init_default_license()


def send_email(subject, body, to_email="admin@example.com"):
    if not EMAIL_FROM or EMAIL_FROM == "YOUR_E-MAIL":
        return
    msg = MIMEText(body)
    msg["Subject"], msg["From"], msg["To"] = subject, EMAIL_FROM, to_email
    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(EMAIL_FROM, EMAIL_PASSWORD)
            server.send_message(msg)
    except Exception as e:
        logging.error(f"Failed to send email: {str(e)}")


PANEL_MODULES = [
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
    ("client_dashboard", "داشبورد سرورهای شخصی و مانیتورینگ", "client"),
    ("client_order", "سفارش و خرید سرور مجازی", "client"),
    ("client_wallet", "کیف پول و ارسال فیش واریزی", "client"),
    ("client_tickets", "ارسال تیکت پشتیبانی (مشتری)", "client"),
]
ALL_MODULE_KEYS = [m[0] for m in PANEL_MODULES]
ROLE_DEFAULT_PERMS = {
    "owner": list(ALL_MODULE_KEYS), "admin": list(ALL_MODULE_KEYS),
    "support": ["tickets_reply", "kyc_manage", "servers_manage", "events_view", "client_dashboard"],
    "sales": ["tickets_reply", "kyc_manage", "payments_manage", "plans_manage", "assign_server", "admin_stats", "client_dashboard"],
    "user": ["client_dashboard", "client_order", "client_wallet", "client_tickets"],
}
ROLE_LABELS_FA = {"owner": "مالک اصلی (Owner)", "admin": "مدیر کل (Admin)", "support": "پشتیبان فنی (Support)", "sales": "بخش فروش و مالی (Sales)", "user": "مشتری (User)"}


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
    return "user_id" in session and perm_key in get_user_permissions_set(session["user_id"], session.get("role"))


def get_first_allowed_route(user_id: int, role: str) -> str:
    perms = get_user_permissions_set(user_id, role)
    for p_key, ep in [("client_dashboard", "dashboard"), ("tickets_reply", "admin_tickets_page"), ("payments_manage", "admin_payments_page"), ("admin_stats", "admin_dashboard"), ("servers_manage", "manage_servers"), ("esxi_create_vm", "create_vm_page"), ("esxi_hosts", "esxi_hosts_page"), ("ip_pool", "ip_pool_page"), ("plans_manage", "manage_plans_page"), ("users_manage", "manage_users"), ("settings_manage", "admin_settings_page"), ("events_view", "events_page"), ("client_order", "order_vps_page"), ("client_wallet", "wallet_page"), ("client_tickets", "tickets_page")]:
        if p_key in perms:
            return url_for(ep)
    return url_for("profile")


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        try:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT username, role, COALESCE(is_banned, 0), COALESCE(active, 1) FROM users WHERE id=?", (session["user_id"],))
            urow = c.fetchone()
            conn.close()
            if not urow or int(urow[2] or 0) == 1 or int(urow[3] or 0) != 1 or urow[0] != session.get("username") or urow[1] != session.get("role"):
                was_banned = bool(urow and int(urow[2] or 0) == 1)
                session.clear()
                return redirect(url_for("login", banned=1) if was_banned else url_for("login"))
        except Exception:
            session.clear()
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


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
    c.execute("SELECT 1 FROM servers s JOIN user_servers us ON s.id = us.server_id JOIN users u ON us.user_id = u.id WHERE u.telegram_chat_id=? AND s.id=? AND s.active=1 AND u.active=1", (chat_str, server_id))
    allowed = c.fetchone() is not None
    conn.close()
    return allowed


PERSIAN_DIGITS_MAP = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def normalize_digits(val: str | None) -> str:
    return str(val).translate(PERSIAN_DIGITS_MAP).strip() if val else ""


def validate_iranian_national_id(code_raw: str | None) -> tuple[bool, str]:
    code = re.sub(r"[\s\-]", "", normalize_digits(code_raw))
    if not re.match(r"^\d{10}$", code):
        return False, "کد ملی باید دقیقاً ۱۰ رقم عددی باشد."
    if len(set(code)) == 1:
        return False, "کد ملی واردشده نامعتبر است."
    digits = [int(ch) for ch in code]
    rem = sum(digits[i] * (10 - i) for i in range(9)) % 11
    valid = (digits[9] == rem) if rem < 2 else (digits[9] == (11 - rem))
    return (True, code) if valid else (False, "کد ملی واردشده معتبر نیست.")


def validate_iranian_mobile(phone_raw: str | None) -> tuple[bool, str]:
    p = re.sub(r"[\s\-()]", "", normalize_digits(phone_raw))
    if p.startswith("+98"):
        p = "0" + p[3:]
    elif p.startswith("0098"):
        p = "0" + p[4:]
    elif p.startswith("98") and len(p) == 12:
        p = "0" + p[2:]
    elif p.startswith("9") and len(p) == 10:
        p = "0" + p
    return (True, p) if re.match(r"^09\d{9}$", p) else (False, "شماره تلفن همراه باید ۱۱ رقم و با ۰۹ شروع شود.")


def is_user_kyc_blocked(user_id: int, role: str) -> bool:
    if role in ("owner", "admin"):
        return False
    perms = get_user_permissions_set(user_id, role)
    if any(k.startswith(("tickets_", "payments_", "servers_", "admin_", "users_", "kyc_")) for k in perms):
        return False
    global_req = str(get_system_settings().get("require_kyc_global", "0")) == "1"
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT kyc_status, COALESCE(kyc_required, 0) FROM users WHERE id=?", (user_id,))
    row = c.fetchone()
    conn.close()
    return bool(row and (global_req or bool(row[1])) and (row[0] or "unverified") != "verified")


def ban_or_unban_user(uid: int, ban: bool = True, reason: str = "", actor: str = "مدیریت"):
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
    clean_reason = (reason or "").strip()[:250] or "تصمیم مدیریت"
    if ban:
        c.execute("UPDATE users SET is_banned=1, active=0, ban_reason=?, banned_at=? WHERE id=?", (clean_reason, now_str, uid))
    else:
        c.execute("UPDATE users SET is_banned=0, active=1, ban_reason=NULL, banned_at=NULL WHERE id=?", (uid,))
    conn.commit()
    conn.close()
    if tg_cid:
        tg_msg = f"🚫 حساب `{uname}` مسدود شد. علت: {clean_reason}" if ban else f"✅ مسدودیت حساب `{uname}` رفع شد."
        tg_api_request("sendMessage", data={"chat_id": tg_cid, "text": tg_msg, "parse_mode": "Markdown"})
    return True, (f"کاربر «{uname}» بن شد." if ban else f"بن کاربر «{uname}» برداشته شد.")


def get_remaining_time():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                config = json.load(f)
            is_trial = bool(config.get("is_trial", False))
            expiry_date = datetime.datetime.strptime(config["expiry_date"], "%Y-%m-%d") if config.get("expiry_date") else (datetime.datetime.strptime(config["register_date"], "%Y-%m-%d") + datetime.timedelta(days=5 if is_trial else 30))
            time_left = expiry_date - datetime.datetime.now()
            if time_left.total_seconds() <= 0:
                return {"days": 0, "hours": 0, "minutes": 0, "seconds": 0}, is_trial
            h, rem = divmod(time_left.seconds, 3600)
            m, s = divmod(rem, 60)
            return {"days": time_left.days, "hours": h, "minutes": m, "seconds": s}, is_trial
        except Exception:
            pass
    init_default_license()
    return {"days": 5, "hours": 0, "minutes": 0, "seconds": 0}, True


def is_license_expired() -> bool:
    tl, _ = get_remaining_time()
    return (tl["days"] * 86400 + tl["hours"] * 3600 + tl["minutes"] * 60 + tl["seconds"]) <= 0


def startup_check():
    get_remaining_time()
    return True


def get_system_settings() -> dict:
    defaults = {
        "telegram_proxy": DEFAULT_TELEGRAM_PROXY, "telegram_bot_token": TELEGRAM_TOKEN if TELEGRAM_TOKEN != "YOUR_BOT_TOKEN" else "",
        "telegram_bot_username": "", "admin_chat_id": ADMIN_CHAT_ID if ADMIN_CHAT_ID != "YOUR_CHAT_ID" else "", "support_group_chat_id": "",
        "bank_card_number": "6037-9975-0000-0000", "bank_card_holder": "مدیریت آیرون کور کلود",
        "bank_sheba": "IR000000000000000000000000", "bank_name": "بانک ملی / ملت",
        "require_kyc_global": "0", "kyc_auto_approve": "1",
        "upgrade_cpu_price": "250000", "upgrade_ram_price": "180000", "upgrade_disk_price": "25000",
        "max_cpu_pool": "64", "max_ram_gb_pool": "64", "max_disk_gb_pool": "1000",
        "traffic_billing_mode": "download", "last_hourly_traffic_report_at": "",
        "capacity_enforce_stock": "1", "capacity_show_stock_count": "1",
        "capacity_reserved_ips": "0", "capacity_cpu_overcommit": "1.0", "capacity_sales_paused": "0",
        "vm_fallback_ssh_user": os.getenv("VM_FALLBACK_SSH_USER", "").strip(),
        "vm_fallback_ssh_password": os.getenv("VM_FALLBACK_SSH_PASSWORD", "").strip(),
        "hourly_markup_percent": "20",
        "hourly_traffic_gib_price": "",
        "hourly_upfront_hours": "12",
        "hourly_upfront_gib": "10",
        "low_wallet_alert_hours": "6",
        "low_wallet_alert_toman": "20000",
        "low_traffic_alert_pct": "85",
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
    cfg = get_system_settings()
    return (cfg.get("vm_fallback_ssh_user") or os.getenv("VM_FALLBACK_SSH_USER", "")).strip(), (cfg.get("vm_fallback_ssh_password") or os.getenv("VM_FALLBACK_SSH_PASSWORD", "")).strip()


def set_system_setting(key: str, value: str):
    now_s = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (key, value.strip(), now_s))
    conn.commit()
    conn.close()


def normalize_proxy_for_requests(proxy_url: str | None) -> dict | None:
    if not proxy_url or not proxy_url.strip():
        return None
    p = proxy_url.strip()
    p_req = ("socks5h://" + p[len("socks5://"):]) if p.startswith("socks5://") else p
    return {"http": p_req, "https": p_req}


def tg_api_request(method: str, data: dict | None = None, files: dict | None = None, timeout: int = 18) -> dict:
    cfg = get_system_settings()
    token = (cfg.get("telegram_bot_token") or "").strip()
    if not token or token == "YOUR_BOT_TOKEN":
        return {"ok": False, "description": "Telegram bot token not configured"}
    proxy_raw = cfg.get("telegram_proxy") or ""
    try:
        resp = requests.post(f"https://api.telegram.org/bot{token}/{method}", data=data or {}, files=files, proxies=normalize_proxy_for_requests(proxy_raw), timeout=(min(8, timeout), timeout))
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        return {"ok": False, "description": esxi_manager.redact_secrets(exc, [token, proxy_raw])}


def save_validated_receipt(file_storage, user_id: int) -> tuple[bool, str]:
    if not file_storage or not file_storage.filename:
        return False, "لطفاً تصویر فیش واریزی را بارگذاری کنید."
    ext = os.path.splitext(file_storage.filename.lower())[1]
    if ext not in {".jpg", ".jpeg", ".png", ".webp"}:
        return False, "فرمت فایل فیش باید JPG، PNG یا WEBP باشد."
    header = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    if not (header.startswith(b"\xff\xd8\xff") or header.startswith(b"\x89PNG\r\n\x1a\n") or (header.startswith(b"RIFF") and b"WEBP" in header[:16])):
        return False, "فایل بارگذاری‌شده تصویر معتبر نیست."
    os.makedirs(RECEIPT_UPLOAD_DIR, exist_ok=True)
    safe_name = f"receipt_u{user_id}_{int(time.time())}_{secrets.token_hex(4)}{ext}"
    file_storage.save(os.path.join(RECEIPT_UPLOAD_DIR, safe_name))
    return True, safe_name


def format_payment_caption(req_id: int, username: str, title: str, amount_toman: int, tracking_note: str, status_line: str = "⏳ در انتظار تایید مدیر") -> str:
    return f"💳 *فیش واریزی #{req_id}*\n\n👤 *کاربر:* `{username}`\n📌 *سفارش:* {title}\n💰 *مبلغ:* `{amount_toman:,} تومان`\n🧾 *پیگیری:* `{tracking_note or 'ثبت نشده'}`\n\n📍 *وضعیت:* {status_line}"


def notify_admin_new_receipt(req_id: int, username: str, title: str, amount_toman: int, tracking_note: str, receipt_filename: str):
    admin_chat = (get_system_settings().get("admin_chat_id") or "").strip()
    if not admin_chat:
        return
    caption = format_payment_caption(req_id, username, title, amount_toman, tracking_note)
    kb = {"inline_keyboard": [[{"text": f"✅ تایید (#{req_id})", "callback_data": f"pay_approve:{req_id}"}, {"text": f"❌ رد (#{req_id})", "callback_data": f"pay_reject:{req_id}"}]]}
    photo_path, msg_id = os.path.join(RECEIPT_UPLOAD_DIR, receipt_filename), None
    if os.path.exists(photo_path):
        try:
            with open(photo_path, "rb") as pf:
                res = tg_api_request("sendPhoto", data={"chat_id": admin_chat, "caption": caption, "parse_mode": "Markdown", "reply_markup": json.dumps(kb)}, files={"photo": pf})
                if res.get("ok") and res.get("result"):
                    msg_id = res["result"].get("message_id")
        except Exception:
            pass
    if not msg_id:
        res = tg_api_request("sendMessage", data={"chat_id": admin_chat, "text": caption, "parse_mode": "Markdown", "reply_markup": json.dumps(kb)})
        if res.get("ok") and res.get("result"):
            msg_id = res["result"].get("message_id")
    if msg_id:
        conn = get_db_connection()
        conn.cursor().execute("UPDATE payment_requests SET telegram_msg_id=? WHERE id=?", (msg_id, req_id))
        conn.commit()
        conn.close()


def _update_admin_telegram_receipt_status(req_row: dict, final_status_line: str):
    admin_chat, msg_id = (get_system_settings().get("admin_chat_id") or "").strip(), req_row.get("telegram_msg_id")
    if not admin_chat or not msg_id:
        return
    new_caption = format_payment_caption(req_row["id"], req_row["username"], req_row["title"], req_row["amount_toman"], req_row["tracking_note"], status_line=final_status_line)
    empty_kb = json.dumps({"inline_keyboard": []})
    if not tg_api_request("editMessageCaption", data={"chat_id": admin_chat, "message_id": msg_id, "caption": new_caption, "parse_mode": "Markdown", "reply_markup": empty_kb}).get("ok"):
        tg_api_request("editMessageText", data={"chat_id": admin_chat, "message_id": msg_id, "text": new_caption, "parse_mode": "Markdown", "reply_markup": empty_kb})


def sync_user_servers_by_wallet(user_id: int, c=None, admin_chat: str | None = None, now_dt: datetime.datetime | None = None) -> dict:
    """
    Wallet-based network suspension/resumption:
    - If wallet_balance < 0, OR (wallet_balance <= 0 AND the user has at least one active hourly server):
      disconnect vNIC on ESXi & mark is_suspended=1, suspend_reason='wallet' for ALL active ready servers of this user.
    - If wallet_balance > 0:
      reconnect vNIC & clear suspension for ALL servers suspended due to wallet (suspend_reason='wallet').
    """
    own_conn = None
    if c is None:
        own_conn = get_db_connection()
        c = own_conn.cursor()
    if admin_chat is None:
        admin_chat = (get_system_settings().get("admin_chat_id") or "").strip()

    c.execute("SELECT id, username, COALESCE(wallet_balance, 0), telegram_chat_id FROM users WHERE id=?", (int(user_id),))
    urow = c.fetchone()
    if not urow:
        if own_conn is not None:
            own_conn.close()
        return {"suspended": 0, "resumed": 0, "wallet_balance": 0}

    uid, uname, wallet_bal, user_tg = int(urow[0]), urow[1], int(urow[2] or 0), (urow[3] or "").strip()
    now_iso = (now_dt or datetime.datetime.utcnow()).isoformat()

    c.execute(
        """SELECT s.id, s.name, s.ip, COALESCE(s.is_suspended, 0), COALESCE(s.suspend_reason, ''),
                  COALESCE(s.billing_type, 'monthly'), s.vmid, s.esxi_host_id,
                  h.ip, h.port, h.username, h.password
           FROM servers s
           JOIN user_servers us ON s.id = us.server_id
           LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id
           WHERE us.user_id = ?
             AND COALESCE(s.active, 1) = 1
             AND COALESCE(s.provisioning_status, 'ready') = 'ready'""",
        (uid,),
    )
    user_servers = c.fetchall()
    has_hourly = any(row[5] == "hourly" for row in user_servers)
    suspended_cnt = resumed_cnt = 0
    changed = False

    if wallet_bal < 0 or (wallet_bal <= 0 and has_hourly):
        for sid, sname, sip, is_susp, susp_reason, btype, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p in user_servers:
            if int(is_susp or 0) == 1:
                if not susp_reason and btype == "hourly":
                    c.execute("UPDATE servers SET suspend_reason='wallet' WHERE id=?", (sid,))
                    changed = True
                continue
            if host_id and vmid and esxi_ip:
                get_hypervisor_adapter(host=esxi_ip, port=esxi_port, username=esxi_u, password=esxi_p).set_vnic_connection(vmid, connected=False)
            c.execute("UPDATE servers SET is_suspended=1, suspend_reason='wallet', updated_at=? WHERE id=?", (now_iso, sid))
            msg = f"⛔ *اتمام اعتبار کیف پول:* موجودی کیف پول `{uname}` به `{wallet_bal:,} تومان` رسید؛ شبکه سرور *{sname}* (`{sip}`) مسدود شد. پس از شارژ مجدد و مثبت شدن موجودی، شبکه تمام سرورها خودکار متصل می‌شود."
            c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)", (sid, msg, now_iso))
            suspended_cnt += 1
            changed = True
            if user_tg:
                send_telegram_alert(user_tg, msg)
            if admin_chat:
                send_telegram_alert(admin_chat, msg)
    elif wallet_bal > 0:
        for sid, sname, sip, is_susp, susp_reason, btype, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p in user_servers:
            if int(is_susp or 0) == 0:
                continue
            if susp_reason == "wallet" or (btype == "hourly" and susp_reason in ("", "wallet")):
                if host_id and vmid and esxi_ip:
                    get_hypervisor_adapter(host=esxi_ip, port=esxi_port, username=esxi_u, password=esxi_p).set_vnic_connection(vmid, connected=True)
                if btype == "hourly":
                    c.execute(
                        "UPDATE servers SET is_suspended=0, suspend_reason=NULL, updated_at=?, "
                        "last_billed_at = CASE WHEN last_billed_at IS NULL OR last_billed_at < ? THEN ? ELSE last_billed_at END WHERE id=?",
                        (now_iso, now_iso, now_iso, sid),
                    )
                else:
                    c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL, updated_at=? WHERE id=?", (now_iso, sid))
                msg = f"✅ *اتصال مجدد شبکه:* با مثبت شدن اعتبار کیف پول (`{wallet_bal:,} تومان`)، شبکه سرور *{sname}* (`{sip}`) مجدداً فعال گردید."
                c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (sid, msg, now_iso))
                resumed_cnt += 1
                changed = True
                if user_tg:
                    send_telegram_alert(user_tg, msg)

    if changed:
        if own_conn is not None:
            own_conn.commit()
        invalidate_servers_cache()
    if own_conn is not None:
        own_conn.close()
    return {"suspended": suspended_cnt, "resumed": resumed_cnt, "wallet_balance": wallet_bal}


sync_user_hourly_servers_by_wallet = sync_user_servers_by_wallet


def _execute_vps_provisioning(
    c, user_id: int, username: str, plan_id: int, vm_label: str, root_password: str,
    os_template_id: int | None = None, billing_type: str = "monthly",
    ssh_key_ids: list | None = None, app_slug: str | None = None,
) -> str:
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
    chosen_os_name, chosen_vmdk = "Ubuntu 22.04 LTS", None
    if os_template_id:
        c.execute("SELECT name, vmdk_path FROM os_templates WHERE id=? AND active=1", (int(os_template_id),))
        os_row = c.fetchone()
        if os_row:
            chosen_os_name, chosen_vmdk = os_row[0], os_row[1]
    ram_mb = int(ram_gb) * 1024
    clean_name = re.sub(r"[^a-zA-Z0-9_-]", "-", vm_label or "") or f"cc-{p_code}-{int(time.time()) % 10000}"

    c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' ORDER BY id ASC LIMIT 1")
    pool_row = c.fetchone()
    if pool_row:
        pool_id, primary_ip, netmask, gateway, ipv6, ipv6_gw, mac_addr = pool_row
    else:
        pool_id, primary_ip, netmask, gateway, ipv6, ipv6_gw, mac_addr = None, "در انتظار تخصیص IP", "25", "185.42.212.129", "", "", ""

    req_cpus = 1 if billing_type == "test_1h" else int(cpus or 1)
    req_ram_gb = 2.0 if billing_type == "test_1h" else float(ram_gb or 1)
    req_disk_gb = 20 if billing_type == "test_1h" else int(disk_gb or 20)
    try:
        best_host_id = esxi_manager.select_best_host_for_spec(get_capacity_snapshot(plans=[])["hosts"], req_cpus, req_ram_gb, req_disk_gb)
    except Exception:
        best_host_id = None
    if best_host_id:
        c.execute("SELECT id, ip, port, username, password, default_datastore, default_network, template_vmdk FROM esxi_hosts WHERE id=?", (best_host_id,))
        esxi_row = c.fetchone()
    else:
        c.execute("SELECT id, ip, port, username, password, default_datastore, default_network, template_vmdk FROM esxi_hosts ORDER BY id ASC LIMIT 1")
        esxi_row = c.fetchone()
    esxi_host_id = esxi_row[0] if esxi_row else None
    vmid = None
    init_prov_status = "provisioning" if (esxi_row and pool_row) else "ready"
    init_power_state = "off" if (esxi_row and pool_row) else "on"

    now_dt = datetime.datetime.utcnow()
    now_iso = now_dt.isoformat()
    init_min_del = init_last_billed = init_test_exp = None
    init_billed_gib = 0.0
    if billing_type == "test_1h":
        cpus, ram_mb, disk_gb = 1, 2048, 20
        expires_at_str, eff_traffic_limit, eff_hourly_rate, eff_monthly_price = now_dt.strftime("%Y-%m-%d"), 50.0, 0, 150000
        eff_plan_label = "سرور تست ۱ ساعته (امکانات پایه)"
        init_test_exp = (now_dt + datetime.timedelta(hours=1)).isoformat()
    elif billing_type == "hourly":
        # Hourly VPS has NO traffic cap (0.0 = unlimited); billed per hour + per GiB using admin-configured tariffs
        _hcfg_p = get_hourly_pricing_config()
        expires_at_str = "ساعتی (بدون محدودیت حجم)"
        eff_traffic_limit = 0.0
        eff_hourly_rate = int(round((plan_price / 720.0) * _hcfg_p["markup_multiplier"]))
        eff_monthly_price = plan_price
        eff_plan_label = f"{p_name_fa} (ساعتی)"
        up_h = int(_hcfg_p["upfront_hours"])
        init_min_del = (now_dt + datetime.timedelta(hours=up_h)).isoformat() if up_h > 0 else None
        init_last_billed = (now_dt + datetime.timedelta(hours=up_h)).isoformat()
        init_billed_gib = float(_hcfg_p["upfront_gib"])
    else:
        expires_at_str = (now_dt + datetime.timedelta(days=30)).strftime("%Y-%m-%d")
        eff_traffic_limit = float(traffic_gib or 0.0)
        eff_hourly_rate = 0
        eff_monthly_price = plan_price
        eff_plan_label = p_name_fa

    c.execute(
        """INSERT INTO servers (
            name, ip, username, password, traffic_limit, active, traffic_usage,
            updated_at, esxi_host_id, vmid, vm_name, is_suspended, suspend_reason,
            netmask, gateway, ipv6, ipv6_gateway, mac_address, plan_name, cpus, ram_mb, disk_gb,
            expires_at, monthly_price, os_name, template_vmdk, provisioning_status, power_state,
            billing_type, hourly_rate_toman, last_billed_at, last_billed_traffic_gib, test_expires_at, min_delete_until
        ) VALUES (?, ?, 'root', ?, ?, 1, 0, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (clean_name, primary_ip, root_password, eff_traffic_limit, now_iso, esxi_host_id, vmid, clean_name,
         netmask, gateway, ipv6, ipv6_gw, mac_addr, eff_plan_label, cpus, ram_mb, disk_gb,
         expires_at_str, eff_monthly_price, chosen_os_name, chosen_vmdk, init_prov_status, init_power_state,
         billing_type, eff_hourly_rate, init_last_billed, init_billed_gib, init_test_exp, init_min_del),
    )
    srv_id = c.lastrowid
    clean_app = (app_slug or "").strip().lower()
    if clean_app and clean_app != "none":
        c.execute("UPDATE servers SET app_slug=? WHERE id=?", (clean_app, srv_id))
    selected_pub_keys = []
    if ssh_key_ids:
        clean_kids = [int(k) for k in ssh_key_ids if str(k).isdigit()]
        if clean_kids:
            qmarks = ",".join("?" for _ in clean_kids)
            selected_pub_keys = [
                r[0] for r in c.execute(
                    f"SELECT public_key FROM user_ssh_keys WHERE user_id=? AND id IN ({qmarks})",
                    [int(user_id)] + clean_kids,
                ).fetchall() if r and r[0]
            ]

    if esxi_row and pool_row:
        def _bg_provision(target_srv_id, e_row, p_ip, gw, nm, v6, v6gw, m_addr, c_name, r_pw, c_cpus, c_ram, c_disk, c_vmdk, pub_keys_arg, app_arg):
            try:
                netplan_yaml = esxi_manager.generate_netplan_yaml(primary_ipv4=p_ip, gateway_ipv4=gw, netmask_or_prefix=nm or "25", ipv6=v6, ipv6_gateway=v6gw)
                meta_d, user_d, net_d = esxi_manager.generate_cloud_init_configs(vm_name=c_name, ssh_user="root", ssh_password=r_pw, netplan_yaml=netplan_yaml, ssh_public_keys=pub_keys_arg, app_slug=app_arg)
                seed_iso = esxi_manager.build_cloud_init_iso(meta_d, user_d, net_d)
                ok, created_vmid, detail_msg = esxi_manager.create_vm_on_esxi(
                    esxi_host=e_row[1], esxi_port=e_row[2], esxi_user=e_row[3], esxi_password=e_row[4],
                    vm_name=c_name, cpus=c_cpus, ram_mb=c_ram, disk_gb=c_disk, datastore=e_row[5],
                    template_vmdk=c_vmdk or e_row[7], network_name=e_row[6], mac_address=m_addr, seed_iso_bytes=seed_iso,
                )
                bg_conn = get_db_connection()
                bg_c = bg_conn.cursor()
                bg_now = datetime.datetime.utcnow().isoformat()
                if ok and created_vmid:
                    now_r_dt = datetime.datetime.utcnow()
                    test_exp_ready = (now_r_dt + datetime.timedelta(hours=1)).isoformat() if billing_type == "test_1h" else None
                    _up_h_bg = int(get_hourly_pricing_config()["upfront_hours"])
                    hr_12_ready = (now_r_dt + datetime.timedelta(hours=_up_h_bg)).isoformat() if (billing_type == "hourly" and _up_h_bg > 0) else None
                    bg_c.execute(
                        "UPDATE servers SET vmid=?, provisioning_status='ready', power_state='on', updated_at=?, "
                        "test_expires_at=COALESCE(?, test_expires_at), min_delete_until=COALESCE(?, min_delete_until), last_billed_at=COALESCE(?, last_billed_at) WHERE id=?",
                        (created_vmid, bg_now, test_exp_ready, hr_12_ready, hr_12_ready, target_srv_id),
                    )
                    bg_c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (target_srv_id, f"سرور {c_name} ({p_ip}) ساخته و روشن شد (VMID: {created_vmid}).", bg_now))
                else:
                    bg_c.execute("UPDATE servers SET provisioning_status='failed', power_state='off', updated_at=? WHERE id=?", (bg_now, target_srv_id))
                    bg_c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)", (target_srv_id, f"خطا در ساخت سرور {c_name}: {detail_msg}", bg_now))
                bg_conn.commit()
                bg_conn.close()
                invalidate_servers_cache()
            except Exception as bg_ex:
                logging.error(f"Background VM provisioning error for server {target_srv_id}: {bg_ex}")

        threading.Thread(target=_bg_provision, args=(srv_id, tuple(esxi_row), primary_ip, gateway, netmask, ipv6, ipv6_gw, mac_addr, clean_name, root_password, cpus, ram_mb, disk_gb, chosen_vmdk, selected_pub_keys, clean_app), daemon=True).start()

    if pool_id:
        c.execute("UPDATE ip_pool SET is_allocated=1, server_id=? WHERE id=?", (srv_id, pool_id))
    c.execute("INSERT OR IGNORE INTO user_servers (user_id, server_id) VALUES (?, ?)", (user_id, srv_id))
    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (srv_id, f"سفارش {eff_plan_label} ({clean_name}) برای کاربر {username} ثبت و ساخته شد.", now_iso))
    invalidate_servers_cache()
    return f"سرور {clean_name} با آی‌پی {primary_ip} ساخته و فعال شد."


def _execute_traffic_recharge(c, server_id: int, add_amount: float) -> str:
    c.execute(
        "SELECT s.traffic_limit, s.traffic_usage, s.is_suspended, COALESCE(s.suspend_reason, ''), COALESCE(s.billing_type, 'monthly'), s.vmid, s.name, h.ip, h.port, h.username, h.password "
        "FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?",
        (server_id,),
    )
    row = c.fetchone()
    if not row:
        return "سرور مورد نظر یافت نشد."
    curr_limit, _, is_suspended, susp_reason, btype, vmid, srv_name, esxi_ip, esxi_port, esxi_user, esxi_pass = row
    if btype == "hourly":
        return f"سرور ساعتی {srv_name} بدون محدودیت حجم است و نیازی به خرید بسته ترافیک ندارد."
    new_limit = (curr_limit or 0.0) + float(add_amount)
    c.execute("UPDATE servers SET traffic_limit=?, low_traffic_ticket_sent_at=NULL WHERE id=?", (new_limit, server_id))
    if is_suspended and susp_reason in ("", "traffic") and vmid and esxi_ip:
        esxi_manager.set_vnic_connection(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, connected=True)
        c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL WHERE id=?", (server_id,))
    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (server_id, f"ترافیک سرور {srv_name} به میزان {add_amount} GiB شارژ شد.", datetime.datetime.utcnow().isoformat()))
    invalidate_servers_cache()
    return f"ترافیک سرور {srv_name} به میزان {add_amount:g} GiB افزایش یافت."


def get_available_hardware_pool() -> dict:
    cfg = get_system_settings()
    max_cpu = max(1, int(cfg.get("max_cpu_pool", 64) or 64))
    max_ram_gb = max(1, int(cfg.get("max_ram_gb_pool", 64) or 64))
    max_disk_gb = max(10, int(cfg.get("max_disk_gb_pool", 1000) or 1000))
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COALESCE(SUM(cpus), 0), COALESCE(SUM(ram_mb), 0), COALESCE(SUM(disk_gb), 0) FROM servers WHERE active=1")
    row = c.fetchone()
    conn.close()
    used_cpu = int(row[0] or 0) if row else 0
    used_ram_gb = int(round((row[1] or 0) / 1024.0)) if row else 0
    used_disk_gb = int(row[2] or 0) if row else 0
    return {"max_cpu": max_cpu, "max_ram_gb": max_ram_gb, "max_disk_gb": max_disk_gb, "used_cpu": used_cpu, "used_ram_gb": used_ram_gb, "used_disk_gb": used_disk_gb, "free_cpu": max(0, max_cpu - used_cpu), "free_ram_gb": max(0, max_ram_gb - used_ram_gb), "free_disk_gb": max(0, max_disk_gb - used_disk_gb)}


def _execute_vps_renewal(c, server_id: int, months: int = 1) -> str:
    c.execute("SELECT s.id, s.name, s.expires_at, s.is_suspended, COALESCE(s.suspend_reason, ''), s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,))
    row = c.fetchone()
    if not row:
        return "سرور یافت نشد."
    _, srv_name, cur_exp, is_susp, susp_reason, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p = row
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
    if is_susp and susp_reason in ("", "expiry") and host_id and vmid and esxi_ip:
        esxi_manager.set_vnic_connection(esxi_ip, esxi_port, esxi_u, esxi_p, vmid, connected=True)
        c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL WHERE id=?", (server_id,))
    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (server_id, f"سرور {srv_name} به مدت {months} ماه تمدید شد (انقضا: {new_exp}).", datetime.datetime.utcnow().isoformat()))
    invalidate_servers_cache()
    return f"سرور {srv_name} تا تاریخ {new_exp} تمدید شد."


def _execute_vps_upgrade(c, server_id: int, add_cpu: int, add_ram_gb: int, add_disk_gb: int) -> str:
    c.execute("SELECT s.id, s.name, s.vm_name, s.vmid, s.esxi_host_id, s.cpus, s.ram_mb, s.disk_gb, s.ip, s.username, s.password, h.ip, h.port, h.username, h.password, h.default_datastore FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,))
    row = c.fetchone()
    if not row:
        return "سرور یافت نشد."
    _, srv_name, vm_name, vmid, host_id, cur_cpus, cur_ram_mb, cur_disk_gb, srv_ip, srv_u, srv_p, esxi_ip, esxi_port, esxi_u, esxi_p, datastore = row
    new_cpus, new_ram_mb, new_disk_gb = int(cur_cpus or 1) + int(add_cpu), int(cur_ram_mb or 2048) + (int(add_ram_gb) * 1024), int(cur_disk_gb or 20) + int(add_disk_gb)
    if host_id and vmid and esxi_ip:
        ok, msg = esxi_manager.upgrade_vm_resources_on_esxi(esxi_ip, esxi_port, esxi_u, esxi_p, vmid, vm_name or srv_name, datastore or "datastore1", new_cpus, new_ram_mb, new_disk_gb, expand_disk=(add_disk_gb > 0))
        if not ok:
            return f"خطا در ارتقای سخت‌افزار ESXi: {msg}"
    c.execute("UPDATE servers SET cpus=?, ram_mb=?, disk_gb=? WHERE id=?", (new_cpus, new_ram_mb, new_disk_gb, server_id))
    c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (server_id, f"ارتقای سخت‌افزار {srv_name}: {new_cpus}C/{int(new_ram_mb/1024)}G/{new_disk_gb}G", datetime.datetime.utcnow().isoformat()))
    part_note = ""
    if add_disk_gb > 0 and srv_ip:
        _, msg_part = esxi_manager.expand_linux_partition_via_ssh(srv_ip, srv_u or "root", srv_p or "")
        part_note = f" ({msg_part})"
    invalidate_servers_cache()
    return f"سخت‌افزار سرور {srv_name} ارتقا یافت.{part_note}"


def _execute_ip_service(c, server_id: int, op_type: str) -> str:
    c.execute("SELECT id, name, ip, netmask, gateway, ipv6, ipv6_gateway, extra_ips, username, password, COALESCE(rdns_ptr, '') FROM servers WHERE id=?", (server_id,))
    s_row = c.fetchone()
    if not s_row:
        return "سرور یافت نشد."
    srv_id, srv_name, old_ip, old_mask, old_gw, old_v6, old_v6gw, old_extras, ssh_u, ssh_p = s_row
    c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' ORDER BY id ASC LIMIT 1")
    free_ip = c.fetchone()
    if not free_ip:
        return "هیچ آی‌پی آزادی در بانک آی‌پی موجود نیست."
    pool_id, new_ip, new_mask, new_gw, new_v6, new_v6gw = free_ip
    old_extras = old_extras or ""
    if op_type == "change_ip":
        if old_ip and old_ip.strip() != new_ip.strip():
            c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE ip_address=?", (old_ip.strip(),))
        c.execute("UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated', quarantine_reason=NULL WHERE id=?", (server_id, pool_id))
        c.execute("UPDATE servers SET ip=?, netmask=?, gateway=?, ipv6=?, ipv6_gateway=? WHERE id=?", (new_ip, new_mask, new_gw, new_v6 or old_v6, new_v6gw or old_v6gw, server_id))
        try:
            c.connection.commit()
        except Exception:
            pass
        invalidate_servers_cache()
        try:
            esxi_manager.remove_known_host_key(new_ip.strip(), port=22)
        except Exception:
            pass
        extra_list = [x.strip() for x in re.split(r"[,\n]", old_extras) if x.strip()]
        netplan_yaml = esxi_manager.generate_netplan_yaml(new_ip, new_gw, new_mask, extra_list, new_v6 or old_v6, new_v6gw or old_v6gw)
        fb_u, fb_p = get_vm_fallback_creds()
        ok_np, np_err = esxi_manager.apply_netplan_to_vm(old_ip, ssh_u, ssh_p, netplan_yaml, new_primary_ip=new_ip, fallback_user=fb_u, fallback_password=fb_p)
        return f"آی‌پی سرور {srv_name} به {new_ip} تغییر یافت." if ok_np else f"آی‌پی در پنل به {new_ip} تغییر یافت (هشدار Netplan: {np_err})."
    else:
        c.execute("UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated', quarantine_reason=NULL WHERE id=?", (server_id, pool_id))
        new_extra_cidr = f"{new_ip.strip()}/{esxi_manager._normalize_prefix(new_mask or old_mask or '25')}"
        current_extras = [x.strip() for x in re.split(r"[,\n]", old_extras) if x.strip()]
        if new_extra_cidr not in current_extras:
            current_extras.append(new_extra_cidr)
        c.execute("UPDATE servers SET extra_ips=? WHERE id=?", (", ".join(current_extras), server_id))
        try:
            c.connection.commit()
        except Exception:
            pass
        invalidate_servers_cache()
        netplan_yaml = esxi_manager.generate_netplan_yaml(old_ip, old_gw or new_gw or "185.42.212.129", old_mask or new_mask or "25", current_extras, old_v6, old_v6gw)
        fb_u, fb_p = get_vm_fallback_creds()
        ok_np, np_err = esxi_manager.apply_netplan_to_vm(old_ip, ssh_u, ssh_p, netplan_yaml, extra_cidrs_to_verify=[new_extra_cidr], fallback_user=fb_u, fallback_password=fb_p)
        return f"آی‌پی اضافه {new_ip} به {srv_name} متصل شد." if ok_np else f"آی‌پی اضافه {new_ip} در پنل ثبت شد (هشدار Netplan: {np_err})."


def decide_payment_request(req_id: int, action: str, actor_label: str, reject_reason: str | None = None) -> tuple[bool, str]:
    if action not in ("approve", "reject"):
        return False, "عملیات نامعتبر است."
    clean_reason = (reject_reason or "").strip()
    if action == "reject" and not clean_reason:
        return False, "وارد کردن علت رد شدن الزامی است."
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    new_status = "approved" if action == "approve" else "rejected"
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE payment_requests SET status=?, decided_by=?, decided_at=?, reject_reason=? WHERE id=? AND status='pending'", (new_status, actor_label, now_str, clean_reason if action == "reject" else None, req_id))
    if c.rowcount == 0:
        conn.close()
        return False, "این درخواست قبلاً تعیین تکلیف و بسته شده است."
    conn.commit()
    c.execute("SELECT p.id, p.user_id, p.username, p.request_type, p.title, p.amount_toman, p.tracking_note, p.payload_json, p.telegram_msg_id, u.telegram_chat_id FROM payment_requests p LEFT JOIN users u ON p.user_id = u.id WHERE p.id=?", (req_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return False, "درخواست یافت نشد."
    req_info = {"id": row[0], "user_id": row[1], "username": row[2], "request_type": row[3], "title": row[4], "amount_toman": row[5], "tracking_note": row[6], "payload_json": row[7], "telegram_msg_id": row[8], "user_chat_id": row[9]}

    if action == "approve":
        rtype = req_info["request_type"]
        try:
            payload = json.loads(req_info["payload_json"] or "{}")
        except Exception:
            payload = {}

        cpn_code = (payload.get("coupon_code") or "").strip().upper()
        cpn_note = ""
        if cpn_code and rtype in ("buy_vps", "recharge_traffic"):
            ok_c, _, _, _ = evaluate_coupon(c, cpn_code, int(req_info["amount_toman"] or 0), "server" if rtype == "buy_vps" else "traffic", consume=True)
            if ok_c:
                cpn_note = f" [کد تخفیف {cpn_code} ثبت شد]"

        if rtype == "wallet_charge":
            c.execute("UPDATE users SET wallet_balance = COALESCE(wallet_balance, 0) + ?, last_low_wallet_ticket_at=NULL WHERE id=?", (req_info["amount_toman"], req_info["user_id"]))
            record_wallet_transaction(c, req_info["user_id"], int(req_info["amount_toman"]), "wallet_charge", f"شارژ کیف پول (تایید فیش #{req_id} توسط {actor_label})")
            sync_res = sync_user_servers_by_wallet(req_info["user_id"], c=c)
            extra_sync = f" ({sync_res['resumed']} سرور مسدودشده مجدداً متصل شد.)" if sync_res.get("resumed", 0) > 0 else ""
            fulfillment_note = f"کیف پول کاربر {req_info['username']} به مبلغ {req_info['amount_toman']:,} تومان شارژ شد.{extra_sync}"
        elif rtype == "buy_vps":
            fulfillment_note = _execute_vps_provisioning(c, req_info["user_id"], req_info["username"], int(payload.get("plan_id", 1)), payload.get("vm_name", ""), payload.get("root_password", "Ubuntu@12345"), os_template_id=payload.get("os_template_id"), billing_type=payload.get("billing_type", "monthly"), ssh_key_ids=payload.get("ssh_key_ids"), app_slug=payload.get("app_slug")) + cpn_note
        elif rtype == "convert_to_monthly":
            fulfillment_note = _execute_convert_hourly_to_monthly(c, int(payload.get("server_id", 0)))
        elif rtype == "renew_vps":
            fulfillment_note = _execute_vps_renewal(c, int(payload.get("server_id", 0)), int(payload.get("months", 1)))
        elif rtype == "recharge_traffic":
            fulfillment_note = _execute_traffic_recharge(c, int(payload.get("server_id", 0)), float(payload.get("add_amount", 1000))) + cpn_note
        elif rtype in ("change_ip", "add_extra_ip"):
            fulfillment_note = _execute_ip_service(c, int(payload.get("server_id", 0)), rtype)
        elif rtype == "upgrade_vps":
            fulfillment_note = _execute_vps_upgrade(c, int(payload.get("server_id", 0)), int(payload.get("add_cpu", 0)), int(payload.get("add_ram_gb", 0)), int(payload.get("add_disk_gb", 0)))
        else:
            fulfillment_note = "تایید شد."

        c.execute("UPDATE payment_requests SET fulfillment_note=? WHERE id=?", (fulfillment_note, req_id))
        conn.commit()
        conn.close()
        _update_admin_telegram_receipt_status(req_info, f"✅ تایید و بسته شد توسط {actor_label}\n⚙️ نتیجه: {fulfillment_note}")
        if req_info["user_chat_id"]:
            tg_api_request("sendMessage", data={"chat_id": req_info["user_chat_id"], "text": f"✅ *درخواست #{req_id} تایید شد!*\n📌 {req_info['title']}\n⚙️ {fulfillment_note}", "parse_mode": "Markdown"})
        return True, f"درخواست #{req_id} بسته شد: {fulfillment_note}"
    else:
        fulfillment_note = f"رد شده توسط {actor_label} — علت: {clean_reason}"
        c.execute("UPDATE payment_requests SET fulfillment_note=? WHERE id=?", (fulfillment_note, req_id))
        conn.commit()
        conn.close()
        _update_admin_telegram_receipt_status(req_info, f"❌ رد و بسته شد توسط {actor_label}\n📝 علت: {clean_reason}")
        if req_info["user_chat_id"]:
            tg_api_request("sendMessage", data={"chat_id": req_info["user_chat_id"], "text": f"❌ *درخواست #{req_id} رد شد.*\n📝 علت: {clean_reason}", "parse_mode": "Markdown"})
        return True, f"درخواست #{req_id} رد و بسته شد."


@app.context_processor
def inject_user_wallet():
    balance = pending_payments_count = open_tickets_count = pending_kyc_count = 0
    user_kyc_status, user_kyc_must, user_perms = "unverified", False, set()
    sys_cfg = get_system_settings()
    if "user_id" in session:
        try:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT wallet_balance, kyc_status, COALESCE(kyc_required, 0) FROM users WHERE id=?", (session["user_id"],))
            row = c.fetchone()
            if row:
                balance = int(row[0] or 0)
                user_kyc_status = row[1] or "unverified"
                user_kyc_must = (str(sys_cfg.get("require_kyc_global", "0")) == "1" or bool(row[2])) and (user_kyc_status != "verified")
            user_perms = get_user_permissions_set(session["user_id"], session.get("role"))
            if "payments_manage" in user_perms:
                c.execute("SELECT COUNT(*) FROM payment_requests WHERE status='pending'")
                pending_payments_count = c.fetchone()[0] or 0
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
            pass
    return {
        "user_wallet": balance, "pending_payments_count": pending_payments_count, "open_tickets_count": open_tickets_count,
        "pending_kyc_count": pending_kyc_count, "user_kyc_status": user_kyc_status, "user_kyc_must": user_kyc_must,
        "user_perms": user_perms, "has_perm": lambda k: (k in user_perms), "panel_modules": PANEL_MODULES,
        "role_labels_fa": ROLE_LABELS_FA, "sys_cfg": sys_cfg, "owner_username": OWNER_USERNAME,
        "brand_name": "آیرون کور کلود", "brand_en": "IronCore Cloud",
    }


def get_active_os_templates():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, name, code, vmdk_path, os_family, active FROM os_templates WHERE active=1 ORDER BY id ASC")
    rows = [{"id": r[0], "name": r[1], "code": r[2], "vmdk_path": r[3], "os_family": r[4], "active": bool(r[5])} for r in c.fetchall()]
    conn.close()
    return rows


def send_database_backup_to_owner(force: bool = False) -> tuple[bool, str]:
    cfg = get_system_settings()
    token = (cfg.get("telegram_bot_token") or "").strip()
    if not token or token == "YOUR_BOT_TOKEN":
        return False, "توکن ربات تلگرام تنظیم نشده است."
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT telegram_chat_id FROM users WHERE role='owner' OR username=? ORDER BY id ASC LIMIT 1", (OWNER_USERNAME,))
    o_row = c.fetchone()
    conn.close()
    target_chat = (o_row[0].strip() if o_row and o_row[0] else "") or (cfg.get("admin_chat_id") or "").strip()
    if not target_chat or target_chat == "YOUR_CHAT_ID":
        return False, "چت‌آیدی تلگرام مالک یا ادمین تنظیم نشده است."
    backup_name = f"cloudcube_backup_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.db"
    backup_path = os.path.join("/tmp", backup_name) if os.path.exists("/tmp") else backup_name
    try:
        src_conn = get_db_connection()
        dst_conn = sqlite3.connect(backup_path)
        src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()
        with open(backup_path, "rb") as bf:
            res = tg_api_request("sendDocument", data={"chat_id": target_chat, "caption": f"💾 بکاپ دیتابیس ({datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')})"}, files={"document": (backup_name, bf)}, timeout=35)
        if os.path.exists(backup_path):
            os.remove(backup_path)
        if res.get("ok"):
            set_system_setting("last_db_backup_at", datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
            return True, "بکاپ دیتابیس ارسال شد."
        return False, f"خطا: {res.get('description', 'نامشخص')}"
    except Exception as e:
        if os.path.exists(backup_path):
            try:
                os.remove(backup_path)
            except Exception:
                pass
        return False, str(e)


def get_effective_addon_tariffs() -> dict:
    cfg = get_system_settings()
    promo_on = str(cfg.get("addon_promo_active", "0")).strip() == "1"
    promo_lbl = (cfg.get("addon_promo_label") or "تخفیف بلک فرایدی").strip()

    def _pair(bk: str, pk: str, dv: int) -> tuple[int, int]:
        try:
            bv = int(cfg.get(bk) or dv)
        except Exception:
            bv = dv
        pr = str(cfg.get(pk) or "").strip()
        pv = int(pr) if pr.isdigit() and int(pr) > 0 else None
        return bv, (pv if (promo_on and pv is not None and 0 < pv < bv) else bv)

    cpu_b, cpu_e = _pair("upgrade_cpu_price", "upgrade_cpu_promo_price", 250000)
    ram_b, ram_e = _pair("upgrade_ram_price", "upgrade_ram_promo_price", 180000)
    disk_b, disk_e = _pair("upgrade_disk_price", "upgrade_disk_promo_price", 25000)
    tb_b, tb_e = _pair("traffic_tb_price", "traffic_tb_promo_price", 750000)
    ip_b, ip_e = _pair("extra_ip_price", "extra_ip_promo_price", 340000)
    return {"addon_promo_active": promo_on, "addon_promo_label": promo_lbl, "cpu_base": cpu_b, "cpu_eff": cpu_e, "ram_base": ram_b, "ram_eff": ram_e, "disk_base": disk_b, "disk_eff": disk_e, "tb_base": tb_b, "tb_eff": tb_e, "ip_base": ip_b, "ip_eff": ip_e}




ONE_CLICK_APPS = [
    {"slug": "none", "name": "بدون نصب اضافه (سیستم‌عامل خام)", "desc": "فقط سیستم‌عامل انتخابی به همراه SSH و Netplan"},
    {"slug": "docker", "name": "Docker + Docker Compose", "desc": "نصب آماده داکر و کامپوز برای اجرای کانتینرها"},
    {"slug": "nginx", "name": "Nginx + Certbot SSL", "desc": "وب‌سرور پرسرعت Nginx به همراه ابزار دریافت SSL رایگان"},
    {"slug": "nodejs", "name": "Node.js 20 LTS + PM2", "desc": "محیط اجرای جاوااسکریپت Node.js 20 و مدیر پردازش PM2"},
    {"slug": "wireguard", "name": "WireGuard VPN Ready", "desc": "پیش‌نیازهای WireGuard و IP Forwarding فعال‌شده"},
    {"slug": "lemp", "name": "LEMP Stack (Nginx + MariaDB + PHP)", "desc": "پشته کامل میزبانی سایت و اپلیکیشن PHP"},
]

WALLET_TX_LABELS_FA = {
    "wallet_charge": "شارژ کیف پول",
    "hourly_usage": "کسر هزینه ساعتی و ترافیک",
    "vps_order": "خرید سرور مجازی",
    "vps_renew": "تمدید ماهانه سرور",
    "vps_upgrade": "ارتقای منابع سرور",
    "traffic_recharge": "شارژ ترافیک اضافه",
    "ip_service": "خدمات آی‌پی (تغییر / اضافه)",
    "hourly_to_monthly": "تبدیل ساعتی به ماهانه",
    "admin_adjust": "تغییر دستی موجودی توسط مدیریت",
}


def get_hourly_pricing_config() -> dict:
    """Returns live admin-configurable hourly markup %, direct GiB price, and upfront rules."""
    cfg = get_system_settings()
    ad = get_effective_addon_tariffs()
    try:
        markup_pct = max(0.0, min(300.0, float(cfg.get("hourly_markup_percent", "20") or 20)))
    except ValueError:
        markup_pct = 20.0
    mult = 1.0 + (markup_pct / 100.0)

    raw_gib = str(cfg.get("hourly_traffic_gib_price", "") or "").strip()
    gib_override = int(raw_gib) if raw_gib.isdigit() and int(raw_gib) > 0 else None
    gib_auto = int(round((ad["tb_eff"] / 1000.0) * mult))
    gib_eff = gib_override if gib_override is not None else max(1, gib_auto)

    try:
        upfront_hours = max(0, min(168, int(cfg.get("hourly_upfront_hours", "12") or 12)))
    except ValueError:
        upfront_hours = 12
    try:
        upfront_gib = max(0, min(500, int(cfg.get("hourly_upfront_gib", "10") or 10)))
    except ValueError:
        upfront_gib = 10

    return {
        "markup_percent": round(markup_pct, 2),
        "markup_percent_display": int(markup_pct) if float(markup_pct).is_integer() else round(markup_pct, 1),
        "markup_multiplier": mult,
        "gib_price_override": gib_override,
        "gib_price_auto": gib_auto,
        "gib_price_eff": gib_eff,
        "upfront_hours": upfront_hours,
        "upfront_gib": upfront_gib,
    }


def record_wallet_transaction(
    c,
    user_id: int,
    amount: int,
    tx_type: str,
    description: str,
    server_id: int | None = None,
    balance_after: int | None = None,
    created_at: str | None = None,
) -> None:
    """Records a transparent entry in wallet_transactions whenever user wallet_balance changes."""
    amt = int(amount or 0)
    if amt == 0:
        return
    if balance_after is None:
        row = c.execute("SELECT COALESCE(wallet_balance, 0) FROM users WHERE id=?", (int(user_id),)).fetchone()
        balance_after = int(row[0] or 0) if row else 0
    ts = created_at or datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    c.execute(
        "INSERT INTO wallet_transactions (user_id, amount, balance_after, tx_type, server_id, description, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (int(user_id), amt, int(balance_after), tx_type, server_id, (description or "")[:400], ts),
    )


def create_system_alert_ticket(
    c,
    user_id: int,
    username: str,
    subject: str,
    message: str,
    server_id: int | None = None,
    department: str = "billing",
    priority: str = "high",
    user_tg_chat_id: str | None = None,
) -> int:
    """Creates an automated warning ticket for a user (low wallet or low traffic) and notifies Telegram if set."""
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
    c.execute(
        """INSERT INTO web_tickets (
            user_id, username, subject, message, admin_reply, status, department, priority, server_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'answered', ?, ?, ?, ?, ?)""",
        (int(user_id), username, subject, message, message, department, priority, server_id, now_str, now_str),
    )
    tid = c.lastrowid
    c.execute(
        """INSERT INTO ticket_messages (
            ticket_id, sender_role, sender_name, sender_badge, message, created_at
        ) VALUES (?, 'admin', 'system_alert', 'سیستم هشدار هوشمند آیرون کور کلود', ?, ?)""",
        (tid, message, now_str),
    )
    if user_tg_chat_id and str(user_tg_chat_id).strip() and str(user_tg_chat_id).strip() != "YOUR_CHAT_ID":
        send_telegram_alert(str(user_tg_chat_id).strip(), f"🔔 *{subject}*\n(تیکت خودکار #{tid})\n\n{message}")
    notify_ticket_telegram(c, tid, "new_from_system", "system_alert", message, sender_badge="سیستم هشدار هوشمند")
    return tid

TICKET_STATUS_LABELS_FA = {
    "open": "باز (منتظر پاسخ)",
    "pending": "در حال بررسی",
    "answered": "پاسخ داده شده",
    "closed": "بسته شده",
}


def _parse_dt_flexible(dt_str: str | None) -> datetime.datetime | None:
    if not dt_str:
        return None
    s = str(dt_str).strip().replace("Z", "")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.datetime.strptime(s[:19], fmt)
        except Exception:
            pass
    try:
        return datetime.datetime.fromisoformat(s)
    except Exception:
        return None


def notify_ticket_telegram(
    c,
    ticket_id: int,
    event_kind: str,
    actor_name: str,
    message_text: str,
    sender_badge: str = "",
) -> dict:
    """
    Sends detailed Telegram notifications whenever ANY ticket is created or replied to:
    - Always notifies `admin_chat_id` with full ticket metadata + inline close button.
    - Also notifies the customer (`users.telegram_chat_id`) when staff creates or replies to a ticket.
    """
    row = c.execute(
        """SELECT t.id, t.user_id, t.username, t.subject, t.status, t.department, t.priority,
                  t.server_id, t.created_at, s.name, s.ip,
                  COALESCE(u.full_name, ''), u.telegram_chat_id, COALESCE(u.wallet_balance, 0)
           FROM web_tickets t
           LEFT JOIN servers s ON t.server_id = s.id
           LEFT JOIN users u ON t.user_id = u.id
           WHERE t.id=?""",
        (int(ticket_id),),
    ).fetchone()
    if not row:
        return {"admin_notified": False, "user_notified": False}

    (tid, uid, uname, subj, st, dept, prio, srv_id, created_at,
     srv_name, srv_ip, full_name, user_tg, wallet_bal) = row

    dept_fa = DEPT_LABELS.get(dept or "technical", dept or "پشتیبانی فنی")
    prio_fa = PRIORITY_LABELS.get(prio or "medium", prio or "متوسط")
    st_fa = TICKET_STATUS_LABELS_FA.get(st or "open", st or "باز")

    event_titles = {
        "new_from_customer": "🎫 تیکت جدید توسط مشتری ثبت شد",
        "new_from_staff": "📩 تیکت جدید از طرف پشتیبانی/مدیریت برای مشتری ثبت شد",
        "new_from_system": "🔔 تیکت هشدار خودکار سیستم ثبت شد",
        "reply_from_customer": "💬 پاسخ جدید مشتری روی تیکت دریافت شد",
        "reply_from_staff": "👨‍💻 پاسخ جدید کارشناس/مدیر روی تیکت ثبت شد",
    }
    header_txt = event_titles.get(event_kind, "🎫 رویداد جدید تیکت")
    esc = html.escape
    cust_disp = f"{esc(full_name)} (<code>{esc(uname)}</code>)" if full_name else f"<code>{esc(uname)}</code>"
    srv_line = f"\n🖥️ <b>سرور مرتبط:</b> {esc(srv_name)} (<code>{esc(srv_ip)}</code>)" if srv_name else ""
    badge_part = f" ({esc(sender_badge)})" if sender_badge else ""
    snippet = esc((message_text or "").strip()[:650])
    if len((message_text or "").strip()) > 650:
        snippet += "..."

    admin_text = (
        f"<b>{esc(header_txt)}</b>\n"
        f"━━━━━━━━━━━━━━━\n"
        f"🆔 <b>شماره تیکت:</b> <code>#{tid}</code>\n"
        f"📌 <b>موضوع:</b> {esc(subj)}\n"
        f"👤 <b>مشتری:</b> {cust_disp} | 💰 <code>{int(wallet_bal or 0):,} ت</code>\n"
        f"🏢 <b>بخش:</b> {esc(dept_fa)} | ⚡ <b>اولویت:</b> {esc(prio_fa)}\n"
        f"📍 <b>وضعیت:</b> {esc(st_fa)}{srv_line}\n"
        f"✍️ <b>ارسال‌کننده:</b> <code>{esc(actor_name)}</code>{badge_part}\n"
        f"🕒 <b>زمان ثبت تیکت:</b> <code>{esc(created_at or '')}</code>\n"
        f"━━━━━━━━━━━━━━━\n"
        f"📝 <b>متن پیام:</b>\n{snippet}"
    )

    cfg = get_system_settings()
    admin_chat = (cfg.get("admin_chat_id") or "").strip()
    admin_ok = False
    user_ok = False

    if admin_chat and admin_chat != "YOUR_CHAT_ID":
        kb = {"inline_keyboard": [[{"text": f"🔒 بستن تیکت (#{tid})", "callback_data": f"ticket_close:{tid}"}]]} if st != "closed" else {"inline_keyboard": []}
        res_adm = tg_api_request(
            "sendMessage",
            data={
                "chat_id": admin_chat,
                "text": admin_text,
                "parse_mode": "HTML",
                "reply_markup": json.dumps(kb),
            },
        )
        admin_ok = bool(res_adm.get("ok"))

    if event_kind in ("new_from_staff", "reply_from_staff") and user_tg and str(user_tg).strip() and str(user_tg).strip() != "YOUR_CHAT_ID":
        u_title = f"📩 تیکت جدید #{tid} از طرف {esc(sender_badge or 'پشتیبانی')}" if event_kind == "new_from_staff" else f"💬 پاسخ جدید به تیکت #{tid}"
        u_text = (
            f"<b>{u_title}</b>\n\n"
            f"📌 <b>موضوع:</b> {esc(subj)}\n"
            f"🏢 <b>بخش:</b> {esc(dept_fa)}\n"
            f"📝 <b>پیام:</b>\n{snippet}"
        )
        res_u = tg_api_request("sendMessage", data={"chat_id": str(user_tg).strip(), "text": u_text, "parse_mode": "HTML"})
        user_ok = bool(res_u.get("ok"))

    return {"admin_notified": admin_ok, "user_notified": user_ok}


def close_ticket_from_telegram(ticket_id: int, actor_name: str = "پشتیبانی تلگرام") -> tuple[bool, str]:
    """Closes an open ticket from Telegram inline button, logs a closing note, and notifies the customer."""
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute(
        "SELECT t.id, t.user_id, t.username, t.subject, t.status, u.telegram_chat_id "
        "FROM web_tickets t LEFT JOIN users u ON t.user_id = u.id WHERE t.id=?",
        (int(ticket_id),),
    ).fetchone()
    if not row:
        conn.close()
        return False, f"تیکت #{ticket_id} یافت نشد."
    tid, uid, uname, subj, st, user_tg = row
    if st == "closed":
        conn.close()
        return False, f"تیکت #{tid} قبلاً بسته شده است."

    c.execute("UPDATE web_tickets SET status='closed', updated_at=? WHERE id=?", (now_str, tid))
    close_note = f"این تیکت توسط {actor_name} از طریق گروه پشتیبانی تلگرام بسته شد."
    c.execute(
        "INSERT INTO ticket_messages (ticket_id, sender_role, sender_name, sender_badge, message, created_at) "
        "VALUES (?, 'admin', ?, 'پشتیبانی تلگرام', ?, ?)",
        (tid, actor_name[:120], close_note, now_str),
    )
    conn.commit()
    conn.close()

    if user_tg and str(user_tg).strip() and str(user_tg).strip() != "YOUR_CHAT_ID":
        esc = html.escape
        tg_api_request(
            "sendMessage",
            data={
                "chat_id": str(user_tg).strip(),
                "text": f"🔒 <b>تیکت #{tid} بسته شد</b>\n\n📌 <b>موضوع:</b> {esc(subj)}\nدر صورت نیاز مجدد می‌توانید از پنل کاربری تیکت را بازگشایی یا تیکت جدید ثبت کنید.",
                "parse_mode": "HTML",
            },
        )
    return True, f"✅ تیکت #{tid} («{subj}») با موفقیت بسته شد."


def check_and_notify_stale_open_tickets(c, now_dt: datetime.datetime | None = None) -> dict:
    """
    Finds any ticket that has remained open (status != 'closed') for >= 24 hours without being closed
    by the customer, and posts its full details to the support group with an inline glass Close button.
    """
    now_dt = now_dt or datetime.datetime.utcnow()
    now_iso = now_dt.isoformat()
    cfg = get_system_settings()
    target_chat = (cfg.get("support_group_chat_id") or "").strip() or (cfg.get("admin_chat_id") or "").strip()
    if not target_chat or target_chat == "YOUR_CHAT_ID":
        return {"stale_tickets_notified": 0}

    rows = c.execute(
        """SELECT t.id, t.user_id, t.username, t.subject, t.message, t.status, t.department, t.priority,
                  t.server_id, t.created_at, t.updated_at, s.name, s.ip, COALESCE(u.full_name, '')
           FROM web_tickets t
           LEFT JOIN servers s ON t.server_id = s.id
           LEFT JOIN users u ON t.user_id = u.id
           WHERE COALESCE(t.status, 'open') != 'closed'
             AND (t.stale_24h_notified_at IS NULL OR t.stale_24h_notified_at = '')"""
    ).fetchall()

    notified = 0
    esc = html.escape
    for row in rows:
        (tid, uid, uname, subj, init_msg, st, dept, prio, srv_id, created_at, updated_at, srv_name, srv_ip, full_name) = row
        opened_dt = _parse_dt_flexible(created_at)
        if not opened_dt:
            continue
        elapsed_hours = (now_dt - opened_dt).total_seconds() / 3600.0
        if elapsed_hours < 24.0:
            continue

        last_m = c.execute(
            "SELECT message, sender_name FROM ticket_messages WHERE ticket_id=? ORDER BY id DESC LIMIT 1",
            (tid,),
        ).fetchone()
        last_txt = (last_m[0] if last_m and last_m[0] else init_msg) or ""
        last_snippet = esc(last_txt.strip()[:450]) + ("..." if len(last_txt.strip()) > 450 else "")

        dept_fa = DEPT_LABELS.get(dept or "technical", dept or "پشتیبانی فنی")
        prio_fa = PRIORITY_LABELS.get(prio or "medium", prio or "متوسط")
        st_fa = TICKET_STATUS_LABELS_FA.get(st or "open", st or "باز")
        cust_disp = f"{esc(full_name)} (<code>{esc(uname)}</code>)" if full_name else f"<code>{esc(uname)}</code>"
        srv_line = f"\n🖥️ <b>سرور مرتبط:</b> {esc(srv_name)} (<code>{esc(srv_ip)}</code>)" if srv_name else ""
        hours_int = int(elapsed_hours)

        text = (
            f"⏰ <b>هشدار تیکت باز بیش از ۲۴ ساعت</b>\n"
            f"━━━━━━━━━━━━━━━\n"
            f"🆔 <b>شماره تیکت:</b> <code>#{tid}</code>\n"
            f"📌 <b>موضوع:</b> {esc(subj)}\n"
            f"👤 <b>مشتری:</b> {cust_disp}\n"
            f"🏢 <b>بخش:</b> {esc(dept_fa)} | ⚡ <b>اولویت:</b> {esc(prio_fa)}\n"
            f"📍 <b>وضعیت فعلی:</b> {esc(st_fa)}{srv_line}\n"
            f"🕒 <b>مدت باز ماندن:</b> حدود <b>{hours_int} ساعت</b> (ثبت: <code>{esc(created_at or '')}</code>)\n"
            f"━━━━━━━━━━━━━━━\n"
            f"💬 <b>آخرین پیام:</b>\n{last_snippet}\n\n"
            f"این تیکت بیش از ۲۴ ساعت است که توسط مشتری بسته نشده است. برای بستن تیکت از دکمه زیر استفاده کنید:"
        )
        kb = {"inline_keyboard": [[{"text": f"🔒 بستن تیکت (#{tid})", "callback_data": f"ticket_close:{tid}"}]]}
        res = tg_api_request(
            "sendMessage",
            data={
                "chat_id": target_chat,
                "text": text,
                "parse_mode": "HTML",
                "reply_markup": json.dumps(kb),
            },
        )
        if res.get("ok"):
            c.execute("UPDATE web_tickets SET stale_24h_notified_at=? WHERE id=?", (now_iso, tid))
            notified += 1

    return {"stale_tickets_notified": notified}



def _format_duration_fa(hours_val: float) -> str:
    if hours_val <= 0:
        return "کمتر از ۱ ساعت (در آستانه اتمام)"
    total_mins = int(round(hours_val * 60))
    if total_mins < 60:
        return f"حدود {max(1, total_mins)} دقیقه"
    days, rem_h = divmod(int(hours_val), 24)
    if days >= 365:
        return "بیش از ۱ سال"
    if days >= 30:
        months, rem_d = divmod(days, 30)
        return f"حدود {months} ماه و {rem_d} روز" if rem_d else f"حدود {months} ماه"
    if days >= 1:
        return f"حدود {days} روز و {rem_h} ساعت" if rem_h else f"حدود {days} روز"
    return f"حدود {int(hours_val)} ساعت و {total_mins % 60} دقیقه" if (total_mins % 60) else f"حدود {int(hours_val)} ساعت"


def compute_server_traffic_rate_gib_per_hour(c, server_id: int, now_dt: datetime.datetime | None = None) -> float:
    """
    Calculates traffic consumption velocity (GiB/hour) from `traffic_samples` using the best available window:
    prefers last 24h (if span >= 10 minutes), falls back to last 7 days, then all samples.
    """
    now_dt = now_dt or datetime.datetime.utcnow()
    rows = c.execute(
        "SELECT created_at, usage_gib FROM traffic_samples WHERE server_id=? ORDER BY id DESC LIMIT 1200",
        (int(server_id),),
    ).fetchall()
    if len(rows) < 2:
        return 0.0

    parsed = []
    for ts_s, val in reversed(rows):
        try:
            dt = datetime.datetime.fromisoformat(str(ts_s).replace("Z", ""))
            parsed.append((dt, float(val or 0.0)))
        except Exception:
            continue
    if len(parsed) < 2:
        return 0.0

    for window_hours in (24, 168, 720):
        cutoff = now_dt - datetime.timedelta(hours=window_hours)
        win = [p for p in parsed if p[0] >= cutoff]
        if len(win) >= 2:
            span_h = (win[-1][0] - win[0][0]).total_seconds() / 3600.0
            if span_h >= (1.0 / 12.0):  # at least 5 minutes span
                delta = 0.0
                for i in range(1, len(win)):
                    diff = win[i][1] - win[i - 1][1]
                    if diff > 0:
                        delta += diff
                if delta > 0:
                    return round(delta / span_h, 6)
    # Final fallback across entire parsed list
    span_h = (parsed[-1][0] - parsed[0][0]).total_seconds() / 3600.0
    if span_h <= 0:
        return 0.0
    delta = sum(max(0.0, parsed[i][1] - parsed[i - 1][1]) for i in range(1, len(parsed)))
    return round(delta / span_h, 6) if delta > 0 else 0.0


def estimate_server_depletion_info(
    c,
    server_id: int,
    billing_type: str,
    traffic_limit: float,
    traffic_usage: float,
    wallet_balance: int = 0,
    hourly_rate_toman: int = 0,
    total_user_hourly_burn_toman: float | None = None,
    hourly_cfg: dict | None = None,
    now_dt: datetime.datetime | None = None,
) -> dict:
    """
    Returns traffic depletion ETA for monthly/limited servers, OR wallet depletion ETA for hourly servers.
    """
    now_dt = now_dt or datetime.datetime.utcnow()
    gib_per_hour = compute_server_traffic_rate_gib_per_hour(c, server_id, now_dt=now_dt)
    gib_per_day = round(gib_per_hour * 24.0, 2)

    if billing_type == "hourly":
        hcfg = hourly_cfg or get_hourly_pricing_config()
        traffic_toman_per_hour = gib_per_hour * float(hcfg["gib_price_eff"])
        server_burn_per_hour = float(hourly_rate_toman or 0) + traffic_toman_per_hour
        eff_burn = float(total_user_hourly_burn_toman) if (total_user_hourly_burn_toman is not None and total_user_hourly_burn_toman > 0) else server_burn_per_hour
        if wallet_balance <= 0:
            return {
                "kind": "wallet", "gib_per_hour": round(gib_per_hour, 4), "gib_per_day": gib_per_day,
                "toman_per_hour": int(round(server_burn_per_hour)), "hours_left": 0.0,
                "label": "کیف پول خالی یا منفی است (نیازمند شارژ فوری)", "eta_date": "هم‌اکنون",
                "level": "danger",
            }
        if eff_burn <= 0:
            return {
                "kind": "wallet", "gib_per_hour": round(gib_per_hour, 4), "gib_per_day": gib_per_day,
                "toman_per_hour": 0, "hours_left": None,
                "label": "در حال جمع‌آوری الگوی مصرف...", "eta_date": "", "level": "info",
            }
        hours_left = wallet_balance / eff_burn
        eta_dt = now_dt + datetime.timedelta(hours=min(hours_left, 24 * 365 * 5))
        eta_jalali = f"{to_jalali_str(eta_dt.strftime('%Y-%m-%d'))} ساعت {eta_dt.strftime('%H:%M')} UTC"
        lvl = "danger" if hours_left <= 6 else ("warning" if hours_left <= 24 else "success")
        return {
            "kind": "wallet",
            "gib_per_hour": round(gib_per_hour, 4),
            "gib_per_day": gib_per_day,
            "toman_per_hour": int(round(server_burn_per_hour)),
            "total_burn_per_hour": int(round(eff_burn)),
            "hours_left": round(hours_left, 2),
            "label": f"تخمین صفر شدن کیف پول: {_format_duration_fa(hours_left)} دیگر",
            "eta_date": eta_jalali,
            "level": lvl,
        }

    # Monthly / limited server: traffic depletion estimate
    lim = float(traffic_limit or 0.0)
    usg = float(traffic_usage or 0.0)
    rem = max(0.0, lim - usg)
    if lim <= 0:
        return {"kind": "traffic", "gib_per_hour": round(gib_per_hour, 4), "gib_per_day": gib_per_day, "hours_left": None, "label": "حجم نامحدود", "eta_date": "", "level": "info"}
    if rem <= 0:
        return {"kind": "traffic", "gib_per_hour": round(gib_per_hour, 4), "gib_per_day": gib_per_day, "hours_left": 0.0, "label": "حجم ترافیک به پایان رسیده است", "eta_date": "اتمام یافته", "level": "danger"}
    if gib_per_hour <= 0.0005:
        return {"kind": "traffic", "gib_per_hour": round(gib_per_hour, 4), "gib_per_day": gib_per_day, "hours_left": None, "label": "مصرف بسیار کم (پایدار)", "eta_date": "", "level": "success"}

    hours_left = rem / gib_per_hour
    eta_dt = now_dt + datetime.timedelta(hours=min(hours_left, 24 * 365 * 5))
    eta_jalali = to_jalali_str(eta_dt.strftime("%Y-%m-%d"))
    lvl = "danger" if hours_left <= 24 else ("warning" if hours_left <= 72 else "success")
    return {
        "kind": "traffic",
        "gib_per_hour": round(gib_per_hour, 4),
        "gib_per_day": gib_per_day,
        "hours_left": round(hours_left, 2),
        "label": f"تخمین اتمام حجم: {_format_duration_fa(hours_left)} دیگر (میانگین {gib_per_day:.1f} GiB/روز)",
        "eta_date": eta_jalali,
        "level": lvl,
    }


def compute_user_wallet_runway(c, user_id: int, wallet_balance: int, hourly_cfg: dict | None = None, now_dt: datetime.datetime | None = None) -> dict:
    """Computes combined hourly burn rate (base + live traffic rate) across all active hourly servers of a user."""
    now_dt = now_dt or datetime.datetime.utcnow()
    hcfg = hourly_cfg or get_hourly_pricing_config()
    rows = c.execute(
        """SELECT s.id, COALESCE(s.hourly_rate_toman, 0), COALESCE(s.monthly_price, 1190000)
           FROM servers s
           JOIN user_servers us ON s.id = us.server_id
           WHERE us.user_id=? AND COALESCE(s.active, 1)=1
             AND COALESCE(s.billing_type, 'monthly')='hourly'
             AND COALESCE(s.is_suspended, 0)=0""",
        (int(user_id),),
    ).fetchall()
    if not rows:
        return {"has_hourly": False, "burn_per_hour": 0.0, "hours_left": None, "label": "", "eta_date": "", "level": "info"}

    total_burn = 0.0
    for sid, h_rate, m_price in rows:
        base_hr = float(h_rate or round(((m_price or 1190000) / 720.0) * hcfg["markup_multiplier"]))
        tr_rate = compute_server_traffic_rate_gib_per_hour(c, sid, now_dt=now_dt) * float(hcfg["gib_price_eff"])
        total_burn += base_hr + tr_rate

    if wallet_balance <= 0:
        return {"has_hourly": True, "burn_per_hour": round(total_burn, 1), "hours_left": 0.0, "label": "اعتبار کیف پول به پایان رسیده است", "eta_date": "هم‌اکنون", "level": "danger"}
    if total_burn <= 0:
        return {"has_hourly": True, "burn_per_hour": 0.0, "hours_left": None, "label": "فعال", "eta_date": "", "level": "success"}

    hours_left = wallet_balance / total_burn
    eta_dt = now_dt + datetime.timedelta(hours=min(hours_left, 24 * 365 * 5))
    eta_jalali = f"{to_jalali_str(eta_dt.strftime('%Y-%m-%d'))} - {eta_dt.strftime('%H:%M')} UTC"
    lvl = "danger" if hours_left <= 6 else ("warning" if hours_left <= 24 else "success")
    return {
        "has_hourly": True,
        "burn_per_hour": round(total_burn, 1),
        "hours_left": round(hours_left, 2),
        "label": f"{_format_duration_fa(hours_left)} باقی‌مانده",
        "eta_date": eta_jalali,
        "level": lvl,
    }


def check_and_send_smart_alert_tickets(c, now_dt: datetime.datetime | None = None) -> dict:
    """
    Smart automated alert tickets (rate-limited to avoid spam):
    1. Low wallet warning ticket for users with active hourly servers (when balance <= threshold OR runway <= alert_hours).
    2. Low traffic warning ticket for active monthly servers when usage >= low_traffic_alert_pct (default 85%).
    """
    now_dt = now_dt or datetime.datetime.utcnow()
    now_iso = now_dt.isoformat()
    cfg = get_system_settings()
    hcfg = get_hourly_pricing_config()
    try:
        alert_hours = max(1.0, float(cfg.get("low_wallet_alert_hours", "6") or 6))
    except ValueError:
        alert_hours = 6.0
    try:
        alert_toman = max(0, int(cfg.get("low_wallet_alert_toman", "20000") or 20000))
    except ValueError:
        alert_toman = 20000
    try:
        alert_tr_pct = max(50.0, min(99.0, float(cfg.get("low_traffic_alert_pct", "85") or 85)))
    except ValueError:
        alert_tr_pct = 85.0

    sent = {"low_wallet_tickets": 0, "low_traffic_tickets": 0}

    # 1. Low wallet check for users with active hourly servers
    hourly_users = c.execute(
        """SELECT DISTINCT u.id, u.username, COALESCE(u.wallet_balance, 0), u.telegram_chat_id, u.last_low_wallet_ticket_at
           FROM users u
           JOIN user_servers us ON u.id = us.user_id
           JOIN servers s ON us.server_id = s.id
           WHERE COALESCE(s.active, 1)=1 AND COALESCE(s.billing_type, 'monthly')='hourly'
             AND COALESCE(s.is_suspended, 0)=0 AND COALESCE(u.wallet_balance, 0) > 0"""
    ).fetchall()
    for uid, uname, wbal, tg_cid, last_sent in hourly_users:
        runway = compute_user_wallet_runway(c, uid, int(wbal), hourly_cfg=hcfg, now_dt=now_dt)
        low_by_money = (alert_toman > 0 and int(wbal) <= alert_toman)
        low_by_time = (runway["hours_left"] is not None and runway["hours_left"] <= alert_hours)
        if not (low_by_money or low_by_time):
            continue
        if last_sent:
            try:
                if (now_dt - datetime.datetime.fromisoformat(last_sent)).total_seconds() < 86400:
                    continue
            except Exception:
                pass
        msg = (
            f"سلام {uname} عزیز؛\n"
            f"موجودی کیف پول شما به {int(wbal):,} تومان کاهش یافته است.\n"
            f"با توجه به نرخ مصرف فعلی سرورهای ساعتی شما ({int(round(runway['burn_per_hour'])):,} تومان در ساعت)، "
            f"اعتبار فعلی شما {runway['label']} دوام خواهد داشت.\n\n"
            f"⚠️ توجه: در صورت صفر یا منفی شدن موجودی کیف پول، شبکه تمام سرورهای شما به‌صورت خودکار مسدود می‌شود. "
            f"لطفاً پیش از اتمام اعتبار از بخش «شارژ کیف پول» اقدام نمایید."
        )
        create_system_alert_ticket(
            c, uid, uname, "⚠️ هشدار کاهش موجودی کیف پول (پیش از تعلیق سرورها)", msg,
            department="billing", priority="high", user_tg_chat_id=tg_cid,
        )
        c.execute("UPDATE users SET last_low_wallet_ticket_at=? WHERE id=?", (now_iso, uid))
        sent["low_wallet_tickets"] += 1

    # 2. Low traffic check for monthly/limited active servers
    lim_servers = c.execute(
        """SELECT s.id, s.name, s.ip, COALESCE(s.traffic_limit, 0), COALESCE(s.traffic_usage, 0), s.low_traffic_ticket_sent_at
           FROM servers s
           WHERE COALESCE(s.active, 1)=1 AND COALESCE(s.billing_type, 'monthly')='monthly'
             AND COALESCE(s.is_suspended, 0)=0 AND COALESCE(s.traffic_limit, 0) > 0"""
    ).fetchall()
    for sid, sname, sip, tlim, tusg, last_tr_sent in lim_servers:
        pct = (float(tusg) / float(tlim)) * 100.0 if float(tlim) > 0 else 0.0
        if pct < alert_tr_pct:
            continue
        if last_tr_sent:
            try:
                if (now_dt - datetime.datetime.fromisoformat(last_tr_sent)).total_seconds() < 86400:
                    continue
            except Exception:
                pass
        owner_row = c.execute(
            "SELECT u.id, u.username, u.telegram_chat_id FROM users u JOIN user_servers us ON u.id=us.user_id WHERE us.server_id=? LIMIT 1",
            (sid,),
        ).fetchone()
        if not owner_row:
            continue
        uid, uname, tg_cid = owner_row
        rem_gib = max(0.0, float(tlim) - float(tusg))
        est = estimate_server_depletion_info(c, sid, "monthly", float(tlim), float(tusg), now_dt=now_dt)
        msg = (
            f"سلام {uname} عزیز؛\n"
            f"بیش از {pct:.1f}٪ از حجم ترافیک ماهانه سرور «{sname}» ({sip}) مصرف شده است.\n"
            f"• مصرف فعلی: {float(tusg):.2f} GiB از {float(tlim):.0f} GiB\n"
            f"• حجم باقی‌مانده: {rem_gib:.2f} GiB\n"
            f"• وضعیت پیش‌بینی: {est['label']}\n\n"
            f"برای جلوگیری از قطع خودکار شبکه سرور پس از اتمام حجم، از داشبورد روی گزینه «شارژ حجم» اقدام نمایید."
        )
        create_system_alert_ticket(
            c, uid, uname, f"⚠️ هشدار کمبود حجم ترافیک سرور {sname}", msg,
            server_id=sid, department="technical", priority="high", user_tg_chat_id=tg_cid,
        )
        c.execute("UPDATE servers SET low_traffic_ticket_sent_at=? WHERE id=?", (now_iso, sid))
        sent["low_traffic_tickets"] += 1

    return sent


def _execute_convert_hourly_to_monthly(c, server_id: int) -> str:
    """Converts an active hourly server to a monthly plan while preserving VM, data, and IP."""
    row = c.execute(
        """SELECT s.id, s.name, s.ip, s.cpus, s.ram_mb, s.disk_gb, COALESCE(s.monthly_price, 0),
                  COALESCE(s.is_suspended, 0), COALESCE(s.suspend_reason, ''), s.vmid, s.esxi_host_id,
                  h.ip, h.port, h.username, h.password
           FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?""",
        (int(server_id),),
    ).fetchone()
    if not row:
        return "سرور مورد نظر یافت نشد."
    sid, sname, sip, cpus, ram_mb, disk_gb, m_price, is_susp, susp_reason, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p = row
    ram_gb = max(1, int(round((ram_mb or 2048) / 1024.0)))
    plan_row = c.execute(
        "SELECT name_fa, traffic_gib, CASE WHEN COALESCE(promo_active, 0)=1 AND promo_price_toman IS NOT NULL AND promo_price_toman > 0 AND promo_price_toman < price_toman THEN promo_price_toman ELSE price_toman END "
        "FROM vps_plans WHERE cpus=? AND ram_gb=? ORDER BY id ASC LIMIT 1",
        (int(cpus or 1), ram_gb),
    ).fetchone()
    if not plan_row:
        plan_row = c.execute(
            "SELECT name_fa, traffic_gib, CASE WHEN COALESCE(promo_active, 0)=1 AND promo_price_toman IS NOT NULL AND promo_price_toman > 0 AND promo_price_toman < price_toman THEN promo_price_toman ELSE price_toman END "
            "FROM vps_plans ORDER BY ABS(price_toman - ?) ASC LIMIT 1",
            (int(m_price or 1190000),),
        ).fetchone()
    plan_name_fa = plan_row[0] if plan_row else "سرویس ماهانه"
    new_traffic_limit = float(plan_row[1]) if plan_row else 1000.0
    eff_monthly_price = int(plan_row[2]) if plan_row else (int(m_price) or 1190000)

    now_dt = datetime.datetime.utcnow()
    new_exp = (now_dt + datetime.timedelta(days=30)).strftime("%Y-%m-%d")
    c.execute(
        """UPDATE servers
           SET billing_type='monthly', plan_name=?, traffic_limit=?, monthly_price=?,
               hourly_rate_toman=0, expires_at=?, min_delete_until=NULL,
               last_billed_at=NULL, expiry_warned_at=NULL, post_expiry_notified=0,
               low_traffic_ticket_sent_at=NULL, updated_at=?
           WHERE id=?""",
        (plan_name_fa, new_traffic_limit, eff_monthly_price, new_exp, now_dt.isoformat(), sid),
    )
    if is_susp and susp_reason in ("", "wallet") and host_id and vmid and esxi_ip:
        get_hypervisor_adapter(host=esxi_ip, port=esxi_port, username=esxi_u, password=esxi_p).set_vnic_connection(vmid, connected=True)
        c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL WHERE id=?", (sid,))
    c.execute(
        "INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)",
        (sid, f"سرور ساعتی {sname} ({sip}) با حفظ IP و اطلاعات به پلن ماهانه ({plan_name_fa} — سقف {new_traffic_limit:.0f} GiB تا {new_exp}) تبدیل شد.", now_dt.isoformat()),
    )
    invalidate_servers_cache()
    return f"سرور {sname} با حفظ کامل IP ({sip}) و اطلاعات به پلن ماهانه «{plan_name_fa}» (سقف {new_traffic_limit:.0f} GiB تا تاریخ {new_exp}) تبدیل شد."


def get_user_ssh_keys(user_id: int) -> list[dict]:
    conn = get_db_connection()
    rows = conn.cursor().execute(
        "SELECT id, label, public_key, fingerprint, created_at FROM user_ssh_keys WHERE user_id=? ORDER BY id DESC",
        (int(user_id),),
    ).fetchall()
    conn.close()
    return [{"id": r[0], "label": r[1], "public_key": r[2], "fingerprint": r[3] or "", "created_at": r[4]} for r in rows]


def get_user_wallet_ledger(user_id: int, limit: int = 50) -> list[dict]:
    conn = get_db_connection()
    rows = conn.cursor().execute(
        """SELECT wt.id, wt.amount, wt.balance_after, wt.tx_type, wt.server_id, wt.description, wt.created_at, s.name
           FROM wallet_transactions wt LEFT JOIN servers s ON wt.server_id = s.id
           WHERE wt.user_id=? ORDER BY wt.id DESC LIMIT ?""",
        (int(user_id), int(limit)),
    ).fetchall()
    conn.close()
    return [
        {
            "id": r[0], "amount": int(r[1] or 0), "balance_after": int(r[2] or 0),
            "tx_type": r[3], "tx_label": WALLET_TX_LABELS_FA.get(r[3], r[3]),
            "server_id": r[4], "description": r[5] or "", "created_at": r[6], "server_name": r[7] or "",
        }
        for r in rows
    ]


def get_active_plans():
    _hcfg = get_hourly_pricing_config()
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, code, name_fa, name_en, cpus, ram_gb, disk_gb, traffic_gib, price_toman, badge, active, promo_price_toman, COALESCE(promo_label, 'تخفیف بلک فرایدی'), COALESCE(promo_active, 0) FROM vps_plans WHERE active=1 ORDER BY price_toman ASC")
    plans = []
    for r in c.fetchall():
        orig_p = int(r[8] or 0)
        p_price = int(r[11]) if r[11] is not None and str(r[11]).strip() != "" else None
        p_active = bool(r[13]) and p_price is not None and 0 < p_price < orig_p
        eff_p = p_price if p_active else orig_p
        plans.append({"id": r[0], "code": r[1], "name_fa": r[2], "name_en": r[3], "cpus": r[4], "ram_gb": r[5], "disk_gb": r[6], "traffic_gib": r[7], "price_toman": orig_p, "badge": r[9], "active": bool(r[10]), "promo_price_toman": p_price, "promo_label": r[12] or "تخفیف بلک فرایدی", "promo_active": p_active, "effective_price": eff_p, "discount_pct": int(round((1 - (eff_p / orig_p)) * 100)) if (p_active and orig_p > 0) else 0, "hourly_price": int(round((eff_p / 720.0) * _hcfg["markup_multiplier"]))})
    conn.close()
    return plans


def get_capacity_snapshot(plans=None) -> dict:
    if plans is None:
        plans = get_active_plans()
    sys_cfg = get_system_settings()
    reserved_ips = max(0, int(sys_cfg.get("capacity_reserved_ips", "0") or 0))
    cpu_overcommit = max(0.5, min(8.0, float(sys_cfg.get("capacity_cpu_overcommit", "1.0") or 1.0)))
    sales_paused = str(sys_cfg.get("capacity_sales_paused", "0")).strip() == "1"
    enforce_stock = str(sys_cfg.get("capacity_enforce_stock", "1")).strip() == "1"
    show_stock_count = str(sys_cfg.get("capacity_show_stock_count", "1")).strip() == "1"
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, name, ip, port, default_datastore, COALESCE(total_cpu_cores, 0), COALESCE(total_ram_gb, 0), COALESCE(total_disk_gb, 0), COALESCE(reserved_cpu_cores, 0), COALESCE(reserved_ram_gb, 0), COALESCE(reserved_disk_gb, 0), COALESCE(sales_enabled, 1) FROM esxi_hosts ORDER BY id ASC")
    host_rows = c.fetchall()
    c.execute("SELECT esxi_host_id, COUNT(*), COALESCE(SUM(COALESCE(cpus, 0)), 0), COALESCE(SUM(COALESCE(ram_mb, 0)), 0), COALESCE(SUM(COALESCE(disk_gb, 0)), 0) FROM servers WHERE COALESCE(active, 1) = 1 GROUP BY esxi_host_id")
    usage_by_host = {}
    unassigned = {"count": 0, "cpus": 0, "ram_gb": 0.0, "disk_gb": 0}
    for hid, cnt, sc, sr, sd in c.fetchall():
        entry = {"vm_count": int(cnt or 0), "used_cpu_cores": int(sc or 0), "used_ram_gb": round(float(sr or 0) / 1024.0, 2), "used_disk_gb": int(sd or 0)}
        if hid is None:
            unassigned = {"count": int(cnt or 0), "cpus": int(sc or 0), "ram_gb": round(float(sr or 0) / 1024.0, 2), "disk_gb": int(sd or 0)}
        else:
            usage_by_host[int(hid)] = entry
    c.execute("SELECT COUNT(*) FROM ip_pool")
    total_ips = int((c.fetchone() or [0])[0] or 0)
    c.execute("SELECT COUNT(*) FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free'")
    free_ips = int((c.fetchone() or [0])[0] or 0)
    conn.close()
    hosts_input = [{"id": int(hr[0]), "name": hr[1], "ip": hr[2], "port": hr[3], "default_datastore": hr[4], "total_cpu_cores": int(hr[5] or 0), "total_ram_gb": int(hr[6] or 0), "total_disk_gb": int(hr[7] or 0), "reserved_cpu_cores": int(hr[8] or 0), "reserved_ram_gb": int(hr[9] or 0), "reserved_disk_gb": int(hr[10] or 0), "sales_enabled": bool(hr[11]), **usage_by_host.get(int(hr[0]), {"vm_count": 0, "used_cpu_cores": 0, "used_ram_gb": 0.0, "used_disk_gb": 0})} for hr in host_rows]
    snap = esxi_manager.calculate_plan_inventory(hosts_input, plans, free_ips, reserved_ips, cpu_overcommit, sales_paused)
    snap.update({"total_ips": total_ips, "allocated_ips": max(0, total_ips - free_ips), "unassigned_servers": unassigned, "enforce_stock": enforce_stock, "show_stock_count": show_stock_count})
    return snap


def attach_stock_to_plans(plans: list, cap_snap: dict) -> list:
    by_id = cap_snap.get("plans_by_id", {})
    for p in plans:
        inv = by_id.get(int(p["id"]), {})
        p.update({"stock_count": int(inv.get("stock_count", 0)), "in_stock": bool(inv.get("in_stock", False)), "bottleneck": inv.get("bottleneck", ""), "bottleneck_fa": inv.get("bottleneck_fa", ""), "max_by_hw": int(inv.get("max_by_hw", 0)), "sellable_ips": int(inv.get("sellable_ips", 0))})
    return plans


@app.route("/manifest.json")
def pwa_manifest():
    return jsonify({"name": "آیرون کور کلود | IronCore Cloud", "short_name": "IronCore", "start_url": "/", "display": "standalone", "background_color": "#111127", "theme_color": "#8B5CF6", "lang": "fa", "dir": "rtl", "icons": [{"src": "/static/img/favicon.svg", "sizes": "any", "type": "image/svg+xml"}]})


@app.route("/robots.txt")
def robots_txt():
    base_url = request.url_root.rstrip("/")
    return app.response_class(f"User-agent: *\nAllow: /\nAllow: /login\nAllow: /register\nAllow: /static/\nDisallow: /admin\nDisallow: /server/\nDisallow: /dashboard\nDisallow: /api/\nSitemap: {base_url}/sitemap.xml\n", mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    base_url = request.url_root.rstrip("/")
    now_d = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    items = "".join(f"<url><loc>{u}</loc><lastmod>{now_d}</lastmod><changefreq>{cf}</changefreq><priority>{pr}</priority></url>" for u, pr, cf in [(f"{base_url}/", "1.0", "daily"), (f"{base_url}/register", "0.8", "weekly"), (f"{base_url}/login", "0.7", "weekly")])
    return app.response_class(f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>', mimetype="application/xml")


@app.route("/", methods=["GET", "POST"])
def landing():
    if request.method == "POST":
        return login()
    plans = get_active_plans()
    cap_snap = get_capacity_snapshot(plans=plans)
    attach_stock_to_plans(plans, cap_snap)
    return render_template("landing.html", plans=plans, capacity_snap=cap_snap, addon_tariffs=get_effective_addon_tariffs(), hourly_cfg=get_hourly_pricing_config(), logged_in=("user_id" in session), username=session.get("username", ""))


@app.route("/login", methods=["GET", "POST"])
def login():
    error_msg = "🚫 حساب کاربری شما توسط مدیریت مسدود (بن) شده است." if request.args.get("banned") == "1" else None
    if request.method == "POST":
        login_ip = get_client_ip() or "unknown"
        if not _check_form_rate_limit(f"login:{login_ip}", max_hits=10, window_sec=600.0):
            return render_template("login.html", error_msg="⛔ تعداد تلاش‌های ورود بیش از حد مجاز است.")
        username, password = request.form.get("username", "").strip(), request.form.get("password", "")
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT id, username, password, role, active, COALESCE(is_banned, 0), ban_reason FROM users WHERE username=?", (username,))
        user = c.fetchone()
        if user and verify_password(user[2], password):
            if int(user[5] or 0) == 1:
                conn.close()
                return render_template("login.html", error_msg=f"🚫 حساب مسدود شده است. {user[6] or ''}")
            if int(user[4] or 0) != 1:
                conn.close()
                return render_template("login.html", error_msg="⛔ حساب کاربری غیرفعال است.")
            if needs_password_rehash(user[2]):
                c.execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(password), user[0]))
                conn.commit()
            conn.close()
            session["user_id"], session["username"], session["role"] = user[0], user[1], user[3]
            return redirect(get_first_allowed_route(user[0], user[3]))
        conn.close()
        error_msg = "نام کاربری یا رمز عبور اشتباه است!"
    return render_template("login.html", error_msg=error_msg, success_msg=("رمز عبور با موفقیت تغییر یافت." if request.args.get("reset") == "1" else None))


_ANTI_BOT_RATE_LOCK = threading.Lock()
_ANTI_BOT_RATE_WINDOW = {}
_CAPTCHA_CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_FA_AR_DIGIT_TRANS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def _check_form_rate_limit(bucket_key: str, max_hits: int = 6, window_sec: float = 600.0) -> bool:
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
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}"><rect width="{w}" height="{h}" rx="10" fill="#0f172a"/>']
    for _ in range(6):
        parts.append(f'<line x1="{random.randint(0,w)}" y1="{random.randint(0,h)}" x2="{random.randint(0,w)}" y2="{random.randint(0,h)}" stroke="#38bdf8" stroke-opacity="0.28"/>')
    x_pos = 18
    for ch in code:
        y_pos = random.randint(30, 38)
        parts.append(f'<text x="{x_pos}" y="{y_pos}" fill="#f8fafc" font-family="monospace" font-size="25" font-weight="800" transform="rotate({random.randint(-15,15)} {x_pos} {y_pos})">{ch}</text>')
        x_pos += 26
    parts.append("</svg>")
    return "".join(parts)


@app.route("/captcha/<scope>.svg")
def captcha_svg(scope):
    clean_scope = scope if scope in ("register", "ticket", "forgot") else "general"
    code = "".join(secrets.choice(_CAPTCHA_CHARS) for _ in range(5))
    session[f"captcha_{clean_scope}"] = {"code": code, "ts": time.time()}
    return Response(_build_captcha_svg(code), mimetype="image/svg+xml", headers={"Cache-Control": "no-store"})


def verify_captcha(scope: str, raw_input: str, honeypot_val: str = "") -> tuple[bool, str]:
    if (honeypot_val or "").strip():
        record_attack_strike(get_client_ip(), source=f"HoneypotForm:{scope}", immediate=True)
        return False, "درخواست نامعتبر شناسایی شد."
    saved = session.pop(f"captcha_{scope}", None)
    if not saved or (time.time() - float(saved.get("ts", 0))) > 600:
        return False, "کد امنیتی منقضی شده است."
    user_code = (raw_input or "").strip().translate(_FA_AR_DIGIT_TRANS).upper()
    if not user_code or not secrets.compare_digest(user_code, str(saved.get("code", "")).upper()):
        return False, "کد امنیتی (کپچا) اشتباه است."
    return True, "OK"


def decide_password_reset_request(req_id: int, action: str, actor_label: str) -> tuple[bool, str]:
    if action not in ("approve", "reject"):
        return False, "عملیات نامعتبر است."
    new_status = "approved" if action == "approve" else "rejected"
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE password_reset_requests SET status=?, decided_by=?, decided_at=? WHERE id=? AND status='pending'", (new_status, actor_label, now_str, int(req_id)))
    if c.rowcount == 0:
        conn.close()
        return False, "این درخواست قبلاً بررسی شده است."
    c.execute("SELECT user_id, username, new_password_hash, tracking_code FROM password_reset_requests WHERE id=?", (int(req_id),))
    row = c.fetchone()
    if row and action == "approve":
        target_uid, target_uname, new_pw_hash, tcode = row
        c.execute("SELECT role, telegram_chat_id FROM users WHERE id=?", (target_uid,))
        u_info = c.fetchone()
        if not u_info or u_info[0] != "user":
            c.execute("UPDATE password_reset_requests SET status='rejected' WHERE id=?", (int(req_id),))
            conn.commit()
            conn.close()
            return False, "فقط برای کاربران عادی مجاز است."
        c.execute("UPDATE users SET password=? WHERE id=?", (new_pw_hash, target_uid))
        conn.commit()
        conn.close()
        if u_info[1] and str(u_info[1]).strip() != "YOUR_CHAT_ID":
            send_telegram_alert(str(u_info[1]).strip(), f"✅ درخواست بازیابی رمز (`{tcode}`) تایید شد.")
        return True, f"✅ تغییر رمز {target_uname} ({tcode}) تایید شد."
    conn.commit()
    conn.close()
    return True, "❌ درخواست رد شد."


@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    error_msg = info_msg = submitted_tracking = None
    mode = (request.args.get("mode") or "admin").strip().lower()
    mode = mode if mode in ("admin", "telegram") else "admin"
    step, username_val, contact_val = "request", (request.form.get("username") or "").strip(), (request.form.get("contact_info") or "").strip()
    if request.method == "POST":
        action = (request.form.get("action") or "admin_request").strip()
        client_ip = get_client_ip() or "unknown"
        if action == "admin_request":
            ok_cap, cap_err = verify_captcha("forgot", request.form.get("captcha_code", ""), request.form.get("website_hp", ""))
            new_pw, confirm_pw = (request.form.get("new_password") or "").strip(), (request.form.get("confirm_password") or "").strip()
            if not ok_cap:
                error_msg = cap_err
            elif not username_val or len(contact_val) < 3 or len(new_pw) < 6 or new_pw != confirm_pw:
                error_msg = "اطلاعات واردشده یا تطابق رمز جدید معتبر نیست."
            else:
                tcode = f"PR-{secrets.randbelow(90000) + 10000}"
                conn = get_db_connection()
                c = conn.cursor()
                c.execute("SELECT id, username, role, active, COALESCE(is_banned, 0) FROM users WHERE username=?", (username_val,))
                u_row = c.fetchone()
                if u_row and u_row[2] == "user" and int(u_row[3] or 0) == 1 and int(u_row[4] or 0) == 0:
                    c.execute("UPDATE password_reset_requests SET status='rejected', decided_by='superseded' WHERE user_id=? AND status='pending'", (u_row[0],))
                    c.execute("INSERT INTO password_reset_requests (user_id, username, new_password_hash, contact_info, request_ip, tracking_code, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)", (u_row[0], u_row[1], generate_password_hash(new_pw), contact_val[:160], client_ip, tcode, datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")))
                    req_id = c.lastrowid
                    conn.commit()
                    admin_chat = (get_system_settings().get("admin_chat_id") or "").strip()
                    if admin_chat:
                        tg_api_request("sendMessage", data={"chat_id": admin_chat, "text": f"🔑 درخواست بازیابی رمز ({tcode}) برای `{u_row[1]}`", "parse_mode": "Markdown", "reply_markup": json.dumps({"inline_keyboard": [[{"text": "✅ تایید", "callback_data": f"pwreset_approve:{req_id}"}, {"text": "❌ رد", "callback_data": f"pwreset_reject:{req_id}"}]]})})
                conn.close()
                submitted_tracking = tcode
        elif action == "request":
            mode = "telegram"
            ok_cap, cap_err = verify_captcha("forgot", request.form.get("captcha_code", ""), request.form.get("website_hp", ""))
            if not ok_cap:
                error_msg = cap_err
            elif username_val:
                conn = get_db_connection()
                c = conn.cursor()
                c.execute("SELECT id, username, role, telegram_chat_id, active, COALESCE(is_banned, 0) FROM users WHERE username=?", (username_val,))
                u_row = c.fetchone()
                if u_row and u_row[2] == "user" and int(u_row[4] or 0) == 1 and int(u_row[5] or 0) == 0 and u_row[3]:
                    otp = f"{secrets.randbelow(900000) + 100000}"
                    c.execute("UPDATE password_reset_tokens SET used=1 WHERE user_id=? AND used=0", (u_row[0],))
                    c.execute("INSERT INTO password_reset_tokens (user_id, code_hash, expires_at, attempts, used, created_at) VALUES (?, ?, ?, 0, 0, ?)", (u_row[0], hashlib.sha256(otp.encode()).hexdigest(), time.time() + 600.0, datetime.datetime.utcnow().isoformat()))
                    conn.commit()
                    send_telegram_alert(str(u_row[3]).strip(), f"🔐 کد بازیابی رمز `{u_row[1]}`: `{otp}`")
                conn.close()
                step, info_msg = "verify", "در صورت ثبت چت‌آیدی، کد ۶ رقمی ارسال شد."
        elif action == "verify":
            mode, step = "telegram", "verify"
            otp_raw = (request.form.get("otp_code") or "").strip().translate(_FA_AR_DIGIT_TRANS)
            new_pw, confirm_pw = (request.form.get("new_password") or "").strip(), (request.form.get("confirm_password") or "").strip()
            if len(new_pw) < 6 or new_pw != confirm_pw:
                error_msg = "رمز عبور جدید معتبر نیست."
            else:
                conn = get_db_connection()
                c = conn.cursor()
                c.execute("SELECT id, username, role FROM users WHERE username=?", (username_val,))
                u_row = c.fetchone()
                if u_row and u_row[2] == "user":
                    c.execute("SELECT id, code_hash, expires_at, attempts FROM password_reset_tokens WHERE user_id=? AND used=0 ORDER BY id DESC LIMIT 1", (u_row[0],))
                    tok = c.fetchone()
                    if tok and time.time() <= float(tok[2]) and int(tok[3] or 0) < 5 and secrets.compare_digest(hashlib.sha256(otp_raw.encode()).hexdigest(), tok[1]):
                        c.execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(new_pw), u_row[0]))
                        c.execute("UPDATE password_reset_tokens SET used=1 WHERE user_id=?", (u_row[0],))
                        conn.commit()
                        conn.close()
                        return redirect(url_for("login", reset="1"))
                    if tok:
                        c.execute("UPDATE password_reset_tokens SET attempts = attempts + 1 WHERE id=?", (tok[0],))
                        conn.commit()
                conn.close()
                error_msg = "کد تایید نامعتبر یا منقضی شده است."
    bot_u = (get_system_settings().get("telegram_bot_username") or "").replace("https://t.me/", "").lstrip("@").strip()
    return render_template("forgot_password.html", mode=mode, step=step, username_val=username_val, contact_val=contact_val, error_msg=error_msg, info_msg=info_msg, submitted_tracking=submitted_tracking, bot_username=bot_u)


@app.route("/register", methods=["GET", "POST"])
def register():
    error_msg = None
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        gender = request.form.get("gender", "male").strip()
        gender = gender if gender in ("male", "female") else "male"
        username, password = request.form.get("username", "").strip(), request.form.get("password", "").strip()
        tg_cid = request.form.get("telegram_chat_id", "").strip()
        client_ip = get_client_ip() or "unknown"
        ok_cap, cap_err = verify_captcha("register", request.form.get("captcha_code", ""), request.form.get("website_hp", ""))
        if not ok_cap:
            error_msg = cap_err
        elif not _check_form_rate_limit(f"reg:{client_ip}", max_hits=5, window_sec=600.0):
            error_msg = "تعداد تلاش‌های ثبت‌نام بیش از حد مجاز است."
        elif contains_malicious_payload(full_name, username, tg_cid):
            record_attack_strike(client_ip, source="register", immediate=True)
            error_msg = "ورودی غیرمجاز است."
        elif len(full_name) < 3:
            error_msg = "نام و نام خانوادگی را کامل وارد کنید."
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
                c.execute("INSERT INTO users (username, password, role, telegram_chat_id, active, wallet_balance, full_name, gender) VALUES (?, ?, 'user', ?, 1, 0, ?, ?)", (username, generate_password_hash(password), tg_cid, full_name, gender))
                uid = c.lastrowid
                conn.commit()
                conn.close()
                session["user_id"], session["username"], session["role"] = uid, username, "user"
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
        tg_cid, pw = request.form.get("telegram_chat_id", "").strip(), request.form.get("password", "").strip()
        if pw:
            c.execute("UPDATE users SET telegram_chat_id=?, password=? WHERE id=?", (tg_cid, generate_password_hash(pw), session["user_id"]))
        else:
            c.execute("UPDATE users SET telegram_chat_id=? WHERE id=?", (tg_cid, session["user_id"]))
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))
    c.execute("SELECT telegram_chat_id FROM users WHERE id=?", (session["user_id"],))
    row = c.fetchone()
    conn.close()
    return render_template(
        "profile.html",
        telegram_chat_id=(row[0] if row and row[0] else ""),
        ssh_keys=get_user_ssh_keys(session["user_id"]),
        msg=request.args.get("msg"),
        err=request.args.get("err"),
    )


@app.route("/profile/ssh_keys", methods=["POST"])
@login_required
def add_ssh_key_action():
    label = (request.form.get("label") or "").strip()[:80]
    pub_key = (request.form.get("public_key") or "").strip().replace("\r", "").replace("\n", "")
    if not label or len(label) < 2:
        return redirect(url_for("profile", err="لطفاً یک نام برای کلید SSH وارد کنید."))
    if not pub_key.startswith(("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-")) or len(pub_key) < 40 or len(pub_key) > 4096:
        return redirect(url_for("profile", err="فرمت کلید عمومی SSH معتبر نیست (باید با ssh-ed25519 یا ssh-rsa شروع شود)."))
    fp = "SHA256:" + hashlib.sha256(pub_key.encode("utf-8")).hexdigest()[:24]
    conn = get_db_connection()
    conn.cursor().execute(
        "INSERT INTO user_ssh_keys (user_id, label, public_key, fingerprint, created_at) VALUES (?, ?, ?, ?, ?)",
        (session["user_id"], label, pub_key, fp, datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("profile", msg=f"کلید SSH «{label}» با موفقیت ذخیره شد."))


@app.route("/profile/ssh_keys/<int:key_id>/delete", methods=["POST"])
@login_required
def delete_ssh_key_action(key_id):
    conn = get_db_connection()
    conn.cursor().execute("DELETE FROM user_ssh_keys WHERE id=? AND user_id=?", (int(key_id), session["user_id"]))
    conn.commit()
    conn.close()
    return redirect(url_for("profile", msg="کلید SSH حذف شد."))


@app.route("/dashboard")
@perm_required("client_dashboard")
def dashboard():
    if is_user_kyc_blocked(session["user_id"], session.get("role", "user")):
        return redirect(url_for("kyc_page"))
    time_left, is_trial = get_remaining_time()
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html" if session.get("role") == "admin" else "user_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    q_cols = "s.id, s.name, s.ip, s.traffic_limit, s.traffic_usage, s.is_suspended, s.esxi_host_id, s.vmid, s.active, s.plan_name, s.cpus, s.ram_mb, s.disk_gb, s.expires_at, s.monthly_price, s.os_name, COALESCE(s.provisioning_status, 'ready'), COALESCE(s.power_state, 'on'), COALESCE(s.billing_type, 'monthly'), COALESCE(s.hourly_rate_toman, 0), COALESCE(s.test_expires_at, ''), COALESCE(s.min_delete_until, ''), COALESCE(s.suspend_reason, '')"
    if session["role"] in ["admin", "owner"]:
        c.execute(f"SELECT {q_cols} FROM servers s ORDER BY s.id DESC")
    else:
        c.execute(f"SELECT {q_cols} FROM servers s JOIN user_servers us ON s.id = us.server_id WHERE us.user_id=? ORDER BY s.id DESC", (session["user_id"],))
    servers = c.fetchall()
    c.execute("SELECT id, title, amount_toman, status, reject_reason, fulfillment_note, created_at FROM payment_requests WHERE user_id=? ORDER BY id DESC LIMIT 8", (session["user_id"],))
    my_requests = [{"id": r[0], "title": r[1], "amount_toman": r[2], "status": r[3], "reject_reason": r[4], "fulfillment_note": r[5], "created_at": r[6]} for r in c.fetchall()]
    u_bal_row = c.execute("SELECT COALESCE(wallet_balance, 0) FROM users WHERE id=?", (session["user_id"],)).fetchone()
    u_wallet_bal = int(u_bal_row[0] or 0) if u_bal_row else 0
    hourly_cfg = get_hourly_pricing_config()
    now_dt_d = datetime.datetime.utcnow()
    wallet_runway = compute_user_wallet_runway(c, session["user_id"], u_wallet_bal, hourly_cfg=hourly_cfg, now_dt=now_dt_d)
    server_estimates = {}
    for s in servers:
        s_id = s[0]
        s_lim = float(s[3] or 0.0)
        s_usg = float(s[4] or 0.0)
        s_btype = (s[18] if len(s) > 18 else "monthly") or "monthly"
        s_hr_rate = int(s[19] or 0) if len(s) > 19 else 0
        # For admin viewing another user's hourly server, use that server's owner wallet balance
        eff_wbal = u_wallet_bal
        eff_burn = wallet_runway["burn_per_hour"] if wallet_runway["has_hourly"] else None
        if s_btype == "hourly" and session["role"] in ["admin", "owner"]:
            ow = c.execute("SELECT u.id, COALESCE(u.wallet_balance, 0) FROM users u JOIN user_servers us ON u.id=us.user_id WHERE us.server_id=? LIMIT 1", (s_id,)).fetchone()
            if ow:
                eff_wbal = int(ow[1] or 0)
                ow_rw = compute_user_wallet_runway(c, int(ow[0]), eff_wbal, hourly_cfg=hourly_cfg, now_dt=now_dt_d)
                eff_burn = ow_rw["burn_per_hour"] if ow_rw["has_hourly"] else None
        server_estimates[s_id] = estimate_server_depletion_info(
            c, s_id, s_btype, s_lim, s_usg,
            wallet_balance=eff_wbal, hourly_rate_toman=s_hr_rate,
            total_user_hourly_burn_toman=eff_burn, hourly_cfg=hourly_cfg, now_dt=now_dt_d,
        )
    conn.close()
    plans = get_active_plans()
    attach_stock_to_plans(plans, get_capacity_snapshot(plans=plans))
    return render_template(
        "dashboard.html", servers=servers, plans=plans, os_templates=get_active_os_templates(),
        one_click_apps=ONE_CLICK_APPS, hourly_cfg=hourly_cfg,
        server_estimates=server_estimates, wallet_runway=wallet_runway,
        today_str=now_dt_d.strftime("%Y-%m-%d"), now_utc_iso=now_dt_d.isoformat(),
        addon_tariffs=get_effective_addon_tariffs(), my_requests=my_requests,
        role=session["role"], time_left=time_left, is_trial=is_trial,
    )


@app.route("/wallet", methods=["GET", "POST"])
@perm_required("client_wallet")
def wallet_page():
    if is_user_kyc_blocked(session["user_id"], session.get("role", "user")):
        return redirect(url_for("kyc_page"))
    conn = get_db_connection()
    c = conn.cursor()
    msg = error_msg = None
    if request.method == "POST":
        try:
            amount = int(request.form.get("amount", 0) or 0)
        except ValueError:
            amount = 0
        tracking_note = request.form.get("tracking_note", "").strip()
        if amount < 50000:
            error_msg = "حداقل مبلغ شارژ کیف پول ۵۰,۰۰۰ تومان است."
        else:
            ok_file, file_or_err = save_validated_receipt(request.files.get("receipt_file"), session["user_id"])
            if not ok_file:
                error_msg = file_or_err
            else:
                now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                title = f"شارژ کیف پول ({amount:,} تومان)"
                c.execute("INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, payload_json, status, created_at) VALUES (?, ?, 'wallet_charge', ?, ?, ?, ?, '{}', 'pending', ?)", (session["user_id"], session.get("username", "user"), title, amount, file_or_err, tracking_note, now_str))
                req_id = c.lastrowid
                conn.commit()
                notify_admin_new_receipt(req_id, session.get("username", "user"), title, amount, tracking_note, file_or_err)
                msg = f"فیش واریزی (#{req_id}) ثبت و برای مدیریت ارسال شد."
    c.execute("SELECT wallet_balance FROM users WHERE id=?", (session["user_id"],))
    row = c.fetchone()
    balance = int(row[0] or 0) if row else 0
    c.execute("SELECT id, request_type, title, amount_toman, receipt_filename, tracking_note, status, reject_reason, decided_at, fulfillment_note, created_at FROM payment_requests WHERE user_id=? ORDER BY id DESC LIMIT 20", (session["user_id"],))
    history = [{"id": r[0], "request_type": r[1], "title": r[2], "amount_toman": r[3], "receipt_filename": r[4], "tracking_note": r[5], "status": r[6], "reject_reason": r[7], "decided_at": r[8], "fulfillment_note": r[9], "created_at": r[10]} for r in c.fetchall()]
    conn.close()
    conn_rw = get_db_connection()
    w_runway = compute_user_wallet_runway(conn_rw.cursor(), session["user_id"], balance)
    conn_rw.close()
    return render_template(
        "wallet.html", wallet_balance=balance, message=msg, error_msg=error_msg,
        history=history, wallet_ledger=get_user_wallet_ledger(session["user_id"], limit=60),
        wallet_runway=w_runway,
    )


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
    store_mode = store_mode if store_mode in ("monthly", "hourly") else "monthly"
    error_msg = success_msg = None

    if request.method == "POST":
        plan_id = int(request.form.get("plan_id", 0) or 0)
        vm_label = request.form.get("vm_name", "").strip()
        root_password = request.form.get("root_password", "").strip()
        os_tpl_raw = request.form.get("os_template_id", "").strip()
        os_template_id = int(os_tpl_raw) if os_tpl_raw.isdigit() else None
        billing_type = request.form.get("billing_type", "monthly").strip()
        billing_type = billing_type if billing_type in ("monthly", "hourly", "test_1h") else "monthly"
        pay_method = "wallet" if billing_type == "hourly" else request.form.get("pay_method", "receipt").strip()
        tracking_note = request.form.get("tracking_note", "").strip()
        coupon_code = ""

        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT id, code, name_fa, cpus, ram_gb, disk_gb, traffic_gib, CASE WHEN COALESCE(promo_active, 0)=1 AND promo_price_toman IS NOT NULL AND promo_price_toman > 0 AND promo_price_toman < price_toman THEN promo_price_toman ELSE price_toman END FROM vps_plans WHERE id=? AND active=1", (plan_id,))
        plan_row = c.fetchone()
        stock_blocked_msg = None
        if cap_snap.get("sales_paused"):
            stock_blocked_msg = "فروش سرور جدید موقتاً متوقف شده است."
        elif cap_snap.get("enforce_stock"):
            if billing_type == "test_1h" and not cap_snap["test_1h"]["in_stock"]:
                stock_blocked_msg = f"موجودی سرور تست تکمیل است ({cap_snap['test_1h']['bottleneck_fa']})."
            elif plan_row:
                p_inv = cap_snap["plans_by_id"].get(int(plan_row[0]))
                if p_inv is not None and not p_inv["in_stock"]:
                    stock_blocked_msg = f"موجودی پلن تکمیل است ({p_inv['bottleneck_fa']})."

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
                charge_now, order_label = 150000, f"سرور تست ۱ ساعته ({p_name_fa})"
            elif billing_type == "hourly":
                if request.form.get("hourly_confirm") != "1":
                    conn.close()
                    return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), hourly_cfg=get_hourly_pricing_config(), user_ssh_keys=get_user_ssh_keys(session["user_id"]), one_click_apps=ONE_CLICK_APPS, selected_code=selected_code, store_mode=store_mode, error_msg="لطفاً تاییدیه شرایط سرور ساعتی را تیک بزنید.")
                _hcfg_ord = get_hourly_pricing_config()
                hr_base = int(round((price_toman / 720.0) * _hcfg_ord["markup_multiplier"]))
                gib_upfront_cost = int(round(float(_hcfg_ord["upfront_gib"]) * float(_hcfg_ord["gib_price_eff"])))
                charge_now = (int(_hcfg_ord["upfront_hours"]) * hr_base) + gib_upfront_cost
                order_label = f"{p_name_fa} (ساعتی نامحدود)"
            else:
                charge_now, order_label = price_toman, p_name_fa
                coupon_code = (request.form.get("coupon_code") or "").strip().upper()
                if coupon_code:
                    ok_cpn, final_cpn_amt, disc_cpn_amt, msg_cpn = evaluate_coupon(c, coupon_code, charge_now, "server", consume=(pay_method == "wallet"))
                    if not ok_cpn:
                        conn.close()
                        return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), hourly_cfg=get_hourly_pricing_config(), user_ssh_keys=get_user_ssh_keys(session["user_id"]), one_click_apps=ONE_CLICK_APPS, selected_code=selected_code, store_mode=store_mode, error_msg=msg_cpn)
                    charge_now = final_cpn_amt
                    if disc_cpn_amt > 0:
                        order_label = f"{order_label} [کد تخفیف: {coupon_code}]"
            clean_name = re.sub(r"[^a-zA-Z0-9_-]", "-", vm_label) or f"cc-{p_code}-{int(time.time()) % 10000}"

            if pay_method == "wallet":
                # For hourly servers, require strictly positive remaining wallet balance (> charge_now) so the server is not suspended immediately at wallet == 0.
                min_required = (charge_now + 1000) if billing_type == "hourly" else charge_now
                c.execute("UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?", (charge_now, session["user_id"], min_required))
                if c.rowcount == 0:
                    conn.close()
                    if billing_type == "hourly":
                        error_msg = f"موجودی کیف پول کافی نیست. برای خرید سرور ساعتی علاوه بر پیش‌پرداخت ({charge_now:,} تومان)، باید حداقل ۱,۰۰۰ تومان اعتبار مثبت در کیف پول باقی بماند تا شبکه سرور متصل بماند (حداقل موجودی مورد نیاز: {min_required:,} تومان)."
                    else:
                        error_msg = f"موجودی کیف پول شما ({charge_now:,} تومان) کافی نیست."
                    return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), hourly_cfg=get_hourly_pricing_config(), user_ssh_keys=get_user_ssh_keys(session["user_id"]), one_click_apps=ONE_CLICK_APPS, selected_code=selected_code, store_mode=store_mode, error_msg=error_msg)
                sel_ssh_keys = [k for k in request.form.getlist("ssh_key_ids") if str(k).isdigit()]
                sel_app_slug = (request.form.get("app_slug") or "none").strip().lower()
                _execute_vps_provisioning(c, session["user_id"], session.get("username", "user"), plan_id, clean_name, root_password, os_template_id=os_template_id, billing_type=billing_type, ssh_key_ids=sel_ssh_keys, app_slug=sel_app_slug)
                record_wallet_transaction(c, session["user_id"], -int(charge_now), "vps_order", f"خرید {order_label} ({clean_name})")
                conn.commit()
                conn.close()
                return redirect(url_for("dashboard"))
            else:
                ok_file, file_or_err = save_validated_receipt(request.files.get("receipt_file"), session["user_id"])
                if not ok_file:
                    conn.close()
                    error_msg = file_or_err
                else:
                    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
                    title = f"خرید {order_label} ({clean_name})"
                    sel_ssh_keys = [k for k in request.form.getlist("ssh_key_ids") if str(k).isdigit()]
                    sel_app_slug = (request.form.get("app_slug") or "none").strip().lower()
                    payload = json.dumps({"plan_id": plan_id, "vm_name": clean_name, "root_password": root_password, "os_template_id": os_template_id, "billing_type": billing_type, "coupon_code": coupon_code, "ssh_key_ids": sel_ssh_keys, "app_slug": sel_app_slug})
                    c.execute("INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, payload_json, status, created_at) VALUES (?, ?, 'buy_vps', ?, ?, ?, ?, ?, 'pending', ?)", (session["user_id"], session.get("username", "user"), title, charge_now, file_or_err, tracking_note, payload, now_str))
                    req_id = c.lastrowid
                    conn.commit()
                    conn.close()
                    notify_admin_new_receipt(req_id, session.get("username", "user"), title, charge_now, tracking_note, file_or_err)
                    success_msg = f"سفارش {p_name_fa} و فیش واریزی (#{req_id}) ثبت شد."

    return render_template("order_vps.html", plans=plans, capacity_snap=cap_snap, os_templates=os_templates, addon_tariffs=get_effective_addon_tariffs(), hourly_cfg=get_hourly_pricing_config(), user_ssh_keys=get_user_ssh_keys(session["user_id"]), one_click_apps=ONE_CLICK_APPS, selected_code=selected_code, store_mode=store_mode, error_msg=error_msg, success_msg=success_msg)


@app.route("/server/<int:server_id>/power/<action>", methods=["POST"])
@login_required
def user_power_action(server_id, action):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    if action not in ["on", "off", "reboot"]:
        return redirect(url_for("dashboard"))
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT s.ip, s.username, s.password, s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,))
    row = c.fetchone()
    if row:
        srv_ip, ssh_u, ssh_p, vmid, host_id, esxi_ip, esxi_port, esxi_u, esxi_p = row
        if host_id and vmid and esxi_ip:
            get_hypervisor_adapter(host=esxi_ip, port=esxi_port, username=esxi_u, password=esxi_p).power_vm(vmid, action)
        elif action in ["reboot", "off"] and srv_ip:
            ssh = None
            try:
                ssh = esxi_manager.get_ssh_client(srv_ip, port=22, user=ssh_u, password=ssh_p, timeout=8)
                ssh.exec_command("sudo reboot" if action == "reboot" else "sudo shutdown -h now", timeout=8)
            except Exception:
                pass
            finally:
                if ssh:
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
    new_pass, os_tpl_raw = request.form.get("new_password", "").strip(), request.form.get("os_template_id", "").strip()
    conn = get_db_connection()
    c = conn.cursor()
    chosen_os_name = chosen_vmdk = None
    if os_tpl_raw.isdigit():
        c.execute("SELECT name, vmdk_path FROM os_templates WHERE id=? AND active=1", (int(os_tpl_raw),))
        osr = c.fetchone()
        if osr:
            chosen_os_name, chosen_vmdk = osr[0], osr[1]
    c.execute("SELECT s.vm_name, s.vmid, s.esxi_host_id, s.ip, s.netmask, s.gateway, s.ipv6, s.ipv6_gateway, s.extra_ips, s.username, s.password, h.ip, h.port, h.username, h.password, h.default_datastore, COALESCE(s.template_vmdk, h.template_vmdk) FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,))
    row = c.fetchone()
    if row:
        vm_name, vmid, host_id, srv_ip, netmask, gateway, ipv6, ipv6_gw, extra_ips, ssh_user, ssh_pass, esxi_ip, esxi_port, esxi_user, esxi_pass, datastore, template = row
        final_pass = new_pass if len(new_pass) >= 6 else ssh_pass
        if new_pass and len(new_pass) >= 6:
            c.execute("UPDATE servers SET password=? WHERE id=?", (final_pass, server_id))
        if chosen_os_name and chosen_vmdk:
            c.execute("UPDATE servers SET os_name=?, template_vmdk=? WHERE id=?", (chosen_os_name, chosen_vmdk, server_id))
        if host_id and vmid and esxi_ip and template:
            netplan_yaml = esxi_manager.generate_netplan_yaml(srv_ip, gateway or "185.42.212.129", netmask or "25", [x.strip() for x in re.split(r"[,\n]", extra_ips or "") if x.strip()], ipv6, ipv6_gw)
            reb_app = (request.form.get("app_slug") or "none").strip().lower()
            reb_keys = [r[0] for r in c.execute("SELECT public_key FROM user_ssh_keys WHERE user_id=?", (session["user_id"],)).fetchall() if r and r[0]]
            md, ud, nd = esxi_manager.generate_cloud_init_configs(vm_name or f"vm-{server_id}", ssh_user or "root", final_pass, netplan_yaml, ssh_public_keys=reb_keys, app_slug=reb_app)
            esxi_manager.rebuild_vm_on_esxi(esxi_ip, esxi_port, esxi_user, esxi_pass, vmid, vm_name, datastore, chosen_vmdk or template, seed_iso_bytes=esxi_manager.build_cloud_init_iso(md, ud, nd))
        c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (server_id, f"ریبیلد سیستم‌عامل سرور {vm_name or srv_ip} انجام شد.", datetime.datetime.utcnow().isoformat()))
        conn.commit()
    conn.close()
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/server/<int:server_id>/convert_to_monthly", methods=["POST"])
@login_required
def convert_hourly_to_monthly_action(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    pay_method = request.form.get("pay_method", "wallet").strip()
    tracking_note = request.form.get("tracking_note", "").strip()
    conn = get_db_connection()
    c = conn.cursor()
    s_row = c.execute("SELECT name, COALESCE(billing_type, 'monthly'), COALESCE(monthly_price, 1190000) FROM servers WHERE id=?", (server_id,)).fetchone()
    if not s_row or s_row[1] != "hourly":
        conn.close()
        return redirect(url_for("dashboard", err="این سرور از نوع ساعتی نیست."))
    srv_name, _, m_price = s_row
    cost_toman = int(m_price) if int(m_price or 0) > 0 else 1190000

    if session.get("role") in ["admin", "owner"] or pay_method == "wallet":
        if session.get("role") not in ["admin", "owner"]:
            c.execute("UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?", (cost_toman, session["user_id"], cost_toman))
            if c.rowcount == 0:
                conn.close()
                return redirect(url_for("dashboard", err=f"موجودی کیف پول برای تبدیل به ماهانه ({cost_toman:,} تومان) کافی نیست. لطفاً کیف پول را شارژ کنید یا فیش بارگذاری نمایید."))
            record_wallet_transaction(c, session["user_id"], -cost_toman, "hourly_to_monthly", f"تبدیل سرور ساعتی {srv_name} به ماهانه (با حفظ IP)", server_id=server_id)
        note = _execute_convert_hourly_to_monthly(c, server_id)
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard", msg=note))

    ok_file, file_or_err = save_validated_receipt(request.files.get("receipt_file"), session["user_id"])
    if not ok_file:
        conn.close()
        return redirect(url_for("dashboard", err=file_or_err))
    title = f"تبدیل سرور ساعتی {srv_name} به ماهانه (با حفظ IP)"
    c.execute(
        "INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, payload_json, status, created_at) "
        "VALUES (?, ?, 'convert_to_monthly', ?, ?, ?, ?, ?, 'pending', ?)",
        (session["user_id"], session.get("username", "user"), title, cost_toman, file_or_err, tracking_note, json.dumps({"server_id": server_id}), datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")),
    )
    req_id = c.lastrowid
    conn.commit()
    conn.close()
    notify_admin_new_receipt(req_id, session.get("username", "user"), title, cost_toman, tracking_note, file_or_err)
    return redirect(url_for("dashboard", msg=f"درخواست تبدیل به ماهانه (#{req_id}) ثبت شد و پس از تایید فیش بدون تغییر IP اعمال می‌شود."))


@app.route("/server/<int:server_id>/hostname_rdns", methods=["POST"])
@login_required
def update_hostname_rdns_action(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    new_hostname = (request.form.get("new_hostname") or "").strip().lower()
    new_rdns = (request.form.get("rdns_ptr") or "").strip().lower()
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT name, ip, username, password FROM servers WHERE id=?", (server_id,)).fetchone()
    if not row:
        conn.close()
        return redirect(url_for("dashboard"))
    old_name, sip, ssh_u, ssh_p = row
    msgs = []
    errs = []
    if new_hostname and new_hostname != (old_name or "").lower():
        clean_h = re.sub(r"[^a-z0-9.-]", "", new_hostname).strip(".-")
        if len(clean_h) < 2 or len(clean_h) > 63:
            errs.append("فرمت Hostname معتبر نیست.")
        else:
            c.execute("UPDATE servers SET name=?, updated_at=? WHERE id=?", (clean_h, datetime.datetime.utcnow().isoformat(), server_id))
            fb_u, fb_p = get_vm_fallback_creds()
            ok_h, h_msg = esxi_manager.set_linux_hostname_via_ssh(sip, ssh_u or "root", ssh_p or "", clean_h, fallback_user=fb_u, fallback_password=fb_p)
            msgs.append(h_msg if ok_h else f"نام در پنل به {clean_h} تغییر یافت ({h_msg})")
            invalidate_servers_cache()
    if new_rdns:
        if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", new_rdns):
            errs.append("فرمت دامنه PTR / rDNS معتبر نیست (مثال: mail.example.com).")
        else:
            c.execute("UPDATE servers SET rdns_ptr=?, updated_at=? WHERE id=?", (new_rdns, datetime.datetime.utcnow().isoformat(), server_id))
            c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (server_id, f"درخواست ثبت rDNS (PTR) برای {sip} -> {new_rdns} توسط {session.get('username')}", datetime.datetime.utcnow().isoformat()))
            adm_chat = (get_system_settings().get("admin_chat_id") or "").strip()
            if adm_chat:
                send_telegram_alert(adm_chat, "🌐 *درخواست تنظیم rDNS (PTR)*\n👤 کاربر: `" + str(session.get("username", "")) + "`\n🖥️ IP: `" + str(sip) + "`\n🔗 PTR: `" + str(new_rdns) + "`")
            msgs.append(f"رکورد rDNS ({new_rdns}) ثبت شد و برای اعمال در دیتاسنتر به تیم فنی ارسال گردید.")
    conn.commit()
    conn.close()
    if errs:
        return redirect(url_for("user_ip_service_page", server_id=server_id, err=" | ".join(errs)))
    return redirect(url_for("user_ip_service_page", server_id=server_id, msg=" | ".join(msgs) if msgs else "تغییری ثبت نشد."))


@app.route("/server/<int:server_id>/user_ip_service", methods=["GET", "POST"])
@login_required
def user_ip_service_page(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    _ad = get_effective_addon_tariffs()
    ip_service_fee, ip_base_fee = _ad["ip_eff"], _ad["ip_base"]
    addon_promo_active = _ad["addon_promo_active"] and ip_service_fee < ip_base_fee
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = success_msg = None
    c.execute("SELECT id, name, ip, netmask, gateway, ipv6, ipv6_gateway, extra_ips, username, password FROM servers WHERE id=?", (server_id,))
    s_row = c.fetchone()
    if not s_row:
        conn.close()
        return "Server not found", 404
    srv = {"id": s_row[0], "name": s_row[1], "ip": s_row[2], "netmask": s_row[3] or "25", "gateway": s_row[4] or "", "ipv6": s_row[5] or "", "ipv6_gateway": s_row[6] or "", "extra_ips": s_row[7] or "", "username": s_row[8], "password": s_row[9], "rdns_ptr": s_row[10] or ""}
    if request.method == "POST":
        op_type = request.form.get("op_type", "change_ip")
        op_type = op_type if op_type in ("change_ip", "add_extra_ip") else "change_ip"
        pay_method, tracking_note = request.form.get("pay_method", "receipt").strip(), request.form.get("tracking_note", "").strip()
        if pay_method == "wallet":
            c.execute("SELECT id FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' LIMIT 1")
            if not c.fetchone():
                error_msg = "آی‌پی آزادی در بانک آی‌پی موجود نیست."
            else:
                if session.get("role") not in ["admin", "owner"]:
                    c.execute("UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?", (ip_service_fee, session["user_id"], ip_service_fee))
                    if c.rowcount == 0:
                        error_msg = f"موجودی کیف پول کافی نیست ({ip_service_fee:,} تومان)."
                if not error_msg:
                    if session.get("role") not in ["admin", "owner"]:
                        record_wallet_transaction(c, session["user_id"], -int(ip_service_fee), "ip_service", f"خدمات آی‌پی ({op_type}) برای سرور {srv['name']}", server_id=server_id)
                    success_msg = _execute_ip_service(c, server_id, op_type)
                    conn.commit()
                    c.execute("SELECT ip, netmask, gateway, extra_ips FROM servers WHERE id=?", (server_id,))
                    ur = c.fetchone()
                    if ur:
                        srv["ip"], srv["netmask"], srv["gateway"], srv["extra_ips"] = ur[0], ur[1], ur[2], ur[3] or ""
        else:
            ok_file, file_or_err = save_validated_receipt(request.files.get("receipt_file"), session["user_id"])
            if not ok_file:
                error_msg = file_or_err
            else:
                title = f"{'تغییر آی‌پی اصلی' if op_type == 'change_ip' else 'خرید آی‌پی اضافه'} برای {srv['name']}"
                c.execute("INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, payload_json, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)", (session["user_id"], session.get("username", "user"), op_type, title, ip_service_fee, file_or_err, tracking_note, json.dumps({"server_id": server_id}), datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")))
                req_id = c.lastrowid
                conn.commit()
                notify_admin_new_receipt(req_id, session.get("username", "user"), title, ip_service_fee, tracking_note, file_or_err)
                success_msg = f"فیش واریزی (#{req_id}) ثبت شد."
    conn.close()
    return render_template("user_ip_service.html", server=srv, ip_service_fee=ip_service_fee, ip_base_fee=ip_base_fee, addon_promo_active=addon_promo_active, addon_promo_label=_ad["addon_promo_label"], error_msg=error_msg, success_msg=success_msg)


DEPT_LABELS = {"technical": "پشتیبانی فنی و سرور", "sales": "بخش فروش و مشاوره", "billing": "امور مالی و فیش‌ها", "management": "مدیریت آیرون کور کلود"}
PRIORITY_LABELS = {"low": "عادی", "medium": "متوسط", "high": "فوری", "urgent": "بحرانی"}


@app.route("/kyc", methods=["GET", "POST"])
@login_required
def kyc_page():
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = success_msg = None
    if request.method == "POST":
        full_name, phone_raw, nid_raw = request.form.get("full_name", "").strip(), request.form.get("phone_number", "").strip(), request.form.get("national_id", "").strip()
        ok_nid, nid_or_err = validate_iranian_national_id(nid_raw)
        ok_mob, mob_or_err = validate_iranian_mobile(phone_raw)
        if len(full_name) < 3:
            error_msg = "نام و نام خانوادگی را کامل وارد کنید."
        elif not ok_mob:
            error_msg = mob_or_err
        elif not ok_nid:
            error_msg = nid_or_err
        else:
            cfg = get_system_settings()
            new_status = "verified" if str(cfg.get("kyc_auto_approve", "1")) == "1" else "pending"
            c.execute("UPDATE users SET full_name=?, phone_number=?, national_id=?, kyc_status=?, kyc_reject_reason=NULL, kyc_submitted_at=? WHERE id=?", (full_name, mob_or_err, nid_or_err, new_status, datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M"), session["user_id"]))
            conn.commit()
            success_msg = "اطلاعات هویتی شما تایید شد." if new_status == "verified" else "اطلاعات هویتی شما ثبت و برای تایید مدیریت ارسال شد."
    c.execute("SELECT full_name, phone_number, national_id, kyc_status, COALESCE(kyc_required, 0), kyc_reject_reason, kyc_submitted_at FROM users WHERE id=?", (session["user_id"],))
    row = c.fetchone()
    conn.close()
    cfg = get_system_settings()
    kyc_info = {"full_name": (row[0] or "") if row else "", "phone_number": (row[1] or "") if row else "", "national_id": (row[2] or "") if row else "", "kyc_status": (row[3] or "unverified") if row else "unverified", "kyc_required": bool(row[4]) if row else False, "global_required": str(cfg.get("require_kyc_global", "0")) == "1", "reject_reason": (row[5] or "") if row else "", "submitted_at": (row[6] or "") if row else ""}
    return render_template("kyc.html", kyc=kyc_info, error_msg=error_msg, success_msg=success_msg)


@app.route("/admin_kyc", methods=["GET", "POST"])
@perm_required("kyc_manage")
def admin_kyc_page():
    conn = get_db_connection()
    c = conn.cursor()
    msg = err = None
    if request.method == "POST":
        action = request.form.get("action", "")
        uid = int(request.form.get("user_id", 0) or 0)
        if action == "update_policy":
            set_system_setting("require_kyc_global", "1" if request.form.get("require_kyc_global") == "1" else "0")
            set_system_setting("kyc_auto_approve", "1" if request.form.get("kyc_auto_approve") == "1" else "0")
            msg = "سیاست احراز هویت ذخیره شد."
        elif action == "toggle_user_kyc":
            c.execute("UPDATE users SET kyc_required=? WHERE id=?", (int(request.form.get("kyc_required", 0) or 0), uid))
            conn.commit()
        elif action == "verify_user":
            c.execute("UPDATE users SET kyc_status='verified', kyc_reject_reason=NULL WHERE id=?", (uid,))
            conn.commit()
        elif action == "reject_user":
            c.execute("UPDATE users SET kyc_status='rejected', kyc_reject_reason=?, kyc_required=1 WHERE id=?", (request.form.get("reject_reason", "نیازمند اصلاح").strip(), uid))
            conn.commit()
        elif action == "ban_user":
            ok_b, b_msg = ban_or_unban_user(uid, ban=True, reason=request.form.get("ban_reason", ""), actor=session.get("username", "admin"))
            msg, err = (b_msg, None) if ok_b else (None, b_msg)
        elif action == "unban_user":
            ok_ub, ub_msg = ban_or_unban_user(uid, ban=False, actor=session.get("username", "admin"))
            msg, err = (ub_msg, None) if ok_ub else (None, ub_msg)
    c.execute("SELECT id, username, role, full_name, phone_number, national_id, COALESCE(kyc_status, 'unverified'), COALESCE(kyc_required, 0), kyc_reject_reason, kyc_submitted_at, COALESCE(is_banned, 0), ban_reason FROM users WHERE role != 'owner' ORDER BY id DESC")
    users_kyc = [{"id": r[0], "username": r[1], "role": r[2], "full_name": r[3] or "", "phone_number": r[4] or "", "national_id": r[5] or "", "kyc_status": r[6], "kyc_required": bool(r[7]), "reject_reason": r[8] or "", "submitted_at": r[9] or "", "is_banned": bool(r[10]), "ban_reason": r[11] or ""} for r in c.fetchall()]
    conn.close()
    return render_template("admin_kyc.html", users_kyc=users_kyc, settings=get_system_settings(), message=msg, error_msg=err)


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
    srv = {"id": s_row[0], "name": s_row[1], "ip": s_row[2], "plan_name": s_row[3] or "Cloud VPS", "cpus": int(s_row[4] or 1), "ram_gb": max(1, int(round((s_row[5] or 2048) / 1024.0))), "disk_gb": int(s_row[6] or 20)}
    addon_tariffs = get_effective_addon_tariffs()
    cpu_price, ram_price, disk_price = int(addon_tariffs["cpu_eff"]), int(addon_tariffs["ram_eff"]), int(addon_tariffs["disk_eff"])
    pool = get_available_hardware_pool()
    error_msg = success_msg = None
    if request.method == "POST":
        add_cpu, add_ram, add_disk = max(0, int(request.form.get("add_cpu", 0) or 0)), max(0, int(request.form.get("add_ram_gb", 0) or 0)), max(0, int(request.form.get("add_disk_gb", 0) or 0))
        pay_method, tracking_note = request.form.get("pay_method", "receipt").strip(), request.form.get("tracking_note", "").strip()
        total_cost = (add_cpu * cpu_price) + (add_ram * ram_price) + (add_disk * disk_price)
        if add_cpu == 0 and add_ram == 0 and add_disk == 0:
            error_msg = "حداقل یک منبع را برای ارتقا انتخاب کنید."
        elif add_cpu > pool["free_cpu"] or add_ram > pool["free_ram_gb"] or add_disk > pool["free_disk_gb"]:
            error_msg = "ظرفیت آزاد منابع کافی نیست."
        elif pay_method == "wallet":
            if session.get("role") not in ["admin", "owner"]:
                c.execute("UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?", (total_cost, session["user_id"], total_cost))
                if c.rowcount == 0:
                    error_msg = f"موجودی کیف پول کافی نیست ({total_cost:,} تومان)."
            if not error_msg:
                if session.get("role") not in ["admin", "owner"]:
                    record_wallet_transaction(c, session["user_id"], -int(total_cost), "vps_upgrade", f"ارتقای منابع سرور {srv['name']} (+{add_cpu}C / +{add_ram}G RAM / +{add_disk}G SSD)", server_id=server_id)
                success_msg = _execute_vps_upgrade(c, server_id, add_cpu, add_ram, add_disk)
                conn.commit()
                srv["cpus"] += add_cpu; srv["ram_gb"] += add_ram; srv["disk_gb"] += add_disk
                pool = get_available_hardware_pool()
        else:
            ok_file, file_or_err = save_validated_receipt(request.files.get("receipt_file"), session["user_id"])
            if not ok_file:
                error_msg = file_or_err
            else:
                title = f"ارتقای منابع {srv['name']}"
                payload = json.dumps({"server_id": server_id, "add_cpu": add_cpu, "add_ram_gb": add_ram, "add_disk_gb": add_disk})
                c.execute("INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, payload_json, status, created_at) VALUES (?, ?, 'upgrade_vps', ?, ?, ?, ?, ?, 'pending', ?)", (session["user_id"], session.get("username", "user"), title, total_cost, file_or_err, tracking_note, payload, datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")))
                req_id = c.lastrowid
                conn.commit()
                notify_admin_new_receipt(req_id, session.get("username", "user"), title, total_cost, tracking_note, file_or_err)
                success_msg = f"درخواست ارتقا (#{req_id}) ثبت شد."
    conn.close()
    return render_template("upgrade_vps.html", server=srv, pool=pool, cpu_price=cpu_price, ram_price=ram_price, disk_price=disk_price, addon_tariffs=addon_tariffs, error_msg=error_msg, success_msg=success_msg)


@app.route("/server/<int:server_id>/renew", methods=["POST"])
@login_required
def renew_vps_action(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    months = max(1, min(12, int(request.form.get("months", 1) or 1)))
    pay_method, tracking_note = request.form.get("pay_method", "receipt").strip(), request.form.get("tracking_note", "").strip()
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name, COALESCE(monthly_price, 1450000) FROM servers WHERE id=?", (server_id,))
    s_row = c.fetchone()
    if not s_row:
        conn.close()
        return redirect(url_for("dashboard"))
    srv_name, monthly_price = s_row[0], (s_row[1] if s_row[1] > 0 else 1450000)
    total_cost = int(monthly_price) * months
    if session.get("role") in ["admin", "owner"] or pay_method == "wallet":
        if session.get("role") not in ["admin", "owner"]:
            c.execute("UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?", (total_cost, session["user_id"], total_cost))
            if c.rowcount == 0:
                conn.close()
                return redirect(url_for("wallet_page"))
        if session.get("role") not in ["admin", "owner"]:
            record_wallet_transaction(c, session["user_id"], -int(total_cost), "vps_renew", f"تمدید {months} ماهه سرور {srv_name}", server_id=server_id)
        _execute_vps_renewal(c, server_id, months)
        conn.commit()
        conn.close()
        return redirect(request.referrer or url_for("dashboard"))
    ok_file, file_or_err = save_validated_receipt(request.files.get("receipt_file"), session["user_id"])
    if not ok_file:
        conn.close()
        return redirect(url_for("wallet_page"))
    title = f"تمدید ماهانه سرور {srv_name} ({months} ماه)"
    c.execute("INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, payload_json, status, created_at) VALUES (?, ?, 'renew_vps', ?, ?, ?, ?, ?, 'pending', ?)", (session["user_id"], session.get("username", "user"), title, total_cost, file_or_err, tracking_note, json.dumps({"server_id": server_id, "months": months}), datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")))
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
            name, code_val, vmdk_path = request.form.get("name", "").strip(), re.sub(r"[^a-zA-Z0-9_-]", "", request.form.get("code", "").strip().lower()), request.form.get("vmdk_path", "").strip()
            if name and code_val and vmdk_path:
                c.execute("INSERT OR REPLACE INTO os_templates (name, code, vmdk_path, os_family, active) VALUES (?, ?, ?, ?, 1)", (name, code_val, vmdk_path, request.form.get("os_family", "ubuntu").strip()))
                conn.commit()
                msg = f"تمپلیت «{name}» ذخیره شد."
        elif action == "toggle":
            c.execute("UPDATE os_templates SET active = CASE WHEN active=1 THEN 0 ELSE 1 END WHERE id=?", (int(request.form.get("template_id", 0) or 0),))
            conn.commit()
        elif action == "delete":
            c.execute("DELETE FROM os_templates WHERE id=?", (int(request.form.get("template_id", 0) or 0),))
            conn.commit()
    c.execute("SELECT id, name, code, vmdk_path, os_family, active FROM os_templates ORDER BY id ASC")
    tpls = [{"id": r[0], "name": r[1], "code": r[2], "vmdk_path": r[3], "os_family": r[4], "active": bool(r[5])} for r in c.fetchall()]
    conn.close()
    return render_template("os_templates.html", os_templates=tpls, message=msg)


@app.route("/tickets", methods=["GET", "POST"])
@login_required
def tickets_page():
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = None
    if request.method == "POST":
        subject, message = request.form.get("subject", "").strip(), request.form.get("message", "").strip()
        dept = request.form.get("department", "technical").strip()
        dept = dept if dept in DEPT_LABELS else "technical"
        prio = request.form.get("priority", "medium").strip()
        prio = prio if prio in PRIORITY_LABELS else "medium"
        raw_srv = request.form.get("server_id", "").strip()
        server_id = int(raw_srv) if raw_srv.isdigit() else None
        attach_name = None
        af = request.files.get("attachment_file")
        if af and af.filename:
            ok_f, res_f = save_validated_receipt(af, session["user_id"])
            if ok_f:
                attach_name = res_f
        target_uid_raw = request.form.get("target_user_id", "").strip()
        is_staff_sender = current_user_has_perm("tickets_reply") and target_uid_raw.isdigit() and int(target_uid_raw) != session["user_id"]
        ok_cap, cap_err = verify_captcha("ticket", request.form.get("captcha_code", ""), request.form.get("website_hp", ""))
        if not ok_cap:
            error_msg = cap_err
        elif contains_malicious_payload(subject, message):
            record_attack_strike(get_client_ip(), source="ticket_create", immediate=True)
            error_msg = "ورودی غیرمجاز است."
        elif subject and message:
            now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
            if is_staff_sender:
                t_uid = int(target_uid_raw)
                c.execute("SELECT id, username FROM users WHERE id=?", (t_uid,))
                tu = c.fetchone()
                t_uname = tu[1] if tu else f"user_{t_uid}"
                c.execute("INSERT INTO web_tickets (user_id, username, subject, message, admin_reply, status, department, priority, server_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'answered', ?, ?, ?, ?, ?)", (t_uid, t_uname, subject, message, message, dept, prio, server_id, now_iso, now_iso))
                tid = c.lastrowid
                staff_badge = DEPT_LABELS.get(dept, "پشتیبانی")
                c.execute("INSERT INTO ticket_messages (ticket_id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at) VALUES (?, 'admin', ?, ?, ?, ?, ?)", (tid, session.get("username", "admin"), staff_badge, message, attach_name, now_iso))
                conn.commit()
                notify_ticket_telegram(c, tid, "new_from_staff", session.get("username", "admin"), message, sender_badge=staff_badge)
            else:
                c.execute("INSERT INTO web_tickets (user_id, username, subject, message, status, department, priority, server_id, created_at, updated_at) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)", (session["user_id"], session.get("username", "User"), subject, message, dept, prio, server_id, now_iso, now_iso))
                tid = c.lastrowid
                c.execute("INSERT INTO ticket_messages (ticket_id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at) VALUES (?, 'user', ?, 'مشتری', ?, ?, ?)", (tid, session.get("username", "User"), message, attach_name, now_iso))
                conn.commit()
                notify_ticket_telegram(c, tid, "new_from_customer", session.get("username", "User"), message, sender_badge="مشتری")
            conn.close()
            return redirect(url_for("ticket_detail_page", ticket_id=tid))
    if session.get("role") in ["admin", "owner"]:
        c.execute("SELECT id, name, ip FROM servers ORDER BY id DESC")
    else:
        c.execute("SELECT s.id, s.name, s.ip FROM servers s JOIN user_servers us ON s.id = us.server_id WHERE us.user_id=? ORDER BY s.id DESC", (session["user_id"],))
    user_servers = [{"id": r[0], "name": r[1], "ip": r[2]} for r in c.fetchall()]
    all_users = []
    if current_user_has_perm("tickets_reply"):
        c.execute("SELECT id, username, COALESCE(full_name, '') FROM users WHERE role != 'owner' ORDER BY username ASC")
        all_users = [{"id": r[0], "username": r[1], "full_name": r[2]} for r in c.fetchall()]
        c.execute("SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status, t.department, t.priority, t.server_id, t.created_at, t.updated_at, s.name, s.ip FROM web_tickets t LEFT JOIN servers s ON t.server_id = s.id ORDER BY t.id DESC")
    else:
        c.execute("SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status, t.department, t.priority, t.server_id, t.created_at, t.updated_at, s.name, s.ip FROM web_tickets t LEFT JOIN servers s ON t.server_id = s.id WHERE t.user_id=? ORDER BY t.id DESC", (session["user_id"],))
    tickets = [{"id": r[0], "user_id": r[1], "username": r[2], "subject": r[3], "message": r[4], "admin_reply": r[5], "status": r[6], "department": r[7] or "technical", "dept_label": DEPT_LABELS.get(r[7] or "technical", "فنی"), "priority": r[8] or "medium", "prio_label": PRIORITY_LABELS.get(r[8] or "medium", "متوسط"), "server_id": r[9], "created_at": r[10], "updated_at": r[11] or r[10], "server_name": r[12], "server_ip": r[13]} for r in c.fetchall()]
    conn.close()
    return render_template("tickets.html", tickets=tickets, user_servers=user_servers, all_users=all_users, error_msg=error_msg)


@app.route("/admin_tickets", methods=["GET", "POST"])
@perm_required("tickets_reply")
def admin_tickets_page():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        t_uid = int(request.form.get("user_id", 0) or 0)
        subj, msg = request.form.get("subject", "").strip(), request.form.get("message", "").strip()
        dept, prio = request.form.get("department", "sales").strip(), request.form.get("priority", "high").strip()
        c.execute("SELECT id, username FROM users WHERE id=?", (t_uid,))
        u_row = c.fetchone()
        if u_row and subj and msg:
            now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
            c.execute("INSERT INTO web_tickets (user_id, username, subject, message, admin_reply, status, department, priority, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'answered', ?, ?, ?, ?)", (u_row[0], u_row[1], subj, msg, msg, dept, prio, now_iso, now_iso))
            tid = c.lastrowid
            s_badge = (request.form.get("sender_badge") or DEPT_LABELS.get(dept, "پشتیبانی آیرون کور کلود")).strip()
            c.execute("INSERT INTO ticket_messages (ticket_id, sender_role, sender_name, sender_badge, message, created_at) VALUES (?, 'admin', ?, ?, ?, ?)", (tid, session.get("username", "admin"), s_badge, msg, now_iso))
            conn.commit()
            notify_ticket_telegram(c, tid, "new_from_staff", session.get("username", "admin"), msg, sender_badge=s_badge)
            conn.close()
            return redirect(url_for("ticket_detail_page", ticket_id=tid))
    f_status = request.args.get("status", "all").strip()
    f_dept = request.args.get("dept", "all").strip()
    f_prio = request.args.get("priority", "all").strip()
    search_q = request.args.get("q", "").strip()

    total_count = c.execute("SELECT COUNT(*) FROM web_tickets").fetchone()[0] or 0
    open_count = c.execute("SELECT COUNT(*) FROM web_tickets WHERE status IN ('open', 'pending')").fetchone()[0] or 0
    tech_count = c.execute("SELECT COUNT(*) FROM web_tickets WHERE department='technical'").fetchone()[0] or 0
    sales_billing_count = c.execute("SELECT COUNT(*) FROM web_tickets WHERE department IN ('sales', 'billing')").fetchone()[0] or 0

    query = """SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status,
                      t.department, t.priority, t.server_id, t.internal_note, t.created_at, t.updated_at,
                      s.name, s.ip, u.wallet_balance
               FROM web_tickets t LEFT JOIN servers s ON t.server_id = s.id LEFT JOIN users u ON t.user_id = u.id WHERE 1=1"""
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
    tickets = [{"id": r[0], "user_id": r[1], "username": r[2], "subject": r[3], "message": r[4], "admin_reply": r[5], "status": r[6], "department": r[7] or "technical", "dept_label": DEPT_LABELS.get(r[7] or "technical", "فنی"), "priority": r[8] or "medium", "prio_label": PRIORITY_LABELS.get(r[8] or "medium", "متوسط"), "server_id": r[9], "internal_note": r[10] or "", "created_at": r[11], "updated_at": r[12] or r[11], "server_name": r[13], "server_ip": r[14], "user_wallet": r[15] or 0} for r in c.fetchall()]
    c.execute("SELECT id, username, COALESCE(wallet_balance, 0) FROM users WHERE role != 'owner' ORDER BY username ASC")
    all_users = [{"id": r[0], "username": r[1], "wallet": r[2]} for r in c.fetchall()]
    conn.close()
    return render_template("admin_tickets.html", tickets=tickets, all_users=all_users, total_count=total_count, open_count=open_count, tech_count=tech_count, sales_billing_count=sales_billing_count, f_status=f_status, f_dept=f_dept, f_prio=f_prio, search_q=search_q, flash_msg=request.args.get("msg"))


@app.route("/tickets/<int:ticket_id>", methods=["GET", "POST"])
@login_required
def ticket_detail_page(ticket_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT t.id, t.user_id, t.username, t.subject, t.message, t.admin_reply, t.status, t.department, t.priority, t.server_id, t.internal_note, t.created_at, t.updated_at, s.name, s.ip FROM web_tickets t LEFT JOIN servers s ON t.server_id = s.id WHERE t.id=?", (ticket_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return redirect(url_for("tickets_page"))
    is_staff = current_user_has_perm("tickets_reply")
    if not is_staff and row[1] != session["user_id"]:
        conn.close()
        return "Forbidden", 403
    ticket = {"id": row[0], "user_id": row[1], "username": row[2], "subject": row[3], "message": row[4], "admin_reply": row[5], "status": row[6], "department": row[7] or "technical", "dept_label": DEPT_LABELS.get(row[7] or "technical", "فنی"), "priority": row[8] or "medium", "prio_label": PRIORITY_LABELS.get(row[8] or "medium", "متوسط"), "server_id": row[9], "internal_note": row[10] or "", "created_at": row[11], "updated_at": row[12] or row[11], "server_name": row[13], "server_ip": row[14]}
    if request.method == "POST":
        fa = request.form.get("form_action", "reply")
        now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
        if fa == "update_meta" and is_staff:
            c.execute("UPDATE web_tickets SET department=?, priority=?, status=?, internal_note=?, updated_at=? WHERE id=?", (request.form.get("department", ticket["department"]), request.form.get("priority", ticket["priority"]), request.form.get("status", ticket["status"]), request.form.get("internal_note", "").strip(), now_iso, ticket_id))
        elif fa == "close_ticket":
            c.execute("UPDATE web_tickets SET status='closed', updated_at=? WHERE id=?", (now_iso, ticket_id))
        elif fa == "reopen_ticket":
            c.execute("UPDATE web_tickets SET status='open', stale_24h_notified_at=NULL, updated_at=? WHERE id=?", (now_iso, ticket_id))
        elif fa == "reply":
            msg_text = request.form.get("message", "").strip()
            attach_name = None
            af = request.files.get("attachment_file")
            if af and af.filename:
                ok_f, res_f = save_validated_receipt(af, session["user_id"])
                if ok_f:
                    attach_name = res_f
            if msg_text:
                sr = "admin" if is_staff else "user"
                sb = request.form.get("sender_badge", "پشتیبانی").strip() if is_staff else "مشتری"
                c.execute("UPDATE web_tickets SET admin_reply=CASE WHEN ?='admin' THEN ? ELSE admin_reply END, status=?, updated_at=? WHERE id=?", (sr, msg_text, request.form.get("next_status", "answered") if is_staff else "open", now_iso, ticket_id))
                c.execute("INSERT INTO ticket_messages (ticket_id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (ticket_id, sr, session.get("username", "User"), sb, msg_text, attach_name, now_iso))
                conn.commit()
                notify_ticket_telegram(c, ticket_id, "reply_from_staff" if is_staff else "reply_from_customer", session.get("username", "User"), msg_text, sender_badge=sb)
        conn.commit()
        conn.close()
        return redirect(url_for("ticket_detail_page", ticket_id=ticket_id))
    c.execute("SELECT id, sender_role, sender_name, sender_badge, message, attachment_filename, created_at FROM ticket_messages WHERE ticket_id=? ORDER BY id ASC", (ticket_id,))
    messages = [{"id": m[0], "sender_role": m[1], "sender_name": m[2], "sender_badge": m[3] or m[1], "message": m[4], "attachment_filename": m[5], "created_at": m[6]} for m in c.fetchall()]
    customer_crm = None
    if is_staff:
        c.execute("SELECT id, username, role, telegram_chat_id, active, COALESCE(wallet_balance, 0) FROM users WHERE id=?", (ticket["user_id"],))
        ui = c.fetchone()
        c.execute("SELECT s.id, s.name, s.ip, s.plan_name, s.traffic_usage, s.traffic_limit, s.active, s.is_suspended, COALESCE(s.billing_type, 'monthly') FROM servers s JOIN user_servers us ON s.id = us.server_id WHERE us.user_id=?", (ticket["user_id"],))
        cs = [{"id": r[0], "name": r[1], "ip": r[2], "plan_name": r[3] or "VPS", "usage": r[4] or 0.0, "limit": r[5] or 0.0, "active": bool(r[6]), "is_suspended": bool(r[7]), "billing_type": r[8]} for r in c.fetchall()]
        c.execute("SELECT id, title, amount_toman, status, created_at FROM payment_requests WHERE user_id=? ORDER BY id DESC LIMIT 5", (ticket["user_id"],))
        cp = [{"id": pr[0], "title": pr[1], "amount": pr[2], "status": pr[3], "created_at": pr[4]} for pr in c.fetchall()]
        customer_crm = {"user_id": ui[0] if ui else ticket["user_id"], "username": ui[1] if ui else ticket["username"], "telegram_chat_id": ui[3] if ui else "", "wallet_balance": ui[5] if ui else 0, "servers": cs, "payments": cp}
    conn.close()
    return render_template("ticket_detail.html", ticket=ticket, messages=messages, is_staff=is_staff, customer_crm=customer_crm)


@app.route("/tickets/<int:ticket_id>/reply", methods=["POST"])
@perm_required("tickets_reply")
def reply_web_ticket(ticket_id):
    rt = request.form.get("admin_reply", "").strip()
    if rt:
        now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("UPDATE web_tickets SET admin_reply=?, status='answered', updated_at=? WHERE id=?", (rt, now_iso, ticket_id))
        sb_r = (request.form.get("sender_badge") or "پشتیبانی آیرون کور کلود").strip()
        c.execute("INSERT INTO ticket_messages (ticket_id, sender_role, sender_name, sender_badge, message, created_at) VALUES (?, 'admin', ?, ?, ?, ?)", (ticket_id, session.get("username", "admin"), sb_r, rt, now_iso))
        conn.commit()
        notify_ticket_telegram(c, ticket_id, "reply_from_staff", session.get("username", "admin"), rt, sender_badge=sb_r)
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
        ft = request.form.get("form_type")
        if ft == "upgrade_tariffs":
            for k in ("upgrade_cpu_price", "upgrade_ram_price", "upgrade_disk_price", "traffic_tb_price", "extra_ip_price", "upgrade_cpu_promo_price", "upgrade_ram_promo_price", "upgrade_disk_promo_price", "traffic_tb_promo_price", "extra_ip_promo_price", "addon_promo_label", "max_cpu_pool", "max_ram_gb_pool", "max_disk_gb_pool"):
                if k in request.form:
                    set_system_setting(k, request.form.get(k, "").strip())
            set_system_setting("addon_promo_active", "1" if request.form.get("addon_promo_active") == "1" else "0")
            upgrade_msg = "تعرفه‌ها ذخیره شد."
        elif ft == "hourly_pricing":
            try:
                mk_pct = max(0.0, min(300.0, float(request.form.get("hourly_markup_percent", "20") or 20)))
            except ValueError:
                mk_pct = 20.0
            gib_raw = (request.form.get("hourly_traffic_gib_price") or "").strip()
            gib_save = str(int(gib_raw)) if gib_raw.isdigit() and int(gib_raw) > 0 else ""
            try:
                up_h = max(0, min(168, int(request.form.get("hourly_upfront_hours", "12") or 12)))
            except ValueError:
                up_h = 12
            try:
                up_g = max(0, min(500, int(request.form.get("hourly_upfront_gib", "10") or 10)))
            except ValueError:
                up_g = 10
            set_system_setting("hourly_markup_percent", f"{mk_pct:g}")
            set_system_setting("hourly_traffic_gib_price", gib_save)
            set_system_setting("hourly_upfront_hours", str(up_h))
            set_system_setting("hourly_upfront_gib", str(up_g))
            updated_cnt = 0
            if request.form.get("apply_to_existing_hourly") == "1":
                mult_new = 1.0 + (mk_pct / 100.0)
                for sid_h, mp_h in c.execute("SELECT id, COALESCE(monthly_price, 1190000) FROM servers WHERE COALESCE(billing_type, 'monthly')='hourly' AND COALESCE(active, 1)=1").fetchall():
                    new_hr = int(round((int(mp_h or 1190000) / 720.0) * mult_new))
                    c.execute("UPDATE servers SET hourly_rate_toman=? WHERE id=?", (new_hr, sid_h))
                    updated_cnt += 1
                conn.commit()
                invalidate_servers_cache()
            extra_note = f" و نرخ {updated_cnt} سرور ساعتی فعال نیز بروزرسانی شد." if updated_cnt > 0 else "."
            upgrade_msg = f"تنظیمات تعرفه ساعتی (+{mk_pct:g}٪ نسبت به ماهانه) با موفقیت ذخیره شد{extra_note}"
        elif ft == "toggle_all_promo":
            c.execute("UPDATE vps_plans SET promo_active=?", (1 if request.form.get("promo_state") == "1" else 0,))
            conn.commit()
            upgrade_msg = "وضعیت تخفیف همه پلن‌ها تغییر یافت."
        elif request.form.get("plan_id"):
            pr_raw = (request.form.get("promo_price_toman") or "").strip()
            c.execute("UPDATE vps_plans SET name_fa=?, cpus=?, ram_gb=?, disk_gb=?, traffic_gib=?, price_toman=?, promo_price_toman=?, promo_label=?, promo_active=? WHERE id=?", (request.form.get("name_fa", "").strip(), int(request.form.get("cpus", 1) or 1), int(request.form.get("ram_gb", 2) or 2), int(request.form.get("disk_gb", 20) or 20), float(request.form.get("traffic_gib", 1000) or 1000), int(request.form.get("price_toman", 1190000) or 1190000), int(pr_raw) if pr_raw.isdigit() else None, (request.form.get("promo_label") or "تخفیف بلک فرایدی").strip(), 1 if request.form.get("promo_active") == "1" else 0, int(request.form["plan_id"])))
            conn.commit()
            upgrade_msg = "تغییرات پلن ذخیره شد."
    c.execute("SELECT id, code, name_fa, name_en, cpus, ram_gb, disk_gb, traffic_gib, price_toman, badge, active, promo_price_toman, COALESCE(promo_label, 'تخفیف بلک فرایدی'), COALESCE(promo_active, 0) FROM vps_plans ORDER BY price_toman ASC")
    plans = [{"id": r[0], "code": r[1], "name_fa": r[2], "name_en": r[3], "cpus": r[4], "ram_gb": r[5], "disk_gb": r[6], "traffic_gib": r[7], "price_toman": r[8], "badge": r[9], "active": bool(r[10]), "promo_price_toman": r[11], "promo_label": r[12], "promo_active": bool(r[13])} for r in c.fetchall()]
    conn.close()
    return render_template("manage_plans.html", plans=plans, settings=get_system_settings(), hourly_cfg=get_hourly_pricing_config(), pool=get_available_hardware_pool(), upgrade_msg=upgrade_msg)


@app.route("/admin_payments")
@perm_required("payments_manage")
def admin_payments_page():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id, user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, status, reject_reason, decided_by, decided_at, fulfillment_note, created_at FROM payment_requests ORDER BY CASE WHEN status='pending' THEN 0 ELSE 1 END ASC, id DESC")
    reqs = [{"id": r[0], "user_id": r[1], "username": r[2], "request_type": r[3], "title": r[4], "amount_toman": r[5], "receipt_filename": r[6], "tracking_note": r[7], "status": r[8], "reject_reason": r[9], "decided_by": r[10], "decided_at": r[11], "fulfillment_note": r[12], "created_at": r[13]} for r in c.fetchall()]
    conn.close()
    return render_template("admin_payments.html", payment_requests=reqs, flash_msg=request.args.get("msg"), flash_err=request.args.get("err"))


@app.route("/admin_payments/<int:req_id>/decide", methods=["POST"])
@perm_required("payments_manage")
def admin_decide_payment(req_id):
    ok, msg = decide_payment_request(req_id, request.form.get("action", "").strip(), f"پنل مدیریت ({session.get('username', 'admin')})", reject_reason=request.form.get("reject_reason", "").strip())
    return redirect(url_for("admin_payments_page", msg=msg) if ok else url_for("admin_payments_page", err=msg))


_BANNED_IP_LOCK = threading.Lock()
_BANNED_IP_CACHE = set()
_BANNED_IP_LOADED = False
_LIVE_CHAT_RATE_LOCK = threading.Lock()
_LIVE_CHAT_RATE_WINDOW = {}
_SCANNER_PROBE_RE = re.compile(r"(?:<\s*/?\s*(?:script|iframe|object|embed|svg)\b|\bon(?:error|load|click)\s*=|javascript\s*:|\bunion\s+(?:all\s+)?select\b|\bsqlite_master\b|\.\./\.\./)", re.IGNORECASE | re.DOTALL)
_ATTACK_STRIKE_LOCK = threading.Lock()
_ATTACK_STRIKES = {}
_RESERVED_USERNAME_ROOTS = {"admin", "administrator", "root", "owner", "superuser", "support", "staff", "sales", "billing", "manager", "system", "sysadmin", "ironcore", "cloudcube"}
_LEET_TRANS = str.maketrans("013457@$", "oieastas")
_USERNAME_VALID_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9._-]{2,31}$")


def validate_public_username(username: str) -> tuple[bool, str]:
    u = (username or "").strip()
    if not _USERNAME_VALID_RE.match(u):
        return False, "نام کاربری باید با حرف انگلیسی شروع شود (۳ تا ۳۲ کاراکتر)."
    u_low = u.lower()
    u_norm = re.sub(r"[^a-z]", "", u_low.translate(_LEET_TRANS))
    for bad in _RESERVED_USERNAME_ROOTS | {OWNER_USERNAME.lower()}:
        if u_low == bad or u_norm == bad:
            return False, "این نام کاربری رزرو شده است."
    return True, "OK"


def contains_malicious_payload(*texts) -> bool:
    return any(t and _SCANNER_PROBE_RE.search(str(t)) for t in texts)


def get_client_ip() -> str:
    for hdr in ("CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"):
        val = (request.headers.get(hdr) or "").strip().split(",")[0].strip()
        if val:
            try:
                return str(ipaddress.ip_address(val))
            except ValueError:
                pass
    try:
        return str(ipaddress.ip_address(str(request.remote_addr or "").strip()))
    except ValueError:
        return ""


def _reload_banned_ips_cache():
    global _BANNED_IP_LOADED
    try:
        conn = get_db_connection()
        rows = conn.cursor().execute("SELECT ip FROM banned_ips").fetchall()
        conn.close()
        with _BANNED_IP_LOCK:
            _BANNED_IP_CACHE.clear()
            for r in rows:
                if r and r[0]:
                    _BANNED_IP_CACHE.add(str(r[0]).strip())
        _BANNED_IP_LOADED = True
    except Exception:
        pass


def ban_ip_on_server(ip_str: str, reason: str = "", banned_by: str = "Admin"):
    try:
        ip_obj = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False, "IP معتبر نیست."
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        return False, "امکان مسدودسازی آدرس داخلی وجود ندارد."
    clean_ip = str(ip_obj)
    conn = get_db_connection()
    conn.cursor().execute("INSERT INTO banned_ips (ip, reason, banned_by, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason", (clean_ip, (reason or "WAF")[:250], banned_by[:100], datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()
    with _BANNED_IP_LOCK:
        _BANNED_IP_CACHE.add(clean_ip)
    return True, f"IP `{clean_ip}` مسدود شد."


def unban_ip_on_server(ip_str: str):
    try:
        clean_ip = str(ipaddress.ip_address((ip_str or "").strip()))
    except ValueError:
        return False, "IP معتبر نیست."
    conn = get_db_connection()
    conn.cursor().execute("DELETE FROM banned_ips WHERE ip=?", (clean_ip,))
    conn.commit()
    conn.close()
    with _BANNED_IP_LOCK:
        _BANNED_IP_CACHE.discard(clean_ip)
    return True, f"مسدودیت IP `{clean_ip}` برداشته شد."


def record_attack_strike(ip_str: str, source: str = "WAF", immediate: bool = False) -> bool:
    if not ip_str:
        return False
    auto_ban = bool(immediate)
    if not auto_ban:
        now_ts = time.time()
        with _ATTACK_STRIKE_LOCK:
            hist = [t for t in _ATTACK_STRIKES.get(ip_str, []) if now_ts - t < 600.0] + [now_ts]
            _ATTACK_STRIKES[ip_str] = hist
            if len(hist) >= 2:
                auto_ban = True
                _ATTACK_STRIKES.pop(ip_str, None)
    if auto_ban:
        ban_ip_on_server(ip_str, reason=f"Auto-WAF ({source})", banned_by="Auto-WAF")
    return auto_ban


@app.before_request
def block_banned_ips():
    if not _BANNED_IP_LOADED:
        _reload_banned_ips_cache()
    client_ip = get_client_ip()
    if client_ip:
        with _BANNED_IP_LOCK:
            if client_ip in _BANNED_IP_CACHE:
                return jsonify({"ok": False, "error": "Access denied."}), 403
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and session.get("user_id"):
        req_host = (request.host or "").split(":")[0].lower()
        check_url = (request.headers.get("Origin") or "").strip() or (request.headers.get("Referer") or "").strip()
        if check_url:
            m_host = re.match(r"^https?://([^/:]+)", check_url, re.IGNORECASE)
            if m_host and m_host.group(1).lower() != req_host:
                return jsonify({"ok": False, "error": "CSRF blocked."}), 403
    path_low = (request.path or "").lower()
    if any(path_low == hp or path_low.startswith(hp + "/") for hp in ("/.env", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin", "/.git/config")):
        record_attack_strike(client_ip, source=f"Honeypot:{path_low}", immediate=True)
        return jsonify({"ok": False, "error": "Access denied."}), 403


@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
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
                return jsonify({"ok": False, "error": "تعداد پیام‌های ارسالی بیش از حد مجاز است. لطفاً یک دقیقه دیگر تلاش کنید."}), 429
            hist.append(now_ts)
            _LIVE_CHAT_RATE_WINDOW[visitor_ip] = hist

    data = request.get_json(silent=True) or {}
    msg_text = (data.get("message") or "").strip()[:2000]
    if not msg_text:
        return jsonify({"ok": False, "error": "متن پیام خالی است."}), 400
    token = (data.get("session_token") or "").strip()
    if not token or len(token) > 80:
        token = uuid.uuid4().hex
    user_id = session.get("user_id")
    if user_id:
        v_name = (session.get("full_name") or session.get("username") or "کاربر پنل").strip()
        v_contact = (data.get("visitor_contact") or f"User: {session.get('username', '')}").strip()[:80]
    else:
        v_name = (data.get("visitor_name") or "مهمان سایت").strip()[:60]
        v_contact = (data.get("visitor_contact") or "").strip()[:80]

    if contains_malicious_payload(msg_text, v_name, v_contact):
        record_attack_strike(visitor_ip, source="live_chat", immediate=True)
        return jsonify({"ok": False, "error": "پیام غیرمجاز است."}), 400

    now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM live_chat_sessions WHERE session_token=?", (token,))
    srow = c.fetchone()
    if srow:
        sess_id = srow[0]
        c.execute(
            "UPDATE live_chat_sessions SET updated_at=?, user_id=COALESCE(user_id, ?), visitor_name=?, "
            "visitor_contact=COALESCE(NULLIF(?, ''), visitor_contact), visitor_ip=COALESCE(NULLIF(?, ''), visitor_ip) WHERE id=?",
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

    cfg = get_system_settings()
    target_group = (cfg.get("support_group_chat_id") or "").strip() or (cfg.get("admin_chat_id") or "").strip()
    if target_group and target_group != "YOUR_CHAT_ID":
        tg_text = (
            f"💬 پیام جدید چت آنلاین سایت [#CHAT-{sess_id}]\n"
            f"👤 نام: {v_name}\n"
            f"📱 تماس/شناسه: {v_contact or 'ثبت نشده'}\n"
            f"🌐 IP: {visitor_ip or 'نامشخص'}\n"
            f"───────────────\n"
            f"{msg_text}\n"
            f"───────────────\n"
            f"↩️ برای پاسخ روی همین پیام Reply کنید | برای مسدودسازی IP با /ban Reply کنید."
        )
        tg_res = tg_api_request("sendMessage", data={"chat_id": target_group, "text": tg_text})
        if tg_res.get("ok") and tg_res.get("result", {}).get("message_id"):
            c.execute("UPDATE live_chat_messages SET tg_message_id=? WHERE id=?", (int(tg_res["result"]["message_id"]), msg_id))
            conn.commit()
        else:
            logging.warning("Live chat Telegram forward failed (chat=%s): %s", target_group, tg_res.get("description"))
    conn.close()
    return jsonify({
        "ok": True, "session_token": token, "session_id": sess_id,
        "message": {"id": msg_id, "sender": "user", "sender_name": v_name, "message_text": msg_text, "created_at": now_iso},
    })


@app.route("/api/live_chat/messages", methods=["GET"])
def api_live_chat_messages():
    token = (request.args.get("token") or "").strip()
    after_id = int(request.args.get("after_id", 0) or 0)
    if not token:
        return jsonify({"ok": True, "messages": []})
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM live_chat_sessions WHERE session_token=?", (token,))
    srow = c.fetchone()
    if not srow:
        conn.close()
        return jsonify({"ok": True, "messages": []})
    c.execute("SELECT id, sender, sender_name, message_text, created_at FROM live_chat_messages WHERE session_id=? AND id>? ORDER BY id ASC LIMIT 100", (srow[0], after_id))
    rows = c.fetchall()
    conn.close()
    return jsonify({"ok": True, "messages": [{"id": r[0], "sender": r[1], "sender_name": r[2] or "پشتیبانی", "message_text": r[3], "created_at": r[4]} for r in rows]})


DOMAIN_SSL_STATE = {"status": "idle", "percent": 0, "step_text": "", "error_simple": "", "domain": "", "log": ""}


@app.route("/api/admin/domain_ssl/start", methods=["POST"])
def api_domain_ssl_start():
    if session.get("role") != "owner" and session.get("username") != OWNER_USERNAME:
        return jsonify({"ok": False, "error": "مخصوص مالک سیستم"}), 403
    data = request.get_json(silent=True) or {}
    domain = re.sub(r"^https?://", "", (data.get("panel_domain") or "").strip().lower()).split("/")[0].split(":")[0].strip()
    if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", domain):
        return jsonify({"ok": False, "error": "فرمت دامنه معتبر نیست."}), 400
    ssl_email = (data.get("panel_ssl_email") or "").strip() or f"admin@{domain}"
    DOMAIN_SSL_STATE.update({"status": "running", "percent": 10, "step_text": f"پیکربندی {domain}...", "error_simple": "", "domain": domain})
    def _job():
        ok, msg = setup_domain_nginx_ssl(domain, ssl_email)
        DOMAIN_SSL_STATE.update({"status": "success" if ok else "error", "percent": 100 if ok else 0, "step_text": msg, "error_simple": "" if ok else msg})
    threading.Thread(target=_job, daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/admin/domain_ssl/status", methods=["GET"])
def api_domain_ssl_status():
    if session.get("role") != "owner" and session.get("username") != OWNER_USERNAME:
        return jsonify({"ok": False, "error": "دسترسی غیرمجاز"}), 403
    return jsonify({"ok": True, **DOMAIN_SSL_STATE})


def setup_domain_nginx_ssl(domain: str, ssl_email: str = "") -> tuple[bool, str]:
    panel_port = int(os.getenv("PORT", "5000"))
    try:
        if not shutil.which("nginx") or not shutil.which("certbot"):
            if shutil.which("apt-get"):
                subprocess.run(["bash", "-lc", "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx certbot python3-certbot-nginx"], capture_output=True, text=True, timeout=180)
        if not shutil.which("nginx"):
            return False, "Nginx نصب نشد."
        conf = f"server {{ listen 80; server_name {domain}; client_max_body_size 50M; location / {{ proxy_pass http://127.0.0.1:{panel_port}; proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }} }}\n"
        Path("/etc/nginx/sites-available/cloudcube.conf").write_text(conf, encoding="utf-8")
        link = Path("/etc/nginx/sites-enabled/cloudcube.conf")
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to("/etc/nginx/sites-available/cloudcube.conf")
        subprocess.run(["nginx", "-t"], check=True, timeout=20)
        subprocess.run(["bash", "-lc", "systemctl reload nginx || systemctl restart nginx"], timeout=25)
        cert_res = subprocess.run(["certbot", "--nginx", "-d", domain, "--non-interactive", "--agree-tos", "--email", ssl_email or f"admin@{domain}", "--redirect"], capture_output=True, text=True, timeout=120)
        set_system_setting("panel_domain", domain)
        set_system_setting("panel_ssl_email", ssl_email)
        if cert_res.returncode == 0:
            set_system_setting("panel_ssl_status", f"فعال (HTTPS روی {domain})")
            return True, f"دامنه {domain} با SSL فعال شد."
        return False, (cert_res.stderr or cert_res.stdout)[-300:]
    except Exception as ex:
        return False, str(ex)


WEB_CONSOLE_SESSIONS = {}
WEB_CONSOLE_LOCK = threading.Lock()


@app.route("/server/<int:server_id>/console")
@login_required
def server_console_page(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return redirect(url_for("dashboard"))
    conn = get_db_connection()
    srv = conn.cursor().execute("SELECT id, name, ip, username, password, esxi_host_id, vmid, is_suspended, COALESCE(os_name, 'Ubuntu 22.04 LTS') FROM servers WHERE id=?", (server_id,)).fetchone()
    conn.close()
    return render_template("server_console.html", srv=srv) if srv else redirect(url_for("dashboard"))


@app.route("/api/server/<int:server_id>/console/connect", methods=["POST"])
@login_required
def api_server_console_connect(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return jsonify({"ok": False, "error": "دسترسی غیرمجاز"}), 403
    data = request.get_json(silent=True) or {}
    conn = get_db_connection()
    srv = conn.cursor().execute("SELECT ip, username, password, is_suspended FROM servers WHERE id=?", (server_id,)).fetchone()
    conn.close()
    if not srv or srv[3]:
        return jsonify({"ok": False, "error": "سرور یافت نشد یا مسدود است."}), 400
    use_pass = (data.get("ssh_password") or "").strip() or srv[2]
    try:
        ssh = esxi_manager.get_ssh_client(srv[0], port=22, user=srv[1] or "root", password=use_pass, timeout=12)
        chan = ssh.invoke_shell(term="xterm-256color", width=int(data.get("cols", 110) or 110), height=int(data.get("rows", 32) or 32))
        chan.settimeout(0.0)
    except Exception as ex:
        return jsonify({"ok": False, "error": esxi_manager.redact_secrets(ex, [use_pass or ""])}), 400
    csid = uuid.uuid4().hex
    with WEB_CONSOLE_LOCK:
        WEB_CONSOLE_SESSIONS[csid] = {"user_id": session["user_id"], "server_id": server_id, "ssh": ssh, "channel": chan, "buffer": [], "closed": False, "last_used": time.time()}
    def _reader():
        while True:
            with WEB_CONSOLE_LOCK:
                obj = WEB_CONSOLE_SESSIONS.get(csid)
                if not obj or obj["closed"]:
                    break
                ch = obj["channel"]
            try:
                if ch.recv_ready():
                    chunk = ch.recv(8192).decode("utf-8", errors="replace")
                    with WEB_CONSOLE_LOCK:
                        if csid in WEB_CONSOLE_SESSIONS:
                            WEB_CONSOLE_SESSIONS[csid]["buffer"].append(chunk)
                elif ch.exit_status_ready():
                    with WEB_CONSOLE_LOCK:
                        if csid in WEB_CONSOLE_SESSIONS:
                            WEB_CONSOLE_SESSIONS[csid]["closed"] = True
                    break
                else:
                    time.sleep(0.04)
            except Exception:
                break
    threading.Thread(target=_reader, daemon=True).start()
    return jsonify({"ok": True, "csid": csid})


@app.route("/api/server/<int:server_id>/console/io", methods=["POST"])
@login_required
def api_server_console_io(server_id):
    data = request.get_json(silent=True) or {}
    csid = (data.get("csid") or "").strip()
    with WEB_CONSOLE_LOCK:
        obj = WEB_CONSOLE_SESSIONS.get(csid)
        if not obj or obj["server_id"] != server_id or (obj["user_id"] != session["user_id"] and not user_can_access_server(session["user_id"], session.get("role", "user"), server_id)):
            return jsonify({"ok": False, "closed": True, "output": ""})
        obj["last_used"] = time.time()
        if data.get("input"):
            try:
                obj["channel"].send(data["input"])
            except Exception:
                obj["closed"] = True
        out_text = "".join(obj["buffer"])
        obj["buffer"].clear()
        return jsonify({"ok": True, "output": out_text, "closed": obj["closed"]})


@app.route("/api/server/<int:server_id>/console/disconnect", methods=["POST"])
@login_required
def api_server_console_disconnect(server_id):
    csid = ((request.get_json(silent=True) or {}).get("csid") or "").strip()
    with WEB_CONSOLE_LOCK:
        obj = WEB_CONSOLE_SESSIONS.pop(csid, None)
        if obj:
            for k in ("channel", "ssh"):
                try:
                    obj[k].close()
                except Exception:
                    pass
    return jsonify({"ok": True})


@app.route("/api/server/<int:server_id>/console/vnc_enable", methods=["POST"])
@login_required
def api_server_console_vnc_enable(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return jsonify({"ok": False, "error": "دسترسی غیرمجاز"}), 403
    conn = get_db_connection()
    row = conn.cursor().execute("SELECT s.vmid, h.ip, h.port, h.username, h.password FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    conn.close()
    if not row or not row[0] or not row[1]:
        return jsonify({"ok": False, "error": "به ESXi متصل نیست."}), 400
    vp, vpw = 5900 + int(server_id), uuid.uuid4().hex[:8]
    ok, msg = esxi_manager.enable_vm_vnc_on_esxi(row[1], row[2], row[3], row[4], int(row[0]), vp, vpw)
    return jsonify({"ok": ok, "vnc_host": row[1], "vnc_port": vp, "vnc_password": vpw, "message": msg, "error": None if ok else msg})


@app.route("/admin/server/<int:server_id>/terminate", methods=["POST"])
@perm_required("servers_manage")
def admin_terminate_server(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT s.name, s.vm_name, s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password, h.default_datastore FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    if row:
        if row[3] and row[4]:
            esxi_manager.delete_vm_from_esxi(row[4], row[5], row[6], row[7], row[2], row[1] or row[0], row[8] or "datastore1")
        c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL WHERE server_id=?", (server_id,))
        for tbl in ("user_servers", "traffic_samples", "events"):
            c.execute(f"DELETE FROM {tbl} WHERE server_id=?", (server_id,))
        c.execute("DELETE FROM servers WHERE id=?", (server_id,))
        conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("manage_servers"))


@app.route("/ip_pool/verify/<int:ip_id>", methods=["POST"])
@perm_required("ip_pool")
def verify_ip_pool(ip_id):
    conn = get_db_connection()
    conn.cursor().execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE id=?", (ip_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("ip_pool_page"))


@app.route("/server/<int:server_id>/user_delete", methods=["POST"])
@login_required
def user_delete_server(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    reason_code = request.form.get("delete_reason", "not_needed").strip()
    conn = get_db_connection()
    c = conn.cursor()
    lock_row = c.execute("SELECT COALESCE(billing_type, 'monthly'), min_delete_until FROM servers WHERE id=?", (server_id,)).fetchone()
    if lock_row and lock_row[0] == "hourly" and lock_row[1]:
        try:
            if datetime.datetime.utcnow() < datetime.datetime.fromisoformat(lock_row[1]):
                conn.close()
                return redirect(url_for("dashboard"))
        except Exception:
            pass
    row = c.execute("SELECT s.name, s.ip, s.vm_name, s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password, h.default_datastore FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    if row:
        if row[4] and row[5]:
            esxi_manager.delete_vm_from_esxi(row[5], row[6], row[7], row[8], row[3], row[2] or row[0], row[9] or "datastore1")
        if reason_code == "ip_access":
            c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='quarantined', quarantine_reason=? WHERE server_id=?", (f"اکسسی توسط {session.get('username')}", server_id))
        else:
            c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE server_id=?", (server_id,))
        for tbl in ("user_servers", "traffic_samples", "events"):
            c.execute(f"DELETE FROM {tbl} WHERE server_id=?", (server_id,))
        c.execute("DELETE FROM servers WHERE id=?", (server_id,))
        conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("dashboard"))


def run_hourly_billing_cycle(now_dt: datetime.datetime | None = None) -> dict:
    """
    Executes one complete cycle of:
    1. Wallet enforcement (suspends ALL servers if wallet <= 0 for hourly users or < 0 for any user; resumes on > 0).
    2. Hourly VPS metering & billing (NO traffic limit):
       - Initializes `last_billed_at` if NULL on legacy hourly servers so hourly ticks never get skipped.
       - Deducts `hourly_rate_toman` per elapsed hour + exact traffic delta cost `int(delta_gib * hourly_gib_rate)`
         (advancing `last_billed_traffic_gib` by exact `traffic_charge / hourly_gib_rate` so zero traffic is lost or double-charged).
       - Immediately triggers `sync_user_servers_by_wallet` after deduction so if wallet hits <= 0, ALL servers of that user suspend immediately.
    3. 1-hour test server expiration cleanup.
    """
    now_dt = now_dt or datetime.datetime.utcnow()
    now_iso = now_dt.isoformat()
    cfg = get_system_settings()
    admin_chat = (cfg.get("admin_chat_id") or "").strip()
    hourly_cfg = get_hourly_pricing_config()
    hourly_gib_rate = float(hourly_cfg["gib_price_eff"])

    stats = {"billed_servers": 0, "total_deducted": 0, "suspended": 0, "resumed": 0, "expired_tests": 0}
    conn = get_db_connection()
    c = conn.cursor()

    # 1. Wallet enforcement pass
    c.execute(
        """SELECT DISTINCT u.id
           FROM users u
           LEFT JOIN user_servers us ON u.id = us.user_id
           LEFT JOIN servers s ON us.server_id = s.id AND COALESCE(s.active, 1) = 1
           WHERE COALESCE(u.wallet_balance, 0) < 0
              OR COALESCE(s.billing_type, 'monthly') = 'hourly'
              OR (COALESCE(s.is_suspended, 0) = 1 AND COALESCE(s.suspend_reason, '') = 'wallet')"""
    )
    for (w_uid,) in c.fetchall():
        if w_uid is not None:
            r = sync_user_servers_by_wallet(int(w_uid), c=c, admin_chat=admin_chat, now_dt=now_dt)
            stats["suspended"] += r["suspended"]
            stats["resumed"] += r["resumed"]
    conn.commit()

    # 2. Bill active non-suspended hourly servers
    c.execute(
        """SELECT s.id, s.name, s.ip, s.monthly_price, s.hourly_rate_toman, COALESCE(s.traffic_usage, 0),
                  COALESCE(s.last_billed_traffic_gib, 0), s.last_billed_at
           FROM servers s
           WHERE COALESCE(s.active, 1)=1
             AND COALESCE(s.billing_type, 'monthly')='hourly'
             AND COALESCE(s.provisioning_status, 'ready')='ready'
             AND COALESCE(s.is_suspended, 0)=0"""
    )
    for sid, sname, sip, m_price, h_rate, t_usage, last_t, last_b_at in c.fetchall():
        urow = c.execute("SELECT u.id, u.username, COALESCE(u.wallet_balance, 0) FROM users u JOIN user_servers us ON u.id=us.user_id WHERE us.server_id=? LIMIT 1", (sid,)).fetchone()
        if not urow:
            continue
        uid, uname, wallet_bal = int(urow[0]), urow[1], int(urow[2] or 0)
        if wallet_bal <= 0:
            r = sync_user_servers_by_wallet(uid, c=c, admin_chat=admin_chat, now_dt=now_dt)
            stats["suspended"] += r["suspended"]
            conn.commit()
            continue

        # Fix legacy NULL last_billed_at so hourly billing clock starts reliably
        if not last_b_at:
            c.execute("UPDATE servers SET last_billed_at=?, traffic_limit=0 WHERE id=?", (now_iso, sid))
            conn.commit()
            last_dt = now_dt
            last_b_at = now_iso
        else:
            try:
                last_dt = datetime.datetime.fromisoformat(last_b_at)
            except Exception:
                last_dt = now_dt
                last_b_at = now_iso

        elapsed_sec = (now_dt - last_dt).total_seconds()
        hours_due = int(elapsed_sec // 3600) if elapsed_sec >= 3600 else 0
        base_hr = int(h_rate or round(((m_price or 1190000) / 720.0) * hourly_cfg["markup_multiplier"]))
        base_charge = base_hr * hours_due

        delta_gib = max(0.0, float(t_usage or 0.0) - float(last_t or 0.0))
        traffic_cost_pending = int(delta_gib * hourly_gib_rate)
        # Bill traffic on every hourly tick (>= 1 Toman) OR immediately between ticks once >= 100 Toman (~0.11 GiB)
        bill_traffic = (hours_due > 0 and traffic_cost_pending >= 1) or (traffic_cost_pending >= 100)
        traffic_charge = traffic_cost_pending if bill_traffic else 0
        billed_gib = (traffic_charge / hourly_gib_rate) if (bill_traffic and hourly_gib_rate > 0) else 0.0

        total_charge = base_charge + traffic_charge
        if total_charge <= 0:
            continue

        c.execute("UPDATE users SET wallet_balance = COALESCE(wallet_balance, 0) - ? WHERE id=?", (total_charge, uid))
        new_last_billed_at = (last_dt + datetime.timedelta(hours=hours_due)).isoformat() if hours_due > 0 else last_b_at
        new_last_traffic = round(float(last_t or 0.0) + billed_gib, 6) if bill_traffic else float(last_t or 0.0)
        c.execute("UPDATE servers SET last_billed_at=?, last_billed_traffic_gib=?, traffic_limit=0, updated_at=? WHERE id=?", (new_last_billed_at, new_last_traffic, now_iso, sid))
        desc_bill = f"کسر ساعتی سرور {sname}: {base_charge:,} ت ({hours_due} ساعت) + {traffic_charge:,} ت ({billed_gib:.3f} GiB)"
        record_wallet_transaction(c, uid, -int(total_charge), "hourly_usage", desc_bill, server_id=sid, created_at=now_dt.strftime("%Y-%m-%d %H:%M:%S"))
        c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'info', ?, ?)", (sid, f"{desc_bill} = {total_charge:,} تومان", now_iso))
        conn.commit()
        stats["billed_servers"] += 1
        stats["total_deducted"] += total_charge

        r = sync_user_servers_by_wallet(uid, c=c, admin_chat=admin_chat, now_dt=now_dt)
        stats["suspended"] += r["suspended"]
        conn.commit()

    # 3. Expire 1-hour test servers
    c.execute("SELECT s.id, s.name, s.ip, s.vm_name, s.vmid, s.esxi_host_id, s.test_expires_at, h.ip, h.port, h.username, h.password, h.default_datastore FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE COALESCE(s.billing_type, 'monthly')='test_1h' AND COALESCE(s.provisioning_status, 'ready')='ready' AND s.test_expires_at IS NOT NULL AND s.test_expires_at != ''")
    for sid, sname, sip, vm_name, vmid, host_id, t_exp, esxi_ip, esxi_port, esxi_u, esxi_p, ds_name in c.fetchall():
        try:
            exp_dt = datetime.datetime.fromisoformat(t_exp)
        except Exception:
            continue
        if now_dt >= exp_dt:
            tu = c.execute("SELECT u.telegram_chat_id FROM users u JOIN user_servers us ON u.id=us.user_id WHERE us.server_id=? LIMIT 1", (sid,)).fetchone()
            if host_id and esxi_ip:
                esxi_manager.delete_vm_from_esxi(esxi_ip, esxi_port, esxi_u, esxi_p, vmid, vm_name or sname, ds_name or "datastore1")
            c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE server_id=?", (sid,))
            for tbl in ("user_servers", "traffic_samples", "events"):
                c.execute(f"DELETE FROM {tbl} WHERE server_id=?", (sid,))
            c.execute("DELETE FROM servers WHERE id=?", (sid,))
            conn.commit()
            invalidate_servers_cache()
            stats["expired_tests"] += 1
            end_msg = f"⏱️ سرور تست *{sname}* (`{sip}`) پس از ۱ ساعت حذف شد."
            if tu and tu[0]:
                send_telegram_alert(tu[0], end_msg)
            if admin_chat:
                send_telegram_alert(admin_chat, end_msg)

    # 4. Smart low-wallet & low-traffic automated warning tickets
    alert_stats = check_and_send_smart_alert_tickets(c, now_dt=now_dt)
    # 5. Stale open tickets (>24h not closed by customer) -> support group with inline Close button
    stale_stats = check_and_notify_stale_open_tickets(c, now_dt=now_dt)
    conn.commit()
    stats.update(alert_stats)
    stats.update(stale_stats)

    conn.close()
    return stats


def hourly_billing_and_test_worker():
    while True:
        try:
            run_hourly_billing_cycle()
        except Exception as ex:
            logging.error(f"Hourly/Test billing worker error: {ex}")
        time.sleep(60)


def evaluate_coupon(c, code: str, base_amount: int, target_scope: str, consume: bool = False) -> tuple[bool, int, int, str]:
    clean_code = (code or "").strip().upper()
    if not clean_code:
        return True, base_amount, 0, ""
    row = c.execute("SELECT id, discount_type, discount_value, scope, max_uses, used_count, active FROM coupons WHERE UPPER(code)=?", (clean_code,)).fetchone()
    if not row:
        return False, base_amount, 0, "کد تخفیف معتبر نیست."
    cid, d_type, d_val, scope, max_uses, used_count, active = row
    if not active or int(used_count or 0) >= int(max_uses or 0):
        return False, base_amount, 0, "این کد تخفیف غیرفعال یا تکمیل ظرفیت است."
    if target_scope == "server" and scope not in ("server", "all"):
        return False, base_amount, 0, "این کد فقط برای ترافیک مجاز است."
    if target_scope == "traffic" and scope not in ("traffic", "all"):
        return False, base_amount, 0, "این کد فقط برای خرید سرور مجاز است."
    disc = int(round(base_amount * (min(100, max(1, int(d_val))) / 100.0))) if d_type == "percent" else min(base_amount, max(0, int(d_val)))
    final_amt = max(0, base_amount - disc)
    if consume:
        c.execute("UPDATE coupons SET used_count = used_count + 1 WHERE id=? AND used_count < max_uses", (cid,))
        if c.rowcount == 0:
            return False, base_amount, 0, "ظرفیت کد تخفیف تمام شده است."
    return True, final_amt, disc, f"کد تخفیف {clean_code} اعمال شد (-{disc:,} تومان)."


@app.route("/api/coupon/check", methods=["POST"])
@login_required
def api_coupon_check():
    data = request.get_json(silent=True) or {}
    code = (data.get("code") or "").strip()
    if not code:
        return jsonify({"ok": False, "error": "کد تخفیف را وارد کنید."}), 400
    conn = get_db_connection()
    ok, final_amt, disc, msg = evaluate_coupon(conn.cursor(), code, int(data.get("base_amount", 0) or 0), (data.get("target_scope") or "server").strip(), consume=False)
    conn.close()
    return (jsonify({"ok": True, "final_amount": final_amt, "discount_amount": disc, "message": msg}) if ok else (jsonify({"ok": False, "error": msg}), 400))


@app.route("/admin_coupons", methods=["GET", "POST"])
@perm_required("plans_manage")
def admin_coupons_page():
    msg = err = None
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        action = request.form.get("action", "create")
        if action == "create":
            code = (request.form.get("code") or "").strip().upper()
            d_val = int(request.form.get("discount_value", 10) or 10)
            if code and d_val > 0:
                try:
                    c.execute("INSERT INTO coupons (code, discount_type, discount_value, scope, max_uses, used_count, active, created_at) VALUES (?, ?, ?, ?, ?, 0, 1, ?)", (code, request.form.get("discount_type", "percent"), d_val, request.form.get("scope", "server"), max(1, int(request.form.get("max_uses", 10) or 10)), datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")))
                    conn.commit()
                    msg = f"کد {code} ثبت شد."
                except Exception:
                    err = "کد تکراری است."
        elif action == "toggle":
            c.execute("UPDATE coupons SET active = CASE WHEN active=1 THEN 0 ELSE 1 END WHERE id=?", (int(request.form.get("coupon_id", 0) or 0),))
            conn.commit()
        elif action == "delete":
            c.execute("DELETE FROM coupons WHERE id=?", (int(request.form.get("coupon_id", 0) or 0),))
            conn.commit()
    coupons = [{"id": r[0], "code": r[1], "discount_type": r[2], "discount_value": r[3], "scope": r[4], "max_uses": r[5], "used_count": r[6], "remaining": max(0, int(r[5] or 0) - int(r[6] or 0)), "active": bool(r[7]), "created_at": r[8]} for r in c.execute("SELECT id, code, discount_type, discount_value, scope, max_uses, used_count, active, created_at FROM coupons ORDER BY id DESC").fetchall()]
    conn.close()
    return render_template("admin_coupons.html", coupons=coupons, message=msg, error_msg=err)


@app.route("/server/<int:server_id>/change_password", methods=["POST"])
@login_required
def user_change_server_password(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    new_pw = (request.form.get("new_password") or "").strip()
    if len(new_pw) < 6:
        return redirect(url_for("dashboard", err="رمز جدید باید حداقل ۶ کاراکتر باشد."))
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT name, ip, username, password, is_suspended FROM servers WHERE id=?", (server_id,)).fetchone()
    if not row or row[4]:
        conn.close()
        return redirect(url_for("dashboard", err="سرور یافت نشد یا مسدود است."))
    ok, msg = esxi_manager.change_linux_root_password_via_ssh(row[1], row[2] or "root", (request.form.get("current_password") or "").strip() or row[3] or "", new_pw)
    if ok:
        c.execute("UPDATE servers SET password=?, updated_at=? WHERE id=?", (new_pw, datetime.datetime.utcnow().isoformat(), server_id))
        conn.commit()
        invalidate_servers_cache()
    conn.close()
    return redirect(url_for("dashboard", msg=msg) if ok else url_for("dashboard", err=msg))


@app.route("/admin_settings", methods=["GET", "POST"])
@perm_required("settings_manage")
def admin_settings_page():
    msg = err = None
    if request.method == "POST":
        action = request.form.get("action", "save")
        if action == "save":
            for fk in ("bank_card_number", "bank_card_holder", "bank_sheba", "bank_name", "telegram_bot_token", "telegram_bot_username", "admin_chat_id", "telegram_proxy", "traffic_billing_mode", "support_group_chat_id", "vm_fallback_ssh_user", "low_wallet_alert_hours", "low_wallet_alert_toman", "low_traffic_alert_pct"):
                if fk in request.form:
                    set_system_setting(fk, request.form.get(fk, "").strip())
            if (request.form.get("vm_fallback_ssh_password") or "").strip():
                set_system_setting("vm_fallback_ssh_password", request.form.get("vm_fallback_ssh_password").strip())
            msg = "تنظیمات ذخیره شد."
        elif action == "hourly_report_now":
            ok, res_m = send_hourly_traffic_report_to_admin()
            msg, err = (res_m, None) if ok else (None, res_m)
        elif action == "backup_now":
            ok, res_m = send_database_backup_to_owner(force=True)
            msg, err = (res_m, None) if ok else (None, res_m)
        elif action == "test_telegram":
            res = tg_api_request("getMe", timeout=12)
            msg, err = (f"اتصال موفق: @{res.get('result', {}).get('username', 'Bot')}", None) if res.get("ok") else (None, str(res.get("description")))
    return render_template("admin_settings.html", settings=get_system_settings(), message=msg, error_msg=err)


@app.route("/admin_dashboard")
@perm_required("admin_stats")
def admin_dashboard():
    time_left, is_trial = get_remaining_time()
    if is_license_expired() and session.get("role") != "owner":
        return render_template("admin_expired.html")
    conn = get_db_connection()
    c = conn.cursor()
    total_servers = c.execute("SELECT COUNT(*) FROM servers").fetchone()[0] or 0
    active_servers = c.execute("SELECT COUNT(*) FROM servers WHERE active=1").fetchone()[0] or 0
    total_users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] or 0
    active_users = c.execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0] or 0
    free_ips = c.execute("SELECT COUNT(*) FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free'").fetchone()[0] or 0
    total_ips = c.execute("SELECT COUNT(*) FROM ip_pool").fetchone()[0] or 0
    pending_payments = c.execute("SELECT COUNT(*) FROM payment_requests WHERE status='pending'").fetchone()[0] or 0
    approved_revenue = c.execute("SELECT COALESCE(SUM(amount_toman), 0) FROM payment_requests WHERE status='approved'").fetchone()[0] or 0
    tr_row = c.execute("SELECT COALESCE(SUM(traffic_usage), 0), COALESCE(SUM(CASE WHEN COALESCE(billing_type, 'monthly')!='hourly' THEN traffic_limit ELSE 0 END), 0) FROM servers").fetchone()
    conn.close()
    return render_template("admin_dashboard.html", time_left=time_left, is_trial=is_trial, total_servers=total_servers, active_servers=active_servers, total_users=total_users, active_users=active_users, free_ips=free_ips, total_ips=total_ips, pending_payments=pending_payments, approved_revenue=approved_revenue, total_traffic_used=round(float(tr_row[0] or 0), 2), total_traffic_limit=round(float(tr_row[1] or 0), 2))


@app.route("/ip_pool", methods=["GET", "POST"])
@perm_required("ip_pool")
def ip_pool_page():
    conn = get_db_connection()
    c = conn.cursor()
    error_msg = None
    if request.method == "POST":
        mode = request.form.get("mode", "single")
        nm, gw = request.form.get("netmask", "24").strip().lstrip("/"), request.form.get("gateway", "").strip()
        now_iso = datetime.datetime.utcnow().isoformat()
        if mode == "single":
            try:
                c.execute("INSERT INTO ip_pool (ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address, is_allocated, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)", (request.form.get("ip_address", "").strip(), nm, gw, request.form.get("ipv6", "").strip() or None, request.form.get("ipv6_gateway", "").strip() or None, request.form.get("mac_address", "").strip() or None, request.form.get("notes", "").strip() or None, now_iso))
                conn.commit()
            except sqlite3.IntegrityError:
                error_msg = "آی‌پی تکراری است."
        elif mode == "range":
            try:
                s_ip, e_ip = ipaddress.IPv4Address(request.form.get("start_ip", "").strip()), ipaddress.IPv4Address(request.form.get("end_ip", "").strip())
                if int(e_ip) >= int(s_ip) and (int(e_ip) - int(s_ip)) <= 1024:
                    for ip_i in range(int(s_ip), int(e_ip) + 1):
                        c.execute("INSERT OR IGNORE INTO ip_pool (ip_address, netmask, gateway, ipv6_gateway, is_allocated, notes, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)", (str(ipaddress.IPv4Address(ip_i)), nm, gw, request.form.get("ipv6_gateway", "").strip() or None, request.form.get("notes", "").strip() or None, now_iso))
                    conn.commit()
                else:
                    error_msg = "بازه آی‌پی نامعتبر است."
            except ValueError:
                error_msg = "فرمت آی‌پی صحیح نیست."
        if not error_msg:
            conn.close()
            return redirect(url_for("ip_pool_page"))
    ips = [{"id": r[0], "ip_address": r[1], "netmask": r[2], "gateway": r[3], "ipv6": r[4], "ipv6_gateway": r[5], "mac_address": r[6], "is_allocated": bool(r[7]), "server_id": r[8], "notes": r[9], "server_name": r[10], "ip_status": r[11], "quarantine_reason": r[12]} for r in c.execute("SELECT p.id, p.ip_address, p.netmask, p.gateway, p.ipv6, p.ipv6_gateway, p.mac_address, p.is_allocated, p.server_id, p.notes, s.name, COALESCE(p.ip_status, 'free'), p.quarantine_reason FROM ip_pool p LEFT JOIN servers s ON p.server_id = s.id ORDER BY p.is_allocated ASC, p.id DESC").fetchall()]
    conn.close()
    return render_template("ip_pool.html", ips=ips, error_msg=error_msg)


@app.route("/ip_pool/release/<int:ip_id>", methods=["POST"])
@perm_required("ip_pool")
def release_ip_pool(ip_id):
    conn = get_db_connection()
    conn.cursor().execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free', quarantine_reason=NULL WHERE id=?", (ip_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("ip_pool_page"))


@app.route("/ip_pool/delete/<int:ip_id>", methods=["POST"])
@perm_required("ip_pool")
def delete_ip_pool(ip_id):
    conn = get_db_connection()
    conn.cursor().execute("DELETE FROM ip_pool WHERE id=?", (ip_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("ip_pool_page"))


@app.route("/esxi_hosts", methods=["GET", "POST"])
@perm_required("esxi_hosts")
def esxi_hosts_page():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        act = request.form.get("action")
        if act == "add":
            c.execute("INSERT INTO esxi_hosts (name, ip, port, username, password, default_datastore, default_network, template_vmdk, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (request.form.get("name", "").strip(), request.form.get("ip", "").strip(), int(request.form.get("port", 22) or 22), request.form.get("username", "root").strip(), request.form.get("password", "").strip(), request.form.get("default_datastore", "datastore1").strip(), request.form.get("default_network", "VM Network").strip(), request.form.get("template_vmdk", "").strip(), datetime.datetime.utcnow().isoformat()))
            conn.commit()
        elif act == "edit":
            hid = int(request.form.get("host_id", 0) or 0)
            pw = request.form.get("password", "").strip()
            vals = (request.form.get("name", "").strip(), request.form.get("ip", "").strip(), int(request.form.get("port", 22) or 22), request.form.get("username", "root").strip(), request.form.get("default_datastore", "datastore1").strip(), request.form.get("default_network", "VM Network").strip(), request.form.get("template_vmdk", "").strip())
            if pw:
                c.execute("UPDATE esxi_hosts SET name=?, ip=?, port=?, username=?, password=?, default_datastore=?, default_network=?, template_vmdk=? WHERE id=?", (vals[0], vals[1], vals[2], vals[3], pw, vals[4], vals[5], vals[6], hid))
            else:
                c.execute("UPDATE esxi_hosts SET name=?, ip=?, port=?, username=?, default_datastore=?, default_network=?, template_vmdk=? WHERE id=?", (*vals, hid))
            conn.commit()
        conn.close()
        return redirect(url_for("esxi_hosts_page"))
    hosts = [{"id": r[0], "name": r[1], "ip": r[2], "port": r[3], "username": r[4], "default_datastore": r[5], "default_network": r[6], "template_vmdk": r[7]} for r in c.execute("SELECT id, name, ip, port, username, default_datastore, default_network, template_vmdk FROM esxi_hosts ORDER BY id DESC").fetchall()]
    conn.close()
    return render_template("esxi_hosts.html", esxi_hosts=hosts)


@app.route("/esxi_hosts/test/<int:host_id>")
@perm_required("esxi_hosts")
def test_esxi_host(host_id):
    conn = get_db_connection()
    row = conn.cursor().execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (host_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"success": False, "message": "Host not found"}), 404
    ok, msg = esxi_manager.test_esxi_connection(*row)
    return jsonify({"success": ok, "message": msg})


@app.route("/esxi_hosts/reset_host_key/<int:host_id>", methods=["POST"])
@perm_required("esxi_hosts")
def reset_esxi_host_key(host_id):
    conn = get_db_connection()
    row = conn.cursor().execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (host_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"success": False, "message": "هاست یافت نشد."}), 404
    esxi_manager.remove_known_host_key(row[0], port=int(row[1] or 22))
    ok, msg = esxi_manager.test_esxi_connection(*row)
    return jsonify({"success": ok, "message": msg})


@app.route("/esxi_hosts/delete/<int:host_id>", methods=["POST"])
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
    success_msg = error_msg = None
    if request.method == "POST":
        action = (request.form.get("action") or "").strip()
        if action == "update_policy":
            set_system_setting("capacity_enforce_stock", "1" if request.form.get("capacity_enforce_stock") == "1" else "0")
            set_system_setting("capacity_show_stock_count", "1" if request.form.get("capacity_show_stock_count") == "1" else "0")
            set_system_setting("capacity_sales_paused", "1" if request.form.get("capacity_sales_paused") == "1" else "0")
            set_system_setting("capacity_reserved_ips", str(max(0, int(request.form.get("capacity_reserved_ips", "0") or 0))))
            set_system_setting("capacity_cpu_overcommit", str(max(0.5, min(8.0, float(request.form.get("capacity_cpu_overcommit", "1.0") or 1.0)))))
            success_msg = "سیاست‌ها ذخیره شد."
        elif action == "update_host_capacity":
            hid = int(request.form.get("host_id", 0) or 0)
            if hid > 0:
                conn = get_db_connection()
                conn.cursor().execute("UPDATE esxi_hosts SET total_cpu_cores=?, total_ram_gb=?, total_disk_gb=?, reserved_cpu_cores=?, reserved_ram_gb=?, reserved_disk_gb=?, sales_enabled=? WHERE id=?", (int(request.form.get("total_cpu_cores", 0) or 0), int(request.form.get("total_ram_gb", 0) or 0), int(request.form.get("total_disk_gb", 0) or 0), int(request.form.get("reserved_cpu_cores", 0) or 0), int(request.form.get("reserved_ram_gb", 0) or 0), int(request.form.get("reserved_disk_gb", 0) or 0), 1 if request.form.get("sales_enabled") == "1" else 0, hid))
                conn.commit()
                conn.close()
                success_msg = "ظرفیت هاست بروزرسانی شد."
    return render_template("admin_capacity.html", cap=get_capacity_snapshot(plans=get_active_plans()), sys_cfg=get_system_settings(), success_msg=success_msg, error_msg=error_msg)


@app.route("/admin/capacity/detect/<int:host_id>", methods=["POST"])
@perm_required("esxi_hosts")
def detect_esxi_host_capacity(host_id):
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT ip, port, username, password, default_datastore FROM esxi_hosts WHERE id=?", (host_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "message": "هاست یافت نشد."}), 404
    ok, data = esxi_manager.get_esxi_host_capacity(row[0], int(row[1] or 22), row[2], row[3], datastore=row[4] or "datastore1")
    if not ok:
        conn.close()
        return jsonify({"success": False, "message": data.get("error", "خطا")})
    c.execute("UPDATE esxi_hosts SET total_cpu_cores=?, total_ram_gb=?, total_disk_gb=? WHERE id=?", (int(data.get("total_cpu_cores") or 0), int(data.get("total_ram_gb") or 0), int(data.get("total_disk_gb") or 0), host_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "منابع ذخیره شد.", "data": data})


@app.route("/create_vm", methods=["GET", "POST"])
@perm_required("esxi_create_vm")
def create_vm_page():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        esxi_host_id = int(request.form.get("esxi_host_id"))
        vm_name, datastore, template_vmdk, network_name = request.form.get("vm_name", "").strip(), request.form.get("datastore", "datastore1").strip(), request.form.get("template_vmdk", "").strip(), request.form.get("network_name", "VM Network").strip()
        cpus, ram_mb, disk_gb = int(request.form.get("cpus", 2) or 2), int(request.form.get("ram_mb", 2048) or 2048), int(request.form.get("disk_gb", 30) or 30)
        pool_choice = request.form.get("ip_pool_id", "manual").strip()
        selected_pool_id = None
        primary_ip, netmask, gateway = request.form.get("primary_ip", "").strip(), request.form.get("netmask", "25").strip(), request.form.get("gateway", "").strip()
        ipv6, ipv6_gateway, mac_address = request.form.get("ipv6", "").strip(), request.form.get("ipv6_gateway", "").strip(), request.form.get("mac_address", "").strip()
        if pool_choice == "auto":
            pr = c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' ORDER BY id ASC LIMIT 1").fetchone()
            if pr:
                selected_pool_id, primary_ip, netmask, gateway = pr[0], pr[1], pr[2], pr[3]
                ipv6, ipv6_gateway, mac_address = ipv6 or (pr[4] or ""), ipv6_gateway or (pr[5] or ""), mac_address or (pr[6] or "")
        elif pool_choice.isdigit():
            pr = c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE id=? AND is_allocated=0", (int(pool_choice),)).fetchone()
            if pr:
                selected_pool_id, primary_ip, netmask, gateway = pr[0], pr[1], pr[2], pr[3]
        esxi_row = c.execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (esxi_host_id,)).fetchone()
        if not esxi_row:
            conn.close()
            return "ESXi Host not found", 404
        ssh_u, ssh_p = request.form.get("username", "root").strip(), request.form.get("password", "").strip()
        netplan_yaml = esxi_manager.generate_netplan_yaml(primary_ip, gateway, netmask, [x.strip() for x in re.split(r"[,\n]", request.form.get("extra_ips", "")) if x.strip()], ipv6, ipv6_gateway)
        md, ud, nd = esxi_manager.generate_cloud_init_configs(vm_name, ssh_u, ssh_p, netplan_yaml)
        ok, vmid, msg = esxi_manager.create_vm_on_esxi(esxi_row[0], esxi_row[1], esxi_row[2], esxi_row[3], vm_name, cpus, ram_mb, disk_gb, datastore, template_vmdk, network_name, mac_address, esxi_manager.build_cloud_init_iso(md, ud, nd))
        if not ok:
            conn.close()
            return f"خطا: {msg}", 500
        c.execute("INSERT INTO servers (name, ip, username, password, traffic_limit, active, traffic_usage, updated_at, esxi_host_id, vmid, vm_name, is_suspended, netmask, gateway, ipv6, ipv6_gateway, extra_ips, mac_address, cpus, ram_mb, disk_gb) VALUES (?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (vm_name, primary_ip, ssh_u, ssh_p, float(request.form.get("traffic_limit", 1000) or 1000), datetime.datetime.utcnow().isoformat(), esxi_host_id, vmid, vm_name, netmask, gateway, ipv6, ipv6_gateway, request.form.get("extra_ips", "").strip(), mac_address, cpus, ram_mb, disk_gb))
        sid = c.lastrowid
        if selected_pool_id:
            c.execute("UPDATE ip_pool SET is_allocated=1, server_id=? WHERE id=?", (sid, selected_pool_id))
        if request.form.get("user_id"):
            c.execute("INSERT OR IGNORE INTO user_servers (user_id, server_id) VALUES (?, ?)", (request.form.get("user_id"), sid))
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        return redirect(url_for("manage_servers"))
    hosts = [{"id": r[0], "name": r[1], "ip": r[2], "default_datastore": r[3], "default_network": r[4], "template_vmdk": r[5]} for r in c.execute("SELECT id, name, ip, default_datastore, default_network, template_vmdk FROM esxi_hosts").fetchall()]
    users = c.execute("SELECT id, username FROM users WHERE active=1 AND role != 'owner'").fetchall()
    free_ips = [{"id": r[0], "ip_address": r[1], "netmask": r[2], "gateway": r[3], "ipv6": r[4] or "", "ipv6_gateway": r[5] or "", "mac_address": r[6] or ""} for r in c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway, mac_address FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free' ORDER BY id ASC").fetchall()]
    conn.close()
    return render_template("create_vm.html", esxi_hosts=hosts, users=users, free_ips=free_ips)


@app.route("/server/<int:server_id>/rebuild", methods=["POST"])
@perm_required("servers_manage")
def rebuild_vm_action(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT s.vm_name, s.vmid, s.ip, s.netmask, s.gateway, s.ipv6, s.ipv6_gateway, s.extra_ips, s.username, s.password, h.ip, h.port, h.username, h.password, h.default_datastore, COALESCE(s.template_vmdk, h.template_vmdk) FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    if row and row[1]:
        md, ud, nd = esxi_manager.generate_cloud_init_configs(row[0], row[8] or "root", row[9] or "", esxi_manager.generate_netplan_yaml(row[2], row[4] or "185.42.212.129", row[3] or "24", [x.strip() for x in re.split(r"[,\n]", row[7] or "") if x.strip()], row[5], row[6]))
        ok, _ = esxi_manager.rebuild_vm_on_esxi(row[10], row[11], row[12], row[13], row[1], row[0], row[14], row[15], seed_iso_bytes=esxi_manager.build_cloud_init_iso(md, ud, nd))
        if ok:
            c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL WHERE id=?", (server_id,))
            conn.commit()
    conn.close()
    return redirect(request.referrer or url_for("manage_servers"))


@app.route("/server/<int:server_id>/snapshots", methods=["GET", "POST"])
@login_required
def snapshots_page(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    conn = get_db_connection()
    row = conn.cursor().execute("SELECT s.id, s.name, s.vmid, h.ip, h.port, h.username, h.password FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    conn.close()
    if not row or not row[2]:
        return "به ESXi متصل نیست.", 400
    if request.method == "POST" and request.form.get("name", "").strip():
        esxi_manager.create_snapshot(row[3], row[4], row[5], row[6], row[2], request.form.get("name").strip(), request.form.get("description", "").strip())
        return redirect(url_for("snapshots_page", server_id=server_id))
    ok, snaps, err = esxi_manager.list_snapshots(row[3], row[4], row[5], row[6], row[2])
    return render_template("snapshots.html", server={"id": row[0], "name": row[1], "vmid": row[2]}, snapshots=snaps, error_msg=None if ok else err)


@app.route("/server/<int:server_id>/snapshots/revert/<int:snap_id>", methods=["POST"])
@login_required
def revert_snapshot_action(server_id, snap_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    conn = get_db_connection()
    row = conn.cursor().execute("SELECT s.vmid, h.ip, h.port, h.username, h.password FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    conn.close()
    if row and row[0]:
        esxi_manager.revert_snapshot(row[1], row[2], row[3], row[4], row[0], snap_id)
    return redirect(url_for("snapshots_page", server_id=server_id))


@app.route("/server/<int:server_id>/snapshots/delete/<int:snap_id>", methods=["POST"])
@login_required
def delete_snapshot_action(server_id, snap_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    conn = get_db_connection()
    row = conn.cursor().execute("SELECT s.vmid, h.ip, h.port, h.username, h.password FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    conn.close()
    if row and row[0]:
        esxi_manager.remove_snapshot(row[1], row[2], row[3], row[4], row[0], snap_id)
    return redirect(url_for("snapshots_page", server_id=server_id))


@app.route("/server/<int:server_id>/change_ip", methods=["GET", "POST"])
@perm_required("servers_manage")
def change_ip_page(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        primary_ip, netmask, gateway = request.form.get("primary_ip", "").strip(), request.form.get("netmask", "25").strip(), request.form.get("gateway", "").strip()
        ipv6, ipv6_gw, extra_ips = request.form.get("ipv6", "").strip(), request.form.get("ipv6_gateway", "").strip(), request.form.get("extra_ips", "").strip()
        srv_cred = c.execute("SELECT ip, username, password FROM servers WHERE id=?", (server_id,)).fetchone()
        old_ip = (srv_cred[0] or "").strip() if srv_cred else primary_ip
        if old_ip and primary_ip and old_ip != primary_ip:
            c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL, ip_status='free' WHERE ip_address=?", (old_ip,))
            c.execute("UPDATE ip_pool SET is_allocated=1, server_id=?, ip_status='allocated' WHERE ip_address=?", (server_id, primary_ip))
        c.execute("UPDATE servers SET ip=?, netmask=?, gateway=?, ipv6=?, ipv6_gateway=?, extra_ips=? WHERE id=?", (primary_ip, netmask, gateway, ipv6, ipv6_gw, extra_ips, server_id))
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        if request.form.get("apply_remote") == "1" and srv_cred:
            fb_u, fb_p = get_vm_fallback_creds()
            esxi_manager.apply_netplan_to_vm(old_ip, srv_cred[1], srv_cred[2], esxi_manager.generate_netplan_yaml(primary_ip, gateway, netmask, [x.strip() for x in re.split(r"[,\n]", extra_ips) if x.strip()], ipv6, ipv6_gw), new_primary_ip=primary_ip, fallback_user=fb_u, fallback_password=fb_p)
        return redirect(url_for("manage_servers"))
    row = c.execute("SELECT id, name, ip, netmask, gateway, ipv6, ipv6_gateway, extra_ips FROM servers WHERE id=?", (server_id,)).fetchone()
    if not row:
        conn.close()
        return "Server not found", 404
    free_ips = [{"id": r[0], "ip_address": r[1], "netmask": r[2], "gateway": r[3], "ipv6": r[4] or "", "ipv6_gateway": r[5] or ""} for r in c.execute("SELECT id, ip_address, netmask, gateway, ipv6, ipv6_gateway FROM ip_pool WHERE is_allocated=0 AND COALESCE(ip_status, 'free')='free'").fetchall()]
    conn.close()
    return render_template("change_ip.html", server={"id": row[0], "name": row[1], "ip": row[2], "netmask": row[3], "gateway": row[4], "ipv6": row[5], "ipv6_gateway": row[6], "extra_ips": row[7]}, free_ips=free_ips)


@app.route("/server/<int:server_id>/toggle_network", methods=["POST"])
@perm_required("servers_manage")
def toggle_network_action(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT s.vmid, s.is_suspended, h.ip, h.port, h.username, h.password FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    if row and row[0]:
        new_susp = not bool(row[1])
        esxi_manager.set_vnic_connection(row[2], row[3], row[4], row[5], row[0], connected=not new_susp)
        c.execute("UPDATE servers SET is_suspended=?, suspend_reason=? WHERE id=?", (1 if new_susp else 0, "manual" if new_susp else None, server_id))
        conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(request.referrer or url_for("manage_servers"))


@app.route("/server/<int:server_id>/recharge_traffic", methods=["POST"])
@login_required
def recharge_traffic_action(server_id):
    if not user_can_access_server(session["user_id"], session.get("role", "user"), server_id):
        return "Forbidden", 403
    add_amount = float(request.form.get("add_amount", 1000) or 1000)
    add_amount = add_amount if add_amount in (1000.0, 2000.0, 3000.0, 5000.0, 10000.0) else 1000.0
    cost_toman = int((add_amount / 1000.0) * get_effective_addon_tariffs()["tb_eff"])
    rc_coupon = (request.form.get("coupon_code") or "").strip().upper()
    pay_method, tracking_note = request.form.get("pay_method", "receipt").strip(), request.form.get("tracking_note", "").strip()
    conn = get_db_connection()
    c = conn.cursor()
    s_row = c.execute("SELECT name, COALESCE(billing_type, 'monthly') FROM servers WHERE id=?", (server_id,)).fetchone()
    if not s_row or s_row[1] == "hourly":
        conn.close()
        return redirect(url_for("dashboard", msg="سرورهای ساعتی محدودیت حجم ندارند."))
    is_admin = session.get("role") in ["admin", "owner"]
    if rc_coupon:
        ok_c, final_amt, _, msg_c = evaluate_coupon(c, rc_coupon, cost_toman, "traffic", consume=(is_admin or pay_method == "wallet"))
        if not ok_c:
            conn.close()
            return redirect(url_for("dashboard", err=msg_c))
        cost_toman = final_amt
    if is_admin or pay_method == "wallet":
        if not is_admin:
            c.execute("UPDATE users SET wallet_balance = wallet_balance - ? WHERE id=? AND COALESCE(wallet_balance, 0) >= ?", (cost_toman, session["user_id"], cost_toman))
            if c.rowcount == 0:
                conn.close()
                return redirect(url_for("wallet_page"))
        if not is_admin:
            record_wallet_transaction(c, session["user_id"], -int(cost_toman), "traffic_recharge", f"خرید +{add_amount:g} GiB ترافیک برای سرور {s_row[0]}", server_id=server_id)
        _execute_traffic_recharge(c, server_id, add_amount)
        conn.commit()
        conn.close()
        return redirect(request.referrer or url_for("dashboard"))
    ok_file, file_or_err = save_validated_receipt(request.files.get("receipt_file"), session["user_id"])
    if not ok_file:
        conn.close()
        return redirect(url_for("wallet_page"))
    title = f"شارژ ترافیک +{add_amount:g} GiB برای {s_row[0]}" + (f" [{rc_coupon}]" if rc_coupon else "")
    c.execute("INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, tracking_note, payload_json, status, created_at) VALUES (?, ?, 'recharge_traffic', ?, ?, ?, ?, ?, 'pending', ?)", (session["user_id"], session.get("username", "user"), title, cost_toman, file_or_err, tracking_note, json.dumps({"server_id": server_id, "add_amount": add_amount, "coupon_code": rc_coupon}), datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")))
    req_id = c.lastrowid
    conn.commit()
    conn.close()
    notify_admin_new_receipt(req_id, session.get("username", "user"), title, cost_toman, tracking_note, file_or_err)
    return redirect(url_for("dashboard"))


@app.route("/add_server", methods=["GET", "POST"])
@perm_required("servers_manage")
def add_server_page():
    if request.method == "POST":
        conn = get_db_connection()
        conn.cursor().execute("INSERT INTO servers (name, ip, username, password, traffic_limit, telegram_chat_id, active, traffic_usage, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)", (request.form.get("name", "").strip(), request.form.get("ip", "").strip(), request.form.get("username", "").strip(), request.form.get("password", ""), float(request.form.get("traffic_limit", 0) or 0), request.form.get("telegram_chat_id", "").strip(), datetime.datetime.utcnow().isoformat()))
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        return redirect(url_for("admin_dashboard"))
    return render_template("add_server.html")


@app.route("/add_user", methods=["GET", "POST"])
@perm_required("users_manage")
def add_user_page():
    error_msg = None
    if request.method == "POST":
        username, password = request.form.get("username", "").strip(), request.form.get("password", "").strip()
        role = request.form.get("role", "user").strip()
        allowed_roles = ("user", "support", "sales", "admin") if session.get("role") == "owner" else ("user", "support", "sales")
        role = role if role in allowed_roles else "user"
        perms = [p for p in request.form.getlist("perms") if p in ALL_MODULE_KEYS] if "has_perm_matrix" in request.form else list(ROLE_DEFAULT_PERMS.get(role, ROLE_DEFAULT_PERMS["user"]))
        if username and password and username.lower() != OWNER_USERNAME.lower():
            conn = get_db_connection()
            c = conn.cursor()
            if c.execute("SELECT id FROM users WHERE LOWER(username)=LOWER(?)", (username,)).fetchone():
                conn.close()
                error_msg = "نام کاربری تکراری است."
            else:
                c.execute("INSERT INTO users (username, password, role, telegram_chat_id, active, wallet_balance, permissions) VALUES (?, ?, ?, ?, 1, ?, ?)", (username, generate_password_hash(password), role, request.form.get("telegram_chat_id", "").strip(), int(request.form.get("wallet_balance", 0) or 0), json.dumps(perms)))
                conn.commit()
                conn.close()
                return redirect(url_for("manage_users"))
    return render_template("add_user.html", panel_modules=PANEL_MODULES, role_presets_json=json.dumps(ROLE_DEFAULT_PERMS), error_msg=error_msg)


@app.route("/assign_server", methods=["GET", "POST"])
@perm_required("assign_server")
def assign_server_page():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST":
        if request.form.get("user_id") and request.form.get("server_id"):
            c.execute("INSERT OR IGNORE INTO user_servers (user_id, server_id) VALUES (?, ?)", (request.form["user_id"], request.form["server_id"]))
            conn.commit()
            invalidate_servers_cache()
        conn.close()
        return redirect(url_for("assign_server_page"))
    users = c.execute("SELECT id, username FROM users WHERE active=1 AND role != 'owner'").fetchall()
    servers = c.execute("SELECT id, name, ip FROM servers WHERE active=1 ORDER BY name ASC").fetchall()
    assignments = c.execute("SELECT us.user_id, u.username, us.server_id, s.name, s.ip FROM user_servers us JOIN users u ON us.user_id = u.id JOIN servers s ON us.server_id = s.id ORDER BY u.username ASC").fetchall()
    conn.close()
    return render_template("assign_server.html", users=users, servers=servers, assignments=assignments)


@app.route("/unassign_server/<int:user_id>/<int:server_id>", methods=["POST"])
@perm_required("assign_server")
def unassign_server(user_id, server_id):
    conn = get_db_connection()
    conn.cursor().execute("DELETE FROM user_servers WHERE user_id=? AND server_id=?", (user_id, server_id))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("assign_server_page"))


@app.route("/delete_server/<int:server_id>", methods=["POST"])
@perm_required("servers_manage")
def delete_server(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE ip_pool SET is_allocated=0, server_id=NULL WHERE server_id=?", (server_id,))
    for tbl in ("user_servers", "traffic_samples", "events"):
        c.execute(f"DELETE FROM {tbl} WHERE server_id=?", (server_id,))
    c.execute("DELETE FROM servers WHERE id=?", (server_id,))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("manage_servers"))


@app.route("/manage_servers", methods=["GET", "POST"])
@perm_required("servers_manage")
def manage_servers():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST" and "edit_server_id" in request.form:
        sid = request.form["edit_server_id"]
        bt_row = c.execute("SELECT COALESCE(billing_type, 'monthly') FROM servers WHERE id=?", (sid,)).fetchone()
        t_lim = 0.0 if (bt_row and bt_row[0] == "hourly") else float(request.form.get("traffic_limit", 0) or 0)
        pw = request.form.get("password", "").strip()
        if pw:
            c.execute("UPDATE servers SET name=?, ip=?, username=?, password=?, traffic_limit=?, telegram_chat_id=? WHERE id=?", (request.form.get("name", "").strip(), request.form.get("ip", "").strip(), request.form.get("username", "").strip(), pw, t_lim, request.form.get("telegram_chat_id", "").strip(), sid))
        else:
            c.execute("UPDATE servers SET name=?, ip=?, username=?, traffic_limit=?, telegram_chat_id=? WHERE id=?", (request.form.get("name", "").strip(), request.form.get("ip", "").strip(), request.form.get("username", "").strip(), t_lim, request.form.get("telegram_chat_id", "").strip(), sid))
        tu_raw = (request.form.get("traffic_usage") or "").strip()
        if tu_raw != "":
            try:
                nu = max(0.0, float(tu_raw))
                c.execute("UPDATE servers SET traffic_usage=?, last_billed_traffic_gib=?, updated_at=? WHERE id=?", (nu, nu, datetime.datetime.utcnow().isoformat(), sid))
            except ValueError:
                pass
        conn.commit()
        conn.close()
        invalidate_servers_cache()
        return redirect(url_for("manage_servers"))
    servers = c.execute("SELECT id, name, ip, username, password, traffic_limit, telegram_chat_id, active, traffic_usage, reset_date, esxi_host_id, vmid, is_suspended, gateway, netmask, ipv6, extra_ips, COALESCE(billing_type, 'monthly'), COALESCE(suspend_reason, '') FROM servers ORDER BY name ASC").fetchall()
    conn.close()
    return render_template("manage_servers.html", servers=servers)


@app.route("/admin/resync_esxi_traffic", methods=["POST"])
@admin_required
def admin_resync_esxi_traffic():
    conn = get_db_connection()
    c = conn.cursor()
    now_iso = datetime.datetime.utcnow().isoformat()
    c.execute("UPDATE servers SET traffic_usage=0, last_esxi_rx_bytes=0, last_esxi_tx_bytes=0, last_billed_traffic_gib=0, reset_date=?, updated_at=?", (datetime.datetime.now().strftime("%Y-%m"), now_iso))
    c.execute("DELETE FROM traffic_samples")
    synced = 0
    for sid, vname, sname, e_ip, e_port, e_u, e_p in c.execute("SELECT s.id, s.vm_name, s.name, h.ip, h.port, h.username, h.password FROM servers s JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.active=1").fetchall():
        ok, dl_b, ul_b, _ = esxi_manager.get_vm_network_stats_on_esxi(e_ip, e_port, e_u, e_p, vname or sname)
        if ok:
            c.execute("UPDATE servers SET last_esxi_rx_bytes=?, last_esxi_tx_bytes=?, updated_at=? WHERE id=?", (dl_b, ul_b, now_iso, sid))
            synced += 1
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(url_for("manage_servers", resync_ok=synced))


@app.route("/servers/<int:server_id>/traffic_usage", methods=["POST"])
@perm_required("servers_manage")
def update_server_traffic_usage(server_id):
    try:
        nu = max(0.0, float((request.form.get("traffic_usage") or "").strip()))
    except (TypeError, ValueError):
        return redirect(request.referrer or url_for("manage_servers"))
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE servers SET traffic_usage=?, last_billed_traffic_gib=?, updated_at=? WHERE id=?", (nu, nu, datetime.datetime.utcnow().isoformat(), server_id))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(request.referrer or url_for("manage_servers"))


@app.route("/servers/<int:server_id>/limit", methods=["POST"])
@owner_required
def update_server_limit(server_id):
    try:
        nl = max(0.0, float(request.form.get("traffic_limit", "").strip()))
    except (TypeError, ValueError):
        return redirect(request.referrer or url_for("manage_servers"))
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT s.traffic_usage, s.is_suspended, COALESCE(s.suspend_reason, ''), COALESCE(s.billing_type, 'monthly'), s.vmid, h.ip, h.port, h.username, h.password FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    if row and row[3] == "hourly":
        c.execute("UPDATE servers SET traffic_limit=0 WHERE id=?", (server_id,))
    else:
        c.execute("UPDATE servers SET traffic_limit=? WHERE id=?", (nl, server_id))
        if row and row[1] and row[2] in ("", "traffic") and nl > (row[0] or 0.0) and row[4] and row[5]:
            esxi_manager.set_vnic_connection(row[5], row[6], row[7], row[8], row[4], connected=True)
            c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL WHERE id=?", (server_id,))
    conn.commit()
    conn.close()
    invalidate_servers_cache()
    return redirect(request.referrer or url_for("manage_servers"))


@app.route("/reset_traffic/<int:server_id>", methods=["POST"])
@perm_required("servers_manage")
def reset_traffic(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT s.ip, s.username, s.password, s.vmid, s.is_suspended, COALESCE(s.suspend_reason, ''), COALESCE(s.billing_type, 'monthly'), h.ip, h.port, h.username, h.password, s.vm_name, s.name FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.id=?", (server_id,)).fetchone()
    if row:
        new_rx = new_tx = 0
        if row[7] and row[3]:
            ok_r, r_dl, r_ul, _ = esxi_manager.get_vm_network_stats_on_esxi(row[7], row[8], row[9], row[10], row[11] or row[12])
            if ok_r:
                new_rx, new_tx = r_dl, r_ul
        c.execute("UPDATE servers SET traffic_usage=0, last_billed_traffic_gib=0, last_esxi_rx_bytes=?, last_esxi_tx_bytes=?, reset_date=?, updated_at=? WHERE id=?", (new_rx, new_tx, datetime.datetime.now().strftime("%Y-%m"), datetime.datetime.utcnow().isoformat(), server_id))
        if row[6] != "hourly" and row[4] and row[5] in ("", "traffic") and row[3] and row[7]:
            esxi_manager.set_vnic_connection(row[7], row[8], row[9], row[10], row[3], connected=True)
            c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL WHERE id=?", (server_id,))
        conn.commit()
        invalidate_servers_cache()
    conn.close()
    return redirect(url_for("manage_servers"))


@app.route("/manage_users", methods=["GET", "POST"])
@perm_required("users_manage")
def manage_users():
    conn = get_db_connection()
    c = conn.cursor()
    if request.method == "POST" and "pwreset_req_id" in request.form:
        pr_id, pr_act = int(request.form.get("pwreset_req_id", 0) or 0), request.form.get("pwreset_action", "").strip()
        conn.close()
        if pr_id > 0 and pr_act in ("approve", "reject"):
            decide_password_reset_request(pr_id, pr_act, f"پنل وب ({session.get('username', 'admin')})")
        return redirect(url_for("manage_users"))
    if request.method == "POST" and "edit_user_id" in request.form:
        uid = int(request.form["edit_user_id"])
        username, password = request.form.get("username", "").strip(), request.form.get("password", "").strip()
        role = request.form.get("role", "user").strip()
        is_owner = session.get("role") == "owner"
        role = role if role in (("user", "support", "sales", "admin") if is_owner else ("user", "support", "sales")) else "user"
        wallet_balance = int(request.form.get("wallet_balance", 0) or 0)
        perms = [p for p in request.form.getlist("perms") if p in ALL_MODULE_KEYS] if "has_perm_matrix" in request.form else list(ROLE_DEFAULT_PERMS.get(role, ROLE_DEFAULT_PERMS["user"]))
        target_u = c.execute("SELECT username, role, COALESCE(wallet_balance, 0) FROM users WHERE id=?", (uid,)).fetchone()
        if target_u and target_u[0].lower() != OWNER_USERNAME.lower() and target_u[1] != "owner" and (is_owner or target_u[1] != "admin"):
            old_wbal = int(target_u[2] or 0)
            if password:
                c.execute("UPDATE users SET username=?, password=?, role=?, telegram_chat_id=?, wallet_balance=?, permissions=?, last_low_wallet_ticket_at=CASE WHEN ?>? THEN NULL ELSE last_low_wallet_ticket_at END WHERE id=?", (username, generate_password_hash(password), role, request.form.get("telegram_chat_id", "").strip(), wallet_balance, json.dumps(perms), wallet_balance, old_wbal, uid))
            else:
                c.execute("UPDATE users SET username=?, role=?, telegram_chat_id=?, wallet_balance=?, permissions=?, last_low_wallet_ticket_at=CASE WHEN ?>? THEN NULL ELSE last_low_wallet_ticket_at END WHERE id=?", (username, role, request.form.get("telegram_chat_id", "").strip(), wallet_balance, json.dumps(perms), wallet_balance, old_wbal, uid))
            if wallet_balance != old_wbal:
                record_wallet_transaction(c, uid, wallet_balance - old_wbal, "admin_adjust", f"تغییر دستی موجودی توسط مدیر ({session.get('username', 'admin')})", balance_after=wallet_balance)
            sync_user_servers_by_wallet(uid, c=c)
            conn.commit()
        conn.close()
        return redirect(url_for("manage_users"))
    raw_users = c.execute("SELECT id, username, role, telegram_chat_id, active, COALESCE(wallet_balance, 0), permissions FROM users WHERE role != 'owner' ORDER BY id ASC").fetchall()
    pending_pw = c.execute("SELECT id, username, contact_info, request_ip, tracking_code, created_at FROM password_reset_requests WHERE status='pending' ORDER BY id DESC").fetchall()
    conn.close()
    users = [(r[0], r[1], r[2], r[3], r[4], r[5], get_user_permissions_set(r[0], r[2])) for r in raw_users]
    return render_template("manage_users.html", users=users, pending_pw_resets=pending_pw, panel_modules=PANEL_MODULES, role_presets_json=json.dumps(ROLE_DEFAULT_PERMS))


@app.route("/toggle_server/<int:server_id>", methods=["POST"])
@perm_required("servers_manage")
def toggle_server(server_id):
    conn = get_db_connection()
    c = conn.cursor()
    row = c.execute("SELECT active, vmid, esxi_host_id FROM servers WHERE id=?", (server_id,)).fetchone()
    if row:
        ns = 0 if row[0] == 1 else 1
        c.execute("UPDATE servers SET active=? WHERE id=?", (ns, server_id))
        conn.commit()
        if row[1] and row[2]:
            h = c.execute("SELECT ip, port, username, password FROM esxi_hosts WHERE id=?", (row[2],)).fetchone()
            if h:
                esxi_manager.power_vm(h[0], h[1], h[2], h[3], row[1], "on" if ns == 1 else "off")
        invalidate_servers_cache()
    conn.close()
    return redirect(url_for("manage_servers"))


@app.route("/delete_user/<int:user_id>", methods=["POST"])
@perm_required("users_manage")
def delete_user(user_id):
    conn = get_db_connection()
    c = conn.cursor()
    u = c.execute("SELECT username, role FROM users WHERE id=?", (user_id,)).fetchone()
    if u and u[0].lower() != OWNER_USERNAME.lower() and u[1] != "owner":
        c.execute("DELETE FROM users WHERE id=?", (user_id,))
        c.execute("DELETE FROM user_servers WHERE user_id=?", (user_id,))
        conn.commit()
        invalidate_servers_cache()
    conn.close()
    return redirect(url_for("manage_users"))


@app.route("/toggle_user/<int:user_id>", methods=["POST"])
@perm_required("users_manage")
def toggle_user(user_id):
    conn = get_db_connection()
    c = conn.cursor()
    u = c.execute("SELECT active, username, role FROM users WHERE id=?", (user_id,)).fetchone()
    if u and u[1].lower() != OWNER_USERNAME.lower() and u[2] != "owner":
        c.execute("UPDATE users SET active=? WHERE id=?", (0 if u[0] == 1 else 1, user_id))
        conn.commit()
    conn.close()
    return redirect(url_for("manage_users"))


@app.route("/live/<int:server_id>")
@login_required
def live_port(server_id):
    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return "Forbidden", 403
    conn = get_db_connection()
    ok = conn.cursor().execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone()
    conn.close()
    return render_template("live_port.html", server_id=server_id) if ok else ("Server not found", 404)


@app.route("/server/<int:server_id>")
@login_required
def server_detail(server_id):
    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return "Forbidden", 403
    conn = get_db_connection()
    row = conn.cursor().execute("SELECT id, name, ip, traffic_limit, traffic_usage, active, COALESCE(billing_type, 'monthly') FROM servers WHERE id=?", (server_id,)).fetchone()
    conn.close()
    if not row:
        return "Server not found", 404
    return render_template("server.html", server={"id": row[0], "name": row[1], "ip": row[2], "traffic_limit": row[3] or 0.0, "traffic_usage": row[4] or 0.0, "active": bool(row[5]), "billing_type": row[6]})


@app.route("/api/servers")
@login_required
def api_servers():
    conn = get_db_connection()
    c = conn.cursor()
    if session.get("role") in ["admin", "owner"]:
        rows = c.execute("SELECT id, name, ip, traffic_usage, traffic_limit, active, updated_at, COALESCE(billing_type, 'monthly'), COALESCE(is_suspended, 0) FROM servers ORDER BY name ASC").fetchall()
    else:
        rows = c.execute("SELECT s.id, s.name, s.ip, s.traffic_usage, s.traffic_limit, s.active, s.updated_at, COALESCE(s.billing_type, 'monthly'), COALESCE(s.is_suspended, 0) FROM servers s JOIN user_servers us ON s.id = us.server_id WHERE us.user_id=? ORDER BY s.name ASC", (session["user_id"],)).fetchall()
    conn.close()
    return jsonify([{"id": r[0], "name": r[1], "ip": r[2], "usage": r[3] or 0.0, "limit": 0.0 if r[7] == "hourly" else (r[4] or 0.0), "active": bool(r[5]), "updated_at": r[6], "billing_type": r[7], "is_suspended": bool(r[8])} for r in rows])


@app.route("/api/server/<int:server_id>/series")
@login_required
def api_server_series(server_id):
    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return jsonify({"error": "Forbidden"}), 403
    rng = (request.args.get("range") or "").strip().lower()
    conn = get_db_connection()
    c = conn.cursor()
    if rng in ("24h", "7d", "30d"):
        hours_map = {"24h": 24, "7d": 168, "30d": 720}
        cutoff_iso = (datetime.datetime.utcnow() - datetime.timedelta(hours=hours_map[rng])).isoformat()
        rows = c.execute(
            "SELECT created_at, usage_gib FROM traffic_samples WHERE server_id=? AND created_at>=? ORDER BY id ASC",
            (server_id, cutoff_iso),
        ).fetchall()
        # Downsample cleanly to <= 120 points for crisp charting
        if len(rows) > 120:
            step = max(1, len(rows) // 120)
            rows = rows[::step] + ([rows[-1]] if rows[-1] != rows[::step][-1] else [])
        delta_gib = 0.0
        for i in range(1, len(rows)):
            d = float(rows[i][1] or 0.0) - float(rows[i - 1][1] or 0.0)
            if d > 0:
                delta_gib += d
        days_div = hours_map[rng] / 24.0
        conn.close()
        return jsonify({
            "range": rng,
            "points": [{"t": r[0], "traffic_gb": round(float(r[1] or 0.0), 4)} for r in rows],
            "delta_gib": round(delta_gib, 3),
            "avg_gib_per_day": round(delta_gib / days_div, 2) if days_div > 0 else 0.0,
            "sample_count": len(rows),
        })
    rows = list(reversed(c.execute("SELECT created_at, usage_gib FROM traffic_samples WHERE server_id=? ORDER BY id DESC LIMIT ?", (server_id, min(int(request.args.get("limit", 3600)), 10000))).fetchall()))
    conn.close()
    return jsonify([{"t": r[0], "traffic_gb": r[1]} for r in rows])


@app.route("/events")
@perm_required("events_view")
def events_page():
    conn = get_db_connection()
    rows = [{"created_at": r[0], "level": r[1], "message": r[2]} for r in conn.cursor().execute("SELECT created_at, level, message FROM events ORDER BY id DESC LIMIT 200").fetchall()]
    conn.close()
    return render_template("events.html", events=rows)


@app.route("/monitor/<int:server_id>")
@login_required
def monitor_server(server_id):
    if not user_can_access_server(session["user_id"], session["role"], server_id):
        return jsonify({"error": "Forbidden"}), 403
    conn = get_db_connection()
    server = conn.cursor().execute("SELECT ip, username, password, traffic_limit, COALESCE(traffic_usage, 0), COALESCE(billing_type, 'monthly') FROM servers WHERE id=?", (server_id,)).fetchone()
    conn.close()
    if not server:
        return jsonify({"error": "Server not found"}), 404
    ip, username, password, t_lim, db_usage, btype = server
    eff_lim = 0.0 if btype == "hourly" else float(t_lim or 0.0)
    try:
        fb_u, fb_p = get_vm_fallback_creds()
        ssh, _, _ = esxi_manager.connect_vm_with_fallback(ip, port=22, user=username, password=password, timeout=10, fallback_user=fb_u, fallback_password=fb_p)
        nic = detect_iface(ssh)
        _, stdout, _ = ssh.exec_command(f"nproc; awk '/^cpu /{{u=$2+$4; t=$2+$4+$5; printf \"%.1f\\n\", (t>0?(u*100)/t:0)}}' /proc/stat; free -m | awk '/Mem:/ {{print $2}}'; free -m | awk '/Mem:/ {{printf \"%.1f\\n\", ($2>0?($3*100)/$2:0)}}'; R1=$(cat /sys/class/net/{nic}/statistics/rx_bytes 2>/dev/null || echo 0); T1=$(cat /sys/class/net/{nic}/statistics/tx_bytes 2>/dev/null || echo 0); sleep 1; R2=$(cat /sys/class/net/{nic}/statistics/rx_bytes 2>/dev/null || echo 0); T2=$(cat /sys/class/net/{nic}/statistics/tx_bytes 2>/dev/null || echo 0); awk -v r1=$R1 -v r2=$R2 'BEGIN{{printf \"%.2f\\n\", ((r2-r1)*8)/1000000}}'; awk -v t1=$T1 -v t2=$T2 'BEGIN{{printf \"%.2f\\n\", ((t2-t1)*8)/1000000}}'; df -BG / | awk 'NR==2 {{gsub(\"G\",\"\",$2); print $2}}'")
        out = stdout.read().decode().strip().split("\n")
        ssh.close()
        sf = lambda i: float(out[i].strip().rstrip("G")) if len(out) > i and out[i].strip() else 0.0
        dl, ul = sf(4), sf(5)
        pr = subprocess.run(["ping", "-c", "1", "-W", "2", ip], capture_output=True, text=True)
        pt = float(pr.stdout.split("time=")[1].split()[0]) if "time=" in pr.stdout else 0.0
        return jsonify({"total_cpu": int(sf(0)), "cpu_usage": sf(1), "total_ram": int(sf(2)), "ram_usage": sf(3), "download": dl, "upload": ul, "total_network": dl + ul, "total_disk": sf(6), "disk_read": 0.0, "disk_write": 0.0, "traffic_limit": eff_lim, "traffic_usage": float(db_usage or 0.0), "traffic_remaining": round(max(0.0, eff_lim - float(db_usage or 0.0)), 2) if eff_lim > 0 else None, "billing_type": btype, "ping_time": pt, "server_status": "active"})
    except Exception as e:
        return jsonify({"error": esxi_manager.redact_secrets(e, [password or ""]), "server_status": "offline"}), 200


@app.route("/generate_license", methods=["GET", "POST"])
@owner_required
def generate_license():
    conn = get_db_connection()
    c = conn.cursor()
    license_key = days_valid = expiry_date = None
    if request.method == "POST":
        days_valid = max(1, int(request.form.get("days_valid") or request.form.get("days") or 30))
        rc = "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=16))
        license_key = f"CC-{rc[:4]}-{rc[4:8]}-{rc[8:12]}-{rc[12:16]}"
        expiry_date = (datetime.datetime.now() + datetime.timedelta(days=days_valid)).strftime("%Y-%m-%d")
        c.execute("INSERT INTO licenses (license_key, expiry_date, trial_active) VALUES (?, ?, 0)", (license_key, expiry_date))
        conn.commit()
    all_lic = [{"id": r[0], "license_key": r[1], "expiry_date": r[2], "is_trial": bool(r[3])} for r in c.execute("SELECT id, license_key, expiry_date, trial_active FROM licenses ORDER BY id DESC LIMIT 30").fetchall()]
    conn.close()
    return render_template("generate_license.html", license_key=license_key, days_valid=days_valid, expiry_date=expiry_date, all_licenses=all_lic)


@app.route("/register_license", methods=["GET", "POST"])
@login_required
def register_license():
    if session.get("role") not in ["admin", "owner"]:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        lk = request.form.get("license_key", "").strip()
        conn = get_db_connection()
        res = conn.cursor().execute("SELECT license_key, expiry_date, trial_active FROM licenses WHERE license_key=?", (lk,)).fetchone()
        conn.close()
        if res and res[1] > time.strftime("%Y-%m-%d"):
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump({"license_key": lk, "register_date": datetime.datetime.now().strftime("%Y-%m-%d"), "expiry_date": res[1], "is_trial": res[2] == 1}, f)
            return redirect(url_for("license_result", license_key=lk, valid="True"))
        return redirect(url_for("license_result", license_key=lk, valid="False"))
    return render_template("register_license.html")


@app.route("/license_result/<license_key>/")
@app.route("/license_result/<license_key>/<valid>")
@login_required
def license_result(license_key, valid=None):
    tl, is_trial = get_remaining_time()
    return render_template("license_result.html", license_key=license_key, valid=str(request.args.get("valid", "False") if valid is None else valid).lower() == "true", time_left=tl, days_left=tl["days"], is_trial=is_trial)


ADMIN_REJECT_WAIT = {}


def send_telegram_alert(chat_id: str | int, text: str):
    if chat_id and str(chat_id) != "YOUR_CHAT_ID":
        tg_api_request("sendMessage", data={"chat_id": str(chat_id), "text": text, "parse_mode": "Markdown"})


def _handle_tg_update(upd: dict):
    cfg = get_system_settings()
    admin_chat = (cfg.get("admin_chat_id") or "").strip()
    support_group = (cfg.get("support_group_chat_id") or "").strip()

    if "callback_query" in upd:
        cq = upd["callback_query"]
        cq_id = cq.get("id")
        data = cq.get("data", "")
        msg = cq.get("message", {})
        chat_id = str(msg.get("chat", {}).get("id", ""))
        mid = msg.get("message_id")
        from_user = cq.get("from") or {}
        sender_id = str(from_user.get("id", ""))
        actor_name = (
            f"{from_user.get('first_name', '')} {from_user.get('last_name', '')}".strip()
            or from_user.get("username")
            or "پشتیبانی تلگرام"
        )

        # Inline button: Close Ticket (#ID) from Support Group or Admin Chat
        if data.startswith("ticket_close:"):
            allowed = False
            if admin_chat and (chat_id == admin_chat or sender_id == admin_chat):
                allowed = True
            elif support_group and chat_id == support_group:
                allowed = True
            elif sender_id and chat_id:
                st_m = (tg_api_request("getChatMember", data={"chat_id": chat_id, "user_id": sender_id}).get("result") or {}).get("status", "")
                if st_m in ("creator", "administrator"):
                    allowed = True
            if not allowed:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ دسترسی مجاز نیست.", "show_alert": True})
                return
            try:
                tid = int(data.split(":", 1)[1])
            except ValueError:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "شناسه تیکت نامعتبر است.", "show_alert": True})
                return
            ok_cl, cl_msg = close_ticket_from_telegram(tid, actor_name=actor_name)
            if mid and chat_id:
                orig_text = msg.get("text") or ""
                status_footer = f"\n\n✅ <b>بسته شد توسط {html.escape(actor_name)}</b>" if ok_cl else f"\n\nℹ️ <b>{html.escape(cl_msg)}</b>"
                if orig_text:
                    tg_api_request(
                        "editMessageText",
                        data={
                            "chat_id": chat_id,
                            "message_id": mid,
                            "text": html.escape(orig_text) + status_footer,
                            "parse_mode": "HTML",
                            "reply_markup": json.dumps({"inline_keyboard": []}),
                        },
                    )
                else:
                    tg_api_request(
                        "editMessageReplyMarkup",
                        data={"chat_id": chat_id, "message_id": mid, "reply_markup": json.dumps({"inline_keyboard": []})},
                    )
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": cl_msg[:190], "show_alert": True})
            return

        if data.startswith(("pwreset_approve:", "pwreset_reject:")):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            act, rid = data.split(":", 1)
            _, pr_msg = decide_password_reset_request(int(rid), "approve" if act == "pwreset_approve" else "reject", "ربات تلگرام مدیر")
            if mid:
                tg_api_request("editMessageReplyMarkup", data={"chat_id": chat_id, "message_id": mid, "reply_markup": json.dumps({"inline_keyboard": []})})
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": pr_msg[:190], "show_alert": True})
            send_telegram_alert(chat_id, pr_msg)
            return

        if data.startswith(("kyc_ban:", "kyc_unban:", "kyc_verify:")):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            action_part, uid_part = data.split(":", 1)
            target_uid = int(uid_part)
            if action_part == "kyc_ban":
                ok_res, res_msg = ban_or_unban_user(target_uid, ban=True, reason="مسدودشده در بررسی احراز هویت", actor="ربات تلگرام")
                if ok_res and mid:
                    tg_api_request("editMessageReplyMarkup", data={"chat_id": chat_id, "message_id": mid, "reply_markup": json.dumps({"inline_keyboard": [[{"text": "✅ رفع بن کاربر", "callback_data": f"kyc_unban:{target_uid}"}]]})})
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": res_msg[:190], "show_alert": True})
                return
            if action_part == "kyc_unban":
                ok_res, res_msg = ban_or_unban_user(target_uid, ban=False, actor="ربات تلگرام")
                if ok_res and mid:
                    tg_api_request("editMessageReplyMarkup", data={"chat_id": chat_id, "message_id": mid, "reply_markup": json.dumps({"inline_keyboard": [[{"text": "🚫 بن کردن کاربر", "callback_data": f"kyc_ban:{target_uid}"}]]})})
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": res_msg[:190], "show_alert": True})
                return
            conn = get_db_connection()
            conn.cursor().execute("UPDATE users SET kyc_status='verified', kyc_reject_reason=NULL WHERE id=?", (target_uid,))
            conn.commit()
            conn.close()
            if mid:
                tg_api_request("editMessageReplyMarkup", data={"chat_id": chat_id, "message_id": mid, "reply_markup": json.dumps({"inline_keyboard": [[{"text": "🚫 بن کردن کاربر", "callback_data": f"kyc_ban:{target_uid}"}]]})})
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": f"✅ احراز هویت کاربر #{target_uid} تایید شد.", "show_alert": True})
            return

        if data.startswith("pay_approve:"):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            _, rmsg = decide_payment_request(int(data.split(":")[1]), "approve", "ربات تلگرام")
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": rmsg[:190], "show_alert": True})
            return

        if data.startswith("pay_reject:"):
            if admin_chat and chat_id != admin_chat:
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⛔ فقط مدیر مجاز است.", "show_alert": True})
                return
            req_id = int(data.split(":")[1])
            conn = get_db_connection()
            r_st = conn.cursor().execute("SELECT status FROM payment_requests WHERE id=?", (req_id,)).fetchone()
            conn.close()
            if not r_st or r_st[0] != "pending":
                tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "⚠️ این درخواست قبلاً بسته شده است.", "show_alert": True})
                return
            ADMIN_REJECT_WAIT[chat_id] = req_id
            tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id, "text": "لطفاً علت رد را بنویسید."})
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": f"📝 لطفاً علت رد درخواست شماره #{req_id} را ارسال کنید (/cancel برای انصراف):"})
            return

        tg_api_request("answerCallbackQuery", data={"callback_query_id": cq_id})
        if data.startswith("list_servers"):
            conn = get_db_connection()
            c = conn.cursor()
            if admin_chat and chat_id == admin_chat:
                rows = c.execute("SELECT id, ip, name, is_suspended, traffic_usage, traffic_limit, COALESCE(billing_type, 'monthly') FROM servers WHERE active=1 ORDER BY id DESC LIMIT 15").fetchall()
            else:
                rows = c.execute(
                    "SELECT s.id, s.ip, s.name, s.is_suspended, s.traffic_usage, s.traffic_limit, COALESCE(s.billing_type, 'monthly') FROM servers s "
                    "JOIN user_servers us ON s.id = us.server_id JOIN users u ON us.user_id = u.id "
                    "WHERE u.telegram_chat_id=? AND s.active=1 ORDER BY s.id DESC LIMIT 15",
                    (chat_id,),
                ).fetchall()
            conn.close()
            if not rows:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "text": "⚠️ هیچ سروری برای حساب شما ثبت نشده است."})
                return
            lines = ["🖥️ <b>لیست سرورهای فعال:</b>\n"]
            for r in rows:
                st_lbl = "🔴 مسدود" if r[3] else "🟢 آنلاین"
                lim_s = "نامحدود" if r[6] == "hourly" else f"{r[5] or 0:g} GiB"
                lines.append(f"• <b>{html.escape(str(r[2]))}</b> (<code>{html.escape(str(r[1]))}</code>) — {st_lbl} | مصرف: <code>{(r[4] or 0):.1f} / {lim_s}</code>")
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": "\n".join(lines), "parse_mode": "HTML"})
        return

    if "message" in upd:
        msg = upd["message"]
        chat_id = str(msg.get("chat", {}).get("id", ""))
        text = (msg.get("text") or "").strip()
        if not text:
            return

        if text.startswith(("/set-pogroup", "/set_pogroup")):
            if msg.get("chat", {}).get("type", "") not in ("group", "supergroup"):
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": "⚠️ این دستور را داخل گروه پشتیبانی ارسال کنید."})
                return
            sender_id = msg.get("from", {}).get("id")
            is_grp_admin = bool(admin_chat and str(sender_id) == str(admin_chat))
            if not is_grp_admin and sender_id:
                is_grp_admin = (tg_api_request("getChatMember", data={"chat_id": chat_id, "user_id": sender_id}).get("result") or {}).get("status", "") in ("creator", "administrator")
            if not is_grp_admin:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": "⛔ فقط مدیر گروه مجاز به ثبت گروه پشتیبانی است."})
                return
            set_system_setting("support_group_chat_id", chat_id)
            tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": f"✅ این گروه با شناسه <code>{html.escape(chat_id)}</code> به عنوان گروه پشتیبانی چت آنلاین و هشدار تیکت‌های باز ثبت شد.", "parse_mode": "HTML"})
            return

        if text.startswith("/chatid"):
            tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": f"🆔 شناسه عددی این چت: <code>{html.escape(chat_id)}</code>", "parse_mode": "HTML"})
            return

        reply_to = msg.get("reply_to_message")
        # /ban command via Reply to Live Chat message
        if reply_to and not msg.get("from", {}).get("is_bot", False) and re.match(r"^/ban(?:@\w+)?(?:\s|$)", text):
            sender_id = msg.get("from", {}).get("id")
            is_adm_ok = bool(admin_chat and str(sender_id) == str(admin_chat))
            if not is_adm_ok and sender_id:
                is_adm_ok = (tg_api_request("getChatMember", data={"chat_id": chat_id, "user_id": sender_id}).get("result") or {}).get("status", "") in ("creator", "administrator")
            if not is_adm_ok:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": "⛔ دسترسی غیرمجاز."})
                return
            replied_tg_id = reply_to.get("message_id")
            replied_text = reply_to.get("text") or reply_to.get("caption") or ""
            sess_id = None
            target_ip = ""
            conn = get_db_connection()
            c = conn.cursor()
            if replied_tg_id:
                r_row = c.execute("SELECT session_id FROM live_chat_messages WHERE tg_message_id=? LIMIT 1", (int(replied_tg_id),)).fetchone()
                if r_row:
                    sess_id = r_row[0]
            if not sess_id:
                m_chat = re.search(r"\[#CHAT-(\d+)\]", replied_text)
                if m_chat:
                    sess_id = int(m_chat.group(1))
            if sess_id:
                ip_row = c.execute("SELECT visitor_ip FROM live_chat_sessions WHERE id=? LIMIT 1", (sess_id,)).fetchone()
                if ip_row and ip_row[0]:
                    target_ip = str(ip_row[0]).strip()
            conn.close()
            if not target_ip:
                m_ip = re.search(r"IP:\s*([0-9a-fA-F:\.]+)", replied_text)
                if m_ip:
                    target_ip = m_ip.group(1).strip()
            if not target_ip:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": "⚠️ آدرس IP برای مسدودسازی یافت نشد."})
                return
            adm_name = f"{msg.get('from', {}).get('first_name', '')} {msg.get('from', {}).get('last_name', '')}".strip() or "Telegram Admin"
            ok_ban, ban_msg = ban_ip_on_server(target_ip, reason=re.sub(r"^/ban(?:@\w+)?\s*", "", text) or f"مسدودشده از چت #CHAT-{sess_id or '?'}", banned_by=adm_name)
            tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": f"{'🚫' if ok_ban else '⚠️'} {ban_msg}"})
            return

        if not msg.get("from", {}).get("is_bot", False) and re.match(r"^/unban(?:@\w+)?\s+", text):
            sender_id = msg.get("from", {}).get("id")
            is_adm_ok = bool(admin_chat and str(sender_id) == str(admin_chat))
            if not is_adm_ok and sender_id:
                is_adm_ok = (tg_api_request("getChatMember", data={"chat_id": chat_id, "user_id": sender_id}).get("result") or {}).get("status", "") in ("creator", "administrator")
            if not is_adm_ok:
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": "⛔ دسترسی غیرمجاز."})
                return
            ok_ub, ub_msg = unban_ip_on_server(re.sub(r"^/unban(?:@\w+)?\s+", "", text).split()[0])
            tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": f"{'✅' if ok_ub else '⚠️'} {ub_msg}"})
            return

        # Support Group Reply -> Deliver directly to Web Live Chat visitor!
        if reply_to and not msg.get("from", {}).get("is_bot", False) and not text.startswith("/"):
            replied_tg_id = reply_to.get("message_id")
            sess_id = None
            conn = get_db_connection()
            c = conn.cursor()
            if replied_tg_id:
                r_row = c.execute("SELECT session_id FROM live_chat_messages WHERE tg_message_id=? LIMIT 1", (int(replied_tg_id),)).fetchone()
                if r_row:
                    sess_id = r_row[0]
            if not sess_id:
                m_chat = re.search(r"\[#CHAT-(\d+)\]", reply_to.get("text") or reply_to.get("caption") or "")
                if m_chat:
                    sess_id = int(m_chat.group(1))
            if sess_id:
                adm_name = f"{msg.get('from', {}).get('first_name', '')} {msg.get('from', {}).get('last_name', '')}".strip() or "پشتیبانی آیرون کور کلود"
                now_iso = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
                c.execute(
                    "INSERT INTO live_chat_messages (session_id, sender, sender_name, message_text, tg_message_id, created_at) VALUES (?, 'admin', ?, ?, ?, ?)",
                    (sess_id, adm_name, text, msg.get("message_id"), now_iso),
                )
                c.execute("UPDATE live_chat_sessions SET updated_at=? WHERE id=?", (now_iso, sess_id))
                conn.commit()
                conn.close()
                tg_api_request("sendMessage", data={"chat_id": chat_id, "reply_to_message_id": msg.get("message_id"), "text": f"✅ پاسخ شما در چت آنلاین سایت برای مشتری (#CHAT-{sess_id}) ارسال شد."})
                return
            conn.close()

        if text == "/cancel" and chat_id in ADMIN_REJECT_WAIT:
            ADMIN_REJECT_WAIT.pop(chat_id, None)
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": "✅ عملیات رد درخواست لغو شد."})
            return

        if chat_id in ADMIN_REJECT_WAIT and not text.startswith("/"):
            req_id = ADMIN_REJECT_WAIT.pop(chat_id)
            ok, rmsg = decide_payment_request(req_id, "reject", "ربات تلگرام", reject_reason=text)
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": f"{'✅' if ok else '⚠️'} {rmsg}"})
            return

        if text.startswith("/start"):
            first_name = msg.get("from", {}).get("first_name", "کاربر")
            username = msg.get("from", {}).get("username", "")
            conn = get_db_connection()
            conn.cursor().execute("INSERT OR IGNORE INTO telegram_users (chat_id, first_name, username) VALUES (?, ?, ?)", (chat_id, first_name, username))
            conn.commit()
            conn.close()
            kb = {"inline_keyboard": [[{"text": "🖥️ مشاهده سرورها و مصرف حجم", "callback_data": "list_servers_1"}]]}
            welcome = (
                f"✨ سلام <b>{html.escape(first_name)}</b> عزیز، به ربات رسمی <b>آیرون کور کلود (IronCore Cloud)</b> خوش آمدید!\n\n"
                f"🆔 چت آیدی شما: <code>{html.escape(chat_id)}</code>\n"
                "می‌توانید این شناسه را در بخش پروفایل پنل وب وارد کنید."
            )
            if admin_chat and chat_id == admin_chat:
                welcome += "\n\n👑 <b>دسترسی مدیریت فعال است.</b>"
            tg_api_request("sendMessage", data={"chat_id": chat_id, "text": welcome, "parse_mode": "HTML", "reply_markup": json.dumps(kb)})

def telegram_dynamic_poller():
    offset = 0
    while True:
        try:
            token = (get_system_settings().get("telegram_bot_token") or "").strip()
            if not token or token == "YOUR_BOT_TOKEN":
                time.sleep(5)
                continue
            res = tg_api_request("getUpdates", data={"offset": offset, "timeout": 10}, timeout=16)
            if res.get("ok") and isinstance(res.get("result"), list):
                for upd in res["result"]:
                    offset = max(offset, int(upd.get("update_id", 0)) + 1)
                    try:
                        _handle_tg_update(upd)
                    except Exception:
                        pass
            else:
                time.sleep(4)
        except Exception:
            time.sleep(5)


def monitor_servers():
    while True:
        conn = get_db_connection()
        servers = conn.cursor().execute(
            """SELECT s.id, s.ip, s.username, s.password, s.traffic_limit, s.telegram_chat_id, s.traffic_usage,
                      s.reset_date, s.name, s.esxi_host_id, s.vmid, s.vm_name, s.is_suspended,
                      COALESCE(s.suspend_reason, ''), COALESCE(s.billing_type, 'monthly'),
                      COALESCE(s.last_esxi_rx_bytes, 0), COALESCE(s.last_esxi_tx_bytes, 0),
                      h.ip, h.port, h.username, h.password
               FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.active=1"""
        ).fetchall()
        conn.close()
        cfg = get_system_settings()
        admin_chat = (cfg.get("admin_chat_id") or "").strip()
        billing_mode = cfg.get("traffic_billing_mode", "download")
        fb_u, fb_p = get_vm_fallback_creds()

        for s in servers:
            (sid, ip, u, pw, t_lim, tg_cid, t_usg, r_date, name, hid, vmid, vname, is_susp, susp_reason, btype, last_rx, last_tx, e_ip, e_port, e_u, e_p) = s
            t_lim = 0.0 if btype == "hourly" else float(t_lim or 0.0)
            curr_usage = float(t_usg or 0.0)
            time.sleep(random.uniform(0.3, 1.0))
            conn = get_db_connection()
            c = conn.cursor()
            try:
                now_iso = datetime.datetime.utcnow().isoformat()
                new_usage = curr_usage
                if hid and e_ip and (vname or name):
                    ok_e, dl_b, ul_b, _ = esxi_manager.get_vm_network_stats_on_esxi(e_ip, e_port, e_u, e_p, vname or name)
                    if ok_e and not (dl_b == 0 and ul_b == 0 and (last_rx > 0 or last_tx > 0)):
                        if last_rx == 0 and last_tx == 0 and curr_usage == 0 and (dl_b + ul_b) > (50 * 1024 * 1024):
                            delta_b = 0
                        else:
                            d_dl = (dl_b - last_rx) if dl_b >= last_rx else dl_b
                            d_ul = (ul_b - last_tx) if ul_b >= last_tx else ul_b
                            delta_b = max(0, d_dl if billing_mode == "download" else (d_ul if billing_mode == "upload" else (d_dl + d_ul)))
                        if delta_b > (50 * (1024 ** 3)):
                            delta_b = 0
                        new_usage = round(curr_usage + (delta_b / (1024.0 ** 3)), 6)
                        c.execute("UPDATE servers SET last_esxi_rx_bytes=?, last_esxi_tx_bytes=? WHERE id=?", (dl_b, ul_b, sid))
                elif ip and "در انتظار" not in str(ip):
                    ssh = None
                    try:
                        ssh, _, _ = esxi_manager.connect_vm_with_fallback(ip, port=22, user=u, password=pw, timeout=8, fallback_user=fb_u, fallback_password=fb_p)
                        nic = detect_iface(ssh)
                        _, stdout, _ = ssh.exec_command(build_vnstat_monthly_cmd(nic, r_date, billing_mode), timeout=10)
                        val_str = (stdout.read().decode() or "").strip()
                        if val_str:
                            new_usage = max(curr_usage, float(val_str.splitlines()[-1]))
                    except Exception:
                        pass
                    finally:
                        if ssh:
                            try:
                                ssh.close()
                            except OSError:
                                pass

                c.execute("UPDATE servers SET traffic_usage=?, updated_at=? WHERE id=?", (new_usage, now_iso, sid))
                c.execute("INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, ?, ?)", (sid, new_usage, now_iso))
                conn.commit()

                # Hourly servers NEVER suspend on traffic limit (only wallet balance controls hourly suspension)
                if btype != "hourly" and t_lim > 0:
                    if new_usage > t_lim and hid and vmid and not is_susp and e_ip:
                        esxi_manager.set_vnic_connection(e_ip, e_port, e_u, e_p, vmid, connected=False)
                        c.execute("UPDATE servers SET is_suspended=1, suspend_reason='traffic' WHERE id=?", (sid,))
                        msg = f"🚨 *اتمام ترافیک:* شبکه سرور {name} ({ip}) مسدود شد ({new_usage:.2f} > {t_lim:.2f} GiB)."
                        c.execute("INSERT INTO events (server_id, level, message, created_at) VALUES (?, 'critical', ?, ?)", (sid, msg, now_iso))
                        conn.commit()
                        if tg_cid:
                            send_telegram_alert(tg_cid, msg)
                        if admin_chat:
                            send_telegram_alert(admin_chat, msg)
                    elif is_susp and susp_reason in ("", "traffic") and new_usage <= t_lim and hid and vmid and e_ip:
                        esxi_manager.set_vnic_connection(e_ip, e_port, e_u, e_p, vmid, connected=True)
                        c.execute("UPDATE servers SET is_suspended=0, suspend_reason=NULL WHERE id=?", (sid,))
                        conn.commit()
            except Exception as e:
                logging.error(f"Error monitoring {ip}: {e}")
            finally:
                conn.close()
        time.sleep(10)


_LAST_BACKUP_MEM_TS = 0.0
_LAST_HOURLY_MEM_TS = 0.0


def daily_lifecycle_and_backup_worker():
    global _LAST_BACKUP_MEM_TS, _LAST_HOURLY_MEM_TS
    while True:
        try:
            cfg = get_system_settings()
            if (time.time() - _LAST_BACKUP_MEM_TS) >= 86400:
                _LAST_BACKUP_MEM_TS = time.time()
                send_database_backup_to_owner(force=False)
            if (time.time() - _LAST_HOURLY_MEM_TS) >= 3600:
                _LAST_HOURLY_MEM_TS = time.time()
                send_hourly_traffic_report_to_admin()
            today_str = datetime.datetime.utcnow().date().strftime("%Y-%m-%d")
            admin_chat = (cfg.get("admin_chat_id") or "").strip()
            conn = get_db_connection()
            c = conn.cursor()
            for sid, sname, sip, exp_at, is_susp, vmid, hid, e_ip, e_port, e_u, e_p in c.execute("SELECT s.id, s.name, s.ip, s.expires_at, s.is_suspended, s.vmid, s.esxi_host_id, h.ip, h.port, h.username, h.password FROM servers s LEFT JOIN esxi_hosts h ON s.esxi_host_id = h.id WHERE s.active=1 AND COALESCE(s.billing_type, 'monthly')='monthly' AND s.expires_at IS NOT NULL").fetchall():
                if re.match(r"^\d{4}-\d{2}-\d{2}$", str(exp_at).strip()) and exp_at < today_str and not is_susp:
                    if hid and vmid and e_ip:
                        get_hypervisor_adapter(host=e_ip, port=e_port, username=e_u, password=e_p).set_vnic_connection(vmid, connected=False)
                    c.execute("UPDATE servers SET is_suspended=1, suspend_reason='expiry' WHERE id=?", (sid,))
                    conn.commit()
                    if admin_chat:
                        send_telegram_alert(admin_chat, f"⛔ سررسید ماهانه سرور *{sname}* (`{sip}`) منقضی و ساسپند شد.")
            conn.close()
        except Exception as e:
            logging.error(f"Lifecycle worker error: {e}")
        time.sleep(300)


def run_flask():
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False, use_reloader=False)


def main():
    init_db()
    init_default_license()
    startup_check()
    threading.Thread(target=telegram_dynamic_poller, daemon=True).start()
    threading.Thread(target=monitor_servers, daemon=True).start()
    threading.Thread(target=daily_lifecycle_and_backup_worker, daemon=True).start()
    threading.Thread(target=hourly_billing_and_test_worker, daemon=True).start()
    run_flask()


if __name__ == "__main__":
    main()
