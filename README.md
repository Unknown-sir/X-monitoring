<div align="center">

![IronCore Cloud Banner](docs/images/banner.png)

# 🧊 IronCore Cloud (`X-monitoring`)

**Full-Stack SaaS VPS Hosting, VMware ESXi Automation, Dynamic Hourly Billing & Real-Time Telemetry Platform**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask 3.1](https://img.shields.io/badge/Flask-3.1-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![VMware ESXi](https://img.shields.io/badge/VMware-ESXi%20Automation-607078?style=for-the-badge&logo=vmware&logoColor=white)](#)
[![Cloud-Init](https://img.shields.io/badge/Cloud--Init-Zero--Touch-8B5CF6?style=for-the-badge)](#)
[![Telegram SOCKS5](https://img.shields.io/badge/Telegram%20Bot-SOCKS5%20Ready-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](#)

**[📖 مستندات کامل فارسی (README.fa.md)](README.fa.md)** • **[⚙️ Installation Guide](docs/INSTALL.md)** • **[🚀 Production Deployment](docs/DEPLOYMENT.md)**

</div>

---

## ✨ What Is IronCore Cloud?

**IronCore Cloud (X-monitoring)** is a complete, production-ready cloud VPS storefront, billing engine, and hypervisor automation control panel built for hosting providers. It unifies **monthly plans**, **unlimited Pay-As-You-Go hourly VPS servers**, **1-hour test servers**, **real-time ESXi virtual switch traffic metering**, **transparent wallet accounting**, **Iranian National ID KYC**, **multi-department ticketing CRM**, and **two-way Telegram Bot operations over SOCKS5**.

---

## 🖼️ Platform Visual Previews

### 🎛️ Client Console, Smart Depletion Forecasting & One-Click Lifecycle
![Dashboard Preview](docs/images/dashboard-preview.png)

### ⏱️ Admin-Configurable Hourly Tariffs & Interactive Cost Calculator
![Hourly Pricing & Calculator](docs/images/hourly-calculator-preview.png)

### 🏗️ Production Architecture
![System Architecture](docs/images/architecture.png)

---

## 🔥 Key Features

### ⚡ Dynamic Pay-As-You-Go Hourly Cloud & Billing Engine
- **Unlimited Traffic Cap for Hourly VMs:** Hourly servers never hit a fixed traffic cap (`traffic_limit = 0`). Both compute time and consumed traffic are metered and deducted dynamically from the customer's wallet.
- **Admin-Configurable Hourly Pricing (`/manage_plans`):** Live control over the hourly markup percentage vs. monthly plans (`0%–300%`), direct hourly traffic price per GiB (or automatic formula), upfront prepayment hours/GiB, and one-click propagation to active hourly VMs.
- **Wallet-Based Auto-Suspend & Auto-Resume:** Whenever a customer's wallet balance drops to `0` or negative, network access (`vNIC`) is immediately disconnected across **all** active servers of that user until recharged above zero—then automatically restored.
- **One-Click Convert Hourly → Monthly:** Customers can upgrade any running hourly server to a 30-day monthly plan (via wallet or receipt) **without rebuilding, data loss, or changing IP**.
- **Interactive Hourly Cost Simulator:** Built-in slider calculator on the landing page and order form comparing live hourly + traffic cost against monthly plans.

### 📊 Smart Forecasting, Financial Transparency & Auto-Alert Tickets
- **Traffic Depletion & Wallet Runway Forecasting:** Analyzes real historical `traffic_samples` velocity to display estimated time until traffic exhaustion on monthly server cards and estimated date/time until wallet hits zero on hourly server cards.
- **Transparent Wallet Ledger (`/wallet`):** Full audit trail (`wallet_transactions`) recording every top-up, hourly compute/traffic deduction, purchase, renewal, upgrade, conversion, and admin adjustment with running balance.
- **Automated Smart Alert Tickets:** Automatically opens a support ticket (and notifies Telegram) with anti-spam rate limiting when an hourly user's wallet runway drops below threshold or a monthly server crosses the configured traffic threshold (default `85%`).
- **Two-Way Receipt Approval (Web + Telegram SOCKS5):** One-shot locked approval/rejection with rejection reason, coupon tracking, and instant automated provisioning.

### 🛠️ Technical Power Tools for Customers & Infrastructure Admins
- **SSH Key Vault (`/profile`) & 1-Click Apps:** Customers store `ssh-ed25519` / `ssh-rsa` public keys and pick ready-to-run stacks (**Docker + Compose**, **Nginx + Certbot**, **Node.js 20 + PM2**, **WireGuard**, **LEMP**) injected automatically via pure-Python `Cloud-Init (seed.iso)` on provision or rebuild.
- **Linux Hostname & Reverse DNS (`rDNS / PTR`):** Change VM hostname directly over SSH (`hostnamectl`) and submit/track IPv4 PTR records from the IP service page.
- **Historical Consumption Analytics (`24h / 7d / 30d`):** Switchable historical Chart.js traffic graphs with period totals and daily averages alongside 2-second live CPU/RAM/Network/Ping telemetry.
- **Full ESXi Automation & Hypervisor Adapter:** Clone from Golden Image VMDK, live CPU/RAM/SSD upgrade with Linux partition auto-expansion, snapshots (create/revert/delete), IP Pool with quarantine workflow, IP-priority capacity engine, Web SSH Console (`xterm.js`) + ESXi VNC, and Proxmox-ready `HypervisorAdapter`.
- **Hardened Security:** Granular 18-module RBAC, CSRF origin verification, Auto-WAF & Honeypot IP banning, CAPTCHA on public forms, SSH `RejectPolicy` with TOFU pinning, and secret redaction in logs.

---

## 🚀 One-Command Production Installation (Ubuntu / Debian)

Run as `root` to install to `/opt/cloudcube`, configure the persistent **`systemd` service (`cloudcube`)**, and register the `cloudcube` / `cloudcube-update` CLI tools:

```bash
git clone https://github.com/Unknown-sir/X-monitoring.git /opt/cloudcube && cd /opt/cloudcube && sudo bash install.sh
```

Once installed, access the panel at `http://YOUR_SERVER_IP:5000` (or bind a custom domain with automatic Nginx + Let's Encrypt SSL from `/admin_settings`).

---

## 🔄 One-Command GitHub Update & Service CLI

Pull the latest updates without touching `.env`, `database.db`, or uploaded receipts:

```bash
cloudcube-update
```

| Command | Description |
| :--- | :--- |
| `cloudcube status` | Inspect live `systemd` service status |
| `cloudcube logs` | Stream application & Telegram bot logs |
| `cloudcube restart` | Restart panel & background workers |
| `cloudcube-update` | Pull latest code from GitHub, update deps & restart |

---

## 🧪 Running Automated Tests

```bash
python3 -m compileall -q .
python3 -m unittest discover -s tests -v
```

---

## 📁 Project Structure

```text
X-monitoring/
├── app.py                   # Flask SaaS app, billing engine, forecasting, CRM & Telegram poller
├── esxi_manager.py          # Hardened Paramiko SSH, Cloud-Init ISO builder, 1-Click Apps & ESXi CLI
├── hypervisor_adapter.py    # Hypervisor abstraction layer (VMware ESXi + Proxmox VE skeleton)
├── models.py                # SQLAlchemy ORM models (incl. WalletTransaction, UserSshKey, Server)
├── worker.py                # Standalone monitoring worker
├── db.py                    # SQLAlchemy database engine (SQLite / MySQL)
├── bot.py                   # Standalone Telegram bot entrypoint
├── templates/               # 44 responsive RTL Jinja2 templates (Luxury Deep Navy & Electric Violet)
├── static/                  # CSS design system, JS helpers & SVG favicon
├── docs/images/             # High-resolution README previews & architecture diagrams
├── tests/                   # Automated unit tests for security, billing, forecasting & CRM
├── install.sh / update.sh   # Production systemd installer & zero-loss updater
└── .env.example             # Environment variable template
```
