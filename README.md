# 🧊 IronCore Cloud (X-monitoring) — SaaS VPS Store, ESXi Automation & Monitoring Panel

**IronCore Cloud** is a full-stack SaaS VPS hosting platform featuring a customer dashboard, multi-department ticketing & CRM (Support, Sales, Billing), Iranian National ID KYC verification, two-way card-to-card receipt approval (Web Panel + Telegram Bot over SOCKS5 proxy), granular module-based RBAC accounting, and full **VMware ESXi** automation (Cloud-Init provisioning, live CPU/RAM/SSD upgrades, snapshots, IP pool management, and automated vNIC suspension).

---

## 🚀 One-Command Permanent Production Installation (Ubuntu / Debian)

```bash
git clone https://github.com/Unknown-sir/X-monitoring.git /opt/cloudcube && cd /opt/cloudcube && sudo bash install.sh
```

Once finished, the panel runs permanently on port **5000** (`http://YOUR_SERVER_IP:5000`).

---

## 🔄 One-Command GitHub Update

To pull the latest updates from GitHub without overwriting your `.env`, `database.db`, or uploaded receipts:

```bash
cloudcube-update
```

---

## 🛠️ Service Management Commands

| Command | Description |
| :--- | :--- |
| `cloudcube status` | Check live `systemd` service status |
| `cloudcube logs` | Stream live application & Telegram bot logs |
| `cloudcube restart` | Restart the permanent service |
| `cloudcube-update` | Pull latest code from GitHub, install deps & restart |

---

## ✅ Recent Fixes & Hourly Billing Update
- Hourly VPS servers now have **no traffic cap (`traffic_limit = 0`)**; traffic is metered and billed dynamically from the customer's wallet along with hourly base usage.
- If a customer's wallet balance reaches **0 or negative**, network access (`vNIC`) is suspended across **all** of that user's active servers until the wallet is recharged above 0 (then automatically restored).
- Fixed `renew_vps_action` coupon `NameError`, wired coupons into `recharge_traffic_action` and receipt approval, fixed `hypervisor_adapter.py` method bindings, fixed `upgrade_vps_page` seasonal tariff lookup, fixed `tickets.html` CAPTCHA script placement and `all_users` passing, fixed `user_ip_service.html` dynamic pricing, unified console access checks, replaced hardcoded owner username checks with `OWNER_USERNAME`, converted state-changing admin routes to `POST`, and synced `models.py` with `init_db()`.
