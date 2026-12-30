import datetime
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
import sys
sys.path.insert(0, str(REPO_ROOT))


class TestSecurityAndBilling(unittest.TestCase):
    def test_no_forbidden_literals(self):
        forbidden = [
            "CBZBWfWxTa", "YZSIy26WQC", "sub.rskhi.ir",
            "_OWNER_DEFAULT_PW_HASH", "ChangeMeOwner123!", "AutoAddPolicy", "marmmr",
        ]
        for path in REPO_ROOT.rglob("*"):
            if path.is_dir() or "__pycache__" in path.parts or path.name == "test_security_and_core.py":
                continue
            if path.suffix in (".py", ".sh", ".html", ".js", ".css", ".yml"):
                txt = path.read_text(encoding="utf-8", errors="ignore")
                for bad in forbidden:
                    self.assertNotIn(bad, txt, f"Forbidden literal {bad!r} found in {path}")

    def test_templates_fixes(self):
        tickets_html = (REPO_ROOT / "templates" / "tickets.html").read_text(encoding="utf-8")
        title_block = re.search(r"\{%\s*block title\s*%\}(.*?)\{%\s*endblock\s*%\}", tickets_html, re.S)
        self.assertIsNotNone(title_block)
        self.assertNotIn("refreshTktCaptcha", title_block.group(1))
        self.assertIn("function refreshTktCaptcha()", tickets_html)

        ip_html = (REPO_ROOT / "templates" / "user_ip_service.html").read_text(encoding="utf-8")
        self.assertNotIn("۳۴۰,۰۰۰", ip_html)
        self.assertIn("ip_service_fee", ip_html)

    def test_hourly_billing_deducts_hours_and_traffic_and_suspends_all_servers(self):
        import app as cc_app
        tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp_db.close()
        old_db = cc_app.DB_PATH
        try:
            cc_app.DB_PATH = tmp_db.name
            cc_app._WAL_INITIALIZED = False
            cc_app.init_db()

            conn = cc_app.get_db_connection()
            c = conn.cursor()

            # Create hourly user with 20,000 Toman balance and a monthly-only user with 0 balance
            c.execute("INSERT INTO users (username, password, role, active, wallet_balance) VALUES ('hourly_u', 'x', 'user', 1, 20000)")
            uid_h = c.lastrowid
            c.execute("INSERT INTO users (username, password, role, active, wallet_balance) VALUES ('monthly_u', 'x', 'user', 1, 0)")
            uid_m = c.lastrowid

            # Provision an hourly server (Bronze: 1,190,000/month -> ~1,983 Toman/hour) and a monthly server for hourly_u
            cc_app._execute_vps_provisioning(c, uid_h, "hourly_u", 1, "hr-srv-1", "Pass123456", billing_type="hourly")
            cc_app._execute_vps_provisioning(c, uid_h, "hourly_u", 1, "hr-user-mo", "Pass123456", billing_type="monthly")
            cc_app._execute_vps_provisioning(c, uid_m, "monthly_u", 1, "mo-only", "Pass123456", billing_type="monthly")

            srv_h_id, srv_h_lim, srv_h_rate, srv_h_bt = c.execute("SELECT id, traffic_limit, hourly_rate_toman, billing_type FROM servers WHERE name='hr-srv-1'").fetchone()
            srv_h_mo_id = c.execute("SELECT id FROM servers WHERE name='hr-user-mo'").fetchone()[0]
            srv_m_id = c.execute("SELECT id FROM servers WHERE name='mo-only'").fetchone()[0]

            # Verify hourly server has NO traffic limit (0.0)
            self.assertEqual(srv_h_bt, "hourly")
            self.assertEqual(float(srv_h_lim), 0.0)
            self.assertEqual(int(srv_h_rate), 1983)

            # Attach dummy ESXi host & set servers ready
            c.execute("INSERT INTO esxi_hosts (name, ip, port, username, password) VALUES ('h1', '10.0.0.1', 22, 'root', 'pw')")
            hid = c.lastrowid
            t0 = datetime.datetime(2026, 12, 30, 10, 0, 0)
            c.execute("UPDATE servers SET esxi_host_id=?, vmid=101, provisioning_status='ready', last_billed_at=?, last_billed_traffic_gib=10.0, traffic_usage=10.0 WHERE id=?", (hid, t0.isoformat(), srv_h_id))
            c.execute("UPDATE servers SET esxi_host_id=?, vmid=102, provisioning_status='ready' WHERE id=?", (hid, srv_h_mo_id))
            c.execute("UPDATE servers SET esxi_host_id=?, vmid=103, provisioning_status='ready' WHERE id=?", (hid, srv_m_id))
            conn.commit()
            conn.close()

            # 1) Simulate 1 hour passing + 5.0 GiB extra traffic (10 -> 15 GiB)
            # Expected deduction: 1 * 1983 + 5 * 900 = 1983 + 4500 = 6483 Toman -> remaining = 20000 - 6483 = 13517
            conn = cc_app.get_db_connection()
            conn.cursor().execute("UPDATE servers SET traffic_usage=15.0 WHERE id=?", (srv_h_id,))
            conn.commit()
            conn.close()

            with patch("hypervisor_adapter.EsxiSshAdapter.set_vnic_connection", return_value=(True, "ok")) as m_nic:
                res1 = cc_app.run_hourly_billing_cycle(now_dt=t0 + datetime.timedelta(hours=1))
                self.assertEqual(res1["total_deducted"], 6483)
                self.assertEqual(res1["suspended"], 0)
                m_nic.assert_not_called()

            conn = cc_app.get_db_connection()
            bal1 = conn.cursor().execute("SELECT wallet_balance FROM users WHERE id=?", (uid_h,)).fetchone()[0]
            self.assertEqual(bal1, 13517)

            # 2) Simulate heavy traffic spike (+20 GiB -> 35 GiB) within 10 minutes (hours_due=0, traffic cost=18000 -> balance drops to -4483!)
            # MUST deduct immediately AND suspend ALL 2 servers of hourly_u (both hourly AND monthly), while NOT suspending monthly_u!
            conn.cursor().execute("UPDATE servers SET traffic_usage=35.0 WHERE id=?", (srv_h_id,))
            conn.commit()
            conn.close()

            with patch("hypervisor_adapter.EsxiSshAdapter.set_vnic_connection", return_value=(True, "ok")) as m_nic:
                res2 = cc_app.run_hourly_billing_cycle(now_dt=t0 + datetime.timedelta(hours=1, minutes=10))
                self.assertEqual(res2["total_deducted"], 18000)
                self.assertEqual(res2["suspended"], 2)
                self.assertEqual(m_nic.call_count, 2)

            conn = cc_app.get_db_connection()
            c = conn.cursor()
            bal2 = c.execute("SELECT wallet_balance FROM users WHERE id=?", (uid_h,)).fetchone()[0]
            self.assertEqual(bal2, -4483)
            # Both servers of hourly_u must be suspended with suspend_reason='wallet'
            for is_s, rsn in c.execute("SELECT is_suspended, suspend_reason FROM servers WHERE id IN (?, ?)", (srv_h_id, srv_h_mo_id)).fetchall():
                self.assertEqual(is_s, 1)
                self.assertEqual(rsn, "wallet")
            # monthly_u (wallet=0, no hourly servers) must remain NOT suspended
            self.assertEqual(c.execute("SELECT is_suspended FROM servers WHERE id=?", (srv_m_id,)).fetchone()[0], 0)

            # 3) Recharge wallet via receipt approval (+50,000 -> balance = +45,517) -> ALL suspended servers automatically resume!
            c.execute("INSERT INTO payment_requests (user_id, username, request_type, title, amount_toman, receipt_filename, payload_json, status, created_at) VALUES (?, 'hourly_u', 'wallet_charge', 'Topup', 50000, 'r.jpg', '{}', 'pending', '2026-12-30')", (uid_h,))
            req_id = c.lastrowid
            conn.commit()
            conn.close()

            with patch("hypervisor_adapter.EsxiSshAdapter.set_vnic_connection", return_value=(True, "ok")) as m_nic, \
                 patch.object(cc_app, "tg_api_request", return_value={"ok": False}):
                ok_pay, _ = cc_app.decide_payment_request(req_id, "approve", "admin")
                self.assertTrue(ok_pay)
                self.assertEqual(m_nic.call_count, 2)

            conn = cc_app.get_db_connection()
            c = conn.cursor()
            self.assertEqual(c.execute("SELECT wallet_balance FROM users WHERE id=?", (uid_h,)).fetchone()[0], 45517)
            for is_s, rsn in c.execute("SELECT is_suspended, suspend_reason FROM servers WHERE id IN (?, ?)", (srv_h_id, srv_h_mo_id)).fetchall():
                self.assertEqual(is_s, 0)
                self.assertIsNone(rsn)
            conn.close()
        finally:
            cc_app.DB_PATH = old_db
            cc_app._WAL_INITIALIZED = False
            try:
                os.unlink(tmp_db.name)
            except OSError:
                pass


if __name__ == "__main__":
    unittest.main()
