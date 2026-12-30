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


    def test_dynamic_hourly_pricing_ledger_estimates_alerts_and_convert(self):
        import app as cc_app
        import esxi_manager
        tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp_db.close()
        old_db = cc_app.DB_PATH
        try:
            cc_app.DB_PATH = tmp_db.name
            cc_app._WAL_INITIALIZED = False
            cc_app.init_db()

            # 1) Custom hourly markup = 50% and direct GiB price = 1200 Toman
            cc_app.set_system_setting("hourly_markup_percent", "50")
            cc_app.set_system_setting("hourly_traffic_gib_price", "1200")
            cc_app.set_system_setting("hourly_upfront_hours", "6")
            cc_app.set_system_setting("hourly_upfront_gib", "5")

            hcfg = cc_app.get_hourly_pricing_config()
            self.assertEqual(hcfg["markup_percent"], 50.0)
            self.assertEqual(hcfg["gib_price_eff"], 1200)
            self.assertEqual(hcfg["upfront_hours"], 6)
            self.assertEqual(hcfg["upfront_gib"], 5)

            plans = cc_app.get_active_plans()
            bronze = [p for p in plans if p["code"] == "bronze"][0]
            self.assertEqual(bronze["hourly_price"], int(round((1190000 / 720.0) * 1.50)))

            # 2) Cloud-Init SSH key vault + 1-Click App injection
            md, ud, nd = esxi_manager.generate_cloud_init_configs(
                "app-vm", "root", "Secret123", "network:\n  version: 2\n",
                ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyExample1234567890 user@host"],
                app_slug="docker",
            )
            self.assertIn("ssh_authorized_keys:", ud)
            self.assertIn("AAAAC3NzaC1lZDI1NTE5AAAAITestKeyExample1234567890", ud)
            self.assertIn("docker", ud)

            # 3) Provision hourly + monthly servers, seed traffic_samples, verify estimates, ledger & auto alert tickets
            conn = cc_app.get_db_connection()
            c = conn.cursor()
            c.execute("INSERT INTO users (username, password, role, active, wallet_balance) VALUES ('u_smart', 'x', 'user', 1, 15000)")
            uid = c.lastrowid
            cc_app._execute_vps_provisioning(c, uid, "u_smart", bronze["id"], "hr-dyn", "Pass123456", billing_type="hourly", app_slug="docker")
            cc_app._execute_vps_provisioning(c, uid, "u_smart", bronze["id"], "mo-dyn", "Pass123456", billing_type="monthly")

            sid_h, hr_rate = c.execute("SELECT id, hourly_rate_toman FROM servers WHERE name='hr-dyn'").fetchone()
            sid_m = c.execute("SELECT id FROM servers WHERE name='mo-dyn'").fetchone()[0]
            self.assertEqual(hr_rate, bronze["hourly_price"])

            now_dt = datetime.datetime(2026, 12, 30, 12, 0, 0)
            # Monthly server: 880 / 1000 GiB (88% >= 85% alert threshold), rate = 10 GiB/hour -> 12 hours left
            c.execute("UPDATE servers SET traffic_usage=880.0, traffic_limit=1000.0, provisioning_status='ready' WHERE id=?", (sid_m,))
            c.execute("INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, 860.0, ?)", (sid_m, (now_dt - datetime.timedelta(hours=2)).isoformat()))
            c.execute("INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, 880.0, ?)", (sid_m, now_dt.isoformat()))

            # Hourly server: 10 GiB/2h = 5 GiB/h -> traffic burn = 5*1200 = 6000 T/h + base ~2479 T/h = ~8479 T/h; wallet=15000 -> ~1.77h left!
            c.execute("UPDATE servers SET traffic_usage=15.0, last_billed_traffic_gib=5.0, last_billed_at=?, provisioning_status='ready' WHERE id=?", ((now_dt - datetime.timedelta(hours=1)).isoformat(), sid_h))
            c.execute("INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, 5.0, ?)", (sid_h, (now_dt - datetime.timedelta(hours=2)).isoformat()))
            c.execute("INSERT INTO traffic_samples (server_id, usage_gib, created_at) VALUES (?, 15.0, ?)", (sid_h, now_dt.isoformat()))
            conn.commit()

            # Check monthly traffic depletion estimate
            est_m = cc_app.estimate_server_depletion_info(c, sid_m, "monthly", 1000.0, 880.0, now_dt=now_dt)
            self.assertEqual(est_m["kind"], "traffic")
            self.assertAlmostEqual(est_m["gib_per_hour"], 10.0, places=2)
            self.assertAlmostEqual(est_m["hours_left"], 12.0, places=1)

            # Check hourly wallet depletion estimate
            runway = cc_app.compute_user_wallet_runway(c, uid, 15000, hourly_cfg=hcfg, now_dt=now_dt)
            self.assertTrue(runway["has_hourly"])
            self.assertGreater(runway["burn_per_hour"], 8000)
            self.assertLess(runway["hours_left"], 3.0)

            # Check automated smart alert tickets (both low wallet AND low monthly traffic!)
            alerts = cc_app.check_and_send_smart_alert_tickets(c, now_dt=now_dt)
            self.assertEqual(alerts["low_wallet_tickets"], 1)
            self.assertEqual(alerts["low_traffic_tickets"], 1)
            # Second call within 24h must NOT spam duplicate tickets!
            alerts2 = cc_app.check_and_send_smart_alert_tickets(c, now_dt=now_dt + datetime.timedelta(minutes=5))
            self.assertEqual(alerts2["low_wallet_tickets"], 0)
            self.assertEqual(alerts2["low_traffic_tickets"], 0)
            conn.commit()

            # Check wallet ledger recording on hourly billing cycle
            conn.close()
            with patch("hypervisor_adapter.EsxiSshAdapter.set_vnic_connection", return_value=(True, "ok")):
                cc_app.run_hourly_billing_cycle(now_dt=now_dt)
            ledger = cc_app.get_user_wallet_ledger(uid)
            self.assertGreaterEqual(len(ledger), 1)
            self.assertEqual(ledger[0]["tx_type"], "hourly_usage")
            self.assertLess(ledger[0]["amount"], 0)

            # 4) Convert hourly server to monthly preserving IP!
            conn = cc_app.get_db_connection()
            c = conn.cursor()
            old_ip = c.execute("SELECT ip FROM servers WHERE id=?", (sid_h,)).fetchone()[0]
            note = cc_app._execute_convert_hourly_to_monthly(c, sid_h)
            conn.commit()
            bt_after, lim_after, ip_after, hr_after = c.execute("SELECT billing_type, traffic_limit, ip, hourly_rate_toman FROM servers WHERE id=?", (sid_h,)).fetchone()
            self.assertEqual(bt_after, "monthly")
            self.assertEqual(float(lim_after), 1000.0)
            self.assertEqual(ip_after, old_ip)
            self.assertEqual(int(hr_after), 0)
            conn.close()
        finally:
            cc_app.DB_PATH = old_db
            cc_app._WAL_INITIALIZED = False
            try:
                os.unlink(tmp_db.name)
            except OSError:
                pass


    def test_live_chat_group_bridge_ticket_notifications_and_24h_stale_close(self):
        import app as cc_app
        tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp_db.close()
        old_db = cc_app.DB_PATH
        try:
            cc_app.DB_PATH = tmp_db.name
            cc_app._WAL_INITIALIZED = False
            cc_app.init_db()

            cc_app.set_system_setting("admin_chat_id", "111222")
            cc_app.set_system_setting("support_group_chat_id", "-100999888")

            # 1) Test /set-pogroup command in a supergroup
            with patch.object(cc_app, "tg_api_request", return_value={"ok": True, "result": {"status": "administrator"}}) as m_tg:
                cc_app._handle_tg_update({
                    "message": {
                        "message_id": 50,
                        "chat": {"id": -100777666, "type": "supergroup"},
                        "from": {"id": 111222, "first_name": "Boss", "is_bot": False},
                        "text": "/set-pogroup",
                    }
                })
                self.assertEqual(cc_app.get_system_settings()["support_group_chat_id"], "-100777666")
            cc_app.set_system_setting("support_group_chat_id", "-100999888")

            # 2) Test Live Chat visitor message -> forwarded to support_group_chat_id + group Reply -> saved as admin reply
            conn = cc_app.get_db_connection()
            c = conn.cursor()
            c.execute(
                "INSERT INTO live_chat_sessions (session_token, user_id, visitor_name, visitor_contact, visitor_ip, created_at, updated_at) "
                "VALUES ('tok123', NULL, 'Ali', '0912000', '1.2.3.4', '2026-12-30 10:00:00', '2026-12-30 10:00:00')"
            )
            sess_id = c.lastrowid
            c.execute(
                "INSERT INTO live_chat_messages (session_id, sender, sender_name, message_text, tg_message_id, created_at) "
                "VALUES (?, 'user', 'Ali', 'سلام سرور میخوام', 9001, '2026-12-30 10:00:01')",
                (sess_id,),
            )
            conn.commit()
            conn.close()

            with patch.object(cc_app, "tg_api_request", return_value={"ok": True}) as m_tg:
                cc_app._handle_tg_update({
                    "message": {
                        "message_id": 9002,
                        "chat": {"id": -100999888, "type": "supergroup"},
                        "from": {"id": 555111, "first_name": "Support", "last_name": "Ali", "is_bot": False},
                        "reply_to_message": {"message_id": 9001, "text": "💬 پیام جدید چت آنلاین سایت [#CHAT-" + str(sess_id) + "]"},
                        "text": "سلام در خدمتم بفرمایید",
                    }
                })
                self.assertTrue(m_tg.called)

            conn = cc_app.get_db_connection()
            c = conn.cursor()
            rep = c.execute(
                "SELECT sender, sender_name, message_text FROM live_chat_messages WHERE session_id=? AND sender='admin'",
                (sess_id,),
            ).fetchone()
            self.assertIsNotNone(rep)
            self.assertEqual(rep[0], "admin")
            self.assertIn("در خدمتم", rep[2])

            # 3) Test detailed admin Telegram notification on ticket creation & customer reply
            c.execute("INSERT INTO users (username, password, role, active, full_name, telegram_chat_id, wallet_balance) VALUES ('ali_user', 'x', 'user', 1, 'علی رضایی', '333444', 250000)")
            uid = c.lastrowid
            c.execute("INSERT INTO servers (name, ip, username, password, active) VALUES ('srv_test_1', '185.1.1.1', 'root', 'pw', 1)")
            sid = c.lastrowid
            now_dt = datetime.datetime(2026, 12, 30, 14, 0, 0)
            old_25h = (now_dt - datetime.timedelta(hours=25)).strftime("%Y-%m-%d %H:%M")
            fresh_5h = (now_dt - datetime.timedelta(hours=5)).strftime("%Y-%m-%d %H:%M")

            c.execute(
                "INSERT INTO web_tickets (user_id, username, subject, message, status, department, priority, server_id, created_at, updated_at) "
                "VALUES (?, 'ali_user', 'مشکل شبکه سرور', 'پینگ سرور بالا رفته', 'open', 'technical', 'high', ?, ?, ?)",
                (uid, sid, old_25h, old_25h),
            )
            tid_stale = c.lastrowid
            c.execute(
                "INSERT INTO ticket_messages (ticket_id, sender_role, sender_name, sender_badge, message, created_at) "
                "VALUES (?, 'user', 'ali_user', 'مشتری', 'پینگ سرور بالا رفته', ?)",
                (tid_stale, old_25h),
            )

            c.execute(
                "INSERT INTO web_tickets (user_id, username, subject, message, status, department, priority, created_at, updated_at) "
                "VALUES (?, 'ali_user', 'سوال فروش', 'تخفیف دارید؟', 'open', 'sales', 'medium', ?, ?)",
                (uid, fresh_5h, fresh_5h),
            )
            tid_fresh = c.lastrowid
            conn.commit()

            calls = []
            def _fake_tg(method, data=None, files=None, timeout=18):
                calls.append((method, dict(data or {})))
                return {"ok": True, "result": {"message_id": 700 + len(calls)}}

            with patch.object(cc_app, "tg_api_request", side_effect=_fake_tg):
                res_n = cc_app.notify_ticket_telegram(c, tid_stale, "new_from_customer", "ali_user", "پینگ سرور بالا رفته", "مشتری")
                self.assertTrue(res_n["admin_notified"])
                self.assertEqual(calls[-1][1]["chat_id"], "111222")
                self.assertIn(f"#{tid_stale}", calls[-1][1]["text"])
                self.assertIn("ali_user", calls[-1][1]["text"])
                self.assertIn("srv_test_1", calls[-1][1]["text"])
                self.assertIn(f"ticket_close:{tid_stale}", calls[-1][1]["reply_markup"])

                # 4) Test 24h stale open ticket monitor -> sends ONLY tid_stale to support_group_chat_id with glass Close button
                calls.clear()
                st_res = cc_app.check_and_notify_stale_open_tickets(c, now_dt=now_dt)
                self.assertEqual(st_res["stale_tickets_notified"], 1)
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][1]["chat_id"], "-100999888")
                self.assertIn(f"#{tid_stale}", calls[0][1]["text"])
                self.assertIn("۲۴ ساعت", calls[0][1]["text"])
                self.assertIn(f"ticket_close:{tid_stale}", calls[0][1]["reply_markup"])

                # Must NOT send duplicate alert on second cycle
                calls.clear()
                st_res2 = cc_app.check_and_notify_stale_open_tickets(c, now_dt=now_dt + datetime.timedelta(minutes=5))
                self.assertEqual(st_res2["stale_tickets_notified"], 0)
                self.assertEqual(len(calls), 0)
                conn.commit()
            conn.close()

            # 5) Test clicking the inline glass Close button in the support group
            calls.clear()
            with patch.object(cc_app, "tg_api_request", side_effect=_fake_tg):
                cc_app._handle_tg_update({
                    "callback_query": {
                        "id": "cq_99",
                        "from": {"id": 555111, "first_name": "Agent", "last_name": "Reza"},
                        "data": f"ticket_close:{tid_stale}",
                        "message": {
                            "message_id": 701,
                            "chat": {"id": -100999888, "type": "supergroup"},
                            "text": f"هشدار تیکت باز #{tid_stale}",
                        },
                    }
                })

            conn = cc_app.get_db_connection()
            c = conn.cursor()
            st_after = c.execute("SELECT status FROM web_tickets WHERE id=?", (tid_stale,)).fetchone()[0]
            self.assertEqual(st_after, "closed")
            close_msg = c.execute("SELECT message FROM ticket_messages WHERE ticket_id=? ORDER BY id DESC LIMIT 1", (tid_stale,)).fetchone()[0]
            self.assertIn("Agent Reza", close_msg)
            conn.close()

            # Verify Telegram edited message to remove inline keyboard & notified customer
            methods = [m for m, _ in calls]
            self.assertIn("editMessageText", methods)
            self.assertIn("answerCallbackQuery", methods)
            self.assertTrue(any(d.get("chat_id") == "333444" for m, d in calls if m == "sendMessage"))
        finally:
            cc_app.DB_PATH = old_db
            cc_app._WAL_INITIALIZED = False
            try:
                os.unlink(tmp_db.name)
            except OSError:
                pass


if __name__ == "__main__":
    unittest.main()
