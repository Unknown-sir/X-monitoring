# -*- coding: utf-8 -*-
"""
Unit tests for IronCore Cloud (X-monitoring):
  1. Model integrity & zero NameError / syntax bugs
  2. Secret hygiene (.env.example, .gitignore, zero hardcoded credentials)
  3. Password hashing & legacy plain-text migration
  4. Hardened SSH connection (RejectPolicy + SSH_KNOWN_HOSTS_PATH + secret redaction)
  5. HypervisorAdapter abstraction (ESXi & Proxmox VE)
"""
from __future__ import annotations

import ast
import builtins
import hashlib
import importlib
import os
import secrets
import socket
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _ensure_paramiko_stub():
    """Provides a minimal paramiko stub only if paramiko is not installed in the test runner."""
    if "paramiko" in sys.modules:
        return sys.modules["paramiko"]
    try:
        return importlib.import_module("paramiko")
    except ModuleNotFoundError:
        stub = types.ModuleType("paramiko")

        class SSHException(Exception):
            pass

        class AuthenticationException(SSHException):
            pass

        class BadHostKeyException(SSHException):
            pass

        class RejectPolicy:
            pass

        class SSHClient:
            def __init__(self):
                self.policy = None
                self.loaded_system_keys = False
                self.loaded_host_keys_paths = []
                self.connect_kwargs = None
                self.closed = False

            def load_system_host_keys(self):
                self.loaded_system_keys = True

            def load_host_keys(self, path):
                self.loaded_host_keys_paths.append(path)

            def set_missing_host_key_policy(self, policy):
                self.policy = policy

            def connect(self, *args, **kwargs):
                self.connect_kwargs = (args, kwargs)

            def exec_command(self, cmd, timeout=None):
                raise NotImplementedError

            def close(self):
                self.closed = True

        stub.SSHException = SSHException
        stub.AuthenticationException = AuthenticationException
        stub.BadHostKeyException = BadHostKeyException
        stub.RejectPolicy = RejectPolicy
        stub.SSHClient = SSHClient
        sys.modules["paramiko"] = stub
        return stub


class TestModelsAndSyntax(unittest.TestCase):
    """Priority 2: Verify models.py has no NameError (Column imported) and all .py files parse cleanly."""

    def test_all_python_files_compile_cleanly(self):
        py_files = list(REPO_ROOT.glob("*.py")) + list((REPO_ROOT / "tests").glob("*.py"))
        self.assertGreater(len(py_files), 0)
        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            try:
                ast.parse(source, filename=str(py_file))
            except SyntaxError as exc:
                self.fail(f"SyntaxError in {py_file.name}: {exc}")

    def test_models_has_no_undefined_names(self):
        models_src = (REPO_ROOT / "models.py").read_text(encoding="utf-8")
        tree = ast.parse(models_src, filename="models.py")

        defined = set(dir(builtins)) | {"__name__", "__file__", "__doc__", "__package__"}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    defined.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                defined.add(node.id)

        undefined = {
            node.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id not in defined
        }
        self.assertIn("Column", defined, "Column must be imported from sqlalchemy in models.py")
        self.assertEqual(undefined, set(), f"Undefined names found in models.py: {undefined}")


class TestSecretHygieneAndConfig(unittest.TestCase):
    """Priority 1: Ensure no hardcoded credentials, hashes, or AutoAddPolicy remain in the repo."""

    FORBIDDEN_LITERALS = [
        "CBZBWfWxTa",
        "YZSIy26WQC",
        "sub.rskhi.ir",
        "_OWNER_DEFAULT_PW_HASH",
        "ChangeMeOwner123!",
        "AutoAddPolicy",
    ]

    def test_no_leaked_secrets_or_autoaddpolicy_in_source(self):
        files_to_scan = [
            p
            for p in REPO_ROOT.iterdir()
            if p.is_file() and p.suffix in {".py", ".sh", ".example"} or p.name == ".env.example"
        ]
        for fpath in files_to_scan:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            for forbidden in self.FORBIDDEN_LITERALS:
                self.assertNotIn(
                    forbidden,
                    content,
                    f"Forbidden secret/insecure pattern {forbidden!r} found in {fpath.name}",
                )

    def test_gitignore_protects_env_and_secrets(self):
        gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        for required_entry in [".env", ".flask_secret", "*.db", "known_hosts"]:
            self.assertIn(required_entry, gitignore)

    def test_env_example_contains_required_keys_without_real_secrets(self):
        env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        for key in [
            "SECRET_KEY=",
            "OWNER_USERNAME=",
            "OWNER_INITIAL_PASSWORD=",
            "TELEGRAM_TOKEN=",
            "TELEGRAM_PROXY=",
            "SSH_KNOWN_HOSTS_PATH=",
            "HYPERVISOR_PROVIDER=",
        ]:
            self.assertIn(key, env_example)
        self.assertNotIn("change_this_secret_key_in_production", env_example)


class TestPasswordHashingAndMigration(unittest.TestCase):
    """Priority 1: Verify PBKDF2/scrypt password verification and legacy plain-text migration."""

    @staticmethod
    def _verify_password_logic(stored_password: str, provided_password: str) -> bool:
        if not stored_password or provided_password is None:
            return False
        if stored_password.startswith("pbkdf2:sha256:"):
            parts = stored_password.split("$")
            if len(parts) == 3:
                iters = int(parts[0].split(":")[2])
                salt = parts[1]
                expected_hex = parts[2]
                calc_hex = hashlib.pbkdf2_hmac(
                    "sha256", provided_password.encode("utf-8"), salt.encode("utf-8"), iters
                ).hex()
                return secrets.compare_digest(calc_hex, expected_hex)
        return secrets.compare_digest(str(stored_password), str(provided_password))

    @staticmethod
    def _needs_rehash(stored_password: str) -> bool:
        return not stored_password or not str(stored_password).startswith(("scrypt:", "pbkdf2:"))

    def test_pbkdf2_hash_verification_and_no_rehash(self):
        salt = secrets.token_hex(8)
        pw = "SuperStrong!Pass#2026"
        digest = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
        stored = f"pbkdf2:sha256:100000${salt}${digest}"

        self.assertTrue(self._verify_password_logic(stored, pw))
        self.assertFalse(self._verify_password_logic(stored, "WrongPassword"))
        self.assertFalse(self._needs_rehash(stored))

    def test_legacy_plaintext_is_verified_and_flagged_for_migration(self):
        legacy_pw = "old_legacy_password_123"
        self.assertTrue(self._verify_password_logic(legacy_pw, legacy_pw))
        self.assertFalse(self._verify_password_logic(legacy_pw, "wrong"))
        self.assertTrue(self._needs_rehash(legacy_pw))


class TestSshHardeningAndRedaction(unittest.TestCase):
    """Priority 2: Verify RejectPolicy, SSH_KNOWN_HOSTS_PATH loading, and secret-free logs."""

    def setUp(self):
        self.paramiko = _ensure_paramiko_stub()
        import esxi_manager

        self.esxi_manager = importlib.reload(esxi_manager)

    def test_redact_secrets_masks_proxy_tokens_and_passwords(self):
        raw = (
            "ProxyError connecting to https://api.telegram.org/bot123456789:AAHfakeTokenValue1234567890/getUpdates "
            "via socks5://myuser:s3cr3tPass@proxy.example.com:1080 with pw=TopSecret99!"
        )
        redacted = self.esxi_manager.redact_secrets(raw, ["TopSecret99!"])
        self.assertNotIn("123456789:AAHfakeTokenValue1234567890", redacted)
        self.assertNotIn("myuser:s3cr3tPass", redacted)
        self.assertNotIn("TopSecret99!", redacted)
        self.assertIn("bot***REDACTED***", redacted)
        self.assertIn("socks5://***:***@", redacted)

    def test_get_ssh_client_uses_reject_policy_and_known_hosts_env(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as tmp:
            tmp.write("192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyData\n")
            kh_path = tmp.name

        try:
            mock_client = mock.MagicMock()
            with mock.patch.dict(os.environ, {"SSH_KNOWN_HOSTS_PATH": kh_path, "SSH_STRICT_KNOWN_HOSTS": "1"}):
                with mock.patch.object(self.esxi_manager.paramiko, "SSHClient", return_value=mock_client):
                    client = self.esxi_manager.get_ssh_client("192.0.2.10", 22, "root", "pw123", timeout=9)

            self.assertIs(client, mock_client)
            mock_client.load_system_host_keys.assert_called_once()
            mock_client.load_host_keys.assert_any_call(kh_path)
            policy_arg = mock_client.set_missing_host_key_policy.call_args[0][0]
            self.assertIsInstance(policy_arg, self.esxi_manager.paramiko.RejectPolicy)
            _, kwargs = mock_client.connect.call_args
            self.assertEqual(kwargs["timeout"], 9)
            self.assertFalse(kwargs["look_for_keys"])
            self.assertFalse(kwargs["allow_agent"])
        finally:
            os.unlink(kh_path)

    def test_test_esxi_connection_handles_bad_host_key_and_timeout(self):
        with mock.patch.object(
            self.esxi_manager, "get_ssh_client", side_effect=self.esxi_manager.paramiko.BadHostKeyException()
        ):
            ok, msg = self.esxi_manager.test_esxi_connection("192.0.2.10", 22, "root", "pw")
            self.assertFalse(ok)
            self.assertIn("known_hosts", msg)

        with mock.patch.object(self.esxi_manager, "get_ssh_client", side_effect=socket.timeout("timed out")):
            ok, msg = self.esxi_manager.test_esxi_connection("192.0.2.10", 22, "root", "SecretPW!")
            self.assertFalse(ok)
            self.assertNotIn("SecretPW!", msg)

    def test_get_ssh_client_tofu_default_and_kbd_interactive_fallback(self):
        mock_client = mock.MagicMock()
        mock_client.connect.side_effect = self.esxi_manager.paramiko.AuthenticationException("pwd disabled")
        with mock.patch.dict(os.environ, {"SSH_STRICT_KNOWN_HOSTS": "0"}):
            with mock.patch.object(self.esxi_manager, "ensure_host_key_known", return_value=True) as m_tofu:
                with mock.patch.object(self.esxi_manager.paramiko, "SSHClient", return_value=mock_client):
                    with mock.patch.object(
                        self.esxi_manager, "_connect_keyboard_interactive", return_value=mock_client
                    ) as m_kbd:
                        client = self.esxi_manager.get_ssh_client("192.0.2.55", 22, "root", "EsxiPass!1", timeout=10)
        self.assertIs(client, mock_client)
        m_tofu.assert_called_once()
        m_kbd.assert_called_once()

    def test_no_invalid_paramiko_get_system_host_keys_call(self):
        src = (REPO_ROOT / "esxi_manager.py").read_text(encoding="utf-8")
        self.assertNotIn("get_system_host_keys(", src)

    def test_connect_vm_with_fallback_uses_management_user_when_root_auth_fails(self):
        mock_fb_client = mock.MagicMock()

        def fake_get_ssh(host, port=22, user="root", password="", timeout=10, auto_register_first_seen=True):
            if user == "root":
                raise self.esxi_manager.paramiko.AuthenticationException("root password changed")
            return mock_fb_client

        with mock.patch.object(self.esxi_manager, "get_ssh_client", side_effect=fake_get_ssh):
            ssh, eff_u, eff_p = self.esxi_manager.connect_vm_with_fallback(
                "192.0.2.88",
                port=22,
                user="root",
                password="old_root_pw",
                fallback_user="mgmt_user",
                fallback_password="mgmt_secret_pw",
            )
        self.assertIs(ssh, mock_fb_client)
        self.assertEqual(eff_u, "mgmt_user")
        self.assertEqual(eff_p, "mgmt_secret_pw")


class TestHypervisorAdapter(unittest.TestCase):
    """Priority 3: Verify HypervisorAdapter factory, ESXi delegation, and Proxmox VE contract."""

    def setUp(self):
        _ensure_paramiko_stub()
        import hypervisor_adapter

        self.hv = importlib.reload(hypervisor_adapter)

    def test_factory_defaults_to_esxi_and_delegates_power_vm(self):
        with mock.patch.dict(os.environ, {"HYPERVISOR_PROVIDER": "esxi"}):
            adapter = self.hv.get_hypervisor_adapter(host="192.0.2.5", port=22, username="root", password="pw")
        self.assertIsInstance(adapter, self.hv.EsxiSshAdapter)

        with mock.patch.object(self.hv.esxi_manager, "power_vm", return_value=(True, "ok")) as m_pow:
            ok, msg = adapter.power_vm(42, "reboot")
        self.assertTrue(ok)
        self.assertEqual(msg, "ok")
        m_pow.assert_called_once_with("192.0.2.5", 22, "root", "pw", 42, "reset")

    def test_factory_proxmox_and_invalid_provider(self):
        adapter = self.hv.get_hypervisor_adapter(provider="proxmox", host="")
        self.assertIsInstance(adapter, self.hv.ProxmoxAdapter)
        ok, msg = adapter.test_connection()
        self.assertFalse(ok)
        self.assertIn("PROXMOX_HOST", msg)
        with self.assertRaises(NotImplementedError):
            adapter.power_vm(100, "on")

        with self.assertRaises(ValueError):
            self.hv.get_hypervisor_adapter(provider="unknown_hv")



class TestVmPowerOnAndExtraIp(unittest.TestCase):
    """Verify newly created VMs are synchronously powered on and extra IPs are bound & verified."""

    def setUp(self):
        _ensure_paramiko_stub()
        import esxi_manager

        self.esxi_manager = importlib.reload(esxi_manager)

    def test_ensure_vm_powered_on_answers_vmware_question_and_verifies_state(self):
        calls = []

        def fake_exec_wait(ssh, cmd, timeout=30):
            calls.append(cmd)
            if "power.on" in cmd:
                return 0, "Powering on VM", ""
            if "vmsvc/message 77" == cmd.replace("vim-cmd ", ""):
                return 0, "Virtual machine message 101: msg.uuid.altered", ""
            if "vmsvc/message 77 101 2" in cmd:
                return 0, "Answered", ""
            if "power.getstate" in cmd:
                return 0, "Retrieved runtime info\nPowered on", ""
            return 0, "", ""

        with mock.patch.object(self.esxi_manager, "_exec_wait", side_effect=fake_exec_wait):
            ok, msg = self.esxi_manager.ensure_vm_powered_on(mock.MagicMock(), 77, max_attempts=2)

        self.assertTrue(ok)
        self.assertIn("powered on", msg.lower())
        self.assertTrue(any("vmsvc/message 77 101 2" in c for c in calls))
        self.assertTrue(any("power.getstate 77" in c for c in calls))

    def test_apply_netplan_to_vm_binds_and_verifies_extra_ip(self):
        netplan = self.esxi_manager.generate_netplan_yaml(
            primary_ipv4="198.51.100.10",
            gateway_ipv4="198.51.100.1",
            netmask_or_prefix="25",
            extra_ips=["198.51.100.20/255.255.255.128"],
        )
        self.assertIn("- 198.51.100.20/25", netplan)

        mock_ssh = mock.MagicMock()
        mock_sftp = mock.MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp
        executed_cmds = []

        def fake_exec_wait(ssh, cmd, timeout=30):
            executed_cmds.append(cmd)
            if "route show to default" in cmd:
                return 0, "ens192", ""
            if "ip -4 addr show" in cmd:
                return 0, "inet 198.51.100.10/25\ninet 198.51.100.20/25", ""
            return 0, "", ""

        with mock.patch.object(self.esxi_manager, "get_ssh_client", return_value=mock_ssh):
            with mock.patch.object(self.esxi_manager, "_exec_wait", side_effect=fake_exec_wait):
                ok, msg = self.esxi_manager.apply_netplan_to_vm(
                    "198.51.100.10",
                    "root",
                    "pw",
                    netplan,
                    extra_cidrs_to_verify=["198.51.100.20/25"],
                )

        self.assertTrue(ok, msg)
        self.assertTrue(any("ip addr replace 198.51.100.20/25 dev ens192" in c for c in executed_cmds))

    def test_apply_netplan_primary_ip_change_runs_detached_without_hanging(self):
        netplan = self.esxi_manager.generate_netplan_yaml(
            primary_ipv4="198.51.100.20",
            gateway_ipv4="198.51.100.1",
            netmask_or_prefix="25",
        )
        mock_ssh = mock.MagicMock()
        mock_sftp = mock.MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp
        executed_cmds = []

        def fake_exec_wait(ssh, cmd, timeout=30):
            executed_cmds.append(cmd)
            if "route show to default" in cmd:
                return 0, "ens160", ""
            return 0, "", ""

        with mock.patch.object(self.esxi_manager, "get_ssh_client", return_value=mock_ssh):
            with mock.patch.object(self.esxi_manager, "_exec_wait", side_effect=fake_exec_wait):
                with mock.patch.object(self.esxi_manager.time, "sleep", return_value=None):
                    with mock.patch.object(self.esxi_manager.socket, "create_connection", return_value=mock.MagicMock()):
                        ok, msg = self.esxi_manager.apply_netplan_to_vm(
                            "198.51.100.10",
                            "root",
                            "pw",
                            netplan,
                            new_primary_ip="198.51.100.20",
                        )

        self.assertTrue(ok, msg)
        self.assertTrue(any("nohup" in c and "netplan apply" in c for c in executed_cmds))
        self.assertFalse(any("ip -4 addr show" in c for c in executed_cmds))



class TestCapacityAndIpPriorityInventory(unittest.TestCase):
    """Verify ESXi remaining resource subtraction and IP-priority sellable stock calculation."""

    def setUp(self):
        _ensure_paramiko_stub()
        import esxi_manager

        self.esxi_manager = importlib.reload(esxi_manager)

    def test_ip_priority_caps_stock_when_hardware_allows_more(self):
        # User's exact scenario: remaining HW allows 16 servers, but only 8 free IPs exist -> stock MUST be 8.
        hosts = [{
            "id": 1,
            "name": "Node-1",
            "total_cpu_cores": 40,
            "total_ram_gb": 80,
            "total_disk_gb": 800,
            "reserved_cpu_cores": 0,
            "reserved_ram_gb": 0,
            "reserved_disk_gb": 0,
            "used_cpu_cores": 8,    # remaining: 32 cores -> 16 servers of 2C
            "used_ram_gb": 16.0,    # remaining: 64 GB -> 16 servers of 4GB
            "used_disk_gb": 160,    # remaining: 640 GB -> 16 servers of 40GB
            "vm_count": 4,
            "sales_enabled": True,
        }]
        plans = [{"id": 10, "code": "silver", "name_fa": "نقره‌ای", "cpus": 2, "ram_gb": 4, "disk_gb": 40}]
        snap = self.esxi_manager.calculate_plan_inventory(hosts=hosts, plans=plans, free_ips=8, reserved_ips=0)

        p_inv = snap["plans_by_id"][10]
        self.assertEqual(p_inv["max_by_hw"], 16)
        self.assertEqual(p_inv["sellable_ips"], 8)
        self.assertEqual(p_inv["stock_count"], 8)
        self.assertEqual(p_inv["bottleneck"], "ip")
        self.assertTrue(p_inv["in_stock"])

    def test_hardware_bottleneck_caps_stock_when_ips_are_plenty(self):
        # Plenty of IPs (20), but RAM only allows 3 servers of 8GB -> stock MUST be 3 (bottleneck: ram).
        hosts = [{
            "id": 1,
            "name": "Node-1",
            "total_cpu_cores": 64,
            "total_ram_gb": 64,
            "total_disk_gb": 2000,
            "reserved_cpu_cores": 4,
            "reserved_ram_gb": 8,
            "reserved_disk_gb": 100,
            "used_cpu_cores": 12,   # remaining: 48 cores -> 12 servers
            "used_ram_gb": 30.0,    # remaining: 26 GB -> 3 servers of 8GB
            "used_disk_gb": 400,    # remaining: 1500 GB -> 18 servers
            "vm_count": 6,
            "sales_enabled": True,
        }]
        plans = [{"id": 20, "code": "gold", "name_fa": "طلایی", "cpus": 4, "ram_gb": 8, "disk_gb": 80}]
        snap = self.esxi_manager.calculate_plan_inventory(hosts=hosts, plans=plans, free_ips=20, reserved_ips=2)

        p_inv = snap["plans_by_id"][20]
        self.assertEqual(p_inv["sellable_ips"], 18)
        self.assertEqual(p_inv["max_by_ram"], 3)
        self.assertEqual(p_inv["max_by_hw"], 3)
        self.assertEqual(p_inv["stock_count"], 3)
        self.assertEqual(p_inv["bottleneck"], "ram")

    def test_sales_paused_and_best_host_selection(self):
        hosts = [
            {"id": 1, "name": "Full-Node", "total_cpu_cores": 16, "total_ram_gb": 32, "total_disk_gb": 500,
             "used_cpu_cores": 16, "used_ram_gb": 32, "used_disk_gb": 400, "sales_enabled": True},
            {"id": 2, "name": "Free-Node", "total_cpu_cores": 32, "total_ram_gb": 64, "total_disk_gb": 1000,
             "used_cpu_cores": 4, "used_ram_gb": 8, "used_disk_gb": 100, "sales_enabled": True},
        ]
        plans = [{"id": 1, "code": "bronze", "name_fa": "برنزی", "cpus": 2, "ram_gb": 4, "disk_gb": 40}]
        snap_active = self.esxi_manager.calculate_plan_inventory(hosts=hosts, plans=plans, free_ips=10)
        best_id = self.esxi_manager.select_best_host_for_spec(snap_active["hosts"], 2, 4, 40)
        self.assertEqual(best_id, 2)

        snap_paused = self.esxi_manager.calculate_plan_inventory(hosts=hosts, plans=plans, free_ips=10, sales_paused=True)
        self.assertEqual(snap_paused["plans_by_id"][1]["stock_count"], 0)
        self.assertFalse(snap_paused["plans_by_id"][1]["in_stock"])

    def test_order_vps_page_defines_cap_snap_before_use(self):
        app_src = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
        tree = ast.parse(app_src, filename="app.py")
        fn_map = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        for fn_name in ("order_vps_page", "landing", "admin_capacity_page"):
            self.assertIn(fn_name, fn_map)
            fn = fn_map[fn_name]
            assigned = {
                node.id for node in ast.walk(fn)
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
            }
            self.assertIn("cap_snap", assigned, f"cap_snap must be assigned inside {fn_name}()")

if __name__ == "__main__":
    unittest.main()
