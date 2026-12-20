import logging
import math
import os
import re
import shlex
import socket
import struct
import time
from typing import Any, Dict, List, Optional, Tuple
import paramiko

logger = logging.getLogger(__name__)

_SECRET_URL_RE = re.compile(r"(socks5h?|https?)://([^:@\s]+):([^@\s]+)@", re.IGNORECASE)
_TG_BOT_TOKEN_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]{20,}")


def redact_secrets(message: Any, extra_secrets: Optional[List[str]] = None) -> str:
    """Masks passwords, proxy credentials, and bot tokens before writing to logs."""
    text = str(message)
    text = _SECRET_URL_RE.sub(r"\1://***:***@", text)
    text = _TG_BOT_TOKEN_RE.sub("bot***REDACTED***", text)
    if extra_secrets:
        for sec in extra_secrets:
            if sec and len(sec) >= 3:
                text = text.replace(sec, "***REDACTED***")
    return text


def _local_fallback_known_hosts_path() -> str:
    """Writable local known_hosts fallback inside the project directory (gitignored)."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_hosts")


def get_known_hosts_path(override: Optional[str] = None) -> str:
    """Returns configured known_hosts path from argument or SSH_KNOWN_HOSTS_PATH env var."""
    raw = (override or os.getenv("SSH_KNOWN_HOSTS_PATH", "")).strip()
    if raw:
        return os.path.expanduser(raw)
    return os.path.expanduser("~/.ssh/known_hosts")


def _resolve_writable_known_hosts_path(preferred_path: str) -> str:
    """
    Uses `preferred_path` if writable (or its parent directory can be created);
    otherwise falls back to a writable `known_hosts` file in the project directory
    so non-root Linux services or Windows setups do not fail on `/etc/ironcore/known_hosts`.
    """
    candidates = [preferred_path, _local_fallback_known_hosts_path()]
    for path in candidates:
        if not path:
            continue
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            if os.path.exists(path):
                if os.access(path, os.W_OK):
                    return path
            else:
                with open(path, "a", encoding="utf-8"):
                    pass
                return path
        except OSError:
            continue
    return preferred_path


def _candidate_known_hosts_files(kh_path: str) -> List[str]:
    """Collects unique existing known_hosts files (configured, local fallback, user ~/.ssh)."""
    raw_paths = [
        kh_path,
        _local_fallback_known_hosts_path(),
        os.path.expanduser("~/.ssh/known_hosts"),
    ]
    seen = set()
    result = []
    for p in raw_paths:
        if not p:
            continue
        norm = os.path.abspath(p)
        if norm not in seen:
            seen.add(norm)
            result.append(p)
    return result


def remove_known_host_key(host: str, port: int = 22, known_hosts_path: Optional[str] = None) -> bool:
    """Removes pinned host key entries for `host` (e.g. after reinstalling an ESXi server)."""
    host = str(host or "").strip()
    port_i = int(port or 22)
    host_entry = f"[{host}]:{port_i}" if port_i != 22 else host
    kh_path = get_known_hosts_path(known_hosts_path)
    removed_any = False
    host_keys_cls = getattr(paramiko, "HostKeys", None)
    if host_keys_cls is None:
        return False

    for path in _candidate_known_hosts_files(kh_path):
        if not os.path.isfile(path):
            continue
        try:
            hk = host_keys_cls()
            hk.load(path)
            changed = False
            for key_name in (host_entry, host):
                if hk.lookup(key_name):
                    # Remove matching raw or hashed entries
                    for stored_host in list(hk.keys()):
                        if stored_host == key_name or hk._hostname_matches(stored_host, key_name):
                            del hk[stored_host]
                            changed = True
            if changed:
                hk.save(path)
                removed_any = True
                logger.info("Removed old SSH host key for %s from %s", host_entry, path)
        except (OSError, paramiko.SSHException) as exc:
            logger.warning("Could not remove host key for %s from %s: %s", host_entry, path, redact_secrets(exc))
    return removed_any


def ensure_host_key_known(host: str, port: int = 22, known_hosts_path: Optional[str] = None, timeout: int = 8) -> bool:
    """
    Trust-On-First-Use (TOFU) helper:
    If `host` has NO entry in any known_hosts file yet, fetches its public host key and pins it.
    If an entry ALREADY exists, does NOTHING so RejectPolicy still catches MITM key changes.
    """
    host = str(host or "").strip()
    port_i = int(port or 22)
    kh_path = get_known_hosts_path(known_hosts_path)
    host_entry = f"[{host}]:{port_i}" if port_i != 22 else host
    host_keys_cls = getattr(paramiko, "HostKeys", None)
    if host_keys_cls is None:
        return False

    for path in _candidate_known_hosts_files(kh_path):
        if os.path.isfile(path):
            try:
                existing = host_keys_cls()
                existing.load(path)
                if existing.lookup(host_entry) or (port_i == 22 and existing.lookup(host)):
                    return True
            except (OSError, paramiko.SSHException):
                pass

    writable_path = _resolve_writable_known_hosts_path(kh_path)
    existing = host_keys_cls()
    if os.path.isfile(writable_path):
        try:
            existing.load(writable_path)
        except (OSError, paramiko.SSHException):
            pass

    transport = None
    try:
        sock = socket.create_connection((host, port_i), timeout=timeout)
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        if not key:
            return False
        existing.add(host_entry, key.get_name(), key)
        existing.save(writable_path)
        logger.info("Registered first-seen SSH host key for %s in %s", host_entry, writable_path)
        return True
    except (paramiko.SSHException, socket.timeout, OSError) as exc:
        logger.warning("Could not fetch first-seen SSH host key for %s: %s", host_entry, redact_secrets(exc))
        return False
    finally:
        if transport is not None:
            try:
                transport.close()
            except OSError:
                pass


def _connect_keyboard_interactive(
    ssh: paramiko.SSHClient,
    host: str,
    port: int,
    user: str,
    password: str,
    timeout: int,
) -> paramiko.SSHClient:
    """
    ESXi / PAM keyboard-interactive fallback while preserving strict RejectPolicy host-key checks.
    VMware ESXi frequently enforces keyboard-interactive (PAM) instead of plain password auth.
    """
    transport_cls = getattr(paramiko, "Transport", None)
    if transport_cls is None:
        raise paramiko.AuthenticationException("Keyboard-interactive fallback unavailable")

    sock = socket.create_connection((host, port), timeout=timeout)
    transport = transport_cls(sock)
    try:
        transport.banner_timeout = timeout
        transport.auth_timeout = timeout
        transport.start_client(timeout=timeout)

        server_key = transport.get_remote_server_key()
        host_entry = f"[{host}]:{port}" if port != 22 else host
        matched = False
        for hk in (ssh.get_host_keys(), getattr(ssh, '_system_host_keys', None)):
            if hk is None:
                continue
            entry = hk.lookup(host_entry) or (hk.lookup(host) if port == 22 else None)
            if entry:
                expected = entry.get(server_key.get_name())
                if expected is not None:
                    if expected == server_key:
                        matched = True
                        break
                    raise paramiko.BadHostKeyException(host_entry, server_key, expected)
        if not matched:
            raise paramiko.SSHException(f"Server {host_entry!r} not found in known_hosts")

        def _kbd_handler(title, instructions, prompt_list):
            return [password for _ in prompt_list]

        transport.auth_interactive(user, _kbd_handler)
        if not transport.is_authenticated():
            raise paramiko.AuthenticationException("Keyboard-interactive authentication failed")
        ssh._transport = transport
        return ssh
    except Exception:
        try:
            transport.close()
        except OSError:
            pass
        raise


def get_ssh_client(
    host: str,
    port: int = 22,
    user: str = "root",
    password: str = "",
    timeout: Optional[int] = None,
    known_hosts_path: Optional[str] = None,
    auto_register_first_seen: Optional[bool] = None,
) -> paramiko.SSHClient:
    """
    Creates a hardened Paramiko SSHClient using RejectPolicy and verified known_hosts.
    - Uses Trust-On-First-Use (TOFU) by default unless `SSH_STRICT_KNOWN_HOSTS=1` is set:
      first-ever connection pins the server's host key; subsequent key changes are always rejected (MITM protection).
    - Supports both standard password auth and VMware ESXi PAM keyboard-interactive auth.
    - Never logs passwords or accepts mismatched host keys.
    """
    host = str(host or "").strip()
    port_i = int(port or 22)
    user = (user or "root").strip()
    eff_timeout = int(timeout if timeout is not None else os.getenv("SSH_CONNECT_TIMEOUT", "15"))
    kh_path = get_known_hosts_path(known_hosts_path)

    if auto_register_first_seen is None:
        strict_flag = (os.getenv("SSH_STRICT_KNOWN_HOSTS", "0") or "").strip().lower()
        auto_register_first_seen = strict_flag not in {"1", "true", "yes", "on"}

    if auto_register_first_seen:
        ensure_host_key_known(host, port=port_i, known_hosts_path=kh_path, timeout=min(8, eff_timeout))

    ssh = paramiko.SSHClient()
    ssh.load_system_host_keys()
    loaded_any = False
    for candidate in _candidate_known_hosts_files(kh_path):
        if os.path.isfile(candidate):
            try:
                ssh.load_host_keys(candidate)
                loaded_any = True
            except (OSError, paramiko.SSHException) as exc:
                logger.warning("Failed to load SSH known_hosts file %s: %s", candidate, redact_secrets(exc))
    if not loaded_any:
        logger.warning(
            "SSH known_hosts file not found at %s; unknown hosts will be rejected (RejectPolicy).",
            kh_path,
        )

    ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        ssh.connect(
            host,
            port=port_i,
            username=user,
            password=password,
            timeout=eff_timeout,
            banner_timeout=eff_timeout,
            auth_timeout=eff_timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        return ssh
    except paramiko.BadHostKeyException as exc:
        logger.error("SSH host key mismatch for %s:%s (%s)", host, port_i, redact_secrets(exc, [password]))
        ssh.close()
        raise
    except paramiko.AuthenticationException:
        # Fallback for VMware ESXi / PAM hosts that require keyboard-interactive auth
        if password:
            try:
                logger.info("Retrying SSH via keyboard-interactive auth for %s@%s:%s", user, host, port_i)
                return _connect_keyboard_interactive(ssh, host, port_i, user, password, eff_timeout)
            except paramiko.BadHostKeyException as exc:
                logger.error("SSH host key mismatch for %s:%s (%s)", host, port_i, redact_secrets(exc, [password]))
                ssh.close()
                raise
            except (paramiko.SSHException, socket.timeout, OSError):
                pass
        logger.warning("SSH authentication failed for %s@%s:%s", user, host, port_i)
        ssh.close()
        raise
    except (paramiko.SSHException, socket.timeout, OSError) as exc:
        logger.error("SSH connection error to %s:%s: %s", host, port_i, redact_secrets(exc, [password]))
        ssh.close()
        raise


create_ssh_client = get_ssh_client


def get_vm_fallback_credentials(
    fallback_user: Optional[str] = None,
    fallback_password: Optional[str] = None,
) -> Tuple[str, str]:
    """Returns optional default management SSH credentials from arguments or env vars."""
    fb_u = (fallback_user if fallback_user is not None else os.getenv("VM_FALLBACK_SSH_USER", "")).strip()
    fb_p = (fallback_password if fallback_password is not None else os.getenv("VM_FALLBACK_SSH_PASSWORD", "")).strip()
    return fb_u, fb_p


def connect_vm_with_fallback(
    host: str,
    port: int = 22,
    user: str = "root",
    password: str = "",
    timeout: int = 10,
    fallback_user: Optional[str] = None,
    fallback_password: Optional[str] = None,
    auto_heal_host_key: bool = True,
) -> Tuple[paramiko.SSHClient, str, str]:
    """
    Connects to a managed VM using its primary (user, password) first.
    - If BadHostKeyException occurs (e.g. recycled IP from a rebuilt/deleted VM) and auto_heal_host_key=True,
      removes the stale host key and retries once.
    - If AuthenticationException occurs (e.g. customer changed root password) and fallback management
      credentials are configured (via Settings or VM_FALLBACK_SSH_USER/PASSWORD env vars), automatically
      retries with the fallback management user.
    Returns (ssh_client, effective_user, effective_password).
    """
    eff_u = (user or "root").strip()
    eff_p = password or ""
    fb_u, fb_p = get_vm_fallback_credentials(fallback_user, fallback_password)

    def _try_once(u: str, p: str) -> paramiko.SSHClient:
        try:
            return get_ssh_client(host, port=port, user=u, password=p, timeout=timeout, auto_register_first_seen=True)
        except paramiko.BadHostKeyException:
            if not auto_heal_host_key:
                raise
            remove_known_host_key(host, port=port)
            return get_ssh_client(host, port=port, user=u, password=p, timeout=timeout, auto_register_first_seen=True)

    try:
        ssh = _try_once(eff_u, eff_p)
        return ssh, eff_u, eff_p
    except paramiko.AuthenticationException:
        if fb_u and fb_p and (fb_u != eff_u or fb_p != eff_p):
            logger.info("Primary SSH auth failed for %s@%s:%s; retrying with fallback management user %s", eff_u, host, port, fb_u)
            ssh = _try_once(fb_u, fb_p)
            return ssh, fb_u, fb_p
        raise


def test_esxi_connection(host: str, port: int, user: str, password: str) -> Tuple[bool, str]:
    ssh = None
    try:
        ssh = get_ssh_client(host, port, user, password, timeout=12)
        _, stdout, _ = ssh.exec_command("vmware -v", timeout=10)
        version = stdout.read().decode("utf-8", errors="ignore").strip()
        return True, version or "Connected successfully"
    except paramiko.BadHostKeyException:
        return False, "کلید میزبان (Host Key) در known_hosts مطابقت ندارد؛ اگر سرور را مجدد نصب کرده‌اید روی دکمه «ریست کلید SSH» بزنید."
    except paramiko.AuthenticationException:
        return False, "احراز هویت SSH ناموفق بود (نام کاربری/رمز عبور اشتباه است یا دسترسی Password/PAM روی ESXi غیرفعال است)."
    except ConnectionRefusedError:
        return False, f"اتصال به پورت {port} رد شد (سرویس SSH روی ESXi فعال نیست یا پورت اشتباه است)."
    except socket.timeout:
        return False, f"زمان اتصال به {host}:{port} به پایان رسید (فایروال ESXi یا شبکه سرور پنل دسترسی را بسته است)."
    except (paramiko.SSHException, OSError) as exc:
        return False, redact_secrets(exc, [password])
    finally:
        if ssh is not None:
            try:
                ssh.close()
            except OSError:
                pass


def get_datastores(host: str, port: int, user: str, password: str) -> List[str]:
    datastores = []
    try:
        ssh = get_ssh_client(host, port, user, password, timeout=10)
        _, stdout, _ = ssh.exec_command("ls -1 /vmfs/volumes")
        lines = stdout.read().decode().splitlines()
        ssh.close()
        for line in lines:
            name = line.strip()
            if name and not re.match(r"^[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{12}$", name):
                datastores.append(name)
    except Exception as e:
        logger.error(f"Failed to list datastores on {host}: {e}")
    return datastores or ["datastore1"]


def get_vm_id_by_name(ssh: paramiko.SSHClient, vm_name: str) -> Optional[int]:
    _, stdout, _ = ssh.exec_command("vim-cmd vmsvc/getallvms")
    lines = stdout.read().decode().splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == vm_name and parts[0].isdigit():
            return int(parts[0])
    return None


def get_vnic_device_id(ssh: paramiko.SSHClient, vmid: int) -> int:
    """Finds the device ID of the first vNIC (usually 4000)."""
    try:
        _, stdout, _ = ssh.exec_command(f"vim-cmd vmsvc/device.getdevices {vmid}")
        output = stdout.read().decode()
        match = re.search(r"\(vim\.vm\.device\.VirtualEthernetCard\)\s*\{.*?key\s*=\s*(\d+)", output, re.DOTALL)
        if match:
            return int(match.group(1))
    except Exception as e:
        logger.warning(f"Failed to detect vNIC device id for VM {vmid}: {e}")
    return 4000


def set_vnic_connection(esxi_host: str, port: int, user: str, password: str, vmid: int, connected: bool) -> bool:
    """Connects or disconnects the vNIC on ESXi to suspend or restore network traffic."""
    try:
        ssh = get_ssh_client(esxi_host, port, user, password)
        dev_id = get_vnic_device_id(ssh, vmid)
        flag = 1 if connected else 0
        cmd = f"vim-cmd vmsvc/device.connection {vmid} {dev_id} {flag}"
        _, stdout, stderr = ssh.exec_command(cmd)
        err = stderr.read().decode().strip()
        ssh.close()
        if err:
            logger.error(f"Error changing vNIC state on VM {vmid}: {err}")
            return False
        logger.info(f"vNIC on VM {vmid} set to connected={connected}")
        return True
    except Exception as e:
        logger.error(f"Failed to change vNIC state for VM {vmid} on ESXi {esxi_host}: {e}")
        return False


def power_vm(esxi_host: str, port: int, user: str, password: str, vmid: int, action: str) -> Tuple[bool, str]:
    """Action can be 'on', 'off', 'reset', 'shutdown', 'reboot'."""
    cmd_map = {
        "on": f"vim-cmd vmsvc/power.on {vmid}",
        "off": f"vim-cmd vmsvc/power.off {vmid}",
        "reset": f"vim-cmd vmsvc/power.reset {vmid}",
        "shutdown": f"vim-cmd vmsvc/power.shutdown {vmid}",
        "reboot": f"vim-cmd vmsvc/power.reboot {vmid}",
    }
    cmd = cmd_map.get(action)
    if not cmd:
        return False, f"Unknown action {action}"

    try:
        ssh = get_ssh_client(esxi_host, port, user, password)
        _, stdout, stderr = ssh.exec_command(cmd)
        out = stdout.read().decode().strip()
        err = stderr.read().decode().strip()
        ssh.close()
        if err and "already powered on" not in err.lower() and "already powered off" not in err.lower():
            return False, err
        return True, out or "Success"
    except Exception as e:
        return False, str(e)


# ==============================================================================
# Pure-Python Cloud-Init NoCloud (seed.iso) Generator
# ==============================================================================
def _both16(val: int) -> bytes:
    return struct.pack("<H", val) + struct.pack(">H", val)


def _both32(val: int) -> bytes:
    return struct.pack("<I", val) + struct.pack(">I", val)


def _dir_record(extent_lba: int, data_len: int, flags: int, name_bytes: bytes) -> bytes:
    rec_len = 33 + len(name_bytes)
    if rec_len % 2 == 1:
        pad = b"\x00"
        rec_len += 1
    else:
        pad = b""
    date_bytes = bytes([126, 1, 1, 0, 0, 0, 0])
    rec = bytearray()
    rec.append(rec_len)
    rec.append(0)
    rec += _both32(extent_lba)
    rec += _both32(data_len)
    rec += date_bytes
    rec.append(flags)
    rec.append(0)
    rec.append(0)
    rec += _both16(1)
    rec.append(len(name_bytes))
    rec += name_bytes
    rec += pad
    return bytes(rec)


def build_cloud_init_iso(meta_data: str, user_data: str, network_config: str) -> bytes:
    """
    Pure-Python ISO9660 + Joliet generator with volume label 'CIDATA'
    for cloud-init NoCloud datasource. Zero external dependencies.
    """
    files = [
        ("meta-data", "METADATA.;1", meta_data.encode("utf-8")),
        ("network-config", "NETCFG.;1", network_config.encode("utf-8")),
        ("user-data", "USERDATA.;1", user_data.encode("utf-8")),
    ]
    sector_size = 2048
    curr_lba = 25
    file_extents = []
    for joliet_name, iso_name, content in files:
        sectors_needed = max(1, math.ceil(len(content) / sector_size))
        file_extents.append((joliet_name, iso_name, content, curr_lba, sectors_needed))
        curr_lba += sectors_needed
    total_sectors = curr_lba

    def make_root_dir(use_joliet: bool) -> bytes:
        dir_lba = 24 if use_joliet else 23
        entries = bytearray()
        for name_b in (b"\x00", b"\x01"):
            entries += _dir_record(dir_lba, sector_size, 2, name_b)
        for joliet_name, iso_name, content, lba, _ in file_extents:
            nb = joliet_name.encode("utf-16be") if use_joliet else iso_name.encode("ascii")
            entries += _dir_record(lba, len(content), 0, nb)
        return bytes(entries).ljust(sector_size, b"\x00")

    pvd_root = make_root_dir(False)
    svd_root = make_root_dir(True)

    def make_path_table(big_endian: bool, root_lba: int) -> bytes:
        endian = ">" if big_endian else "<"
        pt = struct.pack(f"{endian}BBIHB", 1, 0, root_lba, 1, 0) + b"\x00"
        return pt.ljust(sector_size, b"\x00")

    pvd_pt_l = make_path_table(False, 23)
    pvd_pt_m = make_path_table(True, 23)
    svd_pt_l = make_path_table(False, 24)
    svd_pt_m = make_path_table(True, 24)

    def make_vd(is_joliet: bool) -> bytes:
        vd = bytearray(sector_size)
        vd[0] = 2 if is_joliet else 1
        vd[1:6] = b"CD001"
        vd[6] = 1
        if is_joliet:
            vd[8:40] = (" " * 16).encode("utf-16be")
            vol_id = "CIDATA".encode("utf-16be")
            vd[40:72] = vol_id + (b"\x00\x20" * (16 - len("CIDATA")))
            vd[88:91] = b"%/E"
        else:
            vd[8:40] = b" " * 32
            vd[40:72] = b"CIDATA".ljust(32, b" ")
        vd[80:88] = _both32(total_sectors)
        vd[120:124] = _both16(1)
        vd[124:128] = _both16(1)
        vd[128:132] = _both16(sector_size)
        vd[132:140] = _both32(10)
        vd[140:144] = struct.pack("<I", 21 if is_joliet else 19)
        vd[148:152] = struct.pack(">I", 22 if is_joliet else 20)
        root_rec = _dir_record(24 if is_joliet else 23, sector_size, 2, b"\x00")
        vd[156 : 156 + len(root_rec)] = root_rec
        vd[881] = 1
        return bytes(vd)

    pvd = make_vd(False)
    svd = make_vd(True)
    vdst = bytearray(sector_size)
    vdst[0] = 255
    vdst[1:6] = b"CD001"
    vdst[6] = 1

    iso = bytearray(16 * sector_size)
    iso += pvd + svd + bytes(vdst)
    iso += pvd_pt_l + pvd_pt_m + svd_pt_l + svd_pt_m
    iso += pvd_root + svd_root
    for _, _, content, _, sectors_needed in file_extents:
        iso += content.ljust(sectors_needed * sector_size, b"\x00")
    return bytes(iso)


def generate_cloud_init_configs(
    vm_name: str,
    ssh_user: str,
    ssh_password: str,
    netplan_yaml: str,
) -> Tuple[str, str, str]:
    """Builds meta-data, user-data, and network-config for cloud-init."""
    instance_id = f"{vm_name}-{int(time.time())}"
    meta_data = f"instance-id: {instance_id}\nlocal-hostname: {vm_name}\n"

    # Configure user password, root SSH login & password auth
    if ssh_user == "root":
        user_block = ""
        chpasswd_list = f"    root:{ssh_password}"
        runcmd_pw = f"  - echo 'root:{ssh_password}' | chpasswd\n"
    else:
        user_block = (
            "users:\n"
            f"  - name: {ssh_user}\n"
            "    sudo: ALL=(ALL) NOPASSWD:ALL\n"
            "    shell: /bin/bash\n"
            "    lock_passwd: false\n"
        )
        chpasswd_list = f"    {ssh_user}:{ssh_password}\n    root:{ssh_password}"
        runcmd_pw = (
            f"  - echo 'root:{ssh_password}' | chpasswd\n"
            f"  - echo '{ssh_user}:{ssh_password}' | chpasswd\n"
        )

    user_data = (
        "#cloud-config\n"
        "disable_root: false\n"
        "ssh_pwauth: true\n"
        f"{user_block}"
        "chpasswd:\n"
        "  expire: false\n"
        "  list: |\n"
        f"{chpasswd_list}\n"
        "runcmd:\n"
        f"{runcmd_pw}"
        "  - sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config\n"
        "  - sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config\n"
        "  - systemctl restart ssh || systemctl restart sshd\n"
        "  - netplan apply\n"
        "  - (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vnstat sysstat || true) && (systemctl enable vnstat && systemctl restart vnstat || true)\n"
    )
    return meta_data, user_data, netplan_yaml


# ==============================================================================
# Netplan Generator & Remote Applier
# ==============================================================================
def _normalize_prefix(netmask_or_prefix: str) -> str:
    val = str(netmask_or_prefix or "24").strip().lstrip("/")
    if "." in val:
        try:
            import ipaddress
            return str(ipaddress.IPv4Network(f"0.0.0.0/{val}").prefixlen)
        except Exception:
            return "24"
    return val or "24"


def generate_netplan_yaml(
    primary_ipv4: str,
    gateway_ipv4: str,
    netmask_or_prefix: str = "24",
    extra_ips: Optional[List[str]] = None,
    ipv6: Optional[str] = None,
    ipv6_gateway: Optional[str] = None,
    nameservers: Optional[List[str]] = None,
    iface: str = "ens160",
) -> str:
    """Generates Ubuntu Netplan v2 YAML matching ESXi ens160 multi-IP format."""
    clean_ip = primary_ipv4.strip()
    prefix = _normalize_prefix(netmask_or_prefix)
    primary_addr = clean_ip if "/" in clean_ip else f"{clean_ip}/{prefix}"

    addresses: List[str] = []
    seen = set()

    def _add_addr(item: str):
        item = item.strip()
        if not item:
            return
        if "/" in item:
            ip_part, mask_part = item.split("/", 1)
            norm = f"{ip_part.strip()}/{_normalize_prefix(mask_part)}"
        else:
            norm = f"{item}/{prefix}"
        if norm not in seen:
            seen.add(norm)
            addresses.append(norm)

    _add_addr(primary_addr)
    if extra_ips:
        for eip in extra_ips:
            _add_addr(eip)

    if ipv6 and ipv6.strip():
        v6 = ipv6.strip()
        if v6 not in seen:
            seen.add(v6)
            addresses.append(v6)

    ns = nameservers or ["8.8.8.8", "8.8.4.4"]

    yaml_lines = [
        "network:",
        "    ethernets:",
        f"        {iface}:",
        "            addresses:",
    ]
    for addr in addresses:
        yaml_lines.append(f"            - {addr}")

    yaml_lines.append("            nameservers:")
    yaml_lines.append("                addresses:")
    for n in ns:
        yaml_lines.append(f"                - {n}")
    yaml_lines.append("                search: []")

    yaml_lines.append("            routes:")
    yaml_lines.append("            -   to: default")
    yaml_lines.append(f"                via: {gateway_ipv4.strip()}")

    if ipv6_gateway and ipv6_gateway.strip():
        yaml_lines.append("            -   to: ::/0")
        yaml_lines.append(f"                via: {ipv6_gateway.strip()}")

    yaml_lines.append("    version: 2")
    yaml_lines.append("")

    return "\n".join(yaml_lines)


def _exec_wait(ssh: paramiko.SSHClient, cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
    """Executes an SSH command synchronously and returns (exit_code, stdout, stderr)."""
    _, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
    exit_code = stdout.channel.recv_exit_status()
    out = stdout.read().decode("utf-8", errors="ignore").strip()
    err = stderr.read().decode("utf-8", errors="ignore").strip()
    return exit_code, out, err


def ensure_vm_powered_on(ssh: paramiko.SSHClient, vmid: int, max_attempts: int = 3) -> Tuple[bool, str]:
    """
    Synchronously powers on an ESXi VM, auto-answers any pending VMware question
    (e.g. 'I Copied It' / msg.uuid.altered), and verifies power.getstate == 'Powered on'.
    """
    last_msg = ""
    for attempt in range(1, max_attempts + 1):
        rc, out, err = _exec_wait(ssh, f"vim-cmd vmsvc/power.on {int(vmid)}", timeout=30)
        last_msg = err or out

        # Auto-answer any pending VM question (e.g. UUID copied/moved prompt)
        _, msg_out, _ = _exec_wait(ssh, f"vim-cmd vmsvc/message {int(vmid)}", timeout=15)
        if msg_out and "No message" not in msg_out:
            m_id = re.search(r"Virtual machine message\s+(\d+):", msg_out)
            if m_id:
                _exec_wait(ssh, f"vim-cmd vmsvc/message {int(vmid)} {m_id.group(1)} 2", timeout=15)
                time.sleep(1)

        _, state_out, _ = _exec_wait(ssh, f"vim-cmd vmsvc/power.getstate {int(vmid)}", timeout=15)
        if "Powered on" in state_out:
            return True, f"VM {vmid} powered on (attempt {attempt})"

        logger.warning(
            "VM %s not powered on yet after attempt %d/%d (rc=%s, state=%s, msg=%s)",
            vmid,
            attempt,
            max_attempts,
            rc,
            state_out.replace("\n", " "),
            last_msg,
        )
        time.sleep(2)

    return False, f"VM {vmid} did not reach Powered on state: {last_msg or 'unknown ESXi state'}"


def _extract_ipv4_cidrs_from_netplan(netplan_content: str) -> List[str]:
    """Extracts all IPv4 CIDR entries (e.g. '1.2.3.4/25') from generated Netplan YAML."""
    return re.findall(r"-\s*(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", netplan_content or "")


def apply_netplan_to_vm(
    vm_ip: str,
    ssh_user: str,
    ssh_password: str,
    netplan_content: str,
    ssh_port: int = 22,
    timeout: int = 15,
    extra_cidrs_to_verify: Optional[List[str]] = None,
    new_primary_ip: Optional[str] = None,
    fallback_user: Optional[str] = None,
    fallback_password: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Applies Netplan YAML directly on the target Linux VM via SSH, locks cloud-init network config,
    and verifies the result:
    - Primary IP Change (when `vm_ip` is being replaced by `new_primary_ip`):
      Stages the Netplan file, launches `netplan apply` detached via `nohup` so the old SSH
      session returns immediately (never hanging for 30s+ and causing Gunicorn 500 timeouts),
      then probes the new IP briefly.
    - Add Extra IP (when `vm_ip` stays on the NIC):
      Runs `netplan apply` + `ip addr replace` synchronously and verifies every expected IPv4
      address is actually bound on the active NIC.
    """
    ssh = None
    try:
        clean_old_ip = str(vm_ip or "").strip()
        all_netplan_cidrs = _extract_ipv4_cidrs_from_netplan(netplan_content)
        all_netplan_ips = [c.split("/")[0] for c in all_netplan_cidrs]
        target_new_ip = (str(new_primary_ip).strip() if new_primary_ip else (all_netplan_ips[0] if all_netplan_ips else ""))
        is_primary_ip_change = bool(
            clean_old_ip
            and target_new_ip
            and clean_old_ip != target_new_ip
            and clean_old_ip not in all_netplan_ips
        )

        ssh, ssh_user, ssh_password = connect_vm_with_fallback(
            clean_old_ip,
            port=ssh_port,
            user=ssh_user or "root",
            password=ssh_password or "",
            timeout=timeout,
            fallback_user=fallback_user,
            fallback_password=fallback_password,
            auto_heal_host_key=True,
        )

        # Auto-detect active NIC on VM so ens160/ens192/eth0 always matches
        _, detected_nic, _ = _exec_wait(
            ssh,
            "ip -o -4 route show to default | awk '{print $5}' | head -n 1",
            timeout=8,
        )
        if not detected_nic:
            _, detected_nic, _ = _exec_wait(
                ssh,
                "ip -o link show up | awk -F': ' '$2 != \"lo\" {print $2; exit}'",
                timeout=8,
            )
        detected_nic = (detected_nic or "ens160").strip()
        if not re.match(r"^[a-zA-Z0-9_.:-]+$", detected_nic):
            detected_nic = "ens160"

        if detected_nic != "ens160" and "        ens160:" in netplan_content:
            netplan_content = netplan_content.replace("        ens160:", f"        {detected_nic}:", 1)

        sftp = ssh.open_sftp()
        with sftp.file("/tmp/50-cloud-init.yaml", "w") as f:
            f.write(netplan_content)
        with sftp.file("/tmp/99-disable-network-config.cfg", "w") as f:
            f.write("network: {config: disabled}\n")
        sftp.close()

        expected_cidrs = list(extra_cidrs_to_verify or _extract_ipv4_cidrs_from_netplan(netplan_content))
        safe_cidrs = [c for c in expected_cidrs if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$", c)]
        ip_bind_cmds = " && ".join(
            f"ip addr replace {shlex.quote(cidr)} dev {shlex.quote(detected_nic)}" for cidr in safe_cidrs
        )

        stage_sh = (
            "mkdir -p /etc/cloud/cloud.cfg.d /etc/netplan/backup && "
            "for f in /etc/netplan/*.yaml; do "
            "[ -e \"$f\" ] && [ \"$f\" != \"/etc/netplan/50-cloud-init.yaml\" ] && mv \"$f\" /etc/netplan/backup/ || true; "
            "done && "
            "mv /tmp/99-disable-network-config.cfg /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg && "
            "mv /tmp/50-cloud-init.yaml /etc/netplan/50-cloud-init.yaml && "
            "chmod 600 /etc/netplan/50-cloud-init.yaml"
        )

        def _wrap_sudo(script: str) -> str:
            if (ssh_user or "root").strip() == "root":
                return script
            return f"echo {shlex.quote(ssh_password or '')} | sudo -S -p '' bash -c {shlex.quote(script)}"

        if is_primary_ip_change:
            # Stage Netplan first (still on old IP, returns immediately)
            rc_stage, _, err_stage = _exec_wait(ssh, _wrap_sudo(stage_sh), timeout=12)
            if rc_stage != 0:
                return False, f"خطا در آماده‌سازی فایل Netplan روی سرور: {err_stage[:140]}"

            # Launch `netplan apply` detached so SSH exits cleanly BEFORE old_ip drops!
            apply_bg = "sleep 1; if command -v netplan >/dev/null 2>&1; then netplan apply; fi"
            if ip_bind_cmds:
                apply_bg += f"; {ip_bind_cmds} || true"
            detach_cmd = f"nohup bash -c {shlex.quote(apply_bg)} >/dev/null 2>&1 </dev/null &"
            _exec_wait(ssh, _wrap_sudo(detach_cmd), timeout=8)
            try:
                ssh.close()
            except OSError:
                pass
            ssh = None

            # Brief non-blocking verification probe on the NEW primary IP
            time.sleep(2.5)
            new_reachable = False
            try:
                probe = socket.create_connection((target_new_ip, int(ssh_port or 22)), timeout=4)
                probe.close()
                new_reachable = True
            except OSError:
                new_reachable = False

            if new_reachable:
                return True, f"آی‌پی اصلی سرور با موفقیت روی {detected_nic} به {target_new_ip} تغییر یافت و اتصال جدید تایید شد."
            return True, f"تغییر آی‌پی به {target_new_ip} روی {detected_nic} اعمال شد (در حال همگام‌سازی شبکه)."

        # Standard path (Add Extra IP / Same Primary IP): SSH stays alive!
        inner_sh = stage_sh + " && if command -v netplan >/dev/null 2>&1; then netplan apply; else true; fi"
        if ip_bind_cmds:
            inner_sh += f" && ({ip_bind_cmds} || true)"

        exit_code, _, err = _exec_wait(ssh, _wrap_sudo(inner_sh), timeout=20)

        # Verify every expected IPv4 is actually present on the interface
        _, addr_out, _ = _exec_wait(ssh, f"ip -4 addr show dev {shlex.quote(detected_nic)}", timeout=8)
        missing_ips = [cidr.split("/")[0] for cidr in safe_cidrs if cidr.split("/")[0] not in addr_out]
        if missing_ips and ip_bind_cmds:
            _exec_wait(ssh, _wrap_sudo(ip_bind_cmds), timeout=12)
            _, addr_out, _ = _exec_wait(ssh, f"ip -4 addr show dev {shlex.quote(detected_nic)}", timeout=8)
            missing_ips = [cidr.split("/")[0] for cidr in safe_cidrs if cidr.split("/")[0] not in addr_out]

        if missing_ips:
            return False, f"آی‌پی‌های زیر روی کارت شبکه {detected_nic} اعمال نشدند: {', '.join(missing_ips)} ({err[:120]})"
        if exit_code != 0 and not safe_cidrs:
            return False, err or f"netplan apply exited with code {exit_code}"
        return True, f"تنظیمات شبکه و آی‌پی‌ها با موفقیت روی {detected_nic} اعمال و تایید شد."
    except paramiko.AuthenticationException:
        return False, "رمز عبور SSH سرور اشتباه است (اگر رمز سرور را عوض کرده‌اید، از پنل هماهنگ کنید)."
    except paramiko.BadHostKeyException:
        return False, "کلید میزبان (Host Key) سرور با known_hosts مطابقت ندارد."
    except (paramiko.SSHException, socket.timeout, OSError) as e:
        safe_err = redact_secrets(e, [ssh_password or ""])
        logger.error("apply_netplan_to_vm SSH error on %s: %s", vm_ip, safe_err)
        return False, safe_err
    finally:
        if ssh is not None:
            try:
                ssh.close()
            except OSError:
                pass

# ==============================================================================
# ESXi VM Creation & Rebuild (with Cloud-Init seed.iso)
# ==============================================================================
def create_vm_on_esxi(
    esxi_host: str,
    esxi_port: int,
    esxi_user: str,
    esxi_password: str,
    vm_name: str,
    cpus: int,
    ram_mb: int,
    disk_gb: int,
    datastore: str,
    template_vmdk: str,
    network_name: str = "VM Network",
    mac_address: Optional[str] = None,
    seed_iso_bytes: Optional[bytes] = None,
) -> Tuple[bool, Optional[int], str]:
    """
    Creates a new VM on ESXi with optional cloud-init seed.iso attached on ide1:0.
    """
    clean_vm_name = re.sub(r"[^a-zA-Z0-9_-]", "_", vm_name.strip())
    vm_dir = f"/vmfs/volumes/{datastore}/{clean_vm_name}"
    vmx_path = f"{vm_dir}/{clean_vm_name}.vmx"
    vmdk_path = f"{vm_dir}/{clean_vm_name}.vmdk"
    iso_path = f"{vm_dir}/seed.iso"

    try:
        ssh = get_ssh_client(esxi_host, esxi_port, esxi_user, esxi_password)

        _, _, stderr = ssh.exec_command(f"mkdir -p '{vm_dir}'")
        err = stderr.read().decode().strip()
        if err:
            ssh.close()
            return False, None, f"Failed to create VM directory: {err}"

        clone_cmd = f"vmkfstools -i '{template_vmdk}' -d thin '{vmdk_path}'"
        _, stdout, stderr = ssh.exec_command(clone_cmd)
        exit_rc = stdout.channel.recv_exit_status()
        clone_out = stdout.read().decode(errors="ignore")
        err = stderr.read().decode(errors="ignore").strip()
        # Verify the cloned VMDK actually exists before registering VM
        _, chk_out, _ = ssh.exec_command(f"test -f '{vmdk_path}' && echo OK || echo MISSING")
        vmdk_exists = "OK" in chk_out.read().decode(errors="ignore")
        if (exit_rc != 0 or not vmdk_exists) and "already exists" not in err:
            ssh.close()
            return False, None, f"Failed to clone VMDK ({template_vmdk}): {err or clone_out or 'VMDK missing after clone'}"

        if disk_gb and disk_gb > 0:
            ssh.exec_command(f"vmkfstools -X {disk_gb}G '{vmdk_path}'")

        sftp = ssh.open_sftp()
        cdrom_block = ""
        if seed_iso_bytes:
            with sftp.file(iso_path, "wb") as f:
                f.write(seed_iso_bytes)
            cdrom_block = (
                'ide1:0.present = "TRUE"\n'
                'ide1:0.deviceType = "cdrom-image"\n'
                'ide1:0.fileName = "seed.iso"\n'
                'ide1:0.startConnected = "TRUE"\n'
            )

        mac_config = 'ethernet0.addressType = "generated"'
        if mac_address and mac_address.strip():
            mac_config = f'ethernet0.addressType = "static"\nethernet0.address = "{mac_address.strip()}"'

        vmx_content = f"""\
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "13"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"
vmci0.present = "TRUE"
hpet0.present = "TRUE"
displayName = "{clean_vm_name}"
guestOS = "ubuntu64Guest"
memSize = "{ram_mb}"
numvcpus = "{cpus}"
scsi0.present = "TRUE"
scsi0.virtualDev = "lsilogic"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "{clean_vm_name}.vmdk"
scsi0:0.deviceType = "scsi-hardDisk"
{cdrom_block}ethernet0.present = "TRUE"
ethernet0.virtualDev = "vmxnet3"
ethernet0.networkName = "{network_name}"
{mac_config}
ethernet0.startConnected = "TRUE"
ethernet0.connected = "TRUE"
powerType.powerOff = "soft"
powerType.reset = "soft"
powerType.suspend = "soft"
uuid.action = "create"
"""
        with sftp.file(vmx_path, "w") as f:
            f.write(vmx_content)
        sftp.close()

        _exec_wait(ssh, f"chmod 755 '{vm_dir}' && chmod 644 '{vmx_path}'", timeout=15)
        reg_cmd = f"vim-cmd solo/registervm '{vmx_path}'"
        _, reg_out, reg_err = _exec_wait(ssh, reg_cmd, timeout=30)

        vmid = int(reg_out) if reg_out.isdigit() else get_vm_id_by_name(ssh, clean_vm_name)
        if not vmid:
            ssh.close()
            return False, None, f"Failed to register VM: {reg_err or reg_out}"

        ok_on, on_msg = ensure_vm_powered_on(ssh, vmid, max_attempts=3)
        ssh.close()
        if not ok_on:
            logger.error("VM %s (VMID %s) registered but failed to power on: %s", clean_vm_name, vmid, on_msg)
            return True, vmid, f"VM {clean_vm_name} created (VMID {vmid}) but power-on warning: {on_msg}"
        return True, vmid, f"VM {clean_vm_name} created and powered on with VMID {vmid}"
    except Exception as e:
        return False, None, str(e)


def rebuild_vm_on_esxi(
    esxi_host: str,
    esxi_port: int,
    esxi_user: str,
    esxi_password: str,
    vmid: int,
    vm_name: str,
    datastore: str,
    template_vmdk: str,
    disk_gb: Optional[int] = None,
    seed_iso_bytes: Optional[bytes] = None,
) -> Tuple[bool, str]:
    """Rebuilds an existing VM and refreshes cloud-init seed.iso if provided."""
    clean_vm_name = re.sub(r"[^a-zA-Z0-9_-]", "_", vm_name.strip())
    vm_dir = f"/vmfs/volumes/{datastore}/{clean_vm_name}"
    vmdk_path = f"{vm_dir}/{clean_vm_name}.vmdk"
    iso_path = f"{vm_dir}/seed.iso"

    try:
        ssh = get_ssh_client(esxi_host, esxi_port, esxi_user, esxi_password)

        ssh.exec_command(f"vim-cmd vmsvc/power.off {vmid}")
        time.sleep(3)

        ssh.exec_command(f"vmkfstools -U '{vmdk_path}'")
        time.sleep(1)

        clone_cmd = f"vmkfstools -i '{template_vmdk}' -d thin '{vmdk_path}'"
        _, stdout, stderr = ssh.exec_command(clone_cmd)
        clone_out = stdout.read().decode()
        err = stderr.read().decode().strip()
        if err and "Cloning done with exit code 0" not in clone_out:
            ssh.close()
            return False, f"Failed to re-clone VMDK: {err}"

        if disk_gb and disk_gb > 0:
            ssh.exec_command(f"vmkfstools -X {disk_gb}G '{vmdk_path}'")

        if seed_iso_bytes:
            sftp = ssh.open_sftp()
            with sftp.file(iso_path, "wb") as f:
                f.write(seed_iso_bytes)
            sftp.close()

        ok_on, on_msg = ensure_vm_powered_on(ssh, vmid, max_attempts=3)
        ssh.close()
        if not ok_on:
            return True, f"VM {clean_vm_name} rebuilt, power-on warning: {on_msg}"
        return True, f"VM {clean_vm_name} successfully rebuilt and powered on"
    except Exception as e:
        return False, str(e)


# ==============================================================================
# ESXi Snapshot Management
# ==============================================================================
def list_snapshots(esxi_host: str, port: int, user: str, password: str, vmid: int) -> Tuple[bool, List[Dict[str, Any]], str]:
    """Parses `vim-cmd vmsvc/snapshot.get <vmid>` into a flat list of snapshots."""
    try:
        ssh = get_ssh_client(esxi_host, port, user, password)
        _, stdout, stderr = ssh.exec_command(f"vim-cmd vmsvc/snapshot.get {vmid}")
        output = stdout.read().decode()
        err = stderr.read().decode().strip()
        ssh.close()
        if err and "Get Snapshot" not in output:
            return False, [], err

        snapshots: List[Dict[str, Any]] = []
        current: Dict[str, Any] = {}
        for raw_line in output.splitlines():
            line = raw_line.strip().lstrip("|-")
            if line.startswith("Snapshot Name"):
                if current and "id" in current:
                    snapshots.append(current)
                current = {"name": line.split(":", 1)[1].strip()}
            elif line.startswith("Snapshot Id") and current is not None:
                val = line.split(":", 1)[1].strip()
                current["id"] = int(val) if val.isdigit() else val
            elif line.startswith("Snapshot Desciption") or line.startswith("Snapshot Description"):
                current["description"] = line.split(":", 1)[1].strip()
            elif line.startswith("Snapshot Created On"):
                current["created_on"] = line.split(":", 1)[1].strip()
            elif line.startswith("Snapshot State"):
                current["state"] = line.split(":", 1)[1].strip()
        if current and "id" in current:
            snapshots.append(current)

        return True, snapshots, "OK"
    except Exception as e:
        return False, [], str(e)


def create_snapshot(
    esxi_host: str, port: int, user: str, password: str, vmid: int, name: str, description: str = ""
) -> Tuple[bool, str]:
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", name.strip()) or f"snap_{int(time.time())}"
    safe_desc = description.replace('"', "'").strip()
    try:
        ssh = get_ssh_client(esxi_host, port, user, password)
        cmd = f'vim-cmd vmsvc/snapshot.create {vmid} "{safe_name}" "{safe_desc}" 0 0'
        _, stdout, stderr = ssh.exec_command(cmd)
        out = stdout.read().decode().strip()
        err = stderr.read().decode().strip()
        ssh.close()
        if err:
            return False, err
        return True, out or "Snapshot created"
    except Exception as e:
        return False, str(e)


def revert_snapshot(esxi_host: str, port: int, user: str, password: str, vmid: int, snapshot_id: int) -> Tuple[bool, str]:
    try:
        ssh = get_ssh_client(esxi_host, port, user, password)
        cmd = f"vim-cmd vmsvc/snapshot.revert {vmid} {int(snapshot_id)} 0"
        _, stdout, stderr = ssh.exec_command(cmd)
        out = stdout.read().decode().strip()
        err = stderr.read().decode().strip()
        ssh.close()
        if err:
            return False, err
        return True, out or "Reverted to snapshot"
    except Exception as e:
        return False, str(e)


def remove_snapshot(esxi_host: str, port: int, user: str, password: str, vmid: int, snapshot_id: int) -> Tuple[bool, str]:
    try:
        ssh = get_ssh_client(esxi_host, port, user, password)
        cmd = f"vim-cmd vmsvc/snapshot.remove {vmid} {int(snapshot_id)}"
        _, stdout, stderr = ssh.exec_command(cmd)
        out = stdout.read().decode().strip()
        err = stderr.read().decode().strip()
        ssh.close()
        if err:
            return False, err
        return True, out or "Snapshot removed"
    except Exception as e:
        return False, str(e)


# ==============================================================================
# Automated ESXi VM Hardware Upgrade (CPU, RAM, SSD Disk)
# ==============================================================================
def upgrade_vm_resources_on_esxi(
    esxi_host: str,
    esxi_port: int,
    esxi_user: str,
    esxi_password: str,
    vmid: int,
    vm_name: str,
    datastore: str,
    new_cpus: int,
    new_ram_mb: int,
    new_disk_gb: int,
    expand_disk: bool = False,
) -> Tuple[bool, str]:
    clean_vm_name = re.sub(r"[^a-zA-Z0-9_-]", "_", (vm_name or f"vm_{vmid}").strip())
    vm_dir = f"/vmfs/volumes/{datastore}/{clean_vm_name}"
    vmx_path = f"{vm_dir}/{clean_vm_name}.vmx"
    vmdk_path = f"{vm_dir}/{clean_vm_name}.vmdk"

    try:
        ssh = get_ssh_client(esxi_host, esxi_port, esxi_user, esxi_password)
        ssh.exec_command(f"vim-cmd vmsvc/power.off {int(vmid)}")
        time.sleep(3)

        sftp = ssh.open_sftp()
        try:
            with sftp.file(vmx_path, "r") as f:
                vmx_raw = f.read().decode("utf-8", errors="ignore")
        except Exception:
            sftp.close()
            ssh.close()
            return False, f"فایل VMX در مسیر {vmx_path} یافت نشد."

        lines = []
        found_cpu = False
        found_ram = False
        for line in vmx_raw.splitlines():
            if line.strip().startswith("numvcpus"):
                lines.append(f'numvcpus = "{int(new_cpus)}"')
                found_cpu = True
            elif line.strip().startswith("memSize"):
                lines.append(f'memSize = "{int(new_ram_mb)}"')
                found_ram = True
            else:
                lines.append(line)
        if not found_cpu:
            lines.append(f'numvcpus = "{int(new_cpus)}"')
        if not found_ram:
            lines.append(f'memSize = "{int(new_ram_mb)}"')

        with sftp.file(vmx_path, "w") as f:
            f.write("\n".join(lines) + "\n")
        sftp.close()

        if expand_disk and new_disk_gb > 0:
            _exec_wait(ssh, f"vmkfstools -X {int(new_disk_gb)}G '{vmdk_path}'", timeout=60)

        _exec_wait(ssh, f"vim-cmd vmsvc/reload {int(vmid)}", timeout=20)
        time.sleep(1)
        ensure_vm_powered_on(ssh, int(vmid), max_attempts=3)
        ssh.close()
        return True, f"منابع ماشین مجازی #{vmid} به {new_cpus} Core / {int(new_ram_mb/1024)}GB RAM / {new_disk_gb}GB SSD ارتقا یافت."
    except Exception as e:
        return False, str(e)


def expand_linux_partition_via_ssh(
    vm_ip: str,
    ssh_user: str,
    ssh_password: str,
    ssh_port: int = 22,
    retries: int = 6,
    delay_sec: int = 5,
) -> Tuple[bool, str]:
    """
    Waits briefly for VM SSH after ESXi disk expansion and runs growpart + resize2fs/xfs_growfs
    so the Linux OS immediately sees the added SSD space without manual commands.
    """
    if not vm_ip or "در انتظار" in str(vm_ip):
        return False, "آی‌پی معتبر برای اتصال SSH جهت گسترش پارتیشن وجود ندارد."

    remote_script = (
        "for d in /sys/class/scsi_disk/*/device/rescan; do echo 1 > \"$d\" 2>/dev/null || true; done; "
        "ROOT_SRC=$(findmnt -n -o SOURCE /); "
        "if [[ \"$ROOT_SRC\" =~ ^(/dev/[a-zA-Z0-9]+)p?([0-9]+)$ ]]; then "
        "DISK=\"${BASH_REMATCH[1]}\"; PART=\"${BASH_REMATCH[2]}\"; "
        "if [[ \"$ROOT_SRC\" == /dev/nvme* ]]; then DISK=\"${ROOT_SRC%p*}\"; fi; "
        "command -v growpart >/dev/null 2>&1 && growpart \"$DISK\" \"$PART\" || true; "
        "fi; "
        "FSTYPE=$(findmnt -n -o FSTYPE /); "
        "if [ \"$FSTYPE\" = \"xfs\" ]; then xfs_growfs / || true; else resize2fs \"$ROOT_SRC\" || true; fi"
    )

    last_err = ""
    for _ in range(retries):
        try:
            ssh = get_ssh_client(vm_ip, port=ssh_port, user=ssh_user or "root", password=ssh_password or "", timeout=10)
            quoted_pw = shlex.quote(ssh_password or "")
            quoted_script = shlex.quote(remote_script)
            cmd = f"echo {quoted_pw} | sudo -S bash -c {quoted_script}"
            _, stdout, stderr = ssh.exec_command(cmd, timeout=25)
            stdout.read()
            err = stderr.read().decode(errors="ignore").strip()
            ssh.close()
            return True, "پارتیشن سیستم‌عامل به صورت خودکار گسترش یافت." if not err else f"پارتیشن گسترش یافت ({err[:80]})"
        except (paramiko.SSHException, socket.timeout, OSError) as e:
            last_err = redact_secrets(e, [ssh_password or ""])
            logger.warning("SSH partition expand attempt failed on %s: %s", vm_ip, last_err)
            time.sleep(delay_sec)
    return False, f"اتصال SSH پس از ارتقا برقرار نشد: {last_err}"


# ==============================================================================
# ESXi-Level vNIC Traffic Monitoring (No Guest SSH / Password Needed!)
# ==============================================================================
def get_vm_network_stats_on_esxi(
    esxi_host: str,
    esxi_port: int,
    esxi_user: str,
    esxi_password: str,
    vm_name: str,
) -> Tuple[bool, int, int, str]:
    """
    Reads live VM network counters directly from the ESXi virtual switch via `esxcli`.
    On ESXi virtual switch ports:
      - `Bytes Tx` (switch -> VM) is the VM's Download traffic.
      - `Bytes Rx` (VM -> switch) is the VM's Upload traffic.
    Returns (success, download_bytes, upload_bytes, message).
    """
    clean_name = re.sub(r"[^a-zA-Z0-9_-]", "_", (vm_name or "").strip())
    if not clean_name and not vm_name:
        return False, 0, 0, "نام ماشین مجازی مشخص نیست."

    try:
        ssh = get_ssh_client(esxi_host, esxi_port, esxi_user, esxi_password, timeout=10)
        # Find World ID matching either exact vm_name or sanitized clean_name
        _, stdout, _ = ssh.exec_command("esxcli network vm list")
        vm_list_out = stdout.read().decode("utf-8", errors="ignore")

        world_id = None
        target_raw = (vm_name or "").strip()
        for line in vm_list_out.splitlines():
            m_row = re.match(r"^\s*(\d+)\s+(.+?)\s+\d+\s+", line)
            if m_row:
                row_wid = m_row.group(1)
                row_name = m_row.group(2).strip()
                if row_name == target_raw or row_name == clean_name:
                    world_id = row_wid
                    break
                continue
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0].isdigit():
                row_name = parts[1]
                if row_name == target_raw or row_name == clean_name:
                    world_id = parts[0]
                    break

        if not world_id:
            ssh.close()
            return False, 0, 0, "ماشین مجازی در لیست شبکه ESXi فعال نیست (احتمالاً خاموش است)."

        _, stdout, _ = ssh.exec_command(f"esxcli network vm port list -w {world_id}")
        port_list_out = stdout.read().decode("utf-8", errors="ignore")

        port_ids = []
        for line in port_list_out.splitlines():
            m = re.match(r"^\s*Port ID:\s*(\d+)", line)
            if m:
                port_ids.append(m.group(1))

        if not port_ids:
            ssh.close()
            return False, 0, 0, "پورت شبکه مجازی برای این VM یافت نشد."

        total_dl_bytes = 0
        total_ul_bytes = 0
        parsed_any = False
        for pid in port_ids:
            _, stdout, _ = ssh.exec_command(f"esxcli network port stats get -p {pid}")
            stats_out = stdout.read().decode("utf-8", errors="ignore")
            # On ESXi vSwitch port stats:
            # - "Bytes sent" (vSwitch -> VM) is VM Download
            # - "Bytes received" (VM -> vSwitch) is VM Upload
            tx_m = re.search(r"Bytes (?:sent|Tx):\s*(\d+)", stats_out, re.IGNORECASE)
            rx_m = re.search(r"Bytes (?:received|Rx):\s*(\d+)", stats_out, re.IGNORECASE)
            if tx_m:
                total_dl_bytes += int(tx_m.group(1))
                parsed_any = True
            if rx_m:
                total_ul_bytes += int(rx_m.group(1))
                parsed_any = True

        ssh.close()
        if not parsed_any:
            return False, 0, 0, "آمار پورت از ESXi قابل خواندن نبود."
        return True, total_dl_bytes, total_ul_bytes, "OK"
    except Exception as e:
        return False, 0, 0, str(e)


def enable_vm_vnc_on_esxi(
    esxi_host: str,
    port: int,
    user: str,
    password: str,
    vmid: int,
    vnc_port: int,
    vnc_password: str,
) -> Tuple[bool, str]:
    """Enables VNC RemoteDisplay in the VM's .vmx file on ESXi and reloads the VM config."""
    try:
        ssh = get_ssh_client(esxi_host, port, user, password, timeout=15)
        try:
            _, out, _ = ssh.exec_command(f"vim-cmd vmsvc/get.config {int(vmid)} | grep -i vmPathName | head -n 1")
            vmx_line = out.read().decode("utf-8", errors="ignore").strip()
            # Fallback: find vmx via getallvms
            _, out2, _ = ssh.exec_command(f"vim-cmd vmsvc/getallvms | awk '$1=={int(vmid)} {{print $3, $4}}'")
            all_line = out2.read().decode("utf-8", errors="ignore").strip()
            # Extract [datastore] path/to/vm.vmx
            import re as _re
            m = _re.search(r"\[([^\]]+)\]\s+(\S+\.vmx)", all_line)
            if not m:
                _, out3, _ = ssh.exec_command(f"vim-cmd vmsvc/get.summary {int(vmid)} | grep -i vmPathName")
                s_line = out3.read().decode("utf-8", errors="ignore")
                m = _re.search(r"\[([^\]]+)\]\s+(\S+\.vmx)", s_line)
            if not m:
                return False, "مسیر فایل VMX ماشین مجازی روی ESXi یافت نشد."

            ds_name, rel_vmx = m.group(1), m.group(2)
            vmx_abs = f"/vmfs/volumes/{ds_name}/{rel_vmx}"

            cmds = [
                f"sed -i '/RemoteDisplay\.vnc\./d' '{vmx_abs}'",
                f"echo 'RemoteDisplay.vnc.enabled = \"TRUE\"' >> '{vmx_abs}'",
                f"echo 'RemoteDisplay.vnc.port = \"{int(vnc_port)}\"' >> '{vmx_abs}'",
                f"echo 'RemoteDisplay.vnc.password = \"{vnc_password}\"' >> '{vmx_abs}'",
                f"vim-cmd vmsvc/reload {int(vmid)}",
                "esxcli network firewall ruleset set --enabled=true --ruleset-id=gdbserver >/dev/null 2>&1 || true",
            ]
            full_cmd = " && ".join(cmds)
            _, _, stderr = ssh.exec_command(full_cmd)
            err_txt = stderr.read().decode("utf-8", errors="ignore").strip()
            if err_txt and "Permission denied" in err_txt:
                return False, f"خطای دسترسی در ESXi: {err_txt}"
            return True, f"پورت VNC ({vnc_port}) روی فایل VMX فعال شد."
        finally:
            ssh.close()
    except Exception as ex:
        return False, f"خطا در اتصال به ESXi: {ex}"


def get_vm_power_state(esxi_host: str, port: int, user: str, password: str, vmid: int) -> str:
    """Returns 'on', 'off', or 'unknown' by querying vim-cmd vmsvc/power.getstate."""
    try:
        ssh = get_ssh_client(esxi_host, port, user, password, timeout=10)
        try:
            _, stdout, _ = ssh.exec_command(f"vim-cmd vmsvc/power.getstate {int(vmid)}")
            out = stdout.read().decode("utf-8", errors="ignore").lower()
            if "powered on" in out:
                return "on"
            if "powered off" in out or "suspended" in out:
                return "off"
            return "unknown"
        finally:
            ssh.close()
    except Exception:
        return "unknown"


def delete_vm_from_esxi(
    esxi_host: str,
    port: int,
    user: str,
    password: str,
    vmid: Optional[int],
    vm_name: str,
    datastore: str,
) -> Tuple[bool, str]:
    """Powers off, unregisters, and permanently deletes a VM directory from ESXi datastore."""
    clean_vm_name = re.sub(r"[^a-zA-Z0-9_-]", "_", (vm_name or "").strip())
    try:
        ssh = get_ssh_client(esxi_host, port, user, password, timeout=15)
        try:
            target_vmid = int(vmid) if vmid else get_vm_id_by_name(ssh, clean_vm_name)
            if target_vmid:
                ssh.exec_command(f"vim-cmd vmsvc/power.off {target_vmid}")
                time.sleep(2)
                ssh.exec_command(f"vim-cmd vmsvc/unregister {target_vmid}")
                time.sleep(1)
            if clean_vm_name and datastore:
                vm_dir = f"/vmfs/volumes/{datastore}/{clean_vm_name}"
                ssh.exec_command(f"rm -rf '{vm_dir}'")
            return True, f"ماشین مجازی {clean_vm_name or target_vmid} به صورت کامل از ESXi حذف شد."
        finally:
            ssh.close()
    except Exception as ex:
        return False, f"خطا در حذف VM از ESXi: {ex}"


def change_linux_root_password_via_ssh(
    vm_ip: str,
    ssh_user: str,
    current_password: str,
    new_password: str,
    ssh_port: int = 22,
    timeout: int = 12,
) -> Tuple[bool, str]:
    """Changes the Linux root (and ssh_user if non-root) password on the target VM via SSH."""
    if not vm_ip or "در انتظار" in str(vm_ip):
        return False, "آی‌پی معتبر برای اتصال به سرور ثبت نشده است."
    if not new_password or len(new_password) < 6 or "\n" in new_password or "\r" in new_password:
        return False, "رمز عبور جدید باید حداقل ۶ کاراکتر و بدون خط جدید باشد."
    try:
        ssh = get_ssh_client(vm_ip, port=ssh_port, user=ssh_user or "root", password=current_password or "", timeout=timeout)
        try:
            q_root_pair = shlex.quote(f"root:{new_password}")
            if (ssh_user or "root") == "root":
                cmd = f"echo {q_root_pair} | chpasswd"
            else:
                q_cur = shlex.quote(current_password or "")
                q_user_pair = shlex.quote(f"{ssh_user}:{new_password}")
                cmd = f"echo {q_cur} | sudo -S bash -c 'echo {q_root_pair} | chpasswd && echo {q_user_pair} | chpasswd'"
            _, stdout, stderr = ssh.exec_command(cmd, timeout=15)
            rc = stdout.channel.recv_exit_status()
            err = stderr.read().decode("utf-8", errors="ignore").strip()
            if rc != 0 and "password" not in err.lower():
                return False, f"خطا در تغییر رمز روی سیستم‌عامل: {err or 'کد خطا ' + str(rc)}"
            return True, "رمز عبور root سرور با موفقیت تغییر یافت."
        finally:
            ssh.close()
    except paramiko.AuthenticationException:
        return False, "رمز فعلی برای اتصال به سرور اشتباه است. اگر قبلاً رمز را دستی تغییر داده‌اید، رمز فعلی را در کادر مربوطه وارد کنید."
    except (paramiko.SSHException, socket.timeout, OSError) as ex:
        safe_err = redact_secrets(ex, [current_password or "", new_password])
        logger.error("Failed to change root password on %s: %s", vm_ip, safe_err)
        return False, f"اتصال به سرور ({vm_ip}) برقرار نشد: {safe_err}"


# ==============================================================================
# ESXi Host Hardware Capacity Detection & IP-Priority Inventory Engine
# ==============================================================================
def get_esxi_host_capacity(
    host: str,
    port: int,
    user: str,
    password: str,
    datastore: str = "datastore1",
    timeout: int = 12,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Reads physical CPU threads/cores, physical RAM (GB), and datastore total/free capacity (GB)
    directly from an ESXi host via SSH.
    """
    ssh = None
    try:
        ssh = get_ssh_client(host, port, user, password, timeout=timeout)
        safe_ds = shlex.quote(f"/vmfs/volumes/{(datastore or 'datastore1').strip()}")
        cmd = (
            "echo '===CPU==='; esxcli hardware cpu global get 2>/dev/null || vim-cmd hostsvc/hostsummary 2>/dev/null; "
            "echo '===MEM==='; esxcli hardware memory get 2>/dev/null; "
            f"echo '===DS==='; df -k {safe_ds} 2>/dev/null || df -k /vmfs/volumes/datastore1 2>/dev/null"
        )
        _, out, err = _exec_wait(ssh, cmd, timeout=timeout)

        cpu_threads = 0
        cpu_cores = 0
        ram_gb = 0
        disk_total_gb = 0
        disk_free_gb = 0

        m_threads = re.search(r"CPU Threads:\s*(\d+)", out) or re.search(r"numCpuThreads\s*=\s*(\d+)", out)
        m_cores = re.search(r"CPU Cores:\s*(\d+)", out) or re.search(r"numCpuCores\s*=\s*(\d+)", out)
        if m_threads:
            cpu_threads = int(m_threads.group(1))
        if m_cores:
            cpu_cores = int(m_cores.group(1))
        eff_cpus = cpu_threads or cpu_cores

        m_mem = re.search(r"Physical Memory:\s*(\d+)\s*Bytes", out, re.IGNORECASE)
        if m_mem:
            ram_gb = max(1, int(round(int(m_mem.group(1)) / (1024 ** 3))))

        ds_section = out.split("===DS===")[-1] if "===DS===" in out else ""
        for line in ds_section.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[1].isdigit() and parts[3].isdigit():
                disk_total_gb = max(1, int(round(int(parts[1]) / (1024 ** 2))))
                disk_free_gb = max(0, int(round(int(parts[3]) / (1024 ** 2))))
                break

        if eff_cpus <= 0 and ram_gb <= 0 and disk_total_gb <= 0:
            return False, {"error": f"امکان استخراج اطلاعات سخت‌افزاری از ESXi وجود نداشت. {err[:120]}"}

        return True, {
            "total_cpu_cores": eff_cpus,
            "physical_cpu_cores": cpu_cores,
            "physical_cpu_threads": cpu_threads,
            "total_ram_gb": ram_gb,
            "total_disk_gb": disk_total_gb,
            "free_disk_gb": disk_free_gb,
        }
    except paramiko.BadHostKeyException:
        return False, {"error": "کلید میزبان (Host Key) مطابقت ندارد؛ ابتدا از «ریست کلید SSH» استفاده کنید."}
    except paramiko.AuthenticationException:
        return False, {"error": "احراز هویت SSH ناموفق بود."}
    except (paramiko.SSHException, socket.timeout, OSError) as exc:
        return False, {"error": redact_secrets(exc, [password])}
    finally:
        if ssh is not None:
            try:
                ssh.close()
            except OSError:
                pass


def calculate_plan_inventory(
    hosts: List[Dict[str, Any]],
    plans: List[Dict[str, Any]],
    free_ips: int,
    reserved_ips: int = 0,
    cpu_overcommit: float = 1.0,
    sales_paused: bool = False,
) -> Dict[str, Any]:
    """
    Pure capacity & sellable stock calculator.
    - Subtracts allocated VM resources and host safety reserves from each ESXi host's defined capacity.
    - Computes per-plan hardware slots per host (since a VM cannot span two ESXi hosts) and sums across enabled hosts.
    - Enforces IP-priority bottleneck rule: sellable_stock = min(sellable_ips, max_by_hardware).
      Example: if sellable_ips == 8 and hardware allows 16 servers, sellable_stock == 8 (bottleneck: IP).
    """
    overcommit = max(0.5, min(8.0, float(cpu_overcommit or 1.0)))
    free_ips_i = max(0, int(free_ips or 0))
    reserved_ips_i = max(0, int(reserved_ips or 0))
    sellable_ips = max(0, free_ips_i - reserved_ips_i)

    host_summaries: List[Dict[str, Any]] = []
    tot_alloc_cpu = 0
    tot_used_cpu = 0
    tot_rem_cpu = 0
    tot_alloc_ram = 0.0
    tot_used_ram = 0.0
    tot_rem_ram = 0.0
    tot_alloc_disk = 0
    tot_used_disk = 0
    tot_rem_disk = 0
    configured_enabled_hosts = 0

    for h in hosts:
        t_cpu = max(0, int(h.get("total_cpu_cores") or 0))
        t_ram = max(0, int(h.get("total_ram_gb") or 0))
        t_disk = max(0, int(h.get("total_disk_gb") or 0))
        r_cpu = max(0, int(h.get("reserved_cpu_cores") or 0))
        r_ram = max(0, int(h.get("reserved_ram_gb") or 0))
        r_disk = max(0, int(h.get("reserved_disk_gb") or 0))
        u_cpu = max(0, int(h.get("used_cpu_cores") or 0))
        u_ram = max(0.0, round(float(h.get("used_ram_gb") or 0.0), 2))
        u_disk = max(0, int(h.get("used_disk_gb") or 0))
        vm_cnt = max(0, int(h.get("vm_count") or 0))
        sales_en = bool(h.get("sales_enabled", True))

        eff_total_cpu = int(math.floor(t_cpu * overcommit)) if t_cpu > 0 else 0
        alloc_cpu = max(0, eff_total_cpu - r_cpu)
        alloc_ram = max(0.0, float(t_ram - r_ram))
        alloc_disk = max(0, t_disk - r_disk)

        rem_cpu = max(0, alloc_cpu - u_cpu)
        rem_ram = max(0.0, round(alloc_ram - u_ram, 2))
        rem_disk = max(0, alloc_disk - u_disk)

        configured = (t_cpu > 0 and t_ram > 0 and t_disk > 0)
        if sales_en and configured:
            configured_enabled_hosts += 1
            tot_alloc_cpu += alloc_cpu
            tot_used_cpu += u_cpu
            tot_rem_cpu += rem_cpu
            tot_alloc_ram += alloc_ram
            tot_used_ram += u_ram
            tot_rem_ram += rem_ram
            tot_alloc_disk += alloc_disk
            tot_used_disk += u_disk
            tot_rem_disk += rem_disk

        host_summaries.append({
            **h,
            "total_cpu_cores": t_cpu,
            "effective_total_cpu": eff_total_cpu,
            "total_ram_gb": t_ram,
            "total_disk_gb": t_disk,
            "reserved_cpu_cores": r_cpu,
            "reserved_ram_gb": r_ram,
            "reserved_disk_gb": r_disk,
            "allocatable_cpu": alloc_cpu,
            "allocatable_ram_gb": round(alloc_ram, 2),
            "allocatable_disk_gb": alloc_disk,
            "used_cpu_cores": u_cpu,
            "used_ram_gb": round(u_ram, 2),
            "used_disk_gb": u_disk,
            "remaining_cpu": rem_cpu,
            "remaining_ram_gb": round(rem_ram, 2),
            "remaining_disk_gb": rem_disk,
            "cpu_pct": min(100, int(round((u_cpu / alloc_cpu) * 100))) if alloc_cpu > 0 else 0,
            "ram_pct": min(100, int(round((u_ram / alloc_ram) * 100))) if alloc_ram > 0 else 0,
            "disk_pct": min(100, int(round((u_disk / alloc_disk) * 100))) if alloc_disk > 0 else 0,
            "vm_count": vm_cnt,
            "sales_enabled": sales_en,
            "capacity_configured": configured,
        })

    def _eval_spec(p_cpus: int, p_ram_gb: float, p_disk_gb: int) -> Dict[str, Any]:
        c_req = max(1, int(p_cpus or 1))
        r_req = max(0.5, float(p_ram_gb or 1))
        d_req = max(1, int(p_disk_gb or 10))

        by_cpu = 0
        by_ram = 0
        by_disk = 0
        by_hw = 0
        for hs in host_summaries:
            if not hs["sales_enabled"] or not hs["capacity_configured"]:
                continue
            hc = int(hs["remaining_cpu"] // c_req)
            hr = int(hs["remaining_ram_gb"] // r_req)
            hd = int(hs["remaining_disk_gb"] // d_req)
            by_cpu += hc
            by_ram += hr
            by_disk += hd
            by_hw += min(hc, hr, hd)

        if sales_paused:
            stock = 0
            bottleneck = "paused"
            bottleneck_fa = "فروش موقتاً متوقف شده است"
        elif configured_enabled_hosts > 0:
            stock = min(sellable_ips, by_hw)
            if sellable_ips <= by_hw:
                bottleneck = "ip"
                bottleneck_fa = "اتمام آی‌پی آزاد" if sellable_ips == 0 else "محدودیت آی‌پی (اولویت فروش)"
            else:
                # Hardware is the tighter constraint
                if by_cpu <= by_ram and by_cpu <= by_disk:
                    bottleneck = "cpu"
                    bottleneck_fa = "محدودیت پردازنده (CPU)"
                elif by_ram <= by_cpu and by_ram <= by_disk:
                    bottleneck = "ram"
                    bottleneck_fa = "محدودیت حافظه رم (RAM)"
                else:
                    bottleneck = "disk"
                    bottleneck_fa = "محدودیت فضای دیسک (SSD)"
        else:
            # No ESXi host hardware capacity defined yet -> still enforce IP pool
            stock = sellable_ips
            bottleneck = "ip_only"
            bottleneck_fa = "اتمام آی‌پی آزاد" if sellable_ips == 0 else "فقط بر اساس آی‌پی (ظرفیت هاست تعریف نشده)"

        return {
            "max_by_cpu": by_cpu,
            "max_by_ram": by_ram,
            "max_by_disk": by_disk,
            "max_by_hw": by_hw,
            "sellable_ips": sellable_ips,
            "stock_count": max(0, int(stock)),
            "in_stock": stock > 0,
            "bottleneck": bottleneck,
            "bottleneck_fa": bottleneck_fa,
        }

    plan_inventory: Dict[int, Dict[str, Any]] = {}
    plan_rows: List[Dict[str, Any]] = []
    for p in plans:
        ev = _eval_spec(int(p.get("cpus") or 1), float(p.get("ram_gb") or 1), int(p.get("disk_gb") or 20))
        row = {
            "id": p.get("id"),
            "code": p.get("code"),
            "name_fa": p.get("name_fa"),
            "cpus": int(p.get("cpus") or 1),
            "ram_gb": int(p.get("ram_gb") or 1),
            "disk_gb": int(p.get("disk_gb") or 20),
            **ev,
        }
        if p.get("id") is not None:
            plan_inventory[int(p["id"])] = row
        plan_rows.append(row)

    test_1h_eval = _eval_spec(1, 2, 20)

    return {
        "hosts": host_summaries,
        "configured_enabled_hosts": configured_enabled_hosts,
        "free_ips": free_ips_i,
        "reserved_ips": reserved_ips_i,
        "sellable_ips": sellable_ips,
        "cpu_overcommit": overcommit,
        "sales_paused": bool(sales_paused),
        "totals": {
            "allocatable_cpu": tot_alloc_cpu,
            "used_cpu": tot_used_cpu,
            "remaining_cpu": tot_rem_cpu,
            "allocatable_ram_gb": round(tot_alloc_ram, 2),
            "used_ram_gb": round(tot_used_ram, 2),
            "remaining_ram_gb": round(tot_rem_ram, 2),
            "allocatable_disk_gb": tot_alloc_disk,
            "used_disk_gb": tot_used_disk,
            "remaining_disk_gb": tot_rem_disk,
        },
        "plans_by_id": plan_inventory,
        "plan_rows": plan_rows,
        "test_1h": test_1h_eval,
    }


def select_best_host_for_spec(
    host_summaries: List[Dict[str, Any]],
    cpus: int,
    ram_gb: float,
    disk_gb: int,
) -> Optional[int]:
    """Selects the enabled ESXi host with the most remaining headroom that fits the requested VM spec."""
    candidates = []
    for hs in host_summaries:
        if not hs.get("sales_enabled"):
            continue
        if hs.get("capacity_configured"):
            if (
                hs["remaining_cpu"] >= cpus
                and hs["remaining_ram_gb"] >= ram_gb
                and hs["remaining_disk_gb"] >= disk_gb
            ):
                score = (hs["remaining_ram_gb"], hs["remaining_cpu"], hs["remaining_disk_gb"])
                candidates.append((score, hs["id"]))
    if candidates:
        candidates.sort(key=lambda item: item[0], reverse=True)
        return candidates[0][1]
    # Fallback to first enabled host if hardware capacity isn't configured yet
    for hs in host_summaries:
        if hs.get("sales_enabled"):
            return hs["id"]
    return host_summaries[0]["id"] if host_summaries else None
