# -*- coding: utf-8 -*-
"""
Hypervisor abstraction layer for IronCore Cloud (X-monitoring).
Decouples Flask routes and background workers from VMware ESXi SSH commands
so migrating to Proxmox VE (via `proxmoxer`) only requires switching
HYPERVISOR_PROVIDER=proxmox without changing application business logic.
"""
from __future__ import annotations

import logging
import os
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

import esxi_manager

logger = logging.getLogger(__name__)


class HypervisorAdapter(ABC):
    """Abstract interface for all hypervisor backends (VMware ESXi, Proxmox VE, etc.)."""

    provider_name: str = "abstract"

    @abstractmethod
    def test_connection(self) -> Tuple[bool, str]:
        """Tests connectivity and authentication against the hypervisor host."""

    @abstractmethod
    def get_datastores(self) -> List[str]:
        """Returns available storage pools / datastores."""

    @abstractmethod
    def power_vm(self, vmid: int, action: str) -> Tuple[bool, str]:
        """Controls VM power state: 'on', 'off', 'reboot', 'reset', 'shutdown'."""

    @abstractmethod
    def set_vnic_connection(self, vmid: int, connected: bool) -> Tuple[bool, str]:
        """Connects or disconnects the primary virtual NIC (used for traffic suspension)."""

    @abstractmethod
    def get_vm_network_stats(self, vm_name: str) -> Tuple[bool, int, int, str]:
        """Returns (ok, rx_bytes, tx_bytes, message) directly from the hypervisor."""

    @abstractmethod
    def get_host_resources(self, datastore: str = "datastore1") -> Dict[str, Any]:
        """Returns hypervisor CPU, RAM, storage, and VM inventory telemetry."""

    @abstractmethod
    def delete_vm(
        self,
        vmid: Optional[int],
        vm_name: str = "",
        datastore: str = "datastore1",
    ) -> Tuple[bool, str]:
        """Permanently powers off and removes a VM from the hypervisor."""


class EsxiSshAdapter(HypervisorAdapter):
    """VMware ESXi backend backed by hardened Paramiko SSH (`esxi_manager`)."""

    provider_name: str = "esxi"

    def __init__(self, host: str, port: int = 22, username: str = "root", password: str = ""):
        self.host = host
        self.port = int(port or 22)
        self.username = username or "root"
        self.password = password or ""

    def test_connection(self) -> Tuple[bool, str]:
        return esxi_manager.test_esxi_connection(self.host, self.port, self.username, self.password)

    def get_datastores(self) -> List[str]:
        return esxi_manager.get_datastores(self.host, self.port, self.username, self.password)

    def power_vm(self, vmid: int, action: str) -> Tuple[bool, str]:
        normalized = "reset" if action == "reboot" else action
        return esxi_manager.power_vm(self.host, self.port, self.username, self.password, vmid, normalized)

    def set_vnic_connection(self, vmid: int, connected: bool) -> Tuple[bool, str]:
        ok = esxi_manager.set_vnic_connection(
            self.host, self.port, self.username, self.password, vmid, connected=connected
        )
        if isinstance(ok, tuple):
            return ok
        return bool(ok), ("Connected" if connected else "Disconnected") if ok else "Failed to update vNIC state"

    def get_vm_network_stats(self, vm_name: str) -> Tuple[bool, int, int, str]:
        return esxi_manager.get_vm_network_stats_on_esxi(
            self.host, self.port, self.username, self.password, vm_name
        )

    def get_host_resources(self, datastore: str = "datastore1") -> Dict[str, Any]:
        ok, data = esxi_manager.get_esxi_host_capacity(
            self.host, self.port, self.username, self.password, datastore=datastore
        )
        result = dict(data) if isinstance(data, dict) else {"raw": data}
        result["ok"] = bool(ok)
        return result

    def delete_vm(
        self,
        vmid: Optional[int],
        vm_name: str = "",
        datastore: str = "datastore1",
    ) -> Tuple[bool, str]:
        return esxi_manager.delete_vm_from_esxi(
            self.host, self.port, self.username, self.password, vmid, vm_name, datastore
        )


class ProxmoxAdapter(HypervisorAdapter):
    """
    Proxmox VE REST API adapter skeleton (ready for `proxmoxer`).
    Configure via environment variables:
      PROXMOX_HOST, PROXMOX_USER, PROXMOX_TOKEN_NAME, PROXMOX_TOKEN_VALUE, PROXMOX_VERIFY_SSL
    """

    provider_name: str = "proxmox"

    def __init__(
        self,
        host: Optional[str] = None,
        user: Optional[str] = None,
        token_name: Optional[str] = None,
        token_value: Optional[str] = None,
        verify_ssl: Optional[bool] = None,
        node: str = "pve",
    ):
        self.host = (host or os.getenv("PROXMOX_HOST", "")).strip()
        self.user = (user or os.getenv("PROXMOX_USER", "root@pam")).strip()
        self.token_name = (token_name or os.getenv("PROXMOX_TOKEN_NAME", "")).strip()
        self.token_value = (token_value or os.getenv("PROXMOX_TOKEN_VALUE", "")).strip()
        if verify_ssl is None:
            self.verify_ssl = os.getenv("PROXMOX_VERIFY_SSL", "true").strip().lower() not in {"0", "false", "no"}
        else:
            self.verify_ssl = bool(verify_ssl)
        self.node = node

    def _not_ready(self, operation: str) -> None:
        raise NotImplementedError(
            f"ProxmoxAdapter.{operation}() requires `proxmoxer` installed and Proxmox API implementation."
        )

    def test_connection(self) -> Tuple[bool, str]:
        if not self.host or not self.token_name or not self.token_value:
            return False, "PROXMOX_HOST, PROXMOX_TOKEN_NAME, and PROXMOX_TOKEN_VALUE must be configured."
        self._not_ready("test_connection")
        return False, "Not implemented"

    def get_datastores(self) -> List[str]:
        self._not_ready("get_datastores")
        return []

    def power_vm(self, vmid: int, action: str) -> Tuple[bool, str]:
        self._not_ready("power_vm")
        return False, "Not implemented"

    def set_vnic_connection(self, vmid: int, connected: bool) -> Tuple[bool, str]:
        self._not_ready("set_vnic_connection")
        return False, "Not implemented"

    def get_vm_network_stats(self, vm_name: str) -> Tuple[bool, int, int, str]:
        self._not_ready("get_vm_network_stats")
        return False, 0, 0, "Not implemented"

    def get_host_resources(self, datastore: str = "datastore1") -> Dict[str, Any]:
        self._not_ready("get_host_resources")
        return {}

    def delete_vm(
        self,
        vmid: Optional[int],
        vm_name: str = "",
        datastore: str = "datastore1",
    ) -> Tuple[bool, str]:
        self._not_ready("delete_vm")
        return False, "Not implemented"


def get_hypervisor_adapter(
    provider: Optional[str] = None,
    *,
    host: str = "",
    port: int = 22,
    username: str = "root",
    password: str = "",
    **kwargs: Any,
) -> HypervisorAdapter:
    """Factory returning the configured HypervisorAdapter (default: VMware ESXi via SSH)."""
    selected = (provider or os.getenv("HYPERVISOR_PROVIDER", "esxi")).strip().lower()
    if selected == "proxmox":
        return ProxmoxAdapter(host=host or None, **kwargs)
    if selected in {"esxi", "vmware", ""}:
        return EsxiSshAdapter(host=host, port=port, username=username, password=password)
    raise ValueError(f"Unsupported HYPERVISOR_PROVIDER: {selected!r}")
