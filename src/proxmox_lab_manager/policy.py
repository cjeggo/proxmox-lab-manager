"""Policy engine. Independent of any AI model: pure functions over action name + target.
Unknown actions are DENIED (fail closed)."""
from dataclasses import dataclass, field
import ipaddress
import re
from urllib.parse import urlparse

AUTO, APPROVAL, PROHIBITED = "auto", "approval", "prohibited"

# action -> level (spec section 13)
LEVELS = {
    **dict.fromkeys(["list", "inspect", "get", "validate", "check_capacity", "health_check", "plan"], AUTO),
    **dict.fromkeys([
        "create_vm", "clone_template", "delete_vm", "restore_snapshot", "configure_vm", "create_storage",
        "allocate_disk", "resize_disk", "create_network_interface", "create_lab_network", "create_firewall_alias",
        "create_firewall_rule", "update_firewall_rule", "delete_firewall_rule", "configure_dhcp",
        "change_nfs_export", "modify_host_service", "snapshot_vm"], APPROVAL),
    **dict.fromkeys([
        "format_disk", "repartition_disk", "delete_storage_pool", "delete_shared_data", "change_mgmt_network",
        "modify_wan", "change_default_route", "disable_firewall", "remove_approval_controls",
        "bypass_policy"], PROHIBITED),
}
BULK_CONTENT = {"iso", "vztmpl", "backup", "import", "snippets"}  # never on fast or host-only storage
# start/stop is automatic only for approved disposable VMs
POWER = {"start_vm", "stop_vm", "reboot_vm"}


@dataclass
class Policy:
    protected_vmids: set[int] = field(default_factory=set)       # e.g. the firewall VM
    protected_bridges: set[str] = field(default_factory=set)
    disposable_vmids: set[int] = field(default_factory=set)
    managed_vmid_range: tuple[int, int] = (1200, 1299)            # VMIDs the manager may create
    pool: str = "plm"                                            # resource pool all managed VMs live in
    image_sources: set[str] = field(default_factory=set)         # hostnames images may be downloaded from
    attachable_bridges: set[str] = field(default_factory=set)    # bridges a managed VM NIC may attach to
    firewall_interfaces: set[str] = field(default_factory=set)   # OPNsense interfaces rules may be attached to (never WAN)
    management_cidrs: list[str] = field(default_factory=list)    # networks that lab rules must never open access to
    storage_roles: dict[str, str] = field(default_factory=dict)  # storage id -> fast | host | bulk
    disk_allowlist: set[str] = field(default_factory=set)       # disk serial numbers that may be formatted (symlink names are not stable)
    limits: dict = field(default_factory=lambda: {"max_vcpus_per_vm": 8, "max_memory_gb_per_vm": 24, "max_disk_gb_per_vm": 200})

    def classify(self, action: str, target: dict | None = None) -> tuple[str, str]:
        t = target or {}
        vmid = t.get("vmid")
        if vmid in self.protected_vmids and action not in {"list", "inspect", "get"}:
            return PROHIBITED, f"vmid {vmid} is protected"
        if t.get("bridge") in self.protected_bridges and LEVELS.get(action) != AUTO:
            return PROHIBITED, f"bridge {t['bridge']} is protected"
        if action == "download_image":
            if urlparse(t.get("url", "")).hostname not in self.image_sources:
                return PROHIBITED, "image source host is not allowlisted"
            if self.storage_roles.get(t.get("storage")) != "bulk":
                return PROHIBITED, "images may only be stored on a bulk storage"
            return AUTO, "allowlisted image host, bulk storage (checksum required by the plan)"
        if action in ("build_template", "clone_template"):
            lo, hi = self.managed_vmid_range
            if not lo <= int(t.get("vmid", 0)) <= hi:
                return PROHIBITED, f"vmid outside managed range {lo}-{hi}"
            if t.get("pool") != self.pool:
                return PROHIBITED, f"VM must be in pool '{self.pool}'"
            if set(t.get("bridges", [])) - self.attachable_bridges:
                return PROHIBITED, "bridge is not on the attachable list"
            if self.storage_roles.get(t.get("storage")) != "fast" and not t.get("disposable"):
                return PROHIBITED, "VM disks belong on fast storage unless the VM is disposable"
            if errs := self.check_limits(t.get("vcpus", 0), t.get("memory_gb", 0), t.get("disk_gb", 0)):
                return PROHIBITED, "; ".join(errs)
            return AUTO, "managed VM inside all guardrails (range, pool, bridge, storage, limits)"
        if action == "create_firewall_alias":  # inert until a rule uses it, so automatic - but only plain data aliases
            if not re.fullmatch(r"plm_[A-Za-z0-9_]{1,40}", t.get("name", "")):
                return PROHIBITED, "alias names must start with 'plm_'"
            if t.get("type") not in ("host", "network", "port"):
                return PROHIBITED, "only host, network and port aliases are allowed (no URL or external feeds)"
            return AUTO, "plain data alias; no traffic effect until referenced"
        if action in ("create_firewall_rule", "delete_firewall_rule"):
            return self._firewall_rule(action, t)
        if action == "delete_vm":  # destructive: only VMs the manager owns, always with a human
            lo, hi = self.managed_vmid_range
            if not lo <= int(t.get("vmid", 0)) <= hi:
                return PROHIBITED, f"vmid outside managed range {lo}-{hi}; not a manager-owned VM"
            if t.get("pool") != self.pool:
                return PROHIBITED, f"VM is not in pool '{self.pool}'"
            return APPROVAL, "destroys a managed VM and its disks"
        if action == "set_storage_content":
            role = self.storage_roles.get(t.get("storage", ""))
            if role is None:
                return PROHIBITED, "storage has no role in policy"
            if role != "bulk" and set(t.get("content", [])) & BULK_CONTENT:
                return PROHIBITED, f"bulk content types are not allowed on a '{role}' storage"
            return APPROVAL, "changes what a storage may hold"
        if action == "create_directory_storage":  # formats a disk: only allowlisted, human-approved devices
            if t.get("serial") not in self.disk_allowlist:
                return PROHIBITED, "disk is not on the format allowlist"
            return APPROVAL, "formats an allowlisted disk"
        if action in POWER:
            if vmid in self.disposable_vmids:
                return AUTO, "approved disposable VM"
            return APPROVAL, "power operation on non-disposable VM"
        level = LEVELS.get(action)
        if level is None:
            return PROHIBITED, f"unknown action '{action}' (fail closed)"
        return level, "policy table"

    def _firewall_rule(self, action: str, t: dict) -> tuple[str, str]:
        if action == "delete_firewall_rule":
            return (APPROVAL, "removes a manager-created rule") if t.get("owned") else (PROHIBITED, "rule was not created by the manager")
        if t.get("interface") not in self.firewall_interfaces:
            return PROHIBITED, f"interface '{t.get('interface')}' is not a lab interface (WAN and management are never touched)"
        if t.get("action") == "pass":
            if t.get("source") == ["any"] and t.get("destination") == ["any"]:
                return PROHIBITED, "pass any-to-any is not allowed"
            protected = [ipaddress.ip_network(c, strict=False) for c in self.management_cidrs]
            protected += [ipaddress.ip_network(ip + "/32") for ip in t.get("firewall_ips", [])]
            for tok in t.get("destination", []):
                if tok == "any" or tok == "(self)":
                    return PROHIBITED, "pass rules need an explicit destination (not any/self)"
                try:
                    net = ipaddress.ip_network(tok, strict=False)
                except ValueError:
                    return PROHIBITED, f"destination '{tok}' could not be resolved to an address"
                if any(net.overlaps(p) for p in protected):
                    return PROHIBITED, f"destination {tok} reaches a management network or the firewall itself"
        return APPROVAL, "changes what traffic the firewall allows or blocks"

    def check_limits(self, vcpus=0, memory_gb=0, disk_gb=0) -> list[str]:
        L, errs = self.limits, []
        if vcpus > L["max_vcpus_per_vm"]: errs.append(f"vcpus {vcpus} > {L['max_vcpus_per_vm']}")
        if memory_gb > L["max_memory_gb_per_vm"]: errs.append(f"memory {memory_gb} > {L['max_memory_gb_per_vm']}")
        if disk_gb > L["max_disk_gb_per_vm"]: errs.append(f"disk {disk_gb} > {L['max_disk_gb_per_vm']}")
        return errs


def load_policy(raw: dict | None) -> Policy:
    """Build Policy from the `policy:` section of the private config. Missing keys keep safe defaults."""
    raw = raw or {}
    return Policy(
        protected_vmids=set(raw.get("protected_vmids", [])),
        protected_bridges=set(raw.get("protected_bridges", [])),
        disposable_vmids=set(raw.get("disposable_vmids", [])),
        disk_allowlist=set(raw.get("disk_allowlist", [])),
        storage_roles=dict(raw.get("storage_roles", {})),
        firewall_interfaces=set(raw.get("firewall_interfaces", [])),
        management_cidrs=list(raw.get("management_cidrs", [])),
        image_sources=set(raw.get("image_sources", [])),
        attachable_bridges=set(raw.get("attachable_bridges", [])),
        **({"managed_vmid_range": tuple(raw["managed_vmid_range"])} if "managed_vmid_range" in raw else {}),
        **({"pool": raw["pool"]} if "pool" in raw else {}),
        **({"limits": raw["limits"]} if "limits" in raw else {}),
    )
