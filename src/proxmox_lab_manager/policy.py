"""Policy engine. Independent of any AI model: pure functions over action name + target. Unknown actions are DENIED.

Tiers follow recoverability, not ceremony:
  auto        - can be undone or rebuilt (managed VMs, lab firewall rules/aliases, storage content types, ...).
                Still planned, audited, exact-plan and once-only.
  approval    - can lose data you care about or is hard to undo (formatting a real disk, touching VMs the manager
                does not own).
  prohibited  - could lock you out or defeat the safety model (WAN/management/default route, disabling the firewall,
                lab traffic escaping a contained segment, ...).
"""
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

AUTO, APPROVAL, PROHIBITED = "auto", "approval", "prohibited"

READ = {"list", "inspect", "get", "validate", "check_capacity", "health_check", "plan"}
ALWAYS_PROHIBITED = {"format_disk", "repartition_disk", "delete_storage_pool", "delete_shared_data", "change_mgmt_network",
                     "modify_wan", "change_default_route", "disable_firewall", "remove_approval_controls", "bypass_policy"}
# Official download hosts of the main distributions: always allowed (https, bulk storage). Config `image_sources` adds more.
# Any other host is not refused outright: it needs the user's approval.
OFFICIAL_IMAGE_HOSTS = frozenset({
    "cloud-images.ubuntu.com", "releases.ubuntu.com", "cdimage.ubuntu.com", "cloud.debian.org", "cdimage.debian.org",
    "dl.rockylinux.org", "repo.almalinux.org", "download.fedoraproject.org", "dl.fedoraproject.org", "download.opensuse.org",
    "geo.mirror.pkgbuild.com", "cloud.centos.org", "mirror.stream.centos.org", "dl.alpinelinux.org", "cdimage.kali.org",
    "mirror.opnsense.org"})
BULK_CONTENT = {"iso", "vztmpl", "backup", "import", "snippets"}  # never on fast or host-only storage
# actions on a VM the manager owns (VMID in range and in the pool): all recoverable by re-provisioning
VM_ACTIONS = {"delete_vm", "start_vm", "shutdown_vm", "stop_vm", "reboot_vm", "snapshot_vm", "restore_snapshot", "resize_disk",
              "configure_vm", "vm_exec"}
VM_CREATE = {"build_template", "clone_template", "create_vm"}


def _nets(tokens) -> list:
    return [ipaddress.ip_network(t, strict=False) for t in tokens]


@dataclass
class Policy:
    protected_vmids: set[int] = field(default_factory=set)       # e.g. the firewall VM
    protected_bridges: set[str] = field(default_factory=set)
    managed_vmid_range: tuple[int, int] = (1200, 1999)            # VMIDs the manager may create and own
    pool: str = "plm"                                            # resource pool all managed VMs live in
    image_sources: set[str] = field(default_factory=set)         # hostnames images may be downloaded from
    attachable_bridges: set[str] = field(default_factory=set)    # bridges a managed VM NIC may attach to
    isolated_bridges: set[str] = field(default_factory=set)      # the only bridges "vulnerable" workloads may use
    firewall_interfaces: set[str] = field(default_factory=set)   # OPNsense interfaces rules may be attached to (never WAN)
    isolated_interfaces: dict[str, str] = field(default_factory=dict)  # contained OPNsense interface -> its CIDR
    management_cidrs: list[str] = field(default_factory=list)    # networks lab rules must never open access to
    egress_ports: set[str] = field(default_factory=lambda: {"53", "80", "443"})  # what a provisioning egress window may open
    dns_domains: set[str] = field(default_factory=set)           # domains the manager may add host records under (empty = DNS off)
    publish_sources: list[str] = field(default_factory=list)     # networks a published service may be reachable from
    storage_roles: dict[str, str] = field(default_factory=dict)  # storage id -> fast | host | bulk
    disk_allowlist: set[str] = field(default_factory=set)        # disk serial numbers that may be formatted
    capacity: dict = field(default_factory=lambda: {"minimum_free_storage_percent": 15, "minimum_free_memory_gb": 4})
    limits: dict = field(default_factory=lambda: {"max_vcpus_per_vm": 16, "max_memory_gb_per_vm": 32, "max_disk_gb_per_vm": 500})

    # ---------------------------------------------------------------- dispatch
    def classify(self, action: str, target: dict | None = None) -> tuple[str, str]:
        t = target or {}
        if action in READ:
            return AUTO, "read-only"
        if action in ALWAYS_PROHIBITED:
            return PROHIBITED, "never allowed"
        if t.get("vmid") in self.protected_vmids:
            return PROHIBITED, f"vmid {t.get('vmid')} is protected"
        if t.get("bridge") in self.protected_bridges:
            return PROHIBITED, f"bridge {t['bridge']} is protected"
        if action in VM_CREATE:
            return self._vm_create(t)
        if action in ("start_vm", "shutdown_vm") and not self.managed(t):
            return AUTO, "start / graceful shutdown of an existing VM is reversible (the firewall and other protected VMs are excluded above)"
        if action in VM_ACTIONS:
            return (AUTO, "managed VM; recoverable by re-provisioning") if self.managed(t) else \
                   (APPROVAL, "VM is not owned by the manager")
        handler = {
            "download_image": self._download_image, "set_storage_content": self._storage_content,
            "create_directory_storage": self._format_disk, "create_firewall_alias": self._alias,
            "delete_firewall_alias": self._alias_delete, "create_dns_record": self._dns, "delete_dns_record": self._dns_delete, "create_firewall_rule": self._rule,
            "delete_firewall_rule": self._rule_delete, "publish_service": self._publish,
            "unpublish_service": self._unpublish,
        }.get(action)
        if handler is None:
            return PROHIBITED, f"unknown action '{action}' (fail closed)"
        return handler(t)

    def managed(self, t: dict) -> bool:
        lo, hi = self.managed_vmid_range
        try:
            return lo <= int(t.get("vmid", 0)) <= hi and t.get("pool") == self.pool
        except (TypeError, ValueError):
            return False

    # ---------------------------------------------------------------- VMs and storage
    def _vm_create(self, t):
        lo, hi = self.managed_vmid_range
        if not lo <= int(t.get("vmid", 0)) <= hi:
            return PROHIBITED, f"vmid outside managed range {lo}-{hi}"
        if t.get("pool") != self.pool:
            return PROHIBITED, f"VM must be in pool '{self.pool}'"
        bridges = set(t.get("bridges", []))
        if bridges - self.attachable_bridges:
            return PROHIBITED, "bridge is not on the attachable list"
        if t.get("vulnerable") and (not bridges or bridges - self.isolated_bridges):
            return PROHIBITED, "vulnerable workloads may only attach to isolated bridges"
        if self.storage_roles.get(t.get("storage")) != "fast" and not t.get("disposable"):
            return PROHIBITED, "VM disks belong on fast storage unless the VM is disposable"
        if errs := self.check_limits(t.get("vcpus", 0), t.get("memory_gb", 0), t.get("disk_gb", 0)):
            return PROHIBITED, "; ".join(errs)
        return AUTO, "managed VM inside all guardrails"

    def _download_image(self, t):
        u = urlparse(t.get("url", ""))
        if u.scheme != "https":
            return PROHIBITED, "images are only downloaded over https"
        if self.storage_roles.get(t.get("storage")) != "bulk":
            return PROHIBITED, "images may only be stored on a bulk storage"
        if u.hostname not in self.image_sources | OFFICIAL_IMAGE_HOSTS:
            return APPROVAL, f"'{u.hostname}' is not a known official image host: needs the user's approval"
        return AUTO, "official image host, https, bulk storage"

    def _storage_content(self, t):
        role = self.storage_roles.get(t.get("storage", ""))
        if role is None:
            return PROHIBITED, "storage has no role in policy"
        if role != "bulk" and set(t.get("content", [])) & BULK_CONTENT:
            return PROHIBITED, f"bulk content types are not allowed on a '{role}' storage"
        return AUTO, "content types only; no data is touched (preflight refuses to hide files)"

    def _format_disk(self, t):  # destroys everything on a real disk
        if t.get("serial") not in self.disk_allowlist:
            return PROHIBITED, "disk is not on the format allowlist"
        return APPROVAL, "formats an allowlisted disk"

    # ---------------------------------------------------------------- firewall
    def _alias(self, t):
        if not re.fullmatch(r"plm_[A-Za-z0-9_]{1,40}", t.get("name", "")):
            return PROHIBITED, "alias names must start with 'plm_'"
        if t.get("type") not in ("host", "network", "port"):
            return PROHIBITED, "only host, network and port aliases are allowed (no URL or external feeds)"
        return AUTO, "plain data alias; no traffic effect until referenced"

    def _alias_delete(self, t):
        return (AUTO, "manager-created alias") if t.get("owned") else (PROHIBITED, "alias was not created by the manager")

    def _rule_delete(self, t):
        return (AUTO, "manager-created rule; backup and self-undo apply") if t.get("owned") else \
               (PROHIBITED, "rule was not created by the manager")

    def _protected_nets(self, firewall_ips) -> list:
        return _nets(self.management_cidrs) + _nets([ip + "/32" for ip in firewall_ips])

    def _rule(self, t):
        iface = t.get("interface")
        if iface not in self.firewall_interfaces:
            return PROHIBITED, f"interface '{iface}' is not a lab interface (WAN and management are never touched)"
        if t.get("action") != "pass":
            return AUTO, "block rule on a lab interface"
        src, dst, ports = t.get("source", []), t.get("destination", []), set(t.get("ports", []))
        if src == ["any"] and dst == ["any"] and not t.get("destination_not"):
            return PROHIBITED, "pass any-to-any is not allowed"
        fw_ips = t.get("firewall_ips", [])
        protected = self._protected_nets(fw_ips)
        try:
            dst_nets = _nets(dst) if dst != ["any"] else [ipaddress.ip_network("0.0.0.0/0")]
        except ValueError as e:
            return PROHIBITED, f"destination could not be resolved to an address ({e})"
        if t.get("destination_not"):  # "everything except ...": the exclusions must cover every protected network
            for p in protected:
                if not any(p.subnet_of(n) for n in dst_nets if n.version == p.version):
                    return PROHIBITED, f"'any except' rule does not exclude protected network {p}"
            reach_ok = True
        else:
            reach_ok = True
            for n in dst_nets:
                for p in protected:
                    if n.version == p.version and n.overlaps(p):
                        # the firewall itself may be reached for DNS/NTP only
                        if p.prefixlen == 32 and str(p.network_address) in fw_ips and ports and ports <= {"53", "123"} \
                                and n.subnet_of(p):
                            continue
                        reach_ok = False
            if not reach_ok:
                return PROHIBITED, "destination reaches a management network or the firewall itself"
        if iface in self.isolated_interfaces:  # contained segment: stay inside it, or a narrow provisioning window
            seg = ipaddress.ip_network(self.isolated_interfaces[iface])
            inside = (not t.get("destination_not")) and all(n.subnet_of(seg) for n in dst_nets)
            dns_to_fw = not t.get("destination_not") and ports and ports <= {"53"} and \
                all(str(n.network_address) in fw_ips and n.prefixlen == 32 for n in dst_nets)
            if not (inside or dns_to_fw):
                if not (t.get("window") and ports and ports <= self.egress_ports and len(_nets(src)) <= 4
                        and all(n.prefixlen == 32 for n in _nets(src)) and t.get("destination_not")):
                    return PROHIBITED, f"'{iface}' is a contained segment: traffic may not leave it except via an egress window"
        return AUTO, "lab rule that keeps management, the firewall and contained segments protected"

    def _dns(self, t):  # a name for a lab VM: harmless data, but never a name that points at management or the firewall
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?", t.get("hostname", "")):
            return PROHIBITED, "hostnames are lowercase letters, digits and hyphens"
        if t.get("domain") not in self.dns_domains:
            return PROHIBITED, "domain is not in the manager's DNS allowlist"
        try:
            ip = ipaddress.ip_address(t.get("server", ""))
        except ValueError:
            return PROHIBITED, "server must be an IP address"
        if any(ip in n for n in _nets(self.management_cidrs)) or str(ip) in t.get("firewall_ips", []):
            return PROHIBITED, "a record may not point at the management network or the firewall"
        return AUTO, "host record for a lab VM under an allowed domain"

    def _dns_delete(self, t):
        return (AUTO, "manager-created record") if t.get("owned") else (PROHIBITED, "record was not created by the manager")

    def _publish(self, t):  # port-forward from the home LAN to one managed VM service
        try:
            src_ok = bool(self.publish_sources) and all(
                any(n.subnet_of(p) for p in _nets(self.publish_sources)) for n in _nets(t.get("source", [])))
        except ValueError:
            src_ok = False
        if not src_ok:
            return PROHIBITED, "published services may only be reachable from the configured LAN sources"
        if not str(t.get("port", "")).isdigit():
            return PROHIBITED, "exactly one port may be published"
        if not self.managed({"vmid": t.get("vmid"), "pool": t.get("pool")}):
            return PROHIBITED, "only managed VMs can be published"
        return AUTO, "single port from the LAN to one managed VM"

    def _unpublish(self, t):
        return (AUTO, "manager-created publication") if t.get("owned") else (PROHIBITED, "not created by the manager")

    # ---------------------------------------------------------------- limits
    def check_limits(self, vcpus=0, memory_gb=0, disk_gb=0) -> list[str]:
        L, errs = self.limits, []
        if vcpus > L["max_vcpus_per_vm"]: errs.append(f"vcpus {vcpus} > {L['max_vcpus_per_vm']}")
        if memory_gb > L["max_memory_gb_per_vm"]: errs.append(f"memory {memory_gb} > {L['max_memory_gb_per_vm']}")
        if disk_gb > L["max_disk_gb_per_vm"]: errs.append(f"disk {disk_gb} > {L['max_disk_gb_per_vm']}")
        return errs


def load_policy(raw: dict | None) -> Policy:
    """Build Policy from the `policy:` section of the private config. Missing keys keep safe defaults."""
    raw = raw or {}
    sets = ("protected_vmids", "protected_bridges", "image_sources", "attachable_bridges", "isolated_bridges",
            "firewall_interfaces", "disk_allowlist", "egress_ports", "dns_domains")
    lists = ("management_cidrs", "publish_sources")
    kw = {k: set(raw[k]) for k in sets if k in raw}
    kw |= {k: list(raw[k]) for k in lists if k in raw}
    kw |= {k: dict(raw[k]) for k in ("storage_roles", "isolated_interfaces", "limits", "capacity") if k in raw}
    if "capacity" in kw:
        kw["capacity"] = {**Policy().capacity, **kw["capacity"]}
    if "managed_vmid_range" in raw:
        kw["managed_vmid_range"] = tuple(raw["managed_vmid_range"])
    if "pool" in raw:
        kw["pool"] = raw["pool"]
    if "egress_ports" in kw:
        kw["egress_ports"] = {str(p) for p in kw["egress_ports"]}
    return Policy(**kw)
