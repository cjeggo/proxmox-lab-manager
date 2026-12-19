"""Phase 4: image download -> cloud-init template -> clone and start. Each step is plan -> approval -> exact plan, once."""
import re
import time
from urllib.parse import quote

import httpx

from .approval import ApprovalStore
from .audit import AuditLog
from .proxmox import ProxmoxClient
from .state import StateStore
from .storage import PreflightError, ProxmoxWriter

# generic starter profiles (spec section 11): cores, memory GB, disk GB
PROFILES = {"small-linux": (2, 4, 32), "standard-linux": (4, 8, 64), "security-tooling": (8, 16, 100), "disposable-target": (2, 4, 32)}
PROFILE_INFO = {"small-linux": "general small server", "standard-linux": "general workload, a build host or a database",
                "security-tooling": "heavy tooling: scanners, attacker workstations, build farms",
                "disposable-target": "throwaway vulnerable or test target (intended for an isolated network)"}
# (a Windows workstation profile needs a Windows image/ISO the manager does not have; add it with its own template)


def capacity_check(px, node, storage, memory_mb, disk_gb, cap) -> None:
    """Refuse a build that would leave the host short: memory promised to running VMs plus this one, and free space on
    the VM's storage after this disk. Read-only; limits come from policy (`capacity:`)."""
    if not cap:
        return
    n = next((r for r in px.resources("node") if r.get("node") == node), None)
    if n and n.get("maxmem"):
        promised = sum(r.get("maxmem", 0) for r in _vm_rows(px) if r.get("status") == "running") + memory_mb * 1024 * 1024
        free_gb = (n["maxmem"] - promised) / 2**30
        if free_gb < cap["minimum_free_memory_gb"]:
            raise PreflightError(f"not enough memory: building this VM would leave {free_gb:.1f} GB unpromised "
                                 f"(policy keeps {cap['minimum_free_memory_gb']} GB free). Stop something first.")
    st = next((s for s in px.storage(node) if s["storage"] == storage), None)
    if st and st.get("total"):
        left = (st["avail"] - disk_gb * 2**30) / st["total"] * 100
        if left < cap["minimum_free_storage_percent"]:
            raise PreflightError(f"not enough space on '{storage}': {left:.0f}% would remain "
                                 f"(policy keeps {cap['minimum_free_storage_percent']}% free)")


def _vm_rows(px):  # VMs and templates, cluster-wide
    return px.resources("vm")


def _wait(px, node, upid, timeout=900):
    if isinstance(upid, str) and upid.startswith("UPID:"):
        px.wait_task(node, upid, timeout=timeout)


def next_vmid(px, policy_range) -> int:
    used = {r["vmid"] for r in _vm_rows(px)}
    free = next((i for i in range(policy_range[0], policy_range[1] + 1) if i not in used), None)
    if free is None:
        raise PreflightError("no free VMID in the managed range")
    return free


# ---------- plans (read-only preflight)
def plan_image(px, node, storage, url, filename, sha256) -> dict:
    cur = next((s for s in px.storage(node) if s["storage"] == storage), None)
    if not cur or "import" not in (cur.get("content") or ""):
        raise PreflightError(f"'{storage}' does not accept 'import' content")
    if not filename.endswith((".qcow2", ".raw", ".vmdk")):
        raise PreflightError("image filename must end in .qcow2, .raw or .vmdk")
    if any(i["volid"].endswith("/" + filename) for i in px.get(f"/nodes/{node}/storage/{storage}/content", content="import")):
        raise PreflightError("image already present")
    if len(sha256) != 64:
        raise PreflightError("a sha256 checksum is required")
    return {"node": node, "storage": storage, "url": url, "filename": filename, "sha256": sha256}


def plan_template(px, node, *, vmid, name, image_volid, disk_storage, bridge, ciuser, sshkey, pool, profile="small-linux") -> dict:
    cores, mem_gb, disk_gb = PROFILES[profile]
    if vmid in {r["vmid"] for r in _vm_rows(px)}:
        raise PreflightError(f"vmid {vmid} already exists")
    if name in {r.get("name") for r in _vm_rows(px)}:
        raise PreflightError(f"a VM named '{name}' already exists")
    src = image_volid.split(":")[0]
    if not any(i["volid"] == image_volid for i in px.get(f"/nodes/{node}/storage/{src}/content", content="import")):
        raise PreflightError("image is not present on the storage; download it first")
    if bridge not in {b["iface"] for b in px.networks(node)}:
        raise PreflightError(f"bridge '{bridge}' does not exist")
    if pool not in {p["poolid"] for p in px.get("/pools")}:
        raise PreflightError(f"pool '{pool}' does not exist")
    if not sshkey.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-")):
        raise PreflightError("ssh key is not a public key")
    if not any(s["storage"] == disk_storage for s in px.storage(node)):
        raise PreflightError(f"storage '{disk_storage}' not found")
    return {"node": node, "vmid": vmid, "name": name, "pool": pool, "image_volid": image_volid,
            "disk_storage": disk_storage, "bridge": bridge, "ciuser": ciuser, "sshkey": sshkey.strip(),
            "cpu": "host",  # Rocky/RHEL 10 need x86-64-v3; single node so host passthrough is safe
            "cores": cores, "memory_mb": mem_gb * 1024, "profile": profile, "boot_disk_gb": disk_gb}


def plan_clone(px, node, *, template_vmid, vmid, name, pool, disk_gb, start=True, bridge=None, ip=None, gateway=None,
               nameserver=None, vulnerable=False, vendor=None, cores=None, memory_gb=None, capacity=None) -> dict:
    rows = {r["vmid"]: r for r in _vm_rows(px)}
    t = rows.get(template_vmid)
    if not t or not t.get("template"):
        raise PreflightError(f"{template_vmid} is not a template")
    if vmid in rows:
        raise PreflightError(f"vmid {vmid} already exists")
    if name in {r.get("name") for r in rows.values()}:
        raise PreflightError(f"a VM named '{name}' already exists")
    cfg = px.vm_config(node, template_vmid)
    storage = cfg["scsi0"].split(":")[0]
    template_bridge = cfg["net0"].split("bridge=")[1].split(",")[0]
    bridge = bridge or template_bridge
    if bridge not in {b["iface"] for b in px.networks(node)}:
        raise PreflightError(f"bridge '{bridge}' does not exist")
    if bool(ip) != bool(gateway):
        raise PreflightError("a static address needs both ip (CIDR) and gateway")
    t_cores, t_mem = int(cfg["cores"]), int(cfg["memory"])
    cores, mem = cores or t_cores, memory_gb * 1024 if memory_gb else t_mem
    capacity_check(px, node, storage, mem, disk_gb, capacity)
    return {"node": node, "template_vmid": template_vmid, "template_cores": t_cores, "template_memory_mb": t_mem, "vmid": vmid, "name": name, "pool": pool,
            "storage": storage, "bridge": bridge, "cores": cores, "memory_mb": mem, "disk_gb": disk_gb, "start": start,
            "template_bridge": template_bridge, "ip": ip, "gateway": gateway, "nameserver": nameserver,
            "vulnerable": vulnerable, "vendor": vendor}


def plan_delete(px, node, vmid) -> dict:
    rows = {r["vmid"]: r for r in _vm_rows(px)}
    r = rows.get(vmid)
    if not r:
        raise PreflightError(f"vm {vmid} not found")
    cfg = px.vm_config(node, vmid)
    disks = sorted(v.split(",")[0] for k, v in cfg.items()
                   if re.match(r"(scsi|virtio|sata|ide|efidisk|tpmstate)\d+$", k) and "media=cdrom" not in v
                   and not v.startswith("none") and "cloudinit" not in v)
    if r.get("template"):  # a template with linked clones would take them down with it
        dependents = [o["vmid"] for o in rows.values() if o["vmid"] != vmid and any(
            isinstance(v, str) and f"base-{vmid}-" in v for v in px.vm_config(node, o["vmid"]).values())]
        if dependents:
            raise PreflightError(f"VM(s) {sorted(dependents)} are linked clones of template {vmid}")
    return {"node": node, "vmid": vmid, "name": r.get("name"), "pool": r.get("pool"), "template": bool(r.get("template")),
            "was_running": r.get("status") == "running", "destroys_disks": disks}


def propose_delete(store: ApprovalStore, plan):
    return store.propose("delete_vm", {"vmid": plan["vmid"], "pool": plan["pool"]}, plan)


def propose_image(store: ApprovalStore, plan):
    return store.propose("download_image", {"url": plan["url"], "storage": plan["storage"]}, plan)


def propose_template(store: ApprovalStore, plan):
    return store.propose("build_template", {"vmid": plan["vmid"], "pool": plan["pool"], "bridges": [plan["bridge"]],
        "storage": plan["disk_storage"], "vcpus": plan["cores"], "memory_gb": plan["memory_mb"] // 1024,
        "disk_gb": plan["boot_disk_gb"]}, plan)


def propose_clone(store: ApprovalStore, plan):
    return store.propose("clone_template", {"vmid": plan["vmid"], "pool": plan["pool"], "bridges": [plan["bridge"]],
        "storage": plan["storage"], "vcpus": plan["cores"], "memory_gb": plan["memory_mb"] // 1024,
        "disk_gb": plan["disk_gb"], "vulnerable": plan["vulnerable"]}, plan)


# ---------- execution
def _guard(op_id, plan, store, rebuild):
    store.authorize_execution(op_id, plan)
    if rebuild() != plan:
        raise PreflightError("environment changed since approval; re-plan")


def execute_image(op_id, plan, store, writer: ProxmoxWriter, px, audit: AuditLog, state: StateStore | None = None):
    _guard(op_id, plan, store, lambda: plan_image(px, plan["node"], plan["storage"], plan["url"], plan["filename"], plan["sha256"]))
    try:
        upid = writer.download_url(plan["node"], plan["storage"], plan["url"], plan["filename"], plan["sha256"])
    except httpx.HTTPStatusError as e:
        if 400 <= e.response.status_code < 500:
            store.release(op_id, f"rejected {e.response.status_code}: {e.response.text[:200]}")
        raise
    _wait(px, plan["node"], upid, timeout=1800)
    audit.record(event="executed", op_id=op_id, action="download_image", file=plan["filename"])
    volid = f"{plan['storage']}:import/{plan['filename']}"
    if state is not None:
        s = state.load()
        s["resources"][f"image:{plan['filename']}"] = {"type": "image", "volid": volid, "source_url": plan["url"],
                                                        "sha256": plan["sha256"], "downloaded": time.strftime("%Y-%m-%d")}
        state.save(s)
    return volid


def template_params(p: dict) -> dict:
    return {"vmid": p["vmid"], "name": p["name"], "pool": p["pool"], "ostype": "l26", "machine": "q35", "bios": "seabios",
            "cpu": p["cpu"], "cores": p["cores"], "memory": p["memory_mb"], "scsihw": "virtio-scsi-single",
            "scsi0": f"{p['disk_storage']}:0,import-from={p['image_volid']},discard=on,iothread=1",
            "ide2": f"{p['disk_storage']}:cloudinit", "boot": "order=scsi0", "net0": f"virtio,bridge={p['bridge']}",
            "agent": "enabled=1", "ciuser": p["ciuser"], "sshkeys": quote(p["sshkey"], safe=""),
            "ipconfig0": "ip=dhcp", "ciupgrade": 0, "serial0": "socket"}  # no tags: tag checks run before pool membership exists


def execute_template(op_id, plan, store, writer, px, state: StateStore, audit):
    rebuild = lambda: plan_template(px, plan["node"], vmid=plan["vmid"], name=plan["name"], image_volid=plan["image_volid"],
        disk_storage=plan["disk_storage"], bridge=plan["bridge"], ciuser=plan["ciuser"], sshkey=plan["sshkey"],
        pool=plan["pool"], profile=plan["profile"])
    _guard(op_id, plan, store, rebuild)
    n, vmid = plan["node"], plan["vmid"]
    try:
        try:
            upid = writer.create_vm(n, template_params(plan))
        except httpx.HTTPStatusError as e:
            if 400 <= e.response.status_code < 500:
                store.release(op_id, f"rejected {e.response.status_code}: {e.response.text[:200]}")
            raise
        _wait(px, n, upid)
        _wait(px, n, writer.resize_disk(n, vmid, "scsi0", f"{plan['boot_disk_gb']}G"))
        _wait(px, n, writer.convert_to_template(n, vmid))
        cfg = px.vm_config(n, vmid)
        if not cfg.get("template"):
            raise RuntimeError("verification failed: VM is not a template")
    except Exception as e:  # a half-built VM may exist; leave it for a human, never auto-delete
        audit.record(event="execute_failed", op_id=op_id, vmid=vmid, error=str(e)[:300])
        raise
    s = state.load()
    img = next((v for v in s["resources"].values() if v.get("type") == "image" and v["volid"] == plan["image_volid"]), {})
    s["resources"][plan["name"]] = {"type": "template", "provider": "proxmox", "vmid": vmid, "managed": True,
                                    "profile": plan["profile"], "network": plan["bridge"],
                                    "manifest": {"build_method": "vendor cloud image + cloud-init", "source_image": plan["image_volid"],
                                                 "source_url": img.get("source_url"), "sha256": img.get("sha256"),
                                                 "created": time.strftime("%Y-%m-%d"), "template_vmid": vmid, "ciuser": plan["ciuser"]}}
    s["operations"][op_id] = {"action": "build_template", "result": "ok"}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="build_template", vmid=vmid)
    return cfg


def execute_clone(op_id, plan, store, writer, px, state, audit, ip_timeout=300, sleep=time.sleep):
    rebuild = lambda: plan_clone(px, plan["node"], template_vmid=plan["template_vmid"], vmid=plan["vmid"], name=plan["name"],
                                 pool=plan["pool"], disk_gb=plan["disk_gb"], start=plan["start"], bridge=plan["bridge"],
                                 ip=plan["ip"], gateway=plan["gateway"], nameserver=plan["nameserver"], vulnerable=plan["vulnerable"], vendor=plan["vendor"],
                                 cores=plan["cores"], memory_gb=plan["memory_mb"] // 1024)
    _guard(op_id, plan, store, rebuild)
    n, vmid = plan["node"], plan["vmid"]
    try:
        try:
            upid = writer.clone_vm(n, plan["template_vmid"], vmid, plan["name"], plan["pool"], plan["storage"])
        except httpx.HTTPStatusError as e:
            if 400 <= e.response.status_code < 500:
                store.release(op_id, f"rejected {e.response.status_code}: {e.response.text[:200]}")
            raise
        _wait(px, n, upid)
        _wait(px, n, writer.resize_disk(n, vmid, "scsi0", f"{plan['disk_gb']}G"))
        net = {}
        if plan["bridge"] != plan["template_bridge"]:  # attach before first boot so it never touches the template's network
            net["net0"] = f"virtio,bridge={plan['bridge']}"
        if plan["ip"]:
            net["ipconfig0"] = f"ip={plan['ip']},gw={plan['gateway']}"
            net["nameserver"] = plan["nameserver"] or plan["gateway"]
        if plan["cores"] != plan["template_cores"]:
            net["cores"] = plan["cores"]
        if plan["memory_mb"] != plan["template_memory_mb"]:
            net["memory"] = plan["memory_mb"]
        if plan["vendor"]:
            net["cicustom"] = f"vendor={plan['vendor']}"
        if net:
            _wait(px, n, writer.configure_vm(n, vmid, net))
        ips = None
        if plan["start"]:
            _wait(px, n, writer.start_vm(n, vmid))
            deadline = time.monotonic() + ip_timeout
            while not ips and time.monotonic() < deadline:
                sleep(5)
                ips = px.guest_ips(n, vmid)
            if not ips:
                raise RuntimeError("VM started but the guest agent reported no address in time")
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, vmid=vmid, error=str(e)[:300])
        raise
    mac = px.vm_config(n, vmid)["net0"].split("=")[1].split(",")[0]
    s = state.load()
    s["resources"][plan["name"]] = {"type": "vm", "provider": "proxmox", "vmid": vmid, "managed": True,
                                    "template": plan["template_vmid"], "network": plan["bridge"], "storage": plan["storage"]}
    s["operations"][op_id] = {"action": "clone_template", "result": "ok"}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="clone_template", vmid=vmid, ips=ips)
    return {"vmid": vmid, "mac": mac, "ips": ips}


def execute_delete(op_id, plan, store, writer, px, state, audit):
    _guard(op_id, plan, store, lambda: plan_delete(px, plan["node"], plan["vmid"]) | {"was_running": plan["was_running"]})
    n, vmid = plan["node"], plan["vmid"]
    try:
        if px.vm_status(n, vmid)["status"] == "running":
            _wait(px, n, writer.stop_vm(n, vmid))
        _wait(px, n, writer.delete_vm(n, vmid))
        if any(r["vmid"] == vmid for r in _vm_rows(px)):
            raise RuntimeError("verification failed: VM still exists")
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, vmid=vmid, error=str(e)[:300])
        raise
    s = state.load()
    s["resources"] = {k: v for k, v in s["resources"].items() if v.get("vmid") != vmid}
    s["operations"][op_id] = {"action": "delete_vm", "result": "ok", "vmid": vmid}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="delete_vm", vmid=vmid, destroyed=plan["destroys_disks"])


# ---------- snapshots (auto on managed VMs: reversible, and they are the way to recover from a bad change)
def plan_snapshot(px, node, vmid, name, action="snapshot") -> dict:
    r = next((r for r in _vm_rows(px) if r["vmid"] == vmid), None)
    if not r or r.get("template"):
        raise PreflightError(f"vm {vmid} not found or is a template")
    existing = {s["name"] for s in px.snapshots(node, vmid)}
    if action == "snapshot" and name in existing:
        raise PreflightError(f"snapshot '{name}' already exists")
    if action != "snapshot" and name not in existing:
        raise PreflightError(f"snapshot '{name}' does not exist")
    return {"node": node, "vmid": vmid, "pool": r.get("pool"), "name": name, "action": action}


def propose_snapshot(store: ApprovalStore, plan):
    act = {"snapshot": "snapshot_vm", "rollback": "restore_snapshot"}[plan["action"]]
    return store.propose(act, {"vmid": plan["vmid"], "pool": plan["pool"]}, plan)


def execute_snapshot(op_id, plan, store, writer, px, audit):
    _guard(op_id, plan, store, lambda: plan_snapshot(px, plan["node"], plan["vmid"], plan["name"], plan["action"]))
    n, vmid = plan["node"], plan["vmid"]
    call = {"snapshot": writer.snapshot_vm, "rollback": writer.rollback_vm}[plan["action"]]
    _wait(px, n, call(n, vmid, plan["name"]))
    audit.record(event="executed", op_id=op_id, action=plan["action"], vmid=vmid, snapshot=plan["name"])


# ---------- power (start is automatic for any non-protected VM; graceful shutdown of VMs we do not own needs a human)
def plan_power(px, node, vmid, action) -> dict:
    r = next((r for r in _vm_rows(px) if r["vmid"] == vmid), None)
    if not r or r.get("template"):
        raise PreflightError(f"vm {vmid} not found or is a template")
    want = {"start": "stopped", "shutdown": "running"}[action]
    if r.get("status") != want:
        raise PreflightError(f"vm {vmid} is {r.get('status')}; nothing to {action}")
    return {"node": node, "vmid": vmid, "name": r.get("name"), "pool": r.get("pool"), "action": action}


def propose_power(store: ApprovalStore, plan):
    return store.propose({"start": "start_vm", "shutdown": "shutdown_vm"}[plan["action"]], {"vmid": plan["vmid"], "pool": plan["pool"]}, plan)


def execute_power(op_id, plan, store, writer, px, audit, wait=60, sleep=time.sleep):
    _guard(op_id, plan, store, lambda: plan_power(px, plan["node"], plan["vmid"], plan["action"]))
    n, vmid = plan["node"], plan["vmid"]
    _wait(px, n, getattr(writer, {"start": "start_vm", "shutdown": "shutdown_vm"}[plan["action"]])(n, vmid))
    want = {"start": "running", "shutdown": "stopped"}[plan["action"]]
    for _ in range(wait // 2):
        if px.vm_status(n, vmid)["status"] == want:
            break
        sleep(2)
    else:
        raise RuntimeError(f"verification failed: vm {vmid} is not {want}")
    audit.record(event="executed", op_id=op_id, action=plan["action"], vmid=vmid)
    return {"vmid": vmid, "name": plan["name"], "status": want}
