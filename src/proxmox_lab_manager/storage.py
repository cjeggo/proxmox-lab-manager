"""Phase 3: bring the bulk HDD into Proxmox as directory storage, via the API only.
Flow: build_plan (read-only preflight) -> approval -> execute (exact plan, once) -> verify -> record."""
import re
import httpx

from .approval import ApprovalStore
from .audit import AuditLog
from .config import Endpoint, tls_context
from .proxmox import ProxmoxClient
from .state import StateStore

from .policy import BULK_CONTENT

MIN_BYTES = 5 * 10**12  # sanity floor for the 6TB disk


class PreflightError(RuntimeError):
    pass


class ProxmoxWriter:
    """The only write path to Proxmox. One method, no generic POST."""

    def __init__(self, ep: Endpoint, transport: httpx.BaseTransport | None = None):
        self._http = httpx.Client(base_url=f"{ep.url}/api2/json", timeout=30, transport=transport,
                                  headers={"Authorization": f"PVEAPIToken={ep.auth['token']}"},
                                  verify=tls_context(ep.ca_file))

    def create_directory_storage(self, node: str, device: str, name: str) -> str:
        r = self._http.post(f"/nodes/{node}/disks/directory",
                            data={"name": name, "device": device, "filesystem": "ext4", "add_storage": 1})
        r.raise_for_status()
        return r.json()["data"]  # UPID

    # --- Phase 4: managed VM lifecycle. Each method is one fixed endpoint; no generic request method.
    def _task(self, r: httpx.Response):
        r.raise_for_status()
        return r.json().get("data")  # UPID for async calls, else None

    def download_url(self, node: str, storage: str, url: str, filename: str, sha256: str):
        return self._task(self._http.post(f"/nodes/{node}/storage/{storage}/download-url", data={
            "url": url, "filename": filename, "content": "import",
            "checksum": sha256, "checksum-algorithm": "sha256"}))

    def create_vm(self, node: str, params: dict):
        return self._task(self._http.post(f"/nodes/{node}/qemu", data=params))

    def convert_to_template(self, node: str, vmid: int):
        return self._task(self._http.post(f"/nodes/{node}/qemu/{vmid}/template"))

    def clone_vm(self, node: str, template: int, vmid: int, name: str, pool: str, storage: str):
        return self._task(self._http.post(f"/nodes/{node}/qemu/{template}/clone", data={
            "newid": vmid, "name": name, "pool": pool, "storage": storage, "full": 1}))

    def resize_disk(self, node: str, vmid: int, disk: str, size: str):
        return self._task(self._http.put(f"/nodes/{node}/qemu/{vmid}/resize", data={"disk": disk, "size": size}))

    def start_vm(self, node: str, vmid: int):
        return self._task(self._http.post(f"/nodes/{node}/qemu/{vmid}/status/start"))

    def stop_vm(self, node: str, vmid: int):
        return self._task(self._http.post(f"/nodes/{node}/qemu/{vmid}/status/stop"))

    def shutdown_vm(self, node: str, vmid: int):  # graceful (ACPI), unlike stop_vm
        return self._task(self._http.post(f"/nodes/{node}/qemu/{vmid}/status/shutdown", data={"timeout": 120}))

    def delete_vm(self, node: str, vmid: int):
        # purge removes the VM from backup jobs/HA; destroy-unreferenced-disks removes its disks
        return self._task(self._http.delete(f"/nodes/{node}/qemu/{vmid}",
                                            params={"purge": 1, "destroy-unreferenced-disks": 1}))

    # --- Phase 4+: VM config, snapshots, guest agent. Config keys are whitelisted; nothing else can be set.
    CONFIG_KEYS = {"net0", "ipconfig0", "nameserver", "searchdomain", "cores", "memory", "agent", "cicustom"}

    def configure_vm(self, node: str, vmid: int, params: dict):
        if bad := set(params) - self.CONFIG_KEYS:
            raise PreflightError(f"VM config keys not allowed: {sorted(bad)}")
        if "cicustom" in params and not re.fullmatch(r"vendor=[\w-]+:snippets/[\w.-]+", params["cicustom"]):
            raise PreflightError("cicustom may only point vendor data at a snippet (user data stays under the manager's control)")
        return self._task(self._http.put(f"/nodes/{node}/qemu/{vmid}/config", data=params))

    def snapshot_vm(self, node: str, vmid: int, name: str):
        return self._task(self._http.post(f"/nodes/{node}/qemu/{vmid}/snapshot", data={"snapname": name}))

    def rollback_vm(self, node: str, vmid: int, name: str):
        return self._task(self._http.post(f"/nodes/{node}/qemu/{vmid}/snapshot/{name}/rollback"))

    def delete_snapshot(self, node: str, vmid: int, name: str):
        return self._task(self._http.delete(f"/nodes/{node}/qemu/{vmid}/snapshot/{name}"))

    def agent_exec(self, node: str, vmid: int, argv: list[str], stdin: str = "") -> int:
        data = {"command": argv, **({"input-data": stdin} if stdin else {})}
        r = self._http.post(f"/nodes/{node}/qemu/{vmid}/agent/exec", data=data)
        r.raise_for_status()
        return r.json()["data"]["pid"]

    def agent_exec_status(self, node: str, vmid: int, pid: int) -> dict:
        r = self._http.get(f"/nodes/{node}/qemu/{vmid}/agent/exec-status", params={"pid": pid})
        r.raise_for_status()
        return r.json()["data"]

    def set_storage_content(self, storage: str, content: list[str]) -> None:
        r = self._http.put(f"/storage/{storage}", data={"content": ",".join(content)})
        r.raise_for_status()


def build_plan(px: ProxmoxClient, node: str, serial: str, name: str) -> dict:
    """Read-only. Raises PreflightError if the disk is not a clean, healthy, unused target."""
    disk = next((d for d in px.disks(node) if d.get("serial") == serial), None)
    if not disk:
        raise PreflightError("allowlisted disk not found on node")
    if disk.get("used"):
        raise PreflightError(f"disk is in use: {disk['used']}")
    if disk.get("gpt"):
        raise PreflightError("disk already has a partition table")
    if disk.get("size", 0) < MIN_BYTES:
        raise PreflightError("disk smaller than expected")
    smart = px.get(f"/nodes/{node}/disks/smart", disk=disk["devpath"])
    if smart.get("health") != "PASSED":
        raise PreflightError(f"SMART health {smart.get('health')}")
    bad = {a["name"]: a["raw"] for a in smart.get("attributes") or []
           if a.get("name") in ("Reallocated_Sector_Ct", "Current_Pending_Sector", "Offline_Uncorrectable")
           and str(a.get("raw", "0")).split()[0] != "0"}
    if bad:
        raise PreflightError(f"SMART attributes non-zero: {bad}")
    if name in {s["storage"] for s in px.get("/storage")}:
        raise PreflightError(f"storage id '{name}' already exists")
    if px.get(f"/nodes/{node}/disks/directory"):
        raise PreflightError("directory mounts already exist on node; review manually")
    return {"node": node, "device": disk["devpath"], "serial": serial, "model": disk["model"],
            "size": disk["size"], "storage_id": name, "filesystem": "ext4", "add_storage": True,
            "effect": "DESTROYS ALL DATA on the device: GPT + ext4 + systemd mount + Proxmox directory storage"}


def propose(store: ApprovalStore, plan: dict) -> dict:
    return store.propose("create_directory_storage", {"serial": plan["serial"], "node": plan["node"]}, plan)


def execute(op_id: str, plan: dict, store: ApprovalStore, writer: ProxmoxWriter, px: ProxmoxClient,
            state: StateStore, audit: AuditLog) -> dict:
    store.authorize_execution(op_id, plan)  # raises unless this exact plan is approved, once only
    node, name = plan["node"], plan["storage_id"]
    live = build_plan(px, node, plan["serial"], name)  # re-run preflight at execution time
    if live != plan:
        raise PreflightError("environment changed since approval; re-plan")
    try:
        try:
            upid = writer.create_directory_storage(node, plan["device"], name)
        except httpx.HTTPStatusError as e:
            if 400 <= e.response.status_code < 500:  # rejected outright: nothing changed, approval stays usable
                store.release(op_id, f"rejected {e.response.status_code}")
            raise
        px.wait_task(node, upid, timeout=600)
        st = next((s for s in px.storage(node) if s["storage"] == name), None)
        if not st or not st.get("active") or st.get("total", 0) < MIN_BYTES:
            raise RuntimeError("verification failed: storage missing, inactive or too small")
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, error=str(e)[:300])
        raise
    s = state.load()
    s["resources"][name] = {"type": "storage", "provider": "proxmox", "managed": True, "node": node,
                            "purpose": "bulk storage", "total_bytes": st["total"]}
    s["operations"][op_id] = {"action": "create_directory_storage", "result": "ok", "upid": upid}
    state.save(s)
    audit.record(event="executed", op_id=op_id, upid=upid, result="ok", storage=name)
    return st


def _content_list(raw: str | None) -> list[str]:
    """Proxmox stores an empty content list as the literal string 'none'."""
    return sorted(c for c in (raw or "").split(",") if c and c != "none")


def build_content_plan(px: ProxmoxClient, node: str, storage: str, content: list[str]) -> dict:
    """Read-only. Refuses if removing a content type would hide files that are still there."""
    cur = next((s for s in px.storage(node) if s["storage"] == storage), None)
    if not cur:
        raise PreflightError(f"storage '{storage}' not found")
    before = _content_list(cur.get("content"))
    new = sorted(set(content))
    for ctype in set(before) - set(new):
        if ctype in BULK_CONTENT | {"images", "rootdir"}:
            left = px.get(f"/nodes/{node}/storage/{storage}/content", content=ctype)
            if left:
                raise PreflightError(f"{len(left)} '{ctype}' item(s) still on '{storage}'; move them first")
    if "iso" in set(before) - set(new):  # also refuse if a VM config still points at an ISO on this storage
        refs = []
        for vm in px.vms(node):
            cfg = px.vm_config(node, vm["vmid"])
            if any(isinstance(v, str) and v.startswith(f"{storage}:iso/") for v in cfg.values()):
                refs.append(vm["vmid"])
        if refs:
            raise PreflightError(f"VM(s) {sorted(refs)} still reference ISOs on '{storage}'; repoint or eject them first")
    return {"node": node, "storage": storage, "before": before, "content": new}


def propose_content(store: ApprovalStore, plan: dict) -> dict:
    return store.propose("set_storage_content", {"storage": plan["storage"], "content": plan["content"]}, plan)


def execute_content(op_id: str, plan: dict, store: ApprovalStore, writer: ProxmoxWriter, px: ProxmoxClient,
                    audit: AuditLog) -> dict:
    store.authorize_execution(op_id, plan)
    if build_content_plan(px, plan["node"], plan["storage"], plan["content"]) != plan:
        raise PreflightError("environment changed since approval; re-plan")
    try:
        writer.set_storage_content(plan["storage"], plan["content"])
    except httpx.HTTPStatusError as e:
        if 400 <= e.response.status_code < 500:  # rejected: nothing changed, approval stays usable
            store.release(op_id, f"rejected {e.response.status_code}")
        raise
    now = next(s for s in px.storage(plan["node"]) if s["storage"] == plan["storage"])
    got = _content_list(now.get("content"))
    audit.record(event="executed", op_id=op_id, storage=plan["storage"], before=plan["before"], after=got)
    if got != plan["content"]:
        raise RuntimeError(f"verification failed: expected {plan['content']}, got {got}")
    return now
