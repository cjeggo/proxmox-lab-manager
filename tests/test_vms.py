import httpx
import pytest

from proxmox_lab_manager import vms
from proxmox_lab_manager.approval import ApprovalStore
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.config import Endpoint
from proxmox_lab_manager.policy import APPROVAL, AUTO, PROHIBITED, Policy
from proxmox_lab_manager.proxmox import ProxmoxClient
from proxmox_lab_manager.state import StateStore
from proxmox_lab_manager.storage import PreflightError, ProxmoxWriter

EP = Endpoint("https://pve.example.lan:8006", {"token": "u@pve!t=s"})
KEY = "ssh-ed25519 AAAA test@example"
IMG = "bulk:import/rocky.qcow2"


class FakePVE:
    def __init__(self):
        self.vms = {100: {"vmid": 100, "name": "old", "template": 0}}
        self.calls = []
        self.agent_ready = True

    def __call__(self, req):
        path = req.url.path.removeprefix("/api2/json"); m = req.method
        if m in ("POST", "PUT"):
            self.calls.append((m, path, req.content.decode()))
            if path.endswith("/qemu") :
                f = dict(p.split("=", 1) for p in req.content.decode().split("&"))
                self.vms[int(f["vmid"])] = {"vmid": int(f["vmid"]), "name": f["name"], "template": 0}
            if path.endswith("/template"):
                self.vms[int(path.split("/")[-2])]["template"] = 1
            if path.endswith("/clone"):
                f = dict(p.split("=", 1) for p in req.content.decode().split("&"))
                self.vms[int(f["newid"])] = {"vmid": int(f["newid"]), "name": f["name"], "template": 0}
            return httpx.Response(200, json={"data": "UPID:n1:1" if not path.endswith("/resize") else None})
        data = {
            "/cluster/resources": list(self.vms.values()),
            "/nodes/n1/storage/bulk/content": [{"volid": IMG}],
            "/nodes/n1/network": [{"iface": "vmbr0", "type": "bridge"}],
            "/pools": [{"poolid": "plm"}],
            "/nodes/n1/storage": [{"storage": "fast", "content": "images,rootdir"}, {"storage": "bulk", "content": "import,iso"}],
            "/nodes/n1/tasks/UPID:n1:1/status": {"status": "stopped", "exitstatus": "OK"},
        }.get(path)
        if path.startswith("/nodes/n1/qemu/") and path.endswith("/config"):
            vmid = int(path.split("/")[4])
            t = self.vms[vmid]["template"]
            data = {"template": t, "scsi0": "fast:base-9-disk-0", "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0",
                    "cores": "2", "memory": "4096"}
        if path.endswith("/agent/network-get-interfaces"):
            if not self.agent_ready:
                return httpx.Response(500, json={})
            data = {"result": [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}]},
                               {"name": "eth0", "ip-addresses": [{"ip-address": "192.0.2.5", "ip-address-type": "ipv4"}]}]}
        assert data is not None, path
        return httpx.Response(200, json={"data": data})


POLICY = dict(storage_roles={"fast": "fast", "bulk": "bulk"}, image_sources={"dl.example.org"},
              attachable_bridges={"vmbr0"}, protected_vmids={106})


@pytest.fixture
def env(tmp_path):
    fake = FakePVE()
    px = ProxmoxClient(EP, httpx.MockTransport(fake))
    w = ProxmoxWriter(EP, httpx.MockTransport(fake))
    a = AuditLog(tmp_path / "a.jsonl")
    return fake, px, w, ApprovalStore(tmp_path / "ops", Policy(**POLICY), a), StateStore(tmp_path / "s.json"), a


def tpl_plan(px, **kw):
    base = dict(vmid=1200, name="tpl", image_volid=IMG, disk_storage="fast", bridge="vmbr0", ciuser="rocky",
                sshkey=KEY, pool="plm")
    return vms.plan_template(px, "n1", **{**base, **kw})


def test_template_then_clone_end_to_end(env):
    fake, px, w, store, state, audit = env
    plan = tpl_plan(px)
    op = vms.propose_template(store, plan); assert op["status"] == "approved"   # in-guardrail builds need no human
    with pytest.raises(PermissionError, match="differs"):                        # ...but only the exact planned op runs
        vms.execute_template(op["op_id"], {**plan, "bridge": "vmbr9"}, store, w, px, state, audit)
    assert fake.calls == []
    vms.execute_template(op["op_id"], plan, store, w, px, state, audit)
    with pytest.raises(PermissionError, match="already executed"):
        vms.execute_template(op["op_id"], plan, store, w, px, state, audit)
    create = next(c for c in fake.calls if c[1] == "/nodes/n1/qemu")
    assert "import-from%3Dbulk%3Aimport%2Frocky.qcow2" in create[2] or "import-from=bulk" in create[2]
    assert "cpu=host" in create[2] and "AAAA" not in create[2].split("sshkeys=")[1][:3]   # key is url-encoded
    assert fake.vms[1200]["template"] == 1

    cplan = vms.plan_clone(px, "n1", template_vmid=1200, vmid=1201, name="vm1", pool="plm", disk_gb=32)
    cop = vms.propose_clone(store, cplan); assert cop["status"] == "approved"
    res = vms.execute_clone(cop["op_id"], cplan, store, w, px, state, audit, sleep=lambda s: None)
    assert res["ips"] == ["192.0.2.5"] and res["mac"] == "AA:BB:CC:DD:EE:FF"
    assert ("PUT", "/nodes/n1/qemu/1201/resize", "disk=scsi0&size=32G") in fake.calls
    assert state.load()["resources"]["vm1"]["vmid"] == 1201


@pytest.mark.parametrize("kw,why", [
    ({"vmid": 5}, "outside managed range"),
    ({"bridge": "vmbr9"}, "does not exist"),
    ({"pool": "other"}, "pool"),
    ({"sshkey": "not a key"}, "public key"),
    ({"name": "old"}, "already exists"),
    ({"vmid": 100}, "already exists"),
])
def test_template_preflight_or_policy_refuses(env, kw, why):
    fake, px, w, store, *_ = env
    try:
        plan = tpl_plan(px, **kw)
    except PreflightError as e:
        assert why in str(e); return
    op = vms.propose_template(store, plan)
    assert op["status"] == "denied" and why in op["reason"]


def test_policy_blocks_unlisted_bridge_wrong_storage_and_protected_vm():
    p = Policy(**POLICY)
    base = {"vmid": 1200, "pool": "plm", "bridges": ["vmbr0"], "storage": "fast", "vcpus": 2, "memory_gb": 4, "disk_gb": 32}
    assert p.classify("build_template", base)[0] == "auto"
    assert p.classify("build_template", {**base, "bridges": ["vmbr10"]})[0] == PROHIBITED
    assert p.classify("build_template", {**base, "storage": "bulk"})[0] == PROHIBITED
    assert p.classify("build_template", {**base, "storage": "bulk", "disposable": True})[0] == "auto"
    assert p.classify("build_template", {**base, "vmid": 106})[0] == PROHIBITED
    assert p.classify("clone_template", {**base, "vcpus": 64})[0] == PROHIBITED


def test_image_download_policy(env):
    fake, px, w, store, *_ = env
    ok = vms.plan_image(px, "n1", "bulk", "https://dl.example.org/x.qcow2", "x.qcow2", "a" * 64)
    assert vms.propose_image(store, ok)["status"] == "approved"
    bad = {**ok, "url": "https://evil.example.net/x.qcow2"}
    assert vms.propose_image(store, bad)["status"] == "pending"          # unknown host: ask, never silently allowed
    with pytest.raises(PreflightError, match="checksum"):
        vms.plan_image(px, "n1", "bulk", "https://dl.example.org/y.qcow2", "y.qcow2", "short")
    pol = Policy(**POLICY)
    assert pol.classify("download_image", {"url": "https://dl.example.org/x", "storage": "fast"})[0] == PROHIBITED
    assert pol.classify("download_image", {"url": "https://cloud-images.ubuntu.com/x.img", "storage": "bulk"})[0] == AUTO   # official default
    assert pol.classify("download_image", {"url": "http://cloud-images.ubuntu.com/x.img", "storage": "bulk"})[0] == PROHIBITED  # https only
    assert pol.classify("download_image", {"url": "https://evil.example.net/x", "storage": "bulk"})[0] == APPROVAL


def test_writer_surface_is_exactly_the_reviewed_set():
    public = sorted(m for m in dir(ProxmoxWriter) if not m.startswith("_"))
    public.remove("CONFIG_KEYS")
    assert public == ["agent_exec", "agent_exec_status", "clone_vm", "configure_vm", "convert_to_template", "create_directory_storage", "create_vm", "delete_snapshot", "delete_vm",
                      "download_url", "resize_disk", "rollback_vm", "set_storage_content", "shutdown_vm", "snapshot_vm", "start_vm", "stop_vm"]
