import httpx
import pytest

from proxmox_lab_manager import vms
from proxmox_lab_manager.approval import ApprovalStore
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.config import Endpoint
from proxmox_lab_manager.policy import PROHIBITED, Policy
from proxmox_lab_manager.proxmox import ProxmoxClient
from proxmox_lab_manager.state import StateStore
from proxmox_lab_manager.storage import PreflightError, ProxmoxWriter

EP = Endpoint("https://pve.example.lan:8006", {"token": "u@pve!t=s"})


class Fake:
    def __init__(self):
        self.rows = {
            100: {"vmid": 100, "name": "legacy", "status": "stopped", "template": 0, "pool": ""},
            1200: {"vmid": 1200, "name": "tpl", "status": "stopped", "template": 1, "pool": "plm"},
            1201: {"vmid": 1201, "name": "vm", "status": "running", "template": 0, "pool": "plm"},
            1202: {"vmid": 1202, "name": "linked", "status": "stopped", "template": 0, "pool": "plm"},
        }
        self.cfg = {1200: {"template": 1, "scsi0": "fast:base-1200-disk-0,size=32G", "ide2": "fast:vm-1200-cloudinit,media=cdrom"},
                    1201: {"scsi0": "fast:vm-1201-disk-0,size=32G", "ide2": "fast:vm-1201-cloudinit,media=cdrom"},
                    1202: {"scsi0": "fast:base-1200-disk-0/vm-1202-disk-0"}, 100: {"scsi0": "x:y"}}
        self.calls = []

    def __call__(self, req):
        path = req.url.path.removeprefix("/api2/json")
        if req.method in ("POST", "DELETE"):
            self.calls.append((req.method, path))
            if req.method == "DELETE":
                self.rows.pop(int(path.split("/")[-1]))
            if path.endswith("/status/stop"):
                self.rows[int(path.split("/")[-3])]["status"] = "stopped"
            return httpx.Response(200, json={"data": "UPID:n1:1"})
        if path == "/cluster/resources":
            return httpx.Response(200, json={"data": list(self.rows.values())})
        if path.endswith("/config"):
            return httpx.Response(200, json={"data": self.cfg[int(path.split("/")[4])]})
        if path.endswith("/status/current"):
            return httpx.Response(200, json={"data": {"status": self.rows[int(path.split("/")[4])]["status"]}})
        if path.endswith("/status"):
            return httpx.Response(200, json={"data": {"status": "stopped", "exitstatus": "OK"}})
        raise AssertionError(path)


@pytest.fixture
def env(tmp_path):
    f = Fake()
    px = ProxmoxClient(EP, httpx.MockTransport(f)); w = ProxmoxWriter(EP, httpx.MockTransport(f))
    a = AuditLog(tmp_path / "a.jsonl")
    return f, px, w, ApprovalStore(tmp_path / "ops", Policy(protected_vmids={106}), a), StateStore(tmp_path / "s.json"), a


def test_delete_needs_approval_stops_then_deletes_and_updates_state(env):
    f, px, w, store, state, audit = env
    s = state.load(); s["resources"]["vm"] = {"vmid": 1201}; state.save(s)
    plan = vms.plan_delete(px, "n1", 1201)
    assert plan["was_running"] and plan["destroys_disks"] == ["fast:vm-1201-disk-0"]   # cloud-init drive is not listed as data
    op = vms.propose_delete(store, plan); assert op["status"] == "pending"
    with pytest.raises(PermissionError, match="not approved"):
        vms.execute_delete(op["op_id"], plan, store, w, px, state, audit)
    assert f.calls == []
    store.approve(op["op_id"], "t")
    vms.execute_delete(op["op_id"], plan, store, w, px, state, audit)
    assert [c[0] + " " + c[1].rsplit("/", 1)[-1] for c in f.calls] == ["POST stop", "DELETE 1201"]
    assert 1201 not in f.rows and "vm" not in state.load()["resources"]


def test_only_manager_owned_vms_can_be_deleted(env):
    f, px, w, store, *_ = env
    for vmid in (100, 106):
        try:
            plan = vms.plan_delete(px, "n1", vmid)
        except PreflightError:
            continue
        assert vms.propose_delete(store, plan)["status"] == "denied"
    assert Policy().classify("delete_vm", {"vmid": 1201, "pool": "other"})[0] == PROHIBITED


def test_template_with_linked_clone_is_refused(env):
    with pytest.raises(PreflightError, match=r"linked clones"):
        vms.plan_delete(env[1], "n1", 1200)
