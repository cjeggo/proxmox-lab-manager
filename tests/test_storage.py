import httpx
import pytest

from proxmox_lab_manager import storage
from proxmox_lab_manager.approval import ApprovalStore
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.config import Endpoint
from proxmox_lab_manager.policy import Policy
from proxmox_lab_manager.proxmox import ProxmoxClient
from proxmox_lab_manager.state import StateStore

EP = Endpoint("https://pve.example.lan:8006", {"token": "u@pve!t=s"})
DEV = "EXAMPLE-SERIAL"


class FakePVE:
    def __init__(self, **disk):
        self.disk = {"devpath": "/dev/sdx", "model": "EXAMPLE", "size": 6 * 10**12, "type": "hdd",
                     "used": None, "gpt": 0, "serial": DEV, **disk}
        self.smart = {"health": "PASSED", "attributes": [{"name": "Reallocated_Sector_Ct", "raw": "0"}]}
        self.storages = [{"storage": "local"}]
        self.posts = []
        self.dirs = []

    def __call__(self, req: httpx.Request):
        path = req.url.path.removeprefix("/api2/json")
        if req.method == "POST":
            self.posts.append((path, req.content.decode()))
            self.storages.append({"storage": "bulk", "active": 1, "total": 6 * 10**12})
            return httpx.Response(200, json={"data": "UPID:node1:1"})
        data = {
            "/nodes/node1/disks/list": [self.disk],
            "/nodes/node1/disks/smart": self.smart,
            "/storage": self.storages,
            "/nodes/node1/disks/directory": self.dirs,
            "/nodes/node1/storage": self.storages,
            "/nodes/node1/tasks/UPID:node1:1/status": {"status": "stopped", "exitstatus": "OK"},
        }[path]
        return httpx.Response(200, json={"data": data})


@pytest.fixture
def env(tmp_path):
    fake = FakePVE()
    px = ProxmoxClient(EP, httpx.MockTransport(fake))
    writer = storage.ProxmoxWriter(EP, httpx.MockTransport(fake))
    audit = AuditLog(tmp_path / "audit.jsonl")
    store = ApprovalStore(tmp_path / "ops", Policy(disk_allowlist={DEV}), audit)
    return fake, px, writer, store, StateStore(tmp_path / "state.json"), audit


@pytest.mark.parametrize("disk,msg", [
    ({"used": "LVM"}, "in use"),
    ({"gpt": 1}, "partition table"),
    ({"size": 10**9}, "smaller"),
    ({"serial": "OTHER"}, "not found"),
])
def test_preflight_refuses_bad_disks(disk, msg):
    px = ProxmoxClient(EP, httpx.MockTransport(FakePVE(**disk)))
    with pytest.raises(storage.PreflightError, match=msg):
        storage.build_plan(px, "node1", DEV, "bulk")


def test_preflight_refuses_unhealthy_smart():
    fake = FakePVE(); fake.smart = {"health": "PASSED", "attributes": [{"name": "Current_Pending_Sector", "raw": "8"}]}
    with pytest.raises(storage.PreflightError, match="non-zero"):
        storage.build_plan(ProxmoxClient(EP, httpx.MockTransport(fake)), "node1", DEV, "bulk")


def test_non_allowlisted_disk_is_prohibited(env):
    _, _, _, store, _, _ = env
    op = store.propose("create_directory_storage", {"serial": "STRANGER"}, {"x": 1})
    assert op["status"] == "denied"


def test_no_write_without_approval(env):
    fake, px, writer, store, state, audit = env
    plan = storage.build_plan(px, "node1", DEV, "bulk")
    op = storage.propose(store, plan)
    assert op["status"] == "pending"
    with pytest.raises(PermissionError):
        storage.execute(op["op_id"], plan, store, writer, px, state, audit)
    assert fake.posts == []


def test_approved_execution_writes_once_and_records(env):
    fake, px, writer, store, state, audit = env
    plan = storage.build_plan(px, "node1", DEV, "bulk")
    op = storage.propose(store, plan)
    store.approve(op["op_id"], "tester")
    storage.execute(op["op_id"], plan, store, writer, px, state, audit)
    assert fake.posts == [("/nodes/node1/disks/directory", "name=bulk&device=%2Fdev%2Fsdx&filesystem=ext4&add_storage=1")]
    assert state.load()["resources"]["bulk"]["managed"] is True
    with pytest.raises(PermissionError, match="already executed"):
        storage.execute(op["op_id"], plan, store, writer, px, state, audit)
    assert len(fake.posts) == 1


def test_refuses_if_environment_changed_after_approval(env):
    fake, px, writer, store, state, audit = env
    plan = storage.build_plan(px, "node1", DEV, "bulk")
    op = storage.propose(store, plan)
    store.approve(op["op_id"], "tester")
    fake.disk["used"] = "mounted"          # someone used the disk meanwhile
    with pytest.raises(storage.PreflightError):
        storage.execute(op["op_id"], plan, store, writer, px, state, audit)
    assert fake.posts == []


def test_writer_exposes_single_write_method():
    public = [m for m in dir(storage.ProxmoxWriter) if not m.startswith("_")]
    assert public == ["create_directory_storage", "set_storage_content"]


def test_rejected_write_releases_approval_but_failed_task_does_not(env):
    fake, px, writer, store, state, audit = env
    plan = storage.build_plan(px, "node1", DEV, "bulk")
    op = storage.propose(store, plan); store.approve(op["op_id"], "tester")
    ok_transport = writer._http._transport
    writer._http._transport = httpx.MockTransport(lambda r: httpx.Response(403, json={}))
    with pytest.raises(httpx.HTTPStatusError):
        storage.execute(op["op_id"], plan, store, writer, px, state, audit)
    writer._http._transport = ok_transport                 # permission fixed
    storage.execute(op["op_id"], plan, store, writer, px, state, audit)   # same approval works again
    assert len(fake.posts) == 1
    with pytest.raises(PermissionError, match="already executed"):
        storage.execute(op["op_id"], plan, store, writer, px, state, audit)
