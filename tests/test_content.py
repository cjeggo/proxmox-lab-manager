import httpx
import pytest

from proxmox_lab_manager import storage
from proxmox_lab_manager.approval import ApprovalStore
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.config import Endpoint
from proxmox_lab_manager.policy import PROHIBITED, Policy
from proxmox_lab_manager.proxmox import ProxmoxClient

EP = Endpoint("https://pve.example.lan:8006", {"token": "u@pve!t=s"})
ROLES = {"fast": "fast", "host": "host", "bulk": "bulk"}


class FakePVE:
    def __init__(self, items=None):
        self.cfg = {"host": "iso,vztmpl,backup,import", "bulk": "iso,images", "fast": "images,rootdir"}
        self.items = items if items is not None else {}   # content type -> list of volumes on 'host'
        self.puts = []
        self.ide2 = "none,media=cdrom"

    def __call__(self, req):
        path = req.url.path.removeprefix("/api2/json")
        if req.method == "PUT":
            sid = path.rsplit("/", 1)[1]
            self.puts.append((sid, req.content.decode()))
            self.cfg[sid] = req.content.decode().removeprefix("content=").replace("%2C", ",") or "none"
            return httpx.Response(200, json={"data": None})
        if path == "/nodes/n1/qemu":
            return httpx.Response(200, json={"data": [{"vmid": 7}]})
        if path == "/nodes/n1/qemu/7/config":
            return httpx.Response(200, json={"data": {"ide2": self.ide2}})
        if path == "/nodes/n1/storage":
            return httpx.Response(200, json={"data": [{"storage": k, "content": v} for k, v in self.cfg.items()]})
        if path.endswith("/content"):
            ctype = req.url.params["content"]
            return httpx.Response(200, json={"data": self.items.get(ctype, [])})
        raise AssertionError(path)


def env(tmp_path, fake):
    px = ProxmoxClient(EP, httpx.MockTransport(fake))
    w = storage.ProxmoxWriter(EP, httpx.MockTransport(fake))
    a = AuditLog(tmp_path / "a.jsonl")
    return px, w, ApprovalStore(tmp_path / "ops", Policy(storage_roles=ROLES), a), a


def test_preflight_refuses_to_hide_files(tmp_path):
    fake = FakePVE(items={"iso": [{"volid": "x"}] * 3})
    px, *_ = env(tmp_path, fake)
    with pytest.raises(storage.PreflightError, match="3 'iso'"):
        storage.build_content_plan(px, "n1", "host", [])


def test_approved_change_applies_and_verifies(tmp_path):
    fake = FakePVE()
    px, w, store, a = env(tmp_path, fake)
    plan = storage.build_content_plan(px, "n1", "host", [])
    assert plan["before"] == ["backup", "import", "iso", "vztmpl"] and plan["content"] == []
    op = storage.propose_content(store, plan)
    assert op["status"] == "approved"           # reversible metadata change, guarded by preflight
    with pytest.raises(PermissionError, match="differs"):
        storage.execute_content(op["op_id"], {**plan, "content": ["iso"]}, store, w, px, a)
    assert fake.puts == []
    storage.execute_content(op["op_id"], plan, store, w, px, a)
    assert fake.puts == [("host", "content=")]


def test_none_is_an_empty_list(tmp_path):
    fake = FakePVE(); fake.cfg["host"] = "none"
    px, *_ = env(tmp_path, fake)
    assert storage.build_content_plan(px, "n1", "host", [])["before"] == []


def test_bulk_types_prohibited_on_fast_and_host_storage(tmp_path):
    px, w, store, a = env(tmp_path, FakePVE())
    for sid in ("fast", "host"):
        plan = storage.build_content_plan(px, "n1", sid, ["images", "iso"])
        assert storage.propose_content(store, plan)["status"] == "denied"
    ok = storage.build_content_plan(px, "n1", "bulk", ["iso", "images", "import"])
    assert storage.propose_content(store, ok)["status"] == "approved"


def test_unknown_storage_has_no_role():
    assert Policy(storage_roles=ROLES).classify("set_storage_content", {"storage": "mystery", "content": []})[0] == PROHIBITED


def test_preflight_refuses_when_a_vm_still_references_an_iso(tmp_path):
    fake = FakePVE(); fake.ide2 = "host:iso/ubuntu.iso,media=cdrom"
    px, *_ = env(tmp_path, fake)
    with pytest.raises(storage.PreflightError, match=r"VM\(s\) \[7\]"):
        storage.build_content_plan(px, "n1", "host", [])
    fake.ide2 = "bulk:iso/ubuntu.iso,media=cdrom"      # pointing elsewhere is fine
    assert storage.build_content_plan(px, "n1", "host", [])["content"] == []
