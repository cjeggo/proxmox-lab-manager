import asyncio
import json
import threading

import pytest

from proxmox_lab_manager import mcp_server
from proxmox_lab_manager.approval import ApprovalStore, plan_hash
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.policy import APPROVAL, AUTO, PROHIBITED, Policy
from proxmox_lab_manager.state import StateStore


@pytest.fixture
def store(tmp_path):
    pol = Policy(protected_vmids={106}, protected_bridges={"vmbr0"}, disposable_vmids={200})
    return ApprovalStore(tmp_path / "ops", pol, AuditLog(tmp_path / "audit.jsonl"))


# --- policy
def test_policy_levels_and_fail_closed():
    p = Policy(protected_vmids={106}, protected_bridges={"vmbr0"}, disposable_vmids={200})
    assert p.classify("list")[0] == AUTO
    assert p.classify("create_vm")[0] == APPROVAL
    assert p.classify("format_disk")[0] == PROHIBITED
    assert p.classify("something_new")[0] == PROHIBITED          # unknown -> deny
    assert p.classify("stop_vm", {"vmid": 106})[0] == PROHIBITED  # protected firewall VM
    assert p.classify("stop_vm", {"vmid": 200})[0] == AUTO        # disposable
    assert p.classify("stop_vm", {"vmid": 300})[0] == APPROVAL
    assert p.classify("create_firewall_rule", {"bridge": "vmbr0"})[0] == PROHIBITED


def test_limits():
    assert Policy().check_limits(vcpus=16, memory_gb=8, disk_gb=300) == ["vcpus 16 > 8", "disk 300 > 200"]


# --- approval
def test_approval_flow_exact_plan_once(store):
    plan = {"vmid": 300, "cores": 2}
    op = store.propose("create_vm", {"vmid": 300}, plan)
    assert op["status"] == "pending"
    with pytest.raises(PermissionError, match="not approved"):
        store.authorize_execution(op["op_id"], plan)
    store.approve(op["op_id"], "tester")
    with pytest.raises(PermissionError, match="differs"):
        store.authorize_execution(op["op_id"], {**plan, "cores": 64})
    store.authorize_execution(op["op_id"], plan)
    with pytest.raises(PermissionError, match="already executed"):
        store.authorize_execution(op["op_id"], plan)


def test_prohibited_never_stored_or_approvable(store):
    op = store.propose("format_disk", {}, {"dev": "sda"})
    assert op["status"] == "denied" and not list(store.dir.glob("*.json"))


def test_tampered_plan_cannot_be_approved(store):
    op = store.propose("create_vm", {}, {"cores": 2})
    f = store._p(op["op_id"])
    d = json.loads(f.read_text()); d["plan"]["cores"] = 64; f.write_text(json.dumps(d))
    with pytest.raises(ValueError, match="modified"):
        store.approve(op["op_id"], "tester")


def test_policy_rechecked_at_approval(store, tmp_path):
    op = store.propose("stop_vm", {"vmid": 300}, {})
    store.policy.protected_vmids.add(300)  # policy tightened after proposal
    with pytest.raises(PermissionError):
        store.approve(op["op_id"], "tester")


def test_auto_ops_need_no_approval(store):
    op = store.propose("inspect", {}, {})
    assert op["status"] == "approved"
    store.authorize_execution(op["op_id"], {})


def test_bad_op_id_rejected(store):
    with pytest.raises(ValueError):
        store._p("../../etc/passwd")


def test_claude_cannot_approve_via_mcp():
    names = {t.name for t in asyncio.run(mcp_server.mcp.list_tools())}
    assert "list_nodes" in names
    assert not [n for n in names if "approve" in n or "execute" in n]
    src = open(mcp_server.__file__).read()
    assert ".approve(" not in src and "authorize_execution" not in src


# --- state
def test_state_atomic_backup_and_schema(tmp_path):
    s = StateStore(tmp_path / "state.json")
    st = s.load(); st["resources"]["juice"] = {"type": "vm", "vmid": 1204, "managed": True}
    s.save(st); st["resources"]["x"] = {}; s.save(st)
    assert len(list((tmp_path / "backups").glob("*.json"))) == 1
    assert not list(tmp_path.glob("*.tmp"))
    bad = tmp_path / "bad.json"; bad.write_text('{"schema_version": 99}')
    with pytest.raises(RuntimeError):
        StateStore(bad).load()


def test_state_drift(tmp_path):
    s = StateStore(tmp_path / "state.json"); st = s.load()
    st["resources"]["a"] = {"type": "vm", "vmid": 1, "managed": True}
    st["resources"]["b"] = {"type": "vm", "vmid": 2, "managed": True}
    s.save(st)
    assert s.drift({2, 3}) == {"missing_live": ["a"], "unmanaged_live": [3]}


def test_state_lock_serialises_writers(tmp_path):
    s = StateStore(tmp_path / "state.json"); s.save(s.load())
    def bump():
        for _ in range(10):
            with s.locked():
                st = s.load(); st["n"] = st.get("n", 0) + 1
                # save() re-takes the flock on a new fd; write directly under our lock instead
                s.path.write_text(json.dumps(st))
    ts = [threading.Thread(target=bump) for _ in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert s.load()["n"] == 40


# --- audit
def test_audit_redacts_secrets(tmp_path):
    a = AuditLog(tmp_path / "a.jsonl")
    a.record(event="x", detail={"api_token": "hunter2", "ok": 1, "nested": [{"password": "p"}]})
    line = (tmp_path / "a.jsonl").read_text()
    assert "hunter2" not in line and '"p"' not in line and '"ok": 1' in line


def test_load_policy_defaults_and_values():
    from proxmox_lab_manager.policy import load_policy
    assert load_policy(None).protected_vmids == set()
    assert load_policy({"protected_vmids": [106]}).classify("stop_vm", {"vmid": 106})[0] == PROHIBITED
