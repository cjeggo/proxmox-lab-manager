import asyncio
import json
import threading

import pytest

from proxmox_lab_manager import mcp_server
from proxmox_lab_manager.approval import ApprovalStore, plan_hash
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.policy import APPROVAL, AUTO, PROHIBITED, Policy, load_policy
from proxmox_lab_manager.state import StateStore

DISK = {"serial": "S1"}


@pytest.fixture
def store(tmp_path):
    pol = Policy(protected_vmids={106}, protected_bridges={"vmbr0"}, disk_allowlist={"S1"})
    return ApprovalStore(tmp_path / "ops", pol, AuditLog(tmp_path / "audit.jsonl"))


# --- policy tiers
def test_policy_tiers_and_fail_closed():
    p = Policy(protected_vmids={106}, protected_bridges={"vmbr0"}, disk_allowlist={"S1"})
    managed = {"vmid": 1300, "pool": "plm"}
    assert p.classify("list")[0] == AUTO
    assert p.classify("delete_vm", managed)[0] == AUTO                       # managed VMs are rebuildable
    assert p.classify("snapshot_vm", managed)[0] == AUTO
    assert p.classify("delete_vm", {"vmid": 100, "pool": ""})[0] == APPROVAL  # VMs the manager does not own
    assert p.classify("delete_vm", {"vmid": 106, "pool": "plm"})[0] == PROHIBITED   # protected
    assert p.classify("create_directory_storage", DISK)[0] == APPROVAL        # formats a real disk
    assert p.classify("create_directory_storage", {"serial": "other"})[0] == PROHIBITED
    assert p.classify("format_disk")[0] == PROHIBITED
    assert p.classify("something_new")[0] == PROHIBITED                       # unknown -> deny
    assert p.classify("create_firewall_rule", {"bridge": "vmbr0"})[0] == PROHIBITED


def test_limits():
    assert Policy().check_limits(vcpus=64, memory_gb=8, disk_gb=900) == ["vcpus 64 > 16", "disk 900 > 500"]


# --- approval engine (exercised with the one action that still needs a human: formatting a disk)
def test_approval_flow_exact_plan_once(store):
    plan = {"serial": "S1", "device": "/dev/sdx"}
    op = store.propose("create_directory_storage", DISK, plan)
    assert op["status"] == "pending"
    with pytest.raises(PermissionError, match="not approved"):
        store.authorize_execution(op["op_id"], plan)
    store.approve(op["op_id"], "tester")
    with pytest.raises(PermissionError, match="differs"):
        store.authorize_execution(op["op_id"], {**plan, "device": "/dev/other"})
    store.authorize_execution(op["op_id"], plan)
    with pytest.raises(PermissionError, match="already executed"):
        store.authorize_execution(op["op_id"], plan)


def test_prohibited_never_stored_or_approvable(store):
    op = store.propose("format_disk", {}, {"dev": "sda"})
    assert op["status"] == "denied" and not list(store.dir.glob("*.json"))


def test_tampered_plan_cannot_be_approved(store):
    op = store.propose("create_directory_storage", DISK, {"cores": 2})
    f = store._p(op["op_id"])
    d = json.loads(f.read_text()); d["plan"]["cores"] = 64; f.write_text(json.dumps(d))
    with pytest.raises(ValueError, match="modified"):
        store.approve(op["op_id"], "tester")


def test_policy_rechecked_at_approval(store):
    op = store.propose("create_directory_storage", DISK, {"x": 1})
    store.policy.disk_allowlist.clear()          # policy tightened after proposal
    with pytest.raises(PermissionError):
        store.approve(op["op_id"], "tester")


def test_auto_ops_need_no_approval_but_run_once(store):
    op = store.propose("inspect", {}, {})
    assert op["status"] == "approved"
    store.authorize_execution(op["op_id"], {})
    with pytest.raises(PermissionError, match="already executed"):
        store.authorize_execution(op["op_id"], {})


def test_bad_op_id_rejected(store):
    with pytest.raises(ValueError):
        store._p("../../etc/passwd")


def test_mcp_exposes_no_way_to_approve():
    names = {t.name for t in asyncio.run(mcp_server.mcp.list_tools())}
    assert "list_nodes" in names
    assert not [n for n in names if "approve" in n]
    assert ".approve(" not in open(mcp_server.__file__).read()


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
    assert load_policy(None).protected_vmids == set()
    assert load_policy({"protected_vmids": [106]}).classify("stop_vm", {"vmid": 106})[0] == PROHIBITED
    assert load_policy({"egress_ports": [80, 443]}).egress_ports == {"80", "443"}


def test_corrupt_state_is_recoverable_and_the_bad_file_is_kept(tmp_path):
    s = StateStore(tmp_path / "state.json")
    st = s.load(); st["resources"]["a"] = {"type": "vm", "vmid": 1}; s.save(st)
    st["resources"]["b"] = {"type": "vm", "vmid": 2}; s.save(st)            # second save backs up the first
    s.path.write_text('{"schema_version": 1, "resources": {')                # simulate a torn / hand-damaged file
    with pytest.raises(RuntimeError, match="plm state-recover"):
        s.load()
    s.recover()
    assert "a" in s.load()["resources"]
    assert list(tmp_path.glob("state.corrupt-*.json"))                      # nothing destroyed
    empty = StateStore(tmp_path / "other" / "state.json"); empty.path.write_text("{bad")
    with pytest.raises(RuntimeError, match="no valid state backup"):
        empty.recover()


def test_state_backups_are_capped(tmp_path):
    s = StateStore(tmp_path / "state.json"); st = s.load()
    for i in range(205):
        st["n"] = i; s.save(st)
    assert len(list((tmp_path / "backups").glob("state-*.json"))) == 200


def test_untrusted_proposals_can_never_be_auto(store):
    # a caller-supplied target says "harmless read" while the plan is something else entirely
    op = store.propose("inspect", {}, {"really": "delete everything"}, untrusted=True)
    assert op["status"] == "pending" and op["level"] == "approval"
    with pytest.raises(PermissionError, match="not approved"):
        store.authorize_execution(op["op_id"], {"really": "delete everything"})      # a plain `plm execute` is refused
    store.approve(op["op_id"], "human")                                               # only a human reading the plan unlocks it
    store.authorize_execution(op["op_id"], {"really": "delete everything"})
    assert store.propose("inspect", {}, {}, untrusted=False)["status"] == "approved"   # trusted (built-in) callers are unchanged
    assert store.propose("format_disk", {}, {}, untrusted=True)["status"] == "denied"  # prohibited stays prohibited
