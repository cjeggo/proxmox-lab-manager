import json

import httpx
import pytest

from proxmox_lab_manager import firewall
from proxmox_lab_manager.approval import ApprovalStore
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.config import Endpoint
from proxmox_lab_manager.opnsense import OPNsenseClient
from proxmox_lab_manager.policy import APPROVAL, AUTO, PROHIBITED, Policy
from proxmox_lab_manager.state import StateStore
from proxmox_lab_manager.storage import PreflightError

EP = Endpoint("http://opn.example.lan", {"key": "k", "secret": "s"})
POLICY = dict(firewall_interfaces={"lan", "opt1"}, management_cidrs=["192.0.2.0/24"])


class FakeOPN:
    def __init__(self):
        self.calls, self.rules, self.aliases = [], [], [{"name": "plm_mgmt", "content": "192.0.2.10"}, {"name": "plm_web", "content": "198.51.100.5\n198.51.100.6"}]
        self.iface_status = "up"

    def __call__(self, req):
        path = req.url.path.removeprefix("/api"); self.calls.append((req.method, path))
        if path == "/interfaces/overview/interfacesInfo":
            return httpx.Response(200, json={"rows": [{"identifier": "wan", "device": "vtnet0", "status": self.iface_status, "addr4": "192.0.2.1/24"},
                                                      {"identifier": "opt1", "device": "vtnet2", "status": "up", "addr4": "198.51.100.1/24"}]})
        if path == "/firewall/filter/searchRule":
            return httpx.Response(200, json={"rows": self.rules})
        if path == "/firewall/alias/searchItem":
            return httpx.Response(200, json={"rows": self.aliases})
        if path == "/core/backup/download/this":
            return httpx.Response(200, content=b"<config>secret</config>")
        if path == "/firewall/filter/savepoint":
            return httpx.Response(200, json={"status": "ok", "revision": "rev1"})
        if path == "/firewall/filter/addRule":
            self.rules.append({"uuid": "u1", "description": "x"}); return httpx.Response(200, json={"result": "saved", "uuid": "u1"})
        if path == "/firewall/alias/addItem":
            al = json.loads(req.content)["alias"]; self.aliases.append({"name": al["name"], "content": al["content"]})
            return httpx.Response(200, json={"result": "saved", "uuid": "a1"})
        if path.startswith("/firewall/filter/delRule"):
            self.rules.clear(); return httpx.Response(200, json={"result": "deleted"})
        if path == "/firewall/filter/getRule/u1":
            return httpx.Response(200, json={"rule": {}})
        return httpx.Response(200, json={"status": "ok"})


@pytest.fixture
def env(tmp_path):
    f = FakeOPN()
    tr = httpx.MockTransport(f)
    a = AuditLog(tmp_path / "a.jsonl")
    return (f, OPNsenseClient(EP, tr), firewall.OPNsenseWriter(EP, tr), ApprovalStore(tmp_path / "ops", Policy(**POLICY), a),
            StateStore(tmp_path / "s.json"), a, tmp_path / "backups")


def rule(op, **kw):
    base = dict(interface="opt1", action="pass", protocol="TCP", source="any", destination="plm_web", destination_port="443", description="web")
    return firewall.plan_rule(op, **{**base, **kw})


def level(store, plan): return firewall.propose_rule(store, plan)["status"]


def test_rule_policy_refuses_wan_management_firewall_and_any(env):
    f, op, w, store, *_ = env
    assert level(store, rule(op)) == "approved"                                   # lab rules are recoverable: automatic
    assert level(store, rule(op, interface="wan")) == "denied"                    # WAN never
    assert level(store, rule(op, destination="plm_mgmt", description="m")) == "denied"   # alias resolves into management cidr
    assert level(store, rule(op, destination="192.0.2.0/24", description="m2")) == "denied"
    assert level(store, rule(op, destination="198.51.100.1", description="self")) == "denied"  # firewall's own address
    assert level(store, rule(op, destination="any", description="any")) == "denied"
    assert level(store, rule(op, source="any", destination="any", description="aa")) == "denied"
    assert level(store, rule(op, action="block", destination="any", description="blk")) == "approved"  # blocking is safe


def test_alias_policy_and_auto_flow(env):
    f, op, w, store, state, audit, backups = env
    assert Policy().classify("create_firewall_alias", {"name": "bad", "type": "host"})[0] == PROHIBITED
    assert Policy().classify("create_firewall_alias", {"name": "plm_x", "type": "urltable"})[0] == PROHIBITED
    plan = firewall.plan_alias(op, "plm_new", "host", "198.51.100.9", "d")
    p = firewall.propose_alias(store, plan); assert p["status"] == "approved"
    assert firewall.execute_alias(p["op_id"], plan, store, w, op, state, audit, backups) == "a1"
    assert ("POST", "/firewall/alias/reconfigure") in f.calls and list(backups.glob("*.xml"))   # backed up first
    assert state.load()["resources"]["alias:plm_new"]["uuid"] == "a1"


def posts(f):
    return [c[1].rsplit("/", 1)[-1] for c in f.calls if c[0] == "POST" and "firewall/filter" in c[1] and "search" not in c[1]]


def test_rule_runs_backup_add_apply_verify(env):
    f, op, w, store, state, audit, backups = env
    plan = rule(op)
    p = firewall.propose_rule(store, plan)
    assert p["status"] == "approved"
    with pytest.raises(PermissionError, match="differs"):                       # only the exact planned rule runs
        firewall.execute_rule(p["op_id"], {**plan, "protocol": "UDP"}, store, w, op, state, audit, backups, lambda: True, settle=lambda: None)
    assert posts(f) == []
    res = firewall.execute_rule(p["op_id"], plan, store, w, op, state, audit, backups, lambda: True, settle=lambda: None)
    assert posts(f) == ["addRule", "apply"]  # no savepoint/rollback calls: 26.7 has none
    bk = next(backups.glob("*.xml"))
    assert oct(bk.stat().st_mode)[-3:] == "600" and res["uuid"] == "u1"
    assert state.load()["resources"]["fwrule:web"]["uuid"] == "u1"


def test_failed_verification_undoes_the_change(env):
    f, op, w, store, state, audit, backups = env
    plan = rule(op); p = firewall.propose_rule(store, plan)
    checks = iter([False, True])  # fails after apply, passes after the undo
    with pytest.raises(RuntimeError, match="Rule removed again"):
        firewall.execute_rule(p["op_id"], plan, store, w, op, state, audit, backups, lambda: next(checks), settle=lambda: None)
    assert posts(f) == ["addRule", "apply", "u1", "apply"]  # add, apply, delRule/u1, apply
    assert f.rules == [] and "fwrule:web" not in state.load()["resources"]


def test_unverified_undo_is_reported_loudly(env):
    f, op, w, store, state, audit, backups = env
    plan = rule(op); p = firewall.propose_rule(store, plan)
    with pytest.raises(RuntimeError, match="UNDO NOT VERIFIED"):
        firewall.execute_rule(p["op_id"], plan, store, w, op, state, audit, backups, lambda: False, settle=lambda: None)


def test_interface_change_after_apply_counts_as_failure(env):
    f, op, w, store, state, audit, backups = env
    plan = rule(op); p = firewall.propose_rule(store, plan)

    def flip():
        f.iface_status = "down"
    with pytest.raises(RuntimeError, match="verification failed"):
        firewall.execute_rule(p["op_id"], plan, store, w, op, state, audit, backups, lambda: True, settle=flip)


def test_only_owned_rules_can_be_deleted(env):
    f, op, w, store, state, *_ = env
    with pytest.raises(PreflightError, match="no manager-owned rule"):
        firewall.plan_delete_rule(op, state, "ghost")
    assert Policy().classify("delete_firewall_rule", {"owned": False})[0] == PROHIBITED


def test_writer_surface_is_exactly_the_reviewed_set():
    assert sorted(m for m in dir(firewall.OPNsenseWriter) if not m.startswith("_")) == [
        "add_alias", "add_dns_host", "add_nat_rule", "add_rule", "apply", "del_alias", "del_dns_host", "del_nat_rule", "del_rule", "download_config", "reconfigure_aliases", "reconfigure_dns"]
