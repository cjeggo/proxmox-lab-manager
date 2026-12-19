"""Publishing one port to a managed VM, alias deletion, snapshots and the guest runner (mock APIs only)."""
import json

import httpx
import pytest

from proxmox_lab_manager import firewall, guest, vms
from proxmox_lab_manager.approval import ApprovalStore
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.config import Endpoint
from proxmox_lab_manager.opnsense import OPNsenseClient
from proxmox_lab_manager.policy import APPROVAL, AUTO, PROHIBITED, Policy
from proxmox_lab_manager.state import StateStore
from proxmox_lab_manager.storage import PreflightError, ProxmoxWriter

EP = Endpoint("http://opn.example.lan", {"key": "k", "secret": "s"})
POL = dict(publish_sources=["192.0.2.0/24"], pool="plm", managed_vmid_range=(1200, 1999), dns_domains={"lab"}, management_cidrs=["192.0.2.0/24"])


class Opn:
    def __init__(self):
        self.nat, self.posts, self.aliases = [], [], [{"name": "plm_x", "content": "198.51.100.7", "uuid": "al1"}]
        self.rules, self.up, self.dns = [], "up", []

    def __call__(self, req):
        path = req.url.path.removeprefix("/api"); self.posts.append((req.method, path))
        if path == "/interfaces/overview/interfacesInfo":
            return httpx.Response(200, json={"rows": [{"identifier": "wan", "device": "vtnet0", "status": self.up, "addr4": "192.0.2.1/24"}]})
        if path == "/firewall/d_nat/searchRule":
            return httpx.Response(200, json={"rows": self.nat})
        if path == "/firewall/filter/searchRule":
            return httpx.Response(200, json={"rows": self.rules})
        if path == "/firewall/alias/searchItem":
            return httpx.Response(200, json={"rows": self.aliases})
        if path == "/core/backup/download/this":
            return httpx.Response(200, content=b"<config/>")
        if path == "/unbound/settings/searchHostOverride":
            return httpx.Response(200, json={"rows": self.dns})
        if path == "/unbound/settings/addHostOverride":
            h = json.loads(req.content)["host"]; self.dns.append({"uuid": "d1", "hostname": h["hostname"], "domain": h["domain"], "server": h["server"]})
            return httpx.Response(200, json={"result": "saved", "uuid": "d1"})
        if path.startswith("/unbound/settings/delHostOverride"):
            self.dns.clear(); return httpx.Response(200, json={"result": "deleted"})
        if path == "/firewall/d_nat/addRule":
            self.body = json.loads(req.content)["rule"]; self.nat.append({"uuid": "n1", "descr": self.body["descr"], "destination.port": self.body["destination"]["port"], "interface": "wan"})
            return httpx.Response(200, json={"result": "saved", "uuid": "n1"})
        if path.startswith("/firewall/d_nat/delRule"):
            self.nat.clear(); return httpx.Response(200, json={"result": "deleted"})
        if path.startswith("/firewall/alias/delItem"):
            self.aliases.clear(); return httpx.Response(200, json={"result": "deleted"})
        return httpx.Response(200, json={"status": "ok"})


@pytest.fixture
def env(tmp_path):
    f = Opn(); tr = httpx.MockTransport(f); a = AuditLog(tmp_path / "a.jsonl")
    return (f, OPNsenseClient(EP, tr), firewall.OPNsenseWriter(EP, tr), ApprovalStore(tmp_path / "ops", Policy(**POL), a),
            StateStore(tmp_path / "s.json"), a, tmp_path / "bk")


def pub(op, **kw):
    base = dict(name="web", vmid=1300, pool="plm", target_ip="203.0.113.20", port="3000", sources=["192.0.2.0/24"])
    return firewall.plan_publish(op, **{**base, **kw})


def test_publish_adds_one_forward_verifies_and_records(env):
    f, op, w, store, state, a, bk = env
    plan = pub(op); p = firewall.propose_publish(store, plan)
    assert p["status"] == "approved"
    firewall.execute_publish(p["op_id"], plan, store, w, op, state, a, bk, lambda: True, settle=lambda: None)
    assert f.body["target"] == "203.0.113.20" and f.body["destination"] == {"network": "wanip", "port": "3000", "not": "0"}
    assert f.body["source"]["network"] == "192.0.2.0/24" and f.body["interface"] == "wan"
    assert "publish:web" in state.load()["resources"]
    assert (bk).exists() and f.posts.count(("POST", "/firewall/filter/apply")) == 1


def test_publish_undoes_itself_when_verification_fails(env):
    f, op, w, store, state, a, bk = env
    plan = pub(op); p = firewall.propose_publish(store, plan)
    checks = iter([False, True])
    with pytest.raises(RuntimeError, match="Forward removed again"):
        firewall.execute_publish(p["op_id"], plan, store, w, op, state, a, bk, lambda: next(checks), settle=lambda: None)
    assert f.nat == [] and "publish:web" not in state.load()["resources"]


@pytest.mark.parametrize("kw", [dict(sources=["0.0.0.0/0"]), dict(sources=["198.51.100.0/24"]), dict(port="3000,22"), dict(vmid=100, pool="")])
def test_publish_policy_refuses(env, kw):
    f, op, w, store, state, a, bk = env
    assert firewall.propose_publish(store, pub(op, **kw))["status"] == "denied"


def test_publish_refuses_duplicates_and_unpublish_only_owned(env):
    f, op, w, store, state, a, bk = env
    plan = pub(op); p = firewall.propose_publish(store, plan)
    firewall.execute_publish(p["op_id"], plan, store, w, op, state, a, bk, lambda: True, settle=lambda: None)
    with pytest.raises(PreflightError, match="already"):
        pub(op, name="other")                                      # same port already forwarded
    with pytest.raises(PreflightError, match="no manager-owned"):
        firewall.plan_unpublish(op, state, "ghost")
    up = firewall.plan_unpublish(op, state, "web"); q = firewall.propose_unpublish(store, up)
    firewall.execute_unpublish(q["op_id"], up, store, w, op, state, a, bk, lambda: True, settle=lambda: None)
    assert f.nat == [] and "publish:web" not in state.load()["resources"]


def test_alias_delete_only_owned_and_unused(env):
    f, op, w, store, state, a, bk = env
    with pytest.raises(PreflightError, match="no manager-owned"):
        firewall.plan_delete_alias(op, state, "plm_x")
    s = state.load(); s["resources"]["alias:plm_x"] = {"uuid": "al1"}; state.save(s)
    f.rules.append({"uuid": "r", "description": "uses it", "source_net": "plm_x"})
    with pytest.raises(PreflightError, match="still used"):
        firewall.plan_delete_alias(op, state, "plm_x")
    f.rules.clear()
    plan = firewall.plan_delete_alias(op, state, "plm_x"); p = firewall.propose_delete_alias(store, plan)
    firewall.execute_delete_alias(p["op_id"], plan, store, w, op, state, a, bk)
    assert f.aliases == [] and "alias:plm_x" not in state.load()["resources"]


# ---- policy tiers for VM actions
def test_managed_vm_actions_are_auto_and_foreign_ones_need_a_human():
    p = Policy(**POL, protected_vmids={106})
    for act in ("snapshot_vm", "restore_snapshot", "start_vm", "stop_vm", "delete_vm", "resize_disk"):
        assert p.classify(act, {"vmid": 1300, "pool": "plm"})[0] == AUTO
        assert p.classify(act, {"vmid": 100, "pool": ""})[0] == (AUTO if act == "start_vm" else APPROVAL)
        assert p.classify(act, {"vmid": 106, "pool": "plm"})[0] == PROHIBITED


# ---- guest runner and writer guard
def test_config_whitelist_blocks_everything_else():
    w = ProxmoxWriter(EP | {} if False else Endpoint("https://pve.example.lan:8006", {"token": "t"}), httpx.MockTransport(lambda r: httpx.Response(200, json={"data": None})))
    w.configure_vm("n", 1300, {"net0": "virtio,bridge=vmbr20"})
    for bad in ({"hookscript": "local:snippets/x"}, {"args": "-fw_cfg x"}, {"scsi0": "other:1"}):
        with pytest.raises(PreflightError):
            w.configure_vm("n", 1300, bad)


def test_guest_run_waits_for_exit_and_times_out():
    class W:
        def __init__(self, states): self.states = iter(states)
        def agent_exec(self, n, v, argv, stdin=""): self.sent = (argv, stdin); return 7
        def agent_exec_status(self, n, v, pid): return next(self.states)
    w = W([{"exited": 0}, {"exited": 1, "exitcode": 3, "out-data": "hi"}])
    assert guest.run(w, "n", 1, "echo hi", sleep=lambda s: None) == {"exitcode": 3, "out": "hi", "err": ""}
    assert w.sent[0] == ["/bin/sh", "-s"] and w.sent[1].startswith("export PATH=") and w.sent[1].endswith("echo hi")
    t = iter(range(0, 10_000, 400))
    with pytest.raises(TimeoutError):
        guest.run(W([{"exited": 0}] * 50), "n", 1, "sleep 99", timeout=1000, sleep=lambda s: None, clock=lambda: next(t))


def test_cicustom_only_allows_a_vendor_snippet():
    w = ProxmoxWriter(Endpoint("https://pve.example.lan:8006", {"token": "t"}), httpx.MockTransport(lambda r: httpx.Response(200, json={"data": None})))
    w.configure_vm("n", 1300, {"cicustom": "vendor=bulk:snippets/plm-vendor.yaml"})
    for bad in ("user=bulk:snippets/x.yaml", "vendor=bulk:iso/x", "vendor=bulk:snippets/../../etc/passwd", "vendor=a:snippets/x,user=b:snippets/y"):
        with pytest.raises(PreflightError):
            w.configure_vm("n", 1300, {"cicustom": bad})


def test_nat_port_reads_the_dotted_shape_opnsense_really_returns():
    assert firewall.nat_port({"destination.port": "3000"}) == "3000" and firewall.nat_port({"destination_port": "22"}) == "22"


# ---- DNS host records
def dns(op, **kw):
    base = dict(hostname="web", domain="lab", server="203.0.113.20")
    return firewall.plan_dns(op, **{**base, **kw})


def test_dns_record_is_added_verified_recorded_and_removed(env):
    f, op, w, store, state, a, bk = env
    plan = dns(op); p = firewall.propose_dns(store, plan)
    assert p["status"] == "approved"
    firewall.execute_dns(p["op_id"], plan, store, w, op, state, a, bk, lambda: True)
    assert f.dns == [{"uuid": "d1", "hostname": "web", "domain": "lab", "server": "203.0.113.20"}]
    assert "dns:web.lab" in state.load()["resources"]
    with pytest.raises(PreflightError, match="already exists"):
        dns(op)
    d = firewall.plan_delete_dns(op, state, "web.lab"); q = firewall.propose_delete_dns(store, d)
    firewall.execute_delete_dns(q["op_id"], d, store, w, op, state, a, bk, lambda: True)
    assert f.dns == [] and "dns:web.lab" not in state.load()["resources"]
    with pytest.raises(PreflightError, match="no manager-owned"):
        firewall.plan_delete_dns(op, state, "ghost.lab")


def test_dns_record_undoes_itself_when_verification_fails(env):
    f, op, w, store, state, a, bk = env
    plan = dns(op); p = firewall.propose_dns(store, plan)
    with pytest.raises(RuntimeError, match="Record removed again"):
        firewall.execute_dns(p["op_id"], plan, store, w, op, state, a, bk, lambda: False)
    assert f.dns == [] and "dns:web.lab" not in state.load()["resources"]


@pytest.mark.parametrize("kw", [dict(domain="corp"), dict(hostname="Bad_Name"), dict(server="192.0.2.50"), dict(server="192.0.2.1"), dict(server="not-an-ip")])
def test_dns_policy_refuses(env, kw):
    f, op, w, store, state, a, bk = env
    assert firewall.propose_dns(store, dns(op, **kw))["status"] == "denied"


def test_dns_is_off_until_a_domain_is_configured():
    assert Policy().classify("create_dns_record", {"hostname": "x", "domain": "lab", "server": "203.0.113.5"})[0] == PROHIBITED
