"""stand_up orchestration with the layers below faked: ordering, and that the egress window always closes."""
import time

import pytest

from proxmox_lab_manager import firewall, guest, provision, vms
from proxmox_lab_manager.approval import ApprovalStore
from proxmox_lab_manager.audit import AuditLog
from proxmox_lab_manager.policy import Policy
from proxmox_lab_manager.state import StateStore
from proxmox_lab_manager.storage import PreflightError

NET = {"bridge": "br_t", "interface": "targets", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "isolated": True}


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    pol = Policy(pool="plm", managed_vmid_range=(1200, 1999), attachable_bridges={"br_t"}, isolated_bridges={"br_t"},
                 storage_roles={"fast": "fast"}, publish_sources=["192.0.2.0/24"])
    log = []
    c = provision.Ctx(node="n", px=object(), pw=object(), op=type("O", (), {"alias_rows": lambda s: [], "interfaces": lambda s: [{"identifier": "wan", "addr4": "192.0.2.1/24"}]})(),
                      ow=object(), store=ApprovalStore(tmp_path / "ops", pol, AuditLog(tmp_path / "a.jsonl")),
                      state=StateStore(tmp_path / "s.json"), audit=AuditLog(tmp_path / "a.jsonl"), backups=tmp_path, networks={"targets": NET},
                      pool="plm", vmid_range=(1200, 1999), template_vmid=1200, templates={"rocky": 1200, "ubuntu": 1300}, wanted_templates={"rocky": "r", "ubuntu": "u"}, default_os="ubuntu", mgmt_check=lambda: True, publish_sources=["192.0.2.0/24"],
                      settle=lambda: None)
    c.log = log
    monkeypatch.setattr(vms, "next_vmid", lambda px, r: 1300)
    monkeypatch.setattr(vms, "plan_clone", lambda px, n, **k: {"node": n, "vmid": k["vmid"], "name": k["name"], "pool": "plm", "storage": "fast",
        "bridge": k["bridge"], "cores": 2, "memory_mb": 4096, "disk_gb": k["disk_gb"], "vulnerable": k["vulnerable"], "ip": k["ip"], "gateway": k["gateway"], "vendor": k.get("vendor")})

    def clone(oid, plan, store, *a, **k):
        store.authorize_execution(oid, plan); log.append(("clone", plan["ip"], plan["vulnerable"]))
        s = c.state.load(); s["resources"][plan["name"]] = {"type": "vm", "vmid": plan["vmid"]}; c.state.save(s)
        return {"ips": [plan["ip"].split("/")[0]]}
    monkeypatch.setattr(vms, "execute_clone", clone)
    monkeypatch.setattr(vms, "plan_snapshot", lambda px, n, v, name, action="snapshot": {"node": n, "vmid": v, "pool": "plm", "name": name, "action": action})
    monkeypatch.setattr(vms, "execute_snapshot", lambda oid, plan, store, *a: (store.authorize_execution(oid, plan), log.append(("snapshot", plan["name"]))))
    monkeypatch.setattr(provision, "_ensure_alias", lambda *a: log.append(("alias",)))
    monkeypatch.setattr(provision, "_rule", lambda ctx, **kw: (log.append(("open", kw["description"])), kw["description"])[1])
    monkeypatch.setattr(provision, "_drop_rule", lambda ctx, d: log.append(("close", d)))
    monkeypatch.setattr(provision, "tcp_http_check", lambda h, p, **k: "HTTP 200")
    monkeypatch.setattr(firewall, "plan_publish", lambda op, **k: k)
    monkeypatch.setattr(firewall, "execute_publish", lambda oid, plan, store, *a, **k: (store.authorize_execution(oid, plan), log.append(("publish", plan["target_ip"], plan["port"]))))
    return c


def test_juice_shop_flow_order_and_isolation(ctx, monkeypatch):
    monkeypatch.setattr(guest, "run", lambda *a, **k: {"exitcode": 0, "out": "", "err": ""})
    out = provision.stand_up(ctx, name="juice", recipe="juice-shop", sleep=lambda s: None)
    kinds = [e[0] for e in ctx.log]
    assert kinds == ["clone", "alias", "alias", "open", "open", "close", "close", "publish", "snapshot"]   # window closes BEFORE publishing
    assert ctx.log[0] == ("clone", "203.0.113.20/24", True)                                      # static address inside the segment, flagged vulnerable
    assert out["url"] == "http://192.0.2.1:3000/" and out["ip"] == "203.0.113.20"


def test_window_closes_even_when_the_recipe_fails(ctx, monkeypatch):
    monkeypatch.setattr(guest, "run", lambda *a, **k: {"exitcode": 7, "out": "", "err": "dnf exploded"})
    with pytest.raises(RuntimeError, match="recipe failed"):
        provision.stand_up(ctx, name="juice", recipe="juice-shop", sleep=lambda s: None)
    kinds = [e[0] for e in ctx.log]
    assert kinds.count("open") == 2 and kinds.count("close") == 2 and "publish" not in kinds


def test_vulnerable_recipe_cannot_be_forced_onto_a_non_isolated_network(ctx):
    ctx.networks["lab"] = {"bridge": "br_other", "interface": "lab", "cidr": "198.51.100.0/24", "gateway": "198.51.100.1"}
    with pytest.raises(PreflightError, match="not auto-approved"):
        provision.stand_up(ctx, name="juice", recipe="juice-shop", network="lab", sleep=lambda s: None)


def test_unknown_recipe_and_network_are_refused(ctx):
    with pytest.raises(PreflightError, match="unknown recipe"):
        provision.stand_up(ctx, name="x", recipe="nope")
    with pytest.raises(PreflightError, match="unknown network"):
        provision.stand_up(ctx, name="x", network="nope")


def test_private_nets_cover_the_rfc1918_ranges():
    assert provision.PRIVATE_NETS[:3] == [provision._n(10, 0, 8), provision._n(172, 16, 12), provision._n(192, 168, 16)]


def test_power_tiers_and_plan(tmp_path):
    from proxmox_lab_manager.policy import APPROVAL, AUTO, PROHIBITED
    p = Policy(protected_vmids={106}, pool="plm", managed_vmid_range=(1200, 1999))
    assert p.classify("start_vm", {"vmid": 100, "pool": ""})[0] == AUTO            # existing VM: starting is harmless
    assert p.classify("shutdown_vm", {"vmid": 100, "pool": ""})[0] == AUTO          # graceful, reversible: owner's call (2026-12-19)
    assert p.classify("stop_vm", {"vmid": 100, "pool": ""})[0] == APPROVAL          # hard power-off of a VM we do not own still asks
    assert p.classify("shutdown_vm", {"vmid": 106, "pool": ""})[0] == PROHIBITED
    assert p.classify("shutdown_vm", {"vmid": 1300, "pool": "plm"})[0] == AUTO
    assert p.classify("start_vm", {"vmid": 106, "pool": ""})[0] == PROHIBITED       # the firewall is never touched


def test_power_plan_refuses_noops_and_executes_with_verification():
    class PX:
        st = "stopped"
        def resources(self, kind): return [{"vmid": 100, "name": "x", "status": self.st, "pool": ""}]
        def vm_status(self, n, v): return {"status": "running"}
    class W:
        def start_vm(self, n, v): return None
    px = PX()
    plan = vms.plan_power(px, "n", 100, "start")
    with pytest.raises(PreflightError):
        vms.plan_power(px, "n", 100, "shutdown")                                    # already stopped
    store = type("S", (), {"authorize_execution": lambda s, o, p: None})()
    audit = type("A", (), {"record": lambda s, **k: None})()
    assert vms.execute_power("op", plan, store, W(), px, audit, sleep=lambda s: None)["status"] == "running"


def test_partially_opened_window_is_still_closed(ctx, monkeypatch):
    calls = []
    def flaky(c, **kw):
        if "web" in kw["description"]:
            raise PreflightError("denied")
        calls.append(("open", kw["description"])); return kw["description"]
    monkeypatch.setattr(provision, "_rule", flaky)
    monkeypatch.setattr(provision, "_drop_rule", lambda c, d: calls.append(("close", d)))
    with pytest.raises(PreflightError):
        provision.stand_up(ctx, name="juice", recipe="juice-shop", sleep=lambda s: None)
    assert calls == [("open", "egress juice dns"), ("close", "egress juice dns")]


def test_policy_edits_apply_to_a_running_server(monkeypatch, tmp_path):
    from proxmox_lab_manager import policy, runtime
    monkeypatch.setattr(runtime, "DATA", tmp_path)
    monkeypatch.setattr(runtime, "raw_config", lambda: {"policy": {"protected_vmids": [106]}})
    assert runtime.approvals().policy.classify("shutdown_vm", {"vmid": 109, "pool": ""})[0] == "auto"
    src = open(policy.__file__).read()
    try:                                                    # simulate editing the rule while the server is running
        open(policy.__file__, "w").write(src.replace('if action in ("start_vm", "shutdown_vm") and not self.managed(t):', 'if action in ("start_vm",) and not self.managed(t):'))
        assert runtime.approvals().policy.classify("shutdown_vm", {"vmid": 109, "pool": ""})[0] == "approval"
    finally:
        open(policy.__file__, "w").write(src)
    assert runtime.approvals().policy.classify("shutdown_vm", {"vmid": 109, "pool": ""})[0] == "auto"


def test_profiles_size_the_vm_and_capacity_refuses_when_full(ctx, monkeypatch):
    monkeypatch.setattr(guest, "run", lambda *a, **k: {"exitcode": 0, "out": "", "err": ""})
    seen = {}
    real = vms.plan_clone
    monkeypatch.setattr(vms, "plan_clone", lambda px, n, **k: (seen.update(k), real(px, n, **k))[1])
    provision.stand_up(ctx, name="a", profile="security-tooling", network="targets", sleep=lambda s: None)
    assert (seen["cores"], seen["memory_gb"], seen["disk_gb"]) == (8, 16, 100)
    with pytest.raises(PreflightError, match="unknown profile"):
        provision.stand_up(ctx, name="b", profile="huge", sleep=lambda s: None)


def test_capacity_check_memory_and_storage():
    class PX:
        def resources(self, kind=None):
            return [{"node": "n", "maxmem": 32 * 2**30}] if kind == "node" else [{"vmid": 1, "status": "running", "maxmem": 20 * 2**30}]
        def storage(self, node): return [{"storage": "fast", "total": 1000 * 2**30, "avail": 200 * 2**30}]
    cap = {"minimum_free_memory_gb": 4, "minimum_free_storage_percent": 15}
    vms.capacity_check(PX(), "n", "fast", 4 * 1024, 20, cap)                       # 32 - 20 - 4 = 8 GB left, 18% storage left: fine
    with pytest.raises(PreflightError, match="not enough memory"):
        vms.capacity_check(PX(), "n", "fast", 10 * 1024, 20, cap)                  # would leave 2 GB
    with pytest.raises(PreflightError, match="not enough space"):
        vms.capacity_check(PX(), "n", "fast", 1024, 100, cap)                      # would leave 10%
    vms.capacity_check(PX(), "n", "fast", 10 * 1024, 100, None)                    # no policy, no check


def test_builds_are_serialised_across_sessions(tmp_path):
    import fcntl
    lock = tmp_path / "build.lock"
    with provision.build_lock(lock):
        t = iter(range(0, 100000, 700))
        with pytest.raises(PreflightError, match="too long"):                      # a second session waits, then gives up clearly
            with provision.build_lock(lock, timeout=1000, sleep=lambda s: None, clock=lambda: next(t)):
                pass
    with provision.build_lock(lock):                                               # and is free again afterwards
        pass


def test_server_carries_its_own_usage_guide():
    from proxmox_lab_manager import mcp_server
    assert "lab_status" in mcp_server.INSTRUCTIONS and "stand_up_vm" in mcp_server.INSTRUCTIONS
    assert mcp_server.mcp.instructions == mcp_server.INSTRUCTIONS


def test_verify_flags_leftover_egress_and_wan_rules_and_isolation_breaches(monkeypatch):
    from proxmox_lab_manager import verify
    rows = [{"description": "[plm] egress x web", "interface": "opt1"}, {"description": "[plm] oops", "interface": "wan"}]
    class OP:
        def search(self, p): return {"rows": rows}
        def interface_state(self): return {"vtnet0": "up", "vtnet1": "down"}
    c = type("C", (), {"op": OP()})()
    res = {r["check"]: r["ok"] for r in verify.check_firewall(c)}
    assert res == {"no leftover egress windows": False, "no manager filter rule on WAN": False, "lab interfaces up": False}

    class PX:
        def resources(self, k=None): return [{"vmid": 5, "status": "running"}]
    class OP2:
        def interfaces(self): return {"rows": [{"identifier": "wan", "addr4": "192.0.2.1/24"}, {"identifier": "opt1", "addr4": "203.0.113.1/24"}]}
    st = type("S", (), {"load": lambda s: {"resources": {"vm": {"type": "vm", "vmid": 5, "network": "targets"}}}})()
    c2 = type("C", (), {"px": PX(), "op": OP2(), "state": st, "networks": {"targets": {"isolated": True}}, "pw": object(), "node": "n"})()
    monkeypatch.setattr(verify, "guest", type("G", (), {"run": staticmethod(lambda *a, **k: {"out": "OPEN\n", "err": ""})})())      # the VM can connect: breach
    assert not any(r["ok"] for r in verify.check_isolation(c2))
    monkeypatch.setattr(verify, "guest", type("G", (), {"run": staticmethod(lambda *a, **k: {"out": "CLOSED\n", "err": ""})})())
    assert all(r["ok"] for r in verify.check_isolation(c2))


def test_allow_access_is_one_port_one_vm_and_only_for_routed_networks(ctx, monkeypatch):
    s = ctx.state.load(); s["resources"]["tgt"] = {"type": "vm", "vmid": 1300, "ip": "203.0.113.30"}; ctx.state.save(s)
    ctx.networks["attacker"] = {"bridge": "br_a", "interface": "lab", "cidr": "198.51.100.0/24", "gateway": "198.51.100.1"}
    seen = []
    monkeypatch.setattr(provision, "_rule", lambda c, **kw: seen.append(kw))
    out = provision.allow_access(ctx, source_network="attacker", target="tgt", port=8080)
    assert seen == [dict(interface="lab", action="pass", protocol="TCP", source="198.51.100.0/24", destination="203.0.113.30",
                         destination_port="8080", description="access attacker to tgt port 8080")]
    assert "tcp/8080" in out["allowed"]
    with pytest.raises(PreflightError, match="not a routed lab network"):
        provision.allow_access(ctx, source_network="home", target="tgt", port=22)        # the home LAN has no firewall interface here
    with pytest.raises(PreflightError, match="no manager-owned VM"):
        provision.allow_access(ctx, source_network="attacker", target="ghost", port=22)


def test_access_rule_that_reaches_management_is_refused_by_policy():
    from proxmox_lab_manager.policy import PROHIBITED
    p = Policy(firewall_interfaces={"lab"}, management_cidrs=["192.0.2.0/24"])
    t = dict(interface="lab", action="pass", source=["198.51.100.0/24"], destination=["192.0.2.10"], ports=["22"], firewall_ips=[])
    assert p.classify("create_firewall_rule", t)[0] == PROHIBITED


# ---- sessions building for themselves: cleanup, ttl, environments, internet windows
def _ok(monkeypatch):
    monkeypatch.setattr(guest, "run", lambda *a, **k: {"exitcode": 0, "out": "", "err": ""})


def test_failed_build_removes_itself_but_never_a_vm_it_did_not_create(ctx, monkeypatch):
    removed = []
    monkeypatch.setattr(provision, "tear_down", lambda c, n: removed.append(n))
    monkeypatch.setattr(guest, "run", lambda *a, **k: {"exitcode": 7, "out": "", "err": "boom"})
    with pytest.raises(RuntimeError, match="failed build removed"):
        provision.stand_up(ctx, name="mine", script="false", network="targets", sleep=lambda s: None)
    assert removed == ["mine"]
    removed.clear()
    with pytest.raises(RuntimeError, match="kept for inspection"):
        provision.stand_up(ctx, name="mine2", script="false", network="targets", keep_on_failure=True, sleep=lambda s: None)
    assert removed == []
    # a name clash is a preflight error raised BEFORE anything is created: the existing VM must survive
    monkeypatch.setattr(vms, "plan_clone", lambda *a, **k: (_ for _ in ()).throw(PreflightError("a VM named 'x' already exists")))
    with pytest.raises(PreflightError, match="already exists"):
        provision.stand_up(ctx, name="x", network="targets", sleep=lambda s: None)
    assert removed == []


def test_ttl_and_environment_are_recorded_and_reap_removes_only_expired(ctx, monkeypatch):
    _ok(monkeypatch)
    out = provision.stand_up(ctx, name="short", network="targets", ttl_hours=2, environment="e1", sleep=lambda s: None)
    rec = ctx.state.load()["resources"]["short"]
    assert out["expires_in_hours"] == 2 and rec["environment"] == "e1" and rec["expires"] > time.time()
    s = ctx.state.load(); s["resources"]["old"] = {"type": "vm", "vmid": 9, "expires": 1}; s["resources"]["forever"] = {"type": "vm", "vmid": 8}; ctx.state.save(s)
    gone = []
    monkeypatch.setattr(provision, "tear_down", lambda c, n: gone.append(n))
    assert provision.reap(ctx) == ["old"] and gone == ["old"]


def test_environment_is_all_or_nothing_and_wires_hosts(ctx, monkeypatch):
    calls, ran = [], []
    def fake_stand_up(c, *, name, **kw):
        if name == "e-bad":
            raise RuntimeError("build failed")
        calls.append(name); return {"name": name, "ip": f"203.0.113.{20 + len(calls)}", "network": "targets"}
    monkeypatch.setattr(provision, "stand_up", fake_stand_up)
    monkeypatch.setattr(provision, "run_in_vm", lambda c, n, script, **k: (ran.append((n, script)), {"exitcode": 0, "out": "", "err": ""})[1])
    destroyed = []
    monkeypatch.setattr(provision, "destroy_environment", lambda c, e: destroyed.append(e))
    with pytest.raises(RuntimeError):
        provision.create_environment(ctx, "e", [{"name": "web"}, {"name": "bad"}])
    assert destroyed == ["e"] and ran == []                                           # nothing half-wired is left behind
    calls.clear()
    res = provision.create_environment(ctx, "e", [{"name": "web"}, {"name": "db", "profile": "standard-linux"}])
    assert sorted(res["vms"]) == ["e-db", "e-web"]
    assert [n for n, _ in ran] == ["e-web", "e-db"]
    hosts = ran[0][1]
    assert "203.0.113.21 e-web web" in hosts and "203.0.113.22 e-db db" in hosts and "BEGIN plm-env" in hosts
    with pytest.raises(PreflightError, match="unknown VM spec keys"):
        provision.create_environment(ctx, "z", [{"name": "x", "disk": 1}])
    with pytest.raises(PreflightError, match="lowercase"):
        provision.create_environment(ctx, "Bad_Env", [{"name": "x"}])


def test_internet_window_opens_only_where_the_segment_has_no_internet(ctx, monkeypatch):
    _ok(monkeypatch)
    ctx.networks["infra"] = {"bridge": "br_t", "interface": "infra", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1"}       # no internet
    ctx.networks["open"] = {"bridge": "br_t", "interface": "open", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "internet": True}
    for net, expect in (("targets", 2), ("infra", 2), ("open", 0)):
        ctx.log.clear()
        provision.stand_up(ctx, name=f"v-{net}", network=net, script="echo hi", internet=True, sleep=lambda s: None)
        assert [e[0] for e in ctx.log].count("open") == expect, net
        assert [e[0] for e in ctx.log].count("close") == expect, net                    # and always closed again


def test_golden_template_is_chosen_by_os_and_never_built_as_a_side_effect(ctx, monkeypatch):
    assert provision.pick_template(ctx) == ("ubuntu", 1300, None)                     # default OS
    assert provision.pick_template(ctx, "rocky") == ("rocky", 1200, None)
    ctx.templates.pop("ubuntu")                                                         # default OS has no template yet
    os_, vmid, warn = provision.pick_template(ctx)
    assert (os_, vmid) == ("rocky", 1200) and "no 'ubuntu' template" in warn            # falls back, loudly
    with pytest.raises(PreflightError, match="Nothing was built"):
        provision.pick_template(ctx, "ubuntu")                                          # explicit request: refuse, never rebuild
    ctx.templates.clear()
    with pytest.raises(PreflightError, match="Nothing was built"):
        provision.pick_template(ctx)
    ctx.templates.update({"rocky": 1200})
    _ok(monkeypatch)
    out = provision.stand_up(ctx, name="t1", network="targets", sleep=lambda s: None)
    assert out["os"] == "rocky" and "warning" in out
