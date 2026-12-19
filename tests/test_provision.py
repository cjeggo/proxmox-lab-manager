"""stand_up orchestration with the layers below faked: ordering, and that the egress window always closes."""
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
                      pool="plm", vmid_range=(1200, 1999), template_vmid=1200, mgmt_check=lambda: True, publish_sources=["192.0.2.0/24"],
                      settle=lambda: None)
    c.log = log
    monkeypatch.setattr(vms, "next_vmid", lambda px, r: 1300)
    monkeypatch.setattr(vms, "plan_clone", lambda px, n, **k: {"node": n, "vmid": k["vmid"], "name": k["name"], "pool": "plm", "storage": "fast",
        "bridge": k["bridge"], "cores": 2, "memory_mb": 4096, "disk_gb": k["disk_gb"], "vulnerable": k["vulnerable"], "ip": k["ip"], "gateway": k["gateway"]})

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
