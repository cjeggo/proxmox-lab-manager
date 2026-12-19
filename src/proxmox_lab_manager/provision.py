"""One-call provisioning: "stand up X". Composes the reviewed step functions (each is plan -> policy -> exact plan
once -> audit), never bypasses them. Everything here is auto-tier by policy; if any step is not, it stops and says so.

clone onto the right network -> (egress window -> run recipe -> close window) -> smoke test -> publish -> clean snapshot"""
import ipaddress
import socket
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import firewall, guest, vms
from .storage import PreflightError

def _n(a, b, m): return str(ipaddress.ip_network((bytes([a, b, 0, 0]), m)))
# everything an egress window must never reach: private, CGNAT and link-local space
PRIVATE_NETS = [_n(10, 0, 8), _n(172, 16, 12), _n(192, 168, 16), _n(100, 64, 10), _n(169, 254, 16)]
RECIPES_DIR = Path(__file__).resolve().parents[2] / "recipes"
# name -> defaults. The script is a plain shell file in recipes/; the rest says where it belongs and how to prove it works.
RECIPES = {
    "juice-shop": {"script": "juice-shop.sh", "network": "targets", "vulnerable": True, "publish": 3000,
                   "needs_internet": True, "smoke": "curl -fsS http://localhost:3000/ | grep -qi 'juice'"},
}


@dataclass
class Ctx:
    node: str
    px: object            # ProxmoxClient (read)
    pw: object            # ProxmoxWriter
    op: object            # OPNsenseClient (read)
    ow: object            # OPNsenseWriter
    store: object
    state: object
    audit: object
    backups: Path
    networks: dict        # name -> {bridge, interface, cidr, gateway, isolated}
    pool: str
    vmid_range: tuple
    template_vmid: int
    mgmt_check: object
    publish_sources: list
    settle: object = lambda: time.sleep(3)
    vendor: str | None = None   # cloud-init vendor snippet, e.g. <storage>:snippets/plm-vendor.yaml


def _auto(op, what):
    if op["status"] != "approved":
        raise PreflightError(f"{what} is not auto-approved by policy ({op['status']}: {op.get('reason')}); it needs a human")
    return op["op_id"]


def _alloc_ip(ctx, net) -> str:
    used = {r.get("ip") for r in ctx.state.load()["resources"].values()}
    seg = ipaddress.ip_network(net["cidr"])
    gw = net["gateway"]
    for h in list(seg.hosts())[19:]:                       # .20 upwards; low addresses stay for infrastructure
        if str(h) not in used and str(h) != gw:
            return str(h)
    raise PreflightError(f"no free address in {net['cidr']}")


def _ensure_alias(ctx, name, type_, content):
    if any(a["name"] == name for a in ctx.op.alias_rows()):
        return
    plan = firewall.plan_alias(ctx.op, name, type_, content, "provisioning egress window")
    oid = _auto(firewall.propose_alias(ctx.store, plan), f"alias {name}")
    firewall.execute_alias(oid, plan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups)


def _rule(ctx, **kw):
    plan = firewall.plan_rule(ctx.op, **kw)
    oid = _auto(firewall.propose_rule(ctx.store, plan), f"rule '{kw['description']}'")
    firewall.execute_rule(oid, plan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check, settle=ctx.settle)
    return kw["description"]


def _drop_rule(ctx, desc):
    plan = firewall.plan_delete_rule(ctx.op, ctx.state, desc)
    oid = _auto(firewall.propose_delete_rule(ctx.store, plan), f"delete rule '{desc}'")
    firewall.execute_delete_rule(oid, plan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check, settle=ctx.settle)


def egress_window(ctx, name, ip, net, opened):
    """Open web + DNS for ONE VM to the internet (never to private ranges). Each rule is appended to `opened` as soon as
    it exists, so the caller can always close whatever got opened, even if a later step fails."""
    _ensure_alias(ctx, "plm_private_nets", "network", "\n".join(PRIVATE_NETS))
    _ensure_alias(ctx, "plm_web_ports", "port", "80\n443")
    base = dict(interface=net["interface"], action="pass", source=ip, enabled=True)
    # DNS goes to a public resolver (net['dns']), never to private space: the firewall's own resolver is not relied on
    opened.append(_rule(ctx, **base, protocol="TCP/UDP", destination="plm_private_nets", destination_not=True, window=True,
                        destination_port="53", description=f"egress {name} dns"))
    opened.append(_rule(ctx, **base, protocol="TCP", destination="plm_private_nets", destination_not=True, window=True,
                        destination_port="plm_web_ports", description=f"egress {name} web"))


def wait_smoke(ctx, vmid, script, tries=20, sleep=time.sleep):
    last = None
    for _ in range(tries):
        last = guest.run(ctx.pw, ctx.node, vmid, script, timeout=60)
        if last["exitcode"] == 0:
            return last
        sleep(10)
    raise RuntimeError(f"smoke test failed: exit {last['exitcode']} {last['err'] or last['out']}")


def tcp_http_check(host, port, tries=10, sleep=time.sleep) -> str:
    """From this machine (the 'user side'): the published port answers over HTTP."""
    err = None
    for _ in range(tries):
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=10) as r:
                return f"HTTP {r.status}"
        except Exception as e:  # noqa: BLE001 - report the last reason
            err = e; sleep(5)
    raise RuntimeError(f"published service not reachable at {host}:{port}: {err}")


def stand_up(ctx: Ctx, *, name, recipe=None, network=None, vulnerable=None, publish=None, disk_gb=None,
             script=None, smoke=None, needs_internet=None, sleep=time.sleep) -> dict:
    r = RECIPES.get(recipe, {}) if recipe else {}
    if recipe and not r:
        raise PreflightError(f"unknown recipe '{recipe}' (known: {sorted(RECIPES)})")
    network = network or r.get("network", "home")
    vulnerable = r.get("vulnerable", False) if vulnerable is None else vulnerable
    publish = r.get("publish") if publish is None else publish
    smoke = smoke or r.get("smoke")
    needs_internet = r.get("needs_internet", False) if needs_internet is None else needs_internet
    script = script or ((RECIPES_DIR / r["script"]).read_text() if r.get("script") else None)
    if network not in ctx.networks:
        raise PreflightError(f"unknown network '{network}' (known: {sorted(ctx.networks)})")
    net = ctx.networks[network]
    out = {"name": name, "network": network, "steps": []}

    vmid = vms.next_vmid(ctx.px, ctx.vmid_range)
    ip = _alloc_ip(ctx, net) if net.get("cidr") else None
    plan = vms.plan_clone(ctx.px, ctx.node, template_vmid=ctx.template_vmid, vmid=vmid, name=name, pool=ctx.pool,
                          disk_gb=disk_gb or 32, bridge=net["bridge"], vulnerable=vulnerable, vendor=ctx.vendor,
                          ip=f"{ip}/{ipaddress.ip_network(net['cidr']).prefixlen}" if ip else None, gateway=net.get("gateway"),
                          nameserver=net.get("dns"))
    oid = _auto(vms.propose_clone(ctx.store, plan), f"VM '{name}'")
    res = vms.execute_clone(oid, plan, ctx.store, ctx.pw, ctx.px, ctx.state, ctx.audit, sleep=sleep)
    out |= {"vmid": vmid, "ip": ip or (res["ips"] or [None])[0], "steps": ["cloned and booted"]}
    s = ctx.state.load(); s["resources"][name]["ip"] = out["ip"]; s["resources"][name]["network"] = network; ctx.state.save(s)

    window = []
    try:
        if script:
            if needs_internet and net.get("isolated"):
                egress_window(ctx, name, out["ip"], net, window); out["steps"].append("egress window opened")
            res = guest.run(ctx.pw, ctx.node, vmid, script, timeout=1800)
            if res["exitcode"] != 0:
                raise RuntimeError(f"recipe failed (exit {res['exitcode']}): {(res['err'] or res['out'])[-600:]}")
            out["steps"].append("recipe ran")
    finally:
        for d in window:
            _drop_rule(ctx, d)
        if window:
            out["steps"].append("egress window closed")

    if smoke:
        wait_smoke(ctx, vmid, smoke, sleep=sleep); out["steps"].append("smoke test passed (in-guest)")
    if publish:
        pplan = firewall.plan_publish(ctx.op, name=name, vmid=vmid, pool=ctx.pool, target_ip=out["ip"], port=publish,
                                      sources=ctx.publish_sources)
        poid = _auto(firewall.propose_publish(ctx.store, pplan), f"publishing {name}:{publish}")
        firewall.execute_publish(poid, pplan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check, settle=ctx.settle)
        ifs = ctx.op.interfaces()
        wan = next(r["addr4"].split("/")[0] for r in (ifs.get("rows", ifs) if isinstance(ifs, dict) else ifs) if r.get("identifier") == "wan")
        out["url"] = f"http://{wan}:{publish}/"
        out["steps"].append("published; " + tcp_http_check(wan, publish, sleep=sleep) + " from the LAN")
    splan = vms.plan_snapshot(ctx.px, ctx.node, vmid, "clean-build")
    soid = _auto(vms.propose_snapshot(ctx.store, splan), "snapshot")
    vms.execute_snapshot(soid, splan, ctx.store, ctx.pw, ctx.px, ctx.audit)
    out["steps"].append("snapshot 'clean-build' taken")
    return out


def tear_down(ctx: Ctx, name) -> dict:
    """Remove a managed VM and anything the manager published for it. Auto-tier for managed VMs."""
    res = ctx.state.load()["resources"].get(name)
    if not res or res.get("type") not in ("vm", "template"):
        raise PreflightError(f"no manager-owned VM or template named '{name}'")
    done = []
    if f"publish:{name}" in ctx.state.load()["resources"]:
        plan = firewall.plan_unpublish(ctx.op, ctx.state, name)
        oid = _auto(firewall.propose_unpublish(ctx.store, plan), "unpublish")
        firewall.execute_unpublish(oid, plan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check, settle=ctx.settle)
        done.append("unpublished")
    plan = vms.plan_delete(ctx.px, ctx.node, res["vmid"])
    oid = _auto(vms.propose_delete(ctx.store, plan), f"delete VM '{name}'")
    vms.execute_delete(oid, plan, ctx.store, ctx.pw, ctx.px, ctx.state, ctx.audit)
    return {"name": name, "vmid": res["vmid"], "steps": done + ["VM and disks deleted"]}


def rollback(ctx: Ctx, name, snapshot="clean-build") -> dict:
    res = ctx.state.load()["resources"].get(name)
    if not res or res.get("type") != "vm":
        raise PreflightError(f"no manager-owned VM named '{name}'")
    plan = vms.plan_snapshot(ctx.px, ctx.node, res["vmid"], snapshot, action="rollback")
    oid = _auto(vms.propose_snapshot(ctx.store, plan), "rollback")
    vms.execute_snapshot(oid, plan, ctx.store, ctx.pw, ctx.px, ctx.audit)
    return {"name": name, "vmid": res["vmid"], "rolled_back_to": snapshot}


def build_ctx(template_name: str | None = None) -> Ctx:
    """Wire a Ctx from the private config and runtime data (shared by the CLI and the MCP server)."""
    from . import config, runtime
    from .cli import node_name
    from .opnsense import OPNsenseClient
    from .proxmox import ProxmoxClient
    from .storage import ProxmoxWriter
    cfg, raw = config.load(), runtime.raw_config()
    px, oc = ProxmoxClient(cfg.proxmox), OPNsenseClient(cfg.opnsense)
    store = runtime.approvals()
    pol = store.policy
    tpl = template_name or raw.get("vm_defaults", {}).get("template")
    cands = [t for t in px.templates() if t.get("pool") == pol.pool and (not tpl or t.get("name") == tpl)]
    if len(cands) != 1:
        raise PreflightError(f"expected exactly one managed template (set vm_defaults.template); found {len(cands)}")
    return Ctx(node=node_name(px), px=px, pw=ProxmoxWriter(config.load_provisioning()), op=oc, ow=firewall.OPNsenseWriter(cfg.opnsense),
               store=store, state=runtime.state(), audit=runtime.audit(), backups=runtime.DATA / "backups",
               networks=raw.get("networks", {}), pool=pol.pool, vmid_range=pol.managed_vmid_range, template_vmid=cands[0]["vmid"],
               mgmt_check=lambda: bool(px.version()) and bool(oc.system_status()), publish_sources=list(pol.publish_sources),
               vendor=raw.get("vm_defaults", {}).get("vendor_snippet"))
