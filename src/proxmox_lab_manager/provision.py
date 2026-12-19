"""One-call provisioning: "stand up X". Composes the reviewed step functions (each is plan -> policy -> exact plan
once -> audit), never bypasses them. Everything here is auto-tier by policy; if any step is not, it stops and says so.

clone onto the right network -> (egress window -> run recipe -> close window) -> smoke test -> publish -> clean snapshot"""
import fcntl
import hashlib
import ipaddress
import re
import socket
import socket
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass, field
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
    capacity: dict | None = None
    dns_domain: str | None = None   # first allowed DNS domain; None = do not register names
    lock_path: Path | None = None   # one build at a time across sessions (VMID allocation is not race-free otherwise)
    vendor: str | None = None   # cloud-init vendor snippet, e.g. <storage>:snippets/plm-vendor.yaml
    templates: dict = field(default_factory=dict)   # os -> vmid of the golden template that EXISTS for it
    default_os: str = "ubuntu"
    wanted_templates: dict = field(default_factory=dict)   # os -> configured template name (whether or not it exists yet)


def pick_template(ctx: Ctx, os_name=None):
    """Golden image first: use the existing template for the OS; never build one as a side effect.
    An explicitly requested OS with no template is an error. The default OS with none falls back to what exists, loudly."""
    want = (os_name or ctx.default_os).lower()
    if want in ctx.templates:
        return want, ctx.templates[want], None
    have = sorted(ctx.templates)
    if os_name or not have:
        raise PreflightError(f"no '{want}' template exists (templates available: {have or 'none'}; configured: {ctx.wanted_templates}). "
                             f"Nothing was built. Ask the user, or bake one deliberately (plm bake) - a session must not rebuild golden images itself.")
    fb = have[0]
    return fb, ctx.templates[fb], f"no '{want}' template exists yet, used '{fb}' instead"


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
            socket.create_connection((host, int(port)), timeout=10).close()
        except OSError as e:
            err = e; sleep(5); continue
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=10) as r:
                return f"HTTP {r.status}"
        except Exception:  # noqa: BLE001 - the port answers but is not plain HTTP (TLS API, SSH, ...)
            return "TCP connect ok"
    raise RuntimeError(f"published service not reachable at {host}:{port}: {err}")


@contextmanager
def build_lock(path, timeout=1800, sleep=time.sleep, clock=time.monotonic):
    """Serialise builds across every session on this machine (the brief's single-writer model)."""
    if path is None:
        yield; return
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        deadline = clock() + timeout
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB); break
            except BlockingIOError:
                if clock() > deadline:
                    raise PreflightError("another build has held the lab for too long; try again shortly") from None
                sleep(5)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def stand_up(ctx: Ctx, *, keep_on_failure=False, ttl_hours=None, environment=None, internet=None, **kw) -> dict:
    """Build one VM. On failure the half-built VM (and anything published for it) is removed unless keep_on_failure, so a
    session never inherits debris. `ttl_hours` marks it for automatic removal; `environment` groups it with others."""
    made: dict = {}
    with build_lock(ctx.lock_path):
        reap(ctx)
        try:
            out = _stand_up(ctx, needs_internet=internet, made=made, **kw)
        except Exception as e:
            note = "nothing to clean up"
            if made.get("vmid") and not keep_on_failure:
                note = _cleanup_failed(ctx, kw["name"], made["vmid"])
            elif made.get("vmid"):
                note = f"VM {made['vmid']} kept for inspection (tear_down_vm '{kw['name']}' when done)"
            raise (PreflightError if isinstance(e, PreflightError) else RuntimeError)(f"{e} [{note}]") from e
        s = ctx.state.load(); rec = s["resources"][kw["name"]]
        if ttl_hours:
            rec["expires"] = time.time() + ttl_hours * 3600; out["expires_in_hours"] = ttl_hours
        if environment:
            rec["environment"] = environment
        ctx.state.save(s)
        return out


def _cleanup_failed(ctx: Ctx, name, vmid) -> str:
    """Remove a VM this run created (and only that one) after a failed build."""
    try:
        if ctx.state.load()["resources"].get(name, {}).get("vmid") == vmid:
            tear_down(ctx, name)
        elif any(r["vmid"] == vmid and r.get("pool") == ctx.pool for r in ctx.px.resources("vm")):
            plan = vms.plan_delete(ctx.px, ctx.node, vmid)
            oid = _auto(vms.propose_delete(ctx.store, plan), "delete failed build")
            vms.execute_delete(oid, plan, ctx.store, ctx.pw, ctx.px, ctx.state, ctx.audit)
        return f"failed build removed (VM {vmid}); pass keep_on_failure=true to keep it for inspection"
    except Exception as e:  # noqa: BLE001
        return f"CLEANUP FAILED for VM {vmid}: {str(e)[:120]} - tear it down manually"


def reap(ctx: Ctx, now=time.time) -> list:
    """Remove VMs whose ttl has run out (only ones their creator gave a ttl)."""
    gone = []
    for k, v in list(ctx.state.load()["resources"].items()):
        if v.get("type") == "vm" and v.get("expires") and v["expires"] < now():
            try:
                tear_down(ctx, k); gone.append(k)
            except Exception as e:  # noqa: BLE001
                ctx.audit.record(event="reap_failed", vm=k, error=str(e)[:200])
    return gone


def _stand_up(ctx: Ctx, *, name, recipe=None, network=None, vulnerable=None, publish=None, disk_gb=None, profile=None,
              script=None, smoke=None, needs_internet=None, made=None, os=None, sleep=time.sleep) -> dict:
    made = {} if made is None else made
    os_used, template_vmid, os_warning = pick_template(ctx, os)
    r = RECIPES.get(recipe, {}) if recipe else {}
    if recipe and not r:
        raise PreflightError(f"unknown recipe '{recipe}' (known: {sorted(RECIPES)})")
    profile = profile or r.get("profile") or ("disposable-target" if (vulnerable or r.get("vulnerable")) else "small-linux")
    if profile not in vms.PROFILES:
        raise PreflightError(f"unknown profile '{profile}' (known: {sorted(vms.PROFILES)})")
    p_cores, p_mem, p_disk = vms.PROFILES[profile]
    network = network or r.get("network", "home")
    vulnerable = r.get("vulnerable", False) if vulnerable is None else vulnerable
    publish = r.get("publish") if publish is None else publish
    smoke = smoke or r.get("smoke")
    needs_internet = r.get("needs_internet", False) if needs_internet is None else needs_internet
    script = script or ((RECIPES_DIR / r["script"]).read_text() if r.get("script") else None)
    if network not in ctx.networks:
        raise PreflightError(f"unknown network '{network}' (known: {sorted(ctx.networks)})")
    net = ctx.networks[network]
    out = {"name": name, "network": network, "profile": profile, "os": os_used, "steps": []}
    if os_warning:
        out["warning"] = os_warning

    vmid = vms.next_vmid(ctx.px, ctx.vmid_range)
    ip = _alloc_ip(ctx, net) if net.get("cidr") else None
    plan = vms.plan_clone(ctx.px, ctx.node, template_vmid=template_vmid, vmid=vmid, name=name, pool=ctx.pool,
                          disk_gb=disk_gb or p_disk, bridge=net["bridge"], vulnerable=vulnerable, vendor=ctx.vendor,
                          cores=p_cores, memory_gb=p_mem, capacity=ctx.capacity,
                          ip=f"{ip}/{ipaddress.ip_network(net['cidr']).prefixlen}" if ip else None, gateway=net.get("gateway"),
                          nameserver=net.get("dns"))
    oid = _auto(vms.propose_clone(ctx.store, plan), f"VM '{name}'")
    made["vmid"] = vmid
    res = vms.execute_clone(oid, plan, ctx.store, ctx.pw, ctx.px, ctx.state, ctx.audit, sleep=sleep)
    out |= {"vmid": vmid, "ip": ip or (res["ips"] or [None])[0], "steps": ["cloned and booted"]}
    s = ctx.state.load(); s["resources"][name]["ip"] = out["ip"]; s["resources"][name]["network"] = network; ctx.state.save(s)

    window = []
    try:
        if script:
            if needs_internet and (net.get("isolated") or not net.get("internet")):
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
    out["steps"].append(register_name(ctx, name, out["ip"]))
    splan = vms.plan_snapshot(ctx.px, ctx.node, vmid, "clean-build")
    soid = _auto(vms.propose_snapshot(ctx.store, splan), "snapshot")
    vms.execute_snapshot(soid, splan, ctx.store, ctx.pw, ctx.px, ctx.audit)
    out["steps"].append("snapshot 'clean-build' taken")
    return out


def register_name(ctx: Ctx, name, ip) -> str:
    """Give the VM a name (<name>.<domain>) in the firewall's DNS so lab clients can find it. Best effort: a naming problem
    never fails a build that otherwise works."""
    if not ctx.dns_domain or not ip:
        return "dns: not configured, skipped"
    try:
        plan = firewall.plan_dns(ctx.op, hostname=name, domain=ctx.dns_domain, server=ip)
        oid = _auto(firewall.propose_dns(ctx.store, plan), f"DNS name {name}.{ctx.dns_domain}")
        firewall.execute_dns(oid, plan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check)
        return f"dns: {name}.{ctx.dns_domain} -> {ip}"
    except Exception as e:  # noqa: BLE001
        return f"dns: not registered ({str(e)[:100]})"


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
    for key in [k for k in ctx.state.load()["resources"] if k.startswith("dns:") and k.split(":", 1)[1].split(".")[0] == name]:
        plan = firewall.plan_delete_dns(ctx.op, ctx.state, key[4:])
        oid = _auto(firewall.propose_delete_dns(ctx.store, plan), "delete DNS record")
        firewall.execute_delete_dns(oid, plan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check)
        done.append("DNS name removed")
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
    vd = raw.get("vm_defaults", {})
    wanted = dict(vd.get("templates") or {})
    if vd.get("template") and vd["template"] not in wanted.values():
        wanted.setdefault("rocky", vd["template"])                  # older single-template configs
    live = {t["name"]: t["vmid"] for t in px.templates() if t.get("pool") == pol.pool}
    found = {os_: live[n] for os_, n in wanted.items() if n in live}
    if template_name:                                               # explicit seed (used by bake)
        if template_name not in live:
            raise PreflightError(f"template '{template_name}' not found in pool '{pol.pool}'")
        found = {"seed": live[template_name]}
    if not found:
        raise PreflightError(f"no golden templates exist yet (configured: {wanted or 'none'}); build one deliberately with plm bake")
    cands = [{"vmid": next(iter(found.values()))}]
    return Ctx(node=node_name(px), px=px, pw=ProxmoxWriter(config.load_provisioning()), op=oc, ow=firewall.OPNsenseWriter(cfg.opnsense),
               store=store, state=runtime.state(), audit=runtime.audit(), backups=runtime.DATA / "backups",
               networks=raw.get("networks", {}), pool=pol.pool, vmid_range=pol.managed_vmid_range, template_vmid=cands[0]["vmid"], templates=found, wanted_templates=wanted,
               default_os=str(vd.get("os", "ubuntu")).lower(),
               mgmt_check=lambda: bool(px.version()) and bool(oc.system_status()), publish_sources=list(pol.publish_sources), capacity=pol.capacity, dns_domain=(sorted(pol.dns_domains) or [None])[0], lock_path=runtime.DATA / "build.lock",
               vendor=raw.get("vm_defaults", {}).get("vendor_snippet"))


def overview(ctx: Ctx) -> dict:
    """What a session needs to know before building: what exists, what can be built, and how much room is left."""
    live = {r["vmid"]: r for r in ctx.px.resources("vm")}
    node = next((r for r in ctx.px.resources("node") if r.get("node") == ctx.node), {})
    promised = sum(r.get("maxmem", 0) for r in live.values() if r.get("status") == "running")
    st = next((s for s in ctx.px.storage(ctx.node) if s["storage"] == vms_storage(ctx)), {})
    mine = {k: {"vmid": v["vmid"], "status": live.get(v["vmid"], {}).get("status", "missing"), "network": v.get("network"), "ip": v.get("ip"),
                **({"environment": v["environment"]} if v.get("environment") else {}),
                **({"expires_in_hours": round((v["expires"] - time.time()) / 3600, 1)} if v.get("expires") else {})}
            for k, v in ctx.state.load()["resources"].items() if v.get("type") == "vm"}
    return {"managed_vms": mine,
            "headroom": {"unpromised_memory_gb": round((node.get("maxmem", 0) - promised) / 2**30, 1),
                         "vm_storage_free_percent": round(st.get("avail", 0) / st["total"] * 100) if st.get("total") else None,
                         "policy_keeps_free": ctx.capacity},
            "default_os": ctx.default_os,
            "templates": {os_: {"name": n, "exists": os_ in ctx.templates, **({"vmid": ctx.templates[os_]} if os_ in ctx.templates else {})}
                          for os_, n in ctx.wanted_templates.items()},
            "profiles": {k: {"vcpus": v[0], "memory_gb": v[1], "disk_gb": v[2], "for": vms.PROFILE_INFO[k]} for k, v in vms.PROFILES.items()},
            "recipes": {k: {x: v.get(x) for x in ("network", "publish", "vulnerable")} for k, v in RECIPES.items()},
            "networks": {k: {"isolated": bool(v.get("isolated")), "cidr": v.get("cidr", "dhcp")} for k, v in ctx.networks.items()}}


def vms_storage(ctx) -> str:
    cfg = ctx.px.vm_config(ctx.node, ctx.template_vmid)
    return cfg["scsi0"].split(":")[0]


def _access_rule_name(source_network, target, port) -> str:
    return f"access {source_network} to {target} port {port}"


def allow_access(ctx: Ctx, *, source_network, target, port) -> dict:
    """Let one lab network reach ONE port on ONE managed VM (e.g. attacker -> a target). Return traffic is stateful; the
    reverse direction stays closed. The rule is created on the source network's firewall interface."""
    src = ctx.networks.get(source_network)
    res = ctx.state.load()["resources"].get(target)
    if not src or not src.get("interface") or not src.get("cidr"):
        raise PreflightError(f"'{source_network}' is not a routed lab network (known: {sorted(k for k, v in ctx.networks.items() if v.get('interface'))})")
    if not res or res.get("type") != "vm" or not res.get("ip"):
        raise PreflightError(f"no manager-owned VM named '{target}' with a known address")
    name = _access_rule_name(source_network, target, port)
    _rule(ctx, interface=src["interface"], action="pass", protocol="TCP", source=src["cidr"], destination=res["ip"],
          destination_port=str(port), description=name)
    return {"allowed": f"{source_network} -> {target} ({res['ip']}) tcp/{port}", "rule": name}


def remove_access(ctx: Ctx, *, source_network, target, port) -> dict:
    _drop_rule(ctx, _access_rule_name(source_network, target, port))
    return {"removed": _access_rule_name(source_network, target, port)}


# ---------- running commands in a VM (optionally with a temporary internet window)
def run_in_vm(ctx: Ctx, name, script, *, internet=False, timeout=600) -> dict:
    res = ctx.state.load()["resources"].get(name)
    if not res or res.get("type") != "vm" or ctx.store.policy.classify("vm_exec", {"vmid": res["vmid"], "pool": ctx.pool})[0] != "auto":
        raise PreflightError(f"'{name}' is not a manager-owned VM")
    net = ctx.networks.get(res.get("network") or "", {})
    window = []
    ctx.audit.record(event="vm_exec", vm=name, vmid=res["vmid"], internet=bool(internet),
                     script_sha=hashlib.sha256(script.encode()).hexdigest())
    try:
        if internet and net.get("interface") and (net.get("isolated") or not net.get("internet")):
            egress_window(ctx, name, res["ip"], net, window)   # closed again below, whatever happens
        return guest.run(ctx.pw, ctx.node, res["vmid"], script, timeout=timeout)
    finally:
        for d in window:
            _drop_rule(ctx, d)


# ---------- environments: several VMs created and destroyed as one unit
ENV_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,18}[a-z0-9])?")
SPEC_KEYS = {"os", "profile", "recipe", "network", "publish", "disk_gb", "script", "smoke", "internet", "vulnerable"}


def _hosts_script(entries) -> str:
    lines = "\n".join(f"{ip} {full} {short}" for full, short, ip in entries)
    return ("sed -i '/# BEGIN plm-env/,/# END plm-env/d' /etc/hosts\n"
            f"cat >> /etc/hosts <<'PLM_EOF'\n# BEGIN plm-env\n{lines}\n# END plm-env\nPLM_EOF\n")


def create_environment(ctx: Ctx, env, vms_spec, ttl_hours=None, sleep=time.sleep) -> dict:
    """Build several VMs as one environment. All or nothing: if any VM fails, everything built so far is removed.
    Each VM can reach the others by short name (written into /etc/hosts), whatever the firewall's DNS covers."""
    if not ENV_RE.fullmatch(env):
        raise PreflightError("environment names are lowercase letters, digits and hyphens (max 20)")
    if not vms_spec:
        raise PreflightError("an environment needs at least one VM")
    if any(v.get("environment") == env for v in ctx.state.load()["resources"].values()):
        raise PreflightError(f"environment '{env}' already exists (destroy_environment first)")
    built, entries = [], []
    try:
        for spec in vms_spec:
            if bad := set(spec) - SPEC_KEYS - {"name"}:
                raise PreflightError(f"unknown VM spec keys {sorted(bad)} (allowed: {sorted(SPEC_KEYS | {'name'})})")
            short = spec["name"]
            full = short if short.startswith(env + "-") else f"{env}-{short}"
            kw = {k: v for k, v in spec.items() if k in SPEC_KEYS}
            out = stand_up(ctx, name=full, environment=env, ttl_hours=ttl_hours, sleep=sleep, **kw)
            built.append(out); entries.append((full, short, out["ip"]))
        for full, _, _ in entries:
            r = run_in_vm(ctx, full, _hosts_script(entries), timeout=60)
            if r["exitcode"] != 0:
                raise RuntimeError(f"could not write /etc/hosts on {full}: {r['err'][:100]}")
    except Exception:
        destroy_environment(ctx, env)
        raise
    return {"environment": env, "vms": {o["name"]: {"ip": o["ip"], "network": o["network"], **({"url": o["url"]} if "url" in o else {})} for o in built},
            "note": "VMs resolve each other by short name via /etc/hosts"}


def destroy_environment(ctx: Ctx, env) -> dict:
    names = [k for k, v in ctx.state.load()["resources"].items() if v.get("type") == "vm" and v.get("environment") == env]
    gone, failed = [], {}
    for n in names:
        try:
            tear_down(ctx, n); gone.append(n)
        except Exception as e:  # noqa: BLE001
            failed[n] = str(e)[:150]
    if failed:
        raise RuntimeError(f"could not remove {sorted(failed)}: {failed}")
    return {"environment": env, "removed": gone}


# ---------- k3s (Kubernetes) cluster
def _wan_ip(ctx) -> str:
    ifs = ctx.op.interfaces()
    return next(r["addr4"].split("/")[0] for r in (ifs.get("rows", ifs) if isinstance(ifs, dict) else ifs) if r.get("identifier") == "wan")


def k3s_cluster(ctx: Ctx, env, agents=1, network="infra", ttl_hours=None, publish_api=True, os=None, sleep=time.sleep) -> dict:
    """One k3s server plus `agents` workers on a lab network. The API (6443) is published to the LAN so kubectl works from
    the user's machine. All or nothing, like any environment."""
    if not ENV_RE.fullmatch(env) or not 0 <= agents <= 5:
        raise PreflightError("bad environment name, or agents not in 0..5")
    if any(v.get("environment") == env for v in ctx.state.load()["resources"].values()):
        raise PreflightError(f"environment '{env}' already exists")
    server, wan = f"{env}-server", _wan_ip(ctx)
    try:
        s_out = stand_up(ctx, name=server, environment=env, ttl_hours=ttl_hours, profile="standard-linux", network=network, os=os,
                         internet=True, publish=6443 if publish_api else None, sleep=sleep,
                         script=f"export TLS_SAN={wan}\n" + (RECIPES_DIR / "k3s-server.sh").read_text(),
                         smoke="k3s kubectl get nodes | grep -q ' Ready'")
        token = run_in_vm(ctx, server, "cat /var/lib/rancher/k3s/server/node-token", timeout=60)["out"].strip()
        agent_script = (RECIPES_DIR / "k3s-agent.sh").read_text()
        for i in range(1, agents + 1):
            stand_up(ctx, name=f"{env}-agent{i}", environment=env, ttl_hours=ttl_hours, profile="small-linux", network=network, os=os,
                     internet=True, sleep=sleep, script=f"export K3S_URL=https://{s_out['ip']}:6443\nexport K3S_TOKEN={token}\n" + agent_script,
                     smoke="systemctl is-active k3s-agent")
        ready = ""
        for _ in range(36):
            ready = run_in_vm(ctx, server, "k3s kubectl get nodes --no-headers", timeout=60)["out"]
            if sum(1 for l in ready.splitlines() if " Ready" in l and "NotReady" not in l) == agents + 1:
                break
            sleep(10)
        else:
            raise RuntimeError(f"cluster did not reach {agents + 1} Ready nodes:\n{ready}")
    except Exception:
        destroy_environment(ctx, env)
        raise
    return {"environment": env, "server": server, "agents": agents, "nodes": ready.strip().splitlines(),
            "api": f"https://{wan}:6443" if publish_api else "not published (use vm_exec on the server)",
            "next": "call k3s_kubeconfig to get a kubeconfig for kubectl on the LAN machine"}


def k3s_kubectl(ctx: Ctx, env, args: str, internet=False, timeout=600) -> dict:
    """Run `kubectl <args>` on the cluster's server. internet=True opens the egress window on EVERY node of the environment
    for the duration (workload images are pulled by whichever node runs the pod), and closes it again afterwards."""
    server = f"{env}-server"
    st = ctx.state.load()["resources"]
    nodes = [k for k, v in st.items() if v.get("environment") == env and v.get("type") == "vm"]
    if server not in nodes:
        raise PreflightError(f"no k3s environment '{env}'")
    window = []
    try:
        if internet:
            for n in nodes:
                net = ctx.networks.get(st[n].get("network") or "", {})
                if net.get("interface") and (net.get("isolated") or not net.get("internet")):
                    egress_window(ctx, n, st[n]["ip"], net, window)
        ctx.audit.record(event="k3s_kubectl", environment=env, internet=bool(internet), args_sha=hashlib.sha256(args.encode()).hexdigest())
        return guest.run(ctx.pw, ctx.node, st[server]["vmid"], "k3s kubectl " + args, timeout=timeout)
    finally:
        for d in window:
            _drop_rule(ctx, d)


def k3s_kubeconfig(ctx: Ctx, env) -> str:
    server = f"{env}-server"
    r = run_in_vm(ctx, server, "cat /etc/rancher/k3s/k3s.yaml", timeout=60)
    if r["exitcode"] != 0:
        raise RuntimeError(f"no k3s server in environment '{env}'")
    ctx.audit.record(event="kubeconfig_issued", environment=env)
    return re.sub(r"server: https://127\.0\.0\.1:6443", f"server: https://{_wan_ip(ctx)}:6443", r["out"])
