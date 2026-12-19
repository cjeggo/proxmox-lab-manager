"""`plm verify`: automated proof that the lab is still safe. Read-only apart from running a short connect test inside
isolated managed VMs through the guest agent. Each check returns {check, ok, detail}; nothing here changes the lab."""
import socket
import stat

from . import firewall, guest

BULK = {"iso", "vztmpl", "backup", "import", "snippets"}
# an isolated VM must NOT be able to open a TCP connection to any of these (bash /dev/tcp: exit 0 means it connected)
PROBE = "timeout 4 bash -c 'exec 3<>/dev/tcp/{ip}/{port}' >/dev/null 2>&1 && echo OPEN || echo CLOSED"


def _c(name, ok, detail=""):
    return {"check": name, "ok": bool(ok), "detail": detail}


def _firewall_ips(ctx):
    ifs = ctx.op.interfaces()
    rows = ifs.get("rows", ifs) if isinstance(ifs, dict) else ifs
    return {r["identifier"]: r["addr4"].split("/")[0] for r in rows if r.get("addr4") and not r["addr4"].startswith("127.")}


def check_isolation(ctx):
    out, ips = [], _firewall_ips(ctx)
    live = {r["vmid"]: r for r in ctx.px.resources("vm")}
    targets = [(k, v) for k, v in ctx.state.load()["resources"].items()
               if v.get("type") == "vm" and ctx.networks.get(v.get("network"), {}).get("isolated") and live.get(v["vmid"], {}).get("status") == "running"]
    if not targets:
        return [_c("isolation", True, "no running VMs on an isolated network")]
    probes = {"internet 443": ("1.1.1.1", 443), "home LAN / firewall WAN 443": (ips.get("wan"), 443), "home LAN 80": (ips.get("wan"), 80)}
    for iface, ip in ips.items():
        if iface != "wan":
            probes[f"firewall {iface} 443"] = (ip, 443)
    for name, v in targets:
        for label, (ip, port) in probes.items():
            if not ip:
                continue
            r = guest.run(ctx.pw, ctx.node, v["vmid"], PROBE.format(ip=ip, port=port), timeout=30)
            # a published VM's own firewall interface may legitimately be reachable only for its own segment; any OPEN is a failure here
            out.append(_c(f"isolation: {name} cannot reach {label}", "CLOSED" in r["out"], r["out"].strip() or r["err"][:80]))
    return out


def check_published(ctx):
    wan = _firewall_ips(ctx).get("wan")
    out = []
    for key, v in ctx.state.load()["resources"].items():
        if key.startswith("publish:"):
            port = next((firewall.nat_port(r) for r in ctx.op.search("/firewall/d_nat/searchRule")["rows"] if r["uuid"] == v["uuid"]), None)
            try:
                socket.create_connection((wan, int(port)), timeout=5).close(); ok, d = True, f"{wan}:{port} answers"
            except Exception as e:  # noqa: BLE001
                ok, d = False, str(e)[:80]
            out.append(_c(f"published {key[8:]} reachable from the LAN", ok, d))
    return out or [_c("published services", True, "none")]


def check_firewall(ctx):
    rows = ctx.op.search("/firewall/filter/searchRule")["rows"]
    mine = [r for r in rows if "[plm]" in r.get("description", "")]
    leftovers = [r["description"] for r in mine if "egress" in r["description"]]
    on_wan = [r["description"] for r in mine if (r.get("interface") or "").lower() == "wan"]
    st = ctx.op.interface_state()
    down = [d for d, s in st.items() if d.startswith("vtnet") and s != "up"]
    return [_c("no leftover egress windows", not leftovers, ", ".join(leftovers)),
            _c("no manager filter rule on WAN", not on_wan, ", ".join(on_wan)),
            _c("lab interfaces up", not down, ", ".join(down))]


def check_state(ctx):
    live = {r["vmid"] for r in ctx.px.resources("vm")}
    missing = [k for k, v in ctx.state.load()["resources"].items() if v.get("type") in ("vm", "template") and v["vmid"] not in live]
    return [_c("state matches Proxmox (no managed VM missing)", not missing, ", ".join(missing))]


def check_storage(ctx):
    pol, bad = ctx.store.policy, []
    for s in ctx.px.storage(ctx.node):
        role = pol.storage_roles.get(s["storage"])
        got = set((s.get("content") or "").split(",")) & BULK
        if role in ("fast", "host") and got and s.get("content") != "none":
            bad.append(f"{s['storage']}: {sorted(got)}")
    return [_c("no bulk content on fast/host storage", not bad, "; ".join(bad))]


def check_backups(ctx):
    loose = [p.name for p in ctx.backups.glob("*.xml") if stat.S_IMODE(p.stat().st_mode) & 0o077] if ctx.backups.exists() else []
    return [_c("firewall config backups are private (0600)", not loose, ", ".join(loose))]


def run(ctx) -> list:
    out = []
    for fn in (check_firewall, check_state, check_storage, check_backups, check_published, check_isolation):
        try:
            out += fn(ctx)
        except Exception as e:  # noqa: BLE001 - a failing check is a finding, not a crash
            out.append(_c(fn.__name__, False, f"check could not run: {type(e).__name__}: {str(e)[:120]}"))
    return out
