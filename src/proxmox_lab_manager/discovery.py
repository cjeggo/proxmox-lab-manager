"""Read-only environment discovery. Each probe is isolated so unsupported endpoints are recorded, not fatal."""
import json
import sys
import time
from pathlib import Path

from . import config
from .opnsense import OPNsenseClient
from .proxmox import ProxmoxClient


def probe(fn, *a):
    try:
        return {"ok": True, "data": fn(*a)}
    except Exception as e:  # coverage map: record failure, keep going
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def discover(px: ProxmoxClient, op: OPNsenseClient) -> dict:
    report = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "proxmox": {}, "opnsense": {}}
    p = report["proxmox"]
    p["version"] = probe(px.version)
    nodes = probe(px.nodes)
    p["nodes"] = nodes
    p["resources"] = probe(px.resources)
    for n in (nodes["data"] if nodes["ok"] else []):
        name = n["node"]
        p[name] = {k: probe(getattr(px, k), name)
                   for k in ("status", "vms", "containers", "storage", "disks", "networks")}
    o = report["opnsense"]
    o["transport_insecure_http"] = op.insecure_transport
    for k in ("firmware", "interfaces", "gateways", "aliases", "rules", "nat_source", "routes", "dhcp_leases"):
        o[k] = probe(getattr(op, k))
    return report


def main():
    cfg = config.load()
    report = discover(ProxmoxClient(cfg.proxmox), OPNsenseClient(cfg.opnsense))
    cfg.reports_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    out = cfg.reports_dir / f"discovery-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(report, indent=2))
    out.chmod(0o600)
    # summary only - details stay in the private report
    for side in ("proxmox", "opnsense"):
        ok = sum(1 for v in _probes(report[side]) if v["ok"])
        bad = [v["error"] for v in _probes(report[side]) if not v["ok"]]
        print(f"{side}: {ok} probes ok, {len(bad)} failed")
    print(f"report: {out}", file=sys.stderr)


def _probes(d):
    for v in d.values():
        if isinstance(v, dict) and "ok" in v:
            yield v
        elif isinstance(v, dict):
            yield from _probes(v)


if __name__ == "__main__":
    main()
