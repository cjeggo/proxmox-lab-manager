"""Phase 5: OPNsense changes. Every rule change: config backup -> add -> apply -> verify interfaces, management
reachability and the rule itself. If verification fails the manager undoes its own change (delete the exact rule it
added, apply again) and reports the backup file for a manual restore.

OPNsense 26.7 removed savepoint / cancelRollback / revert (and `apply` no longer arms a rollback timer), so there is
no on-box dead-man switch. The policy therefore keeps rules away from WAN, management and the firewall itself, which
is what could cut the manager off from the firewall in the first place."""
import hashlib
import ipaddress
import os
import re
import time
from pathlib import Path

import httpx

from .approval import ApprovalStore
from .audit import AuditLog
from .config import Endpoint, tls_context
from .opnsense import OPNsenseClient
from .state import StateStore
from .storage import PreflightError

TAG = "[plm] "


class OPNsenseWriter:
    """The only write path to OPNsense. One method per fixed endpoint; no generic request."""

    def __init__(self, ep: Endpoint, transport: httpx.BaseTransport | None = None):
        self._http = httpx.Client(base_url=f"{ep.url}/api", auth=(ep.auth["key"], ep.auth["secret"]), timeout=30,
                                  transport=transport, verify=tls_context(ep.ca_file) if ep.url.startswith("https") else True)

    def _post(self, path, json=None):
        r = self._http.post(path, json=json or {})
        r.raise_for_status()
        out = r.json()
        if out.get("result") == "failed" or out.get("status") in ("failed", "error"):
            raise RuntimeError(f"OPNsense rejected {path}: {str(out)[:300]}")
        return out

    def download_config(self) -> bytes:
        r = self._http.get("/core/backup/download/this"); r.raise_for_status(); return r.content
    def add_alias(self, alias: dict): return self._post("/firewall/alias/addItem", {"alias": alias})["uuid"]
    def reconfigure_aliases(self): self._post("/firewall/alias/reconfigure")
    def add_rule(self, rule: dict): return self._post("/firewall/filter/addRule", {"rule": rule})["uuid"]
    def del_rule(self, uuid: str): self._post(f"/firewall/filter/delRule/{uuid}")
    def apply(self): self._post("/firewall/filter/apply")
    def del_alias(self, uuid: str): self._post(f"/firewall/alias/delItem/{uuid}")
    def add_dns_host(self, host: dict): return self._post("/unbound/settings/addHostOverride", {"host": host})["uuid"]
    def del_dns_host(self, uuid: str): self._post(f"/unbound/settings/delHostOverride/{uuid}")
    def reconfigure_dns(self): self._post("/unbound/service/reconfigure")
    def add_nat_rule(self, rule: dict): return self._post("/firewall/d_nat/addRule", {"rule": rule})["uuid"]
    def del_nat_rule(self, uuid: str): self._post(f"/firewall/d_nat/delRule/{uuid}")


# ---------- plans (read-only)
def _tokens(v: str) -> list[str]:
    return [x for x in re.split(r"[,\s]+", v or "") if x] or ["any"]


def resolve(op: OPNsenseClient, value: str) -> list[str]:
    """Alias names resolve to their contents; anything else is returned as-is for the policy to judge."""
    out = []
    for tok in _tokens(value):
        alias = next((a for a in op.alias_rows() if a["name"] == tok), None)
        out += _tokens(alias["content"].replace("\n", ",")) if alias else [tok]
    return out


def plan_alias(op: OPNsenseClient, name, type_, content, description="") -> dict:
    if any(a["name"] == name for a in op.alias_rows()):
        raise PreflightError(f"alias '{name}' already exists")
    return {"name": name, "type": type_, "content": content, "description": TAG + description}


def plan_rule(op: OPNsenseClient, *, interface, action, protocol, source, destination, destination_port="",
              description, enabled=True, destination_not=False, window=False) -> dict:
    ifaces = op.interfaces()
    rows = ifaces.get("rows", ifaces) if isinstance(ifaces, dict) else ifaces
    firewall_ips = sorted({r["addr4"].split("/")[0] for r in rows if r.get("addr4") and not r["addr4"].startswith("127.")})  # loopback is not reachable from a segment
    if interface not in {r.get("identifier") for r in rows}:
        raise PreflightError(f"interface '{interface}' not found")
    if any(r.get("description", "").startswith(TAG + description) for r in op.search("/firewall/filter/searchRule")["rows"]):
        raise PreflightError("a rule with this description already exists")
    return {"interface": interface, "action": action, "protocol": protocol, "source": source, "destination": destination,
            "destination_port": destination_port, "description": TAG + description, "enabled": enabled,
            "destination_not": destination_not, "window": window, "ports": resolve(op, destination_port) if destination_port else [],
            "source_resolved": resolve(op, source), "destination_resolved": resolve(op, destination),
            "firewall_ips": firewall_ips}


def plan_delete_alias(op: OPNsenseClient, state: StateStore, name: str) -> dict:
    res = state.load()["resources"].get(f"alias:{name}")
    if not res:
        raise PreflightError(f"no manager-owned alias named '{name}'")
    users = [r["description"] for r in op.search("/firewall/filter/searchRule")["rows"]
             if name in (r.get("source_net", ""), r.get("destination_net", ""), r.get("destination_port", ""))]
    if users:
        raise PreflightError(f"alias '{name}' is still used by rules: {users}")
    return {"name": name, "uuid": res["uuid"]}


def nat_port(row: dict):
    """OPNsense returns NAT rows with dotted keys ('destination.port'); older/other shapes use an underscore."""
    return row.get("destination.port") or row.get("destination_port")


def plan_publish(op: OPNsenseClient, *, name, vmid, pool, target_ip, port, sources) -> dict:
    rows = op.search("/firewall/d_nat/searchRule")["rows"]
    if any(str(nat_port(r)) == str(port) and (r.get("interface") or "").lower() == "wan" for r in rows):
        raise PreflightError(f"port {port} is already forwarded on WAN")
    if any((r.get("descr") or "") == TAG + name for r in rows):
        raise PreflightError(f"a published service named '{name}' already exists")
    return {"name": name, "vmid": vmid, "pool": pool, "target_ip": target_ip, "port": str(port), "sources": sources}


def plan_unpublish(op: OPNsenseClient, state: StateStore, name: str) -> dict:
    res = state.load()["resources"].get(f"publish:{name}")
    if not res:
        raise PreflightError(f"no manager-owned publication named '{name}'")
    return {"name": name, "uuid": res["uuid"]}


def plan_delete_rule(op: OPNsenseClient, state: StateStore, name: str) -> dict:
    res = next((v for k, v in state.load()["resources"].items() if k == f"fwrule:{name}"), None)
    if not res:
        raise PreflightError(f"no manager-owned rule named '{name}'")
    op.rule(res["uuid"])  # raises if it no longer exists
    return {"name": name, "uuid": res["uuid"], "interface": res["interface"]}


def _rule_target(plan: dict) -> dict:
    return {"interface": plan["interface"], "action": plan["action"], "source": plan["source_resolved"],
            "destination": plan["destination_resolved"], "firewall_ips": plan["firewall_ips"], "ports": plan["ports"],
            "destination_not": plan["destination_not"], "window": plan["window"]}


def propose_alias(store: ApprovalStore, plan): return store.propose("create_firewall_alias", {"name": plan["name"], "type": plan["type"]}, plan)
def propose_rule(store: ApprovalStore, plan): return store.propose("create_firewall_rule", _rule_target(plan), plan)
def propose_delete_rule(store: ApprovalStore, plan): return store.propose("delete_firewall_rule", {"owned": True, "interface": plan["interface"]}, plan)
def propose_delete_alias(store: ApprovalStore, plan): return store.propose("delete_firewall_alias", {"owned": True, "name": plan["name"]}, plan)
def propose_publish(store: ApprovalStore, plan):
    return store.propose("publish_service", {"source": plan["sources"], "port": plan["port"], "vmid": plan["vmid"], "pool": plan["pool"]}, plan)
def propose_unpublish(store: ApprovalStore, plan): return store.propose("unpublish_service", {"owned": True}, plan)


# ---------- execution
def _backup(writer: OPNsenseWriter, directory: Path, audit: AuditLog, op_id: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = writer.download_config()
    path = directory / f"opnsense-config-{time.strftime('%Y%m%d-%H%M%S')}-{op_id[:8]}.xml"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # contains secrets: private, owner-only
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    audit.record(event="config_backup", op_id=op_id, file=str(path), sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
    return path


def execute_alias(op_id, plan, store, writer, op: OPNsenseClient, state: StateStore, audit, backups: Path):
    store.authorize_execution(op_id, plan)
    if plan_alias(op, plan["name"], plan["type"], plan["content"], plan["description"][len(TAG):]) != plan:
        raise PreflightError("environment changed since planning; re-plan")
    _backup(writer, backups, audit, op_id)
    uuid = writer.add_alias({"enabled": "1", "name": plan["name"], "type": plan["type"], "content": plan["content"].replace(",", "\n"),
                             "description": plan["description"]})
    writer.reconfigure_aliases()
    if not any(a["name"] == plan["name"] for a in op.alias_rows()):
        raise RuntimeError("verification failed: alias not present after reconfigure")
    s = state.load()
    s["resources"][f"alias:{plan['name']}"] = {"type": "firewall_alias", "uuid": uuid, "managed": True}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="create_firewall_alias", name=plan["name"])
    return uuid


def _rule_fields(plan: dict) -> dict:
    return {"enabled": "1" if plan["enabled"] else "0", "action": plan["action"], "quick": "1", "interface": plan["interface"],
            "direction": "in", "ipprotocol": "inet", "protocol": plan["protocol"], "source_net": plan["source"],
            "destination_net": plan["destination"], "destination_not": "1" if plan["destination_not"] else "0",
            "destination_port": plan["destination_port"],
            "description": plan["description"], "log": "1"}


def _verify(op, before, uuid, mgmt_check, expect_present) -> bool:
    present = any(r["uuid"] == uuid for r in op.search("/firewall/filter/searchRule")["rows"])
    return op.interface_state() == before and mgmt_check() and present == expect_present


def execute_rule(op_id, plan, store, writer, op: OPNsenseClient, state, audit, backups, mgmt_check, settle=lambda: time.sleep(3)):
    """mgmt_check() must return True when management access still works (e.g. both control-plane APIs answer)."""
    store.authorize_execution(op_id, plan)
    backup = _backup(writer, backups, audit, op_id)
    before = op.interface_state()
    uuid = writer.add_rule(_rule_fields(plan))  # saved but not live until apply
    try:
        writer.apply(); settle()
        if not _verify(op, before, uuid, mgmt_check, True):
            raise RuntimeError("verification failed after apply")
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, error=str(e)[:300], rule=uuid, backup=str(backup))
        undone = False
        try:  # undo exactly what we added
            writer.del_rule(uuid); writer.apply(); settle()
            undone = _verify(op, before, uuid, mgmt_check, False)
        except Exception as e2:
            audit.record(event="undo_failed", op_id=op_id, error=str(e2)[:200])
        audit.record(event="undone" if undone else "undo_unverified", op_id=op_id, rule=uuid)
        msg = "Rule removed again." if undone else "UNDO NOT VERIFIED - check the firewall."
        raise RuntimeError(f"{e}. {msg} Config backup: {backup}") from e
    s = state.load()
    s["resources"][f"fwrule:{plan['description'][len(TAG):]}"] = {"type": "firewall_rule", "uuid": uuid, "managed": True,
                                                                  "interface": plan["interface"]}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="create_firewall_rule", uuid=uuid, backup=str(backup))
    return {"uuid": uuid, "backup": str(backup)}


def execute_delete_rule(op_id, plan, store, writer, op, state, audit, backups, mgmt_check, settle=lambda: time.sleep(3)):
    store.authorize_execution(op_id, plan)
    backup = _backup(writer, backups, audit, op_id)
    before = op.interface_state()
    try:
        writer.del_rule(plan["uuid"]); writer.apply(); settle()
        if not _verify(op, before, plan["uuid"], mgmt_check, False):
            raise RuntimeError("verification failed after apply")
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, error=str(e)[:300], backup=str(backup))
        raise RuntimeError(f"{e}. A deleted rule is not re-created automatically; restore from backup: {backup}") from e
    s = state.load(); s["resources"].pop(f"fwrule:{plan['name']}", None); state.save(s)
    audit.record(event="executed", op_id=op_id, action="delete_firewall_rule", uuid=plan["uuid"], backup=str(backup))


def _settle_check(op, before, mgmt_check, present_fn, expect) -> bool:
    return op.interface_state() == before and mgmt_check() and present_fn() == expect


def execute_delete_alias(op_id, plan, store, writer, op, state, audit, backups):
    store.authorize_execution(op_id, plan)
    _backup(writer, backups, audit, op_id)
    writer.del_alias(plan["uuid"]); writer.reconfigure_aliases()
    if any(a["name"] == plan["name"] for a in op.alias_rows()):
        raise RuntimeError("verification failed: alias still present")
    s = state.load(); s["resources"].pop(f"alias:{plan['name']}", None); state.save(s)
    audit.record(event="executed", op_id=op_id, action="delete_firewall_alias", name=plan["name"])


def execute_publish(op_id, plan, store, writer, op, state, audit, backups, mgmt_check, settle=lambda: time.sleep(3)):
    """Port-forward one port on WAN from the configured LAN sources to one managed VM. Same backup/verify/self-undo as rules."""
    store.authorize_execution(op_id, plan)
    backup = _backup(writer, backups, audit, op_id)
    before = op.interface_state()
    present = lambda u: (lambda: any(r["uuid"] == u for r in op.search("/firewall/d_nat/searchRule")["rows"]))
    uuid = writer.add_nat_rule({
        "disabled": "0", "interface": "wan", "ipprotocol": "inet", "protocol": "tcp", "natreflection": "disable", "pass": "pass",
        "source": {"network": ",".join(plan["sources"]), "port": "", "not": "0"},
        "destination": {"network": "wanip", "port": plan["port"], "not": "0"},
        "target": plan["target_ip"], "local-port": plan["port"], "descr": TAG + plan["name"]})
    try:
        writer.apply(); settle()
        if not _settle_check(op, before, mgmt_check, present(uuid), True):
            raise RuntimeError("verification failed after apply")
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, error=str(e)[:300], nat=uuid, backup=str(backup))
        undone = False
        try:
            writer.del_nat_rule(uuid); writer.apply(); settle()
            undone = _settle_check(op, before, mgmt_check, present(uuid), False)
        except Exception as e2:
            audit.record(event="undo_failed", op_id=op_id, error=str(e2)[:200])
        raise RuntimeError(f"{e}. {'Forward removed again.' if undone else 'UNDO NOT VERIFIED - check the firewall.'} Config backup: {backup}") from e
    s = state.load(); s["resources"][f"publish:{plan['name']}"] = {"type": "nat_forward", "uuid": uuid, "managed": True, "vmid": plan["vmid"]}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="publish_service", uuid=uuid, backup=str(backup))
    return {"uuid": uuid, "backup": str(backup)}


def execute_unpublish(op_id, plan, store, writer, op, state, audit, backups, mgmt_check, settle=lambda: time.sleep(3)):
    store.authorize_execution(op_id, plan)
    backup = _backup(writer, backups, audit, op_id)
    before = op.interface_state()
    writer.del_nat_rule(plan["uuid"]); writer.apply(); settle()
    gone = lambda: any(r["uuid"] == plan["uuid"] for r in op.search("/firewall/d_nat/searchRule")["rows"])
    if not _settle_check(op, before, mgmt_check, gone, False):
        raise RuntimeError(f"verification failed after removing forward. Config backup: {backup}")
    s = state.load(); s["resources"].pop(f"publish:{plan['name']}", None); state.save(s)
    audit.record(event="executed", op_id=op_id, action="unpublish_service", uuid=plan["uuid"], backup=str(backup))


# ---------- DNS host records (names for lab VMs; Unbound host overrides)
def plan_dns(op: OPNsenseClient, *, hostname, domain, server) -> dict:
    ifs = op.interfaces()
    rows = ifs.get("rows", ifs) if isinstance(ifs, dict) else ifs
    fw = sorted({r["addr4"].split("/")[0] for r in rows if r.get("addr4") and not r["addr4"].startswith("127.")})
    if any(r.get("hostname") == hostname and r.get("domain") == domain for r in op.search("/unbound/settings/searchHostOverride")["rows"]):
        raise PreflightError(f"a record for {hostname}.{domain} already exists")
    return {"hostname": hostname, "domain": domain, "server": server, "firewall_ips": fw}


def plan_delete_dns(op: OPNsenseClient, state: StateStore, fqdn: str) -> dict:
    res = state.load()["resources"].get(f"dns:{fqdn}")
    if not res:
        raise PreflightError(f"no manager-owned DNS record '{fqdn}'")
    return {"fqdn": fqdn, "uuid": res["uuid"]}


def propose_dns(store: ApprovalStore, plan): return store.propose("create_dns_record", {k: plan[k] for k in ("hostname", "domain", "server", "firewall_ips")}, plan)
def propose_delete_dns(store: ApprovalStore, plan): return store.propose("delete_dns_record", {"owned": True}, plan)


def execute_dns(op_id, plan, store, writer, op, state, audit, backups, mgmt_check):
    store.authorize_execution(op_id, plan)
    backup = _backup(writer, backups, audit, op_id)
    before = op.interface_state()
    uuid = writer.add_dns_host({"enabled": "1", "hostname": plan["hostname"], "domain": plan["domain"], "rr": "A", "server": plan["server"],
                                "addptr": "0", "description": TAG + "lab VM"})
    present = lambda: any(r["uuid"] == uuid for r in op.search("/unbound/settings/searchHostOverride")["rows"])
    try:
        writer.reconfigure_dns()
        if not (present() and op.interface_state() == before and mgmt_check()):
            raise RuntimeError("verification failed after reconfigure")
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, error=str(e)[:300], dns=uuid, backup=str(backup))
        try:
            writer.del_dns_host(uuid); writer.reconfigure_dns()
            undone = not present()
        except Exception:  # noqa: BLE001
            undone = False
        raise RuntimeError(f"{e}. {'Record removed again.' if undone else 'UNDO NOT VERIFIED - check the firewall.'} Config backup: {backup}") from e
    s = state.load(); s["resources"][f"dns:{plan['hostname']}.{plan['domain']}"] = {"type": "dns_record", "uuid": uuid, "managed": True, "server": plan["server"]}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="create_dns_record", name=f"{plan['hostname']}.{plan['domain']}", backup=str(backup))
    return {"uuid": uuid}


def execute_delete_dns(op_id, plan, store, writer, op, state, audit, backups, mgmt_check):
    store.authorize_execution(op_id, plan)
    _backup(writer, backups, audit, op_id)
    writer.del_dns_host(plan["uuid"]); writer.reconfigure_dns()
    if any(r["uuid"] == plan["uuid"] for r in op.search("/unbound/settings/searchHostOverride")["rows"]) or not mgmt_check():
        raise RuntimeError("verification failed after removing the record")
    s = state.load(); s["resources"].pop(f"dns:{plan['fqdn']}", None); state.save(s)
    audit.record(event="executed", op_id=op_id, action="delete_dns_record", name=plan["fqdn"])
