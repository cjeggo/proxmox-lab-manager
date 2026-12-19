"""Phase 5: OPNsense changes. Every rule change: backup -> savepoint -> add -> apply (auto-rollback timer)
-> verify interfaces, firewall and management reachability -> cancel the rollback. If verification fails the
rollback is never cancelled (and is reverted explicitly), so a bad rule heals itself."""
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
    def savepoint(self) -> str: return self._post("/firewall/filter/savepoint")["revision"]
    def add_rule(self, rule: dict): return self._post("/firewall/filter/addRule", {"rule": rule})["uuid"]
    def del_rule(self, uuid: str): self._post(f"/firewall/filter/delRule/{uuid}")
    def apply(self, revision: str): self._post(f"/firewall/filter/apply/{revision}")
    def cancel_rollback(self, revision: str): self._post(f"/firewall/filter/cancelRollback/{revision}")
    def revert(self, revision: str): self._post(f"/firewall/filter/revert/{revision}")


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
              description, enabled=True) -> dict:
    ifaces = op.interfaces()
    rows = ifaces.get("rows", ifaces) if isinstance(ifaces, dict) else ifaces
    firewall_ips = sorted({r["addr4"].split("/")[0] for r in rows if r.get("addr4")})
    if interface not in {r.get("identifier") for r in rows}:
        raise PreflightError(f"interface '{interface}' not found")
    if any(r.get("description", "").startswith(TAG + description) for r in op.search("/firewall/filter/searchRule")["rows"]):
        raise PreflightError("a rule with this description already exists")
    return {"interface": interface, "action": action, "protocol": protocol, "source": source, "destination": destination,
            "destination_port": destination_port, "description": TAG + description, "enabled": enabled,
            "source_resolved": resolve(op, source), "destination_resolved": resolve(op, destination),
            "firewall_ips": firewall_ips}


def plan_delete_rule(op: OPNsenseClient, state: StateStore, name: str) -> dict:
    res = next((v for k, v in state.load()["resources"].items() if k == f"fwrule:{name}"), None)
    if not res:
        raise PreflightError(f"no manager-owned rule named '{name}'")
    op.rule(res["uuid"])  # raises if it no longer exists
    return {"name": name, "uuid": res["uuid"], "interface": res["interface"]}


def _rule_target(plan: dict) -> dict:
    return {"interface": plan["interface"], "action": plan["action"], "source": plan["source_resolved"],
            "destination": plan["destination_resolved"], "firewall_ips": plan["firewall_ips"]}


def propose_alias(store: ApprovalStore, plan): return store.propose("create_firewall_alias", {"name": plan["name"], "type": plan["type"]}, plan)
def propose_rule(store: ApprovalStore, plan): return store.propose("create_firewall_rule", _rule_target(plan), plan)
def propose_delete_rule(store: ApprovalStore, plan): return store.propose("delete_firewall_rule", {"owned": True, "interface": plan["interface"]}, plan)


# ---------- execution
def _backup(writer: OPNsenseWriter, directory: Path, audit: AuditLog, op_id: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = writer.download_config()
    path = directory / f"opnsense-config-{time.strftime('%Y%m%d-%H%M%S')}.xml"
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
            "destination_net": plan["destination"], "destination_port": plan["destination_port"],
            "description": plan["description"], "log": "1"}


def execute_rule(op_id, plan, store, writer, op: OPNsenseClient, state, audit, backups, mgmt_check, settle=lambda: time.sleep(3)):
    """mgmt_check() must return True when management access still works (e.g. both control-plane APIs answer)."""
    store.authorize_execution(op_id, plan)
    backup = _backup(writer, backups, audit, op_id)
    before = op.interface_state()
    revision = writer.savepoint()
    uuid = None
    try:
        uuid = writer.add_rule(_rule_fields(plan))
        writer.apply(revision)              # starts the automatic rollback timer
        settle()
        ok = (op.interface_state() == before and mgmt_check()
              and any(r["uuid"] == uuid for r in op.search("/firewall/filter/searchRule")["rows"]))
        if not ok:
            raise RuntimeError("verification failed after apply")
        writer.cancel_rollback(revision)    # only now does the change become permanent
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, error=str(e)[:300], revision=revision, backup=str(backup))
        try:
            writer.revert(revision)         # explicit revert; the timer would also do it
        except Exception as e2:
            audit.record(event="revert_failed", op_id=op_id, error=str(e2)[:200])
        raise RuntimeError(f"{e}. Reverted to savepoint {revision}; config backup: {backup}") from e
    s = state.load()
    s["resources"][f"fwrule:{plan['description'][len(TAG):]}"] = {"type": "firewall_rule", "uuid": uuid, "managed": True,
                                                                  "interface": plan["interface"], "revision": revision}
    state.save(s)
    audit.record(event="executed", op_id=op_id, action="create_firewall_rule", uuid=uuid, revision=revision, backup=str(backup))
    return {"uuid": uuid, "revision": revision, "backup": str(backup)}


def execute_delete_rule(op_id, plan, store, writer, op, state, audit, backups, mgmt_check, settle=lambda: time.sleep(3)):
    store.authorize_execution(op_id, plan)
    backup = _backup(writer, backups, audit, op_id)
    before = op.interface_state()
    revision = writer.savepoint()
    try:
        writer.del_rule(plan["uuid"]); writer.apply(revision); settle()
        if not (op.interface_state() == before and mgmt_check()):
            raise RuntimeError("verification failed after apply")
        writer.cancel_rollback(revision)
    except Exception as e:
        audit.record(event="execute_failed", op_id=op_id, error=str(e)[:300], revision=revision, backup=str(backup))
        try: writer.revert(revision)
        except Exception: pass
        raise RuntimeError(f"{e}. Reverted to savepoint {revision}; config backup: {backup}") from e
    s = state.load(); s["resources"].pop(f"fwrule:{plan['name']}", None); state.save(s)
    audit.record(event="executed", op_id=op_id, action="delete_firewall_rule", uuid=plan["uuid"], backup=str(backup))
