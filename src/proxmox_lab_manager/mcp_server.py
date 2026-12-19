"""MCP server: read-only discovery tools, plus provisioning for managed VMs (every step still goes through policy,
the exact-plan engine and the audit log). There is deliberately no tool that approves anything."""
import functools
import logging

import httpx

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import config, runtime
from .opnsense import OPNsenseClient
from .proxmox import ProxmoxClient

logging.getLogger("httpx").setLevel(logging.WARNING)  # request URLs can reveal private hosts
INSTRUCTIONS = """Manages a Proxmox + OPNsense home lab under a policy engine. You never need approval for normal work.

START with `lab_status`: it lists what is already built (managed_vms), the profiles/recipes/networks you can use, and the
remaining capacity. Do not guess VMIDs or IPs; names come from `managed_vms`.

BUILD with `stand_up_vm(name, profile, recipe, network, publish)`: one call clones, configures, runs the recipe, smoke-tests,
optionally publishes one port to the LAN, and snapshots 'clean-build'. It takes minutes and serialises with other sessions.
- profile sizes the VM (small-linux, standard-linux, security-tooling, disposable-target). A recipe is a ready-made workload
  (e.g. juice-shop). Without a recipe you get a plain Rocky Linux VM with the guest agent.
- Vulnerable workloads can only go on an isolated network; the manager enforces that and closes internet access afterwards.
- Run commands inside a managed VM with `vm_exec` (guest agent, no SSH). Undo a bad change with `rollback_vm`, remove with
  `tear_down_vm`. You can only change VMs the manager built.
- `power_vm` starts or gracefully shuts down any VM except the firewall (VMs and IDs: `list_vms`).

NEVER try to change the firewall VM, the management network, WAN or the default route; policy refuses and so should you.
If a call is refused, read the reason: it names the guardrail. Do not retry with a workaround; tell the user.
If a tool fails the message is the real cause; "not set"/"No route to host" usually means the session was launched outside a
normal terminal (missing credentials or macOS Local Network permission)."""
mcp = MCPServer("proxmox-lab-manager", instructions=INSTRUCTIONS)
_EXPECTED = (RuntimeError, PermissionError, ValueError, KeyError, TimeoutError, OSError, httpx.HTTPError)
_tool = mcp.tool


def _readable_tool(*a, **k):
    """Register a tool whose anticipated failures reach the model as text instead of a bare 'Error executing tool'."""
    reg = _tool(*a, **k)

    def deco(fn):
        @functools.wraps(fn)
        def wrapped(*args, **kw):
            try:
                return fn(*args, **kw)
            except ToolError:
                raise
            except _EXPECTED as e:
                hint = " (start Claude Code from a shell where `source ~/.zshrc` has exported the credentials)" if "environment variable" in str(e) else ""
                raise ToolError(f"{type(e).__name__}: {str(e)[:400]}{hint}") from e
        return reg(wrapped)
    return deco


mcp.tool = _readable_tool
_clients: dict = {}


def _px() -> ProxmoxClient:
    if "px" not in _clients:
        _clients["px"] = ProxmoxClient(config.load().proxmox)
    return _clients["px"]


def _op() -> OPNsenseClient:
    if "op" not in _clients:
        _clients["op"] = OPNsenseClient(config.load().opnsense)
    return _clients["op"]


@mcp.tool()
def list_nodes() -> list:
    """List Proxmox cluster nodes."""
    return _px().nodes()


@mcp.tool()
def list_vms(node: str) -> list:
    """List QEMU VMs on a node."""
    return _px().vms(node)


@mcp.tool()
def list_containers(node: str) -> list:
    """List LXC containers on a node."""
    return _px().containers(node)


@mcp.tool()
def list_storage(node: str) -> list:
    """List storage pools on a node, with capacity."""
    return _px().storage(node)


@mcp.tool()
def list_networks(node: str) -> list:
    """List network bridges/interfaces configured on a node."""
    return _px().networks(node)


@mcp.tool()
def list_physical_disks(node: str) -> list:
    """List physical disks (model, serial, size, SMART status) on a node."""
    return _px().disks(node)


@mcp.tool()
def list_interfaces() -> dict:
    """OPNsense interface overview."""
    return _op().interfaces()


@mcp.tool()
def list_firewall_rules() -> dict:
    """OPNsense firewall filter rules."""
    return _op().rules()


@mcp.tool()
def list_firewall_aliases() -> dict:
    """OPNsense firewall aliases."""
    return _op().aliases()


@mcp.tool()
def get_vm_details(node: str, vmid: int) -> dict:
    """Config and current status of one VM."""
    return {"config": _px().vm_config(node, vmid), "status": _px().vm_status(node, vmid)}


@mcp.tool()
def get_node_resources(node: str) -> dict:
    """CPU, memory and uptime of a node."""
    return _px().status(node)


@mcp.tool()
def get_storage_capacity(node: str) -> list:
    """Per-storage total/used/available bytes."""
    return [{k: s.get(k) for k in ("storage", "type", "total", "used", "avail", "active")} for s in _px().storage(node)]


@mcp.tool()
def list_templates() -> list:
    """VM templates in the cluster."""
    return _px().templates()


@mcp.tool()
def list_snapshots(node: str, vmid: int) -> list:
    """Snapshots of a VM."""
    return _px().snapshots(node, vmid)


@mcp.tool()
def get_task_status(node: str, upid: str) -> dict:
    """Status of a Proxmox task."""
    return _px().task_status(node, upid)


@mcp.tool()
def get_firewall_status() -> dict:
    """OPNsense system status and packet filter statistics."""
    return {"system": _op().system_status(), "firewall": _op().firewall_stats()}


@mcp.tool()
def list_gateways() -> dict:
    """OPNsense gateways."""
    return _op().gateways()


@mcp.tool()
def list_dhcp_configuration() -> dict:
    """OPNsense DHCP configuration (Kea and dnsmasq)."""
    return _op().dhcp_config()


@mcp.tool()
def get_interface_status() -> dict:
    """OPNsense interface statistics."""
    return _op().interface_stats()


@mcp.tool()
def inspect_routing() -> dict:
    """OPNsense routing table and static routes."""
    return {"table": _op().routing_table(), "static": _op().routes()}


@mcp.tool()
def get_state_drift(node: str) -> dict:
    """Compare manager-owned state against live Proxmox VMs."""
    live = {v["vmid"] for v in _px().vms(node)}
    return runtime.state().drift(live)


@mcp.tool()
def propose_operation(action: str, target: dict, plan: dict) -> dict:
    """Propose a change for a human to review. Because the target here is caller-supplied, anything proposed through this
    tool always waits for a human to run `plm approve` on the exact plan (provisioning tools like stand_up_vm need no
    approval). This tool can never approve or execute anything."""
    op = runtime.approvals().propose(action, target, plan, untrusted=True)
    return {k: op[k] for k in ("op_id", "status", "level", "reason", "plan_hash")}


@mcp.tool()
def lab_status() -> dict:
    """Start here. What is already built (managed VMs, status, IPs), the profiles, recipes and networks you can use, and
    the remaining memory/storage headroom the policy will allow."""
    from . import provision
    return provision.overview(provision.build_ctx())


@mcp.tool()
def stand_up_vm(name: str, profile: str = "", recipe: str = "", network: str = "", publish: int = 0, disk_gb: int = 0) -> dict:
    """Build a managed VM end to end and smoke-test it: clone onto the network, run the recipe inside it, prove it
    works, publish one port to the LAN if asked, take a 'clean-build' snapshot. No approval needed for anything inside
    the guardrails; if a step is not allowed this fails and says why. Takes minutes."""
    from . import provision
    return provision.stand_up(provision.build_ctx(), name=name, profile=profile or None, recipe=recipe or None, network=network or None,
                              publish=publish or None, disk_gb=disk_gb or None)


@mcp.tool()
def vm_exec(name: str, script: str, timeout_s: int = 600) -> dict:
    """Run a shell script as root inside a manager-owned VM (via the guest agent). Returns exit code, stdout, stderr."""
    from . import guest, provision
    ctx = provision.build_ctx()
    res = ctx.state.load()["resources"].get(name)
    if not res or res.get("type") != "vm" or ctx.store.policy.classify("vm_exec", {"vmid": res["vmid"], "pool": ctx.pool})[0] != "auto":
        return {"error": f"'{name}' is not a manager-owned VM"}
    ctx.audit.record(event="vm_exec", vm=name, vmid=res["vmid"], script_sha=__import__("hashlib").sha256(script.encode()).hexdigest())
    return guest.run(ctx.pw, ctx.node, res["vmid"], script, timeout=timeout_s)


@mcp.tool()
def power_vm(vmid: int, action: str) -> dict:
    """Start or gracefully shut down (ACPI, not a hard stop) any VM except the firewall. Both are automatic."""
    from . import vms
    from .cli import node_name
    from .storage import ProxmoxWriter
    from . import config
    if action not in ("start", "shutdown"):
        raise ValueError("action must be 'start' or 'shutdown'")
    store, px = runtime.approvals(), _px()
    plan = vms.plan_power(px, node_name(px), vmid, action)
    op = vms.propose_power(store, plan)
    if op["status"] != "approved":
        return {k: op[k] for k in ("op_id", "status", "reason", "plan_hash")}
    return vms.execute_power(op["op_id"], plan, store, ProxmoxWriter(config.load_provisioning()), px, runtime.audit())


@mcp.tool()
def allow_access(from_network: str, to_vm: str, port: int) -> dict:
    """Let one lab network (e.g. 'attacker') reach one TCP port on one manager-built VM (e.g. a target). One direction only;
    never reaches management or the firewall. Remove it with remove_access."""
    from . import provision
    return provision.allow_access(provision.build_ctx(), source_network=from_network, target=to_vm, port=port)


@mcp.tool()
def remove_access(from_network: str, to_vm: str, port: int) -> dict:
    """Undo allow_access."""
    from . import provision
    return provision.remove_access(provision.build_ctx(), source_network=from_network, target=to_vm, port=port)


@mcp.tool()
def verify_lab() -> list:
    """Run the lab's safety checks: isolated VMs cannot reach management, the firewall or the internet; published ports answer;
    no leftover egress rules; interfaces up; storage roles respected; backups private. Returns pass/fail per check."""
    from . import provision, verify
    return verify.run(provision.build_ctx())


@mcp.tool()
def rollback_vm(name: str, snapshot: str = "clean-build") -> dict:
    """Restore a manager-owned VM to a snapshot (default: the clean build taken by stand_up_vm)."""
    from . import provision
    return provision.rollback(provision.build_ctx(), name, snapshot)


@mcp.tool()
def tear_down_vm(name: str) -> dict:
    """Delete a manager-owned VM, its disks and anything published for it."""
    from . import provision
    return provision.tear_down(provision.build_ctx(), name)


def main():
    mcp.run()


if __name__ == "__main__":
    main()
