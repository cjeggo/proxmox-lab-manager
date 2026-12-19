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
INSTRUCTIONS = """Manages a Proxmox + OPNsense home lab under a policy engine. You never need approval for normal work: you can build
yourself an environment, use it, and throw it away.

START with `lab_status`: what is already built (managed_vms, with environment and expiry), the profiles/recipes/networks you
can use, and the remaining capacity. Do not guess VMIDs or IPs.

OPERATING SYSTEM: the default is UBUNTU for everything; pass os="rocky" (etc.) only when the user names one. Golden images first:
`lab_status` shows `templates` (which OS templates exist). Builds clone an existing template and NEVER build or rebuild one;
if the template for the OS you asked for is missing the call fails with "Nothing was built": tell the user, do not work
around it. If the default OS has no template yet, the build falls back to one that exists and says so in `warning`: report that.

BUILD (each call takes minutes and serialises with other sessions; a failed build removes itself):
- `create_environment(env, vms, ttl_hours)`: several VMs as one unit, all or nothing. Each VM: {name, profile?, recipe?, network?,
  publish?, script?, smoke?, internet?}. They reach each other by short name. ALWAYS set ttl_hours for scratch work so it cleans
  itself up; end with `destroy_environment(env)`.
- `create_k3s_cluster(env, agents, ttl_hours)` then `k3s_kubeconfig(env)`: a Kubernetes cluster, API published to the LAN; `k3s_kubectl(env, args, internet?)` drives it
  (internet=True when pods must pull images).
- `stand_up_vm(name, ...)`: one VM. Give it a `recipe` (ready-made, e.g. juice-shop) or your own `script` (runs as root inside it)
  and a `smoke` command that must exit 0 to prove it works. profile sizes it (small-linux, standard-linux, security-tooling,
  disposable-target). Without a script you get a plain Rocky Linux VM with the guest agent.
- Networks: home (the LAN), attacker, monitoring, infra (routed, normally NO internet) and targets (isolated). Vulnerable
  workloads go only on an isolated network; the manager enforces it. Anything that must download software needs `internet=True`
  (a temporary narrow window for that script only, closed afterwards; never reaches private ranges).
- `vm_exec(name, script, internet?)` runs commands inside a VM you built (guest agent, no SSH). `rollback_vm` returns a VM to its
  clean build. `tear_down_vm` removes one. `power_vm` starts or gracefully shuts down any VM except the firewall.
- `allow_access(from_network, to_vm, port)` opens one port between lab networks; `verify_lab` runs the safety checks.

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
def stand_up_vm(name: str, profile: str = "", recipe: str = "", network: str = "", publish: int = 0, disk_gb: int = 0,
                script: str = "", smoke: str = "", internet: bool = False, ttl_hours: int = 0, environment: str = "",
                keep_on_failure: bool = False, os: str = "") -> dict:
    """Build one managed VM end to end and smoke-test it: clone onto the network, run the recipe or your own `script` inside
    it (as root, via the guest agent), prove it works (`smoke` = a shell command that must exit 0), optionally publish one
    port to the LAN, snapshot 'clean-build'. `internet=True` opens a temporary, narrow internet window for the script only.
    `ttl_hours` removes the VM automatically later. A failed build removes itself unless keep_on_failure. Takes minutes."""
    from . import provision
    return provision.stand_up(provision.build_ctx(), name=name, profile=profile or None, recipe=recipe or None, network=network or None,
                              publish=publish or None, disk_gb=disk_gb or None, script=script or None, smoke=smoke or None,
                              internet=internet or None, ttl_hours=ttl_hours or None, environment=environment or None,
                              keep_on_failure=keep_on_failure, os=os or None)


@mcp.tool()
def create_environment(env: str, vms: list[dict], ttl_hours: int = 0) -> dict:
    """Build a group of VMs as one environment for yourself, all or nothing. `vms` items: {name, os?, profile?, recipe?, network?,
    publish?, disk_gb?, script?, smoke?, internet?}. VMs get names '<env>-<name>' and reach each other by short name.
    Set ttl_hours so it cleans itself up. Remove it with destroy_environment."""
    from . import provision
    return provision.create_environment(provision.build_ctx(), env, vms, ttl_hours=ttl_hours or None)


@mcp.tool()
def destroy_environment(env: str) -> dict:
    """Delete every VM in an environment (and anything published or named for them)."""
    from . import provision
    return provision.destroy_environment(provision.build_ctx(), env)


@mcp.tool()
def create_k3s_cluster(env: str, agents: int = 1, network: str = "infra", ttl_hours: int = 0, os: str = "") -> dict:
    """Build a k3s Kubernetes cluster (1 server + `agents` workers, max 5) as an environment. The API is published to the
    LAN on 6443; call k3s_kubeconfig afterwards to use kubectl from the LAN machine. Takes several minutes."""
    from . import provision
    return provision.k3s_cluster(provision.build_ctx(), env, agents=agents, network=network, ttl_hours=ttl_hours or None, os=os or None)


@mcp.tool()
def k3s_kubeconfig(env: str) -> str:
    """Kubeconfig (cluster-admin) for a cluster made by create_k3s_cluster, pointing at the published API address."""
    from . import provision
    return provision.k3s_kubeconfig(provision.build_ctx(), env)


@mcp.tool()
def k3s_kubectl(env: str, args: str, internet: bool = False, timeout_s: int = 600) -> dict:
    """Run `kubectl <args>` inside a cluster made by create_k3s_cluster (e.g. args="get pods -A"). Use internet=True when
    the command makes nodes pull container images or download manifests: a narrow window opens on every node of the
    cluster for the duration of the command only."""
    from . import provision
    return provision.k3s_kubectl(provision.build_ctx(), env, args, internet=internet, timeout=timeout_s)


@mcp.tool()
def reap_expired() -> list:
    """Remove VMs whose ttl_hours have run out (this also happens at the start of every build)."""
    from . import provision
    return provision.reap(provision.build_ctx())


@mcp.tool()
def vm_exec(name: str, script: str, timeout_s: int = 600, internet: bool = False) -> dict:
    """Run a shell script as root inside a manager-owned VM (via the guest agent). Returns exit code, stdout, stderr.
    internet=True opens a temporary narrow internet window (web + DNS, never private ranges) for the duration of the script."""
    from . import provision
    return provision.run_in_vm(provision.build_ctx(), name, script, internet=internet, timeout=timeout_s)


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
