"""MCP server skeleton. Phase 1: read-only discovery tools only. Write tools arrive behind the policy engine."""
import logging

from mcp.server.mcpserver import MCPServer

from . import config, runtime
from .opnsense import OPNsenseClient
from .proxmox import ProxmoxClient

logging.getLogger("httpx").setLevel(logging.WARNING)  # request URLs can reveal private hosts
mcp = MCPServer("proxmox-lab-manager")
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
    """Propose a change. Classified by policy; sensitive ones wait for a human to run `plm approve`.
    This tool can never approve or execute anything."""
    op = runtime.approvals().propose(action, target, plan)
    return {k: op[k] for k in ("op_id", "status", "level", "reason", "plan_hash")}


def main():
    mcp.run()


if __name__ == "__main__":
    main()
