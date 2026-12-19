"""MCP server skeleton. Phase 1: read-only discovery tools only. Write tools arrive behind the policy engine."""
from mcp.server.mcpserver import MCPServer

from . import config
from .opnsense import OPNsenseClient
from .proxmox import ProxmoxClient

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


def main():
    mcp.run()


if __name__ == "__main__":
    main()
