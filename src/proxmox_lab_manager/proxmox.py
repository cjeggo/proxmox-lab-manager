"""Read-only Proxmox VE API client. Only GET is implemented - writes need the policy engine (Phase 2+)."""
import httpx

from .config import Endpoint, tls_context


class ProxmoxClient:
    def __init__(self, ep: Endpoint, transport: httpx.BaseTransport | None = None):
        self._http = httpx.Client(
            base_url=f"{ep.url}/api2/json",
            headers={"Authorization": f"PVEAPIToken={ep.auth['token']}"},
            verify=tls_context(ep.ca_file),
            timeout=15,
            transport=transport,
        )

    def get(self, path: str, **params):
        r = self._http.get(path, params=params or None)
        r.raise_for_status()
        return r.json()["data"]

    # discovery helpers (all GET)
    def version(self): return self.get("/version")
    def nodes(self): return self.get("/nodes")
    def resources(self, type: str | None = None):
        return self.get("/cluster/resources", **({"type": type} if type else {}))
    def vms(self, node): return self.get(f"/nodes/{node}/qemu")
    def containers(self, node): return self.get(f"/nodes/{node}/lxc")
    def storage(self, node): return self.get(f"/nodes/{node}/storage")
    def disks(self, node): return self.get(f"/nodes/{node}/disks/list")
    def networks(self, node): return self.get(f"/nodes/{node}/network")
    def status(self, node): return self.get(f"/nodes/{node}/status")
