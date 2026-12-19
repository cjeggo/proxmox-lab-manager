"""Read-only Proxmox VE API client. Only GET is implemented - writes need the policy engine (Phase 2+)."""
import time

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
    def guest_ips(self, node, vmid):
        """IPv4 addresses reported by the guest agent, or None if the agent is not answering."""
        try:
            ifs = self.get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")["result"]
        except httpx.HTTPError:
            return None
        return [a["ip-address"] for i in ifs if i["name"] != "lo" for a in i.get("ip-addresses", [])
                if a["ip-address-type"] == "ipv4"]

    def vm_config(self, node, vmid): return self.get(f"/nodes/{node}/qemu/{vmid}/config")
    def vm_status(self, node, vmid): return self.get(f"/nodes/{node}/qemu/{vmid}/status/current")
    def snapshots(self, node, vmid): return self.get(f"/nodes/{node}/qemu/{vmid}/snapshot")
    def templates(self): return [r for r in self.resources("vm") if r.get("template")]
    def task_status(self, node, upid): return self.get(f"/nodes/{node}/tasks/{upid}/status")

    def wait_task(self, node, upid, timeout=300, interval=2, sleep=time.sleep):
        """Poll a task until it stops. Raises on timeout or non-OK exit status."""
        deadline = time.monotonic() + timeout
        while True:
            st = self.task_status(node, upid)
            if st["status"] == "stopped":
                if st.get("exitstatus") != "OK":
                    raise RuntimeError(f"task failed: {st.get('exitstatus')}")
                return st
            if time.monotonic() > deadline:
                raise TimeoutError(f"task {upid} still running after {timeout}s")
            sleep(interval)
