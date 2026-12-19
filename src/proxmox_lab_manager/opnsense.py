"""Read-only OPNsense API client. GET, plus POST restricted to */search* read endpoints."""
import httpx

from .config import Endpoint, tls_context


class OPNsenseClient:
    def __init__(self, ep: Endpoint, transport: httpx.BaseTransport | None = None):
        self.insecure_transport = ep.url.startswith("http://")
        self._http = httpx.Client(
            base_url=f"{ep.url}/api",
            auth=(ep.auth["key"], ep.auth["secret"]),
            verify=tls_context(ep.ca_file) if not self.insecure_transport else True,
            timeout=15,
            transport=transport,
        )

    def get(self, path: str):
        r = self._http.get(path)
        r.raise_for_status()
        return r.json()

    def search(self, path: str):
        # ponytail: OPNsense search* endpoints are POST but read-only; anything else is refused
        if "/search" not in path:
            raise ValueError(f"refusing non-search POST: {path}")
        r = self._http.post(path, json={"current": 1, "rowCount": -1})
        r.raise_for_status()
        return r.json()

    # discovery helpers
    def firmware(self): return self.get("/core/firmware/info")
    def interfaces(self): return self.get("/interfaces/overview/interfacesInfo")
    def gateways(self): return self.search("/routing/settings/searchGateway")
    def aliases(self): return self.search("/firewall/alias/searchItem")
    def rules(self): return self.search("/firewall/filter/searchRule")
    def nat_source(self): return self.search("/firewall/source_nat/searchRule")
    def routes(self): return self.search("/routes/routes/searchroute")
    def dhcp_leases(self):
        # backend varies by install (Kea / dnsmasq); report each that answers
        out = {}
        for name, path in (("kea", "/kea/leases4/search"), ("dnsmasq", "/dnsmasq/leases/search")):
            try:
                out[name] = self.search(path)
            except httpx.HTTPError as e:
                out[name] = {"error": str(e)[:80]}
        return out
    def rule(self, uuid): return self.get(f"/firewall/filter/getRule/{uuid}")["rule"]
    def alias_rows(self): return self.aliases()["rows"]
    def interface_state(self):
        """{device: status} for every interface, used to compare before/after an apply."""
        info = self.interfaces()
        rows = info.get("rows", info) if isinstance(info, dict) else info
        return {r["device"]: r.get("status") for r in rows}

    def system_status(self): return self.get("/core/system/status")
    def firewall_stats(self): return self.get("/diagnostics/firewall/stats")
    def interface_stats(self): return self.get("/diagnostics/interface/get_interface_statistics")
    def routing_table(self): return self.get("/diagnostics/interface/get_routes")
    def dhcp_config(self): return {"kea": self.get("/kea/dhcpv4/get"), "dnsmasq": self.get("/dnsmasq/settings/get")}
