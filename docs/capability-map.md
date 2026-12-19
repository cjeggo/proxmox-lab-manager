# API capability map

Verified read-only against Proxmox VE 9.3 and OPNsense 26.7. Generic (no private data). Re-verify on other versions.

## Proxmox VE (token needs `PVEAuditor` for reads)
| Capability | Endpoint | Status |
|---|---|---|
| Version, nodes, resources | `/version`, `/nodes`, `/cluster/resources` | works |
| Node status, storage, disks, bridges | `/nodes/{n}/status`, `/storage`, `/disks/list`, `/network` | works (disks/status need `Sys.Audit`) |
| VM/LXC list, config, status, snapshots | `/nodes/{n}/qemu`, `/lxc`, `/qemu/{id}/config|status/current|snapshot` | works |
| Task status | `/nodes/{n}/tasks/{upid}/status` | works |
| Create directory storage on a disk | `POST /nodes/{n}/disks/directory` | available (writes; needs `Sys.Modify`, `Datastore.Allocate`) - Phase 3 |
| NFS server install/config on host | none | **not exposed by the API**; separately approved bootstrap (spec 10.5) |

## OPNsense
| Capability | Endpoint | Status |
|---|---|---|
| Version | `/core/firmware/info` | works (`/core/firmware/status` has no version) |
| System / pf stats | `/core/system/status`, `/diagnostics/firewall/stats` | works |
| Interfaces | `/interfaces/overview/interfacesInfo`, `/diagnostics/interface/get_interface_statistics` | works |
| Rules, aliases, source NAT | `/firewall/filter/searchRule`, `/firewall/alias/searchItem`, `/firewall/source_nat/searchRule` | works (POST to `search*`, read-only) |
| Gateways, routes | `/routing/settings/searchGateway`, `/routes/routes/searchroute`, `/diagnostics/interface/get_routes` | works |
| DHCP | `/kea/dhcpv4/get`, `/dnsmasq/settings/get`, `/kea/leases4/search`, `/dnsmasq/leases/search` | works; legacy `/dhcpv4/leases/searchLease` is 404 |
| Writes (rules, aliases, DHCP) | `/firewall/*`, `/kea/*`, `/dnsmasq/*` | not implemented yet (Phase 5) |
