# proxmox-lab-manager

A policy-controlled [MCP](https://modelcontextprotocol.io) server that lets an AI agent discover and manage a
Proxmox VE + OPNsense home lab, without trusting the agent with unchecked access.

It is model-independent: the policy, approval and state logic live in plain Python, outside any AI model.

## Principles
- **API only.** No SSH, no browser automation, no root credentials. TLS verification is never disabled.
- **Proxmox and OPNsense stay authoritative.** The manager keeps a small JSON state file (ownership, intent) and detects drift against live systems.
- **Fail closed.** Every action is classified `auto`, `approval` or `prohibited`; unknown actions are prohibited. Protected VMs, bridges and disks are configurable.
- **Plan, then execute that exact plan, once.** Every write produces a plan with an immutable hash and an audit record. Policy sets the tier: *auto* (recoverable, inside the guardrails), *approval* (can lose data or lock you out), or *prohibited*. Approval is only ever recorded by a human via the CLI; no MCP tool approves anything.
- **Public code, private runtime.** Config, secrets, state, audit logs and discovery reports live outside the repository.

## Status
| Area | State |
|---|---|
| Read-only Proxmox and OPNsense clients, discovery, MCP read tools | working |
| State store, audit log, policy and approval engines | working |
| Disk and directory-storage provisioning, storage content types | working |
| VM images, cloud-init templates, clones, delete (managed pool only) | working |
| OPNsense aliases and firewall rules (backup, apply, verify, self-undo) | working |
| Snapshots, DHCP/NAT, MCP provisioning tools, smoke tests | in progress |

## Requirements
Python 3.13+, [uv](https://docs.astral.sh/uv/), a Proxmox VE API token, and OPNsense API credentials.

## Setup
```
uv sync
mkdir -p ~/.config/proxmox-lab-manager
cp config.example.yaml ~/.config/proxmox-lab-manager/config.yaml   # edit; never commit it
```
- Export the credential environment variables named in your config (or load them from your keychain).
- Set `proxmox.ca_file` to your node's certificate or CA. Proxmox's default certificate is self-signed, so pin it rather than disabling verification.
- Start with **read-only** credentials (the `PVEAuditor` role on Proxmox). Add a separate, narrowly scoped identity for writes only when you need it.

## Usage
```
uv run plm-discover            # read-only discovery; writes a private report outside the repo
uv run proxmox-lab-manager     # MCP server on stdio (register it with your MCP client)
uv run plm pending             # operations awaiting human approval
uv run plm approve <op-id>     # human approval of an exact plan (type the hash prefix to confirm)
```

## Using it from Claude Code
A project-scoped `.mcp.json` registers the server for sessions started in this directory. To use it from anywhere,
register it once at user scope with an absolute path: `claude mcp add --scope user proxmox-lab-manager -- uv run --directory /path/to/proxmox-lab-manager proxmox-lab-manager`.
The server reads credentials from environment variables, so start Claude Code from a shell that has them exported.
See `CLAUDE.md` for the rules a session must follow.

## MCP tools
Read-only discovery for both systems (nodes, VMs, containers, storage, disks, networks, templates, snapshots,
tasks, interfaces, firewall rules and aliases, gateways, DHCP, routing, state drift) plus `propose_operation`.
See [docs/capability-map.md](docs/capability-map.md) for which API endpoints are verified.

## Safety checks
```
uv run pytest
uv run pre-commit install      # gitleaks + scripts/check_repo_safety.py
```
`scripts/check_repo_safety.py` rejects private-looking files, private IP addresses and secret-like strings in tracked
files. If a secret is ever committed, rotate it and rewrite history; deleting the file is not enough.

## License
Apache-2.0
