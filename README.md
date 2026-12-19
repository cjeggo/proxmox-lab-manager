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
| Snapshots, guest-agent exec, port-forward publishing, `plm up` recipes, MCP provisioning tools | built; live validation in progress |
| DHCP/DNS, NAT outbound, VLANs, routing changes | not built |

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
uv run plm up <name> recipe=juice-shop          # build, provision, smoke-test and publish a VM end to end
uv run plm up <name> network=<lab-network>      # plain VM on a lab network (static address, guest agent)
uv run plm up <name> ...                        # also registers <name>.<domain> in the firewall DNS when policy.dns_domains is set
uv run plm state-recover                       # restore the newest valid backup of a corrupt state file
uv run plm verify                               # prove the lab is still safe (isolation, no open windows, published ports, drift)
uv run plm allow attacker <vm> <port>           # let one lab network reach one port on one managed VM
uv run plm bake                                 # (re)build the base template the VMs clone from
uv run plm rollback <name> [snapshot]           # restore a managed VM to its clean build
uv run plm down <name>                          # delete a managed VM, its disks and its published port
```

### Operating system and templates
Ubuntu is the default; pass `os=` only when asked for something else. `lab_status` lists which golden templates exist per OS.
Builds always clone an existing template and never rebuild one: a missing template is reported, not worked around.

### Building an environment for yourself
A session can create what it needs and throw it away, without approval: `create_environment` (several VMs, all or nothing,
wired together by name, optional `ttl_hours` for automatic cleanup), `create_k3s_cluster` + `k3s_kubeconfig` (Kubernetes),
`stand_up_vm` with a recipe or its own script and smoke test, `vm_exec` (optionally with a temporary internet window),
`rollback_vm` and `tear_down_vm`. Segments without internet get a narrow, always-closed egress window when a script needs one.
A failed build removes itself; `keep_on_failure` keeps it for inspection.

### How another session learns about all this
The MCP server sends a usage guide to every client when it connects (the MCP `instructions` field), so any session or
tool that registers the server knows to call `lab_status` first, which lists what is built, the profiles (`small-linux`,
`standard-linux`, `security-tooling`, `disposable-target`), recipes and networks, and the remaining capacity. No
dedicated session or skill is needed. Builds are serialised across sessions with a lock, and a capacity guard refuses a
build that would leave the host short of memory or storage.

### Base template
`plm bake [os=rocky|ubuntu]` is the Packer-style step (the Ubuntu image ships without a guest agent, so it is baked on the attacker network: the manager reads the build VM's DHCP lease and publishes SSH to the LAN for the length of the bake only): it clones a seed cloud-init template onto a throwaway VM, configures it over SSH
(guest agent unblocked for command execution, container runtime installed), proves command execution works through
the agent, seals it (fresh machine-id and host keys) and converts it to the template everything else clones. A failed
bake deletes its build VM.

### Provisioning model
`plm up` clones a cloud-init template onto a configured lab network with a static address, optionally opens a
**narrow, temporary egress window** (web and DNS only, one VM, never private ranges) so a recipe can install software
from the internet, runs the recipe inside the guest through the QEMU guest agent, closes the window, **smoke-tests**
the result, optionally publishes one port from the LAN through a port forward, and takes a `clean-build` snapshot to
roll back to. Recipes are plain shell scripts in `recipes/`. Networks, bridges and which segment is *isolated* come
from the private config (`networks:` plus the `policy:` block); vulnerable workloads can only ever attach to isolated
bridges, and an isolated segment's traffic cannot leave it except through that window.

## Using it from Claude Code
A project-scoped `.mcp.json` registers the server for sessions started in this directory. To use it from anywhere,
register it once at user scope with an absolute path: `claude mcp add --scope user proxmox-lab-manager -- uv run --directory /path/to/proxmox-lab-manager proxmox-lab-manager`.
The server reads credentials from environment variables, so start Claude Code from a shell that has them exported.
See `CLAUDE.md` for the rules a session must follow.

## MCP tools
Read-only discovery for both systems (nodes, VMs, containers, storage, disks, networks, templates, snapshots,
tasks, interfaces, firewall rules and aliases, gateways, DHCP, routing, state drift), `propose_operation` (always needs a human to approve the exact plan), and the
provisioning tools `lab_status`, `stand_up_vm`, `vm_exec`, `power_vm`, `rollback_vm` and `tear_down_vm`. There is no tool that
approves anything.
See [docs/capability-map.md](docs/capability-map.md) for which API endpoints are verified.

## Security
See [docs/security.md](docs/security.md) for the trust boundaries, approval tiers, containment of vulnerable workloads, the deliberate
exceptions and the privileges each identity needs. `plm verify` (MCP `verify_lab`) re-checks the live safety properties.

## Safety checks
```
uv run pytest
uv run pre-commit install      # gitleaks + scripts/check_repo_safety.py
```
`scripts/check_repo_safety.py` rejects private-looking files, private IP addresses and secret-like strings in tracked
files. If a secret is ever committed, rotate it and rewrite history; deleting the file is not enough.

## License
Apache-2.0
