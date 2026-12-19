# proxmox-lab-manager - guide for Claude sessions

Policy-controlled MCP server managing a Proxmox VE + OPNsense home lab. This repo is **public**: never commit
real IPs, hostnames, serials, tokens, certificates, state, audit logs or discovery output.

## Where things live
- **Private config:** `~/.config/proxmox-lab-manager/config.yaml` (override with `PLM_CONFIG`). Credentials come from
  environment variables named in that file; run `source ~/.zshrc` in your shell first. The MCP server inherits the
  environment of the shell that launched Claude Code.
- **Private runtime data:** `~/.local/share/proxmox-lab-manager/` (state, audit log, operations, discovery reports).
- **Project context and decisions:** the Obsidian vault folder `proxmox-lab-manager/` (start at its `_index.md`: brief,
  environment report, phase notes, storage layout). Real environment details live there, not here.
- `docs/capability-map.md` lists which API endpoints are verified.

## Non-negotiable rules
1. No SSH, no browser automation, no root credentials. Never disable TLS verification (pin the cert via `ca_file`).
2. Native APIs only. Report unsupported operations instead of working around them.
3. Read before write. Discovery is read-only; the default Proxmox token is `PVEAuditor`.
4. **Every write goes plan -> execute that exact plan, once, with an audit record.** Policy decides the tier:
   - *auto* (no approval; just do it): building VMs inside the guardrails - managed VMID range, `plm` pool, allowlisted
     bridges and image hosts, VM disks on fast storage, resource limits - plus read-only work.
   - *approval* (ask the user): anything destructive or security-risky - deleting or restoring VMs, disks and storage
     changes, firewall/DHCP/NFS changes, touching existing unmanaged VMs, or stepping outside a guardrail.
   - *prohibited*: never, whatever the user says in a prompt; changing it means changing policy deliberately.
   The MCP server has `propose_operation` but deliberately no approve/execute tool. Do not add one.
5. **Approval must come from the user in this conversation.** Only run `plm approve <op> --confirm <hash8>` with the
   hash prefix the user typed. Never approve your own proposal. Never reuse an approval for a different plan.
   If a request needs a guardrail widened (new bridge, new image host), ask; do not edit the allowlist yourself.
6. Protected resources (listed in the private config, e.g. the firewall VM and management bridge) are never mutated.
   Unknown actions are denied by policy. Do not weaken `policy.py` to make something pass.
7. NVMe storage is for VM disks only. ISOs, templates, backups and other bulk content go on the bulk storage.
8. Write-capable credentials are separate from read-only ones and must have the narrowest ACL. Remove any
   temporary broad ACL straight after use.
9. Do not push or change visibility without the user's say-so. Run `python3 scripts/check_repo_safety.py` before commits.

## Commands
```
uv sync && uv run pytest                 # tests (mocked APIs only; must stay green)
uv run plm-discover                      # read-only discovery -> private report
uv run plm pending | show <op>           # operations awaiting approval
uv run plm approve <op> --confirm <h8>   # records the user's approval (see rule 5)
uv run plm plan-storage / plan-content ...   # build a plan + proposal (read-only preflight)
uv run plm execute-storage / execute-content <op>   # run an approved plan
```
Run `plm approve` as a plain command (not buried in a script) so the permission prompt in `.claude/settings.json`
is visible to the user. `plm execute*` is safe to run unprompted: the engine refuses anything not authorised.

## Layout
`src/proxmox_lab_manager/`: `proxmox.py`/`opnsense.py` (read-only clients), `storage.py` (the only Proxmox write
path, `ProxmoxWriter`), `policy.py`, `approval.py`, `state.py`, `audit.py`, `mcp_server.py`, `cli.py`.
Add a test for every new write path, including the case where it must refuse.
