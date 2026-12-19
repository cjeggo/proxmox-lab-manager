# Security model

What this tool can do to your lab, what stops it doing more, and the trade-offs taken on purpose. Read this before
pointing it at anything you care about.

## Trust boundaries
- **The AI model is not trusted to authorise anything.** Every write is a *plan* with a hash, classified by `policy.py`
  (pure code, no model involved), executed once, and audited. The MCP server exposes `propose_operation` and
  provisioning tools; there is **no tool that approves anything**. Approval, where required, is recorded by a human with
  `plm approve <op> --confirm <hash8>`.
- **Policy is evaluated on every call** (re-read from disk), so an edit to the rules or the config takes effect
  immediately in a running server. Unknown actions are denied.
- **Credentials** come from environment variables named in the private config. As a convenience for sessions started
  outside a shell that exported them, the loader falls back to reading *only the named* `export NAME=value` line from the
  user's shell rc. Nothing is copied, cached or written elsewhere. Nothing secret is ever logged (the audit log redacts).

## Tiers (by recoverability)
| Tier | Examples |
|---|---|
| auto | everything on VMs the manager built; images; storage content types; `plm_*` aliases; lab firewall rules and port forwards; start / graceful shutdown of any non-protected VM |
| approval | formatting an allowlisted disk; hard power-off, reset or reconfiguration of VMs the manager did not build |
| prohibited | WAN, management network, default route, disabling the firewall, the firewall VM, rules reaching management or the firewall itself, isolated-segment traffic leaving the segment except through an egress window, publishing to anything but the configured LAN |

## Containment of vulnerable workloads
- A workload flagged vulnerable can only attach to a bridge listed as isolated.
- An isolated segment's traffic may not leave it. The one exception is an **egress window**: web and DNS only, for one
  VM, never to private, CGNAT or link-local space, opened for a recipe's install step and always closed afterwards
  (`finally`), even on failure. `plm verify` re-checks that no window is left open and that isolated VMs cannot reach the
  internet, the home network or the firewall.
- Any segment without internet gets the same window when a script asks for `internet`; `vm_exec(internet=True)` opens it
  only for that command. Windows are per VM, web + DNS only, never private ranges, always closed in a `finally`.
- Publishing is a single-port forward from the configured LAN to one manager-built VM.

## Images and ISOs
- An ISO or image already on the storage is trusted: using it needs no approval and no allowlist.
- Downloads are automatic only from the built-in list of official distro hosts (plus `image_sources`), over https, onto bulk
  storage. Any other host is not refused outright; it becomes an approval-tier request for the user.

## DNS and DHCP
- The firewall's resolver and DHCP are enabled only on the segments you choose. **Do not enable them on an isolated
  segment**: a resolver there is a data-exfiltration channel (DNS tunnelling) from a deliberately vulnerable VM.
  Provisioning uses static addresses, and the egress window uses a public resolver only while it is open.
- With `policy.dns_domains` set, the manager adds `<vm>.<domain>` host records for the VMs it builds (and removes them on
  teardown). Records may not point at the management network or the firewall. Off by default.

## Deliberate exceptions to "no SSH / least privilege" (and why)
- `plm bake` SSHes to a **throwaway build VM it just created** (never the hypervisor or firewall) to bake the base
  template, with host-key checking off because the VM's key is new every time. The VM is deleted if the bake fails.
- Rocky/RHEL's guest agent runs commands in a confined SELinux domain that cannot run `dnf`, `rpm` or `podman`. The
  baked template makes **only that one domain permissive**; the rest of the guest stays enforcing. The bake refuses to
  finish unless the agent can then run those tools.
- `vm_exec` runs shell as root inside manager-built VMs through the guest agent. That is the purpose of the tool; it
  cannot reach anything the VM itself cannot.

## Required privileges (least privilege)
- Read-only identity: `PVEAuditor` on Proxmox; read-only API key on OPNsense. Used for discovery and all planning.
- Write identity (separate, `privsep=0` token): VM lifecycle, clone, config, snapshot, guest-agent on the **pool only**;
  datastore allocate-space on the VM and bulk storage; power management on specific existing VMs if you want
  `power_vm` for them. Storage formatting needs `Sys.Modify` on `/`: grant it temporarily and remove it.
- OPNsense key: aliases, filter rules, NAT, backup download, apply.

## What this does NOT defend against
- A process running as your user with an unrestricted shell can edit operation files or run `plm approve` itself. The
  guard for that is your agent client's permission prompt on `plm approve` (and on `git push`); keep it on.
- Operations proposed through the generic `propose_operation` tool carry a caller-supplied target that policy cannot
  tie to the plan, so they are *never* automatic: a human reviews the exact plan. Built-in tools derive their own target
  from their own plan.

## Resource hygiene
- Builds are capacity-checked, serialised, and failed builds remove themselves. `ttl_hours` makes a VM expire; expired VMs are
  reaped at the start of every build (and by `reap_expired`). Environments are all-or-nothing.

## Known limits
- OPNsense 26.7 removed savepoint/rollback. Firewall changes are backup -> add -> apply -> verify -> self-undo. A change
  that cuts the manager off from the firewall cannot be undone by the manager; policy keeps rules away from WAN,
  management and the firewall for that reason. Config backups contain secrets and are written `0600`.
- The OPNsense API in a lab may be plain HTTP; do not do that across an untrusted network.
- Builds are serialised across sessions on one machine by a file lock; there is no multi-machine coordination.
- The firewall self-undo and a failed bake were also fault-injected against a real lab (forced verification failure, forced bake failure); both cleaned up after themselves.

## Reporting
Open a GitHub security advisory rather than a public issue.
