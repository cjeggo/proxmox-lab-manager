# proxmox-lab-manager

Policy-controlled MCP server for managing a Proxmox VE + OPNsense home lab with AI agents.
Model-independent. API-only (no SSH). Phase 1: read-only discovery.

## Setup
1. `uv sync`
2. `mkdir -p ~/.config/proxmox-lab-manager && cp config.example.yaml ~/.config/proxmox-lab-manager/config.yaml` and edit.
3. Export the credential env vars named in your config.
4. Pin your Proxmox node certificate (or CA) in `ca_file`; TLS verification is never disabled.
5. `uv run plm-discover` writes a private report outside this repo. `uv run proxmox-lab-manager` starts the MCP server (stdio).

## Safety
Private config, state, audit logs and discovery reports live under `~/.config` and `~/.local/share`, never in this repo.
`pre-commit install` enables gitleaks and `scripts/check_repo_safety.py`.
