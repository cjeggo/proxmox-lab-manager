"""Shared wiring for private runtime paths, policy, audit, state and approvals."""
import importlib
import os
from pathlib import Path

import yaml

from .approval import ApprovalStore
from .audit import AuditLog
from .config import DEFAULT_CONFIG
from . import policy as _policy
from .state import StateStore

DATA = Path(os.environ.get("PLM_DATA", "~/.local/share/proxmox-lab-manager")).expanduser()


def raw_config() -> dict:
    return yaml.safe_load(Path(os.environ.get("PLM_CONFIG", DEFAULT_CONFIG)).expanduser().read_text())


def audit() -> AuditLog: return AuditLog(DATA / "audit" / "audit.jsonl")
def state() -> StateStore: return StateStore(DATA / "state.json")


def approvals() -> ApprovalStore:
    # Re-read policy.py and the config on every call: a long-lived MCP server then enforces edits immediately,
    # instead of the rules that were current when it started (policy is pure: no state is lost by reloading).
    importlib.reload(_policy)
    return ApprovalStore(DATA / "operations", _policy.load_policy(raw_config().get("policy")), audit())
