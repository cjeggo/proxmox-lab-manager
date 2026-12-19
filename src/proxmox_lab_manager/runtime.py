"""Shared wiring for private runtime paths, policy, audit, state and approvals."""
import os
from pathlib import Path

import yaml

from .approval import ApprovalStore
from .audit import AuditLog
from .config import DEFAULT_CONFIG
from .policy import load_policy
from .state import StateStore

DATA = Path(os.environ.get("PLM_DATA", "~/.local/share/proxmox-lab-manager")).expanduser()


def raw_config() -> dict:
    return yaml.safe_load(Path(os.environ.get("PLM_CONFIG", DEFAULT_CONFIG)).expanduser().read_text())


def audit() -> AuditLog: return AuditLog(DATA / "audit" / "audit.jsonl")
def state() -> StateStore: return StateStore(DATA / "state.json")


def approvals() -> ApprovalStore:
    return ApprovalStore(DATA / "operations", load_policy(raw_config().get("policy")), audit())
