"""Plan -> hash -> human approval -> execute exact plan.
Approval is written only by the local CLI (`plm approve`); nothing in mcp_server imports approve()."""
import hashlib
import json
import os
import time
import uuid
from pathlib import Path

from .audit import AuditLog
from .policy import APPROVAL, AUTO, PROHIBITED, Policy


def plan_hash(plan: dict) -> str:
    return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ApprovalStore:
    def __init__(self, directory: Path, policy: Policy, audit: AuditLog):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.policy, self.audit = policy, audit

    def _p(self, op_id: str) -> Path:
        if not op_id.replace("-", "").isalnum():
            raise ValueError("bad operation id")
        return self.dir / f"{op_id}.json"

    def _level(self, op: dict) -> tuple[str, str]:
        level, why = self.policy.classify(op["action"], op["target"])
        if level == AUTO and op.get("min_level") == APPROVAL:  # untrusted proposer: a human must look at the exact plan
            return APPROVAL, "proposed through the generic tool: the target was supplied by the caller, so a human reviews the plan"
        return level, why

    def propose(self, action: str, target: dict, plan: dict, requested_by: str = "agent", untrusted: bool = False) -> dict:
        """`untrusted=True` is for callers that supply their own `target` (the MCP propose tool): policy classifies the target,
        which nothing ties to the plan, so such an operation can never be auto - a human approves the exact plan."""
        op = {"op_id": str(uuid.uuid4()), "action": action, "target": target, "plan": plan,
              "plan_hash": plan_hash(plan), "min_level": APPROVAL if untrusted else None,
              "requested_by": requested_by, "created": time.time(), "approved": False}
        op["level"], op["reason"] = self._level(op)
        level, why = op["level"], op["reason"]
        self.audit.record(event="proposed", **{k: op[k] for k in ("op_id", "action", "target", "plan_hash", "level", "reason")})
        if level == PROHIBITED:
            return {**op, "status": "denied"}
        self._p(op["op_id"]).write_text(json.dumps(op))
        os.chmod(self._p(op["op_id"]), 0o600)
        return {**op, "status": "approved" if level == AUTO else "pending"}

    def approve(self, op_id: str, approver: str) -> dict:
        """CLI-only. Re-checks policy so a stale file cannot approve a now-prohibited action."""
        op = json.loads(self._p(op_id).read_text())
        level, _ = self._level(op)
        if level == PROHIBITED:
            raise PermissionError("action is prohibited by current policy")
        if plan_hash(op["plan"]) != op["plan_hash"]:
            raise ValueError("plan was modified after proposal")
        op.update(approved=True, approved_by=approver, approved_at=time.time())
        self._p(op_id).write_text(json.dumps(op))
        self.audit.record(event="approved", op_id=op_id, approver=approver, plan_hash=op["plan_hash"])
        return op

    def authorize_execution(self, op_id: str, plan: dict) -> dict:
        """Called by the orchestrator before any write: exact approved plan only, and only once."""
        op = json.loads(self._p(op_id).read_text())
        level, why = self._level(op)
        if level == PROHIBITED:
            raise PermissionError(why)
        if level == APPROVAL and not op["approved"]:
            raise PermissionError("operation not approved")
        if plan_hash(plan) != op["plan_hash"]:
            raise PermissionError("plan differs from the approved plan")
        if op.get("executed"):
            raise PermissionError("operation already executed (idempotency)")
        op["executed"] = True
        self._p(op_id).write_text(json.dumps(op))
        self.audit.record(event="execute_authorized", op_id=op_id, plan_hash=op["plan_hash"])
        return op

    def release(self, op_id: str, reason: str) -> None:
        """Un-consume an approval after the target API REJECTED the request (4xx) - nothing was changed."""
        op = json.loads(self._p(op_id).read_text())
        op["executed"] = False
        self._p(op_id).write_text(json.dumps(op))
        self.audit.record(event="execution_released", op_id=op_id, reason=reason)

    def pending(self) -> list[dict]:
        ops = (json.loads(f.read_text()) for f in sorted(self.dir.glob("*.json")))
        return [o for o in ops if o["level"] == APPROVAL and not o["approved"]]
