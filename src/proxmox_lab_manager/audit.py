"""Append-only structured JSONL audit log with secret redaction."""
import json
import os
import time
from pathlib import Path

REDACT = ("secret", "token", "password", "key", "authorization")


def _scrub(o):
    if isinstance(o, dict):
        return {k: "[REDACTED]" if any(r in k.lower() for r in REDACT) else _scrub(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_scrub(v) for v in o]
    return o


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def record(self, **event) -> None:
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **_scrub(event)}
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps(event, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
