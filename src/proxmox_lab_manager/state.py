"""JSON state store: schema versioned, atomic writes, file lock, backup before every write.
Single-writer model; Proxmox/OPNsense stay authoritative (see drift())."""
import fcntl
import json
import os
import shutil
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1


class StateStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = self.path.with_suffix(".lock")

    @contextmanager
    def locked(self):
        with open(self._lock, "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)  # blocks: serialises all mutations
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def load(self) -> dict:
        if not self.path.exists():
            return {"schema_version": SCHEMA_VERSION, "resources": {}, "operations": {}}
        s = json.loads(self.path.read_text())
        if s.get("schema_version") != SCHEMA_VERSION:
            raise RuntimeError(f"unsupported state schema {s.get('schema_version')}; migrate first")
        return s

    def save(self, state: dict) -> None:
        with self.locked():
            if self.path.exists():
                bdir = self.path.parent / "backups"
                bdir.mkdir(exist_ok=True, mode=0o700)
                shutil.copy2(self.path, bdir / f"state-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns()}.json")
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
            with os.fdopen(fd, "w") as f:
                json.dump(state, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)  # atomic

    def drift(self, live_vmids: set[int]) -> dict:
        """Compare managed VM resources against live Proxmox VMIDs. Read-only."""
        managed = {n: r["vmid"] for n, r in self.load()["resources"].items()
                   if r.get("type") == "vm" and r.get("managed")}
        return {"missing_live": sorted(n for n, v in managed.items() if v not in live_vmids),
                "unmanaged_live": sorted(live_vmids - set(managed.values()))}
