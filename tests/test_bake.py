import subprocess

import pytest

from proxmox_lab_manager import bake, guest, provision, vms


class R:  # fake subprocess result
    def __init__(self, rc, out="", err=""): self.returncode, self.stdout, self.stderr = rc, out, err


def test_ssh_retries_connection_failures_but_not_script_failures():
    seen = []
    def runner(cmd, **k):
        seen.append(k["input"]); return R(255, err="refused") if len(seen) < 3 else R(0, "done")
    assert bake._ssh("u", "k", "1.2.3.4", "echo", runner, sleep=lambda s: None) == "done" and len(seen) == 3
    with pytest.raises(RuntimeError, match="exit 3"):
        bake._ssh("u", "k", "1.2.3.4", "x", lambda *a, **k: R(3, err="boom"), sleep=lambda s: None)
    with pytest.raises(RuntimeError, match="could not ssh"):
        bake._ssh("u", "k", "1.2.3.4", "x", lambda *a, **k: R(255, err="nope"), tries=2, sleep=lambda s: None)


def test_ssh_command_never_trusts_a_stored_host_key_and_uses_key_auth():
    cmds = []
    bake._ssh("rocky", "/k", "9.9.9.9", "s", lambda cmd, **k: cmds.append(cmd) or R(0), sleep=lambda s: None)
    c = cmds[0]
    assert "BatchMode=yes" in c and "UserKnownHostsFile=/dev/null" in c and c[-2:] == ["rocky@9.9.9.9", "sudo sh -s"]
