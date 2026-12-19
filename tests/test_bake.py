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


def test_agentless_build_vm_address_comes_from_the_dhcp_lease_table():
    from types import SimpleNamespace as NS
    rows = [{"hwaddr": "aa:bb:cc:dd:ee:ff", "address": "198.51.100.9"}, {"hwaddr": "2:0:a:b:c:d", "address": "198.51.100.77", "hostname": "x"}]
    calls = []
    def search(path):
        calls.append(path); return {"rows": rows if len(calls) > 1 else []}   # the lease appears on the second look
    ctx = NS(op=NS(search=search))
    assert bake._lease_ip(ctx, "02:00:0A:0B:0C:0D", sleep=lambda s: None) == "198.51.100.77"
    with pytest.raises(RuntimeError, match="no DHCP lease"):
        bake._lease_ip(ctx, "02:00:00:00:00:99", sleep=lambda s: None, tries=2)
