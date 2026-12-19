"""Bake the base template (the Packer job, done with the same audited steps as everything else): clone the seed
template onto the home network, configure it over SSH (the only place the manager uses SSH: a throwaway build VM it
just created, never the hypervisor or firewall), prove guest-exec works through the agent, seal it, convert it.

On any failure the build VM is deleted, so a failed bake leaves nothing behind."""
import hashlib
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from . import guest, provision, vms
from .storage import PreflightError

SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]  # throwaway VM: fresh host key every time


def _ssh(user, key, ip, script, runner=subprocess.run, tries=36, sleep=time.sleep) -> str:
    cmd = SSH + ["-i", key, f"{user}@{ip}", "sudo sh -s"]
    for _ in range(tries):  # sshd comes up while cloud-init is still finishing
        r = runner(cmd, input=script, capture_output=True, text=True, timeout=1500)
        if r.returncode != 255:  # 255 = ssh itself failed to connect; anything else is the script's own result
            if r.returncode:
                raise RuntimeError(f"bake script failed (exit {r.returncode}): {(r.stderr or r.stdout)[-500:]}")
            return r.stdout
        sleep(5)
    raise RuntimeError(f"could not ssh to the build VM: {r.stderr.strip()[-200:]}")


def bake(ctx, *, name, user, key, seed_script, seal_script, runner=subprocess.run, sleep=time.sleep) -> dict:
    net = ctx.networks.get("home")
    if not net:
        raise PreflightError("a 'home' network (DHCP, reachable from this machine) is required for baking")
    vmid = vms.next_vmid(ctx.px, ctx.vmid_range)
    plan = vms.plan_clone(ctx.px, ctx.node, template_vmid=ctx.template_vmid, vmid=vmid, name=name, pool=ctx.pool,
                          disk_gb=32, bridge=net["bridge"], vendor=None)
    oid = provision._auto(vms.propose_clone(ctx.store, plan), f"build VM '{name}'")
    try:
        res = vms.execute_clone(oid, plan, ctx.store, ctx.pw, ctx.px, ctx.state, ctx.audit, sleep=sleep)
        ip = next(i for i in res["ips"] if "." in i)
        _ssh(user, key, ip, seed_script, runner, sleep=sleep)
        probe = guest.run(ctx.pw, ctx.node, vmid, "echo plm-exec-ok; dnf --version >/dev/null && podman --version >/dev/null", timeout=60, sleep=sleep)
        if probe["exitcode"] != 0 or "plm-exec-ok" not in probe["out"]:
            raise RuntimeError(f"guest-exec still unavailable after baking: {probe}")
        _ssh(user, key, ip, seal_script, runner, sleep=sleep)
        for _ in range(60):
            if ctx.px.vm_status(ctx.node, vmid)["status"] == "stopped":
                break
            sleep(3)
        else:
            raise RuntimeError("build VM did not power off after sealing")
        top = ctx.store.propose("build_template", {"vmid": vmid, "pool": ctx.pool, "bridges": [net["bridge"]], "storage": plan["storage"],
                                "vcpus": plan["cores"], "memory_gb": plan["memory_mb"] // 1024, "disk_gb": plan["disk_gb"]},
                                {"op": "convert_to_template", "vmid": vmid, "name": name})
        provision._auto(top, "convert to template")
        ctx.store.authorize_execution(top["op_id"], {"op": "convert_to_template", "vmid": vmid, "name": name})
        vms._wait(ctx.px, ctx.node, ctx.pw.convert_to_template(ctx.node, vmid))
    except Exception as e:
        ctx.audit.record(event="bake_failed", vmid=vmid, error=str(e)[:300])
        try:
            if ctx.px.vm_status(ctx.node, vmid)["status"] == "running":
                vms._wait(ctx.px, ctx.node, ctx.pw.stop_vm(ctx.node, vmid))
            vms._wait(ctx.px, ctx.node, ctx.pw.delete_vm(ctx.node, vmid))
        except Exception as e2:  # noqa: BLE001
            ctx.audit.record(event="bake_cleanup_failed", vmid=vmid, error=str(e2)[:200])
        s = ctx.state.load(); s["resources"].pop(name, None); ctx.state.save(s)
        raise
    s = ctx.state.load()
    s["resources"][name] = {"type": "template", "provider": "proxmox", "vmid": vmid, "managed": True, "seed_template": ctx.template_vmid,
                            "baked": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            "scripts_sha256": hashlib.sha256((seed_script + seal_script).encode()).hexdigest()}
    ctx.state.save(s)
    ctx.audit.record(event="executed", action="bake_template", vmid=vmid, name=name)
    return {"template": name, "vmid": vmid}
