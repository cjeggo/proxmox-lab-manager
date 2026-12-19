"""Bake the base template (the Packer job, done with the same audited steps as everything else): clone the seed
template onto the home network, configure it over SSH (the only place the manager uses SSH: a throwaway build VM it
just created, never the hypervisor or firewall), prove guest-exec works through the agent, seal it, convert it.

On any failure the build VM is deleted, so a failed bake leaves nothing behind."""
import hashlib
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from . import firewall, guest, provision, vms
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


def _norm_mac(m) -> str:
    return ":".join(f"{int(x, 16):02x}" for x in m.strip().lower().split(":"))


def _lease_ip(ctx, mac, sleep=time.sleep, tries=48) -> str:
    """DHCP address of a fresh build VM from the firewall's lease table (read-only). Used when the image has no guest agent yet."""
    want = _norm_mac(mac)
    for _ in range(tries):
        r = ctx.op.search("/dnsmasq/leases/search")
        for row in (r.get("rows", r) if isinstance(r, dict) else r):
            vals = [str(v).strip() for v in row.values()]
            if any(len(v.split(":")) == 6 and _norm_mac(v) == want for v in vals if re.fullmatch(r"[0-9a-fA-F:]{11,17}", v)):
                ip = next((v for v in vals if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v)), None)
                if ip:
                    return ip
        sleep(5)
    raise RuntimeError(f"no DHCP lease appeared for the build VM ({want})")


def _unpublish(ctx, name) -> bool:
    plan = firewall.plan_unpublish(ctx.op, ctx.state, name)
    oid = provision._auto(firewall.propose_unpublish(ctx.store, plan), "remove the temporary ssh publication")
    firewall.execute_unpublish(oid, plan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check, settle=ctx.settle)
    return False


def bake(ctx, *, name, user, key, seed_script, seal_script, probe="dnf --version >/dev/null && podman --version >/dev/null", agentless=False,
         runner=subprocess.run, sleep=time.sleep) -> dict:
    net = ctx.networks.get("attacker" if agentless else "home")
    if not net:
        raise PreflightError(f"a '{'attacker' if agentless else 'home'}' network is required for baking")
    vmid = vms.next_vmid(ctx.px, ctx.vmid_range)
    plan = vms.plan_clone(ctx.px, ctx.node, template_vmid=ctx.template_vmid, vmid=vmid, name=name, pool=ctx.pool,
                          disk_gb=32, bridge=net["bridge"], vendor=None, start=False)
    oid = provision._auto(vms.propose_clone(ctx.store, plan), f"build VM '{name}'")
    published = False
    try:
        res = vms.execute_clone(oid, plan, ctx.store, ctx.pw, ctx.px, ctx.state, ctx.audit, sleep=sleep)
        vms._wait(ctx.px, ctx.node, ctx.pw.start_vm(ctx.node, vmid))
        if agentless:
            # The stock image has no guest agent, so the manager cannot learn its address from Proxmox. It is on a routed lab
            # network: read its DHCP lease from the firewall, publish SSH to the home LAN for the length of the bake only.
            vm_ip = _lease_ip(ctx, ctx.px.vm_config(ctx.node, vmid)["net0"].split("=")[1].split(",")[0], sleep)
            pplan = firewall.plan_publish(ctx.op, name=name, vmid=vmid, pool=ctx.pool, target_ip=vm_ip, port=22, sources=ctx.publish_sources)
            poid = provision._auto(firewall.propose_publish(ctx.store, pplan), "temporary ssh publication for the bake")
            firewall.execute_publish(poid, pplan, ctx.store, ctx.ow, ctx.op, ctx.state, ctx.audit, ctx.backups, ctx.mgmt_check, settle=ctx.settle)
            published = True
            ip = provision._wan_ip(ctx)
        else:
            ips = []
            for _ in range(6):
                sleep(5)
                if ips := [i for i in (ctx.px.guest_ips(ctx.node, vmid) or []) if "." in i]:
                    break
            if not ips:
                raise RuntimeError("the build VM reported no address through the guest agent")
            ip = ips[0]
        _ssh(user, key, ip, seed_script, runner, sleep=sleep)
        check = guest.run(ctx.pw, ctx.node, vmid, f"echo plm-exec-ok; {probe}", timeout=60, sleep=sleep)
        if check["exitcode"] != 0 or "plm-exec-ok" not in check["out"]:
            raise RuntimeError(f"guest-exec still unavailable after baking: {check}")
        _ssh(user, key, ip, seal_script, runner, sleep=sleep)
        if published:
            published = _unpublish(ctx, name)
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
        if published:
            _unpublish(ctx, name)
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
