"""Local human-approval CLI: `plm pending`, `plm show <op>`, `plm approve <op>`."""
import getpass
import json
import sys

from pathlib import Path

from . import config, firewall, runtime, storage, vms
from .opnsense import OPNsenseClient
from .proxmox import ProxmoxClient


def node_name(px: ProxmoxClient) -> str:
    """`proxmox.node` from config, else the cluster's only node."""
    configured = runtime.raw_config().get("proxmox", {}).get("node")
    if configured:
        return configured
    nodes = px.nodes()
    if len(nodes) != 1:
        sys.exit("multiple nodes: set proxmox.node in config")
    return nodes[0]["node"]


def _show(op, plan):
    print(json.dumps({k: op[k] for k in ("op_id", "status", "reason", "plan_hash")}, indent=2))
    print(json.dumps({k: v for k, v in plan.items() if k != "sshkey"} | ({"sshkey": plan["sshkey"].split()[0] + " ..."} if "sshkey" in plan else {}), indent=2))


def main(argv=None):
    a = argv if argv is not None else sys.argv[1:]
    s = runtime.approvals()
    if a[:1] == ["pending"]:
        for o in s.pending():
            print(o["op_id"], o["action"], o["plan_hash"][:12])
    elif a[:1] == ["show"] and len(a) == 2:
        print(json.dumps(json.loads(s._p(a[1]).read_text()), indent=2))
    elif a[:1] == ["approve"] and len(a) in (2, 4):
        # `approve <op>` prompts interactively; `approve <op> --confirm <hash8>` is for when the human
        # has reviewed the plan elsewhere (e.g. in chat) and the hash prefix is relayed verbatim.
        op = json.loads(s._p(a[1]).read_text())
        print(json.dumps(op["plan"], indent=2), f"\naction={op['action']} hash={op['plan_hash']}")
        typed = a[3] if len(a) == 4 and a[2] == "--confirm" else input("Type the first 8 chars of the hash to approve: ").strip()
        if typed != op["plan_hash"][:8]:
            sys.exit("not approved")
        s.approve(a[1], getpass.getuser())
        print("approved")
    elif a[:1] == ["plan-storage"] and len(a) == 3:  # plm plan-storage <disk-serial> <storage-id>
        cfg = config.load()
        px = ProxmoxClient(cfg.proxmox)
        plan = storage.build_plan(px, node_name(px), a[1], a[2])
        op = storage.propose(s, plan)
        print(json.dumps({k: op[k] for k in ("op_id", "status", "reason", "plan_hash")}, indent=2))
        print(json.dumps(plan, indent=2))
    elif a[:1] == ["execute-storage"] and len(a) == 2:  # runs only an approved op, exact plan, once
        op = json.loads(s._p(a[1]).read_text())
        cfg = config.load()
        st = storage.execute(a[1], op["plan"], s, storage.ProxmoxWriter(config.load_provisioning()),
                             ProxmoxClient(cfg.proxmox), runtime.state(), runtime.audit())
        print("storage active:", st["storage"], st["total"])
    elif a[:1] == ["plan-content"] and len(a) == 3:  # plm plan-content <storage> <csv|none>
        px = ProxmoxClient(config.load().proxmox)
        content = [] if a[2] == "none" else a[2].split(",")
        plan = storage.build_content_plan(px, node_name(px), a[1], content)
        op = storage.propose_content(s, plan)
        print(json.dumps({k: op[k] for k in ("op_id", "status", "reason", "plan_hash")}, indent=2))
        print(json.dumps(plan, indent=2))
    elif a[:1] == ["execute-content"] and len(a) == 2:
        op = json.loads(s._p(a[1]).read_text())
        px = ProxmoxClient(config.load().proxmox)
        st = storage.execute_content(a[1], op["plan"], s, storage.ProxmoxWriter(config.load_provisioning()),
                                     px, runtime.audit())
        print("content now:", st.get("content"))
    elif a[:1] == ["plan-image"] and len(a) == 5:  # plm plan-image <storage> <url> <filename> <sha256>
        px = ProxmoxClient(config.load().proxmox)
        plan = vms.plan_image(px, node_name(px), *a[1:])
        _show(vms.propose_image(s, plan), plan)
    elif a[:1] == ["plan-template"] and len(a) in (4, 5):  # plm plan-template <name> <image-volid> <bridge> [ciuser]
        px = ProxmoxClient(config.load().proxmox)
        d, pol = runtime.raw_config()["vm_defaults"], runtime.approvals().policy
        plan = vms.plan_template(px, node_name(px), vmid=vms.next_vmid(px, pol.managed_vmid_range), name=a[1],
                                 image_volid=a[2], bridge=a[3], ciuser=a[4] if len(a) == 5 else d["ciuser"], pool=pol.pool,
                                 disk_storage=d["disk_storage"], sshkey=Path(d["ssh_public_key_file"]).expanduser().read_text())
        _show(vms.propose_template(s, plan), plan)
    elif a[:1] == ["plan-clone"] and len(a) in (3, 4):  # plm plan-clone <template-vmid> <name> [disk_gb]
        px = ProxmoxClient(config.load().proxmox)
        pol = runtime.approvals().policy
        plan = vms.plan_clone(px, node_name(px), template_vmid=int(a[1]), vmid=vms.next_vmid(px, pol.managed_vmid_range),
                              name=a[2], pool=pol.pool, disk_gb=int(a[3]) if len(a) == 4 else vms.PROFILES["small-linux"][2], capacity=pol.capacity)
        _show(vms.propose_clone(s, plan), plan)
    elif a[:1] == ["plan-delete"] and len(a) == 2:  # plm plan-delete <vmid>
        px = ProxmoxClient(config.load().proxmox)
        plan = vms.plan_delete(px, node_name(px), int(a[1]))
        _show(vms.propose_delete(s, plan), plan)
    elif a[:1] == ["plan-alias"] and len(a) in (4, 5):  # plm plan-alias <name> <host|network|port> <content,csv> [description]
        plan = firewall.plan_alias(OPNsenseClient(config.load().opnsense), a[1], a[2], a[3], a[4] if len(a) == 5 else a[1])
        _show(firewall.propose_alias(s, plan), plan)
    elif a[:1] == ["plan-rule"] and len(a) >= 2:  # plm plan-rule interface=opt1 action=block protocol=TCP source=any destination=any port=22 description=text [enabled=0]
        kv = dict(x.split("=", 1) for x in a[1:])
        plan = firewall.plan_rule(OPNsenseClient(config.load().opnsense), interface=kv["interface"], action=kv["action"],
                                  protocol=kv.get("protocol", "any"), source=kv.get("source", "any"), destination=kv.get("destination", "any"),
                                  destination_port=kv.get("port", ""), description=kv["description"], enabled=kv.get("enabled", "1") == "1")
        _show(firewall.propose_rule(s, plan), plan)
    elif a[:1] == ["plan-delete-rule"] and len(a) == 2:
        plan = firewall.plan_delete_rule(OPNsenseClient(config.load().opnsense), runtime.state(), a[1])
        _show(firewall.propose_delete_rule(s, plan), plan)
    elif a[:1] == ["up"] and len(a) >= 2:  # plm up <name> [recipe=juice-shop] [network=targets] [publish=3000] [disk=32]
        from . import provision
        kv = dict(x.split("=", 1) for x in a[2:])
        print(json.dumps(provision.stand_up(provision.build_ctx(), name=a[1], recipe=kv.get("recipe"), network=kv.get("network"),
              publish=int(kv["publish"]) if "publish" in kv else None, profile=kv.get("profile"), disk_gb=int(kv["disk"]) if "disk" in kv else None), indent=2))
    elif a[:1] == ["power"] and len(a) == 3 and a[2] in ("start", "shutdown"):  # plm power <vmid> start|shutdown
        px = ProxmoxClient(config.load().proxmox)
        plan = vms.plan_power(px, node_name(px), int(a[1]), a[2])
        _show(vms.propose_power(s, plan), plan)
    elif a[:1] == ["bake"]:  # plm bake [os=rocky|ubuntu] [name=..] [seed=..]   (a deliberate act: rebuilds a golden image)
        from . import bake, provision
        kv = dict(x.split("=", 1) for x in a[1:])
        os_ = kv.get("os", "rocky")
        spec = {"rocky": ("rocky10-base-tpl", "rocky10-cloudinit-tpl", "rocky", "bake-base.sh", "dnf --version >/dev/null && podman --version >/dev/null"),
                "ubuntu": ("ubuntu-base-tpl", "ubuntu-cloudinit-tpl", "ubuntu", "bake-base-ubuntu.sh", "apt-get --version >/dev/null && podman --version >/dev/null")}.get(os_)
        if not spec:
            sys.exit(f"os must be one of: rocky, ubuntu")
        d = runtime.raw_config()["vm_defaults"]; ctx = provision.build_ctx(kv.get("seed", spec[1]))
        rd = Path(provision.RECIPES_DIR)
        print(json.dumps(bake.bake(ctx, name=kv.get("name", spec[0]), user=spec[2],
              key=str(Path(d["ssh_public_key_file"]).expanduser().with_suffix("")), seed_script=(rd / spec[3]).read_text(),
              seal_script=(rd / "bake-seal.sh").read_text(), probe=spec[4], agentless=(os_ == "ubuntu"))))
    elif a[:1] == ["state-recover"]:  # plm state-recover  (restore the newest valid backup of a corrupt state file)
        print("restored from", runtime.state().recover())
    elif a[:1] == ["verify"]:  # plm verify  (exit 1 if any check fails)
        from . import provision, verify
        res = verify.run(provision.build_ctx())
        for r in res:
            print(("PASS " if r["ok"] else "FAIL ") + r["check"] + (f"  [{r['detail']}]" if r["detail"] and not r["ok"] else ""))
        sys.exit(0 if all(r["ok"] for r in res) else 1)
    elif a[:1] == ["allow"] and len(a) == 4:  # plm allow <from-network> <vm-name> <port>
        from . import provision
        print(json.dumps(provision.allow_access(provision.build_ctx(), source_network=a[1], target=a[2], port=a[3])))
    elif a[:1] == ["unallow"] and len(a) == 4:
        from . import provision
        print(json.dumps(provision.remove_access(provision.build_ctx(), source_network=a[1], target=a[2], port=a[3])))
    elif a[:1] == ["down"] and len(a) == 2:  # plm down <name>
        from . import provision
        print(json.dumps(provision.tear_down(provision.build_ctx(), a[1]), indent=2))
    elif a[:1] == ["rollback"] and len(a) in (2, 3):  # plm rollback <name> [snapshot]
        from . import provision
        print(json.dumps(provision.rollback(provision.build_ctx(), a[1], *a[2:]), indent=2))
    elif a[:1] == ["execute"] and len(a) == 2:  # runs an approved op, dispatching on its action
        op = json.loads(s._p(a[1]).read_text())
        px = ProxmoxClient(config.load().proxmox)
        w = storage.ProxmoxWriter(config.load_provisioning())
        act, plan = op["action"], op["plan"]
        if act == "download_image":
            print("image:", vms.execute_image(a[1], plan, s, w, px, runtime.audit(), runtime.state()))
        elif act == "build_template":
            vms.execute_template(a[1], plan, s, w, px, runtime.state(), runtime.audit()); print("template ready:", plan["vmid"])
        elif act in ("create_firewall_alias", "create_firewall_rule", "delete_firewall_rule"):
            cfg = config.load(); ow = firewall.OPNsenseWriter(cfg.opnsense); oc = OPNsenseClient(cfg.opnsense)
            mgmt = lambda: bool(px.version()) and bool(oc.system_status())  # both control planes still answer
            args = (a[1], plan, s, ow, oc, runtime.state(), runtime.audit(), runtime.DATA / "backups")
            if act == "create_firewall_alias":
                print("alias uuid:", firewall.execute_alias(*args))
            elif act == "create_firewall_rule":
                print(json.dumps(firewall.execute_rule(*args, mgmt)))
            else:
                firewall.execute_delete_rule(*args, mgmt); print("rule removed")
        elif act in ("start_vm", "shutdown_vm"):
            print(json.dumps(vms.execute_power(a[1], plan, s, w, px, runtime.audit())))
        elif act == "delete_vm":
            vms.execute_delete(a[1], plan, s, w, px, runtime.state(), runtime.audit()); print("deleted:", plan["vmid"])
        elif act == "clone_template":
            print(json.dumps(vms.execute_clone(a[1], plan, s, w, px, runtime.state(), runtime.audit())))
        else:
            sys.exit(f"no executor for {act}")
    else:
        sys.exit("usage: plm pending | show <op> | approve <op> [--confirm <hash8>] | plan-storage <serial> <name> | execute-storage <op> | plan-content <storage> <csv|none> | execute-content <op> | plan-image|plan-template|plan-clone ... | plan-delete <vmid> | plan-alias|plan-rule|plan-delete-rule ... | execute <op> | up <name> [recipe=..] [network=..] [publish=..] | down <name> | rollback <name> [snapshot]")


if __name__ == "__main__":
    main()
