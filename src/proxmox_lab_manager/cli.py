"""Local human-approval CLI: `plm pending`, `plm show <op>`, `plm approve <op>`."""
import getpass
import json
import sys

from . import config, runtime, storage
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
    else:
        sys.exit("usage: plm pending | show <op> | approve <op> [--confirm <hash8>] | plan-storage <serial> <name> | execute-storage <op> | plan-content <storage> <csv|none> | execute-content <op>")


if __name__ == "__main__":
    main()
