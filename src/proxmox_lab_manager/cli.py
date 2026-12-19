"""Local human-approval CLI: `plm pending`, `plm show <op>`, `plm approve <op>`."""
import getpass
import json
import sys

from . import runtime


def main(argv=None):
    a = argv if argv is not None else sys.argv[1:]
    s = runtime.approvals()
    if a[:1] == ["pending"]:
        for o in s.pending():
            print(o["op_id"], o["action"], o["plan_hash"][:12])
    elif a[:1] == ["show"] and len(a) == 2:
        print(json.dumps(json.loads(s._p(a[1]).read_text()), indent=2))
    elif a[:1] == ["approve"] and len(a) == 2:
        op = json.loads(s._p(a[1]).read_text())
        print(json.dumps(op["plan"], indent=2), f"\naction={op['action']} hash={op['plan_hash']}")
        if input("Type the first 8 chars of the hash to approve: ").strip() != op["plan_hash"][:8]:
            sys.exit("not approved")
        s.approve(a[1], getpass.getuser())
        print("approved")
    else:
        sys.exit("usage: plm pending | show <op> | approve <op>")


if __name__ == "__main__":
    main()
