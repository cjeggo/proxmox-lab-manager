"""Run a shell script inside a managed VM through the QEMU guest agent (no SSH). Only for VMs the policy says the
manager owns; the caller has already authorised the VM."""
import time

from .storage import ProxmoxWriter


def run(writer: ProxmoxWriter, node: str, vmid: int, script: str, timeout=900, sleep=time.sleep, clock=time.monotonic) -> dict:
    """Execute `script` with /bin/sh as root in the guest. Returns exit code and output; raises on timeout."""
    # the guest agent starts commands with a near-empty environment: give scripts a normal PATH and HOME
    script = "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root\n" + script
    pid = writer.agent_exec(node, vmid, ["/bin/sh", "-s"], stdin=script)
    deadline = clock() + timeout
    while clock() < deadline:
        st = writer.agent_exec_status(node, vmid, pid)
        if st.get("exited"):
            return {"exitcode": st.get("exitcode", -1), "out": (st.get("out-data") or "")[-4000:],
                    "err": (st.get("err-data") or "")[-2000:]}
        sleep(3)
    raise TimeoutError(f"guest command on VM {vmid} still running after {timeout}s")
