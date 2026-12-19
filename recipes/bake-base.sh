#!/bin/sh
# Bakes the base template: everything every manager-built VM needs, so no VM depends on first-boot tricks.
set -eu
# Red Hat blocks guest-exec in the guest agent by default; the manager runs recipes through it (no SSH to guests).
sed -i -E 's/^(BLOCK_RPCS|FILTER_RPC_ARGS|BLACKLIST_RPC)=/#\1=/' /etc/sysconfig/qemu-ga || true
# ...and runs commands in a confined SELinux domain that cannot execute dnf/rpm/podman. Make ONLY that domain permissive
# (the rest of the guest stays enforcing); the bake refuses to finish unless dnf and podman then work through the agent.
dnf -y install podman curl policycoreutils-python-utils
semanage permissive -a virt_qemu_ga_t
systemctl restart qemu-guest-agent
