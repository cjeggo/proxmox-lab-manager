#!/bin/sh
# Bakes the base template: everything every manager-built VM needs, so no VM depends on first-boot tricks.
set -eu
# Red Hat blocks guest-exec in the guest agent by default; the manager runs recipes through it (no SSH to guests).
sed -i -E 's/^(BLOCK_RPCS|FILTER_RPC_ARGS|BLACKLIST_RPC)=/#\1=/' /etc/sysconfig/qemu-ga || true
systemctl restart qemu-guest-agent
dnf -y install podman curl
