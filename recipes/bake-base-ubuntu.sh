#!/bin/sh
# Bakes the Ubuntu base template: everything every manager-built VM needs, so no VM depends on first-boot tricks.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq qemu-guest-agent podman curl ca-certificates
# netfilter extension modules (k3s and other CNI plugins need them); the virtual kernel may not ship them, so best effort
apt-get install -y -qq "linux-modules-extra-$(uname -r)" || true
# the manager runs recipes through the guest agent (no SSH to guests): make sure guest-exec is not filtered
sed -i -E 's/^(BLOCKRPC|BLOCK_RPCS|FILTER_RPC_ARGS|BLACKLIST_RPC)=/#\1=/' /etc/default/qemu-guest-agent /etc/sysconfig/qemu-ga 2>/dev/null || true
systemctl enable --now qemu-guest-agent
systemctl restart qemu-guest-agent
