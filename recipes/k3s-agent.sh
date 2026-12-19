#!/bin/sh
# k3s agent joining a server. Needs K3S_URL and K3S_TOKEN exported by the caller.
set -eu
: "${K3S_URL:?}" "${K3S_TOKEN:?}"
# Rocky's cloud kernel lacks the netfilter extensions k3s's pod networking needs (xt_comment etc.): without them pods cannot
# reach the API service and crash-loop. Install them for the RUNNING kernel and load them now and at every boot.
command -v dnf >/dev/null && dnf -y install "kernel-modules-extra-$(uname -r)" >/dev/null || true   # Ubuntu ships these modules already
printf 'br_netfilter\nxt_comment\nxt_conntrack\nxt_MASQUERADE\nxt_mark\nnft_compat\n' > /etc/modules-load.d/k3s.conf
systemctl restart systemd-modules-load
systemctl disable --now firewalld 2>/dev/null || true
systemctl disable --now nm-cloud-setup.service nm-cloud-setup.timer 2>/dev/null || true
curl -sfL https://get.k3s.io | K3S_URL="$K3S_URL" K3S_TOKEN="$K3S_TOKEN" sh -s - agent
for i in $(seq 1 60); do systemctl is-active --quiet k3s-agent && break; sleep 5; done
systemctl is-active --quiet k3s-agent
# the agent's first pods need the pause image: keep the window open until it has been pulled
for i in $(seq 1 60); do k3s crictl images 2>/dev/null | grep -q pause && break; sleep 5; done
