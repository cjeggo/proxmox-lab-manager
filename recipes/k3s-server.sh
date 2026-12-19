#!/bin/sh
# k3s server (single-node control plane). Needs TLS_SAN exported by the caller (an address clients will use).
set -eu
: "${TLS_SAN:?}"
# Rocky's cloud kernel lacks the netfilter extensions k3s's pod networking needs (xt_comment etc.): without them pods cannot
# reach the API service and crash-loop. Install them for the RUNNING kernel and load them now and at every boot.
command -v dnf >/dev/null && dnf -y install "kernel-modules-extra-$(uname -r)" >/dev/null || true   # Ubuntu ships these modules already
printf 'br_netfilter\nxt_comment\nxt_conntrack\nxt_MASQUERADE\nxt_mark\nnft_compat\n' > /etc/modules-load.d/k3s.conf
systemctl restart systemd-modules-load
systemctl disable --now firewalld 2>/dev/null || true
systemctl disable --now nm-cloud-setup.service nm-cloud-setup.timer 2>/dev/null || true
curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="server --tls-san ${TLS_SAN}" sh -
# keep the internet window open until the node is Ready and the system pods have pulled their images
for i in $(seq 1 90); do k3s kubectl get nodes 2>/dev/null | grep -q ' Ready' && break; sleep 5; done
k3s kubectl get nodes | grep -q ' Ready'
# the system pods appear a little after the node is Ready; then hold the window until none is still waiting on an image pull
for i in $(seq 1 60); do [ "$(k3s kubectl -n kube-system get pods --no-headers 2>/dev/null | wc -l)" -ge 3 ] && break; sleep 5; done
for i in $(seq 1 90); do
  [ "$(k3s kubectl get pods -A --no-headers 2>/dev/null | grep -vcE ' (Running|Completed) ')" -eq 0 ] && break
  sleep 5
done
# every system pod must be Running or Completed, or the cluster is not usable: fail the build rather than hand it over
[ "$(k3s kubectl get pods -A --no-headers | grep -vcE ' (Running|Completed) ')" -eq 0 ] || { k3s kubectl get pods -A >&2; exit 1; }
