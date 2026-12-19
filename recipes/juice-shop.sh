#!/bin/sh
# OWASP Juice Shop (deliberately vulnerable) via rootless-free podman + a systemd quadlet. Needs outbound 80/443 once.
set -eu
if command -v dnf >/dev/null; then dnf -y install podman curl
else apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman curl; fi
mkdir -p /etc/containers/systemd
cat > /etc/containers/systemd/juice-shop.container <<'UNIT'
[Unit]
Description=OWASP Juice Shop
After=network-online.target
Wants=network-online.target

[Container]
Image=docker.io/bkimminich/juice-shop:latest
PublishPort=3000:3000

[Service]
Restart=always
TimeoutStartSec=600

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl start juice-shop.service
if systemctl is-active --quiet firewalld; then firewall-cmd --permanent --add-port=3000/tcp && firewall-cmd --reload; fi
