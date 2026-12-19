#!/bin/sh
# Final step of the bake: make the image generic again so every clone is a fresh instance, then power off.
set -eu
cloud-init clean --logs --seed
truncate -s0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /etc/ssh/ssh_host_*
sync
nohup sh -c 'sleep 2; poweroff' >/dev/null 2>&1 &
