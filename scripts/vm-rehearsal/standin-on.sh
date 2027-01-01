#!/bin/sh
# vm-rehearsal, in the guest: puts the stand-in in tailscaled's place once the login code has been shown. The box's own units, files and
# firewall stay as the bootstrap made them; only Tailscale's two programs, its network card and the certificate authority are ours.
set -eu
DOMAIN=$1
systemctl disable --now tailscaled.service
systemctl mask tailscaled.service   # for good: a mask in /run is gone after the power cut, and the two then fight over one socket
[ -e /usr/bin/tailscale.real ] || mv /usr/bin/tailscale /usr/bin/tailscale.real
printf '#!/bin/sh\n[ "$1" = status ] && exec cat /opt/kbh/status.json\nexit 0\n' > /usr/bin/tailscale
chmod 0755 /usr/bin/tailscale
cat > /etc/systemd/system/kbh-tailscaled.service <<U
[Unit]
Description=vm-rehearsal stand-in for tailscaled (never on a real box)
Before=kb-join.service caddy.service
[Service]
RuntimeDirectory=tailscale
ExecStartPre=/bin/sh -c 'for n in /sys/class/net/*; do if [ "\$\$(cat \$\$n/address)" = 52:54:00:00:00:02 ] && [ "\$\${n##*/}" != tailscale0 ]; then ip link set "\$\${n##*/}" down; ip link set "\$\${n##*/}" name tailscale0; fi; done; ip addr replace 100.101.0.15/24 dev tailscale0; ip link set tailscale0 up; ip route replace 172.16.0.0/12 via 100.101.0.2 dev tailscale0'
ExecStart=/usr/bin/python3 /opt/kbh/standin.py $DOMAIN
[Install]
WantedBy=multi-user.target
U
mkdir -p /etc/systemd/system/kb-ready.service.d
printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/opt/kbh/ca.crt\n' > /etc/systemd/system/kb-ready.service.d/kbh.conf
systemctl daemon-reload
systemctl enable --now kbh-tailscaled.service
pkill -f 'tailscale.real up|tailscale up' || true
