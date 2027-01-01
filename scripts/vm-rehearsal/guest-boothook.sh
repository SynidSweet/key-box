#cloud-boothook
#!/bin/sh
# vm-rehearsal: what only the virtual machine has, set up before the bootstrap's runcmd at every boot. The candidate's user-data is not
# touched. It gives the guest the two raspi boot files the hardening edits, trust in the rehearsal's own certificate authority, the
# local stand-in for codeload.github.com (a commit that is not published yet), and a root agent on a virtio port for the driver.
# It opens no login and no listener: the box's own "no login" rule is checked beside it.
mkdir -p /run/kbh /opt/kbh /boot/firmware
mount -o ro LABEL=CIDATA /run/kbh 2>/dev/null || true
[ -e /boot/firmware/config.txt ] || printf '[all]\narm_64bit=1\n[cm4]\ndtoverlay=dwc2,dr_mode=host\n' > /boot/firmware/config.txt
[ -e /boot/firmware/cmdline.txt ] || printf 'console=serial0,115200 console=tty1 root=LABEL=writable rootfstype=ext4\n' > /boot/firmware/cmdline.txt
cp /run/kbh/standin-on.sh /run/kbh/agent.py /run/kbh/standin.py /run/kbh/ca.crt /run/kbh/box.crt /run/kbh/box.key /opt/kbh/ 2>/dev/null
if [ ! -e /usr/local/share/ca-certificates/kbh.crt ]; then
  cp /opt/kbh/ca.crt /usr/local/share/ca-certificates/kbh.crt
  update-ca-certificates >/dev/null 2>&1
fi
if [ -e /run/kbh/local-source ] && ! grep -q codeload /etc/hosts; then printf '10.0.2.2 codeload.github.com\n' >> /etc/hosts; fi
cat > /run/systemd/system/kbh-agent.service <<'U'
[Unit]
Description=vm-rehearsal agent (never on a real box)
DefaultDependencies=no
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/bin/python3 /opt/kbh/agent.py
Restart=always
RestartSec=1
U
systemctl daemon-reload
systemctl start --no-block kbh-agent.service
