#!/usr/bin/env bash
# vm-rehearsal, inside the container: qemu and the codeload stand-in. Started by rehearse.sh up.
set -euo pipefail
apt-get update -qq && apt-get install -y -qq --no-install-recommends qemu-system-arm qemu-efi-aarch64 qemu-utils mtools dosfstools socat ipxe-qemu >/dev/null
mkdir -p /work && cd /work
FLOOR=$(sed -n 's/^ *KB_TIME_FLOOR=\([0-9][0-9]*\)$/\1/p' /in/seed/user-data)
RTC=$(date -u -d "@$((FLOOR - 63072000))" +%Y-%m-%dT%H:%M:%S)   # two years before the floor: the Pi has no clock battery
truncate -s 16M seed.img && mkfs.vfat -n CIDATA seed.img >/dev/null && mcopy -i seed.img /in/seed/* ::
qemu-img create -q -f qcow2 -b /img/base.img -F qcow2 disk.qcow2 16G
node /in/codeload.mjs "$(cat /in/commit)" /in/src.tar.gz /in/codeload.crt /in/codeload.key &
echo "qemu starts, clock $RTC"
# The second network card is the guest's `tailscale0` once the stand-in runs; the box's ports are reached through it only.
exec qemu-system-aarch64 -M virt,gic-version=3 -cpu cortex-a53 -smp 4 -m 1024 -accel tcg,thread=multi -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
  -rtc "base=$RTC" -display none -serial file:/work/console.log -monitor unix:/work/mon,server,nowait -device virtio-gpu-pci \
  -drive file=disk.qcow2,if=virtio,format=qcow2 -drive file=seed.img,if=virtio,format=raw,readonly=on \
  -netdev user,id=lan -device virtio-net-pci,netdev=lan,mac=52:54:00:00:00:01,romfile= \
  -netdev user,id=ts,net=100.101.0.0/24,restrict=on,hostfwd=tcp:127.0.0.1:9443-100.101.0.15:443,hostfwd=tcp:127.0.0.1:8443-100.101.0.15:8443 \
  -device virtio-net-pci,netdev=ts,mac=52:54:00:00:00:02,romfile= \
  -device virtio-serial-pci -chardev socket,path=/work/agent.sock,server=on,wait=off,id=kbh -device virtserialport,chardev=kbh,name=kbh
