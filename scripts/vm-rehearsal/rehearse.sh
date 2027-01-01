#!/usr/bin/env bash
# The setup's rehearsal WITH a network: an emulated arm64 machine (Cortex-A53, 4 cores, 1 GB, no clock battery, as the Pi 3 B+) boots
# Ubuntu 24.04 with the release's own user-data, downloads and installs everything, and stops at the Tailscale login code, which nobody
# scans. Then a stand-in takes tailscaled's place (standin.py), and the steps behind the login run on the real units.
# scripts/vm-acceptance.sh is the other half: no network, a cut-off first boot.
#   rehearse.sh prepare <commit> <dir>   here: the user-data, the source tarball and the seed's files, from the local repository
#   rehearse.sh up <dir>                 on a host with docker: starts the container `kbreh` and the machine
#   rehearse.sh g '<command>'            one command as root in the guest (the agent of guest-boothook.sh)
#   rehearse.sh screen                   the text on the box's screen (tty1)
#   rehearse.sh snap|back <name>         save or restore the whole machine; rehearse.sh down: remove it all
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DOMAIN=${KB_REHEARSAL_DOMAIN:-keybox.tail09a879.ts.net}   # the release's own name; nothing of this machine ever joins a tailnet
IMAGE=noble-server-cloudimg-arm64.img
IMAGE_BASE=https://cloud-images.ubuntu.com/noble/current
NAME=kbreh

prepare() {
  local commit=$1 dir=$2 h n top
  [[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "rehearse: a 40-hex commit" >&2; exit 2; }
  rm -rf "$dir/src"; mkdir -p "$dir/src" "$dir/seed"
  top=$(git -C "$HERE" rev-parse --show-toplevel)   # git archive takes only the folder it runs in
  git -C "$top" archive --format=tar.gz --prefix="key-box-$commit/" "$commit" > "$dir/src.tar.gz"
  tar xzf "$dir/src.tar.gz" -C "$dir/src" --strip-components=1
  read -r h n < <(node "$HERE/../release-hash-tree.ts" "$dir/src")
  [ "$n" -gt 100 ] || { echo "rehearse: the source archive holds $n files" >&2; exit 1; }
  echo "$commit" > "$dir/commit"; echo "$h" > "$dir/hash"; echo "$DOMAIN" > "$dir/domain"
  (cd "$top" && node scripts/render-user-data.ts "$commit" --out "$dir/seed/user-data" KB_REPO=SynidSweet/key-box "KB_DOMAIN=$DOMAIN" \
    "KB_COMMIT=$commit" "KB_RELEASE=$h" "KB_TIME_FLOOR=$(git show -s --format=%ct "$commit")")
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$dir/ca.key" -out "$dir/seed/ca.crt" -days 3650 -subj "/CN=key box rehearsal CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
  local name
  for name in box:"$DOMAIN" codeload:codeload.github.com; do
    openssl req -newkey rsa:2048 -nodes -keyout "$dir/${name%%:*}.key" -out "$dir/r.csr" -subj "/CN=${name#*:}" 2>/dev/null
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "${name#*:}" > "$dir/r.ext"
    openssl x509 -req -in "$dir/r.csr" -CA "$dir/seed/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 800 -extfile "$dir/r.ext" -out "$dir/${name%%:*}.crt" 2>/dev/null
  done
  cp "$dir/box.crt" "$dir/box.key" "$HERE/agent.py" "$HERE/standin.py" "$HERE/standin-on.sh" "$dir/seed/"
  : > "$dir/seed/local-source"
  cp "$HERE/guest-boothook.sh" "$dir/seed/vendor-data"
  printf 'instance-id: kb-vm-rehearsal\nlocal-hostname: keybox-vm\n' > "$dir/seed/meta-data"
  cp "$HERE/inside.sh" "$HERE/codeload.mjs" "$HERE/guest.py" "$dir/"
  echo "prepared $commit: content hash $h, $n files"
}

fetch_image() {
  local cache=$HOME/.cache/key-box-vm want
  mkdir -p "$cache"
  want=$(curl --proto '=https' -fsSL "$IMAGE_BASE/SHA256SUMS" | grep -E " \*?$IMAGE\$" | cut -c1-64)
  [[ $want =~ ^[0-9a-f]{64}$ ]] || { echo "rehearse: no SHA256SUMS line for $IMAGE" >&2; exit 2; }
  if [ ! -f "$cache/$IMAGE" ] || [ "$(sha256sum < "$cache/$IMAGE" | cut -c1-64)" != "$want" ]; then
    curl --proto '=https' -fsSLo "$cache/$IMAGE.part" "$IMAGE_BASE/$IMAGE" && mv "$cache/$IMAGE.part" "$cache/$IMAGE"
    [ "$(sha256sum < "$cache/$IMAGE" | cut -c1-64)" = "$want" ] || { echo "rehearse: the image does not match SHA256SUMS" >&2; exit 2; }
  fi
  echo "image $IMAGE sha256 $want"
}

case "${1:-}" in
  prepare) prepare "$2" "$(mkdir -p "$3" && readlink -f "$3")" ;;
  up)
    dir=$(readlink -f "$2"); fetch_image
    docker run -d --name "$NAME" -p 127.0.0.1:9443:9443 -p 127.0.0.1:8443:8443 --cpus=6 --memory=3g --memory-swap=3g -v "$dir:/in:ro" -v "$HOME/.cache/key-box-vm/$IMAGE:/img/base.img:ro" \
      node:24-trixie bash /in/inside.sh >/dev/null   # trixie for its QEMU 10: under bookworm's 7.2 one start of Node in four crashes in the guest
    echo "container $NAME started; its log: docker logs $NAME" ;;
  g) docker exec "$NAME" python3 /in/guest.py "$2" ;;
  screen) docker exec "$NAME" python3 /in/guest.py 'fold -w "$(stty -F /dev/tty1 size | cut -d" " -f2)" /dev/vcs1 | sed "s/ *$//" | grep -v "^$"' ;;
  snap) docker exec "$NAME" sh -c "echo 'savevm $2' | socat -t${KBH_WAIT:-40} - UNIX-CONNECT:/work/mon" | tail -1 ;;
  back) docker exec "$NAME" sh -c "echo 'loadvm $2' | socat -t${KBH_WAIT:-40} - UNIX-CONNECT:/work/mon" | tail -1 ;;
  down) docker rm -f "$NAME" ;;
  *) sed -n '2,14p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
