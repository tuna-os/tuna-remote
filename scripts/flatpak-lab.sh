#!/usr/bin/env bash
# A support session between two installed Flatpaks, each on its own headless GNOME desktop.
#
# Two containers, because two copies of one app on a single session bus are one program.
# Each has its own systemd, session bus, PipeWire and GNOME Shell. Nothing touches the
# desktop of the host. Needs podman and the internet: Flathub for the GNOME runtime, and
# the public iroh relays, which live mode uses.
# Usage: scripts/flatpak-lab.sh <bundle.flatpak>   (logs and pictures: target/flatpak-lab)
set -euo pipefail

bundle=$(realpath "${1:?usage: $0 <bundle.flatpak>}")
cd "$(dirname "$0")/.."
app=org.tunaos.Remote
base=localhost/tuna-remote-gnome-lab
image=localhost/tuna-remote-flatpak-lab
name=tuna-remote-flatpak-lab-$$
target=$PWD/target/gnome-lab
out=$PWD/target/flatpak-lab
cargo_home=${CARGO_HOME:-$HOME/.cargo}
toolchain=$(rustc --print sysroot)
port=4433
mkdir -p "$target" "$out/helper" "$out/sharer"

podman build --tag "$base" scripts/gnome-lab
podman build --tag "$image" --file scripts/gnome-lab/Containerfile.flatpak scripts/gnome-lab
podman run --rm --security-opt label=disable \
  --volume "$PWD:/src:ro" --volume "$target:/target" \
  --volume "$cargo_home:/cargo" --volume "$toolchain:/rust:ro" \
  --env CARGO_HOME=/cargo --env CARGO_TARGET_DIR=/target \
  --env CARGO_BUILD_JOBS --env PATH=/rust/bin:/usr/bin \
  --workdir /src "$image" \
  cargo build --locked -p tuna-remote-relay --bin tuna-remote-bootstrap

cleanup() {
  for c in helper sharer; do
    podman cp "$name-$c:/tmp/lab/." "$out/$c" 2>/dev/null || true
  done
  podman logs "$name-bootstrap" >"$out/bootstrap.log" 2>&1 || true
  podman rm --force --time 2 "$name-helper" "$name-sharer" "$name-bootstrap" >/dev/null 2>&1 || true
  podman network rm --force "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

podman network create "$name" >/dev/null
podman run --detach --name "$name-bootstrap" --network "$name" --security-opt label=disable \
  --volume "$target/debug/tuna-remote-bootstrap:/bootstrap:ro" "$image" \
  /bootstrap --key-file /tmp/key --port "$port" >/dev/null
for c in helper sharer; do
  # Flatpak runs the app in a sandbox made by bubblewrap, which mounts a new /proc for it.
  # The kernel allows that only where nothing hides parts of the /proc outside, as podman
  # does. `unmask` stops that hiding; it gives the container no other rights.
  podman run --detach --name "$name-$c" --network "$name" --systemd=always \
    --security-opt label=disable --security-opt "unmask=/proc/*" "$image" >/dev/null
  podman exec "$name-$c" mkdir -p /lab
  podman cp scripts/gnome-lab/. "$name-$c:/lab"
  podman cp "$bundle" "$name-$c:/lab/app.flatpak"
  podman exec "$name-$c" chmod -R a+rX /lab
done

node_id=
for _ in $(seq 60); do
  node_id=$(podman logs "$name-bootstrap" 2>/dev/null | sed -n 's/^node id: //p')
  [[ -n $node_id ]] && break
  sleep 0.5
done
[[ -n $node_id ]] || { echo "FAIL: the bootstrap node did not start"; exit 1; }
address=$(podman inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
  "$name-bootstrap")

install() { # container
  for _ in $(seq 60); do
    podman exec "$1" test -S /run/user/1000/bus && break
    sleep 0.5
  done
  podman exec --user lab --workdir /home/lab --env XDG_RUNTIME_DIR=/run/user/1000 \
    --env DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$1" bash -ceu "
      flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
      flatpak install --user -y --noninteractive /lab/app.flatpak
      flatpak list --user --columns=ref,branch
      flatpak info --user $app"
}
pids=()
for c in helper sharer; do
  install "$name-$c" >"$out/install-$c.log" 2>&1 & pids+=($!)
done
installed=0
for pid in "${pids[@]}"; do wait "$pid" || installed=1; done
cat "$out"/install-*.log
if [[ $installed != 0 ]]; then
  for c in helper sharer; do
    echo "--- $c: system log"
    podman exec "$name-$c" journalctl --no-pager --lines 200 | tee "$out/system-$c.log" || true
  done
  echo "FAIL: cannot install the bundle"
  exit 1
fi

python3 -u scripts/gnome-lab/flatpak_lab.py \
  "$name-helper" "$name-sharer" "$node_id@$address:$port" "$out"
