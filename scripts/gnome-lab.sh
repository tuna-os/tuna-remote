#!/usr/bin/env bash
# Share, control and revoke against a real GNOME Shell and its portal, in a container.
#
# The container has its own systemd, D-Bus, PipeWire and headless GNOME Shell. Nothing
# touches the desktop of the host. Needs podman. Usage: scripts/gnome-lab.sh
set -euo pipefail

cd "$(dirname "$0")/.."
image=localhost/tuna-remote-gnome-lab
name=tuna-remote-gnome-lab-$$
target=$PWD/target/gnome-lab
cargo_home=${CARGO_HOME:-$HOME/.cargo}
toolchain=$(rustc --print sysroot)
mkdir -p "$target"

podman build --tag "$image" scripts/gnome-lab
podman run --rm --security-opt label=disable \
  --volume "$PWD:/src:ro" --volume "$target:/target" \
  --volume "$cargo_home:/cargo" --volume "$toolchain:/rust:ro" \
  --env CARGO_HOME=/cargo --env CARGO_TARGET_DIR=/target \
  --env CARGO_BUILD_JOBS --env PATH=/rust/bin:/usr/bin \
  --workdir /src "$image" \
  cargo build --locked -p tuna-remote-daemon --features media-gst --example desktop_check

trap 'podman rm --force --time 2 "$name" >/dev/null' EXIT
podman run --detach --name "$name" --systemd=always --security-opt label=disable "$image" >/dev/null
podman cp scripts/gnome-lab/. "$name:/lab"
podman cp "$target/debug/examples/desktop_check" "$name:/lab/desktop_check"
podman exec "$name" chmod -R a+rX /lab
for _ in $(seq 60); do
  podman exec "$name" test -S /run/user/1000/bus && break
  sleep 0.5
done
status=0
podman exec --user lab --workdir /home/lab "$name" python3 -u /lab/lab.py || status=$?
# The captured picture, for a person to look at.
podman cp "$name:/tmp/lab/frame.png" "$target/frame.png" 2>/dev/null || true
exit "$status"
