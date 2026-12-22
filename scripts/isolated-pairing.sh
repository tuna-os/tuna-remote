#!/usr/bin/env bash
# Pair a helper and a sharer that sit on separate networks and cannot reach each other.
#
# Three network namespaces: helper -- hub -- sharer. The hub does not forward packets.
# It runs a local iroh relay and the bootstrap node, so nothing here uses the internet.
# Two runs: without a relay on the rendezvous node pairing must fail (which proves that
# the networks really are isolated), and with one it must succeed.
#
# Runs as a normal user (it enters a user namespace) or as root.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ${1:-} != --inside ]]; then
  cargo build -p tuna-remote-daemon --example isolated_pairing
  bin=$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/examples/isolated_pairing
  if [[ ${ISOLATED_PAIRING_SUDO:-} == 1 ]]; then
    exec sudo unshare --net --mount --pid --fork --kill-child --mount-proc "$0" --inside "$bin"
  fi
  exec unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc \
    "$0" --inside "$bin"
fi

bin=$2
hub_ip=10.99.0.1
# `ip netns` keeps its handles here; use a private copy.
mount -t tmpfs tmpfs /run
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

ip link set lo up
ip addr add "$hub_ip/32" dev lo
echo 0 >/proc/sys/net/ipv4/ip_forward
i=0
for ns in helper sharer; do
  i=$((i + 1))
  ip netns add "$ns"
  ip link add "to-$ns" type veth peer name eth0 netns "$ns"
  ip addr add "10.99.$i.1/24" dev "to-$ns"
  ip link set "to-$ns" up
  ip -n "$ns" link set lo up
  ip -n "$ns" addr add "10.99.$i.2/24" dev eth0
  ip -n "$ns" link set eth0 up
  ip -n "$ns" route add default via "10.99.$i.1"
done

ip netns exec helper ping -c1 -W5 "$hub_ip" >/dev/null || { echo "helper cannot reach the hub"; exit 1; }
ip netns exec sharer ping -c1 -W5 "$hub_ip" >/dev/null || { echo "sharer cannot reach the hub"; exit 1; }
if ip netns exec helper ping -c1 -W2 10.99.2.2 >/dev/null; then
  echo "helper can reach the sharer: the networks are not isolated"; exit 1
fi

pair() { # mode
  local dir="$work/$1" rc=0
  mkdir "$dir"
  "$bin" hub "$dir" "$hub_ip" "$1" & local hub=$!
  ip netns exec helper "$bin" helper "$dir" "$hub_ip" "$1" & local helper=$!
  ip netns exec sharer "$bin" sharer "$dir" "$hub_ip" "$1" || rc=$?
  kill "$hub" "$helper" 2>/dev/null || true
  wait "$hub" "$helper" 2>/dev/null || true
  return "$rc"
}

echo "== without a relay on the rendezvous node (must fail)"
if out=$(pair no-relay 2>&1); then
  echo "$out"; echo "FAIL: paired without a relay"; exit 1
fi
echo "$out"
grep -q 'CodeDidNotWork' <<<"$out" || { echo "FAIL: failed for another reason"; exit 1; }
echo "== with a relay (must succeed)"
pair relay
echo "PASS"
