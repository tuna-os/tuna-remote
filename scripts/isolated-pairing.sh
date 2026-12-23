#!/usr/bin/env bash
# Pair a helper and a sharer that sit on separate networks and cannot reach each other.
#
# Three network namespaces: helper -- hub -- sharer. The hub does not forward packets.
# It runs a local iroh relay and tuna-remote-bootstrap, so nothing here uses the internet.
# Three runs: without a relay on the rendezvous node pairing must fail (which proves that
# the networks really are isolated), and with one it must succeed. In the third run the
# clients know the bootstrap node only by its relay, not by its IP address.
#
# Runs as a normal user (it enters a user namespace) or as root.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ${1:-} != --inside ]]; then
  cargo build -p tuna-remote-daemon --example isolated_pairing
  cargo build -p tuna-remote-relay --bin tuna-remote-bootstrap
  bin=$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug
  if [[ ${ISOLATED_PAIRING_SUDO:-} == 1 ]]; then
    exec sudo unshare --net --mount --pid --fork --kill-child --mount-proc "$0" --inside "$bin"
  fi
  exec unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc \
    "$0" --inside "$bin"
fi

bin=$2/examples/isolated_pairing
bootstrap=$2/tuna-remote-bootstrap
hub_ip=10.99.0.1
port=4433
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

# Start the bootstrap node and set `node_id` from what it prints.
start_bootstrap() { # output file
  "$bootstrap" --key-file "$work/key" --port "$port" --relay "http://$hub_ip:3340" >"$1" &
  bootstrap_pid=$!
  for _ in $(seq 100); do
    node_id=$(sed -n 's/^node id: //p' "$1")
    [[ -n $node_id ]] && return
    sleep 0.1
  done
  echo "FAIL: the bootstrap node did not start"; exit 1
}

pair() { # name of the run, mode, address of the bootstrap node
  local dir="$work/$1" rc=0
  mkdir "$dir"
  "$bin" relay "$dir" "$hub_ip" "$2" & local relay=$!
  local bootstrap_pid node_id
  start_bootstrap "$work/$1.out"
  echo "$node_id@$3" >"$dir/bootstrap"
  ip netns exec helper "$bin" helper "$dir" "$hub_ip" "$2" & local helper=$!
  ip netns exec sharer "$bin" sharer "$dir" "$hub_ip" "$2" || rc=$?
  kill "$relay" "$bootstrap_pid" "$helper" 2>/dev/null || true
  wait "$relay" "$bootstrap_pid" "$helper" 2>/dev/null || true
  return "$rc"
}

echo "== without a relay on the rendezvous node (must fail)"
if out=$(pair no-relay no-relay "$hub_ip:$port" 2>&1); then
  echo "$out"; echo "FAIL: paired without a relay"; exit 1
fi
echo "$out"
grep -q 'CodeDidNotWork' <<<"$out" || { echo "FAIL: failed for another reason"; exit 1; }
echo "== with a relay (must succeed)"
pair relay relay "$hub_ip:$port"
# Two starts with one key file, so clients can keep the address they were given.
[[ $(head -1 "$work/relay.out") == $(head -1 "$work/no-relay.out") ]] ||
  { echo "FAIL: the node id changed after a restart"; exit 1; }
echo "== with a relay, and the bootstrap node known only by that relay (must succeed)"
pair relay-address relay "http://$hub_ip:3340"
echo "PASS"
