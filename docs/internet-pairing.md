# Internet pairing check (two machines)

The live rendezvous (`P2pandaNetRendezvous`, issue #18) finds peers through
**bootstrap peers**. The project runs no public bootstrap host yet, so
`DEFAULT_BOOTSTRAP_PEERS` is empty; operators configure peers with the
`TUNA_REMOTE_BOOTSTRAP` environment variable. The rendezvous nodes and the
session endpoints both use the public iroh relays from `wire.rs`, so neither
computer needs an open port.

## What CI checks

`scripts/isolated-pairing.sh` puts a helper and a sharer in separate network
namespaces that can reach a local relay and bootstrap node but not each other.
It checks that pairing fails without a relay and works with one. It runs as a
normal user on most distributions, needs no internet, and takes about a minute
after the build. It does not cover real routers or the public relays.

## Format

`TUNA_REMOTE_BOOTSTRAP=<64-hex node id>@<ip:port>[,<64-hex node id>@<ip:port>...]`

Invalid hex, a node id that is not 32 bytes, or a bad address is rejected.

## Running the check

1. On a machine with a public address, start a bootstrap node as described
   in [bootstrap-node.md](bootstrap-node.md). It prints the
   `TUNA_REMOTE_BOOTSTRAP` value for the next steps.
2. On machine A (inside the Flatpak: `flatpak run --env=... <app-id>`, or via
   `flatpak run --command=sh`), run the sharer:

   ```sh
   TUNA_REMOTE_BOOTSTRAP=<id>@<ip:port> TUNA_REMOTE_TEST_TOPIC=7K3Q-9F2M \
   TUNA_REMOTE_TEST_ROLE=share \
   cargo test -p tuna-remote-daemon internet_pairing_via_bootstrap -- --ignored --nocapture
   ```
3. On machine B, run the same command without `TUNA_REMOTE_TEST_ROLE`. It
   resolves the code through salted-topic (PSI) intersection and asserts the
   invitation matches.

The test skips with a message when `TUNA_REMOTE_BOOTSTRAP` or
`TUNA_REMOTE_TEST_TOPIC` is unset. Use a fresh code per run. The real
two-Flatpak internet verification remains open on #18.

Rate-limiting behaviour of the rendezvous is described under Q1 in
[security-model.md](security-model.md).
