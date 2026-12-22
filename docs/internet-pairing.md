# Internet pairing check (two machines)

The code is all that two computers need to find each other. The helper's
rendezvous node gets its identity from the pairing topic, which follows from the
code. The sharer works out the same identity and calls that node through the
public iroh relays from `wire.rs`. The session endpoints use the same relays, so
neither computer needs an open port, and the project runs no server.

A **bootstrap peer** is optional. Operators can set one with
`TUNA_REMOTE_BOOTSTRAP` (see [bootstrap-node.md](bootstrap-node.md)).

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

1. On machine A (inside the Flatpak: `flatpak run --env=... <app-id>`, or via
   `flatpak run --command=sh`), run the helper, which holds the code:

   ```sh
   TUNA_REMOTE_TEST_TOPIC=7K3Q-9F2M TUNA_REMOTE_TEST_ROLE=share \
   cargo test -p tuna-remote-daemon internet_pairing -- --ignored --nocapture
   ```
2. On machine B, run the same command without `TUNA_REMOTE_TEST_ROLE`. It
   resolves the code and asserts the invitation matches.

The test skips with a message when `TUNA_REMOTE_TEST_TOPIC` is unset. Use a fresh code per run. The real
two-Flatpak internet verification remains open on #18.

Rate-limiting behaviour of the rendezvous is described under Q1 in
[security-model.md](security-model.md).
