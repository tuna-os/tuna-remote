# End-to-End Test Harness Design (Issue #11)

## Goal

Target: verify a full attended remote-support session end to end with real
portal mediation, real Flatpak sandboxing, and hard negative/revoke
assertions (see "Coverage vs issue #11 acceptance criteria" for what is
actually covered today):

`code -> confidential discovery -> iroh handshake -> portal consent -> view-only -> request control -> control -> encrypted chat -> revoke -> verified closure + audit log verification`

## Options evaluated

1. **Nested QEMU VMs (two TunaOS / GNOME guests):**
   - *Pros:* Exercises real Mutter/GNOME Shell portal dialogs and PipeWire/libei end to end.
   - *Cons:* Heavyweight for standard GitHub-hosted `ubuntu-latest` PR runners without nested KVM guarantees; slow inner loop.
   - *Role:* Scheduled/nightly or TunaOS proof-lane VM gate (matching `tuna-desktop`'s VM proof lanes).
2. **Fast headless two-daemon CI suite (`crates/tuna-remote-daemon/tests/full_session_e2e.rs`):**
   - *Pros:* Runs on every PR in seconds over real `iroh` QUIC, real `p2panda-*` auth/encryption/PSI, real SQLite audit store, and deterministic `MockPortalBackend` simulating portal consent, locked-screen failures, and failed-revoke verification.
   - *Cons:* Uses a mock portal rather than a live Wayland compositor; live portal dialogs are verified manually using [manual-attended-flow.md](manual-attended-flow.md).
3. **Sandboxed Flatpak lane.**
   - *What CI runs today:* the `flatpak (x86_64)` job builds `org.tunaos.Remote` with `flatpak-builder` and uploads the bundle. The `verify & capture screenshots/video` job installs that bundle and runs a **single instance** UI smoke walkthrough (`--smoke-dir`) under Xvfb with an ffmpeg screen recording. It does not pair two instances, run a portal, or use a relay.
   - *Target lane (does not exist yet):* two sandboxed instances under a headless compositor (`weston --backend=headless` / `gnome-shell --headless`) with `xdg-desktop-portal` and a local `iroh-relay`, driven through a scripted consent dialog. See "Known blocker and alternative lane".

## Per-step assertions

- Code issued (`XXXX-XXXX`), 10-minute TTL enforced, wrong/expired/reused codes collapse to `"that code did not work"`.
- Confidential discovery completes via PSI without leaking unshared topics.
- Mutual `session_key` proof over `iroh` QUIC drops unauthenticated peers before streams open.
- Portal consent uses `PersistMode::DoNot` (zero restore tokens).
- Video frames are received and bounded-validated in `VIEWING`; remote input in `VIEWING` is dropped and logged.
- Control requires all 3 enforcement points (`PortalBackend`, `p2panda-auth`, `SessionState::Controlling`); denying control preserves `VIEWING`.
- Single-action revoke closes the portal session, drops QUIC, appends `session.revoked`, zeroizes keys, and verifies closure (loud error on verification failure; crash-mid-revoke test confirms no surviving portal handle).

The per-step assertions above are exercised by the headless suite with
`MockPortalBackend`; they are not yet exercised against a live portal.

## Relay choice

The headless suite binds both endpoints with `RelayPolicy::Disabled`
(`SessionEndpoint::bind(RelayPolicy::Disabled)`) and the full-session test
asserts `relay_used == false`. Peers connect directly over local QUIC.

- *Proves:* the protocol, handshake, `session_key` proof, and framing over real `iroh` QUIC.
- *Does not prove:* relay fallback, NAT traversal, or behaviour through a real `iroh-relay`. Those need the VM lane below with a local `iroh-relay`.

## Coverage vs issue #11 acceptance criteria

| Criterion | Status | Covered by |
|---|---|---|
| Harness design written down, with alternatives | Covered | This document |
| Full two-guest session with per-step assertions (frames, input) | Partially covered | `full_attended_two_daemon_session_with_three_point_consent_and_revoke` (`cargo test --workspace`, job `fmt, clippy & test`). Two daemons in one process; portal consent, frames and input come from `MockPortalBackend`, not a live portal. |
| Failure cases (denied consent, locked screen, failed revoke) | Partially covered | `portal_denied_fails_loudly_and_never_opens_session`, `locked_screen_fails_loudly_and_never_opens_session`, `fault_injected_portal_failure_during_revoke_drops_connection_keys_and_fails_loudly` (mock portal) |
| Kill daemon mid-revoke, nothing survives | Partially covered | `drop_mid_revoke_leaves_no_active_portal_or_control` aborts the revoke task inside the test process and checks the mock portal and QUIC channel are closed. It does not kill a separate daemon process. |
| Harness runs in CI | Covered (headless suite only) | Job `fmt, clippy & test` in `.github/workflows/ci.yml` |
| Flatpak build, plus portal-mediated session between two sandboxed instances | Partially covered | Build and install: jobs `flatpak (x86_64)` and `verify & capture screenshots/video`, which run a single-instance Xvfb UI smoke test. The two-instance portal session is not covered. |
| Empirical nested-VM feasibility and timing | Not covered | Tracked in #22 |

## Known blocker and alternative lane

GitHub-hosted `ubuntu-latest` PR runners have no guaranteed nested KVM, and
there is no real Mutter / `xdg-desktop-portal` RemoteDesktop session with a
scripted consent dialog. So a live portal session between two sandboxed
Flatpak instances cannot run on PR CI today.

Alternative lane: a scheduled or manual VM lane on the cluster (KubeVirt or
corral, following `tuna-desktop`'s VM proof lanes) running two sandboxed
Flatpak instances against a local `iroh-relay`. Until it exists, the manual
check is [manual-attended-flow.md](manual-attended-flow.md).

The live two-Flatpak portal session, the separate-process
kill-daemon-mid-revoke case, and the empirical VM timing are tracked in
issue #22.
