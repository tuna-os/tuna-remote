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

## Headless GNOME lane

`scripts/gnome-lab.sh` starts a container with its own systemd, PipeWire and
headless GNOME Shell with two virtual screens. The real
`xdg-desktop-portal-gnome` shows its real dialog, and a virtual pointer inside
the shell answers it. `examples/desktop_check.rs` is the sharer. It uses the
same portal, input, capture and session code as the app.

| Scenario | What must happen |
|---|---|
| Control of a screen | The video decodes to a picture. The pointer, click, scroll and key arrive in the window on the shared screen and nowhere else. The key that the helper still holds is released at the end |
| Control of a window | The pointer lands in that window |
| "Allow Remote Interaction" left off | Viewing works; granting control is an error |
| Cancel | Nothing is shared |
| Stop from the top bar | The session ends by itself, and the revoke is confirmed |
| The app is killed | GNOME stops showing a shared screen |
| The app is killed while a revoke waits for the portal | GNOME stops showing a shared screen |

After each session the shell must stop showing its sharing indicator. The
workflow `gnome-lab` runs this on pull requests that touch the desktop code, and weekly.

It does **not** cover the GTK app and its dialogs, the Flatpak sandbox, a
helper on another computer, hardware video encoders, a locked screen, or other
GNOME versions. For those, use [manual-attended-flow.md](manual-attended-flow.md).

## Per-step assertions

- Code issued (`XXXX-XXXX`), 10-minute TTL enforced, wrong/expired/reused codes collapse to `"that code did not work"`.
- Confidential discovery completes via PSI without leaking unshared topics.
- Mutual `session_key` proof over `iroh` QUIC drops unauthenticated peers before streams open.
- Portal consent uses `PersistMode::DoNot` (zero restore tokens).
- Video frames are received and bounded-validated in `VIEWING`; remote input in `VIEWING` is dropped and logged.
- Control requires all 3 enforcement points (`PortalBackend`, `p2panda-auth`, `SessionState::Controlling`); denying control preserves `VIEWING`.
- Single-action revoke closes the portal session, drops QUIC, appends `session.revoked`, zeroizes keys, and verifies closure (loud error on verification failure; crash-mid-revoke test confirms no surviving portal handle).

The headless suite exercises the assertions above with `MockPortalBackend`.
The headless GNOME lane exercises consent, frames, input and revocation
against a live portal.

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
| Full two-guest session with per-step assertions (frames, input) | Partially covered | `full_attended_two_daemon_session_with_three_point_consent_and_revoke` (`cargo test --workspace`, job `fmt, clippy & test`). Two daemons in one process; portal consent, frames and input come from `MockPortalBackend`. The headless GNOME lane covers those three against a live portal, but with one side only. |
| Failure cases (denied consent, locked screen, failed revoke) | Partially covered | `portal_denied_fails_loudly_and_never_opens_session`, `locked_screen_fails_loudly_and_never_opens_session`, `fault_injected_portal_failure_during_revoke_drops_connection_keys_and_fails_loudly` (mock portal). `a_locked_screen_is_reported_without_showing_the_dialog` and `locking_the_screen_while_the_dialog_is_open_stops_the_wait` run the real portal backend against a simulated desktop. A real GNOME lock screen is not covered. |
| Kill daemon mid-revoke, nothing survives | Covered for the portal | `drop_mid_revoke_leaves_no_active_portal_or_control` aborts the revoke task inside the test process and checks the mock portal and QUIC channel are closed. The headless GNOME lane kills a separate process in the middle of a revoke and checks that the desktop ends the session. |
| Harness runs in CI | Covered (headless suite only) | Job `fmt, clippy & test` in `.github/workflows/ci.yml` |
| Flatpak build, plus portal-mediated session between two sandboxed instances | Partially covered | Build and install: jobs `flatpak (x86_64)` and `verify & capture screenshots/video`, which run a single-instance Xvfb UI smoke test. The two-instance portal session is not covered. |
| Empirical nested-VM feasibility and timing | Not covered | Tracked in #22 |

## Known blocker and alternative lane

The headless GNOME lane shows that a scripted consent dialog works without a
VM. What is still missing is a live portal session between two sandboxed
Flatpak instances.

Alternative lane: a scheduled or manual VM lane on the cluster (KubeVirt or
corral, following `tuna-desktop`'s VM proof lanes) running two sandboxed
Flatpak instances against a local `iroh-relay`. Until it exists, the manual
check is [manual-attended-flow.md](manual-attended-flow.md).

The live two-Flatpak portal session and the empirical VM timing are tracked
in issue #22.
