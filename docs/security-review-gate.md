# Pre-Release Security Review Gate (Issue #14)

No public release (git tag, Flathub submission, or TunaOS image inclusion)
may be cut until this gate closes.

## Review method & ownership

- **Method:** Structured checklist audit + independent review by a TunaOS
  maintainer (and GNOME security review where portal/compositor boundary
  changes apply) once the MVP is feature-complete.
- **Decision (2026-12-20):** Option (c): a structured self-review against the
  written checklist below, plus sign-off from an independent TunaOS
  maintainer.
- **Named independent reviewer:** the repository maintainer (`hanthor`). The
  checklist is completed by whoever did not author the code under review.
  Because the MVP code was largely written by agents, the maintainer counts
  as independent.
- **Advisory reviewer:** a GNOME security contact, required only for findings
  that touch the `xdg-desktop-portal` or compositor boundary.
- **Why:** the MVP needs no outside party or paid engagement, and this
  matches the method this document already describes.
- **Future item (non-blocking):** revisit an external paid reviewer before a
  1.0 or Flathub stable release.
- **Timing:** the review runs against the feature-complete MVP defined in the
  MVP meta issue, before any tag, package or image inclusion.

## Mandatory review scope

1. **Pairing derivation & attempt cap (`crates/tuna-remote-protocol/src/pairing.rs`):**
   - 40-bit Crockford base32 generation via `OsRng`, strict rejection of `I/L/O/U`.
   - BLAKE3 domain separation (`tuna-remote/v1`), Argon2id KDF parameters measured on slowest shipped Tuna laptop (Q2).
   - `XChaCha20-Poly1305` random 24-byte nonces, 10-minute TTL, single-use replay tracker, 5-attempt topic cap.
2. **Session-key proof & iroh transport (`crates/tuna-remote-daemon/src/transport.rs`):**
   - Fresh per-session iroh endpoint key (Q3).
   - Bidirectional BLAKE3 `session_key` proof verified before any stream or `p2panda-auth` group opens.
3. **Three consent & revocation enforcement points (`session.rs`, `portal.rs`):**
   - Compositor `xdg-desktop-portal` `RemoteDesktop` with `PersistMode::DoNot` (no restore tokens).
   - `p2panda-auth` group `Read` (view) vs `Write` (control) vs removal.
   - Daemon `SessionState::Controlling` input gate (`libei` closed in all other states).
   - 5-step revoke teardown + mandatory closure verification + kill-mid-revoke verification.
4. **Untrusted input & media/chat bounds (`wire.rs`, `media.rs`, `controller.rs`):**
   - `MAX_CONTROL_FRAME_BYTES`, `MAX_VIDEO_FRAME_BYTES`, `MAX_CHAT_TEXT_BYTES`, control-char sanitization.
5. **Supply chain & Flatpak sandbox (`Cargo.toml`, `deny.toml`, `org.tunaos.Remote.yml`):**
   - `cargo audit`, `cargo deny check`, pinned `p2panda-*` `0.8.3` & `iroh` `1.7.0`.
   - Minimal Flatpak permissions (`--share=network`, `--socket=wayland`, `--device=dri`, `--talk-name=org.freedesktop.portal.Desktop`, no host `--filesystem`).

## Blocking criteria

- Any finding that bypasses one of the 3 consent enforcement points, leaks
  pairing codes/topics/session keys, allows restore tokens, leaves a stale
  portal session open after revoke, or enables unbounded allocation from
  untrusted peer bytes **blocks release** until fixed and regression-tested.

## Severity bar

Decided 2026-12-20, before the review starts. Findings are rated with CVSS
v3.1 base scores.

- **Blocks release:**
  - any Critical (9.0+) or High (7.0–8.9) finding;
  - whatever its score: anything that breaks one of the three
    consent/revocation enforcement points, anything in the Blocking criteria
    list above, and any unauthenticated remote code execution or input
    injection.
- **Medium (4.0–6.9):** does not block only with a written, dated acceptance
  that has a rationale and a target fix milestone, signed off by the named
  reviewer.
- **Low / Informational:** tracked; no acceptance needed.
- **A blocking finding cannot be accepted.** It must be fixed and
  regression-tested.

## Findings tracking

Every finding gets its own GitHub issue titled `security-review: <summary>`,
linked from issue #14. Each issue records severity, the affected enforcement
point (if any), and status (fixed with PR link, or accepted). An acceptance
also records date, reviewer, rationale and target milestone.

```markdown
**Severity:** <Critical|High|Medium|Low|Info> (CVSS v3.1 <score>, <vector>)
**Enforcement point:** <portal | p2panda-auth group | daemon input gate | none>
**Status:** <fixed: PR #<n> | accepted>
**Acceptance (Medium and below only):**
- Date: <YYYY-MM-DD>
- Reviewer: <name>
- Rationale: <why this is acceptable>
- Target milestone: <milestone>
```

## Review checklist & sign-off

The review runs against the feature-complete MVP defined in the MVP meta
issue, before any tag, package or image inclusion.

- [ ] 1. Pairing derivation & attempt cap
- [ ] 2. Session-key proof & iroh transport
- [ ] 3. Three consent & revocation enforcement points, including revoke
      teardown and kill-mid-revoke verification
- [ ] 4. Untrusted input & media/chat bounds
- [ ] 5. Supply chain & Flatpak sandbox
- [ ] Dependency audit: p2panda (pre-1.0), iroh, and IronRDP if RDP
      tunneling is chosen
- [ ] Every finding fixed or accepted in writing, each with its own linked
      issue

**Sign-off:** reviewer: ________  date: ________  commit SHA reviewed: ________
