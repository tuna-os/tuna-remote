# Pre-Release Security Review Gate (Issue #14)

No public release (git tag, Flathub submission, or TunaOS image inclusion)
may be cut until this gate closes.

## Review method & ownership

- **Decision (2026-12-20, maintainer decision relayed by the operator):** an
  independent agent security review, run by a model from a different model
  family than the one that wrote the code under review. It works through the
  checklist below against the feature-complete MVP commit.
- **Final approver:** `hanthor` approves every release. No GNOME security
  contact and no external reviewer is required.
- **Why:** this is the smallest policy that keeps independence (a different
  model family from the author) and a human gate (the maintainer approves the
  release) without waiting on an outside party or paid engagement.
- **Future item (non-blocking):** revisit an external reviewer before a 1.0 or
  Flathub stable release.
- **Timing:** the review runs against the feature-complete MVP defined in the
  MVP meta issue, before any tag, package or image inclusion.

### Code authorship

The `Hive-Lite-Agent` commit trailers show that agents from two model families
wrote code in `crates/`: Claude (`claude-b`) and Gemini (`agy-gemini`). Both
worked on some of the same files, for example
`crates/tuna-remote-daemon/src/session.rs`. A reviewer for the whole MVP
therefore has to come from a family that is neither Claude nor Gemini.

The reviewer rechecks this at the reviewed commit with
`git log --format=%b -- <path>`. Some commits, including the first MVP commit
(`e36914f`), have no such trailer.

### Status of v0.1.0

The tag `v0.1.0` (commit `e36914f`, 2026-12-13) was cut before any review. It
does not satisfy this gate and must not be submitted to Flathub or included in
an image. The first release that can satisfy the gate is a later tag.

### Before the review starts

Two methods have no caller outside their own module and its tests (checked with
`grep` over `crates/` on 2026-12-22):

- `LiveRendezvousNode::setup_channel`
  (`crates/tuna-remote-protocol/src/p2panda_boundary/live.rs`)
- `LocalAuditStore::sync_session_record`
  (`crates/tuna-remote-daemon/src/audit.rs`)

Settle whether the MVP needs them in the live session flow before picking the
commit to review. Wiring them in later changes code after the reviewed commit,
which invalidates the sign-off.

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
6. **Relay trust under the public-relay decision (`docs/security-model.md` §3, `crates/tuna-remote-protocol/src/wire.rs`):**
   - Per-session endpoint IDs, direct-first/relay-fallback behaviour, `DEFAULT_PUBLIC_RELAYS`.
   - `RELAY_CONSENT_NOTICE` and `V1_LIMITS_NOTICE` UI disclosures.
7. **Audit log guarantees and limits (`docs/security-model.md` §5, `crates/tuna-remote-protocol/src/record.rs`, `crates/tuna-remote-daemon/src/audit.rs`):**
   - Hash-chained tamper evidence, no third-party non-repudiation, 30-day auto-prune, Delete Local Copy.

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
- **Medium (4.0–6.9):** does not block. It needs a tracked
  `security-review:` issue with a target milestone.
- **Low / Informational:** tracked in a `security-review:` issue; does not
  block.
- **A blocking finding cannot be accepted.** It must be fixed and
  regression-tested.

## Findings tracking

Every finding gets its own GitHub issue titled `security-review: <summary>`,
linked from issue #14. Each issue records severity, the affected enforcement
point (if any), status (fixed with PR link, or tracked) and, for Medium and
below, the target milestone.

```markdown
**Severity:** <Critical|High|Medium|Low|Info> (CVSS v3.1 <score>, <vector>)
**Enforcement point:** <portal | p2panda-auth group | daemon input gate | none>
**Status:** <fixed: PR #<n> | tracked>
**Target milestone:** <milestone; required unless fixed>
```

Blocking findings must be `fixed`; they cannot be `tracked`.

## Review checklist & sign-off

The review runs against the feature-complete MVP defined in the MVP meta
issue, before any tag, package or image inclusion.

- [ ] 1. Pairing derivation & attempt cap
- [ ] 2. Session-key proof & iroh transport
- [ ] 3. Three consent & revocation enforcement points, including revoke
      teardown and kill-mid-revoke verification
- [ ] 4. Untrusted input & media/chat bounds
- [ ] 5. Supply chain & Flatpak sandbox
- [ ] 6. Relay trust under the public-relay decision
- [ ] 7. Audit log guarantees and limits
- [ ] Dependency audit: p2panda (pre-1.0), iroh, and IronRDP if RDP
      tunneling is chosen
- [ ] Every finding has its own linked `security-review:` issue; blocking
      findings are fixed and regression-tested, others fixed or tracked with
      a target milestone

**Sign-off** (one value per line, read by `scripts/check-release-gate.sh`):

- Agent reviewer model:
- Agent reviewer family:
- Commit SHA reviewed:
- Final approver: hanthor
- Final approval date:

## Enforcement

`scripts/check-release-gate.sh` reads the section above. It fails, and lists
every reason, unless all of these hold:

- the checklist has at least 9 ticked items, and every list item that starts
  with a bracket is ticked as exactly `- [x] `;
- the reviewer model and family are filled in, are not a placeholder such as
  `TBD`, and do not name Claude, Gemini or their vendors;
- the final approver is `hanthor`;
- the approval date is a `YYYY-MM-DD` date, not in the future and not before
  the reviewed commit was made (UTC, with one day of slack);
- the reviewed commit is a full 40-character SHA and an ancestor of `HEAD`;
- nothing changed between the reviewed commit and `HEAD`, except:
  - `docs/`, `README.md`, `packaging/flatpak/flathub/README.md` and
    `packaging/flatpak/org.tunaos.Remote.metainfo.xml`;
  - the `tag` and `commit` values in
    `packaging/flatpak/flathub/org.tunaos.Remote.yml`. Any other change to that
    manifest, such as a sandbox permission, needs a new review commit.

If another model family writes code here, add it to `authors` in the script and
to "Code authorship" above.

So the version bump in `Cargo.toml` and `Cargo.lock`, and a regenerated
`packaging/flatpak/cargo-sources.json`, must land before the reviewed commit.
Any later change to code, build files or workflows needs a new review commit.

The `release-gate` job in `.github/workflows/publish-flatpak.yml` runs the
script, and the `build` job needs it. There is no bypass input. CI runs
`scripts/test-release-gate.sh`, which tests the script, on every pull request.

### Limits

GitHub runs the workflow file from the ref that triggered it. The gate
therefore covers only `v*` tags and manual runs on refs whose
`publish-flatpak.yml` has the `release-gate` job. These run without it:

- a manual run on an older ref, including `v0.1.0`, or a re-run of an old run;
- a new `v*` tag on a commit from before the job was added;
- a tag or branch whose copy of the workflow or script was changed to drop the
  check.

A maintainer has to close that gap outside this repository's files:

- add a tag ruleset for `v*` (Settings → Rules → Rulesets) that restricts
  creations, updates and deletions, with only the final approver allowed to
  bypass it;
- tag only commits on `main` that contain the `release-gate` job;
- start manual runs only on `main` or a tag that passed the gate, and never
  re-run or start the workflow on `v0.1.0`. A tag ruleset does not stop manual
  runs; anyone with write access can start one.

The job also cannot stop someone from submitting to Flathub or adding the app to
an image by hand. It cannot tell whether the sign-off values are true, or
whether the Flathub manifest's `tag` and `commit` point at a release that passed
the gate. The policy above still covers those.
