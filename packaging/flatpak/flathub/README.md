# Flathub manifest

`org.tunaos.Remote.yml` here is the manifest to submit to Flathub. It builds from the
tagged git release (`tag` + `commit`) and uses `../cargo-sources.json`; copy that file
next to the manifest when submitting. The CI/dev manifest one directory up keeps its
local `type: dir` source and must not be changed for releases.

After any change to `Cargo.lock`, including a Renovate update, run
`scripts/cargo-sources.py` from the repository root and commit the result; CI fails until
`cargo-sources.json` matches. On every release, do that before the security review commit, and
bump `tag` and `commit` here once the release is tagged. Any other change to the manifest
after the review needs a new review.

## Steps left for a person

- Run two installed `org.tunaos.Remote` Flatpaks on a live GNOME Wayland session and
  verify the RemoteDesktop/ScreenCast portals, PipeWire H.264 capture, libei input and
  mid-revoke cleanup.
- File the Flathub submission, but only after all of these hold:
  - the security review gate (#14,
    [docs/security-review-gate.md](../../../docs/security-review-gate.md)) is signed off
    and closed;
  - the attended test above passes;
  - `tag` and `commit` in the manifest point at a release that contains `--live` and whose
    `release-gate` job passed; the gate script does not check this. `v0.1.0` must not be
    used: it was tagged before any review and does not contain `--live`.

- Follow [docs/manual-attended-flow.md](../../../docs/manual-attended-flow.md) and launch both
  Flatpaks with `--live` (or `TUNA_REMOTE_LIVE=1`); without it the app runs on mocks.
