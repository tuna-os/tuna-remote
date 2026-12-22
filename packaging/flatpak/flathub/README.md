# Flathub manifest

`org.tunaos.Remote.yml` here is the manifest to submit to Flathub. It builds from the
tagged git release (`tag` + `commit`) and uses `../cargo-sources.json`; copy that file
next to the manifest when submitting. The CI/dev manifest one directory up keeps its
local `type: dir` source and must not be changed for releases.

On every release, bump `tag` and `commit` here and regenerate `cargo-sources.json`.

## Steps left for a person

- Run two installed `org.tunaos.Remote` Flatpaks on a live GNOME Wayland session and
  verify the RemoteDesktop/ScreenCast portals, PipeWire H.264 capture, libei input and
  mid-revoke cleanup.
- File the Flathub submission. It waits until
  [docs/security-review-gate.md](../../../docs/security-review-gate.md) is signed off,
  and it must not use `v0.1.0`, which was tagged before any review.

- Follow [docs/manual-attended-flow.md](../../../docs/manual-attended-flow.md) and launch both
  Flatpaks with `--live` (or `TUNA_REMOTE_LIVE=1`); without it the app runs on mocks.
