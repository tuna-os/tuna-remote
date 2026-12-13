# Tuna Remote

Remote desktop and remote support for TunaOS: the Quick Assist shape,
built on open protocols, owned by the user.

## What it is

Tuna Remote lets one person help another person with their computer, over
the internet, with consent at every step. It is the Windows Quick Assist
flow, rebuilt for Linux and GNOME:

1. The person helping (the helper) opens Tuna Remote and gets a short code.
2. They read the code to the person being helped (the sharer), over the
   phone or in person.
3. The sharer types the code into Tuna Remote and sees a consent dialog:
   "Let this person see your screen?" They can say no, and nothing happens.
4. The helper sees the sharer's screen, read-only. They can talk in a
   built-in chat.
5. If the helper needs to click or type, they ask. The sharer approves,
   and only then does the helper get control.
6. The sharer can end the session at any time, with one click. Ending it
   closes everything: the screen share, the connection, and the permission.

No account is needed on either side. No ports need opening. Both sides
make outbound connections, so it works behind home routers.

## Status

**Protocol sketch only. There is no working app yet.**

This repository currently holds the design: the pairing and session
protocol (`docs/protocol-sketch.md`) and the threat model
(`docs/security-model.md`), plus an empty crate skeleton. No daemon, no
app, no pairing, and no transport code has been written. The sketch comes
first on purpose: a tool that opens a remote-control channel into
people's machines gets its security story written before its first line
of protocol code.

The plan is in `docs/protocol-sketch.md` (what v1 is) and
`docs/security-model.md` (what can go wrong). Both documents flag open
questions rather than inventing answers.

## How it works, in brief

- **Pairing and discovery:** [p2panda](https://p2panda.org) confidential
  discovery. The pairing code derives a private rendezvous topic, so the
  helper and sharer find each other without revealing the topic to the
  rendezvous. Session consent and the audit trail live in p2panda
  append-only logs.
- **Transport and NAT traversal:** [iroh](https://iroh.computer) (QUIC,
  hole punching, relay fallback). Connections are end-to-end encrypted;
  relays forward ciphertext only.
- **Screen and input:** the sanctioned Wayland path — xdg-desktop-portal
  `RemoteDesktop` and `ScreenCast`, PipeWire capture, libei input — the
  same stack gnome-remote-desktop uses. Tuna Remote does not replace
  GNOME's remote desktop; it adds the pairing, rendezvous, helper UI,
  and audit trail GNOME does not have.

## Relay policy

**First release: iroh's public relays.** Sessions that cannot connect
directly are relayed through iroh's public relay network. A Tuna-hosted
relay is deferred: it follows later if sessions need it. The relay only
ever sees encrypted traffic and connection metadata (who connected to
whom, when, for how long) — never screen content. A LAN-only mode that
never touches a relay is planned. See `docs/security-model.md`.

## Layout

```
crates/
  tuna-remote-protocol/   # session record schema, pairing derivation,
                          # control-channel messages, audit events
  tuna-remote-daemon/     # user service: portal sessions, PipeWire capture,
                          # libei input, iroh endpoint, session state machine
  tuna-remote-app/        # GTK4/libadwaita helper and sharer UI
  tuna-remote-relay/      # iroh relay plus discovery rendezvous (deferred:
                          # the first release uses iroh's public relays)
docs/
  protocol-sketch.md
  security-model.md
```

The daemon is a systemd user service, not a Flatpak: it needs PipeWire,
D-Bus, and portal access the sandbox does not grant cleanly. The app is a
normal desktop app and can be a Flatpak.

## License

Licensed under either Apache License 2.0 or MIT, at your option — the same
dual license p2panda uses. See `LICENSE-APACHE-2.0` and `LICENSE-MIT`.

Note: this choice is provisional. There is no code in this repository
yet, so it costs nothing to change before the first release if the
project prefers a different license for the app or daemon layers.

## Origin

Spun out of [tuna-os/tuna-desktop#1825](https://github.com/tuna-os/tuna-desktop/issues/1825).
The design brief behind this repo is `tuna-remote-support-brief.md` in the
parent agent's workspace (not checked in here). The desktop integration
— shipping the agent in the image, a Settings entry point, qualifying
the flow in the desktop's test lanes — stays in tuna-desktop.
