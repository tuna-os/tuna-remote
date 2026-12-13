# Protocol sketch: pairing, session record, message flow

Status: sketch, not a specification. Nothing here is implemented, and
anything marked OPEN is undecided. The sketch exists so the first
prototype has a concrete shape to argue with, not so it can be treated
as settled.

Companion document: `security-model.md` (threat model, consent and
revocation enforcement, audit guarantees). Read that first if you are
reviewing this sketch for safety.

## Terms

- **Helper:** the person giving help. Generates the code, views the
  screen, asks for control.
- **Sharer:** the person being helped. Enters the code, grants consent,
  can end the session at any time.
- **Session:** one pairing, from code issue to end or revoke. One helper,
  one sharer. Multi-helper is out of v1.
- **Relay:** an iroh relay. Forwards encrypted QUIC datagrams between
  endpoints that cannot connect directly. Sees endpoint IDs, timing, and
  volume. Never sees screen content or the pairing topic.

## 1. Pairing derivation

### Code format

The pairing code is **8 characters** from the 32-character Crockford
base32 alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, no `I`, `L`, `O`,
`U`), displayed as two groups of four, e.g. `7K3Q-9F2M`.

- Entropy: 8 x 5 bits = **40 bits**. That is a lot more than Quick
  Assist's six digits (~20 bits), and it is still short enough to read
  over the phone. It is not, on its own, a cryptographic key, and the
  design never treats it as one.
- Lifetime: **10 minutes** from issue. After expiry the code is useless
  and the helper must generate a new one.
- Attempts: the sharer's daemon caps failed joins per topic (see
  "Open questions" — the exact cap and who enforces it are undecided).
  A code that has been used to open a session cannot be reused.

### What the code derives

The code is a rendezvous handle and an invitation key, not a session
key. Deriving from the code alone, both sides compute the same values
without ever sending the code over the network:

```
domain   = "tuna-remote/v1"
topic    = BLAKE3(domain || "/discovery/" || code)        # 32 bytes
enc_salt = BLAKE3(domain || "/invitation-salt/" || topic) # 32 bytes
enc_key  = Argon2id(password = code, salt = enc_salt,
                    time = 3, memory = 64 MiB, parallelism = 4,
                    output = 32 bytes)
```

The Argon2id parameters are a starting point, not a benchmark: they
must be re-tuned on the slowest hardware Tuna ships (a ten-year-old
laptop must derive the key in well under a second) and recorded here
when measured. The point of the KDF is to make offline guessing of the
code expensive if an invitation blob leaks; the point of the short
expiry and the attempt cap is to make online guessing useless.

### Invitation blob

When the helper generates a code, it also generates:

- `session_id`: 128 random bits, encoded base32, e.g. `sr-7K3Q9F2M...`.
  This is the stable identifier for the session in logs and UI.
- `helper_endpoint`: the helper's iroh endpoint ID (its public key).
- `helper_identity`: an Ed25519 public key for the session. One key per
  session, generated fresh, discarded at session end. Endpoint and
  identity keys are separate on purpose: the endpoint key routes, the
  identity key signs.
- `session_key`: 256 random bits. The shared secret for the session.
  It is never sent in the clear.

The helper publishes an invitation blob under `topic` (p2panda
confidential discovery: peers find each other by shared topic without
revealing it to the rendezvous):

```
invitation = {
  version:      1,
  session_id:   <base32>,
  helper_endpoint: <iroh endpoint id>,
  helper_identity: <ed25519 pubkey>,
  session_key:  <256 random bits>,
  issued_at:    <unix ms>,
  expires_at:   issued_at + 600_000,
}
ciphertext = XChaCha20-Poly1305(enc_key, nonce = random 24 bytes, invitation)
```

The sharer enters the code, derives `topic` and `enc_key`, fetches the
blob, decrypts it, and learns the helper's endpoint and the session
key. The code itself is never transmitted: only the topic hash (for
discovery) and the encrypted blob cross the network.

### Connection handshake

1. The sharer opens an iroh QUIC connection to `helper_endpoint`.
   QUIC gives ephemeral TLS keys and forward secrecy for the media and
   control streams, independent of the pairing code.
2. Inside the connection, both sides prove knowledge of `session_key`
   (mutual authentication): each sends
   `BLAKE3("tuna-remote/v1/session-proof" || session_key || own_role || peer_endpoint_id)`
   and checks the peer's value. A peer that only guessed the topic but
   never decrypted the invitation cannot complete this step.
3. On success, both sides open a p2panda group (a two-member session
   group via `p2panda-auth`) and append `session.opened` to the session
   record (section 2). The sharer's portal consent dialog is still to
   come: completing the handshake grants no screen access at all.

If the code has expired, the invitation is gone, or the session key
proof fails, the connection is dropped and the attempt is counted
against the cap.

## 2. Session record schema

The session record is a p2panda group log: an append-only, hash-chained
sequence of signed events, one log per member, synced between the two
endpoints with `p2panda-sync`. It is the audit trail — the answer to
"who did what to this machine" — and it survives the session.

### Event envelope

Every event:

```
{
  seq:       <u64, per-author sequence number>,
  author:    <ed25519 pubkey: helper_identity or sharer_identity>,
  session_id: <base32>,
  ts:        <unix ms, author's wall clock>,
  type:      <event type, see below>,
  payload:   <type-specific fields>,
  prev:      <BLAKE3 hash of the author's previous event, or null for seq 0>,
  sig:       <ed25519 signature over the canonical CBOR encoding of the above>
}
```

- `prev` hash-chaining makes silent deletion or reordering detectable
  by either side.
- Signatures make each event attributable to its author. They do not
  prove anything to a third party on their own: there is no third-party
  anchoring in v1, and either endpoint can withhold its copy of the
  log. See `security-model.md` for what the log does and does not
  guarantee.
- `ts` is the author's wall clock and is not trusted for ordering;
  `seq` and `prev` order events. Clock skew between the two machines
  is expected and harmless.

### Event types

| Type | Author | Payload |
|---|---|---|
| `code.issued` | helper | `session_id`, `expires_at` |
| `discovery.completed` | sharer | `session_id`, `relay_used` (bool) |
| `session.opened` | both | `session_id`, `helper_endpoint`, `sharer_endpoint` |
| `consent.view.requested` | helper | `session_id` |
| `consent.view.granted` | sharer | `session_id`, `portal_session` (opaque portal handle, not the token) |
| `consent.view.denied` | sharer | `session_id`, `reason` (optional free text, or `declined`) |
| `control.requested` | helper | `session_id` |
| `control.granted` | sharer | `session_id` |
| `control.denied` | sharer | `session_id` |
| `control.released` | either | `session_id`, `reason` (`helper_done`, `sharer_revoked`, `timeout`) |
| `chat.message` | either | `text` (encrypted with p2panda-encryption for the session group; see note) |
| `media.started` | sharer | `session_id`, `mode` (`view` or `control`) |
| `media.stopped` | sharer | `session_id`, `reason` |
| `session.ended` | either | `session_id`, `reason` (`sharer_ended`, `helper_ended`, `error`) |
| `session.revoked` | sharer | `session_id`, `reason` |

Notes:

- `chat.message` payloads are encrypted for the two-member session
  group (`p2panda-encryption`, HPKE with post-compromise security).
  The event envelope (type, author, seq) stays in the clear so the log
  stays auditable; message text does not.
- `portal_session` in `consent.view.granted` records that a portal
  session existed, never the restore token. Persisted portal tokens
  are out of v1 (see section 4).
- `session.revoked` is written by the sharer as the last event before
  teardown. If the sharer's machine crashes mid-revoke, the log may
  end at `session.ended` without a revoke event; the portal session
  and the connection are still closed by the teardown itself. The log
  is evidence, not the enforcement mechanism.

### Storage

- Each endpoint stores its own copy of the log in SQLite
  (`p2panda-store`), under the user's data directory, per session.
- The relay never stores the log. The log is synced peer-to-peer only.
- Retention: explicit and user-visible (OPEN: default retention
  period and whether the user can delete their copy — deleting your
  own copy must not delete the peer's).

## 3. Message flow

The full attended flow, end to end. Each step names the state the
daemon is in and what the user sees.

1. **Helper generates a code.** Helper app -> daemon: "new session".
   Daemon generates `session_id`, `session_key`, identity key, derives
   `topic`, publishes the invitation blob, starts the 10-minute
   expiry. State: `WAITING_FOR_SHARER`. Helper app shows the code
   and a countdown.
2. **Sharer enters the code.** Sharer app -> daemon: code. Daemon
   derives `topic` and `enc_key`, fetches and decrypts the invitation.
   Failure (wrong code, expired, no blob) shows "that code did not
   work" and counts against the attempt cap. State: `DISCOVERED`.
3. **Connection.** Sharer daemon opens the iroh connection and
   completes the session-key proof. Both sides open the p2panda group
   and append `session.opened`. State: `CONNECTED`, no screen access.
4. **Consent for view.** Helper requests view. Sharer sees the portal
   dialog ("Let this person see your screen?") plus the in-app
   identity line (helper endpoint, session id). Deny ends the session
   here with `consent.view.denied`. Grant opens the portal
   RemoteDesktop session and appends `consent.view.granted`.
   State: `VIEWING`.
5. **View-only.** Frames flow over an iroh QUIC stream (or RDP
   tunneled through it — see section 4). Chat is available. No input
   is accepted from the helper at all: the daemon's input path is
   closed until control is granted, not merely unused.
6. **Request control.** Helper asks. Sharer sees a second, distinct
   prompt ("Let this person control your mouse and keyboard?"). Deny
   leaves the session in `VIEWING` with `control.denied` logged.
   Grant opens the libei input path and appends `control.granted`.
   State: `CONTROLLING`.
7. **End or revoke.** Either side ends the session at any time. The
   sharer's end/revoke is a single action that: closes the portal
   session, drops the iroh connection, appends `session.revoked` (or
   `session.ended`), and verifies the portal session is actually
   closed. If verification fails, the daemon reports it loudly rather
   than silently succeeding. Control can also be released back to
   view-only without ending the session (`control.released`).

## 4. Explicitly NOT in v1

- **Unattended access.** No "connect without someone at the
  keyboard". Stored credentials and lock-screen bypass are a separate
  design review, not a later flag.
- **Media choice is undecided.** Frames over iroh QUIC streams vs RDP
  tunneled through the iroh connection. Tunneling RDP wins on interop
  (any RDP client works, corral's IronRDP web client works, clipboard
  and file transfer come with the protocol) at the cost of RDP's
  complexity. Direct frame streaming wins on simplicity at the cost of
  inventing a screen protocol. Decide at the first prototype, after
  the pairing plus signaling slice works — not here.
- **File transfer.** No file push/pull in v1.
- **Clipboard sync.** Blocked on tuna-desktop#358 (the portal exposes
  no clipboard methods today). Comes after #358 lands.
- **Touch and keysym input.** Return NotSupported in Tuna's
  compositor today (tuna-desktop#358). Pointer plus keyboard only.
- **Persisted portal tokens (`persist_mode` restore tokens).** Every
  session starts with a fresh consent dialog in v1.
- **Fleet management / privilege sets.** This is a helpdesk tool, not
  an ARD-style fleet tool. No silent access, no per-device agents.
- **Windows and macOS helper clients.** Linux to Linux first. A
  Windows helper is the obvious second phase, and corral's IronRDP
  web client is the shortcut to it.
- **Voice, annotation, multi-helper sessions, browser helper client.**
  Phase two at the earliest.
- **LAN-only mode.** Planned (never touches a relay), not in the
  first slice.

## Open questions

1. **Attempt cap enforcement.** The sharer's daemon can cap joins
   against its own topic, but a distributed guessing attack goes
   through discovery first. Does the rendezvous need to rate-limit
   topic lookups, and can it do that without learning the topic?
   Needs a design pass with p2panda-discovery's PSI properties.
2. **Argon2id parameters.** Must be measured on the slowest hardware
   Tuna ships. Current values are a guess.
3. **Endpoint key rotation.** Should the iroh endpoint key be fresh
   per session (better privacy: no long-lived identifier for the
   relay to correlate) or stable per device (better UX: the helper
   can recognise a returning device)? Recommendation in the brief is
   fresh per session; confirm before the first prototype.
4. **Media choice.** RDP tunneling vs direct frame streaming
   (section 4). Decide at the first prototype.
5. **Log retention.** Default retention period, and the exact UX for
   deleting your copy of a session log.
6. **Code alphabet and length.** 8 characters is the sketch's choice.
   A QR code for the common case (helper and sharer can see each
   other's screens) would remove the typing entirely; decide whether
   v1 ships it.
7. **Relay fallback order.** Direct connection first, then iroh
   public relay. Is there ever a case where the daemon should prefer
   the relay (e.g. both sides behind symmetric NAT where hole
   punching is hopeless)? iroh handles this; confirm the behaviour
   empirically.
