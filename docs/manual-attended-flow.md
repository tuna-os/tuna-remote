# Manual Attended Flow Runbook (Issue #5)

This runbook covers the one deferred acceptance criterion for issue #5: running the full attended remote-support flow inside the `org.tunaos.Remote` Flatpak against a real `xdg-desktop-portal` (`RemoteDesktop` + `ScreenCast`), PipeWire, and `libei` session on a live GNOME or TunaOS Wayland desktop, with a person answering the portal consent dialogs.

> **Ready for a live run:** input delivery, the helper's mouse buttons and scroll, the relays, and pairing without a bootstrap node are on main.

> **Live mode:** the default launch and `--smoke-dir <DIR>` use `MockPortalBackend`, `InMemoryRendezvous` and in-memory audit stores (CI smoke runs and screenshots). To exercise the real portals, launch with `flatpak run org.tunaos.Remote --live` (or set `TUNA_REMOTE_LIVE=1`). Live mode uses `AshpdPortalBackend`, `P2pandaNetRendezvous` (extra bootstrap peers via `TUNA_REMOTE_BOOTSTRAP`, see [internet-pairing.md](internet-pairing.md)), `RelayPolicy::PublicDefault`, and audit stores at `~/.local/share/tuna-remote/audit-{helper,sharer}.db` (inside the Flatpak: `~/.var/app/org.tunaos.Remote/data/tuna-remote/`). No node runs until a code is issued or entered. If the stores cannot be opened, the app shows the error in a banner and the session buttons are disabled.

## 1. Prerequisites

### Machines and desktop environment

- **Two machines or two separate user sessions** on a Wayland desktop. The two machines may be two GNOME Wayland VMs:
  - **Sharer (being helped):** GNOME (46+) or TunaOS desktop running Wayland with `xdg-desktop-portal` (`xdg-desktop-portal-gnome` or Tuna's portal backend) supporting `RemoteDesktop`, `ScreenCast`, `Inhibit`, `Notification`, and EIS/`libei`.
  - **Helper (giving help):** A second machine or session running `org.tunaos.Remote` with GStreamer H.264 decode plugins available in the GNOME Flatpak runtime.

### Build and install `org.tunaos.Remote` locally from `packaging/`

Use the local development manifest [`packaging/flatpak/org.tunaos.Remote.yml`](../packaging/flatpak/org.tunaos.Remote.yml) (which builds from the local checkout via `type: dir`; [`packaging/flatpak/flathub/org.tunaos.Remote.yml`](../packaging/flatpak/flathub/org.tunaos.Remote.yml) is for tagged Flathub releases).

1. Ensure `flatpak`, `flatpak-builder`, and the Flathub remote are available, and install the GNOME 51 runtime/SDK and Rust extension declared in the manifest:

   ```sh
   flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
   flatpak install --user -y flathub \
     org.gnome.Platform//51 \
     org.gnome.Sdk//51 \
     org.freedesktop.Sdk.Extension.rust-stable//25.08
   ```

2. Build and install the Flatpak from the repository root (the manifest uses `packaging/flatpak/cargo-sources.json` for offline Cargo builds):

   ```sh
   flatpak-builder --user --install --force-clean build-dir packaging/flatpak/org.tunaos.Remote.yml
   ```

   Alternatively, export a single-file bundle as CI does and install it on both machines:

   ```sh
   flatpak-builder --repo=repo --force-clean build-dir packaging/flatpak/org.tunaos.Remote.yml
   flatpak build-bundle repo TunaOS-Remote-Linux-x86_64.flatpak org.tunaos.Remote
   flatpak install --user -y TunaOS-Remote-Linux-x86_64.flatpak
   ```

3. Launch the app on each machine:

   ```sh
   flatpak run org.tunaos.Remote --live
   ```

   (The Flatpak entrypoint is `/app/bin/tuna-remote`. Passing `--smoke-dir <DIR>` runs the automated single-window `MockPortalBackend` screenshot walkthrough instead of an interactive session.)

### Network, bootstrap, and iroh relay notes

- **Outbound-only connections:** Both peers use `iroh` QUIC (`tuna-remote/v1` ALPN), trying direct P2P hole-punching first and falling back to the public iroh relays (`DEFAULT_PUBLIC_RELAYS` in `crates/tuna-remote-protocol/src/wire.rs`). No inbound router ports need to be opened on either helper or sharer.
- **Bootstrap peers (`TUNA_REMOTE_BOOTSTRAP`):** optional. The code and the relays are enough for the two computers to find each other; see [internet-pairing.md](internet-pairing.md), which also has the standalone two-machine pairing test. To use a node of your own ([bootstrap-node.md](bootstrap-node.md)), pass it into the Flatpak:

  ```sh
  flatpak run --env=TUNA_REMOTE_BOOTSTRAP=<64-hex-node-id>@<ip:port> org.tunaos.Remote --live
  ```

- If testing on a LAN or behind restrictive NAT/firewalls, note in the results whether the session connected directly or via a public iroh relay (and confirm that the start pages mention the relay and that **Privacy and Limits** explains it).

---

## 2. Live Attended Flow Checklist

Run these steps in order with the **Helper** in the **Give Help** view and the **Sharer** in the **Get Help** view.

1. **Code (`WAITING_FOR_SHARER`)**
   - **Action:** In the Helper's **Give Help** view, click **Create Code**.
   - **Expected result:** `DaemonSession::new_helper` creates a `session_id` and 8-character Crockford base32 pairing code (e.g. `7K3Q-9F2M`). The UI displays the code, `Expires in 10:00` counting down (`PAIRING_TTL_MS = 600_000` ms), the **Session ID** and **Helper’s Computer** rows, and the buttons **Cancel** and **Copy Code**.
   - **Result:** `[ ] Pass  [ ] Fail`

2. **Connect (`DISCOVERED` -> `CONNECTED`)**
   - **Action:** Read the 8-character code out of band to the Sharer. In the Sharer's **Get Help** view, enter the code in **Pairing Code** and click **Connect**.
   - **Expected result:** Confidential discovery resolves the invitation (`DISCOVERED`), iroh QUIC completes mutual `session_key` authentication, and both daemons open the 2-member `p2panda-auth` group (`CONNECTED`).
     - Sharer UI shows the **Session ID** and **Helper’s Computer** rows and opens the **Share Your Screen?** dialog, which repeats them.
     - Helper UI shows **Connected** with `"Waiting for the other person to share their screen."` and the same two values.
   - **Result:** `[ ] Pass  [ ] Fail`

3. **Consent — in-app and real `xdg-desktop-portal` dialog (`CONNECTED` -> `VIEWING`)**
   - **Action:** Verify out of band that the Sharer's displayed session ID and endpoint match the Helper's. On the Sharer's in-app prompt (**Share Your Screen?**), click **Share Screen**. Then answer the real GNOME / TunaOS `xdg-desktop-portal` system confirmation dialog by selecting a monitor or window and approving the share.
   - **Expected result:** `AshpdPortalBackend::open_view_session` runs `RemoteDesktop` (`CreateSession`, `SelectDevices` for keyboard + pointer with `PersistMode::DoNot`) and `ScreenCast` (`SelectSources` for monitor + window, `CursorMode::EMBEDDED`, `PersistMode::DoNot`, `Start`), opens the PipeWire FD, acquires session idle/suspend inhibition, and shows the `"Screen sharing active"` desktop notification. No restore token is persisted.
   - **Result:** `[ ] Pass  [ ] Fail`

4. **View (`VIEWING`)**
   - **Action:** Observe the Helper's viewer (`gtk4::Picture`), session bar, and encrypted chat on both sides while the Sharer moves a window on their desktop. Do **not** grant control yet.
   - **Expected result:**
     - Sharer status reads **Sharing Your Screen**; system top bar shows an active screen-sharing indicator.
     - Helper status reads **View Only**, live H.264 frames from PipeWire render smoothly in the viewer, and **Request Control** becomes sensitive.
     - Sending a message works in both directions. The Helper opens the chat with the **Chat** button; it also opens when a message arrives.
   - **Result:** `[ ] Pass  [ ] Fail`

5. **Request and grant control (`VIEWING` -> `CONTROLLING`)**
   - **Action:** In the Helper's **Give Help** view, click **Request Control**. The Sharer must have turned on **Allow Remote Interaction** in the system dialog of step 3; otherwise granting control fails with a message that says so. On the Sharer's second, distinct prompt (**Allow Control?**), click **Allow Control** (it becomes active after a second).
   - **Expected result:** Helper cannot control until this second approval completes. On approval, `grant_control_consent` calls `RemoteDesktop::connect_to_eis` to open the `libei` (`reis`) input socket, promotes the `p2panda-auth` group permission to `Write`, logs `control.granted`, sends the `"Remote control granted"` notification, and enters `CONTROLLING`. Helper status changes to **You Have Control**, with a coloured frame around the screen; Sharer status changes to **Your Helper Has Control**. **Stop Control** on the Sharer returns both to view-only without ending the session; the Helper can ask again after 10 seconds.
   - **Result:** `[ ] Pass  [ ] Fail`

6. **Pointer and keyboard input (`CONTROLLING`)**
   - **Action:** Click inside the Helper's viewer, move the cursor, left/right-click, scroll, and type text into an open window on the Sharer's screen. Press `F10` and `Ctrl+Q` too.
   - **Expected result:** Pointer motion (`PointerMotionAbsolute`), clicks (`PointerButton`), scroll (`PointerAxis`), and keyboard keys (`KeyboardKey`) reach the Sharer's desktop via `libei` and produce the expected actions. `F10` and `Ctrl+Q` act there and not on the Helper's app.
   - **Result:** `[ ] Pass  [ ] Fail`

7. **End / Revoke (`ENDED`)**
   - **Action:** In the Sharer's **Get Help** view, click **End Session** (and in a second quick pass, verify Helper's **End Session** also ends cleanly).
   - **Expected result:**
     - `DaemonSession::revoke` transitions to `ENDED` (`revoked: true`), revokes the `p2panda-auth` group, drops the iroh QUIC connection, zeroizes `session_key` and ephemeral chat/identity keys, closes the portal session (`session.close()`) and `libei` context, verifies closure (`verify_session_closed`), appends `session.revoked`, and shows a **Session Ended** toast plus the `"Support session ended"` notification.
     - The system screen-share/remote-desktop indicator disappears from the Sharer's top bar.
     - Helper receives `Ended` and can no longer view frames or send input.
     - The **History** view lists the session with `signatures verified` (and **Delete Log** removes only the local device's copy).
   - **Result:** `[ ] Pass  [ ] Fail`

---

## 3. Negative Checks

1. **Screen locked during consent**
   - **Action:** Do this twice, each time from a fresh session in `CONNECTED`.
     1. *Locked first:* run `sleep 5; loginctl lock-session` in a terminal on the Sharer, and click **Share Screen** just as the screen locks. This is a matter of timing: if the system dialog opens first, it counts as the second case.
     2. *Locked while the dialog is open:* click **Share Screen**, leave the system dialog unanswered, and lock the screen (e.g. `Super+L`).

     Unlock after the Helper shows that sharing did not start.
   - **Expected result:** `AshpdPortalBackend` learns of the lock from the portal's `Inhibit` monitor and returns `PortalError::ScreenLocked` (`"screen sharing blocked because the screen is locked"`). In the first case the system dialog never appears; in the second the wait ends at once and the dialog is gone after unlocking. `consent.view.denied` is appended to the audit log, and the Sharer UI fails loudly with `"Your screen is locked. Unlock your screen before sharing it with a helper."` — it does **not** hang or retry silently.
   - **Result:** `[ ] Pass  [ ] Fail`

2. **Portal dialog denied**
   - **Action:** On a fresh session in `CONNECTED`, click **Share Screen** in the Sharer's in-app prompt, then click **Cancel** / **Deny** in the `xdg-desktop-portal` system confirmation dialog.
   - **Expected result:** `AshpdPortalBackend` returns `PortalError::UserDenied`, `consent.view.denied` is logged, the Sharer UI shows `"Screen sharing was not started because permission was declined in the system dialog."`, and the Helper UI shows `"The other person declined to share their screen."`. No video stream starts and there is no silent retry. (Also verify clicking **Decline** in the in-app dialog ends the session with `"You declined screen sharing. The session has ended."`.)
   - **Result:** `[ ] Pass  [ ] Fail`

3. **Input sent while `VIEWING` has no effect**
   - **Action:** In `VIEWING` (before clicking **Request Control**, and again after the Sharer clicks **Keep View Only** on a control request), move the mouse, click, and press keys inside the Helper's viewer.
   - **Expected result:** The Helper UI withholds input (`can_send_input() == false`), and on the Sharer daemon `DaemonSession::handle_remote_input` enforces the 3-point `ConsentTriad`, drops any incoming `InputEvent` immediately without queuing, increments `dropped_input_attempts`, and logs `"dropped remote input outside authorized CONTROLLING state"` at `WARN` level (for the 1st, 2nd, 4th, 8th… dropped event, with the total). Nothing moves or types on the Sharer's desktop, and nothing replays later if control is subsequently granted.
   - **Result:** `[ ] Pass  [ ] Fail`

4. **Ending while the system dialog is open**
   - **Action:** On a fresh session in `CONNECTED`, click **Share Screen**, leave the system dialog unanswered, and click **End Session** in the Sharer's window.
   - **Expected result:** The system dialog disappears, both sides show that the session ended, and no sharing indicator appears.
   - **Result:** `[ ] Pass  [ ] Fail`

5. **Touch, keysym, and clipboard controls are absent (`tuna-desktop#358`)**
   - **Action:** Open **Main Menu › Privacy and Limits** and **Main Menu › About Remote › Troubleshooting › Debugging Information**, and look at all controls in **Get Help** and **Give Help**.
   - **Expected result:** The debugging information reports `Touch input: Not supported yet (needs tuna-desktop#358)` and `Clipboard sync: Not supported yet (needs tuna-desktop#358)`, **Privacy and Limits** states that clipboard sync and touch input are not included in this version, and no touch, keysym, or clipboard controls appear anywhere in the UI.
   - **Result:** `[ ] Pass  [ ] Fail`

6. **App killed right after revoke**
   - **Action:** While sharing, click **End Session** on the Sharer and right after that run `flatpak kill org.tunaos.Remote` on the Sharer.
   - **Expected result:** GNOME's sharing indicator disappears from the Sharer's top bar, and the Helper can no longer view or control the screen.
   - **Result:** `[ ] Pass  [ ] Fail`

---

## 4. Sandbox Check

Run on the Sharer (and Helper) machine:

```sh
flatpak info --show-permissions org.tunaos.Remote
```

Verify the output against [`packaging/flatpak/org.tunaos.Remote.yml`](../packaging/flatpak/org.tunaos.Remote.yml):

- **Allowed (`[Context]` / `[Session Bus Policy]`):**
  - `shared=network;ipc;`
  - `sockets=wayland;fallback-x11;`
  - `devices=dri;`
  - `org.freedesktop.portal.Desktop=talk`
- **Confirm absent:**
  - No `[System Bus Policy]` / `system-bus` access
  - No PipeWire socket (`pipewire` not in `sockets=`)
  - No `/dev/uinput`, `devices=all`, or `devices=input`
  - No `[Environment]` / `--filesystem=` overrides beyond the manifest (audit logs stay inside sandboxed `$XDG_DATA_HOME/tuna-remote`)

- **Result:** `[ ] Pass  [ ] Fail`

---

## 5. Results Template (paste into issue #5)

```markdown
### Manual Attended Flow Results (#5)

- **Date:** YYYY-MM-DD
- **App commit:** `<git rev-parse --short HEAD>` (`flatpak info org.tunaos.Remote` commit: `<commit>`)
- **Sharer OS / desktop / compositor:** <e.g. TunaOS / GNOME Shell XX.Y / Mutter Wayland / xdg-desktop-portal X.Y>
- **Helper OS / desktop / compositor:** <e.g. Fedora / GNOME Shell XX.Y>
- **Network / relay path:** <direct P2P | iroh public relay | TUNA_REMOTE_BOOTSTRAP=...>

#### Attended Flow
- [ ] Pass / [ ] Fail — Step 1: Code (`WAITING_FOR_SHARER`)
- [ ] Pass / [ ] Fail — Step 2: Connect (`DISCOVERED` -> `CONNECTED`)
- [ ] Pass / [ ] Fail — Step 3: Consent (`xdg-desktop-portal` dialog answered by person -> `VIEWING`)
- [ ] Pass / [ ] Fail — Step 4: View (`VIEWING`, live H.264 frames + chat)
- [ ] Pass / [ ] Fail — Step 5: Request & grant control (`VIEWING` -> `CONTROLLING`)
- [ ] Pass / [ ] Fail — Step 6: Pointer & keyboard input (`CONTROLLING`)
- [ ] Pass / [ ] Fail — Step 7: End / Revoke (`ENDED`, indicator gone, verified audit log)

#### Negative Checks
- [ ] Pass / [ ] Fail — Screen locked before or during the system dialog fails loudly
- [ ] Pass / [ ] Fail — Portal dialog denied fails loudly with no silent retry
- [ ] Pass / [ ] Fail — Input sent while `VIEWING` has no effect (dropped, not queued)
- [ ] Pass / [ ] Fail — **End Session** while the system dialog is open withdraws the dialog
- [ ] Pass / [ ] Fail — Touch, keysym, and clipboard controls absent (`tuna-desktop#358`)
- [ ] Pass / [ ] Fail — App killed right after **End Session**: GNOME's sharing indicator disappears

#### Sandbox Check
- [ ] Pass / [ ] Fail — `flatpak info --show-permissions org.tunaos.Remote` matches manifest (no system-bus, no PipeWire socket, no `/dev/uinput`)

#### Notes / Failures
- <add any observed logs, UI screenshots, or portal version notes>
```
