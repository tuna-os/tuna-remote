//! Pure UI state models, untrusted-input sanitizers, formatting, and
//! plain-language copy controllers for the GTK4/libadwaita app (issues #7, #8, #9).
//!
//! Kept free of GTK widget dependencies so every security-relevant UI invariant
//! (countdown, error collapsing, identity verification line, sanitized chat,
//! honest v1 limit notices, and local-only audit deletion) is unit-tested
//! without requiring a live display server.

use std::collections::VecDeque;

use tuna_remote_daemon::audit::StoredSessionSummary;
use tuna_remote_daemon::tuna_desktop::DesktopCapabilities;
use tuna_remote_protocol::{
    InputEvent, PairingCode, SessionState, MAX_CHAT_TEXT_BYTES, PAIRING_TTL_MS,
    USER_FACING_CODE_ERROR,
};

pub const VIEW_CONSENT_TITLE: &str = "Share Your Screen?";
pub const VIEW_CONSENT_BODY: &str = "Ask your helper to read out their security code, and share only if it is the same as yours. They can only watch and chat; using your mouse and keyboard needs a second approval.\n\nThe system then asks what to share. Turn on “Allow Remote Interaction” there if you may want to give control later.";

pub const CONTROL_CONSENT_TITLE: &str = "Allow Control?";
pub const CONTROL_CONSENT_BODY: &str = "Your helper asks to use your mouse and keyboard. They will be able to click and type on your desktop. You can take control back at any time with Stop Control, or stop everything with End Session.";

pub const MAX_CHAT_HISTORY: usize = 200;

/// Lines that one message may start. Further line breaks become spaces.
pub const MAX_CHAT_LINES: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiChatMessage {
    pub sender_label: String,
    pub text: String,
    pub ts_ms: u64,
}

/// Sanitize and bound untrusted peer chat text before rendering in GTK/Pango (`#7`, `#8`).
///
/// Enforces `MAX_CHAT_TEXT_BYTES` and `MAX_CHAT_LINES`, and strips ASCII control characters other than newline/tab
/// so peer data cannot inject control sequences or cause unbounded allocations.
pub fn sanitize_untrusted_chat(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_CHAT_TEXT_BYTES));
    let mut lines = 1;
    for ch in raw.chars() {
        // Pango also breaks lines at the Unicode line and paragraph separators.
        let ch = match ch {
            '\n' | '\u{2028}' | '\u{2029}' if lines < MAX_CHAT_LINES => {
                lines += 1;
                '\n'
            }
            '\n' | '\u{2028}' | '\u{2029}' => ' ',
            other => other,
        };
        if out.len() + ch.len_utf8() > MAX_CHAT_TEXT_BYTES {
            break;
        }
        if ch == '\n' || ch == '\t' || (!ch.is_control() && ch != '\u{007f}') {
            out.push(ch);
        }
    }
    out
}

/// What both people compare, out of band, before the sharer shares the screen (`#8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub session_id: String,
    /// The same on both sides only if they are connected to each other
    /// ([`tuna_remote_protocol::security_code`]). `None` until somebody is connected.
    pub security_code: Option<String>,
}

/// Format remaining pairing TTL in `MM:SS`.
pub fn format_countdown(remaining_ms: u64) -> String {
    let total_secs = remaining_ms / 1000;
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    format!("{mins:02}:{secs:02}")
}

/// Map a point on the viewer widget to normalized `[0, 1]` coordinates of a video
/// frame drawn scaled-to-fit and centred (`ContentFit::Contain`).
///
/// Returns `None` in the letterbox/pillarbox bars, and for non-finite input or
/// sizes that are not positive.
pub fn viewer_point_to_norm(
    x: f64,
    y: f64,
    widget_w: f64,
    widget_h: f64,
    frame_w: f64,
    frame_h: f64,
) -> Option<(f64, f64)> {
    // Absorbs float rounding at the edges of the picture.
    const EDGE: f64 = 1e-9;

    let valid_size = |v: f64| v.is_finite() && v > 0.0;
    if !(x.is_finite() && y.is_finite())
        || ![widget_w, widget_h, frame_w, frame_h]
            .into_iter()
            .all(valid_size)
    {
        return None;
    }
    let scale = (widget_w / frame_w).min(widget_h / frame_h);
    let (image_w, image_h) = (frame_w * scale, frame_h * scale);
    let x_norm = (x - (widget_w - image_w) / 2.0) / image_w;
    let y_norm = (y - (widget_h - image_h) / 2.0) / image_h;
    let on_image = |v: &f64| (-EDGE..=1.0 + EDGE).contains(v);
    (on_image(&x_norm) && on_image(&y_norm))
        .then_some((x_norm.clamp(0.0, 1.0), y_norm.clamp(0.0, 1.0)))
}

/// Translate a GDK mouse button number to its Linux evdev code (`BTN_*`).
pub fn gdk_button_to_evdev(button: u32) -> Option<u32> {
    match button {
        1 => Some(0x110), // BTN_LEFT
        2 => Some(0x112), // BTN_MIDDLE
        3 => Some(0x111), // BTN_RIGHT
        8 => Some(0x113), // BTN_SIDE
        9 => Some(0x114), // BTN_EXTRA
        _ => None,
    }
}

/// Unit of a scroll delta; mirrors `gdk::ScrollUnit` without depending on GTK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollDeltaUnit {
    /// Mouse wheel detents.
    Wheel,
    /// Logical pixels (touchpads).
    Surface,
}

/// Logical pixels sent for one wheel detent.
const WHEEL_STEP_PX: f64 = 10.0;

/// Largest scroll distance forwarded for a single event, per axis.
pub const MAX_SCROLL_PX: f64 = 1000.0;

/// Convert GDK scroll deltas to `InputEvent::PointerAxis` `(dx, dy)`: logical
/// pixels, positive = right/down. `None` when there is nothing valid to send.
pub fn scroll_to_axis(dx: f64, dy: f64, unit: ScrollDeltaUnit) -> Option<(f64, f64)> {
    if !(dx.is_finite() && dy.is_finite()) || (dx == 0.0 && dy == 0.0) {
        return None;
    }
    let factor = match unit {
        ScrollDeltaUnit::Wheel => WHEEL_STEP_PX,
        ScrollDeltaUnit::Surface => 1.0,
    };
    let px = |delta: f64| (delta * factor).clamp(-MAX_SCROLL_PX, MAX_SCROLL_PX);
    Some((px(dx), px(dy)))
}

/// Stages of a session as the helper sees them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperPage {
    Start,
    Creating,
    Code,
    Connected,
    Viewer,
}

/// Stages of a session as the sharer sees them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharerPage {
    Start,
    Connecting,
    Connected,
    Sharing,
}

/// Helper-side UI state machine (`#7`).
#[derive(Clone, Debug)]
pub struct HelperUiModel {
    /// What the helper tells the sharer to compare.
    pub identity: Option<PeerIdentity>,
    pub pairing_code_display: Option<String>,
    pub remaining_ms: u64,
    pub expired: bool,
    pub state: SessionState,
    pub control_pending: bool,
    /// Something the user should read, shown until dismissed or the next session.
    pub notice: Option<String>,
    /// A session is being prepared; there is no code yet.
    pub creating: bool,
    pub chat: VecDeque<UiChatMessage>,
}

impl Default for HelperUiModel {
    fn default() -> Self {
        Self {
            identity: None,
            pairing_code_display: None,
            remaining_ms: PAIRING_TTL_MS,
            expired: false,
            state: SessionState::WaitingForSharer,
            control_pending: false,
            notice: None,
            creating: false,
            chat: VecDeque::new(),
        }
    }
}

impl HelperUiModel {
    pub fn on_code_issued(&mut self, session_id: &str, code: &PairingCode) {
        self.identity = Some(PeerIdentity {
            session_id: session_id.to_owned(),
            security_code: None,
        });
        self.pairing_code_display = Some(code.formatted());
        self.remaining_ms = PAIRING_TTL_MS;
        self.expired = false;
        self.state = SessionState::WaitingForSharer;
        self.control_pending = false;
        self.creating = false;
        self.notice = None;
        self.chat.clear();
    }

    pub fn on_peer_connected(&mut self, security_code: &str) {
        self.state = SessionState::Connected;
        if let Some(identity) = &mut self.identity {
            identity.security_code = Some(security_code.to_owned());
        }
    }

    /// The stage of the session that the window shows.
    pub fn page(&self) -> HelperPage {
        match self.state {
            _ if self.creating => HelperPage::Creating,
            SessionState::WaitingForSharer if self.identity.is_some() => HelperPage::Code,
            SessionState::WaitingForSharer | SessionState::Ended { .. } => HelperPage::Start,
            SessionState::Discovered | SessionState::Connected => HelperPage::Connected,
            SessionState::Viewing | SessionState::Controlling => HelperPage::Viewer,
        }
    }

    pub fn tick_ms(&mut self, elapsed_ms: u64) {
        if self.state == SessionState::WaitingForSharer && !self.expired {
            self.remaining_ms = self.remaining_ms.saturating_sub(elapsed_ms);
            if self.remaining_ms == 0 {
                self.expired = true;
            }
        }
    }

    pub fn can_request_control(&self) -> bool {
        self.state == SessionState::Viewing && !self.control_pending
    }

    pub fn can_send_input(&self) -> bool {
        self.state == SessionState::Controlling
    }

    pub fn on_control_requested(&mut self) {
        if self.can_request_control() {
            self.control_pending = true;
        }
    }

    pub fn on_control_response(&mut self, granted: bool) {
        self.control_pending = false;
        self.state = if granted {
            SessionState::Controlling
        } else {
            SessionState::Viewing
        };
    }

    pub fn push_untrusted_chat(&mut self, sender_label: &str, raw_text: &str, ts_ms: u64) {
        if self.chat.len() >= MAX_CHAT_HISTORY {
            self.chat.pop_front();
        }
        self.chat.push_back(UiChatMessage {
            sender_label: sanitize_untrusted_chat(sender_label),
            text: sanitize_untrusted_chat(raw_text),
            ts_ms,
        });
    }
}

/// Buttons and keys the helper has sent as pressed but not yet as released.
#[derive(Clone, Debug, Default)]
pub struct HeldInput {
    /// The release event owed for each held button or key, oldest first.
    owed: Vec<InputEvent>,
}

impl HeldInput {
    /// Record an event that is about to be sent. Returns false for a release whose
    /// press was never sent, which must not be sent either.
    pub fn observe(&mut self, ev: &InputEvent) -> bool {
        let (release, pressed) = match *ev {
            InputEvent::PointerButton { button, pressed } => (
                InputEvent::PointerButton {
                    button,
                    pressed: false,
                },
                pressed,
            ),
            InputEvent::KeyboardKey { keycode, pressed } => (
                InputEvent::KeyboardKey {
                    keycode,
                    pressed: false,
                },
                pressed,
            ),
            InputEvent::PointerMotionAbsolute { .. } | InputEvent::PointerAxis { .. } => {
                return true
            }
        };
        let held = self.owed.iter().position(|e| *e == release);
        match (pressed, held) {
            (true, None) => self.owed.push(release),
            (true, Some(_)) => {}
            (false, Some(i)) => {
                self.owed.remove(i);
            }
            (false, None) => return false,
        }
        true
    }

    /// Release events still owed, most recently pressed first.
    pub fn owed_releases(&self) -> Vec<InputEvent> {
        self.owed.iter().rev().copied().collect()
    }

    /// Forget everything held, for when input can no longer be sent.
    pub fn clear(&mut self) {
        self.owed.clear();
    }
}

/// Sharer-side UI state machine (`#8`).
#[derive(Clone, Debug)]
pub struct SharerUiModel {
    pub state: SessionState,
    pub code_error: Option<String>,
    /// For the sharer to compare with the helper.
    pub identity: Option<PeerIdentity>,
    /// A code was sent off to be looked up.
    pub connecting: bool,
    pub pending_view_prompt: bool,
    pub pending_control_prompt: bool,
    pub failure_notice: Option<String>,
    pub revoke_error_loud: Option<String>,
    pub chat: VecDeque<UiChatMessage>,
}

impl Default for SharerUiModel {
    fn default() -> Self {
        Self {
            state: SessionState::WaitingForSharer,
            code_error: None,
            identity: None,
            connecting: false,
            pending_view_prompt: false,
            pending_control_prompt: false,
            failure_notice: None,
            revoke_error_loud: None,
            chat: VecDeque::new(),
        }
    }
}

impl SharerUiModel {
    /// Validate user-entered code locally, collapsing all parse errors to `"that code did not work"`.
    pub fn validate_code_input(&mut self, raw: &str) -> Option<PairingCode> {
        match PairingCode::parse(raw) {
            Ok(code) => {
                self.code_error = None;
                Some(code)
            }
            Err(_) => {
                self.code_error = Some(USER_FACING_CODE_ERROR.to_owned());
                None
            }
        }
    }

    /// A code was accepted locally and is being looked up. Clears what the last session left.
    pub fn on_connecting(&mut self) {
        *self = Self {
            connecting: true,
            ..Self::default()
        };
    }

    /// The stage of the session that the window shows.
    pub fn page(&self) -> SharerPage {
        match self.state {
            _ if self.connecting => SharerPage::Connecting,
            SessionState::WaitingForSharer | SessionState::Ended { .. } => SharerPage::Start,
            SessionState::Discovered | SessionState::Connected => SharerPage::Connected,
            SessionState::Viewing | SessionState::Controlling => SharerPage::Sharing,
        }
    }

    /// What the user should read, most serious first.
    pub fn notice(&self) -> Option<&str> {
        self.revoke_error_loud
            .as_deref()
            .or(self.failure_notice.as_deref())
    }

    pub fn dismiss_notice(&mut self) {
        self.revoke_error_loud = None;
        self.failure_notice = None;
    }

    /// Keep the identity for the out-of-band comparison, before any consent prompt.
    pub fn on_peer_connected(&mut self, session_id: &str, security_code: &str) {
        self.state = SessionState::Connected;
        self.connecting = false;
        self.identity = Some(PeerIdentity {
            session_id: session_id.to_owned(),
            security_code: Some(security_code.to_owned()),
        });
        self.pending_view_prompt = true;
    }

    pub fn on_locked_screen_blocked(&mut self) {
        self.failure_notice = Some(
            "Your screen is locked. Unlock your screen before sharing it with a helper.".into(),
        );
    }

    pub fn on_portal_denied(&mut self) {
        self.failure_notice = Some(
            "Screen sharing was not started because permission was declined in the system dialog."
                .into(),
        );
    }

    pub fn on_revoke_result(&mut self, verified_closed: Result<(), String>) {
        self.state = SessionState::Ended { revoked: true };
        self.pending_view_prompt = false;
        self.pending_control_prompt = false;
        if let Err(err) = verified_closed {
            self.revoke_error_loud = Some(format!(
                "Warning: session was disconnected, but portal closure could not be verified ({err}). Check your system screen-share indicator."
            ));
        } else {
            self.revoke_error_loud = None;
        }
    }

    pub fn push_untrusted_chat(&mut self, sender_label: &str, raw_text: &str, ts_ms: u64) {
        if self.chat.len() >= MAX_CHAT_HISTORY {
            self.chat.pop_front();
        }
        self.chat.push_back(UiChatMessage {
            sender_label: sanitize_untrusted_chat(sender_label),
            text: sanitize_untrusted_chat(raw_text),
            ts_ms,
        });
    }
}

/// The line under a past session in the history.
pub fn history_subtitle(role: &str, s: &StoredSessionSummary) -> String {
    let check = if s.verified {
        "signatures verified"
    } else {
        "signature check failed"
    };
    format!(
        "{role} · {} · {} events, {check}",
        s.session_id, s.event_count
    )
}

/// Plain-language rows `(title, subtitle)` describing probed desktop capabilities.
pub fn capability_rows(caps: &DesktopCapabilities) -> Vec<(&'static str, String)> {
    use tuna_remote_daemon::tuna_desktop::DesktopFlavor;
    let yn = |b: bool, yes: &str, no: &str| if b { yes } else { no }.to_string();
    vec![
        (
            "Desktop",
            match caps.flavor {
                DesktopFlavor::TunaDesktop => "TunaOS desktop",
                DesktopFlavor::Gnome => "GNOME",
                DesktopFlavor::OtherWayland => "Other Wayland desktop",
            }
            .to_string(),
        ),
        (
            "Pointer control",
            yn(caps.pointer_supported, "Supported", "Not supported"),
        ),
        (
            "Keyboard control",
            yn(caps.keyboard_supported, "Supported", "Not supported"),
        ),
        (
            "Touch input",
            yn(
                caps.touch_supported,
                "Supported",
                "Not supported yet (needs tuna-desktop#358)",
            ),
        ),
        (
            "Clipboard sync",
            yn(
                caps.clipboard_supported,
                "Supported",
                "Not supported yet (needs tuna-desktop#358)",
            ),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_failure_notices_are_distinct_and_plain() {
        let mut locked = SharerUiModel::default();
        locked.on_locked_screen_blocked();
        let mut denied = SharerUiModel::default();
        denied.on_portal_denied();
        assert!(locked.failure_notice.as_deref().unwrap().contains("locked"));
        assert!(denied
            .failure_notice
            .as_deref()
            .unwrap()
            .contains("declined"));
        assert_ne!(locked.failure_notice, denied.failure_notice);
    }

    #[test]
    fn capability_rows_map_probe_to_text() {
        use tuna_remote_daemon::tuna_desktop::DesktopFlavor;
        let mut caps = DesktopCapabilities {
            flavor: DesktopFlavor::Gnome,
            pointer_supported: true,
            keyboard_supported: false,
            touch_supported: false,
            clipboard_supported: true,
            color_scheme_prefer_dark: false,
        };
        let rows = capability_rows(&caps);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0], ("Desktop", "GNOME".to_string()));
        assert_eq!(rows[1].1, "Supported");
        assert_eq!(rows[2].1, "Not supported");
        assert!(rows[3].1.contains("tuna-desktop#358"));
        assert_eq!(rows[4].1, "Supported");
        caps.flavor = DesktopFlavor::TunaDesktop;
        assert_eq!(capability_rows(&caps)[0].1, "TunaOS desktop");
    }

    #[test]
    fn helper_model_enforces_expiry_view_only_and_bounded_chat() {
        let mut ui = HelperUiModel::default();
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        ui.on_code_issued("sr-UI001", &code);
        assert_eq!(ui.pairing_code_display.as_deref(), Some("7K3Q-9F2M"));
        assert!(!ui.can_request_control());
        assert!(!ui.can_send_input());

        assert_eq!(format_countdown(ui.remaining_ms), "10:00");
        ui.tick_ms(PAIRING_TTL_MS);
        assert!(ui.expired);

        ui.state = SessionState::Viewing;
        assert!(ui.can_request_control());
        assert!(!ui.can_send_input());

        ui.on_control_requested();
        assert!(ui.control_pending);
        ui.on_control_response(false);
        assert!(!ui.can_send_input());
        assert_eq!(ui.page(), HelperPage::Viewer);

        ui.on_control_requested();
        ui.on_control_response(true);
        assert!(ui.can_send_input());

        // Control chars and oversize peer chat are stripped/bounded
        let dirty = format!("hi\x07\x1b[31m{}", "a".repeat(MAX_CHAT_TEXT_BYTES + 100));
        ui.push_untrusted_chat("Sharer", &dirty, 100);
        let msg = ui.chat.back().unwrap();
        assert!(!msg.text.contains('\x07'));
        assert!(!msg.text.contains('\x1b'));
        assert!(msg.text.len() <= MAX_CHAT_TEXT_BYTES);
    }

    #[test]
    fn a_chat_message_has_a_limited_number_of_lines() {
        for line_break in ["\n", "\u{2028}", "\u{2029}", "\r\n"] {
            let text = sanitize_untrusted_chat(&(line_break.repeat(1_000) + "end"));
            assert_eq!(text.lines().count(), MAX_CHAT_LINES, "{line_break:?}");
            assert!(text.ends_with("end") && !text.contains(['\u{2028}', '\u{2029}']));
        }
        assert_eq!(sanitize_untrusted_chat("one\ntwo"), "one\ntwo");
    }

    #[test]
    fn sharer_model_collapses_code_errors_and_surfaces_identity_and_loud_revoke() {
        let mut ui = SharerUiModel::default();
        assert!(ui.validate_code_input("bad-code-I").is_none());
        assert_eq!(ui.code_error.as_deref(), Some(USER_FACING_CODE_ERROR));

        assert!(ui.validate_code_input("7k3q 9f2m").is_some());
        assert!(ui.code_error.is_none());

        ui.on_connecting();
        assert_eq!(ui.page(), SharerPage::Connecting);
        ui.on_peer_connected("sr-UI001", "1234 5678");
        assert_eq!(ui.page(), SharerPage::Connected);
        let identity = ui.identity.as_ref().unwrap();
        assert_eq!(identity.session_id, "sr-UI001");
        assert_eq!(identity.security_code.as_deref(), Some("1234 5678"));

        ui.on_revoke_result(Err("portal still open".into()));
        assert!(ui
            .revoke_error_loud
            .as_ref()
            .unwrap()
            .contains("portal closure could not be verified"));
        // Outranks other failures, and the next session starts clean.
        ui.failure_notice = Some("other".into());
        assert_eq!(ui.notice(), ui.revoke_error_loud.as_deref());
        ui.on_connecting();
        assert_eq!(ui.notice(), None);
        assert!(ui.identity.is_none());
    }

    #[test]
    fn helper_pages_follow_the_session_and_chat_does_not_outlive_it() {
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let mut ui = HelperUiModel::default();
        assert_eq!(ui.page(), HelperPage::Start);
        ui.creating = true;
        assert_eq!(ui.page(), HelperPage::Creating);
        ui.on_code_issued("sr-1", &code);
        assert_eq!(ui.page(), HelperPage::Code);
        assert_eq!(ui.identity.as_ref().unwrap().security_code, None);
        ui.on_peer_connected("1234 5678");
        assert_eq!(ui.page(), HelperPage::Connected);
        let shown = ui.identity.as_ref().unwrap().security_code.as_deref();
        assert_eq!(shown, Some("1234 5678"));
        ui.state = SessionState::Controlling;
        assert_eq!(ui.page(), HelperPage::Viewer);
        ui.push_untrusted_chat("Sharer", "secret", 1);
        ui.state = SessionState::Ended { revoked: true };
        assert_eq!(ui.page(), HelperPage::Start);
        ui.on_code_issued("sr-2", &code);
        assert!(ui.chat.is_empty());
    }

    #[test]
    fn viewer_point_maps_exact_fit_and_corners() {
        // Same aspect ratio: the image fills the widget.
        let at = |x, y| viewer_point_to_norm(x, y, 640.0, 360.0, 1920.0, 1080.0);
        assert_eq!(at(0.0, 0.0), Some((0.0, 0.0)));
        assert_eq!(at(640.0, 360.0), Some((1.0, 1.0)));
        assert_eq!(at(640.0, 0.0), Some((1.0, 0.0)));
        assert_eq!(at(320.0, 90.0), Some((0.5, 0.25)));
        assert_eq!(at(-1.0, 10.0), None);
        assert_eq!(at(10.0, 361.0), None);
    }

    #[test]
    fn viewer_point_excludes_pillarbox_and_letterbox_bars() {
        // Square frame in a wide widget: drawn 100x100 at x = 50..150.
        let pillar = |x, y| viewer_point_to_norm(x, y, 200.0, 100.0, 50.0, 50.0);
        assert_eq!(pillar(50.0, 0.0), Some((0.0, 0.0)));
        assert_eq!(pillar(150.0, 100.0), Some((1.0, 1.0)));
        assert_eq!(pillar(75.0, 50.0), Some((0.25, 0.5)));
        assert_eq!(pillar(49.0, 50.0), None);
        assert_eq!(pillar(151.0, 50.0), None);

        // Wide frame in a square widget: drawn 100x50 at y = 25..75.
        let letter = |x, y| viewer_point_to_norm(x, y, 100.0, 100.0, 400.0, 200.0);
        assert_eq!(letter(0.0, 25.0), Some((0.0, 0.0)));
        assert_eq!(letter(100.0, 75.0), Some((1.0, 1.0)));
        assert_eq!(letter(50.0, 50.0), Some((0.5, 0.5)));
        assert_eq!(letter(50.0, 24.0), None);
        assert_eq!(letter(50.0, 76.0), None);
    }

    #[test]
    fn viewer_point_rejects_bad_sizes_and_non_finite_input() {
        let good = [10.0, 10.0, 100.0, 100.0, 100.0, 100.0];
        let map = |a: [f64; 6]| viewer_point_to_norm(a[0], a[1], a[2], a[3], a[4], a[5]);
        assert!(map(good).is_some());
        for i in 0..good.len() {
            for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
                let mut args = good;
                args[i] = bad;
                assert_eq!(map(args), None, "arg {i} = {bad}");
            }
        }
        for i in 2..good.len() {
            for bad in [0.0, -100.0] {
                let mut args = good;
                args[i] = bad;
                assert_eq!(map(args), None, "arg {i} = {bad}");
            }
        }
    }

    #[test]
    fn viewer_point_rounding_never_pushes_a_picture_edge_into_a_bar() {
        for i in 1..500 {
            let (w, h) = (f64::from(i) * 1.6, f64::from(i) * 0.9);
            let at = |x, y| viewer_point_to_norm(x, y, w, h, 1920.0, 1080.0);
            for (x, y, want) in [(0.0, 0.0, 0.0), (w, h, 1.0)] {
                let (x_norm, y_norm) = at(x, y).unwrap_or_else(|| panic!("{x},{y} not mapped"));
                assert!((x_norm - want).abs() < 1e-9 && (y_norm - want).abs() < 1e-9);
            }
        }
    }

    #[test]
    fn gdk_buttons_map_to_evdev_codes() {
        assert_eq!(gdk_button_to_evdev(1), Some(0x110));
        assert_eq!(gdk_button_to_evdev(2), Some(0x112));
        assert_eq!(gdk_button_to_evdev(3), Some(0x111));
        assert_eq!(gdk_button_to_evdev(8), Some(0x113));
        assert_eq!(gdk_button_to_evdev(9), Some(0x114));
        for unknown in [0, 4, 5, 6, 7, 10, u32::MAX] {
            assert_eq!(gdk_button_to_evdev(unknown), None);
        }
    }

    #[test]
    fn scroll_deltas_scale_by_unit_and_are_bounded() {
        use ScrollDeltaUnit::{Surface, Wheel};
        assert_eq!(scroll_to_axis(0.0, 1.0, Wheel), Some((0.0, 10.0)));
        assert_eq!(scroll_to_axis(-0.5, 0.0, Wheel), Some((-5.0, 0.0)));
        assert_eq!(scroll_to_axis(3.5, -7.25, Surface), Some((3.5, -7.25)));
        for unit in [Wheel, Surface] {
            assert_eq!(scroll_to_axis(0.0, 0.0, unit), None);
            assert_eq!(scroll_to_axis(f64::NAN, 1.0, unit), None);
            assert_eq!(scroll_to_axis(1.0, f64::INFINITY, unit), None);
            assert_eq!(
                scroll_to_axis(1e300, -1e300, unit),
                Some((MAX_SCROLL_PX, -MAX_SCROLL_PX))
            );
        }
    }

    #[test]
    fn held_input_owes_a_release_for_everything_still_pressed() {
        let button = |button, pressed| InputEvent::PointerButton { button, pressed };
        let key = |keycode, pressed| InputEvent::KeyboardKey { keycode, pressed };
        let mut held = HeldInput::default();

        // A release without a press that was sent is not passed on.
        assert!(!held.observe(&button(0x110, false)));
        assert!(!held.observe(&key(30, false)));

        assert!(held.observe(&key(42, true)));
        assert!(held.observe(&button(0x110, true)));
        assert!(held.observe(&key(30, true)));
        // Auto-repeat is passed on, but owes only one release.
        assert!(held.observe(&key(30, true)));
        // Motion and scroll are never held.
        assert!(held.observe(&InputEvent::PointerAxis { dx: 0.0, dy: 10.0 }));
        assert_eq!(
            held.owed_releases(),
            vec![key(30, false), button(0x110, false), key(42, false)]
        );

        assert!(held.observe(&button(0x110, false)));
        assert!(!held.observe(&button(0x110, false)));
        assert_eq!(held.owed_releases(), vec![key(30, false), key(42, false)]);

        held.clear();
        assert!(held.owed_releases().is_empty());
        assert!(!held.observe(&key(30, false)));
    }
}
