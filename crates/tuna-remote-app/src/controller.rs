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
    RELAY_CONSENT_NOTICE, USER_FACING_CODE_ERROR, V1_LIMITS_NOTICE,
};

pub const VIEW_CONSENT_TITLE: &str = "Let this person see your screen?";
pub const VIEW_CONSENT_BODY: &str = "They will only see your screen and chat with you. They cannot move your mouse or type unless you approve a second request.\n\nThe system asks next what to share. Turn on “Allow Remote Interaction” there if you may want to give control later.";

pub const CONTROL_CONSENT_TITLE: &str = "Let this person control your mouse and keyboard?";
pub const CONTROL_CONSENT_BODY: &str = "They will be able to click and type on your desktop. You can click End Session at any time to stop immediately.";

pub const MAX_CHAT_HISTORY: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiChatMessage {
    pub sender_label: String,
    pub text: String,
    pub ts_ms: u64,
}

/// Sanitize and bound untrusted peer chat text before rendering in GTK/Pango (`#7`, `#8`).
///
/// Enforces `MAX_CHAT_TEXT_BYTES` and strips ASCII control characters other than newline/tab
/// so peer data cannot inject control sequences or cause unbounded allocations.
pub fn sanitize_untrusted_chat(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_CHAT_TEXT_BYTES));
    for ch in raw.chars() {
        if out.len() + ch.len_utf8() > MAX_CHAT_TEXT_BYTES {
            break;
        }
        if ch == '\n' || ch == '\t' || (!ch.is_control() && ch != '\u{007f}') {
            out.push(ch);
        }
    }
    out
}

/// Format an out-of-band identity verification line for the sharer consent screen (`#8`).
pub fn format_identity_verification_line(session_id: &str, helper_endpoint: &[u8; 32]) -> String {
    let fp = hex::encode(&helper_endpoint[..8]);
    let grouped = format!("{}:{}:{}:{}", &fp[0..4], &fp[4..8], &fp[8..12], &fp[12..16]);
    format!("Session {session_id} • Helper endpoint {grouped}")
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

/// Helper-side UI state machine (`#7`).
#[derive(Clone, Debug)]
pub struct HelperUiModel {
    pub session_id: Option<String>,
    pub pairing_code_display: Option<String>,
    pub remaining_ms: u64,
    pub expired: bool,
    pub state: SessionState,
    pub control_pending: bool,
    pub control_denied_notice: Option<String>,
    pub status_banner: Option<String>,
    /// Why the session is about to end; shown with the end, which follows at once.
    pub end_reason: Option<String>,
    pub chat: VecDeque<UiChatMessage>,
    pub relay_notice: &'static str,
    pub limits_notice: &'static str,
}

impl Default for HelperUiModel {
    fn default() -> Self {
        Self {
            session_id: None,
            pairing_code_display: None,
            remaining_ms: PAIRING_TTL_MS,
            expired: false,
            state: SessionState::WaitingForSharer,
            control_pending: false,
            control_denied_notice: None,
            status_banner: None,
            end_reason: None,
            chat: VecDeque::new(),
            relay_notice: RELAY_CONSENT_NOTICE,
            limits_notice: V1_LIMITS_NOTICE,
        }
    }
}

impl HelperUiModel {
    pub fn on_code_issued(&mut self, session_id: String, code: &PairingCode) {
        self.session_id = Some(session_id);
        self.pairing_code_display = Some(code.formatted());
        self.remaining_ms = PAIRING_TTL_MS;
        self.expired = false;
        self.state = SessionState::WaitingForSharer;
        self.control_pending = false;
        self.control_denied_notice = None;
        self.end_reason = None;
        self.status_banner = Some("Read this code to the person you are helping.".into());
    }

    pub fn tick_ms(&mut self, elapsed_ms: u64) {
        if self.state == SessionState::WaitingForSharer && !self.expired {
            self.remaining_ms = self.remaining_ms.saturating_sub(elapsed_ms);
            if self.remaining_ms == 0 {
                self.expired = true;
                self.status_banner = Some("Code expired. Generate a new code to try again.".into());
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
            self.control_denied_notice = None;
        }
    }

    pub fn on_control_response(&mut self, granted: bool) {
        self.control_pending = false;
        if granted {
            self.state = SessionState::Controlling;
            self.control_denied_notice = None;
        } else {
            self.state = SessionState::Viewing;
            self.control_denied_notice =
                Some("Control request declined — staying in view-only mode.".into());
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
    pub identity_line: Option<String>,
    pub identity_mismatch_warning: Option<String>,
    pub pending_view_prompt: bool,
    pub pending_control_prompt: bool,
    pub failure_notice: Option<String>,
    pub revoke_error_loud: Option<String>,
    pub chat: VecDeque<UiChatMessage>,
    pub relay_notice: &'static str,
    pub limits_notice: &'static str,
    pub capabilities: DesktopCapabilities,
}

impl Default for SharerUiModel {
    fn default() -> Self {
        Self {
            state: SessionState::WaitingForSharer,
            code_error: None,
            identity_line: None,
            identity_mismatch_warning: None,
            pending_view_prompt: false,
            pending_control_prompt: false,
            failure_notice: None,
            revoke_error_loud: None,
            chat: VecDeque::new(),
            relay_notice: RELAY_CONSENT_NOTICE,
            limits_notice: V1_LIMITS_NOTICE,
            capabilities: DesktopCapabilities::default(),
        }
    }
}

impl SharerUiModel {
    /// Validate user-entered code locally, collapsing all parse errors to `"that code did not work"`.
    pub fn validate_code_input(&mut self, raw: &str) -> Option<PairingCode> {
        match PairingCode::parse(raw) {
            Ok(code) => {
                // A new attempt starts; the last one's failure would hide its outcome.
                self.code_error = None;
                self.failure_notice = None;
                Some(code)
            }
            Err(_) => {
                self.code_error = Some(USER_FACING_CODE_ERROR.to_owned());
                None
            }
        }
    }

    /// Surface the prominent out-of-band identity verification line before any consent prompt.
    pub fn on_peer_connected(
        &mut self,
        session_id: &str,
        helper_endpoint: &[u8; 32],
        expected_session_id: Option<&str>,
    ) {
        self.state = SessionState::Connected;
        self.identity_line = Some(format_identity_verification_line(
            session_id,
            helper_endpoint,
        ));
        if let Some(expected) = expected_session_id {
            if expected != session_id {
                self.identity_mismatch_warning = Some(
                    "Warning: this connection does not match the session ID you expected. Deny unless your helper confirms it.".into(),
                );
            } else {
                self.identity_mismatch_warning = None;
            }
        }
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

/// Audit log viewer model (`#9`, Q5).
#[derive(Clone, Debug, Default)]
pub struct AuditLogUiModel {
    pub sessions: Vec<StoredSessionSummary>,
    pub retention_notice: String,
    pub last_action_note: Option<String>,
}

impl AuditLogUiModel {
    pub fn new(retention_days: u64) -> Self {
        Self {
            sessions: Vec::new(),
            retention_notice: format!(
                "Session logs are stored only on your device and automatically deleted after {retention_days} days. Deleting your local copy never deletes the other person's copy."
            ),
            last_action_note: None,
        }
    }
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
        ui.on_code_issued("sr-UI001".into(), &code);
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
        assert!(ui.control_denied_notice.is_some());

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
    fn sharer_model_collapses_code_errors_and_surfaces_identity_and_loud_revoke() {
        let mut ui = SharerUiModel::default();
        assert!(ui.validate_code_input("bad-code-I").is_none());
        assert_eq!(ui.code_error.as_deref(), Some(USER_FACING_CODE_ERROR));

        assert!(ui.validate_code_input("7k3q 9f2m").is_some());
        assert!(ui.code_error.is_none());

        ui.on_peer_connected("sr-WRONG", &[0xAB; 32], Some("sr-EXPECTED"));
        assert!(ui.identity_line.as_ref().unwrap().contains("sr-WRONG"));
        assert!(ui.identity_mismatch_warning.is_some());

        ui.on_revoke_result(Err("portal still open".into()));
        assert!(ui
            .revoke_error_loud
            .as_ref()
            .unwrap()
            .contains("portal closure could not be verified"));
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
