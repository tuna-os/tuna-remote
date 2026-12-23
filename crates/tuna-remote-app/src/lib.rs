//! Tuna Remote app: GNOME / libadwaita UI and in-process Tokio daemon lifecycle.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod controller;
pub mod held_keys;
pub mod launch;
pub mod live;

#[cfg(feature = "gtk-ui")]
pub mod gtk_ui;

pub use controller::{
    format_countdown, format_identity_verification_line, sanitize_untrusted_chat, AuditLogUiModel,
    HelperUiModel, SharerUiModel, UiChatMessage, CONTROL_CONSENT_BODY, CONTROL_CONSENT_TITLE,
    VIEW_CONSENT_BODY, VIEW_CONSENT_TITLE,
};
