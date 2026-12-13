//! Tuna Remote app: GNOME / libadwaita UI and in-process Tokio daemon lifecycle.

#![forbid(unsafe_code)]

pub mod controller;

#[cfg(feature = "gtk-ui")]
pub mod gtk_ui;

pub use controller::{
    AuditLogUiModel, CONTROL_CONSENT_BODY, CONTROL_CONSENT_TITLE, HelperUiModel, SharerUiModel,
    UiChatMessage, VIEW_CONSENT_BODY, VIEW_CONSENT_TITLE, format_countdown,
    format_identity_verification_line, sanitize_untrusted_chat,
};
