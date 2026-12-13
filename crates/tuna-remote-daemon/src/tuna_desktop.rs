//! Deeper optional integration with `tuna-desktop` and GNOME/libadwaita.
//!
//! Works gracefully on any Wayland desktop implementing `xdg-desktop-portal`,
//! while taking advantage of GNOME / `tuna-desktop` portal capabilities,
//! appearance settings, and session inhibition.

use serde::{Deserialize, Serialize};

/// Detected desktop environment flavor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesktopFlavor {
    TunaDesktop,
    Gnome,
    OtherWayland,
}

/// Capabilities probed from `org.freedesktop.portal.RemoteDesktop` and the compositor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopCapabilities {
    pub flavor: DesktopFlavor,
    pub pointer_supported: bool,
    pub keyboard_supported: bool,
    /// Reflects `tuna-desktop#358`: touch and keysym input return NotSupported in v1.
    pub touch_supported: bool,
    /// Reflects `tuna-desktop#358`: RemoteDesktop clipboard methods are absent in v1.
    pub clipboard_supported: bool,
    pub color_scheme_prefer_dark: bool,
}

impl Default for DesktopCapabilities {
    fn default() -> Self {
        Self {
            flavor: detect_desktop_flavor(),
            pointer_supported: true,
            keyboard_supported: true,
            touch_supported: false,
            clipboard_supported: false,
            color_scheme_prefer_dark: false,
        }
    }
}

/// Inspect `XDG_CURRENT_DESKTOP` / `XDG_SESSION_DESKTOP` for TunaOS or GNOME.
pub fn detect_desktop_flavor() -> DesktopFlavor {
    let cur = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let sess = std::env::var("XDG_SESSION_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if cur.contains("tuna") || sess.contains("tuna") {
        DesktopFlavor::TunaDesktop
    } else if cur.contains("gnome") || sess.contains("gnome") {
        DesktopFlavor::Gnome
    } else {
        DesktopFlavor::OtherWayland
    }
}

/// Probe `org.freedesktop.portal.Settings` (`color-scheme`) and `RemoteDesktop`
/// `AvailableDeviceTypes` inside the Flatpak sandbox. Never fails fatally on
/// non-GNOME desktops.
pub async fn probe_desktop_capabilities() -> DesktopCapabilities {
    let mut caps = DesktopCapabilities::default();

    if let Ok(settings) = ashpd::desktop::settings::Settings::new().await {
        if let Ok(scheme) = settings.color_scheme().await {
            caps.color_scheme_prefer_dark =
                matches!(scheme, ashpd::desktop::settings::ColorScheme::PreferDark);
        }
    }

    if let Ok(rd) = ashpd::desktop::remote_desktop::RemoteDesktop::new().await {
        if let Ok(devs) = rd.available_device_types().await {
            use ashpd::desktop::remote_desktop::DeviceType;
            caps.pointer_supported = devs.contains(DeviceType::POINTER);
            caps.keyboard_supported = devs.contains(DeviceType::KEYBOARD);
            // Explicitly keep touch_supported false in v1 (`tuna-desktop#358`).
        }
    }

    caps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_capabilities_keep_v1_limits_honest() {
        let caps = DesktopCapabilities::default();
        assert!(caps.pointer_supported);
        assert!(caps.keyboard_supported);
        assert!(!caps.touch_supported);
        assert!(!caps.clipboard_supported);
    }
}
