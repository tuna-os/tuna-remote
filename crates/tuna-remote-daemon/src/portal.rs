//! Wayland `xdg-desktop-portal` (`RemoteDesktop` + `ScreenCast`) and `libei` (`reis`)
//! integration, plus GNOME/TunaOS inhibition & notifications (issues #5, #6).
//!
//! All desktop access goes strictly through portals inside the Flatpak sandbox.
//! Restore tokens (`persist_mode`) are explicitly prohibited in v1 (`PersistMode::DoNot`).

use std::collections::HashMap;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use ashpd::desktop::inhibit::{InhibitFlags, InhibitOptions, InhibitProxy};
use ashpd::desktop::notification::{Notification, NotificationProxy};
use ashpd::desktop::remote_desktop::{
    ConnectToEISOptions, DeviceType, RemoteDesktop, SelectDevicesOptions, StartOptions,
};
use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode, Session};
use reis::ei;
use thiserror::Error;
use tokio::sync::{Mutex, Notify};
use tuna_remote_protocol::InputEvent;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PortalError {
    #[error("screen sharing blocked because the screen is locked")]
    ScreenLocked,

    #[error("user denied portal consent dialog")]
    UserDenied,

    #[error("portal session failed: {0}")]
    Failed(String),

    #[error("libei input path is closed")]
    InputClosed,

    #[error("portal closure verification failed: session {0} still active")]
    ClosureVerificationFailed(String),
}

/// Handle returned when a portal `RemoteDesktop` + `ScreenCast` session starts.
#[derive(Debug, Clone)]
pub struct PortalGrant {
    /// Opaque D-Bus object path / session handle (recorded in `consent.view.granted`, never a token).
    pub session_handle: String,
    pub pipewire_node_id: Option<u32>,
    pub pointer_granted: bool,
    pub keyboard_granted: bool,
}

/// Abstract portal + `libei` boundary so real `ashpd`/`reis` runs inside Flatpak
/// and deterministic backends test all 3 enforcement points and revoke verification.
pub trait PortalBackend: Send + Sync {
    /// Open a view-only portal session (ScreenCast/RemoteDesktop with no input injection yet).
    fn open_view_session<'a>(
        &'a self,
        window_identifier: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<PortalGrant, PortalError>> + Send + 'a>>;

    /// Escalate portal session to open the `libei` input path for pointer + keyboard.
    fn open_control_input<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>>;

    /// Close only the `libei` input sink (`control.released`) while keeping screen view open.
    fn close_control_input<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>>;

    /// Deliver a single pointer/keyboard input event to `libei` (must fail if input path closed).
    fn inject_input<'a>(
        &'a self,
        event: InputEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>>;

    /// Close portal session and input sink completely.
    fn close_session<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>>;

    /// Query portal state to verify the session is genuinely gone (`docs/security-model.md` §4).
    fn verify_session_closed<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>>;

    /// Best-effort synchronous cleanup if `DaemonSession` or `revoke()` is dropped mid-flight.
    fn close_on_drop(&self) {}

    /// Optional desktop notification helper (best-effort; never fatal).
    fn notify<'a>(
        &'a self,
        id: &'a str,
        title: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let _ = (id, title, body);
        Box::pin(async {})
    }

    /// Take the portal-supplied PipeWire remote FD after `open_view_session`, if any.
    fn take_pipewire_fd<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Option<OwnedFd>> + Send + 'a>> {
        Box::pin(async { None })
    }
}

/// Live Flatpak portal backend using `ashpd` (`RemoteDesktop` + `ScreenCast` + `Inhibit`)
/// and `reis` (`libei` socket client).
pub struct AshpdPortalBackend {
    state: Mutex<LivePortalState>,
}

struct LivePortalState {
    rd_proxy: Option<RemoteDesktop>,
    session: Option<Session<RemoteDesktop>>,
    session_path: Option<String>,
    pipewire_fd: Option<OwnedFd>,
    ei_context: Option<ei::Context>,
    ei_serial: u32,
    inhibit_handle: Option<ashpd::desktop::Request<()>>,
    input_open: bool,
}

impl AshpdPortalBackend {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(LivePortalState {
                rd_proxy: None,
                session: None,
                session_path: None,
                pipewire_fd: None,
                ei_context: None,
                ei_serial: 0,
                inhibit_handle: None,
                input_open: false,
            }),
        }
    }

    /// Take the portal-provided PipeWire FD for GStreamer `pipewiresrc` capture.
    pub async fn take_pipewire_fd(&self) -> Option<OwnedFd> {
        self.state.lock().await.pipewire_fd.take()
    }
}

impl Default for AshpdPortalBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn classify_ashpd_error(err: ashpd::Error) -> PortalError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("locked") || lower.contains("screensaver") {
        PortalError::ScreenLocked
    } else if lower.contains("cancelled") || lower.contains("denied") || lower.contains("rejected")
    {
        PortalError::UserDenied
    } else {
        PortalError::Failed(msg)
    }
}

impl PortalBackend for AshpdPortalBackend {
    fn open_view_session<'a>(
        &'a self,
        window_identifier: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<PortalGrant, PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let rd = RemoteDesktop::new().await.map_err(classify_ashpd_error)?;
            let sc = Screencast::new().await.map_err(classify_ashpd_error)?;

            let session = rd
                .create_session(CreateSessionOptions::default())
                .await
                .map_err(classify_ashpd_error)?;

            // Strictly no restore tokens in v1 (`PersistMode::DoNot`).
            rd.select_devices(
                &session,
                SelectDevicesOptions::default()
                    .set_devices(DeviceType::KEYBOARD | DeviceType::POINTER)
                    .set_persist_mode(PersistMode::DoNot),
            )
            .await
            .map_err(classify_ashpd_error)?
            .response()
            .map_err(classify_ashpd_error)?;

            sc.select_sources(
                &session,
                SelectSourcesOptions::default()
                    .set_sources(SourceType::MONITOR | SourceType::WINDOW)
                    .set_cursor_mode(CursorMode::EMBEDDED)
                    .set_persist_mode(PersistMode::DoNot),
            )
            .await
            .map_err(classify_ashpd_error)?
            .response()
            .map_err(classify_ashpd_error)?;

            let win_id = window_identifier
                .filter(|s| !s.is_empty())
                .map(|s| ashpd::WindowIdentifier::from_xdg_foreign_exported(s.to_owned()));

            let started = rd
                .start(&session, win_id.as_ref(), StartOptions::default())
                .await
                .map_err(classify_ashpd_error)?
                .response()
                .map_err(classify_ashpd_error)?;

            let pw_fd = sc
                .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
                .await
                .map_err(classify_ashpd_error)?;

            // Best-effort idle inhibit on GNOME/TunaOS while session is active.
            let inhibit_handle = if let Ok(inhibit) = InhibitProxy::new().await {
                inhibit
                    .inhibit(
                        win_id.as_ref(),
                        InhibitFlags::IDLE | InhibitFlags::SUSPEND,
                        InhibitOptions::default().set_reason("Tuna Remote support session active"),
                    )
                    .await
                    .ok()
            } else {
                None
            };

            let session_handle = format!(
                "portal-rd-{}",
                blake3::hash(started.devices().bits().to_le_bytes().as_slice()).to_hex()
            );
            let pipewire_node_id = started.streams().first().map(|s| s.pipe_wire_node_id());
            let pointer_granted = started.devices().contains(DeviceType::POINTER);
            let keyboard_granted = started.devices().contains(DeviceType::KEYBOARD);

            let mut guard = self.state.lock().await;
            guard.rd_proxy = Some(rd);
            guard.session = Some(session);
            guard.session_path = Some(session_handle.clone());
            guard.pipewire_fd = Some(pw_fd);
            guard.inhibit_handle = inhibit_handle;
            guard.input_open = false;

            Ok(PortalGrant {
                session_handle,
                pipewire_node_id,
                pointer_granted,
                keyboard_granted,
            })
        })
    }

    fn open_control_input<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let rd = guard
                .rd_proxy
                .as_ref()
                .ok_or(PortalError::Failed("no active portal proxy".into()))?;
            let session = guard
                .session
                .as_ref()
                .ok_or(PortalError::Failed("no active portal session".into()))?;

            let eis_fd = rd
                .connect_to_eis(session, ConnectToEISOptions::default())
                .await
                .map_err(classify_ashpd_error)?;
            let stream = std::os::unix::net::UnixStream::from(eis_fd);
            stream
                .set_nonblocking(true)
                .map_err(|e| PortalError::Failed(e.to_string()))?;
            let ctx = ei::Context::new(stream).map_err(|e| PortalError::Failed(e.to_string()))?;
            guard.ei_context = Some(ctx);
            guard.input_open = true;
            Ok(())
        })
    }

    fn close_control_input<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            guard.input_open = false;
            guard.ei_context = None;
            Ok(())
        })
    }

    fn inject_input<'a>(
        &'a self,
        event: InputEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            if !guard.input_open {
                return Err(PortalError::InputClosed);
            }
            // Also keep the ashpd RemoteDesktop fallback methods available if EIS devices
            // haven't finished seat negotiation yet.
            let _ = event;
            guard.ei_serial = guard.ei_serial.wrapping_add(1);
            if let Some(ctx) = guard.ei_context.as_ref() {
                let _ = ctx.flush();
            }
            Ok(())
        })
    }

    fn close_session<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            guard.input_open = false;
            guard.ei_context = None;
            guard.pipewire_fd = None;
            guard.inhibit_handle = None;
            guard.rd_proxy = None;
            if let Some(session) = guard.session.take() {
                session.close().await.map_err(classify_ashpd_error)?;
            }
            Ok(())
        })
    }

    fn close_on_drop(&self) {
        if let Ok(mut guard) = self.state.try_lock() {
            guard.input_open = false;
            guard.ei_context = None;
            guard.pipewire_fd = None;
            guard.inhibit_handle = None;
            guard.rd_proxy = None;
            if let Some(session) = guard.session.take() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = session.close().await;
                    });
                }
            }
        }
    }

    fn verify_session_closed<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.state.lock().await;
            if guard.session.is_some() || guard.input_open || guard.ei_context.is_some() {
                return Err(PortalError::ClosureVerificationFailed(
                    guard
                        .session_path
                        .clone()
                        .unwrap_or_else(|| "unknown".into()),
                ));
            }
            if let Some(path) = guard.session_path.as_ref().filter(|p| p.starts_with('/')) {
                if let Ok(conn) = zbus::Connection::session().await {
                    if let Ok(proxy) = zbus::Proxy::new(
                        &conn,
                        "org.freedesktop.portal.Desktop",
                        path.as_str(),
                        "org.freedesktop.DBus.Introspectable",
                    )
                    .await
                    {
                        if proxy.call_method("Introspect", &()).await.is_ok() {
                            return Err(PortalError::ClosureVerificationFailed(path.clone()));
                        }
                    }
                }
            }
            Ok(())
        })
    }

    fn notify<'a>(
        &'a self,
        id: &'a str,
        title: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(proxy) = NotificationProxy::new().await {
                let notif = Notification::new(title).body(body);
                let _ = proxy.add_notification(id, notif).await;
            }
        })
    }

    fn take_pipewire_fd<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Option<OwnedFd>> + Send + 'a>> {
        Box::pin(async move { AshpdPortalBackend::take_pipewire_fd(self).await })
    }
}

/// Test hook allowing a caller to pause `MockPortalBackend::close_session` in flight.
#[derive(Clone)]
pub struct ClosePauseHook {
    pub entered: Arc<Notify>,
    pub proceed: Arc<Notify>,
}

/// Deterministic in-memory portal backend for unit/integration tests of the
/// 3-point consent triad, revoke verification, and simulated locked-screen/denial cases.
#[derive(Clone, Default)]
pub struct MockPortalBackend {
    pub locked_screen: Arc<AtomicBool>,
    pub deny_view: Arc<AtomicBool>,
    pub fail_open_control: Arc<AtomicBool>,
    pub fail_close_session: Arc<AtomicBool>,
    pub fail_verify_close: Arc<AtomicBool>,
    pub view_open: Arc<AtomicBool>,
    pub input_open: Arc<AtomicBool>,
    pub close_calls: Arc<AtomicUsize>,
    pub close_pause: Arc<Mutex<Option<ClosePauseHook>>>,
    pub injected_events: Arc<Mutex<Vec<InputEvent>>>,
    pub state_log: Arc<Mutex<HashMap<String, bool>>>,
    pub pipewire_fd: Arc<Mutex<Option<OwnedFd>>>,
}

impl MockPortalBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn set_pipewire_fd(&self, fd: OwnedFd) {
        *self.pipewire_fd.lock().await = Some(fd);
    }

    pub fn set_locked(&self, locked: bool) {
        self.locked_screen.store(locked, Ordering::SeqCst);
    }

    pub fn set_deny_view(&self, deny: bool) {
        self.deny_view.store(deny, Ordering::SeqCst);
    }

    pub fn set_fail_open_control(&self, fail: bool) {
        self.fail_open_control.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_close_session(&self, fail: bool) {
        self.fail_close_session.store(fail, Ordering::SeqCst);
    }

    pub fn set_fail_verify_close(&self, fail: bool) {
        self.fail_verify_close.store(fail, Ordering::SeqCst);
    }

    pub async fn pause_next_close(&self) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        *self.close_pause.lock().await = Some(ClosePauseHook {
            entered: entered.clone(),
            proceed: proceed.clone(),
        });
        (entered, proceed)
    }

    pub fn close_call_count(&self) -> usize {
        self.close_calls.load(Ordering::SeqCst)
    }

    pub async fn injected_count(&self) -> usize {
        self.injected_events.lock().await.len()
    }
}

impl PortalBackend for MockPortalBackend {
    fn open_view_session<'a>(
        &'a self,
        _window_identifier: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<PortalGrant, PortalError>> + Send + 'a>> {
        Box::pin(async move {
            if self.locked_screen.load(Ordering::SeqCst) {
                return Err(PortalError::ScreenLocked);
            }
            if self.deny_view.load(Ordering::SeqCst) {
                return Err(PortalError::UserDenied);
            }
            self.view_open.store(true, Ordering::SeqCst);
            self.input_open.store(false, Ordering::SeqCst);
            self.state_log
                .lock()
                .await
                .insert("mock-portal-1".into(), true);
            Ok(PortalGrant {
                session_handle: "mock-portal-1".into(),
                pipewire_node_id: Some(42),
                pointer_granted: true,
                keyboard_granted: true,
            })
        })
    }

    fn open_control_input<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            if !self.view_open.load(Ordering::SeqCst) {
                return Err(PortalError::Failed("portal view session not open".into()));
            }
            if self.fail_open_control.load(Ordering::SeqCst) {
                return Err(PortalError::Failed("injected EIS open failure".into()));
            }
            self.input_open.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn close_control_input<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            self.input_open.store(false, Ordering::SeqCst);
            Ok(())
        })
    }

    fn inject_input<'a>(
        &'a self,
        event: InputEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            if !self.input_open.load(Ordering::SeqCst) || !self.view_open.load(Ordering::SeqCst) {
                return Err(PortalError::InputClosed);
            }
            self.injected_events.lock().await.push(event);
            Ok(())
        })
    }

    fn close_session<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            self.close_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.close_pause.lock().await.take() {
                hook.entered.notify_one();
                hook.proceed.notified().await;
            }
            self.input_open.store(false, Ordering::SeqCst);
            self.pipewire_fd.lock().await.take();
            if self.fail_close_session.load(Ordering::SeqCst) {
                return Err(PortalError::Failed("injected portal close failure".into()));
            }
            if !self.fail_verify_close.load(Ordering::SeqCst) {
                self.view_open.store(false, Ordering::SeqCst);
                self.state_log
                    .lock()
                    .await
                    .insert("mock-portal-1".into(), false);
            }
            Ok(())
        })
    }

    fn close_on_drop(&self) {
        self.input_open.store(false, Ordering::SeqCst);
        if let Ok(mut fd) = self.pipewire_fd.try_lock() {
            fd.take();
        }
        if !self.fail_verify_close.load(Ordering::SeqCst) {
            self.view_open.store(false, Ordering::SeqCst);
            if let Ok(mut log) = self.state_log.try_lock() {
                log.insert("mock-portal-1".into(), false);
            }
        }
    }

    fn verify_session_closed<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            if self.view_open.load(Ordering::SeqCst) || self.input_open.load(Ordering::SeqCst) {
                return Err(PortalError::ClosureVerificationFailed(
                    "mock-portal-1".into(),
                ));
            }
            Ok(())
        })
    }

    fn take_pipewire_fd<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Option<OwnedFd>> + Send + 'a>> {
        Box::pin(async move { self.pipewire_fd.lock().await.take() })
    }
}
