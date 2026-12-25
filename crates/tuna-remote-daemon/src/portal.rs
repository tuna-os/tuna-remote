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
use std::time::Duration;

use ashpd::desktop::inhibit::{InhibitFlags, InhibitOptions, InhibitProxy, SessionState};
use ashpd::desktop::notification::{Notification, NotificationProxy};
use ashpd::desktop::remote_desktop::{
    ConnectToEISOptions, DeviceType, RemoteDesktop, SelectDevicesOptions, SelectedDevices,
};
use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode, Response, ResponseError, Session};
use futures_util::StreamExt;
use serde::Serialize;
use thiserror::Error;
use tokio::sync::{watch, Mutex, Notify};
use tracing::debug;
use tuna_remote_protocol::InputEvent;
use zbus::{ObjectPath, Variant};

use crate::eis_input::{EisInput, InputGrant};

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

    #[error("the desktop is not accepting this input right now")]
    InputNotReady,

    #[error("input refused: {0}")]
    InputRejected(String),

    #[error("control was not allowed when sharing began; to allow it, end this session, share again, and turn on “Allow Remote Interaction” in the system dialog")]
    InteractionNotAllowed,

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

    /// Resolves when the desktop ends the session by itself, for example when the user
    /// stops sharing from the system menu. The caller must then revoke.
    fn session_ended<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(std::future::pending())
    }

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
/// and `reis` (`libei` input, see [`crate::eis_input`]).
///
/// Every call goes over one D-Bus connection: the portal ties a session to the
/// connection that made it, so only that connection can ask whether it still exists.
pub struct AshpdPortalBackend {
    state: Mutex<LivePortalState>,
    /// Becomes true when the desktop ends the session by itself.
    ended: Arc<watch::Sender<bool>>,
    /// The portal left the bus during the session. A new one would not know the old
    /// session, so its answer proves nothing.
    portal_lost: Arc<AtomicBool>,
}

#[derive(Default)]
struct LivePortalState {
    conn: Option<zbus::Connection>,
    rd_proxy: Option<RemoteDesktop>,
    session: Option<Session<RemoteDesktop>>,
    /// Kept after closing, so that the closure can be verified.
    session_path: Option<String>,
    /// Watches for the portal closing the session.
    watcher: Option<AbortOnDrop>,
    grant: InputGrant,
    pipewire_fd: Option<OwnedFd>,
    input: Option<EisInput>,
    /// Input that was still open when the session closed: the compositor must hang up.
    closing_input: Option<EisInput>,
    inhibit_handle: Option<ashpd::desktop::Request<()>>,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const PORTAL_BUS_NAME: &str = "org.freedesktop.portal.Desktop";
const PORTAL_OBJECT_PATH: &str = "/org/freedesktop/portal/desktop";
const SESSION_INTERFACE: &str = "org.freedesktop.portal.Session";

/// How long the desktop may take to finish closing a session.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// Notifications and the idle inhibitor must not hold up a session, or its end.
const EXTRAS_TIMEOUT: Duration = Duration::from_secs(2);

/// How long to wait for the portal to say whether the screen is locked.
const LOCK_STATE_TIMEOUT: Duration = Duration::from_secs(1);

impl AshpdPortalBackend {
    pub fn new() -> Self {
        Self {
            state: Mutex::default(),
            ended: Arc::new(watch::channel(false).0),
            portal_lost: Arc::default(),
        }
    }

    /// Use this bus instead of the desktop's session bus.
    pub fn with_connection(conn: zbus::Connection) -> Self {
        let backend = Self::new();
        backend
            .state
            .try_lock()
            .expect("the new backend is not shared yet")
            .conn = Some(conn);
        backend
    }

    /// Take the portal-provided PipeWire FD for GStreamer `pipewiresrc` capture.
    pub async fn take_pipewire_fd(&self) -> Option<OwnedFd> {
        self.state.lock().await.pipewire_fd.take()
    }

    async fn connection(&self) -> Result<zbus::Connection, PortalError> {
        let mut state = self.state.lock().await;
        if let Some(conn) = &state.conn {
            return Ok(conn.clone());
        }
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| PortalError::Failed(e.to_string()))?;
        state.conn = Some(conn.clone());
        Ok(conn)
    }

    /// Set `ended` once the portal closes the session or leaves the bus.
    async fn watch_session(
        &self,
        conn: &zbus::Connection,
        path: &str,
    ) -> Result<AbortOnDrop, zbus::Error> {
        let proxy = zbus::Proxy::new(
            conn,
            PORTAL_BUS_NAME,
            path.to_owned(),
            SESSION_INTERFACE.to_owned(),
        )
        .await?;
        let mut closed = proxy.receive_signal("Closed").await?;
        let mut owner = proxy.receive_owner_changed().await?;
        let (ended, lost) = (self.ended.clone(), self.portal_lost.clone());
        Ok(AbortOnDrop(tokio::spawn(async move {
            // The first item may be the current owner; only a lost owner matters.
            let portal_gone = async {
                while let Some(now) = owner.next().await {
                    if now.is_none() {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = closed.next() => {}
                () = portal_gone => lost.store(true, Ordering::SeqCst),
            }
            ended.send_replace(true);
        })))
    }
}

impl Default for AshpdPortalBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// The session's D-Bus path, which `ashpd` exposes only by serialising the session.
fn session_path(session: &impl Serialize) -> Result<String, PortalError> {
    ciborium::Value::serialized(session)
        .ok()
        .and_then(|v| v.into_text().ok())
        .filter(|p| p.starts_with('/'))
        .ok_or_else(|| PortalError::Failed("the portal session has no D-Bus path".into()))
}

/// Tells whether the screen is locked, from the portal's Inhibit monitor. Best effort: when
/// the portal has no monitor, the state stays unknown.
///
/// A task of its own creates and closes the monitor. So the monitor is closed whenever this
/// is dropped, even while the portal is still creating it.
struct ScreenLock(watch::Receiver<Option<bool>>);

impl ScreenLock {
    fn watch(conn: zbus::Connection) -> Self {
        let (tx, rx) = watch::channel(None);
        tokio::spawn(async move {
            if let Err(e) = monitor_screen_lock(conn, &tx).await {
                debug!("cannot watch for a locked screen: {e}");
            }
        });
        Self(rx)
    }

    /// Whether the screen is locked now. An unknown state counts as unlocked.
    async fn is_locked(&mut self) -> bool {
        let first = self.0.wait_for(Option::is_some);
        match tokio::time::timeout(LOCK_STATE_TIMEOUT, first).await {
            Ok(Ok(state)) => *state == Some(true),
            _ => {
                debug!("the portal does not say whether the screen is locked");
                false
            }
        }
    }

    /// Resolves when the screen is locked; never, if the portal stops telling.
    async fn locked(&mut self) {
        if self.0.wait_for(|s| *s == Some(true)).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Send the lock state to `state` until nobody listens any more, then close the monitor.
async fn monitor_screen_lock(
    conn: zbus::Connection,
    state: &watch::Sender<Option<bool>>,
) -> Result<(), ashpd::Error> {
    let create = async {
        let proxy = InhibitProxy::with_connection(conn).await?;
        // Subscribe first: the first state can arrive before the monitor is returned.
        let changes = proxy.receive_state_changed().await?;
        let monitor = proxy.create_monitor(None, Default::default()).await?;
        Ok::<_, ashpd::Error>((proxy, changes, monitor))
    };
    let abandoned = async {
        state.closed().await;
        // Let a monitor that is being created arrive, so that it can be closed.
        tokio::time::sleep(CLOSE_TIMEOUT).await;
    };
    let (proxy, mut changes, monitor) = tokio::select! {
        created = create => created?,
        () = abandoned => return Ok(()),
    };

    if let Ok(path) = session_path(&monitor) {
        let forward = async {
            while let Some(change) = changes.next().await {
                if change.session_handle().as_str() != path {
                    continue;
                }
                state.send_replace(Some(change.screensaver_active()));
                if change.session_state() == SessionState::QueryEnd {
                    // Without this answer a monitor delays the user's logout.
                    let _ = proxy.query_end_response(&monitor).await;
                }
            }
        };
        tokio::select! {
            () = state.closed() => {}
            () = forward => {}
        }
    }
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, monitor.close()).await;
    Ok(())
}

/// Whether the portal says that the session object does not exist.
fn is_unknown_object(e: &zbus::Error) -> bool {
    use zbus::fdo::Error;
    matches!(e, zbus::Error::FDO(e) if matches!(
        **e,
        Error::UnknownObject(_) | Error::UnknownMethod(_) | Error::UnknownInterface(_)
    ))
}

/// Ask the portal to close the session. A session that is already gone is fine.
async fn close_portal_session(conn: &zbus::Connection, path: &str) -> Result<(), PortalError> {
    let call = conn.call_method(
        Some(PORTAL_BUS_NAME),
        path,
        Some(SESSION_INTERFACE),
        "Close",
        &(),
    );
    match tokio::time::timeout(CLOSE_TIMEOUT, call).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) if is_unknown_object(&e) => Ok(()),
        Ok(Err(e)) => Err(PortalError::Failed(e.to_string())),
        Err(_) => Err(PortalError::Failed("the portal did not answer".into())),
    }
}

/// Wait until the portal no longer knows the session. Only a clear "no such object"
/// counts: when the bus cannot answer, nothing was confirmed.
async fn confirm_session_gone(conn: &zbus::Connection, path: &str) -> Result<(), PortalError> {
    let deadline = tokio::time::Instant::now() + CLOSE_TIMEOUT;
    let mut last = format!("{path} (the portal did not answer)");
    loop {
        let probe = conn.call_method(
            Some(PORTAL_BUS_NAME),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(SESSION_INTERFACE, "version"),
        );
        match tokio::time::timeout_at(deadline, probe).await {
            Ok(Err(e)) if is_unknown_object(&e) => return Ok(()),
            Ok(Err(e)) => last = format!("{path} (could not ask the portal: {e})"),
            Ok(Ok(_)) => path.clone_into(&mut last),
            Err(_) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(PortalError::ClosureVerificationFailed(last));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `RemoteDesktop.Start`: shows the dialog and waits for the answer. A person gives it, so
/// there is no time limit. But nobody can answer on a locked screen, so locking closes the
/// request, and with it the dialog; closing the session would leave the dialog open. The call
/// is made here because ashpd hands out a request only once it is answered.
async fn start_unless_locked(
    conn: &zbus::Connection,
    session: &str,
    parent: &str,
    screen: &mut ScreenLock,
) -> Result<SelectedDevices, PortalError> {
    static REQUESTS: AtomicUsize = AtomicUsize::new(0);
    let token = format!("tuna_start_{}", REQUESTS.fetch_add(1, Ordering::Relaxed));
    let failed = |e: zbus::Error| classify_ashpd_error(e.into());

    let sender = conn
        .unique_name()
        .ok_or_else(|| PortalError::Failed("not connected to a message bus".into()))?
        .trim_start_matches(':')
        .replace('.', "_");
    let request = zbus::Proxy::new(
        conn,
        PORTAL_BUS_NAME,
        format!("{PORTAL_OBJECT_PATH}/request/{sender}/{token}"),
        "org.freedesktop.portal.Request",
    )
    .await
    .map_err(failed)?;
    // Subscribe first: the answer can arrive before the call returns.
    let mut responses = request.receive_signal("Response").await.map_err(failed)?;

    let answer = async {
        let session = ObjectPath::try_from(session).map_err(failed)?;
        let options = HashMap::from([("handle_token", Variant::from(token.as_str()))]);
        conn.call_method(
            Some(PORTAL_BUS_NAME),
            PORTAL_OBJECT_PATH,
            Some("org.freedesktop.portal.RemoteDesktop"),
            "Start",
            &(session, parent, options),
        )
        .await
        .map_err(failed)?;
        let response = responses
            .next()
            .await
            .ok_or_else(|| PortalError::Failed("the portal did not answer".into()))?;
        match response.body().deserialize().map_err(failed)? {
            Response::Ok(devices) => Ok(devices),
            Response::Err(e) => Err(classify_ashpd_error(e.into())),
        }
    };
    tokio::select! {
        biased;
        () = screen.locked() => {}
        answer = answer => return answer,
    }
    let close = request.call_method("Close", &());
    if !matches!(tokio::time::timeout(EXTRAS_TIMEOUT, close).await, Ok(Ok(_))) {
        debug!("could not close the portal dialog on the locked screen");
    }
    Err(PortalError::ScreenLocked)
}

fn classify_ashpd_error(err: ashpd::Error) -> PortalError {
    // Not the text: "access denied" from the bus is not an answer from the user.
    if matches!(
        err,
        ashpd::Error::Response(ResponseError::Cancelled)
            | ashpd::Error::Portal(ashpd::PortalError::Cancelled(_))
    ) {
        return PortalError::UserDenied;
    }
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("locked") || lower.contains("screensaver") {
        PortalError::ScreenLocked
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
            let conn = self.connection().await?;
            let mut screen = ScreenLock::watch(conn.clone());
            if screen.is_locked().await {
                return Err(PortalError::ScreenLocked);
            }

            let rd = RemoteDesktop::with_connection(conn.clone())
                .await
                .map_err(classify_ashpd_error)?;
            let sc = Screencast::with_connection(conn.clone())
                .await
                .map_err(classify_ashpd_error)?;

            let session = rd
                .create_session(CreateSessionOptions::default())
                .await
                .map_err(classify_ashpd_error)?;
            let session_handle = session_path(&session)?;

            // Record the session at once: if anything below fails, or this future is
            // dropped while the dialog is open, teardown must still close it.
            {
                let mut guard = self.state.lock().await;
                guard.session_path = Some(session_handle.clone());
                guard.input = None;
                guard.closing_input = None;
            }
            self.ended.send_replace(false);
            self.portal_lost.store(false, Ordering::SeqCst);
            let watcher = self
                .watch_session(&conn, &session_handle)
                .await
                .map_err(|e| PortalError::Failed(e.to_string()))?;
            self.state.lock().await.watcher = Some(watcher);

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

            let parent = win_id.as_ref().map(ToString::to_string);
            let started = start_unless_locked(
                &conn,
                &session_handle,
                parent.as_deref().unwrap_or_default(),
                &mut screen,
            )
            .await?;
            drop(screen);

            let pw_fd = sc
                .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
                .await
                .map_err(classify_ashpd_error)?;

            // Best-effort idle inhibit on GNOME/TunaOS while session is active.
            let inhibit = async {
                InhibitProxy::with_connection(conn.clone())
                    .await?
                    .inhibit(
                        win_id.as_ref(),
                        InhibitFlags::IDLE | InhibitFlags::SUSPEND,
                        InhibitOptions::default().set_reason("Tuna Remote support session active"),
                    )
                    .await
            };
            let inhibit_handle = tokio::time::timeout(EXTRAS_TIMEOUT, inhibit)
                .await
                .ok()
                .and_then(Result::ok);

            let stream = started.streams().first();
            let pipewire_node_id = stream.map(|s| s.pipe_wire_node_id());
            let grant = InputGrant {
                pointer: started.devices().contains(DeviceType::POINTER),
                keyboard: started.devices().contains(DeviceType::KEYBOARD),
                mapping_id: stream.and_then(|s| s.mapping_id()).map(str::to_owned),
            };
            let (pointer_granted, keyboard_granted) = (grant.pointer, grant.keyboard);

            let mut guard = self.state.lock().await;
            guard.rd_proxy = Some(rd);
            guard.session = Some(session);
            guard.grant = grant;
            guard.pipewire_fd = Some(pw_fd);
            guard.inhibit_handle = inhibit_handle;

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
            if guard.input.is_some() {
                return Ok(());
            }
            let (Some(rd), Some(session)) = (&guard.rd_proxy, &guard.session) else {
                return Err(PortalError::Failed("no active portal session".into()));
            };
            if !guard.grant.pointer && !guard.grant.keyboard {
                return Err(PortalError::InteractionNotAllowed);
            }
            let eis_fd = rd
                .connect_to_eis(session, ConnectToEISOptions::default())
                .await
                .map_err(classify_ashpd_error)?;
            let input = EisInput::connect(eis_fd.into(), guard.grant.clone()).await?;
            guard.input = Some(input);
            Ok(())
        })
    }

    fn close_control_input<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(input) = self.state.lock().await.input.take() {
                input.close();
            }
            Ok(())
        })
    }

    fn inject_input<'a>(
        &'a self,
        event: InputEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            match &self.state.lock().await.input {
                Some(input) => input.send(event),
                None => Err(PortalError::InputClosed),
            }
        })
    }

    fn close_session<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            if let Some(input) = guard.input.take() {
                input.release_all();
                guard.closing_input = Some(input);
            }
            guard.pipewire_fd = None;
            guard.watcher = None;
            guard.rd_proxy = None;
            guard.session = None;
            let closed = match (&guard.conn, &guard.session_path) {
                (Some(conn), Some(path)) => close_portal_session(conn, path).await,
                _ => Ok(()),
            };
            if closed.is_err() {
                // At least hang up from our side.
                guard.closing_input = None;
            }
            if let Some(request) = guard.inhibit_handle.take() {
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, request.close()).await;
            }
            closed
        })
    }

    fn close_on_drop(&self) {
        if let Ok(mut guard) = self.state.try_lock() {
            if let Some(input) = guard.input.take() {
                input.close();
            }
            guard.closing_input = None;
            guard.pipewire_fd = None;
            guard.watcher = None;
            guard.rd_proxy = None;
            guard.session = None;
            let inhibit = guard.inhibit_handle.take();
            if let (Some(conn), Some(path), Ok(rt)) = (
                guard.conn.clone(),
                guard.session_path.clone(),
                tokio::runtime::Handle::try_current(),
            ) {
                rt.spawn(async move {
                    let _ = close_portal_session(&conn, &path).await;
                    if let Some(request) = inhibit {
                        let _ = request.close().await;
                    }
                });
            }
        }
    }

    fn verify_session_closed<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), PortalError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let Some(path) = guard.session_path.clone() else {
                return Ok(());
            };
            if guard.session.is_some() || guard.input.is_some() {
                return Err(PortalError::ClosureVerificationFailed(path));
            }
            let closing_input = guard.closing_input.take();
            if self.portal_lost.load(Ordering::SeqCst) {
                return Err(PortalError::ClosureVerificationFailed(format!(
                    "{path} (the portal restarted and cannot confirm it)"
                )));
            }
            let conn = guard.conn.as_ref().ok_or_else(|| {
                PortalError::ClosureVerificationFailed(format!("{path} (no D-Bus connection)"))
            })?;
            confirm_session_gone(conn, &path).await?;

            // The portal forgot the session. The compositor must also have hung up on
            // the input socket, because that is what moves the pointer.
            if let Some(input) = closing_input {
                let mut hung_up = input.peer_closed();
                let hung_up = tokio::time::timeout(CLOSE_TIMEOUT, hung_up.wait_for(|c| *c)).await;
                if !matches!(hung_up, Ok(Ok(_))) {
                    return Err(PortalError::ClosureVerificationFailed(format!(
                        "{path} (the desktop kept the input connection open)"
                    )));
                }
            }
            guard.session_path = None;
            Ok(())
        })
    }

    fn session_ended<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let mut ended = self.ended.subscribe();
        Box::pin(async move {
            // `self` owns the sender, so waiting cannot fail.
            let _ = ended.wait_for(|e| *e).await;
        })
    }

    fn notify<'a>(
        &'a self,
        id: &'a str,
        title: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let Ok(conn) = self.connection().await else {
                return;
            };
            let send = async {
                let proxy = NotificationProxy::with_connection(conn).await?;
                let notif = Notification::new(title).body(body);
                proxy.add_notification(id, notif).await
            };
            let _ = tokio::time::timeout(EXTRAS_TIMEOUT, send).await;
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
    ended_by_desktop: Arc<Notify>,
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

    /// Pretend the user stopped sharing from the system menu.
    pub fn end_from_desktop(&self) {
        self.ended_by_desktop.notify_one();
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

    fn session_ended<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(self.ended_by_desktop.notified())
    }

    fn take_pipewire_fd<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Option<OwnedFd>> + Send + 'a>> {
        Box::pin(async move { self.pipewire_fd.lock().await.take() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_users_own_answer_counts_as_a_denial() {
        assert_eq!(
            classify_ashpd_error(ashpd::Error::Response(ResponseError::Cancelled)),
            PortalError::UserDenied
        );
        // The portal refused the app before it asked anyone.
        for refused in [
            ashpd::Error::Portal(ashpd::PortalError::NotAllowed("access denied".into())),
            ashpd::Error::Zbus(zbus::Error::FDO(Box::new(zbus::fdo::Error::AccessDenied(
                "rejected".into(),
            )))),
            ashpd::Error::Response(ResponseError::Other),
        ] {
            let text = refused.to_string();
            let classified = classify_ashpd_error(refused);
            assert!(
                matches!(classified, PortalError::Failed(_)),
                "{text}: {classified:?}"
            );
        }
    }
}
