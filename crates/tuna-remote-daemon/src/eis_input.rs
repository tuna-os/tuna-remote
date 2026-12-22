//! Remote input through `libei`: a sender connection to the compositor's EIS server,
//! over the socket that the portal's `ConnectToEIS` returns.
//!
//! The socket exists only while control is granted. [`EisInput::send`] returns `Ok` only
//! when a device that the compositor resumed took the event; it never queues.

use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::StreamExt;
use reis::ei;
use reis::event::{Connection, Device, DeviceCapability, EiEvent, Region};
use tokio::sync::{oneshot, watch};
use tuna_remote_protocol::InputEvent;

use crate::portal::PortalError;

/// How long the compositor may take to offer the devices the user granted.
const READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Mouse buttons `BTN_LEFT..=BTN_TASK`.
const BUTTONS: std::ops::RangeInclusive<u32> = 0x110..=0x117;
/// Keys an XKB keymap can hold (evdev code + 8 <= 255).
const KEYS: std::ops::RangeInclusive<u32> = 1..=247;
/// Longest scroll accepted in one event, in logical pixels.
const MAX_SCROLL: f64 = 1000.0;

/// What the user allowed in the portal dialog, and where the shared stream is.
#[derive(Debug, Clone, Default)]
pub struct InputGrant {
    pub pointer: bool,
    pub keyboard: bool,
    /// The portal stream's `mapping_id`; it names the matching libei region.
    pub mapping_id: Option<String>,
}

#[derive(Default)]
struct Shared {
    /// Devices the compositor offers, with whether each one is resumed.
    devices: Vec<(Device, bool)>,
    /// `(is_button, code)` of everything the helper holds down.
    held: BTreeSet<(bool, u32)>,
    sequence: u32,
    closed: bool,
}

impl Shared {
    fn ready(&self, cap: DeviceCapability) -> Option<&Device> {
        self.devices
            .iter()
            .find(|(d, resumed)| *resumed && d.has_capability(cap))
            .map(|(d, _)| d)
    }

    /// The absolute pointer and the area of the shared stream.
    ///
    /// A guess here would click in the wrong place, so an unknown mapping is an error.
    fn stream_region(&self, mapping_id: Option<&str>) -> Option<(&Device, &Region)> {
        let mut regions = self
            .devices
            .iter()
            .filter(|(d, resumed)| *resumed && d.has_capability(DeviceCapability::PointerAbsolute))
            .flat_map(|(d, _)| d.regions().iter().map(move |r| (d, r)));
        match mapping_id {
            Some(id) => regions.find(|(_, r)| r.mapping_id.as_deref() == Some(id)),
            // Portals before version 6 name no mapping; only a single region is certain.
            None => match (regions.next(), regions.next()) {
                (only, None) => only,
                _ => None,
            },
        }
    }
}

pub struct EisInput {
    grant: InputGrant,
    connection: Connection,
    shared: Arc<Mutex<Shared>>,
    /// Dropping this stops the reader thread, which closes the socket.
    stop: Option<oneshot::Sender<()>>,
    /// Becomes true when the compositor closes the connection.
    peer_closed: watch::Receiver<bool>,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn failed(e: impl std::fmt::Display) -> PortalError {
    PortalError::Failed(format!("libei: {e}"))
}

fn now_us() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1_000
}

impl EisInput {
    /// Handshake with the compositor and wait until every granted kind of input has a
    /// resumed device. `peer_closed` is set when the compositor hangs up.
    pub async fn connect(stream: UnixStream, grant: InputGrant) -> Result<Self, PortalError> {
        if !grant.pointer && !grant.keyboard {
            return Err(PortalError::InteractionNotAllowed);
        }
        stream.set_nonblocking(true).map_err(failed)?;
        let context = ei::Context::new(stream).map_err(failed)?;
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (stop_tx, stop_rx) = oneshot::channel();
        let (up_tx, up_rx) = oneshot::channel();
        let (changed_tx, mut changed) = watch::channel(());
        let (closed_tx, peer_closed) = watch::channel(false);

        // reis's event stream is not `Send`, so it gets a thread of its own.
        std::thread::Builder::new()
            .name("libei".into())
            .spawn({
                let shared = shared.clone();
                move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    match rt {
                        Ok(rt) => {
                            let hung_up = rt.block_on(read_events(
                                context, &shared, up_tx, stop_rx, changed_tx,
                            ));
                            let mut s = lock(&shared);
                            s.closed = true;
                            s.devices.clear();
                            s.held.clear();
                            drop(s);
                            if hung_up {
                                let _ = closed_tx.send(true);
                            }
                        }
                        Err(e) => drop(up_tx.send(Err(failed(e)))),
                    }
                }
            })
            .map_err(failed)?;

        let ready = async {
            let connection = up_rx.await.map_err(|_| PortalError::InputClosed)??;
            loop {
                {
                    let s = lock(&shared);
                    let pointer = s.stream_region(grant.mapping_id.as_deref()).is_some()
                        && s.ready(DeviceCapability::Button).is_some();
                    let keyboard = s.ready(DeviceCapability::Keyboard).is_some();
                    if (pointer || !grant.pointer) && (keyboard || !grant.keyboard) {
                        return Ok(connection);
                    }
                }
                if changed.changed().await.is_err() {
                    return Err(PortalError::InputClosed);
                }
            }
        };
        let connection = tokio::time::timeout(READY_TIMEOUT, ready)
            .await
            .map_err(|_| failed("the desktop offered no input devices in time"))??;
        Ok(Self {
            grant,
            connection,
            shared,
            stop: Some(stop_tx),
            peer_closed,
        })
    }

    /// Resolves when the compositor closes the connection by itself.
    pub fn peer_closed(&self) -> watch::Receiver<bool> {
        self.peer_closed.clone()
    }

    /// Hand one event to the compositor, or say why that is impossible.
    pub fn send(&self, event: InputEvent) -> Result<(), PortalError> {
        let mut s = lock(&self.shared);
        if s.closed {
            return Err(PortalError::InputClosed);
        }
        let granted = match event {
            InputEvent::KeyboardKey { .. } => self.grant.keyboard,
            _ => self.grant.pointer,
        };
        if !granted {
            return Err(rejected("this kind of input was not allowed"));
        }
        match event {
            InputEvent::PointerMotionAbsolute { x_norm, y_norm } => {
                // The helper is untrusted, and NaN fails this test too.
                if !(0.0..=1.0).contains(&x_norm) || !(0.0..=1.0).contains(&y_norm) {
                    return Err(rejected("pointer position outside the shared screen"));
                }
                let (device, region) = s
                    .stream_region(self.grant.mapping_id.as_deref())
                    .ok_or(PortalError::InputNotReady)?;
                // The far edge belongs to the next region, so stay just inside.
                let at = |offset: u32, size: u32, norm: f64| {
                    (f64::from(offset)
                        + (f64::from(size) * norm).min(f64::from(size) - 1.0).max(0.0))
                        as f32
                };
                let (x, y) = (
                    at(region.x, region.width, x_norm),
                    at(region.y, region.height, y_norm),
                );
                iface::<ei::PointerAbsolute>(device)?.motion_absolute(x, y);
                self.commit(device)
            }
            InputEvent::PointerButton { button, pressed } => {
                if !BUTTONS.contains(&button) {
                    return Err(rejected("not a mouse button"));
                }
                self.press(&mut s, true, button, pressed)
            }
            InputEvent::KeyboardKey { keycode, pressed } => {
                if !KEYS.contains(&keycode) {
                    return Err(rejected("not a keyboard key"));
                }
                self.press(&mut s, false, keycode, pressed)
            }
            InputEvent::PointerAxis { dx, dy } => {
                if !(dx.abs() <= MAX_SCROLL && dy.abs() <= MAX_SCROLL) {
                    return Err(rejected("scroll distance out of range"));
                }
                let device = s
                    .ready(DeviceCapability::Scroll)
                    .ok_or(PortalError::InputNotReady)?;
                iface::<ei::Scroll>(device)?.scroll(dx as f32, dy as f32);
                self.commit(device)
            }
        }
    }

    /// Release everything the helper still holds, so that no key stays down on the
    /// sharer's desktop after control ends.
    pub fn release_all(&self) {
        let mut s = lock(&self.shared);
        for (is_button, code) in s.held.clone() {
            let _ = self.press(&mut s, is_button, code, false);
        }
    }

    /// Close the socket from our side.
    pub fn close(mut self) {
        self.release_all();
        drop(self.stop.take());
    }

    fn press(
        &self,
        s: &mut Shared,
        is_button: bool,
        code: u32,
        pressed: bool,
    ) -> Result<(), PortalError> {
        let cap = if is_button {
            DeviceCapability::Button
        } else {
            DeviceCapability::Keyboard
        };
        let device = s.ready(cap).ok_or(PortalError::InputNotReady)?;
        if is_button {
            let state = if pressed {
                ei::button::ButtonState::Press
            } else {
                ei::button::ButtonState::Released
            };
            iface::<ei::Button>(device)?.button(code, state);
        } else {
            let state = if pressed {
                ei::keyboard::KeyState::Press
            } else {
                ei::keyboard::KeyState::Released
            };
            iface::<ei::Keyboard>(device)?.key(code, state);
        }
        self.commit(device)?;
        if pressed {
            s.held.insert((is_button, code));
        } else {
            s.held.remove(&(is_button, code));
        }
        Ok(())
    }

    fn commit(&self, device: &Device) -> Result<(), PortalError> {
        device.device().frame(self.connection.serial(), now_us());
        self.connection
            .flush()
            .map_err(|_| PortalError::InputClosed)
    }
}

fn rejected(why: &str) -> PortalError {
    PortalError::InputRejected(why.into())
}

fn iface<T: ei::Interface>(device: &Device) -> Result<T, PortalError> {
    device.interface::<T>().ok_or(PortalError::InputNotReady)
}

/// Follow the compositor's seats and devices until it hangs up (`true`) or we stop.
async fn read_events(
    context: ei::Context,
    shared: &Mutex<Shared>,
    up: oneshot::Sender<Result<Connection, PortalError>>,
    mut stop: oneshot::Receiver<()>,
    changed: watch::Sender<()>,
) -> bool {
    let handshake = context.handshake_tokio("Tuna Remote", ei::handshake::ContextType::Sender);
    let (connection, mut events) = tokio::select! {
        _ = &mut stop => return false,
        r = handshake => match r {
            Ok(r) => r,
            Err(e) => {
                let _ = up.send(Err(failed(e)));
                return true;
            }
        },
    };
    let _ = up.send(Ok(connection.clone()));
    loop {
        let event = tokio::select! {
            _ = &mut stop => return false,
            e = events.next() => e,
        };
        let Some(Ok(event)) = event else {
            return true;
        };
        let mut s = lock(shared);
        match event {
            EiEvent::SeatAdded(e) => e.seat.bind_capabilities(
                DeviceCapability::PointerAbsolute
                    | DeviceCapability::Button
                    | DeviceCapability::Scroll
                    | DeviceCapability::Keyboard,
            ),
            EiEvent::DeviceAdded(e) => s.devices.push((e.device, false)),
            EiEvent::DeviceResumed(e) => {
                s.sequence = s.sequence.wrapping_add(1);
                e.device.device().start_emulating(e.serial, s.sequence);
                set_resumed(&mut s, &e.device, true);
            }
            EiEvent::DevicePaused(e) => set_resumed(&mut s, &e.device, false),
            EiEvent::DeviceRemoved(e) => s.devices.retain(|(d, _)| *d != e.device),
            EiEvent::Disconnected(_) => return true,
            _ => {}
        }
        drop(s);
        if connection.flush().is_err() {
            return true;
        }
        let _ = changed.send(());
    }
}

fn set_resumed(s: &mut Shared, device: &Device, resumed: bool) {
    for (d, r) in &mut s.devices {
        if d == device {
            *r = resumed;
        }
    }
}
