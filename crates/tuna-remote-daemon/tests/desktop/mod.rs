//! A simulated desktop: a private D-Bus with a portal, and a compositor's EIS server.
//!
//! The code under test talks to it exactly as it would to a real desktop. It needs
//! `dbus-daemon`; without that the tests fail, they are never skipped.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reis::eis;
use reis::handshake::EisHandshaker;
use reis::request::{Connection, Device, DeviceCapability, EisRequest, EisRequestConverter};
use reis::PendingRequestResult;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{ObjectPath, OwnedFd, OwnedObjectPath, OwnedVariant, Variant};

/// The stream the user shares is the second monitor, right of the first one.
pub const MAPPING: &str = "monitor-2";

type Options = HashMap<String, OwnedVariant>;

/// What the simulated desktop does, and what it has seen.
#[derive(Default)]
pub struct Behaviour {
    /// Portal device types the user allows: 1 keyboard, 2 pointer.
    pub allowed_devices: AtomicU32,
    pub user_cancels: AtomicBool,
    /// `Close` answers, but the session stays.
    pub ignore_close: AtomicBool,
    /// `Close` works in the portal, but the compositor keeps the input socket.
    pub keep_input_open: AtomicBool,
    /// The compositor accepts the connection but offers no device.
    pub offer_no_devices: AtomicBool,
    /// The pointer cannot reach the shared stream.
    pub omit_shared_region: AtomicBool,
    pub pause_devices: AtomicBool,
    pub hang_up_input: AtomicBool,
    pub input_connections: AtomicU32,
    /// Input that reached the compositor, in order.
    pub input: Mutex<Vec<String>>,
}

impl Behaviour {
    pub fn seen(&self) -> Vec<String> {
        self.input.lock().unwrap().clone()
    }

    /// Wait until the compositor has seen `n` events.
    pub async fn wait_seen(&self, n: usize) -> Vec<String> {
        for _ in 0..500 {
            if self.seen().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.seen()
    }
}

struct Bus(Child);

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Desktop {
    pub behaviour: Arc<Behaviour>,
    /// The bus connection for the code under test.
    pub client: zbus::Connection,
    pub portal: zbus::Connection,
    _bus: Bus,
}

impl Desktop {
    pub async fn start(allowed_devices: u32) -> Self {
        let mut child = Command::new("dbus-daemon")
            .arg(concat!(
                "--config-file=",
                env!("CARGO_MANIFEST_DIR"),
                "/tests/desktop/bus.conf"
            ))
            .args(["--nofork", "--nopidfile", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("these tests need dbus-daemon");
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let bus = Bus(child);

        let behaviour = Arc::new(Behaviour::default());
        behaviour
            .allowed_devices
            .store(allowed_devices, Ordering::SeqCst);
        let connect = || zbus::connection::Builder::address(address.trim());
        let portal = connect()
            .serve_at(
                "/org/freedesktop/portal/desktop",
                RemoteDesktop(behaviour.clone()),
            )
            .serve_at("/org/freedesktop/portal/desktop", ScreenCast)
            .name("org.freedesktop.portal.Desktop")
            .build()
            .await
            .unwrap();
        let client = connect().build().await.unwrap();
        Self {
            behaviour,
            client,
            portal,
            _bus: bus,
        }
    }

    /// The user presses "stop sharing" in the system menu.
    pub async fn stop_sharing(&self, session: &str) {
        self.behaviour.hang_up_input.store(true, Ordering::SeqCst);
        self.portal
            .object_server()
            .remove::<Session, _>(session)
            .await
            .unwrap();
        self.portal
            .emit_signal(
                None::<&str>,
                session,
                "org.freedesktop.portal.Session",
                "Closed",
                &(HashMap::<String, OwnedVariant>::new(),),
            )
            .await
            .unwrap();
    }

    pub async fn session_exists(&self, session: &str) -> bool {
        self.portal
            .object_server()
            .interface::<_, Session>(session)
            .await
            .is_ok()
    }
}

fn path_for(kind: &str, header: &Header<'_>, options: &Options, token: &str) -> OwnedObjectPath {
    let sender = header
        .sender()
        .unwrap()
        .trim_start_matches(':')
        .replace('.', "_");
    let token: String = options[token].try_clone().unwrap().try_into().unwrap();
    let path = format!("/org/freedesktop/portal/desktop/{kind}/{sender}/{token}");
    ObjectPath::try_from(path).unwrap().into()
}

/// Answer a portal request; `code` 1 means that the user cancelled it.
async fn respond(
    conn: &zbus::Connection,
    header: &Header<'_>,
    options: &Options,
    code: u32,
    results: HashMap<&str, Variant<'_>>,
) -> OwnedObjectPath {
    let request = path_for("request", header, options, "handle_token");
    conn.emit_signal(
        header.sender().cloned(),
        &request,
        "org.freedesktop.portal.Request",
        "Response",
        &(code, results),
    )
    .await
    .unwrap();
    request
}

struct RemoteDesktop(Arc<Behaviour>);

#[zbus::interface(name = "org.freedesktop.portal.RemoteDesktop")]
impl RemoteDesktop {
    async fn create_session(
        &self,
        options: Options,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> OwnedObjectPath {
        let session = path_for("session", &header, &options, "session_handle_token");
        conn.object_server()
            .at(&session, Session(self.0.clone()))
            .await
            .unwrap();
        let results = HashMap::from([("session_handle", Variant::from(session.as_str()))]);
        respond(conn, &header, &options, 0, results).await
    }

    async fn select_devices(
        &self,
        _session: OwnedObjectPath,
        options: Options,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> OwnedObjectPath {
        respond(conn, &header, &options, 0, HashMap::new()).await
    }

    async fn start(
        &self,
        _session: OwnedObjectPath,
        _parent: String,
        options: Options,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> OwnedObjectPath {
        if self.0.user_cancels.load(Ordering::SeqCst) {
            return respond(conn, &header, &options, 1, HashMap::new()).await;
        }
        let stream = HashMap::from([("mapping_id", Variant::from(MAPPING))]);
        let results = HashMap::from([
            (
                "devices",
                Variant::from(self.0.allowed_devices.load(Ordering::SeqCst)),
            ),
            ("streams", Variant::from(vec![(42u32, stream)])),
        ]);
        respond(conn, &header, &options, 0, results).await
    }

    #[zbus(name = "ConnectToEIS")]
    async fn connect_to_eis(&self, _session: OwnedObjectPath, _options: Options) -> OwnedFd {
        self.0.input_connections.fetch_add(1, Ordering::SeqCst);
        std::os::fd::OwnedFd::from(compositor(self.0.clone())).into()
    }

    #[zbus(property)]
    async fn available_device_types(&self) -> u32 {
        7
    }

    #[zbus(property, name = "version")]
    async fn version(&self) -> u32 {
        2
    }
}

struct ScreenCast;

#[zbus::interface(name = "org.freedesktop.portal.ScreenCast")]
impl ScreenCast {
    async fn select_sources(
        &self,
        _session: OwnedObjectPath,
        options: Options,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> OwnedObjectPath {
        respond(conn, &header, &options, 0, HashMap::new()).await
    }

    async fn open_pipe_wire_remote(&self, _session: OwnedObjectPath, _options: Options) -> OwnedFd {
        // Any descriptor will do: these tests do not capture video.
        let (ours, _) = UnixStream::pair().unwrap();
        std::os::fd::OwnedFd::from(ours).into()
    }

    #[zbus(property)]
    async fn available_source_types(&self) -> u32 {
        7
    }

    #[zbus(property)]
    async fn available_cursor_modes(&self) -> u32 {
        7
    }

    #[zbus(property, name = "version")]
    async fn version(&self) -> u32 {
        6
    }
}

struct Session(Arc<Behaviour>);

#[zbus::interface(name = "org.freedesktop.portal.Session")]
impl Session {
    async fn close(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) {
        if self.0.ignore_close.load(Ordering::SeqCst) {
            return;
        }
        if !self.0.keep_input_open.load(Ordering::SeqCst) {
            self.0.hang_up_input.store(true, Ordering::SeqCst);
        }
        // Removing the object needs the lock that this call holds.
        let (conn, path) = (conn.clone(), header.path().unwrap().to_owned());
        tokio::spawn(async move { conn.object_server().remove::<Session, _>(path).await });
    }

    #[zbus(signal)]
    async fn closed(emitter: &SignalEmitter<'_>, details: Options) -> zbus::Result<()>;

    #[zbus(property, name = "version")]
    async fn version(&self) -> u32 {
        1
    }
}

/// Start a compositor with two monitors side by side, and return the client's socket.
pub fn compositor(behaviour: Arc<Behaviour>) -> UnixStream {
    let (server, client) = UnixStream::pair().unwrap();
    server.set_nonblocking(true).unwrap();
    std::thread::spawn(move || serve_input(server, &behaviour));
    client
}

fn serve_input(socket: UnixStream, behaviour: &Behaviour) {
    let context = eis::Context::new(socket).unwrap();
    let mut handshaker = EisHandshaker::new(&context, 1);
    let mut converter: Option<EisRequestConverter> = None;
    let mut devices: Vec<Device> = Vec::new();
    let mut paused = false;
    loop {
        // Read what was sent before the order to hang up.
        let hang_up = behaviour.hang_up_input.load(Ordering::SeqCst);
        if context.read().is_err() {
            return;
        }
        while let Some(result) = context.pending_request() {
            let PendingRequestResult::Request(request) = result else {
                panic!("the client broke the protocol");
            };
            let Some(converter) = &mut converter else {
                if let Some(resp) = handshaker.handle_request(request).unwrap() {
                    let new = EisRequestConverter::new(&context, resp, 1);
                    let _ = new.handle().add_seat(
                        Some("default"),
                        DeviceCapability::PointerAbsolute
                            | DeviceCapability::Button
                            | DeviceCapability::Scroll
                            | DeviceCapability::Keyboard,
                    );
                    converter = Some(new);
                }
                continue;
            };
            converter.handle_request(request).unwrap();
            while let Some(request) = converter.next_request() {
                on_request(converter.handle(), request, behaviour, &mut devices);
            }
        }
        if hang_up {
            return;
        }
        let pause = behaviour.pause_devices.load(Ordering::SeqCst);
        if pause != paused {
            paused = pause;
            for d in &devices {
                if pause {
                    d.paused();
                } else {
                    d.resumed();
                }
            }
        }
        let _ = context.flush();
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn on_request(
    connection: &Connection,
    request: EisRequest,
    behaviour: &Behaviour,
    devices: &mut Vec<Device>,
) {
    let entry = match request {
        EisRequest::Bind(bind) => {
            if behaviour.offer_no_devices.load(Ordering::SeqCst) {
                return;
            }
            let pointer = bind.seat.add_device(
                Some("pointer"),
                eis::device::DeviceType::Virtual,
                DeviceCapability::PointerAbsolute
                    | DeviceCapability::Button
                    | DeviceCapability::Scroll,
                |d| {
                    d.device().region_mapping_id("monitor-1");
                    d.device().region(0, 0, 1920, 1080, 1.0);
                    if !behaviour.omit_shared_region.load(Ordering::SeqCst) {
                        d.device().region_mapping_id(MAPPING);
                        d.device().region(1920, 100, 1000, 500, 1.0);
                    }
                },
            );
            let keyboard = bind.seat.add_device(
                Some("keyboard"),
                eis::device::DeviceType::Virtual,
                DeviceCapability::Keyboard.into(),
                |_| {},
            );
            pointer.resumed();
            keyboard.resumed();
            devices.extend([pointer, keyboard]);
            let _ = connection.flush();
            return;
        }
        EisRequest::PointerMotionAbsolute(m) => format!("move {} {}", m.dx_absolute, m.dy_absolute),
        EisRequest::Button(b) => format!("button {:#x} {:?}", b.button, b.state),
        EisRequest::KeyboardKey(k) => format!("key {} {:?}", k.key, k.state),
        EisRequest::ScrollDelta(s) => format!("scroll {} {}", s.dx, s.dy),
        _ => return,
    };
    behaviour.input.lock().unwrap().push(entry);
}
