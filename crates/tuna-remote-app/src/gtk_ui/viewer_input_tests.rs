//! Runs `wire_viewer_input` in a real GTK window under a private Xvfb, driven by
//! synthetic X input. This is the only coverage of the controller wiring itself;
//! the pure helpers are tested in `controller.rs`.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use super::*;

const TEST_NAME: &str =
    "gtk_ui::viewer_input_tests::viewer_input_reaches_sink_only_while_controlling";
/// Set in the child process only: the number of the private X display.
const DISPLAY_VAR: &str = "TUNA_VIEWER_INPUT_TEST_DISPLAY";

const VIEWER_W: i32 = 400;
const VIEWER_H: i32 = 300;
/// The 2:1 frame is shown 400x200 in the viewer, with 50 px bars above and below.
const FRAME_W: i32 = 200;
const FRAME_H: i32 = 100;
const IN_PICTURE: (i16, i16) = (100, 100);
const IN_BAR: (i16, i16) = (100, 20);

const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const KEY_TAB: u32 = 15;
const KEY_A: u32 = 30;

struct Xvfb(Child);

impl Drop for Xvfb {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// GTK reads its display from the environment, so the checks run in a child process
/// instead of changing the environment of the other tests.
#[test]
fn viewer_input_reaches_sink_only_while_controlling() {
    if let Ok(display) = std::env::var(DISPLAY_VAR) {
        return check_viewer_input(&display);
    }

    let mut xvfb = match Command::new("Xvfb")
        .args(["-displayfd", "1", "-screen", "0", "800x800x24"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => Xvfb(child),
        // Never skip silently in CI, where this is the only check of the wiring.
        Err(e) if std::env::var_os("CI").is_none() => {
            eprintln!("skipped: cannot start Xvfb: {e}");
            return;
        }
        Err(e) => panic!("cannot start Xvfb: {e}"),
    };
    let mut display = String::new();
    BufReader::new(xvfb.0.stdout.take().unwrap())
        .read_line(&mut display)
        .unwrap();
    let display = display.trim();
    assert!(!display.is_empty(), "Xvfb exited without a display");

    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST_NAME, "--nocapture"])
        .env(DISPLAY_VAR, display)
        .env("DISPLAY", format!(":{display}"))
        .env("GDK_BACKEND", "x11")
        .env("GSK_RENDERER", "cairo")
        .env("GTK_A11Y", "none")
        .env("GSETTINGS_BACKEND", "memory")
        .env_remove("XAUTHORITY")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Just enough of an X11 client to send XTEST input.
struct FakeInput {
    x: UnixStream,
    xtest_opcode: u8,
}

impl FakeInput {
    fn connect(display: &str) -> Self {
        let mut x = UnixStream::connect(format!("/tmp/.X11-unix/X{display}")).unwrap();

        // Connection setup: little-endian, protocol 11.0, no authorization.
        x.write_all(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut head = [0; 8];
        x.read_exact(&mut head).unwrap();
        assert_eq!(head[0], 1, "X server refused the connection");
        let words = usize::from(u16::from_le_bytes([head[6], head[7]]));
        x.read_exact(&mut vec![0; words * 4]).unwrap();

        // QueryExtension("XTEST")
        x.write_all(b"\x62\0\x04\0\x05\0\0\0XTEST\0\0\0").unwrap();
        let mut reply = [0; 32];
        x.read_exact(&mut reply).unwrap();
        assert_eq!((reply[0], reply[8]), (1, 1), "X server has no XTEST");
        Self {
            x,
            xtest_opcode: reply[9],
        }
    }

    /// XTestFakeInput with a core event type.
    fn send(&mut self, event_type: u8, detail: u8, (x, y): (i16, i16)) {
        let mut req = [0; 36];
        req[0] = self.xtest_opcode;
        req[1] = 2; // FakeInput
        req[2] = 9; // request length in words
        req[4] = event_type;
        req[5] = detail;
        req[24..26].copy_from_slice(&x.to_le_bytes());
        req[26..28].copy_from_slice(&y.to_le_bytes());
        self.x.write_all(&req).unwrap();
    }

    fn key(&mut self, evdev: u32, pressed: bool) {
        let keycode = u8::try_from(evdev + 8).unwrap();
        self.send(if pressed { 2 } else { 3 }, keycode, (0, 0));
    }

    fn tap(&mut self, evdev: u32) {
        self.key(evdev, true);
        self.key(evdev, false);
    }

    fn button(&mut self, button: u8, pressed: bool) {
        self.send(if pressed { 4 } else { 5 }, button, (0, 0));
    }

    fn click(&mut self, button: u8) {
        self.button(button, true);
        self.button(button, false);
    }

    fn wheel_down(&mut self, notches: u32) {
        for _ in 0..notches {
            self.click(5);
        }
    }

    fn move_to(&mut self, position: (i16, i16)) {
        self.send(6, 0, position);
    }
}

fn wait_until(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        pump_gtk_events(20);
    }
}

fn button(button: u32, pressed: bool) -> InputEvent {
    InputEvent::PointerButton { button, pressed }
}

fn key(keycode: u32, pressed: bool) -> InputEvent {
    InputEvent::KeyboardKey { keycode, pressed }
}

fn check_viewer_input(display: &str) {
    gtk4::init().unwrap();

    // As in the app: the viewer and other focusable widgets in a page that scrolls.
    let frame = gtk4::gdk::MemoryTexture::new(
        FRAME_W,
        FRAME_H,
        gtk4::gdk::MemoryFormat::R8g8b8a8,
        &gtk4::glib::Bytes::from_owned(vec![255u8; (FRAME_W * FRAME_H * 4) as usize]),
        (FRAME_W * 4) as usize,
    );
    let viewer = gtk4::Picture::for_paintable(&frame);
    viewer.set_size_request(VIEWER_W, VIEWER_H);
    let entry = gtk4::Entry::new();
    let spacer = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    spacer.set_size_request(-1, 2000);
    let page = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    page.append(&viewer);
    page.append(&entry);
    page.append(&spacer);
    let scrolled = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .child(&page)
        .build();
    let window = gtk4::Window::builder()
        .decorated(false)
        .default_width(VIEWER_W)
        .default_height(400)
        .child(&scrolled)
        .build();
    let offset = || scrolled.vadjustment().value();

    let model = Rc::new(RefCell::new(HelperUiModel::default()));
    let held = Rc::new(RefCell::new(HeldInput::default()));
    let sent: Rc<RefCell<Vec<InputEvent>>> = Rc::default();
    wire_viewer_input(&viewer, &model, &held, {
        let sent = sent.clone();
        move |ev| sent.borrow_mut().push(ev)
    });
    // Moving the pointer sends any number of positions; the rest must match exactly.
    let without_motion = || -> Vec<InputEvent> {
        let is_motion = |ev: &InputEvent| matches!(ev, InputEvent::PointerMotionAbsolute { .. });
        let sent = sent.borrow();
        sent.iter().filter(|ev| !is_motion(ev)).copied().collect()
    };
    let expect = |what: &str, expected: &[InputEvent]| {
        wait_until(what, || without_motion().len() >= expected.len());
        pump_gtk_events(200); // anything extra would arrive now
        assert_eq!(without_motion(), expected, "{what}");
        sent.borrow_mut().clear();
    };

    window.present();
    let mut input = FakeInput::connect(display);
    input.move_to(IN_PICTURE);
    wait_until("window is shown and active", || {
        viewer.width() == VIEWER_W && window.is_active()
    });

    // VIEWING: nothing is sent, and the page keeps its own scrolling and key navigation.
    model.borrow_mut().state = SessionState::Viewing;
    viewer.grab_focus();
    input.move_to((110, 110));
    input.click(1);
    input.tap(KEY_A);
    input.tap(KEY_TAB);
    input.wheel_down(3);
    wait_until("an unsent scroll moves the page", || offset() > 0.0);
    wait_until("an unsent Tab moves the focus", || !viewer.has_focus());
    assert_eq!(*sent.borrow(), [], "input was sent while VIEWING");

    // Let the scroll settle before the page is put back.
    pump_gtk_events(300);
    scrolled.vadjustment().set_value(0.0);
    pump_gtk_events(100);

    // CONTROLLING: moving the pointer over the picture sends its position.
    model.borrow_mut().state = SessionState::Controlling;
    let (x_norm, y_norm) = (0.5, 0.75); // y: (200 - 50 px bar) / 200
    input.move_to((200, 200));
    wait_until("motion is sent", || {
        sent.borrow().last() == Some(&InputEvent::PointerMotionAbsolute { x_norm, y_norm })
    });
    sent.borrow_mut().clear();

    // A click focuses the viewer and sends its position first.
    input.move_to(IN_PICTURE);
    input.click(3);
    wait_until("click is sent", || without_motion().len() >= 2);
    assert!(viewer.has_focus());
    {
        let sent = sent.borrow();
        let press = sent.iter().position(|ev| *ev == button(BTN_RIGHT, true));
        let before = press.unwrap().checked_sub(1).map(|i| sent[i]);
        let (x_norm, y_norm) = (0.25, 0.25); // y: (100 - 50 px bar) / 200
        assert_eq!(
            before,
            Some(InputEvent::PointerMotionAbsolute { x_norm, y_norm })
        );
    }
    expect(
        "right click",
        &[button(BTN_RIGHT, true), button(BTN_RIGHT, false)],
    );

    // A sent scroll does not also move the local page.
    input.wheel_down(3);
    expect(
        "scroll",
        &[InputEvent::PointerAxis { dx: 0.0, dy: 10.0 }; 3],
    );
    assert_eq!(offset(), 0.0, "a sent scroll moved the local page");

    // A sent Tab does not also move the local focus, so the next key is still sent.
    input.tap(KEY_TAB);
    input.tap(KEY_A);
    expect(
        "Tab, then a",
        &[
            key(KEY_TAB, true),
            key(KEY_TAB, false),
            key(KEY_A, true),
            key(KEY_A, false),
        ],
    );
    assert!(viewer.has_focus(), "a sent Tab moved the local focus");

    // The other desktop repeats a held key itself, so local repeats are not sent.
    input.key(KEY_A, true);
    pump_gtk_events(1500);
    input.key(KEY_A, false);
    expect("held key", &[key(KEY_A, true), key(KEY_A, false)]);

    // A press in a bar is ignored, but a drag that ends in one is still released.
    input.move_to(IN_BAR);
    input.click(1);
    input.move_to(IN_PICTURE);
    input.button(1, true);
    input.move_to(IN_BAR);
    input.button(1, false);
    expect(
        "drag out of the picture",
        &[button(BTN_LEFT, true), button(BTN_LEFT, false)],
    );

    // Losing the focus releases what is held, once.
    input.move_to(IN_PICTURE);
    input.button(1, true);
    input.key(KEY_A, true);
    wait_until("button and key are held", || without_motion().len() >= 2);
    entry.grab_focus();
    input.key(KEY_A, false);
    input.button(1, false);
    expect(
        "focus loss",
        &[
            button(BTN_LEFT, true),
            key(KEY_A, true),
            key(KEY_A, false),
            button(BTN_LEFT, false),
        ],
    );
    assert_eq!(held.borrow().owed_releases(), []);
}
