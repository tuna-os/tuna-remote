//! Native GNOME / libadwaita GTK4 UI for Remote (`org.tunaos.Remote`).
//!
//! The window follows the GNOME Human Interface Guidelines. Its widgets are in [`pages`]
//! and [`history`]; this file connects them to the session bridges.
//!
//! Supports `--smoke-dir <DIR>` (using `GSK_RENDERER=cairo` under Xvfb/Wayland)
//! to execute a real two-daemon interactive walkthrough and capture PNG
//! screenshots of every state.

mod history;
mod pages;

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::{DiscoveryService, InMemoryRendezvous, RendezvousBackend};
use tuna_remote_daemon::portal::{MockPortalBackend, PortalBackend};
use tuna_remote_daemon::session::{now_unix_ms, DaemonSession};
use tuna_remote_daemon::transport::{
    AuthenticatedChannel, ReceivedVideoFrame, RelayPolicy, SessionEndpoint,
};
use tuna_remote_daemon::tuna_desktop::probe_desktop_capabilities;
use tuna_remote_daemon::{default_bootstrap, default_relays};
use tuna_remote_protocol::{
    compare_peer_logs, Argon2Params, InputEvent, InvitationPayload, LogComparison, SessionState,
    VideoFramePacket, RELAY_CONSENT_NOTICE, V1_LIMITS_NOTICE,
};

use tuna_remote_daemon::media::{gst_pipeline, DecodedFrame};

use crate::bridge::{
    apply_helper_event, apply_sharer_event, AddrHint, BridgeDeps, HelperBridge, HelperCommand,
    HelperEvent, SharerBridge, SharerCommand, SharerEvent,
};
use crate::controller::{
    capability_rows, gdk_button_to_evdev, scroll_to_axis, viewer_point_to_norm, HeldInput,
    HelperPage, HelperUiModel, PeerIdentity, ScrollDeltaUnit, SharerPage, SharerUiModel,
    CONTROL_CONSENT_BODY, CONTROL_CONSENT_TITLE, VIEW_CONSENT_BODY, VIEW_CONSENT_TITLE,
};
use crate::held_keys::HeldKeys;
use crate::live::live_deps;
use history::HistoryPage;
use pages::{HelperPages, IdentityRows, SharerPages};

const APP_ID: &str = "org.tunaos.Remote";
const APP_NAME: &str = "Remote";

pub fn run_gtk_app(rt: tokio::runtime::Handle, smoke_dir: Option<PathBuf>, live: bool) -> i32 {
    if smoke_dir.is_some() && std::env::var_os("GSK_RENDERER").is_none() {
        // Ensure deterministic software rendering inside headless CI runners.
        // Note: setting env var before GTK init; std::env::set_var is safe in Rust 2021.
        #[allow(deprecated)]
        std::env::set_var("GSK_RENDERER", "cairo");
    }

    let app = adw::Application::builder().application_id(APP_ID).build();

    let smoke_cell = Rc::new(RefCell::new(smoke_dir));
    app.connect_activate(move |app| {
        activate(app, &rt, smoke_cell.borrow_mut().take(), live);
    });

    i32::from(app.run_with_args::<&str>(&[]))
}

fn activate(
    app: &adw::Application,
    rt: &tokio::runtime::Handle,
    smoke_dir: Option<PathBuf>,
    live: bool,
) {
    // Launching it again, or a click on a notification, shows the window that is there.
    match app.windows().first() {
        Some(window) => window.present(),
        None => build_main_window(app, rt.clone(), smoke_dir, live),
    }
}

/// Shortcuts of the app, with their names in the shortcuts dialog.
const SHORTCUTS: [(&str, &str, &str); 4] = [
    ("Fullscreen", "win.fullscreen", "F11"),
    ("Keyboard Shortcuts", "app.shortcuts", "<primary>question"),
    ("Close Window", "window.close", "<primary>w"),
    ("Quit", "app.quit", "<primary>q"),
];

/// While the helper controls the other computer, its keys belong there and not to this app.
fn set_shortcuts_enabled(app: &adw::Application, menu: &gtk4::MenuButton, enabled: bool) {
    // F10 opens the primary menu.
    menu.set_primary(enabled);
    for (_, action, accel) in SHORTCUTS {
        let accels = [accel];
        app.set_accels_for_action(action, if enabled { &accels } else { &[] });
    }
}

struct AppWidgets {
    app: adw::Application,
    window: adw::ApplicationWindow,
    menu: gtk4::MenuButton,
    stack: adw::ViewStack,
    toasts: adw::ToastOverlay,
    sharer: SharerPages,
    helper: HelperPages,
    history: Rc<HistoryPage>,
    /// The consent question that is on screen.
    question: RefCell<Option<adw::AlertDialog>>,
    /// The user closed the window during a session, which is being ended first.
    closing: Cell<bool>,
}

const NOTIFICATION_ID: &str = "session";

impl AppWidgets {
    fn toast(&self, title: &str) {
        self.toasts.add_toast(adw::Toast::new(title));
    }

    fn ask(&self, dialog: adw::AlertDialog) {
        dialog.present(Some(&self.window));
        self.question.replace(Some(dialog));
    }

    /// The session is over: nothing is left to answer.
    fn withdraw_question(&self) {
        if let Some(dialog) = self.question.take() {
            dialog.force_close();
        }
        self.app.withdraw_notification(NOTIFICATION_ID);
    }

    /// Tell a user who is looking at another window.
    fn notify(&self, title: &str, body: &str) {
        if !self.window.is_active() {
            let notification = gtk4::gio::Notification::new(title);
            notification.set_body(Some(body));
            self.app
                .send_notification(Some(NOTIFICATION_ID), &notification);
        }
    }
}

fn build_main_window(
    app: &adw::Application,
    rt: tokio::runtime::Handle,
    smoke_dir: Option<PathBuf>,
    live: bool,
) {
    let helper_model = Rc::new(RefCell::new(HelperUiModel::default()));
    let sharer_model = Rc::new(RefCell::new(SharerUiModel::default()));
    let widgets = build_widgets(app, &rt, !live && smoke_dir.is_none());
    widgets.helper.render(&helper_model.borrow());
    widgets.sharer.render(&sharer_model.borrow());

    if let Some(out_dir) = smoke_dir {
        gtk4::glib::idle_add_local_once(move || {
            run_smoke_walkthrough(&rt, &widgets, &helper_model, &sharer_model, &out_dir);
        });
    } else {
        wire_live_session(&rt, &widgets, &helper_model, &sharer_model, live);
    }
}

/// Build and show the window. Nothing in it does anything yet.
fn build_widgets(
    app: &adw::Application,
    rt: &tokio::runtime::Handle,
    demo: bool,
) -> Rc<AppWidgets> {
    let sharer = SharerPages::new();
    let helper = HelperPages::new();
    let history = HistoryPage::new();
    let stack = adw::ViewStack::new();
    for (page, name, title, icon) in [
        (
            sharer.root.upcast_ref::<gtk4::Widget>(),
            "sharer",
            "_Get Help",
            "screen-shared-symbolic",
        ),
        (
            helper.root.upcast_ref(),
            "helper",
            "Gi_ve Help",
            "system-help-symbolic",
        ),
        (
            history.root.upcast_ref(),
            "history",
            "_History",
            "document-open-recent-symbolic",
        ),
    ] {
        stack
            .add_titled_with_icon(page, Some(name), title, icon)
            .set_use_underline(true);
    }

    let switcher = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    let header = adw::HeaderBar::builder().title_widget(&switcher).build();
    let menu = gtk4::gio::Menu::new();
    menu.append(Some("_Privacy and Limits"), Some("win.privacy"));
    menu.append(Some("_Keyboard Shortcuts"), Some("app.shortcuts"));
    menu.append(Some("_About Remote"), Some("app.about"));
    let menu = gtk4::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main Menu")
        .menu_model(&menu)
        .build();
    header.pack_end(&menu);
    let switcher_bar = adw::ViewSwitcherBar::builder().stack(&stack).build();

    let toolbar = adw::ToolbarView::builder().content(&stack).build();
    toolbar.add_top_bar(&header);
    toolbar.add_bottom_bar(&switcher_bar);
    if demo {
        toolbar.add_top_bar(
            &adw::Banner::builder()
                .title("Demo: this window cannot reach another computer")
                .revealed(true)
                .build(),
        );
    }
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&toolbar));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(APP_NAME)
        .width_request(360)
        .height_request(294)
        .default_width(860)
        .default_height(640)
        .content(&toasts)
        .build();
    let narrow = adw::Breakpoint::new(
        adw::BreakpointCondition::parse("max-width: 550sp").expect("valid condition"),
    );
    narrow.add_setter(&switcher_bar, "reveal", Some(&true.to_value()));
    narrow.add_setter(
        &header,
        "title-widget",
        Some(&adw::WindowTitle::new(APP_NAME, "").to_value()),
    );
    helper.add_narrow_setters(&narrow);
    window.add_breakpoint(narrow);

    window.connect_fullscreened_notify({
        let button = helper.fullscreen.clone();
        move |window| {
            let full = window.is_fullscreen();
            toolbar.set_reveal_top_bars(!full);
            toolbar.set_reveal_bottom_bars(!full);
            let (icon, tooltip) = if full {
                ("view-restore-symbolic", "Leave Fullscreen")
            } else {
                ("view-fullscreen-symbolic", "Fullscreen")
            };
            button.set_icon_name(icon);
            button.set_tooltip_text(Some(tooltip));
        }
    });
    add_actions(app, &window, rt);
    set_shortcuts_enabled(app, &menu, true);
    window.present();

    Rc::new(AppWidgets {
        app: app.clone(),
        window,
        menu,
        stack,
        toasts,
        sharer,
        helper,
        history,
        question: RefCell::new(None),
        closing: Cell::new(false),
    })
}

fn add_actions(
    app: &adw::Application,
    window: &adw::ApplicationWindow,
    rt: &tokio::runtime::Handle,
) {
    // What the desktop supports goes into the troubleshooting page of the about dialog.
    let debug_info = Rc::new(RefCell::new(format!(
        "{APP_NAME} {}\n",
        env!("CARGO_PKG_VERSION")
    )));
    let probe = rt.spawn(probe_desktop_capabilities());
    gtk4::glib::spawn_future_local({
        let debug_info = debug_info.clone();
        async move {
            if let Ok(caps) = probe.await {
                for (title, value) in capability_rows(&caps) {
                    *debug_info.borrow_mut() += &format!("{title}: {value}\n");
                }
            }
        }
    });

    let on_window = |f: fn(&adw::ApplicationWindow)| {
        let window = window.downgrade();
        move || {
            if let Some(window) = window.upgrade() {
                f(&window);
            }
        }
    };
    let show_about = {
        let window = window.downgrade();
        move || {
            let about = adw::AboutDialog::builder()
                .application_name(APP_NAME)
                .application_icon(APP_ID)
                .developer_name("TunaOS Contributors")
                .version(env!("CARGO_PKG_VERSION"))
                .website("https://github.com/tuna-os/tuna-remote")
                .issue_url("https://github.com/tuna-os/tuna-remote/issues")
                .license("Apache License 2.0 or MIT License, at your option.")
                .debug_info(&*debug_info.borrow())
                .debug_info_filename("remote-debug-info.txt")
                .build();
            about.present(window.upgrade().as_ref());
        }
    };
    type Run = Box<dyn Fn()>;
    let actions: [(&str, Run); 5] = [
        ("app.quit", Box::new(on_window(|w| w.close()))),
        ("app.shortcuts", Box::new(on_window(show_shortcuts))),
        ("app.about", Box::new(show_about)),
        ("win.privacy", Box::new(on_window(show_privacy))),
        (
            "win.fullscreen",
            Box::new(on_window(|w| w.set_fullscreened(!w.is_fullscreen()))),
        ),
    ];
    for (name, run) in actions {
        let (scope, name) = name.split_once('.').expect("scoped action name");
        let action = gtk4::gio::SimpleAction::new(name, None);
        action.connect_activate(move |_, _| run());
        if scope == "app" {
            app.add_action(&action);
        } else {
            window.add_action(&action);
        }
    }
}

fn show_shortcuts(window: &adw::ApplicationWindow) {
    let section = adw::ShortcutsSection::new(None);
    for (title, _, accel) in SHORTCUTS {
        section.add(adw::ShortcutsItem::new(title, accel));
    }
    section.add(adw::ShortcutsItem::new("Main Menu", "F10"));
    let dialog = adw::ShortcutsDialog::new();
    dialog.add(section);
    dialog.present(Some(window));
}

fn show_privacy(window: &adw::ApplicationWindow) {
    let content = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(12)
        .margin_top(12)
        .margin_bottom(24)
        .margin_start(18)
        .margin_end(18)
        .build();
    for (heading, text) in [
        ("Privacy", RELAY_CONSENT_NOTICE),
        ("Limits", V1_LIMITS_NOTICE),
    ] {
        for (text, class) in [(heading, "heading"), (text, "body")] {
            content.append(
                &gtk4::Label::builder()
                    .label(text)
                    .wrap(true)
                    .xalign(0.0)
                    .css_classes([class])
                    .build(),
            );
        }
    }
    let view = adw::ToolbarView::builder()
        .content(
            &gtk4::ScrolledWindow::builder()
                .hscrollbar_policy(gtk4::PolicyType::Never)
                .propagate_natural_height(true)
                .child(&content)
                .build(),
        )
        .build();
    view.add_top_bar(&adw::HeaderBar::new());
    adw::Dialog::builder()
        .title("Privacy and Limits")
        .content_width(460)
        .child(&view)
        .build()
        .present(Some(window));
}

/// The other person decides when a question appears, which can be under a click that was
/// meant for something else. So approving takes a moment to become possible.
const ALLOW_DELAY: Duration = Duration::from_secs(1);

/// `responses` must contain "deny" and "allow".
fn consent_dialog(
    title: &str,
    body: &str,
    responses: &[(&str, &str)],
    on_response: impl Fn(&str) + 'static,
) -> adw::AlertDialog {
    let dialog = adw::AlertDialog::new(Some(title), Some(body));
    dialog.add_responses(responses);
    dialog.set_response_appearance("allow", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("deny"));
    dialog.set_close_response("deny");
    dialog.connect_response(None, move |_, id| on_response(id));
    dialog.set_response_enabled("allow", false);
    let weak = dialog.downgrade();
    gtk4::glib::timeout_add_local_once(ALLOW_DELAY, move || {
        if let Some(dialog) = weak.upgrade() {
            dialog.set_response_enabled("allow", true);
        }
    });
    dialog
}

fn view_question(
    identity: Option<&PeerIdentity>,
    answer: impl Fn(bool) + 'static,
) -> adw::AlertDialog {
    let dialog = consent_dialog(
        VIEW_CONSENT_TITLE,
        VIEW_CONSENT_BODY,
        &[("deny", "_Decline"), ("allow", "_Share Screen")],
        move |id| answer(id == "allow"),
    );
    if let Some(identity) = identity {
        let rows = IdentityRows::new();
        rows.show(identity);
        dialog.set_extra_child(Some(&rows.group));
    }
    dialog
}

/// The question covers the window, so it offers to end the session too.
fn control_question(answer: impl Fn(SharerCommand) + 'static) -> adw::AlertDialog {
    let dialog = consent_dialog(
        CONTROL_CONSENT_TITLE,
        CONTROL_CONSENT_BODY,
        &[
            ("end", "_End Session"),
            ("deny", "_Keep View Only"),
            ("allow", "_Allow Control"),
        ],
        move |id| {
            answer(match id {
                "allow" => SharerCommand::GrantControl,
                "end" => SharerCommand::Revoke,
                _ => SharerCommand::DenyControl,
            });
        },
    );
    dialog.set_response_appearance("end", adw::ResponseAppearance::Destructive);
    dialog
}

/// Feeds untrusted H.264 access units (already bounds-checked by the bridge) into a
/// GStreamer decode pipeline and returns RGBA frames on a channel.
struct FrameDecoder {
    pipeline: gstreamer::Pipeline,
    src: gstreamer_app::AppSrc,
}

impl FrameDecoder {
    fn new() -> Result<(Self, tokio::sync::watch::Receiver<Option<DecodedFrame>>), String> {
        use gstreamer::prelude::*;
        let (pipeline, src, sink) =
            gst_pipeline::build_h264_decode_pipeline().map_err(|e| e.to_string())?;
        // Decoded frames are large, so only the newest is kept. If the UI falls behind it
        // skips older ones: the newest may be the last for as long as the screen stands still.
        let (tx, rx) = tokio::sync::watch::channel(None);
        sink.set_callbacks(
            gstreamer_app::AppSinkCallbacks::builder()
                .new_sample(move |s| {
                    let sample = s.pull_sample().map_err(|_| gstreamer::FlowError::Eos)?;
                    let (Some(buf), Some(caps)) = (sample.buffer(), sample.caps()) else {
                        return Err(gstreamer::FlowError::Error);
                    };
                    let st = caps.structure(0).ok_or(gstreamer::FlowError::Error)?;
                    let width = st
                        .get::<i32>("width")
                        .map_err(|_| gstreamer::FlowError::Error)?;
                    let height = st
                        .get::<i32>("height")
                        .map_err(|_| gstreamer::FlowError::Error)?;
                    let map = buf
                        .map_readable()
                        .map_err(|_| gstreamer::FlowError::Error)?;
                    if width <= 0 || height <= 0 {
                        return Err(gstreamer::FlowError::Error);
                    }
                    let (w, h) = (width as usize, height as usize);
                    if map.len() < w * h * 4 {
                        return Err(gstreamer::FlowError::Error);
                    }
                    tx.send_replace(Some(DecodedFrame {
                        width: w as u32,
                        height: h as u32,
                        stride: w * 4,
                        rgba: map.as_slice().to_vec(),
                    }));
                    Ok(gstreamer::FlowSuccess::Ok)
                })
                .build(),
        );
        pipeline
            .set_state(gstreamer::State::Playing)
            .map_err(|e| e.to_string())?;
        Ok((Self { pipeline, src }, rx))
    }

    /// The frame counts against the receive budget until the decoder releases it.
    fn push(&self, pkt: ReceivedVideoFrame) {
        let pts = gstreamer::ClockTime::from_useconds(pkt.pts_us);
        let mut buf = gstreamer::Buffer::from_slice(pkt);
        if let Some(b) = buf.get_mut() {
            b.set_pts(pts);
        }
        let _ = self.src.push_buffer(buf);
    }
}

impl Drop for FrameDecoder {
    fn drop(&mut self) {
        use gstreamer::prelude::*;
        let _ = self.pipeline.set_state(gstreamer::State::Null);
    }
}

/// Upload one decoded RGBA frame into the viewer picture.
fn paint_frame(viewer: &gtk4::Picture, f: &DecodedFrame) {
    let tex = gtk4::gdk::MemoryTexture::new(
        f.width as i32,
        f.height as i32,
        gtk4::gdk::MemoryFormat::R8g8b8a8,
        &gtk4::glib::Bytes::from(&f.rgba[..]),
        f.stride,
    );
    viewer.set_paintable(Some(&tex));
}

/// Pointer motion event for a point in viewer widget coordinates, or `None` when
/// there is no frame or the point is outside the drawn image.
fn viewer_motion_event(viewer: &gtk4::Picture, x: f64, y: f64) -> Option<InputEvent> {
    let frame = viewer.paintable()?;
    let (x_norm, y_norm) = viewer_point_to_norm(
        x,
        y,
        f64::from(viewer.width()),
        f64::from(viewer.height()),
        f64::from(frame.intrinsic_width()),
        f64::from(frame.intrinsic_height()),
    )?;
    Some(InputEvent::PointerMotionAbsolute { x_norm, y_norm })
}

/// Position of a GDK event (surface coordinates) in viewer widget coordinates.
fn event_viewer_position(viewer: &gtk4::Picture, event: &gtk4::gdk::Event) -> Option<(f64, f64)> {
    let (x, y) = event.position()?;
    let native = viewer.native()?;
    let (offset_x, offset_y) = native.surface_transform();
    let in_native = gtk4::graphene::Point::new((x - offset_x) as f32, (y - offset_y) as f32);
    let p = native.compute_point(viewer, &in_native)?;
    Some((f64::from(p.x()), f64::from(p.y())))
}

/// Focus the viewer without the page scrolling it into view: moving the image
/// under a held button would turn the click into a drag on the remote desktop.
fn focus_viewer_in_place(viewer: &gtk4::Picture) {
    let viewport = viewer
        .ancestor(gtk4::Viewport::static_type())
        .and_downcast::<gtk4::Viewport>();
    if let Some(v) = &viewport {
        v.set_scroll_to_focus(false);
    }
    viewer.grab_focus();
    if let Some(v) = &viewport {
        v.set_scroll_to_focus(true);
    }
}

/// Wire the interactive buttons to live tokio `DaemonSession` bridges. Commands go
/// to the bridge tasks; bridge events come back on tokio channels awaited from the
/// GTK main context and are folded into the UI models.
///
/// Both roles run in this process over an in-memory rendezvous and mock portals
/// (the production rendezvous/portal wiring is a follow-up), so a pairing code shown on
/// "Give Help" can be entered on "Get Help" in the same window.
fn wire_live_session(
    rt: &tokio::runtime::Handle,
    w: &Rc<AppWidgets>,
    helper_model: &Rc<RefCell<HelperUiModel>>,
    sharer_model: &Rc<RefCell<SharerUiModel>>,
    live: bool,
) {
    if !live {
        let rv = Arc::new(InMemoryRendezvous::new());
        let hint = AddrHint::default();
        let mk = |store: Arc<LocalAuditStore>| BridgeDeps {
            portal: Arc::new(MockPortalBackend::new()),
            store,
            rendezvous: rv.clone(),
            kdf: Argon2Params::default(),
            relay: RelayPolicy::Disabled,
            addr_hint: Some(hint.clone()),
        };
        let store = || Arc::new(LocalAuditStore::open_in_memory().expect("in-memory audit store"));
        let hdeps = mk(store());
        let sdeps = mk(store());
        wire_bridges(rt, w, helper_model, sharer_model, hdeps, sdeps);
        return;
    }

    let live = default_bootstrap()
        .map_err(|e| e.to_string())
        .and_then(|bootstrap| {
            let dir = gtk4::glib::user_data_dir().join("tuna-remote");
            live_deps(bootstrap, default_relays(), &dir)
        });
    match live {
        Ok((hdeps, sdeps)) => {
            wire_bridges(rt, w, helper_model, sharer_model, hdeps, sdeps);
        }
        Err(msg) => {
            tracing::error!("live mode unavailable: {msg}");
            let text = format!("Remote cannot start sessions: {msg}");
            helper_model.borrow_mut().notice = Some(text.clone());
            sharer_model.borrow_mut().failure_notice = Some(text);
            w.helper.render(&helper_model.borrow());
            w.sharer.render(&sharer_model.borrow());
            w.helper.create.set_sensitive(false);
            w.sharer.code_entry.set_sensitive(false);
        }
    }
}

/// Attach the viewer's pointer, scroll and keyboard controllers.
///
/// Events reach `sink` only while `model` is CONTROLLING; anything else is dropped,
/// never queued. `held` tracks what was sent as pressed so that it can be released.
fn wire_viewer_input(
    viewer: &gtk4::Picture,
    model: &Rc<RefCell<HelperUiModel>>,
    held: &Rc<RefCell<HeldInput>>,
    sink: impl Fn(InputEvent) + 'static,
) {
    viewer.set_focusable(true);
    // viewer_point_to_norm assumes this fit.
    viewer.set_content_fit(gtk4::ContentFit::Contain);

    // The only path to `sink`. Returns whether the event was sent.
    let send: Rc<dyn Fn(InputEvent) -> bool> = Rc::new({
        let model = model.clone();
        let held = held.clone();
        move |ev| {
            let ok = model.borrow().can_send_input() && held.borrow_mut().observe(&ev);
            if ok {
                sink(ev);
            }
            ok
        }
    });

    let motion = gtk4::EventControllerMotion::new();
    motion.connect_enter({
        let viewer = viewer.clone();
        let model = model.clone();
        move |_, _, _| {
            let controlling = model.borrow().can_send_input();
            if controlling {
                viewer.grab_focus();
            }
        }
    });
    motion.connect_motion({
        let viewer = viewer.clone();
        let send = send.clone();
        move |_, x, y| {
            if let Some(ev) = viewer_motion_event(&viewer, x, y) {
                send(ev);
            }
        }
    });
    viewer.add_controller(motion);

    let release_held = {
        let held = held.clone();
        let send = send.clone();
        move |buttons_only: bool| {
            let owed = held.borrow().owed_releases();
            for ev in owed {
                if !buttons_only || matches!(ev, InputEvent::PointerButton { .. }) {
                    send(ev);
                }
            }
        }
    };

    // A legacy controller sees every press and release, including overlapping
    // buttons; GTK's implicit grab keeps delivering them when a drag leaves the viewer.
    let buttons = gtk4::EventControllerLegacy::new();
    buttons.connect_event({
        let viewer = viewer.clone();
        let model = model.clone();
        let send = send.clone();
        let release_held = release_held.clone();
        move |_, event| {
            use gtk4::glib::Propagation;
            let pressed = match event.event_type() {
                gtk4::gdk::EventType::ButtonPress => true,
                gtk4::gdk::EventType::ButtonRelease => false,
                gtk4::gdk::EventType::GrabBroken => {
                    // The releases will go elsewhere.
                    release_held(true);
                    return Propagation::Proceed;
                }
                _ => return Propagation::Proceed,
            };
            let controlling = model.borrow().can_send_input();
            let button = event
                .downcast_ref::<gtk4::gdk::ButtonEvent>()
                .and_then(|e| gdk_button_to_evdev(e.button()));
            let (true, Some(button)) = (controlling, button) else {
                return Propagation::Proceed;
            };
            if pressed {
                let Some(position) = event_viewer_position(&viewer, event)
                    .and_then(|(x, y)| viewer_motion_event(&viewer, x, y))
                else {
                    return Propagation::Proceed;
                };
                focus_viewer_in_place(&viewer);
                send(position);
            }
            // Releases are sent wherever the pointer is; `send` drops any that are not owed.
            Propagation::from(send(InputEvent::PointerButton { button, pressed }))
        }
    });
    viewer.add_controller(buttons);

    let scroll = gtk4::EventControllerScroll::new(gtk4::EventControllerScrollFlags::BOTH_AXES);
    scroll.connect_scroll({
        let send = send.clone();
        move |c, dx, dy| {
            let unit = match c.unit() {
                gtk4::gdk::ScrollUnit::Wheel => ScrollDeltaUnit::Wheel,
                _ => ScrollDeltaUnit::Surface,
            };
            let sent = scroll_to_axis(dx, dy, unit)
                .is_some_and(|(dx, dy)| send(InputEvent::PointerAxis { dx, dy }));
            gtk4::glib::Propagation::from(sent)
        }
    });
    viewer.add_controller(scroll);

    let keys = gtk4::EventControllerKey::new();
    let held_keys = Rc::new(RefCell::new(HeldKeys::default()));
    keys.connect_key_pressed({
        let model = model.clone();
        let held_keys = held_keys.clone();
        let send = send.clone();
        move |_, _, code, _| {
            if !model.borrow().can_send_input() {
                return gtk4::glib::Propagation::Proceed;
            }
            let press = held_keys.borrow_mut().press(code);
            if let Some(ev) = press {
                send(ev);
            }
            // A repeat is not sent, but must not act on the local page either.
            gtk4::glib::Propagation::Stop
        }
    });
    keys.connect_key_released({
        let held_keys = held_keys.clone();
        move |_, _, code, _| {
            let release = held_keys.borrow_mut().release(code);
            if let Some(ev) = release {
                send(ev);
            }
        }
    });
    viewer.add_controller(keys);

    // Without focus the viewer no longer sees key releases, so nothing may stay held.
    let focus = gtk4::EventControllerFocus::new();
    focus.connect_leave(move |_| {
        release_held(false);
        // Those releases are sent; only forget the keys here.
        held_keys.borrow_mut().release_all();
    });
    viewer.add_controller(focus);
}

fn wire_bridges<P, B>(
    rt: &tokio::runtime::Handle,
    w: &Rc<AppWidgets>,
    helper_model: &Rc<RefCell<HelperUiModel>>,
    sharer_model: &Rc<RefCell<SharerUiModel>>,
    hdeps: BridgeDeps<P, B>,
    sdeps: BridgeDeps<P, B>,
) where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
{
    w.history.set_stores(vec![
        ("You got help", sdeps.store.clone()),
        ("You gave help", hdeps.store.clone()),
    ]);
    let (helper, mut hev) = HelperBridge::spawn(rt, hdeps);
    let (sharer, mut sev) = SharerBridge::spawn(rt, sdeps);
    let helper = Rc::new(helper);
    let sharer = Rc::new(sharer);

    // --- Helper buttons ---
    w.helper.create.connect_clicked({
        let (helper, hm, w) = (helper.clone(), helper_model.clone(), w.clone());
        move |_| {
            let mut m = hm.borrow_mut();
            m.creating = true;
            m.notice = None;
            w.helper.render(&m);
            helper.send(HelperCommand::NewSession);
        }
    });
    w.helper.copy.connect_clicked({
        let (hm, w) = (helper_model.clone(), w.clone());
        move |_| {
            if let Some(code) = &hm.borrow().pairing_code_display {
                w.window.clipboard().set_text(code);
                w.toast("Code Copied");
            }
        }
    });
    w.helper.request_control.connect_clicked({
        let (helper, hm, w) = (helper.clone(), helper_model.clone(), w.clone());
        move |_| {
            let mut m = hm.borrow_mut();
            if m.can_request_control() {
                m.on_control_requested();
                w.helper.render(&m);
                helper.send(HelperCommand::RequestControl);
            }
        }
    });
    for end in &w.helper.end {
        end.connect_clicked({
            let helper = helper.clone();
            move |btn| {
                btn.set_sensitive(false);
                helper.send(HelperCommand::End);
            }
        });
    }
    w.helper.banner.connect_button_clicked({
        let (hm, w) = (helper_model.clone(), w.clone());
        move |_| {
            hm.borrow_mut().notice = None;
            w.helper.render(&hm.borrow());
        }
    });
    w.helper.chat.entry.connect_activate({
        let (helper, hm, w) = (helper.clone(), helper_model.clone(), w.clone());
        move |e| {
            let text = e.text().to_string();
            let mut m = hm.borrow_mut();
            if text.trim().is_empty() || m.page() != HelperPage::Viewer {
                return;
            }
            e.set_text("");
            m.push_untrusted_chat("You", &text, now_unix_ms());
            w.helper.chat.render(&m.chat);
            helper.send(HelperCommand::SendChat(text));
        }
    });

    // --- Viewer input controllers: forward only while CONTROLLING ---
    let held = Rc::new(RefCell::new(HeldInput::default()));
    wire_viewer_input(&w.helper.viewer, helper_model, &held, {
        let helper = helper.clone();
        move |ev| helper.send(HelperCommand::Input(ev))
    });
    w.helper.viewer.connect_has_focus_notify({
        let (hm, w) = (helper_model.clone(), w.clone());
        move |viewer| {
            // Focus can move while the model is being changed; that code does this too.
            if let Ok(m) = hm.try_borrow() {
                set_shortcuts_enabled(&w.app, &w.menu, !(viewer.has_focus() && m.can_send_input()));
            }
        }
    });

    // --- Sharer buttons ---
    w.sharer.connect.connect_clicked({
        let (sharer, sm, w) = (sharer.clone(), sharer_model.clone(), w.clone());
        move |_| {
            let raw = w.sharer.code_entry.text();
            let mut m = sm.borrow_mut();
            if m.validate_code_input(&raw).is_some() {
                m.on_connecting();
                sharer.send(SharerCommand::Connect(raw.to_string()));
            }
            w.sharer.render(&m);
        }
    });
    for end in w.sharer.end.iter().chain([&w.sharer.cancel]) {
        end.connect_clicked({
            let sharer = sharer.clone();
            move |btn| {
                btn.set_sensitive(false);
                sharer.send(SharerCommand::Revoke);
            }
        });
    }
    w.sharer.stop_control.connect_activated({
        let sharer = sharer.clone();
        move |_| sharer.send(SharerCommand::StopControl)
    });
    w.sharer.banner.connect_button_clicked({
        let (sm, w) = (sharer_model.clone(), w.clone());
        move |_| {
            sm.borrow_mut().dismiss_notice();
            w.sharer.render(&sm.borrow());
        }
    });
    w.sharer.chat.entry.connect_activate({
        let (sharer, sm, w) = (sharer.clone(), sharer_model.clone(), w.clone());
        move |e| {
            let text = e.text().to_string();
            let mut m = sm.borrow_mut();
            if text.trim().is_empty() || m.page() != SharerPage::Sharing {
                return;
            }
            e.set_text("");
            m.push_untrusted_chat("You", &text, now_unix_ms());
            w.sharer.chat.render(&m.chat);
            sharer.send(SharerCommand::SendChat(text));
        }
    });

    wire_close(w, helper_model, sharer_model, &helper, &sharer);

    // --- Bridge events -> main thread ---
    gtk4::glib::spawn_future_local({
        let (hm, w) = (helper_model.clone(), w.clone());
        async move {
            let mut decoder: Option<FrameDecoder> = None;
            let mut decode_failed = false;
            while let Some(ev) = hev.recv().await {
                let mut m = hm.borrow_mut();
                apply_helper_event(&mut m, &ev);
                if !m.can_send_input() {
                    held.borrow_mut().clear();
                }
                if let HelperEvent::Video(pkt) = ev {
                    if decoder.is_none() && !decode_failed {
                        match FrameDecoder::new() {
                            Ok((d, mut frames)) => {
                                decoder = Some(d);
                                let viewer = w.helper.viewer.clone();
                                gtk4::glib::spawn_future_local(async move {
                                    while frames.changed().await.is_ok() {
                                        if let Some(f) = &*frames.borrow_and_update() {
                                            paint_frame(&viewer, f);
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                decode_failed = true;
                                m.notice = Some(format!("Video unavailable: {e}"));
                                w.helper.render(&m);
                            }
                        }
                    }
                    if let Some(d) = &decoder {
                        d.push(pkt);
                    }
                    continue;
                }
                if matches!(ev, HelperEvent::Ended { .. }) {
                    decoder = None;
                    decode_failed = false;
                }
                w.helper.render(&m);
                let viewer = &w.helper.viewer;
                set_shortcuts_enabled(&w.app, &w.menu, !(viewer.has_focus() && m.can_send_input()));
                let ended_quietly = m.notice.is_none();
                // What follows can move the focus, which looks at the model.
                drop(m);
                match ev {
                    HelperEvent::PeerConnected { .. } => {
                        w.notify("Connected", "The other person entered your code.");
                    }
                    HelperEvent::ControlResponse(true) => {
                        viewer.grab_focus();
                    }
                    HelperEvent::ControlResponse(false) => w.toast("Control Declined"),
                    HelperEvent::ControlStopped => w.toast("Control Stopped"),
                    HelperEvent::Chat { .. } if !w.helper.split.shows_sidebar() => {
                        w.helper.split.set_show_sidebar(true);
                    }
                    HelperEvent::Ended { .. } => {
                        w.window.unfullscreen();
                        w.app.withdraw_notification(NOTIFICATION_ID);
                        if ended_quietly {
                            w.toast("Session Ended");
                        }
                        w.history.refresh();
                    }
                    HelperEvent::LogComplete => w.history.refresh(),
                    _ => {}
                }
                finish_closing(&w, &ev);
            }
        }
    });
    gtk4::glib::spawn_future_local({
        let (sm, w) = (sharer_model.clone(), w.clone());
        async move {
            while let Some(ev) = sev.recv().await {
                let mut m = sm.borrow_mut();
                apply_sharer_event(&mut m, &ev);
                w.sharer.render(&m);
                let identity = m.identity.clone();
                let ended_quietly = m.notice().is_none();
                drop(m);
                match &ev {
                    SharerEvent::PeerConnected { .. } => {
                        w.sharer.code_entry.set_text("");
                        w.sharer.cancel.set_sensitive(true);
                        let sharer = sharer.clone();
                        w.ask(view_question(identity.as_ref(), move |ok| {
                            sharer.send(if ok {
                                SharerCommand::AllowView
                            } else {
                                SharerCommand::DenyView
                            });
                        }));
                        w.notify("Share Your Screen?", "Your helper is connected.");
                    }
                    SharerEvent::CodeRejected(_) | SharerEvent::Cancelled => {
                        w.sharer.cancel.set_sensitive(true);
                    }
                    SharerEvent::ControlRequested => {
                        let sharer = sharer.clone();
                        w.ask(control_question(move |answer| sharer.send(answer)));
                        w.notify(
                            "Allow Control?",
                            "Your helper asks to use your mouse and keyboard.",
                        );
                    }
                    SharerEvent::Chat { .. } => {
                        w.notify("New Message", "Your helper sent you a message.");
                    }
                    SharerEvent::Ended { .. } => {
                        w.withdraw_question();
                        w.sharer.cancel.set_sensitive(true);
                        if ended_quietly {
                            w.toast("Session Ended");
                        }
                        w.history.refresh();
                    }
                    SharerEvent::LogComplete => w.history.refresh(),
                    _ => {}
                }
                finish_closing(&w, &ev);
            }
        }
    });

    // Code expiry countdown.
    gtk4::glib::timeout_add_seconds_local(1, {
        let (hm, w) = (helper_model.clone(), w.clone());
        move || {
            let mut m = hm.borrow_mut();
            if m.page() == HelperPage::Code && !m.expired {
                m.tick_ms(1000);
                w.helper.show_remaining(&m);
            }
            gtk4::glib::ControlFlow::Continue
        }
    });
}

/// Closing the window ends a running session properly, after asking.
fn wire_close(
    w: &Rc<AppWidgets>,
    helper_model: &Rc<RefCell<HelperUiModel>>,
    sharer_model: &Rc<RefCell<SharerUiModel>>,
    helper: &Rc<HelperBridge>,
    sharer: &Rc<SharerBridge>,
) {
    let running = {
        let (hm, sm) = (helper_model.clone(), sharer_model.clone());
        move || {
            matches!(
                hm.borrow().page(),
                HelperPage::Connected | HelperPage::Viewer
            ) || matches!(
                sm.borrow().page(),
                SharerPage::Connected | SharerPage::Sharing
            )
        }
    };
    w.window.connect_close_request({
        let (helper, sharer) = (helper.clone(), sharer.clone());
        let w = w.clone();
        move |window| {
            if !running() {
                return gtk4::glib::Propagation::Proceed;
            }
            if w.closing.get() {
                return gtk4::glib::Propagation::Stop;
            }
            let dialog = adw::AlertDialog::new(
                Some("End Session?"),
                Some("Closing the window ends the session with the other person."),
            );
            dialog.add_responses(&[("cancel", "_Cancel"), ("end", "_End Session")]);
            dialog.set_response_appearance("end", adw::ResponseAppearance::Destructive);
            dialog.set_default_response(Some("cancel"));
            dialog.set_close_response("cancel");
            dialog.connect_response(Some("end"), {
                let (helper, sharer, w) = (helper.clone(), sharer.clone(), w.clone());
                let running = running.clone();
                move |_, _| {
                    if !running() {
                        // It ended while the question was open.
                        w.window.destroy();
                        return;
                    }
                    w.closing.set(true);
                    helper.send(HelperCommand::End);
                    sharer.send(SharerCommand::Revoke);
                }
            });
            dialog.present(Some(window));
            gtk4::glib::Propagation::Stop
        }
    });
}

/// Events after which a closed window may go.
trait SessionOver {
    fn ended(&self) -> bool;
    fn log_complete(&self) -> bool;
}

impl SessionOver for HelperEvent {
    fn ended(&self) -> bool {
        matches!(self, Self::Ended { .. })
    }
    fn log_complete(&self) -> bool {
        matches!(self, Self::LogComplete)
    }
}

impl SessionOver for SharerEvent {
    fn ended(&self) -> bool {
        matches!(self, Self::Ended { .. })
    }
    fn log_complete(&self) -> bool {
        matches!(self, Self::LogComplete)
    }
}

/// Go once both sides have the whole log, which takes the other side two seconds at most.
fn finish_closing(w: &Rc<AppWidgets>, ev: &impl SessionOver) {
    if !w.closing.get() {
        return;
    }
    if ev.log_complete() {
        w.window.destroy();
    } else if ev.ended() {
        let window = w.window.clone();
        gtk4::glib::timeout_add_local_once(Duration::from_secs(3), move || window.destroy());
    }
}

/// Render a simulated desktop RGBA texture representing the sharer's PipeWire stream
/// received over the authenticated QUIC media channel.
fn render_demo_desktop_rgba(width: u32, height: u32, controlling: bool) -> Vec<u8> {
    let mut buf = vec![0u8; (width * height * 4) as usize];
    for y in 0..height {
        for x in 0..width {
            let idx = ((y * width + x) * 4) as usize;
            // Subtle TunaOS dark-blue desktop gradient + window card
            let in_window = x > 80 && x < width - 80 && y > 50 && y < height - 50;
            let in_titlebar = in_window && y < 86;
            let in_accent_bar = controlling && (y < 6 || y > height - 6 || x < 6 || x > width - 6);
            let (r, g, b) = if in_accent_bar {
                (230, 97, 0) // Orange control border
            } else if in_titlebar {
                (36, 31, 49)
            } else if in_window {
                (48, 52, 70)
            } else {
                let t = (y * 60 / height.max(1)) as u8;
                (16, 40 + t / 2, 78 + t)
            };
            buf[idx] = r;
            buf[idx + 1] = g;
            buf[idx + 2] = b;
            buf[idx + 3] = 255;
        }
    }
    buf
}

fn pump_gtk_events(ms: u64) {
    let ctx = gtk4::glib::MainContext::default();
    let deadline = std::time::Instant::now() + Duration::from_millis(ms);
    while std::time::Instant::now() < deadline {
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(16));
    }
}

fn capture_window_png(window: &adw::ApplicationWindow, path: &Path) {
    let ctx = gtk4::glib::MainContext::default();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        while ctx.iteration(false) {}
        let width = window.width();
        let height = window.height();
        if width > 0 && height > 0 {
            let paintable = gtk4::WidgetPaintable::new(Some(window));
            let snapshot = gtk4::Snapshot::new();
            paintable.snapshot(&snapshot, width as f64, height as f64);
            if let Some(node) = snapshot.to_node() {
                if let Some(renderer) = window.native().and_then(|n| n.renderer()) {
                    let rect = gtk4::graphene::Rect::new(0.0, 0.0, width as f32, height as f32);
                    let texture = renderer.render_texture(&node, Some(&rect));
                    texture
                        .save_to_png(path)
                        .expect("failed to save smoke screenshot");
                    println!("screenshot {} ({}x{})", path.display(), width, height);
                    return;
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            panic!(
                "timed out waiting for GTK4 window frame for {}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Automated GUI + real two-daemon walkthrough invoked by `--smoke-dir <DIR>`.
fn run_smoke_walkthrough(
    rt: &tokio::runtime::Handle,
    w: &Rc<AppWidgets>,
    helper_model: &Rc<RefCell<HelperUiModel>>,
    sharer_model: &Rc<RefCell<SharerUiModel>>,
    out_dir: &Path,
) {
    std::fs::create_dir_all(out_dir).expect("create smoke dir");

    // 1. Sharer initial screen
    w.stack.set_visible_child_name("sharer");
    pump_gtk_events(500);
    capture_window_png(&w.window, &out_dir.join("01-sharer-home.png"));

    // Spin up real two-daemon pairing + iroh QUIC + p2panda-auth + HPKE + SQLite audit session
    let rendezvous = Arc::new(InMemoryRendezvous::new());
    let helper_disc = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);
    let mut sharer_disc = DiscoveryService::new(rendezvous, Argon2Params::TEST_FAST);
    let helper_portal = Arc::new(MockPortalBackend::new());
    let sharer_portal = Arc::new(MockPortalBackend::new());
    let helper_store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sharer_store = Arc::new(LocalAuditStore::open_in_memory().unwrap());

    let (helper_ep, sharer_ep) = rt.block_on(async {
        (
            SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap(),
            SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap(),
        )
    });

    let (mut helper_sess, code) =
        DaemonSession::new_helper(helper_portal, helper_store.clone(), 600_000).unwrap();
    let inv = InvitationPayload::new(
        helper_sess.session_id.clone(),
        helper_ep.endpoint_id(),
        helper_sess.log_builder.author_public_bytes(),
        *helper_sess.session_key(),
        now_unix_ms(),
    );
    rt.block_on(helper_disc.publish_invitation(&code, &inv))
        .unwrap();

    // 2. Helper tab: code generated + 10:00 countdown + session ID
    w.stack.set_visible_child_name("helper");
    {
        let mut hm = helper_model.borrow_mut();
        hm.on_code_issued(&helper_sess.session_id, &code);
        w.helper.render(&hm);
    }
    pump_gtk_events(500);
    capture_window_png(&w.window, &out_dir.join("02-helper-code.png"));

    // Sharer resolves PSI discovery and completes iroh mutual session-key handshake
    let (_keys, resolved) = rt
        .block_on(sharer_disc.resolve_code(&code.formatted(), now_unix_ms()))
        .unwrap();
    let mut sharer_sess = DaemonSession::new_sharer(
        resolved.session_id.clone(),
        resolved.session_key,
        false,
        sharer_portal,
        sharer_store.clone(),
    )
    .unwrap();

    let helper_addr = helper_ep.addr();
    let sid_clone = helper_sess.session_id.clone();
    let skey_clone = *helper_sess.session_key();
    let hid = helper_sess.log_builder.author_public_bytes();
    let hx = helper_sess.chat_cipher.own_public_bytes();

    let (helper_ep, sharer_chan, helper_proof, helper_chan, sharer_proof) = rt.block_on(async {
        let accept = tokio::spawn(async move {
            let res = helper_ep
                .accept_and_authenticate(&sid_clone, &skey_clone, hid, hx, Duration::from_secs(10))
                .await
                .unwrap();
            (helper_ep, res)
        });
        let (sc, hp, _) = tokio::time::timeout(
            Duration::from_secs(10),
            sharer_ep.connect_and_authenticate(
                helper_addr,
                &sharer_sess.session_id,
                sharer_sess.session_key(),
                sharer_sess.log_builder.author_public_bytes(),
                sharer_sess.chat_cipher.own_public_bytes(),
                resolved.helper_endpoint,
            ),
        )
        .await
        .expect("timed out connecting sharer endpoint")
        .unwrap();
        let (hep, (hc, sp, _)) = tokio::time::timeout(Duration::from_secs(10), accept)
            .await
            .expect("timed out awaiting helper accept")
            .unwrap();
        (hep, sc, hp, hc, sp)
    });

    sharer_sess
        .open_authenticated_group(
            &sharer_sess.log_builder.author_public_bytes(),
            &helper_proof.sender_identity,
            helper_proof.sender_endpoint,
            sharer_ep.endpoint_id(),
            helper_proof.sender_x25519,
            Some(sharer_chan),
        )
        .unwrap();
    helper_sess
        .open_authenticated_group(
            &sharer_proof.sender_identity,
            &helper_sess.log_builder.author_public_bytes(),
            helper_proof.sender_endpoint,
            sharer_proof.sender_endpoint,
            sharer_proof.sender_x25519,
            Some(helper_chan),
        )
        .unwrap();

    // 3. Sharer tab: identity line + View Consent AlertDialog
    w.stack.set_visible_child_name("sharer");
    let identity = {
        let mut sm = sharer_model.borrow_mut();
        let security_code = tuna_remote_protocol::security_code(
            helper_sess.session_key(),
            &helper_proof.sender_endpoint,
            &sharer_proof.sender_endpoint,
            Argon2Params::TEST_FAST,
        )
        .unwrap();
        sm.on_peer_connected(&sharer_sess.session_id, &security_code);
        w.sharer.render(&sm);
        sm.identity.clone()
    };
    w.ask(view_question(identity.as_ref(), |_| ()));
    pump_gtk_events(ALLOW_DELAY.as_millis() as u64 + 500);
    capture_window_png(&w.window, &out_dir.join("03-sharer-identity-consent.png"));
    w.withdraw_question();

    // Grant view consent + transmit video frame packet over QUIC
    rt.block_on(sharer_sess.grant_view_consent(None)).unwrap();
    helper_sess.state_machine.grant_view().unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut tx = sharer_sess
                .channel
                .as_ref()
                .unwrap()
                .open_media_sender()
                .await
                .unwrap();
            let pkt = VideoFramePacket {
                seq: 1,
                pts_us: 16_666,
                width: 640,
                height: 360,
                keyframe: true,
                h264_au: vec![0, 0, 0, 1, 0x65],
            };
            AuthenticatedChannel::send_video_packet(&mut tx, &pkt)
                .await
                .unwrap();
            let _ = tx.finish();
            let mut rx = helper_sess
                .channel
                .as_ref()
                .unwrap()
                .accept_media_receiver()
                .await
                .unwrap();
            let _got = AuthenticatedChannel::recv_video_packet(&mut rx)
                .await
                .unwrap();
        })
        .await
        .expect("timed out exchanging media frame over QUIC");
    });

    // Encrypted HPKE chat exchange
    let chat_ev = helper_sess
        .send_encrypted_chat("I can see your screen (view-only). Checking Network settings.")
        .unwrap();
    let decrypted = sharer_sess.decrypt_received_chat(&chat_ev).unwrap();

    // 4. Helper tab: VIEWING mode with live frame rendered + chat + Request Control enabled
    w.stack.set_visible_child_name("helper");
    let view_rgba = render_demo_desktop_rgba(640, 360, false);
    let tex_view = gtk4::gdk::MemoryTexture::new(
        640,
        360,
        gtk4::gdk::MemoryFormat::R8g8b8a8,
        &gtk4::glib::Bytes::from_owned(view_rgba),
        640 * 4,
    );
    w.helper.viewer.set_paintable(Some(&tex_view));
    {
        let mut hm = helper_model.borrow_mut();
        hm.state = SessionState::Viewing;
        hm.push_untrusted_chat("You", &decrypted, now_unix_ms());
        w.helper.render(&hm);
        w.helper.split.set_show_sidebar(true);
    }
    pump_gtk_events(500);
    capture_window_png(&w.window, &out_dir.join("04-helper-viewing.png"));
    let (min_width, ..) = w.toasts.measure(gtk4::Orientation::Horizontal, -1);
    assert!(
        min_width <= 360,
        "needs {min_width} px, more than a phone has"
    );

    // 5. Sharer tab: second distinct Control Escalation prompt
    w.stack.set_visible_child_name("sharer");
    {
        let mut sm = sharer_model.borrow_mut();
        sm.state = SessionState::Viewing;
        sm.push_untrusted_chat("Helper", &decrypted, now_unix_ms());
        w.sharer.render(&sm);
    }
    w.ask(control_question(|_| ()));
    pump_gtk_events(ALLOW_DELAY.as_millis() as u64 + 500);
    capture_window_png(&w.window, &out_dir.join("05-sharer-control-prompt.png"));
    w.withdraw_question();

    // Escalate control + inject test pointer event through 3-point consent triad
    rt.block_on(sharer_sess.grant_control_consent()).unwrap();
    let delivered = rt
        .block_on(sharer_sess.handle_remote_input(InputEvent::PointerButton {
            button: 0x110,
            pressed: true,
        }))
        .unwrap();
    assert!(delivered);

    // 6. Helper tab: CONTROLLING mode
    w.stack.set_visible_child_name("helper");
    let ctrl_rgba = render_demo_desktop_rgba(640, 360, true);
    let tex_ctrl = gtk4::gdk::MemoryTexture::new(
        640,
        360,
        gtk4::gdk::MemoryFormat::R8g8b8a8,
        &gtk4::glib::Bytes::from_owned(ctrl_rgba),
        640 * 4,
    );
    w.helper.viewer.set_paintable(Some(&tex_ctrl));
    {
        let mut hm = helper_model.borrow_mut();
        hm.on_control_response(true);
        w.helper.render(&hm);
        w.helper.split.set_show_sidebar(false);
    }
    pump_gtk_events(500);
    capture_window_png(&w.window, &out_dir.join("06-helper-controlling.png"));

    // Revoke & sync audit logs
    rt.block_on(sharer_sess.revoke("smoke walkthrough complete"))
        .unwrap();
    let sharer_events = sharer_store.load_verified(&sharer_sess.session_id).unwrap();
    let helper_events = helper_store.load_verified(&helper_sess.session_id).unwrap();
    sharer_store
        .sync_peer_events(&sharer_sess.session_id, &helper_events)
        .unwrap();
    helper_store
        .sync_peer_events(&helper_sess.session_id, &sharer_events)
        .unwrap();
    let s_final = sharer_store.load_verified(&sharer_sess.session_id).unwrap();
    let h_final = helper_store.load_verified(&helper_sess.session_id).unwrap();
    assert!(matches!(
        compare_peer_logs(&sharer_sess.session_id, &s_final, &h_final).unwrap(),
        LogComparison::InSync
    ));

    // 7. Audit log tab showing verified signed session entry
    w.history
        .set_stores(vec![("You got help", sharer_store.clone())]);
    w.stack.set_visible_child_name("history");
    pump_gtk_events(500);
    capture_window_png(&w.window, &out_dir.join("07-audit-log.png"));

    // Delete the log through the button and its question, and verify that this removes
    // only the local copy.
    assert_eq!(w.history.rows.borrow().len(), 1);
    let delete = w.history.rows.borrow()[0].1.clone();
    delete.emit_clicked();
    pump_gtk_events(300);
    let question = w
        .window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .expect("asks before deleting");
    question.emit_by_name_with_details::<()>(
        "response",
        gtk4::glib::Quark::from_str("delete"),
        &[&"delete"],
    );
    question.force_close();
    pump_gtk_events(300);
    assert!(w.history.rows.borrow().is_empty());
    assert!(sharer_store.list_sessions().unwrap().is_empty());
    assert!(!helper_store
        .load_verified(&helper_sess.session_id)
        .unwrap()
        .is_empty());

    rt.block_on(async {
        sharer_ep.close_and_zeroize_async().await;
        helper_ep.close_and_zeroize_async().await;
    });
    w.app.quit();
}

#[cfg(test)]
mod session_window_tests;
#[cfg(test)]
mod test_display;
#[cfg(test)]
mod viewer_input_tests;
