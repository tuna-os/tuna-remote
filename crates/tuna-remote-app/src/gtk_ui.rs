//! Native GNOME / libadwaita GTK4 UI for Tuna Remote (`org.tunaos.Remote`).
//!
//! Built on `adw::Application`, `adw::ViewStack`, `adw::Banner`,
//! `adw::PreferencesGroup`, `adw::AlertDialog`, and `gtk4::Picture` to
//! integrate natively with GNOME 50/51 and `tuna-desktop`.
//!
//! Supports `--smoke-dir <DIR>` (using `GSK_RENDERER=cairo` under Xvfb/Wayland)
//! to execute a real two-daemon interactive walkthrough and capture PNG
//! screenshots of every state.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use tuna_remote_daemon::audit::{LocalAuditStore, DEFAULT_RETENTION_DAYS};
use tuna_remote_daemon::discovery::{
    DiscoveryService, InMemoryRendezvous, P2pandaNetRendezvous, RendezvousBackend,
};
use tuna_remote_daemon::portal::{AshpdPortalBackend, MockPortalBackend, PortalBackend};
use tuna_remote_daemon::session::{now_unix_ms, DaemonSession};
use tuna_remote_daemon::transport::{
    AuthenticatedChannel, ReceivedVideoFrame, RelayPolicy, SessionEndpoint,
};
use tuna_remote_daemon::tuna_desktop::probe_desktop_capabilities;
use tuna_remote_daemon::{
    default_bootstrap, default_relays, require_bootstrap, LiveNodeConfig, LiveRendezvousNode,
};
use tuna_remote_protocol::{
    compare_peer_logs, Argon2Params, InputEvent, InvitationPayload, LogComparison, SessionState,
    VideoFramePacket, RELAY_CONSENT_NOTICE, USER_FACING_CODE_ERROR, V1_LIMITS_NOTICE,
};

use tuna_remote_daemon::media::{gst_pipeline, DecodedFrame};

use crate::bridge::{
    apply_helper_event, apply_sharer_event, delete_local_copy, AddrHint, BridgeDeps, HelperBridge,
    HelperCommand, HelperEvent, SharerBridge, SharerCommand, SharerEvent,
};
use crate::controller::{
    capability_rows, format_countdown, gdk_button_to_evdev, scroll_to_axis, viewer_point_to_norm,
    HeldInput, HelperUiModel, ScrollDeltaUnit, SharerUiModel, CONTROL_CONSENT_BODY,
    CONTROL_CONSENT_TITLE, VIEW_CONSENT_BODY, VIEW_CONSENT_TITLE,
};
use crate::held_keys::HeldKeys;

pub fn run_gtk_app(rt: tokio::runtime::Handle, smoke_dir: Option<PathBuf>, live: bool) -> i32 {
    if smoke_dir.is_some() && std::env::var_os("GSK_RENDERER").is_none() {
        // Ensure deterministic software rendering inside headless CI runners.
        // Note: setting env var before GTK init; std::env::set_var is safe in Rust 2021.
        #[allow(deprecated)]
        std::env::set_var("GSK_RENDERER", "cairo");
    }

    let app = adw::Application::builder()
        .application_id("org.tunaos.Remote")
        .build();

    let quit_action = gtk4::gio::SimpleAction::new("quit", None);
    let app_for_quit = app.clone();
    quit_action.connect_activate(move |_, _| {
        app_for_quit.quit();
    });
    app.add_action(&quit_action);
    app.set_accels_for_action("app.quit", &["<primary>q"]);

    let smoke_cell = Rc::new(RefCell::new(smoke_dir));
    app.connect_activate(move |app| {
        let smoke = smoke_cell.borrow_mut().take();
        build_main_window(app, rt.clone(), smoke, live);
    });

    i32::from(app.run_with_args::<&str>(&[]))
}

struct AuditRowEntry {
    row: adw::ActionRow,
    delete_btn: gtk4::Button,
}

struct AppWidgets {
    window: adw::ApplicationWindow,
    stack: adw::ViewStack,
    sharer_code_entry: adw::EntryRow,
    sharer_status_label: gtk4::Label,
    sharer_identity_label: gtk4::Label,
    sharer_revoke_btn: gtk4::Button,
    sharer_chat_label: gtk4::Label,
    helper_code_label: gtk4::Label,
    helper_countdown_label: gtk4::Label,
    helper_sid_label: gtk4::Label,
    helper_status_label: gtk4::Label,
    helper_viewer: gtk4::Picture,
    helper_request_ctrl_btn: gtk4::Button,
    helper_end_btn: gtk4::Button,
    helper_chat_label: gtk4::Label,
    audit_group: adw::PreferencesGroup,
    audit_rows: Rc<RefCell<Vec<AuditRowEntry>>>,
}

fn build_main_window(
    app: &adw::Application,
    rt: tokio::runtime::Handle,
    smoke_dir: Option<PathBuf>,
    live: bool,
) {
    let helper_model = Rc::new(RefCell::new(HelperUiModel::default()));
    let sharer_model = Rc::new(RefCell::new(SharerUiModel::default()));

    let caps_group = adw::PreferencesGroup::builder()
        .title("System Capabilities")
        .description("Checking desktop capabilities…")
        .build();

    let header = adw::HeaderBar::new();
    let stack = adw::ViewStack::new();
    let switcher = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    header.set_title_widget(Some(&switcher));

    let toolbar_view = adw::ToolbarView::new();
    toolbar_view.add_top_bar(&header);

    // Concise one-line plain-language relay notice (`docs/security-model.md` §3) with full Details dialog.
    let relay_banner = adw::Banner::builder()
        .title("Traffic is E2E encrypted. Direct P2P is tried first; relays see only session metadata.")
        .button_label("Details")
        .revealed(true)
        .build();
    toolbar_view.add_top_bar(&relay_banner);

    let (helper_chat_row, helper_chat_entry) = build_chat_row();
    let (sharer_chat_row, sharer_chat_entry) = build_chat_row();

    // --- Tab 1: Get Help (Sharer Flow, #8) ---
    let (
        sharer_page,
        sharer_code_entry,
        sharer_status_label,
        sharer_identity_label,
        sharer_connect_btn,
        sharer_revoke_btn,
        sharer_chat_label,
    ) = build_sharer_page(&caps_group, &sharer_chat_row);
    stack.add_titled_with_icon(
        &sharer_page,
        Some("sharer"),
        "Get Help",
        "computer-symbolic",
    );

    // --- Tab 2: Give Help (Helper Flow, #7) ---
    let (
        helper_page,
        helper_new_btn,
        helper_code_label,
        helper_countdown_label,
        helper_sid_label,
        helper_status_label,
        helper_viewer,
        helper_request_ctrl_btn,
        helper_end_btn,
        helper_chat_label,
    ) = build_helper_page(&helper_chat_row);
    stack.add_titled_with_icon(
        &helper_page,
        Some("helper"),
        "Give Help",
        "system-help-symbolic",
    );

    // --- Tab 3: Audit Log (Local Session History, #9) ---
    let (audit_page, audit_group, audit_rows) = build_audit_page();
    stack.add_titled_with_icon(
        &audit_page,
        Some("audit"),
        "Session Log",
        "document-open-recent-symbolic",
    );

    toolbar_view.set_content(Some(&stack));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Tuna Remote")
        .width_request(360)
        .default_width(820)
        .default_height(720)
        .content(&toolbar_view)
        .build();

    // Probe TunaOS / GNOME portal capabilities asynchronously on startup.
    let (caps_tx, caps_rx) = tokio::sync::oneshot::channel();
    drop(rt.spawn(async move {
        let _ = caps_tx.send(probe_desktop_capabilities().await);
    }));
    let caps_group_c = caps_group.clone();
    gtk4::glib::spawn_future_local(async move {
        if let Ok(caps) = caps_rx.await {
            caps_group_c.set_description(Some(""));
            for (title, subtitle) in capability_rows(&caps) {
                let row = adw::ActionRow::builder()
                    .title(title)
                    .subtitle(subtitle)
                    .build();
                caps_group_c.add(&row);
            }
        } else {
            caps_group_c.set_description(Some("Capabilities unavailable."));
        }
    });

    window.present();

    let win_for_banner = window.clone();
    relay_banner.connect_button_clicked(move |_| {
        let dialog =
            adw::AlertDialog::new(Some("Relay & Privacy Notice"), Some(RELAY_CONSENT_NOTICE));
        dialog.add_response("ok", "Close");
        dialog.set_default_response(Some("ok"));
        dialog.present(Some(&win_for_banner));
    });

    let widgets = Rc::new(AppWidgets {
        window: window.clone(),
        stack,
        sharer_code_entry,
        sharer_status_label,
        sharer_identity_label,
        sharer_revoke_btn,
        sharer_chat_label,
        helper_code_label,
        helper_countdown_label,
        helper_sid_label,
        helper_status_label,
        helper_viewer,
        helper_request_ctrl_btn,
        helper_end_btn,
        helper_chat_label,
        audit_group,
        audit_rows,
    });

    if smoke_dir.is_none() {
        wire_live_session(
            &rt,
            &widgets,
            &helper_model,
            &sharer_model,
            live,
            LiveControls {
                helper_new_btn,
                sharer_connect_btn,
                helper_chat_entry,
                sharer_chat_entry,
            },
        );
    }

    if let Some(out_dir) = smoke_dir {
        let app_clone = app.clone();
        gtk4::glib::idle_add_local_once(move || {
            run_smoke_walkthrough(
                &app_clone,
                &rt,
                &widgets,
                &helper_model,
                &sharer_model,
                &out_dir,
            );
        });
    }
}

struct LiveControls {
    helper_new_btn: gtk4::Button,
    sharer_connect_btn: gtk4::Button,
    helper_chat_entry: gtk4::Entry,
    sharer_chat_entry: gtk4::Entry,
}

fn consent_dialog(
    window: &adw::ApplicationWindow,
    title: &str,
    body: &str,
    deny: (&str, &str),
    allow: (&str, &str),
    on_response: impl Fn(bool) + 'static,
) {
    let d = adw::AlertDialog::new(Some(title), Some(body));
    d.add_response(deny.0, deny.1);
    d.add_response(allow.0, allow.1);
    d.set_response_appearance(allow.0, adw::ResponseAppearance::Suggested);
    d.set_default_response(Some(deny.0));
    d.set_close_response(deny.0);
    let allow_id = allow.0.to_owned();
    d.connect_response(None, move |_, id| on_response(id == allow_id));
    d.present(Some(window));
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
    c: LiveControls,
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
        let hstore = Arc::new(LocalAuditStore::open_in_memory().expect("in-memory audit store"));
        let sstore = Arc::new(LocalAuditStore::open_in_memory().expect("in-memory audit store"));
        let hdeps = mk(hstore.clone());
        let sdeps = mk(sstore.clone());
        wire_bridges(
            rt,
            w,
            helper_model,
            sharer_model,
            c,
            hdeps,
            sdeps,
            hstore,
            sstore,
        );
        return;
    }

    match build_live_deps(rt) {
        Ok((hdeps, sdeps)) => {
            let (hstore, sstore) = (hdeps.store.clone(), sdeps.store.clone());
            populate_audit_group(
                &w.audit_group,
                &w.audit_rows,
                &[("Sharer", sstore.clone()), ("Helper", hstore.clone())],
            );
            wire_bridges(
                rt,
                w,
                helper_model,
                sharer_model,
                c,
                hdeps,
                sdeps,
                hstore,
                sstore,
            );
        }
        Err(msg) => {
            tracing::error!("live mode unavailable: {msg}");
            let text = format!("Live mode unavailable: {msg}");
            w.helper_status_label.set_text(&text);
            w.sharer_status_label.set_text(&text);
            w.sharer_status_label.set_visible(true);
            c.helper_new_btn.set_sensitive(false);
            c.sharer_connect_btn.set_sensitive(false);
        }
    }
}

/// Opens the per-role on-disk audit stores (helper, sharer) under `dir`.
fn open_live_stores(
    dir: &std::path::Path,
) -> Result<(Arc<LocalAuditStore>, Arc<LocalAuditStore>), String> {
    let open = |name: &str| {
        LocalAuditStore::open_path(&dir.join(name))
            .map(Arc::new)
            .map_err(|e| format!("audit store {name}: {e}"))
    };
    Ok((open("audit-helper.db")?, open("audit-sharer.db")?))
}

type LiveDeps = BridgeDeps<AshpdPortalBackend, P2pandaNetRendezvous>;

/// Production wiring: real portals, p2panda rendezvous, relays, on-disk audit stores.
fn build_live_deps(rt: &tokio::runtime::Handle) -> Result<(LiveDeps, LiveDeps), String> {
    let bootstrap = default_bootstrap()
        .and_then(require_bootstrap)
        .map_err(|e| e.to_string())?;
    let node = rt
        .block_on(LiveRendezvousNode::spawn(LiveNodeConfig {
            bootstrap,
            relays: default_relays(),
            ..LiveNodeConfig::default()
        }))
        .map_err(|e| format!("rendezvous node failed to start: {e}"))?;
    let rv = Arc::new(P2pandaNetRendezvous::new(node, Duration::from_secs(20)));
    let dir = gtk4::glib::user_data_dir().join("tuna-remote");
    let (hstore, sstore) = open_live_stores(&dir)?;
    let mk = |store: Arc<LocalAuditStore>| BridgeDeps {
        portal: Arc::new(AshpdPortalBackend::new()),
        store,
        rendezvous: rv.clone(),
        kdf: Argon2Params::default(),
        relay: RelayPolicy::PublicDefault,
        addr_hint: None,
    };
    Ok((mk(hstore), mk(sstore)))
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

#[allow(clippy::too_many_arguments)]
fn wire_bridges<P, B>(
    rt: &tokio::runtime::Handle,
    w: &Rc<AppWidgets>,
    helper_model: &Rc<RefCell<HelperUiModel>>,
    sharer_model: &Rc<RefCell<SharerUiModel>>,
    c: LiveControls,
    hdeps: BridgeDeps<P, B>,
    sdeps: BridgeDeps<P, B>,
    hstore: Arc<LocalAuditStore>,
    sstore: Arc<LocalAuditStore>,
) where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
{
    let (helper, mut hev) = HelperBridge::spawn(rt, hdeps);
    let (sharer, mut sev) = SharerBridge::spawn(rt, sdeps);
    let helper = Rc::new(helper);
    let sharer = Rc::new(sharer);

    // --- Helper buttons ---
    c.helper_new_btn.connect_clicked({
        let helper = helper.clone();
        let w = w.clone();
        move |_| {
            w.helper_status_label.set_text("Creating session…");
            helper.send(HelperCommand::NewSession);
        }
    });
    w.helper_request_ctrl_btn.connect_clicked({
        let helper = helper.clone();
        let hm = helper_model.clone();
        move |btn| {
            let mut m = hm.borrow_mut();
            if m.can_request_control() {
                m.on_control_requested();
                btn.set_sensitive(false);
                helper.send(HelperCommand::RequestControl);
            }
        }
    });
    w.helper_end_btn.connect_clicked({
        let helper = helper.clone();
        move |btn| {
            btn.set_sensitive(false);
            helper.send(HelperCommand::End);
        }
    });
    c.helper_chat_entry.connect_activate({
        let helper = helper.clone();
        let hm = helper_model.clone();
        let w = w.clone();
        move |e| {
            let text = e.text().to_string();
            if text.trim().is_empty()
                || !matches!(
                    hm.borrow().state,
                    SessionState::Viewing | SessionState::Controlling
                )
            {
                return;
            }
            e.set_text("");
            hm.borrow_mut()
                .push_untrusted_chat("You", &text, now_unix_ms());
            render_chat(&w.helper_chat_label, &hm.borrow().chat);
            helper.send(HelperCommand::SendChat(text));
        }
    });

    // --- Viewer input controllers: forward only while CONTROLLING ---
    let held = Rc::new(RefCell::new(HeldInput::default()));
    wire_viewer_input(&w.helper_viewer, helper_model, &held, {
        let helper = helper.clone();
        move |ev| helper.send(HelperCommand::Input(ev))
    });

    // --- Sharer buttons ---
    c.sharer_connect_btn.connect_clicked({
        let sharer = sharer.clone();
        let sm = sharer_model.clone();
        let w = w.clone();
        move |_| {
            let raw = w.sharer_code_entry.text();
            let mut m = sm.borrow_mut();
            if m.validate_code_input(&raw).is_some() {
                w.sharer_status_label.set_text("Connecting…");
                sharer.send(SharerCommand::Connect(raw.to_string()));
            } else {
                w.sharer_status_label
                    .set_text(m.code_error.as_deref().unwrap_or(USER_FACING_CODE_ERROR));
            }
            w.sharer_status_label.set_visible(true);
        }
    });
    w.sharer_revoke_btn.connect_clicked({
        let sharer = sharer.clone();
        move |btn| {
            btn.set_sensitive(false);
            sharer.send(SharerCommand::Revoke);
        }
    });
    c.sharer_chat_entry.connect_activate({
        let sharer = sharer.clone();
        let sm = sharer_model.clone();
        let w = w.clone();
        move |e| {
            let text = e.text().to_string();
            if text.trim().is_empty()
                || !matches!(
                    sm.borrow().state,
                    SessionState::Viewing | SessionState::Controlling
                )
            {
                return;
            }
            e.set_text("");
            sm.borrow_mut()
                .push_untrusted_chat("You", &text, now_unix_ms());
            render_chat(&w.sharer_chat_label, &sm.borrow().chat);
            sharer.send(SharerCommand::SendChat(text));
        }
    });

    // --- Bridge events -> main thread ---
    let decoder: Rc<RefCell<Option<FrameDecoder>>> = Rc::new(RefCell::new(None));
    let decode_failed = Rc::new(RefCell::new(false));
    gtk4::glib::spawn_future_local({
        let hm = helper_model.clone();
        let decoder = decoder.clone();
        let decode_failed = decode_failed.clone();
        let w = w.clone();
        let hstore = hstore.clone();
        let sstore = sstore.clone();
        async move {
            while let Some(ev) = hev.recv().await {
                let mut m = hm.borrow_mut();
                apply_helper_event(&mut m, &ev);
                if !m.can_send_input() {
                    held.borrow_mut().clear();
                }
                match ev {
                    HelperEvent::CodeIssued { session_id, code } => {
                        *decode_failed.borrow_mut() = false;
                        w.helper_code_label.set_text(&code.formatted());
                        w.helper_countdown_label
                            .set_text(&format!("Expires in {}", format_countdown(m.remaining_ms)));
                        w.helper_sid_label
                            .set_text(&format!("Session ID (verify out of band): {session_id}"));
                        w.helper_end_btn.set_sensitive(true);
                    }
                    HelperEvent::Chat { .. } => render_chat(&w.helper_chat_label, &m.chat),
                    HelperEvent::Video(pkt) => {
                        if decoder.borrow().is_none() && !*decode_failed.borrow() {
                            match FrameDecoder::new() {
                                Ok((d, mut frames)) => {
                                    *decoder.borrow_mut() = Some(d);
                                    let viewer = w.helper_viewer.clone();
                                    gtk4::glib::spawn_future_local(async move {
                                        while frames.changed().await.is_ok() {
                                            if let Some(f) = &*frames.borrow_and_update() {
                                                paint_frame(&viewer, f);
                                            }
                                        }
                                    });
                                }
                                Err(e) => {
                                    *decode_failed.borrow_mut() = true;
                                    m.status_banner = Some(format!("Video unavailable: {e}"));
                                }
                            }
                        }
                        if let Some(d) = decoder.borrow().as_ref() {
                            d.push(pkt);
                        }
                    }
                    HelperEvent::LogComplete => {
                        populate_audit_group(
                            &w.audit_group,
                            &w.audit_rows,
                            &[("Sharer", sstore.clone()), ("Helper", hstore.clone())],
                        );
                    }
                    HelperEvent::Ended { .. } => {
                        *decoder.borrow_mut() = None;
                        *decode_failed.borrow_mut() = false;
                        w.helper_viewer.set_paintable(gtk4::gdk::Paintable::NONE);
                        w.helper_end_btn.set_sensitive(false);
                        w.helper_request_ctrl_btn.set_sensitive(false);
                        populate_audit_group(
                            &w.audit_group,
                            &w.audit_rows,
                            &[("Sharer", sstore.clone()), ("Helper", hstore.clone())],
                        );
                    }
                    _ => {}
                }
                w.helper_status_label
                    .set_text(m.status_banner.as_deref().unwrap_or_default());
                // Escalation is only offered while view-only and not already pending.
                w.helper_request_ctrl_btn
                    .set_sensitive(m.can_request_control());
                if let Some(n) = &m.control_denied_notice {
                    w.helper_status_label.set_text(n);
                }
                if m.can_send_input() {
                    w.helper_status_label.set_text(
                        "Controlling — pointer & keyboard active (click End Session to stop)",
                    );
                }
            }
        }
    });
    gtk4::glib::spawn_future_local({
        let sm = sharer_model.clone();
        let w = w.clone();
        let sharer = sharer.clone();
        async move {
            while let Some(ev) = sev.recv().await {
                let mut model = sm.borrow_mut();
                apply_sharer_event(&mut model, &ev);
                match &ev {
                    SharerEvent::PeerConnected { .. } => {
                        w.sharer_identity_label
                            .set_text(model.identity_line.as_deref().unwrap_or_default());
                        w.sharer_identity_label.set_visible(true);
                        w.sharer_revoke_btn.set_sensitive(true);
                        w.sharer_revoke_btn.set_visible(true);
                        w.sharer_status_label.set_text(
                            "Connected — verify session ID with your helper before sharing.",
                        );
                        let s = sharer.clone();
                        consent_dialog(
                            &w.window,
                            VIEW_CONSENT_TITLE,
                            VIEW_CONSENT_BODY,
                            ("deny", "Deny"),
                            ("allow", "Allow View-Only"),
                            move |ok| {
                                s.send(if ok {
                                    SharerCommand::AllowView
                                } else {
                                    SharerCommand::DenyView
                                })
                            },
                        );
                    }
                    SharerEvent::ControlRequested => {
                        let s = sharer.clone();
                        consent_dialog(
                            &w.window,
                            CONTROL_CONSENT_TITLE,
                            CONTROL_CONSENT_BODY,
                            ("deny", "Keep View-Only"),
                            ("grant", "Allow Control"),
                            move |ok| {
                                s.send(if ok {
                                    SharerCommand::GrantControl
                                } else {
                                    SharerCommand::DenyControl
                                })
                            },
                        );
                    }
                    SharerEvent::Chat { .. } => render_chat(&w.sharer_chat_label, &model.chat),
                    SharerEvent::ViewGranted => w
                        .sharer_status_label
                        .set_text("Sharing your screen (view-only)."),
                    SharerEvent::LogComplete => {
                        populate_audit_group(
                            &w.audit_group,
                            &w.audit_rows,
                            &[("Sharer", sstore.clone()), ("Helper", hstore.clone())],
                        );
                    }
                    SharerEvent::Ended { .. } => {
                        w.sharer_revoke_btn.set_visible(false);
                        w.sharer_status_label
                            .set_text("Session ended and portal access revoked.");
                        populate_audit_group(
                            &w.audit_group,
                            &w.audit_rows,
                            &[("Sharer", sstore.clone()), ("Helper", hstore.clone())],
                        );
                    }
                    _ => {}
                }
                let notice = model
                    .revoke_error_loud
                    .as_ref()
                    .or(model.failure_notice.as_ref())
                    .or(model.code_error.as_ref());
                if let Some(n) = notice {
                    w.sharer_status_label.set_text(n);
                }
                w.sharer_status_label.set_visible(true);
            }
        }
    });

    // Code expiry countdown.
    gtk4::glib::timeout_add_seconds_local(1, {
        let hm = helper_model.clone();
        let w = w.clone();
        move || {
            let mut m = hm.borrow_mut();
            if m.state == SessionState::WaitingForSharer && !m.expired && m.session_id.is_some() {
                m.tick_ms(1000);
                w.helper_countdown_label
                    .set_text(&format!("Expires in {}", format_countdown(m.remaining_ms)));
                if m.expired {
                    w.helper_status_label
                        .set_text(m.status_banner.as_deref().unwrap_or_default());
                }
            }
            gtk4::glib::ControlFlow::Continue
        }
    });
}

fn render_chat(
    label: &gtk4::Label,
    chat: &std::collections::VecDeque<crate::controller::UiChatMessage>,
) {
    let text: Vec<String> = chat
        .iter()
        .map(|m| format!("{}: {}", m.sender_label, m.text))
        .collect();
    label.set_text(&text.join("\n"));
    label.set_visible(!text.is_empty());
}

fn build_chat_row() -> (gtk4::Box, gtk4::Entry) {
    let row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(6)
        .build();
    let entry = gtk4::Entry::builder()
        .hexpand(true)
        .placeholder_text("Type an encrypted chat message…")
        .max_length(tuna_remote_protocol::MAX_CHAT_TEXT_BYTES as i32)
        .build();
    row.append(&entry);
    (row, entry)
}

fn build_sharer_page(
    caps_group: &adw::PreferencesGroup,
    chat_row: &gtk4::Box,
) -> (
    gtk4::Widget,
    adw::EntryRow,
    gtk4::Label,
    gtk4::Label,
    gtk4::Button,
    gtk4::Button,
    gtk4::Label,
) {
    let scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    let clamp = adw::Clamp::builder().maximum_size(560).build();
    let vbox = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(12)
        .margin_top(18)
        .margin_bottom(24)
        .margin_start(18)
        .margin_end(18)
        .build();

    let intro = adw::StatusPage::builder()
        .icon_name("preferences-desktop-remote-desktop-symbolic")
        .title("Share Your Screen")
        .description("Enter the 8-character code your helper gives you. Nothing is shared until you approve in the system dialog.")
        .css_classes(["compact"])
        .vexpand(false)
        .build();
    vbox.append(&intro);

    let code_group = adw::PreferencesGroup::builder()
        .title("Pairing Code")
        .build();
    let code_entry = adw::EntryRow::builder()
        .title("Code (e.g. 7K3Q-9F2M)")
        .build();
    code_group.add(&code_entry);
    vbox.append(&code_group);

    let status_label = gtk4::Label::builder()
        .wrap(true)
        .halign(gtk4::Align::Start)
        .css_classes(["heading"])
        .visible(false)
        .build();
    vbox.append(&status_label);

    let identity_label = gtk4::Label::builder()
        .wrap(true)
        .selectable(true)
        .halign(gtk4::Align::Start)
        .css_classes(["monospace", "caption"])
        .visible(false)
        .build();
    vbox.append(&identity_label);

    let chat_label = gtk4::Label::builder()
        .wrap(true)
        .halign(gtk4::Align::Start)
        .css_classes(["caption"])
        .visible(false)
        .build();
    vbox.append(&chat_label);

    let btn_row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(12)
        .halign(gtk4::Align::Center)
        .build();

    let connect_btn = gtk4::Button::builder()
        .label("Connect")
        .css_classes(["suggested-action", "pill"])
        .build();

    let revoke_btn = gtk4::Button::builder()
        .label("End & Revoke Session")
        .css_classes(["destructive-action", "pill"])
        .visible(false)
        .build();

    btn_row.append(&connect_btn);
    btn_row.append(&revoke_btn);
    vbox.append(&btn_row);

    let limits_label = gtk4::Label::builder()
        .label(V1_LIMITS_NOTICE)
        .wrap(true)
        .css_classes(["dim-label", "caption"])
        .build();
    vbox.append(&limits_label);
    vbox.append(caps_group);

    vbox.append(chat_row);

    clamp.set_child(Some(&vbox));
    scroll.set_child(Some(&clamp));
    (
        scroll.upcast(),
        code_entry,
        status_label,
        identity_label,
        connect_btn,
        revoke_btn,
        chat_label,
    )
}

fn build_helper_page(
    chat_row: &gtk4::Box,
) -> (
    gtk4::Widget,
    gtk4::Button,
    gtk4::Label,
    gtk4::Label,
    gtk4::Label,
    gtk4::Label,
    gtk4::Picture,
    gtk4::Button,
    gtk4::Button,
    gtk4::Label,
) {
    let scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    let clamp = adw::Clamp::builder().maximum_size(680).build();
    let vbox = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(12)
        .margin_top(18)
        .margin_bottom(24)
        .margin_start(18)
        .margin_end(18)
        .build();

    let code_label = gtk4::Label::builder()
        .label("---- ----")
        .selectable(true)
        .css_classes(["title-1", "monospace"])
        .build();
    let countdown_label = gtk4::Label::builder()
        .label("Expires in 10:00")
        .css_classes(["dim-label"])
        .build();
    let sid_label = gtk4::Label::builder()
        .selectable(true)
        .css_classes(["caption", "monospace"])
        .build();
    let status_label = gtk4::Label::builder()
        .wrap(true)
        .label("Click New Support Session to generate an 8-character pairing code.")
        .css_classes(["heading"])
        .build();

    let new_btn = gtk4::Button::builder()
        .label("New Support Session")
        .css_classes(["suggested-action", "pill"])
        .halign(gtk4::Align::Center)
        .build();

    let viewer = gtk4::Picture::builder()
        .can_shrink(true)
        .width_request(560)
        .height_request(315)
        .halign(gtk4::Align::Center)
        .overflow(gtk4::Overflow::Hidden)
        .tooltip_text("Remote screen viewer")
        .css_classes(["card"])
        .build();

    let chat_label = gtk4::Label::builder()
        .wrap(true)
        .halign(gtk4::Align::Start)
        .css_classes(["caption"])
        .visible(false)
        .build();

    let action_row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(12)
        .halign(gtk4::Align::Center)
        .build();

    let request_ctrl_btn = gtk4::Button::builder()
        .label("Request Mouse & Keyboard Control")
        .sensitive(false)
        .build();

    let end_btn = gtk4::Button::builder()
        .label("End Session")
        .css_classes(["destructive-action"])
        .sensitive(false)
        .build();

    action_row.append(&request_ctrl_btn);
    action_row.append(&end_btn);

    vbox.append(&new_btn);
    vbox.append(&code_label);
    vbox.append(&countdown_label);
    vbox.append(&sid_label);
    vbox.append(&status_label);
    vbox.append(&viewer);
    vbox.append(&chat_label);
    vbox.append(&action_row);
    vbox.append(chat_row);

    clamp.set_child(Some(&vbox));
    scroll.set_child(Some(&clamp));
    (
        scroll.upcast(),
        new_btn,
        code_label,
        countdown_label,
        sid_label,
        status_label,
        viewer,
        request_ctrl_btn,
        end_btn,
        chat_label,
    )
}

fn build_audit_page() -> (
    gtk4::Widget,
    adw::PreferencesGroup,
    Rc<RefCell<Vec<AuditRowEntry>>>,
) {
    let scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    let clamp = adw::Clamp::builder().maximum_size(640).build();
    let vbox = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(12)
        .margin_top(24)
        .margin_bottom(24)
        .margin_start(18)
        .margin_end(18)
        .build();

    let retention = gtk4::Label::builder()
        .label(format!(
            "Local audit logs auto-prune after {DEFAULT_RETENTION_DAYS} days. Deleting a local copy never touches the peer's copy."
        ))
        .wrap(true)
        .css_classes(["dim-label"])
        .build();
    vbox.append(&retention);

    let list_group = adw::PreferencesGroup::builder()
        .title("Recorded Sessions")
        .build();
    let tracked = Rc::new(RefCell::new(Vec::new()));
    populate_audit_group(&list_group, &tracked, &[]);

    vbox.append(&list_group);
    clamp.set_child(Some(&vbox));
    scroll.set_child(Some(&clamp));
    (scroll.upcast(), list_group, tracked)
}

fn add_audit_store_rows(
    list_group: &adw::PreferencesGroup,
    tracked: &Rc<RefCell<Vec<AuditRowEntry>>>,
    store: &Arc<LocalAuditStore>,
    role_prefix: &str,
) {
    let Ok(sessions) = store.list_sessions() else {
        return;
    };
    let prefix = if role_prefix.is_empty() {
        String::new()
    } else {
        format!("{role_prefix} • ")
    };
    for s in sessions {
        let row = adw::ActionRow::builder()
            .title(&s.session_id)
            .subtitle(format!(
                "{prefix}{} signed events • {}",
                s.event_count,
                if s.verified {
                    "Verified Ed25519 + BLAKE3 chain"
                } else {
                    "Tamper check failed"
                }
            ))
            .build();
        let del_btn = gtk4::Button::builder()
            .label("Delete Local Copy")
            .valign(gtk4::Align::Center)
            .css_classes(["flat", "destructive-action"])
            .build();
        let store_c = store.clone();
        let sid = s.session_id.clone();
        let group_c = list_group.clone();
        let row_c = row.clone();
        let tracked_c = tracked.clone();
        del_btn.connect_clicked(move |btn| match delete_local_copy(&store_c, &sid) {
            Ok(_) => {
                group_c.remove(&row_c);
                tracked_c.borrow_mut().retain(|e| e.row != row_c);
                if tracked_c.borrow().is_empty() {
                    group_c.set_description(Some("No recorded sessions on this device."));
                }
            }
            Err(e) => {
                btn.set_sensitive(false);
                row_c.set_subtitle(&format!("Could not delete local copy: {e}"));
            }
        });
        row.add_suffix(&del_btn);
        list_group.add(&row);
        tracked.borrow_mut().push(AuditRowEntry {
            row,
            delete_btn: del_btn,
        });
    }
}

fn populate_audit_group(
    list_group: &adw::PreferencesGroup,
    tracked: &Rc<RefCell<Vec<AuditRowEntry>>>,
    extra_stores: &[(&str, Arc<LocalAuditStore>)],
) {
    for entry in tracked.borrow_mut().drain(..) {
        list_group.remove(&entry.row);
    }
    if extra_stores.is_empty() {
        if let Some(data_dir) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        {
            let db_path = data_dir.join("tuna-remote/audit.sqlite3");
            if db_path.exists() {
                if let Ok(store) = LocalAuditStore::open_path(&db_path) {
                    add_audit_store_rows(list_group, tracked, &Arc::new(store), "");
                }
            }
        }
    } else {
        for (role, store) in extra_stores {
            add_audit_store_rows(list_group, tracked, store, role);
        }
    }
    if tracked.borrow().is_empty() {
        list_group.set_description(Some("No recorded sessions on this device."));
    } else {
        list_group.set_description(None);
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
    app: &adw::Application,
    rt: &tokio::runtime::Handle,
    w: &AppWidgets,
    helper_model: &Rc<RefCell<HelperUiModel>>,
    sharer_model: &Rc<RefCell<SharerUiModel>>,
    out_dir: &Path,
) {
    std::fs::create_dir_all(out_dir).expect("create smoke dir");

    // 1. Sharer initial screen
    w.stack.set_visible_child_name("sharer");
    pump_gtk_events(120);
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
        hm.on_code_issued(helper_sess.session_id.clone(), &code);
        w.helper_code_label.set_text(&code.formatted());
        w.helper_countdown_label
            .set_text(&format!("Expires in {}", format_countdown(hm.remaining_ms)));
        w.helper_sid_label
            .set_text(&format!("Session ID: {}", helper_sess.session_id));
        w.helper_status_label
            .set_text("Waiting for sharer to enter code…");
        w.helper_end_btn.set_sensitive(true);
    }
    pump_gtk_events(120);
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
    w.sharer_code_entry.set_text(&code.formatted());
    {
        let mut sm = sharer_model.borrow_mut();
        sm.on_peer_connected(
            &sharer_sess.session_id,
            &helper_proof.sender_endpoint,
            Some(&helper_sess.session_id),
        );
        w.sharer_identity_label
            .set_text(sm.identity_line.as_deref().unwrap_or_default());
        w.sharer_identity_label.set_visible(true);
        w.sharer_status_label
            .set_text("Connected — verify session ID with your helper before sharing.");
        w.sharer_status_label.set_visible(true);
        w.sharer_revoke_btn.set_visible(true);
    }
    let view_dialog = adw::AlertDialog::new(Some(VIEW_CONSENT_TITLE), Some(VIEW_CONSENT_BODY));
    view_dialog.add_response("deny", "Deny");
    view_dialog.add_response("allow", "Allow View-Only");
    view_dialog.set_response_appearance("allow", adw::ResponseAppearance::Suggested);
    view_dialog.set_default_response(Some("allow"));
    view_dialog.present(Some(&w.window));
    pump_gtk_events(160);
    capture_window_png(&w.window, &out_dir.join("03-sharer-identity-consent.png"));
    view_dialog.force_close();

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
    w.helper_viewer.set_paintable(Some(&tex_view));
    {
        let mut hm = helper_model.borrow_mut();
        hm.state = SessionState::Viewing;
        hm.push_untrusted_chat("Helper (HPKE)", &decrypted, now_unix_ms());
        w.helper_status_label
            .set_text("Connected — View-Only (remote mouse & keyboard locked)");
        w.helper_request_ctrl_btn.set_sensitive(true);
        w.helper_chat_label
            .set_text(&format!("Encrypted Chat: {decrypted}"));
        w.helper_chat_label.set_visible(true);
    }
    pump_gtk_events(160);
    capture_window_png(&w.window, &out_dir.join("04-helper-viewing.png"));

    // 5. Sharer tab: second distinct Control Escalation prompt
    w.stack.set_visible_child_name("sharer");
    w.sharer_chat_label
        .set_text(&format!("Encrypted Chat (Helper): {decrypted}"));
    w.sharer_chat_label.set_visible(true);
    let ctrl_dialog =
        adw::AlertDialog::new(Some(CONTROL_CONSENT_TITLE), Some(CONTROL_CONSENT_BODY));
    ctrl_dialog.add_response("deny", "Keep View-Only");
    ctrl_dialog.add_response("grant", "Allow Control");
    ctrl_dialog.set_response_appearance("grant", adw::ResponseAppearance::Destructive);
    ctrl_dialog.present(Some(&w.window));
    pump_gtk_events(160);
    capture_window_png(&w.window, &out_dir.join("05-sharer-control-prompt.png"));
    ctrl_dialog.force_close();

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
    w.helper_viewer.set_paintable(Some(&tex_ctrl));
    {
        let mut hm = helper_model.borrow_mut();
        hm.on_control_response(true);
        w.helper_status_label
            .set_text("Controlling — pointer & keyboard active (click End Session to stop)");
        w.helper_request_ctrl_btn.set_sensitive(false);
    }
    pump_gtk_events(160);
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
    populate_audit_group(&w.audit_group, &w.audit_rows, &[("", sharer_store.clone())]);
    w.stack.set_visible_child_name("audit");
    pump_gtk_events(160);
    capture_window_png(&w.window, &out_dir.join("07-audit-log.png"));

    // Exercise the live "Delete Local Copy" button after screenshot capture and
    // verify it removes only the local store entry without touching the peer's.
    assert_eq!(w.audit_rows.borrow().len(), 1);
    let del_btn = w.audit_rows.borrow()[0].delete_btn.clone();
    del_btn.emit_clicked();
    pump_gtk_events(50);
    assert!(w.audit_rows.borrow().is_empty());
    assert!(sharer_store.list_sessions().unwrap().is_empty());
    assert!(!helper_store
        .load_verified(&helper_sess.session_id)
        .unwrap()
        .is_empty());

    rt.block_on(async {
        sharer_ep.close_and_zeroize_async().await;
        helper_ep.close_and_zeroize_async().await;
    });
    app.quit();
}

#[cfg(test)]
mod viewer_input_tests;

#[cfg(test)]
mod live_store_tests {
    use super::*;

    #[test]
    fn live_stores_are_separate_files_on_disk() {
        let dir = std::env::temp_dir().join(format!("tuna-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(open_live_stores(&dir).is_ok());
        assert!(dir.join("audit-helper.db").exists());
        assert!(dir.join("audit-sharer.db").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unwritable_store_dir_is_an_error_not_a_panic() {
        let missing = std::path::Path::new("/nonexistent-tuna-dir/x");
        assert!(open_live_stores(missing).is_err());
    }
}
