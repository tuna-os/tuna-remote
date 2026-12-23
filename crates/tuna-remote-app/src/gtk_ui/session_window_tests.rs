//! The sharer's window during a session with a helper that the test controls: whatever the
//! helper sends, there is one question at a time and the way out stays within reach.

use std::sync::atomic::Ordering;

use tuna_remote_protocol::p2panda_boundary::ChatGroupCipher;
use tuna_remote_protocol::{
    encode_session_id, ControlMessage, PairingCode, SessionEventPayload, SessionIdentityKey,
    SessionLogBuilder,
};

use super::test_display::{run_with_display, wait_until};
use super::*;

#[test]
fn the_window_stays_usable_whatever_the_helper_sends() {
    run_with_display(
        "gtk_ui::session_window_tests::the_window_stays_usable_whatever_the_helper_sends",
        |_| check_session_window(),
    );
}

fn find_button(widget: &gtk4::Widget, label: &str) -> Option<gtk4::Button> {
    if let Some(button) = widget.downcast_ref::<gtk4::Button>() {
        if button.label().as_deref() == Some(label) {
            return Some(button.clone());
        }
    }
    let mut child = widget.first_child();
    while let Some(c) = child {
        if let Some(button) = find_button(&c, label) {
            return Some(button);
        }
        child = c.next_sibling();
    }
    None
}

fn any_label(widget: &gtk4::Widget, wanted: &dyn Fn(&str) -> bool) -> bool {
    if let Some(label) = widget.downcast_ref::<gtk4::Label>() {
        return wanted(&label.text());
    }
    std::iter::successors(widget.first_child(), |c| c.next_sibling()).any(|c| any_label(&c, wanted))
}

fn check_session_window() {
    const CODE: &str = "7K3Q-9F2M";
    const KEY: [u8; 32] = [0x44; 32];
    let rt = tokio::runtime::Runtime::new().unwrap();
    adw::init().unwrap();
    let app = adw::Application::builder()
        .application_id("org.tunaos.RemoteTest")
        .flags(gtk4::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    let handle = rt.handle().clone();
    app.connect_activate(move |app| activate(app, &handle, None, false));
    app.register(gtk4::gio::Cancellable::NONE).unwrap();

    // Starting the app twice shows one window.
    app.activate();
    app.activate();
    assert_eq!(app.windows().len(), 1);
    app.windows()[0].destroy();

    // The same window, with a helper on the other side that this test controls.
    let w = build_widgets(&app, rt.handle(), false);
    let rendezvous = Arc::new(InMemoryRendezvous::new());
    let hint = AddrHint::default();
    let portal = MockPortalBackend::new();
    let deps = || BridgeDeps {
        portal: Arc::new(portal.clone()),
        store: Arc::new(LocalAuditStore::open_in_memory().unwrap()),
        rendezvous: rendezvous.clone(),
        kdf: Argon2Params::TEST_FAST,
        relay: RelayPolicy::Disabled,
        addr_hint: Some(hint.clone()),
    };
    wire_bridges(
        rt.handle(),
        &w,
        &Rc::default(),
        &Rc::default(),
        deps(),
        deps(),
    );
    let identity = SessionIdentityKey::from_bytes([0x33; 32]);
    let own_id = identity.public_bytes();
    let sid = encode_session_id(&[0x11; 16]);
    let mut log = SessionLogBuilder::new(sid.clone(), identity);
    let endpoint = rt.block_on(async {
        let endpoint = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        *hint.lock().unwrap() = Some(endpoint.addr());
        let inv = InvitationPayload::new(
            sid.clone(),
            endpoint.endpoint_id(),
            own_id,
            KEY,
            now_unix_ms(),
        );
        DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST)
            .publish_invitation(&PairingCode::parse(CODE).unwrap(), &inv)
            .await
            .unwrap();
        endpoint
    });
    let mut chat = ChatGroupCipher::generate().unwrap();
    let x25519 = chat.own_public_bytes();
    let accept = rt.spawn({
        let sid = sid.clone();
        async move {
            let peer = endpoint
                .accept_and_authenticate(&sid, &KEY, own_id, x25519, Duration::from_secs(20))
                .await
                .unwrap();
            (endpoint, peer)
        }
    });

    let question = || w.window.visible_dialog().and_downcast::<adw::AlertDialog>();
    let questions = || w.window.dialogs().n_items();
    let answer = |label: &str| {
        let dialog = question().expect("a question");
        let button = find_button(dialog.upcast_ref(), label).expect(label);
        wait_until("the answer can be given", || button.is_sensitive());
        button.emit_clicked();
        wait_until("the question is gone", || questions() == 0);
    };

    w.sharer.code_entry.set_text(CODE);
    w.sharer.connect.emit_clicked();
    wait_until("the first question", || question().is_some());
    // A click that was on its way to something else does not approve.
    let allow = find_button(question().unwrap().upcast_ref(), "_Share Screen").unwrap();
    assert!(!allow.is_sensitive());
    answer("_Share Screen");
    wait_until("sharing", || portal.view_open.load(Ordering::SeqCst));
    let (_endpoint, (mut chan, proof, _)) = rt.block_on(accept).unwrap();
    chat.set_peer_public_bytes(proof.sender_x25519).unwrap();

    let mut request_control = |times: usize| {
        for _ in 0..times {
            rt.block_on(chan.send_control(&ControlMessage::ControlRequest))
                .unwrap();
        }
    };

    // Many requests are one question, which also offers the way out.
    request_control(20);
    wait_until("a question", || questions() > 0);
    pump_gtk_events(500);
    assert_eq!(questions(), 1);
    assert!(find_button(question().unwrap().upcast_ref(), "_End Session").is_some());
    answer("_Allow Control");
    wait_until("control", || portal.input_open.load(Ordering::SeqCst));
    wait_until("the window says so", || {
        w.sharer.sharing.title() == "Your Helper Has Control" && w.sharer.stop_control.is_mapped()
    });

    // Stopping control keeps the screen shared, and the helper cannot ask again at once.
    w.sharer.stop_control.emit_by_name::<()>("activated", &[]);
    wait_until("the window says so", || {
        w.sharer.sharing.title() == "Sharing Your Screen" && !w.sharer.stop_control.is_visible()
    });
    assert!(!portal.input_open.load(Ordering::SeqCst));
    assert!(portal.view_open.load(Ordering::SeqCst));
    request_control(20);
    pump_gtk_events(500);
    assert_eq!(questions(), 0);

    // The longest message does not push "End Session" out of the window, and is shown as
    // it was written.
    let text = "<b>bold</b>".to_owned() + &"\n".repeat(4_000) + "x";
    let encrypted = chat.encrypt_chat(&sid, &own_id, 0, &text).unwrap();
    let event = log
        .append(
            now_unix_ms(),
            SessionEventPayload::ChatMessage { encrypted },
        )
        .unwrap();
    rt.block_on(chan.send_control(&ControlMessage::ChatSync { event }))
        .unwrap();
    pump_gtk_events(1_000);
    assert!(any_label(w.window.upcast_ref(), &|text| text
        .starts_with("<b>bold</b>")));
    let end = &w.sharer.end[1];
    let bounds = end.compute_bounds(&w.window).unwrap();
    assert!(end.is_mapped() && bounds.y() >= 0.0);
    assert!(bounds.y() + bounds.height() <= w.window.height() as f32);

    // Closing the window ends the session first.
    w.window.close();
    wait_until("asks before closing", || question().is_some());
    assert!(portal.view_open.load(Ordering::SeqCst));
    answer("_End Session");
    wait_until("the window is gone", || app.windows().is_empty());
    assert!(!portal.view_open.load(Ordering::SeqCst));
}
