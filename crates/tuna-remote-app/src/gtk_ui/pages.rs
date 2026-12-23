//! The widgets of the main window. Each role has one stack with a page per stage of the
//! session, and `render` picks the page and fills it from the UI model.

use std::collections::VecDeque;

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use tuna_remote_protocol::{SessionState, MAX_CHAT_TEXT_BYTES};

use crate::controller::{
    format_countdown, HelperPage, HelperUiModel, PeerIdentity, SharerPage, SharerUiModel,
    UiChatMessage,
};

const RELAY_SUMMARY: &str =
    "Encrypted end to end. If a direct connection fails, a public relay passes the data on.";

fn status_page(icon: &str, title: &str, description: &str) -> adw::StatusPage {
    adw::StatusPage::builder()
        .icon_name(icon)
        .title(title)
        .description(description)
        .build()
}

fn spinner_page(title: &str, description: &str) -> adw::StatusPage {
    let page = adw::StatusPage::builder()
        .title(title)
        .description(description)
        .build();
    page.set_paintable(Some(&adw::SpinnerPaintable::new(Some(&page))));
    page
}

fn column() -> gtk4::Box {
    gtk4::Box::new(gtk4::Orientation::Vertical, 18)
}

/// A page's own content, no wider than a form should be.
fn clamped(child: &impl IsA<gtk4::Widget>) -> adw::Clamp {
    adw::Clamp::builder().maximum_size(400).child(child).build()
}

fn pill(label: &str, class: Option<&str>) -> gtk4::Button {
    let button = gtk4::Button::builder()
        .label(label)
        .use_underline(true)
        .halign(gtk4::Align::Center)
        .css_classes(["pill"])
        .build();
    if let Some(class) = class {
        button.add_css_class(class);
    }
    button
}

fn icon_button(icon: &str, tooltip: &str) -> gtk4::Button {
    gtk4::Button::builder()
        .icon_name(icon)
        .tooltip_text(tooltip)
        .build()
}

/// The short relay notice with a way to the full one (`docs/security-model.md` §3).
fn privacy_hint() -> gtk4::Box {
    let hint = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    hint.append(
        &gtk4::Label::builder()
            .label(RELAY_SUMMARY)
            .wrap(true)
            .justify(gtk4::Justification::Center)
            .css_classes(["caption", "dimmed"])
            .build(),
    );
    hint.append(
        &gtk4::Button::builder()
            .label("_Privacy and Limits")
            .use_underline(true)
            .halign(gtk4::Align::Center)
            .action_name("win.privacy")
            .css_classes(["flat", "caption"])
            .build(),
    );
    hint
}

fn property_row(title: &str) -> adw::ActionRow {
    adw::ActionRow::builder()
        .title(title)
        .subtitle_selectable(true)
        .use_markup(false)
        .css_classes(["property"])
        .build()
}

/// The session, and the code that both people compare.
pub(super) struct IdentityRows {
    pub(super) group: adw::PreferencesGroup,
    session: adw::ActionRow,
    security_code: adw::ActionRow,
}

impl IdentityRows {
    pub(super) fn new() -> Self {
        let rows = Self {
            group: adw::PreferencesGroup::new(),
            session: property_row("Session ID"),
            security_code: property_row("Security Code"),
        };
        rows.group.add(&rows.security_code);
        rows.group.add(&rows.session);
        rows
    }

    pub(super) fn show(&self, identity: &PeerIdentity) {
        self.session.set_subtitle(&identity.session_id);
        let code = identity.security_code.as_deref();
        self.security_code.set_visible(code.is_some());
        self.security_code.set_subtitle(code.unwrap_or_default());
    }
}

/// Messages with an entry below them.
pub(super) struct ChatView {
    root: gtk4::Box,
    messages: gtk4::Box,
    empty: gtk4::Label,
    pub(super) entry: gtk4::Entry,
}

impl ChatView {
    fn new() -> Self {
        let empty = gtk4::Label::builder()
            .label("No messages yet")
            .vexpand(true)
            .css_classes(["dimmed"])
            .build();
        let messages = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(12)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        messages.append(&empty);
        let scroll = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .child(&messages)
            .build();
        // Stay at the newest message.
        scroll
            .vadjustment()
            .connect_upper_notify(|adj| adj.set_value(adj.upper()));

        let entry = gtk4::Entry::builder()
            .hexpand(true)
            .placeholder_text("Message")
            .max_length(MAX_CHAT_TEXT_BYTES as i32)
            .build();
        entry.update_property(&[gtk4::accessible::Property::Label("Message")]);
        let send = icon_button("go-up-symbolic", "Send Message");
        send.add_css_class("circular");
        send.connect_clicked({
            let entry = entry.clone();
            move |_| entry.emit_activate()
        });
        let entry_row = gtk4::Box::builder()
            .spacing(6)
            .margin_top(6)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        entry_row.append(&entry);
        entry_row.append(&send);

        let root = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        root.append(&scroll);
        root.append(&entry_row);
        Self {
            root,
            messages,
            empty,
            entry,
        }
    }

    /// Peer text goes only into plain labels, never into markup.
    pub(super) fn render(&self, chat: &VecDeque<UiChatMessage>) {
        while let Some(child) = self.messages.last_child() {
            self.messages.remove(&child);
        }
        if chat.is_empty() {
            self.messages.append(&self.empty);
        }
        for message in chat {
            let item = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
            for (text, classes) in [
                (&message.sender_label, &["caption-heading", "dimmed"][..]),
                (&message.text, &["body"][..]),
            ] {
                item.append(
                    &gtk4::Label::builder()
                        .label(text)
                        .xalign(0.0)
                        .wrap(true)
                        .wrap_mode(gtk4::pango::WrapMode::WordChar)
                        .css_classes(classes)
                        .build(),
                );
            }
            self.messages.append(&item);
        }
    }
}

fn notice_banner() -> adw::Banner {
    // Notices can quote error texts, which are not markup.
    adw::Banner::builder()
        .use_markup(false)
        .button_label("_Dismiss")
        .build()
}

fn show_notice(banner: &adw::Banner, notice: Option<&str>) {
    if let Some(text) = notice {
        banner.set_title(text);
    }
    banner.set_revealed(notice.is_some());
}

fn stage_stack() -> gtk4::Stack {
    gtk4::Stack::builder()
        .transition_type(gtk4::StackTransitionType::Crossfade)
        .vexpand(true)
        .build()
}

fn with_banner(banner: &adw::Banner, stack: &gtk4::Stack) -> gtk4::Box {
    let root = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    root.append(banner);
    root.append(stack);
    root
}

/// "Get Help": the person whose screen is shared.
pub(super) struct SharerPages {
    pub(super) root: gtk4::Box,
    stack: gtk4::Stack,
    pub(super) banner: adw::Banner,
    pub(super) code_entry: adw::EntryRow,
    code_error: gtk4::Label,
    pub(super) connect: gtk4::Button,
    pub(super) cancel: gtk4::Button,
    identity: IdentityRows,
    pub(super) sharing: adw::ActionRow,
    /// Shown while the helper has control.
    pub(super) stop_control: adw::ButtonRow,
    /// One on the page before sharing, one while sharing.
    pub(super) end: [gtk4::Button; 2],
    pub(super) chat: ChatView,
}

impl SharerPages {
    pub(super) fn new() -> Self {
        let stack = stage_stack();
        let banner = notice_banner();

        let code_entry = adw::EntryRow::builder()
            .title("Pairing Code")
            .input_hints(gtk4::InputHints::UPPERCASE_CHARS | gtk4::InputHints::NO_SPELLCHECK)
            .build();
        let code_group = adw::PreferencesGroup::new();
        code_group.add(&code_entry);
        let code_error = gtk4::Label::builder()
            .wrap(true)
            .visible(false)
            .css_classes(["error"])
            .build();
        let connect = pill("_Connect", Some("suggested-action"));
        connect.set_sensitive(false);
        code_entry.connect_changed({
            let connect = connect.clone();
            move |entry| connect.set_sensitive(!entry.text().trim().is_empty())
        });
        code_entry.connect_entry_activated({
            let connect = connect.clone();
            move |_| {
                if connect.is_sensitive() {
                    connect.emit_clicked();
                }
            }
        });
        let start = status_page(
            "preferences-desktop-remote-desktop-symbolic",
            "Get Help",
            "Enter the code that your helper gives you. They see nothing until you allow it.",
        );
        let content = column();
        content.append(&code_group);
        content.append(&code_error);
        content.append(&connect);
        content.append(&privacy_hint());
        start.set_child(Some(&clamped(&content)));
        stack.add_named(&start, Some("start"));

        let connecting = spinner_page("Connecting…", "Looking for your helper’s computer.");
        let cancel = pill("_Cancel", None);
        connecting.set_child(Some(&cancel));
        stack.add_named(&connecting, Some("connecting"));

        let connected = status_page(
            "user-available-symbolic",
            "Connected",
            "Your helper is waiting for you to share your screen. Check that they see the same security code.",
        );
        let identity = IdentityRows::new();
        let end_connected = pill("_End Session", Some("destructive-action"));
        let content = column();
        content.append(&identity.group);
        content.append(&end_connected);
        connected.set_child(Some(&clamped(&content)));
        stack.add_named(&connected, Some("connected"));

        let sharing = adw::ActionRow::builder().build();
        sharing.add_prefix(&gtk4::Image::from_icon_name("screen-shared-symbolic"));
        let end_sharing = gtk4::Button::builder()
            .label("_End Session")
            .use_underline(true)
            .valign(gtk4::Align::Center)
            .css_classes(["destructive-action"])
            .build();
        sharing.add_suffix(&end_sharing);
        let status = adw::PreferencesGroup::builder()
            .margin_top(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        status.add(&sharing);
        let stop_control = adw::ButtonRow::builder()
            .title("_Stop Control")
            .use_underline(true)
            .visible(false)
            .build();
        status.add(&stop_control);
        let chat = ChatView::new();
        let content = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        content.append(&status);
        content.append(&chat.root);
        stack.add_named(
            &adw::Clamp::builder()
                .maximum_size(600)
                .child(&content)
                .build(),
            Some("sharing"),
        );

        Self {
            root: with_banner(&banner, &stack),
            stack,
            banner,
            code_entry,
            code_error,
            connect,
            cancel,
            identity,
            sharing,
            stop_control,
            end: [end_connected, end_sharing],
            chat,
        }
    }

    pub(super) fn render(&self, m: &SharerUiModel) {
        let page = m.page();
        self.stack.set_visible_child_name(match page {
            SharerPage::Start => "start",
            SharerPage::Connecting => "connecting",
            SharerPage::Connected => "connected",
            SharerPage::Sharing => "sharing",
        });
        show_notice(&self.banner, m.notice());
        self.code_error
            .set_text(m.code_error.as_deref().unwrap_or_default());
        self.code_error.set_visible(m.code_error.is_some());
        if m.code_error.is_some() {
            self.code_entry.add_css_class("error");
        } else {
            self.code_entry.remove_css_class("error");
        }
        if let Some(identity) = &m.identity {
            self.identity.show(identity);
        }
        let controlling = m.state == SessionState::Controlling;
        self.stop_control.set_visible(controlling);
        let (title, subtitle) = if controlling {
            (
                "Your Helper Has Control",
                "They can see your screen and use your mouse and keyboard.",
            )
        } else {
            (
                "Sharing Your Screen",
                "Your helper can watch, but not use your mouse or keyboard.",
            )
        };
        self.sharing.set_title(title);
        self.sharing.set_subtitle(subtitle);
        if matches!(page, SharerPage::Start | SharerPage::Connecting) {
            for end in &self.end {
                end.set_sensitive(true);
            }
        }
        self.chat.render(&m.chat);
    }
}

/// "Give Help": the person who sees the other screen.
pub(super) struct HelperPages {
    pub(super) root: gtk4::Box,
    stack: gtk4::Stack,
    pub(super) banner: adw::Banner,
    pub(super) create: gtk4::Button,
    code: gtk4::Label,
    pub(super) copy: gtk4::Button,
    countdown: gtk4::Label,
    /// One on the page with the code, one before the other side shares.
    identity: [IdentityRows; 2],
    pub(super) viewer: gtk4::Picture,
    status: gtk4::Label,
    pub(super) request_control: gtk4::Button,
    pub(super) fullscreen: gtk4::Button,
    /// Cancel on the page with the code, then end before and while viewing.
    pub(super) end: [gtk4::Button; 3],
    pub(super) split: adw::OverlaySplitView,
    pub(super) chat: ChatView,
}

impl HelperPages {
    pub(super) fn new() -> Self {
        let stack = stage_stack();
        let banner = notice_banner();
        let identity = [IdentityRows::new(), IdentityRows::new()];

        let start = status_page(
            "system-help-symbolic",
            "Give Help",
            "Create a code and read it to the person you want to help.",
        );
        let create = pill("Create _Code", Some("suggested-action"));
        let content = column();
        content.append(&create);
        content.append(&privacy_hint());
        start.set_child(Some(&clamped(&content)));
        stack.add_named(&start, Some("start"));

        stack.add_named(
            &spinner_page("Creating Code…", "Connecting to a relay."),
            Some("creating"),
        );

        let code_page = adw::StatusPage::builder()
            .title("Share This Code")
            .description("The other person opens Remote and enters it under Get Help.")
            .build();
        // Display text: the one thing to read on this page.
        let code = gtk4::Label::new(None);
        let attributes = gtk4::pango::AttrList::new();
        attributes.insert(gtk4::pango::AttrString::new_family("monospace"));
        attributes.insert(gtk4::pango::AttrInt::new_weight(gtk4::pango::Weight::Bold));
        attributes.insert(gtk4::pango::AttrFloat::new_scale(3.0));
        code.set_attributes(Some(&attributes));
        let countdown = gtk4::Label::builder()
            .css_classes(["dimmed", "numeric"])
            .build();
        let copy = pill("C_opy Code", None);
        let cancel = pill("_Cancel", None);
        let buttons = gtk4::Box::builder()
            .spacing(12)
            .halign(gtk4::Align::Center)
            .build();
        buttons.append(&cancel);
        buttons.append(&copy);
        let content = column();
        content.append(&code);
        content.append(&countdown);
        content.append(&buttons);
        content.append(&identity[0].group);
        code_page.set_child(Some(&clamped(&content)));
        stack.add_named(&code_page, Some("code"));

        let connected = spinner_page(
            "Connected",
            "Read your security code to the other person. If theirs is different, somebody else is connected: end the session.",
        );
        let end_connected = pill("_End Session", Some("destructive-action"));
        let content = column();
        content.append(&identity[1].group);
        content.append(&end_connected);
        connected.set_child(Some(&clamped(&content)));
        stack.add_named(&connected, Some("connected"));

        let viewer = gtk4::Picture::builder()
            .can_shrink(true)
            .hexpand(true)
            .vexpand(true)
            .build();
        viewer.update_property(&[gtk4::accessible::Property::Label("Shared screen")]);
        let chat = ChatView::new();
        let split = adw::OverlaySplitView::builder()
            .content(&viewer)
            .sidebar(&chat.root)
            .sidebar_position(gtk4::PackType::End)
            .show_sidebar(false)
            .build();
        let chat_toggle = gtk4::ToggleButton::builder()
            .icon_name("chat-message-new-symbolic")
            .tooltip_text("Chat")
            .build();
        split
            .bind_property("show-sidebar", &chat_toggle, "active")
            .bidirectional()
            .sync_create()
            .build();
        let fullscreen = icon_button("view-fullscreen-symbolic", "Fullscreen");
        fullscreen.set_action_name(Some("win.fullscreen"));
        let status = gtk4::Label::builder()
            .ellipsize(gtk4::pango::EllipsizeMode::End)
            .css_classes(["heading"])
            .build();
        // May shorten its label, so that the bar fits a phone with any font.
        let request_control = gtk4::Button::builder()
            .use_underline(true)
            .can_shrink(true)
            .build();
        let end_viewing = gtk4::Button::builder()
            .label("_End Session")
            .use_underline(true)
            .css_classes(["destructive-action"])
            .build();
        let bar = gtk4::ActionBar::new();
        bar.pack_start(&chat_toggle);
        bar.pack_start(&fullscreen);
        bar.set_center_widget(Some(&status));
        bar.pack_end(&end_viewing);
        bar.pack_end(&request_control);
        let viewing = adw::ToolbarView::builder().content(&split).build();
        viewing.add_bottom_bar(&bar);
        stack.add_named(&viewing, Some("viewer"));

        Self {
            root: with_banner(&banner, &stack),
            stack,
            banner,
            create,
            code,
            copy,
            countdown,
            identity,
            viewer,
            status,
            request_control,
            fullscreen,
            end: [cancel, end_connected, end_viewing],
            split,
            chat,
        }
    }

    /// Fit the viewer and its controls into a narrow window.
    pub(super) fn add_narrow_setters(&self, narrow: &adw::Breakpoint) {
        narrow.add_setter(&self.split, "collapsed", Some(&true.to_value()));
        narrow.add_setter(&self.status, "visible", Some(&false.to_value()));
    }

    pub(super) fn show_remaining(&self, m: &HelperUiModel) {
        self.countdown.set_text(&if m.expired {
            "Expired".to_owned()
        } else {
            format!("Expires in {}", format_countdown(m.remaining_ms))
        });
    }

    pub(super) fn render(&self, m: &HelperUiModel) {
        let page = m.page();
        self.stack.set_visible_child_name(match page {
            HelperPage::Start => "start",
            HelperPage::Creating => "creating",
            HelperPage::Code => "code",
            HelperPage::Connected => "connected",
            HelperPage::Viewer => "viewer",
        });
        show_notice(&self.banner, m.notice.as_deref());
        self.code
            .set_text(m.pairing_code_display.as_deref().unwrap_or_default());
        self.show_remaining(m);
        if let Some(identity) = &m.identity {
            for rows in &self.identity {
                rows.show(identity);
            }
        }
        // The button tells the state too: a narrow window has no room for the label.
        let (status, control) = if m.can_send_input() {
            ("You Have Control", "In Control")
        } else if m.control_pending {
            ("View Only", "Asking…")
        } else {
            ("View Only", "_Request Control")
        };
        self.status.set_text(status);
        self.request_control.set_label(control);
        self.request_control.set_sensitive(m.can_request_control());
        if matches!(page, HelperPage::Start | HelperPage::Creating) {
            self.viewer.set_paintable(gtk4::gdk::Paintable::NONE);
            self.split.set_show_sidebar(false);
            for end in &self.end {
                end.set_sensitive(true);
            }
        }
        self.chat.render(&m.chat);
    }
}
