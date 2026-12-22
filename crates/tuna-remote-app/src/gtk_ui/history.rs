//! "History": the signed logs of past sessions that are kept on this device.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use tuna_remote_daemon::audit::{LocalAuditStore, DEFAULT_RETENTION_DAYS};

use crate::bridge::delete_local_copy;
use crate::controller::history_subtitle;

pub(super) struct HistoryPage {
    pub(super) root: gtk4::Stack,
    group: adw::PreferencesGroup,
    /// Each session with its delete button.
    pub(super) rows: RefCell<Vec<(adw::ActionRow, gtk4::Button)>>,
    /// What the user did in the sessions of each store.
    stores: RefCell<Vec<(&'static str, Arc<LocalAuditStore>)>>,
}

impl HistoryPage {
    pub(super) fn new() -> Rc<Self> {
        let empty = adw::StatusPage::builder()
            .icon_name("document-open-recent-symbolic")
            .title("No Sessions")
            .description(format!(
                "A signed log of each session stays on this device for {DEFAULT_RETENTION_DAYS} days."
            ))
            .build();
        let group = adw::PreferencesGroup::builder()
            .title("Sessions")
            .description(format!(
                "Signed logs, kept on this device for {DEFAULT_RETENTION_DAYS} days. The other person has a copy."
            ))
            .build();
        let list = adw::PreferencesPage::new();
        list.add(&group);
        let root = gtk4::Stack::new();
        root.add_named(&empty, Some("empty"));
        root.add_named(&list, Some("list"));
        Rc::new(Self {
            root,
            group,
            rows: RefCell::new(Vec::new()),
            stores: RefCell::new(Vec::new()),
        })
    }

    pub(super) fn set_stores(self: &Rc<Self>, stores: Vec<(&'static str, Arc<LocalAuditStore>)>) {
        self.stores.replace(stores);
        self.refresh();
    }

    pub(super) fn refresh(self: &Rc<Self>) {
        for (row, _) in self.rows.take() {
            self.group.remove(&row);
        }
        let mut sessions: Vec<_> = self
            .stores
            .borrow()
            .iter()
            .filter_map(|(role, store)| Some((*role, store.clone(), store.list_sessions().ok()?)))
            .flat_map(|(role, store, found)| {
                found.into_iter().map(move |s| (role, store.clone(), s))
            })
            .collect();
        sessions.sort_by_key(|(_, _, s)| std::cmp::Reverse(s.created_at_ms));
        for (role, store, session) in sessions {
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(date(session.created_at_ms))
                .subtitle(history_subtitle(role, &session))
                .build();
            if !session.verified {
                let warning = gtk4::Image::builder()
                    .icon_name("dialog-warning-symbolic")
                    .tooltip_text("This log was changed or is damaged")
                    .css_classes(["error"])
                    .build();
                row.add_prefix(&warning);
            }
            let delete = gtk4::Button::builder()
                .icon_name("user-trash-symbolic")
                .tooltip_text("Delete Log")
                .valign(gtk4::Align::Center)
                .css_classes(["flat"])
                .build();
            delete.connect_clicked({
                let page = Rc::downgrade(self);
                let row = row.clone();
                move |button| {
                    if let Some(page) = page.upgrade() {
                        page.ask_to_delete(button, &row, &store, &session.session_id);
                    }
                }
            });
            row.add_suffix(&delete);
            self.group.add(&row);
            self.rows.borrow_mut().push((row, delete));
        }
        let page = if self.rows.borrow().is_empty() {
            "empty"
        } else {
            "list"
        };
        self.root.set_visible_child_name(page);
    }

    fn ask_to_delete(
        self: &Rc<Self>,
        button: &gtk4::Button,
        row: &adw::ActionRow,
        store: &Arc<LocalAuditStore>,
        session_id: &str,
    ) {
        let dialog = adw::AlertDialog::new(
            Some("Delete Log?"),
            Some("This deletes the copy on this device for good. The other person keeps theirs."),
        );
        dialog.add_responses(&[("cancel", "_Cancel"), ("delete", "_Delete")]);
        dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.connect_response(Some("delete"), {
            let page = Rc::downgrade(self);
            let (row, store) = (row.clone(), store.clone());
            let session_id = session_id.to_owned();
            move |_, _| match (delete_local_copy(&store, &session_id), page.upgrade()) {
                (Ok(_), Some(page)) => page.refresh(),
                (Err(e), _) => row.set_subtitle(&format!("Could not delete the log: {e}")),
                (Ok(_), None) => {}
            }
        });
        dialog.present(Some(button));
    }
}

/// The local date and time of a session.
fn date(unix_ms: u64) -> String {
    i64::try_from(unix_ms / 1000)
        .ok()
        .and_then(|s| gtk4::glib::DateTime::from_unix_local(s).ok())
        .and_then(|d| d.format("%-d %B %Y, %H:%M").ok())
        .map_or_else(|| "Unknown date".to_owned(), Into::into)
}
