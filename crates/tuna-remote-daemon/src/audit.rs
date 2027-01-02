//! Local per-session SQLite audit log storage, chain verification, encrypted chat,
//! 30-day retention auto-pruning, and local-only deletion (issue #9).

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection};
use thiserror::Error;
use tuna_remote_protocol::p2panda_boundary::live::LiveRendezvousNode;
use tuna_remote_protocol::p2panda_boundary::ChatGroupCipher;
use tuna_remote_protocol::{
    compare_peer_logs, encode_canonical_cbor, verify_event_chain, LogComparison, RecordVerifyError,
    SessionEvent, SessionEventPayload, MAX_CHAT_TEXT_BYTES,
};

/// Default retention period for local audit logs (Q5: 30 days).
pub const DEFAULT_RETENTION_DAYS: u64 = 30;
pub const MS_PER_DAY: u64 = 86_400_000;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("cannot open the audit log file: {0}")]
    File(#[from] std::io::Error),

    #[error("audit verification failed: {0}")]
    Verify(#[from] RecordVerifyError),

    #[error("session record sync failed: {0}")]
    Sync(String),

    #[error("chat encryption/decryption failed: {0}")]
    ChatCrypto(String),

    #[error("chat message exceeds {MAX_CHAT_TEXT_BYTES} bytes")]
    ChatTooLong,

    #[error("cbor decode error: {0}")]
    Codec(String),
}

/// Summary metadata for a locally stored session log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSessionSummary {
    pub session_id: String,
    pub created_at_ms: u64,
    pub event_count: usize,
    pub verified: bool,
}

/// SQLite-backed per-session audit store (`$XDG_DATA_HOME/tuna-remote/audit.sqlite3`).
pub struct LocalAuditStore {
    conn: Mutex<Connection>,
}

impl LocalAuditStore {
    /// Open or create the store. Only this user can read it, and sessions older than the
    /// retention period are deleted.
    pub fn open_path(path: &Path) -> Result<Self, AuditError> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // SQLite gives its journal files the permissions of the database.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        drop(file);
        // It does so only when it creates them. One that an earlier run left behind is
        // used again as it is.
        for suffix in ["-wal", "-shm"] {
            let mut journal = path.as_os_str().to_owned();
            journal.push(suffix);
            match std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        let store = Self::init(Connection::open(path)?)?;
        store.prune_now()?;
        Ok(store)
    }

    /// Apply the retention period (Q5). Runs when the store is opened and at the start of
    /// every session, so that it also works for an app that stays open.
    pub fn prune_now(&self) -> Result<usize, AuditError> {
        self.prune_expired(crate::session::now_unix_ms(), DEFAULT_RETENTION_DAYS)
    }

    pub fn open_in_memory() -> Result<Self, AuditError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, AuditError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                created_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                author BLOB NOT NULL,
                seq INTEGER NOT NULL,
                ts INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                cbor_blob BLOB NOT NULL,
                UNIQUE(session_id, author, seq),
                FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
            );
            ",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Append a verified `SessionEvent` to the local store.
    pub fn append_event(&self, event: &SessionEvent) -> Result<(), AuditError> {
        tuna_remote_protocol::verify_single_event(event)?;
        let cbor_blob = encode_canonical_cbor(event)?;
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO sessions (session_id, created_at_ms) VALUES (?1, ?2)",
            params![event.session_id, event.ts as i64],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO events (session_id, author, seq, ts, event_type, cbor_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.session_id,
                event.author.as_slice(),
                event.seq as i64,
                event.ts as i64,
                event.event_type.as_str(),
                cbor_blob
            ],
        )?;
        Ok(())
    }

    /// Append an event that the peer sent. Returns whether it was stored: if the user has
    /// deleted the local copy meanwhile, a late event must not bring it back.
    ///
    /// The caller checks that the event continues the peer's log.
    pub fn append_peer_event(&self, event: &SessionEvent) -> Result<bool, AuditError> {
        tuna_remote_protocol::verify_single_event(event)?;
        let cbor_blob = encode_canonical_cbor(event)?;
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let rows = conn.execute(
            "INSERT OR IGNORE INTO events (session_id, author, seq, ts, event_type, cbor_blob)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6
             WHERE EXISTS (SELECT 1 FROM sessions WHERE session_id = ?1)",
            params![
                event.session_id,
                event.author.as_slice(),
                event.seq as i64,
                event.ts as i64,
                event.event_type.as_str(),
                cbor_blob
            ],
        )?;
        Ok(rows > 0)
    }

    /// Load and cryptographically verify all events for `session_id`.
    pub fn load_verified(&self, session_id: &str) -> Result<Vec<SessionEvent>, AuditError> {
        let blobs: Vec<Vec<u8>> = {
            let conn = self.conn.lock().expect("audit db mutex poisoned");
            let mut stmt =
                conn.prepare("SELECT cbor_blob FROM events WHERE session_id = ?1 ORDER BY id ASC")?;
            let rows = stmt.query_map(params![session_id], |row| row.get::<_, Vec<u8>>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut events = Vec::with_capacity(blobs.len());
        for blob in blobs {
            let ev: SessionEvent = ciborium::de::from_reader(blob.as_slice())
                .map_err(|e| AuditError::Codec(e.to_string()))?;
            events.push(ev);
        }
        verify_event_chain(session_id, &events)?;
        Ok(events)
    }

    /// Sync peer events into local store, verify chain integrity, and report comparison.
    /// Stores nothing if the two copies contradict each other.
    pub fn sync_peer_events(
        &self,
        session_id: &str,
        peer_events: &[SessionEvent],
    ) -> Result<LogComparison, AuditError> {
        verify_event_chain(session_id, peer_events)?;
        let existing = self.load_verified(session_id)?;
        let cmp = compare_peer_logs(session_id, &existing, peer_events)?;
        if matches!(cmp, LogComparison::Diverged { .. }) {
            // Mixing two versions of one log would leave a copy that verifies as neither.
            return Ok(cmp);
        }
        for ev in peer_events {
            self.append_event(ev)?;
        }
        Ok(cmp)
    }

    /// Replicate this session's record with the remote group member over
    /// `p2panda-sync` (via the protocol crate), then verify and store what arrived.
    /// Tampered peer logs are rejected by `verify_event_chain`; nothing is stored.
    pub async fn sync_session_record(
        &self,
        node: &LiveRendezvousNode,
        topic: [u8; 32],
        session_id: &str,
        remote_identity: &[u8; 32],
        timeout: std::time::Duration,
    ) -> Result<LogComparison, AuditError> {
        let local = self.load_verified(session_id)?;
        let peer = node
            .sync_session_record(topic, session_id, &local, remote_identity, timeout)
            .await
            .map_err(|e| AuditError::Sync(e.to_string()))?;
        self.sync_peer_events(session_id, &peer)
    }

    /// List all local sessions with verification status.
    pub fn list_sessions(&self) -> Result<Vec<StoredSessionSummary>, AuditError> {
        let raw_rows: Vec<(String, u64, usize)> = {
            let conn = self.conn.lock().expect("audit db mutex poisoned");
            let mut stmt = conn.prepare(
                "SELECT s.session_id, s.created_at_ms, COUNT(e.id)
                 FROM sessions s
                 LEFT JOIN events e ON e.session_id = s.session_id
                 GROUP BY s.session_id
                 ORDER BY s.created_at_ms DESC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)? as u64,
                    row.get::<_, i64>(2)? as usize,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut out = Vec::with_capacity(raw_rows.len());
        for (session_id, created_at_ms, event_count) in raw_rows {
            let verified = self.load_verified(&session_id).is_ok();
            out.push(StoredSessionSummary {
                session_id,
                created_at_ms,
                event_count,
                verified,
            });
        }
        Ok(out)
    }

    /// Prune local sessions older than `retention_days` (default 30 days, Q5).
    /// Deleting local copies never affects the remote peer's copy.
    pub fn prune_expired(&self, now_ms: u64, retention_days: u64) -> Result<usize, AuditError> {
        let cutoff = now_ms.saturating_sub(retention_days.saturating_mul(MS_PER_DAY));
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let deleted = conn.execute(
            "DELETE FROM sessions WHERE created_at_ms < ?1",
            params![cutoff as i64],
        )?;
        Ok(deleted)
    }

    /// Per-session "Delete local copy" action (Q5). Never touches the peer's copy.
    pub fn delete_local_session(&self, session_id: &str) -> Result<bool, AuditError> {
        let conn = self.conn.lock().expect("audit db mutex poisoned");
        let rows = conn.execute(
            "DELETE FROM sessions WHERE session_id = ?1",
            params![session_id],
        )?;
        Ok(rows > 0)
    }
}

/// Encrypt a bounded UTF-8 chat message for inclusion in a `chat.message` event.
pub fn encrypt_chat_payload(
    cipher: &ChatGroupCipher,
    session_id: &str,
    author: &[u8; 32],
    seq: u64,
    plaintext: &str,
) -> Result<SessionEventPayload, AuditError> {
    if plaintext.len() > MAX_CHAT_TEXT_BYTES {
        return Err(AuditError::ChatTooLong);
    }
    let encrypted = cipher
        .encrypt_chat(session_id, author, seq, plaintext)
        .map_err(|e| AuditError::ChatCrypto(e.to_string()))?;
    Ok(SessionEventPayload::ChatMessage { encrypted })
}

/// Decrypt a `chat.message` event payload using our session HPKE cipher.
pub fn decrypt_chat_event(
    cipher: &ChatGroupCipher,
    event: &SessionEvent,
) -> Result<String, AuditError> {
    let SessionEventPayload::ChatMessage { encrypted } = &event.payload else {
        return Err(AuditError::ChatCrypto("not a chat.message event".into()));
    };
    let text = cipher
        .decrypt_chat(&event.session_id, &event.author, event.seq, encrypted)
        .map_err(|e| AuditError::ChatCrypto(e.to_string()))?;
    if text.len() > MAX_CHAT_TEXT_BYTES {
        return Err(AuditError::ChatTooLong);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tuna_remote_protocol::{SessionIdentityKey, SessionLogBuilder};

    #[test]
    fn sqlite_audit_store_verifies_syncs_prunes_and_deletes_locally() {
        let store = LocalAuditStore::open_in_memory().unwrap();
        let sid_old = "sr-OLD001";
        let sid_new = "sr-NEW001";

        let mut old_log = SessionLogBuilder::new(sid_old.into(), SessionIdentityKey::generate());
        let ev_old = old_log
            .append(
                1_000,
                SessionEventPayload::CodeIssued {
                    session_id: sid_old.into(),
                    expires_at: 601_000,
                },
            )
            .unwrap();
        store.append_event(&ev_old).unwrap();

        let now = 40 * MS_PER_DAY;
        let mut new_log = SessionLogBuilder::new(sid_new.into(), SessionIdentityKey::generate());
        let ev_new = new_log
            .append(
                now,
                SessionEventPayload::CodeIssued {
                    session_id: sid_new.into(),
                    expires_at: now + 600_000,
                },
            )
            .unwrap();
        store.append_event(&ev_new).unwrap();

        // 30-day auto-prune removes sid_old, preserves sid_new
        let pruned = store.prune_expired(now, DEFAULT_RETENTION_DAYS).unwrap();
        assert_eq!(pruned, 1);
        let summaries = store.list_sessions().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].session_id, sid_new);
        assert!(summaries[0].verified);

        // Local delete removes sid_new
        assert!(store.delete_local_session(sid_new).unwrap());
        assert!(store.list_sessions().unwrap().is_empty());
    }

    #[test]
    fn contradicting_peer_copy_is_reported_and_not_mixed_in() {
        let sid = "sr-DIVERGE";
        let key = [7u8; 32];
        let log = |expires_at: u64, more: u32| {
            let mut b = SessionLogBuilder::new(sid.into(), SessionIdentityKey::from_bytes(key));
            let mut out = vec![b
                .append(
                    1_000,
                    SessionEventPayload::CodeIssued {
                        session_id: sid.into(),
                        expires_at,
                    },
                )
                .unwrap()];
            for i in 0..more {
                let payload = SessionEventPayload::ControlRequested {
                    session_id: sid.into(),
                };
                out.push(b.append(2_000 + u64::from(i), payload).unwrap());
            }
            out
        };
        let store = LocalAuditStore::open_in_memory().unwrap();
        store.append_event(&log(5_000, 0)[0]).unwrap();
        let cmp = store.sync_peer_events(sid, &log(6_000, 2)).unwrap();
        assert!(matches!(cmp, LogComparison::Diverged { .. }), "{cmp:?}");
        assert_eq!(store.load_verified(sid).unwrap().len(), 1);
    }

    #[test]
    fn divergence_of_any_author_blocks_storing_peer_events() {
        let sid = "sr-TWOAUTHORS";
        let ctl = || SessionEventPayload::ControlRequested {
            session_id: sid.into(),
        };
        let author_b = |ts| {
            let mut b = SessionLogBuilder::new(sid.into(), SessionIdentityKey::from_bytes([2; 32]));
            b.append(ts, ctl()).unwrap()
        };
        let mut a = SessionLogBuilder::new(sid.into(), SessionIdentityKey::from_bytes([1; 32]));
        let a0 = a.append(1_000, ctl()).unwrap();
        let a1 = a.append(2_000, ctl()).unwrap();
        // Author A: peer is ahead (a1 is new to the store). Author B: seq 0 differs.
        let local = [a0.clone(), author_b(3_000)];
        let peer = [a0, a1, author_b(4_000)];
        for _ in 0..50 {
            let store = LocalAuditStore::open_in_memory().unwrap();
            for ev in &local {
                store.append_event(ev).unwrap();
            }
            let cmp = store.sync_peer_events(sid, &peer).unwrap();
            assert!(matches!(cmp, LogComparison::Diverged { .. }), "{cmp:?}");
            assert_eq!(store.load_verified(sid).unwrap().len(), local.len());
        }
    }

    #[test]
    fn a_late_peer_event_does_not_bring_back_a_deleted_log() {
        let sid = "sr-DELETED";
        let store = LocalAuditStore::open_in_memory().unwrap();
        let log = two_event_log(sid);
        store.append_event(&log[0]).unwrap();
        assert!(store.delete_local_session(sid).unwrap());
        assert!(!store.append_peer_event(&log[1]).unwrap());
        assert!(store.list_sessions().unwrap().is_empty());
    }

    fn two_event_log(sid: &str) -> Vec<SessionEvent> {
        let mut log = SessionLogBuilder::new(sid.into(), SessionIdentityKey::generate());
        let a = log
            .append(
                1_000,
                SessionEventPayload::CodeIssued {
                    session_id: sid.into(),
                    expires_at: 601_000,
                },
            )
            .unwrap();
        let b = log
            .append(
                2_000,
                SessionEventPayload::SessionRevoked {
                    session_id: sid.into(),
                    reason: "sharer".into(),
                },
            )
            .unwrap();
        vec![a, b]
    }

    #[test]
    fn store_rejects_tampered_event_on_append() {
        let store = LocalAuditStore::open_in_memory().unwrap();
        let mut evs = two_event_log("sr-TAMP01");
        evs[0].ts += 1;
        assert!(matches!(
            store.append_event(&evs[0]),
            Err(AuditError::Verify(_))
        ));
        assert!(store.list_sessions().unwrap().is_empty());
    }

    #[test]
    fn store_detects_tampering_of_stored_blob_at_rest() {
        let store = LocalAuditStore::open_in_memory().unwrap();
        let sid = "sr-TAMP02";
        for ev in two_event_log(sid) {
            store.append_event(&ev).unwrap();
        }
        assert_eq!(store.load_verified(sid).unwrap().len(), 2);

        // Delete the first stored event directly in SQLite: the chain must break.
        store
            .conn
            .lock()
            .unwrap()
            .execute("DELETE FROM events WHERE seq = 0", [])
            .unwrap();
        assert!(store.load_verified(sid).is_err());
        let summaries = store.list_sessions().unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(!summaries[0].verified);
    }

    #[test]
    fn sync_between_two_stores_reports_in_sync_and_rejects_tampered_peer_log() {
        let sid = "sr-SYNC01";
        let evs = two_event_log(sid);
        let local = LocalAuditStore::open_in_memory().unwrap();
        let peer = LocalAuditStore::open_in_memory().unwrap();
        for ev in &evs {
            local.append_event(ev).unwrap();
            peer.append_event(ev).unwrap();
        }
        let peer_events = peer.load_verified(sid).unwrap();
        assert_eq!(
            local.sync_peer_events(sid, &peer_events).unwrap(),
            LogComparison::InSync
        );

        let mut forged = peer_events.clone();
        forged[1].ts += 1;
        assert!(matches!(
            local.sync_peer_events(sid, &forged),
            Err(AuditError::Verify(_))
        ));
        // Local copy is untouched by the rejected sync.
        assert_eq!(local.load_verified(sid).unwrap(), evs);
    }

    #[tokio::test]
    async fn record_sync_over_live_node_verifies_and_rejects_tampering() {
        use tuna_remote_protocol::p2panda_boundary::live::{
            BootstrapPeer, LiveNodeConfig, LiveRendezvousNode,
        };
        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..LiveNodeConfig::default()
        };
        let na = LiveRendezvousNode::spawn(cfg.clone()).await.unwrap();
        let peer = BootstrapPeer {
            node_id: na.node_id(),
            addr: na.bound_addrs().await.unwrap()[0].into(),
        };
        let nb = LiveRendezvousNode::spawn(LiveNodeConfig {
            bootstrap: vec![peer],
            ..cfg
        })
        .await
        .unwrap();
        let sid = "sr-SYNC01";
        let mk = |ts| {
            let mut l = SessionLogBuilder::new(sid.into(), SessionIdentityKey::generate());
            l.append(
                ts,
                SessionEventPayload::CodeIssued {
                    session_id: sid.into(),
                    expires_at: ts + 1,
                },
            )
            .unwrap()
        };
        let (ea, eb) = (mk(1), mk(2));
        let (sa, sb) = (
            LocalAuditStore::open_in_memory().unwrap(),
            LocalAuditStore::open_in_memory().unwrap(),
        );
        sa.append_event(&ea).unwrap();
        sb.append_event(&eb).unwrap();
        let (ida, idb) = (na.node_id(), nb.node_id());
        let t = std::time::Duration::from_secs(30);
        let (ra, rb) = tokio::join!(
            sa.sync_session_record(&na, [1; 32], sid, &idb, t),
            sb.sync_session_record(&nb, [1; 32], sid, &ida, t),
        );
        ra.unwrap();
        rb.unwrap();
        assert_eq!(sa.load_verified(sid).unwrap().len(), 2);
        assert_eq!(sb.load_verified(sid).unwrap().len(), 2);

        // A peer log with a tampered event is rejected and not stored.
        let mut bad = eb.clone();
        bad.ts = 99;
        let sc = LocalAuditStore::open_in_memory().unwrap();
        assert!(sc.sync_peer_events(sid, &[bad]).is_err());
        assert!(sc.load_verified(sid).unwrap().is_empty());
    }

    /// A path in a new directory, removed at the end.
    struct TempStore(std::path::PathBuf);
    impl TempStore {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tuna-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn db(&self) -> std::path::PathBuf {
            self.0.join("audit.db")
        }
    }
    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn opening_the_store_returns_error_when_parent_is_not_a_directory() {
        let t = TempStore::new("invalid-parent");
        let parent = t.0.join("not-a-directory");
        std::fs::write(&parent, b"").unwrap();

        let err = match LocalAuditStore::open_path(&parent.join("audit.db")) {
            Err(AuditError::File(err)) => err,
            Err(err) => panic!("unexpected error: {err}"),
            Ok(_) => panic!("opening the store unexpectedly succeeded"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn only_the_user_can_read_the_store_even_if_it_existed_with_open_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let t = TempStore::new("perm");
        let event = two_event_log("sr-PERM").remove(0);
        {
            // As after a crash: a copy of the files of a store that is still open.
            let open = TempStore::new("perm-open");
            let store = LocalAuditStore::open_path(&open.db()).unwrap();
            store.append_event(&event).unwrap();
            for f in std::fs::read_dir(&open.0).unwrap() {
                let f = f.unwrap();
                let copy = t.0.join(f.file_name());
                std::fs::copy(f.path(), &copy).unwrap();
                std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        let store = LocalAuditStore::open_path(&t.db()).unwrap();
        store.append_event(&event).unwrap();
        let mut files = 0;
        for f in std::fs::read_dir(&t.0).unwrap() {
            let f = f.unwrap();
            let mode = f.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{:?}", f.file_name());
            files += 1;
        }
        assert!(files > 1, "the journal must be covered too");
    }

    #[test]
    fn opening_the_store_deletes_sessions_past_the_retention_period() {
        let t = TempStore::new("prune");
        let now = crate::session::now_unix_ms();
        let event_at = |sid: &str, ts: u64| {
            SessionLogBuilder::new(sid.into(), SessionIdentityKey::generate())
                .append(
                    ts,
                    SessionEventPayload::CodeIssued {
                        session_id: sid.into(),
                        expires_at: ts + 600_000,
                    },
                )
                .unwrap()
        };
        let store = LocalAuditStore::open_path(&t.db()).unwrap();
        store
            .append_event(&event_at("sr-31DAYS", now - 31 * MS_PER_DAY))
            .unwrap();
        store
            .append_event(&event_at("sr-29DAYS", now - 29 * MS_PER_DAY))
            .unwrap();
        drop(store);
        let left = LocalAuditStore::open_path(&t.db())
            .unwrap()
            .list_sessions()
            .unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].session_id, "sr-29DAYS");
    }
}
