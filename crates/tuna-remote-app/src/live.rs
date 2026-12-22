//! Live mode: real portals, p2panda rendezvous, relays, on-disk audit stores.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::P2pandaNetRendezvous;
use tuna_remote_daemon::portal::AshpdPortalBackend;
use tuna_remote_daemon::transport::RelayPolicy;
use tuna_remote_daemon::{BootstrapPeer, LiveNodeConfig};
use tuna_remote_protocol::Argon2Params;

use crate::bridge::BridgeDeps;

pub type LiveDeps = BridgeDeps<AshpdPortalBackend, P2pandaNetRendezvous>;

/// What the helper and the sharer side need, in that order. `dir` holds the session logs.
///
/// This contacts nobody, and neither do the bridges until the user issues or enters a code.
pub fn live_deps(
    bootstrap: Vec<BootstrapPeer>,
    relays: Vec<String>,
    dir: &Path,
) -> Result<(LiveDeps, LiveDeps), String> {
    let config = LiveNodeConfig {
        bootstrap,
        relays: relays.clone(),
        ..LiveNodeConfig::default()
    };
    let rendezvous = Arc::new(P2pandaNetRendezvous::on_demand(
        config,
        Duration::from_secs(20),
    ));
    let deps = |file: &str| {
        let store = LocalAuditStore::open_path(&dir.join(file))
            .map_err(|e| format!("audit store {file}: {e}"))?;
        Ok::<_, String>(BridgeDeps {
            portal: Arc::new(AshpdPortalBackend::new()),
            store: Arc::new(store),
            rendezvous: rendezvous.clone(),
            kdf: Argon2Params::default(),
            relay: RelayPolicy::Custom(relays.clone()),
            addr_hint: None,
        })
    };
    Ok((deps("audit-helper.db")?, deps("audit-sharer.db")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_stores_are_separate_files_on_disk() {
        let dir = std::env::temp_dir().join(format!("tuna-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(live_deps(vec![], vec![], &dir).is_ok());
        assert!(dir.join("audit-helper.db").exists());
        assert!(dir.join("audit-sharer.db").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unwritable_store_dir_is_an_error_not_a_panic() {
        let missing = Path::new("/nonexistent-tuna-dir/x");
        assert!(live_deps(vec![], vec![], missing).is_err());
    }
}
