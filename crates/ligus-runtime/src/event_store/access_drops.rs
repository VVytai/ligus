//! Access grants this device's person dropped on this device (agent access
//! requests): a host's person may stop applying any grant on their own
//! machine without writing anything. Device-local, drop-only: a dropped
//! grant never applies here again.

use std::collections::BTreeSet;

use rusqlite::Connection;
use uuid::Uuid;

use super::{EventStore, Result};

pub(super) fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS access_grant_drops (
            workspace_id TEXT NOT NULL,
            ask_id       TEXT NOT NULL,
            dropped_ms   INTEGER NOT NULL,
            PRIMARY KEY (workspace_id, ask_id)
        );
        "#,
    )
}

impl EventStore {
    /// The access grants dropped on this device in `workspace_id`.
    pub fn dropped_access_grants(&self, workspace_id: Uuid) -> Result<BTreeSet<Uuid>> {
        let mut st = self.conn.prepare("SELECT ask_id FROM access_grant_drops WHERE workspace_id = ?1")?;
        let rows = st.query_map([workspace_id.to_string()], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|s| Uuid::parse_str(&s).ok()).collect())
    }

    /// Drop an access grant on this device (for good).
    pub fn drop_access_grant(&self, workspace_id: Uuid, ask_id: Uuid) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO access_grant_drops (workspace_id, ask_id, dropped_ms) VALUES (?1, ?2, ?3)",
            rusqlite::params![workspace_id.to_string(), ask_id.to_string(), ligus_core::flow::now_ms()],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_stay_per_workspace() {
        let store = EventStore::open_in_memory().unwrap();
        let (a, b, g) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        store.drop_access_grant(a, g).unwrap();
        store.drop_access_grant(a, g).unwrap();
        assert_eq!(store.dropped_access_grants(a).unwrap(), BTreeSet::from([g]));
        assert!(store.dropped_access_grants(b).unwrap().is_empty());
    }
}
