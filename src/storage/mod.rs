use crate::model::Event;
use anyhow::Result;
use rusqlite::{params, Connection};
use std::path::Path;

pub fn save_events(path: &Path, events: &[Event]) -> Result<()> {
    let mut conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, timestamp TEXT, source TEXT NOT NULL, severity TEXT NOT NULL, host TEXT, process TEXT, message TEXT NOT NULL, raw TEXT NOT NULL, format TEXT NOT NULL);")?;
    let tx = conn.transaction()?;
    {
        let mut stmt =
            tx.prepare("INSERT OR IGNORE INTO events VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)")?;
        for e in events {
            stmt.execute(params![
                e.id,
                e.timestamp.map(|t| t.to_rfc3339()),
                e.source,
                format!("{:?}", e.severity),
                e.host,
                e.process,
                e.message,
                e.raw,
                e.format
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}
