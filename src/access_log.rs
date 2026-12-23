use crate::error::RauthyError;
use crate::store;
use rusqlite::{Connection, Row, params};
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const QUEUE_SIZE: usize = 10_000;
const BATCH_SIZE: usize = 1_000;
const MAX_FIELD_CHARS: usize = 500;
const MAX_PATH_CHARS: usize = 1_000;
const PAGE_SIZE: i64 = 100;
const PRUNE_EVERY: Duration = Duration::from_secs(3600);
/// Strangers' requests are logged too, so age alone would let a flood of them fill the disk.
/// ponytail: fixed, make it a setting if a busy site needs more history than this.
const MAX_ROWS: i64 = 2_000_000;
const PRUNE_EVERY_ROWS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    Allowed,
    /// 401 with no credentials sent: every browser's first visit, so not a failed login.
    Prompted,
    Rejected,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Allowed => "allowed",
            Outcome::Prompted => "prompted",
            Outcome::Rejected => "rejected",
        }
    }
}

#[derive(Debug)]
pub struct Entry {
    pub ip: Option<String>,
    pub user: Option<String>,
    pub outcome: Outcome,
    pub auth_type: Option<String>,
    pub host: String,
    pub path: String,
    pub user_agent: String,
}

#[derive(Serialize)]
pub struct LogRow {
    id: i64,
    ts: i64,
    ip: Option<String>,
    user: Option<String>,
    outcome: String,
    auth_type: Option<String>,
    host: String,
    path: String,
    user_agent: String,
}

#[derive(Serialize, Default, Clone, Debug, PartialEq)]
pub struct Counts {
    allowed: i64,
    prompted: i64,
    rejected: i64,
}

#[derive(Serialize)]
struct Bucket {
    ts: i64,
    #[serde(flatten)]
    counts: Counts,
}

#[derive(Serialize)]
struct UserStat {
    user: String,
    requests: i64,
    ips: i64,
    last_seen: i64,
}

#[derive(Serialize)]
struct Tally {
    name: String,
    count: i64,
}

#[derive(Serialize)]
pub struct Stats {
    bucket_seconds: i64,
    totals: Counts,
    unique_ips: i64,
    buckets: Vec<Bucket>,
    users: Vec<UserStat>,
    auth_types: Vec<Tally>,
    hosts: Vec<Tally>,
    rejected_ips: Vec<Tally>,
}

#[derive(Clone)]
pub struct AccessLog {
    queue: SyncSender<(i64, Entry)>,
    /// For queries only. Not the writer's connection, so a slow one can't hold up the queue.
    db: Arc<Mutex<Connection>>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn clip(s: &str) -> String {
    clip_to(s, MAX_FIELD_CHARS)
}

fn clip_to(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn insert(db: &mut Connection, entries: &[(i64, Entry)]) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO access (ts, ip, user, outcome, auth_type, host, path, user_agent)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for (ts, e) in entries {
            stmt.execute(params![
                ts,
                e.ip,
                e.user.as_deref().map(clip),
                e.outcome.as_str(),
                e.auth_type,
                clip(&e.host),
                clip_to(&format!("/{}", e.path), MAX_PATH_CHARS),
                clip(&e.user_agent),
            ])?;
        }
    }
    tx.commit()
}

fn prune(db: &Connection, retention_days: u32, max_rows: i64) -> rusqlite::Result<usize> {
    let cutoff = now() - i64::from(retention_days) * 86_400;
    let expired = db.execute("DELETE FROM access WHERE ts < ?1", [cutoff])?;
    let excess = db.execute(
        "DELETE FROM access WHERE id <= (SELECT max(id) FROM access) - ?1",
        [max_rows],
    )?;
    Ok(expired + excess)
}

impl AccessLog {
    /// Without a path the log lives in memory. With one, [`store::load`] has already created it.
    pub fn open(path: Option<&Path>, retention_days: u32) -> Result<Self, RauthyError> {
        let (writer_db, db) = match path {
            Some(path) => {
                let writer = store::open(path)?;
                // A power cut may lose the last few entries, never corrupt the file. In exchange
                // a busy site isn't an fsync per batch. Credentials don't take this trade.
                writer.execute_batch("PRAGMA synchronous = NORMAL;")?;
                let reader = Arc::new(Mutex::new(store::open(path)?));
                (Arc::new(Mutex::new(writer)), reader)
            }
            None => {
                let db = Connection::open_in_memory()?;
                db.execute_batch(store::SCHEMA)?;
                let db = Arc::new(Mutex::new(db));
                (Arc::clone(&db), db)
            }
        };
        prune(
            &writer_db.lock().unwrap_or_else(PoisonError::into_inner),
            retention_days,
            MAX_ROWS,
        )?;

        let (queue, incoming) = sync_channel::<(i64, Entry)>(QUEUE_SIZE);
        std::thread::spawn(move || {
            let mut last_prune = Instant::now();
            let mut rows_since_prune = 0;
            while let Ok(first) = incoming.recv() {
                let mut batch = vec![first];
                batch.extend(incoming.try_iter().take(BATCH_SIZE - 1));
                let mut db = writer_db.lock().unwrap_or_else(PoisonError::into_inner);
                if let Err(e) = insert(&mut db, &batch) {
                    log::error!("Lost {} access log entries: {}", batch.len(), e);
                }
                rows_since_prune += batch.len();
                if last_prune.elapsed() > PRUNE_EVERY || rows_since_prune >= PRUNE_EVERY_ROWS {
                    last_prune = Instant::now();
                    rows_since_prune = 0;
                    if let Err(e) = prune(&db, retention_days, MAX_ROWS) {
                        log::error!("Could not prune the access log: {}", e);
                    }
                }
            }
        });
        Ok(Self { queue, db })
    }

    /// Never blocks: auth must keep answering even if the disk stalls.
    pub fn record(&self, entry: Entry) {
        if self.queue.try_send((now(), entry)).is_err() {
            log::warn!("Access log queue is full, dropping an entry");
        }
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn last_seen_by_ip(&self) -> Result<HashMap<String, i64>, RauthyError> {
        let db = self.db();
        let mut stmt =
            db.prepare_cached("SELECT ip, max(ts) FROM access WHERE ip NOT NULL GROUP BY ip")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn page(&self, before: i64, outcome: &str, q: &str) -> Result<Vec<LogRow>, RauthyError> {
        let db = self.db();
        let mut stmt = db.prepare_cached(
            "SELECT id, ts, ip, user, outcome, auth_type, host, path, user_agent FROM access
             WHERE id < ?1 AND (?2 = '' OR outcome = ?2)
               AND (?3 = '' OR instr(lower(coalesce(ip, '') || ' ' || coalesce(user, '') || ' '
                                           || host || ' ' || path), lower(?3)))
             ORDER BY id DESC LIMIT ?4",
        )?;
        let rows = stmt.query_map(params![before, outcome, q, PAGE_SIZE], |r| {
            Ok(LogRow {
                id: r.get(0)?,
                ts: r.get(1)?,
                ip: r.get(2)?,
                user: r.get(3)?,
                outcome: r.get(4)?,
                auth_type: r.get(5)?,
                host: r.get(6)?,
                path: r.get(7)?,
                user_agent: r.get(8)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Buckets roll back from now rather than from midnight, so the server needs no timezone.
    pub fn stats(&self, hours: i64) -> Result<Stats, RauthyError> {
        let bucket_seconds = match hours {
            ..=24 => 3_600,
            25..=168 => 6 * 3_600,
            _ => 24 * 3_600,
        };
        let start = now() + 1 - hours * 3_600;
        let mut buckets: Vec<Bucket> = (0..hours * 3_600 / bucket_seconds)
            .map(|i| Bucket {
                ts: start + i * bucket_seconds,
                counts: Counts::default(),
            })
            .collect();

        let db = self.db();
        let mut stmt = db.prepare_cached(
            "SELECT (ts - ?1) / ?2, sum(outcome = 'allowed'), sum(outcome = 'prompted'),
                    sum(outcome = 'rejected')
             FROM access WHERE ts >= ?1 GROUP BY 1",
        )?;
        let counted = stmt.query_map([start, bucket_seconds], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                Counts {
                    allowed: r.get(1)?,
                    prompted: r.get(2)?,
                    rejected: r.get(3)?,
                },
            ))
        })?;
        let mut totals = Counts::default();
        for row in counted {
            let (index, counts) = row?;
            if let Some(bucket) = buckets.get_mut(index as usize) {
                totals.allowed += counts.allowed;
                totals.prompted += counts.prompted;
                totals.rejected += counts.rejected;
                bucket.counts = counts;
            }
        }

        let tally = |sql: &str| -> rusqlite::Result<Vec<Tally>> {
            let name_count = |r: &Row| {
                Ok(Tally {
                    name: r.get(0)?,
                    count: r.get(1)?,
                })
            };
            db.prepare_cached(sql)?
                .query_map([start], name_count)?
                .collect()
        };
        let users = db
            .prepare_cached(
                "SELECT user, count(*), count(DISTINCT ip), max(ts) FROM access
                 WHERE ts >= ?1 AND outcome = 'allowed' AND user NOT NULL
                 GROUP BY user ORDER BY 2 DESC LIMIT 20",
            )?
            .query_map([start], |r| {
                Ok(UserStat {
                    user: r.get(0)?,
                    requests: r.get(1)?,
                    ips: r.get(2)?,
                    last_seen: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;

        Ok(Stats {
            bucket_seconds,
            totals,
            unique_ips: db.query_row(
                "SELECT count(DISTINCT ip) FROM access WHERE ts >= ?1 AND outcome = 'allowed'",
                [start],
                |r| r.get(0),
            )?,
            buckets,
            users,
            auth_types: tally(
                "SELECT auth_type, count(*) FROM access
                 WHERE ts >= ?1 AND outcome = 'allowed' GROUP BY 1 ORDER BY 2 DESC",
            )?,
            hosts: tally(
                "SELECT host, count(*) FROM access
                 WHERE ts >= ?1 AND outcome = 'allowed' GROUP BY 1 ORDER BY 2 DESC LIMIT 8",
            )?,
            rejected_ips: tally(
                "SELECT coalesce(ip, 'unknown'), count(*) FROM access
                 WHERE ts >= ?1 AND outcome = 'rejected' GROUP BY 1 ORDER BY 2 DESC LIMIT 8",
            )?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(outcome: Outcome, user: &str) -> Entry {
        Entry {
            ip: Some("10.0.0.1".to_string()),
            user: Some(user.to_string()),
            outcome,
            auth_type: (outcome == Outcome::Allowed).then(|| "BasicAuth".to_string()),
            host: "app.test".to_string(),
            path: "x".to_string(),
            user_agent: String::new(),
        }
    }

    #[test]
    fn stats_cover_only_the_window_and_prune_drops_old_rows() {
        let log = AccessLog::open(None, 30).unwrap();
        let day = 86_400;
        insert(
            &mut log.db(),
            &[
                (now() - 40 * day, entry(Outcome::Allowed, "old")),
                (now() - 2 * day, entry(Outcome::Allowed, "alice")),
                (now(), entry(Outcome::Allowed, "alice")),
                (now(), entry(Outcome::Rejected, "mallory")),
                (now(), entry(Outcome::Prompted, "nobody")),
            ],
        )
        .unwrap();

        let stats = log.stats(24).unwrap();
        let expected = Counts {
            allowed: 1,
            prompted: 1,
            rejected: 1,
        };
        assert_eq!(stats.totals, expected);
        assert_eq!(stats.buckets.len(), 24);
        assert_eq!(stats.buckets[23].counts, expected);
        assert_eq!(stats.users.len(), 1);
        assert_eq!(log.stats(168).unwrap().users[0].requests, 2);

        assert_eq!(prune(&log.db(), 30, MAX_ROWS).unwrap(), 1);
        assert_eq!(log.page(i64::MAX, "", "ALICE").unwrap().len(), 2);
        assert_eq!(log.page(i64::MAX, "rejected", "").unwrap().len(), 1);

        assert_eq!(prune(&log.db(), 30, 1).unwrap(), 3);
        assert_eq!(log.page(i64::MAX, "prompted", "").unwrap().len(), 1);
    }
}
