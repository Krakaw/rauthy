//! The SQLite file that holds everything rauthy keeps: credentials, the allow list, commands and
//! the access log.

use crate::config::auth_options::AuthOptions;
use crate::config::command::UserCommand;
use crate::error::RauthyError;
use rusqlite::{Connection, TransactionBehavior, params};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

const SCHEMA_VERSION: i64 = 1;

pub const SCHEMA: &str = "
    CREATE TABLE passwords (credential TEXT PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE tokens (token TEXT PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE commands (
        id INTEGER PRIMARY KEY, username TEXT NOT NULL, name TEXT, path TEXT, command TEXT NOT NULL
    );
    -- A null granted is an address of unknown age, which never expires.
    CREATE TABLE ips (ip TEXT PRIMARY KEY, granted INTEGER);
    CREATE TABLE ip_users (
        ip TEXT NOT NULL REFERENCES ips (ip) ON DELETE CASCADE,
        username TEXT NOT NULL,
        PRIMARY KEY (ip, username)
    );
    CREATE TABLE access (
        id INTEGER PRIMARY KEY,
        ts INTEGER NOT NULL,
        ip TEXT,
        user TEXT,
        outcome TEXT NOT NULL,
        auth_type TEXT,
        host TEXT NOT NULL,
        path TEXT NOT NULL,
        user_agent TEXT NOT NULL
    );
    CREATE INDEX access_ts ON access (ts);
    CREATE INDEX access_ip ON access (ip, ts);";

/// Opens the database, creating it readable by its owner only: it holds every token verbatim and
/// every password in a form that decodes back to the password. SQLite gives its -wal and -shm
/// files the same mode.
pub fn open(path: &Path) -> Result<Connection, RauthyError> {
    let context = |e: &dyn std::fmt::Display| {
        RauthyError::Database(format!("Could not open {}: {}", path.display(), e))
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .and_then(|file| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
            .map_err(|e| context(&e))?;
    }
    let db = Connection::open(path).map_err(|e| context(&e))?;
    db.busy_timeout(Duration::from_secs(5))?;
    // WAL, so that reading the access log never blocks a login from being recorded.
    db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
        .map_err(|e| context(&e))?;
    Ok(db)
}

/// Reads the auth state, creating the database first if there isn't one.
///
/// `import` supplies the contents of a json auth file from before there was a database. It is
/// called only when the schema is created and shares its transaction, so an import happens exactly
/// once, and one that fails leaves nothing behind to stop the next start from trying again.
pub fn load(
    path: &Path,
    import: impl FnOnce() -> Result<Option<AuthOptions>, RauthyError>,
) -> Result<AuthOptions, RauthyError> {
    let mut db = open(path)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? {
        0 => {
            tx.execute_batch(SCHEMA)?;
            if let Some(options) = import()? {
                insert(&tx, &options)?;
            }
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        SCHEMA_VERSION => {}
        newer => {
            return Err(RauthyError::Database(format!(
                "{} is schema version {}, and this rauthy only knows version {}",
                path.display(),
                newer,
                SCHEMA_VERSION
            )));
        }
    }
    let options = read(&tx)?;
    tx.commit()?;
    Ok(options)
}

/// Replaces the stored auth state.
// ponytail: rewrites every auth row per change, which is a few ms for thousands of rows. Write
// single rows per Mutation if an allow list ever gets big enough to notice.
pub fn save(path: &Path, options: &AuthOptions) -> Result<(), RauthyError> {
    let mut db = open(path)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "DELETE FROM passwords; DELETE FROM tokens; DELETE FROM commands;
         DELETE FROM ip_users; DELETE FROM ips;",
    )?;
    insert(&tx, options)?;
    tx.commit()?;
    Ok(())
}

fn insert(db: &Connection, options: &AuthOptions) -> Result<(), RauthyError> {
    let mut password = db.prepare("INSERT INTO passwords VALUES (?1, ?2)")?;
    for (credential, user) in &options.passwords {
        password.execute(params![credential, user.to_string()])?;
    }
    let mut token = db.prepare("INSERT INTO tokens VALUES (?1, ?2)")?;
    for (value, user) in &options.tokens {
        token.execute(params![value, user.to_string()])?;
    }
    let mut command =
        db.prepare("INSERT INTO commands (username, name, path, command) VALUES (?1, ?2, ?3, ?4)")?;
    for (user, commands) in &options.commands {
        for c in commands {
            command.execute(params![user.to_string(), c.name, c.path, c.command])?;
        }
    }
    let mut ip_row = db.prepare("INSERT INTO ips VALUES (?1, ?2)")?;
    // A json file written by hand can list a user twice for one address.
    let mut ip_user = db.prepare("INSERT OR IGNORE INTO ip_users VALUES (?1, ?2)")?;
    for (ip, users) in &options.ips {
        let granted = options.ip_granted.get(ip).map(|g| *g as i64);
        ip_row.execute(params![ip.to_string(), granted])?;
        for user in users {
            ip_user.execute(params![ip.to_string(), user.to_string()])?;
        }
    }
    Ok(())
}

fn read(db: &Connection) -> Result<AuthOptions, RauthyError> {
    let mut options = AuthOptions::default();
    let mut stmt = db.prepare("SELECT credential, username FROM passwords")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        options
            .passwords
            .insert(r.get(0)?, r.get::<_, String>(1)?.into());
    }
    let mut stmt = db.prepare("SELECT token, username FROM tokens")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        options
            .tokens
            .insert(r.get(0)?, r.get::<_, String>(1)?.into());
    }
    let mut stmt = db.prepare("SELECT username, name, path, command FROM commands ORDER BY id")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        options
            .commands
            .entry(r.get::<_, String>(0)?.into())
            .or_default()
            .push(UserCommand {
                name: r.get(1)?,
                path: r.get(2)?,
                command: r.get(3)?,
            });
    }
    let mut stmt = db.prepare(
        "SELECT ips.ip, granted, username FROM ips LEFT JOIN ip_users USING (ip)
         ORDER BY ip_users.rowid",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let raw: String = r.get(0)?;
        let ip: IpAddr = raw
            .parse()
            .map_err(|_| RauthyError::Database(format!("{raw:?} in ips is not an ip address")))?;
        let users = options.ips.entry(ip).or_default();
        if let Some(user) = r.get::<_, Option<String>>(2)? {
            users.push(user.into());
        }
        if let Some(granted) = r.get::<_, Option<i64>>(1)? {
            options.ip_granted.insert(ip, granted as u64);
        }
    }
    Ok(options)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A directory of its own, removed when the test is done with it.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("rauthy-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Written by the last rauthy to use json: `10.0.0.2` predates grant times.
    const LEGACY: &str = r#"{
        "ips": {"10.0.0.1": ["bob", "alice"], "10.0.0.2": ["alice"], "::1": []},
        "passwords": {"YWxpY2U6cHc=": "alice"},
        "commands": {"alice": [
            {"name": "b", "path": "/srv", "command": "first"},
            {"name": null, "path": null, "command": "second"}
        ]},
        "tokens": {"s3cret": "bob"},
        "ip_granted": {"10.0.0.1": 1700000000}
    }"#;

    fn as_json(options: &AuthOptions) -> serde_json::Value {
        serde_json::to_value(options).unwrap()
    }

    #[test]
    fn a_json_auth_file_is_imported_whole_and_only_once() {
        let dir = TempDir::new("import");
        let path = dir.0.join("rauthy.db");
        let legacy = AuthOptions::from_json(LEGACY).unwrap();

        let failed = load(&path, || Err(RauthyError::Config("bad json".to_string())));
        assert!(failed.is_err());

        let imported = load(&path, || Ok(Some(legacy.clone()))).unwrap();
        assert_eq!(as_json(&imported), as_json(&legacy), "after a failed try");

        let mut changed = imported;
        changed.clear_tokens();
        save(&path, &changed).unwrap();
        let reread = load(&path, || panic!("imported a second time")).unwrap();
        assert_eq!(as_json(&reread), as_json(&changed));
    }

    #[cfg(unix)]
    #[test]
    fn nobody_else_can_read_the_database() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("mode");
        let path = dir.0.join("rauthy.db");
        load(&path, || Ok(None)).unwrap();
        let _held_open = open(&path).unwrap();
        save(&path, &AuthOptions::default()).unwrap();

        let modes: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|e| {
                (
                    e.file_name(),
                    e.metadata().unwrap().permissions().mode() & 0o777,
                )
            })
            .collect();
        assert_eq!(modes.len(), 3, "the database, -wal and -shm: {modes:?}");
        assert!(modes.iter().all(|(_, mode)| *mode == 0o600), "{modes:?}");
    }

    #[test]
    fn a_database_from_a_newer_rauthy_is_left_alone() {
        let dir = TempDir::new("newer");
        let path = dir.0.join("rauthy.db");
        open(&path)
            .unwrap()
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        assert!(load(&path, || Ok(None)).is_err());
    }
}
