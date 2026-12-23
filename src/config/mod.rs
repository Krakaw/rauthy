pub mod auth_options;
pub mod command;
pub mod mutation;
pub mod trusted_proxies;

use crate::config::auth_options::AuthOptions;
use crate::config::mutation::Mutation;
use crate::config::trusted_proxies::TrustedProxies;
use crate::error::RauthyError;
use crate::store;
use hyper::header::HeaderValue;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MIN_ADMIN_PASSWORD_LEN: usize = 12;

#[derive(Clone, Debug)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    pub password: String,
    pub log_retention_days: u32,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub message: String,
    /// Where everything is kept. `None` keeps nothing past the life of the process.
    pub db_file: Option<PathBuf>,
    /// The json file rauthy used before the database, imported when the database is created.
    pub legacy_auth_file: Option<PathBuf>,
    pub auth_options: AuthOptions,
    /// Shared secret required by the admin endpoints. Without one they answer only clients on
    /// the loopback interface.
    pub admin_token: Option<String>,
    pub include_user_header: bool,
    pub ignore_ip: bool,
    /// Whose `X-Forwarded-For` rauthy reads. Nobody else's claim about their own address counts.
    pub trusted_proxies: TrustedProxies,
    /// How long an allow list entry lasts. `None` - the default - is for ever.
    pub ip_ttl: Option<Duration>,
    /// The admin UI and access log, off unless ADMIN_LISTEN is set.
    pub admin: Option<AdminConfig>,
}

impl Config {
    /// Settings only, without opening the database.
    ///
    /// Separate from [`Config::load`] because the cli needs LISTEN and ADMIN_TOKEN to reach a
    /// running server, and nothing from disk: when the server is up it owns the database, and a cli
    /// that refused to run because that was unreadable would be refusing to use the one
    /// process still holding good state.
    pub async fn from_env() -> Result<Self, RauthyError> {
        dotenvy::dotenv().ok();
        let listen_raw = dotenvy::var("LISTEN").unwrap_or("127.0.0.1:3031".to_string());
        let listen: SocketAddr = listen_raw.parse().map_err(|e| {
            RauthyError::Config(format!("Invalid LISTEN address {:?}: {}", listen_raw, e))
        })?;
        let message = dotenvy::var("BASIC_AUTH_MESSAGE").unwrap_or("Rauthy says no!".to_string());
        // The message is quoted into the WWW-Authenticate header of every 401, so a value a
        // header cannot carry is refused here. Failing to start is something the operator sees;
        // the alternative is a header quietly missing from every unauthenticated response.
        if HeaderValue::from_str(&message).is_err() {
            return Err(RauthyError::Config(format!(
                "BASIC_AUTH_MESSAGE {:?} cannot be sent as a header - no control characters",
                message
            )));
        }
        let path = |name| {
            let value = dotenvy::var(name).ok().filter(|v| !v.trim().is_empty());
            value.map(PathBuf::from)
        };
        let legacy_auth_file = path("AUTH_FILE");
        // Beside the json file when only that is configured, so an upgrade keeps persisting
        // without anyone having to change its settings first.
        let db_file = path("DB_FILE").or_else(|| {
            let legacy = legacy_auth_file.as_ref()?;
            Some(legacy.with_file_name("rauthy.db"))
        });
        // An empty value is treated as unset, so that ADMIN_TOKEN= cannot become an empty secret
        // that any client can present.
        let admin_token = dotenvy::var("ADMIN_TOKEN").ok().filter(|t| !t.is_empty());
        let include_user_header = flag("INCLUDE_USER_HEADER")?;
        let ignore_ip = flag("IGNORE_IP")?;
        // Loopback by default: a reverse proxy on the same host is the deployment the readme
        // describes, and it is the only one where believing a forwarding header is not simply
        // taking the word of whoever sent the request.
        let trusted_proxies = match dotenvy::var("TRUSTED_PROXIES") {
            Ok(raw) => TrustedProxies::parse(&raw)?,
            Err(_) => {
                // Worth saying out loud, because getting this wrong is quiet. Anything in front
                // of rauthy that is not on loopback - a proxy on another host, docker's nat -
                // makes every request arrive from one address, and the first successful auth
                // puts that one address on the allow list.
                if !listen.ip().is_loopback() {
                    log::warn!(
                        "TRUSTED_PROXIES is not set, so only a proxy on loopback has its \
                         X-Forwarded-For read; every other request is judged by the address it \
                         arrives from. If a proxy or a nat sits in front of {}, name it in \
                         TRUSTED_PROXIES - otherwise its clients all share one address, and the \
                         first of them to authenticate allow lists the rest.",
                        listen
                    );
                }
                TrustedProxies::loopback()
            }
        };

        // Unset means for ever, which is what rauthy has always done: an allow list entry that
        // started expiring because somebody upgraded would lock people out of the thing being
        // guarded, without anyone having asked for it. .env.sample suggests a value to set.
        let ip_ttl = match dotenvy::var("IP_TTL") {
            Ok(raw) if !raw.trim().is_empty() => Some(parse_duration(&raw).ok_or_else(|| {
                RauthyError::Config(format!(
                    "IP_TTL {:?} is not a duration - write it as 30d, 12h, 90m, 45s, or a number \
                     of seconds. Leave it unset for entries that never expire.",
                    raw
                ))
            })?),
            _ => None,
        };
        match ip_ttl {
            Some(ttl) => log::info!("Allow list entries expire {:?} after they are granted", ttl),
            None => log::debug!("IP_TTL is not set, so allow list entries never expire"),
        }

        Ok(Config {
            listen,
            message,
            db_file,
            legacy_auth_file,
            auth_options: AuthOptions::default(),
            admin_token,
            include_user_header,
            ignore_ip,
            trusted_proxies,
            ip_ttl,
            admin: admin_from_env()?,
        })
    }

    /// Reads the database into memory, creating it and importing a json auth file if need be.
    ///
    /// Any failure is fatal rather than an empty start: the reader is the only writer, so carrying
    /// on blank would overwrite every credential on the first change.
    pub async fn load(&mut self) -> Result<(), RauthyError> {
        let Some(path) = self.db_file.clone() else {
            log::warn!("Neither DB_FILE nor AUTH_FILE is set, so nothing outlives this process");
            return Ok(());
        };
        let legacy = self.legacy_auth_file.clone();
        self.auth_options =
            blocking(move || store::load(&path, || import(&path, legacy.as_deref()))).await?;
        Ok(())
    }

    /// Re-reads the database, for edits made to it by hand.
    ///
    /// Leaves the current options untouched unless that succeeds, and refuses when the database is
    /// gone: loading would create an empty one and forget every credential.
    pub async fn reload(&mut self) -> Result<(), RauthyError> {
        match &self.db_file {
            None => Err(RauthyError::Config(
                "No DB_FILE configured, nothing to reload".to_string(),
            )),
            Some(path) if !path.exists() => Err(RauthyError::Config(format!(
                "{} does not exist",
                path.display()
            ))),
            Some(_) => self.load().await,
        }
    }

    /// Applies `mutations` and persists the result. The single place an edit is made, whether it
    /// arrived over HTTP or from the cli with no server running.
    ///
    /// All or nothing: an edit that could not be stored is undone, so nothing is live now that
    /// would be gone after a restart.
    pub async fn apply(
        &mut self,
        mutations: impl IntoIterator<Item = Mutation>,
    ) -> Result<(), RauthyError> {
        let previous = self.auth_options.clone();
        for mutation in mutations {
            mutation.apply(&mut self.auth_options);
        }
        let written = self.write().await;
        if written.is_err() {
            self.auth_options = previous;
        }
        written
    }

    pub async fn write(&self) -> Result<(), RauthyError> {
        let Some(path) = self.db_file.clone() else {
            log::trace!("No database configured");
            return Ok(());
        };
        let options = self.auth_options.clone();
        blocking(move || store::save(&path, &options)).await
    }
}

/// Runs database work off the async runtime's threads.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, RauthyError> + Send + 'static,
) -> Result<T, RauthyError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| RauthyError::Database(e.to_string()))?
}

fn admin_from_env() -> Result<Option<AdminConfig>, RauthyError> {
    let set = |name| dotenvy::var(name).ok().filter(|v| !v.trim().is_empty());
    let Some(raw) = set("ADMIN_LISTEN") else {
        return Ok(None);
    };
    let listen = raw
        .parse()
        .map_err(|e| RauthyError::Config(format!("Invalid ADMIN_LISTEN address {raw:?}: {e}")))?;
    let password = set("ADMIN_PASSWORD").unwrap_or_default();
    if password.len() < MIN_ADMIN_PASSWORD_LEN {
        return Err(RauthyError::Config(format!(
            "ADMIN_LISTEN is set, so ADMIN_PASSWORD must be at least {MIN_ADMIN_PASSWORD_LEN} \
             characters"
        )));
    }
    let log_retention_days = match set("LOG_RETENTION_DAYS") {
        None => 30,
        Some(raw) => raw.trim().parse().ok().filter(|d| *d > 0).ok_or_else(|| {
            RauthyError::Config(format!(
                "LOG_RETENTION_DAYS must be a whole number of days, 1 or more, not {raw:?}"
            ))
        })?,
    };
    Ok(Some(AdminConfig {
        listen,
        password,
        log_retention_days,
    }))
}

/// A duration written the way a person writes one: `30d`, `12h`, `90m`, `45s`, or a bare number
/// of seconds. `None` when it is not one, or when it is zero - zero would mean an allow list
/// entry that expires before it can be used, and the way to ask for no allow list is IGNORE_IP.
fn parse_duration(raw: &str) -> Option<Duration> {
    let raw = raw.trim();
    let (value, unit) = match raw.chars().last()? {
        's' => (&raw[..raw.len() - 1], 1),
        'm' => (&raw[..raw.len() - 1], 60),
        'h' => (&raw[..raw.len() - 1], 60 * 60),
        'd' => (&raw[..raw.len() - 1], 60 * 60 * 24),
        _ => (raw, 1),
    };
    let seconds = value.trim().parse::<u64>().ok()?.checked_mul(unit)?;
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

/// A boolean setting, false when unset.
///
/// Anything that is not `true` or `false` is an error rather than a false. `IGNORE_IP=TRUE` and
/// `IGNORE_IP=1` both used to read as "off", which for a setting whose whole job is to turn off
/// an authorization rule is a misconfiguration that says nothing and does the opposite.
fn flag(name: &str) -> Result<bool, RauthyError> {
    match dotenvy::var(name) {
        Err(_) => Ok(false),
        Ok(raw) => raw.trim().parse().map_err(|_| {
            RauthyError::Config(format!("{} must be true or false, not {:?}", name, raw))
        }),
    }
}

/// Says so when the file still carries domain bypasses, which rauthy no longer honours.
///
/// Unknown fields are ignored by serde and never imported, so without this the removal is silent - and it is a removal of an authorization rule. Nobody is let in who was
/// not before, but somebody who was getting through on a matching Host header now has to present
/// a credential, and the operator should hear that from rauthy rather than from a user.
fn warn_about_domains(path: &Path, contents: &str) {
    let count = serde_json::from_str::<serde_json::Value>(contents)
        .ok()
        .and_then(|json| json.get("domains")?.as_array().map(Vec::len))
        .unwrap_or(0);
    if count > 0 {
        log::warn!(
            "{} lists {} domain bypass regex(es), which were not imported. Domain matching has been removed - it \
             tested the Host header, which the client writes, so anyone could claim any domain. \
             Those hosts now need a real credential.",
            path.display(),
            count
        );
    }
}

/// The contents of a json auth file, for a database that is just being created.
fn import(db_file: &Path, legacy: Option<&Path>) -> Result<Option<AuthOptions>, RauthyError> {
    let Some(path) = legacy else {
        return Ok(None);
    };
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(RauthyError::Config(format!(
                "Error reading {}: {}",
                path.display(),
                e
            )));
        }
    };
    let options = AuthOptions::from_json(&contents)
        .map_err(|e| RauthyError::Config(format!("{} is not valid json: {}", path.display(), e)))?;
    warn_about_domains(path, &contents);
    log::warn!(
        "Imported {} into {}. The json file is no longer read or written. It still holds working \
         credentials, so delete it once you are happy with the upgrade.",
        path.display(),
        db_file.display()
    );
    Ok(Some(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duration_is_read_the_way_it_is_written() {
        let secs = |raw: &str| parse_duration(raw).map(|d| d.as_secs());

        assert_eq!(secs("45s"), Some(45));
        assert_eq!(secs("90m"), Some(5_400));
        assert_eq!(secs("12h"), Some(43_200));
        assert_eq!(secs("30d"), Some(2_592_000));
        assert_eq!(secs(" 3600 "), Some(3_600), "a bare number is seconds");

        assert_eq!(secs("0"), None, "an entry that expires before it is used");
        assert_eq!(secs("0d"), None);
        assert_eq!(secs("forever"), None);
        assert_eq!(secs("30 days"), None);
        assert_eq!(secs("-1"), None);
        assert_eq!(secs(""), None);
        assert_eq!(secs("d"), None);
    }
}
