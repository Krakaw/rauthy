pub mod auth_options;
pub mod command;
pub mod mutation;
pub mod trusted_proxies;

use crate::config::auth_options::AuthOptions;
use crate::config::mutation::Mutation;
use crate::config::trusted_proxies::TrustedProxies;
use crate::error::RauthyError;
use hyper::header::HeaderValue;
use std::io::ErrorKind;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub message: String,
    pub auth_file: Option<String>,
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
}

impl Config {
    /// Settings only, without reading the auth file.
    ///
    /// Separate from [`Config::load`] because the cli needs LISTEN and ADMIN_TOKEN to reach a
    /// running server, and nothing from disk: when the server is up it owns the file, and a cli
    /// that refused to run because that file was unreadable would be refusing to use the one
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
        let auth_file = dotenvy::var("AUTH_FILE").ok();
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
            auth_file,
            auth_options: AuthOptions::default(),
            admin_token,
            include_user_header,
            ignore_ip,
            trusted_proxies,
            ip_ttl,
        })
    }

    /// Reads the auth file into memory.
    ///
    /// A missing file is the normal first run. Anything else - unreadable, malformed - is fatal
    /// rather than an empty start: the reader is the only writer, so carrying on blank would
    /// overwrite every credential on the first change.
    pub async fn load(&mut self) -> Result<(), RauthyError> {
        let Some(path) = self.auth_file.clone() else {
            return Ok(());
        };
        if let Some(auth_options) = read_auth_file(&path).await? {
            self.auth_options = auth_options;
        }
        Ok(())
    }

    /// Re-reads the auth file, for edits made to it by hand.
    ///
    /// Leaves the current options untouched unless the file is read and parsed successfully.
    /// The server is the only writer, so adopting a default here would not be a stale view for
    /// one request - the next change would write the empty state over the real file.
    pub async fn reload(&mut self) -> Result<(), RauthyError> {
        let Some(path) = self.auth_file.clone() else {
            return Err(RauthyError::Config(
                "No AUTH_FILE configured, nothing to reload".to_string(),
            ));
        };
        let Some(auth_options) = read_auth_file(&path).await? else {
            return Err(RauthyError::Config(format!("{} does not exist", path)));
        };
        self.auth_options = auth_options;
        Ok(())
    }

    /// Applies `mutations` and persists the result. The single place an edit reaches the auth
    /// file, whether it arrived over HTTP or from the cli editing the file directly.
    ///
    /// Takes a batch so that a request describing several edits reaches disk in one write
    /// rather than one per edit.
    pub async fn apply(
        &mut self,
        mutations: impl IntoIterator<Item = Mutation>,
    ) -> Result<(), RauthyError> {
        for mutation in mutations {
            mutation.apply(&mut self.auth_options);
        }
        self.write().await
    }

    pub async fn write(&self) -> Result<(), RauthyError> {
        let Some(auth_file) = self.auth_file.as_deref() else {
            log::trace!("No config file configured");
            return Ok(());
        };
        let json = serde_json::to_string(&self.auth_options)?;

        // Write alongside the target and rename over it, rather than truncating it in place: a
        // write interrupted half way through would otherwise leave the only record of every
        // credential in the file truncated and unparseable.
        let temp = format!("{}.tmp", auth_file);
        write_private(&temp, &json)
            .await
            .map_err(|e| RauthyError::Config(format!("Error writing to {}: {}", temp, e)))?;
        tokio::fs::rename(&temp, auth_file)
            .await
            .map_err(|e| RauthyError::Config(format!("Error writing to {}: {}", auth_file, e)))?;
        log::debug!("Successfully wrote {}", auth_file);
        Ok(())
    }
}

/// Writes a file only its owner can read.
///
/// The auth file holds every bypass token verbatim and every password in a form that decodes
/// back to the password, so it is as good as the credentials themselves. The default mode would
/// be whatever the umask allows, which is usually world readable - and this is the copy that
/// lives on disk between restarts.
///
/// Not `fs::write`, because the mode has to be set as the file is *created*: setting it after
/// the contents are written leaves a moment where the whole file is readable.
async fn write_private(path: &str, contents: &str) -> std::io::Result<()> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);

    let mut file = options.open(path).await?;
    // A temp file left behind by an older rauthy, or by a crash, already exists - and `mode`
    // above applies only to a file this call creates.
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .await?;

    file.write_all(contents.as_bytes()).await?;
    // The rename that follows is atomic, but only with respect to contents already on the disk.
    file.sync_all().await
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
/// Unknown fields are ignored by serde and dropped by the next write, so without this the
/// removal is silent - and it is a removal of an authorization rule. Nobody is let in who was
/// not before, but somebody who was getting through on a matching Host header now has to present
/// a credential, and the operator should hear that from rauthy rather than from a user.
fn warn_about_domains(path: &str, contents: &str) {
    let count = serde_json::from_str::<serde_json::Value>(contents)
        .ok()
        .and_then(|json| json.get("domains")?.as_array().map(Vec::len))
        .unwrap_or(0);
    if count > 0 {
        log::warn!(
            "{} still lists {} domain bypass regex(es). Domain matching has been removed - it \
             tested the Host header, which the client writes, so anyone could claim any domain. \
             Those hosts now need a real credential. The entries are ignored and the next write \
             drops them.",
            path,
            count
        );
    }
}

/// Reads and parses the auth file. `Ok(None)` means it does not exist yet.
async fn read_auth_file(path: &str) -> Result<Option<AuthOptions>, RauthyError> {
    match tokio::fs::read_to_string(path).await {
        Ok(contents) => {
            warn_about_domains(path, &contents);
            Ok(Some(AuthOptions::from_json(&contents).map_err(|e| {
                RauthyError::Config(format!("{} is not valid json: {}", path, e))
            })?))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(RauthyError::Config(format!(
            "Error reading {}: {}",
            path, e
        ))),
    }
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
