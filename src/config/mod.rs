pub mod auth_options;
pub mod command;
pub mod mutation;
pub mod trusted_proxies;

use crate::config::auth_options::AuthOptions;
use crate::config::mutation::Mutation;
use crate::config::trusted_proxies::TrustedProxies;
use crate::error::RauthyError;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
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
    /// Shared secret required by the admin endpoints, without exception. `None` means they are
    /// not served at all - see [`Config::ensure_admin_token`].
    pub admin_token: Option<String>,
    pub include_user_header: bool,
    pub ignore_ip: bool,
    /// Whether the last path segment may be a bypass token.
    ///
    /// On by default, because turning it off silently would take away a way in that people are
    /// using. Off is the safer setting and the readme says so: a credential in the path is a
    /// credential in every access log, browser history and `Referer` between here and the client.
    pub allow_path_token: bool,
    /// Where the health endpoint is served, if anywhere.
    ///
    /// Its own socket, because `/status` cannot share one with the auth check. Rauthy answers an
    /// auth check on *any* path, and nginx reads a 2xx as "serve it" - so a path that answers 200
    /// with no credentials is a path anyone can have on every site rauthy guards.
    pub health_listen: Option<SocketAddr>,
    /// Whose `X-Forwarded-For` rauthy reads. Nobody else's claim about their own address counts.
    pub trusted_proxies: TrustedProxies,
    /// How long an allow list entry lasts. `None` - the default - is for ever.
    pub ip_ttl: Option<Duration>,
    /// How long a bypass token lasts. `None` - the default - is for ever.
    pub token_ttl: Option<Duration>,
    /// How many allow list entries to keep. `None` - the default - is as many as arrive.
    ///
    /// Every new address is an entry, and every entry is rewritten with the whole file on the
    /// auth path, so an unbounded list is unbounded work per request as well as unbounded disk.
    /// Reaching it costs somebody their entry, which is why it is off unless asked for.
    pub max_allowed_ips: Option<usize>,
}

impl Config {
    /// Settings only, without reading the auth file.
    ///
    /// Separate from [`Config::load`] because the cli needs LISTEN and ADMIN_TOKEN to reach a
    /// running server, and nothing from disk: when the server is up it owns the file, and a cli
    /// that refused to run because that file was unreadable would be refusing to use the one
    /// process still holding good state.
    pub async fn from_env() -> Result<Self, RauthyError> {
        // Named, because it is read from the *working directory* - which in the container is the
        // state directory rauthy itself writes. Anything that can put a file there can change
        // TRUSTED_PROXIES or ADMIN_TOKEN at the next restart, so which file was read is worth
        // being able to see.
        if let Ok(path) = dotenvy::dotenv() {
            log::debug!("Read settings from {}", path.display());
        }
        let listen_raw = dotenvy::var("LISTEN").unwrap_or("127.0.0.1:3031".to_string());
        let listen: SocketAddr = listen_raw.parse().map_err(|e| {
            RauthyError::Config(format!("Invalid LISTEN address {:?}: {}", listen_raw, e))
        })?;
        if !listen.ip().is_loopback() {
            // Not a warning: binding every interface is what a container has to do, and the
            // published port is what decides who can reach it. Worth stating once all the same.
            log::info!(
                "{} is not loopback, and rauthy speaks plain http - a basic auth password crosses \
                 the wire as one. That is fine where the only thing that can reach it is a proxy \
                 on this host, which a container port published to 127.0.0.1 is. Put tls in front \
                 of it otherwise.",
                listen
            );
        }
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
        // that any client can present. Unset, the one rauthy generated for itself is read from
        // beside the auth file - which is how the cli reaches a running server with no
        // configuration at all, and how nothing that is not on this host reaches it ever.
        let admin_token = match dotenvy::var("ADMIN_TOKEN").ok().filter(|t| !t.is_empty()) {
            Some(token) => Some(token),
            None => read_admin_token(admin_token_path(auth_file.as_deref()).as_deref()).await,
        };
        let include_user_header = flag("INCLUDE_USER_HEADER")?;
        let ignore_ip = flag("IGNORE_IP")?;
        let allow_path_token = flag_or("ALLOW_PATH_TOKEN", true)?;
        let health_listen = match dotenvy::var("HEALTH_LISTEN") {
            Ok(raw) if !raw.trim().is_empty() => Some(raw.trim().parse().map_err(|e| {
                RauthyError::Config(format!("Invalid HEALTH_LISTEN address {:?}: {}", raw, e))
            })?),
            _ => None,
        };
        // Loopback by default: a reverse proxy on the same host is the deployment the readme
        // describes, and it is the only one where believing a forwarding header is not simply
        // taking the word of whoever sent the request.
        let trusted_proxies = match dotenvy::var("TRUSTED_PROXIES") {
            Ok(raw) => {
                let parsed = TrustedProxies::parse(&raw)?;
                warn_if_broad(&parsed, listen);
                parsed
            }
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
        let ip_ttl = duration_setting("IP_TTL")?;
        match ip_ttl {
            Some(ttl) => log::info!("Allow list entries expire {:?} after they are granted", ttl),
            None => log::debug!("IP_TTL is not set, so allow list entries never expire"),
        }

        let token_ttl = duration_setting("TOKEN_TTL")?;
        match token_ttl {
            Some(ttl) => log::info!("Bypass tokens expire {:?} after they are granted", ttl),
            None => log::debug!("TOKEN_TTL is not set, so bypass tokens never expire"),
        }

        let max_allowed_ips = match dotenvy::var("MAX_ALLOWED_IPS") {
            Ok(raw) if !raw.trim().is_empty() => {
                let max = raw.trim().parse::<usize>().ok().filter(|max| *max > 0);
                Some(max.ok_or_else(|| {
                    RauthyError::Config(format!(
                        "MAX_ALLOWED_IPS {:?} is not a positive whole number. Leave it unset to \
                         keep as many entries as arrive; IGNORE_IP=true is how to ask for none.",
                        raw
                    ))
                })?)
            }
            _ => None,
        };

        Ok(Config {
            listen,
            message,
            auth_file,
            auth_options: AuthOptions::default(),
            admin_token,
            include_user_header,
            ignore_ip,
            allow_path_token,
            health_listen,
            trusted_proxies,
            ip_ttl,
            token_ttl,
            max_allowed_ips,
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
        if let Some((auth_options, migrated)) = read_auth_file(&path).await? {
            self.auth_options = auth_options;
            // Straight away, so the cleartext the old file held stops existing at the first
            // opportunity rather than at whatever later moment happens to cause a write.
            if migrated {
                self.write().await?;
            }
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
        let Some((auth_options, migrated)) = read_auth_file(&path).await? else {
            return Err(RauthyError::Config(format!("{} does not exist", path)));
        };
        self.auth_options = auth_options;
        if migrated {
            self.write().await?;
        }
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

    /// Makes sure there is a secret guarding the admin endpoints, generating one if there is not.
    ///
    /// Rauthy used to fall back to "the peer is on loopback" here. A reverse proxy forwarding a
    /// visitor's original path *is* a loopback peer, and forwarding the original path is exactly
    /// what the readme's nginx config does - so that guard was open to the internet, and
    /// `/reload` with it. There is no version of that fallback which distinguishes the cli from a
    /// visitor, so it is gone.
    ///
    /// Generating one rather than demanding the operator set one is what keeps `rauthy user -u
    /// alice -p ...` working against a running server with no configuration: the cli runs on this
    /// host, as this user, beside this file, and reads it. Nothing off the host can.
    pub async fn ensure_admin_token(&mut self) -> Result<(), RauthyError> {
        if self.admin_token.is_some() {
            return Ok(());
        }
        let Some(path) = admin_token_path(self.auth_file.as_deref()) else {
            log::warn!(
                "Neither ADMIN_TOKEN nor AUTH_FILE is set, so there is nowhere to keep a generated \
                 secret: /reload, /mutate and POST /user will refuse every request, and the cli \
                 cannot reach this server. Set one of the two."
            );
            return Ok(());
        };

        let token = generate_admin_token()?;
        write_private(&path, &token)
            .await
            .map_err(|e| RauthyError::Config(format!("Error writing to {}: {}", path, e)))?;
        log::info!(
            "ADMIN_TOKEN is not set, so a random one was generated and written to {} (0600). The \
             cli reads it from there; set ADMIN_TOKEN yourself if something off this host needs to \
             reach the admin endpoints.",
            path
        );
        self.admin_token = Some(token);
        Ok(())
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

/// Where the generated admin secret lives: beside the auth file, which is already the one place
/// rauthy is expected to be able to write and nobody else is expected to be able to read.
fn admin_token_path(auth_file: Option<&str>) -> Option<String> {
    auth_file.map(|path| format!("{}.admin", path))
}

/// The secret rauthy generated for itself last time, if it is still there and still readable.
///
/// Best effort on purpose: every reason this fails ends the same way, with rauthy generating a
/// new one and writing it over the old. A cli that cannot read it gets an unauthorized answer
/// from the server, which names the file.
async fn read_admin_token(path: Option<&str>) -> Option<String> {
    let contents = tokio::fs::read_to_string(path?).await.ok()?;
    Some(contents.trim().to_string()).filter(|token| !token.is_empty())
}

/// 32 bytes from the operating system, in a form a header can carry.
fn generate_admin_token() -> Result<String, RauthyError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| RauthyError::Config(format!("Could not generate an admin token: {}", e)))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// How many addresses may be trusted to name their own client before it is worth saying so.
///
/// A proxy is a host, or a handful of them. A number much past that is a *network*, and every
/// address on it can put itself on the allow list by asserting an X-Forwarded-For - which is
/// what pasting a private range in here quietly buys.
const BROAD_TRUST: u128 = 256;

fn warn_if_broad(trusted: &TrustedProxies, listen: SocketAddr) {
    let breadth = trusted.routable_breadth();
    if breadth <= BROAD_TRUST || listen.ip().is_loopback() {
        return;
    }
    log::warn!(
        "TRUSTED_PROXIES covers {} addresses off this machine, and rauthy is listening on {}. \
         Every one of them is believed when it says which client it is forwarding for, and an \
         address on the allow list needs no credentials - so anything that can reach {} can name \
         itself and be let in. Name the proxy, not the network it sits on.",
        breadth,
        listen,
        listen
    );
}

/// A duration setting, or `None` when it is unset or empty.
///
/// Both of rauthy's are "unset means for ever", because something that started expiring because
/// somebody upgraded takes access away from people who never asked for that.
fn duration_setting(name: &str) -> Result<Option<Duration>, RauthyError> {
    match dotenvy::var(name) {
        Ok(raw) if !raw.trim().is_empty() => Some(parse_duration(&raw).ok_or_else(|| {
            RauthyError::Config(format!(
                "{} {:?} is not a duration - write it as 30d, 12h, 90m, 45s, or a number of \
                 seconds. Leave it unset for something that never expires.",
                name, raw
            ))
        })),
        _ => None,
    }
    .transpose()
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
    flag_or(name, false)
}

/// The same, for a setting whose unset value is not `false`.
fn flag_or(name: &str, default: bool) -> Result<bool, RauthyError> {
    match dotenvy::var(name) {
        Err(_) => Ok(default),
        Ok(raw) if raw.trim().is_empty() => Ok(default),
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
///
/// The bool alongside the options is whether credentials stored in the clear were upgraded on the
/// way through, which the caller turns into a write.
async fn read_auth_file(path: &str) -> Result<Option<(AuthOptions, bool)>, RauthyError> {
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
