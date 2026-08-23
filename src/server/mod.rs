mod throttle;

use crate::config::Config;
use crate::config::auth_options::{Username, now_seconds, verify_password};
use crate::config::command::UserCommand;
use crate::config::mutation::Mutation;
use crate::error::RauthyError;
use crate::protocol::{ADMIN_HEADER, ADMIN_OK, MUTATE_PATH};
use crate::server::AuthenticationType::{
    BasicAuth, BypassTokenHeader, BypassTokenPath, BypassTokenQuery, ClientIp, Unauthenticated,
};
use crate::server::throttle::{Guess, Throttle};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::Mutex;
use warp::filters::path::Tail;
use warp::http::response::Builder;
use warp::http::{HeaderMap, HeaderValue, StatusCode};
use warp::{Filter, Rejection, Reply};

#[derive(Deserialize)]
pub struct AddUser {
    pub username: String,
    pub password: Option<String>,
    pub token: Option<String>,
    pub command: Option<UserCommand>,
}

impl AddUser {
    /// The changes this request describes, or why it describes none.
    ///
    /// Owns what a well-formed request is, so that no caller has to know the username is the
    /// trimmed field or that a request asking for nothing is not a create.
    fn mutations(self) -> Result<Vec<Mutation>, AdminError> {
        let username = self.username.trim();
        if username.is_empty() {
            return Err(AdminError::BadRequest(
                "The request has no username".to_string(),
            ));
        }
        if !Username::is_sendable(username) {
            return Err(AdminError::BadRequest(format!(
                "The username {:?} could not be sent back as a header",
                username
            )));
        }
        let username: Username = username.into();
        let mut mutations = Vec::new();
        if let Some(password) = self.password.filter(|p| !p.is_empty()) {
            mutations.push(Mutation::SetPassword {
                username: username.clone(),
                password,
            });
        }
        if let Some(token) = self.token.filter(|t| !t.is_empty()) {
            mutations.push(Mutation::AddToken {
                username: username.clone(),
                token,
            });
        }
        if let Some(command) = self.command {
            mutations.push(Mutation::AddCommand { username, command });
        }

        if mutations.is_empty() {
            return Err(AdminError::BadRequest(
                "The request asks for no password, token or command".to_string(),
            ));
        }
        Ok(mutations)
    }
}

#[derive(Deserialize)]
struct AuthQuery {
    token: Option<String>,
}

/// Where a request came from.
struct Origin {
    /// The address rauthy is willing to hold the request against, if any.
    client_ip: Option<IpAddr>,
    /// Whoever actually holds the socket. Not the client when a proxy is in front, but always
    /// somebody, which is what makes it a usable fallback for counting failures.
    peer: Option<SocketAddr>,
    host: Option<String>,
}

impl Origin {
    /// The address a failed guess is counted against: the client's when it is known, otherwise
    /// whoever sent the request, so a proxy that forwards nothing still gets counted.
    fn counted_against(&self) -> Option<IpAddr> {
        self.client_ip.or_else(|| self.peer.map(|peer| peer.ip()))
    }
}

/// What a request offered as a credential, in each of the places rauthy looks.
struct Offered {
    basic: Option<String>,
    header_token: Option<String>,
    query_token: Option<String>,
    path: String,
}

impl Offered {
    /// Whether this request is a guess at all.
    ///
    /// A request carrying nothing is not one: it is what every browser sends before it has been
    /// asked for credentials, so counting those would let an office behind a single address lock
    /// itself out by browsing. The path is not counted either - a trailing segment that is not a
    /// token is just a url.
    fn is_a_guess(&self) -> bool {
        self.basic.is_some() || self.header_token.is_some() || self.query_token.is_some()
    }

    /// The final path segment, which may be a bypass token.
    ///
    /// Empty segments are skipped, so that a trailing slash does not hide the token in front of
    /// it - `/a/token` and `/a/token/` name the same thing to everyone except a naive split.
    fn path_token(&self) -> &str {
        self.path
            .rsplit('/')
            .find(|segment| !segment.trim().is_empty())
            .unwrap_or("")
    }

    /// The credential in an `Authorization: Basic` header.
    ///
    /// The scheme is case insensitive per rfc 7617, and clients do send `basic`. This used to be
    /// `replace("Basic ", "")`, which both missed those and rewrote the credential itself if the
    /// text happened to appear inside it.
    fn basic_credential(&self) -> Option<&str> {
        let header = self.basic.as_ref()?.trim();
        let (scheme, credential) = header.split_once(' ')?;
        scheme
            .eq_ignore_ascii_case("basic")
            .then(|| credential.trim())
    }

    /// Who the request says it is, and what it offers as their password.
    ///
    /// Rauthy used to compare the encoded credential against a stored copy of the same encoding,
    /// which is why it never needed to decode one. A hashed password cannot be looked up by the
    /// credential offered, so the request has to name whose password it is claiming - and basic
    /// auth does. rfc 7617 puts them either side of the *first* colon: a password may contain
    /// one, a username may not.
    fn basic_login(&self) -> Option<(Username, String)> {
        let decoded = STANDARD.decode(self.basic_credential()?).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        let (username, password) = decoded.split_once(':')?;
        Some((username.into(), password.to_string()))
    }
}

#[derive(Debug, PartialEq)]
enum AuthenticationType {
    BasicAuth,
    BypassTokenHeader,
    BypassTokenQuery,
    BypassTokenPath,
    ClientIp,
    Unauthenticated,
}

impl AuthenticationType {
    /// What `X-Rauthy-Auth-Type` reports. A `&'static str` rather than a `Debug` formatting, so
    /// the header is built by a conversion that cannot fail and needs no allocation.
    fn as_str(&self) -> &'static str {
        match self {
            BasicAuth => "BasicAuth",
            BypassTokenHeader => "BypassTokenHeader",
            BypassTokenQuery => "BypassTokenQuery",
            BypassTokenPath => "BypassTokenPath",
            ClientIp => "ClientIp",
            Unauthenticated => "Unauthenticated",
        }
    }
}

/// How large an admin request body may be. One username, password, token and command; the
/// generous end of that is still a few hundred bytes. Without a bound `body::bytes` buffers
/// whatever arrives, and these endpoints answer any loopback client when ADMIN_TOKEN is unset.
const MAX_ADMIN_BODY: u64 = 64 * 1024;

/// Comparison that does not return early, so a wrong token cannot be discovered a byte at a time.
///
/// Over digests rather than over the secrets themselves, so that the comparison is a fixed width.
/// Testing the lengths first - which is what this used to start with - answers "how long is it"
/// before the caller has a single byte right, and there are far fewer lengths than secrets. An
/// early exit while comparing two hashes gives nothing away: turning a difference there into a
/// fact about the input would take a preimage.
fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (Sha256::digest(a.as_bytes()), Sha256::digest(b.as_bytes()));
    a.iter().zip(&b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// All that may be said in a log about something a caller offered as a credential.
///
/// A bypass token is used verbatim and never expires, and a basic auth header decodes straight
/// back to the password, so either one in a log file is the credential itself - sitting in
/// journald, in a shipped log, in a paste of a debug session. Whether one was offered is what
/// makes the log useful; which one it was is what makes it dangerous.
fn presence(secret: &Option<String>) -> &'static str {
    match secret {
        Some(_) => "offered",
        None => "none",
    }
}

/// A header value carrying `raw`, or `None` when no header could.
///
/// The values that reach here are not rauthy's to choose - a username comes from the auth file,
/// which may have been edited by hand or written by an older rauthy that did not check it. Losing
/// an informational header is a far smaller thing than panicking the handler: nginx is waiting on
/// the *status* of this response to decide whether to serve the request, and a panicked handler
/// closes the connection without giving it one.
fn header_value(raw: &str) -> Option<HeaderValue> {
    match HeaderValue::from_str(raw) {
        Ok(value) => Some(value),
        Err(_) => {
            log::warn!("Omitting a header: {:?} is not a value one can carry", raw);
            None
        }
    }
}

/// Guards the endpoints that change state: /reload, /mutate and POST /user.
///
/// A caller must present the admin secret in the `x-rauthy-admin` header. There is no second way
/// in. Rauthy used to accept any client on the loopback interface when no secret was configured,
/// and a reverse proxy forwarding a visitor's original path *is* a loopback client - which is
/// exactly what the readme's nginx config does, so that guard was reachable from the internet.
/// Nothing distinguishes the cli's request from a visitor's at that level, so instead rauthy
/// generates a secret for itself when the operator has not set one; see
/// [`crate::config::Config::ensure_admin_token`].
///
/// A caller that fails the guard is *rejected* rather than refused outright, so the request falls
/// through to the ordinary auth route below. That matters behind a reverse proxy: a visitor
/// asking for `https://yoursite/reload` arrives here on that path, and rejecting means they get a
/// normal auth decision instead of reaching the endpoint.
fn admin_guard(
    admin_token: Option<String>,
) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    warp::header::optional::<String>(ADMIN_HEADER)
        .and(warp::header::optional::<String>("origin"))
        .and(warp::addr::remote())
        .and_then(
            move |supplied: Option<String>, origin: Option<String>, peer: Option<SocketAddr>| {
                let admin_token = admin_token.clone();
                async move {
                    let secret_matches = match (&admin_token, &supplied) {
                        (Some(token), Some(supplied)) => secret_eq(supplied, token),
                        // No secret to check against means these endpoints are closed, not open.
                        _ => false,
                    };
                    // A browser attaches Origin to every cross origin request and cannot be
                    // talked out of it; nothing that legitimately reaches here has one. The
                    // secret above already stops a page on this machine from reaching these
                    // endpoints - this stops it without the secret having to be the thing that
                    // held.
                    if secret_matches && origin.is_none() {
                        Ok(())
                    } else {
                        log::debug!("Refusing an admin request from {:?}", peer);
                        Err(warp::reject::not_found())
                    }
                }
            },
        )
        .untuple_one()
}

/// Refuses an admin request that does not say it is sending json.
///
/// Not for the parser's sake - it is a cross site defence. A browser may send a cross origin POST
/// without asking permission first only when the content type is one an html form could produce.
/// Requiring json means it has to ask first, and rauthy answers no preflight.
fn json_content_type() -> impl Filter<Extract = (), Error = Rejection> + Clone {
    warp::header::<String>("content-type")
        .and_then(|value: String| async move {
            let mime = value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string();
            if mime.eq_ignore_ascii_case("application/json") {
                Ok(())
            } else {
                log::debug!("Refusing an admin request sent as {:?}", value);
                Err(warp::reject::not_found())
            }
        })
        .untuple_one()
}

/// The health endpoint, on a socket of its own.
///
/// Never on the socket the auth check answers. Rauthy answers an auth check on *any* path and
/// nginx reads a 2xx as "serve it", so a path that answers 200 with no credentials is a path
/// anybody can have on every site rauthy guards - which `/status` was.
fn health_routes() -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
    warp::path("status")
        .and(warp::path::end())
        .map(|| StatusCode::OK)
}

pub async fn start(config: Config) -> Result<(), RauthyError> {
    let listen = config.listen;
    let health_listen = config.health_listen;
    log::info!("Starting Rauthy on: {:?}", listen);
    if config.admin_token.is_none() {
        log::warn!(
            "There is no admin secret, so /reload, /mutate and POST /user will refuse every \
             request and the cli cannot reach this server. Set ADMIN_TOKEN, or set AUTH_FILE and \
             let rauthy write one beside it."
        );
    }
    if config.allow_path_token {
        log::info!(
            "A bypass token in the last path segment is read. Set ALLOW_PATH_TOKEN=false to close \
             that channel - a credential in the path is a credential in every access log, browser \
             history and Referer between here and the client."
        );
    }

    let serve = warp::serve(routes(config)).run(listen);
    match health_listen {
        Some(address) => {
            log::info!("Health endpoint on: {:?}", address);
            tokio::join!(serve, warp::serve(health_routes()).run(address));
        }
        None => serve.await,
    }
    Ok(())
}

/// Every route rauthy serves, in the order they are tried.
///
/// Separate from [`start`] so that tests can drive the real routing table. Which path reaches
/// which handler is a security decision here and not merely a wiring one: the last route matches
/// anything and answers `200` to an authorized caller, so a named route that matches more of the
/// url space than it means to hands out that `200` without asking anyone.
fn routes(config: Config) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
    let admin_token = config.admin_token.clone();
    let trusted_proxies = config.trusted_proxies.clone();
    let config = Arc::new(Mutex::new(config));
    let config = warp::any().map(move || Arc::clone(&config));

    // Its own lock, not the config's: a guesser must not end up queued behind a file write, and
    // counting a failure must not wait on one either.
    let throttle = Arc::new(Throttle::default());
    let throttle = warp::any().map(move || Arc::clone(&throttle));

    // Who the request is *from*, which is a different question from who it says it is from. The
    // forwarding header is read only when the peer is a proxy the operator named, because an
    // address on the allow list needs no credentials - see config::trusted_proxies.
    let ips = warp::addr::remote()
        .and(warp::header::headers_cloned())
        .map(move |peer: Option<SocketAddr>, headers: HeaderMap| {
            trusted_proxies.client_ip(peer, &headers)
        });

    // Every named route ends its path. `warp::path` matches one *segment* and leaves the rest to
    // whatever comes next, so without this `/reload/anything` would be a reload that happens to
    // have trailing path on it rather than the auth check it looks like. Nothing here answers
    // without credentials: the health endpoint that used to is on its own socket now, because the
    // route below it matches anything and a `200` is how nginx is told to serve a request.
    let reload_route = warp::path("reload")
        .and(warp::path::end())
        .and(admin_guard(admin_token.clone()))
        .and(warp::addr::remote())
        .and(config.clone())
        .then(reload_config)
        .map(admin_reply);
    let mutate_route = warp::path(MUTATE_PATH)
        .and(warp::path::end())
        .and(warp::post())
        .and(admin_guard(admin_token.clone()))
        .and(json_content_type())
        .and(warp::body::content_length_limit(MAX_ADMIN_BODY))
        .and(warp::addr::remote())
        .and(warp::body::bytes())
        .and(config.clone())
        .then(mutate)
        .map(admin_reply);
    let user_route = warp::path("user")
        .and(warp::path::end())
        .and(warp::post())
        .and(admin_guard(admin_token))
        .and(json_content_type())
        .and(warp::body::content_length_limit(MAX_ADMIN_BODY))
        .and(warp::addr::remote())
        .and(warp::body::bytes())
        .and(config.clone())
        .then(add_user)
        .map(admin_reply);
    let origin = ips
        .and(warp::addr::remote())
        .and(warp::header::optional::<String>("host"))
        .map(|client_ip, peer, host| Origin {
            client_ip,
            peer,
            host,
        });
    let offered = warp::header::optional::<String>("authorization")
        .and(warp::header::optional::<String>("x-bypass-token"))
        .and(warp::query().map(|query: AuthQuery| query.token))
        .and(warp::path::tail().map(|tail: Tail| tail.as_str().to_string()))
        .map(|basic, header_token, query_token, path| Offered {
            basic,
            header_token,
            query_token,
            path,
        });
    let auth_route = warp::any()
        .and(config.clone())
        .and(throttle)
        .and(origin)
        .and(offered)
        .and_then(auth);
    user_route.or(mutate_route).or(reload_route).or(auth_route)
}

/// What every admin handler answers with. Matches the auth route's `Response<String>`.
type AdminResponse = warp::http::Response<String>;

/// Why an admin request could not be answered with its success status.
///
/// One type for both halves so a handler reads as a straight `?` chain, and so the 400-vs-500
/// choice is made once here rather than at each call site.
pub enum AdminError {
    /// The request itself was wrong. 400.
    BadRequest(String),
    /// Rauthy could not carry it out. 500.
    Internal(RauthyError),
}

impl From<RauthyError> for AdminError {
    fn from(e: RauthyError) -> Self {
        AdminError::Internal(e)
    }
}

/// Turns an admin handler's outcome into its response.
///
/// Admin handlers are infallible by type, and the routes below reach them with `then` rather
/// than `and_then`, so they *cannot* signal failure by rejecting. That matters: a rejection
/// falls through to the catch-all auth route and comes back as an auth decision, so a failed
/// write would reach the cli as a 200 or a 401. Only [`admin_guard`] rejects, because falling
/// through is exactly what it wants.
fn admin_reply(outcome: Result<StatusCode, AdminError>) -> AdminResponse {
    let (status, body) = match outcome {
        Ok(status) => (status, String::new()),
        Err(AdminError::BadRequest(message)) => {
            log::error!("{}", message);
            (StatusCode::BAD_REQUEST, message)
        }
        Err(AdminError::Internal(e)) => {
            log::error!("{}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    };
    Builder::new()
        .status(status)
        .body(body)
        .expect("a status and a string body are always a valid response")
}

/// Refuses a batch of changes before any of them is applied, so a request describing several
/// edits never half happens.
///
/// This replaces a check that refused to register a command while `ADMIN_TOKEN` was unset -
/// registering one runs a process, and back then the only guard was being on loopback, which a
/// reverse proxy forwarding a visitor satisfies. Every admin request now carries a secret, so
/// there is no longer a caller to distinguish.
fn permitted(mutations: &[Mutation]) -> Result<(), AdminError> {
    for mutation in mutations {
        mutation.validate().map_err(AdminError::BadRequest)?;
    }
    Ok(())
}

/// Parses an admin request body, so that a malformed one is answered as a 400 rather than
/// rejected into the auth route.
fn parse_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, AdminError> {
    serde_json::from_slice(body)
        .map_err(|e| AdminError::BadRequest(format!("Could not parse the request body: {}", e)))
}

/// How an admin request names its caller in the log.
///
/// Every one of these changes what rauthy will let in, and until now the log said what changed
/// and never who asked. The peer address is all there is to say - a request that got this far
/// presented the secret, and the secret is the same one whoever holds it always presents.
fn asked_by(peer: Option<SocketAddr>) -> String {
    match peer {
        Some(peer) => peer.ip().to_string(),
        None => "an unknown address".to_string(),
    }
}

pub async fn reload_config(
    peer: Option<SocketAddr>,
    config: Arc<Mutex<Config>>,
) -> Result<StatusCode, AdminError> {
    log::info!("Reloading config, asked by {}", asked_by(peer));
    config.lock().await.reload().await?;
    Ok(ADMIN_OK)
}

/// Applies a change sent by the cli. While the server is running it is the only writer of the
/// auth file, so the cli hands its edits here rather than editing the file underneath us.
pub async fn mutate(
    peer: Option<SocketAddr>,
    body: Bytes,
    config: Arc<Mutex<Config>>,
) -> Result<StatusCode, AdminError> {
    let mutation: Mutation = parse_body(&body)?;
    permitted(std::slice::from_ref(&mutation))?;
    let mut config = config.lock().await;
    log::info!("Applying change from {}: {}", asked_by(peer), mutation);
    config.apply([mutation]).await?;
    Ok(ADMIN_OK)
}

pub async fn add_user(
    peer: Option<SocketAddr>,
    body: Bytes,
    config: Arc<Mutex<Config>>,
) -> Result<StatusCode, AdminError> {
    let user: AddUser = parse_body(&body)?;
    let mutations = user.mutations()?;
    permitted(&mutations)?;

    let mut config = config.lock().await;
    for mutation in &mutations {
        log::info!("Applying change from {}: {}", asked_by(peer), mutation);
    }
    config.apply(mutations).await?;
    // 201, not ADMIN_OK: this endpoint predates the cli protocol and its callers expect it.
    Ok(StatusCode::CREATED)
}

/// Persists the auth file, saying so loudly if it cannot.
///
/// Never fails the request. By the time this is reached the decision has already been made - on
/// credentials that checked out, or on an entry already dropped from memory - so a full disk
/// would turn "you are who you say you are" into a 500, which nginx reads as no. What is actually
/// lost when this fails is memory of the change across a restart, and that is worth an error in
/// the log rather than a closed door.
async fn persist(config: &Config) {
    if let Err(e) = config.write().await {
        log::error!(
            "Could not write the auth file, so this change is lost if rauthy restarts: {}",
            e
        );
    }
}

/// The reply that asks for credentials. The only thing a caller learns from it is that they are
/// not authorized - not whether they were wrong, unknown, or refused for guessing too often.
fn unauthorized(message: &str) -> Builder {
    let mut builder = Builder::new()
        .status(StatusCode::UNAUTHORIZED)
        .header("X-Rauthy-Authenticated", HeaderValue::from_static("False"));
    // BASIC_AUTH_MESSAGE is checked when the config is read, so this holds unless the check and
    // this line disagree - in which case a 401 without the header is still a 401, and the
    // operator gets a warning naming the value.
    if let Some(realm) = header_value(&format!("Basic realm=\"{}\"", message)) {
        builder = builder.header("WWW-Authenticate", realm);
    }
    builder
}

/// What the auth file had to say about this request.
///
/// Gathered under the config lock and then carried out of it, so that the one expensive check -
/// argon2, on a password - runs with the lock released. Holding it across a hash that is slow on
/// purpose would stop every other request on the site for as long as the hash takes, which is the
/// thing the parameters were chosen to make true.
struct Candidates {
    message: String,
    include_user_header: bool,
    ip_allowed: bool,
    /// The offered password and the hash to check it against, when the request named a user who
    /// has one.
    password: Option<PasswordAttempt>,
    /// The first token channel that matched, in the order rauthy tries them.
    token: Option<(AuthenticationType, Username)>,
    /// Whether a path segment was actually checked against the token table. That, and not merely
    /// having one, is what makes it a guess worth counting.
    path_checked: bool,
}

struct PasswordAttempt {
    username: Username,
    offered: String,
    stored: String,
}

impl Candidates {
    fn gather(
        config: &Config,
        offered: &Offered,
        client_ip: Option<IpAddr>,
        counted_against: Option<IpAddr>,
        throttle: &Throttle,
    ) -> Self {
        let ip_allowed = !config.ignore_ip
            && client_ip.is_some_and(|ip| config.auth_options.ips.contains_key(&ip));

        let password = offered.basic_login().and_then(|(username, offered)| {
            config
                .auth_options
                .password_hash(&username)
                .map(|stored| PasswordAttempt {
                    username,
                    offered,
                    stored: stored.to_string(),
                })
        });

        let matched = |token: &str| config.auth_options.check_token(token);
        let token = offered
            .query_token
            .as_deref()
            .and_then(matched)
            .map(|user| (BypassTokenQuery, user))
            .or_else(|| {
                offered
                    .header_token
                    .as_deref()
                    .and_then(matched)
                    .map(|user| (BypassTokenHeader, user))
            });

        // The path is a candidate only where the operator has left that channel open and this
        // address has not spent its budget on it. Spending it skips the check rather than
        // refusing the request: a url that is not a token is the ordinary case, and it should
        // cost the request that carries it nothing.
        let path = offered.path_token();
        let path_checked = config.allow_path_token
            && !path.is_empty()
            && counted_against.is_none_or(|ip| throttle.allows(ip, Guess::PathSegment));
        let token = token.or_else(|| {
            path_checked
                .then(|| matched(path).map(|user| (BypassTokenPath, user)))
                .flatten()
        });

        Self {
            message: config.message.clone(),
            include_user_header: config.include_user_header,
            ip_allowed,
            password,
            token,
            path_checked,
        }
    }
}

async fn auth(
    config: Arc<Mutex<Config>>,
    throttle: Arc<Throttle>,
    origin: Origin,
    offered: Offered,
) -> Result<impl Reply, warp::Rejection> {
    let Origin {
        client_ip, host, ..
    } = &origin;
    log::debug!(
        "Auth request from {:?} for host {:?}: authorization {}, query token {}, header token {}, \
         path token {}",
        client_ip,
        host,
        presence(&offered.basic),
        presence(&offered.query_token),
        presence(&offered.header_token),
        if offered.path_token().is_empty() {
            "none"
        } else {
            "offered"
        },
    );

    let guessing = offered.is_a_guess();
    let counted_against = origin.counted_against();
    let client_ip = *client_ip;

    let candidates = {
        let mut config = config.lock().await;

        if guessing
            && let Some(ip) = counted_against
            && !throttle.allows(ip, Guess::Credential)
        {
            log::warn!(
                "Refusing to check credentials from {}: too many wrong ones",
                ip
            );
            return Ok(unauthorized(&config.message)
                .body(String::new())
                .expect("a status and a string body are always a valid response"));
        }

        // Before anything is consulted, so a credential that has run out is never the thing that
        // authorizes a request - not even the one that notices it has run out.
        let now = now_seconds();
        // `|` and not `||`: both have to run. Short circuiting would leave tokens unexpired
        // whenever an address happened to expire in the same request.
        let expired = config
            .ip_ttl
            .is_some_and(|ttl| config.auth_options.expire_ips(ttl, now))
            | config
                .token_ttl
                .is_some_and(|ttl| config.auth_options.expire_tokens(ttl, now));
        if expired {
            persist(&config).await;
        }

        Candidates::gather(&config, &offered, client_ip, counted_against, &throttle)
    };

    let mut logged_in_user: Option<Username> = None;
    let mut authorized = Unauthenticated;

    if candidates.ip_allowed {
        log::debug!("IP found, authorizing");
        authorized = ClientIp;
    }

    // Off the lock and off this runtime thread. A real user pays for this about once: the branch
    // above decides every request they make after their address reaches the allow list below.
    if authorized == Unauthenticated
        && let Some(attempt) = candidates.password
    {
        if verify_password(attempt.offered, attempt.stored).await {
            log::debug!("Found basic auth user {:?}", attempt.username);
            authorized = BasicAuth;
            logged_in_user = Some(attempt.username);
        } else {
            log::debug!("No basic auth user found.");
        }
    }

    if authorized == Unauthenticated
        && let Some((channel, user)) = candidates.token
    {
        log::debug!("{} matched user: {:?}", channel.as_str(), user);
        authorized = channel;
        logged_in_user = Some(user);
    }

    if authorized != Unauthenticated
        && authorized != ClientIp
        && let Some(user) = logged_in_user.clone()
    {
        log::debug!("Found user {:?}", user);
        let mut config = config.lock().await;
        // Only when it actually adds something: otherwise every request by an already known
        // user rewrites the whole auth file, on the auth path, holding the lock.
        //
        // And not at all when IGNORE_IP is set. That flag used to guard only the *check*, so an
        // operator who had turned ip auth off went on quietly accumulating a list of every
        // address that ever authenticated - and the day anybody turned the flag back on, all of
        // it became live authorization at once. `rauthy ip -a` still works: an edit asked for
        // explicitly is not this.
        if !config.ignore_ip
            && let Some(client_ip) = client_ip
            && config.auth_options.add_ip_and_user(client_ip, Some(&user))
        {
            if let Some(max) = config.max_allowed_ips {
                config.auth_options.cap_ips(max);
            }
            persist(&config).await;
            log::info!(
                "Successful Authentication for '{}' from '{}' - adding ip to allow list",
                user,
                client_ip
            );
        }

        if let Some(commands) = config.auth_options.commands.get(&user) {
            // Started, not awaited. Waiting here would hold the config lock - and this runtime
            // thread - for as long as the command takes, while nginx waits on the reply below.
            for command in commands {
                command.spawn(&user);
            }
        }
    }

    if let Some(ip) = counted_against {
        match authorized {
            // A run of wrong guesses is a run only until one of them is right.
            Unauthenticated => {
                if guessing {
                    throttle.record_failure(ip, Guess::Credential);
                    // At info, not debug. This is the event an operator wants in the journal, and
                    // a default RUST_LOG=info used to record nothing about a guesser until the
                    // throttle finally caught them - by which point what led up to it was gone.
                    log::info!("Wrong credentials from {} for host {:?}", ip, host);
                }
                if candidates.path_checked {
                    throttle.record_failure(ip, Guess::PathSegment);
                }
            }
            // An address on the allow list is not offering a credential, so a request from it is
            // neither a right guess nor a wrong one. Treating it as right would hand everyone
            // behind a shared address an unlimited budget for guessing at other people's
            // passwords, since every request any of them makes would clear the count.
            ClientIp => {}
            _ => throttle.record_success(ip),
        }
    }

    let result = match authorized {
        Unauthenticated => {
            log::debug!("Invalid credentials or IP, requesting auth.");
            unauthorized(&candidates.message)
        }
        _ => {
            let mut builder = Builder::new()
                .status(StatusCode::OK)
                .header("X-Rauthy-Authenticated", HeaderValue::from_static("True"))
                .header(
                    "X-Rauthy-Auth-Type",
                    HeaderValue::from_static(authorized.as_str()),
                );
            if candidates.include_user_header
                && let Some(user) = logged_in_user
                && let Some(user) = header_value(&user.to_string())
            {
                builder = builder.header("X-Rauthy-User", user);
            }
            builder
        }
    };

    Ok(result
        .body(String::new())
        .expect("a status and a string body are always a valid response"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::auth_options::AuthOptions;
    use crate::config::trusted_proxies::TrustedProxies;

    const ADMIN_TOKEN: &str = "admin-secret";
    const TOKEN: &str = "s3cret-token-long-enough-to-keep";

    /// A server with one user, one token, and X-Rauthy-User turned on. `auth_file: None` so that
    /// nothing here writes to disk.
    fn test_config() -> Config {
        let mut auth_options = AuthOptions::default();
        auth_options.set_password(&"alice".into(), "hunter2");
        auth_options.add_token(TOKEN.to_string(), "alice".into());
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            message: "Rauthy says no!".to_string(),
            auth_file: None,
            auth_options,
            admin_token: Some(ADMIN_TOKEN.to_string()),
            include_user_header: true,
            ignore_ip: false,
            allow_path_token: true,
            health_listen: None,
            trusted_proxies: TrustedProxies::loopback(),
            ip_ttl: None,
            token_ttl: None,
            max_allowed_ips: None,
        }
    }

    /// An admin request as the cli makes one.
    fn admin(path: &str, body: &str) -> warp::test::RequestBuilder {
        warp::test::request()
            .method("POST")
            .path(path)
            .header(ADMIN_HEADER, ADMIN_TOKEN)
            .header("content-type", "application/json")
            .body(body)
    }

    /// `warp::path` matches a single segment and leaves the rest to the next filter, so a named
    /// route without `path::end` also owns everything *below* it - and the route below these is
    /// the catch-all that answers `200` to an authorized caller.
    #[tokio::test]
    async fn a_named_route_does_not_own_the_paths_beneath_it() {
        let filter = routes(test_config());
        let status = async |path: &str| {
            warp::test::request()
                .path(path)
                .reply(&filter)
                .await
                .status()
        };

        for below in ["/reload/private", "/user/private", "/mutate/private"] {
            assert_eq!(
                status(below).await,
                StatusCode::UNAUTHORIZED,
                "{} should be an ordinary auth check",
                below
            );
        }
    }

    /// nginx forwards the visitor's original path and reads any 2xx as "serve it", so a path
    /// rauthy answers without credentials is a path anybody can have on every site it guards.
    /// `/status` was one. It lives on its own socket now, and on this one it is an auth check
    /// like everything else.
    #[tokio::test]
    async fn the_health_endpoint_is_not_on_the_socket_that_answers_auth_checks() {
        let unauthenticated = warp::test::request()
            .remote_addr("203.0.113.9:5000".parse().unwrap())
            .path("/status");

        assert_eq!(
            unauthenticated.reply(&routes(test_config())).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            warp::test::request()
                .path("/status")
                .reply(&health_routes())
                .await
                .status(),
            StatusCode::OK
        );
    }

    /// A username is echoed back as X-Rauthy-User, so one that no header can carry used to panic
    /// the handler - on *every* request by that user, because the name was already in the auth
    /// file by then. Refused where it is created, and survived where it is used.
    #[tokio::test]
    async fn a_username_no_header_can_carry_is_refused_and_never_panics() {
        let filter = routes(test_config());
        let created = admin("/user", r#"{"username":"ev\nil","password":"pw"}"#)
            .reply(&filter)
            .await;
        assert_eq!(created.status(), StatusCode::BAD_REQUEST);
        // named, so that a body this test malformed by accident cannot pass as a refusal
        assert!(
            String::from_utf8_lossy(created.body()).contains("could not be sent back"),
            "refused for the wrong reason: {:?}",
            created.body()
        );

        // One that got in before the check existed, or by a hand-edit of the auth file: the auth
        // decision still has to reach nginx, just without the header it cannot express.
        let mut config = test_config();
        config
            .auth_options
            .add_token("poisoned-token-long-enough".to_string(), "ev\nil".into());
        let answered = warp::test::request()
            .path("/x?token=poisoned-token-long-enough")
            .reply(&routes(config))
            .await;
        assert_eq!(answered.status(), StatusCode::OK);
        assert!(!answered.headers().contains_key("X-Rauthy-User"));
    }

    /// The allow list is checked before any credential, so an address on it is a credential.
    /// Believing a header about which address that is means believing whoever sent the header.
    #[tokio::test]
    async fn a_forwarded_address_is_read_only_from_a_proxy_we_were_told_about() {
        let mut config = test_config();
        config
            .auth_options
            .add_ip_and_user("8.8.8.8".parse().unwrap(), None);
        let filter = routes(config);

        // Straight at rauthy, claiming to be the allow listed address.
        let spoofed = warp::test::request()
            .remote_addr("203.0.113.9:5000".parse().unwrap())
            .header("x-forwarded-for", "8.8.8.8")
            .path("/private")
            .reply(&filter)
            .await;
        assert_eq!(spoofed.status(), StatusCode::UNAUTHORIZED);

        // The same claim from the loopback proxy, which is trusted - and which appends the
        // address it actually saw, so the rightmost entry is the one that counts.
        let forwarded = warp::test::request()
            .remote_addr("127.0.0.1:5000".parse().unwrap())
            .header("x-forwarded-for", "8.8.8.8")
            .path("/private")
            .reply(&filter)
            .await;
        assert_eq!(forwarded.status(), StatusCode::OK);

        let appended_to = warp::test::request()
            .remote_addr("127.0.0.1:5000".parse().unwrap())
            .header("x-forwarded-for", "8.8.8.8, 203.0.113.9")
            .path("/private")
            .reply(&filter)
            .await;
        assert_eq!(
            appended_to.status(),
            StatusCode::UNAUTHORIZED,
            "the client wrote the left of the header; nginx appended the right"
        );
    }

    /// A bypass token is an arbitrary string that never expires, so unlimited guesses at one is
    /// the whole of the attack.
    #[tokio::test]
    async fn an_address_that_keeps_guessing_stops_being_listened_to() {
        let filter = routes(test_config());
        let guess = |token: &'static str| {
            warp::test::request()
                .remote_addr("203.0.113.9:5000".parse().unwrap())
                .path(&format!("/private?token={}", token))
                .reply(&filter)
        };

        for _ in 0..10 {
            assert_eq!(guess("wrong").await.status(), StatusCode::UNAUTHORIZED);
        }
        // the real token, now that the budget is spent
        assert_eq!(guess(TOKEN).await.status(), StatusCode::UNAUTHORIZED);
    }

    /// The path was the one channel a token could be guessed at for free: it was excluded from
    /// the throttle entirely, so a wrong guess there cost nothing and there was no number of them
    /// that was too many.
    #[tokio::test]
    async fn a_path_segment_that_is_not_a_token_is_counted_too() {
        let filter = routes(test_config());
        let guess = |token: String| {
            warp::test::request()
                .remote_addr("203.0.113.9:5000".parse().unwrap())
                .path(&format!("/private/{}", token))
                .reply(&filter)
        };

        for n in 0..100 {
            assert_eq!(
                guess(format!("wrong-{}", n)).await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            guess(TOKEN.to_string()).await.status(),
            StatusCode::UNAUTHORIZED,
            "the budget is spent, so the path is no longer read as a token"
        );

        // and spending it costs this address only that channel
        let by_header = warp::test::request()
            .remote_addr("203.0.113.9:5000".parse().unwrap())
            .path("/private")
            .header("x-bypass-token", TOKEN)
            .reply(&filter)
            .await;
        assert_eq!(by_header.status(), StatusCode::OK);
    }

    /// The channel can be closed outright, which is the setting to reach for when nothing is
    /// using it: a credential in the path is a credential in every log between here and the
    /// client.
    #[tokio::test]
    async fn a_path_token_is_not_read_at_all_when_the_channel_is_closed() {
        let mut config = test_config();
        config.allow_path_token = false;

        let reply = warp::test::request()
            .path(&format!("/private/{}", TOKEN))
            .reply(&routes(config))
            .await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    }

    /// Every browser sends one of these before it has been asked for credentials, so counting
    /// them would lock out everyone behind a shared address for browsing normally.
    #[tokio::test]
    async fn a_request_carrying_no_credentials_is_not_a_guess() {
        let filter = routes(test_config());
        let plain = || {
            warp::test::request()
                .remote_addr("203.0.113.9:5000".parse().unwrap())
                .path("/private")
                .reply(&filter)
        };

        for _ in 0..50 {
            assert_eq!(plain().await.status(), StatusCode::UNAUTHORIZED);
        }
        let allowed = warp::test::request()
            .remote_addr("203.0.113.9:5000".parse().unwrap())
            .path(&format!("/private?token={}", TOKEN))
            .reply(&filter)
            .await;
        assert_eq!(allowed.status(), StatusCode::OK);
    }

    /// A loopback guard is satisfied by a proxy forwarding a visitor's request, which is exactly
    /// what the readme's nginx config does - so the admin endpoints were reachable from the
    /// internet, and registering a command that way is remote code execution wearing a reverse
    /// proxy. There is no longer any way in but the secret.
    #[tokio::test]
    async fn an_admin_request_without_the_secret_gets_an_auth_decision_instead() {
        let body = r#"{"username":"alice","command":{"command":"id"}}"#;
        let filter = routes(test_config());

        let from_loopback = warp::test::request()
            .method("POST")
            .path("/user")
            .header("content-type", "application/json")
            .remote_addr("127.0.0.1:5000".parse().unwrap())
            .body(body)
            .reply(&filter)
            .await;
        assert_eq!(from_loopback.status(), StatusCode::UNAUTHORIZED);

        let wrong_secret = warp::test::request()
            .method("POST")
            .path("/user")
            .header(ADMIN_HEADER, "not-the-secret")
            .header("content-type", "application/json")
            .remote_addr("127.0.0.1:5000".parse().unwrap())
            .body(body)
            .reply(&filter)
            .await;
        assert_eq!(wrong_secret.status(), StatusCode::UNAUTHORIZED);

        // and with the secret it is allowed, command and all
        assert_eq!(
            admin("/user", body).reply(&filter).await.status(),
            StatusCode::CREATED
        );
    }

    /// With no secret configured and none generated there is nothing to check against, so the
    /// endpoints are closed rather than open.
    #[tokio::test]
    async fn admin_endpoints_are_closed_when_there_is_no_secret_at_all() {
        let mut open = test_config();
        open.admin_token = None;

        let reply = warp::test::request()
            .path("/reload")
            .remote_addr("127.0.0.1:5000".parse().unwrap())
            .reply(&routes(open))
            .await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    }

    /// A page in a browser cannot set the admin header without asking permission first, and it
    /// cannot help attaching Origin. Both are refused, so neither the secret nor its absence is
    /// what a cross site request runs into.
    #[tokio::test]
    async fn an_admin_request_from_a_browser_is_refused_twice_over() {
        let filter = routes(test_config());
        let body = r#"{"username":"mallory","token":"a-token-long-enough-to-keep"}"#;

        let cross_origin = admin("/user", body)
            .header("origin", "https://example.com")
            .reply(&filter)
            .await;
        assert_eq!(cross_origin.status(), StatusCode::UNAUTHORIZED);

        // the content type a form could produce, which is the one a browser may send without
        // asking first
        let as_a_form = warp::test::request()
            .method("POST")
            .path("/user")
            .header(ADMIN_HEADER, ADMIN_TOKEN)
            .header("content-type", "text/plain;charset=UTF-8")
            .body(body)
            .reply(&filter)
            .await;
        assert_eq!(as_a_form.status(), StatusCode::UNAUTHORIZED);

        // and json with a charset on it is still json
        let with_a_charset = warp::test::request()
            .method("POST")
            .path("/user")
            .header(ADMIN_HEADER, ADMIN_TOKEN)
            .header("content-type", "application/json; charset=utf-8")
            .body(body)
            .reply(&filter)
            .await;
        assert_eq!(with_a_charset.status(), StatusCode::CREATED);
    }

    /// A token is guessed at rather than derived, so a short one is a short problem.
    #[tokio::test]
    async fn a_new_bypass_token_has_to_be_long_enough() {
        let refused = admin("/user", r#"{"username":"alice","token":"s3cret"}"#)
            .reply(&routes(test_config()))
            .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(
            String::from_utf8_lossy(refused.body()).contains("at least"),
            "{:?}",
            refused.body()
        );
    }

    /// rfc 7617 makes the scheme case insensitive, and clients send `basic`. The old
    /// `replace("Basic ", "")` matched neither that nor a credential with the text inside it.
    #[tokio::test]
    async fn the_basic_auth_scheme_is_read_the_way_the_rfc_defines_it() {
        let filter = routes(test_config());
        let with = |header: &'static str| {
            warp::test::request()
                .path("/private")
                .header("authorization", header)
                .reply(&filter)
        };

        // base64("alice:hunter2")
        assert_eq!(with("Basic YWxpY2U6aHVudGVyMg==").await.status(), 200);
        assert_eq!(with("basic YWxpY2U6aHVudGVyMg==").await.status(), 200);
        assert_eq!(with("BASIC YWxpY2U6aHVudGVyMg==").await.status(), 200);
        assert_eq!(with("Bearer YWxpY2U6aHVudGVyMg==").await.status(), 401);
        assert_eq!(with("YWxpY2U6aHVudGVyMg==").await.status(), 401);
        // base64("alice:wrong")
        assert_eq!(with("Basic YWxpY2U6d3Jvbmc=").await.status(), 401);
        // a user who does not exist, which must look the same as a wrong password
        assert_eq!(with("Basic Ym9iOmh1bnRlcjI=").await.status(), 401);
        // not base64 at all
        assert_eq!(with("Basic !!!!").await.status(), 401);
    }

    /// A password may contain a colon and a username may not, so the *first* one separates them.
    #[tokio::test]
    async fn a_password_containing_a_colon_is_still_that_password() {
        let mut config = test_config();
        config.auth_options.set_password(&"alice".into(), "a:b:c");

        // base64("alice:a:b:c")
        let reply = warp::test::request()
            .path("/private")
            .header("authorization", "Basic YWxpY2U6YTpiOmM=")
            .reply(&routes(config))
            .await;
        assert_eq!(reply.status(), StatusCode::OK);
    }

    /// `/a/token` and `/a/token/` are the same url to everyone but a naive split.
    #[tokio::test]
    async fn a_path_token_is_found_through_a_trailing_slash() {
        let filter = routes(test_config());
        let at = |path: String| warp::test::request().path(&path).reply(&filter);

        assert_eq!(at(format!("/a/b/{}", TOKEN)).await.status(), 200);
        assert_eq!(at(format!("/a/b/{}/", TOKEN)).await.status(), 200);
        assert_eq!(at(format!("/a/b/{}//", TOKEN)).await.status(), 200);
        assert_eq!(at("/a/b/wrong/".to_string()).await.status(), 401);
    }

    /// `body::bytes` buffers whatever arrives, and an oversized body should not be held at all.
    #[tokio::test]
    async fn an_admin_body_has_a_size_to_it() {
        let filter = routes(test_config());

        let ordinary = admin("/user", r#"{"username":"alice","password":"pw"}"#)
            .reply(&filter)
            .await;
        assert_eq!(ordinary.status(), StatusCode::CREATED);

        // 401 rather than 413: the limit rejects, and a rejected admin request falls through to
        // the auth route - the same reason a proxy-forwarded /user gets an auth decision.
        let huge = admin(
            "/user",
            &format!(
                r#"{{"username":"{}"}}"#,
                "a".repeat(MAX_ADMIN_BODY as usize)
            ),
        )
        .reply(&filter)
        .await;
        assert_eq!(huge.status(), StatusCode::UNAUTHORIZED);
    }

    /// Removing a password leaves every address it authorized still authorized, so revoking a
    /// user has to reach the allow list or it does not revoke anything.
    #[tokio::test]
    async fn removing_a_user_shuts_the_door_they_left_open() {
        let mut config = test_config();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        config
            .auth_options
            .add_ip_and_user(ip, Some(&"alice".into()));
        let filter = routes(config);

        let from_their_address = || {
            warp::test::request()
                .remote_addr("203.0.113.9:5000".parse().unwrap())
                .path("/private")
                .reply(&filter)
        };
        assert_eq!(from_their_address().await.status(), StatusCode::OK);

        let removed = admin("/mutate", r#"{"op":"remove_user","username":"alice"}"#)
            .reply(&filter)
            .await;
        assert_eq!(removed.status(), ADMIN_OK);

        assert_eq!(
            from_their_address().await.status(),
            StatusCode::UNAUTHORIZED,
            "the address they allow listed goes with them"
        );
        assert_eq!(
            warp::test::request()
                .path(&format!("/private?token={}", TOKEN))
                .reply(&filter)
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "and so does their token"
        );
        assert_eq!(
            warp::test::request()
                .path("/private")
                .header("authorization", "Basic YWxpY2U6aHVudGVyMg==")
                .reply(&filter)
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "and their password"
        );
    }

    /// The allow list is the one credential a caller never presents, so it is the one that has
    /// to stop working on its own.
    #[tokio::test]
    async fn an_allow_list_entry_stops_working_once_its_ttl_has_run_out() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let from_that_address = || {
            warp::test::request()
                .remote_addr("203.0.113.9:5000".parse().unwrap())
                .path("/private")
        };

        let mut config = test_config();
        config.ip_ttl = Some(std::time::Duration::from_secs(60));
        config.auth_options.add_ip_and_user(ip, None);

        let mut expired = config.clone();
        assert_eq!(
            from_that_address().reply(&routes(config)).await.status(),
            StatusCode::OK
        );

        // the same entry, granted a minute and a second ago
        let granted = expired.auth_options.ip_granted[&ip];
        expired.auth_options.ip_granted.insert(ip, granted - 61);
        assert_eq!(
            from_that_address().reply(&routes(expired)).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    /// A token is used verbatim and written down somewhere - a bookmark, a cron line, a chat
    /// message - so a leaked one works until something ends it.
    #[tokio::test]
    async fn a_bypass_token_stops_working_once_its_ttl_has_run_out() {
        let by_token = async |config: Config| {
            let filter = routes(config);
            warp::test::request()
                .remote_addr("203.0.113.9:5000".parse().unwrap())
                .path("/private")
                .header("x-bypass-token", TOKEN)
                .reply(&filter)
                .await
                .status()
        };

        let mut config = test_config();
        config.token_ttl = Some(std::time::Duration::from_secs(60));
        let mut expired = config.clone();
        assert_eq!(by_token(config).await, StatusCode::OK);

        // the same token, granted a minute and a second ago
        let key = crate::config::auth_options::token_key(TOKEN);
        let granted = expired.auth_options.token_granted[&key];
        expired.auth_options.token_granted.insert(key, granted - 61);
        assert_eq!(by_token(expired).await, StatusCode::UNAUTHORIZED);
    }

    /// The default, and what rauthy has always done.
    #[tokio::test]
    async fn without_a_ttl_an_allow_list_entry_lasts() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let mut config = test_config();
        assert!(config.ip_ttl.is_none());
        config.auth_options.add_ip_and_user(ip, None);
        config.auth_options.ip_granted.insert(ip, 0); // granted in 1970

        let reply = warp::test::request()
            .remote_addr("203.0.113.9:5000".parse().unwrap())
            .path("/private")
            .reply(&routes(config))
            .await;
        assert_eq!(reply.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn an_authorized_reply_names_the_rule_that_matched() {
        let filter = routes(test_config());
        let reply = warp::test::request()
            .path(&format!("/x?token={}", TOKEN))
            .reply(&filter)
            .await;

        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["X-Rauthy-Auth-Type"], "BypassTokenQuery");
        assert_eq!(reply.headers()["X-Rauthy-User"], "alice");
    }

    #[test]
    fn secrets_compare_by_value_only() {
        assert!(secret_eq("s3cret", "s3cret"));
        assert!(!secret_eq("s3cret", "s3crey"));
        assert!(!secret_eq("s3cret", "s3cre"));
        assert!(!secret_eq("s3cret", "s3crett"));
        assert!(!secret_eq("s3cret", ""));
        assert!(secret_eq("", ""));
    }
}
