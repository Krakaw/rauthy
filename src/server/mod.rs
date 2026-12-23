pub mod throttle;

use crate::access_log::{AccessLog, Entry, Outcome};
use crate::config::Config;
use crate::config::auth_options::{AuthOptions, Username, now_seconds};
use crate::config::command::UserCommand;
use crate::config::mutation::Mutation;
use crate::config::trusted_proxies::TrustedProxies;
use crate::error::RauthyError;
use crate::protocol::{ADMIN_HEADER, ADMIN_OK, MUTATE_PATH};
use crate::server::AuthenticationType::{
    BasicAuth, BypassTokenHeader, BypassTokenPath, BypassTokenQuery, ClientIp, Unauthenticated,
};
use crate::server::throttle::Throttle;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use bytes::Bytes;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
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
    user_agent: Option<String>,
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
    /// As sent, for the log. Empty when there is none.
    query: String,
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
    ///
    /// Clients encode with the standard base64 alphabet and rauthy stores the url-safe one, so a
    /// credential containing `+` or `/` is translated. Without that it never matches.
    fn basic_credential(&self) -> Option<String> {
        let header = self.basic.as_ref()?.trim();
        let (scheme, credential) = header.split_once(' ')?;
        scheme
            .eq_ignore_ascii_case("basic")
            .then(|| credential.trim().replace('+', "-").replace('/', "_"))
    }

    /// Who a basic auth header claims to be, right or wrong. Never the password.
    fn claimed_username(&self) -> Option<String> {
        let decoded = URL_SAFE.decode(self.basic_credential()?).ok()?;
        let (user, _) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
        Some(user.to_string())
    }

    /// The path and query, minus any token. One can be there even when an earlier rule, such as
    /// the allow list, is what let the request in.
    fn loggable_path(&self, options: &AuthOptions) -> String {
        // Anywhere in the value, not just all of it: a login redirect carries a whole url.
        let masked = |value: &str| {
            let decoded = fully_decoded(value);
            let mut tokens = options.tokens.keys().filter(|token| !token.is_empty());
            if tokens.any(|token| value.contains(token) || decoded.contains(token)) {
                "[token]".to_string()
            } else {
                value.to_string()
            }
        };
        let path = self.path.split('/').map(masked).collect::<Vec<_>>();
        if self.query.is_empty() {
            return path.join("/");
        }
        let query = self
            .query
            .split('&')
            .map(|pair| match pair.split_once('=') {
                // Right or wrong: a mistyped token is most of a real one.
                Some((name, _)) if fully_decoded(name) == "token" => "token=[token]".to_string(),
                Some((name, value)) => format!("{name}={}", masked(value)),
                None => masked(pair),
            });
        format!("{}?{}", path.join("/"), query.collect::<Vec<_>>().join("&"))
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

/// What a proxy adds to a request it forwards. The readme's nginx config sends both.
const FORWARDED: [&str; 2] = ["x-forwarded-for", "x-real-ip"];

/// How large an admin request body may be. One username, password, token and command; the
/// generous end of that is still a few hundred bytes. Without a bound `body::bytes` buffers
/// whatever arrives, and these endpoints answer any loopback client when ADMIN_TOKEN is unset.
const MAX_ADMIN_BODY: u64 = 64 * 1024;

/// Comparison that does not return early, so a wrong token cannot be discovered a byte at a time.
pub fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `raw` with its percent encoding undone, including encoding inside encoding, which is what a url
/// passed along inside another url ends up with.
fn fully_decoded(raw: &str) -> String {
    let mut text = raw.to_string();
    for _ in 0..4 {
        let decoded = percent_decode_str(&text).decode_utf8_lossy().into_owned();
        if decoded == text {
            break;
        }
        text = decoded;
    }
    text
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
/// The values that reach here are not rauthy's to choose - a username comes from the database,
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
/// With an `ADMIN_TOKEN` configured a caller must present it in the `x-rauthy-admin` header.
/// Without one, only clients on the loopback interface may use them.
///
/// A caller that fails the guard is *rejected* rather than refused outright, so the request falls
/// through to the ordinary auth route below. That matters behind a reverse proxy: nginx forwards
/// the original request uri, so a visitor asking for `https://yoursite/reload` arrives here on
/// that path. Rejecting means they get a normal auth decision instead of reaching the endpoint.
fn admin_guard(
    admin_token: Option<String>,
) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    warp::header::optional::<String>(ADMIN_HEADER)
        .and(warp::addr::remote())
        .and_then(move |supplied: Option<String>, peer: Option<SocketAddr>| {
            let admin_token = admin_token.clone();
            async move {
                let allowed = match &admin_token {
                    Some(token) => supplied.is_some_and(|s| secret_eq(&s, token)),
                    None => peer.is_some_and(|peer| peer.ip().is_loopback()),
                };
                if allowed {
                    Ok(())
                } else {
                    log::debug!("Refusing an admin request from {:?}", peer);
                    Err(warp::reject::not_found())
                }
            }
        })
        .untuple_one()
}

pub async fn start(config: Config) -> Result<(), RauthyError> {
    let listen = config.listen;
    let admin = match config.admin.clone() {
        Some(admin) => {
            let log = AccessLog::open(config.db_file.as_deref(), admin.log_retention_days)?;
            Some((admin, log))
        }
        None => None,
    };
    log::info!("Starting Rauthy on: {:?}", listen);
    if config.admin_token.is_none() {
        log::warn!(
            "ADMIN_TOKEN is not set, so /reload, /mutate and POST /user answer any client on the \
             loopback interface - which includes a reverse proxy forwarding those paths from the \
             internet. Set ADMIN_TOKEN to require the {} header instead.",
            ADMIN_HEADER
        );
    }

    let (admin_token, trusted_proxies) =
        (config.admin_token.clone(), config.trusted_proxies.clone());
    let config = Arc::new(Mutex::new(config));
    let access_log = admin.as_ref().map(|(_, log)| log.clone());
    let auth_server = warp::serve(routes(
        config.clone(),
        admin_token,
        trusted_proxies.clone(),
        access_log,
    ))
    .run(listen);
    match admin {
        // On a port of its own because nginx forwards the visitor's path to this one: a page here
        // would answer 200, which is how nginx is told to serve that path on every site.
        Some((admin, log)) => {
            log::info!("Starting the admin UI on: {:?}", admin.listen);
            let ui = crate::admin::routes(config, log, trusted_proxies, admin.password);
            tokio::join!(auth_server, warp::serve(ui).run(admin.listen));
        }
        None => auth_server.await,
    }
    Ok(())
}

/// Every route rauthy serves, in the order they are tried.
///
/// Separate from [`start`] so that tests can drive the real routing table. Which path reaches
/// which handler is a security decision here and not merely a wiring one: the last route matches
/// anything and answers `200` to an authorized caller, so a named route that matches more of the
/// url space than it means to hands out that `200` without asking anyone.
pub fn routes(
    config: Arc<Mutex<Config>>,
    admin_token: Option<String>,
    trusted_proxies: TrustedProxies,
    access_log: Option<AccessLog>,
) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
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
    // whatever comes next, so without this `/status/private` is the status route - answering an
    // unauthenticated `200`, which is precisely how nginx is told to serve a request. The admin
    // routes end theirs for the same reason: `/reload/anything` should be an auth check, not a
    // reload that happens to have trailing path on it.
    let status_route = warp::path("status")
        .and(warp::path::end())
        .and(warp::header::headers_cloned())
        .and_then(async |headers: HeaderMap| {
            // Forwarded, so a visitor asked for some site's own /status. Answering 200 would tell
            // nginx to serve that page to anybody.
            if FORWARDED.iter().any(|name| headers.contains_key(*name)) {
                Err(warp::reject::not_found())
            } else {
                Ok(StatusCode::OK)
            }
        });
    let reload_route = warp::path("reload")
        .and(warp::path::end())
        .and(admin_guard(admin_token.clone()))
        .and(config.clone())
        .then(reload_config)
        .map(admin_reply);
    let mutate_route = warp::path(MUTATE_PATH)
        .and(warp::path::end())
        .and(warp::post())
        .and(admin_guard(admin_token.clone()))
        .and(warp::body::content_length_limit(MAX_ADMIN_BODY))
        .and(warp::body::bytes())
        .and(config.clone())
        .then(mutate)
        .map(admin_reply);
    let user_route = warp::path("user")
        .and(warp::path::end())
        .and(warp::post())
        .and(admin_guard(admin_token))
        .and(warp::body::content_length_limit(MAX_ADMIN_BODY))
        .and(warp::body::bytes())
        .and(config.clone())
        .then(add_user)
        .map(admin_reply);
    let origin = ips
        .and(warp::addr::remote())
        .and(warp::header::optional::<String>("host"))
        .and(warp::header::headers_cloned())
        .map(|client_ip, peer, host, headers: HeaderMap| Origin {
            client_ip,
            peer,
            host,
            // Not `header::optional`, which answers 400 to a value that isn't ascii. This is only
            // for the log, so it must never decide whether a request gets in.
            user_agent: headers
                .get("user-agent")
                .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()),
        });
    let offered = warp::header::optional::<String>("authorization")
        .and(warp::header::optional::<String>("x-bypass-token"))
        .and(warp::query().map(|query: AuthQuery| query.token))
        .and(warp::path::tail().map(|tail: Tail| tail.as_str().to_string()))
        .and(warp::query::raw().or(warp::any().map(String::new)).unify())
        .map(|basic, header_token, query_token, path, query| Offered {
            basic,
            header_token,
            query_token,
            path,
            query,
        });
    let auth_route = warp::any()
        .and(config.clone())
        .and(throttle)
        .and(warp::any().map(move || access_log.clone()))
        .and(origin)
        .and(offered)
        .and_then(auth);
    user_route
        .or(mutate_route)
        .or(reload_route)
        .or(status_route)
        .or(auth_route)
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

/// Refuses a change that registers a command when nothing but being on loopback guards the
/// admin endpoints.
///
/// A loopback guard is satisfied by a reverse proxy forwarding a visitor's request, which is the
/// deployment the readme describes - so without a shared secret these endpoints are reachable
/// from the internet. That is bad enough for a password; a command turns it into running a
/// process as whoever rauthy runs as. The cli hits this too, and has to: its request and an
/// attacker's are the same request.
fn commands_are_permitted(
    mutations: &[Mutation],
    admin_token: Option<&str>,
) -> Result<(), AdminError> {
    if admin_token.is_some()
        || !mutations
            .iter()
            .any(|m| matches!(m, Mutation::AddCommand { .. }))
    {
        return Ok(());
    }
    Err(AdminError::BadRequest(
        "Refusing to register a command while ADMIN_TOKEN is unset: the admin endpoints are then \
         guarded only by being on loopback, which a reverse proxy forwarding a request satisfies. \
         Set ADMIN_TOKEN, or stop the server and let the cli edit the database directly."
            .to_string(),
    ))
}

/// Parses an admin request body, so that a malformed one is answered as a 400 rather than
/// rejected into the auth route.
fn parse_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, AdminError> {
    serde_json::from_slice(body)
        .map_err(|e| AdminError::BadRequest(format!("Could not parse the request body: {}", e)))
}

pub async fn reload_config(config: Arc<Mutex<Config>>) -> Result<StatusCode, AdminError> {
    log::info!("Reloading config");
    config.lock().await.reload().await?;
    Ok(ADMIN_OK)
}

/// Applies a change sent by the cli. While the server is running it is the only writer of the
/// auth state, so the cli hands its edits here rather than changing the database underneath us.
pub async fn mutate(body: Bytes, config: Arc<Mutex<Config>>) -> Result<StatusCode, AdminError> {
    let mutation: Mutation = parse_body(&body)?;
    let mut config = config.lock().await;
    commands_are_permitted(
        std::slice::from_ref(&mutation),
        config.admin_token.as_deref(),
    )?;
    log::info!("Applying change from the cli: {}", mutation);
    config.apply([mutation]).await?;
    Ok(ADMIN_OK)
}

pub async fn add_user(body: Bytes, config: Arc<Mutex<Config>>) -> Result<StatusCode, AdminError> {
    let user: AddUser = parse_body(&body)?;
    let mutations = user.mutations()?;

    let mut config = config.lock().await;
    commands_are_permitted(&mutations, config.admin_token.as_deref())?;
    for mutation in &mutations {
        log::info!("{}", mutation);
    }
    config.apply(mutations).await?;
    // 201, not ADMIN_OK: this endpoint predates the cli protocol and its callers expect it.
    Ok(StatusCode::CREATED)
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

fn log_entry(
    options: &AuthOptions,
    origin: &Origin,
    offered: &Offered,
    authorized: &AuthenticationType,
    user: Option<&Username>,
) -> Entry {
    let user = match authorized {
        Unauthenticated => offered.claimed_username(),
        // Nobody signed in for this one, so name everybody who has from that address.
        ClientIp => origin
            .client_ip
            .and_then(|ip| options.ips.get(&ip))
            .filter(|users| !users.is_empty())
            .map(|users| {
                let names: Vec<_> = users.iter().map(|u| u.to_string()).collect();
                names.join(", ")
            }),
        _ => user.map(|u| u.to_string()),
    };
    Entry {
        ip: origin.client_ip.map(|ip| ip.to_string()),
        user,
        outcome: match authorized {
            Unauthenticated if offered.is_a_guess() => Outcome::Rejected,
            Unauthenticated => Outcome::Prompted,
            _ => Outcome::Allowed,
        },
        auth_type: (*authorized != Unauthenticated).then(|| authorized.as_str().to_string()),
        host: origin.host.clone().unwrap_or_default(),
        path: offered.loggable_path(options),
        user_agent: origin.user_agent.clone().unwrap_or_default(),
    }
}

async fn auth(
    config: Arc<Mutex<Config>>,
    throttle: Arc<Throttle>,
    access_log: Option<AccessLog>,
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

    let mut config = config.lock().await;

    if guessing
        && let Some(ip) = counted_against
        && !throttle.allows(ip)
    {
        log::warn!(
            "Refusing to check credentials from {}: too many wrong ones",
            ip
        );
        if let Some(access_log) = &access_log {
            let entry = log_entry(
                &config.auth_options,
                &origin,
                &offered,
                &Unauthenticated,
                None,
            );
            access_log.record(entry);
        }
        return Ok(unauthorized(&config.message)
            .body(String::new())
            .expect("a status and a string body are always a valid response"));
    }

    // Before the allow list is consulted, so an entry that has run out is never the thing that
    // authorizes a request - not even the one that notices it has run out.
    if let Some(ttl) = config.ip_ttl
        && config.auth_options.expire_ips(ttl, now_seconds())
    {
        config.write().await?;
    }

    let mut logged_in_user: Option<Username> = None;
    let mut authorized = Unauthenticated;

    if authorized == Unauthenticated
        && !config.ignore_ip
        && let Some(client_ip) = client_ip
    {
        if config.auth_options.ips.contains_key(&client_ip) {
            log::debug!("IP found, authorizing");
            authorized = ClientIp;
        } else {
            log::debug!("IP not authorized");
        }
    }

    if authorized == Unauthenticated
        && let Some(credential) = offered.basic_credential()
    {
        logged_in_user = config.auth_options.passwords.get(&credential).cloned();
        if logged_in_user.is_some() {
            log::debug!("Found basic auth user {:?}", logged_in_user);
            authorized = BasicAuth;
        } else {
            log::debug!("No basic auth user found.");
        }
    }

    if authorized == Unauthenticated
        && let Some(token) = &offered.query_token
        && let Some(user) = config.auth_options.check_token(token)
    {
        authorized = BypassTokenQuery;
        logged_in_user = Some(user);
        log::debug!("Query token matched user: {:?}", logged_in_user);
    }

    if authorized == Unauthenticated
        && let Some(token) = &offered.header_token
        && let Some(user) = config.auth_options.check_token(token)
    {
        authorized = BypassTokenHeader;
        logged_in_user = Some(user);
        log::debug!("Header token matched user: {:?}", logged_in_user);
    }

    if authorized == Unauthenticated
        && let token = offered.path_token()
        && !token.is_empty()
    {
        if let Some(user) = config.auth_options.check_token(token) {
            authorized = BypassTokenPath;
            logged_in_user = Some(user);
            log::debug!("Path token matched user: {:?}", logged_in_user);
        } else {
            log::debug!("No tokens matched");
        }
    }

    if authorized != Unauthenticated
        && authorized != ClientIp
        && let Some(user) = logged_in_user.clone()
    {
        log::debug!("Found user {:?}", user);
        // Only when it actually adds something: otherwise every request by an already known
        // user rewrites the stored auth state, on the auth path, holding the lock.
        if let Some(client_ip) = client_ip
            && config
                .auth_options
                .ips
                .get(&client_ip)
                .is_none_or(|users| !users.contains(&user))
        {
            let grant = Mutation::AddIp {
                ip: client_ip,
                username: Some(user.clone()),
            };
            config.apply([grant]).await?;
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
            Unauthenticated if guessing => throttle.record_failure(ip),
            Unauthenticated => {}
            _ => throttle.record_success(ip),
        }
    }

    if let Some(access_log) = &access_log {
        access_log.record(log_entry(
            &config.auth_options,
            &origin,
            &offered,
            &authorized,
            logged_in_user.as_ref(),
        ));
    }

    let result = match authorized {
        Unauthenticated => {
            log::debug!("Invalid credentials or IP, requesting auth.");
            unauthorized(&config.message)
        }
        _ => {
            let mut builder = Builder::new()
                .status(StatusCode::OK)
                .header("X-Rauthy-Authenticated", HeaderValue::from_static("True"))
                .header(
                    "X-Rauthy-Auth-Type",
                    HeaderValue::from_static(authorized.as_str()),
                );
            if config.include_user_header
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

    const ADMIN_TOKEN: &str = "admin-secret";

    /// A server with one user, one token, and X-Rauthy-User turned on. `db_file: None` so that
    /// nothing here writes to disk.
    fn test_config() -> Config {
        let mut auth_options = AuthOptions::default();
        auth_options.set_password(&"alice".into(), "hunter2");
        auth_options.add_token("s3cret".to_string(), "alice".into());
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            message: "Rauthy says no!".to_string(),
            db_file: None,
            legacy_auth_file: None,
            auth_options,
            admin_token: Some(ADMIN_TOKEN.to_string()),
            include_user_header: true,
            ignore_ip: false,
            trusted_proxies: TrustedProxies::loopback(),
            ip_ttl: None,
            admin: None,
        }
    }

    fn routes(config: Config) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
        let (token, proxies) = (config.admin_token.clone(), config.trusted_proxies.clone());
        super::routes(Arc::new(Mutex::new(config)), token, proxies, None)
    }

    #[tokio::test]
    async fn the_log_has_the_full_address_without_the_token() {
        let config = Arc::new(Mutex::new(test_config()));
        let log = AccessLog::open(None, 30).unwrap();
        let filter = super::routes(config, None, TrustedProxies::loopback(), Some(log.clone()));
        for path in [
            "/a/s3cret?q=1&next=/b",
            "/a?q=1&token=s3cret",
            "/a?token=wrong&x=s3cret",
            "/a?%74oken=wrong",
            "/a/s3%63ret",
            "/a?next=%2Fb%3Ftoken%3Ds3cret&q=1",
            "/a?next=%252Fb%253Ftoken%253Ds3%2563ret",
            "/a?next=%2Fb%3Fc%3D1",
            "/a",
        ] {
            warp::test::request()
                .path(path)
                .header("host", "app.test")
                .reply(&filter)
                .await;
        }
        let mut logged = Vec::new();
        for _ in 0..200 {
            let rows = serde_json::to_value(log.page(i64::MAX, "", "").unwrap()).unwrap();
            logged = rows
                .as_array()
                .unwrap()
                .iter()
                .rev()
                .map(|row| format!("{}{}", row["host"], row["path"]).replace('"', ""))
                .collect();
            if logged.len() == 9 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            logged,
            [
                "app.test/a/[token]?q=1&next=/b",
                "app.test/a?q=1&token=[token]",
                "app.test/a?token=[token]&x=[token]",
                "app.test/a?token=[token]",
                "app.test/a/[token]",
                "app.test/a?next=[token]&q=1",
                "app.test/a?next=[token]",
                "app.test/a?next=%2Fb%3Fc%3D1",
                "app.test/a",
            ]
        );
    }

    #[tokio::test]
    async fn a_user_agent_that_is_not_ascii_does_not_stop_a_login() {
        let response = warp::test::request()
            .path("/")
            .header("x-bypass-token", "s3cret")
            .header(
                "user-agent",
                HeaderValue::from_bytes("Café/1.0".as_bytes()).unwrap(),
            )
            .reply(&routes(test_config()))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_login_that_could_not_be_stored_does_not_allow_the_address() {
        let mut config = test_config();
        config.db_file = Some("/nonexistent/rauthy.db".into());
        let config = Arc::new(Mutex::new(config));
        let filter = super::routes(Arc::clone(&config), None, TrustedProxies::loopback(), None);
        let response = warp::test::request()
            .path("/")
            .remote_addr("203.0.113.9:1000".parse().unwrap())
            .header("x-bypass-token", "s3cret")
            .reply(&filter)
            .await;
        assert_ne!(response.status(), StatusCode::OK);
        assert!(config.lock().await.auth_options.ips.is_empty());
    }

    /// nginx forwards the path the visitor asked for, so this is somebody's own /status page.
    #[tokio::test]
    async fn a_forwarded_status_request_is_an_auth_check() {
        let filter = routes(test_config());
        for header in FORWARDED {
            let forwarded = warp::test::request()
                .path("/status")
                .header(header, "203.0.113.9")
                .reply(&filter)
                .await;
            assert_eq!(forwarded.status(), StatusCode::UNAUTHORIZED, "{}", header);
        }
    }

    /// `warp::path` matches a single segment and leaves the rest to the next filter, so a named
    /// route without `path::end` also owns everything *below* it - and the route below these is
    /// the catch-all that answers `200` to an authorized caller. `/status` needs no credentials,
    /// so before this was fixed `/status/anything` was an unauthenticated `200`, which is exactly
    /// what tells nginx to serve the request.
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

        assert_eq!(status("/status").await, StatusCode::OK);
        for below in [
            "/status/private",
            "/reload/private",
            "/user/private",
            "/mutate/private",
        ] {
            assert_eq!(
                status(below).await,
                StatusCode::UNAUTHORIZED,
                "{} should be an ordinary auth check",
                below
            );
        }
    }

    /// A username is echoed back as X-Rauthy-User, so one that no header can carry used to panic
    /// the handler - on *every* request by that user, because the name was already stored
    /// by then. Refused where it is created, and survived where it is used.
    #[tokio::test]
    async fn a_username_no_header_can_carry_is_refused_and_never_panics() {
        let filter = routes(test_config());
        let created = warp::test::request()
            .method("POST")
            .path("/user")
            .header(ADMIN_HEADER, ADMIN_TOKEN)
            .body(r#"{"username":"ev\nil","password":"pw"}"#)
            .reply(&filter)
            .await;
        assert_eq!(created.status(), StatusCode::BAD_REQUEST);
        // named, so that a body this test malformed by accident cannot pass as a refusal
        assert!(
            String::from_utf8_lossy(created.body()).contains("could not be sent back"),
            "refused for the wrong reason: {:?}",
            created.body()
        );

        // One that got in before the check existed, or by a hand-edit of the database: the auth
        // decision still has to reach nginx, just without the header it cannot express.
        let mut config = test_config();
        config
            .auth_options
            .add_token("poisoned".to_string(), "ev\nil".into());
        let answered = warp::test::request()
            .path("/x?token=poisoned")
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
        assert_eq!(guess("s3cret").await.status(), StatusCode::UNAUTHORIZED);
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
            .path("/private?token=s3cret")
            .reply(&filter)
            .await;
        assert_eq!(allowed.status(), StatusCode::OK);
    }

    /// A loopback guard is satisfied by a proxy forwarding a visitor's request, so registering a
    /// command that way is remote code execution wearing a reverse proxy.
    #[tokio::test]
    async fn a_command_is_not_registered_on_a_loopback_only_guard() {
        let body = r#"{"username":"alice","command":{"command":"id"}}"#;

        let mut open = test_config();
        open.admin_token = None;
        let refused = warp::test::request()
            .method("POST")
            .path("/user")
            .remote_addr("127.0.0.1:5000".parse().unwrap())
            .body(body)
            .reply(&routes(open))
            .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(
            String::from_utf8_lossy(refused.body()).contains("ADMIN_TOKEN"),
            "{:?}",
            refused.body()
        );

        // with a shared secret the caller is who they say they are, so it is allowed
        let allowed = warp::test::request()
            .method("POST")
            .path("/user")
            .header(ADMIN_HEADER, ADMIN_TOKEN)
            .body(body)
            .reply(&routes(test_config()))
            .await;
        assert_eq!(allowed.status(), StatusCode::CREATED);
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
    }

    /// `/a/token` and `/a/token/` are the same url to everyone but a naive split.
    #[tokio::test]
    async fn a_path_token_is_found_through_a_trailing_slash() {
        let filter = routes(test_config());
        let at = |path: &'static str| warp::test::request().path(path).reply(&filter);

        assert_eq!(at("/a/b/s3cret").await.status(), 200);
        assert_eq!(at("/a/b/s3cret/").await.status(), 200);
        assert_eq!(at("/a/b/s3cret//").await.status(), 200);
        assert_eq!(at("/a/b/wrong/").await.status(), 401);
    }

    /// `body::bytes` buffers whatever arrives, and these endpoints answer any loopback client
    /// when ADMIN_TOKEN is unset. The limit reads Content-Length, so an oversized body is
    /// refused before any of it is held.
    #[tokio::test]
    async fn an_admin_body_has_a_size_to_it() {
        let filter = routes(test_config());
        let admin = |body: String| {
            warp::test::request()
                .method("POST")
                .path("/user")
                .header(ADMIN_HEADER, ADMIN_TOKEN)
                .body(body)
                .reply(&filter)
        };

        let ordinary = admin(r#"{"username":"alice","password":"pw"}"#.to_string()).await;
        assert_eq!(ordinary.status(), StatusCode::CREATED);

        // 401 rather than 413: the limit rejects, and a rejected admin request falls through to
        // the auth route - the same reason a proxy-forwarded /user gets an auth decision.
        let huge = admin(format!(
            r#"{{"username":"{}"}}"#,
            "a".repeat(MAX_ADMIN_BODY as usize)
        ))
        .await;
        assert_eq!(huge.status(), StatusCode::UNAUTHORIZED);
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
            .path("/x?token=s3cret")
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
