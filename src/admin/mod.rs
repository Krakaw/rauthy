use crate::access_log::AccessLog;
use crate::config::auth_options::Username;
use crate::config::command::UserCommand;
use crate::config::mutation::Mutation;
use crate::config::trusted_proxies::TrustedProxies;
use crate::config::{Config, blocking};
use crate::error::RauthyError;
use crate::server::secret_eq;
use crate::server::throttle::Throttle;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use tokio::sync::Mutex;
use warp::http::{HeaderMap, Response, StatusCode, header};
use warp::reply::with_status;
use warp::{Filter, Rejection, Reply};

const MAX_BODY_BYTES: u64 = 16 * 1024;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Debug)]
struct Unauthorized;
impl warp::reject::Reject for Unauthorized {}

#[derive(Debug)]
struct Invalid(String);
impl warp::reject::Reject for Invalid {}

fn invalid(message: impl ToString) -> Rejection {
    warp::reject::custom(Invalid(message.to_string()))
}

// No AddCommand: it would turn the admin password into a shell on this host. Use `rauthy cmd`.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    SaveUser {
        username: String,
        password: Option<String>,
        token: Option<String>,
    },
    DeleteUser {
        username: String,
    },
    DeleteToken {
        id: String,
    },
    DeleteCommand {
        username: String,
        index: usize,
        command: String,
    },
    AddIp {
        ip: String,
        username: Option<String>,
    },
    DeleteIp {
        ip: IpAddr,
    },
    ClearIps,
}

#[derive(Deserialize)]
struct StatsQuery {
    hours: i64,
}

#[derive(Deserialize)]
struct LogQuery {
    before: Option<i64>,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    q: String,
}

#[derive(Serialize)]
struct TokenView {
    id: String,
    hint: String,
}

#[derive(Serialize, Default)]
struct UserView {
    has_password: bool,
    tokens: Vec<TokenView>,
    commands: Vec<UserCommand>,
    ips: Vec<IpAddr>,
}

/// Lets the UI name a token without ever receiving it. Keyed per process, so it can't be
/// brute-forced back to a weak token.
fn token_id(token: &str) -> String {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    format!("{:016x}", KEY.hash_one(token))
}

fn token_hint(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() < 12 {
        return "…".to_string();
    }
    format!("…{}", chars[chars.len() - 4..].iter().collect::<String>())
}

pub fn routes(
    config: Arc<Mutex<Config>>,
    access_log: AccessLog,
    trusted_proxies: TrustedProxies,
    password: String,
) -> impl Filter<Extract = (impl Reply,), Error = Infallible> + Clone {
    let expected: Arc<str> =
        format!("Basic {}", STANDARD.encode(format!("admin:{password}"))).into();
    // Its own throttle: guesses at a site must not lock the admin out, nor the reverse.
    let throttle = Arc::new(Throttle::default());
    let authed = warp::header::headers_cloned()
        .and(warp::addr::remote())
        .and_then(move |headers: HeaderMap, peer: Option<SocketAddr>| {
            let from = trusted_proxies
                .client_ip(peer, &headers)
                .or(peer.map(|p| p.ip()));
            let sent = headers.get(header::AUTHORIZATION).map(|v| v.to_str());
            let allowed = match (sent, from) {
                (None, _) => false,
                (_, Some(ip)) if !throttle.allows(ip) => {
                    log::warn!(
                        "Refusing an admin UI login from {}: too many wrong ones",
                        ip
                    );
                    false
                }
                (Some(sent), from) => {
                    let right = sent.is_ok_and(|sent| secret_eq(sent, &expected));
                    if !right {
                        log::warn!("Wrong admin UI login from {:?}", from);
                    }
                    match from {
                        Some(ip) if right => throttle.record_success(ip),
                        Some(ip) => throttle.record_failure(ip),
                        None => {}
                    }
                    right
                }
            };
            std::future::ready(if allowed {
                Ok(())
            } else {
                Err(warp::reject::custom(Unauthorized))
            })
        })
        .untuple_one();
    let config = warp::any().map(move || Arc::clone(&config));
    let access_log = warp::any().map(move || access_log.clone());

    let asset = |content_type: &'static str, body: &'static str| {
        warp::any().map(move || {
            Response::builder()
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CONTENT_SECURITY_POLICY, CSP)
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(header::CACHE_CONTROL, "no-cache")
                .body(body)
        })
    };
    let index = warp::path::end().and(asset(
        "text/html; charset=utf-8",
        include_str!("index.html"),
    ));
    let css = warp::path!("admin.css").and(asset("text/css", include_str!("admin.css")));
    let js = warp::path!("admin.js").and(asset("text/javascript", include_str!("admin.js")));

    let state_route = warp::path!("api" / "state")
        .and(config.clone())
        .and(access_log.clone())
        .and_then(state);
    let stats_route = warp::path!("api" / "stats")
        .and(warp::query())
        .and(access_log.clone())
        .and_then(|query: StatsQuery, log: AccessLog| {
            query_reply(move || log.stats(query.hours.clamp(24, 720)))
        });
    let log_route = warp::path!("api" / "log")
        .and(warp::query())
        .and(access_log)
        .and_then(|query: LogQuery, log: AccessLog| {
            query_reply(move || {
                log.page(query.before.unwrap_or(i64::MAX), &query.outcome, &query.q)
            })
        });
    // Browsers attach Basic credentials to cross-site requests too. A custom header forces a CORS
    // preflight, which nothing here answers, so other sites can't trigger actions.
    let action_route = warp::path!("api" / "action")
        .and(warp::post())
        .and(warp::header::exact("x-rauthy-admin", "1"))
        .and(warp::body::content_length_limit(MAX_BODY_BYTES))
        .and(warp::body::json())
        .and(config)
        .and_then(act);

    let pages = warp::get().and(
        index
            .or(css)
            .or(js)
            .or(state_route)
            .or(stats_route)
            .or(log_route),
    );
    authed.and(pages.or(action_route)).recover(recover)
}

async fn query_reply<T: Serialize + Send + 'static>(
    query: impl FnOnce() -> Result<T, RauthyError> + Send + 'static,
) -> Result<warp::reply::Json, Rejection> {
    Ok(warp::reply::json(&blocking(query).await?))
}

async fn state(config: Arc<Mutex<Config>>, log: AccessLog) -> Result<warp::reply::Json, Rejection> {
    let (options, ignore_ip, ip_ttl) = {
        let config = config.lock().await;
        (config.auth_options.clone(), config.ignore_ip, config.ip_ttl)
    };
    query_reply(move || {
        let last_seen = log.last_seen_by_ip()?;
        let mut users: BTreeMap<String, UserView> = BTreeMap::new();
        for user in options.passwords.values() {
            users.entry(user.to_string()).or_default().has_password = true;
        }
        for (token, user) in &options.tokens {
            users
                .entry(user.to_string())
                .or_default()
                .tokens
                .push(TokenView {
                    id: token_id(token),
                    hint: token_hint(token),
                });
        }
        for (user, commands) in options.commands.iter().filter(|(_, c)| !c.is_empty()) {
            users.entry(user.to_string()).or_default().commands = commands.clone();
        }
        let mut ips: Vec<_> = options.ips.iter().collect();
        ips.sort_by_key(|(ip, _)| **ip);
        for (ip, names) in &ips {
            for user in names.iter() {
                users.entry(user.to_string()).or_default().ips.push(**ip);
            }
        }
        let ips: Vec<_> = ips
            .iter()
            .map(|(ip, users)| {
                let granted = options.ip_granted.get(ip);
                let expires = granted.zip(ip_ttl).map(|(at, ttl)| at + ttl.as_secs());
                json!({
                    "ip": ip,
                    "users": users,
                    "last_seen": last_seen.get(&ip.to_string()),
                    "expires": expires,
                })
            })
            .collect();
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "ignore_ip": ignore_ip,
            "users": users,
            "ips": ips,
        }))
    })
    .await
}

fn valid_username(raw: &str) -> Result<Username, Rejection> {
    let name = raw.trim();
    // `:` ends the username in basic auth, so a password for such a name could never match.
    if name.is_empty() || name.contains(':') || !Username::is_sendable(name) {
        return Err(invalid(
            "A username needs at least one character, and no colon or control characters",
        ));
    }
    Ok(name.into())
}

async fn act(action: Action, config: Arc<Mutex<Config>>) -> Result<impl Reply, Rejection> {
    let mut config = config.lock().await;
    let options = &config.auth_options;
    let mutations = match action {
        Action::SaveUser {
            username,
            password,
            token,
        } => {
            let username = valid_username(&username)?;
            let mut mutations = Vec::new();
            if let Some(password) = password.filter(|p| !p.is_empty()) {
                mutations.push(Mutation::SetPassword {
                    username: username.clone(),
                    password,
                });
            }
            if let Some(token) = token.filter(|t| !t.is_empty()) {
                if options.check_token(&token).is_some_and(|o| o != username) {
                    return Err(invalid("That token already belongs to another user"));
                }
                mutations.push(Mutation::AddToken { username, token });
            }
            if mutations.is_empty() {
                return Err(invalid("Set a password or a token"));
            }
            mutations
        }
        Action::DeleteUser { username } => vec![Mutation::RemoveUser {
            username: username.into(),
        }],
        Action::DeleteToken { id } => {
            // Ids change when the server restarts, so a page left open can hold a stale one.
            let token = options.tokens.keys().find(|token| token_id(token) == id);
            let token = token.ok_or_else(|| invalid("Token not found. Refresh and try again"))?;
            vec![Mutation::RemoveToken {
                token: token.clone(),
            }]
        }
        Action::DeleteCommand {
            username,
            index,
            command,
        } => {
            let username = Username::from(username);
            let current = options.commands.get(&username).and_then(|c| c.get(index));
            if current.is_none_or(|c| c.command != command) {
                return Err(invalid("That command has changed. Refresh and try again"));
            }
            vec![Mutation::RemoveCommand { username, index }]
        }
        Action::AddIp { ip, username } => {
            let ip = ip
                .trim()
                .parse()
                .map_err(|_| invalid("Not a valid IP address"))?;
            let username = match username.filter(|u| !u.trim().is_empty()) {
                Some(username) => Some(valid_username(&username)?),
                None => None,
            };
            vec![Mutation::AddIp { ip, username }]
        }
        Action::DeleteIp { ip } => vec![Mutation::RemoveIp { ip }],
        Action::ClearIps => vec![Mutation::ClearIps],
    };
    for mutation in &mutations {
        log::info!("Applying change from the admin UI: {}", mutation);
    }
    config.apply(mutations).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn recover(rejection: Rejection) -> Result<warp::reply::Response, Infallible> {
    if rejection.find::<Unauthorized>().is_some() {
        let reply = with_status("Sign in as admin", StatusCode::UNAUTHORIZED);
        let challenge = "Basic realm=\"Rauthy admin\"";
        return Ok(warp::reply::with_header(reply, "WWW-Authenticate", challenge).into_response());
    }
    let (status, message) = if let Some(Invalid(message)) = rejection.find() {
        (StatusCode::BAD_REQUEST, message.clone())
    } else if let Some(e) = rejection.find::<RauthyError>() {
        log::error!("Admin request failed: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    } else if rejection.is_not_found() {
        (StatusCode::NOT_FOUND, "Not found".to_string())
    } else {
        (StatusCode::BAD_REQUEST, "Bad request".to_string())
    };
    Ok(with_status(message, status).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server;
    use crate::store::tests::TempDir;
    use serde_json::Value;
    use std::path::PathBuf;
    use std::time::Duration;

    const PASSWORD: &str = "correct horse battery";

    fn setup(db_file: Option<PathBuf>) -> (Arc<Mutex<Config>>, AccessLog) {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            message: "no".to_string(),
            db_file,
            legacy_auth_file: None,
            auth_options: Default::default(),
            admin_token: None,
            include_user_header: false,
            ignore_ip: false,
            trusted_proxies: TrustedProxies::loopback(),
            ip_ttl: Some(Duration::from_secs(60)),
            admin: None,
        };
        let log = AccessLog::open(None, 30).unwrap();
        (Arc::new(Mutex::new(config)), log)
    }

    fn ui(
        config: Arc<Mutex<Config>>,
        log: AccessLog,
    ) -> impl Filter<Extract = (impl Reply,), Error = Infallible> + Clone {
        let proxies = TrustedProxies::loopback();
        routes(config, log, proxies, PASSWORD.to_string())
    }

    fn basic(user: &str, password: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
    }

    fn get(path: &str) -> warp::test::RequestBuilder {
        let request = warp::test::request().path(path);
        request.header("authorization", basic("admin", PASSWORD))
    }

    fn action(body: Value) -> warp::test::RequestBuilder {
        let request = get("/api/action").method("POST");
        request.header("x-rauthy-admin", "1").json(&body)
    }

    #[tokio::test]
    async fn every_route_needs_the_admin_password_and_actions_need_the_csrf_header() {
        let (config, log) = setup(None);
        let ui = ui(config.clone(), log);
        for path in [
            "/",
            "/admin.js",
            "/api/state",
            "/api/stats?hours=24",
            "/api/log",
        ] {
            let anonymous = warp::test::request().path(path);
            assert_eq!(anonymous.reply(&ui).await.status(), 401, "{path}");
            let wrong = warp::test::request().path(path);
            let wrong = wrong.header("authorization", basic("admin", "wrong"));
            assert_eq!(wrong.reply(&ui).await.status(), 401, "{path}");
            assert_eq!(get(path).reply(&ui).await.status(), 200, "{path}");
        }

        let forged = get("/api/action").method("POST");
        let forged = forged.json(&json!({"action": "add_ip", "ip": "6.6.6.6"}));
        assert_eq!(forged.reply(&ui).await.status(), 400);
        assert!(config.lock().await.auth_options.ips.is_empty());
    }

    #[tokio::test]
    async fn guessing_the_admin_password_stops_being_listened_to() {
        let (config, log) = setup(None);
        let ui = ui(config.clone(), log);
        let from = |addr: &str, password: &str| {
            let request = warp::test::request().path("/");
            let request = request.remote_addr(addr.parse().unwrap());
            request.header("authorization", basic("admin", password))
        };
        for _ in 0..10 {
            let guess = from("203.0.113.9:1", "wrong").reply(&ui).await;
            assert_eq!(guess.status(), 401);
        }
        let locked_out = from("203.0.113.9:1", PASSWORD).reply(&ui).await;
        assert_eq!(locked_out.status(), 401);
        let elsewhere = from("203.0.113.10:1", PASSWORD).reply(&ui).await;
        assert_eq!(elsewhere.status(), 200);
    }

    #[tokio::test]
    async fn users_made_in_the_ui_can_sign_in_and_no_secret_reaches_the_ui_or_the_log() {
        let (config, log) = setup(None);
        let ui = ui(config.clone(), log.clone());
        let proxies = TrustedProxies::loopback();
        let auth = server::routes(config.clone(), None, proxies, Some(log));
        // Standard base64 of this contains both '+' and '/'.
        let password = "~~>??>~~??";
        assert!(basic("al", password).contains('+') && basic("al", password).contains('/'));
        let token = "tok-0123456789abcdef";
        let save =
            json!({"action": "save_user", "username": "al", "password": password, "token": token});
        assert_eq!(action(save).reply(&ui).await.status(), 204);

        let visit = |path: &str| {
            let request = warp::test::request().path(path).header("host", "app.test");
            request.remote_addr("10.0.0.9:1".parse().unwrap())
        };
        assert_eq!(visit("/private").reply(&auth).await.status(), 401);
        let bad = visit("/private").header("authorization", basic("al", "hunter2"));
        assert_eq!(bad.reply(&auth).await.status(), 401);
        let good = visit("/private").header("authorization", basic("al", password));
        assert_eq!(good.reply(&auth).await.status(), 200);
        // The address is now allowed, so this token is never checked but still must be masked.
        let by_ip = visit(&format!("/deep/{token}/")).reply(&auth).await;
        assert_eq!(by_ip.headers()["X-Rauthy-Auth-Type"], "ClientIp");

        let read = async |path: &str| {
            let reply = get(path).reply(&ui).await;
            String::from_utf8(reply.body().to_vec()).unwrap()
        };
        let mut raw = String::new();
        for _ in 0..200 {
            raw = read("/api/log").await;
            if raw.matches("\"id\"").count() == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let rows: Vec<Value> = serde_json::from_str(&raw).unwrap();
        let field = |row: &Value, name: &str| row[name].as_str().map(String::from);
        let seen: Vec<_> = rows
            .iter()
            .rev()
            .map(|r| (field(r, "outcome"), field(r, "user"), field(r, "path")))
            .collect();
        let expected = [
            ("prompted", None, "/private"),
            ("rejected", Some("al"), "/private"),
            ("allowed", Some("al"), "/private"),
            ("allowed", Some("al"), "/deep/[token]/"),
        ]
        .map(|(o, u, p)| {
            (
                Some(o.to_string()),
                u.map(String::from),
                Some(p.to_string()),
            )
        });
        assert_eq!(seen, expected);

        let everything = raw + &read("/api/state").await + &read("/api/stats?hours=24").await;
        let stored = basic("al", password).replace("Basic ", "");
        let stored_url_safe = stored.replace('+', "-").replace('/', "_");
        for secret in [password, token, "hunter2", &stored, &stored_url_safe] {
            assert!(!everything.contains(secret), "leaked {secret}");
        }

        let delete = json!({"action": "delete_user", "username": "al"});
        assert_eq!(action(delete).reply(&ui).await.status(), 204);
        assert_eq!(visit("/private").reply(&auth).await.status(), 401);
    }

    #[tokio::test]
    async fn a_change_is_live_only_once_it_is_stored() {
        let dir = TempDir::new("apply");
        let (config, log) = setup(Some(dir.0.join("rauthy.db")));
        config.lock().await.load().await.unwrap();
        let ui = ui(config.clone(), log);
        let add = |ip: &str| action(json!({"action": "add_ip", "ip": ip}));

        assert_eq!(add("10.0.0.1").reply(&ui).await.status(), 204);
        config.lock().await.auth_options = Default::default();
        config.lock().await.reload().await.unwrap();
        assert_eq!(
            config.lock().await.auth_options.ips.len(),
            1,
            "it was stored"
        );

        config.lock().await.db_file = Some(dir.0.join("missing").join("rauthy.db"));
        assert_eq!(add("10.0.0.2").reply(&ui).await.status(), 500);
        assert!(config.lock().await.reload().await.is_err());
        assert_eq!(config.lock().await.auth_options.ips.len(), 1);
    }

    #[tokio::test]
    async fn rejects_input_that_would_do_nothing_or_break_auth() {
        let (config, log) = setup(None);
        let ui = ui(config.clone(), log);
        for body in [
            json!({"action": "add_ip", "ip": "nope"}),
            json!({"action": "delete_token", "id": "stale"}),
            json!({"action": "save_user", "username": "a:b", "password": "x"}),
            json!({"action": "save_user", "username": "ev\nil", "password": "x"}),
            json!({"action": "save_user", "username": "al"}),
            json!({"action": "delete_command", "username": "al", "index": 0, "command": "x"}),
        ] {
            let reply = action(body.clone()).reply(&ui).await;
            assert_eq!(reply.status(), 400, "{body}");
        }
    }
}
