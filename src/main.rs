mod client;
mod config;
mod error;
mod server;

use crate::config::auth_options::Username;
use crate::config::command::UserCommand;
use crate::config::mutation::Mutation;
use crate::error::RauthyError;
use crate::server::start;
use clap::{Arg, ArgAction, ArgMatches, Command};
use config::Config;
use env_logger::Env;
use regex::Regex;
use std::net::IpAddr;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn parse_ip(raw: &str) -> Result<IpAddr, RauthyError> {
    raw.parse()
        .map_err(|e| RauthyError::Config(format!("Invalid IP address {:?}: {}", raw, e)))
}

#[tokio::main]
async fn main() -> Result<(), RauthyError> {
    // Before the logger, so RUST_LOG works from .env too. Config::new() calls this again; it's a no-op.
    dotenvy::dotenv().ok();
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();
    let matches = build_app();

    let mut config = Config::new().await?;

    if let Some(mutation) = mutation_from(&matches)? {
        return apply(&mut config, mutation).await;
    }

    start(config).await?;
    Ok(())
}

/// Hands the change to a running server when there is one, so that the server remains the only
/// writer of the auth file. With nothing listening there is no in-memory state to contradict, so
/// editing the file directly is safe.
async fn apply(config: &mut Config, mutation: Mutation) -> Result<(), RauthyError> {
    if client::send(config.listen, config.admin_token.as_deref(), &mutation).await? {
        log::info!("Server applied: {}", mutation);
    } else {
        config.apply(&mutation).await?;
        log::info!("No server running, edited the auth file: {}", mutation);
    }
    Ok(())
}

/// Turns the parsed arguments into the one change they describe, or `None` to start the server.
fn mutation_from(matches: &ArgMatches) -> Result<Option<Mutation>, RauthyError> {
    let no_parameters = || RauthyError::Config("No parameters supplied".to_string());

    if let Some(matches) = matches.subcommand_matches("user") {
        let username = matches.get_one::<String>("username").unwrap().clone();
        let password = matches.get_one::<String>("password").unwrap().clone();
        return Ok(Some(Mutation::SetPassword {
            username: username.into(),
            password,
        }));
    }

    if let Some(matches) = matches.subcommand_matches("domain") {
        let mutation = if matches.get_flag("clear-domains") {
            Mutation::ClearDomains
        } else if let Some(pattern) = matches.get_one::<String>("remove-domain") {
            Mutation::RemoveDomain {
                pattern: Regex::new(pattern)?,
            }
        } else if let Some(pattern) = matches.get_one::<String>("add-domain") {
            Mutation::AddDomain {
                pattern: Regex::new(pattern)?,
            }
        } else {
            return Err(no_parameters());
        };
        return Ok(Some(mutation));
    }

    if let Some(matches) = matches.subcommand_matches("bypass") {
        let mutation = if matches.get_flag("clear-tokens") {
            Mutation::ClearTokens
        } else if let Some(token) = matches.get_one::<String>("remove-token") {
            if token.is_empty() {
                return Err(RauthyError::Config(
                    "--remove-token requires a non-empty token".to_string(),
                ));
            }
            Mutation::RemoveToken {
                token: token.clone(),
            }
        } else if let Some(token) = matches.get_one::<String>("add-token").cloned() {
            // clap requires --username unless --remove-token/--clear-tokens is given.
            let username = matches.get_one::<String>("username").unwrap().clone();
            Mutation::AddToken {
                username: username.into(),
                token,
            }
        } else {
            return Err(no_parameters());
        };
        return Ok(Some(mutation));
    }

    if let Some(matches) = matches.subcommand_matches("cmd") {
        let username: Option<Username> = matches
            .get_one::<String>("username")
            .map(|u| u.clone().into());
        if matches.get_flag("clear") {
            return Ok(Some(Mutation::ClearCommands { username }));
        }
        // clap requires both unless --clear is given.
        return Ok(Some(Mutation::AddCommand {
            username: username.unwrap(),
            command: UserCommand {
                name: matches.get_one::<String>("name").cloned(),
                path: matches.get_one::<String>("path").cloned(),
                command: matches.get_one::<String>("command").unwrap().clone(),
            },
        }));
    }

    if let Some(matches) = matches.subcommand_matches("ip") {
        let mutation = if matches.get_flag("clear") {
            Mutation::ClearIps
        } else if let Some(raw) = matches.get_one::<String>("add") {
            Mutation::AddIp {
                ip: parse_ip(raw)?,
                username: matches
                    .get_one::<String>("username")
                    .filter(|u| !u.is_empty())
                    .map(|u| u.clone().into()),
            }
        } else if let Some(raw) = matches.get_one::<String>("delete") {
            Mutation::RemoveIp { ip: parse_ip(raw)? }
        } else {
            return Err(no_parameters());
        };
        return Ok(Some(mutation));
    }

    Ok(None)
}

fn build_app() -> ArgMatches {
    Command::new("rauthy")
        .version(VERSION)
        .author("Krakaw <41575888+Krakaw@users.noreply.github.com>")
        .about("An auth proxy service")
        .long_about(
            "An auth proxy service, designed to sit behind nginx `auth_request` or similar.\n\
             \n\
             Run with no subcommand to start the server. Each subcommand makes one change and \
             exits. If a server is listening on $LISTEN the change is handed to it, so it takes \
             effect immediately and the server writes the auth file; only when nothing is \
             listening does the cli edit $AUTH_FILE itself. That way the running server is always \
             the sole writer of the file and can never be out of step with it.",
        )
        .after_help("Run `rauthy --help` for environment variables, endpoints and examples.")
        .after_long_help(
            "ENVIRONMENT (read from the environment or a .env file):\n  \
               LISTEN              Address to bind, and the address the subcommands send \
                                   changes to [default: 127.0.0.1:3031]\n  \
               AUTH_FILE           JSON file storing users/tokens/IPs/domains. Without it \
                                   nothing is persisted, so changes last only until the \
                                   server stops\n  \
               BASIC_AUTH_MESSAGE  WWW-Authenticate realm message [default: \"Rauthy says no!\"]\n  \
               INCLUDE_USER_HEADER Return the matched username as X-Rauthy-User [default: false]\n  \
               IGNORE_IP           Never auto-authorize by client IP [default: false]\n  \
               ADMIN_TOKEN         Secret required by the admin endpoints, sent as the \
                                   x-rauthy-admin header. Unset, they answer loopback \
                                   clients only\n  \
               RUST_LOG            Log level: error|warn|info|debug|trace [default: info]\n\
             \n\
             ENDPOINTS:\n  \
               GET /status         Health check, always 200\n  \
               GET /reload         Re-read AUTH_FILE from disk, for hand-edits (admin)\n  \
               POST /mutate        Apply one change from the cli; 204 on success (admin)\n  \
               POST /user          Add a user as JSON: {username, password?, token?, \
                                   command?} (admin)\n  \
               GET /*              Everything else is an auth check: 200 if authorized, else 401\n\
             \n\
             The endpoints marked (admin) need ADMIN_TOKEN when it is set, and answer only \
             loopback clients when it is not. A caller that fails that check falls through to an \
             ordinary auth check, so a visitor who asks a proxy in front of rauthy for /reload \
             gets an auth decision rather than a reload.\n\
             \n\
             Auth responses always carry X-Rauthy-Authenticated (True/False); a 200 also carries \
             X-Rauthy-Auth-Type naming which rule matched.\n\
             \n\
             AUTHORIZATION (first match wins):\n  \
               1. Host header matches a domain regex (see `domain`)\n  \
               2. Client IP is on the allow list (see `ip`), unless IGNORE_IP=true\n  \
               3. Basic auth via the Authorization header (see `user`)\n  \
               4. Bypass token as ?token=<token> (see `bypass`)\n  \
               5. Bypass token in the x-bypass-token header\n  \
               6. Bypass token as the last path segment, e.g. /foo/bar/<token>\n\
             \n\
             The client IP is taken from http-client-ip, else x-forwarded-for. On any successful \
             auth other than by IP, that IP is added to the allow list and the user's commands run.\n\
             \n\
             EXAMPLES:\n  \
               rauthy                                       Start the server\n  \
               LISTEN=0.0.0.0:3031 RUST_LOG=debug rauthy     Start it verbosely on all interfaces\n  \
               rauthy user -u alice -p hunter2               Add/replace a basic auth user\n  \
               rauthy bypass -u alice -a s3cret-token        Add a bypass token for alice\n  \
               curl 'http://localhost:3031/?token=s3cret-token'\n  \
               curl -H 'x-bypass-token: s3cret-token' http://localhost:3031/\n  \
               curl -u alice:hunter2 http://localhost:3031/",
        )
        .subcommand(
            Command::new("user")
                .about("Add basic auth users")
                .long_about(
                    "Add or replace a basic auth user. Any existing passwords for the username \
                     are removed first, so a user has exactly one password.",
                )
                .after_help("Example:\n  rauthy user -u alice -p hunter2")
                .arg(
                    Arg::new("username")
                        .short('u')
                        .required(true)
                        .help("Adds a username for basic auth"),
                )
                .arg(
                    Arg::new("password")
                        .short('p')
                        .required(true)
                        .help("Adds a password for basic auth"),
                ),
        )
        .subcommand(
            Command::new("domain")
                .about("Add a domain regex to bypass auth")
                .long_about(
                    "Manage regexes matched against the request's Host header. A match authorizes \
                     the request outright, with no user attached — so no commands run and no IP is \
                     added to the allow list. The pattern is unanchored: `example.com` also matches \
                     `evil-example.com.attacker.net`. Anchor it (`^example\\.com$`) unless you mean \
                     otherwise.",
                )
                .after_help(
                    "Examples:\n  \
                       rauthy domain -a '^(.*\\.)?example\\.com$'\n  \
                       rauthy domain -r '^(.*\\.)?example\\.com$'\n  \
                       rauthy domain -c",
                )
                .arg(
                    Arg::new("remove-domain")
                        .short('r')
                        .help("Remove a domain regex that bypasses auth"),
                )
                .arg(
                    Arg::new("add-domain")
                        .short('a')
                        .help("Adds a domain regex to bypass auth"),
                )
                .arg(
                    Arg::new("clear-domains")
                        .short('c')
                        .action(ArgAction::SetTrue)
                        .help("Removes all domain regex bypasses"),
                ),
        )
        .subcommand(
            Command::new("bypass")
                .about("Manage bypass tokens")
                .long_about(
                    "Manage bypass tokens. A token authorizes a request as its owning user when \
                     passed as ?token=<token>, as an x-bypass-token header, or as the final path \
                     segment. Tokens are stored verbatim and never expire — remove them explicitly.",
                )
                .after_help(
                    "Examples:\n  \
                       rauthy bypass -u alice -a s3cret-token\n  \
                       rauthy bypass -r s3cret-token\n  \
                       rauthy bypass -c\n\
                     \n\
                     Using it:\n  \
                       curl 'http://localhost:3031/?token=s3cret-token'\n  \
                       curl -H 'x-bypass-token: s3cret-token' http://localhost:3031/\n  \
                       curl http://localhost:3031/any/path/s3cret-token",
                )
                .arg(
                    Arg::new("username")
                        .short('u')
                        .required_unless_present_any(["remove-token", "clear-tokens"])
                        .help("Username the token authenticates as"),
                )
                .arg(
                    Arg::new("add-token")
                        .short('a')
                        .help("Adds a bypass token, usable as ?token=, x-bypass-token, or a path suffix"),
                )
                .arg(
                    Arg::new("remove-token")
                        .short('r')
                        .help("Removes a bypass token"),
                )
                .arg(
                    Arg::new("clear-tokens")
                        .short('c')
                        .action(ArgAction::SetTrue)
                        .help("Clears the bypass tokens"),
                ),
        )
        .subcommand(
            Command::new("cmd")
                .about("Add a command for a user")
                .long_about(
                    "Manage shell commands run on every successful authentication for a user \
                     (except IP-only auth). Adding a command with an existing -n name replaces it.",
                )
                .after_help(
                    "Examples:\n  \
                       rauthy cmd -u alice -n wol -c 'wakeonlan aa:bb:cc:dd:ee:ff'\n  \
                       rauthy cmd -u alice -n deploy -p /srv/app -c './deploy.sh'\n  \
                       rauthy cmd -u alice -C   Clear alice's commands\n  \
                       rauthy cmd -C            Clear every user's commands",
                )
                .arg(
                    Arg::new("username")
                        .short('u')
                        .required_unless_present("clear")
                        .help("Adds a command for this username"),
                )
                .arg(Arg::new("name").short('n').help("A name for the command"))
                .arg(
                    Arg::new("command")
                        .short('c')
                        .required_unless_present("clear")
                        .help("The command to be executed"),
                )
                .arg(
                    Arg::new("path")
                        .short('p')
                        .required(false)
                        .help("The path for command execution"),
                )
                .arg(
                    Arg::new("clear")
                        .short('C')
                        .action(ArgAction::SetTrue)
                        .help(
                            "Clear all commands for this user if supplied otherwise all commands",
                        ),
                ),
        )
        .subcommand(
            Command::new("ip")
                .about("Manage ip addresses")
                .long_about(
                    "Manage the IP allow list. Any request from a listed IP is authorized without \
                     credentials, so the list grows on its own: every successful password or token \
                     auth adds the client's IP. Clear it when a lease changes hands. Set \
                     IGNORE_IP=true to disable IP auth entirely.",
                )
                .after_help(
                    "Examples:\n  \
                       rauthy ip -a 192.168.1.50 -u alice\n  \
                       rauthy ip -d 192.168.1.50\n  \
                       rauthy ip -C",
                )
                .arg(
                    Arg::new("delete")
                        .short('d')
                        .required_unless_present_any(["add", "clear"])
                        .help("Delete an authorized IP"),
                )
                .arg(
                    Arg::new("add")
                        .short('a')
                        .required_unless_present_any(["delete", "clear"])
                        .help("Add an authorized IP"),
                )
                .arg(
                    Arg::new("username")
                        .short('u')
                        .requires("add")
                        .help("Add a username for the IP address"),
                )
                .arg(
                    Arg::new("clear")
                        .short('C')
                        .action(ArgAction::SetTrue)
                        .help("Clear all IP addresses"),
                ),
        )
        .get_matches()
}
