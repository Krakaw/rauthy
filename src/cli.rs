use crate::config::auth_options::Username;
use crate::config::command::UserCommand;
use crate::config::mutation::Mutation;
use crate::error::RauthyError;
use clap::{Arg, ArgAction, ArgMatches, Command};
use regex::Regex;
use std::net::IpAddr;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn parse_ip(raw: &str) -> Result<IpAddr, RauthyError> {
    raw.parse()
        .map_err(|e| RauthyError::Config(format!("Invalid IP address {:?}: {}", raw, e)))
}

fn no_parameters() -> RauthyError {
    RauthyError::Config("No parameters supplied".to_string())
}

/// The one change the arguments describe, or `None` when no subcommand was given and the caller
/// should start the server instead.
pub fn mutation_from(matches: &ArgMatches) -> Result<Option<Mutation>, RauthyError> {
    let mutation = match matches.subcommand() {
        Some(("user", matches)) => user_mutation(matches),
        Some(("domain", matches)) => domain_mutation(matches)?,
        Some(("bypass", matches)) => bypass_mutation(matches)?,
        Some(("cmd", matches)) => cmd_mutation(matches),
        Some(("ip", matches)) => ip_mutation(matches)?,
        _ => return Ok(None),
    };
    Ok(Some(mutation))
}

fn user_mutation(matches: &ArgMatches) -> Mutation {
    // clap requires both.
    Mutation::SetPassword {
        username: matches
            .get_one::<String>("username")
            .unwrap()
            .clone()
            .into(),
        password: matches.get_one::<String>("password").unwrap().clone(),
    }
}

fn domain_mutation(matches: &ArgMatches) -> Result<Mutation, RauthyError> {
    if matches.get_flag("clear-domains") {
        Ok(Mutation::ClearDomains)
    } else if let Some(pattern) = matches.get_one::<String>("remove-domain") {
        Ok(Mutation::RemoveDomain {
            pattern: Regex::new(pattern)?,
        })
    } else if let Some(pattern) = matches.get_one::<String>("add-domain") {
        Ok(Mutation::AddDomain {
            pattern: Regex::new(pattern)?,
        })
    } else {
        Err(no_parameters())
    }
}

fn bypass_mutation(matches: &ArgMatches) -> Result<Mutation, RauthyError> {
    if matches.get_flag("clear-tokens") {
        Ok(Mutation::ClearTokens)
    } else if let Some(token) = matches.get_one::<String>("remove-token") {
        if token.is_empty() {
            return Err(RauthyError::Config(
                "--remove-token requires a non-empty token".to_string(),
            ));
        }
        Ok(Mutation::RemoveToken {
            token: token.clone(),
        })
    } else if let Some(token) = matches.get_one::<String>("add-token").cloned() {
        // clap requires --username unless --remove-token/--clear-tokens is given.
        Ok(Mutation::AddToken {
            username: matches
                .get_one::<String>("username")
                .unwrap()
                .clone()
                .into(),
            token,
        })
    } else {
        Err(no_parameters())
    }
}

fn cmd_mutation(matches: &ArgMatches) -> Mutation {
    let username: Option<Username> = matches
        .get_one::<String>("username")
        .map(|u| u.clone().into());
    if matches.get_flag("clear") {
        return Mutation::ClearCommands { username };
    }
    // clap requires both unless --clear is given.
    Mutation::AddCommand {
        username: username.unwrap(),
        command: UserCommand {
            name: matches.get_one::<String>("name").cloned(),
            path: matches.get_one::<String>("path").cloned(),
            command: matches.get_one::<String>("command").unwrap().clone(),
        },
    }
}

fn ip_mutation(matches: &ArgMatches) -> Result<Mutation, RauthyError> {
    if matches.get_flag("clear") {
        Ok(Mutation::ClearIps)
    } else if let Some(raw) = matches.get_one::<String>("add") {
        Ok(Mutation::AddIp {
            ip: parse_ip(raw)?,
            username: matches
                .get_one::<String>("username")
                .filter(|u| !u.is_empty())
                .map(|u| u.clone().into()),
        })
    } else if let Some(raw) = matches.get_one::<String>("delete") {
        Ok(Mutation::RemoveIp { ip: parse_ip(raw)? })
    } else {
        Err(no_parameters())
    }
}

/// The full argument spec. Kept separate from `get_matches` so tests can parse
/// argument lists through the real definition.
pub fn command() -> Command {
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
               POST /mutate        Apply one change from the cli (admin)\n  \
               POST /user          Add a user as JSON: {username, password?, token?, \
                                   command?} (admin)\n  \
               GET /*              Everything else is an auth check: 200 if authorized, else 401\n\
             \n\
             The endpoints marked (admin) need ADMIN_TOKEN when it is set, and answer only \
             loopback clients when it is not. They answer 204 on success, never 200: a caller \
             that fails the admin check falls through to an ordinary auth check, so a visitor \
             who asks a proxy in front of rauthy for /reload gets an auth decision rather than a \
             reload - and 204 is how a caller tells the two apart.\n\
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mutation(args: &[&str]) -> Result<Option<Mutation>, RauthyError> {
        let matches = command()
            .try_get_matches_from(args)
            .expect("arguments should parse");
        mutation_from(&matches)
    }

    #[test]
    fn every_subcommand_maps_to_its_mutation() {
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (
                vec!["rauthy", "user", "-u", "alice", "-p", "pw"],
                "set password for alice",
            ),
            (
                vec!["rauthy", "bypass", "-u", "alice", "-a", "tok"],
                "add bypass token \"tok\" for alice",
            ),
            (
                vec!["rauthy", "bypass", "-r", "tok"],
                "remove bypass token \"tok\"",
            ),
            (vec!["rauthy", "bypass", "-c"], "clear all bypass tokens"),
            (
                vec!["rauthy", "domain", "-a", "example"],
                "add domain regex \"example\"",
            ),
            (
                vec!["rauthy", "domain", "-r", "example"],
                "remove domain regex \"example\"",
            ),
            (vec!["rauthy", "domain", "-c"], "clear all domain regexes"),
            (
                vec!["rauthy", "cmd", "-u", "alice", "-c", "echo"],
                "add command for alice: `cd . && echo`",
            ),
            (vec!["rauthy", "cmd", "-C"], "clear commands for all users"),
            (
                vec!["rauthy", "ip", "-a", "10.0.0.1", "-u", "alice"],
                "allow ip 10.0.0.1 for alice",
            ),
            (vec!["rauthy", "ip", "-d", "10.0.0.1"], "remove ip 10.0.0.1"),
            (vec!["rauthy", "ip", "-C"], "clear all allowed ips"),
        ];

        for (args, expected) in cases {
            let parsed = mutation(&args).unwrap_or_else(|e| panic!("{:?}: {}", args, e));
            let parsed = parsed.unwrap_or_else(|| panic!("{:?} produced no mutation", args));
            assert_eq!(parsed.to_string(), expected, "for {:?}", args);
        }
    }

    #[test]
    fn no_subcommand_means_start_the_server() {
        assert!(mutation(&["rauthy"]).unwrap().is_none());
    }

    #[test]
    fn a_subcommand_with_no_parameters_is_an_error() {
        // clap enforces one of add/delete/clear for `ip`, so only these two can reach the check.
        assert!(mutation(&["rauthy", "domain"]).is_err());
        assert!(mutation(&["rauthy", "bypass", "-u", "alice"]).is_err());
    }

    #[test]
    fn the_argument_spec_is_internally_consistent() {
        command().debug_assert();
    }
}
