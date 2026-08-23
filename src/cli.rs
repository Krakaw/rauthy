use crate::config::auth_options::{MIN_TOKEN_LENGTH, Username};
use crate::config::command::UserCommand;
use crate::config::mutation::Mutation;
use clap::builder::NonEmptyStringValueParser;
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, value_parser};
use std::net::IpAddr;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The one change the arguments describe, or `None` when no subcommand was given and the caller
/// should start the server instead.
///
/// Infallible: every argument is validated by the spec in [`command`], so a value read here is
/// already a parsed `IpAddr` or `Regex`, and clap has enforced that exactly one action was asked
/// for. Bad input is reported by clap as a usage error, before this is reached.
/// Whether the arguments asked for a healthcheck rather than a change or a server.
pub fn is_healthcheck(matches: &ArgMatches) -> bool {
    matches!(matches.subcommand(), Some(("healthcheck", _)))
}

pub fn mutation_from(matches: &ArgMatches) -> Option<Mutation> {
    match matches.subcommand() {
        Some(("user", matches)) => Some(user_mutation(matches)),
        Some(("bypass", matches)) => Some(bypass_mutation(matches)),
        Some(("cmd", matches)) => Some(cmd_mutation(matches)),
        Some(("ip", matches)) => Some(ip_mutation(matches)),
        _ => None,
    }
}

fn user_mutation(matches: &ArgMatches) -> Mutation {
    // The spec requires a username either way, and a password unless --delete was given.
    let username: Username = matches
        .get_one::<String>("username")
        .unwrap()
        .clone()
        .into();
    if matches.get_flag("delete") {
        return Mutation::RemoveUser { username };
    }
    Mutation::SetPassword {
        username,
        password: matches.get_one::<String>("password").unwrap().clone(),
    }
}

fn bypass_mutation(matches: &ArgMatches) -> Mutation {
    if matches.get_flag("clear-tokens") {
        Mutation::ClearTokens
    } else if let Some(token) = matches.get_one::<String>("remove-token") {
        Mutation::RemoveToken {
            token: token.clone(),
        }
    } else {
        // The "action" group requires exactly one of the three, and --username with this one.
        Mutation::AddToken {
            username: matches
                .get_one::<String>("username")
                .unwrap()
                .clone()
                .into(),
            token: matches.get_one::<String>("add-token").unwrap().clone(),
        }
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

fn ip_mutation(matches: &ArgMatches) -> Mutation {
    if matches.get_flag("clear") {
        Mutation::ClearIps
    } else if let Some(ip) = matches.get_one::<IpAddr>("add") {
        Mutation::AddIp {
            ip: *ip,
            // The spec refuses a blank one, so a value present here is a real username.
            username: matches
                .get_one::<String>("username")
                .map(|u| u.clone().into()),
        }
    } else {
        // The "action" group requires exactly one of the three.
        Mutation::RemoveIp {
            ip: *matches.get_one::<IpAddr>("delete").unwrap(),
        }
    }
}

/// A username, refused if it is one the server could not echo back as `X-Rauthy-User`.
///
/// Checked by the argument spec rather than by the builders above, so that a name which would
/// break every later request by that user is reported as a usage error - before it is written to
/// the auth file, where nothing but a hand-edit gets it out again.
fn username_value(raw: &str) -> Result<String, String> {
    // Trimmed to match what POST /user stores, so the two ways in cannot produce two users.
    let name = raw.trim();
    if name.is_empty() {
        return Err("a username cannot be blank".to_string());
    }
    if !Username::is_sendable(name) {
        return Err(format!(
            "{:?} could not be sent back as the X-Rauthy-User header - no control characters",
            raw
        ));
    }
    Ok(name.to_string())
}

/// A new bypass token, refused if it is short enough to be guessed at.
///
/// Checked by the argument spec so the refusal is a usage error naming the length, rather than a
/// change that travels to the server and comes back as a 400.
fn token_value(raw: &str) -> Result<String, String> {
    if raw.chars().count() < MIN_TOKEN_LENGTH {
        return Err(format!(
            "a bypass token must be at least {} characters - it is looked up by value and never \
             expires, so its length is the only work a guesser has to do",
            MIN_TOKEN_LENGTH
        ));
    }
    Ok(raw.to_string())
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
               IP_TTL              How long an allow list entry lasts, as 30d/12h/90m/45s or \
                                   a number of seconds. Unset, entries never expire\n  \
               MAX_ALLOWED_IPS     How many allow list entries to keep, oldest dropped first. \
                                   Unset, as many as arrive\n  \
               TOKEN_TTL           How long a bypass token lasts after it is added, same \
                                   format as IP_TTL. Unset, tokens never expire\n  \
               ADMIN_TOKEN         Secret required by the admin endpoints, sent as the \
                                   x-rauthy-admin header. Unset, rauthy generates one and \
                                   writes it to $AUTH_FILE.admin (0600), which is where the \
                                   cli reads it from\n  \
               ALLOW_PATH_TOKEN    Read a bypass token from the last path segment \
                                   [default: true]\n  \
               HEALTH_LISTEN       Address to serve GET /status on. Its own socket, never \
                                   $LISTEN. Unset, there is no health endpoint\n  \
               TRUSTED_PROXIES     Comma separated addresses and cidr blocks whose \
                                   X-Forwarded-For is read. Everyone else is judged by the \
                                   address they connect from [default: 127.0.0.0/8, ::1]\n  \
               RUST_LOG            Log level: error|warn|info|debug|trace [default: info]\n\
             \n\
             ENDPOINTS:\n  \
               GET /status         Health check, always 200 - on $HEALTH_LISTEN only, never \
                                   on $LISTEN, because on $LISTEN it would be a path anyone \
                                   could have on every site rauthy guards\n  \
               GET /reload         Re-read AUTH_FILE from disk, for hand-edits (admin)\n  \
               POST /mutate        Apply one change from the cli (admin)\n  \
               POST /user          Add a user as JSON: {username, password?, token?, \
                                   command?}; 201 on success (admin). Content-Type must be \
                                   application/json\n  \
               GET /*              Everything else is an auth check: 200 if authorized, else 401\n\
             \n\
             The endpoints marked (admin) require the admin secret in an x-rauthy-admin header, \
             always, and refuse any request carrying an Origin header. There is no loopback \
             exemption: a reverse proxy forwarding a visitor's original path is a loopback \
             client, so that exemption was reachable from the internet. A caller that fails the \
             check falls through to an ordinary auth check, so a visitor who asks a proxy in \
             front of rauthy for /reload gets an auth decision rather than a reload - which is \
             why /reload and /mutate answer 204 rather than 200, so a caller can tell the two \
             apart.\n\
             \n\
             Auth responses always carry X-Rauthy-Authenticated (True/False); a 200 also carries \
             X-Rauthy-Auth-Type naming which rule matched.\n\
             \n\
             An address that offers ten credentials that do not work inside a minute has its \
             credentials ignored for a minute. Requests carrying no credentials do not count. A \
             path segment that matches no token has its own, much looser budget - a hundred a \
             minute - because a url that is not a token is the ordinary case and a page full of \
             assets is a hundred of them; spending it stops path tokens being read from that \
             address for a minute and costs the request nothing else. Set ALLOW_PATH_TOKEN=false \
             to close that channel outright.\n\
             \n\
             AUTHORIZATION (first match wins):\n  \
               1. Client IP is on the allow list (see `ip`), unless IGNORE_IP=true\n  \
               2. Basic auth via the Authorization header (see `user`)\n  \
               3. Bypass token as ?token=<token> (see `bypass`)\n  \
               4. Bypass token in the x-bypass-token header\n  \
               5. Bypass token as the last path segment, e.g. /foo/bar/<token>, unless \
                  ALLOW_PATH_TOKEN=false\n\
             \n\
             The client IP is the address the request arrives from, unless that address is in \
             TRUSTED_PROXIES - then it is taken from X-Forwarded-For, reading from the right, \
             where a proxy appends the address it actually saw. A trusted proxy that forwards \
             no address leaves the request with no IP at all, rather than lending it the \
             proxy's own. On any successful auth other than by IP, that IP is added to the \
             allow list and the user's commands run.\n\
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
                .about("Add or remove basic auth users")
                .long_about(
                    "Add, replace or remove a basic auth user. Adding replaces any password the \
                     username already had, so a user has exactly one.\n\
                     \n\
                     Passwords are stored as argon2id hashes, so nothing that reads the auth file \
                     gets a password out of it. An auth file written by an older rauthy stored \
                     them in a form that decoded straight back to the password; it is upgraded in \
                     place the first time this rauthy reads it, and nobody has to re-enrol - but \
                     any backup of the old file is still a copy of every password.\n\
                     \n\
                     -D removes the user entirely: their password, their bypass tokens, their \
                     commands, and the allow list entries they hold. That last part is the reason \
                     it exists - an address allow listed by a user needs no credentials at all, \
                     so removing only the password leaves every address they ever logged in from \
                     still able to get in. An address added by hand with `rauthy ip -a` has no \
                     user on it and is left alone.",
                )
                .after_help(
                    "Examples:\n  \
                       rauthy user -u alice -p hunter2\n  \
                       rauthy user -u alice -D",
                )
                .group(
                    ArgGroup::new("action")
                        .args(["password", "delete"])
                        .required(true),
                )
                .arg(
                    Arg::new("username")
                        .short('u')
                        .required(true)
                        .value_parser(username_value)
                        .help("The username to add or remove"),
                )
                .arg(
                    Arg::new("password")
                        .short('p')
                        .help("Adds a password for basic auth"),
                )
                .arg(
                    Arg::new("delete")
                        .short('D')
                        .action(ArgAction::SetTrue)
                        .help(
                            "Removes the user: password, tokens, commands and their allow listed ips",
                        ),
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
                       rauthy bypass -u alice -a $(openssl rand -hex 16)\n  \
                       rauthy bypass -r s3cret-token-that-was-long-enough\n  \
                       rauthy bypass -c\n\
                     \n\
                     Using it:\n  \
                       curl 'http://localhost:3031/?token=s3cret-token'\n  \
                       curl -H 'x-bypass-token: s3cret-token' http://localhost:3031/\n  \
                       curl http://localhost:3031/any/path/s3cret-token",
                )
                .group(
                    ArgGroup::new("action")
                        .args(["add-token", "remove-token", "clear-tokens"])
                        .required(true),
                )
                .arg(
                    Arg::new("username")
                        .short('u')
                        .required_unless_present_any(["remove-token", "clear-tokens"])
                        .value_parser(username_value)
                        .help("Username the token authenticates as"),
                )
                .arg(
                    Arg::new("add-token")
                        .short('a')
                        .value_parser(token_value)
                        .help("Adds a bypass token, usable as ?token=, x-bypass-token, or a path suffix"),
                )
                .arg(
                    Arg::new("remove-token")
                        .short('r')
                        .value_parser(NonEmptyStringValueParser::new())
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
                     (except IP-only auth). Adding a command with an existing -n name replaces it.\n\
                     \n\
                     The command is run by `sh -c`, so quoting, pipes and redirection work as \
                     written. Nothing waits for it and its output goes nowhere: the auth response \
                     is sent regardless, and a command that fails or is still running after 30s \
                     is reported in the log. Commands run as the user rauthy runs as.\n\
                     \n\
                     Because of that, whoever can register one can run a process as the rauthy \
                     user. Registering against a running server therefore goes through the admin \
                     endpoints, which require the admin secret - the cli reads it from \
                     $AUTH_FILE.admin when ADMIN_TOKEN is unset, so this works on the host and \
                     nowhere else.",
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
                        .value_parser(username_value)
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
            Command::new("healthcheck")
                .about("Ask the health endpoint whether the server is up")
                .long_about(
                    "Asks GET /status on $HEALTH_LISTEN and exits 0 if it answers, non-zero \
                     otherwise. This is what the container HEALTHCHECK runs, so that the image \
                     does not have to carry a general purpose http client for the purpose.",
                ),
        )
        .subcommand(
            Command::new("ip")
                .about("Manage ip addresses")
                .long_about(
                    "Manage the IP allow list. Any request from a listed IP is authorized without \
                     credentials, so the list grows on its own: every successful password or token \
                     auth adds the client's IP.\n\
                     \n\
                     Set IP_TTL so entries expire on their own - a dynamic address changes hands, \
                     and whoever gets it next inherits the access. The clock starts when the entry \
                     is granted and is not extended by using it, so a user re-authenticates once \
                     per IP_TTL. Entries from an auth file written before rauthy recorded grant \
                     times have no age and never expire; clear them with -C to start fresh. Set \
                     IGNORE_IP=true to disable IP auth entirely.",
                )
                .after_help(
                    "Examples:\n  \
                       rauthy ip -a 192.168.1.50 -u alice\n  \
                       rauthy ip -d 192.168.1.50\n  \
                       rauthy ip -C",
                )
                .group(
                    ArgGroup::new("action")
                        .args(["delete", "add", "clear"])
                        .required(true),
                )
                .arg(
                    Arg::new("delete")
                        .short('d')
                        .value_parser(value_parser!(IpAddr))
                        .help("Delete an authorized IP"),
                )
                .arg(
                    Arg::new("add")
                        .short('a')
                        .value_parser(value_parser!(IpAddr))
                        .help("Add an authorized IP"),
                )
                .arg(
                    Arg::new("username")
                        .short('u')
                        .requires("add")
                        .value_parser(username_value)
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

    const LONG_ENOUGH: &str = "a-bypass-token-long-enough";

    fn mutation(args: &[&str]) -> Option<Mutation> {
        let matches = command()
            .try_get_matches_from(args)
            .unwrap_or_else(|e| panic!("{:?} should parse: {}", args, e));
        mutation_from(&matches)
    }

    /// Whether the argument spec itself refuses these arguments.
    fn rejected(args: &[&str]) -> bool {
        command().try_get_matches_from(args).is_err()
    }

    #[test]
    fn every_subcommand_maps_to_its_mutation() {
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (
                vec!["rauthy", "user", "-u", "alice", "-p", "pw"],
                "set password for alice",
            ),
            (
                vec!["rauthy", "bypass", "-u", "alice", "-a", LONG_ENOUGH],
                "add a bypass token for alice", // never the token: this is logged at info
            ),
            (
                vec!["rauthy", "bypass", "-r", "tok"],
                "remove a bypass token", // no length to meet: a short one is what you'd remove
            ),
            (vec!["rauthy", "bypass", "-c"], "clear all bypass tokens"),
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
            (
                vec!["rauthy", "user", "-u", " alice ", "-p", "pw"],
                "set password for alice", // trimmed, as POST /user trims
            ),
            (vec!["rauthy", "ip", "-C"], "clear all allowed ips"),
            (
                vec!["rauthy", "user", "-u", "alice", "-D"],
                "remove user alice",
            ),
        ];

        for (args, expected) in cases {
            let parsed =
                mutation(&args).unwrap_or_else(|| panic!("{:?} produced no mutation", args));
            assert_eq!(parsed.to_string(), expected, "for {:?}", args);
        }
    }

    #[test]
    fn no_subcommand_means_start_the_server() {
        assert!(mutation(&["rauthy"]).is_none());
    }

    /// The builders above are infallible only because the spec refuses bad input first. If any
    /// of these start parsing, a builder's `unwrap` becomes reachable.
    #[test]
    fn the_spec_refuses_what_the_builders_assume() {
        // exactly one action per subcommand
        assert!(rejected(&["rauthy", "bypass", "-u", "alice"]));
        assert!(rejected(&["rauthy", "ip"]));
        assert!(rejected(&["rauthy", "user", "-u", "alice"]));
        // values are parsed and validated by the spec
        assert!(rejected(&["rauthy", "ip", "-a", "not-an-ip"]));
        assert!(rejected(&["rauthy", "bypass", "-r", ""]));
        assert!(rejected(&["rauthy", "bypass", "-u", "alice", "-a", ""]));
        // a token short enough to be worth guessing at
        assert!(rejected(&[
            "rauthy", "bypass", "-u", "alice", "-a", "s3cret"
        ]));
        assert!(mutation(&["rauthy", "bypass", "-u", "alice", "-a", LONG_ENOUGH]).is_some());
        // a username the server could not echo back as X-Rauthy-User
        assert!(rejected(&["rauthy", "user", "-u", "ev\nil", "-p", "pw"]));
        assert!(rejected(&["rauthy", "user", "-u", "  ", "-p", "pw"]));
        assert!(rejected(&["rauthy", "user", "-u", "ev\nil", "-D"]));
        assert!(rejected(&[
            "rauthy",
            "bypass",
            "-u",
            "ev\nil",
            "-a",
            LONG_ENOUGH
        ]));
        assert!(rejected(&["rauthy", "cmd", "-u", "ev\nil", "-c", "echo"]));
        assert!(rejected(&[
            "rauthy", "ip", "-a", "10.0.0.1", "-u", "ev\nil"
        ]));
        // a command still needs its user and its command
        assert!(rejected(&["rauthy", "cmd", "-u", "alice"]));
    }

    #[test]
    fn the_argument_spec_is_internally_consistent() {
        command().debug_assert();
    }
}
