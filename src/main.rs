mod config;
mod error;
mod server;

use crate::config::auth_options::Username;
use crate::config::command::UserCommand;
use crate::error::RauthyError;
use crate::server::start;
use clap::{Arg, ArgAction, ArgMatches, Command};
use config::Config;
use env_logger::Env;
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn parse_ip(raw: &str) -> Result<IpAddr, RauthyError> {
    raw.parse()
        .map_err(|e| RauthyError::Config(format!("Invalid IP address {:?}: {}", raw, e)))
}

#[tokio::main]
async fn main() -> Result<(), RauthyError> {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();
    let matches = build_app();

    let mut config = Config::new().await?;
    if let Some(matches) = matches.subcommand_matches("user") {
        let username = matches.get_one::<String>("username").unwrap().clone();
        let password = matches.get_one::<String>("password").unwrap().clone();
        log::info!("Adding user: {}", username);
        config
            .auth_options
            .remove_password_by_user(username.clone());
        config.auth_options.add_password(username.clone(), password);
        config.write().await?;
        return Ok(());
    }

    if let Some(matches) = matches.subcommand_matches("domain") {
        if matches.get_flag("clear-domains") {
            log::info!("Clearing all domain regexes");
            config.auth_options.clear_domain_regexes();
        } else if let Some(pattern) = matches.get_one::<String>("remove-domain") {
            let domain_regex = Regex::new(pattern)?;
            log::info!("Removing domain regex: {:?}", domain_regex);
            config.auth_options.remove_domain_regex(&domain_regex);
        } else if let Some(pattern) = matches.get_one::<String>("add-domain") {
            let domain_regex = Regex::new(pattern)?;
            log::info!("Adding domain regex: {:?}", domain_regex);
            config.auth_options.add_domain_regex(domain_regex);
        } else {
            log::error!("No parameters supplied");
            return Ok(());
        }

        config.write().await?;

        return Ok(());
    }

    if let Some(matches) = matches.subcommand_matches("bypass") {
        if matches.get_flag("clear-tokens") {
            log::info!("Clearing tokens");
            config.auth_options.clear_tokens();
        } else if let Some(token) = matches.get_one::<String>("remove-token") {
            if token.is_empty() {
                return Err(RauthyError::Config(
                    "--remove-token requires a non-empty token".to_string(),
                ));
            }
            log::info!("Removing token: {:?}", token);
            config.auth_options.remove_token(token);
        } else if let Some(token) = matches.get_one::<String>("add-token").cloned() {
            // clap requires --username unless --remove-token/--clear-tokens is given.
            let username = matches.get_one::<String>("username").unwrap().clone();
            log::info!("Adding token: {:?}", token);
            config.auth_options.add_token(token, username.into());
        } else {
            log::error!("No parameters supplied");
            return Ok(());
        }

        config.write().await?;

        return Ok(());
    }

    if let Some(matches) = matches.subcommand_matches("cmd") {
        if matches.get_flag("clear") {
            let username = matches
                .get_one::<String>("username")
                .map(|s| s.clone().into());
            config.auth_options.remove_all_commands(username.clone());
            log::info!(
                "Clearing commands for {}",
                username.unwrap_or("All Users".to_string().into())
            );
            config.write().await?;
            return Ok(());
        }
        let username: Username = matches
            .get_one::<String>("username")
            .unwrap()
            .clone()
            .into();
        let path = matches.get_one::<String>("path").cloned();
        let command = matches.get_one::<String>("command").unwrap().clone();
        let name = matches.get_one::<String>("name").cloned();

        log::info!(
            "Adding command for user: {} called: {:?} - `cd {:?} && {}`",
            username,
            name,
            path,
            command
        );
        config.auth_options.add_command(
            &username,
            UserCommand {
                name,
                path,
                command,
            },
        );
        config.write().await?;
        return Ok(());
    }

    if let Some(matches) = matches.subcommand_matches("ip") {
        if matches.get_flag("clear") {
            log::info!(
                "Clearing all {} IP addresses",
                config.auth_options.ips.len()
            );
            config.auth_options.ips = HashMap::new();
            config.write().await?;
            return Ok(());
        } else if let Some(raw) = matches.get_one::<String>("add") {
            let ip = parse_ip(raw)?;
            let username: Option<Username> = matches
                .get_one::<String>("username")
                .filter(|u| !u.is_empty())
                .map(|u| u.clone().into());

            config.auth_options.add_ip_and_user(ip, username.as_ref());
            config.write().await?;
            log::info!("Adding ip: {} for username: {:?}", ip, username);
            return Ok(());
        } else if let Some(raw) = matches.get_one::<String>("delete") {
            let ip = parse_ip(raw)?;
            config.auth_options.remove_ip(&ip);
            config.write().await?;
            log::info!("Removed IP address {}", ip);
            return Ok(());
        }
    }

    start(config).await?;
    Ok(())
}

fn build_app() -> ArgMatches {
    Command::new("rauthy")
        .version(VERSION)
        .author("Krakaw <41575888+Krakaw@users.noreply.github.com>")
        .about("An auth proxy service")
        .subcommand(
            Command::new("user")
                .about("Add basic auth users")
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
                .arg(
                    Arg::new("username")
                        .short('u')
                        .required_unless_present_any(["remove-token", "clear-tokens"])
                        .help("Username for the token"),
                )
                .arg(
                    Arg::new("add-token")
                        .short('a')
                        .help("Adds a bypass token available as a query parameter"),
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
