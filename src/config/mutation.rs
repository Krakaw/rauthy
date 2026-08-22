use crate::config::auth_options::{AuthOptions, Username};
use crate::config::command::UserCommand;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Formatter;
use std::net::IpAddr;

/// Every edit the CLI can make to an [`AuthOptions`].
///
/// This is the single definition of those edits: the CLI turns its arguments into one of these
/// and then either POSTs it to a running server or applies it to the file itself. Both paths call
/// [`Mutation::apply`], so the two can never drift apart.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Mutation {
    /// Replaces every existing password for the user, so a user has exactly one.
    SetPassword {
        username: Username,
        password: String,
    },
    AddToken {
        username: Username,
        token: String,
    },
    RemoveToken {
        token: String,
    },
    ClearTokens,
    AddDomain {
        #[serde(with = "serde_regex")]
        pattern: Regex,
    },
    RemoveDomain {
        #[serde(with = "serde_regex")]
        pattern: Regex,
    },
    ClearDomains,
    AddCommand {
        username: Username,
        command: UserCommand,
    },
    /// Clears one user's commands, or every user's when `username` is `None`.
    ClearCommands {
        username: Option<Username>,
    },
    AddIp {
        ip: IpAddr,
        username: Option<Username>,
    },
    RemoveIp {
        ip: IpAddr,
    },
    ClearIps,
}

impl Mutation {
    pub fn apply(&self, options: &mut AuthOptions) {
        match self {
            Mutation::SetPassword { username, password } => {
                options.remove_password_by_user(username.to_string());
                options.add_password(username.to_string(), password.clone());
            }
            Mutation::AddToken { username, token } => {
                options.add_token(token.clone(), username.clone())
            }
            Mutation::RemoveToken { token } => options.remove_token(token),
            Mutation::ClearTokens => options.clear_tokens(),
            Mutation::AddDomain { pattern } => options.add_domain_regex(pattern.clone()),
            Mutation::RemoveDomain { pattern } => options.remove_domain_regex(pattern),
            Mutation::ClearDomains => options.clear_domain_regexes(),
            Mutation::AddCommand { username, command } => {
                options.add_command(username, command.clone())
            }
            Mutation::ClearCommands { username } => options.remove_all_commands(username.clone()),
            Mutation::AddIp { ip, username } => options.add_ip_and_user(*ip, username.as_ref()),
            Mutation::RemoveIp { ip } => options.remove_ip(ip),
            Mutation::ClearIps => options.ips = HashMap::new(),
        }
    }
}

impl std::fmt::Display for Mutation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Mutation::SetPassword { username, .. } => write!(f, "set password for {}", username),
            Mutation::AddToken { username, token } => {
                write!(f, "add bypass token {:?} for {}", token, username)
            }
            Mutation::RemoveToken { token } => write!(f, "remove bypass token {:?}", token),
            Mutation::ClearTokens => write!(f, "clear all bypass tokens"),
            Mutation::AddDomain { pattern } => write!(f, "add domain regex {:?}", pattern.as_str()),
            Mutation::RemoveDomain { pattern } => {
                write!(f, "remove domain regex {:?}", pattern.as_str())
            }
            Mutation::ClearDomains => write!(f, "clear all domain regexes"),
            Mutation::AddCommand { username, command } => {
                write!(f, "add command for {}: `{}`", username, command)
            }
            Mutation::ClearCommands {
                username: Some(user),
            } => {
                write!(f, "clear commands for {}", user)
            }
            Mutation::ClearCommands { username: None } => write!(f, "clear commands for all users"),
            Mutation::AddIp {
                ip,
                username: Some(user),
            } => write!(f, "allow ip {} for {}", ip, user),
            Mutation::AddIp { ip, username: None } => write!(f, "allow ip {}", ip),
            Mutation::RemoveIp { ip } => write!(f, "remove ip {}", ip),
            Mutation::ClearIps => write!(f, "clear all allowed ips"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(mutation: &Mutation) -> Mutation {
        let json = serde_json::to_string(mutation).unwrap();
        serde_json::from_str(&json).unwrap()
    }

    /// The CLI and the server only agree if the wire format survives a round trip, regexes included.
    #[test]
    fn mutations_survive_the_wire() {
        let mut direct = AuthOptions::default();
        let mut over_the_wire = AuthOptions::default();

        let mutations = vec![
            Mutation::SetPassword {
                username: "alice".into(),
                password: "hunter2".to_string(),
            },
            Mutation::AddToken {
                username: "alice".into(),
                token: "s3cret".to_string(),
            },
            Mutation::AddDomain {
                pattern: Regex::new(r"^example\.com$").unwrap(),
            },
            Mutation::AddIp {
                ip: "10.0.0.1".parse().unwrap(),
                username: Some("alice".into()),
            },
            Mutation::AddCommand {
                username: "alice".into(),
                command: UserCommand {
                    name: Some("wol".to_string()),
                    path: None,
                    command: "wakeonlan".to_string(),
                },
            },
        ];

        for mutation in &mutations {
            mutation.apply(&mut direct);
            roundtrip(mutation).apply(&mut over_the_wire);
        }

        assert_eq!(
            serde_json::to_value(&direct).unwrap(),
            serde_json::to_value(&over_the_wire).unwrap()
        );
    }

    #[test]
    fn set_password_replaces_the_previous_one() {
        let mut options = AuthOptions::default();
        Mutation::SetPassword {
            username: "alice".into(),
            password: "old".to_string(),
        }
        .apply(&mut options);
        Mutation::SetPassword {
            username: "alice".into(),
            password: "new".to_string(),
        }
        .apply(&mut options);

        assert_eq!(options.passwords.len(), 1);
        assert!(options.passwords.contains_key("YWxpY2U6bmV3"));
    }
}
