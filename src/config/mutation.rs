use crate::config::auth_options::{AuthOptions, MIN_TOKEN_LENGTH, Username};
use crate::config::command::UserCommand;
use serde::{Deserialize, Serialize};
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
    /// Takes away every way the user has of authenticating, allow listed addresses included.
    RemoveUser {
        username: Username,
    },
    AddToken {
        username: Username,
        token: String,
    },
    RemoveToken {
        token: String,
    },
    ClearTokens,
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
    /// Applies the change, consuming it. Taking `self` is what lets the arms hand their values
    /// straight to `AuthOptions` instead of cloning what the caller was about to drop.
    pub fn apply(self, options: &mut AuthOptions) {
        match self {
            Mutation::SetPassword { username, password } => {
                options.set_password(&username, &password)
            }
            Mutation::RemoveUser { username } => options.remove_user(&username),
            Mutation::AddToken { username, token } => options.add_token(token, username),
            Mutation::RemoveToken { token } => options.remove_token(&token),
            Mutation::ClearTokens => options.clear_tokens(),
            Mutation::AddCommand { username, command } => options.add_command(&username, command),
            Mutation::ClearCommands { username } => options.remove_all_commands(username),
            // Whether it changed anything is only of interest to the auth path, which uses it
            // to skip a write. An edit asked for explicitly is written either way.
            Mutation::AddIp { ip, username } => {
                options.add_ip_and_user(ip, username.as_ref());
            }
            Mutation::RemoveIp { ip } => options.remove_ip(&ip),
            Mutation::ClearIps => options.clear_ips(),
        }
    }

    /// Why this change cannot be applied, in words for whoever asked for it.
    ///
    /// Checked wherever a change enters rauthy - the cli's own arguments, and a request from
    /// anything else - rather than in [`Mutation::apply`], which has no way to refuse and nobody
    /// to tell.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Mutation::AddToken { token, .. } if token.chars().count() < MIN_TOKEN_LENGTH => {
                Err(format!(
                    "A bypass token must be at least {} characters. It is looked up by value and \
                     never expires, so its length is the only thing a guesser has to get through.",
                    MIN_TOKEN_LENGTH
                ))
            }
            _ => Ok(()),
        }
    }
}

impl std::fmt::Display for Mutation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Mutation::SetPassword { username, .. } => write!(f, "set password for {}", username),
            Mutation::RemoveUser { username } => write!(f, "remove user {}", username),
            // Not the token itself: this is logged at info by both the cli and the server, and
            // a bypass token is used verbatim, so printing it puts a working credential in the
            // log. The operator just typed it; they know which one it was.
            Mutation::AddToken { username, .. } => write!(f, "add a bypass token for {}", username),
            Mutation::RemoveToken { .. } => write!(f, "remove a bypass token"),
            Mutation::ClearTokens => write!(f, "clear all bypass tokens"),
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
    use crate::config::auth_options::verify_password;

    fn roundtrip(mutation: &Mutation) -> Mutation {
        let json = serde_json::to_string(mutation).unwrap();
        serde_json::from_str(&json).unwrap()
    }

    fn mutations() -> Vec<Mutation> {
        vec![
            Mutation::SetPassword {
                username: "alice".into(),
                password: "hunter2".to_string(),
            },
            Mutation::AddToken {
                username: "alice".into(),
                token: "a-token-long-enough-to-keep".to_string(),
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
            Mutation::RemoveUser {
                username: "bob".into(),
            },
        ]
    }

    /// The CLI and the server only agree if the wire format survives a round trip.
    ///
    /// Compared without the password hashes, which are salted: the same password stored twice is
    /// two different strings on purpose, so byte equality there would be a test of the salt
    /// rather than of the wire. That half is checked underneath.
    #[tokio::test]
    async fn mutations_survive_the_wire() {
        let mut direct = AuthOptions::default();
        let mut over_the_wire = AuthOptions::default();

        for mutation in &mutations() {
            mutation.clone().apply(&mut direct);
            roundtrip(mutation).apply(&mut over_the_wire);
        }

        let without_passwords = |options: &AuthOptions| {
            let mut value = serde_json::to_value(options).unwrap();
            value.as_object_mut().unwrap().remove("password_hashes");
            value
        };
        assert_eq!(
            without_passwords(&direct),
            without_passwords(&over_the_wire)
        );

        for options in [&direct, &over_the_wire] {
            let stored = options.password_hash(&"alice".into()).unwrap().to_string();
            assert!(verify_password("hunter2".to_string(), stored).await);
        }
    }

    #[tokio::test]
    async fn set_password_replaces_the_previous_one() {
        let mut options = AuthOptions::default();
        for password in ["old", "new"] {
            Mutation::SetPassword {
                username: "alice".into(),
                password: password.to_string(),
            }
            .apply(&mut options);
        }

        assert_eq!(options.password_hashes.len(), 1);
        let stored = options.password_hash(&"alice".into()).unwrap().to_string();
        assert!(verify_password("new".to_string(), stored.clone()).await);
        assert!(!verify_password("old".to_string(), stored).await);
    }

    /// A token is guessed at, never derived, so its length is the only work a guesser has to do.
    #[test]
    fn a_new_bypass_token_has_to_be_long_enough_to_be_worth_guarding() {
        let token = |token: &str| Mutation::AddToken {
            username: "alice".into(),
            token: token.to_string(),
        };

        assert!(token("s3cret").validate().is_err());
        assert!(token(&"a".repeat(MIN_TOKEN_LENGTH - 1)).validate().is_err());
        assert!(token(&"a".repeat(MIN_TOKEN_LENGTH)).validate().is_ok());

        // removing one has no length to meet: the short token already in the file is exactly
        // what somebody would be trying to get rid of
        assert!(
            Mutation::RemoveToken {
                token: "s3cret".to_string()
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn every_mutation_this_test_knows_about_is_accepted() {
        for mutation in mutations() {
            assert!(mutation.validate().is_ok(), "{}", mutation);
        }
    }
}
