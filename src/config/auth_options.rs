use crate::config::command::UserCommand;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Formatter;
use std::hash::Hash;
use std::net::IpAddr;

#[derive(Hash, Serialize, Deserialize, Debug, Default, Clone, Eq, PartialEq)]
pub struct Username(String);

impl std::fmt::Display for Username {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl PartialEq<String> for Username {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

impl From<String> for Username {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Username {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct AuthOptions {
    pub ips: HashMap<IpAddr, Vec<Username>>,
    pub passwords: HashMap<String, Username>,
    pub commands: HashMap<Username, Vec<UserCommand>>,
    pub tokens: HashMap<String, Username>,
    #[serde(with = "serde_regex")]
    pub domains: Vec<Regex>, // Regex matches for domains
}

impl AuthOptions {
    pub fn from_string(str: String) -> Self {
        serde_json::from_str(str.as_str()).unwrap_or_default()
    }

    pub fn add_password(&mut self, username: String, password: String) {
        // Padded URL-safe base64 — existing auth.json files key passwords on this exact encoding.
        let encoded = URL_SAFE.encode(format!("{}:{}", username, password));
        self.passwords.insert(encoded, username.into());
    }

    pub fn remove_password_by_user(&mut self, username: String) {
        let passwords_for_user: Vec<_> = self
            .passwords
            .iter()
            .filter(|(_, u)| u == &&username)
            .map(|(k, _)| k.clone())
            .collect();
        for password in passwords_for_user {
            self.passwords.remove(&password);
        }
    }

    pub fn check_token(&mut self, token: &String) -> Option<Username> {
        self.tokens.get(token).cloned()
    }

    pub fn add_token(&mut self, token: String, username: Username) {
        self.tokens.insert(token, username);
    }

    pub fn remove_token(&mut self, token: &String) {
        self.tokens.remove(token);
    }

    pub fn clear_tokens(&mut self) {
        self.tokens = HashMap::new();
    }

    pub fn add_command(&mut self, username: &Username, command: UserCommand) {
        if let Some(command_name) = command.name.clone() {
            self.remove_command_by_name(username, command_name);
        }
        let commands = self.commands.entry(username.clone()).or_insert(vec![]);
        commands.push(command);
    }

    pub fn remove_command_by_name(&mut self, username: &Username, command_name: String) {
        let commands = self.commands.entry(username.clone()).or_insert(vec![]);
        commands.retain(|c| c.name.as_deref() != Some(command_name.as_str()));
    }

    pub fn remove_all_commands(&mut self, username: Option<Username>) {
        if let Some(username) = username {
            self.commands.remove(&username);
        } else {
            self.commands.clear();
        }
    }

    pub fn add_ip_and_user(&mut self, ip: IpAddr, username: Option<&Username>) {
        let entry = self.ips.entry(ip).or_insert(vec![]);
        if let Some(username) = username
            && entry.iter().filter(|u| u == &username).count() == 0
        {
            entry.push(username.clone());
        }
    }

    pub fn remove_ip(&mut self, ip: &IpAddr) {
        self.ips.remove(ip);
    }

    pub fn add_domain_regex(&mut self, regex: Regex) {
        self.remove_domain_regex(&regex);
        self.domains.push(regex);
    }

    pub fn remove_domain_regex(&mut self, regex: &Regex) {
        let regex_str = regex.as_str();
        self.domains.retain(|e| !e.as_str().eq(regex_str));
    }

    pub fn clear_domain_regexes(&mut self) {
        self.domains = vec![];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(name: Option<&str>) -> UserCommand {
        UserCommand {
            name: name.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn removes_only_the_named_command() {
        let user: Username = "bob".into();
        let mut opts = AuthOptions::default();
        opts.commands.insert(
            user.clone(),
            vec![cmd(Some("a")), cmd(Some("b")), cmd(None)],
        );

        opts.remove_command_by_name(&user, "a".to_string());

        let names: Vec<_> = opts.commands[&user]
            .iter()
            .map(|c| c.name.clone())
            .collect();
        assert_eq!(names, vec![Some("b".to_string()), None]);
    }

    #[test]
    fn password_encoding_is_stable_across_base64_versions() {
        let mut opts = AuthOptions::default();
        opts.add_password("bob".to_string(), "pass".to_string());
        // padded URL-safe base64 of "bob:pass" — existing auth.json files depend on this exact key
        assert!(opts.passwords.contains_key("Ym9iOnBhc3M="));
    }

    #[test]
    fn removes_only_the_matching_domain_regex() {
        let mut opts = AuthOptions::default();
        opts.add_domain_regex(Regex::new("a.com").unwrap());
        opts.add_domain_regex(Regex::new("b.com").unwrap());
        opts.add_domain_regex(Regex::new("a.com").unwrap()); // add replaces, no dupes

        assert_eq!(opts.domains.len(), 2);
        opts.remove_domain_regex(&Regex::new("a.com").unwrap());
        assert_eq!(
            opts.domains.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
            vec!["b.com"]
        );
    }
}
