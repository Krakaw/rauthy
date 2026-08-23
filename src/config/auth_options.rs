use crate::config::command::UserCommand;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use hyper::header::HeaderValue;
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

impl Username {
    /// Whether `raw` could be sent back as the `X-Rauthy-User` header.
    ///
    /// Asked with the very conversion the response performs, so the two cannot disagree about
    /// what is acceptable. Every place a username is created checks this, because the cost of
    /// letting one through is not borne by the request that created it: the name is written to
    /// the auth file, and from then on *every* request by that user fails.
    pub fn is_sendable(raw: &str) -> bool {
        HeaderValue::from_str(raw).is_ok()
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
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Gives the user exactly one password, replacing any they already had.
    ///
    /// The replacement is the whole point, so it lives here rather than in each caller: the
    /// passwords map is keyed by the encoded credential, so adding without removing would leave
    /// the old password working.
    pub fn set_password(&mut self, username: &Username, password: &str) {
        self.passwords.retain(|_, u| u != username);
        // Padded URL-safe base64 — existing auth.json files key passwords on this exact encoding.
        let encoded = URL_SAFE.encode(format!("{}:{}", username, password));
        self.passwords.insert(encoded, username.clone());
    }

    pub fn check_token(&self, token: &str) -> Option<Username> {
        self.tokens.get(token).cloned()
    }

    pub fn add_token(&mut self, token: String, username: Username) {
        self.tokens.insert(token, username);
    }

    pub fn remove_token(&mut self, token: &str) {
        self.tokens.remove(token);
    }

    pub fn clear_tokens(&mut self) {
        self.tokens.clear();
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

    /// Records `ip` as allowed, and returns whether that changed anything.
    ///
    /// The answer is what lets the caller skip a write. Every successful auth reaches here, and
    /// most of them are a user who was already recorded - serialising and rewriting the whole
    /// file to store what it already said is work done on the auth path, under the lock.
    pub fn add_ip_and_user(&mut self, ip: IpAddr, username: Option<&Username>) -> bool {
        let entry = self.ips.entry(ip);
        let known = matches!(entry, std::collections::hash_map::Entry::Occupied(_));
        let users = entry.or_default();
        match username {
            Some(username) if !users.contains(username) => {
                users.push(username.clone());
                true
            }
            _ => !known,
        }
    }

    pub fn remove_ip(&mut self, ip: &IpAddr) {
        self.ips.remove(ip);
    }

    pub fn clear_ips(&mut self) {
        self.ips.clear();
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
        self.domains.clear();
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
        opts.set_password(&"bob".into(), "pass");
        // padded URL-safe base64 of "bob:pass" — existing auth.json files depend on this exact key
        assert!(opts.passwords.contains_key("Ym9iOnBhc3M="));
    }

    #[test]
    fn allowing_an_ip_reports_whether_it_changed_anything() {
        let mut opts = AuthOptions::default();
        let ip = "10.0.0.1".parse().unwrap();
        let alice: Username = "alice".into();

        assert!(opts.add_ip_and_user(ip, Some(&alice)));
        assert!(!opts.add_ip_and_user(ip, Some(&alice)), "already recorded");
        assert!(opts.add_ip_and_user(ip, Some(&"bob".into())), "a new user");
        assert!(
            !opts.add_ip_and_user(ip, None),
            "the ip was already allowed"
        );
        assert!(opts.add_ip_and_user("10.0.0.2".parse().unwrap(), None));
    }

    #[test]
    fn a_username_is_sendable_only_when_a_header_could_carry_it() {
        assert!(Username::is_sendable("alice"));
        assert!(Username::is_sendable("alice smith"));
        assert!(Username::is_sendable("a.b-c_d@example.com"));
        // a header value is bytes, not ascii, so an accented name is fine
        assert!(Username::is_sendable("jos\u{e9}"));
        // the ways a name breaks the header it is echoed in: control characters
        assert!(!Username::is_sendable("ev\nil"));
        assert!(!Username::is_sendable("ev\ril"));
        assert!(!Username::is_sendable("ev\0il"));
        assert!(!Username::is_sendable("ev\u{7f}il"));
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
