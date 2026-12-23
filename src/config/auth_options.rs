use crate::config::command::UserCommand;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use hyper::header::HeaderValue;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Formatter;
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    /// the database, and from then on *every* request by that user fails.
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
    /// When each allowed address was granted, in seconds since the epoch, for `IP_TTL`.
    ///
    /// Its own map rather than a field on the entry, so that an auth file written before this
    /// existed still parses - and so that an address in `ips` with nothing here is a real state
    /// and not a missing one. That address has no known age, so it never expires; the only
    /// honest alternatives were to guess an age or to delete it, and neither is rauthy's to do.
    #[serde(default)]
    pub ip_granted: HashMap<IpAddr, u64>,
}

/// Now, in seconds since the epoch. Wall clock rather than `Instant` because these outlive the
/// process - an allow list that reset its ages on every restart would never expire anything.
pub fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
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
        // Padded URL-safe base64 — stored credentials are keyed on this exact encoding.
        let encoded = URL_SAFE.encode(format!("{}:{}", username, password));
        self.passwords.insert(encoded, username.clone());
    }

    /// Also drops the user's addresses: a listed address needs no credentials, so leaving them
    /// would leave the user signed in. An address shared with someone else stays for them.
    pub fn remove_user(&mut self, username: &Username) {
        self.passwords.retain(|_, u| u != username);
        self.tokens.retain(|_, u| u != username);
        self.commands.remove(username);
        let granted = &mut self.ip_granted;
        self.ips.retain(|ip, users| {
            let before = users.len();
            users.retain(|u| u != username);
            let keep = before == users.len() || !users.is_empty();
            if !keep {
                granted.remove(ip);
            }
            keep
        });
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

    pub fn remove_command(&mut self, username: &Username, index: usize) {
        if let Some(commands) = self.commands.get_mut(username)
            && index < commands.len()
        {
            commands.remove(index);
        }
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
        if !known {
            // Only when the address is newly allowed. Restamping on every successful auth would
            // make the ttl a sliding window that an active user never reaches the end of, and
            // would put a write back on the auth path for every request by a known user.
            self.ip_granted.insert(ip, now_seconds());
        }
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
        self.ip_granted.remove(ip);
    }

    pub fn clear_ips(&mut self) {
        self.ips.clear();
        self.ip_granted.clear();
    }

    /// Drops every address granted longer ago than `ttl`, and says whether it dropped any.
    ///
    /// An address with no grant time recorded is left alone. Those come from an auth file written
    /// before rauthy recorded one, so their age is not merely unknown but unknowable - expiring
    /// them would be picking a moment out of the air, and picking it wrong locks people out of
    /// the thing rauthy is guarding. `rauthy ip -C` is how an operator asks for that instead.
    pub fn expire_ips(&mut self, ttl: Duration, now: u64) -> bool {
        let cutoff = now.saturating_sub(ttl.as_secs());
        let expired: Vec<IpAddr> = self
            .ip_granted
            .iter()
            .filter(|(_, granted)| **granted <= cutoff)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in &expired {
            log::info!("Allow list entry for {} has expired", ip);
            self.ips.remove(ip);
            self.ip_granted.remove(ip);
        }
        !expired.is_empty()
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
    fn removing_a_user_revokes_every_way_in() {
        let (bob, eve): (Username, Username) = ("bob".into(), "eve".into());
        let [bobs, shared, manual]: [IpAddr; 3] =
            ["10.0.0.1", "10.0.0.2", "10.0.0.3"].map(|ip| ip.parse().unwrap());
        let mut opts = AuthOptions::default();
        opts.set_password(&bob, "pass");
        opts.add_token("t-bob".to_string(), bob.clone());
        opts.add_token("t-eve".to_string(), eve.clone());
        opts.add_command(&bob, cmd(None));
        opts.add_ip_and_user(bobs, Some(&bob));
        opts.add_ip_and_user(shared, Some(&bob));
        opts.add_ip_and_user(shared, Some(&eve));
        opts.add_ip_and_user(manual, None);

        opts.remove_user(&bob);

        assert!(opts.passwords.is_empty() && opts.commands.is_empty());
        assert_eq!(opts.tokens.keys().collect::<Vec<_>>(), ["t-eve"]);
        assert!(!opts.ips.contains_key(&bobs) && !opts.ip_granted.contains_key(&bobs));
        assert_eq!(opts.ips[&shared], [eve]);
        assert!(opts.ips.contains_key(&manual));
    }

    #[test]
    fn password_encoding_is_stable_across_base64_versions() {
        let mut opts = AuthOptions::default();
        opts.set_password(&"bob".into(), "pass");
        // padded URL-safe base64 of "bob:pass" — stored credentials depend on this exact key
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
    fn an_address_expires_a_ttl_after_it_was_granted() {
        let ttl = Duration::from_secs(60);
        let now = 10_000;
        let mut opts = AuthOptions::default();

        let fresh: IpAddr = "10.0.0.1".parse().unwrap();
        let stale: IpAddr = "10.0.0.2".parse().unwrap();
        opts.add_ip_and_user(fresh, None);
        opts.add_ip_and_user(stale, None);
        opts.ip_granted.insert(fresh, now - 59);
        opts.ip_granted.insert(stale, now - 61);

        assert!(opts.expire_ips(ttl, now));
        assert!(opts.ips.contains_key(&fresh));
        assert!(!opts.ips.contains_key(&stale));
        assert!(!opts.ip_granted.contains_key(&stale), "and its grant time");
        // nothing left to expire
        assert!(!opts.expire_ips(ttl, now));
    }

    /// An auth file written before rauthy recorded grant times has entries with no age at all.
    #[test]
    fn an_address_with_no_grant_time_never_expires() {
        let mut opts = AuthOptions::default();
        let ancient: IpAddr = "10.0.0.1".parse().unwrap();
        opts.ips.insert(ancient, vec!["alice".into()]);

        assert!(!opts.expire_ips(Duration::from_secs(1), now_seconds()));
        assert!(opts.ips.contains_key(&ancient));
    }

    #[test]
    fn granting_an_address_stamps_it_once_and_forgetting_it_forgets_the_stamp() {
        let mut opts = AuthOptions::default();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();

        opts.add_ip_and_user(ip, Some(&"alice".into()));
        let granted = opts.ip_granted[&ip];

        // a second user on the same address does not restart its clock
        opts.ip_granted.insert(ip, granted - 30);
        opts.add_ip_and_user(ip, Some(&"bob".into()));
        assert_eq!(opts.ip_granted[&ip], granted - 30);

        opts.remove_ip(&ip);
        assert!(!opts.ip_granted.contains_key(&ip));

        opts.add_ip_and_user(ip, None);
        opts.clear_ips();
        assert!(opts.ip_granted.is_empty());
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
}
