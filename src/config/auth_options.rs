use crate::config::command::UserCommand;
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::{Engine, engine::general_purpose::URL_SAFE, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::header::HeaderValue;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Formatter;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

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

/// The shortest bypass token rauthy will accept a *new* one being.
///
/// A token is looked up by value and never expires, so the only thing standing between a guesser
/// and one is how much of it they have to get right. The throttle bounds the rate; this bounds
/// what the rate has to be multiplied by. Tokens already in an auth file are left alone - the
/// length of a credential somebody is currently using is not rauthy's to veto at startup.
pub const MIN_TOKEN_LENGTH: usize = 24;

/// How many password checks may run at once.
///
/// Argon2 is deliberately expensive in time *and* memory - the default parameters cost about
/// 19 MiB apiece - so an unbounded number of concurrent checks is a way to exhaust the machine
/// rather than a way to be quick. The throttle already caps guesses per address; this caps the
/// total across all of them. A real user pays it about once: a successful check puts their
/// address on the allow list, and every request after that is decided before any password is
/// looked at.
const VERIFICATIONS: usize = 8;

fn verification_slots() -> &'static Semaphore {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| Semaphore::new(VERIFICATIONS))
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct AuthOptions {
    #[serde(default)]
    pub ips: HashMap<IpAddr, Vec<Username>>,
    /// Each user's password as an argon2id PHC string.
    ///
    /// Keyed by username, which is what makes hashing possible at all: a salted hash cannot be
    /// looked up by the credential offered, so the request has to name whose password it is
    /// claiming to know. Basic auth carries that name, so nothing is lost.
    #[serde(default)]
    pub password_hashes: HashMap<Username, String>,
    #[serde(default)]
    pub commands: HashMap<Username, Vec<UserCommand>>,
    /// Bypass tokens, keyed by [`token_key`] rather than by the token.
    ///
    /// Not a salted hash, and deliberately: a request offering a token says nothing about who it
    /// belongs to, so the stored form has to be something the offered token can be turned into
    /// directly. That means a weak token is still crackable by whoever has this file - which is
    /// why [`MIN_TOKEN_LENGTH`] exists. What it does buy is that reading the file no longer hands
    /// over working credentials, which is the whole of what a backup or a stray copy leaks.
    #[serde(default)]
    pub token_hashes: HashMap<String, Username>,
    /// When each token was granted, in seconds since the epoch, for `TOKEN_TTL`.
    ///
    /// Its own map for the same reasons as [`Self::ip_granted`]: a token from a file written
    /// before rauthy recorded this has no age, and so never expires.
    #[serde(default)]
    pub token_granted: HashMap<String, u64>,
    /// When each allowed address was granted, in seconds since the epoch, for `IP_TTL`.
    ///
    /// Its own map rather than a field on the entry, so that an auth file written before this
    /// existed still parses - and so that an address in `ips` with nothing here is a real state
    /// and not a missing one. That address has no known age, so it never expires; the only
    /// honest alternatives were to guess an age or to delete it, and neither is rauthy's to do.
    #[serde(default)]
    pub ip_granted: HashMap<IpAddr, u64>,

    /// Passwords as an older rauthy stored them: `base64("username:password")`, which decodes
    /// straight back to the password. Read so that [`AuthOptions::migrate`] can hash them and
    /// never written back, so the first save after an upgrade is the last time they exist.
    #[serde(default, rename = "passwords", skip_serializing)]
    legacy_passwords: HashMap<String, Username>,
    /// Bypass tokens as an older rauthy stored them: verbatim. Same treatment.
    #[serde(default, rename = "tokens", skip_serializing)]
    legacy_tokens: HashMap<String, Username>,
}

/// Now, in seconds since the epoch. Wall clock rather than `Instant` because these outlive the
/// process - an allow list that reset its ages on every restart would never expire anything.
pub fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

/// How a bypass token is stored and looked up: the sha-256 of it, base64 without padding.
pub fn token_key(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Hashes `password` for storage.
///
/// Only ever reached from an admin request or the cli, never from the auth path, so the cost is
/// paid by whoever is setting the password rather than by everyone authenticating afterwards.
pub fn hash_password(password: &str) -> String {
    // Straight from the operating system rather than through argon2's optional rng feature, so
    // that the salt and the admin secret come from the same source. Both `expect`s below are
    // states rauthy has no way to carry on from: without randomness it cannot store a password,
    // and a password it cannot store is one it would later fail to check.
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the operating system has a random number generator");
    let salt = SaltString::encode_b64(&bytes).expect("16 bytes is a valid salt length");
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 at its default parameters hashes any byte string")
        .to_string()
}

/// Whether `password` is the one `stored` was made from, checked off the runtime and behind
/// [`VERIFICATIONS`].
///
/// Takes owned values because the work happens on a blocking thread: argon2 spends its time
/// computing rather than waiting, so running it on a runtime thread stalls every other request
/// that thread was going to serve. The caller must also *not* be holding the config lock - the
/// point of both is that a slow credential check stays out of everyone else's way.
pub async fn verify_password(password: String, stored: String) -> bool {
    let Ok(_slot) = verification_slots().acquire().await else {
        log::error!("Cannot check a password: the verification semaphore is closed");
        return false;
    };
    tokio::task::spawn_blocking(move || match PasswordHash::new(&stored) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(e) => {
            // A hand-edited auth file, or one written by something that is not rauthy. Loud,
            // because the user it belongs to can no longer log in and nothing else will say so.
            log::error!("Stored password hash is not a valid PHC string: {}", e);
            false
        }
    })
    .await
    .unwrap_or_else(|e| {
        log::error!("Password check did not finish: {}", e);
        false
    })
}

impl AuthOptions {
    /// Parses an auth file, upgrading any credentials it still holds in the clear.
    ///
    /// The bool is whether anything was upgraded, which the caller turns into a write. Migration
    /// happens here rather than at a call site so that no part of rauthy ever sees an
    /// `AuthOptions` in the old shape.
    pub fn from_json(json: &str) -> Result<(Self, bool), serde_json::Error> {
        let mut options: Self = serde_json::from_str(json)?;
        let migrated = options.migrate();
        Ok((options, migrated))
    }

    /// Turns credentials stored in the clear into hashes, and reports whether it had to.
    ///
    /// This is the one moment rauthy can do it without asking anybody to re-enrol: the old
    /// password format decodes back to the password, so it can be hashed in place. The old
    /// entries are dropped here and never serialized, so the next write is the last time the
    /// plaintext exists - in this file. Copies of it elsewhere are the operator's to destroy,
    /// which is why this says so out loud.
    fn migrate(&mut self) -> bool {
        let passwords = std::mem::take(&mut self.legacy_passwords);
        let tokens = std::mem::take(&mut self.legacy_tokens);
        if passwords.is_empty() && tokens.is_empty() {
            return false;
        }

        for (encoded, username) in &passwords {
            // URL_SAFE because that is the alphabet the old rauthy encoded with, whatever the
            // client sending the header used.
            match decode_legacy_password(encoded, username) {
                Some(password) => {
                    self.password_hashes
                        .insert(username.clone(), hash_password(&password));
                }
                None => log::error!(
                    "Could not read the stored password for {} while upgrading the auth file; \
                     that user has no password now and needs `rauthy user -u {} -p ...` again.",
                    username,
                    username
                ),
            }
        }
        for (token, username) in &tokens {
            // No grant time: this token is as old as the file it came from, and rauthy has no
            // idea how old that is. TOKEN_TTL leaves it alone rather than guessing.
            self.token_hashes.insert(token_key(token), username.clone());
        }

        log::warn!(
            "Upgraded {} password(s) and {} bypass token(s) to hashes. They were stored in a form \
             that decoded straight back to the credential; the next write drops that form for \
             good. Any backup, snapshot or copy of the old auth file is still a copy of every \
             password and token, and is yours to destroy.",
            passwords.len(),
            tokens.len(),
        );
        true
    }

    /// Gives the user exactly one password, replacing any they had.
    pub fn set_password(&mut self, username: &Username, password: &str) {
        self.password_hashes
            .insert(username.clone(), hash_password(password));
    }

    /// What to check an offered password against, if this user has one.
    pub fn password_hash(&self, username: &Username) -> Option<&str> {
        self.password_hashes.get(username).map(String::as_str)
    }

    pub fn check_token(&self, token: &str) -> Option<Username> {
        self.token_hashes.get(&token_key(token)).cloned()
    }

    pub fn add_token(&mut self, token: String, username: Username) {
        let key = token_key(&token);
        self.token_granted.insert(key.clone(), now_seconds());
        self.token_hashes.insert(key, username);
    }

    pub fn remove_token(&mut self, token: &str) {
        let key = token_key(token);
        self.token_hashes.remove(&key);
        self.token_granted.remove(&key);
    }

    pub fn clear_tokens(&mut self) {
        self.token_hashes.clear();
        self.token_granted.clear();
    }

    /// Drops every token granted longer ago than `ttl`, and says whether it dropped any.
    ///
    /// A token is a credential somebody wrote down - in a bookmark, in a cron line, in a chat
    /// message - and it is used verbatim, so a leak of one is permanent unless something ends it.
    /// A token with no grant time is left alone for the same reason an address with none is:
    /// it came from a file written before rauthy recorded them, and picking an age out of the air
    /// would revoke a working credential on somebody's behalf. `rauthy bypass -c` is how an
    /// operator asks for that.
    pub fn expire_tokens(&mut self, ttl: Duration, now: u64) -> bool {
        let cutoff = now.saturating_sub(ttl.as_secs());
        let expired: Vec<String> = self
            .token_granted
            .iter()
            .filter(|(_, granted)| **granted <= cutoff)
            .map(|(key, _)| key.clone())
            .collect();
        for key in &expired {
            // The key is a hash, so this names which token went without being the token.
            log::info!(
                "Bypass token {} has expired",
                self.token_hashes
                    .get(key)
                    .map(|user| format!("for {}", user))
                    .unwrap_or_else(|| "with no owner".to_string())
            );
            self.token_hashes.remove(key);
            self.token_granted.remove(key);
        }
        !expired.is_empty()
    }

    /// Takes away every way `username` has of authenticating, including the ones they are not
    /// carrying.
    ///
    /// The allow list is the reason this exists as one operation. Removing a password leaves
    /// every address that password ever authorized still authorized, with no credential asked
    /// for at all - so a user removed a credential at a time is not removed. An address is only
    /// dropped when this user was the last name on it; one added by hand with `rauthy ip -a` has
    /// no name on it and belongs to nobody, so it stays.
    pub fn remove_user(&mut self, username: &Username) {
        self.password_hashes.remove(username);
        self.commands.remove(username);

        let AuthOptions {
            token_hashes,
            token_granted,
            ..
        } = self;
        token_hashes.retain(|_, owner| owner != username);
        token_granted.retain(|key, _| token_hashes.contains_key(key));

        let AuthOptions {
            ips, ip_granted, ..
        } = self;
        ips.retain(|_, users| {
            let was_named = !users.is_empty();
            users.retain(|user| user != username);
            !was_named || !users.is_empty()
        });
        ip_granted.retain(|ip, _| ips.contains_key(ip));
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

    /// Drops the oldest allow list entries until at most `max` are left, and says whether it
    /// dropped any.
    ///
    /// A count rather than an age, so it is a different question from [`Self::expire_ips`] and
    /// gets a different answer about entries with no grant time. Expiry leaves those alone
    /// because picking an age for them out of the air is not rauthy's to do; a cap has no such
    /// luxury - something has to go, and an entry from a file old enough to predate grant times
    /// is the oldest thing here by any reading. The alternative is refusing to record new
    /// addresses, which locks out the person authenticating rather than the person who left.
    pub fn cap_ips(&mut self, max: usize) -> bool {
        if self.ips.len() <= max {
            return false;
        }
        let mut by_age: Vec<(u64, IpAddr)> = self
            .ips
            .keys()
            .map(|ip| (self.ip_granted.get(ip).copied().unwrap_or(0), *ip))
            .collect();
        // Address as the tiebreak, so two entries granted in the same second are not evicted in
        // whichever order the map happened to iterate in.
        by_age.sort_unstable();

        let over = self.ips.len() - max;
        for (_, ip) in by_age.into_iter().take(over) {
            log::info!(
                "Allow list is at its limit of {}, dropping the oldest entry: {}",
                max,
                ip
            );
            self.ips.remove(&ip);
            self.ip_granted.remove(&ip);
        }
        true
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

/// The password inside an old `base64("username:password")` entry.
///
/// The username is taken from the entry's value rather than from the decoded text, so a name
/// containing a colon is still split in the right place.
fn decode_legacy_password(encoded: &str, username: &Username) -> Option<String> {
    let decoded = String::from_utf8(URL_SAFE.decode(encoded).ok()?).ok()?;
    decoded
        .strip_prefix(&format!("{}:", username))
        .map(str::to_string)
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

    /// The file used to hold `base64("user:pass")`, which is the password with a step in front
    /// of it. Nothing that reads the file now gets a credential out of it.
    #[tokio::test]
    async fn a_stored_password_does_not_contain_the_password() {
        let mut opts = AuthOptions::default();
        opts.set_password(&"bob".into(), "hunter2");

        let stored = opts.password_hash(&"bob".into()).unwrap().to_string();
        assert!(stored.starts_with("$argon2id$"), "{}", stored);
        assert!(!stored.contains("hunter2"));
        assert!(!serde_json::to_string(&opts).unwrap().contains("hunter2"));

        assert!(verify_password("hunter2".to_string(), stored.clone()).await);
        assert!(!verify_password("hunter3".to_string(), stored).await);
    }

    /// Same password, different user, different salt - so the file never says two people share
    /// one, and one cracked hash is not two.
    #[tokio::test]
    async fn two_users_with_one_password_are_stored_differently() {
        let mut opts = AuthOptions::default();
        opts.set_password(&"alice".into(), "same");
        opts.set_password(&"bob".into(), "same");

        assert_ne!(
            opts.password_hash(&"alice".into()),
            opts.password_hash(&"bob".into())
        );
    }

    #[tokio::test]
    async fn setting_a_password_replaces_the_previous_one() {
        let mut opts = AuthOptions::default();
        opts.set_password(&"alice".into(), "old");
        opts.set_password(&"alice".into(), "new");

        assert_eq!(opts.password_hashes.len(), 1);
        let stored = opts.password_hash(&"alice".into()).unwrap().to_string();
        assert!(verify_password("new".to_string(), stored.clone()).await);
        assert!(!verify_password("old".to_string(), stored).await);
    }

    #[test]
    fn a_token_expires_a_ttl_after_it_was_granted() {
        let ttl = Duration::from_secs(60);
        let now = 10_000;
        let mut opts = AuthOptions::default();
        opts.add_token("fresh-token-long-enough-here".to_string(), "alice".into());
        opts.add_token("stale-token-long-enough-here".to_string(), "alice".into());
        opts.token_granted
            .insert(token_key("fresh-token-long-enough-here"), now - 59);
        opts.token_granted
            .insert(token_key("stale-token-long-enough-here"), now - 61);

        assert!(opts.expire_tokens(ttl, now));
        assert!(opts.check_token("fresh-token-long-enough-here").is_some());
        assert!(opts.check_token("stale-token-long-enough-here").is_none());
        assert!(!opts.expire_tokens(ttl, now), "nothing left to expire");
    }

    /// A token carried over from a file written before rauthy recorded grant times has no age,
    /// and revoking a working credential on a guess is not rauthy's to do.
    #[test]
    fn a_token_with_no_grant_time_never_expires() {
        let old = r#"{"tokens":{"ancient-token":"alice"}}"#;
        let (mut opts, migrated) = AuthOptions::from_json(old).unwrap();
        assert!(migrated);

        assert!(!opts.expire_tokens(Duration::from_secs(1), now_seconds()));
        assert_eq!(opts.check_token("ancient-token"), Some("alice".into()));
    }

    /// A token is looked up by value, so it is stored as something the offered token turns into.
    #[test]
    fn a_stored_token_does_not_contain_the_token() {
        let mut opts = AuthOptions::default();
        opts.add_token("a-token-nobody-would-guess".to_string(), "alice".into());

        assert!(
            !serde_json::to_string(&opts)
                .unwrap()
                .contains("a-token-nobody-would-guess")
        );
        assert_eq!(
            opts.check_token("a-token-nobody-would-guess"),
            Some("alice".into())
        );
        assert_eq!(opts.check_token("a-token-nobody-would-gues"), None);

        opts.remove_token("a-token-nobody-would-guess");
        assert_eq!(opts.check_token("a-token-nobody-would-guess"), None);
    }

    /// The upgrade has to be silent for the user: they keep the password they had.
    #[tokio::test]
    async fn an_old_auth_file_is_upgraded_without_anyone_re_enrolling() {
        // exactly what an older rauthy wrote: base64("alice:hunter2"), and a token verbatim
        let old = r#"{
            "ips": {"10.0.0.1": ["alice"]},
            "passwords": {"YWxpY2U6aHVudGVyMg==": "alice"},
            "commands": {},
            "tokens": {"s3cret-token": "alice"}
        }"#;

        let (opts, migrated) = AuthOptions::from_json(old).unwrap();
        assert!(migrated, "the caller has to know to write the file");

        let stored = opts.password_hash(&"alice".into()).unwrap().to_string();
        assert!(verify_password("hunter2".to_string(), stored).await);
        assert_eq!(opts.check_token("s3cret-token"), Some("alice".into()));
        assert!(opts.ips.contains_key(&"10.0.0.1".parse().unwrap()));

        // and the cleartext is gone from what gets written back
        let written = serde_json::to_string(&opts).unwrap();
        assert!(!written.contains("YWxpY2U6aHVudGVyMg=="), "{}", written);
        assert!(!written.contains("s3cret-token"), "{}", written);

        // re-reading what we wrote is not another migration
        let (again, migrated) = AuthOptions::from_json(&written).unwrap();
        assert!(!migrated);
        assert_eq!(again.check_token("s3cret-token"), Some("alice".into()));
    }

    /// A file this rauthy wrote has none of the old keys in it at all.
    #[test]
    fn a_file_with_no_legacy_credentials_needs_no_migration() {
        let (opts, migrated) = AuthOptions::from_json("{}").unwrap();
        assert!(!migrated);
        assert!(opts.password_hashes.is_empty());
    }

    /// Removing a password leaves every address it ever authorized still authorized. Revoking a
    /// user has to mean the addresses too, or it does not mean anything.
    #[test]
    fn removing_a_user_takes_their_allow_listed_addresses_with_them() {
        let alice: Username = "alice".into();
        let (theirs, shared, nobodys): (IpAddr, IpAddr, IpAddr) = (
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            "10.0.0.3".parse().unwrap(),
        );

        let mut opts = AuthOptions::default();
        opts.set_password(&alice, "hunter2");
        opts.add_token("alices-token-long-enough".to_string(), alice.clone());
        opts.add_token("bobs-token-also-long-enough".to_string(), "bob".into());
        opts.add_command(&alice, cmd(Some("wol")));
        opts.add_ip_and_user(theirs, Some(&alice));
        opts.add_ip_and_user(shared, Some(&alice));
        opts.add_ip_and_user(shared, Some(&"bob".into()));
        opts.add_ip_and_user(nobodys, None);

        opts.remove_user(&alice);

        assert!(opts.password_hash(&alice).is_none());
        assert_eq!(opts.check_token("alices-token-long-enough"), None);
        assert_eq!(
            opts.check_token("bobs-token-also-long-enough"),
            Some("bob".into()),
            "somebody else's token is not alice's to take"
        );
        assert!(!opts.commands.contains_key(&alice));

        assert!(!opts.ips.contains_key(&theirs), "only alice held it");
        assert!(!opts.ip_granted.contains_key(&theirs), "and its grant time");
        assert!(opts.ips.contains_key(&shared), "bob still holds it");
        assert_eq!(opts.ips[&shared], vec![Username::from("bob")]);
        assert!(
            opts.ips.contains_key(&nobodys),
            "an address added by hand belongs to nobody, so it is nobody's to lose"
        );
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

    #[test]
    fn the_allow_list_gives_up_its_oldest_entries_when_it_is_full() {
        let mut opts = AuthOptions::default();
        let ip = |n: u8| -> IpAddr { format!("10.0.0.{}", n).parse().unwrap() };
        for n in 1..=4 {
            opts.add_ip_and_user(ip(n), None);
            opts.ip_granted.insert(ip(n), u64::from(n) * 100);
        }
        // and one from a file old enough to have no grant time at all
        opts.ips.insert(ip(9), vec!["alice".into()]);

        // five entries, room for three: the two oldest go
        assert!(opts.cap_ips(3));
        assert_eq!(opts.ips.len(), 3);
        assert!(!opts.ips.contains_key(&ip(9)), "no age reads as the oldest");
        assert!(!opts.ips.contains_key(&ip(1)));
        assert!(opts.ips.contains_key(&ip(2)));
        assert!(opts.ips.contains_key(&ip(3)));
        assert!(opts.ips.contains_key(&ip(4)));
        assert!(!opts.ip_granted.contains_key(&ip(1)), "and its grant time");

        assert!(!opts.cap_ips(3), "already inside the limit");
        assert!(!opts.cap_ips(99));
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
