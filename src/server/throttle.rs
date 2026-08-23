//! How many credentials that do not work an address may offer before rauthy stops listening.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Which budget a wrong guess is counted against.
///
/// Two, because the two channels cannot be judged by the same standard. Anything offered *as* a
/// credential is unambiguous - somebody presented one and it was wrong. A path segment that
/// matches no token is usually just a url, and a page with a hundred assets on it is a hundred
/// of them, so counting those as tightly as a wrong password would take an ordinary visitor off
/// the air. They were counted not at all until now, which made the path the one place a token
/// could be guessed at for free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Guess {
    /// Basic auth, `?token=`, or the `x-bypass-token` header.
    Credential,
    /// The last path segment, which may or may not have been meant as a token.
    PathSegment,
}

impl Guess {
    /// How many of these one address may get wrong inside [`WINDOW`].
    ///
    /// The path budget is loose enough that browsing does not reach it and tight enough that a
    /// token is no longer guessable at line rate. Reaching it costs only the path channel - the
    /// request is still judged on every other credential it carries.
    fn max_failures(self) -> u32 {
        match self {
            Guess::Credential => 10,
            Guess::PathSegment => 100,
        }
    }
}

/// How long a run of failures is remembered - and so how long a refusal lasts, since a refused
/// attempt is itself a failure that pushes the window along.
const WINDOW: Duration = Duration::from_secs(60);

/// How many entries to track before spending the time to sweep the expired ones. Purely a bound
/// on memory: every new address is an entry, and there are a great many addresses.
const SWEEP_ABOVE: usize = 4096;

#[derive(Debug)]
struct Failures {
    count: u32,
    last: Instant,
}

/// Refuses an address that keeps offering credentials that do not work.
///
/// A bypass token is whatever string an operator typed, and never expires; a password is whatever
/// a user chose. Without this, the only thing between a guesser and either one is how fast they
/// can send requests - and rauthy exists to be asked on *every* request, so it is built to be
/// asked very fast.
#[derive(Debug, Default)]
pub struct Throttle {
    failures: Mutex<HashMap<(IpAddr, Guess), Failures>>,
}

impl Throttle {
    /// Whether this address may have this kind of guess checked at all.
    pub fn allows(&self, ip: IpAddr, kind: Guess) -> bool {
        let failures = self.entries();
        match failures.get(&(ip, kind)) {
            Some(seen) => seen.count < kind.max_failures() || seen.last.elapsed() >= WINDOW,
            None => true,
        }
    }

    /// Counts a guess that was checked and did not match.
    ///
    /// Only ever called for a guess that was actually checked. A request with no credentials is
    /// not one - it is what every browser sends before it has been asked for any, so counting
    /// those would lock out an office behind a single address for browsing normally.
    pub fn record_failure(&self, ip: IpAddr, kind: Guess) {
        let mut failures = self.entries();
        if failures.len() > SWEEP_ABOVE {
            failures.retain(|_, seen| seen.last.elapsed() < WINDOW);
        }
        let seen = failures.entry((ip, kind)).or_insert(Failures {
            count: 0,
            last: Instant::now(),
        });
        // A run that went quiet for a whole window is over; this is the start of a new one.
        if seen.last.elapsed() >= WINDOW {
            seen.count = 0;
        }
        seen.count += 1;
        seen.last = Instant::now();
    }

    /// Forgets an address's failures, of every kind. They were a run of wrong guesses only until
    /// one was right.
    pub fn record_success(&self, ip: IpAddr) {
        self.entries().retain(|(address, _), _| *address != ip);
    }

    /// The map, whether or not a previous holder panicked. A poisoned lock here would otherwise
    /// turn one panic into every later request panicking, which is a worse failure than the one
    /// that poisoned it.
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<(IpAddr, Guess), Failures>> {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUESSER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));
    const SOMEONE_ELSE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 4));

    fn exhaust(throttle: &Throttle, ip: IpAddr, kind: Guess) {
        for _ in 0..kind.max_failures() {
            assert!(throttle.allows(ip, kind));
            throttle.record_failure(ip, kind);
        }
    }

    #[test]
    fn an_address_is_refused_after_a_run_of_wrong_credentials() {
        let throttle = Throttle::default();
        exhaust(&throttle, GUESSER, Guess::Credential);

        assert!(!throttle.allows(GUESSER, Guess::Credential));
        // one address at a time: a guesser must not be able to lock anybody else out
        assert!(throttle.allows(SOMEONE_ELSE, Guess::Credential));
    }

    /// The path used to be the one channel a token could be guessed at without limit.
    #[test]
    fn a_path_segment_is_refused_after_a_much_longer_run() {
        let throttle = Throttle::default();
        exhaust(&throttle, GUESSER, Guess::PathSegment);

        assert!(!throttle.allows(GUESSER, Guess::PathSegment));
        assert!(throttle.allows(SOMEONE_ELSE, Guess::PathSegment));
    }

    /// Ordinary browsing spends the path budget, and must not take a user's password with it.
    #[test]
    fn spending_one_budget_leaves_the_other_alone() {
        let throttle = Throttle::default();

        exhaust(&throttle, GUESSER, Guess::PathSegment);
        assert!(!throttle.allows(GUESSER, Guess::PathSegment));
        assert!(
            throttle.allows(GUESSER, Guess::Credential),
            "a hundred urls that are not tokens is not ten wrong passwords"
        );

        let throttle = Throttle::default();
        exhaust(&throttle, GUESSER, Guess::Credential);
        assert!(!throttle.allows(GUESSER, Guess::Credential));
        assert!(throttle.allows(GUESSER, Guess::PathSegment));
    }

    #[test]
    fn getting_one_right_forgets_the_ones_before_it() {
        let throttle = Throttle::default();
        exhaust(&throttle, GUESSER, Guess::Credential);
        exhaust(&throttle, GUESSER, Guess::PathSegment);
        assert!(!throttle.allows(GUESSER, Guess::Credential));
        assert!(!throttle.allows(GUESSER, Guess::PathSegment));

        throttle.record_success(GUESSER);
        assert!(throttle.allows(GUESSER, Guess::Credential));
        assert!(throttle.allows(GUESSER, Guess::PathSegment));
    }

    #[test]
    fn one_address_getting_it_right_does_not_forgive_another() {
        let throttle = Throttle::default();
        exhaust(&throttle, GUESSER, Guess::Credential);

        throttle.record_success(SOMEONE_ELSE);
        assert!(!throttle.allows(GUESSER, Guess::Credential));
    }

    /// Otherwise every address a guesser touches is remembered for ever.
    #[test]
    fn the_table_does_not_grow_without_bound() {
        let throttle = Throttle::default();
        for n in 0..=SWEEP_ABOVE {
            throttle.record_failure(IpAddr::V4((n as u32).into()), Guess::Credential);
        }
        // the sweep keeps entries that are still inside their window, and these all are
        assert!(throttle.entries().len() > SWEEP_ABOVE);

        // age them all out, then one more failure sweeps the lot
        throttle
            .entries()
            .values_mut()
            .for_each(|seen| seen.last -= WINDOW);
        throttle.record_failure(GUESSER, Guess::Credential);
        assert_eq!(throttle.entries().len(), 1);
    }
}
