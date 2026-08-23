//! How many credentials that do not work an address may offer before rauthy stops listening.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Failures one address may offer inside [`WINDOW`] before its credentials stop being checked.
const MAX_FAILURES: u32 = 10;

/// How long a run of failures is remembered - and so how long a refusal lasts, since a refused
/// attempt is itself a failure that pushes the window along.
const WINDOW: Duration = Duration::from_secs(60);

/// How many addresses to track before spending the time to sweep the expired ones. Purely a
/// bound on memory: every new address is an entry, and there are a great many addresses.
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
    failures: Mutex<HashMap<IpAddr, Failures>>,
}

impl Throttle {
    /// Whether this address may have its credentials checked at all.
    pub fn allows(&self, ip: IpAddr) -> bool {
        let failures = self.entries();
        match failures.get(&ip) {
            Some(seen) => seen.count < MAX_FAILURES || seen.last.elapsed() >= WINDOW,
            None => true,
        }
    }

    /// Counts a credential that was offered and did not work.
    ///
    /// Only ever called for a request that actually offered one. A request with no credentials
    /// is not a guess - it is what every browser sends before it has been asked for one, so
    /// counting those would lock out an office behind a single address for browsing normally.
    pub fn record_failure(&self, ip: IpAddr) {
        let mut failures = self.entries();
        if failures.len() > SWEEP_ABOVE {
            failures.retain(|_, seen| seen.last.elapsed() < WINDOW);
        }
        let seen = failures.entry(ip).or_insert(Failures {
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

    /// Forgets an address's failures. They were a run of wrong guesses only until one was right.
    pub fn record_success(&self, ip: IpAddr) {
        self.entries().remove(&ip);
    }

    /// The map, whether or not a previous holder panicked. A poisoned lock here would otherwise
    /// turn one panic into every later request panicking, which is a worse failure than the one
    /// that poisoned it.
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Failures>> {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUESSER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));
    const SOMEONE_ELSE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 4));

    #[test]
    fn an_address_is_refused_after_a_run_of_wrong_credentials() {
        let throttle = Throttle::default();
        for _ in 0..MAX_FAILURES {
            assert!(throttle.allows(GUESSER));
            throttle.record_failure(GUESSER);
        }
        assert!(!throttle.allows(GUESSER));
        // one address at a time: a guesser must not be able to lock anybody else out
        assert!(throttle.allows(SOMEONE_ELSE));
    }

    #[test]
    fn getting_one_right_forgets_the_ones_before_it() {
        let throttle = Throttle::default();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure(GUESSER);
        }
        assert!(!throttle.allows(GUESSER));

        throttle.record_success(GUESSER);
        assert!(throttle.allows(GUESSER));
    }

    /// Otherwise every address a guesser touches is remembered for ever.
    #[test]
    fn the_table_does_not_grow_without_bound() {
        let throttle = Throttle::default();
        for n in 0..=SWEEP_ABOVE {
            throttle.record_failure(IpAddr::V4((n as u32).into()));
        }
        // the sweep keeps entries that are still inside their window, and these all are
        assert!(throttle.entries().len() > SWEEP_ABOVE);

        // age them all out, then one more failure sweeps the lot
        throttle
            .entries()
            .values_mut()
            .for_each(|seen| seen.last -= WINDOW);
        throttle.record_failure(GUESSER);
        assert_eq!(throttle.entries().len(), 1);
    }
}
