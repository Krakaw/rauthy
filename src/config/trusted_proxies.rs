//! Whose account of where a request came from rauthy is willing to believe.

use crate::error::RauthyError;
use hyper::header::HeaderMap;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

/// The header a proxy *appends* the address it saw to.
const FORWARDED_FOR: &str = "x-forwarded-for";

/// The proxies whose forwarding headers rauthy believes.
///
/// Everything about a request's origin other than the peer address is hearsay: it arrives in a
/// header, and a header is written by whoever sent the request. It is worth reading only when the
/// peer that sent it is a proxy the operator put there. Anybody else describing their own address
/// is merely asserting it - and here an assertion would be enough, because an address on the allow
/// list needs no credentials at all.
#[derive(Clone, Debug)]
pub struct TrustedProxies(Vec<IpNet>);

impl TrustedProxies {
    /// Loopback only, which is where a reverse proxy sharing the host sits. The default, because
    /// it is the deployment the readme describes.
    pub fn loopback() -> Self {
        Self(vec![
            "127.0.0.0/8".parse().expect("a literal cidr block"),
            "::1/128".parse().expect("a literal cidr block"),
        ])
    }

    /// Parses a comma separated list of addresses and cidr blocks. Empty trusts nobody, which
    /// leaves every request judged by the address it actually arrived from.
    pub fn parse(raw: &str) -> Result<Self, RauthyError> {
        raw.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                // A bare address is the block containing only itself.
                entry
                    .parse::<IpNet>()
                    .ok()
                    .or_else(|| entry.parse::<IpAddr>().ok().map(IpNet::from))
                    .ok_or_else(|| {
                        RauthyError::Config(format!(
                            "TRUSTED_PROXIES entry {:?} is not an ip address or a cidr block",
                            entry
                        ))
                    })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    fn trusts(&self, ip: &IpAddr) -> bool {
        self.0.iter().any(|net| net.contains(ip))
    }

    /// How many addresses off this machine are trusted to say where they are forwarding from.
    ///
    /// Trusting a proxy means believing its account of who a request is from, and an address on
    /// the allow list needs no credentials at all - so this number is the size of the population
    /// that can simply assert its way in. Loopback is not counted: `127.0.0.0/8` is sixteen
    /// million addresses and every one of them is this machine.
    pub fn routable_breadth(&self) -> u128 {
        self.0
            .iter()
            .filter(|net| !net.network().is_loopback())
            .map(|net| {
                let bits = u32::from(net.max_prefix_len() - net.prefix_len());
                // `::/0` is more addresses than the count itself can hold.
                1u128.checked_shl(bits).unwrap_or(u128::MAX)
            })
            .fold(0u128, u128::saturating_add)
    }

    /// The address to hold this request against, or `None` when rauthy cannot tell.
    ///
    /// `None` is an answer, not a failure: it means this request has no address to match against
    /// the allow list or to add to it. That is what a trusted proxy forwarding no address gets,
    /// and it has to be - naming the proxy's own address instead would allow list an address that
    /// *every* request shares, and from that moment everyone is authorized.
    pub fn client_ip(&self, peer: Option<SocketAddr>, headers: &HeaderMap) -> Option<IpAddr> {
        let peer = canonical(peer?.ip());
        if !self.trusts(&peer) {
            // Not a proxy of ours, so anything it says about who it forwards for is a claim
            // about itself. The only address to be had is the one the kernel reports.
            return Some(peer);
        }
        self.forwarded(headers)
    }

    /// The client a trusted proxy is forwarding for.
    ///
    /// `X-Forwarded-For` is appended to, not replaced: nginx's `$proxy_add_x_forwarded_for` puts
    /// the address it genuinely saw to the *right* of whatever the client sent. The list therefore
    /// runs least trustworthy to most, and the client is found by walking in from the right past
    /// our own proxies. Reading the leftmost entry - or the header as a single address, which is
    /// what rauthy used to do - reads the part the client wrote.
    fn forwarded(&self, headers: &HeaderMap) -> Option<IpAddr> {
        headers
            .get(FORWARDED_FOR)?
            .to_str()
            .ok()?
            .rsplit(',')
            .map(str::trim)
            .filter_map(|entry| entry.parse::<IpAddr>().ok())
            .map(canonical)
            .find(|ip| !self.trusts(ip))
    }
}

/// An ipv4 client reaching a dual stack socket arrives as `::ffff:1.2.3.4`. That is the same host
/// as `1.2.3.4`, but it matches neither the same allow list entry nor the same cidr block.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(forwarded_for: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if !forwarded_for.is_empty() {
            headers.insert(FORWARDED_FOR, forwarded_for.parse().unwrap());
        }
        headers
    }

    fn resolve(trusted: &TrustedProxies, peer: &str, forwarded_for: &str) -> Option<String> {
        trusted
            .client_ip(Some(peer.parse().unwrap()), &headers(forwarded_for))
            .map(|ip| ip.to_string())
    }

    #[test]
    fn a_peer_we_do_not_trust_is_taken_at_its_address_and_not_at_its_word() {
        let trusted = TrustedProxies::loopback();
        assert_eq!(
            resolve(&trusted, "203.0.113.9:5000", "8.8.8.8"),
            Some("203.0.113.9".to_string())
        );
        assert_eq!(
            resolve(&trusted, "203.0.113.9:5000", ""),
            Some("203.0.113.9".to_string())
        );
    }

    #[test]
    fn a_trusted_proxy_is_read_from_the_right_where_it_appended() {
        let trusted = TrustedProxies::loopback();
        // only the proxy wrote to it
        assert_eq!(
            resolve(&trusted, "127.0.0.1:5000", "8.8.8.8"),
            Some("8.8.8.8".to_string())
        );
        // the client wrote 1.1.1.1 and the proxy appended what it saw
        assert_eq!(
            resolve(&trusted, "127.0.0.1:5000", "1.1.1.1, 8.8.8.8"),
            Some("8.8.8.8".to_string())
        );
        // a chain of our own proxies is walked past to reach the client
        let trusted = TrustedProxies::parse("127.0.0.1, 10.0.0.0/8").unwrap();
        assert_eq!(
            resolve(&trusted, "127.0.0.1:5000", "8.8.8.8, 10.0.0.7, 10.0.0.8"),
            Some("8.8.8.8".to_string())
        );
        // and a client claiming to be one of them does not shorten that walk
        assert_eq!(
            resolve(&trusted, "127.0.0.1:5000", "10.0.0.1, 8.8.8.8, 10.0.0.7"),
            Some("8.8.8.8".to_string())
        );
    }

    /// Naming the proxy would allow list an address every request shares.
    #[test]
    fn a_trusted_proxy_that_forwarded_nothing_yields_no_address() {
        let trusted = TrustedProxies::loopback();
        assert_eq!(resolve(&trusted, "127.0.0.1:5000", ""), None);
        assert_eq!(resolve(&trusted, "127.0.0.1:5000", "not-an-ip"), None);
        assert_eq!(resolve(&trusted, "127.0.0.1:5000", "127.0.0.1"), None);
    }

    #[test]
    fn an_ipv4_client_on_a_dual_stack_socket_is_the_same_host_either_way() {
        let trusted = TrustedProxies::loopback();
        // ::ffff:127.0.0.1 is loopback, so it is the proxy and not a client
        assert_eq!(resolve(&trusted, "[::ffff:127.0.0.1]:5000", ""), None);
        assert_eq!(
            resolve(&trusted, "[::ffff:203.0.113.9]:5000", ""),
            Some("203.0.113.9".to_string())
        );
        assert_eq!(
            resolve(&trusted, "127.0.0.1:5000", "::ffff:8.8.8.8"),
            Some("8.8.8.8".to_string())
        );
    }

    #[test]
    fn trusting_nobody_leaves_every_request_at_its_own_address() {
        let trusted = TrustedProxies::parse("").unwrap();
        assert_eq!(
            resolve(&trusted, "127.0.0.1:5000", "8.8.8.8"),
            Some("127.0.0.1".to_string())
        );
    }

    /// The number an operator is really choosing when they paste a private range in here.
    #[test]
    fn breadth_counts_who_could_assert_their_way_in() {
        let breadth = |raw: &str| TrustedProxies::parse(raw).unwrap().routable_breadth();

        assert_eq!(TrustedProxies::loopback().routable_breadth(), 0);
        assert_eq!(breadth("127.0.0.0/8, ::1"), 0);
        assert_eq!(breadth(""), 0);
        assert_eq!(breadth("172.31.240.1"), 1, "a single gateway");
        assert_eq!(breadth("10.0.0.0/24"), 256);
        // what the compose file used to ship
        assert_eq!(
            breadth("172.16.0.0/12,192.168.0.0/16,10.0.0.0/8"),
            1_048_576 + 65_536 + 16_777_216
        );
        // and a count that cannot be held is still an answer, not an overflow
        assert_eq!(breadth("::/0"), u128::MAX);
    }

    #[test]
    fn the_list_takes_addresses_and_blocks_and_refuses_anything_else() {
        let trusted = TrustedProxies::parse(" 10.0.0.1 , 192.168.0.0/16 ,, fd00::/8 ").unwrap();
        assert!(trusted.trusts(&"10.0.0.1".parse().unwrap()));
        assert!(trusted.trusts(&"192.168.4.4".parse().unwrap()));
        assert!(trusted.trusts(&"fd00::1".parse().unwrap()));
        assert!(!trusted.trusts(&"10.0.0.2".parse().unwrap()));
        assert!(!trusted.trusts(&"127.0.0.1".parse().unwrap()));

        let refused = TrustedProxies::parse("10.0.0.1, nginx")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("\"nginx\""), "{}", refused);
    }
}
