//! Slowing down what is not worth our time: greylisting (per domain switch), a per-address connection rate and a ban
//! for clients that keep guessing recipients (DESIGN-mail-dns.md section 8). All state is in memory; a restart forgets it.
//!
//! ponytail: no DNSBL lookups yet; the score in `verdict` has no list weights. Add when spam shows up that SPF/DKIM/DMARC miss.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

/// A first-time sender is turned away this long, then let in (RFC 6647).
const GREY_DELAY: Duration = Duration::from_secs(300);
/// A retry later than this counts as a new first attempt.
const GREY_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// A network that passed once is let in this long without waiting again.
const GREY_KNOWN: Duration = Duration::from_secs(36 * 24 * 3600);
const GREY_MAX: usize = 100_000;
const CONNS_PER_MIN: usize = 30;
/// Unknown recipients from one address before it is banned.
const STRIKES: u32 = 25;
const BAN: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, PartialEq)]
pub enum Grey {
    Pass,
    Wait,
}

pub struct Gate {
    pub delay: Duration,
    pub allow: Vec<(IpAddr, u8)>,
    grey: Mutex<Greylist>,
    ips: Mutex<HashMap<IpAddr, IpState>>,
}

#[derive(Default)]
struct Greylist {
    /// (network, sender hash, recipient) -> first seen
    pending: HashMap<(u128, u64, String), Instant>,
    /// network -> passed at
    known: HashMap<u128, Instant>,
}

#[derive(Default)]
struct IpState {
    recent: VecDeque<Instant>,
    strikes: u32,
    banned_until: Option<Instant>,
}

/// The client's /24 (IPv4) or /64 (IPv6): a sending farm retries from its own other addresses.
fn network(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v) as u128 >> 8,
        IpAddr::V6(v) => u128::from(v) >> 64 | 1 << 100,
    }
}

fn h(s: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut x = DefaultHasher::new();
    s.hash(&mut x);
    x.finish()
}

/// `a.b.c.d` or `a.b.c.d/len` (also IPv6).
pub fn parse_allow(list: &str) -> Result<Vec<(IpAddr, u8)>, String> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (ip, len) = s.split_once('/').unwrap_or((s, ""));
            let ip: IpAddr = ip
                .parse()
                .map_err(|_| format!("{s:?} is not an address or CIDR"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = if len.is_empty() {
                max
            } else {
                len.parse()
                    .map_err(|_| format!("{s:?}: bad prefix length"))?
            };
            if len > max {
                return Err(format!("{s:?}: prefix too long"));
            }
            Ok((ip, len))
        })
        .collect()
}

fn in_net(ip: IpAddr, (net, len): (IpAddr, u8)) -> bool {
    let bits = |a: IpAddr| match a {
        IpAddr::V4(v) => (u32::from(v) as u128) << 96,
        IpAddr::V6(v) => u128::from(v),
    };
    if ip.is_ipv4() != net.is_ipv4() {
        return false;
    }
    let len = if net.is_ipv4() { len } else { len.min(128) } as u32;
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    (bits(ip) ^ bits(net)) & mask == 0
}

impl Gate {
    pub fn new(allow: Vec<(IpAddr, u8)>) -> Gate {
        Gate {
            delay: GREY_DELAY,
            allow,
            grey: Mutex::default(),
            ips: Mutex::default(),
        }
    }

    pub fn allowed(&self, ip: IpAddr) -> bool {
        self.allow.iter().any(|a| in_net(ip, *a))
    }

    /// A new connection: refused while the address is banned or connects too often. The reply to send.
    pub fn connect(&self, ip: IpAddr, now: Instant) -> Result<(), &'static str> {
        if self.allowed(ip) {
            return Ok(());
        }
        let mut m = self.ips.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 50_000 {
            m.retain(|_, s| s.banned_until.is_some_and(|b| b > now));
        }
        let s = m.entry(ip).or_default();
        if s.banned_until.is_some_and(|b| b > now) {
            return Err("421 4.7.0 too many errors from your address, try again later");
        }
        while s
            .recent
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
        {
            s.recent.pop_front();
        }
        if s.recent.len() >= CONNS_PER_MIN {
            return Err("421 4.7.0 too many connections, slow down");
        }
        s.recent.push_back(now);
        Ok(())
    }

    /// One more recipient guessed wrong from this address; true when that bans it.
    pub fn strike(&self, ip: IpAddr, now: Instant) -> bool {
        if self.allowed(ip) {
            return false;
        }
        let mut m = self.ips.lock().unwrap_or_else(|e| e.into_inner());
        let s = m.entry(ip).or_default();
        s.strikes += 1;
        if s.strikes >= STRIKES {
            s.strikes = 0;
            s.banned_until = Some(now + BAN);
            return true;
        }
        false
    }

    /// The greylist decision for one (client, sender, recipient).
    pub fn grey(&self, ip: IpAddr, from: &str, rcpt: &str, now: Instant) -> Grey {
        if self.allowed(ip) {
            return Grey::Pass;
        }
        let net = network(ip);
        let mut g = self.grey.lock().unwrap_or_else(|e| e.into_inner());
        if g.known
            .get(&net)
            .is_some_and(|t| now.duration_since(*t) < GREY_KNOWN)
        {
            return Grey::Pass;
        }
        let key = (net, h(&from.to_lowercase()), rcpt.to_lowercase());
        match g.pending.get(&key).copied() {
            Some(first)
                if now.duration_since(first) >= self.delay
                    && now.duration_since(first) <= GREY_WINDOW =>
            {
                g.pending.remove(&key);
                g.known.insert(net, now);
                Grey::Pass
            }
            // Too early: keep the first time, so waiting the delay out always works.
            Some(first) if now.duration_since(first) <= GREY_WINDOW => Grey::Wait,
            _ => {
                if g.pending.len() >= GREY_MAX {
                    // Oldest first: the entries least likely to ever retry.
                    if let Some(old) = g
                        .pending
                        .iter()
                        .min_by_key(|(_, t)| **t)
                        .map(|(k, _)| k.clone())
                    {
                        g.pending.remove(&old);
                    }
                }
                g.pending.insert(key, now);
                Grey::Wait
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_first_sender_waits_then_passes_and_its_network_is_remembered() {
        let g = Gate::new(vec![]);
        let t0 = Instant::now();
        let (a, b) = (ip("192.0.2.10"), ip("192.0.2.200")); // same /24
        assert_eq!(g.grey(a, "x@y.org", "bob@z.org", t0), Grey::Wait);
        assert_eq!(
            g.grey(a, "x@y.org", "bob@z.org", t0 + Duration::from_secs(60)),
            Grey::Wait
        ); // too early
        // a retry from another host of the same farm after the delay passes
        assert_eq!(
            g.grey(b, "X@y.org", "bob@z.org", t0 + Duration::from_secs(301)),
            Grey::Pass
        );
        // the network is known now: another sender and recipient pass at once
        assert_eq!(
            g.grey(a, "other@y.org", "amy@z.org", t0 + Duration::from_secs(302)),
            Grey::Pass
        );
        // another network starts over
        assert_eq!(
            g.grey(
                ip("198.51.100.1"),
                "x@y.org",
                "bob@z.org",
                t0 + Duration::from_secs(303)
            ),
            Grey::Wait
        );
        // a retry after a day is a new first attempt
        let late = t0 + Duration::from_secs(303 + 25 * 3600);
        assert_eq!(
            g.grey(ip("198.51.100.1"), "x@y.org", "bob@z.org", late),
            Grey::Wait
        );
    }

    #[test]
    fn the_allow_list_skips_every_check() {
        let g = Gate::new(parse_allow("203.0.113.0/24, 2001:db8::1").unwrap());
        let t = Instant::now();
        assert!(g.allowed(ip("203.0.113.77")) && g.allowed(ip("2001:db8::1")));
        assert!(!g.allowed(ip("203.0.114.1")) && !g.allowed(ip("2001:db8::2")));
        assert_eq!(g.grey(ip("203.0.113.5"), "a@b.c", "d@e.f", t), Grey::Pass);
        for _ in 0..100 {
            assert!(!g.strike(ip("203.0.113.5"), t));
            assert!(g.connect(ip("203.0.113.5"), t).is_ok());
        }
        assert!(parse_allow("not-an-ip").is_err() && parse_allow("10.0.0.0/33").is_err());
    }

    #[test]
    fn guessing_recipients_bans_the_address_for_a_day() {
        let g = Gate::new(vec![]);
        let (t, a) = (Instant::now(), ip("192.0.2.1"));
        for _ in 0..24 {
            assert!(!g.strike(a, t));
        }
        assert!(g.strike(a, t));
        assert!(g.connect(a, t).unwrap_err().starts_with("421"));
        assert!(g.connect(ip("192.0.2.2"), t).is_ok());
        assert!(g.connect(a, t + Duration::from_secs(24 * 3600 + 1)).is_ok());
    }

    #[test]
    fn too_many_connections_a_minute_are_refused_and_the_window_slides() {
        let g = Gate::new(vec![]);
        let (t, a) = (Instant::now(), ip("192.0.2.1"));
        for _ in 0..30 {
            assert!(g.connect(a, t).is_ok());
        }
        assert!(g.connect(a, t).unwrap_err().contains("slow down"));
        assert!(g.connect(a, t + Duration::from_secs(61)).is_ok());
    }

    #[test]
    fn the_pending_table_is_bounded_and_drops_the_oldest() {
        let g = Gate::new(vec![]);
        let t = Instant::now();
        for i in 0..GREY_MAX + 5 {
            let a = ip(&format!("10.{}.{}.1", i / 256 % 256, i % 256));
            let _ = g.grey(
                a,
                &format!("s{i}@x.org"),
                "r@y.org",
                t + Duration::from_millis(i as u64),
            );
        }
        assert!(g.grey.lock().unwrap().pending.len() <= GREY_MAX);
    }
}
