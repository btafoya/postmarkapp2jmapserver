//! What the mail we receive directly proves about itself: SPF, DKIM and DMARC through `mail-auth`
//! (DESIGN-mail-dns.md section 7). Sender-supplied copies of the headers written here are stripped before this runs.
//!
//! ponytail: no ARC, no reverse-DNS or DNSBL score, no DMARC `pct` sampling; add when real traffic needs them.

use mail_auth::{
    AuthenticatedMessage, DkimResult, DmarcResult, DnsCache, MessageAuthenticator, Mx, Negative,
    Parameters, RecordSet, ResolverCache, SpfResult, TxtRecord, dmarc::Policy,
    spf::verify::SpfParameters,
};
use std::{
    borrow::Borrow,
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
    time::Instant,
};

/// Entries one record-type cache may hold; past it the cache is emptied (it only saves lookups).
const CACHE_MAX: usize = 4096;

pub struct MapCache<K, V>(Mutex<HashMap<K, (V, Instant)>>);

impl<K, V> Default for MapCache<K, V> {
    fn default() -> Self {
        MapCache(Mutex::new(HashMap::new()))
    }
}

impl<K: Hash + Eq, V: Clone> ResolverCache<K, V> for MapCache<K, V> {
    fn get<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (v, until) = m.get(name)?;
        (*until > Instant::now()).then(|| v.clone())
    }

    fn remove<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name)
            .map(|(v, _)| v)
    }

    fn insert(&self, key: K, value: V, valid_until: Instant) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= CACHE_MAX {
            m.clear();
        }
        m.insert(key, (value, valid_until));
    }
}

type Answer<T> = Result<RecordSet<T>, Negative>;

#[derive(Default)]
pub struct Caches {
    txt: MapCache<Box<str>, TxtRecord>,
    mx: MapCache<Box<str>, Answer<Mx>>,
    ipv4: MapCache<Box<str>, Answer<Ipv4Addr>>,
    ipv6: MapCache<Box<str>, Answer<Ipv6Addr>>,
    ptr: MapCache<IpAddr, Answer<Box<str>>>,
}

impl DnsCache for Caches {
    type Txt = MapCache<Box<str>, TxtRecord>;
    type Mx = MapCache<Box<str>, Answer<Mx>>;
    type Ipv4 = MapCache<Box<str>, Answer<Ipv4Addr>>;
    type Ipv6 = MapCache<Box<str>, Answer<Ipv6Addr>>;
    type Ptr = MapCache<IpAddr, Answer<Box<str>>>;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.txt)
    }
    fn mx(&self) -> Option<&Self::Mx> {
        Some(&self.mx)
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(&self.ipv4)
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        Some(&self.ipv6)
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        Some(&self.ptr)
    }
}

/// The resolver and its caches, shared by every session.
pub struct Dns {
    auth: MessageAuthenticator,
    caches: Caches,
}

impl Dns {
    /// The system resolver (`/etc/resolv.conf`).
    pub fn system() -> Result<Dns, String> {
        Ok(Dns {
            auth: MessageAuthenticator::new_system_conf()
                .map_err(|e| format!("DNS resolver: {e}"))?,
            caches: Caches::default(),
        })
    }

    /// Tests: the answers in `caches` are used first; the system resolver only sees names they do not hold.
    #[cfg(test)]
    pub(crate) fn with_caches(caches: Caches) -> Dns {
        Dns {
            auth: MessageAuthenticator::new_system_conf().expect("system resolver"),
            caches,
        }
    }
}

/// What the receiving side decided about one message.
#[derive(Debug, PartialEq)]
pub enum Action {
    Accept,
    /// Refuse with this 5xx reply, after the data (the headers are needed to know).
    Reject(String),
    /// Ask the sender to retry: DNS could not answer for a domain whose policy matters.
    TempFail(String),
}

#[derive(Debug)]
pub struct Verdict {
    pub spf: &'static str,
    pub dkim: &'static str,
    pub dmarc: &'static str,
    /// A valid DKIM signature from the author's own domain (what Postmark calls DKIM_VALID_AU).
    pub authentic: bool,
    /// The author's DMARC policy asks for quarantine and the message failed it.
    pub quarantine: bool,
    pub score: f64,
    pub tests: Vec<&'static str>,
    pub action: Action,
    pub from_domain: String,
    pub spf_domain: String,
}

fn spf_word(r: SpfResult) -> &'static str {
    match r {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

/// `d=` covers the author's domain: the same name or a parent of it (or the reverse), which is relaxed alignment
/// without a public suffix list.
fn aligned(from: &str, d: &str) -> bool {
    let (f, d) = (from.to_lowercase(), d.to_lowercase());
    !f.is_empty() && (f == d || f.ends_with(&format!(".{d}")) || d.ends_with(&format!(".{f}")))
}

/// Check one message. `raw` is the message as received, without the headers we add.
pub async fn evaluate(
    dns: &Dns,
    host: &str,
    ip: IpAddr,
    helo: &str,
    mail_from: &str,
    raw: &[u8],
) -> Verdict {
    let from_domain = mail_parser::MessageParser::default()
        .parse(raw)
        .and_then(|m| {
            m.from()?
                .first()?
                .address()
                .and_then(|a| a.rsplit_once('@').map(|x| x.1.to_lowercase()))
        })
        .unwrap_or_default();
    let spf = dns
        .auth
        .verify_spf(
            Parameters::new(SpfParameters::helo_and_mail_from(ip, helo, host, mail_from))
                .with_cache(&dns.caches),
        )
        .await;
    let spf_domain = match mail_from.rsplit_once('@') {
        Some((_, d)) => d.to_lowercase(),
        None => helo.to_lowercase(),
    };
    let mut v = Verdict {
        spf: spf_word(spf.result()),
        dkim: "none",
        dmarc: "none",
        authentic: false,
        quarantine: false,
        score: 0.0,
        tests: vec![],
        action: Action::Accept,
        from_domain: from_domain.clone(),
        spf_domain: spf_domain.clone(),
    };
    let Some(msg) = AuthenticatedMessage::parse(raw) else {
        return v;
    };
    let dkim = dns
        .auth
        .verify_dkim(Parameters::new(&msg).with_cache(&dns.caches))
        .await;
    let mut any_fail = false;
    for o in &dkim {
        match o.result() {
            DkimResult::Pass => {
                v.dkim = "pass";
                if o.signature().is_some_and(|s| aligned(&from_domain, &s.d)) {
                    v.authentic = true;
                }
            }
            DkimResult::None => {}
            _ => any_fail = true,
        }
    }
    if v.dkim != "pass" && any_fail {
        v.dkim = "fail";
    }
    let dmarc = dns
        .auth
        .verify_dmarc(
            Parameters::new(mail_auth::dmarc::verify::DmarcParameters {
                message: &msg,
                dkim_output: &dkim,
                dkim2_output: None,
                mail_from_domain: &spf_domain,
                spf_output: &spf,
            })
            .with_cache(&dns.caches),
        )
        .await;
    v.dmarc = match dmarc.result() {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    };

    // Tests named like Postmark's, so Sieve scripts and the calendar code read both paths alike.
    v.tests.push(match v.spf {
        "pass" => "SPF_PASS",
        "fail" => "SPF_FAIL",
        "softfail" => "SPF_SOFTFAIL",
        _ => "SPF_NONE",
    });
    if v.dkim == "pass" {
        v.tests.push("DKIM_VALID");
    }
    if v.authentic {
        v.tests.push("DKIM_VALID_AU");
    }
    match v.dmarc {
        "pass" => v.tests.push("DMARC_PASS"),
        "fail" => v.tests.push("DMARC_FAIL"),
        _ => {}
    }

    // Additive, capped. Passing checks never lower a score.
    v.score += match v.spf {
        "fail" => 2.0,
        "softfail" => 1.0,
        "none" | "neutral" => 0.3,
        _ => 0.0,
    };
    if v.dmarc == "fail" && dmarc.policy() == Policy::None {
        v.score += 1.0;
    }
    if v.dkim == "none" && v.spf != "pass" {
        v.score += 0.5;
    }
    v.score = v.score.min(10.0);

    v.action = match (v.dmarc, dmarc.policy()) {
        ("fail", Policy::Reject) => Action::Reject(format!(
            "550 5.7.1 rejected by the DMARC policy of {}",
            dmarc.domain()
        )),
        ("fail", Policy::Quarantine) => {
            v.quarantine = true;
            Action::Accept
        }
        // The published policy cannot be read now: say so rather than guess.
        ("temperror", _) => {
            Action::TempFail("451 4.7.0 cannot check the sender's policy now, try again".into())
        }
        _ => Action::Accept,
    };
    v
}

/// The headers we vouch for, ready to put in front of the message.
pub fn stamp(v: &Verdict, host: &str) -> String {
    let mut s = format!(
        "Authentication-Results: {host}; spf={} smtp.mailfrom={}; dkim={}; dmarc={} header.from={}\r\n",
        v.spf,
        if v.spf_domain.is_empty() {
            "unknown"
        } else {
            &v.spf_domain
        },
        v.dkim,
        v.dmarc,
        if v.from_domain.is_empty() {
            "unknown"
        } else {
            &v.from_domain
        },
    );
    s += &format!("X-Spam-Score: {:.1}\r\n", v.score);
    s += &format!("X-Spam-Tests: {}\r\n", v.tests.join(","));
    s
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use mail_auth::{
        DnsError, Error, dkim::DomainKey, dmarc::DmarcRecord, dns::TxtRecordParser,
        hickory_resolver::proto::op::ResponseCode, spf::SpfRecord,
    };
    use std::time::Duration;

    fn until() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }

    impl Caches {
        pub(crate) fn spf(&self, name: &str, rec: &str) {
            let r: TxtRecord = SpfRecord::parse(rec.as_bytes()).unwrap().into();
            self.txt.insert(format!("{name}.").into(), r, until());
        }
        pub(crate) fn dmarc(&self, name: &str, rec: &str) {
            let r: TxtRecord = DmarcRecord::parse(rec.as_bytes()).unwrap().into();
            self.txt.insert(format!("{name}.").into(), r, until());
        }
        pub(crate) fn dkim_key(&self, name: &str, rec: &str) {
            let r: TxtRecord = DomainKey::parse(rec.as_bytes()).unwrap().into();
            self.txt.insert(format!("{name}.").into(), r, until());
        }
        /// "No such name": what a domain without that record answers.
        pub(crate) fn nx(&self, name: &str) {
            let e = Error::Dns(DnsError::RecordNotFound(ResponseCode::NXDomain));
            self.txt
                .insert(format!("{name}.").into(), TxtRecord::Error(e), until());
        }
    }
}
