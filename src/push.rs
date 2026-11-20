//! Push to a relay (RFC 8620 §7.2): JMAP PushSubscription objects, and the worker that POSTs a StateChange to each verified HTTPS endpoint.
//! The endpoint is chosen by the client, so every address is checked and the connection is pinned to what was checked (SSRF).
use crate::{
    jmap_events::states,
    jmap_mail::{M, MErr, id, parse_id, parse_rfc3339, rfc3339},
    store::{Store, hash, now, random_hex},
};
use futures_util::StreamExt;
use reqwest::Url;
use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::broadcast::error::RecvError;

const MAX_SUBSCRIPTIONS: i64 = 20;
/// A subscription lives this long unless the client renews it (it may ask for less, never more).
const MAX_EXPIRY: i64 = 30 * 86400;
/// Consecutive failed pushes after which a subscription is dropped.
const MAX_FAILURES: i64 = 5;
const MAX_VERIFY_ATTEMPTS: i64 = 5;
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Resolving, connecting and sending together may not take longer than this.
const JOB_TIMEOUT: Duration = Duration::from_secs(20);
/// Pushes in flight at once: a slow endpoint holds one slot, not the whole queue.
const MAX_CONCURRENT: usize = 16;
const MAX_URL: usize = 2048;
/// The relay is a public HTTPS service; anything else on an odd port is more likely an internal service than a relay.
const PORTS: [u16; 2] = [443, 8443];
/// Names that are never public hosts.
const LOCAL_SUFFIXES: [&str; 11] = [
    "local",
    "localhost",
    "localdomain",
    "lan",
    "internal",
    "intranet",
    "corp",
    "home",
    "private",
    "home.arpa",
    "in-addr.arpa",
];

// ---- the address check ----

/// Is this a globally routable address? Everything private, loopback, link-local, shared, reserved or multicast is not.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => public_v4(a),
        IpAddr::V6(a) => public_v6(a),
    }
}

fn public_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_broadcast() || a.is_unspecified() || a.is_multicast() || a.is_documentation()
        || o[0] == 0 // "this network"
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 shared address space
        || o[0] >= 240 // reserved
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 protocol assignments
        || (o[0] == 198 && (o[1] & 0xfe) == 18)) // 198.18.0.0/15 benchmarking
}

fn public_v6(a: Ipv6Addr) -> bool {
    // An IPv4 address wearing an IPv6 coat is judged as the IPv4 address.
    if let Some(v4) = a.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let s = a.segments();
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return public_v4(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        )); // NAT64
    }
    if s[0] == 0x2002 {
        return public_v4(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        )); // 6to4
    }
    !(a.is_loopback() || a.is_unspecified() || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || s[0] == 0 // ::/8, includes IPv4-compatible addresses
        || (s[0] == 0x0100 && s[1] == 0)) // 100::/64 discard
}

/// Check a subscription URL without touching the network. `allow_local` is for tests only.
pub fn check_url(raw: &str, allow_local: bool) -> Result<Url, String> {
    if raw.len() > MAX_URL {
        return Err("the URL is too long".into());
    }
    let u = Url::parse(raw).map_err(|_| "not a valid URL".to_string())?;
    if u.scheme() != "https" && !(allow_local && u.scheme() == "http") {
        return Err("the URL must be https".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("the URL must not carry a user name or password".into());
    }
    if u.fragment().is_some() {
        return Err("the URL must not have a fragment".into());
    }
    if let Some(p) = u.port() {
        if !allow_local && !PORTS.contains(&p) {
            return Err("only ports 443 and 8443 are allowed".into());
        }
    }
    let host = u.host_str().ok_or("the URL has no host")?;
    // The parser has already turned 0x7f.1, 2130706433 and the like into dotted decimal, so an address is an address here.
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => {
            if !allow_local && !is_public(ip) {
                return Err("the address is not public".into());
            }
        }
        Err(_) if !allow_local => {
            let d = host.trim_end_matches('.').to_ascii_lowercase();
            // A public name has a registrable suffix: a single label ("relay") or a LAN suffix is a local name.
            if !d.contains('.')
                || LOCAL_SUFFIXES
                    .iter()
                    .any(|s| d == *s || d.ends_with(&format!(".{s}")))
            {
                return Err("the host is not a public name".into());
            }
        }
        Err(_) => {}
    }
    Ok(u)
}

// ---- the sender ----

pub enum Outcome {
    Ok,
    /// 404 or 410: the endpoint says the subscription no longer exists.
    Gone,
    Failed(String),
}

#[derive(Clone, Default)]
pub struct Pusher {
    allow_local: bool,
}

impl Pusher {
    pub fn new() -> Pusher {
        Pusher::default()
    }

    #[cfg(test)]
    fn local() -> Pusher {
        Pusher { allow_local: true }
    }

    /// POST `body` as JSON. The name is resolved here, every address must be public, and the connection goes to the address that was
    /// checked (so a name that changes its answer between check and connect cannot reach an internal host). No redirects, no proxy.
    pub async fn post(&self, url: &str, body: String) -> Outcome {
        let u = match check_url(url, self.allow_local) {
            Ok(u) => u,
            Err(e) => return Outcome::Failed(e),
        };
        let (host, port) = (
            u.host_str()
                .unwrap_or("")
                .trim_matches(|c| c == '[' || c == ']')
                .to_string(),
            u.port_or_known_default().unwrap_or(443),
        );
        // The lookup has its own limit: a resolver can take far longer than the request itself.
        let addrs: Vec<SocketAddr> =
            match tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host.as_str(), port)))
                .await
            {
                Ok(Ok(a)) => a.collect(),
                Ok(Err(e)) => return Outcome::Failed(format!("cannot resolve {host}: {e}")),
                Err(_) => return Outcome::Failed(format!("resolving {host} timed out")),
            };
        if addrs.is_empty() || (!self.allow_local && addrs.iter().any(|a| !is_public(a.ip()))) {
            return Outcome::Failed("the host resolves to a non-public address".into());
        }
        let client = match reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(SEND_TIMEOUT)
            .no_proxy()
            .resolve(&host, addrs[0])
            .build()
        {
            Ok(c) => c,
            Err(e) => return Outcome::Failed(e.to_string()),
        };
        match client
            .post(u)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => Outcome::Ok,
            Ok(r)
                if r.status() == reqwest::StatusCode::NOT_FOUND
                    || r.status() == reqwest::StatusCode::GONE =>
            {
                Outcome::Gone
            }
            Ok(r) => Outcome::Failed(format!("the endpoint answered {}", r.status())),
            // reqwest puts the URL in its error text, and the URL carries the relay's push key: it must never reach a log.
            Err(e) => Outcome::Failed(e.without_url().to_string()),
        }
    }
}

// ---- JMAP PushSubscription ----

/// The account's current states as JSON: the baseline a subscription is compared against.
fn snapshot(s: &Store, acct: u32) -> String {
    serde_json::to_string(&states(s, acct)).unwrap_or_else(|_| "{}".into())
}

const PROPS: [&str; 5] = [
    "id",
    "deviceClientId",
    "verificationCode",
    "expires",
    "types",
];

struct Sub {
    id: u64,
    device: String,
    expires: i64,
    types: Option<Vec<String>>,
}

fn load(s: &Store, acct: u32) -> crate::store::Result<Vec<Sub>> {
    s.read(|c| {
        let mut st = c.prepare("SELECT id, device_client_id, expires_at, types FROM push_subscriptions WHERE account_id=? ORDER BY id")?;
        let r = st.query_map([acct], |r| {
            let types: Option<String> = r.get(3)?;
            Ok(Sub { id: r.get::<_, i64>(0)? as u64, device: r.get(1)?, expires: r.get(2)?, types: types.and_then(|t| serde_json::from_str(&t).ok()) })
        })?;
        Ok(r.collect::<std::result::Result<_, _>>()?)
    })
}

fn state(subs: &[Sub]) -> String {
    let parts: Vec<String> = subs
        .iter()
        .map(|s| format!("{}:{}:{:?}", s.id, s.expires, s.types))
        .collect();
    hash(&parts.iter().map(String::as_str).collect::<Vec<_>>())[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn json_of(s: &Sub) -> Value {
    // The URL, the keys and the verification code are never read back: they would let a stolen token redirect or replay pushes.
    json!({"id": id('p', s.id), "deviceClientId": s.device, "verificationCode": null, "expires": rfc3339(s.expires), "types": s.types})
}

/// PushSubscription methods belong to the signed-in user, not to an account, so they take no accountId.
pub fn sub_get(s: &Store, acct: u32, args: &Value) -> M {
    let subs = load(s, acct)?;
    let keep: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let pick = |mut v: Value| {
        if let (Some(k), Some(o)) = (&keep, v.as_object_mut()) {
            o.retain(|name, _| name == "id" || k.contains(&name.as_str()));
        }
        v
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    match args["ids"].as_array() {
        None => list = subs.iter().map(|x| pick(json_of(x))).collect(),
        Some(ids) => {
            for raw in ids.iter().filter_map(Value::as_str) {
                match parse_id('p', raw).and_then(|n| subs.iter().find(|x| x.id == n)) {
                    Some(x) => list.push(pick(json_of(x))),
                    None => not_found.push(raw.to_string()),
                }
            }
        }
    }
    Ok(json!({"state": state(&subs), "list": list, "notFound": not_found}))
}

fn invalid(prop: &str, why: &str) -> Value {
    json!({"type": "invalidProperties", "properties": [prop], "description": why})
}

fn parse_types(v: &Value) -> Result<Option<String>, Value> {
    match v {
        Value::Null => Ok(None),
        Value::Array(a)
            if a.len() <= 20
                && a.iter()
                    .all(|t| t.as_str().is_some_and(|t| !t.is_empty() && t.len() <= 64)) =>
        {
            Ok(Some(v.to_string()))
        }
        _ => Err(invalid(
            "types",
            "types must be null or a list of type names",
        )),
    }
}

fn expiry(v: &Value) -> Result<i64, Value> {
    let max = now() + MAX_EXPIRY;
    match v {
        Value::Null => Ok(max),
        Value::String(t) => parse_rfc3339(t)
            .map(|e| e.min(max))
            .filter(|e| *e > now())
            .ok_or_else(|| invalid("expires", "expires must be a future UTC date")),
        _ => Err(invalid("expires", "expires must be a UTC date")),
    }
}

pub fn sub_set(s: &Store, acct: u32, args: &Value) -> M {
    let old = state(&load(s, acct)?);
    if args["ifInState"].as_str().is_some_and(|i| i != old) {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let (mut created, mut not_created, mut updated, mut not_updated) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    for (cid, o) in args["create"].as_object().into_iter().flatten() {
        let res = (|| -> Result<(String, String, i64, Option<String>), Value> {
            let device = o["deviceClientId"]
                .as_str()
                .filter(|d| !d.is_empty() && d.len() <= 255)
                .ok_or_else(|| {
                    invalid(
                        "deviceClientId",
                        "a device id of 1 to 255 characters is required",
                    )
                })?;
            let url = o["url"]
                .as_str()
                .ok_or_else(|| invalid("url", "a URL is required"))?;
            check_url(url, false).map_err(|e| invalid("url", &e))?;
            // ponytail: payload encryption (RFC 8291) is not implemented, so subscriptions that ask for it are refused rather than sent in the clear.
            if !o["keys"].is_null() {
                return Err(invalid(
                    "keys",
                    "encrypted push is not supported; the endpoint receives plain JSON over HTTPS",
                ));
            }
            Ok((
                device.to_string(),
                url.to_string(),
                expiry(&o["expires"])?,
                parse_types(&o["types"])?,
            ))
        })();
        let count: i64 = s.read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM push_subscriptions WHERE account_id=?",
                [acct],
                |r| r.get(0),
            )?)
        })?;
        match res {
            Err(e) => {
                not_created.insert(cid.clone(), e);
            }
            Ok(_) if count >= MAX_SUBSCRIPTIONS => {
                not_created.insert(
                    cid.clone(),
                    json!({"type": "overQuota", "description": "too many push subscriptions"}),
                );
            }
            Ok((device, url, expires, types)) => {
                let code = random_hex(16)?;
                // Start from today's states, so only what changes from now on is pushed.
                let base = snapshot(s, acct);
                let n: i64 = s.read(|c| {
                    c.execute(
                        "INSERT INTO push_subscriptions (account_id, device_client_id, url, verification_code, expires_at, types, last_states) VALUES (?,?,?,?,?,?,?)",
                        params![acct, device, url, code, expires, types, base],
                    )?;
                    Ok(c.last_insert_rowid())
                })?;
                created.insert(
                    cid.clone(),
                    json!({"id": id('p', n as u64), "expires": rfc3339(expires)}),
                );
            }
        }
    }
    for (raw, patch) in args["update"].as_object().into_iter().flatten() {
        let Some(n) = parse_id('p', raw) else {
            not_updated.insert(raw.clone(), json!({"type": "notFound"}));
            continue;
        };
        let row: Option<(String, bool)> = s.read(|c| Ok(c.query_row("SELECT verification_code, verified FROM push_subscriptions WHERE account_id=? AND id=?", params![acct, n as i64], |r| Ok((r.get(0)?, r.get(1)?))).optional()?))?;
        let Some((code, verified)) = row else {
            not_updated.insert(raw.clone(), json!({"type": "notFound"}));
            continue;
        };
        let mut err = None;
        let (mut new_expiry, mut new_types, mut verify) = (None, None, false);
        for (k, v) in patch.as_object().into_iter().flatten() {
            match k.as_str() {
                "expires" => match expiry(v) {
                    Ok(e) => new_expiry = Some(e),
                    Err(e) => err = Some(e),
                },
                "types" => match parse_types(v) {
                    Ok(t) => new_types = Some(t),
                    Err(e) => err = Some(e),
                },
                "verificationCode" => match v.as_str() {
                    // The code reached the endpoint only if the client can say it; compared without leaking where it differs.
                    Some(given)
                        if given.len() == code.len()
                            && given
                                .bytes()
                                .zip(code.bytes())
                                .fold(0, |a, (x, y)| a | (x ^ y))
                                == 0 =>
                    {
                        verify = true
                    }
                    _ => err = Some(invalid("verificationCode", "wrong verification code")),
                },
                other => err = Some(invalid(other, "cannot be changed")),
            }
        }
        if let Some(e) = err {
            not_updated.insert(raw.clone(), e);
            continue;
        }
        let base = snapshot(s, acct);
        s.read(|c| {
            if let Some(e) = new_expiry {
                c.execute(
                    "UPDATE push_subscriptions SET expires_at=? WHERE id=?",
                    params![e, n as i64],
                )?;
            }
            if let Some(t) = &new_types {
                // New types start from today's states, not from whenever the old baseline was taken.
                c.execute(
                    "UPDATE push_subscriptions SET types=?, last_states=? WHERE id=?",
                    params![t, base, n as i64],
                )?;
            }
            if verify && !verified {
                c.execute(
                    "UPDATE push_subscriptions SET verified=1, last_states=? WHERE id=?",
                    params![base, n as i64],
                )?;
            }
            Ok(())
        })?;
        updated.insert(raw.clone(), Value::Null);
    }
    for raw in args["destroy"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let gone = parse_id('p', raw)
            .map(|n| {
                s.read(|c| {
                    Ok(c.execute(
                        "DELETE FROM push_subscriptions WHERE account_id=? AND id=?",
                        params![acct, n as i64],
                    )?)
                })
            })
            .transpose()?
            .unwrap_or(0);
        if gone > 0 {
            destroyed.push(raw.to_string());
        } else {
            not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
        }
    }
    if !created.is_empty() {
        s.wake_push(); // the verification code goes out now, not at the next tick
    }
    let nul = |m: Map<String, Value>| {
        if m.is_empty() {
            Value::Null
        } else {
            Value::Object(m)
        }
    };
    Ok(
        json!({"oldState": old, "newState": state(&load(s, acct)?), "created": nul(created), "updated": nul(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}

// ---- the worker ----

enum Job {
    Verify {
        id: i64,
        url: String,
        body: String,
    },
    Notify {
        id: i64,
        url: String,
        body: String,
        new_states: String,
    },
}

/// What is due now: verification codes not yet delivered, and state changes for verified subscriptions of `acct`.
fn plan(s: &Store, acct: Option<u32>) -> crate::store::Result<Vec<Job>> {
    let n = now();
    let mut jobs = vec![];
    s.read(|c| Ok(c.execute("DELETE FROM push_subscriptions WHERE expires_at<=?", [n])?))?;
    type Row = (i64, u32, String, String);
    let pending: Vec<Row> = s.read(|c| {
        let mut st = c.prepare("SELECT id, account_id, url, verification_code FROM push_subscriptions p WHERE verified=0 AND verify_sent=0 AND verify_attempts<? AND EXISTS (SELECT 1 FROM accounts a WHERE a.id=p.account_id AND a.enabled=1)")?;
        Ok(st.query_map([MAX_VERIFY_ATTEMPTS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<std::result::Result<_, _>>()?)
    })?;
    for (sid, _, url, code) in pending {
        let body = json!({"@type": "PushVerification", "pushSubscriptionId": id('p', sid as u64), "verificationCode": code}).to_string();
        jobs.push(Job::Verify { id: sid, url, body });
    }
    let Some(acct) = acct.filter(|a| *a != 0) else {
        return Ok(jobs);
    };
    let subs: Vec<(i64, String, Option<String>, String)> = s.read(|c| {
        let mut st = c.prepare("SELECT id, url, types, last_states FROM push_subscriptions p WHERE account_id=? AND verified=1 AND EXISTS (SELECT 1 FROM accounts a WHERE a.id=p.account_id AND a.enabled=1)")?;
        Ok(st.query_map([acct], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<std::result::Result<_, _>>()?)
    })?;
    if subs.is_empty() {
        return Ok(jobs);
    }
    let cur = states(s, acct);
    for (sid, url, types, last) in subs {
        let last: HashMap<String, String> = serde_json::from_str(&last).unwrap_or_default();
        let wanted: Option<Vec<String>> = types.and_then(|t| serde_json::from_str(&t).ok());
        let mut changed = Map::new();
        for (name, st) in &cur {
            if wanted
                .as_ref()
                .is_some_and(|w| !w.iter().any(|x| x == name))
                || last.get(*name) == Some(st)
            {
                continue;
            }
            changed.insert(name.to_string(), Value::String(st.clone()));
        }
        if !changed.is_empty() {
            let body = json!({"@type": "StateChange", "changed": {crate::jmap::account_id(acct): changed}}).to_string();
            jobs.push(Job::Notify {
                id: sid,
                url,
                body,
                new_states: serde_json::to_string(&cur)?,
            });
        }
    }
    Ok(jobs)
}

fn record(s: &Store, job: &Job, out: &Outcome) -> crate::store::Result<()> {
    s.read(|c| {
        match (job, out) {
            (Job::Verify { id, .. }, Outcome::Ok) => c.execute(
                "UPDATE push_subscriptions SET verify_sent=1 WHERE id=?",
                [id],
            )?,
            (Job::Verify { id, .. }, Outcome::Gone) => {
                c.execute("DELETE FROM push_subscriptions WHERE id=?", [id])?
            }
            (Job::Verify { id, .. }, Outcome::Failed(_)) => c.execute(
                "UPDATE push_subscriptions SET verify_attempts=verify_attempts+1 WHERE id=?",
                [id],
            )?,
            (Job::Notify { id, new_states, .. }, Outcome::Ok) => c.execute(
                "UPDATE push_subscriptions SET last_states=?, failures=0 WHERE id=?",
                params![new_states, id],
            )?,
            (Job::Notify { id, .. }, Outcome::Gone) => {
                c.execute("DELETE FROM push_subscriptions WHERE id=?", [id])?
            }
            // The old baseline stays, so the next change still reports everything missed; too many failures in a row drop the subscription.
            (Job::Notify { id, .. }, Outcome::Failed(_)) => {
                c.execute(
                    "UPDATE push_subscriptions SET failures=failures+1 WHERE id=?",
                    [id],
                )?;
                c.execute(
                    "DELETE FROM push_subscriptions WHERE id=? AND failures>=?",
                    params![id, MAX_FAILURES],
                )?
            }
        };
        Ok(())
    })
}

/// One round of work for `acct` (None: just verification codes and housekeeping). Returns how many pushes were attempted.
pub async fn run_once(store: &Arc<Store>, pusher: &Pusher, acct: Option<u32>) -> usize {
    let st = store.clone();
    let jobs = match tokio::task::spawn_blocking(move || plan(&st, acct)).await {
        Ok(Ok(j)) => j,
        Ok(Err(e)) => {
            tracing::warn!("push plan: {e}");
            return 0;
        }
        Err(_) => return 0,
    };
    let n = jobs.len();
    // Concurrent, each under its own time limit: one slow or dead endpoint must not delay anyone else's notifications.
    // Verification codes and state changes share the pool, but each holds only one slot.
    futures_util::stream::iter(jobs.into_iter().map(|job| {
        let (store, pusher) = (store.clone(), pusher.clone());
        async move {
            let (sub, url, body) = match &job {
                Job::Verify { id, url, body } | Job::Notify { id, url, body, .. } => {
                    (*id, url.clone(), body.clone())
                }
            };
            let out = match tokio::time::timeout(JOB_TIMEOUT, pusher.post(&url, body)).await {
                Ok(o) => o,
                Err(_) => Outcome::Failed("timed out".into()),
            };
            if let Outcome::Failed(e) = &out {
                tracing::warn!("push to subscription {sub}: {e}"); // the id, never the URL: it carries the relay's key
            }
            if let Err(e) = tokio::task::spawn_blocking(move || record(&store, &job, &out))
                .await
                .unwrap_or_else(|e| Err(e.to_string().into()))
            {
                tracing::error!("push record: {e}");
            }
        }
    }))
    .buffer_unordered(MAX_CONCURRENT)
    .collect::<Vec<()>>()
    .await;
    n
}

/// Runs for the life of the server: every committed change of an account, a wake-up, and a minute tick for retries and expiry.
pub async fn run(store: Arc<Store>, pusher: Pusher) {
    let mut rx = store.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        let acct = tokio::select! {
            got = rx.recv() => match got {
                Ok(a) => Some(a),
                Err(RecvError::Lagged(_)) => None, // missed some: the minute tick plus the next change catch up
                Err(RecvError::Closed) => return,
            },
            _ = tick.tick() => None,
        };
        run_once(&store, &pusher, acct).await;
    }
}

#[cfg(test)]
mod tests_support {
    pub use super::tests::{add, deliver, pushed, relay, store};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail;
    use axum::{
        Router,
        extract::{Path, RawQuery, State},
        http::StatusCode,
        routing::post,
    };
    use std::sync::Mutex;

    #[test]
    fn only_public_addresses_pass() {
        for ok in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(is_public(ok.parse().unwrap()), "{ok} should be public");
        }
        for bad in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "198.19.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "2002:7f00:1::1",
            "2002:c0a8:101::1",
            "::127.0.0.1",
        ] {
            assert!(!is_public(bad.parse().unwrap()), "{bad} must not be public");
        }
        // addresses just outside the private ranges are public
        for ok in [
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "198.17.255.255",
            "198.20.0.1",
        ] {
            assert!(is_public(ok.parse().unwrap()), "{ok} should be public");
        }
    }

    #[test]
    fn subscription_urls_must_be_public_https_names() {
        for ok in [
            "https://notifications.relay.example.com/api/push/jmap/abc?k=xyz",
            "https://relay.example.com:8443/x",
            "https://1.1.1.1/x",
            "https://RELAY.Example.COM./x",
        ] {
            assert!(
                check_url(ok, false).is_ok(),
                "{ok}: {:?}",
                check_url(ok, false).err()
            );
        }
        for bad in [
            "http://relay.example.com/x",
            "ftp://relay.example.com/x",
            "https://user:pw@relay.example.com/x",
            "https://user@relay.example.com/x",
            "https://relay.example.com/x#frag",
            "https://relay.example.com:22/x",
            "https://relay.example.com:80/x",
            "https://relay.example.com:6379/x",
            "https://localhost/x",
            "https://localhost:8443/x",
            "https://relay/x",
            "https://nas.local/x",
            "https://mail.internal/x",
            "https://router.lan/x",
            "https://x.home.arpa/x",
            "https://a.localhost/x",
            "https://corp/x",
            "https://127.0.0.1/x",
            "https://10.0.0.5/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://[::ffff:127.0.0.1]/x",
            "https://[fd00::1]/x",
            "https://100.64.0.1/x",
            // numeric disguises of 127.0.0.1 and 169.254.169.254
            "https://2130706433/x",
            "https://0x7f.1/x",
            "https://0177.0.0.1/x",
            "https://127.1/x",
            "https://2852039166/x",
            "not a url",
            "",
            "https://",
            "https:///x",
        ] {
            assert!(check_url(bad, false).is_err(), "{bad} must be refused");
        }
        assert!(
            check_url(
                &format!("https://relay.example.com/{}", "a".repeat(2100)),
                false
            )
            .is_err()
        );
    }

    pub fn store() -> (tempfile::TempDir, Arc<Store>) {
        let d = tempfile::tempdir().unwrap();
        let s = Arc::new(Store::open(d.path()).unwrap());
        (d, s)
    }

    #[test]
    fn subscriptions_are_validated_private_to_their_owner_and_never_leak_the_endpoint() {
        let (_d, s) = store();
        let (a, b) = (
            s.create_account("bob@example.com").unwrap(),
            s.create_account("eve@example.com").unwrap(),
        );
        let set = |acct: u32, v: Value| sub_set(&s, acct, &v).ok().unwrap();
        let url = "https://relay.example.com/api/push/jmap/dev1?k=secret";

        let r = set(
            a,
            json!({"create": {
            "ok": {"deviceClientId": "dev1", "url": url, "types": ["Email", "EmailDelivery"]},
            "nodev": {"url": url}, "nourl": {"deviceClientId": "d"},
            "http": {"deviceClientId": "d", "url": "http://relay.example.com/x"}, "local": {"deviceClientId": "d", "url": "https://127.0.0.1/x"},
            "keys": {"deviceClientId": "d", "url": url, "keys": {"p256dh": "AAAA", "auth": "BBBB"}},
            "types": {"deviceClientId": "d", "url": url, "types": "Email"}, "past": {"deviceClientId": "d", "url": url, "expires": "2001-01-01T00:00:00Z"}}}),
        );
        let sid = r["created"]["ok"]["id"].as_str().unwrap().to_string();
        for (k, p) in [
            ("nodev", "deviceClientId"),
            ("nourl", "url"),
            ("http", "url"),
            ("local", "url"),
            ("keys", "keys"),
            ("types", "types"),
            ("past", "expires"),
        ] {
            assert_eq!(
                r["notCreated"][k]["properties"],
                json!([p]),
                "{k}: {}",
                r["notCreated"][k]
            );
        }
        // the lifetime is capped at 30 days even when more is asked for
        let far = set(
            a,
            json!({"create": {"x": {"deviceClientId": "d2", "url": url, "expires": "2999-01-01T00:00:00Z"}}}),
        );
        let e = parse_rfc3339(far["created"]["x"]["expires"].as_str().unwrap()).unwrap();
        assert!(e <= now() + MAX_EXPIRY && e > now() + MAX_EXPIRY - 100);

        // reading back never shows the URL, keys or code; another user sees and can change nothing
        let g = sub_get(&s, a, &json!({"ids": null})).ok().unwrap();
        let text = g.to_string();
        assert!(
            !text.contains("relay.example.com")
                && !text.contains("secret")
                && !text.contains("p256dh"),
            "{text}"
        );
        assert_eq!(g["list"].as_array().unwrap().len(), 2);
        assert_eq!(
            g["list"][0],
            json!({"id": sid, "deviceClientId": "dev1", "verificationCode": null, "expires": g["list"][0]["expires"], "types": ["Email", "EmailDelivery"]})
        );
        assert_eq!(
            sub_get(&s, b, &json!({"ids": [sid]})).ok().unwrap()["notFound"],
            json!([sid])
        );
        let r = set(
            b,
            json!({"update": {sid.clone(): {"types": ["Email"]}}, "destroy": [sid.clone()]}),
        );
        assert_eq!(
            (
                r["notUpdated"][&sid]["type"].clone(),
                r["notDestroyed"][&sid]["type"].clone()
            ),
            (json!("notFound"), json!("notFound"))
        );
        // the URL and device cannot be changed, a wrong code is refused, and the right one is checked without revealing it
        let r = set(
            a,
            json!({"update": {sid.clone(): {"url": "https://other.example.com/x", "deviceClientId": "z", "verificationCode": "nope"}}}),
        );
        assert_eq!(r["notUpdated"][&sid]["type"], "invalidProperties");
        let code: String = s.read(|c| Ok(c.query_row("SELECT verification_code FROM push_subscriptions WHERE account_id=? AND device_client_id='dev1'", [a], |r| r.get(0))?)).unwrap();
        let r = set(
            a,
            json!({"update": {sid.clone(): {"verificationCode": code}}}),
        );
        assert_eq!(r["updated"][&sid], Value::Null);
        let verified: bool = s.read(|c| Ok(c.query_row("SELECT verified FROM push_subscriptions WHERE account_id=? AND device_client_id='dev1'", [a], |r| r.get(0))?)).unwrap();
        assert!(verified);
        // creating wakes the worker; the limit is per account
        let mut rx = s.subscribe();
        set(
            b,
            json!({"create": {"w": {"deviceClientId": "w", "url": url}}}),
        );
        assert_eq!(rx.try_recv().ok(), Some(0));
        let many: Map<String, Value> = (0..25)
            .map(|i| {
                (
                    format!("c{i}"),
                    json!({"deviceClientId": format!("m{i}"), "url": url}),
                )
            })
            .collect();
        let r = set(a, json!({"create": many}));
        assert_eq!(
            r["notCreated"].as_object().unwrap().len(),
            25 - (MAX_SUBSCRIPTIONS as usize - 2)
        );
        assert_eq!(
            r["notCreated"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()["type"],
            "overQuota"
        );
        // destroy
        assert_eq!(
            set(a, json!({"destroy": [sid.clone()]}))["destroyed"],
            json!([sid])
        );
    }

    pub type Log = Arc<Mutex<Vec<(String, String)>>>;

    /// A stand-in for the relay: records what it is sent; /gone answers 410 and /boom 500.
    pub async fn relay() -> (u16, Log) {
        let log: Log = Default::default();
        async fn ok(
            State(l): State<Log>,
            Path(p): Path<String>,
            RawQuery(q): RawQuery,
            body: String,
        ) -> StatusCode {
            l.lock()
                .unwrap()
                .push((format!("/{p}?{}", q.unwrap_or_default()), body));
            StatusCode::OK
        }
        async fn gone() -> StatusCode {
            StatusCode::GONE
        }
        async fn boom() -> StatusCode {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        async fn slow() -> StatusCode {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            StatusCode::OK
        }
        let app = Router::new()
            .route("/push/{id}", post(ok))
            .route("/gone", post(gone))
            .route("/boom", post(boom))
            .route("/slow", post(slow))
            .with_state(log.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (port, log)
    }

    pub fn add(
        s: &Store,
        acct: u32,
        url: &str,
        code: &str,
        verified: bool,
        types: Option<&str>,
    ) -> i64 {
        let base = snapshot(s, acct);
        s.read(|c| {
            c.execute(
                "INSERT INTO push_subscriptions (account_id, device_client_id, url, verification_code, verified, expires_at, types, last_states) VALUES (?,?,?,?,?,?,?,?)",
                params![acct, "dev", url, code, verified, now() + 3600, types, base],
            )?;
            Ok(c.last_insert_rowid())
        })
        .unwrap()
    }

    pub fn deliver(s: &Store, acct: u32, role: &str, new_mail: bool) {
        let mb = s.mailbox_by_role(acct, role).unwrap().unwrap().id;
        mail::deliver(
            s,
            mail::Delivery {
                acct,
                raw: b"From: a@x.org\r\nTo: bob@example.com\r\nSubject: hi\r\n\r\nhello\r\n",
                mailbox_ids: vec![mb],
                received_at: 1_762_848_000,
                spam_score: None,
                keywords: vec![],
                new_mail,
                dedupe: None,
            },
        )
        .unwrap();
    }

    pub fn pushed(log: &Log, path: &str) -> Vec<Value> {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(_, b)| serde_json::from_str(b).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn verification_then_state_changes_reach_the_relay_and_spam_does_not_count_as_delivery() {
        let (_d, s) = store();
        let a = s.create_account("bob@example.com").unwrap();
        let (port, log) = relay().await;
        let p = Pusher::local();
        let base = format!("http://127.0.0.1:{port}/push");

        // an unverified subscription gets the verification code, once, and no state changes until it is confirmed
        let all = add(&s, a, &format!("{base}/all?k=secret"), "c0de", false, None);
        assert_eq!(run_once(&s, &p, None).await, 1);
        assert_eq!(run_once(&s, &p, None).await, 0); // sent already
        let v = pushed(&log, "/all?k=secret");
        assert_eq!(
            v,
            [
                json!({"@type": "PushVerification", "pushSubscriptionId": id('p', all as u64), "verificationCode": "c0de"})
            ]
        );
        deliver(&s, a, "inbox", true);
        assert_eq!(run_once(&s, &p, Some(a)).await, 0);
        let r = sub_set(
            &s,
            a,
            &json!({"update": {id('p', all as u64): {"verificationCode": "c0de"}}}),
        )
        .ok()
        .unwrap();
        assert_eq!(r["updated"][id('p', all as u64)], Value::Null);
        assert_eq!(run_once(&s, &p, Some(a)).await, 0); // confirming starts from today: the earlier delivery is not replayed

        // a second subscription that only wants EmailDelivery
        let only = add(
            &s,
            a,
            &format!("{base}/only"),
            "x",
            true,
            Some("[\"EmailDelivery\"]"),
        );
        let _ = only;

        // new mail in the inbox: a StateChange with the new states, the pseudo-type included
        deliver(&s, a, "inbox", true);
        assert_eq!(run_once(&s, &p, Some(a)).await, 2);
        let got = pushed(&log, "/all?k=secret").pop().unwrap();
        assert_eq!(got["@type"], "StateChange");
        let changed = &got["changed"][crate::jmap::account_id(a)];
        assert_eq!(changed["EmailDelivery"], "2");
        assert!(
            changed["Email"].is_string()
                && changed["Mailbox"].is_string()
                && changed["Thread"].is_string()
        );
        assert_eq!(
            pushed(&log, "/only")[0]["changed"][crate::jmap::account_id(a)],
            json!({"EmailDelivery": "2"})
        ); // only what it asked for
        assert_eq!(run_once(&s, &p, Some(a)).await, 0); // nothing new, nothing sent

        // spam, quarantine, a draft or sent copy and an import never move EmailDelivery
        let before = log.lock().unwrap().len();
        deliver(&s, a, "junk", true);
        deliver(&s, a, "drafts", true);
        deliver(&s, a, "sent", true);
        deliver(&s, a, "inbox", false); // an import or a user's own action
        assert_eq!(run_once(&s, &p, Some(a)).await, 1); // the "all" subscription hears about the changed mail types...
        let got = pushed(&log, "/all?k=secret").pop().unwrap();
        assert!(
            got["changed"][crate::jmap::account_id(a)]
                .get("EmailDelivery")
                .is_none(),
            "{got}"
        );
        assert_eq!(pushed(&log, "/only").len(), 1); // ...the EmailDelivery-only one hears nothing
        assert_eq!(log.lock().unwrap().len(), before + 1);
        deliver(&s, a, "inbox", true);
        assert_eq!(run_once(&s, &p, Some(a)).await, 2);
        assert_eq!(
            pushed(&log, "/only").pop().unwrap()["changed"][crate::jmap::account_id(a)],
            json!({"EmailDelivery": "3"})
        );

        // other accounts' mail is not ours to hear about
        let b = s.create_account("eve@example.com").unwrap();
        deliver(&s, b, "inbox", true);
        assert_eq!(run_once(&s, &p, Some(b)).await, 0);
    }

    #[tokio::test]
    async fn dead_failing_and_expired_subscriptions_are_cleaned_up_and_nothing_private_is_reached()
    {
        let (_d, s) = store();
        let a = s.create_account("bob@example.com").unwrap();
        let (port, log) = relay().await;
        let (local, base) = (Pusher::local(), format!("http://127.0.0.1:{port}"));
        let count = || {
            s.read(|c| {
                Ok(
                    c.query_row("SELECT COUNT(*) FROM push_subscriptions", [], |r| {
                        r.get::<_, i64>(0)
                    })?,
                )
            })
            .unwrap()
        };

        // 410 Gone removes it at once
        add(&s, a, &format!("{base}/gone"), "x", true, None);
        deliver(&s, a, "inbox", true);
        run_once(&s, &local, Some(a)).await;
        assert_eq!(count(), 0);

        // a failing endpoint keeps its place for four rounds and keeps its baseline, then goes on the fifth
        let boom = add(&s, a, &format!("{base}/boom"), "x", true, None);
        for round in 1..=4 {
            deliver(&s, a, "inbox", true);
            run_once(&s, &local, Some(a)).await;
            let f: i64 = s
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT failures FROM push_subscriptions WHERE id=?",
                        [boom],
                        |r| r.get(0),
                    )?)
                })
                .unwrap();
            assert_eq!(f, round);
        }
        deliver(&s, a, "inbox", true);
        run_once(&s, &local, Some(a)).await;
        assert_eq!(count(), 0);

        // expiry is enforced even if nobody changes anything
        let old = add(&s, a, &format!("{base}/push/old"), "x", true, None);
        s.read(|c| {
            Ok(c.execute(
                "UPDATE push_subscriptions SET expires_at=? WHERE id=?",
                params![now() - 1, old],
            )?)
        })
        .unwrap();
        run_once(&s, &local, None).await;
        assert_eq!(count(), 0);

        // with the real rules, a loopback endpoint is never contacted, whatever the row says
        add(&s, a, &format!("{base}/push/private"), "x", false, None);
        add(&s, a, &format!("{base}/push/private2"), "x", true, None);
        deliver(&s, a, "inbox", true);
        let strict = Pusher::new();
        run_once(&s, &strict, Some(a)).await;
        assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
        // a verification that cannot be sent is retried a few times and then given up on
        for _ in 0..8 {
            run_once(&s, &strict, None).await;
        }
        let tries: i64 = s
            .read(|c| {
                Ok(c.query_row(
                    "SELECT verify_attempts FROM push_subscriptions WHERE verified=0",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(tries, MAX_VERIFY_ATTEMPTS);
    }
}

#[cfg(test)]
mod review_tests {
    use super::tests_support::*;
    use super::*;

    #[tokio::test]
    async fn one_slow_endpoint_does_not_hold_up_the_others() {
        let (_d, s) = store();
        let a = s.create_account("bob@example.com").unwrap();
        let (port, log) = relay().await;
        let p = Pusher::local();
        // five endpoints that each take 1.2 seconds, and one that answers at once
        for _ in 0..5 {
            add(
                &s,
                a,
                &format!("http://127.0.0.1:{port}/slow"),
                "x",
                true,
                None,
            );
        }
        add(
            &s,
            a,
            &format!("http://127.0.0.1:{port}/push/fast"),
            "x",
            true,
            None,
        );
        deliver(&s, a, "inbox", true);
        let t = std::time::Instant::now();
        assert_eq!(run_once(&s, &p, Some(a)).await, 6);
        // one after another this would take 6 seconds; together it takes about as long as the slowest
        assert!(
            t.elapsed() < Duration::from_millis(3500),
            "took {:?}",
            t.elapsed()
        );
        assert_eq!(pushed(&log, "/fast").len(), 1);
    }

    #[tokio::test]
    async fn a_failed_push_never_puts_the_relay_key_in_the_error() {
        // nothing listens on port 1: the connection is refused, and reqwest would normally quote the whole URL
        let out = Pusher::local()
            .post(
                "http://127.0.0.1:1/api/push/jmap/dev?k=supersecretkey",
                "{}".into(),
            )
            .await;
        let Outcome::Failed(msg) = out else {
            panic!("expected a failure")
        };
        assert!(
            !msg.contains("supersecretkey") && !msg.contains("api/push"),
            "{msg}"
        );
    }

    #[test]
    fn revoking_sessions_or_disabling_the_account_ends_push_and_a_disabled_account_is_skipped() {
        let (_d, s) = store();
        let a = s.create_account("bob@example.com").unwrap();
        let b = s.create_account("eve@example.com").unwrap();
        let count = |acct: u32| {
            s.read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM push_subscriptions WHERE account_id=?",
                    [acct],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .unwrap()
        };
        add(&s, a, "https://relay.example.com/x", "c", true, None);
        add(&s, b, "https://relay.example.com/y", "c", true, None);
        s.set_enabled("bob@example.com", false).unwrap();
        assert_eq!((count(a), count(b)), (0, 1)); // only the disabled account's subscriptions go

        // even a row that somehow exists for a disabled account is never planned
        add(&s, a, "https://relay.example.com/z", "c", false, None);
        add(&s, a, "https://relay.example.com/w", "c", true, None);
        deliver(&s, a, "inbox", true);
        assert!(plan(&s, Some(a)).ok().unwrap().is_empty());
        s.set_enabled("bob@example.com", true).unwrap();
        assert_eq!(plan(&s, Some(a)).ok().unwrap().len(), 2); // enabled again: the verification and the state change are due
    }
}
