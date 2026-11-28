//! Sign-in and mail-flow event log plus the numbers for the admin Stats page (DESIGN-stats.md).
//! Writers are best effort: a logging problem is a warning, never a failed login, delivery or send.
use crate::store::{Result, Store, now};
use rusqlite::{OptionalExtension, params, types::Value};
use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU32, Ordering},
};

const KEEP: i64 = 30 * 86400;
/// A success on a per-request path (JMAP Basic, Exchange, SMTP) is logged at most this often per account and path.
const OK_EVERY: i64 = 3600;

#[derive(Clone, Copy, PartialEq)]
pub enum Via {
    Ui,
    Passkey,
    Oauth,
    Jmap,
    Smtp,
    Exchange,
}

impl Via {
    fn as_str(self) -> &'static str {
        match self {
            Via::Ui => "ui",
            Via::Passkey => "passkey",
            Via::Oauth => "oauth",
            Via::Jmap => "jmap",
            Via::Smtp => "smtp",
            Via::Exchange => "exchange",
        }
    }
    fn per_request(self) -> bool {
        matches!(self, Via::Jmap | Via::Smtp | Via::Exchange)
    }
}

pub enum Outcome {
    Ok(u32),
    Locked,
    Busy,
    /// Wrong credentials; the log works out why (no such name, disabled, no password, wrong password).
    Rejected,
    /// Password right, authentication code wrong.
    BadCode,
}

impl From<&crate::auth::Login> for Outcome {
    fn from(l: &crate::auth::Login) -> Outcome {
        use crate::auth::Login;
        match l {
            Login::Ok(a) => Outcome::Ok(*a),
            Login::Invalid => Outcome::Rejected,
            Login::BadCode => Outcome::BadCode,
            Login::Locked(_) => Outcome::Locked,
            Login::Busy => Outcome::Busy,
        }
    }
}

/// The client address: the peer, or when the peer is the local proxy, the last `X-Forwarded-For` entry (the one our proxy added).
pub fn client_ip(peer: Option<SocketAddr>, xff: Option<&str>) -> Option<IpAddr> {
    let peer = peer?.ip();
    if peer.is_loopback()
        && let Some(last) = xff.and_then(|v| v.rsplit(',').next())
        && let Ok(ip) = last.trim().parse()
    {
        return Some(ip);
    }
    Some(peer)
}

/// Request header that carries the client address inside the app. `stamp` removes any copy the client sent and sets the real one,
/// so handlers that already hold the `HeaderMap` can read it with `ip_of` without a new extractor on every route.
pub const IP_HEADER: &str = "x-p2j-client-ip";

pub async fn stamp(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    req.headers_mut().remove(IP_HEADER);
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let xff = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok());
    if let Some(ip) = client_ip(peer, xff)
        && let Ok(v) = ip.to_string().parse()
    {
        req.headers_mut().insert(IP_HEADER, v);
    }
    next.run(req).await
}

pub fn ip_of(h: &axum::http::HeaderMap) -> Option<IpAddr> {
    h.get(IP_HEADER)?.to_str().ok()?.parse().ok()
}

/// Log a Basic-auth attempt (JMAP, userinfo) from its Authorization header and result. Bearer tokens are not sign-ins.
// ponytail: a superadmin refused Basic shows as wrong_password; add an AuthFail variant if that confuses.
pub fn basic_signin(
    store: &Store,
    via: Via,
    ip: Option<IpAddr>,
    header: Option<&str>,
    res: &std::result::Result<u32, crate::auth::AuthFail>,
) {
    use crate::auth::AuthFail;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    let Some((scheme, cred)) = header.and_then(|h| h.split_once(' ')) else {
        return;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return;
    }
    let name = B64
        .decode(cred.trim())
        .ok()
        .and_then(|r| String::from_utf8(r).ok())
        .and_then(|s| s.split_once(':').map(|(u, _)| u.to_string()));
    let Some(name) = name else { return };
    let out = match res {
        Ok(a) => Outcome::Ok(*a),
        Err(AuthFail::Locked(_)) => Outcome::Locked,
        Err(AuthFail::Busy) => Outcome::Busy,
        Err(AuthFail::No) => Outcome::Rejected,
        Err(_) => return,
    };
    signin(store, via, ip, &name, out);
}

fn clean(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .to_lowercase()
}

static INSERTS: AtomicU32 = AtomicU32::new(0);

/// Every 256th insert drops what is older than 30 days: no timer needed.
fn tick(c: &rusqlite::Connection, t: i64) -> Result<()> {
    if INSERTS.fetch_add(1, Ordering::Relaxed) % 256 == 255 {
        c.execute("DELETE FROM signin_events WHERE at<?", [t - KEEP])?;
        c.execute("DELETE FROM mail_events WHERE at<?", [t - KEEP])?;
        c.execute(
            "DELETE FROM signin_unknown WHERE day<?",
            [(t - KEEP) / 86400],
        )?;
    }
    Ok(())
}

pub fn signin(store: &Store, via: Via, ip: Option<IpAddr>, name: &str, out: Outcome) {
    if let Err(e) = try_signin(store, via, ip, name, out) {
        tracing::warn!("event log: {e}");
    }
}

fn try_signin(store: &Store, via: Via, ip: Option<IpAddr>, name: &str, out: Outcome) -> Result<()> {
    let (name, t) = (clean(name), now());
    store.read(|c| {
        let cols = "a.id, a.domain_id, a.enabled=1, a.password_hash IS NOT NULL, a.email";
        let who: Option<(u32, u32, bool, bool, String)> = {
            let map = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?));
            match &out {
                Outcome::Ok(a) => c
                    .query_row(&format!("SELECT {cols} FROM accounts a WHERE a.id=?"), [a], map)
                    .optional()?,
                _ if via == Via::Smtp => c
                    .query_row(&format!("SELECT {cols} FROM smtp_credentials s JOIN accounts a ON a.id=s.account_id WHERE s.name=?"), [&name], map)
                    .optional()?,
                _ => c
                    .query_row(&format!("SELECT {cols} FROM accounts a WHERE a.email=?"), [&name], map)
                    .optional()?,
            }
        };
        let Some((acct, domain, enabled, has_pw, email)) = who else {
            c.execute(
                "INSERT INTO signin_unknown (day, via, ip, n) VALUES (?,?,?,1) ON CONFLICT(day, via, ip) DO UPDATE SET n=n+1",
                params![t / 86400, via.as_str(), ip.map_or("unknown".into(), |i| i.to_string())],
            )?;
            return tick(c, t);
        };
        // a passkey names no one until it verifies, so the account's own address stands in
        let name = if name.is_empty() { email } else { name };
        let result = match out {
            Outcome::Ok(_) => "ok",
            Outcome::Locked => "locked",
            Outcome::Busy => "busy",
            Outcome::BadCode => "bad_code",
            Outcome::Rejected if !enabled => "disabled",
            Outcome::Rejected if !has_pw => "no_password",
            Outcome::Rejected => "wrong_password",
        };
        if result == "ok" && via.per_request() {
            let seen: bool = c.query_row(
                "SELECT EXISTS(SELECT 1 FROM signin_events WHERE account_id=? AND via=? AND result='ok' AND at>?)",
                params![acct, via.as_str(), t - OK_EVERY],
                |r| r.get(0),
            )?;
            if seen {
                return Ok(());
            }
        }
        c.execute(
            "INSERT INTO signin_events (at, via, account_id, domain_id, name, result, ip) VALUES (?,?,?,?,?,?,?)",
            params![t, via.as_str(), acct, domain, name, result, ip.map(|i| i.to_string())],
        )?;
        tick(c, t)
    })
}

/// `domain` None with an account given is looked up from the account.
pub fn mail(store: &Store, domain: Option<u32>, acct: Option<u32>, kind: &str, detail: &str) {
    let t = now();
    let detail: String = detail
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let r = store.read(|c| {
        let domain = match (domain, acct) {
            (Some(d), _) => Some(d),
            (None, Some(a)) => c
                .query_row("SELECT domain_id FROM accounts WHERE id=?", [a], |r| {
                    r.get::<_, u32>(0)
                })
                .optional()?
                .filter(|d| *d != 0),
            _ => None,
        };
        c.execute(
            "INSERT INTO mail_events (at, domain_id, account_id, kind, detail) VALUES (?,?,?,?,?)",
            params![t, domain, acct, kind, detail],
        )?;
        tick(c, t)
    });
    if let Err(e) = r {
        tracing::warn!("event log: {e}");
    }
}

// ---- reading (scoped in SQL, never filtered afterwards) ----

/// None = everything (superadmin); Some = only these domains (a domain admin). Rows without a domain are superadmin only.
pub struct Scope(pub Option<Vec<u32>>);

impl Scope {
    pub(crate) fn sql(&self, col: &str) -> String {
        match &self.0 {
            None => "1=1".into(),
            Some(d) if d.is_empty() => "0".into(),
            Some(d) => format!(
                "{col} IN ({})",
                d.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
            ),
        }
    }
}

pub struct Filter {
    pub domain: Option<u32>,
    pub q: String,
    pub kind: String,
    pub hours: i64,
    pub before: Option<i64>,
}

pub const PAGE: usize = 100;

pub struct Row {
    pub id: i64,
    pub at: i64,
    pub domain: String,
    pub via_or_kind: String,
    pub who: String,
    pub result: String,
    pub ip: String,
}

fn like(q: &str) -> String {
    format!(
        "%{}%",
        q.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

/// Sign-in rows (`mail` false) or mail rows (`mail` true), newest first. One more than PAGE comes back when there is a next page.
pub fn rows(store: &Store, scope: &Scope, f: &Filter, mail: bool) -> Result<Vec<Row>> {
    let (table, kind_col, text_col) = if mail {
        ("mail_events", "e.kind", "e.detail")
    } else {
        ("signin_events", "e.result", "e.name")
    };
    let mut conds = vec![scope.sql("e.domain_id"), "e.at>=?".into()];
    let mut args: Vec<Value> = vec![Value::Integer(now() - f.hours.clamp(1, 720) * 3600)];
    if let Some(d) = f.domain {
        conds.push("e.domain_id=?".into());
        args.push(Value::Integer(d as i64));
    }
    if !f.q.is_empty() {
        conds.push(format!("{text_col} LIKE ? ESCAPE '\\'"));
        args.push(Value::Text(like(&f.q)));
    }
    if !f.kind.is_empty() {
        conds.push(format!("{kind_col}=?"));
        args.push(Value::Text(f.kind.clone()));
    }
    if let Some(b) = f.before {
        conds.push("e.id<?".into());
        args.push(Value::Integer(b));
    }
    let sql = if mail {
        format!(
            "SELECT e.id, e.at, COALESCE(d.name,''), e.kind, COALESCE(a.email,''), e.detail, '' FROM {table} e LEFT JOIN domains d ON d.id=e.domain_id LEFT JOIN accounts a ON a.id=e.account_id WHERE {} ORDER BY e.id DESC LIMIT {}",
            conds.join(" AND "),
            PAGE + 1
        )
    } else {
        format!(
            "SELECT e.id, e.at, COALESCE(d.name,''), e.via, e.name, e.result, COALESCE(e.ip,'') FROM {table} e LEFT JOIN domains d ON d.id=e.domain_id WHERE {} ORDER BY e.id DESC LIMIT {}",
            conds.join(" AND "),
            PAGE + 1
        )
    };
    store.read(|c| {
        let mut s = c.prepare(&sql)?;
        let r = s.query_map(rusqlite::params_from_iter(args), |r| {
            Ok(Row {
                id: r.get(0)?,
                at: r.get(1)?,
                domain: r.get(2)?,
                via_or_kind: r.get(3)?,
                who: r.get(4)?,
                result: r.get(5)?,
                ip: r.get(6)?,
            })
        })?;
        Ok(r.collect::<std::result::Result<_, _>>()?)
    })
}

/// (day number, via, ip, attempts) for names that match no account, newest day first. Superadmin only.
pub fn unknown(store: &Store, hours: i64) -> Result<Vec<(i64, String, String, i64)>> {
    store.read(|c| {
        let mut s = c.prepare("SELECT day, via, ip, n FROM signin_unknown WHERE day>=? ORDER BY day DESC, n DESC LIMIT 200")?;
        let r = s.query_map([(now() - hours.clamp(1, 720) * 3600) / 86400], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        Ok(r.collect::<std::result::Result<_, _>>()?)
    })
}

pub struct Day {
    pub day: i64,
    pub inbound: i64,
    pub sent: i64,
    pub bad: i64,
}

/// The last 30 days (zero-filled, oldest first).
pub fn volume(store: &Store, scope: &Scope, domain: Option<u32>) -> Result<Vec<Day>> {
    let today = now() / 86400;
    let mut days: Vec<Day> = (today - 29..=today)
        .map(|day| Day {
            day,
            inbound: 0,
            sent: 0,
            bad: 0,
        })
        .collect();
    let dom = domain.map_or(String::new(), |d| format!(" AND domain_id={d}"));
    store.read(|c| {
        let mut s = c.prepare(&format!(
            "SELECT at/86400, SUM(kind='in_ok'), SUM(kind='out_sent'), SUM(kind IN ('in_reject','in_error','out_failed')) FROM mail_events WHERE at>=? AND {}{dom} GROUP BY 1",
            scope.sql("domain_id")
        ))?;
        let r = s.query_map([(today - 29) * 86400], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
        })?;
        for row in r {
            let (d, i, o, b) = row?;
            if let Some(x) = days.iter_mut().find(|x| x.day == d) {
                (x.inbound, x.sent, x.bad) = (i, o, b);
            }
        }
        Ok(())
    })?;
    Ok(days)
}

pub struct AcctRow {
    pub email: String,
    pub used: u64,
    pub quota: Option<u64>,
    pub last_ok: Option<i64>,
    pub fails_24h: i64,
    pub second_factor: bool,
}

/// Every account in scope (so totals are right), fullest first.
// ponytail: used bytes are summed per account on each view; fine for hundreds of accounts, cache it past thousands.
pub fn accounts(store: &Store, scope: &Scope) -> Result<Vec<AcctRow>> {
    let mut v = store.read(|c| {
        let mut s = c.prepare(&format!(
            "SELECT a.id, a.email, (a.totp_on=1 OR EXISTS(SELECT 1 FROM passkeys p WHERE p.account_id=a.id)),
                    (SELECT bytes FROM quotas q WHERE q.account_id=a.id),
                    (SELECT MAX(at) FROM signin_events e WHERE e.account_id=a.id AND e.result='ok'),
                    (SELECT COUNT(*) FROM signin_events e WHERE e.account_id=a.id AND e.result<>'ok' AND e.at>?)
             FROM accounts a WHERE {} ORDER BY a.email",
            scope.sql("a.domain_id")
        ))?;
        let rows = s.query_map([now() - 86400], |r| Ok((r.get::<_, u32>(0)?, r.get(1)?, r.get(2)?, r.get::<_, Option<i64>>(3)?, r.get(4)?, r.get(5)?)))?;
        let mut out = vec![];
        for row in rows {
            let (id, email, second_factor, quota, last_ok, fails_24h) = row?;
            out.push(AcctRow {
                email,
                used: crate::jmap_account::used_bytes_in(c, id)?,
                quota: quota.map(|q| q as u64),
                last_ok,
                fails_24h,
                second_factor,
            });
        }
        Ok(out)
    })?;
    v.sort_by(|a, b| b.used.cmp(&a.used));
    Ok(v)
}

pub struct Queue {
    pub pending: i64,
    pub oldest: Option<i64>,
    pub sent_24h: i64,
    pub failed_24h: i64,
    pub last_error: String,
}

pub fn queue(store: &Store, scope: &Scope) -> Result<Queue> {
    let since = now() - 86400;
    store.read(|c| {
        let (pending, oldest) = c.query_row(
            &format!("SELECT COUNT(*), MIN(s.next_try) FROM submissions s JOIN accounts a ON a.id=s.account_id WHERE s.status='pending' AND {}", scope.sql("a.domain_id")),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (sent_24h, failed_24h) = c.query_row(
            &format!("SELECT COALESCE(SUM(kind='out_sent'),0), COALESCE(SUM(kind='out_failed'),0) FROM mail_events WHERE at>? AND {}", scope.sql("domain_id")),
            [since],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let last_error = c
            .query_row(
                &format!("SELECT detail FROM mail_events WHERE kind='out_failed' AND {} ORDER BY id DESC LIMIT 1", scope.sql("domain_id")),
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        Ok(Queue { pending, oldest, sent_24h, failed_24h, last_error })
    })
}

/// Size of the SQLite file in bytes.
pub fn db_bytes(store: &Store) -> Result<i64> {
    store.read(|c| {
        Ok(c.query_row(
            "SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size()",
            [],
            |r| r.get(0),
        )?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, Store, u32, u32) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.create_domain("a.org").unwrap();
        s.create_domain("b.org").unwrap();
        let ann = s.create_account("ann@a.org").unwrap();
        let bob = s.create_account("bob@b.org").unwrap();
        s.set_password("ann@a.org", "correct horse").unwrap();
        (dir, s, ann, bob)
    }

    fn count(s: &Store, sql: &str) -> i64 {
        s.read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
    }

    const ALL: Scope = Scope(None);
    fn filter() -> Filter {
        Filter {
            domain: None,
            q: String::new(),
            kind: String::new(),
            hours: 24,
            before: None,
        }
    }

    #[test]
    fn unknown_names_are_counted_per_day_and_ip_and_never_stored() {
        let (_d, s, ..) = setup();
        let ip = Some("203.0.113.7".parse().unwrap());
        for _ in 0..10 {
            signin(&s, Via::Ui, ip, "ghost@a.org", Outcome::Rejected);
        }
        assert_eq!(count(&s, "SELECT COUNT(*) FROM signin_events"), 0);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM signin_unknown"), 1);
        assert_eq!(count(&s, "SELECT n FROM signin_unknown"), 10);
        assert_eq!(unknown(&s, 24).unwrap().len(), 1);
    }

    #[test]
    fn failures_are_classified_by_why() {
        let (_d, s, ann, bob) = setup();
        signin(&s, Via::Ui, None, "Ann@a.org", Outcome::Rejected);
        signin(&s, Via::Ui, None, "bob@b.org", Outcome::Rejected); // no password set
        s.read(|c| Ok(c.execute("UPDATE accounts SET enabled=0 WHERE id=?", [bob])?))
            .unwrap();
        signin(&s, Via::Ui, None, "bob@b.org", Outcome::Rejected);
        signin(&s, Via::Ui, None, "ann@a.org", Outcome::Locked);
        signin(&s, Via::Ui, None, "ann@a.org", Outcome::BadCode);
        signin(&s, Via::Ui, None, "ann@a.org", Outcome::Ok(ann));
        let got: Vec<String> = rows(&s, &ALL, &filter(), false)
            .unwrap()
            .into_iter()
            .rev()
            .map(|r| r.result)
            .collect();
        assert_eq!(
            got,
            [
                "wrong_password",
                "no_password",
                "disabled",
                "locked",
                "bad_code",
                "ok"
            ]
        );
    }

    #[test]
    fn smtp_logins_are_matched_by_login_name() {
        let (_d, s, ann, _) = setup();
        s.read(|c| Ok(c.execute("INSERT INTO smtp_credentials (name, account_id, from_email, password_hash, per_hour, created) VALUES ('app1',?,'ann@a.org','x',10,0)", [ann])?)).unwrap();
        signin(&s, Via::Smtp, None, "app1", Outcome::Rejected);
        signin(&s, Via::Smtp, None, "nope", Outcome::Rejected);
        assert_eq!(
            rows(&s, &ALL, &filter(), false).unwrap()[0].result,
            "wrong_password"
        );
        assert_eq!(count(&s, "SELECT n FROM signin_unknown"), 1);
    }

    #[test]
    fn per_request_successes_are_logged_once_an_hour_but_ui_successes_always() {
        let (_d, s, ann, _) = setup();
        for _ in 0..3 {
            signin(&s, Via::Jmap, None, "ann@a.org", Outcome::Ok(ann));
            signin(&s, Via::Ui, None, "ann@a.org", Outcome::Ok(ann));
        }
        assert_eq!(
            count(&s, "SELECT COUNT(*) FROM signin_events WHERE via='jmap'"),
            1
        );
        assert_eq!(
            count(&s, "SELECT COUNT(*) FROM signin_events WHERE via='ui'"),
            3
        );
    }

    #[test]
    fn a_domain_admin_sees_only_their_domains_rows() {
        let (_d, s, ann, bob) = setup();
        signin(&s, Via::Ui, None, "ann@a.org", Outcome::Ok(ann));
        signin(&s, Via::Ui, None, "bob@b.org", Outcome::Rejected);
        mail(&s, None, Some(ann), "in_ok", "");
        mail(&s, None, Some(bob), "in_ok", "");
        mail(&s, None, None, "in_reject", "no such domain"); // no domain: superadmin only
        let a = s
            .domains()
            .unwrap()
            .into_iter()
            .find(|d| d.name == "a.org")
            .unwrap()
            .id;
        let scope = Scope(Some(vec![a]));
        let sign = rows(&s, &scope, &filter(), false).unwrap();
        assert_eq!(sign.len(), 1);
        assert_eq!(sign[0].who, "ann@a.org");
        assert_eq!(rows(&s, &scope, &filter(), true).unwrap().len(), 1);
        assert_eq!(rows(&s, &ALL, &filter(), true).unwrap().len(), 3);
        assert_eq!(accounts(&s, &scope).unwrap().len(), 1);
        assert_eq!(
            volume(&s, &scope, None)
                .unwrap()
                .iter()
                .map(|d| d.inbound)
                .sum::<i64>(),
            1
        );
        assert_eq!(
            rows(&s, &Scope(Some(vec![])), &filter(), true)
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn a_logging_failure_is_swallowed() {
        let (_d, s, ann, _) = setup();
        s.read(|c| {
            Ok(c.execute_batch(
                "DROP TABLE signin_events; DROP TABLE signin_unknown; DROP TABLE mail_events;",
            )?)
        })
        .unwrap();
        signin(&s, Via::Ui, None, "ann@a.org", Outcome::Ok(ann));
        signin(&s, Via::Ui, None, "ghost", Outcome::Rejected);
        mail(&s, None, Some(ann), "out_sent", "");
    }

    #[test]
    fn old_rows_are_pruned_as_inserts_accumulate_and_new_ones_stay() {
        let (_d, s, ann, _) = setup();
        let old = now() - KEEP - 2 * 86400;
        s.read(|c| {
            c.execute("INSERT INTO mail_events (at, kind) VALUES (?, 'in_ok')", [old])?;
            c.execute("INSERT INTO signin_events (at, via, account_id, name, result) VALUES (?, 'ui', 1, 'x', 'ok')", [old])?;
            c.execute("INSERT INTO signin_unknown VALUES (?, 'ui', 'x', 1)", [old / 86400])?;
            Ok(())
        })
        .unwrap();
        for _ in 0..600 {
            mail(&s, None, Some(ann), "in_ok", ""); // the shared counter may spend a hit on another test; 600 spans at least two
        }
        assert_eq!(count(&s, "SELECT COUNT(*) FROM signin_events"), 0);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM signin_unknown"), 0);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM mail_events"), 600);
    }

    #[test]
    fn client_ip_trusts_the_header_only_from_the_local_proxy() {
        let lo: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let far: SocketAddr = "198.51.100.9:5000".parse().unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().ok();
        assert_eq!(
            client_ip(Some(lo), Some("9.9.9.9, 203.0.113.7")),
            ip("203.0.113.7")
        ); // rightmost: ours
        assert_eq!(client_ip(Some(lo), Some("garbage")), ip("127.0.0.1"));
        assert_eq!(client_ip(Some(lo), None), ip("127.0.0.1"));
        assert_eq!(
            client_ip(Some(far), Some("203.0.113.7")),
            ip("198.51.100.9")
        ); // spoof ignored
        assert_eq!(client_ip(None, Some("203.0.113.7")), None);
    }

    #[tokio::test]
    async fn stamp_sets_the_client_address_and_drops_a_forged_one() {
        use axum::{
            Router,
            body::Body,
            extract::ConnectInfo,
            http::{HeaderMap, Request},
            routing::get,
        };
        use tower::ServiceExt;
        let app =
            Router::new()
                .route(
                    "/",
                    get(|h: HeaderMap| async move {
                        ip_of(&h).map_or("none".into(), |i| i.to_string())
                    }),
                )
                .layer(axum::middleware::from_fn(stamp));
        let ask = |peer: Option<&'static str>, xff: Option<&'static str>| {
            let app = app.clone();
            async move {
                let mut r = Request::get("/").header(IP_HEADER, "6.6.6.6"); // what a client might try
                if let Some(x) = xff {
                    r = r.header("x-forwarded-for", x);
                }
                let mut req = r.body(Body::empty()).unwrap();
                if let Some(p) = peer {
                    req.extensions_mut()
                        .insert(ConnectInfo(p.parse::<SocketAddr>().unwrap()));
                }
                let res = app.oneshot(req).await.unwrap();
                String::from_utf8(
                    axum::body::to_bytes(res.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap()
            }
        };
        assert_eq!(
            ask(Some("127.0.0.1:1"), Some("9.9.9.9, 203.0.113.7")).await,
            "203.0.113.7"
        );
        assert_eq!(
            ask(Some("198.51.100.9:1"), Some("203.0.113.7")).await,
            "198.51.100.9"
        );
        assert_eq!(ask(None, Some("203.0.113.7")).await, "none");
    }

    #[test]
    fn stats_add_up() {
        let (_d, s, ann, _) = setup();
        for k in ["in_ok", "in_ok", "out_sent", "in_reject", "out_failed"] {
            mail(
                &s,
                None,
                Some(ann),
                k,
                if k == "out_failed" {
                    "Postmark 422"
                } else {
                    ""
                },
            );
        }
        let d = volume(&s, &ALL, None).unwrap();
        assert_eq!(d.len(), 30);
        let t = d.last().unwrap();
        assert_eq!((t.inbound, t.sent, t.bad), (2, 1, 2));
        let q = queue(&s, &ALL).unwrap();
        assert_eq!(
            (q.pending, q.sent_24h, q.failed_24h, q.last_error.as_str()),
            (0, 1, 1, "Postmark 422")
        );
        signin(&s, Via::Ui, None, "ann@a.org", Outcome::Rejected);
        let a = accounts(&s, &ALL).unwrap();
        let ann_row = a.iter().find(|r| r.email == "ann@a.org").unwrap();
        assert_eq!((ann_row.fails_24h, ann_row.last_ok), (1, None));
        assert!(db_bytes(&s).unwrap() > 0);
    }

    #[test]
    fn filters_narrow_and_page() {
        let (_d, s, ann, _) = setup();
        for i in 0..150 {
            signin(
                &s,
                Via::Ui,
                None,
                &format!("u{i}_x@a.org"),
                Outcome::Ok(ann),
            );
        }
        let all = rows(&s, &ALL, &filter(), false).unwrap();
        assert_eq!(all.len(), PAGE + 1);
        let next = rows(
            &s,
            &ALL,
            &Filter {
                before: Some(all[PAGE - 1].id),
                ..filter()
            },
            false,
        )
        .unwrap();
        assert_eq!(next.len(), 50);
        let q = rows(
            &s,
            &ALL,
            &Filter {
                q: "u7_".into(),
                ..filter()
            },
            false,
        )
        .unwrap();
        assert_eq!(q.len(), 1); // `_` is literal, not a wildcard
    }
}
