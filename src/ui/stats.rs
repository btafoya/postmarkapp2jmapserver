//! Admin Stats and Log pages (DESIGN-stats.md). A superadmin sees everything; a domain admin only their own domains; anyone else gets 404.
use super::{Actor, Ctx, Out, gated, render};
use crate::{
    events::{self, Filter, PAGE, Scope},
    jmap::Jmap,
    jmap_mail::rfc3339,
    store::now,
};
use askama::Template;
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use std::collections::HashMap;

const SIGNIN_RESULTS: [&str; 7] = [
    "ok",
    "wrong_password",
    "bad_code",
    "locked",
    "disabled",
    "no_password",
    "busy",
];
const MAIL_KINDS: [&str; 7] = [
    "in_ok",
    "in_dup",
    "in_reject",
    "in_error",
    "out_queued",
    "out_sent",
    "out_failed",
];

fn scope(a: &Actor) -> Option<Scope> {
    if a.is_super {
        Some(Scope(None))
    } else if !a.domains.is_empty() {
        Some(Scope(Some(a.domains.clone())))
    } else {
        None
    }
}

type StoreOut = crate::store::Result<Out>;

fn not_found() -> StoreOut {
    Ok(Out::Deny(StatusCode::NOT_FOUND, "not found"))
}

fn when(t: i64) -> String {
    rfc3339(t)
        .replace('T', " ")
        .trim_end_matches('Z')
        .to_string()
}

fn human(b: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let (mut v, mut i) = (b as f64, 0);
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub struct DomOpt {
    pub id: u32,
    pub name: String,
}

fn domain_options(j: &Jmap, a: &Actor) -> crate::store::Result<Vec<DomOpt>> {
    Ok(j.store
        .domains()?
        .into_iter()
        .filter(|d| a.administers(d.id))
        .map(|d| DomOpt {
            id: d.id,
            name: d.name,
        })
        .collect())
}

// ---- Log ----

pub struct LogRow {
    pub when: String,
    pub domain: String,
    pub who: String,
    pub what: String,
    pub detail: String,
    pub ip: String,
}

pub struct UnknownRow {
    pub day: String,
    pub via: String,
    pub ip: String,
    pub n: i64,
}

#[derive(Template)]
#[template(path = "log.html")]
struct LogPage {
    ctx: Ctx,
    mail: bool,
    rows: Vec<LogRow>,
    domains: Vec<DomOpt>,
    f_domain: u32,
    f_q: String,
    f_hours: i64,
    /// (name, selected)
    kinds: Vec<(&'static str, bool)>,
    older: Option<String>,
    unknown: Vec<UnknownRow>,
}

pub async fn log_page(
    State(j): State<Jmap>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    gated(j, h, None, move |j, a, _| {
        let Some(scope) = scope(a) else {
            return not_found();
        };
        let mail = q.get("tab").is_some_and(|t| t == "mail");
        let kinds: Vec<&'static str> = if mail {
            MAIL_KINDS.to_vec()
        } else {
            SIGNIN_RESULTS.to_vec()
        };
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let f = Filter {
            domain: get("domain").parse().ok().filter(|d| *d != 0),
            q: get("q").chars().take(100).collect(),
            kind: kinds
                .iter()
                .find(|k| **k == get("kind"))
                .map(|k| k.to_string())
                .unwrap_or_default(),
            hours: get("hours").parse().unwrap_or(24).clamp(1, 720),
            before: get("before").parse().ok(),
        };
        let mut rows = events::rows(&j.store, &scope, &f, mail)?;
        let older = (rows.len() > PAGE).then(|| {
            rows.truncate(PAGE);
            format!(
                "/ui/log?tab={}&domain={}&q={}&kind={}&hours={}&before={}",
                if mail { "mail" } else { "signin" },
                f.domain.unwrap_or(0),
                enc(&f.q),
                enc(&f.kind),
                f.hours,
                rows.last().map_or(0, |r| r.id)
            )
        });
        let rows = rows
            .into_iter()
            .map(|r| {
                if mail {
                    LogRow {
                        when: when(r.at),
                        domain: r.domain,
                        who: r.who,
                        what: r.via_or_kind,
                        detail: r.result,
                        ip: String::new(),
                    }
                } else {
                    LogRow {
                        when: when(r.at),
                        domain: r.domain,
                        who: r.who,
                        what: r.result,
                        detail: r.via_or_kind,
                        ip: r.ip,
                    }
                }
            })
            .collect();
        let unknown = if a.is_super && !mail {
            events::unknown(&j.store, f.hours)?
                .into_iter()
                .map(|(day, via, ip, n)| UnknownRow {
                    day: rfc3339(day * 86400)[..10].to_string(),
                    via,
                    ip,
                    n,
                })
                .collect()
        } else {
            vec![]
        };
        render(LogPage {
            ctx: a.ctx(),
            mail,
            rows,
            domains: domain_options(j, a)?,
            f_domain: f.domain.unwrap_or(0),
            f_q: f.q,
            f_hours: f.hours,
            kinds: kinds.into_iter().map(|k| (k, k == f.kind)).collect(),
            older,
            unknown,
        })
    })
    .await
}

// ---- Stats ----

pub struct ChartLine {
    pub class: &'static str,
    pub label: &'static str,
    pub total: i64,
    pub points: String,
}

pub struct Chart {
    pub lines: Vec<ChartLine>,
    pub max: i64,
    pub first: String,
    pub last: String,
    pub gridlines: Vec<i32>,
}

const W: f64 = 640.0;
const H: f64 = 180.0;
const PAD: f64 = 8.0;

fn chart(days: &[events::Day]) -> Chart {
    let max = days
        .iter()
        .flat_map(|d| [d.inbound, d.sent, d.bad])
        .max()
        .unwrap_or(0)
        .max(1);
    let n = days.len().saturating_sub(1).max(1) as f64;
    let line = |class, label, f: fn(&events::Day) -> i64| ChartLine {
        class,
        label,
        total: days.iter().map(f).sum(),
        points: days
            .iter()
            .enumerate()
            .map(|(i, d)| {
                format!(
                    "{:.1},{:.1}",
                    PAD + i as f64 * (W - 2.0 * PAD) / n,
                    H - PAD - f(d) as f64 * (H - 2.0 * PAD) / max as f64
                )
            })
            .collect::<Vec<_>>()
            .join(" "),
    };
    Chart {
        lines: vec![
            line("ch-in", "Received", |d| d.inbound),
            line("ch-out", "Sent", |d| d.sent),
            line("ch-bad", "Rejected or failed", |d| d.bad),
        ],
        max,
        first: days
            .first()
            .map_or(String::new(), |d| rfc3339(d.day * 86400)[..10].to_string()),
        last: days
            .last()
            .map_or(String::new(), |d| rfc3339(d.day * 86400)[..10].to_string()),
        gridlines: (0..=2)
            .map(|i| (PAD + i as f64 * (H - 2.0 * PAD) / 2.0) as i32)
            .collect(),
    }
}

pub struct AcctView {
    pub email: String,
    pub used: String,
    pub quota: String,
    pub full: bool,
    pub last_ok: String,
    pub fails: i64,
    pub second_factor: bool,
}

#[derive(Template)]
#[template(path = "stats.html")]
struct StatsPage {
    ctx: Ctx,
    chart: Chart,
    domains: Vec<DomOpt>,
    f_domain: u32,
    pending: i64,
    oldest: String,
    sent_24h: i64,
    failed_24h: i64,
    last_error: String,
    accounts_total: usize,
    with_second_factor: usize,
    fails_24h: i64,
    /// Superadmin only: the limiter is process-wide and the database file is not a domain's.
    global: Option<(usize, String)>,
    accounts: Vec<AcctView>,
    shown: usize,
    reports: crate::reports::Summary,
    /// When the newest report arrived, for the panel's footnote.
    last_report: String,
}

const ACCOUNT_ROWS: usize = 50;

pub async fn stats_page(
    State(j): State<Jmap>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    gated(j, h, None, move |j, a, _| {
        let Some(scope) = scope(a) else {
            return not_found();
        };
        let domain: Option<u32> = q
            .get("domain")
            .and_then(|d| d.parse().ok())
            .filter(|d| *d != 0);
        let days = events::volume(&j.store, &scope, domain)?;
        let qs = events::queue(&j.store, &scope)?;
        let all = events::accounts(&j.store, &scope)?;
        let t = now();
        let (accounts_total, with_second_factor, fails_24h) = (
            all.len(),
            all.iter().filter(|r| r.second_factor).count(),
            all.iter().map(|r| r.fails_24h).sum(),
        );
        let accounts: Vec<AcctView> = all
            .into_iter()
            .take(ACCOUNT_ROWS)
            .map(|r| AcctView {
                full: r.quota.is_some_and(|q| r.used >= q),
                quota: r.quota.map_or("none".into(), human),
                used: human(r.used),
                last_ok: r.last_ok.map_or("never seen".into(), when),
                email: r.email,
                fails: r.fails_24h,
                second_factor: r.second_factor,
            })
            .collect();
        let global = if a.is_super {
            Some((
                j.limiter.locked_count(t),
                human(events::db_bytes(&j.store)?.max(0) as u64),
            ))
        } else {
            None
        };
        let reports = crate::reports::summary(&j.store, &scope)?;
        render(StatsPage {
            last_report: reports.last.map_or("none yet".into(), when),
            reports,
            ctx: a.ctx(),
            chart: chart(&days),
            domains: domain_options(j, a)?,
            f_domain: domain.unwrap_or(0),
            pending: qs.pending,
            oldest: qs.oldest.map_or("none waiting".into(), |o| {
                format!("{} min", ((t - o).max(0)) / 60)
            }),
            sent_24h: qs.sent_24h,
            failed_24h: qs.failed_24h,
            last_error: qs.last_error,
            accounts_total,
            with_second_factor,
            fails_24h,
            global,
            shown: accounts.len(),
            accounts,
        })
    })
    .await
}
