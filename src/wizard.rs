//! The add-domain wizard: Cloudflare zone, Postmark server and domain, inbound settings, DNS, verification,
//! inbound domain, webhooks. Every run is idempotent and resumable: finished steps are skipped, and the run stops
//! at the first step that cannot finish, saying why. Nothing here deletes anything.
use crate::{
    cloudflare::{CfError, Cloudflare, Desired, Drift, Key, compare, norm, plan},
    dnsprop,
    mailcfg::DomainMail,
    mtasts,
    pm_admin::{NEVER_BLOCK_SPAM, Pm, PmError},
    secrets::Vault,
    spf,
    store::{Result, Store, now},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Where the two APIs live.
#[derive(Clone)]
pub struct Integrations {
    pub cf_base: String,
    pub pm_base: String,
    /// Exchange protocols are on: each domain also gets `autodiscover.<domain>` and `exchange.<domain>`, CNAMEs to the mail host.
    pub exchange: bool,
    /// Comment on every DNS record this server creates (`P2J_HOSTNAME`).
    pub owner: crate::dnsmgr::Owner,
    /// `P2J_MX_HOSTNAME`: the MX target for domains that receive mail directly.
    pub mx_host: Option<String>,
    /// `P2J_CAA_ISSUERS`: CAs the CAA record authorises.
    pub caa_issuers: Vec<String>,
    /// `P2J_SERVANAGO_URL`: the MCP endpoint of the reverse proxy that serves our web hostnames.
    pub servanago_url: String,
    /// The port of `P2J_LISTEN`: what ServanaGo's sites proxy to.
    pub listen_port: u16,
    /// `P2J_PUBLIC_IP` and `P2J_PUBLIC_IP6`: the addresses ServanaGo writes for those hostnames.
    pub public_ip: Option<String>,
    pub public_ip6: Option<String>,
    /// `P2J_SERVANAGO_ALLOW_FULL_TOKEN=on`: accept an unscoped ServanaGo token.
    pub servanago_allow_full: bool,
}

impl Default for Integrations {
    fn default() -> Self {
        Integrations {
            cf_base: crate::cloudflare::DEFAULT_BASE.into(),
            pm_base: crate::pm_admin::DEFAULT_BASE.into(),
            exchange: false,
            owner: Default::default(),
            mx_host: None,
            caa_issuers: vec!["letsencrypt.org".into()],
            servanago_url: "http://127.0.0.1:8080/mcp".into(),
            listen_port: 8080,
            public_ip: None,
            public_ip6: None,
            servanago_allow_full: false,
        }
    }
}

pub struct Env<'a> {
    pub store: &'a Store,
    pub vault: &'a Vault,
    pub cfg: &'a Integrations,
    /// Our public origin, https, as Postmark will reach us.
    pub public_base: &'a str,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub enum Status {
    Done,
    /// Not a failure: something outside our control takes time (DNS propagation, a rate limit).
    Waiting,
    /// Needs a person: a missing token, a zone that does not exist, a foreign MX record.
    Blocked,
    Failed,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct StepReport {
    pub step: String,
    pub status: Status,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Report {
    pub at: i64,
    pub steps: Vec<StepReport>,
}

impl Report {
    pub fn ready(&self) -> bool {
        // The last step (mail DNS) never gates readiness: a record that needs a decision must not stop mail.
        self.steps.len() >= CORE_STEPS
            && self.steps[..CORE_STEPS]
                .iter()
                .all(|s| s.status == Status::Done)
    }
    pub fn waiting(&self) -> bool {
        self.steps
            .last()
            .is_some_and(|s| s.status == Status::Waiting)
    }
}

/// Steps before mail DNS; an older report has only these.
const CORE_STEPS: usize = 8;

pub const STEPS: [&str; 10] = [
    "Cloudflare zone",
    "Postmark server",
    "Postmark domain",
    "Inbound settings",
    "DNS records",
    "DKIM and Return-Path",
    "Inbound domain",
    "Webhooks",
    "Mail DNS",
    "Web hostnames",
];

enum Out {
    Done(String),
    Wait(String),
    Stop(Status, String),
}

fn cf_fail(e: CfError) -> Out {
    match e {
        CfError::RateLimited(_) | CfError::Network(_) => Out::Wait(format!("{e}; will retry")),
        _ => Out::Stop(Status::Failed, e.to_string()),
    }
}

fn pm_fail(e: PmError) -> Out {
    match e {
        PmError::RateLimited(_) | PmError::Network(_) | PmError::Server(_) => {
            Out::Wait(format!("{e}; will retry"))
        }
        _ => Out::Stop(Status::Failed, e.to_string()),
    }
}

struct Dom {
    id: u32,
    name: String,
    zone: Option<String>,
    server: Option<u64>,
    pm_domain: Option<u64>,
    inbound_name: String,
}

fn load(store: &Store, id: u32) -> Result<Dom> {
    store.read(|c| {
        let r = c
            .query_row("SELECT name, cf_zone_id, pm_server_id, pm_domain_id, inbound_name FROM domains WHERE id=?", [id], |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<i64>>(3)?, r.get::<_, Option<String>>(4)?)))
            .optional()?
            .ok_or("no such domain")?;
        Ok(Dom { id, inbound_name: r.4.unwrap_or_else(|| r.0.clone()), name: r.0, zone: r.1, server: r.2.map(|v| v as u64), pm_domain: r.3.map(|v| v as u64) })
    })
}

fn save(store: &Store, id: u32, column: &str, value: impl rusqlite::ToSql) -> Result<()> {
    let col = match column {
        "cf_zone_id" | "pm_server_id" | "pm_domain_id" | "inbound_hash" | "inbound_name"
        | "setup" => column,
        _ => return Err("unknown column".into()),
    };
    store.read(|c| {
        Ok(c.execute(
            &format!("UPDATE domains SET {col}=? WHERE id=?"),
            params![value, id],
        )
        .map(|_| ())?)
    })
}

pub fn set_inbound_name(store: &Store, id: u32, name: &str) -> Result<()> {
    let domain = load(store, id)?.name;
    let n = name.trim().to_lowercase();
    if !crate::directory::valid_domain(&n) || (n != domain && !n.ends_with(&format!(".{domain}"))) {
        return Err(format!("the inbound name must be {domain} or a subdomain of it").into());
    }
    save(store, id, "inbound_name", n)
}

pub fn inbound_name(store: &Store, id: u32) -> Result<String> {
    Ok(load(store, id)?.inbound_name)
}

/// Re-run every domain whose last run was only waiting (DNS propagation, a rate limit).
pub async fn retry_waiting(env: &Env<'_>) -> Result<usize> {
    let mut n = 0;
    for d in env.store.domains()? {
        if last_report(env.store, d.id)?.is_some_and(|r| r.waiting()) {
            run(env, d.id).await?;
            n += 1;
        }
    }
    Ok(n)
}

/// A domain whose setup has run but not yet verified DKIM and Return-Path cannot send: Postmark refuses its From.
/// No report at all (a domain set up by hand) is not blocked.
pub(crate) fn sending_blocked(store: &Store, domain: &str) -> bool {
    let Some(r) = store
        .domain_id(domain)
        .ok()
        .flatten()
        .and_then(|id| last_report(store, id).ok().flatten())
    else {
        return false;
    };
    r.steps.get(5).is_none_or(|s| s.status != Status::Done)
}

pub fn last_report(store: &Store, id: u32) -> Result<Option<Report>> {
    let raw: Option<String> = store
        .read(|c| Ok(c.query_row("SELECT setup FROM domains WHERE id=?", [id], |r| r.get(0))?))?;
    Ok(raw.and_then(|r| serde_json::from_str(&r).ok()))
}

fn token(env: &Env, name: &str, label: &str) -> std::result::Result<String, Out> {
    match env.vault.get(env.store, name) {
        Ok(Some(t)) => Ok(t),
        Ok(None) => Err(Out::Stop(
            Status::Blocked,
            format!("{label} is not set: add it under Integrations."),
        )),
        Err(e) => Err(Out::Stop(Status::Blocked, e.to_string())),
    }
}

pub(crate) fn server_token_name(domain: &str) -> String {
    format!("pm_server_token/{domain}")
}

/// The domain's webhook password: the hooks accept it only for this domain (user = the domain name).
pub(crate) fn hook_secret_name(domain: &str) -> String {
    format!("pm_hook_secret/{domain}")
}

/// Created once, then reused, so a retried setup does not change the URL Postmark already holds.
fn hook_secret(env: &Env, domain: &str) -> std::result::Result<String, Out> {
    let name = hook_secret_name(domain);
    match env.vault.get(env.store, &name) {
        Ok(Some(s)) => Ok(s),
        Ok(None) => crate::store::random_hex(16)
            .and_then(|s| env.vault.put(env.store, &name, &s).map(|_| s))
            .map_err(|e| Out::Stop(Status::Failed, e.to_string())),
        Err(e) => Err(Out::Stop(Status::Blocked, e.to_string())),
    }
}

/// https://domain:secret@host/path/hooks/inbound, built from our public origin and the domain's hook secret.
fn inbound_hook_url(env: &Env, domain: &str) -> std::result::Result<String, Out> {
    let pass = hook_secret(env, domain)?;
    let rest = env.public_base.strip_prefix("https://").ok_or_else(|| {
        Out::Stop(
            Status::Blocked,
            "P2J_PUBLIC_URL must be an https:// address for Postmark to reach.".into(),
        )
    })?;
    Ok(format!(
        "https://{}:{}@{}/hooks/inbound",
        crate::oauth::pct(domain),
        crate::oauth::pct(&pass),
        rest.trim_end_matches('/')
    ))
}

fn events_url(env: &Env) -> String {
    format!("{}/hooks/events", env.public_base.trim_end_matches('/'))
}

/// The mail host an `autodiscover.<domain>` record points at, when Exchange protocols are on.
fn autodiscover_target(env: &Env) -> Option<String> {
    // With a ServanaGo token those hostnames are sites there (it writes their address records): a CNAME of ours would clash.
    if servanago_token(env).is_some() {
        return None;
    }
    let host = public_host(env);
    (env.cfg.exchange && !host.is_empty()).then(|| host.to_string())
}

fn public_host<'a>(env: &Env<'a>) -> &'a str {
    env.public_base
        .split_once("://")
        .map_or(env.public_base, |(_, h)| h)
        .trim_end_matches('/')
}

/// The ServanaGo token, when one is saved under Integrations.
fn servanago_token(env: &Env) -> Option<String> {
    env.vault.get(env.store, "servanago_token").ok().flatten()
}

/// The sites this domain needs on ServanaGo: its own web hostnames, and (once per server) the mail host.
fn web_wants(env: &Env<'_>, d: &Dom, mail: &DomainMail) -> Vec<crate::web_sites::Want> {
    use crate::web_sites::Want;
    let mut hosts = vec![];
    if env.cfg.exchange {
        hosts.push(format!("autodiscover.{}", d.name));
        hosts.push(format!("exchange.{}", d.name));
    }
    if mail.direct() && mail.mtasts_mode != "none" {
        hosts.push(format!("mta-sts.{}", d.name));
    }
    let mut out = vec![];
    if !hosts.is_empty() {
        out.push(Want {
            role: format!("domain {}", d.name),
            hostnames: hosts,
            cert_export: false,
        });
    }
    if let Some(mx) = &env.cfg.mx_host {
        let mut hostnames = vec![mx.clone()];
        let public = public_host(env).split(':').next().unwrap_or("").to_string();
        if !public.is_empty() && !public.eq_ignore_ascii_case(mx) {
            hostnames.push(public);
        }
        out.push(Want {
            role: "mailhost".into(),
            hostnames,
            cert_export: true,
        });
    }
    out
}

async fn step_web(env: &Env<'_>, d: &Dom) -> Out {
    let mail = match mail_settings(env, d) {
        Ok(m) => m,
        Err(o) => return o,
    };
    let wants = web_wants(env, d, &mail);
    let Some(tok) = servanago_token(env) else {
        // No ServanaGo: Exchange hostnames stay DNS records (CNAMEs) and the proxy is set up by hand; the rest cannot be done.
        let needs = (mail.direct() && mail.mtasts_mode != "none") || env.cfg.mx_host.is_some();
        return if needs {
            Out::Stop(
                Status::Blocked,
                "The MTA-STS and mail host names need ServanaGo: enter its token under Integrations (or set MTA-STS to off and make the proxy sites by hand).".into(),
            )
        } else {
            Out::Done("no ServanaGo token: web hostnames are not managed".into())
        };
    };
    if wants.is_empty() {
        return Out::Done("no web hostnames needed".into());
    }
    let client = match crate::servanago::Client::new(&env.cfg.servanago_url, &tok) {
        Ok(c) => c,
        Err(e) => return Out::Stop(Status::Blocked, e),
    };
    let t = crate::web_sites::Target {
        owner: &env.cfg.owner,
        port: env.cfg.listen_port,
        ip: env.cfg.public_ip.as_deref(),
        ip6: env.cfg.public_ip6.as_deref(),
        allow_full: env.cfg.servanago_allow_full,
    };
    let mut done = vec![];
    for w in &wants {
        match crate::web_sites::sync(&client, &t, w).await {
            Ok(m) => done.push(m),
            Err(crate::web_sites::Stop::Wait(m)) => return Out::Wait(m),
            Err(crate::web_sites::Stop::Block(m)) => return Out::Stop(Status::Blocked, m),
        }
    }
    Out::Done(done.join("; "))
}

/// The DNS records this domain needs.
fn desired_records(
    d: &Dom,
    mx: Vec<Desired>,
    dkim_host: &str,
    dkim_value: &str,
    return_path: &str,
    return_cname: &str,
    autodiscover: Option<&str>,
) -> Vec<Desired> {
    let mut want = mx;
    want.extend(records(dkim_host, dkim_value, return_path, return_cname));
    if let Some(host) = autodiscover {
        // exchange.<domain>: Evolution and others default to that name
        for label in ["autodiscover", "exchange"] {
            want.push(Desired::new(
                "CNAME",
                &format!("{label}.{}", d.name),
                host,
                None,
            ));
        }
    }
    want
}

fn records(
    dkim_host: &str,
    dkim_value: &str,
    return_path: &str,
    return_cname: &str,
) -> Vec<Desired> {
    vec![
        Desired::new("TXT", dkim_host, dkim_value, None),
        Desired::new("CNAME", return_path, return_cname, None),
    ]
}

/// The inbound MX records for the domain's mode. Postmark alone keeps the one-record rule (a foreign MX blocks it);
/// with our own listener the records form a set: ours at priority 10, Postmark as the backup at 20 in `both`.
fn mx_records(
    d: &Dom,
    mail: &DomainMail,
    mx_host: Option<&str>,
) -> std::result::Result<Vec<Desired>, String> {
    let pm = |p| Desired::new("MX", &d.inbound_name, "inbound.postmarkapp.com", Some(p));
    if !mail.direct() {
        return Ok(vec![pm(10)]);
    }
    let host = mx_host.ok_or("set P2J_MX_HOSTNAME: direct delivery needs a mail host name")?;
    let ours = Desired::new("MX", &d.inbound_name, host, Some(10)).key(Key::Set);
    Ok(if mail.mode == "both" {
        vec![ours, pm(20).key(Key::Set)]
    } else {
        vec![ours]
    })
}

/// SPF, DMARC, TLS-RPT, MTA-STS and CAA for the domain. These come after the records mail depends on, so a
/// foreign SPF or DMARC that needs the owner's decision never holds up inbound mail.
fn mail_dns_records(env: &Env<'_>, d: &Dom, mail: &DomainMail) -> Vec<Desired> {
    let name = &d.name;
    let mut want = vec![
        Desired::new(
            "TXT",
            name,
            &spf::build(&["spf.mtasv.net"], &mail.spf_all),
            None,
        )
        .key(Key::Prefix("v=spf1")),
    ];
    let mut dmarc = format!("v=DMARC1; p={}", mail.dmarc_policy);
    if mail.dmarc_pct != 100 {
        dmarc += &format!("; pct={}", mail.dmarc_pct);
    }
    if let Some(sp) = &mail.dmarc_sp {
        dmarc += &format!("; sp={sp}");
    }
    if mail.report_account.is_some() {
        dmarc += &format!("; rua=mailto:dmarc@{name}");
    }
    want.push(
        Desired::new("TXT", &format!("_dmarc.{name}"), &dmarc, None).key(Key::Prefix("v=DMARC1")),
    );
    if mail.direct() {
        if mail.report_account.is_some() {
            want.push(
                Desired::new(
                    "TXT",
                    &format!("_smtp._tls.{name}"),
                    &format!("v=TLSRPTv1; rua=mailto:tlsrpt@{name}"),
                    None,
                )
                .key(Key::Prefix("v=TLSRPTv1")),
            );
        }
        if let (Some(host), true) = (&env.cfg.mx_host, mail.mtasts_mode != "none") {
            let mut mx = vec![host.as_str()];
            if mail.mode == "both" {
                mx.push("inbound.postmarkapp.com");
            }
            let id = mtasts::id(&mtasts::policy(&mail.mtasts_mode, &mx, mail.mtasts_max_age));
            want.push(
                Desired::new(
                    "TXT",
                    &format!("_mta-sts.{name}"),
                    &format!("v=STSv1; id={id}"),
                    None,
                )
                .key(Key::Prefix("v=STSv1")),
            );
        }
    }
    if mail.caa_manage {
        for issuer in &env.cfg.caa_issuers {
            want.push(
                Desired::new("CAA", name, &format!("0 issue \"{issuer}\""), None).key(Key::Set),
            );
        }
    }
    want
}

async fn step_mail_dns(env: &Env<'_>, d: &Dom) -> Out {
    let tok = match token(env, "cloudflare_token", "The Cloudflare API token") {
        Ok(t) => t,
        Err(o) => return o,
    };
    let mail = match mail_settings(env, d) {
        Ok(m) => m,
        Err(o) => return o,
    };
    let want = mail_dns_records(env, d, &mail);
    let zone = d.zone.clone().unwrap_or_default();
    let cf = Cloudflare::new(&env.cfg.cf_base, &tok);
    let have = match existing(&cf, &zone, &want).await {
        Ok(h) => h,
        Err(e) => return cf_fail(e),
    };
    let (batch, _) = plan(&env.cfg.owner, &want, &have);
    let (mut blocking, mut notes, mut caa) = (vec![], vec![], false);
    for (w, state) in compare(&env.cfg.owner, &want, &have) {
        let Drift::Conflict(msg) = state else {
            continue;
        };
        // Someone else's CAA set is security policy: never changed, and not an error.
        if w.kind == "CAA" {
            caa = true;
            continue;
        }
        let (kind, prefix) = match w.key {
            Key::Prefix(p) if p.eq_ignore_ascii_case("v=spf1") => ("spf", p),
            Key::Prefix(p) if p.eq_ignore_ascii_case("v=DMARC1") => ("dmarc", p),
            _ => {
                blocking.push(msg);
                continue;
            }
        };
        let theirs: Vec<_> = have
            .iter()
            .filter(|r| {
                r.kind == "TXT"
                    && norm(&r.name) == norm(&w.name)
                    && norm(&r.content).starts_with(&prefix.to_lowercase())
            })
            .collect();
        // One record that is not tagged by anyone: ours to propose a merge for. Two records, or another host's, only the owner can sort out.
        let [rec] = theirs.as_slice() else {
            blocking.push(msg);
            continue;
        };
        if env.cfg.owner.classify(rec.comment.as_deref()) != crate::dnsmgr::Own::Foreign {
            blocking.push(msg);
            continue;
        }
        match dnsprop::merge(kind, &rec.content, &mail, &d.name) {
            Ok(None) => {} // it already says what we need
            Ok(Some(m)) => {
                match env
                    .store
                    .propose_dns(d.id, kind, &w.name, &rec.id, &rec.content, &m)
                {
                    Ok(Some(p)) => blocking.push(format!(
                        "{} at {} is not ours and needs your decision. Proposed: {}",
                        kind.to_uppercase(),
                        w.name,
                        p.proposed
                    )),
                    Ok(None) => notes.push(format!(
                        "{} at {} left as it is (skipped)",
                        kind.to_uppercase(),
                        w.name
                    )),
                    Err(e) => blocking.push(e.to_string()),
                }
            }
            Err(e) => blocking.push(format!("{} at {}: {e}", kind.to_uppercase(), w.name)),
        }
    }
    if !blocking.is_empty() {
        return Out::Stop(
            Status::Blocked,
            format!(
                "{}. Nothing was changed. Adopt the proposal on the domain's DNS page, or edit the record yourself.",
                blocking.join("; ")
            ),
        );
    }
    match cf.apply(&zone, &batch).await {
        Ok(()) => Out::Done(format!(
            "{} created, {} updated{}{}",
            batch.posts.len(),
            batch.patches.len(),
            if caa {
                "; an existing CAA set was left alone"
            } else {
                ""
            },
            if notes.is_empty() {
                String::new()
            } else {
                format!("; {}", notes.join("; "))
            }
        )),
        Err(e) => cf_fail(e),
    }
}

/// What adopting a proposal did.
#[derive(Debug, PartialEq)]
pub enum Adopted {
    Done,
    /// The record changed since it was proposed: nothing was written, and a new proposal replaces the old one.
    Changed,
}

/// Write an open proposal (or the owner's edit of it) to the foreign record, re-tagging it as ours. The record is read
/// again first: if its content is no longer what the proposal saw, nothing is written (compare and set).
pub async fn adopt_proposal(
    env: &Env<'_>,
    domain_id: u32,
    proposal_id: i64,
    edited: Option<&str>,
) -> std::result::Result<Adopted, String> {
    let d = load(env.store, domain_id).map_err(|e| e.to_string())?;
    let p = env
        .store
        .dns_proposal(domain_id, proposal_id)
        .map_err(|e| e.to_string())?
        .filter(|p| p.state == "open")
        .ok_or("that proposal is no longer open")?;
    let text = edited.map_or(p.proposed.clone(), |e| e.trim().to_string());
    dnsprop::valid(&p.kind, &text)?;
    let (cf, zone, _) = tagged_records(env, &d).await?;
    let now = cf
        .records(&zone, "TXT", &p.name)
        .await
        .map_err(|e| e.to_string())?;
    let rec = now.iter().find(|r| r.id == p.record_id);
    // Same record, same content as the proposal saw: only then is it safe to overwrite.
    let unchanged = rec.is_some_and(|r| {
        dnsprop::content_hash(r.content.trim()) == dnsprop::content_hash(p.current.trim())
            && env.cfg.owner.classify(r.comment.as_deref()) == crate::dnsmgr::Own::Foreign
    });
    if !unchanged {
        env.store
            .set_proposal_state(p.id, "stale")
            .map_err(|e| e.to_string())?;
        return Ok(Adopted::Changed);
    }
    let body = serde_json::json!({"id": p.record_id, "type": "TXT", "name": p.name, "content": text, "ttl": 1, "comment": env.cfg.owner.tag});
    let batch = crate::cloudflare::Batch {
        patches: vec![body],
        ..Default::default()
    };
    cf.apply(&zone, &batch).await.map_err(|e| e.to_string())?;
    env.store
        .set_proposal_state(p.id, "adopted")
        .map_err(|e| e.to_string())?;
    env.store.audit(
        "admin",
        &format!(
            "dns: adopted the {} record of {} ({})",
            p.kind, d.name, p.name
        ),
    );
    Ok(Adopted::Done)
}

/// Leave the record as it is; the same proposal is not made again.
pub fn skip_proposal(
    env: &Env<'_>,
    domain_id: u32,
    proposal_id: i64,
) -> std::result::Result<(), String> {
    let p = env
        .store
        .dns_proposal(domain_id, proposal_id)
        .map_err(|e| e.to_string())?
        .filter(|p| p.state == "open")
        .ok_or("that proposal is no longer open")?;
    env.store
        .set_proposal_state(p.id, "skipped")
        .map_err(|e| e.to_string())
}

/// Every record at the wanted names, of any type, listed once per name (a CNAME clash needs the other types).
async fn existing(
    cf: &Cloudflare,
    zone: &str,
    want: &[Desired],
) -> std::result::Result<Vec<crate::cloudflare::Record>, CfError> {
    let mut names: Vec<String> = want.iter().map(|d| d.name.to_lowercase()).collect();
    names.sort();
    names.dedup();
    let mut all = vec![];
    for n in names {
        all.extend(cf.records(zone, "", &n).await?);
    }
    Ok(all)
}

// ---- steps ----

async fn step_zone(env: &Env<'_>, d: &mut Dom) -> Out {
    let tok = match token(env, "cloudflare_token", "The Cloudflare API token") {
        Ok(t) => t,
        Err(o) => return o,
    };
    let cf = Cloudflare::new(&env.cfg.cf_base, &tok);
    // The zone may be a parent of this name (mail.example.com lives in the example.com zone).
    let labels: Vec<&str> = d.name.split('.').collect();
    for i in 0..labels.len().saturating_sub(1) {
        match cf.find_zone(&labels[i..].join(".")).await {
            Ok(Some(z)) => {
                if save(env.store, d.id, "cf_zone_id", &z.id).is_err() {
                    return Out::Stop(Status::Failed, "could not save the zone".into());
                }
                d.zone = Some(z.id.clone());
                return Out::Done(format!("zone {} ({})", z.name, z.id));
            }
            Ok(None) => {}
            Err(e) => return cf_fail(e),
        }
    }
    Out::Stop(
        Status::Blocked,
        format!(
            "There is no Cloudflare zone for {} in this account. Add the domain to Cloudflare first; this app never creates zones.",
            d.name
        ),
    )
}

async fn step_server(env: &Env<'_>, d: &mut Dom) -> Out {
    let tok = match token(
        env,
        "postmark_account_token",
        "The Postmark Account API token",
    ) {
        Ok(t) => t,
        Err(o) => return o,
    };
    let pm = Pm::account(&env.cfg.pm_base, &tok);
    let srv = match pm.find_server(&d.name).await {
        Ok(Some(s)) => s,
        Ok(None) => match pm.create_server(&d.name).await {
            Ok(s) => s,
            Err(e) => return pm_fail(e),
        },
        Err(e) => return pm_fail(e),
    };
    if srv.api_token.is_empty() {
        return Out::Stop(
            Status::Failed,
            "Postmark returned a server without an API token".into(),
        );
    }
    let ok = env
        .vault
        .put(env.store, &server_token_name(&d.name), &srv.api_token)
        .and_then(|_| save(env.store, d.id, "pm_server_id", srv.id as i64))
        .and_then(|_| save(env.store, d.id, "inbound_hash", &srv.inbound_hash));
    if let Err(e) = ok {
        return Out::Stop(Status::Failed, e.to_string());
    }
    d.server = Some(srv.id);
    Out::Done(format!("server {} (id {})", srv.name, srv.id))
}

async fn account(env: &Env<'_>) -> std::result::Result<Pm, Out> {
    Ok(Pm::account(
        &env.cfg.pm_base,
        &token(
            env,
            "postmark_account_token",
            "The Postmark Account API token",
        )?,
    ))
}

async fn step_domain(env: &Env<'_>, d: &mut Dom) -> Out {
    let pm = match account(env).await {
        Ok(p) => p,
        Err(o) => return o,
    };
    let dom = match pm.find_domain(&d.name).await {
        Ok(Some(x)) => x,
        Ok(None) => match pm
            .create_domain(&d.name, &format!("pm-bounces.{}", d.name))
            .await
        {
            Ok(x) => x,
            Err(e) => return pm_fail(e),
        },
        Err(e) => return pm_fail(e),
    };
    if let Err(e) = save(env.store, d.id, "pm_domain_id", dom.id as i64) {
        return Out::Stop(Status::Failed, e.to_string());
    }
    d.pm_domain = Some(dom.id);
    Out::Done(format!("domain id {}", dom.id))
}

fn mail_settings(env: &Env<'_>, d: &Dom) -> std::result::Result<DomainMail, Out> {
    env.store
        .domain_mail(d.id)
        .map_err(|e| Out::Stop(Status::Failed, e.to_string()))
}

async fn step_inbound(env: &Env<'_>, d: &Dom) -> Out {
    match mail_settings(env, d) {
        Ok(m) if m.mode == "direct" => return Out::Done("not used: mail arrives directly".into()),
        Ok(_) => {}
        Err(o) => return o,
    }
    let (pm, url) = match (account(env).await, inbound_hook_url(env, &d.name)) {
        (Ok(p), Ok(u)) => (p, u),
        (Err(o), _) | (_, Err(o)) => return o,
    };
    let id = d.server.unwrap_or(0);
    match pm.get_server(id).await {
        Ok(s)
            if s.inbound_hook_url == url && s.raw_email && s.spam_threshold == NEVER_BLOCK_SPAM =>
        {
            Out::Done("already set".into())
        }
        Ok(_) => match pm.set_inbound(id, &url).await {
            Ok(_) => Out::Done("hook URL, raw email and the never-block spam threshold set".into()),
            Err(e) => pm_fail(e),
        },
        Err(e) => pm_fail(e),
    }
}

async fn step_dns(env: &Env<'_>, d: &Dom) -> Out {
    let (pm, tok) = match (
        account(env).await,
        token(env, "cloudflare_token", "The Cloudflare API token"),
    ) {
        (Ok(p), Ok(t)) => (p, t),
        (Err(o), _) | (_, Err(o)) => return o,
    };
    let (zone, dom_id) = (d.zone.clone().unwrap_or_default(), d.pm_domain.unwrap_or(0));
    let info = match pm.get_domain(dom_id).await {
        Ok(i) => i,
        Err(e) => return pm_fail(e),
    };
    let mail = match mail_settings(env, d) {
        Ok(m) => m,
        Err(o) => return o,
    };
    let mx = match mx_records(d, &mail, env.cfg.mx_host.as_deref()) {
        Ok(m) => m,
        Err(e) => return Out::Stop(Status::Blocked, e),
    };
    let want = desired_records(
        d,
        mx,
        &info.dkim_host,
        &info.dkim_value,
        &info.return_path_domain,
        &info.return_path_cname,
        autodiscover_target(env).as_deref(),
    );
    if want
        .iter()
        .any(|w| w.name.is_empty() || w.content.is_empty())
    {
        return Out::Wait("Postmark has not issued the DKIM or Return-Path values yet".into());
    }
    let cf = Cloudflare::new(&env.cfg.cf_base, &tok);
    let mut have = match existing(&cf, &zone, &want).await {
        Ok(h) => h,
        Err(e) => return cf_fail(e),
    };
    // Our own Postmark MX from before a mode change must not stay ahead of (or level with) our listener.
    let demote = match mail.mode.as_str() {
        "both" => Some(20),
        "direct" => Some(90),
        _ => None,
    };
    if let Some(p) = demote {
        let patches: Vec<_> = have
            .iter()
            .filter(|r| {
                r.kind == "MX"
                    && crate::cloudflare::norm(&r.name) == d.inbound_name
                    && crate::cloudflare::norm(&r.content) == "inbound.postmarkapp.com"
                    && env.cfg.owner.owns(r.comment.as_deref())
                    && r.priority != Some(p)
            })
            .map(|r| serde_json::json!({"id": r.id, "priority": p, "comment": env.cfg.owner.tag}))
            .collect();
        if !patches.is_empty() {
            let b = crate::cloudflare::Batch {
                patches,
                ..Default::default()
            };
            if let Err(e) = cf.apply(&zone, &b).await {
                return cf_fail(e);
            }
            have = match existing(&cf, &zone, &want).await {
                Ok(h) => h,
                Err(e) => return cf_fail(e),
            };
        }
    }
    let (batch, conflicts) = plan(&env.cfg.owner, &want, &have);
    if !conflicts.is_empty() {
        // Never overwritten: the operator decides (remove the old record, or use an inbound subdomain).
        return Out::Stop(
            Status::Blocked,
            format!(
                "{}. Nothing was changed. Remove or move that record yourself, or use a subdomain for inbound mail.",
                conflicts.join("; ")
            ),
        );
    }
    match cf.apply(&zone, &batch).await {
        Ok(()) => Out::Done(format!(
            "{} created, {} updated, {} already right",
            batch.posts.len(),
            batch.patches.len(),
            want.len() - batch.posts.len() - batch.patches.len()
        )),
        Err(e) => cf_fail(e),
    }
}

async fn step_verify(env: &Env<'_>, d: &Dom) -> Out {
    let pm = match account(env).await {
        Ok(p) => p,
        Err(o) => return o,
    };
    let id = d.pm_domain.unwrap_or(0);
    let mut info = match pm.get_domain(id).await {
        Ok(i) => i,
        Err(e) => return pm_fail(e),
    };
    if !info.dkim_verified {
        info = match pm.verify_dkim(id).await {
            Ok(i) => i,
            Err(e) => return pm_fail(e),
        };
    }
    if !info.return_path_verified {
        info = match pm.verify_return_path(id).await {
            Ok(i) => i,
            Err(e) => return pm_fail(e),
        };
    }
    let yn = |b: bool| if b { "verified" } else { "not yet" };
    if info.dkim_verified && info.return_path_verified {
        Out::Done("DKIM and Return-Path verified".into())
    } else {
        Out::Wait(format!(
            "Postmark cannot see the DNS records yet (DKIM: {}, Return-Path: {}). Propagation can take a few minutes; setup retries on its own.",
            yn(info.dkim_verified),
            yn(info.return_path_verified)
        ))
    }
}

async fn step_inbound_domain(env: &Env<'_>, d: &Dom) -> Out {
    match mail_settings(env, d) {
        Ok(m) if m.mode == "direct" => return Out::Done("not used: mail arrives directly".into()),
        Ok(_) => {}
        Err(o) => return o,
    }
    let pm = match account(env).await {
        Ok(p) => p,
        Err(o) => return o,
    };
    let id = d.server.unwrap_or(0);
    match pm.get_server(id).await {
        Ok(s) if s.inbound_domain == d.inbound_name => {
            return Out::Done(format!("inbound domain {}", d.inbound_name));
        }
        Err(e) => return pm_fail(e),
        Ok(_) => {}
    }
    match pm.set_inbound_domain(id, &d.inbound_name).await {
        Ok(_) => Out::Done(format!("inbound domain {}", d.inbound_name)),
        // 610: Postmark does not see the MX record yet.
        Err(e) if e.code() == Some(610) => Out::Wait(format!(
            "Postmark cannot see the MX record for {} yet; setup retries on its own.",
            d.inbound_name
        )),
        Err(e) => pm_fail(e),
    }
}

async fn step_webhooks(env: &Env<'_>, d: &Dom) -> Out {
    let tok = match token(
        env,
        &server_token_name(&d.name),
        "The Postmark server token",
    ) {
        Ok(t) => t,
        Err(o) => return o,
    };
    let pass = match hook_secret(env, &d.name) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let user = d.name.as_str();
    let (pm, url) = (Pm::server(&env.cfg.pm_base, &tok), events_url(env));
    match pm.webhooks("outbound").await {
        Ok(list) => match list.iter().find(|w| w.url == url) {
            Some(w) if w.delivery && w.bounce && w.spam_complaint => {
                Out::Done("delivery, bounce and spam-complaint webhook present".into())
            }
            Some(w) => match pm.update_webhook(w.id, &url, "outbound", user, &pass).await {
                Ok(_) => Out::Done("webhook triggers corrected".into()),
                Err(e) => pm_fail(e),
            },
            None => match pm.create_webhook(&url, "outbound", user, &pass).await {
                Ok(_) => Out::Done("webhook created".into()),
                Err(e) => pm_fail(e),
            },
        },
        Err(e) => pm_fail(e),
    }
}

/// Run every step that is not finished, in order, and save the report.
pub async fn run(env: &Env<'_>, domain_id: u32) -> Result<Report> {
    let mut d = load(env.store, domain_id)?;
    let mut report = Report {
        at: now(),
        steps: vec![],
    };
    macro_rules! step {
        ($i:expr, $out:expr) => {{
            let (status, message) = match $out {
                Out::Done(m) => (Status::Done, m),
                Out::Wait(m) => (Status::Waiting, m),
                Out::Stop(s, m) => (s, m),
            };
            let ok = status == Status::Done;
            report.steps.push(StepReport {
                step: STEPS[$i].into(),
                status,
                message,
            });
            if !ok {
                save(
                    env.store,
                    domain_id,
                    "setup",
                    serde_json::to_string(&report)?,
                )?;
                return Ok(report);
            }
        }};
    }
    step!(0, step_zone(env, &mut d).await);
    step!(1, step_server(env, &mut d).await);
    step!(2, step_domain(env, &mut d).await);
    step!(3, step_inbound(env, &d).await);
    step!(4, step_dns(env, &d).await);
    step!(5, step_verify(env, &d).await);
    step!(6, step_inbound_domain(env, &d).await);
    step!(7, step_webhooks(env, &d).await);
    step!(8, step_mail_dns(env, &d).await);
    step!(9, step_web(env, &d).await);
    save(
        env.store,
        domain_id,
        "setup",
        serde_json::to_string(&report)?,
    )?;
    Ok(report)
}

/// What the domain should have in DNS now, from Postmark's current values and the domain's settings.
async fn wanted_all(env: &Env<'_>, d: &Dom, pm: &Pm) -> std::result::Result<Vec<Desired>, String> {
    let info = pm
        .get_domain(d.pm_domain.unwrap_or(0))
        .await
        .map_err(|e| e.to_string())?;
    let mail = env.store.domain_mail(d.id).map_err(|e| e.to_string())?;
    let mut want = desired_records(
        d,
        mx_records(d, &mail, env.cfg.mx_host.as_deref())?,
        &info.dkim_host,
        &info.dkim_value,
        &info.return_path_domain,
        &info.return_path_cname,
        autodiscover_target(env).as_deref(),
    );
    want.extend(mail_dns_records(env, d, &mail));
    Ok(want)
}

/// The Cloudflare client, the zone and every record of the domain that carries one of our comments.
async fn tagged_records(
    env: &Env<'_>,
    d: &Dom,
) -> std::result::Result<(Cloudflare, String, Vec<crate::cloudflare::Record>), String> {
    let tok = match token(env, "cloudflare_token", "The Cloudflare API token") {
        Ok(t) => t,
        Err(Out::Stop(_, m)) => return Err(m),
        Err(_) => return Err("no Cloudflare token".into()),
    };
    let zone = d
        .zone
        .clone()
        .ok_or("the setup has not found the Cloudflare zone yet")?;
    let cf = Cloudflare::new(&env.cfg.cf_base, &tok);
    let recs = cf.tagged(&zone, &d.name).await.map_err(|e| e.to_string())?;
    Ok((cf, zone, recs))
}

async fn pm_account(env: &Env<'_>) -> std::result::Result<Pm, String> {
    match account(env).await {
        Ok(p) => Ok(p),
        Err(Out::Stop(_, m)) => Err(m),
        Err(_) => Err("no Postmark account token".into()),
    }
}

/// Records this server owns that the domain no longer needs (after a mode change or a switched-off feature). SPF, DMARC
/// and CAA are listed only with `with_policy`.
pub async fn cleanup_list(
    env: &Env<'_>,
    domain_id: u32,
    with_policy: bool,
) -> std::result::Result<Vec<crate::cloudflare::Record>, String> {
    let d = load(env.store, domain_id).map_err(|e| e.to_string())?;
    let (_, _, tagged) = tagged_records(env, &d).await?;
    let want = wanted_all(env, &d, &pm_account(env).await?).await?;
    Ok(
        crate::dnsmgr::unwanted(&env.cfg.owner, &d.name, &tagged, &want, with_policy)
            .into_iter()
            .cloned()
            .collect(),
    )
}

/// Delete the listed records. The list is worked out again here and `ids` only picks from it, so a forged id deletes nothing.
pub async fn cleanup_apply(
    env: &Env<'_>,
    domain_id: u32,
    ids: &[String],
    with_policy: bool,
) -> std::result::Result<usize, String> {
    let d = load(env.store, domain_id).map_err(|e| e.to_string())?;
    let (cf, zone, tagged) = tagged_records(env, &d).await?;
    let want = wanted_all(env, &d, &pm_account(env).await?).await?;
    let list = crate::dnsmgr::unwanted(&env.cfg.owner, &d.name, &tagged, &want, with_policy);
    let chosen: Vec<&crate::cloudflare::Record> =
        list.into_iter().filter(|r| ids.contains(&r.id)).collect();
    let batch = crate::dnsmgr::removal(&env.cfg.owner, &chosen)?;
    cf.apply(&zone, &batch).await.map_err(|e| e.to_string())?;
    env.store.audit(
        "admin",
        &format!(
            "dns clean-up for {}: deleted {} record(s)",
            d.name,
            chosen.len()
        ),
    );
    Ok(chosen.len())
}

/// Records of the domain tagged by another host name or the old host-less comment: what "take over" would re-tag.
pub async fn takeover_list(
    env: &Env<'_>,
    domain_id: u32,
) -> std::result::Result<Vec<crate::cloudflare::Record>, String> {
    let d = load(env.store, domain_id).map_err(|e| e.to_string())?;
    let (_, _, tagged) = tagged_records(env, &d).await?;
    Ok(
        crate::dnsmgr::foreign_tags(&env.cfg.owner, &d.name, &tagged)
            .into_iter()
            .cloned()
            .collect(),
    )
}

/// Re-tag them with this server's comment (only the comment changes).
pub async fn takeover_apply(env: &Env<'_>, domain_id: u32) -> std::result::Result<usize, String> {
    let d = load(env.store, domain_id).map_err(|e| e.to_string())?;
    let (cf, zone, tagged) = tagged_records(env, &d).await?;
    let recs = crate::dnsmgr::foreign_tags(&env.cfg.owner, &d.name, &tagged);
    cf.apply(&zone, &crate::dnsmgr::retag(&env.cfg.owner, &recs))
        .await
        .map_err(|e| e.to_string())?;
    env.store.audit(
        "admin",
        &format!(
            "dns take-over for {}: re-tagged {} record(s)",
            d.name,
            recs.len()
        ),
    );
    Ok(recs.len())
}

#[derive(Debug, PartialEq)]
pub struct DriftRow {
    pub what: String,
    pub ok: bool,
    pub detail: String,
}

/// Read-only comparison of what we want against what Cloudflare and Postmark have now.
pub async fn drift(env: &Env<'_>, domain_id: u32) -> Result<Vec<DriftRow>> {
    let d = load(env.store, domain_id)?;
    let row = |what: &str, ok: bool, detail: &str| DriftRow {
        what: what.into(),
        ok,
        detail: detail.into(),
    };
    let (Some(zone), Some(server), Some(dom_id)) = (d.zone.clone(), d.server, d.pm_domain) else {
        return Ok(vec![row(
            "Setup",
            false,
            "The setup has not been completed yet.",
        )]);
    };
    let (pm, tok) = match (
        account(env).await,
        token(env, "cloudflare_token", "The Cloudflare API token"),
    ) {
        (Ok(p), Ok(t)) => (p, t),
        (Err(Out::Stop(_, m)), _) | (_, Err(Out::Stop(_, m))) => {
            return Ok(vec![row("Tokens", false, &m)]);
        }
        _ => return Ok(vec![]),
    };
    let mut out = vec![];
    let info = pm.get_domain(dom_id).await.map_err(|e| e.to_string())?;
    let mail = env.store.domain_mail(d.id).map_err(|e| e.to_string())?;
    let mut want = desired_records(
        &d,
        mx_records(&d, &mail, env.cfg.mx_host.as_deref())?,
        &info.dkim_host,
        &info.dkim_value,
        &info.return_path_domain,
        &info.return_path_cname,
        autodiscover_target(env).as_deref(),
    );
    want.extend(mail_dns_records(env, &d, &mail));
    let have = existing(&Cloudflare::new(&env.cfg.cf_base, &tok), &zone, &want)
        .await
        .map_err(|e| e.to_string())?;
    for (w, state) in compare(&env.cfg.owner, &want, &have) {
        let label = format!("DNS {} {}", w.kind, w.name);
        out.push(match state {
            Drift::Ok => row(&label, true, "as expected"),
            Drift::Adopt(_) => row(
                &label,
                true,
                "right value; the comment is re-tagged on the next run",
            ),
            Drift::Missing => row(&label, false, "missing"),
            Drift::Changed(c) => row(&label, false, &format!("changed (now {c})")),
            Drift::Conflict(m) => row(&label, false, &m),
        });
    }
    let srv = pm.get_server(server).await.map_err(|e| e.to_string())?;
    let hook_ok = inbound_hook_url(env, &d.name).is_ok_and(|u| u == srv.inbound_hook_url);
    out.push(row(
        "Postmark inbound hook",
        hook_ok,
        if hook_ok {
            "points at this server"
        } else {
            "differs from this server's address"
        },
    ));
    out.push(row(
        "Postmark raw email and spam threshold",
        srv.raw_email && srv.spam_threshold == NEVER_BLOCK_SPAM,
        &format!(
            "raw email {}, threshold {}",
            srv.raw_email, srv.spam_threshold
        ),
    ));
    out.push(row(
        "Postmark inbound domain",
        srv.inbound_domain == d.inbound_name,
        &srv.inbound_domain,
    ));
    out.push(row(
        "DKIM and Return-Path",
        info.dkim_verified && info.return_path_verified,
        &format!(
            "DKIM {}, Return-Path {}",
            info.dkim_verified, info.return_path_verified
        ),
    ));
    let hooks = match token(
        env,
        &server_token_name(&d.name),
        "The Postmark server token",
    ) {
        Ok(t) => Pm::server(&env.cfg.pm_base, &t)
            .webhooks("outbound")
            .await
            .map_err(|e| e.to_string())?,
        Err(_) => vec![],
    };
    let url = events_url(env);
    out.push(row(
        "Postmark webhook",
        hooks
            .iter()
            .any(|w| w.url == url && w.delivery && w.bounce && w.spam_complaint),
        &url,
    ));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cloudflare::tests as cfm, pm_admin::tests as pmm};
    /// The default owner of `Integrations` in these tests.
    const OWNER: &str = "managed by postmark2jmap @ localhost";
    use serde_json::json;

    struct Rig {
        store: Store,
        vault: Vault,
        cfg: Integrations,
        cf: cfm::S,
        pm: pmm::S,
        id: u32,
        _dir: tempfile::TempDir,
    }

    async fn rig(tokens: bool) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = dir.path().join("key");
        crate::secrets::generate_key_file(&key).unwrap();
        let vault = Vault::from_file(&key).unwrap();
        let (cf, pm): (cfm::S, pmm::S) = (Default::default(), Default::default());
        let cfg = Integrations {
            cf_base: cfm::serve(cf.clone()).await.base.clone(),
            pm_base: pmm::serve(pm.clone()).await,
            ..Default::default()
        };
        if tokens {
            vault.put(&store, "cloudflare_token", "good-token").unwrap();
            vault
                .put(&store, "postmark_account_token", pmm::ACCOUNT)
                .unwrap();
        }
        let id = store.create_domain("example.com").unwrap();
        Rig {
            store,
            vault,
            cfg,
            cf,
            pm,
            id,
            _dir: dir,
        }
    }

    fn env(r: &Rig) -> Env<'_> {
        Env {
            store: &r.store,
            vault: &r.vault,
            cfg: &r.cfg,
            public_base: "https://mail.test",
        }
    }

    fn statuses(r: &Report) -> Vec<(String, Status)> {
        r.steps.iter().map(|s| (s.step.clone(), s.status)).collect()
    }

    #[tokio::test]
    async fn missing_tokens_block_the_first_step_and_touch_nothing() {
        let r = rig(false).await;
        let rep = run(&env(&r), r.id).await.unwrap();
        assert_eq!(
            statuses(&rep),
            vec![("Cloudflare zone".to_string(), Status::Blocked)]
        );
        assert!(
            rep.steps[0]
                .message
                .contains("Cloudflare API token is not set")
        );
        assert!(r.pm.lock().unwrap().servers.is_empty() && r.cf.lock().unwrap().batches.is_empty());
    }

    #[tokio::test]
    async fn exchange_adds_an_autodiscover_cname_and_never_overwrites_a_foreign_one() {
        let mut r = rig(true).await;
        // off: the three Postmark records only
        run(&env(&r), r.id).await.unwrap();
        assert_eq!(r.cf.lock().unwrap().records.len(), 3);
        // on: one more, a CNAME to the mail host, owned by us
        r.cfg.exchange = true;
        run(&env(&r), r.id).await.unwrap();
        {
            let cf = r.cf.lock().unwrap();
            assert!(
                cf.records.iter().any(|x| x["type"] == "CNAME"
                    && x["name"] == "autodiscover.example.com"
                    && x["content"] == "mail.test"
                    && x["comment"] == OWNER
                    && x["proxied"] == false),
                "{:?}",
                cf.records
            );
            assert!(cf.records.iter().any(|x| x["type"] == "CNAME"
                && x["name"] == "exchange.example.com"
                && x["content"] == "mail.test"));
            assert_eq!(cf.records.len(), 5);
        }
        // a second run changes nothing
        run(&env(&r), r.id).await.unwrap();
        assert_eq!(r.cf.lock().unwrap().records.len(), 5);
        // somebody else's autodiscover record is reported and left alone
        let r2 = rig(true).await;
        r2.cf.lock().unwrap().records.push(serde_json::json!({"id": "x1", "type": "CNAME", "name": "autodiscover.example.com", "content": "elsewhere.example.net", "comment": "someone"}));
        let mut r2 = r2;
        r2.cfg.exchange = true;
        let rep = run(&env(&r2), r2.id).await.unwrap();
        assert!(
            rep.steps
                .iter()
                .any(|s| s.status == Status::Blocked
                    && s.message.contains("autodiscover.example.com")),
            "{rep:?}"
        );
        assert!(
            r2.cf
                .lock()
                .unwrap()
                .records
                .iter()
                .any(|x| x["id"] == "x1" && x["content"] == "elsewhere.example.net")
        );
    }

    #[tokio::test]
    async fn full_run_waits_for_dns_then_finishes_and_is_idempotent() {
        let r = rig(true).await;
        // first pass: everything we control is done; Postmark cannot see the DNS yet, so the run waits (not an error)
        let rep = run(&env(&r), r.id).await.unwrap();
        assert_eq!(rep.steps.len(), 6);
        assert!(
            rep.steps[..5].iter().all(|s| s.status == Status::Done),
            "{rep:?}"
        );
        assert!(
            rep.waiting()
                && !rep.ready()
                && rep.steps[5]
                    .message
                    .contains("cannot see the DNS records yet"),
            "{rep:?}"
        );
        {
            let (cf, pm) = (r.cf.lock().unwrap(), r.pm.lock().unwrap());
            assert_eq!(cf.records.len(), 3);
            assert!(
                cf.records
                    .iter()
                    .all(|x| x["comment"] == OWNER && x["ttl"] == 1)
            );
            assert!(cf.records.iter().any(|x| x["type"] == "MX"
                && x["name"] == "example.com"
                && x["content"] == "inbound.postmarkapp.com"
                && x["priority"] == 10));
            assert!(cf.records.iter().any(|x| x["type"] == "TXT"
                && x["name"] == "20250101pm._domainkey.example.com"
                && x["content"] == "k=rsa; p=ABC"));
            assert!(cf.records.iter().any(|x| x["type"] == "CNAME"
                && x["name"] == "pm-bounces.example.com"
                && x["content"] == "pm.mtasv.net"
                && x["proxied"] == false));
            assert_eq!(
                (
                    pm.servers[0]["InboundHookUrl"].as_str(),
                    pm.servers[0]["RawEmailEnabled"].as_bool(),
                    pm.servers[0]["InboundSpamThreshold"].as_u64()
                ),
                (
                    Some(
                        format!(
                            "https://example.com:{}@mail.test/hooks/inbound",
                            r.vault
                                .get(&r.store, "pm_hook_secret/example.com")
                                .unwrap()
                                .unwrap()
                        )
                        .as_str()
                    ),
                    Some(true),
                    Some(30)
                )
            );
            assert!(pm.webhooks.is_empty() && pm.servers[0]["InboundDomain"] == ""); // not yet: they come after verification
        }
        // the server token is in the vault, not in the clear
        assert_eq!(
            r.vault
                .get(&r.store, "pm_server_token/example.com")
                .unwrap()
                .as_deref(),
            Some(pmm::SERVER)
        );

        // DNS and MX become visible: the next run completes
        {
            let mut pm = r.pm.lock().unwrap();
            pm.dns_visible = true;
            pm.mx_visible = true;
        }
        let rep = run(&env(&r), r.id).await.unwrap();
        assert!(rep.ready(), "{rep:?}");
        assert_eq!(
            r.pm.lock().unwrap().servers[0]["InboundDomain"],
            "example.com"
        );
        assert_eq!(r.pm.lock().unwrap().webhooks.len(), 1);
        assert!(last_report(&r.store, r.id).unwrap().unwrap().ready());

        // running again changes nothing anywhere
        // one guard per mutex per statement: locking the same std Mutex twice in one expression deadlocks
        let snap = || {
            let (cf, pm) = (r.cf.lock().unwrap(), r.pm.lock().unwrap());
            (
                cf.batches.len(),
                cf.records.len(),
                pm.servers.len(),
                pm.domains.len(),
                pm.webhooks.len(),
            )
        };
        let before = snap();
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        assert_eq!(before, snap());
    }

    #[tokio::test]
    async fn a_foreign_mx_record_stops_the_run_and_nothing_is_overwritten() {
        let r = rig(true).await;
        r.cf.lock().unwrap().records.push(json!({"id": "old", "type": "MX", "name": "example.com", "content": "aspmx.l.google.com", "priority": 1}));
        let rep = run(&env(&r), r.id).await.unwrap();
        assert_eq!(rep.steps.len(), 5);
        let last = rep.steps.last().unwrap();
        assert_eq!(last.status, Status::Blocked);
        assert!(
            last.message.contains("aspmx.l.google.com")
                && last.message.contains("Nothing was changed")
                && last.message.contains("subdomain"),
            "{last:?}"
        );
        let (cf, pm) = (r.cf.lock().unwrap(), r.pm.lock().unwrap());
        assert_eq!(
            (cf.records.len(), cf.batches.len(), pm.webhooks.len()),
            (1, 0, 0)
        ); // not even the DKIM and CNAME were written
        assert_eq!(cf.records[0]["content"], "aspmx.l.google.com");
    }

    fn visible(r: &Rig) {
        r.pm.lock().unwrap().dns_visible = true;
        r.pm.lock().unwrap().mx_visible = true;
    }

    fn set_mode(r: &Rig, mode: &str) {
        let mut m = r.store.domain_mail(r.id).unwrap();
        m.mode = mode.into();
        r.store.set_domain_mail(r.id, &m).unwrap();
    }

    fn mx_of(r: &Rig) -> Vec<(String, i64)> {
        let mut v: Vec<_> =
            r.cf.lock()
                .unwrap()
                .records
                .iter()
                .filter(|x| x["type"] == "MX")
                .map(|x| {
                    (
                        x["content"].as_str().unwrap().to_string(),
                        x["priority"].as_i64().unwrap(),
                    )
                })
                .collect();
        v.sort_by_key(|x| x.1);
        v
    }

    #[tokio::test]
    async fn moving_to_direct_demotes_our_postmark_mx_and_cleanup_removes_only_what_is_ours_and_unwanted()
     {
        let mut r = rig(true).await;
        visible(&r);
        r.cfg.mx_host = Some("mx.example.net".into());
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        assert_eq!(mx_of(&r), [("inbound.postmarkapp.com".to_string(), 10)]);
        // records that are not ours must survive everything below
        {
            let mut cf = r.cf.lock().unwrap();
            cf.records.push(json!({"id": "f1", "type": "TXT", "name": "hand.example.com", "content": "mine", "comment": "hand made"}));
            cf.records.push(json!({"id": "f2", "type": "TXT", "name": "old.example.com", "content": "x", "comment": "managed by postmark2jmap @ other.example"}));
            cf.records.push(
                json!({"id": "f3", "type": "TXT", "name": "plain.example.com", "content": "x"}),
            );
        }
        // both: ours first, Postmark behind it
        set_mode(&r, "both");
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        assert_eq!(
            mx_of(&r),
            [
                ("mx.example.net".to_string(), 10),
                ("inbound.postmarkapp.com".to_string(), 20)
            ]
        );
        assert!(
            cleanup_list(&env(&r), r.id, false)
                .await
                .unwrap()
                .is_empty(),
            "everything is still wanted"
        );
        // direct: Postmark's MX is demoted at once, then offered for removal
        set_mode(&r, "direct");
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        assert_eq!(
            mx_of(&r),
            [
                ("mx.example.net".to_string(), 10),
                ("inbound.postmarkapp.com".to_string(), 90)
            ]
        );
        let list = cleanup_list(&env(&r), r.id, false).await.unwrap();
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0].content, "inbound.postmarkapp.com");
        // forged ids (foreign, other host's, a wanted record) change nothing; the real one is deleted
        let mut ids = vec![
            "f1".to_string(),
            "f2".into(),
            "f3".into(),
            list[0].id.clone(),
        ];
        ids.extend(
            r.cf.lock()
                .unwrap()
                .records
                .iter()
                .filter(|x| x["type"] == "CAA")
                .map(|x| x["id"].as_str().unwrap().to_string()),
        );
        assert_eq!(cleanup_apply(&env(&r), r.id, &ids, false).await.unwrap(), 1);
        assert_eq!(mx_of(&r), [("mx.example.net".to_string(), 10)]);
        let cf = r.cf.lock().unwrap();
        for id in ["f1", "f2", "f3"] {
            assert!(
                cf.records.iter().any(|x| x["id"] == id),
                "{id} must survive"
            );
        }
        assert!(cf.records.iter().any(|x| x["type"] == "CAA"));
    }

    #[tokio::test]
    async fn take_over_retags_records_of_an_old_host_name_and_nothing_else() {
        let r = rig(true).await;
        visible(&r);
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        {
            let mut cf = r.cf.lock().unwrap();
            for x in cf.records.iter_mut().filter(|x| x["type"] == "MX") {
                x["comment"] = json!("managed by postmark2jmap @ old.example");
            }
            cf.records.push(json!({"id": "f1", "type": "TXT", "name": "hand.example.com", "content": "mine", "comment": "hand made"}));
        }
        let list = takeover_list(&env(&r), r.id).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(takeover_apply(&env(&r), r.id).await.unwrap(), 1);
        let cf = r.cf.lock().unwrap();
        let mx = cf.records.iter().find(|x| x["type"] == "MX").unwrap();
        assert_eq!(
            (mx["comment"].as_str(), mx["content"].as_str()),
            (Some(OWNER), Some("inbound.postmarkapp.com"))
        );
        assert_eq!(
            cf.records.iter().find(|x| x["id"] == "f1").unwrap()["comment"],
            "hand made"
        );
        assert!(
            r.store
                .recent_audit(5)
                .unwrap()
                .iter()
                .any(|a| a.2.contains("take-over"))
        );
    }

    #[tokio::test]
    async fn a_foreign_spf_waits_for_the_owner_shows_the_merge_and_never_stops_mail() {
        let r = rig(true).await;
        visible(&r);
        let spf = "v=spf1 include:_spf.google.com -all";
        r.cf.lock()
            .unwrap()
            .records
            .push(json!({"id": "s", "type": "TXT", "name": "example.com", "content": spf}));
        let rep = run(&env(&r), r.id).await.unwrap();
        assert!(rep.ready(), "mail setup is complete: {rep:?}");
        let last = rep.steps.last().unwrap();
        assert_eq!(
            (last.step.as_str(), last.status),
            ("Mail DNS", Status::Blocked)
        );
        assert!(
            last.message
                .contains("v=spf1 include:_spf.google.com include:spf.mtasv.net -all"),
            "{last:?}"
        );
        let cf = r.cf.lock().unwrap();
        // nothing of mail DNS was written, and the foreign record is as it was
        assert!(cf.records.iter().all(|x| x["name"] != "_dmarc.example.com"));
        assert_eq!(
            cf.records.iter().find(|x| x["id"] == "s").unwrap()["content"],
            spf
        );
    }

    #[tokio::test]
    async fn web_hostnames_become_servanago_sites_and_the_exchange_cnames_give_way() {
        use crate::servanago::tests as sg;
        let mut r = rig(true).await;
        visible(&r);
        let mock: sg::S = Default::default();
        r.cfg.servanago_url = sg::serve(mock.clone()).await;
        r.cfg.mx_host = Some("mx.example.net".into());
        r.cfg.exchange = true;
        r.cfg.public_ip = Some("192.0.2.10".into());
        r.vault.put(&r.store, "servanago_token", sg::TOKEN).unwrap();
        set_mode(&r, "direct");
        let rep = run(&env(&r), r.id).await.unwrap();
        assert!(rep.ready(), "{rep:?}");
        assert_eq!(rep.steps[9].status, Status::Done, "{rep:?}");
        {
            let m = mock.lock().unwrap();
            let hosts: Vec<_> = m.sites.iter().map(|s| s["hostnames"].to_string()).collect();
            assert_eq!(m.sites.len(), 2, "{hosts:?}");
            assert!(hosts.iter().any(|h| h.contains("autodiscover.example.com")
                && h.contains("exchange.example.com")
                && h.contains("mta-sts.example.com")));
            let mailhost = m
                .sites
                .iter()
                .find(|s| s["notes"].as_str().unwrap().ends_with("role: mailhost"))
                .unwrap();
            assert_eq!(mailhost["cert_export"], true);
            assert_eq!(mailhost["upstream"], "127.0.0.1:8080");
        }
        // ServanaGo writes those names' addresses: we write no CNAME for them
        assert!(
            r.cf.lock()
                .unwrap()
                .records
                .iter()
                .all(|x| x["type"] != "CNAME" || x["name"] == "pm-bounces.example.com")
        );
        // a second run changes nothing there
        let w = mock.lock().unwrap().writes;
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        assert_eq!(mock.lock().unwrap().writes, w);
        // ServanaGo being down is a wait, not a failure
        mock.lock().unwrap().down = true;
        let rep = run(&env(&r), r.id).await.unwrap();
        assert_eq!(rep.steps[9].status, Status::Waiting, "{rep:?}");
        assert!(rep.ready(), "mail setup is unaffected");
    }

    async fn blocked_on_foreign_spf(r: &Rig, spf: &str) -> i64 {
        r.cf.lock()
            .unwrap()
            .records
            .push(json!({"id": "s", "type": "TXT", "name": "example.com", "content": spf}));
        let rep = run(&env(r), r.id).await.unwrap();
        assert_eq!(rep.steps.last().unwrap().status, Status::Blocked, "{rep:?}");
        let open = r.store.dns_proposals(r.id).unwrap();
        assert_eq!(open.len(), 1);
        open[0].id
    }

    #[tokio::test]
    async fn adopting_a_proposal_rewrites_the_foreign_spf_as_ours_and_the_next_run_finishes() {
        let r = rig(true).await;
        visible(&r);
        let id = blocked_on_foreign_spf(&r, "v=spf1 include:_spf.google.com -all").await;
        assert_eq!(
            adopt_proposal(&env(&r), r.id, id, None).await.unwrap(),
            Adopted::Done
        );
        {
            let cf = r.cf.lock().unwrap();
            let s = cf.records.iter().find(|x| x["id"] == "s").unwrap();
            assert_eq!(
                s["content"],
                "v=spf1 include:_spf.google.com include:spf.mtasv.net -all"
            );
            assert_eq!(s["comment"], OWNER);
        }
        assert!(r.store.dns_proposals(r.id).unwrap().is_empty());
        let rep = run(&env(&r), r.id).await.unwrap();
        assert_eq!(rep.steps.last().unwrap().status, Status::Done, "{rep:?}");
        assert!(
            r.store
                .recent_audit(5)
                .unwrap()
                .iter()
                .any(|a| a.2.contains("adopted"))
        );
    }

    #[tokio::test]
    async fn adopt_refuses_when_the_record_changed_since_the_proposal_and_writes_nothing() {
        let r = rig(true).await;
        visible(&r);
        let id = blocked_on_foreign_spf(&r, "v=spf1 include:_spf.google.com -all").await;
        // someone edits the record before the owner clicks
        r.cf.lock()
            .unwrap()
            .records
            .iter_mut()
            .find(|x| x["id"] == "s")
            .unwrap()["content"] = json!("v=spf1 include:other.example -all");
        assert_eq!(
            adopt_proposal(&env(&r), r.id, id, None).await.unwrap(),
            Adopted::Changed
        );
        assert_eq!(
            r.cf.lock()
                .unwrap()
                .records
                .iter()
                .find(|x| x["id"] == "s")
                .unwrap()["content"],
            "v=spf1 include:other.example -all"
        );
        assert!(
            adopt_proposal(&env(&r), r.id, id, None).await.is_err(),
            "no longer open"
        );
        // the next run proposes again from what is there now
        run(&env(&r), r.id).await.unwrap();
        let open = r.store.dns_proposals(r.id).unwrap();
        assert!(
            open[0].proposed.contains("include:other.example")
                && open[0].proposed.contains("spf.mtasv.net")
        );
    }

    #[tokio::test]
    async fn an_edited_proposal_is_validated_and_a_skip_stops_the_asking_without_changing_anything()
    {
        let r = rig(true).await;
        visible(&r);
        let id = blocked_on_foreign_spf(&r, "v=spf1 -all").await;
        for bad in ["hello", "v=spf1 a mx a mx a mx a mx a mx a ~all"] {
            assert!(
                adopt_proposal(&env(&r), r.id, id, Some(bad)).await.is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            r.cf.lock()
                .unwrap()
                .records
                .iter()
                .find(|x| x["id"] == "s")
                .unwrap()["content"],
            "v=spf1 -all"
        );
        skip_proposal(&env(&r), r.id, id).unwrap();
        let rep = run(&env(&r), r.id).await.unwrap();
        let last = &rep.steps[8];
        assert_eq!(last.status, Status::Done, "{last:?}");
        assert!(last.message.contains("skipped"), "{last:?}");
        assert_eq!(
            r.cf.lock()
                .unwrap()
                .records
                .iter()
                .find(|x| x["id"] == "s")
                .unwrap()["content"],
            "v=spf1 -all"
        );
    }

    #[tokio::test]
    async fn a_foreign_spf_that_already_has_our_include_asks_nothing() {
        let r = rig(true).await;
        visible(&r);
        r.cf.lock().unwrap().records.push(json!({"id": "s", "type": "TXT", "name": "example.com", "content": "v=spf1 include:spf.mtasv.net -all"}));
        let rep = run(&env(&r), r.id).await.unwrap();
        assert_eq!(rep.steps.last().unwrap().status, Status::Done, "{rep:?}");
        assert!(r.store.dns_proposals(r.id).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_direct_domain_gets_our_mx_alone_and_the_mail_records_for_it() {
        let mut r = rig(true).await;
        visible(&r);
        r.cfg.mx_host = Some("mx.example.net".into());
        let ann = r.store.create_account("ann@example.com").unwrap();
        r.store
            .set_domain_mail(
                r.id,
                &DomainMail {
                    mode: "direct".into(),
                    report_account: Some(ann),
                    ..Default::default()
                },
            )
            .unwrap();
        let rep = run(&env(&r), r.id).await.unwrap();
        assert!(rep.ready() && rep.steps.len() == 10, "{rep:?}");
        assert_eq!(rep.steps[3].message, "not used: mail arrives directly");
        // the MTA-STS host and the mail host need ServanaGo, and there is no token here
        assert_eq!(rep.steps[9].status, Status::Blocked);
        assert!(rep.steps[9].message.contains("need ServanaGo"), "{rep:?}");
        let cf = r.cf.lock().unwrap();
        let mx: Vec<_> = cf.records.iter().filter(|x| x["type"] == "MX").collect();
        assert_eq!(mx.len(), 1);
        assert_eq!(
            (mx[0]["content"].as_str(), mx[0]["priority"].as_i64()),
            (Some("mx.example.net"), Some(10))
        );
        let txt = |n: &str| {
            cf.records
                .iter()
                .find(|x| x["name"] == n)
                .map(|x| x["content"].as_str().unwrap().to_string())
        };
        assert_eq!(
            txt("_dmarc.example.com").as_deref(),
            Some("v=DMARC1; p=none; rua=mailto:dmarc@example.com")
        );
        assert_eq!(
            txt("_smtp._tls.example.com").as_deref(),
            Some("v=TLSRPTv1; rua=mailto:tlsrpt@example.com")
        );
        assert!(
            txt("_mta-sts.example.com")
                .unwrap()
                .starts_with("v=STSv1; id=")
        );
        assert!(
            cf.records
                .iter()
                .any(|x| x["type"] == "CAA" && x["data"]["value"] == "letsencrypt.org")
        );
        assert!(cf.records.iter().all(|x| x["comment"] == OWNER));
    }

    #[tokio::test]
    async fn direct_mode_without_a_mail_host_name_stops_before_writing_anything() {
        let r = rig(true).await;
        r.store
            .set_domain_mail(
                r.id,
                &DomainMail {
                    mode: "both".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let rep = run(&env(&r), r.id).await.unwrap();
        let last = rep.steps.last().unwrap();
        assert_eq!(last.status, Status::Blocked);
        assert!(last.message.contains("P2J_MX_HOSTNAME"), "{last:?}");
        assert!(r.cf.lock().unwrap().records.is_empty());
    }

    #[tokio::test]
    async fn inbound_can_use_a_subdomain_and_only_a_subdomain_of_the_domain() {
        let r = rig(true).await;
        for bad in [
            "other.org",
            "evil-example.com",
            "example.com.evil.org",
            "bad name.example.com",
        ] {
            assert!(set_inbound_name(&r.store, r.id, bad).is_err(), "{bad}");
        }
        set_inbound_name(&r.store, r.id, "In.Example.com").unwrap();
        r.pm.lock().unwrap().dns_visible = true;
        r.pm.lock().unwrap().mx_visible = true;
        // an apex MX owned by someone else is no obstacle when inbound goes to the subdomain
        r.cf.lock().unwrap().records.push(json!({"id": "old", "type": "MX", "name": "example.com", "content": "aspmx.l.google.com", "priority": 1}));
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        let (cf, pm) = (r.cf.lock().unwrap(), r.pm.lock().unwrap());
        assert!(
            cf.records
                .iter()
                .any(|x| x["type"] == "MX" && x["name"] == "in.example.com")
        );
        assert!(
            cf.records
                .iter()
                .any(|x| x["name"] == "example.com" && x["content"] == "aspmx.l.google.com")
        ); // untouched
        assert_eq!(pm.servers[0]["InboundDomain"], "in.example.com");
    }

    #[tokio::test]
    async fn drift_is_reported_and_repaired_without_duplicates() {
        let r = rig(true).await;
        {
            let mut pm = r.pm.lock().unwrap();
            pm.dns_visible = true;
            pm.mx_visible = true;
        }
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        let rows = drift(&env(&r), r.id).await.unwrap();
        assert!(rows.iter().all(|x| x.ok), "{rows:?}");
        // someone edits the DKIM record and deletes the webhook
        r.cf.lock()
            .unwrap()
            .records
            .iter_mut()
            .find(|x| x["type"] == "TXT")
            .unwrap()["content"] = json!("k=rsa; p=TAMPERED");
        r.pm.lock().unwrap().webhooks.clear();
        let rows = drift(&env(&r), r.id).await.unwrap();
        let bad: Vec<&str> = rows
            .iter()
            .filter(|x| !x.ok)
            .map(|x| x.what.as_str())
            .collect();
        assert_eq!(bad.len(), 2, "{rows:?}");
        assert!(bad.iter().any(|w| w.contains("DNS TXT")) && bad.contains(&"Postmark webhook"));
        assert!(rows.iter().any(|x| x.detail.contains("TAMPERED")));
        // a re-run repairs both
        assert!(run(&env(&r), r.id).await.unwrap().ready());
        assert!(drift(&env(&r), r.id).await.unwrap().iter().all(|x| x.ok));
        assert_eq!(
            (
                r.cf.lock().unwrap().records.len(),
                r.pm.lock().unwrap().webhooks.len()
            ),
            (6, 1) // MX, DKIM, Return-Path, SPF, DMARC, CAA
        );
        // before any setup there is nothing to compare
        let fresh = r.store.create_domain("fresh.org").unwrap();
        assert!(!drift(&env(&r), fresh).await.unwrap()[0].ok);
    }

    #[tokio::test]
    async fn failures_are_classified_and_zones_are_found_through_their_parent() {
        let r = rig(true).await;
        // a missing zone needs a person; this app never creates zones
        let nz = r.store.create_domain("nozone.org").unwrap();
        let rep = run(&env(&r), nz).await.unwrap();
        assert_eq!(rep.steps[0].status, Status::Blocked);
        assert!(rep.steps[0].message.contains("never creates zones"));
        // mail.example.com lives in the example.com zone
        let sub = r.store.create_domain("mail.example.com").unwrap();
        let rep = run(&env(&r), sub).await.unwrap();
        assert!(
            rep.steps[0].status == Status::Done && rep.steps[0].message.contains("example.com"),
            "{rep:?}"
        );
        // a wrong Cloudflare token is a failure to fix, a rate limit just waits
        r.vault.put(&r.store, "cloudflare_token", "wrong").unwrap();
        let rep = run(&env(&r), r.id).await.unwrap();
        assert!(
            rep.steps[0].status == Status::Failed
                && rep.steps[0].message.contains("refused the token"),
            "{rep:?}"
        );
        r.vault
            .put(&r.store, "cloudflare_token", "good-token")
            .unwrap();
        r.pm.lock().unwrap().fail = Some((429, json!({"ErrorCode": 0, "Message": "slow"})));
        let rep = run(&env(&r), r.id).await.unwrap();
        assert_eq!(rep.steps.last().unwrap().status, Status::Waiting);
        assert!(rep.steps.last().unwrap().message.contains("rate limit"));
        // an account token Postmark rejects is a failure, with the reason shown
        r.pm.lock().unwrap().fail = None;
        r.vault
            .put(&r.store, "postmark_account_token", "bogus")
            .unwrap();
        let rep = run(&env(&r), r.id).await.unwrap();
        assert!(
            rep.steps[1].status == Status::Failed
                && rep.steps[1].message.contains("refused the token"),
            "{rep:?}"
        );
        // the public address must be https for Postmark
        r.vault
            .put(&r.store, "postmark_account_token", pmm::ACCOUNT)
            .unwrap();
        let rep = run(
            &Env {
                public_base: "http://mail.test",
                ..env(&r)
            },
            r.id,
        )
        .await
        .unwrap();
        assert!(
            rep.steps.last().unwrap().status == Status::Blocked
                && rep.steps.last().unwrap().message.contains("https://"),
            "{rep:?}"
        );
    }
}
