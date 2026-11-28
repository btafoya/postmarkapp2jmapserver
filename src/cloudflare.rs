//! Cloudflare DNS: find a zone, list records, apply a batch. Records this app creates carry an ownership
//! comment (`dnsmgr::Owner`), and records without it are never modified or deleted.
use crate::dnsmgr::{Own, Owner};
use serde::Deserialize;
use serde_json::{Value, json};

pub const DEFAULT_BASE: &str = "https://api.cloudflare.com/client/v4";

#[derive(Debug, PartialEq)]
pub enum CfError {
    /// 401/403: the token is wrong or lacks Zone:DNS:Edit for this zone.
    Auth(String),
    /// 429: retry after this many seconds.
    RateLimited(u64),
    Api(String),
    Network(String),
}

impl std::fmt::Display for CfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CfError::Auth(m) => write!(f, "Cloudflare refused the token: {m}"),
            CfError::RateLimited(s) => write!(f, "Cloudflare rate limit; retry in {s}s"),
            CfError::Api(m) => write!(f, "Cloudflare error: {m}"),
            CfError::Network(m) => write!(f, "cannot reach Cloudflare: {m}"),
        }
    }
}

impl std::error::Error for CfError {}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Zone {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Record {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub priority: Option<u16>,
    #[serde(default)]
    pub comment: Option<String>,
}

/// How a desired record finds its existing counterpart.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Key {
    /// One record per type and name (CNAME, DKIM TXT, the Postmark MX): other content there is changed if ours, a conflict if not.
    Name,
    /// A set of records at one name (MX with several priorities, CAA): the record is found by exact content.
    /// Foreign records of that type at the name, with none of ours, block it (never mixed into someone else's set).
    Set,
    /// One TXT per name that starts with this token (`v=spf1`, `v=DMARC1`); other TXT records there are invisible.
    Prefix(&'static str),
}

/// A record we want to exist.
#[derive(Clone, Debug, PartialEq)]
pub struct Desired {
    pub kind: String,
    pub name: String,
    pub content: String,
    pub priority: Option<u16>,
    pub key: Key,
}

impl Desired {
    pub fn new(kind: &str, name: &str, content: &str, priority: Option<u16>) -> Desired {
        Desired {
            kind: kind.into(),
            name: name.into(),
            content: content.into(),
            priority,
            key: Key::Name,
        }
    }

    pub fn key(mut self, key: Key) -> Desired {
        self.key = key;
        self
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Batch {
    pub deletes: Vec<String>,
    pub patches: Vec<Value>,
    pub posts: Vec<Value>,
}

impl Batch {
    pub fn is_empty(&self) -> bool {
        self.deletes.is_empty() && self.patches.is_empty() && self.posts.is_empty()
    }
}

#[derive(Debug, PartialEq)]
pub enum Drift {
    Ok,
    Missing,
    /// Ours, but with other content.
    Changed(String),
    /// Right content, but the record still carries the old host-less comment (id): only the comment is patched.
    Adopt(String),
    /// Something we do not own already sits at this name and type.
    Conflict(String),
}

pub(crate) fn norm(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .trim_end_matches('.')
        .to_lowercase()
}

/// This existing record is the one `d` describes: same type, name, content and priority.
pub(crate) fn is_wanted(d: &Desired, r: &Record) -> bool {
    same(d, r) && exact(d, r)
}

fn same(d: &Desired, r: &Record) -> bool {
    norm(&r.kind) == norm(&d.kind) && norm(&r.name) == norm(&d.name)
}

fn exact(d: &Desired, r: &Record) -> bool {
    norm(&r.content) == norm(&d.content)
        && r.priority == d.priority.or(r.priority.filter(|_| d.priority.is_none()))
}

/// The existing records this desired one is about, by its key.
fn candidates<'a>(d: &Desired, existing: &'a [Record]) -> Vec<&'a Record> {
    existing
        .iter()
        .filter(|r| same(d, r))
        .filter(|r| match d.key {
            Key::Prefix(p) => norm(&r.content).starts_with(&p.to_lowercase()),
            _ => true,
        })
        .collect()
}

/// The record `plan` patches for a `Changed` or `Adopt` state.
fn owned_target<'a>(owner: &Owner, d: &Desired, existing: &'a [Record]) -> Option<&'a Record> {
    let c = candidates(d, existing);
    c.iter()
        .find(|r| exact(d, r) && owner.owns(r.comment.as_deref()))
        .or_else(|| c.iter().find(|r| owner.owns(r.comment.as_deref())))
        .copied()
}

fn blocked_by(owner: &Owner, r: &Record) -> String {
    match owner.classify(r.comment.as_deref()) {
        Own::Other(h) => format!("{} {} is owned by {h}", r.kind, r.name),
        Own::Servanago => format!("{} {} is written by ServanaGo", r.kind, r.name),
        _ => format!(
            "{} {} already exists with another value ({})",
            r.kind, r.name, r.content
        ),
    }
}

/// How each desired record compares with what exists (the drift view). `existing` must list every record at
/// the wanted names, of any type: a CNAME cannot share its name with anything else (RFC 1034).
pub fn compare(owner: &Owner, desired: &[Desired], existing: &[Record]) -> Vec<(Desired, Drift)> {
    desired
        .iter()
        .map(|d| {
            let want_cname = norm(&d.kind) == "cname";
            let clash = existing.iter().find(|r| {
                norm(&r.name) == norm(&d.name)
                    && norm(&r.kind) != norm(&d.kind)
                    && (want_cname || norm(&r.kind) == "cname")
            });
            if let Some(r) = clash {
                return (
                    d.clone(),
                    Drift::Conflict(format!(
                        "{} {} cannot share a name with a {} record",
                        r.kind, r.name, d.kind
                    )),
                );
            }
            let here = candidates(d, existing);
            let matched = here.iter().find(|r| exact(d, r));
            let state = if matches!(d.key, Key::Prefix(_)) && here.len() > 1 {
                // An RFC violation for SPF and DMARC; never guess which one to keep.
                Drift::Conflict(format!("two {} records at {}: remove one", d.kind, d.name))
            } else if let Some(r) = matched {
                if owner.classify(r.comment.as_deref()) == Own::Legacy {
                    Drift::Adopt(r.id.clone())
                } else {
                    Drift::Ok
                }
            } else if d.key == Key::Set {
                // Foreign records and none of ours: someone else's set, left alone.
                match (
                    here.iter().any(|r| owner.owns(r.comment.as_deref())),
                    here.first(),
                ) {
                    (false, Some(o)) => Drift::Conflict(blocked_by(owner, o)),
                    _ => Drift::Missing,
                }
            } else if let Some(o) = owned_target(owner, d, existing) {
                Drift::Changed(o.content.clone())
            } else if let Some(o) = here.first() {
                Drift::Conflict(blocked_by(owner, o))
            } else {
                Drift::Missing
            };
            (d.clone(), state)
        })
        .collect()
}

/// The batch that makes the desired records exist, plus anything that blocks it. Never touches records we do not own.
pub fn plan(owner: &Owner, desired: &[Desired], existing: &[Record]) -> (Batch, Vec<String>) {
    let (mut b, mut conflicts) = (Batch::default(), vec![]);
    for (d, state) in compare(owner, desired, existing) {
        let body = |id: Option<&str>| {
            let mut v = json!({"type": d.kind, "name": d.name, "content": d.content, "ttl": 1, "comment": owner.tag});
            if d.kind == "CNAME" {
                v["proxied"] = json!(false); // the Postmark return-path CNAME must resolve directly
            }
            if let Some(p) = d.priority {
                v["priority"] = json!(p);
            }
            // CAA is written as its parts; `content` is only the formatted read-back.
            if d.kind == "CAA" {
                let mut it = d.content.splitn(3, ' ');
                if let (Some(f), Some(tag), Some(val)) = (it.next(), it.next(), it.next()) {
                    v["data"] = json!({"flags": f.parse::<u8>().unwrap_or(0), "tag": tag, "value": val.trim_matches('"')});
                    v.as_object_mut().unwrap().remove("content");
                }
            }
            if let Some(id) = id {
                v["id"] = json!(id);
            }
            v
        };
        match state {
            Drift::Ok => {}
            Drift::Missing => b.posts.push(body(None)),
            Drift::Changed(_) => {
                let id = owned_target(owner, &d, existing)
                    .map(|r| r.id.clone())
                    .unwrap_or_default();
                b.patches.push(body(Some(&id)));
            }
            // Only the comment changes: content and TTL stay as they are.
            Drift::Adopt(id) => b.patches.push(json!({"id": id, "comment": owner.tag})),
            Drift::Conflict(m) => conflicts.push(m),
        }
    }
    (b, conflicts)
}

pub struct Cloudflare {
    http: reqwest::Client,
    pub(crate) base: String,
    token: String,
}

impl Cloudflare {
    pub fn new(base: &str, token: &str) -> Cloudflare {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("http client");
        Cloudflare {
            http,
            base: base.trim_end_matches('/').into(),
            token: token.into(),
        }
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Value, CfError> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .query(query);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res = req
            .send()
            .await
            .map_err(|e| CfError::Network(e.to_string()))?;
        let status = res.status();
        let retry = res
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        let v: Value = res.json().await.unwrap_or(Value::Null);
        let msg = v["errors"][0]["message"].as_str().unwrap_or("").to_string();
        match status.as_u16() {
            401 | 403 => Err(CfError::Auth(msg)),
            429 => Err(CfError::RateLimited(retry)),
            _ if v["success"] == true => Ok(v),
            _ => Err(CfError::Api(if msg.is_empty() {
                format!("HTTP {status}")
            } else {
                msg
            })),
        }
    }

    pub async fn find_zone(&self, domain: &str) -> Result<Option<Zone>, CfError> {
        let v = self
            .call(
                reqwest::Method::GET,
                "/zones",
                &[("name", domain.to_lowercase())],
                None,
            )
            .await?;
        Ok(v["result"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|z| serde_json::from_value(z.clone()).ok()))
    }

    /// All records of the given type at this exact name (any type when `kind` is empty).
    pub async fn records(
        &self,
        zone: &str,
        kind: &str,
        name: &str,
    ) -> Result<Vec<Record>, CfError> {
        let (mut out, mut page) = (vec![], 1u32);
        loop {
            let mut q = vec![
                ("name.exact", name.to_lowercase()),
                ("per_page", "100".into()),
                ("page", page.to_string()),
            ];
            if !kind.is_empty() {
                q.push(("type", kind.to_string()));
            }
            let v = self
                .call(
                    reqwest::Method::GET,
                    &format!("/zones/{zone}/dns_records"),
                    &q,
                    None,
                )
                .await?;
            out.extend(
                v["result"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|r| serde_json::from_value::<Record>(r.clone()).ok()),
            );
            if page >= v["result_info"]["total_pages"].as_u64().unwrap_or(1) as u32 {
                return Ok(out);
            }
            page += 1;
        }
    }

    /// Every record in the zone at `domain` or below it that carries one of our comments (this host's, an older
    /// host-less one or another host's): the candidates for clean-up and take-over. The server filters, we re-check.
    pub async fn tagged(&self, zone: &str, domain: &str) -> Result<Vec<Record>, CfError> {
        let (mut out, mut page) = (vec![], 1u32);
        loop {
            let q = vec![
                ("name.endswith", domain.to_lowercase()),
                ("comment.startswith", crate::dnsmgr::LEGACY.to_string()),
                ("per_page", "100".into()),
                ("page", page.to_string()),
            ];
            let v = self
                .call(
                    reqwest::Method::GET,
                    &format!("/zones/{zone}/dns_records"),
                    &q,
                    None,
                )
                .await?;
            out.extend(
                v["result"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|r| serde_json::from_value::<Record>(r.clone()).ok()),
            );
            if page >= v["result_info"]["total_pages"].as_u64().unwrap_or(1) as u32 {
                return Ok(out);
            }
            page += 1;
        }
    }

    pub async fn apply(&self, zone: &str, b: &Batch) -> Result<(), CfError> {
        if b.is_empty() {
            return Ok(());
        }
        let body = json!({"deletes": b.deletes.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(), "patches": b.patches, "posts": b.posts});
        self.call(
            reqwest::Method::POST,
            &format!("/zones/{zone}/dns_records/batch"),
            &[],
            Some(body),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::{Path, Query, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    #[derive(Default)]
    pub(crate) struct Mock {
        pub(crate) records: Vec<Value>,
        pub(crate) next: u32,
        pub(crate) batches: Vec<Value>,
        pub(crate) fail: Option<(u16, Value, Option<&'static str>)>,
    }
    pub(crate) type S = Arc<Mutex<Mock>>;

    fn gate(m: &Mock, h: &HeaderMap) -> Option<(StatusCode, HeaderMap, Json<Value>)> {
        if h.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer good-token") {
            return Some((
                StatusCode::FORBIDDEN,
                HeaderMap::new(),
                Json(
                    json!({"success": false, "errors": [{"code": 9109, "message": "Invalid access token"}]}),
                ),
            ));
        }
        m.fail.as_ref().map(|(st, body, retry)| {
            let mut hm = HeaderMap::new();
            if let Some(r) = retry {
                hm.insert("retry-after", r.parse().unwrap());
            }
            (StatusCode::from_u16(*st).unwrap(), hm, Json(body.clone()))
        })
    }

    async fn zones(
        State(s): State<S>,
        h: HeaderMap,
        Query(q): Query<HashMap<String, String>>,
    ) -> (StatusCode, HeaderMap, Json<Value>) {
        let m = s.lock().unwrap();
        if let Some(r) = gate(&m, &h) {
            return r;
        }
        let found = if q.get("name").map(String::as_str) == Some("example.com") {
            vec![json!({"id": "zone1", "name": "example.com"})]
        } else {
            vec![]
        };
        (
            StatusCode::OK,
            HeaderMap::new(),
            Json(json!({"success": true, "result": found})),
        )
    }

    async fn list(
        State(s): State<S>,
        h: HeaderMap,
        Path(_z): Path<String>,
        Query(q): Query<HashMap<String, String>>,
    ) -> (StatusCode, HeaderMap, Json<Value>) {
        let m = s.lock().unwrap();
        if let Some(r) = gate(&m, &h) {
            return r;
        }
        let kind = q.get("type");
        let all: Vec<&Value> = m
            .records
            .iter()
            .filter(|r| {
                let n = r["name"].as_str().unwrap().to_lowercase();
                let name_ok = match (q.get("name.exact"), q.get("name.endswith")) {
                    (Some(e), _) => n == e.to_lowercase(),
                    (None, Some(s)) => n.ends_with(&s.to_lowercase()),
                    _ => true,
                };
                let comment_ok = q.get("comment.startswith").is_none_or(|p| {
                    r["comment"]
                        .as_str()
                        .is_some_and(|c| c.starts_with(p.as_str()))
                });
                name_ok && comment_ok && kind.is_none_or(|k| r["type"] == k.as_str())
            })
            .collect();
        let (per, page): (usize, usize) =
            (q["per_page"].parse().unwrap(), q["page"].parse().unwrap());
        let slice: Vec<&&Value> = all.iter().skip((page - 1) * per).take(per).collect();
        (
            StatusCode::OK,
            HeaderMap::new(),
            Json(
                json!({"success": true, "result": slice, "result_info": {"page": page, "per_page": per, "total_pages": all.len().div_ceil(per).max(1)}}),
            ),
        )
    }

    async fn batch(
        State(s): State<S>,
        h: HeaderMap,
        Path(_z): Path<String>,
        Json(b): Json<Value>,
    ) -> (StatusCode, HeaderMap, Json<Value>) {
        let mut m = s.lock().unwrap();
        if let Some(r) = gate(&m, &h) {
            return r;
        }
        m.batches.push(b.clone());
        // Cloudflare's own order: deletes, patches, puts, posts
        for d in b["deletes"].as_array().into_iter().flatten() {
            m.records.retain(|r| r["id"] != d["id"]);
        }
        for p in b["patches"].as_array().into_iter().flatten() {
            if let Some(r) = m.records.iter_mut().find(|r| r["id"] == p["id"]) {
                for (k, v) in p.as_object().unwrap() {
                    r[k] = v.clone();
                }
            }
        }
        for p in b["posts"].as_array().into_iter().flatten() {
            m.next += 1;
            let mut r = p.clone();
            // Cloudflare reads a CAA record back as formatted content.
            if let Some(dt) = p.get("data") {
                r["content"] = json!(format!(
                    "{} {} \"{}\"",
                    dt["flags"],
                    dt["tag"].as_str().unwrap_or(""),
                    dt["value"].as_str().unwrap_or("")
                ));
            }
            r["id"] = json!(format!("rec{}", m.next));
            m.records.push(r);
        }
        (
            StatusCode::OK,
            HeaderMap::new(),
            Json(json!({"success": true, "result": {}})),
        )
    }

    pub(crate) async fn serve(s: S) -> Cloudflare {
        let app = Router::new()
            .route("/zones", get(zones))
            .route("/zones/{z}/dns_records", get(list))
            .route("/zones/{z}/dns_records/batch", post(batch))
            .with_state(s);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        Cloudflare::new(&format!("http://127.0.0.1:{port}/"), "good-token")
    }

    /// What exists at the names we care about.
    async fn existing(cf: &Cloudflare) -> Vec<Record> {
        let mut all = vec![];
        for d in desired() {
            all.extend(cf.records("zone1", "", &d.name).await.unwrap());
        }
        all
    }

    /// The owner tag these tests run under.
    const OWNER: &str = "managed by postmark2jmap @ test.example";
    fn owner() -> Owner {
        Owner::new("test.example").unwrap()
    }
    fn plan(d: &[Desired], e: &[Record]) -> (Batch, Vec<String>) {
        super::plan(&owner(), d, e)
    }
    fn compare(d: &[Desired], e: &[Record]) -> Vec<(Desired, Drift)> {
        super::compare(&owner(), d, e)
    }

    fn desired() -> Vec<Desired> {
        vec![
            Desired::new("MX", "example.com", "inbound.postmarkapp.com", Some(10)),
            Desired::new(
                "TXT",
                "20250101._domainkey.example.com",
                "k=rsa; p=ABC",
                None,
            ),
            Desired::new("CNAME", "pm-bounces.example.com", "pm.mtasv.net", None),
        ]
    }

    fn rec(id: &str, kind: &str, name: &str, content: &str, comment: Option<&str>) -> Record {
        Record {
            id: id.into(),
            kind: kind.into(),
            name: name.into(),
            content: content.into(),
            priority: if kind == "MX" { Some(10) } else { None },
            comment: comment.map(String::from),
        }
    }

    #[test]
    fn plan_creates_patches_and_never_touches_foreign_records() {
        // nothing exists: three posts, with the ownership tag, DNS-only CNAME, MX priority
        let (b, conflicts) = plan(&desired(), &[]);
        assert!(conflicts.is_empty() && b.patches.is_empty() && b.deletes.is_empty());
        assert_eq!(b.posts.len(), 3);
        assert!(
            b.posts
                .iter()
                .all(|p| p["comment"] == OWNER && p["ttl"] == 1)
        );
        assert_eq!(
            (
                b.posts[0]["priority"].as_i64(),
                b.posts[2]["proxied"].as_bool()
            ),
            (Some(10), Some(false))
        );
        // everything present (quotes, case and trailing dot are ignored): nothing to do
        let have = vec![
            rec(
                "1",
                "MX",
                "EXAMPLE.com.",
                "inbound.postmarkapp.com",
                Some(OWNER),
            ),
            rec(
                "2",
                "TXT",
                "20250101._domainkey.example.com",
                "\"k=rsa; p=ABC\"",
                Some(OWNER),
            ),
            rec("3", "CNAME", "pm-bounces.example.com", "pm.mtasv.net", None),
        ];
        assert!(plan(&desired(), &have).0.is_empty());
        assert!(
            compare(&desired(), &have)
                .iter()
                .all(|(_, s)| *s == Drift::Ok)
        );
        // one of ours with the wrong value is patched in place
        let have = vec![rec(
            "2",
            "TXT",
            "20250101._domainkey.example.com",
            "k=rsa; p=OLD",
            Some(OWNER),
        )];
        let (b, _) = plan(&desired(), &have);
        assert_eq!(
            (b.patches.len(), b.patches[0]["id"].as_str(), b.posts.len()),
            (1, Some("2"), 2)
        );
        // someone else's MX is a conflict: reported, not replaced, and nothing is posted for it
        let have = vec![rec("9", "MX", "example.com", "mail.google.com", None)];
        let (b, conflicts) = plan(&desired(), &have);
        assert_eq!(
            (
                conflicts.len(),
                b.posts.len(),
                b.patches.len(),
                b.deletes.len()
            ),
            (1, 2, 0, 0)
        );
        assert!(conflicts[0].contains("mail.google.com"));
        assert!(matches!(
            compare(&desired(), &have)[0].1,
            Drift::Conflict(_)
        ));
    }

    fn state(d: Desired, have: &[Record]) -> Drift {
        compare(&[d], have).pop().unwrap().1
    }

    #[test]
    fn a_legacy_comment_is_adopted_by_patching_the_comment_only() {
        let have = vec![rec(
            "1",
            "CNAME",
            "pm-bounces.example.com",
            "pm.mtasv.net",
            Some("managed by postmark2jmap"),
        )];
        let d = Desired::new("CNAME", "pm-bounces.example.com", "pm.mtasv.net", None);
        assert_eq!(state(d.clone(), &have), Drift::Adopt("1".into()));
        let (b, c) = plan(&[d], &have);
        assert!(c.is_empty() && b.posts.is_empty() && b.deletes.is_empty());
        // nothing but the id and the new comment: content and TTL are untouched
        assert_eq!(b.patches, [json!({"id": "1", "comment": OWNER})]);
    }

    #[test]
    fn records_of_another_host_or_servanago_are_named_and_never_changed() {
        let d = Desired::new("CNAME", "x.example.com", "new.example.net", None);
        for (comment, said) in [
            (
                "managed by postmark2jmap @ other.example",
                "owned by other.example",
            ),
            ("managed by servanago", "written by ServanaGo"),
        ] {
            let have = vec![rec(
                "1",
                "CNAME",
                "x.example.com",
                "old.example.net",
                Some(comment),
            )];
            match state(d.clone(), &have) {
                Drift::Conflict(m) => assert!(m.contains(said), "{m}"),
                s => panic!("{s:?}"),
            }
            assert!(plan(&[d.clone()], &have).0.patches.is_empty());
        }
    }

    #[test]
    fn a_cname_never_shares_a_name_with_another_type() {
        let cname = Desired::new("CNAME", "a.example.com", "h.example.net", None);
        let txt = vec![rec("1", "TXT", "a.example.com", "v=foo", Some(OWNER))];
        assert!(matches!(state(cname.clone(), &txt), Drift::Conflict(_)));
        let a = Desired::new("A", "a.example.com", "192.0.2.1", None);
        let cn = vec![rec(
            "2",
            "CNAME",
            "a.example.com",
            "h.example.net",
            Some(OWNER),
        )];
        assert!(matches!(state(a, &cn), Drift::Conflict(_)));
        assert!(plan(&[cname], &txt).0.is_empty()); // blocked, not written
    }

    #[test]
    fn prefix_keys_see_only_their_own_txt_and_refuse_two() {
        let spf = Desired::new(
            "TXT",
            "example.com",
            "v=spf1 include:spf.mtasv.net ~all",
            None,
        )
        .key(Key::Prefix("v=spf1"));
        // a verification token at the apex is not an SPF conflict: SPF is simply missing
        let tok = vec![rec(
            "1",
            "TXT",
            "example.com",
            "google-site-verification=abc",
            None,
        )];
        assert_eq!(state(spf.clone(), &tok), Drift::Missing);
        // a foreign SPF is a conflict (the proposal flow decides), ours with other content is patched
        let foreign = vec![rec("2", "TXT", "example.com", "v=spf1 -all", None)];
        assert!(matches!(state(spf.clone(), &foreign), Drift::Conflict(_)));
        let ours = vec![
            rec("2", "TXT", "example.com", "v=spf1 -all", Some(OWNER)),
            tok[0].clone(),
        ];
        assert_eq!(
            state(spf.clone(), &ours),
            Drift::Changed("v=spf1 -all".into())
        );
        assert_eq!(plan(&[spf.clone()], &ours).0.patches[0]["id"], "2");
        // two SPF records are an error even when one is exactly right
        let two = vec![
            rec(
                "3",
                "TXT",
                "example.com",
                "v=spf1 include:spf.mtasv.net ~all",
                Some(OWNER),
            ),
            rec("4", "TXT", "example.com", "v=spf1 -all", None),
        ];
        assert!(matches!(state(spf, &two), Drift::Conflict(m) if m.contains("two TXT")));
    }

    #[test]
    fn set_keys_coexist_with_ours_and_stop_at_a_foreign_set() {
        let mx = |c: &str, p| Desired::new("MX", "example.com", c, Some(p)).key(Key::Set);
        let ours = vec![rec(
            "1",
            "MX",
            "example.com",
            "mail.example.com",
            Some(OWNER),
        )]; // priority 10
        assert_eq!(state(mx("mail.example.com", 10), &ours), Drift::Ok);
        // a second member next to ours is posted, never patched over the first
        assert_eq!(
            state(mx("inbound.postmarkapp.com", 20), &ours),
            Drift::Missing
        );
        // someone else's MX and none of ours: left alone
        let foreign = vec![rec("2", "MX", "example.com", "mail.google.com", None)];
        assert!(matches!(
            state(mx("mail.example.com", 10), &foreign),
            Drift::Conflict(_)
        ));
    }

    #[tokio::test]
    async fn client_finds_zones_pages_records_and_applies_plans_idempotently() {
        let s: S = Default::default();
        let cf = serve(s.clone()).await;
        assert_eq!(
            cf.find_zone("Example.com").await.unwrap(),
            Some(Zone {
                id: "zone1".into(),
                name: "example.com".into()
            })
        );
        assert_eq!(cf.find_zone("nope.org").await.unwrap(), None);

        // records are paged: 150 TXT records at one name come back in full
        for i in 0..150 {
            s.lock().unwrap().records.push(json!({"id": format!("t{i}"), "type": "TXT", "name": "many.example.com", "content": format!("v{i}")}));
        }
        assert_eq!(
            cf.records("zone1", "TXT", "many.example.com")
                .await
                .unwrap()
                .len(),
            150
        );
        assert!(
            cf.records("zone1", "", "absent.example.com")
                .await
                .unwrap()
                .is_empty()
        );

        // plan, apply, re-plan: the second pass is empty
        let (b, c) = plan(&desired(), &existing(&cf).await);
        assert!(c.is_empty());
        cf.apply("zone1", &b).await.unwrap();
        assert_eq!(
            s.lock()
                .unwrap()
                .records
                .iter()
                .filter(|r| r["comment"] == OWNER)
                .count(),
            3
        );
        assert!(plan(&desired(), &existing(&cf).await).0.is_empty());
        cf.apply("zone1", &Batch::default()).await.unwrap(); // an empty batch makes no request
        assert_eq!(s.lock().unwrap().batches.len(), 1);
        // a changed DKIM value is patched, not duplicated
        let mut d = desired();
        d[1].content = "k=rsa; p=NEW".into();
        let (b, _) = plan(&d, &existing(&cf).await);
        cf.apply("zone1", &b).await.unwrap();
        let txt: Vec<_> = s
            .lock()
            .unwrap()
            .records
            .iter()
            .filter(|r| r["name"] == "20250101._domainkey.example.com")
            .cloned()
            .collect();
        assert_eq!(
            (txt.len(), txt[0]["content"].as_str()),
            (1, Some("k=rsa; p=NEW"))
        );
    }

    #[tokio::test]
    async fn errors_are_classified() {
        let s: S = Default::default();
        let cf = serve(s.clone()).await;
        let bad = Cloudflare::new(&cf.base, "wrong");
        assert!(
            matches!(bad.find_zone("example.com").await, Err(CfError::Auth(m)) if m.contains("Invalid access token"))
        );
        s.lock().unwrap().fail = Some((429, json!({"success": false, "errors": []}), Some("7")));
        assert_eq!(
            cf.find_zone("example.com").await,
            Err(CfError::RateLimited(7))
        );
        s.lock().unwrap().fail = Some((
            400,
            json!({"success": false, "errors": [{"code": 1004, "message": "bad content"}]}),
            None,
        ));
        assert_eq!(
            cf.apply("zone1", &plan(&desired(), &[]).0).await,
            Err(CfError::Api("bad content".into()))
        );
        assert!(matches!(
            Cloudflare::new("http://127.0.0.1:9", "t")
                .find_zone("x.org")
                .await,
            Err(CfError::Network(_))
        ));
        assert!(
            CfError::Auth("x".into())
                .to_string()
                .contains("refused the token")
        );
    }
}
