//! Cloudflare DNS: find a zone, list records, apply a batch. Records this app creates carry an ownership
//! comment, and anything without it is never modified or deleted.
use serde::Deserialize;
use serde_json::{Value, json};

pub const DEFAULT_BASE: &str = "https://api.cloudflare.com/client/v4";
/// Tag on every record we create; the only records we will ever change or delete.
pub const OWNER: &str = "managed by postmark2jmap";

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

impl Record {
    pub fn ours(&self) -> bool {
        self.comment.as_deref() == Some(OWNER)
    }
}

/// A record we want to exist.
#[derive(Clone, Debug, PartialEq)]
pub struct Desired {
    pub kind: String,
    pub name: String,
    pub content: String,
    pub priority: Option<u16>,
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
    /// Something we do not own already sits at this name and type.
    Conflict(String),
}

fn norm(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .trim_end_matches('.')
        .to_lowercase()
}

fn same(d: &Desired, r: &Record) -> bool {
    norm(&r.kind) == norm(&d.kind) && norm(&r.name) == norm(&d.name)
}

/// How each desired record compares with what exists (the drift view).
pub fn compare(desired: &[Desired], existing: &[Record]) -> Vec<(Desired, Drift)> {
    desired
        .iter()
        .map(|d| {
            let here: Vec<&Record> = existing.iter().filter(|r| same(d, r)).collect();
            let exact = here.iter().any(|r| {
                norm(&r.content) == norm(&d.content)
                    && r.priority == d.priority.or(r.priority.filter(|_| d.priority.is_none()))
            });
            let state = if exact {
                Drift::Ok
            } else if let Some(o) = here.iter().find(|r| r.ours()) {
                Drift::Changed(o.content.clone())
            } else if let Some(o) = here.first() {
                Drift::Conflict(format!(
                    "{} {} already exists with another value ({})",
                    o.kind, o.name, o.content
                ))
            } else {
                Drift::Missing
            };
            (d.clone(), state)
        })
        .collect()
}

/// The batch that makes the desired records exist, plus anything that blocks it. Never touches records we do not own.
pub fn plan(desired: &[Desired], existing: &[Record]) -> (Batch, Vec<String>) {
    let (mut b, mut conflicts) = (Batch::default(), vec![]);
    for (d, state) in compare(desired, existing) {
        let body = |id: Option<&str>| {
            let mut v = json!({"type": d.kind, "name": d.name, "content": d.content, "ttl": 1, "comment": OWNER});
            if d.kind == "CNAME" {
                v["proxied"] = json!(false); // the Postmark return-path CNAME must resolve directly
            }
            if let Some(p) = d.priority {
                v["priority"] = json!(p);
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
                let id = existing
                    .iter()
                    .find(|r| same(&d, r) && r.ours())
                    .map(|r| r.id.clone())
                    .unwrap_or_default();
                b.patches.push(body(Some(&id)));
            }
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
        let (name, kind) = (
            q.get("name.exact").cloned().unwrap_or_default(),
            q.get("type"),
        );
        let all: Vec<&Value> = m
            .records
            .iter()
            .filter(|r| {
                r["name"].as_str().unwrap().eq_ignore_ascii_case(&name)
                    && kind.is_none_or(|k| r["type"] == k.as_str())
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
            all.extend(cf.records("zone1", &d.kind, &d.name).await.unwrap());
        }
        all
    }

    fn desired() -> Vec<Desired> {
        vec![
            Desired {
                kind: "MX".into(),
                name: "example.com".into(),
                content: "inbound.postmarkapp.com".into(),
                priority: Some(10),
            },
            Desired {
                kind: "TXT".into(),
                name: "20250101._domainkey.example.com".into(),
                content: "k=rsa; p=ABC".into(),
                priority: None,
            },
            Desired {
                kind: "CNAME".into(),
                name: "pm-bounces.example.com".into(),
                content: "pm.mtasv.net".into(),
                priority: None,
            },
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
