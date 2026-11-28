//! Client for ServanaGo's MCP endpoint (scoped token): the web hostnames and certificates this server needs, made by the
//! reverse proxy that already owns ports 80 and 443 (DESIGN-mail-dns.md section 21; the wire contract is
//! `../Servanago/docs/contract`). Results are data: only the fields we know are read.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};

/// Largest answer read; a site list is a few KiB.
const MAX_BODY: usize = 1 << 20;

#[derive(Debug, PartialEq)]
pub enum SgError {
    /// 401: the token is wrong. Never retried: each wrong token spends one of the server's few attempts.
    Auth,
    /// Not reachable, off, or failing: try again later.
    Unavailable(String),
    RateLimited,
    /// The tool refused (validation, hostname in use, out of scope).
    Rejected(String),
}

impl std::fmt::Display for SgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SgError::Auth => write!(f, "ServanaGo refused the token"),
            SgError::Unavailable(m) => write!(f, "ServanaGo is not reachable: {m}"),
            SgError::RateLimited => write!(f, "ServanaGo is rate limiting this server"),
            SgError::Rejected(m) => write!(f, "ServanaGo: {m}"),
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize, PartialEq)]
pub struct Version {
    #[serde(default)]
    pub api: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Default, Clone, Deserialize, PartialEq)]
pub struct DnsRow {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub family: String,
    /// pending | synced | error | conflict
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Default, Clone, Deserialize, PartialEq)]
pub struct Site {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub kind: String,
    /// `host:port`
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub cert_export: bool,
    #[serde(default)]
    pub record_ip: String,
    #[serde(default)]
    pub record_ip6: String,
    #[serde(default)]
    pub dns: Vec<DnsRow>,
}

/// The fields we may send. Unset ones are left out so the server keeps its stored value.
#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct Spec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostnames: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_ip6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_export: Option<bool>,
}

/// Loopback or private addresses only: the endpoint carries a bearer token and must not leave the host's networks.
fn local_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or("the ServanaGo URL must start with http:// or https://")?;
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = match host.strip_prefix('[') {
        Some(h) => h.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) if v.is_loopback() || v.is_private() || v.is_link_local() => Ok(()),
        Ok(IpAddr::V6(v)) if v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 => Ok(()),
        _ => Err("the ServanaGo URL must name this host or a private address".into()),
    }
}

pub struct Client {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl Client {
    pub fn new(url: &str, token: &str) -> Result<Client, String> {
        local_url(url)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none()) // the token must not follow a redirect elsewhere
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Client {
            http,
            url: url.into(),
            token: token.into(),
        })
    }

    /// One `tools/call`. The answer is one SSE message (or plain JSON); the first `data:` frame holding our id is used.
    async fn call(&self, tool: &str, args: Value) -> Result<Value, SgError> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}});
        let mut res = self
            .http
            .post(&self.url)
            .bearer_auth(&self.token)
            .header("accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .await
            .map_err(|e| SgError::Unavailable(e.without_url().to_string()))?;
        match res.status().as_u16() {
            401 | 403 => return Err(SgError::Auth),
            429 => return Err(SgError::RateLimited),
            404 => {
                return Err(SgError::Unavailable(
                    "the MCP endpoint is not served here".into(),
                ));
            }
            s if s >= 500 => return Err(SgError::Unavailable(format!("HTTP {s}"))),
            _ => {}
        }
        let mut text = Vec::new();
        while let Some(c) = res
            .chunk()
            .await
            .map_err(|e| SgError::Unavailable(e.to_string()))?
        {
            text.extend_from_slice(&c);
            if text.len() > MAX_BODY {
                return Err(SgError::Unavailable("the answer is too large".into()));
            }
        }
        let text = String::from_utf8_lossy(&text);
        let msg: Value = text
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
            .find(|v| v["id"] == 1)
            .or_else(|| serde_json::from_str(&text).ok())
            .ok_or_else(|| SgError::Unavailable("no answer in the response".into()))?;
        if let Some(e) = msg["error"]["message"].as_str() {
            return Err(SgError::Rejected(e.to_string()));
        }
        let r = &msg["result"];
        if r["isError"] == true {
            return Err(SgError::Rejected(
                r["content"][0]["text"]
                    .as_str()
                    .unwrap_or("refused")
                    .to_string(),
            ));
        }
        if !r["structuredContent"].is_null() {
            return Ok(r["structuredContent"].clone());
        }
        serde_json::from_str(r["content"][0]["text"].as_str().unwrap_or("null"))
            .map_err(|_| SgError::Unavailable("an answer that is not JSON".into()))
    }

    pub async fn version(&self) -> Result<Version, SgError> {
        Ok(serde_json::from_value(self.call("get_version", json!({})).await?).unwrap_or_default())
    }

    pub async fn list_sites(&self) -> Result<Vec<Site>, SgError> {
        let v = self.call("list_sites", json!({})).await?;
        Ok(serde_json::from_value(v["sites"].clone()).unwrap_or_default())
    }

    pub async fn get_site(&self, id: i64) -> Result<Site, SgError> {
        Ok(
            serde_json::from_value(self.call("get_site", json!({"id": id})).await?)
                .unwrap_or_default(),
        )
    }

    pub async fn create_site(&self, s: &Spec) -> Result<i64, SgError> {
        let v = self.call("create_site", json!(s)).await?;
        Ok(v["id"].as_i64().unwrap_or(0))
    }

    pub async fn update_site(&self, id: i64, s: &Spec) -> Result<(), SgError> {
        let mut a = json!(s);
        a["id"] = json!(id);
        self.call("update_site", a).await.map(|_| ())
    }

    /// The DNS records of the site stay unless `delete_dns`: ServanaGo's own rows are ServanaGo's to remove.
    pub async fn delete_site(&self, id: i64) -> Result<(), SgError> {
        self.call("delete_site", json!({"id": id}))
            .await
            .map(|_| ())
    }

    pub async fn resync_dns(&self, id: i64) -> Result<Vec<DnsRow>, SgError> {
        let v = self.call("resync_dns", json!({"id": id})).await?;
        Ok(serde_json::from_value(v["rows"].clone()).unwrap_or_default())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::{
        Router,
        extract::State,
        http::{HeaderMap, StatusCode, header},
        response::IntoResponse,
        routing::post,
    };
    use std::sync::{Arc, Mutex};

    pub(crate) const TOKEN: &str = "sg-token";
    /// What the scoped token may see and make.
    pub(crate) const SCOPE: &str = "managed by postmark2jmap @ ";

    #[derive(Default)]
    pub(crate) struct Mock {
        pub(crate) sites: Vec<Value>,
        pub(crate) next: i64,
        /// create/update/delete/resync calls received
        pub(crate) writes: usize,
        pub(crate) down: bool,
        /// DNS state every site reports
        pub(crate) dns_state: String,
        pub(crate) dns_error: String,
        /// sites outside the scope, hostnames used by them
        pub(crate) foreign_hosts: Vec<String>,
        pub(crate) calls: Vec<String>,
    }
    pub(crate) type S = Arc<Mutex<Mock>>;

    fn reply(id: &Value, result: Value) -> axum::response::Response {
        let body = json!({"jsonrpc": "2.0", "id": id, "result": result});
        (
            [(header::CONTENT_TYPE, "text/event-stream")],
            format!("event: message\ndata: {body}\n\n"),
        )
            .into_response()
    }

    fn ok(id: &Value, v: Value) -> axum::response::Response {
        reply(
            id,
            json!({"content": [{"type": "text", "text": v.to_string()}], "structuredContent": v}),
        )
    }

    fn refused(id: &Value, m: &str) -> axum::response::Response {
        reply(
            id,
            json!({"isError": true, "content": [{"type": "text", "text": m}]}),
        )
    }

    fn view(s: &Value, st: &Mock) -> Value {
        let mut v = s.clone();
        v["dns"] = json!(
            s["hostnames"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| json!({"hostname": h, "family": "A", "state": st.dns_state, "error": st.dns_error}))
                .collect::<Vec<_>>()
        );
        v
    }

    async fn mcp(
        State(s): State<S>,
        h: HeaderMap,
        axum::Json(b): axum::Json<Value>,
    ) -> axum::response::Response {
        let mut m = s.lock().unwrap();
        if m.down {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(&format!("Bearer {TOKEN}"))
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let id = &b["id"];
        let tool = b["params"]["name"].as_str().unwrap_or("").to_string();
        let a = b["params"]["arguments"].clone();
        m.calls.push(tool.clone());
        let in_scope = |x: &Value| x["notes"].as_str().is_some_and(|n| n.starts_with(SCOPE));
        match tool.as_str() {
            "get_version" => ok(
                id,
                json!({"api": 1, "capabilities": ["scoped_token", "cert_export"], "scope": "scoped", "version": "test"}),
            ),
            "list_sites" => {
                let v: Vec<Value> = m.sites.iter().filter(|x| in_scope(x)).cloned().collect();
                ok(id, json!({"sites": v}))
            }
            "get_site" => match m.sites.iter().find(|x| x["id"] == a["id"] && in_scope(x)) {
                Some(x) => ok(id, view(x, &m)),
                None => refused(id, &format!("site {} not found", a["id"])),
            },
            "create_site" => {
                m.writes += 1;
                if !a["notes"].as_str().is_some_and(|n| n.starts_with(SCOPE)) {
                    return refused(
                        id,
                        &format!("notes are required: they must start with {SCOPE:?}"),
                    );
                }
                if !matches!(
                    a["upstream_host"].as_str(),
                    Some("127.0.0.1" | "localhost" | "::1")
                ) {
                    return refused(
                        id,
                        "upstream_host is not permitted for this token (loopback only)",
                    );
                }
                for h in a["hostnames"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|h| h.as_str())
                {
                    let used = m.foreign_hosts.iter().any(|f| f == h)
                        || m.sites
                            .iter()
                            .any(|x| x["hostnames"].as_array().unwrap().iter().any(|y| y == h));
                    if used {
                        return refused(id, &format!("hostname {h} already belongs to a site"));
                    }
                }
                m.next += 1;
                let n = m.next;
                let up = format!(
                    "{}:{}",
                    a["upstream_host"].as_str().unwrap_or(""),
                    a["upstream_port"]
                );
                m.sites.push(json!({"id": n, "kind": "proxy", "hostnames": a["hostnames"], "enabled": a["enabled"].as_bool().unwrap_or(true),
                    "notes": a["notes"], "cert_export": a["cert_export"].as_bool().unwrap_or(false), "upstream": up,
                    "record_ip": a["record_ip"].as_str().unwrap_or(""), "record_ip6": a["record_ip6"].as_str().unwrap_or("")}));
                ok(id, json!({"id": n, "hostnames": a["hostnames"]}))
            }
            "update_site" => {
                m.writes += 1;
                let Some(i) = m
                    .sites
                    .iter()
                    .position(|x| x["id"] == a["id"] && in_scope(x))
                else {
                    return refused(id, &format!("site {} not found", a["id"]));
                };
                if a["notes"].as_str().is_some_and(|n| !n.starts_with(SCOPE)) {
                    return refused(id, &format!("notes must start with {SCOPE:?}"));
                }
                for (k, v) in a.as_object().unwrap() {
                    match k.as_str() {
                        "id" | "kind" | "scheme" => {}
                        "upstream_host" | "upstream_port" => {
                            let cur = m.sites[i]["upstream"].as_str().unwrap_or(":").to_string();
                            let (h, p) = cur.split_once(':').unwrap_or(("", ""));
                            let h = a["upstream_host"].as_str().unwrap_or(h);
                            let p = a
                                .get("upstream_port")
                                .map_or(p.to_string(), |x| x.to_string());
                            m.sites[i]["upstream"] = json!(format!("{h}:{p}"));
                        }
                        _ => m.sites[i][k] = v.clone(),
                    }
                }
                ok(
                    id,
                    json!({"id": a["id"], "hostnames": m.sites[i]["hostnames"]}),
                )
            }
            "delete_site" => {
                m.writes += 1;
                let before = m.sites.len();
                m.sites.retain(|x| !(x["id"] == a["id"] && in_scope(x)));
                if m.sites.len() == before {
                    return refused(id, &format!("site {} not found", a["id"]));
                }
                ok(id, json!({"id": a["id"], "hostnames": []}))
            }
            "resync_dns" => {
                m.writes += 1;
                match m.sites.iter().find(|x| x["id"] == a["id"] && in_scope(x)) {
                    Some(x) => {
                        let v = view(x, &m);
                        ok(id, json!({"id": a["id"], "rows": v["dns"]}))
                    }
                    None => refused(id, "not found"),
                }
            }
            _ => (StatusCode::BAD_REQUEST, "unknown tool").into_response(),
        }
    }

    /// A ServanaGo that speaks the scoped contract, with its answers in SSE frames.
    pub(crate) async fn serve(s: S) -> String {
        s.lock().unwrap().dns_state = "synced".into();
        let app = Router::new().route("/mcp", post(mcp)).with_state(s);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://127.0.0.1:{port}/mcp")
    }

    fn spec(host: &str) -> Spec {
        Spec {
            hostnames: Some(vec![host.into()]),
            kind: Some("proxy".into()),
            scheme: Some("http".into()),
            upstream_host: Some("127.0.0.1".into()),
            upstream_port: Some(8080),
            notes: Some(format!("{SCOPE}test.example\nrole: mailhost")),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn reads_a_version_and_creates_lists_updates_and_deletes_sites_over_sse() {
        let s: S = Default::default();
        let c = Client::new(&serve(s.clone()).await, TOKEN).unwrap();
        let v = c.version().await.unwrap();
        assert_eq!((v.api, v.scope.as_str()), (1, "scoped"));
        assert!(v.capabilities.iter().any(|x| x == "cert_export"));
        let id = c.create_site(&spec("mail.example.com")).await.unwrap();
        let list = c.list_sites().await.unwrap();
        assert_eq!(
            (list.len(), list[0].id, list[0].upstream.as_str()),
            (1, id, "127.0.0.1:8080")
        );
        c.update_site(
            id,
            &Spec {
                cert_export: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let got = c.get_site(id).await.unwrap();
        assert!(
            got.cert_export
                && got.dns[0].state == "synced"
                && got.dns[0].hostname == "mail.example.com"
        );
        c.delete_site(id).await.unwrap();
        assert!(c.list_sites().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn errors_are_classified_and_the_token_never_appears_in_them() {
        let s: S = Default::default();
        let url = serve(s.clone()).await;
        let bad = Client::new(&url, "wrong-token").unwrap();
        assert_eq!(bad.version().await.unwrap_err(), SgError::Auth);
        let c = Client::new(&url, TOKEN).unwrap();
        // a tool refusal carries the server's words
        let mut x = spec("a.example.com");
        x.notes = Some("no marker".into());
        let SgError::Rejected(m) = c.create_site(&x).await.unwrap_err() else {
            panic!()
        };
        assert!(m.contains("must start with"), "{m}");
        // a hostname another site holds
        s.lock()
            .unwrap()
            .foreign_hosts
            .push("taken.example.com".into());
        let SgError::Rejected(m) = c.create_site(&spec("taken.example.com")).await.unwrap_err()
        else {
            panic!()
        };
        assert!(m.contains("already belongs to a site"), "{m}");
        // an id out of scope looks like a missing one
        assert!(
            matches!(c.get_site(99).await, Err(SgError::Rejected(m)) if m.contains("not found"))
        );
        // down, and nobody listening
        s.lock().unwrap().down = true;
        assert!(matches!(c.version().await, Err(SgError::Unavailable(_))));
        let none = Client::new("http://127.0.0.1:9/mcp", TOKEN).unwrap();
        let e = none.version().await.unwrap_err();
        assert!(
            matches!(&e, SgError::Unavailable(m) if !m.contains(TOKEN)),
            "{e}"
        );
    }

    #[test]
    fn only_this_host_or_a_private_address_is_accepted_as_the_endpoint() {
        for ok in [
            "http://127.0.0.1:8080/mcp",
            "http://localhost:8080/mcp",
            "http://10.0.0.5/mcp",
            "http://[::1]:8080/mcp",
            "https://172.17.0.1:8443/mcp",
        ] {
            assert!(Client::new(ok, "t").is_ok(), "{ok}");
        }
        for bad in [
            "http://8.8.8.8/mcp",
            "http://example.com/mcp",
            "ftp://127.0.0.1/mcp",
            "127.0.0.1:8080",
            "http://0.0.0.0/mcp",
        ] {
            assert!(Client::new(bad, "t").is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_fields_that_are_set_are_sent() {
        let v = json!(Spec {
            cert_export: Some(true),
            ..Default::default()
        });
        assert_eq!(v, json!({"cert_export": true}));
    }
}
