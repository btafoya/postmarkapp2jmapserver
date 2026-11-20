//! Postmark management: the Account API (servers, domains; account token) and the Server API (webhooks; server token).
//! Sending lives in `outbound`. Written by hand because the `postmark` crate cannot set or read the inbound settings.
use serde_json::{Value, json};

pub const DEFAULT_BASE: &str = "https://api.postmarkapp.com";
/// Postmark accepts 0..=30; at the top it effectively never blocks, so spam handling stays local.
pub const NEVER_BLOCK_SPAM: u32 = 30;

#[derive(Debug, PartialEq)]
pub enum PmError {
    /// 401: wrong token, or the wrong kind of token for this endpoint.
    Auth(String),
    RateLimited(u64),
    /// Postmark's own error code (HTTP 422 and friends), e.g. 610 "no MX record found yet".
    Api {
        code: i64,
        message: String,
    },
    Server(String),
    Network(String),
}

impl PmError {
    pub fn code(&self) -> Option<i64> {
        if let PmError::Api { code, .. } = self {
            Some(*code)
        } else {
            None
        }
    }
}

impl std::fmt::Display for PmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PmError::Auth(m) => write!(f, "Postmark refused the token: {m}"),
            PmError::RateLimited(s) => write!(f, "Postmark rate limit; retry in {s}s"),
            PmError::Api { code, message } => write!(f, "Postmark error {code}: {message}"),
            PmError::Server(m) => write!(f, "Postmark is having trouble: {m}"),
            PmError::Network(m) => write!(f, "cannot reach Postmark: {m}"),
        }
    }
}

impl std::error::Error for PmError {}

#[derive(Clone, Debug, PartialEq)]
pub struct ServerInfo {
    pub id: u64,
    pub name: String,
    pub api_token: String,
    pub inbound_hash: String,
    pub inbound_domain: String,
    pub inbound_hook_url: String,
    pub raw_email: bool,
    pub spam_threshold: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DomainInfo {
    pub id: u64,
    pub name: String,
    pub dkim_verified: bool,
    /// The DKIM record to publish: the pending key when one is being rotated in, else the current one.
    pub dkim_host: String,
    pub dkim_value: String,
    pub return_path_domain: String,
    pub return_path_verified: bool,
    pub return_path_cname: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WebhookInfo {
    pub id: u64,
    pub url: String,
    pub stream: String,
    pub delivery: bool,
    pub bounce: bool,
    pub spam_complaint: bool,
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn server_info(v: &Value) -> ServerInfo {
    ServerInfo {
        id: v["ID"].as_u64().unwrap_or(0),
        name: s(&v["Name"]),
        api_token: s(&v["ApiTokens"][0]),
        inbound_hash: s(&v["InboundHash"]),
        inbound_domain: s(&v["InboundDomain"]),
        inbound_hook_url: s(&v["InboundHookUrl"]),
        raw_email: v["RawEmailEnabled"].as_bool().unwrap_or(false),
        spam_threshold: v["InboundSpamThreshold"].as_u64().unwrap_or(0) as u32,
    }
}

fn domain_info(v: &Value) -> DomainInfo {
    let pending = !s(&v["DKIMPendingHost"]).is_empty();
    DomainInfo {
        id: v["ID"].as_u64().unwrap_or(0),
        name: s(&v["Name"]),
        dkim_verified: v["DKIMVerified"].as_bool().unwrap_or(false),
        dkim_host: s(&v[if pending {
            "DKIMPendingHost"
        } else {
            "DKIMHost"
        }]),
        dkim_value: s(&v[if pending {
            "DKIMPendingTextValue"
        } else {
            "DKIMTextValue"
        }]),
        return_path_domain: s(&v["ReturnPathDomain"]),
        return_path_verified: v["ReturnPathDomainVerified"].as_bool().unwrap_or(false),
        return_path_cname: s(&v["ReturnPathDomainCNAMEValue"]),
    }
}

fn webhook_info(v: &Value) -> WebhookInfo {
    let on = |t: &str| v["Triggers"][t]["Enabled"].as_bool().unwrap_or(false);
    WebhookInfo {
        id: v["ID"].as_u64().unwrap_or(0),
        url: s(&v["Url"]),
        stream: s(&v["MessageStream"]),
        delivery: on("Delivery"),
        bounce: on("Bounce"),
        spam_complaint: on("SpamComplaint"),
    }
}

/// One HTTP client for both APIs; the header decides which token kind is sent.
pub struct Pm {
    http: reqwest::Client,
    base: String,
    token: String,
    header: &'static str,
}

impl Pm {
    /// Account API: servers and domains.
    pub fn account(base: &str, token: &str) -> Pm {
        Pm::new(base, token, "X-Postmark-Account-Token")
    }

    /// Server API for one server: webhooks.
    pub fn server(base: &str, token: &str) -> Pm {
        Pm::new(base, token, "X-Postmark-Server-Token")
    }

    fn new(base: &str, token: &str, header: &'static str) -> Pm {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("http client");
        Pm {
            http,
            base: base.trim_end_matches('/').into(),
            token: token.into(),
            header,
        }
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Value, PmError> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header(self.header, &self.token)
            .header("Accept", "application/json")
            .query(query);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res = req
            .send()
            .await
            .map_err(|e| PmError::Network(e.to_string()))?;
        let status = res.status();
        let retry = res
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        let v: Value = res.json().await.unwrap_or(Value::Null);
        let (code, msg) = (v["ErrorCode"].as_i64().unwrap_or(0), s(&v["Message"]));
        match status.as_u16() {
            200..=299 if code == 0 => Ok(v),
            401 => Err(PmError::Auth(msg)),
            429 => Err(PmError::RateLimited(retry)),
            500..=599 => Err(PmError::Server(msg)),
            _ => Err(PmError::Api { code, message: msg }),
        }
    }

    // ---- Account API ----

    pub async fn find_server(&self, name: &str) -> Result<Option<ServerInfo>, PmError> {
        let v = self
            .call(
                reqwest::Method::GET,
                "/servers",
                &[("count", "500".into()), ("offset", "0".into())],
                None,
            )
            .await?;
        Ok(v["Servers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(server_info)
            .find(|x| x.name == name))
    }

    /// A live server with SMTP off (we only use the HTTP API).
    pub async fn create_server(&self, name: &str) -> Result<ServerInfo, PmError> {
        Ok(server_info(
            &self
                .call(
                    reqwest::Method::POST,
                    "/servers",
                    &[],
                    Some(json!({"Name": name, "DeliveryType": "Live", "SmtpApiActivated": false})),
                )
                .await?,
        ))
    }

    pub async fn get_server(&self, id: u64) -> Result<ServerInfo, PmError> {
        Ok(server_info(
            &self
                .call(reqwest::Method::GET, &format!("/servers/{id}"), &[], None)
                .await?,
        ))
    }

    /// Hook URL, raw email and spam threshold; the inbound domain is separate because Postmark insists on seeing the MX first.
    pub async fn set_inbound(&self, id: u64, hook_url: &str) -> Result<ServerInfo, PmError> {
        let body = json!({"InboundHookUrl": hook_url, "RawEmailEnabled": true, "InboundSpamThreshold": NEVER_BLOCK_SPAM});
        Ok(server_info(
            &self
                .call(
                    reqwest::Method::PUT,
                    &format!("/servers/{id}"),
                    &[],
                    Some(body),
                )
                .await?,
        ))
    }

    /// Error 610 means the MX record is not visible yet: callers retry later.
    pub async fn set_inbound_domain(&self, id: u64, domain: &str) -> Result<ServerInfo, PmError> {
        Ok(server_info(
            &self
                .call(
                    reqwest::Method::PUT,
                    &format!("/servers/{id}"),
                    &[],
                    Some(json!({"InboundDomain": domain})),
                )
                .await?,
        ))
    }

    pub async fn find_domain(&self, name: &str) -> Result<Option<DomainInfo>, PmError> {
        let v = self
            .call(
                reqwest::Method::GET,
                "/domains",
                &[("count", "500".into()), ("offset", "0".into())],
                None,
            )
            .await?;
        let id = v["Domains"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| s(&d["Name"]).eq_ignore_ascii_case(name))
            .and_then(|d| d["ID"].as_u64());
        match id {
            Some(id) => Ok(Some(self.get_domain(id).await?)),
            None => Ok(None),
        }
    }

    pub async fn create_domain(
        &self,
        name: &str,
        return_path: &str,
    ) -> Result<DomainInfo, PmError> {
        Ok(domain_info(
            &self
                .call(
                    reqwest::Method::POST,
                    "/domains",
                    &[],
                    Some(json!({"Name": name, "ReturnPathDomain": return_path})),
                )
                .await?,
        ))
    }

    pub async fn get_domain(&self, id: u64) -> Result<DomainInfo, PmError> {
        Ok(domain_info(
            &self
                .call(reqwest::Method::GET, &format!("/domains/{id}"), &[], None)
                .await?,
        ))
    }

    pub async fn verify_dkim(&self, id: u64) -> Result<DomainInfo, PmError> {
        Ok(domain_info(
            &self
                .call(
                    reqwest::Method::PUT,
                    &format!("/domains/{id}/verifyDkim"),
                    &[],
                    None,
                )
                .await?,
        ))
    }

    pub async fn verify_return_path(&self, id: u64) -> Result<DomainInfo, PmError> {
        Ok(domain_info(
            &self
                .call(
                    reqwest::Method::PUT,
                    &format!("/domains/{id}/verifyReturnPath"),
                    &[],
                    None,
                )
                .await?,
        ))
    }

    // ---- Server API ----

    pub async fn webhooks(&self, stream: &str) -> Result<Vec<WebhookInfo>, PmError> {
        let v = self
            .call(
                reqwest::Method::GET,
                "/webhooks",
                &[("MessageStream", stream.into())],
                None,
            )
            .await?;
        Ok(v["Webhooks"]
            .as_array()
            .into_iter()
            .flatten()
            .map(webhook_info)
            .collect())
    }

    fn webhook_body(url: &str, stream: &str, user: &str, pass: &str) -> Value {
        json!({"Url": url, "MessageStream": stream, "HttpAuth": {"Username": user, "Password": pass},
            "Triggers": {"Delivery": {"Enabled": true}, "Bounce": {"Enabled": true, "IncludeContent": false}, "SpamComplaint": {"Enabled": true, "IncludeContent": false}}})
    }

    pub async fn create_webhook(
        &self,
        url: &str,
        stream: &str,
        user: &str,
        pass: &str,
    ) -> Result<WebhookInfo, PmError> {
        Ok(webhook_info(
            &self
                .call(
                    reqwest::Method::POST,
                    "/webhooks",
                    &[],
                    Some(Pm::webhook_body(url, stream, user, pass)),
                )
                .await?,
        ))
    }

    pub async fn update_webhook(
        &self,
        id: u64,
        url: &str,
        stream: &str,
        user: &str,
        pass: &str,
    ) -> Result<WebhookInfo, PmError> {
        let mut b = Pm::webhook_body(url, stream, user, pass);
        b.as_object_mut().map(|o| o.remove("MessageStream")); // not editable
        Ok(webhook_info(
            &self
                .call(
                    reqwest::Method::PUT,
                    &format!("/webhooks/{id}"),
                    &[],
                    Some(b),
                )
                .await?,
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::{Path, Query, State},
        http::{HeaderMap, StatusCode},
        routing::{get, put},
    };
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    pub(crate) const ACCOUNT: &str = "acct-token";
    pub(crate) const SERVER: &str = "srv-token-1";

    #[derive(Default)]
    pub(crate) struct Mock {
        pub(crate) servers: Vec<Value>,
        pub(crate) domains: Vec<Value>,
        pub(crate) webhooks: Vec<Value>,
        /// Whether Postmark can see the MX record (error 610 otherwise) and the DKIM / Return-Path DNS records.
        pub(crate) mx_visible: bool,
        pub(crate) dns_visible: bool,
        pub(crate) fail: Option<(u16, Value)>,
    }
    pub(crate) type S = Arc<Mutex<Mock>>;
    type R = (StatusCode, Json<Value>);

    fn err(st: u16, code: i64, msg: &str) -> R {
        (
            StatusCode::from_u16(st).unwrap(),
            Json(json!({"ErrorCode": code, "Message": msg})),
        )
    }

    /// Account endpoints want the account token, server endpoints the server token, and each rejects the other's.
    fn guard(m: &Mock, h: &HeaderMap, want_account: bool) -> Option<R> {
        let (name, token) = if want_account {
            ("x-postmark-account-token", ACCOUNT)
        } else {
            ("x-postmark-server-token", SERVER)
        };
        if h.get(name).and_then(|v| v.to_str().ok()) != Some(token) {
            return Some(err(
                401,
                10,
                "Request does not contain a valid Server token.",
            ));
        }
        m.fail
            .as_ref()
            .map(|(st, b)| (StatusCode::from_u16(*st).unwrap(), Json(b.clone())))
    }

    async fn servers_list(State(s): State<S>, h: HeaderMap) -> R {
        let m = s.lock().unwrap();
        guard(&m, &h, true).unwrap_or((
            StatusCode::OK,
            Json(json!({"TotalCount": m.servers.len(), "Servers": m.servers})),
        ))
    }

    async fn server_create(State(s): State<S>, h: HeaderMap, Json(b): Json<Value>) -> R {
        let mut m = s.lock().unwrap();
        if let Some(r) = guard(&m, &h, true) {
            return r;
        }
        let id = m.servers.len() + 1;
        let v = json!({"ID": id, "Name": b["Name"], "ApiTokens": [SERVER], "InboundHash": format!("hash{id}"), "InboundDomain": "", "InboundHookUrl": "", "RawEmailEnabled": false,
            "InboundSpamThreshold": 0, "SmtpApiActivated": b["SmtpApiActivated"], "DeliveryType": b["DeliveryType"]});
        m.servers.push(v.clone());
        (StatusCode::OK, Json(v))
    }

    async fn server_get(State(s): State<S>, h: HeaderMap, Path(id): Path<usize>) -> R {
        let m = s.lock().unwrap();
        guard(&m, &h, true).unwrap_or_else(|| {
            m.servers
                .get(id - 1)
                .map(|v| (StatusCode::OK, Json(v.clone())))
                .unwrap_or_else(|| err(422, 600, "Server not found"))
        })
    }

    async fn server_edit(
        State(s): State<S>,
        h: HeaderMap,
        Path(id): Path<usize>,
        Json(b): Json<Value>,
    ) -> R {
        let mut m = s.lock().unwrap();
        if let Some(r) = guard(&m, &h, true) {
            return r;
        }
        if b.get("InboundDomain").is_some() && !m.mx_visible {
            return err(
                422,
                610,
                "We could not find an MX record pointing to the expected domain.",
            );
        }
        if b["InboundSpamThreshold"].as_u64().is_some_and(|t| t > 30) {
            return err(
                422,
                611,
                "InboundSpamThreshold value is invalid. Use a number between 0 and 30.",
            );
        }
        let Some(v) = m.servers.get_mut(id - 1) else {
            return err(422, 600, "Server not found");
        };
        for (k, val) in b.as_object().unwrap() {
            v[k] = val.clone();
        }
        (StatusCode::OK, Json(v.clone()))
    }

    async fn domains_list(State(s): State<S>, h: HeaderMap) -> R {
        let m = s.lock().unwrap();
        guard(&m, &h, true).unwrap_or((StatusCode::OK, Json(json!({"TotalCount": m.domains.len(), "Domains": m.domains.iter().map(|d| json!({"ID": d["ID"], "Name": d["Name"]})).collect::<Vec<_>>()}))))
    }

    async fn domain_create(State(s): State<S>, h: HeaderMap, Json(b): Json<Value>) -> R {
        let mut m = s.lock().unwrap();
        if let Some(r) = guard(&m, &h, true) {
            return r;
        }
        let id = m.domains.len() + 1;
        let name = b["Name"].as_str().unwrap();
        let v = json!({"ID": id, "Name": name, "DKIMVerified": false, "DKIMHost": "", "DKIMTextValue": "", "DKIMPendingHost": format!("20250101pm._domainkey.{name}"), "DKIMPendingTextValue": "k=rsa; p=ABC",
            "ReturnPathDomain": b["ReturnPathDomain"], "ReturnPathDomainVerified": false, "ReturnPathDomainCNAMEValue": "pm.mtasv.net"});
        m.domains.push(v.clone());
        (StatusCode::OK, Json(v))
    }

    async fn domain_get(State(s): State<S>, h: HeaderMap, Path(id): Path<usize>) -> R {
        let m = s.lock().unwrap();
        guard(&m, &h, true).unwrap_or_else(|| {
            m.domains
                .get(id - 1)
                .map(|v| (StatusCode::OK, Json(v.clone())))
                .unwrap_or_else(|| err(422, 600, "Domain not found"))
        })
    }

    async fn domain_verify(
        State(s): State<S>,
        h: HeaderMap,
        Path((id, what)): Path<(usize, String)>,
    ) -> R {
        let mut m = s.lock().unwrap();
        if let Some(r) = guard(&m, &h, true) {
            return r;
        }
        let ok = m.dns_visible;
        let Some(v) = m.domains.get_mut(id - 1) else {
            return err(422, 600, "Domain not found");
        };
        if ok {
            match what.as_str() {
                "verifyDkim" => {
                    v["DKIMVerified"] = json!(true);
                    v["DKIMHost"] = v["DKIMPendingHost"].clone();
                    v["DKIMTextValue"] = v["DKIMPendingTextValue"].clone();
                    v["DKIMPendingHost"] = json!("");
                    v["DKIMPendingTextValue"] = json!("");
                }
                _ => v["ReturnPathDomainVerified"] = json!(true),
            }
        }
        (StatusCode::OK, Json(v.clone()))
    }

    async fn webhooks_list(
        State(s): State<S>,
        h: HeaderMap,
        Query(q): Query<HashMap<String, String>>,
    ) -> R {
        let m = s.lock().unwrap();
        guard(&m, &h, false).unwrap_or_else(|| {
            let stream = q.get("MessageStream");
            (StatusCode::OK, Json(json!({"Webhooks": m.webhooks.iter().filter(|w| stream.is_none_or(|s| w["MessageStream"] == s.as_str())).collect::<Vec<_>>()})))
        })
    }

    async fn webhook_create(State(s): State<S>, h: HeaderMap, Json(b): Json<Value>) -> R {
        let mut m = s.lock().unwrap();
        if let Some(r) = guard(&m, &h, false) {
            return r;
        }
        let mut v = b.clone();
        v["ID"] = json!(m.webhooks.len() + 100);
        m.webhooks.push(v.clone());
        (StatusCode::OK, Json(v))
    }

    async fn webhook_edit(
        State(s): State<S>,
        h: HeaderMap,
        Path(id): Path<u64>,
        Json(b): Json<Value>,
    ) -> R {
        let mut m = s.lock().unwrap();
        if let Some(r) = guard(&m, &h, false) {
            return r;
        }
        let Some(v) = m.webhooks.iter_mut().find(|w| w["ID"] == id) else {
            return err(422, 700, "Webhook not found");
        };
        for (k, val) in b.as_object().unwrap() {
            v[k] = val.clone();
        }
        (StatusCode::OK, Json(v.clone()))
    }

    pub(crate) async fn serve(s: S) -> String {
        let app = Router::new()
            .route("/servers", get(servers_list).post(server_create))
            .route("/servers/{id}", get(server_get).put(server_edit))
            .route("/domains", get(domains_list).post(domain_create))
            .route("/domains/{id}", get(domain_get))
            .route("/domains/{id}/{what}", put(domain_verify))
            .route("/webhooks", get(webhooks_list).post(webhook_create))
            .route("/webhooks/{id}", put(webhook_edit))
            .with_state(s);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://127.0.0.1:{port}")
    }

    #[tokio::test]
    async fn servers_inbound_settings_and_the_mx_ordering_rule() {
        let s: S = Default::default();
        let base = serve(s.clone()).await;
        let acct = Pm::account(&base, ACCOUNT);
        assert_eq!(acct.find_server("example.com").await.unwrap(), None);
        let srv = acct.create_server("example.com").await.unwrap();
        assert_eq!(
            (
                srv.id,
                srv.api_token.as_str(),
                srv.inbound_hash.as_str(),
                srv.raw_email
            ),
            (1, SERVER, "hash1", false)
        );
        assert_eq!(s.lock().unwrap().servers[0]["SmtpApiActivated"], false); // SMTP stays off
        assert_eq!(
            acct.find_server("example.com").await.unwrap().unwrap().id,
            1
        ); // found again, not recreated
        // hook URL, raw email and the never-block threshold in one call
        let srv = acct
            .set_inbound(1, "https://pm:secret@mail.test/hooks/inbound")
            .await
            .unwrap();
        assert_eq!(
            (
                srv.inbound_hook_url.as_str(),
                srv.raw_email,
                srv.spam_threshold
            ),
            (
                "https://pm:secret@mail.test/hooks/inbound",
                true,
                NEVER_BLOCK_SPAM
            )
        );
        assert_eq!(s.lock().unwrap().servers[0]["InboundSpamThreshold"], 30);
        // the inbound domain is refused until Postmark sees the MX, then accepted
        let e = acct.set_inbound_domain(1, "example.com").await.unwrap_err();
        assert_eq!(
            (e.code(), e.to_string().contains("MX record")),
            (Some(610), true)
        );
        s.lock().unwrap().mx_visible = true;
        assert_eq!(
            acct.set_inbound_domain(1, "example.com")
                .await
                .unwrap()
                .inbound_domain,
            "example.com"
        );
        assert_eq!(
            acct.get_server(1).await.unwrap().inbound_domain,
            "example.com"
        );
        assert_eq!(acct.get_server(9).await.unwrap_err().code(), Some(600));
    }

    #[tokio::test]
    async fn domains_dkim_and_return_path_verification() {
        let s: S = Default::default();
        let base = serve(s.clone()).await;
        let acct = Pm::account(&base, ACCOUNT);
        assert_eq!(acct.find_domain("example.com").await.unwrap(), None);
        let d = acct
            .create_domain("example.com", "pm-bounces.example.com")
            .await
            .unwrap();
        // the pending key is what must be published
        assert_eq!(
            (
                d.dkim_verified,
                d.dkim_host.as_str(),
                d.dkim_value.as_str(),
                d.return_path_cname.as_str()
            ),
            (
                false,
                "20250101pm._domainkey.example.com",
                "k=rsa; p=ABC",
                "pm.mtasv.net"
            )
        );
        assert_eq!(
            acct.find_domain("EXAMPLE.com").await.unwrap().unwrap().id,
            d.id
        );
        // DNS not visible yet: verification calls succeed but report unverified
        let d = acct.verify_dkim(d.id).await.unwrap();
        assert!(
            !d.dkim_verified
                && !acct
                    .verify_return_path(d.id)
                    .await
                    .unwrap()
                    .return_path_verified
        );
        s.lock().unwrap().dns_visible = true;
        let d = acct.verify_dkim(d.id).await.unwrap();
        assert_eq!(
            (d.dkim_verified, d.dkim_host.as_str()),
            (true, "20250101pm._domainkey.example.com")
        ); // now the current key
        assert!(
            acct.verify_return_path(d.id)
                .await
                .unwrap()
                .return_path_verified
        );
    }

    #[tokio::test]
    async fn webhooks_use_the_server_token_and_are_updated_in_place() {
        let s: S = Default::default();
        let base = serve(s.clone()).await;
        let srv = Pm::server(&base, SERVER);
        assert!(srv.webhooks("outbound").await.unwrap().is_empty());
        let w = srv
            .create_webhook("https://mail.test/hooks/events", "outbound", "pm", "secret")
            .await
            .unwrap();
        assert_eq!(
            (
                w.url.as_str(),
                w.stream.as_str(),
                w.delivery,
                w.bounce,
                w.spam_complaint
            ),
            (
                "https://mail.test/hooks/events",
                "outbound",
                true,
                true,
                true
            )
        );
        assert_eq!(
            s.lock().unwrap().webhooks[0]["HttpAuth"],
            json!({"Username": "pm", "Password": "secret"})
        );
        let w = srv
            .update_webhook(
                w.id,
                "https://other.test/hooks/events",
                "outbound",
                "pm",
                "secret",
            )
            .await
            .unwrap();
        assert_eq!(w.url, "https://other.test/hooks/events");
        assert_eq!(srv.webhooks("outbound").await.unwrap().len(), 1);
        assert!(srv.webhooks("broadcast").await.unwrap().is_empty());
        // each API refuses the other's token
        assert!(matches!(
            Pm::account(&base, SERVER).create_server("x").await,
            Err(PmError::Auth(_))
        ));
        assert!(matches!(
            Pm::server(&base, ACCOUNT).webhooks("outbound").await,
            Err(PmError::Auth(_))
        ));
    }

    #[tokio::test]
    async fn errors_are_classified() {
        let s: S = Default::default();
        let base = serve(s.clone()).await;
        let acct = Pm::account(&base, ACCOUNT);
        s.lock().unwrap().fail = Some((429, json!({"ErrorCode": 0, "Message": "slow"})));
        assert_eq!(acct.find_server("x").await, Err(PmError::RateLimited(60)));
        s.lock().unwrap().fail = Some((503, json!({"ErrorCode": 100, "Message": "maintenance"})));
        assert!(
            matches!(acct.find_server("x").await, Err(PmError::Server(m)) if m == "maintenance")
        );
        s.lock().unwrap().fail = Some((
            422,
            json!({"ErrorCode": 614, "Message": "Entitlement limit reached"}),
        ));
        assert_eq!(acct.create_server("x").await.unwrap_err().code(), Some(614));
        s.lock().unwrap().fail = None;
        assert!(matches!(
            Pm::account("http://127.0.0.1:9", ACCOUNT)
                .find_server("x")
                .await,
            Err(PmError::Network(_))
        ));
        assert!(
            PmError::Auth("bad".into())
                .to_string()
                .contains("refused the token")
        );
    }
}
