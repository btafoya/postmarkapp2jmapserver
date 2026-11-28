//! MTA-STS (RFC 8461): the policy text and the id in the `_mta-sts` TXT record, which changes exactly when the policy does.

use sha2::{Digest, Sha256};

/// The policy file served at `https://mta-sts.<domain>/.well-known/mta-sts.txt`.
/// `mx` lists the hostnames that may receive the domain's mail.
pub fn policy(mode: &str, mx: &[&str], max_age: u32) -> String {
    let mut s = format!("version: STSv1\r\nmode: {mode}\r\n");
    for h in mx {
        s += &format!("mx: {h}\r\n");
    }
    s + &format!("max_age: {max_age}\r\n")
}

/// First 16 hex digits of the policy's SHA-256: a stable id that changes only with the policy.
pub fn id(policy: &str) -> String {
    Sha256::digest(policy.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_id_changes_when_and_only_when_the_policy_does() {
        let a = policy("testing", &["mail.example.com"], 86400);
        assert_eq!(id(&a), id(&policy("testing", &["mail.example.com"], 86400)));
        assert_eq!(id(&a).len(), 16);
        for other in [
            policy("enforce", &["mail.example.com"], 86400),
            policy(
                "testing",
                &["mail.example.com", "inbound.postmarkapp.com"],
                86400,
            ),
            policy("testing", &["mail.example.com"], 604800),
            policy("testing", &["mail2.example.com"], 86400),
        ] {
            assert_ne!(id(&a), id(&other));
        }
    }

    #[test]
    fn the_policy_is_crlf_lines_in_the_rfc_order() {
        assert_eq!(
            policy("testing", &["a.example"], 60),
            "version: STSv1\r\nmode: testing\r\nmx: a.example\r\nmax_age: 60\r\n"
        );
    }
}

use crate::store::Store;
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct Policies {
    pub store: Arc<Store>,
    /// `P2J_MX_HOSTNAME`
    pub mx_host: String,
}

/// `GET /.well-known/mta-sts.txt` for `Host: mta-sts.<domain>`. Only for a domain that receives directly and has not turned
/// MTA-STS off; everything else, and every other host, is a plain 404 (no hint which domains exist).
pub fn router(p: Policies) -> Router {
    Router::new()
        .route("/.well-known/mta-sts.txt", get(serve))
        .with_state(p)
}

fn text(p: &Policies, host: &str) -> Option<String> {
    let host = host.split(':').next()?.to_lowercase();
    let domain = host.strip_prefix("mta-sts.")?;
    let id = p.store.domain_id(domain).ok()??;
    let m = p.store.domain_mail(id).ok()?;
    if !m.direct() || m.mtasts_mode == "none" {
        return None;
    }
    let mut mx = vec![p.mx_host.as_str()];
    if m.mode == "both" {
        mx.push("inbound.postmarkapp.com");
    }
    Some(policy(&m.mtasts_mode, &mx, m.mtasts_max_age))
}

async fn serve(State(p): State<Policies>, h: HeaderMap) -> impl IntoResponse {
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let p2 = p.clone();
    let body = tokio::task::spawn_blocking(move || text(&p2, &host))
        .await
        .ok()
        .flatten();
    match body {
        Some(b) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/plain"),
                (header::CACHE_CONTROL, "max-age=3600"),
            ],
            b,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod serve_tests {
    use super::*;
    use crate::mailcfg::DomainMail;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    async fn get_as(app: &Router, host: &str) -> (StatusCode, String) {
        let r = app
            .clone()
            .oneshot(
                Request::get("/.well-known/mta-sts.txt")
                    .header("host", host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = r.status();
        let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        (st, String::from_utf8_lossy(&b).to_string())
    }

    #[tokio::test]
    async fn the_policy_is_served_only_for_a_direct_domain_on_its_own_host() {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(d.path()).unwrap());
        let (direct, both, pm) = (
            store.create_domain("direct.example").unwrap(),
            store.create_domain("both.example").unwrap(),
            store.create_domain("pm.example").unwrap(),
        );
        let _ = pm;
        store
            .set_domain_mail(
                direct,
                &DomainMail {
                    mode: "direct".into(),
                    mtasts_mode: "enforce".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .set_domain_mail(
                both,
                &DomainMail {
                    mode: "both".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let app = router(Policies {
            store,
            mx_host: "mx.example.net".into(),
        });
        let (st, body) = get_as(&app, "mta-sts.direct.example").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, policy("enforce", &["mx.example.net"], 86400));
        // the id in DNS is the hash of exactly this text
        assert_eq!(
            id(&body),
            id(&policy("enforce", &["mx.example.net"], 86400))
        );
        let (_, body) = get_as(&app, "MTA-STS.both.example:443").await;
        assert!(
            body.contains("mode: testing") && body.contains("mx: inbound.postmarkapp.com"),
            "{body}"
        );
        for host in [
            "mta-sts.pm.example",
            "mta-sts.unknown.example",
            "direct.example",
            "example.net",
            "",
        ] {
            assert_eq!(get_as(&app, host).await.0, StatusCode::NOT_FOUND, "{host}");
        }
    }
}
