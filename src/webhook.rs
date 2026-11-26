use crate::{mail, secrets::Vault, store::Store};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone)]
pub struct Hooks {
    pub store: Arc<Store>,
    /// Holds each domain's hook secret (`pm_hook_secret/<domain>`).
    pub vault: Vault,
}

#[cfg(test)]
impl Hooks {
    /// Secret "secret" for example.com and x.org, with a fixed test key.
    pub(crate) fn test(store: &Arc<Store>) -> Hooks {
        let vault = Vault::for_tests();
        for d in ["example.com", "x.org"] {
            vault
                .put(store, &crate::wizard::hook_secret_name(d), "secret")
                .unwrap();
        }
        Hooks {
            store: store.clone(),
            vault,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inbound {
    #[serde(rename = "MessageID")]
    message_id: String,
    original_recipient: String,
    raw_email: Option<String>,
    #[serde(default)]
    headers: Vec<Header>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Header {
    name: String,
    value: String,
}

pub fn router(h: Hooks) -> Router {
    Router::new()
        .route("/hooks/inbound", post(inbound))
        .route("/hooks/events", post(events))
        .route("/healthz", get(health))
        .with_state(h)
}

/// For monitoring and the load balancer: the database answers and the disk has room.
async fn health(State(h): State<Hooks>) -> (StatusCode, &'static str) {
    let store = h.store.clone();
    let ok = tokio::task::spawn_blocking(move || {
        store
            .read(|c| Ok(c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))?))
            .is_ok()
            && store.has_space().unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    if ok {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    }
}

/// The domain a hook call is for: Basic user = the domain, password = that domain's secret from the vault.
/// None for a wrong password, an unknown domain or a missing key; those cost the same work.
async fn authorize(h: &Hooks, headers: &HeaderMap) -> Option<String> {
    let got = headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Basic ")?;
    let raw = String::from_utf8(STANDARD.decode(got.trim()).ok()?).ok()?;
    let (user, pass) = raw.split_once(':')?;
    let (user, pass) = (user.to_lowercase(), pass.to_string());
    let (store, vault) = (h.store.clone(), h.vault.clone());
    tokio::task::spawn_blocking(move || {
        let want = vault
            .get(&store, &crate::wizard::hook_secret_name(&user))
            .ok()
            .flatten();
        let w = want.as_deref().unwrap_or("-");
        // Constant-time compare.
        let same = pass.len() == w.len()
            && pass.bytes().zip(w.bytes()).fold(0, |a, (x, y)| a | (x ^ y)) == 0;
        (same && want.is_some()).then_some(user)
    })
    .await
    .ok()
    .flatten()
}

/// user+tag@domain delivers to user@domain.
fn base_address(addr: &str) -> String {
    let a = addr.trim().to_lowercase();
    match a.split_once('@') {
        Some((l, d)) => format!("{}@{d}", l.split('+').next().unwrap_or(l)),
        None => a,
    }
}

/// Postmark Delivery, Bounce and SpamComplaint webhooks: update submission delivery status.
async fn events(State(h): State<Hooks>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let Some(domain) = authorize(&h, &headers).await else {
        return StatusCode::UNAUTHORIZED;
    };
    let Ok(ev) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    let store = h.store.clone();
    match tokio::task::spawn_blocking(move || crate::outbound::on_event(&store, &domain, &ev)).await
    {
        Ok(Ok(())) => StatusCode::OK,
        other => {
            tracing::error!(
                "event failed: {:?}",
                other.map(|r| r.map_err(|e| e.to_string()))
            );
            StatusCode::INTERNAL_SERVER_ERROR // transient: Postmark retries
        }
    }
}

async fn inbound(State(h): State<Hooks>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let Some(domain) = authorize(&h, &headers).await else {
        return StatusCode::UNAUTHORIZED;
    };
    let Ok(p) = serde_json::from_slice::<Inbound>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    let dom = h.store.domain_id(&domain).ok().flatten();
    let log = {
        let store = h.store.clone();
        move |acct: Option<u32>, kind: &str, why: &str| {
            crate::events::mail(&store, dom, acct, kind, why)
        }
    };
    let Some(raw) = p.raw_email else {
        tracing::error!(
            "inbound payload has no RawEmail: enable RawEmailEnabled on the Postmark server"
        );
        log(
            None,
            "in_error",
            "RawEmail missing: enable RawEmailEnabled on the Postmark server",
        );
        return StatusCode::INTERNAL_SERVER_ERROR;
    };
    let rcpt = base_address(&p.original_recipient);
    // This domain's secret only delivers to this domain: a leaked one cannot inject mail into another.
    if !rcpt.ends_with(&format!("@{domain}")) {
        log(None, "in_reject", "recipient is not in this hook's domain");
        return StatusCode::FORBIDDEN; // permanent: Postmark stops retrying
    }
    // A sender can add its own X-Spam-Score; take the highest so a forged low value never beats Postmark's.
    let spam = p
        .headers
        .iter()
        .filter(|x| x.name.eq_ignore_ascii_case("X-Spam-Score"))
        .filter_map(|x| x.value.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite()) // "NaN" parses, sorts above every number and fails every threshold
        .max_by(f64::total_cmp);
    // Whether the sender is who it says (a valid DKIM signature from the author's domain), for scheduling mail. Every copy of the header must say so.
    let tests: Vec<&str> = p
        .headers
        .iter()
        .filter(|x| x.name.eq_ignore_ascii_case("X-Spam-Tests"))
        .map(|x| x.value.as_str())
        .collect();
    let authentic = crate::itip::author_authenticated(&tests);
    let store = h.store.clone();
    let log2 = log.clone();
    // SQLite is blocking; keep it off the async workers.
    let res = tokio::task::spawn_blocking(move || -> crate::store::Result<StatusCode> {
        if !store.has_space()? {
            tracing::error!("data disk is full: refusing inbound mail so Postmark retries");
            log2(None, "in_error", "data disk is full");
            return Ok(StatusCode::SERVICE_UNAVAILABLE);
        }
        // The recipient is an account, an alias (one or more accounts) or the domain catch-all.
        let targets = store.resolve_recipient(&rcpt)?;
        if targets.is_empty() {
            log2(None, "in_reject", "no such recipient");
            return Ok(StatusCode::FORBIDDEN); // permanent: Postmark stops retrying
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        let mut deferred = false;
        for acct in targets {
            let key = crate::store::hash(&[&p.message_id, &rcpt, &acct.to_string()]);
            // Stored by an earlier try: nothing to do, and it must not be judged against a quota it may itself have filled.
            if store.delivered(&key)? {
                log2(Some(acct), "in_dup", "");
                continue;
            }
            // One full mailbox must not hold back the other recipients of an alias. Transient on purpose: the owner can
            // free space and Postmark's retries (about 10 hours) then succeed; a permanent 403 would end them at once.
            if store.over_quota(acct)? {
                tracing::warn!("account {acct} is over quota: deferring inbound mail");
                deferred = true;
                log2(Some(acct), "in_error", "over quota, Postmark will retry");
                continue;
            }
            let (role, name) = store.spam_target(acct, spam)?;
            let default = store.mailbox_id_or_create(acct, role, name)?;
            // Quarantined mail skips Sieve: a script may file or flag mail, never resurrect it (F6a).
            let routed = if role == "quarantine" {
                Some((vec![default], vec![]))
            } else {
                store.sieve_route(acct, raw.as_bytes(), spam, default, &rcpt, &p.message_id)?
            };
            let Some((mailbox_ids, keywords)) = routed else {
                log2(Some(acct), "in_ok", "discarded by the Sieve script");
                continue;
            };
            let in_inbox = role == "inbox";
            // Per target, so a retry after a partial failure delivers only to the targets still missing.
            let stored = mail::deliver(
                &store,
                mail::Delivery {
                    acct,
                    raw: raw.as_bytes(),
                    mailbox_ids,
                    received_at: now,
                    spam_score: spam,
                    keywords,
                    new_mail: true,
                    dedupe: Some(key),
                },
            )?;
            if stored.is_some() {
                log2(Some(acct), "in_ok", if role == "inbox" { "" } else { role });
            } else {
                log2(Some(acct), "in_dup", "already stored");
            }
            // Calendar replies, updates and cancellations act on the calendar, once per message (not on a retry), never for spam or quarantined mail.
            // The mail is already stored, so a problem here is logged and does not make Postmark retry.
            if stored.is_some() && in_inbox {
                if let Err(e) = store.process_itip(acct, raw.as_bytes(), authentic) {
                    tracing::warn!("scheduling mail: {e}");
                }
            }
        }
        Ok(if deferred {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        })
    })
    .await;
    match res {
        Ok(Ok(code)) => code,
        Ok(Err(e)) => {
            tracing::error!("inbound failed: {e}");
            log(None, "in_error", &e.to_string());
            StatusCode::INTERNAL_SERVER_ERROR // transient: Postmark retries
        }
        Err(e) => {
            tracing::error!("inbound task: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    fn payload(rcpt: &str) -> String {
        let raw = "From: Ann <ann@x.org>\r\nTo: bob@example.com\r\nSubject: hi\r\nMessage-ID: <1@x.org>\r\n\r\nhello there\r\n";
        serde_json::json!({
            "MessageID": "pm-1", "OriginalRecipient": rcpt, "RawEmail": raw,
            "Headers": [{"Name": "X-Spam-Score", "Value": "1.5"}]
        })
        .to_string()
    }

    async fn post(app: &Router, auth: Option<&str>, body: String) -> StatusCode {
        let mut r = Request::post("/hooks/inbound");
        if let Some(a) = auth {
            // "pm:" stands for the domain these tests deliver to
            r = r.header(
                "authorization",
                format!(
                    "Basic {}",
                    STANDARD.encode(a.replacen("pm:", "example.com:", 1))
                ),
            );
        }
        app.clone()
            .oneshot(r.body(Body::from(body)).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn inbound_results_are_logged_for_the_admin_pages() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));
        post(&app, Some("pm:secret"), payload("nobody@example.com")).await;
        post(&app, Some("pm:secret"), payload("bob@example.com")).await;
        post(&app, Some("pm:secret"), payload("bob@example.com")).await; // the retry
        post(&app, Some("pm:secret"), "{".into()).await; // not a payload: nothing to record
        let f = crate::events::Filter {
            domain: None,
            q: String::new(),
            kind: String::new(),
            hours: 24,
            before: None,
        };
        let mut got: Vec<(String, String)> =
            crate::events::rows(&store, &crate::events::Scope(None), &f, true)
                .unwrap()
                .into_iter()
                .map(|r| (r.via_or_kind, r.result))
                .collect();
        got.reverse();
        assert_eq!(
            got,
            [
                ("in_reject".to_string(), "no such recipient".to_string()),
                ("in_ok".to_string(), String::new()),
                ("in_dup".to_string(), String::new())
            ]
        );
    }

    #[tokio::test]
    async fn inbound_delivers_once_and_rejects_bad_requests() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));

        assert_eq!(
            post(&app, None, payload("bob@example.com")).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            post(&app, Some("pm:wrong"), payload("bob@example.com")).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            post(&app, Some("pm:secret"), payload("nobody@example.com")).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(&app, Some("pm:secret"), "{".into()).await,
            StatusCode::BAD_REQUEST
        );

        // plus-addressing delivers to the base user; the retry is a no-op.
        assert_eq!(
            post(&app, Some("pm:secret"), payload("Bob+news@example.com")).await,
            StatusCode::OK
        );
        assert_eq!(
            post(&app, Some("pm:secret"), payload("Bob+news@example.com")).await,
            StatusCode::OK
        );

        let inbox = store.mailbox_by_role(acct, "inbox").unwrap().unwrap();
        let ids = mail::query_mailbox(&store, acct, inbox.id).unwrap();
        assert_eq!(ids.len(), 1);
        let m = mail::email(&store, acct, ids[0]).unwrap().unwrap();
        assert_eq!(m.subject, "hi");
        assert_eq!(m.from[0].email, "ann@x.org");
        assert_eq!(m.spam_score, Some(1.5));
        assert_eq!(m.preview.trim(), "hello there");
        assert!(store.blob(&m.blob_id).unwrap().is_some());
        assert_eq!(store.state(acct, crate::store::TY_EMAIL).unwrap(), 1); // duplicate wrote nothing
    }

    #[tokio::test]
    async fn a_domains_secret_works_for_that_domain_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (bob, amy) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("amy@x.org").unwrap(),
        );
        let h = Hooks::test(&store);
        h.vault
            .put(&store, &crate::wizard::hook_secret_name("x.org"), "xsecret")
            .unwrap();
        let app = router(h);
        let inbox = |a: u32| {
            mail::query_mailbox(
                &store,
                a,
                store.mailbox_by_role(a, "inbox").unwrap().unwrap().id,
            )
            .unwrap()
            .len()
        };

        // wrong password, another domain's password, a domain without a secret: all refused
        for auth in [
            "example.com:wrong",
            "example.com:xsecret",
            "other.net:secret",
            "example.com:",
            ":secret",
        ] {
            assert_eq!(
                post(&app, Some(auth), payload("bob@example.com")).await,
                StatusCode::UNAUTHORIZED,
                "{auth}"
            );
        }
        // a valid secret delivers to its own domain, whatever the case of the user name ...
        assert_eq!(
            post(&app, Some("Example.COM:secret"), payload("bob@example.com")).await,
            StatusCode::OK
        );
        // ... and never to another: permanent refusal, nothing stored
        assert_eq!(
            post(&app, Some("example.com:secret"), payload("amy@x.org")).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!((inbox(bob), inbox(amy)), (1, 0));
        assert_eq!(
            post(&app, Some("x.org:xsecret"), payload("amy@x.org")).await,
            StatusCode::OK
        );
        assert_eq!(inbox(amy), 1);
    }

    #[tokio::test]
    async fn a_full_disk_gets_a_retryable_error_and_health_reports_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));
        let health = || async {
            app.clone()
                .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        };
        assert_eq!(health().await, StatusCode::OK);

        store.set_min_free(u64::MAX);
        assert_eq!(
            post(&app, Some("pm:secret"), payload("bob@example.com")).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(health().await, StatusCode::SERVICE_UNAVAILABLE);
        let inbox = store.mailbox_by_role(acct, "inbox").unwrap().unwrap();
        assert!(
            mail::query_mailbox(&store, acct, inbox.id)
                .unwrap()
                .is_empty()
        ); // nothing was stored or acknowledged

        store.set_min_free(1); // Postmark's retry succeeds once there is room
        assert_eq!(
            post(&app, Some("pm:secret"), payload("bob@example.com")).await,
            StatusCode::OK
        );
        assert_eq!(
            mail::query_mailbox(&store, acct, inbox.id).unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn calendar_replies_by_mail_act_only_when_signed_by_the_authors_domain_and_not_for_spam_or_retries()
     {
        use mail_builder::{MessageBuilder, headers::content_type::ContentType};
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));
        let cal = crate::calendar::calendar_get(
            &store,
            acct,
            &serde_json::json!({"accountId": "x", "ids": null, "properties": ["id"]}),
        )
        .ok()
        .unwrap()["list"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let event = serde_json::json!({"uid": "evt-1", "title": "Review", "start": "2026-06-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H", "sequence": 0,
            "participants": {"o": {"email": "bob@example.com", "roles": {"owner": true}}, "a": {"name": "Ann", "email": "ann@example.org"}}});
        let mut with_cal = event.clone();
        with_cal["calendarIds"] = serde_json::json!({cal: true});
        crate::calendar::event_set(
            &store,
            acct,
            &serde_json::json!({"accountId": "x", "create": {"e": with_cal}}),
        )
        .ok()
        .unwrap();
        let status = || {
            crate::calendar::event_by_uid(&store, acct, "evt-1")
                .unwrap()
                .unwrap()["participants"]["a"]["participationStatus"]
                .clone()
        };
        let notes = || {
            crate::calendar::notification_query(
                &store,
                acct,
                &serde_json::json!({"accountId": "x"}),
            )
            .ok()
            .unwrap()["total"]
                .as_i64()
                .unwrap()
        };
        let inbox_count = |role: &str| {
            let m = store.mailbox_by_role(acct, role).unwrap();
            m.map(|m| mail::query_mailbox(&store, acct, m.id).unwrap().len())
                .unwrap_or(0)
        };
        // a reply from ann as a mail program sends it, in the shape Postmark delivers it
        let reply = |msg_id: &str, answer: &str, tests: &[&str], score: &str| {
            let mut e = event.as_object().unwrap().clone();
            e["participants"]["a"]["participationStatus"] = serde_json::json!(answer);
            let ics = crate::itip::build(
                "REPLY",
                &e,
                Some(&std::collections::BTreeSet::from([
                    "ann@example.org".to_string()
                ])),
                1_800_000_000,
            );
            let raw = MessageBuilder::new()
                .from("ann@example.org".to_string())
                .to("bob@example.com".to_string())
                .subject("Reply")
                .text_body("answer attached")
                .attachment(
                    ContentType::new("text/calendar").attribute("method", "REPLY"),
                    "reply.ics",
                    ics.into_bytes(),
                )
                .write_to_vec()
                .unwrap();
            let mut headers = vec![serde_json::json!({"Name": "X-Spam-Score", "Value": score})];
            headers.extend(
                tests
                    .iter()
                    .map(|t| serde_json::json!({"Name": "X-Spam-Tests", "Value": t})),
            );
            serde_json::json!({"MessageID": msg_id, "OriginalRecipient": "bob@example.com", "RawEmail": String::from_utf8(raw).unwrap(), "Headers": headers}).to_string()
        };
        const SIGNED: &str = "DKIM_SIGNED,DKIM_VALID,DKIM_VALID_AU,SPF_PASS";

        // signed by ann's own domain: applied, with a notification
        assert_eq!(
            post(
                &app,
                Some("pm:secret"),
                reply("m1", "accepted", &[SIGNED], "0.1")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            (status(), notes(), inbox_count("inbox")),
            (serde_json::json!("accepted"), 1, 1)
        );
        // Postmark's retry of the same message: delivered once, applied once
        assert_eq!(
            post(
                &app,
                Some("pm:secret"),
                reply("m1", "accepted", &[SIGNED], "0.1")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!((notes(), inbox_count("inbox")), (1, 1));
        // not signed by her domain: the mail is delivered like any other, but the calendar is not touched
        assert_eq!(
            post(
                &app,
                Some("pm:secret"),
                reply(
                    "m2",
                    "declined",
                    &["DKIM_SIGNED,DKIM_VALID,SPF_PASS"],
                    "0.1"
                )
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            (status(), notes(), inbox_count("inbox")),
            (serde_json::json!("accepted"), 1, 2)
        );
        // a forger adding its own "signed" header cannot outvote the one Postmark wrote
        assert_eq!(
            post(
                &app,
                Some("pm:secret"),
                reply("m3", "declined", &[SIGNED, "SPF_FAIL"], "0.1")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!((status(), notes()), (serde_json::json!("accepted"), 1));
        assert_eq!(
            post(
                &app,
                Some("pm:secret"),
                reply("m4", "declined", &["SPF_FAIL", SIGNED], "0.1")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!((status(), notes()), (serde_json::json!("accepted"), 1));
        // spam does not act either, even when its headers look right: it is stored in Junk and the calendar is left alone
        store.set_spam("example.com", Some(5.0), None, 30).unwrap();
        assert_eq!(
            post(
                &app,
                Some("pm:secret"),
                reply("m5", "declined", &[SIGNED], "9.0")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            (status(), notes(), inbox_count("junk")),
            (serde_json::json!("accepted"), 1, 1)
        );
        // the same kind of message, clean and signed, does act: nothing above was a fluke
        assert_eq!(
            post(
                &app,
                Some("pm:secret"),
                reply("m6", "declined", &[SIGNED], "0.1")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!((status(), notes()), (serde_json::json!("declined"), 2));
    }

    #[tokio::test]
    async fn an_account_over_quota_gets_a_retryable_error_until_space_is_freed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let cat = store.create_account("cat@example.com").unwrap();
        store
            .set_alias(
                "team@example.com",
                &["bob@example.com".into(), "cat@example.com".into()],
            )
            .unwrap();
        let app = router(Hooks::test(&store));
        let count = |a: u32| {
            let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
            mail::query_mailbox(&store, a, inbox).unwrap().len()
        };

        assert_eq!(
            post(&app, Some("pm:secret"), payload("bob@example.com")).await,
            StatusCode::OK
        );
        store.set_quota("bob@example.com", Some(1)).unwrap(); // already holding more than that
        let mut second =
            serde_json::from_str::<serde_json::Value>(&payload("bob@example.com")).unwrap();
        second["MessageID"] = "pm-2".into();
        assert_eq!(
            post(&app, Some("pm:secret"), second.to_string()).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(count(acct), 1);

        // an alias reaching a free mailbox (bob) and a full one (cat): bob gets it on the first try, the retry adds nothing for him
        store.set_quota("bob@example.com", None).unwrap();
        store.set_quota("cat@example.com", Some(0)).unwrap();
        let mut team =
            serde_json::from_str::<serde_json::Value>(&payload("team@example.com")).unwrap();
        team["MessageID"] = "pm-3".into();
        assert_eq!(
            post(&app, Some("pm:secret"), team.to_string()).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!((count(acct), count(cat)), (2, 0));
        store.set_quota("cat@example.com", None).unwrap();
        assert_eq!(
            post(&app, Some("pm:secret"), team.to_string()).await,
            StatusCode::OK
        );
        assert_eq!((count(acct), count(cat)), (2, 1));
        assert_eq!(
            post(&app, Some("pm:secret"), team.to_string()).await,
            StatusCode::OK
        );
        assert_eq!((count(acct), count(cat)), (2, 1));

        // the first recipient being full does not hold back the second: cat gets it now, bob on the retry
        let mut t4 =
            serde_json::from_str::<serde_json::Value>(&payload("team@example.com")).unwrap();
        t4["MessageID"] = "pm-4".into();
        store.set_quota("bob@example.com", Some(0)).unwrap();
        assert_eq!(
            post(&app, Some("pm:secret"), t4.to_string()).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!((count(acct), count(cat)), (2, 2));
        store.set_quota("bob@example.com", None).unwrap();
        assert_eq!(
            post(&app, Some("pm:secret"), t4.to_string()).await,
            StatusCode::OK
        );
        assert_eq!((count(acct), count(cat)), (3, 2));

        // delivering can itself fill a mailbox; the retry must not then count that against the recipient who already has it
        let mut t5 =
            serde_json::from_str::<serde_json::Value>(&payload("team@example.com")).unwrap();
        t5["MessageID"] = "pm-5".into();
        store.set_quota("bob@example.com", Some(0)).unwrap();
        store
            .set_quota("cat@example.com", Some(store.used_bytes(cat).unwrap() + 1))
            .unwrap();
        assert_eq!(
            post(&app, Some("pm:secret"), t5.to_string()).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(store.over_quota(cat).unwrap() && count(cat) == 3);
        store.set_quota("bob@example.com", None).unwrap();
        assert_eq!(
            post(&app, Some("pm:secret"), t5.to_string()).await,
            StatusCode::OK
        );
        assert_eq!((count(acct), count(cat)), (4, 3));
    }

    #[tokio::test]
    async fn spam_tiers_route_to_junk_and_quarantine_which_expires() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));
        let count = |role: &str| match store.mailbox_by_role(acct, role).unwrap() {
            Some(m) => mail::query_mailbox(&store, acct, m.id).unwrap().len(),
            None => 0,
        };
        let send = |id: &str, score: &str| {
            let mut p =
                serde_json::from_str::<serde_json::Value>(&payload("bob@example.com")).unwrap();
            p["MessageID"] = id.into();
            p["Headers"][0]["Value"] = score.into();
            post(&app, Some("pm:secret"), p.to_string())
        };

        // no thresholds: everything lands in the inbox
        assert_eq!(send("m0", "99").await, StatusCode::OK);
        assert_eq!(
            (count("inbox"), count("junk"), count("quarantine")),
            (1, 0, 0)
        );

        store
            .set_spam("example.com", Some(5.0), Some(10.0), 30)
            .unwrap();
        for (id, score) in [("m1", "1.5"), ("m2", "5"), ("m3", "9.9"), ("m4", "10")] {
            assert_eq!(send(id, score).await, StatusCode::OK);
        }
        assert_eq!(
            (count("inbox"), count("junk"), count("quarantine")),
            (2, 2, 1)
        );

        // a forged low score from the sender cannot override Postmark's high one, in either header order
        for (id, order) in [
            ("f1", ["0.1", "12"]),
            ("f2", ["12", "0.1"]),
            ("f3", ["NaN", "12"]),
            ("f4", ["12", "inf"]),
        ] {
            let mut p =
                serde_json::from_str::<serde_json::Value>(&payload("bob@example.com")).unwrap();
            p["MessageID"] = id.into();
            p["Headers"] = order
                .map(|v| serde_json::json!({"Name": "X-Spam-Score", "Value": v}))
                .to_vec()
                .into();
            assert_eq!(
                post(&app, Some("pm:secret"), p.to_string()).await,
                StatusCode::OK
            );
        }
        assert_eq!(count("quarantine"), 5);
        assert_eq!(
            store
                .purge_quarantine(crate::store::now() + 31 * 86400)
                .unwrap(),
            5
        );
        assert_eq!(send("m5", "10").await, StatusCode::OK);

        // inside the window nothing goes; past it the quarantined copy is destroyed and reported in the changelog
        let before = store.state(acct, crate::store::TY_EMAIL).unwrap();
        assert_eq!(
            store
                .purge_quarantine(crate::store::now() + 29 * 86400)
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .purge_quarantine(crate::store::now() + 31 * 86400)
                .unwrap(),
            1
        );
        assert_eq!((count("quarantine"), count("junk")), (0, 2));
        assert_eq!(
            store.state(acct, crate::store::TY_EMAIL).unwrap(),
            before + 1
        );
    }

    #[tokio::test]
    async fn sieve_files_flags_discards_and_never_loses_mail() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));
        let in_box = |name: &str| {
            let m = store
                .mailboxes(acct)
                .unwrap()
                .into_iter()
                .find(|m| m.name == name);
            m.map(|m| mail::query_mailbox(&store, acct, m.id).unwrap())
                .unwrap_or_default()
        };
        let mut n = 0;
        let mut send = |score: &str| {
            n += 1;
            let mut p =
                serde_json::from_str::<serde_json::Value>(&payload("bob@example.com")).unwrap();
            p["MessageID"] = format!("s{n}").into();
            p["Headers"][0]["Value"] = score.into();
            post(&app, Some("pm:secret"), p.to_string())
        };
        let set = |s: &str| {
            store.put_script(acct, "main", s).unwrap();
            store.activate_script(acct, Some("main")).unwrap();
        };

        // a script that does not compile is refused and changes nothing; an unknown script cannot be activated
        assert!(
            store
                .put_script(acct, "bad", "fileinto \"x\"; garbage(")
                .is_err()
        );
        assert!(store.activate_script(acct, Some("bad")).is_err());

        // fileinto :create with a flag: filed, flagged, and not in the inbox
        set(
            "require [\"fileinto\", \"imap4flags\", \"mailbox\"];\nif header :contains \"subject\" \"hi\" { fileinto :create :flags \"\\\\Seen\" \"Receipts\"; }",
        );
        assert_eq!(send("1.5").await, StatusCode::OK);
        let receipts = in_box("Receipts");
        assert_eq!((receipts.len(), in_box("Inbox").len()), (1, 0));
        assert!(
            mail::email(&store, acct, receipts[0])
                .unwrap()
                .unwrap()
                .keywords
                .contains(&"$seen".to_string())
        );

        // discard stores nothing, but still answers 200
        set("discard;");
        assert_eq!(send("1.5").await, StatusCode::OK);
        assert_eq!((in_box("Inbox").len(), in_box("Receipts").len()), (0, 1));

        // actions we cannot carry out yet deliver normally instead of dropping the mail
        set("require [\"vacation\"];\nvacation \"away\";");
        assert_eq!(send("1.5").await, StatusCode::OK);
        set("require [\"reject\"];\nreject \"no\";");
        assert_eq!(send("1.5").await, StatusCode::OK);
        assert_eq!(in_box("Inbox").len(), 2);

        // spamtest sees the score: 1.5 is "maybe spam" (3 of 10)
        set(
            "require [\"spamtest\", \"relational\", \"comparator-i;ascii-numeric\", \"fileinto\", \"mailbox\"];\nif spamtest :value \"ge\" :comparator \"i;ascii-numeric\" \"2\" { fileinto :create \"Maybe\"; }",
        );
        assert_eq!(send("1.5").await, StatusCode::OK);
        assert_eq!(in_box("Maybe").len(), 1);

        // quarantined mail skips the script; turning filtering off restores plain delivery
        store.set_spam("example.com", None, Some(10.0), 30).unwrap();
        set("require \"fileinto\";\nfileinto \"Receipts\";");
        assert_eq!(send("12").await, StatusCode::OK);
        assert_eq!(
            (in_box("Quarantine").len(), in_box("Receipts").len()),
            (1, 1)
        );
        store.activate_script(acct, None).unwrap();
        assert_eq!(send("1.5").await, StatusCode::OK);
        assert_eq!(in_box("Inbox").len(), 3);
    }

    #[tokio::test]
    async fn sieve_vacation_and_redirect_go_out_through_the_queue() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));
        let inbox = || {
            let m = store.mailbox_by_role(acct, "inbox").unwrap().unwrap();
            mail::query_mailbox(&store, acct, m.id).unwrap().len()
        };
        // (recipients, From) of every queued submission, oldest first
        let queued = || -> Vec<(String, String)> {
            store
                .read(|c| {
                    let mut s = c.prepare(
                        "SELECT rcpts, from_email FROM submissions WHERE account_id=? ORDER BY id",
                    )?;
                    Ok(s.query_map([acct], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<Result<_, _>>()?)
                })
                .unwrap()
        };
        let send = |id: &str, score: &str, extra: Option<(&str, &str)>| {
            let mut p =
                serde_json::from_str::<serde_json::Value>(&payload("bob@example.com")).unwrap();
            p["MessageID"] = id.into();
            p["Headers"][0]["Value"] = score.into();
            if let Some((name, value)) = extra {
                let raw = p["RawEmail"].as_str().unwrap().replacen(
                    "Subject:",
                    &format!("{name}: {value}\r\nSubject:"),
                    1,
                );
                p["RawEmail"] = raw.into();
            }
            post(&app, Some("pm:secret"), p.to_string())
        };
        let set = |s: &str| {
            store.put_script(acct, "main", s).unwrap();
            store.activate_script(acct, Some("main")).unwrap();
        };

        // vacation: kept as usual, one reply per sender from the account's own address; later mail from them gets none
        set("require [\"vacation\"];\nvacation :days 1 \"I am away\";");
        assert_eq!(send("v1", "1.5", None).await, StatusCode::OK);
        assert_eq!(send("v2", "1.5", None).await, StatusCode::OK);
        assert_eq!(
            queued(),
            vec![("[\"ann@x.org\"]".to_string(), "bob@example.com".to_string())]
        );
        assert_eq!(inbox(), 2);
        // never to mailing lists, to automatic mail, or to spam
        assert_eq!(
            send("v3", "1.5", Some(("List-Id", "<l.x.org>"))).await,
            StatusCode::OK
        );
        assert_eq!(
            send("v4", "1.5", Some(("Auto-Submitted", "auto-generated"))).await,
            StatusCode::OK
        );
        assert_eq!(queued().len(), 1);
        store
            .read(|c| Ok(c.execute("DELETE FROM sieve_seen", [])?))
            .unwrap();
        assert_eq!(send("v5", "7", None).await, StatusCode::OK);
        assert_eq!((queued().len(), inbox()), (1, 5));

        // redirect without keep: forwarded once, nothing stored locally, and a Postmark retry forwards nothing more
        set("redirect \"fwd@elsewhere.org\";");
        assert_eq!(send("r1", "1.5", None).await, StatusCode::OK);
        assert_eq!(send("r1", "1.5", None).await, StatusCode::OK);
        assert_eq!(queued().len(), 2);
        assert_eq!(
            queued()[1],
            (
                "[\"fwd@elsewhere.org\"]".to_string(),
                "bob@example.com".to_string()
            )
        );
        assert_eq!(inbox(), 5);
        let sent = store.mailbox_by_role(acct, "sent").unwrap().unwrap();
        let fwd = mail::email(
            &store,
            acct,
            mail::query_mailbox(&store, acct, sent.id).unwrap()[0],
        )
        .unwrap()
        .unwrap();
        let raw = String::from_utf8(store.blob(&fwd.blob_id).unwrap().unwrap()).unwrap();
        assert!(
            raw.contains("X-P2J-Redirect: bob@example.com")
                && raw.contains("Reply-To: <ann@x.org>"),
            "{raw}"
        );
        // our own marker coming back means a loop: kept here, not forwarded again, never dropped (the header can be forged)
        assert_eq!(
            send("r2", "1.5", Some(("X-P2J-Redirect", "bob@example.com"))).await,
            StatusCode::OK
        );
        assert_eq!((queued().len(), inbox()), (2, 6));
        // a chain through other accounts is carried along, and too many hops count as a loop even without our own mark
        assert_eq!(
            send("r4", "1.5", Some(("X-P2J-Redirect", "carl@example.com"))).await,
            StatusCode::OK
        );
        assert_eq!(queued().len(), 3);
        let sent_ids = mail::query_mailbox(&store, acct, sent.id).unwrap();
        let chain = mail::email(&store, acct, sent_ids[0]).unwrap().unwrap();
        let raw = String::from_utf8(store.blob(&chain.blob_id).unwrap().unwrap()).unwrap();
        assert!(
            raw.contains("X-P2J-Redirect: carl@example.com")
                && raw.contains("X-P2J-Redirect: bob@example.com"),
            "{raw}"
        );
        let many = (0..8)
            .map(|i| format!("hop{i}@example.net"))
            .collect::<Vec<_>>()
            .join("\r\nX-P2J-Redirect: ");
        assert_eq!(
            send("r5", "1.5", Some(("X-P2J-Redirect", &many))).await,
            StatusCode::OK
        );
        assert_eq!((queued().len(), inbox()), (3, 7));
        // spam is not forwarded; it stays in the mailbox instead of vanishing
        assert_eq!(send("r3", "7", None).await, StatusCode::OK);
        assert_eq!((queued().len(), inbox()), (3, 8));

        // vacation never answers the null sender (bounces), even from a "normal" looking From
        set("require [\"vacation\"];\nvacation :days 1 \"I am away\";");
        store
            .read(|c| Ok(c.execute("DELETE FROM sieve_seen", [])?))
            .unwrap();
        assert_eq!(
            send("n1", "1.5", Some(("Return-Path", "<>"))).await,
            StatusCode::OK
        );
        assert_eq!(queued().len(), 3);
        assert_eq!(send("n2", "1.5", None).await, StatusCode::OK);
        assert_eq!(queued().len(), 4);
    }

    #[tokio::test]
    async fn vacation_response_replies_inside_its_dates_and_alongside_a_script() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let acct = store.create_account("bob@example.com").unwrap();
        let app = router(Hooks::test(&store));
        let vac = |patch: serde_json::Value| {
            crate::jmap_sieve::vacation_set(
                &store,
                acct,
                &serde_json::json!({"accountId": "a1", "update": {"singleton": patch}}),
            )
            .ok()
            .unwrap()
        };
        let queued = || {
            store
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT COUNT(*) FROM submissions WHERE account_id=?",
                        [acct],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .unwrap()
        };
        let in_box = |name: &str| {
            let m = store
                .mailboxes(acct)
                .unwrap()
                .into_iter()
                .find(|m| m.name == name);
            m.map(|m| mail::query_mailbox(&store, acct, m.id).unwrap().len())
                .unwrap_or(0)
        };
        let mut n = 0;
        let mut send = || {
            n += 1;
            store
                .read(|c| Ok(c.execute("DELETE FROM sieve_seen", [])?))
                .unwrap(); // a fresh sender each time
            let mut p =
                serde_json::from_str::<serde_json::Value>(&payload("bob@example.com")).unwrap();
            p["MessageID"] = format!("v{n}").into();
            post(&app, Some("pm:secret"), p.to_string())
        };

        // enabled: one reply from the account's address with the subject and the quoted, multi-line text
        let r = vac(
            serde_json::json!({"isEnabled": true, "subject": "Away", "textBody": "Back \"Monday\"\nthanks"}),
        );
        assert_eq!(r["updated"]["singleton"], serde_json::Value::Null);
        assert_eq!(send().await, StatusCode::OK);
        assert_eq!((queued(), in_box("Inbox")), (1, 1)); // the mail itself is still delivered
        let sent = store.mailbox_by_role(acct, "sent").unwrap().unwrap();
        let reply = mail::email(
            &store,
            acct,
            mail::query_mailbox(&store, acct, sent.id).unwrap()[0],
        )
        .unwrap()
        .unwrap();
        let raw = String::from_utf8(store.blob(&reply.blob_id).unwrap().unwrap()).unwrap();
        assert!(
            raw.contains("Subject: Away") && raw.contains("Back \"Monday\"\nthanks")
                || raw.contains("Back \"Monday\"\r\nthanks"),
            "{raw}"
        );

        // disabled, before its dates, after its dates: no reply; inside them: a reply
        vac(serde_json::json!({"isEnabled": false}));
        assert_eq!(send().await, StatusCode::OK);
        vac(serde_json::json!({"isEnabled": true, "toDate": "2020-01-01T00:00:00Z"}));
        assert_eq!(send().await, StatusCode::OK);
        vac(serde_json::json!({"fromDate": "2999-01-01T00:00:00Z", "toDate": null}));
        assert_eq!(send().await, StatusCode::OK);
        assert_eq!(queued(), 1);
        vac(
            serde_json::json!({"fromDate": "2020-01-01T00:00:00Z", "toDate": "2999-01-01T00:00:00Z"}),
        );
        assert_eq!(send().await, StatusCode::OK);
        assert_eq!(queued(), 2);

        // next to the user's own script: the message is filed and the reply still goes out
        store
            .put_script(
                acct,
                "main",
                "require [\"fileinto\", \"mailbox\"];\nfileinto :create \"Lists\";",
            )
            .unwrap();
        store.activate_script(acct, Some("main")).unwrap();
        assert_eq!(send().await, StatusCode::OK);
        assert_eq!((in_box("Lists"), queued()), (1, 3));

        // bad input is refused property by property; the singleton cannot be created or destroyed
        let bad =
            |patch: serde_json::Value| vac(patch)["notUpdated"]["singleton"]["properties"].clone();
        assert_eq!(
            bad(serde_json::json!({"isEnabled": "yes"})),
            serde_json::json!(["isEnabled"])
        );
        assert_eq!(
            bad(serde_json::json!({"fromDate": "garbage"})),
            serde_json::json!(["fromDate"])
        );
        assert_eq!(
            bad(serde_json::json!({"foo": 1, "id": "x"}))
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            bad(serde_json::json!({"textBody": "x".repeat(4000)})),
            serde_json::json!(["textBody"])
        );
        let r = crate::jmap_sieve::vacation_set(&store, acct, &serde_json::json!({"create": {"c": {}}, "destroy": ["singleton"], "update": {"other": {}}})).ok().unwrap();
        assert_eq!(
            (
                r["notCreated"]["c"]["type"].clone(),
                r["notDestroyed"]["singleton"]["type"].clone(),
                r["notUpdated"]["other"]["type"].clone()
            ),
            ("singleton".into(), "singleton".into(), "notFound".into())
        );
    }

    #[tokio::test]
    async fn aliases_catch_all_and_disabled_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let [ann, bob, cat] = ["ann", "bob", "cat"]
            .map(|n| store.create_account(&format!("{n}@example.com")).unwrap());
        store
            .set_alias(
                "team@example.com",
                &["ann@example.com".into(), "bob@example.com".into()],
            )
            .unwrap();
        store
            .set_alias("*@example.com", &["cat@example.com".into()])
            .unwrap();
        let app = router(Hooks::test(&store));
        let count = |a: u32| {
            let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
            mail::query_mailbox(&store, a, inbox).unwrap().len()
        };

        // an alias delivers to every target; Postmark's retry of the same event adds nothing
        assert_eq!(
            post(&app, Some("pm:secret"), payload("team@example.com")).await,
            StatusCode::OK
        );
        assert_eq!(
            post(&app, Some("pm:secret"), payload("team@example.com")).await,
            StatusCode::OK
        );
        assert_eq!((count(ann), count(bob), count(cat)), (1, 1, 0));
        // the catch-all takes everything else in the domain; other domains are refused for good
        assert_eq!(
            post(&app, Some("pm:secret"), payload("whoever@example.com")).await,
            StatusCode::OK
        );
        assert_eq!(count(cat), 1);
        assert_eq!(
            post(&app, Some("pm:secret"), payload("x@elsewhere.org")).await,
            StatusCode::FORBIDDEN
        );
        // a disabled account gets nothing, directly or via the alias; the message still reaches the others
        store.set_enabled("bob@example.com", false).unwrap();
        let mut second =
            serde_json::from_str::<serde_json::Value>(&payload("team@example.com")).unwrap();
        second["MessageID"] = "pm-2".into();
        assert_eq!(
            post(&app, Some("pm:secret"), second.to_string()).await,
            StatusCode::OK
        );
        assert_eq!((count(ann), count(bob)), (2, 1));
        // mail addressed to the disabled mailbox itself is refused, not handed to the catch-all
        assert_eq!(
            post(&app, Some("pm:secret"), payload("bob@example.com")).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!((count(bob), count(cat)), (1, 1));
    }
}
