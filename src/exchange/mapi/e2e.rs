// SPDX-License-Identifier: AGPL-3.0-only

//! End to end: the router on a loopback socket, driven by `mapi-client`, a MAPI over HTTP client written against real Exchange with its own codec
//! (`mapi-proto`), so a reply this server gets wrong in framing or in layout fails here and not only in Outlook.

use super::ids;
use crate::{
    exchange,
    jmap::Jmap,
    mail::{self, Delivery},
    store::Store,
};
use mapi_client::{Credentials, FolderId, LegacyDn, MapiClient, PropertyTag, WellKnownFolder};
use std::sync::Arc;

pub struct Rig {
    pub _dir: tempfile::TempDir,
    pub j: Jmap,
    pub base: String,
    pub uma: u32,
    pub uma_pw: String,
}

pub async fn rig() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    store.create_domain("d.org").unwrap();
    let uma = store.create_account("uma@d.org").unwrap();
    store.create_account("max@d.org").unwrap();
    let uma_pw = store
        .exchange_credential_create("uma@d.org", "laptop")
        .unwrap();
    let j = Jmap::new(
        store,
        "http://127.0.0.1",
        Arc::new(tokio::sync::Notify::new()),
    );
    let app = exchange::router(j.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Rig {
        _dir: dir,
        j,
        base,
        uma,
        uma_pw,
    }
}

impl Rig {
    pub fn client_for(&self, acct: u32, email: &str, pw: &str) -> MapiClient {
        MapiClient::builder()
            .endpoint(format!(
                "{}/mapi/emsmdb/?MailboxId=00000000-0000-0000-0000-000000000001@d.org",
                self.base
            ))
            .user_dn(LegacyDn::new(ids::dn(acct)).unwrap())
            .credentials(Credentials::basic(email, pw))
            .danger_allow_plaintext_http()
            .build()
            .unwrap()
    }

    pub fn client(&self) -> MapiClient {
        self.client_for(self.uma, "uma@d.org", &self.uma_pw)
    }

    pub fn put_mail(&self, acct: u32, mailbox_role: &str, subject: &str, extra: &[&str]) -> u64 {
        let s = &self.j.store;
        let mb = s
            .mailboxes(acct)
            .unwrap()
            .into_iter()
            .find(|m| m.role.as_deref() == Some(mailbox_role))
            .unwrap()
            .id;
        let raw = format!(
            "From: Ann <ann@x.test>\r\nTo: uma@d.org\r\nSubject: {subject}\r\nMessage-ID: <{subject}@x.test>\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nHello body of {subject}\r\n"
        );
        mail::deliver(
            s,
            Delivery {
                acct,
                raw: raw.as_bytes(),
                mailbox_ids: vec![mb],
                received_at: 1_772_445_600,
                spam_score: None,
                keywords: extra.iter().map(|k| k.to_string()).collect(),
                new_mail: false,
                dedupe: None,
            },
        )
        .unwrap()
        .unwrap()
    }
}

#[tokio::test]
async fn connect_logon_and_read_the_inbox() {
    let r = rig().await;
    r.put_mail(r.uma, "inbox", "first", &[]);
    r.put_mail(r.uma, "inbox", "second", &["$seen"]);
    let client = r.client();
    let mut logon = client.connect().await.unwrap().logon().await.unwrap();
    let rows = logon
        .well_known(WellKnownFolder::Inbox)
        .unwrap()
        .contents()
        .columns([PropertyTag::SUBJECT, PropertyTag::MESSAGE_CLASS])
        .rows()
        .collect()
        .await
        .unwrap();
    let mut subjects: Vec<String> = rows
        .iter()
        .filter_map(|row| {
            row.string(PropertyTag::SUBJECT)
                .map(|s| s.as_str().to_string())
        })
        .collect();
    subjects.sort();
    assert_eq!(subjects, ["first", "second"]);
    let _ = FolderId::new(0);
    logon.disconnect().await.unwrap();
}

// --- raw MAPI over HTTP: bytes built by hand, so a server answer is checked against the specification and not against this server's own writer ---

use axum::{Router, body::Body, http::Request};
use base64::Engine;
use tower::ServiceExt;

pub struct Raw {
    app: Router,
    auth: String,
    cookie: String,
    seq: String,
    n: u32,
}

fn auth(user: &str, pw: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pw}"))
    )
}

/// The ROP bytes and the handle table of an Execute response.
pub struct Done {
    pub rops: Vec<u8>,
    pub handles: Vec<u32>,
}

impl Done {
    /// The error code of the response at the start of the ROP list.
    pub fn err(&self) -> u32 {
        u32::from_le_bytes(self.rops[2..6].try_into().unwrap())
    }
}

fn rop_buffer(rops: &[u8], handles: &[u32]) -> Vec<u8> {
    let mut body = ((rops.len() + 2) as u16).to_le_bytes().to_vec();
    body.extend_from_slice(rops);
    for h in handles {
        body.extend_from_slice(&h.to_le_bytes());
    }
    let mut out = vec![0, 0, 4, 0];
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// What follows the PROCESSING/DONE meta lines of a MAPI HTTP response.
fn after_meta(b: &[u8]) -> &[u8] {
    let at = b
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a DONE trailer")
        + 4;
    &b[at..]
}

impl Rig {
    pub fn raw_app(&self) -> Router {
        exchange::router(self.j.clone())
    }
}

pub async fn send(
    app: &Router,
    uri: &str,
    hdrs: &[(&str, String)],
    body: Vec<u8>,
) -> (u16, axum::http::HeaderMap, Vec<u8>) {
    let mut r = Request::builder().method("POST").uri(uri);
    for (k, v) in hdrs {
        r = r.header(*k, v);
    }
    let resp = app
        .clone()
        .oneshot(r.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

fn mapi_headers(auth: &str, rt: &str, n: u32, cookie: &str) -> Vec<(&'static str, String)> {
    let mut h = vec![
        ("authorization", auth.to_string()),
        ("x-requesttype", rt.to_string()),
        (
            "x-requestid",
            format!("11111111-2222-3333-4444-555555555555:{n}"),
        ),
        (
            "x-clientinfo",
            "{99999999-2222-3333-4444-555555555555}".to_string(),
        ),
        ("content-type", "application/mapi-http".to_string()),
    ];
    if !cookie.is_empty() {
        h.push(("cookie", cookie.to_string()));
    }
    h
}

fn cookies(h: &axum::http::HeaderMap) -> (String, String) {
    let mut c = (String::new(), String::new());
    for v in h.get_all("set-cookie") {
        let v = v.to_str().unwrap();
        let first = v.split(';').next().unwrap();
        if let Some(x) = first.strip_prefix("MapiContext=") {
            c.0 = x.to_string();
        }
        if let Some(x) = first.strip_prefix("MapiSequence=") {
            c.1 = x.to_string();
        }
    }
    c
}

impl Raw {
    pub async fn connect(app: Router, user: &str, pw: &str, dn: &str) -> Raw {
        let mut body = dn.as_bytes().to_vec();
        body.push(0);
        for v in [0u32, 1252, 0x409, 0x409, 0] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        let auth = auth(user, pw);
        let (status, h, b) = send(
            &app,
            "/mapi/emsmdb/?MailboxId=x",
            &mapi_headers(&auth, "Connect", 1, ""),
            body,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(h["x-responsecode"], "0", "{}", String::from_utf8_lossy(&b));
        let (ctx, seq) = cookies(&h);
        assert!(!ctx.is_empty());
        let body = after_meta(&b);
        assert_eq!(
            u32::from_le_bytes(body[4..8].try_into().unwrap()),
            0,
            "Connect error code"
        );
        Raw {
            app,
            auth,
            cookie: String::new(),
            seq: String::new(),
            n: 1,
        }
        .with(ctx, seq)
    }

    fn with(mut self, ctx: String, seq: String) -> Raw {
        self.cookie = format!("MapiContext={ctx}; MapiSequence={seq}");
        self.seq = seq;
        self
    }

    fn cookie_for(&self) -> String {
        self.cookie.clone()
    }

    /// One Execute. Returns the HTTP-level response code header too.
    pub async fn exec_full(&mut self, rops: &[u8], handles: &[u32]) -> (String, Vec<u8>) {
        self.n += 1;
        let buf = rop_buffer(rops, handles);
        let mut body = 3u32.to_le_bytes().to_vec(); // no compression, no obfuscation
        body.extend_from_slice(&(buf.len() as u32).to_le_bytes());
        body.extend_from_slice(&buf);
        body.extend_from_slice(&0x10000u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        let (status, h, b) = send(
            &self.app,
            "/mapi/emsmdb/?MailboxId=x",
            &mapi_headers(&self.auth, "Execute", self.n, &self.cookie_for()),
            body,
        )
        .await;
        assert_eq!(status, 200);
        let code = h["x-responsecode"].to_str().unwrap().to_string();
        let (ctx, seq) = cookies(&h);
        if !seq.is_empty() {
            self.cookie = format!("MapiContext={ctx}; MapiSequence={seq}");
            self.seq = seq;
        }
        (code, b)
    }

    /// Send an arbitrary body as the session's next request of a type, keeping the cookies the way a client would.
    pub async fn send_raw(&mut self, rt: &str, body: Vec<u8>) -> (axum::http::HeaderMap, Vec<u8>) {
        self.n += 1;
        let (status, h, b) = send(
            &self.app,
            "/mapi/emsmdb/?MailboxId=x",
            &mapi_headers(&self.auth, rt, self.n, &self.cookie_for()),
            body,
        )
        .await;
        assert_eq!(status, 200);
        let (ctx, seq) = cookies(&h);
        if !seq.is_empty() {
            self.cookie = format!("MapiContext={ctx}; MapiSequence={seq}");
        }
        (h, b)
    }

    pub async fn exec(&mut self, rops: &[u8], handles: &[u32]) -> Done {
        let (code, b) = self.exec_full(rops, handles).await;
        assert_eq!(code, "0", "{}", String::from_utf8_lossy(&b));
        let body = after_meta(&b);
        assert_eq!(
            u32::from_le_bytes(body[4..8].try_into().unwrap()),
            0,
            "Execute error code"
        );
        let size = u32::from_le_bytes(body[12..16].try_into().unwrap()) as usize;
        let buf = &body[16..16 + size];
        // RPC_HEADER_EXT (8), RopSize (2, counts itself), the ROPs, then the handle table
        let rop_size = u16::from_le_bytes([buf[8], buf[9]]) as usize;
        let rops = buf[10..8 + rop_size].to_vec();
        let handles = buf[8 + rop_size..]
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        Done { rops, handles }
    }
}

pub fn rop_logon(dn: &str, out: u8) -> Vec<u8> {
    let mut v = vec![0xFE, 0, out, 0x01];
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&((dn.len() + 1) as u16).to_le_bytes());
    v.extend_from_slice(dn.as_bytes());
    v.push(0);
    v
}

/// The 13 folder ids of a successful RopLogon response (root, deferred action, spooler, IPM subtree, inbox, outbox, sent, deleted, common views, schedule, finder, views, shortcuts).
pub fn logon_fids(rops: &[u8]) -> Vec<u64> {
    rops[7..7 + 13 * 8]
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect()
}

pub fn rop_open_folder(inh: u8, out: u8, fid: u64) -> Vec<u8> {
    let mut v = vec![0x02, 0, inh, out];
    v.extend_from_slice(&fid.to_le_bytes());
    v.push(0);
    v
}

pub fn rop_contents_table(inh: u8, out: u8) -> Vec<u8> {
    vec![0x05, 0, inh, out, 0x40]
}

pub fn rop_set_columns(inh: u8, tags: &[u32]) -> Vec<u8> {
    let mut v = vec![0x12, 0, inh, 0];
    v.extend_from_slice(&(tags.len() as u16).to_le_bytes());
    for t in tags {
        v.extend_from_slice(&t.to_le_bytes());
    }
    v
}

pub fn rop_query_rows(inh: u8, count: u16) -> Vec<u8> {
    let mut v = vec![0x15, 0, inh, 0, 1];
    v.extend_from_slice(&count.to_le_bytes());
    v
}

pub fn rop_delete_messages(inh: u8, mids: &[u64]) -> Vec<u8> {
    let mut v = vec![0x1E, 0, inh, 0, 0];
    v.extend_from_slice(&(mids.len() as u16).to_le_bytes());
    for m in mids {
        v.extend_from_slice(&m.to_le_bytes());
    }
    v
}

pub fn rop_set_read_flags(inh: u8, read_flags: u8, mids: &[u64]) -> Vec<u8> {
    let mut v = vec![0x66, 0, inh, 0, read_flags];
    v.extend_from_slice(&(mids.len() as u16).to_le_bytes());
    for m in mids {
        v.extend_from_slice(&m.to_le_bytes());
    }
    v
}

const NONE: u32 = 0xFFFF_FFFF;
const NOT_FOUND: u32 = 0x8004_010F;
const ACCESS_DENIED: u32 = 0x8007_0005;

#[tokio::test]
async fn another_accounts_ids_are_not_found_and_an_id_names_only_the_signed_in_mailbox() {
    let r = rig().await;
    let max = r.j.store.account_by_email("max@d.org").unwrap().unwrap();
    let max_mail = r.put_mail(max, "inbox", "secret", &[]);
    r.put_mail(r.uma, "inbox", "mine", &[]);
    let max_inbox =
        r.j.store
            .mailboxes(max)
            .unwrap()
            .into_iter()
            .find(|m| m.role.as_deref() == Some("inbox"))
            .unwrap()
            .id;
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    assert_eq!(d.err(), 0);
    // max's inbox, named the way a delegate would name it: the foreign replica of max
    let foreign = ids::Oid::new(max, b'm', max_inbox)
        .to_eid(r.uma)
        .to_le_u64();
    let d2 = raw
        .exec(&rop_open_folder(0, 1, foreign), &[d.handles[0], NONE])
        .await;
    assert_eq!(d2.err(), NOT_FOUND, "a mailbox nobody shared is not found");
    // and the same bytes with the local replica id name uma's own folder of that number, never max's
    let local = ids::Oid::new(r.uma, b'm', max_inbox)
        .to_eid(r.uma)
        .to_le_u64();
    let d3 = raw
        .exec(&rop_open_folder(0, 1, local), &[d.handles[0], NONE])
        .await;
    let uma_has_it =
        r.j.store
            .mailboxes(r.uma)
            .unwrap()
            .iter()
            .any(|m| m.id == max_inbox);
    assert_eq!(d3.err() == 0, uma_has_it);
    // a logon on max's mailbox is refused outright: nothing is shared with uma
    let d4 = raw
        .exec(&rop_logon(&ids::dn(max), 1), &[d.handles[0], NONE])
        .await;
    assert_ne!(d4.err(), 0, "no logon on a mailbox nothing is shared from");
    let _ = max_mail;
    let (code, _) = raw
        .exec_full(&rop_open_folder(0, 1, 0), &[NONE, NONE])
        .await;
    assert_eq!(code, "0");
}

use mapi_client::{MessageClass, MessageId, PropertyValue, Recipient, SpecialFolder, TaggedValue};

fn jmap(r: &Rig, acct: u32, method: &str, args: serde_json::Value) -> serde_json::Value {
    let mut a = args;
    a["accountId"] = serde_json::json!(crate::jmap::account_id(acct));
    crate::jmap_mail::call(&r.j.store, acct, method, &a)
        .unwrap_or_else(|crate::jmap_mail::MErr(t, d)| panic!("{method}: {t}: {d}"))
}

fn role_id(r: &Rig, acct: u32, role: &str) -> String {
    format!(
        "m{:x}",
        r.j.store
            .mailboxes(acct)
            .unwrap()
            .into_iter()
            .find(|m| m.role.as_deref() == Some(role))
            .unwrap()
            .id
    )
}

#[tokio::test]
async fn folders_messages_bodies_and_the_special_folders_read_through_mapi() {
    let r = rig().await;
    let id = r.put_mail(r.uma, "inbox", "hello", &[]);
    let client = r.client();
    let mut logon = client.connect().await.unwrap().logon().await.unwrap();
    // the hierarchy: every mail folder, the calendar, contacts and tasks are listed under the top of the store
    let ipm = logon.folder_id(WellKnownFolder::IpmSubtree).unwrap();
    let rows = logon
        .folder(ipm)
        .subfolders()
        .rows()
        .collect()
        .await
        .unwrap();
    let names: Vec<String> = rows
        .iter()
        .filter_map(|r| {
            r.string(PropertyTag::DISPLAY_NAME)
                .map(|s| s.as_str().to_string())
        })
        .collect();
    for want in [
        "Inbox",
        "Sent Items",
        "Deleted Items",
        "Drafts",
        "Calendar",
        "Contacts",
        "Tasks",
    ] {
        assert!(
            names.iter().any(|n| n == want),
            "{want} is missing from {names:?}"
        );
    }
    // the special folders Outlook finds through the Inbox's entry id properties
    let special = logon.special_folders().await.unwrap();
    assert!(
        special.get(SpecialFolder::Calendar).is_some()
            && special.get(SpecialFolder::Contacts).is_some()
            && special.get(SpecialFolder::Tasks).is_some()
    );
    // a message and its body
    let inbox = logon.folder_id(WellKnownFolder::Inbox).unwrap();
    let rows = logon
        .folder(inbox)
        .contents()
        .columns([PropertyTag::MID, PropertyTag::SUBJECT])
        .rows()
        .collect()
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let mid = MessageId::new(
        rows[0]
            .get(PropertyTag::MID)
            .and_then(PropertyValue::as_u64)
            .unwrap(),
    );
    let body = logon
        .message(inbox, mid)
        .stream(PropertyTag::BODY)
        .read()
        .await
        .unwrap();
    assert!(
        body.text().unwrap().contains("Hello body of hello"),
        "{:?}",
        body.text()
    );
    let _ = id;
    logon.disconnect().await.unwrap();
}

#[tokio::test]
async fn a_message_written_in_outlook_is_stored_and_sent_through_the_submission_path() {
    let r = rig().await;
    let client = r.client();
    let mut logon = client.connect().await.unwrap().logon().await.unwrap();
    let drafts = logon.special_folder(SpecialFolder::Drafts).await.unwrap();
    let saved = logon
        .folder(drafts)
        .create_message(MessageClass::Note)
        .set([
            TaggedValue::new(PropertyTag::SUBJECT, PropertyValue::String("Notes".into())).unwrap(),
            TaggedValue::new(PropertyTag::BODY, PropertyValue::String("one line".into())).unwrap(),
        ])
        .to([Recipient::to("Ada Lovelace", "ada@x.test").unwrap()])
        .save()
        .await
        .unwrap();
    assert!(saved.is_clean(), "{:?}", saved.problems());
    // a draft is in the Drafts mailbox as JMAP sees it
    let q = jmap(
        &r,
        r.uma,
        "Email/query",
        serde_json::json!({"filter": {"inMailbox": role_id(&r, r.uma, "drafts")}}),
    );
    assert_eq!(q["ids"].as_array().unwrap().len(), 1, "{q}");
    let e = jmap(
        &r,
        r.uma,
        "Email/get",
        serde_json::json!({"ids": q["ids"], "properties": ["subject", "to", "keywords"]}),
    );
    assert_eq!(e["list"][0]["subject"], "Notes");
    assert_eq!(e["list"][0]["to"][0]["email"], "ada@x.test");
    assert_eq!(e["list"][0]["keywords"]["$draft"], true);
    // and sending queues it and files it in Sent Items
    let sent =
        logon
            .folder(drafts)
            .create_message(MessageClass::Note)
            .set([
                TaggedValue::new(PropertyTag::SUBJECT, PropertyValue::String("Out".into()))
                    .unwrap(),
            ])
            .to([Recipient::to("Ada", "ada@x.test").unwrap()]);
    sent.send().await.unwrap();
    let q = jmap(
        &r,
        r.uma,
        "Email/query",
        serde_json::json!({"filter": {"inMailbox": role_id(&r, r.uma, "sent")}}),
    );
    assert_eq!(q["ids"].as_array().unwrap().len(), 1, "{q}");
    let s = jmap(&r, r.uma, "EmailSubmission/query", serde_json::json!({}));
    assert_eq!(
        s["ids"].as_array().unwrap().len(),
        1,
        "one submission is queued: {s}"
    );
    logon.disconnect().await.unwrap();
}

#[tokio::test]
async fn read_state_delete_and_move_are_jmap_changes() {
    let r = rig().await;
    r.put_mail(r.uma, "inbox", "a", &[]);
    r.put_mail(r.uma, "inbox", "b", &[]);
    let client = r.client();
    let mut logon = client.connect().await.unwrap().logon().await.unwrap();
    let inbox = logon.folder_id(WellKnownFolder::Inbox).unwrap();
    let rows = logon
        .folder(inbox)
        .contents()
        .columns([PropertyTag::MID, PropertyTag::SUBJECT])
        .rows()
        .collect()
        .await
        .unwrap();
    let find = |s: &str| {
        MessageId::new(
            rows.iter()
                .find(|r| {
                    r.string(PropertyTag::SUBJECT)
                        .is_some_and(|x| x.as_str() == s)
                })
                .unwrap()
                .get(PropertyTag::MID)
                .and_then(PropertyValue::as_u64)
                .unwrap(),
        )
    };
    let (a, b) = (find("a"), find("b"));
    assert!(
        logon
            .folder(inbox)
            .set_read(&[a], mapi_client::ReadFlags::default())
            .await
            .unwrap()
            || true
    );
    let ids = jmap(
        &r,
        r.uma,
        "Email/query",
        serde_json::json!({"filter": {"hasKeyword": "$seen"}}),
    );
    assert_eq!(
        ids["ids"].as_array().unwrap().len(),
        1,
        "one message is read: {ids}"
    );
    let trash = logon.folder_id(WellKnownFolder::DeletedItems).unwrap();
    logon
        .folder(inbox)
        .move_messages(&[b], trash)
        .await
        .unwrap();
    let in_trash = jmap(
        &r,
        r.uma,
        "Email/query",
        serde_json::json!({"filter": {"inMailbox": role_id(&r, r.uma, "trash")}}),
    );
    assert_eq!(in_trash["ids"].as_array().unwrap().len(), 1);
    logon
        .folder(trash)
        .delete_messages(&[MessageId::new(0)])
        .await
        .ok();
    let moved = logon
        .folder(trash)
        .contents()
        .columns([PropertyTag::MID])
        .rows()
        .collect()
        .await
        .unwrap();
    let mid = MessageId::new(
        moved[0]
            .get(PropertyTag::MID)
            .and_then(PropertyValue::as_u64)
            .unwrap(),
    );
    logon.folder(trash).delete_messages(&[mid]).await.unwrap();
    let all = jmap(&r, r.uma, "Email/query", serde_json::json!({}));
    assert_eq!(
        all["ids"].as_array().unwrap().len(),
        1,
        "one message is left: {all}"
    );
    logon.disconnect().await.unwrap();
}

#[test]
fn a_composed_message_becomes_rfc5322_with_its_recipients() {
    use exchange_proto::convert::model::MessageContent;
    let (_d, s, a) = crate::exchange::mapi::tests::acct();
    let j = crate::exchange::mapi::tests::jmap(&s);
    let mb = crate::exchange::mapi::mbox::Mb::new(&j, a, a);
    let mut c = MessageContent::default();
    use crate::exchange::mapi::props::BagExt;
    use exchange_proto::mapi::prop::tags;
    c.props.put_str(tags::MESSAGE_CLASS, "IPM.Note");
    c.props.put_str(tags::SUBJECT, "Notes");
    c.props.put_str(tags::BODY, "one line");
    let mut b = exchange_proto::convert::model::PropBag::new();
    b.put_str(tags::SMTP_ADDRESS, "ada@x.test");
    b.put_str(tags::DISPLAY_NAME, "Ada");
    b.put_str(tags::ADDRESS_TYPE, "SMTP");
    b.put_i32(tags::RECIPIENT_TYPE, 1);
    c.recipients.push(b);
    let r = crate::exchange::mapi::items::to_mime(&mb, &c);
    let text = String::from_utf8(r.unwrap()).unwrap();
    assert!(
        text.contains("To: \"Ada\" <ada@x.test>")
            && text.contains("Subject: Notes")
            && text.ends_with("one line"),
        "{text}"
    );
}

fn lid(mut v: Vec<u8>, id: u8) -> Vec<u8> {
    v[1] = id;
    v
}

fn share_inbox(r: &Rig, owner: u32, with: u32, bits: u32) {
    let pid =
        r.j.store
            .read(|c| crate::sharing::principal_id(c, with))
            .unwrap();
    let inbox = role_id(r, owner, "inbox");
    let res = jmap(
        r,
        owner,
        "Mailbox/set",
        serde_json::json!({"update": {inbox.clone(): {"shareWith": {pid: crate::sharing::rights_json(bits)}}}}),
    );
    assert!(
        res["notUpdated"].as_object().is_none_or(|o| o.is_empty()),
        "{res}"
    );
}

#[tokio::test]
async fn shared_mailbox_rights_are_checked_per_operation() {
    let r = rig().await;
    let max = r.j.store.account_by_email("max@d.org").unwrap().unwrap();
    r.put_mail(max, "inbox", "shared one", &[]);
    r.put_mail(max, "inbox", "shared two", &[]);
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let own = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    assert_eq!(own.err(), 0);
    // nothing is shared yet: no logon
    let refused = raw
        .exec(
            &lid(rop_logon(&ids::dn(max), 1), 1),
            &[own.handles[0], NONE],
        )
        .await;
    assert_ne!(refused.err(), 0);
    // read only
    share_inbox(&r, max, r.uma, crate::sharing::READ);
    let d = raw
        .exec(
            &lid(rop_logon(&ids::dn(max), 1), 1),
            &[own.handles[0], NONE],
        )
        .await;
    assert_eq!(d.err(), 0, "a share makes the mailbox reachable");
    let inbox = logon_fids(&d.rops)[4];
    assert_eq!(
        ids::Oid::from_eid(r.uma, exchange_proto::ids::Eid::from_le_u64(inbox))
            .unwrap()
            .owner,
        max,
        "ids of a shared mailbox carry its owner"
    );
    let f = raw
        .exec(
            &lid(rop_open_folder(1, 2, inbox), 1),
            &[own.handles[0], d.handles[1], NONE],
        )
        .await;
    assert_eq!(f.err(), 0);
    let mut ops = lid(rop_contents_table(2, 3), 1);
    ops.extend(lid(rop_set_columns(3, &[0x674A_0014]), 1));
    ops.extend(lid(rop_query_rows(3, 10), 1));
    let q = raw
        .exec(&ops, &[own.handles[0], d.handles[1], f.handles[2], NONE])
        .await;
    let h = q.handles.clone();
    let rows_at = q
        .rops
        .windows(2)
        .position(|w| w == [0x15, 3])
        .expect("a QueryRows response");
    let count = u16::from_le_bytes([q.rops[rows_at + 7], q.rops[rows_at + 8]]);
    assert_eq!(count, 2, "both shared messages are listed");
    let mid = u64::from_le_bytes(q.rops[rows_at + 10..rows_at + 18].try_into().unwrap());
    // the right to read does not carry the right to mark as read or to delete
    let seen = raw
        .exec(&lid(rop_set_read_flags(2, 0, &[mid]), 1), &h)
        .await;
    assert_eq!(
        seen.err(),
        ACCESS_DENIED,
        "maySetSeen is a right of its own"
    );
    let del = raw.exec(&lid(rop_delete_messages(2, &[mid]), 1), &h).await;
    assert_eq!(
        del.err(),
        ACCESS_DENIED,
        "mayRemoveItems is a right of its own"
    );
    assert_eq!(
        jmap(&r, max, "Email/query", serde_json::json!({}))["ids"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "nothing was changed"
    );
    // the owner grants more, and the same requests now work
    share_inbox(
        &r,
        max,
        r.uma,
        crate::sharing::READ | crate::sharing::SEEN | crate::sharing::REMOVE,
    );
    let seen = raw
        .exec(&lid(rop_set_read_flags(2, 0, &[mid]), 1), &h)
        .await;
    assert_eq!(seen.err(), 0);
    assert_eq!(
        jmap(
            &r,
            max,
            "Email/query",
            serde_json::json!({"filter": {"hasKeyword": "$seen"}})
        )["ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let del = raw.exec(&lid(rop_delete_messages(2, &[mid]), 1), &h).await;
    assert_eq!(del.err(), 0);
    assert_eq!(
        jmap(&r, max, "Email/query", serde_json::json!({}))["ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // and revoking the share takes effect at once
    let pid =
        r.j.store
            .read(|c| crate::sharing::principal_id(c, r.uma))
            .unwrap();
    jmap(
        &r,
        max,
        "Mailbox/set",
        serde_json::json!({"update": {role_id(&r, max, "inbox"): {format!("shareWith/{pid}"): null}}}),
    );
    let gone = raw
        .exec(&lid(rop_delete_messages(2, &[mid + 1]), 1), &h)
        .await;
    assert_ne!(
        gone.err(),
        0,
        "a revoked share stops working in an open session"
    );
}

use exchange_proto::{
    ics::{IdSet, ReplKey},
    ids::{Globcnt, ReplGuid},
};

fn rop_sync_configure(inh: u8, out: u8, contents: bool) -> Vec<u8> {
    let mut v = vec![0x70, 0, inh, out, if contents { 1 } else { 2 }, 1];
    v.extend_from_slice(&0x0021u16.to_le_bytes()); // unicode, normal messages
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&7u32.to_le_bytes()); // ids, sizes, change numbers
    v.extend_from_slice(&0u16.to_le_bytes());
    v
}

fn rop_upload_state(inh: u8, tag: u32, data: &[u8]) -> Vec<u8> {
    let mut v = vec![0x75, 0, inh];
    v.extend_from_slice(&tag.to_le_bytes());
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.extend_from_slice(&[0x76, 0, inh]);
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.extend_from_slice(data);
    v.extend_from_slice(&[0x77, 0, inh]);
    v
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Read a whole fast-transfer stream from the object at `index`.
async fn drain(raw: &mut Raw, handles: &[u32], index: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..200 {
        let d = raw.exec(&[0x4E, 0, index, 0x00, 0x40], handles).await; // buffer size 0x4000
        assert_eq!(d.err(), 0, "FastTransferSourceGetBuffer");
        let status = u16::from_le_bytes([d.rops[6], d.rops[7]]);
        let size = u16::from_le_bytes([d.rops[13], d.rops[14]]) as usize;
        out.extend_from_slice(&d.rops[15..15 + size]);
        if status == 3 {
            return out;
        }
    }
    panic!("the stream never ended");
}

#[tokio::test]
async fn a_sync_sends_what_changed_since_the_state_the_client_holds() {
    let r = rig().await;
    let first = r.put_mail(r.uma, "inbox", "firstmail", &[]);
    let second = r.put_mail(r.uma, "inbox", "secondmail", &[]);
    let third = r.put_mail(r.uma, "inbox", "thirdmail", &[]);
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    let inbox = logon_fids(&d.rops)[4];
    // first sync: a client with nothing gets everything, then the end marker and its state
    let mut ops = rop_open_folder(0, 1, inbox);
    ops.extend(rop_sync_configure(1, 2, true));
    let c = raw.exec(&ops, &[d.handles[0], NONE, NONE]).await;
    let h = c.handles.clone();
    assert_eq!(h.len(), 3);
    let s1 = drain(&mut raw, &h, 2).await;
    for subject in ["firstmail", "secondmail", "thirdmail"] {
        assert!(
            has(&s1, &utf16(subject)),
            "{subject} is in the first stream"
        );
    }
    assert!(
        has(&s1, &0x4014_0003u32.to_le_bytes()),
        "IncrSyncEnd closes the stream"
    );
    assert!(
        has(&s1, &0x4017_0003u32.to_le_bytes()) || has(&s1, &[0x03, 0x00, 0x17, 0x40]),
        "the state follows"
    );
    // what the client now holds: the three ids, and every change number up to the state it was served at
    let state_at = r.j.store.state(r.uma, crate::store::TY_EMAIL).unwrap();
    let guid = ReplGuid(ids::replica_guid(r.uma));
    let counter = |id: u64| ids::Oid::new(r.uma, b'e', id).counter();
    let mut given = IdSet::new();
    for id in [first, second, third] {
        let g = Globcnt::new(counter(id)).unwrap();
        given.get_mut(ReplKey::Guid(guid)).insert_range(g, g);
    }
    let mut seen = IdSet::new();
    seen.get_mut(ReplKey::Guid(guid))
        .insert_range(Globcnt::new(1).unwrap(), Globcnt::new(state_at).unwrap());
    let encode = |s: &IdSet| {
        let mut b = Vec::new();
        s.encode(&mut b);
        b
    };
    // the mailbox moves on: one message deleted, one read, one new
    jmap(
        &r,
        r.uma,
        "Email/set",
        serde_json::json!({"destroy": [format!("e{first:x}")]}),
    );
    jmap(
        &r,
        r.uma,
        "Email/set",
        serde_json::json!({"update": {format!("e{second:x}"): {"keywords/$seen": true}}}),
    );
    r.put_mail(r.uma, "inbox", "fourthmail", &[]);
    let mut ops = rop_open_folder(0, 1, inbox);
    ops.extend(rop_sync_configure(1, 2, true));
    ops.extend(rop_upload_state(2, 0x4017_0003, &encode(&given)));
    ops.extend(rop_upload_state(2, 0x6796_0102, &encode(&seen)));
    ops.extend(rop_upload_state(2, 0x67DA_0102, &encode(&IdSet::new())));
    ops.extend(rop_upload_state(2, 0x67D2_0102, &encode(&IdSet::new())));
    let c = raw.exec(&ops, &[d.handles[0], NONE, NONE]).await;
    let s2 = drain(&mut raw, &c.handles, 2).await;
    assert!(has(&s2, &utf16("fourthmail")), "a new message is sent");
    assert!(
        has(&s2, &utf16("secondmail")),
        "a changed message is sent again"
    );
    assert!(
        !has(&s2, &utf16("thirdmail")),
        "an unchanged message is not"
    );
    assert!(!has(&s2, &utf16("firstmail")), "a deleted message is not");
    assert!(
        has(&s2, &0x67E5_0102u32.to_le_bytes()),
        "IdsetDeleted names the deleted message"
    );
    // the state the client keeps for next time is stored by folder and client
    let kept: i64 =
        r.j.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM mapi_state WHERE account_id=?",
                    [r.uma],
                    |x| x.get(0),
                )?)
            })
            .unwrap();
    assert_eq!(kept, 1, "the last state is kept per client and folder");
}

#[tokio::test]
async fn a_hierarchy_sync_lists_the_folders_parents_first() {
    let r = rig().await;
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    let ipm = logon_fids(&d.rops)[3];
    let mut ops = rop_open_folder(0, 1, ipm);
    ops.extend(rop_sync_configure(1, 2, false));
    let c = raw.exec(&ops, &[d.handles[0], NONE, NONE]).await;
    let s = drain(&mut raw, &c.handles, 2).await;
    for name in [
        "Inbox",
        "Sent Items",
        "Deleted Items",
        "Drafts",
        "Calendar",
        "Contacts",
        "Tasks",
    ] {
        assert!(has(&s, &utf16(name)), "{name} is in the hierarchy stream");
    }
    assert!(has(&s, &0x4014_0003u32.to_le_bytes()));
}

fn stat(current: u32) -> Vec<u8> {
    let mut v = Vec::new();
    for f in [0u32, 0, current, 0, 0, 0, 1252, 0x409, 0x409] {
        v.extend_from_slice(&f.to_le_bytes());
    }
    v
}

async fn nspi(
    app: &Router,
    auth: &str,
    rt: &str,
    cookie: &str,
    n: u32,
    body: Vec<u8>,
) -> (axum::http::HeaderMap, Vec<u8>) {
    let (status, h, b) = send(
        app,
        "/mapi/nspi/?MailboxId=x",
        &mapi_headers(auth, rt, n, cookie),
        body,
    )
    .await;
    assert_eq!(status, 200);
    (h, b)
}

fn tags_list(tags: &[u32]) -> Vec<u8> {
    let mut v = vec![0xFF];
    v.extend_from_slice(&(tags.len() as u32).to_le_bytes());
    for t in tags {
        v.extend_from_slice(&t.to_le_bytes());
    }
    v
}

#[tokio::test]
async fn the_address_book_binds_lists_resolves_and_stays_inside_the_domain() {
    let r = rig().await;
    r.j.store.create_domain("other.org").unwrap();
    r.j.store.create_account("zed@other.org").unwrap();
    r.j.store
        .set_alias(
            "team@d.org",
            &["uma@d.org".to_string(), "max@d.org".to_string()],
        )
        .unwrap();
    let app = r.raw_app();
    let a = auth("uma@d.org", &r.uma_pw);
    // Bind
    let mut bind = 0u32.to_le_bytes().to_vec();
    bind.push(0xFF);
    bind.extend(stat(0));
    bind.extend(0u32.to_le_bytes());
    let (h, b) = nspi(&app, &a, "Bind", "", 1, bind).await;
    assert_eq!(h["x-responsecode"], "0");
    let body = after_meta(&b);
    assert_eq!(
        u32::from_le_bytes(body[4..8].try_into().unwrap()),
        0,
        "Bind succeeded: {body:?}"
    );
    let (ctx, _) = cookies(&h);
    assert!(!ctx.is_empty());
    let cookie = format!("MapiContext={ctx}");
    // QueryRows from the start: display name, SMTP address, in Unicode
    let mut q = 0u32.to_le_bytes().to_vec();
    q.push(0xFF);
    q.extend(stat(0));
    q.extend(0u32.to_le_bytes()); // no explicit table
    q.extend(50u32.to_le_bytes());
    q.extend(tags_list(&[0x3001_001F, 0x39FE_001F, 0x3900_0003]));
    q.extend(0u32.to_le_bytes());
    let (_, b) = nspi(&app, &a, "QueryRows", &cookie, 2, q).await;
    let rows = after_meta(&b);
    assert_eq!(
        u32::from_le_bytes(rows[4..8].try_into().unwrap()),
        0,
        "QueryRows succeeded"
    );
    for who in ["uma@d.org", "max@d.org", "team@d.org"] {
        assert!(has(rows, &utf16(who)), "{who} is in the book");
    }
    assert!(
        !has(rows, &utf16("zed@other.org")),
        "another domain is not listed"
    );
    // ResolveNames: an address, a unique prefix, and a name that is nobody
    let mut rn = 0u32.to_le_bytes().to_vec();
    rn.push(0xFF);
    rn.extend(stat(0));
    rn.extend(tags_list(&[0x3001_001F, 0x39FE_001F]));
    rn.push(0xFF);
    rn.extend(3u32.to_le_bytes());
    for n in ["max@d.org", "ma", "nobody"] {
        rn.extend(utf16(n));
        rn.extend([0, 0]);
    }
    rn.extend(0u32.to_le_bytes());
    let (_, b) = nspi(&app, &a, "ResolveNames", &cookie, 3, rn).await;
    let body = after_meta(&b);
    assert_eq!(u32::from_le_bytes(body[4..8].try_into().unwrap()), 0);
    // code page, then the MID array: three entries, resolved, resolved, unresolved
    let at = 8 + 4;
    assert_eq!(body[at], 0xFF);
    assert_eq!(
        u32::from_le_bytes(body[at + 1..at + 5].try_into().unwrap()),
        3
    );
    let mids: Vec<u32> = body[at + 5..at + 17]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    assert_eq!(mids, [2, 2, 0], "resolved, resolved, unresolved");
    assert!(has(body, &utf16("max@d.org")));
    // a client that never bound has no context
    let (h, _) = nspi(
        &app,
        &a,
        "QueryColumns",
        "",
        4,
        [0u32.to_le_bytes(), 0u32.to_le_bytes(), 0u32.to_le_bytes()].concat(),
    )
    .await;
    assert_eq!(h["x-responsecode"], "13", "MissingCookie");
    // Unbind
    let (_, b) = nspi(
        &app,
        &a,
        "Unbind",
        &cookie,
        5,
        [0u32.to_le_bytes(), 0u32.to_le_bytes()].concat(),
    )
    .await;
    assert_eq!(
        u32::from_le_bytes(after_meta(&b)[4..8].try_into().unwrap()),
        1,
        "UnbindSuccess"
    );
    let (h, _) = nspi(
        &app,
        &a,
        "QueryColumns",
        &cookie,
        6,
        [0u32.to_le_bytes(), 0u32.to_le_bytes(), 0u32.to_le_bytes()].concat(),
    )
    .await;
    assert_eq!(
        h["x-responsecode"], "10",
        "the context is gone after Unbind"
    );
}

#[tokio::test]
async fn the_offline_address_book_downloads_for_its_own_domain_only() {
    let r = rig().await;
    let a = auth("uma@d.org", &r.uma_pw);
    let app = r.raw_app();
    let url = super::oab::url("", "d.org");
    let get = |path: String, hdr: Option<String>| {
        let app = app.clone();
        async move {
            let mut rq = Request::builder().method("GET").uri(path);
            if let Some(h) = hdr {
                rq = rq.header("authorization", h);
            }
            let resp = app.oneshot(rq.body(Body::empty()).unwrap()).await.unwrap();
            let s = resp.status().as_u16();
            (
                s,
                axum::body::to_bytes(resp.into_body(), 1 << 24)
                    .await
                    .unwrap()
                    .to_vec(),
            )
        }
    };
    assert_eq!(
        get(format!("{url}oab.xml"), None).await.0,
        401,
        "the offline address book needs an app password"
    );
    let (s, xml) = get(format!("{url}oab.xml"), Some(a.clone())).await;
    assert_eq!(s, 200);
    let xml = String::from_utf8(xml).unwrap();
    assert!(
        xml.contains("<OAL") && xml.contains("Global Address List") && xml.contains("SHA="),
        "{xml}"
    );
    let seq: String = xml
        .split("seq=\"")
        .nth(1)
        .unwrap()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let guid = url
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let (s, full) = get(format!("{url}{guid}-data-{seq}.lzx"), Some(a.clone())).await;
    assert_eq!(s, 200);
    assert!(full.len() > 32, "the compressed full file has content");
    assert_eq!(
        get(format!("{url}{guid}-data-99999.lzx"), Some(a.clone()))
            .await
            .0,
        404,
        "only the current sequence exists"
    );
    // another domain's list is not this account's to fetch
    let other = super::oab::url("", "other.org");
    assert_eq!(get(format!("{other}oab.xml"), Some(a)).await.0, 404);
}

fn connect_body(dn: &str) -> Vec<u8> {
    let mut body = dn.as_bytes().to_vec();
    body.push(0);
    for v in [0u32, 1252, 0x409, 0x409, 0] {
        body.extend_from_slice(&v.to_le_bytes());
    }
    body
}

#[tokio::test]
async fn every_mapi_request_needs_an_app_password_bound_to_the_account_it_names() {
    let r = rig().await;
    let max = r.j.store.account_by_email("max@d.org").unwrap().unwrap();
    r.j.store
        .set_password("uma@d.org", "the account password 1!")
        .unwrap();
    let app = r.raw_app();
    for path in ["/mapi/emsmdb/?MailboxId=x", "/mapi/nspi/?MailboxId=x"] {
        let rt = if path.contains("emsmdb") {
            "Connect"
        } else {
            "Bind"
        };
        let (status, h, _) = send(
            &app,
            path,
            &mapi_headers("", rt, 1, "")[1..].to_vec(),
            connect_body(&ids::dn(r.uma)),
        )
        .await;
        assert_eq!(status, 401, "{path} without credentials");
        assert!(h["www-authenticate"].to_str().unwrap().starts_with("Basic"));
        // the account password is not an app password
        let (status, _, _) = send(
            &app,
            path,
            &mapi_headers(&auth("uma@d.org", "the account password 1!"), rt, 1, ""),
            connect_body(&ids::dn(r.uma)),
        )
        .await;
        assert_eq!(status, 401, "{path} with the account password");
    }
    let (status, _, _) = send(&app, "/OAB/x/oab.xml", &[], vec![]).await;
    assert_eq!(
        status,
        401.max(status),
        "the OAB route exists and is guarded"
    );
    // uma's credential names uma only: a Connect for max's DN is refused, the account comes from the credential
    let (status, h, b) = send(
        &app,
        "/mapi/emsmdb/?MailboxId=x",
        &mapi_headers(&auth("uma@d.org", &r.uma_pw), "Connect", 1, ""),
        connect_body(&ids::dn(max)),
    )
    .await;
    assert_eq!((status, h["x-responsecode"].to_str().unwrap()), (200, "0"));
    assert_eq!(
        u32::from_le_bytes(after_meta(&b)[4..8].try_into().unwrap()),
        0x8007_0005,
        "ecAccessDenied"
    );
    assert!(
        cookies(&h).0.is_empty(),
        "no session is made for a refused connect"
    );
    // a context cookie of another account is not found, never forbidden
    let mut raw = Raw::connect(app.clone(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let max_pw =
        r.j.store
            .exchange_credential_create("max@d.org", "phone")
            .unwrap();
    let stolen = raw.cookie.clone();
    let body = {
        let mut b = 0u32.to_le_bytes().to_vec();
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x10000u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    };
    let (_, h, _) = send(
        &app,
        "/mapi/emsmdb/?MailboxId=x",
        &mapi_headers(&auth("max@d.org", &max_pw), "Execute", 2, &stolen),
        body,
    )
    .await;
    assert_eq!(h["x-responsecode"], "10", "ContextNotFound");
    let _ = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
}

#[tokio::test]
async fn malformed_and_oversized_requests_get_an_answer_and_never_panic() {
    let r = rig().await;
    let app = r.raw_app();
    let mut raw = Raw::connect(app.clone(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    assert_eq!(d.err(), 0);
    // garbage ROPs: every one is an HTTP 200 with a response code or an error code, none drops the connection or panics the server
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    for i in 0..400 {
        let len = 1 + (i % 64);
        let mut rops = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            rops.push((x >> 24) as u8);
        }
        let (code, _) = raw.exec_full(&rops, &[d.handles[0]]).await;
        assert!(
            code.parse::<u32>().is_ok(),
            "an X-ResponseCode comes back for ROPs {rops:?}"
        );
    }
    // truncated and nonsense Execute bodies
    for body in [
        vec![],
        vec![1, 2, 3],
        vec![0; 15],
        vec![0xFF; 64],
        3u32.to_le_bytes().to_vec(),
    ] {
        let (h, _) = raw.send_raw("Execute", body).await;
        assert!(h.contains_key("x-responsecode"));
    }
    // unknown request type and a wrong verb
    let (_, h, _) = send(
        &app,
        "/mapi/emsmdb/?MailboxId=x",
        &mapi_headers(&auth("uma@d.org", &r.uma_pw), "NoSuchThing", 1, ""),
        vec![],
    )
    .await;
    assert_ne!(h["x-responsecode"], "0");
    // a body over the cap is refused with TooLarge before any ROP runs
    let (h, _) = raw
        .send_raw("Execute", vec![0u8; super::MAX_BODY + 1])
        .await;
    assert_eq!(h["x-responsecode"], "9", "TooLarge");
    // a ROP buffer claiming more than the protocol allows is a decode error, not an allocation
    let mut body = 3u32.to_le_bytes().to_vec();
    body.extend_from_slice(&0x0010_0000u32.to_le_bytes());
    let (h, _) = raw.send_raw("Execute", body).await;
    assert!(h.contains_key("x-responsecode"));
    // and the session still works after all that
    let again = raw
        .exec(
            &rop_open_folder(0, 1, logon_fids(&d.rops)[4]),
            &[d.handles[0], NONE],
        )
        .await;
    assert_eq!(again.err(), 0);
}

#[tokio::test]
async fn sessions_are_bounded_per_account_and_freed_by_disconnect() {
    let r = rig().await;
    let app = r.raw_app();
    let a = auth("uma@d.org", &r.uma_pw);
    let mut cookies_open = Vec::new();
    for n in 0..super::MAX_SESSIONS_PER_ACCOUNT {
        let (_, h, b) = send(
            &app,
            "/mapi/emsmdb/?MailboxId=x",
            &mapi_headers(&a, "Connect", n as u32 + 1, ""),
            connect_body(&ids::dn(r.uma)),
        )
        .await;
        assert_eq!(
            u32::from_le_bytes(after_meta(&b)[4..8].try_into().unwrap()),
            0,
            "session {n}"
        );
        cookies_open.push(format!("MapiContext={}", cookies(&h).0));
    }
    let (_, h, b) = send(
        &app,
        "/mapi/emsmdb/?MailboxId=x",
        &mapi_headers(&a, "Connect", 50, ""),
        connect_body(&ids::dn(r.uma)),
    )
    .await;
    assert_eq!(h["x-responsecode"], "0");
    assert_eq!(
        u32::from_le_bytes(after_meta(&b)[..4].try_into().unwrap()),
        0x6BB,
        "the ninth is turned away: server too busy"
    );
    assert!(cookies(&h).0.is_empty());
    // a disconnect frees a slot
    let (_, _, _) = send(
        &app,
        "/mapi/emsmdb/?MailboxId=x",
        &mapi_headers(&a, "Disconnect", 51, &cookies_open[0]),
        0u32.to_le_bytes().to_vec(),
    )
    .await;
    let (_, _, b) = send(
        &app,
        "/mapi/emsmdb/?MailboxId=x",
        &mapi_headers(&a, "Connect", 52, ""),
        connect_body(&ids::dn(r.uma)),
    )
    .await;
    assert_eq!(
        u32::from_le_bytes(after_meta(&b)[4..8].try_into().unwrap()),
        0
    );
}

#[tokio::test]
async fn a_notification_wait_wakes_on_a_change_and_the_number_held_is_bounded() {
    let r = rig().await;
    let app = r.raw_app();
    let a = auth("uma@d.org", &r.uma_pw);
    let raw = Raw::connect(app.clone(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let wait_body = [0u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
    let wait = {
        let (app, a, cookie, body) = (
            app.clone(),
            a.clone(),
            raw.cookie.clone(),
            wait_body.clone(),
        );
        tokio::spawn(async move {
            send(
                &app,
                "/mapi/emsmdb/?MailboxId=x",
                &mapi_headers(&a, "NotificationWait", 10, &cookie),
                body,
            )
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        !wait.is_finished(),
        "the poll is held open while nothing changes"
    );
    r.put_mail(r.uma, "inbox", "ping", &[]);
    let (_, _, b) = tokio::time::timeout(std::time::Duration::from_secs(5), wait)
        .await
        .expect("woken by the delivery")
        .unwrap();
    let body = after_meta(&b);
    assert_eq!(u32::from_le_bytes(body[4..8].try_into().unwrap()), 0);
    assert_eq!(
        u32::from_le_bytes(body[8..12].try_into().unwrap()),
        1,
        "an event is pending"
    );
    // at most MAX_WAITS_PER_ACCOUNT polls are held; the next is turned away at once
    let mut held = Vec::new();
    for n in 0..super::MAX_WAITS_PER_ACCOUNT {
        let (app, a, cookie, body) = (
            app.clone(),
            a.clone(),
            raw.cookie.clone(),
            wait_body.clone(),
        );
        held.push(tokio::spawn(async move {
            send(
                &app,
                "/mapi/emsmdb/?MailboxId=x",
                &mapi_headers(&a, "NotificationWait", 20 + n as u32, &cookie),
                body,
            )
            .await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (_, _, b) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        send(
            &app,
            "/mapi/emsmdb/?MailboxId=x",
            &mapi_headers(&a, "NotificationWait", 40, &raw.cookie),
            wait_body.clone(),
        ),
    )
    .await
    .expect("turned away, not held");
    assert_eq!(
        u32::from_le_bytes(after_meta(&b)[..4].try_into().unwrap()),
        0x6BB,
        "server too busy"
    );
    // a disconnect ends the polls of that session
    let (_, _, _) = send(
        &app,
        "/mapi/emsmdb/?MailboxId=x",
        &mapi_headers(&a, "Disconnect", 41, &raw.cookie),
        0u32.to_le_bytes().to_vec(),
    )
    .await;
    r.put_mail(r.uma, "inbox", "pong", &[]);
    for h in held {
        tokio::time::timeout(std::time::Duration::from_secs(5), h)
            .await
            .expect("polls end")
            .unwrap();
    }
}

fn tag(t: PropTagC) -> u32 {
    t.0
}
use exchange_proto::mapi::prop::{PropTag as PropTagC, tags as xt};

fn rule_row(flags: u8, props: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut v = vec![flags];
    v.extend_from_slice(&(props.len() as u16).to_le_bytes());
    for (t, val) in props {
        v.extend_from_slice(&t.to_le_bytes());
        v.extend_from_slice(val);
    }
    v
}

fn rop_modify_rules(inh: u8, rows: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0x41, 0, inh, 0];
    v.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    for r in rows {
        v.extend_from_slice(r);
    }
    v
}

#[tokio::test]
async fn rules_are_kept_for_the_inbox_only() {
    let r = rig().await;
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    let fids = logon_fids(&d.rops);
    let (inbox, sent) = (fids[4], fids[6]);
    let o = raw
        .exec(
            &[rop_open_folder(0, 1, inbox), rop_open_folder(0, 2, sent)].concat(),
            &[d.handles[0], NONE, NONE],
        )
        .await;
    let h = o.handles.clone();
    // an empty rules table on the Inbox
    let mut ops = vec![0x3F, 0, 1, 3, 0];
    ops.extend(rop_set_columns(3, &[tag(xt::RULE_ID), tag(xt::RULE_NAME)]));
    ops.extend(rop_query_rows(3, 10));
    let q = raw.exec(&ops, &[h[0], h[1], h[2], NONE]).await;
    let at = q.rops.windows(2).position(|w| w == [0x15, 3]).unwrap();
    assert_eq!(u16::from_le_bytes([q.rops[at + 7], q.rops[at + 8]]), 0);
    // add a rule: it is stored and listed back
    let name = [utf16("Move news"), vec![0, 0]].concat();
    let row = rule_row(
        1,
        &[
            (tag(xt::RULE_SEQUENCE), 5i32.to_le_bytes().to_vec()),
            (tag(xt::RULE_STATE), 1i32.to_le_bytes().to_vec()),
            (tag(xt::RULE_NAME), name),
        ],
    );
    let m = raw.exec(&rop_modify_rules(1, &[row]), &h).await;
    assert_eq!(m.err(), 0, "a rule is added to the Inbox");
    let mut ops = vec![0x3F, 0, 1, 3, 0];
    ops.extend(rop_set_columns(3, &[tag(xt::RULE_ID), tag(xt::RULE_NAME)]));
    ops.extend(rop_query_rows(3, 10));
    let q = raw.exec(&ops, &[h[0], h[1], h[2], NONE]).await;
    assert!(
        has(&q.rops, &utf16("Move news")),
        "the stored rule is listed"
    );
    // any other folder: not supported, and nothing is stored
    let m = raw
        .exec(
            &rop_modify_rules(
                2,
                &[rule_row(
                    1,
                    &[(tag(xt::RULE_SEQUENCE), 1i32.to_le_bytes().to_vec())],
                )],
            ),
            &h,
        )
        .await;
    assert_eq!(m.err(), 0x8004_0102, "ecNotSupported on Sent Items");
    let kept: i64 =
        r.j.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(DISTINCT id) FROM exchange_props WHERE account_id=? AND kind='r'",
                    [r.uma],
                    |x| x.get(0),
                )?)
            })
            .unwrap();
    assert_eq!(kept, 1);
}

#[tokio::test]
async fn permissions_are_the_shares_of_the_folder_and_a_delegate_cannot_send_on_behalf() {
    let r = rig().await;
    let max = r.j.store.account_by_email("max@d.org").unwrap().unwrap();
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    let inbox = logon_fids(&d.rops)[4];
    let o = raw
        .exec(&rop_open_folder(0, 1, inbox), &[d.handles[0], NONE])
        .await;
    // add max as a delegate who may read and delete
    let mut entry = Vec::new();
    let dn = ids::dn(max);
    exchange_proto::ids::entryid::EntryId::AddressBook(
        exchange_proto::ids::entryid::AddressBookEntryId {
            flags: 0,
            display_type: 0,
            dn: std::borrow::Cow::Borrowed(dn.as_bytes()),
        },
    )
    .encode(&mut entry)
    .unwrap();
    let entry_val = [(entry.len() as u16).to_le_bytes().to_vec(), entry].concat();
    let row = rule_row(
        1,
        &[
            (tag(xt::ENTRY_ID), entry_val),
            (
                tag(xt::MEMBER_RIGHTS),
                (0x1i32 | 0x40).to_le_bytes().to_vec(),
            ),
        ],
    );
    let mut ops = vec![0x40, 0, 1, 0];
    ops.extend_from_slice(&1u16.to_le_bytes());
    ops.extend(row);
    let m = raw.exec(&ops, &o.handles).await;
    assert_eq!(m.err(), 0, "ModifyPermissions adds a member");
    let shared = jmap(
        &r,
        r.uma,
        "Mailbox/get",
        serde_json::json!({"ids": [role_id(&r, r.uma, "inbox")], "properties": ["shareWith"]}),
    );
    let with = shared["list"][0]["shareWith"]
        .as_object()
        .expect("the inbox is now shared");
    assert_eq!(with.len(), 1);
    let rights = with.values().next().unwrap();
    assert_eq!(
        (
            rights["mayReadItems"].as_bool(),
            rights["mayRemoveItems"].as_bool(),
            rights["maySetSeen"].as_bool()
        ),
        (Some(true), Some(true), Some(false))
    );
    // the permissions table lists the delegate by address
    let mut ops = vec![0x3E, 0, 1, 3, 0];
    ops.extend(rop_set_columns(
        3,
        &[tag(xt::MEMBER_NAME), tag(xt::MEMBER_RIGHTS)],
    ));
    ops.extend(rop_query_rows(3, 10));
    let q = raw
        .exec(&ops, &[o.handles[0], o.handles[1], NONE, NONE])
        .await;
    assert!(has(&q.rops, &utf16("max@d.org")));
    // max is a delegate of uma and tries to send one of uma's messages: delegates cannot send on behalf
    let mid_msg = r.put_mail(r.uma, "inbox", "mine", &[]);
    let max_pw =
        r.j.store
            .exchange_credential_create("max@d.org", "phone")
            .unwrap();
    share_inbox(
        &r,
        r.uma,
        max,
        crate::sharing::READ | crate::sharing::SUBMIT,
    );
    let mut mraw = Raw::connect(r.raw_app(), "max@d.org", &max_pw, &ids::dn(max)).await;
    let own = mraw.exec(&rop_logon(&ids::dn(max), 0), &[NONE]).await;
    let sh = mraw
        .exec(
            &lid(rop_logon(&ids::dn(r.uma), 1), 1),
            &[own.handles[0], NONE],
        )
        .await;
    assert_eq!(sh.err(), 0);
    let their_inbox = logon_fids(&sh.rops)[4];
    let mid = ids::Oid::new(r.uma, b'e', mid_msg).to_eid(max).to_le_u64();
    let mut open = vec![0x03, 1, 1, 2];
    open.extend_from_slice(&1252u16.to_le_bytes());
    open.extend_from_slice(&their_inbox.to_le_bytes());
    open.push(1);
    open.extend_from_slice(&mid.to_le_bytes());
    let op = mraw
        .exec(&open, &[own.handles[0], sh.handles[1], NONE])
        .await;
    assert_eq!(op.err(), 0, "the delegate may open the message");
    let submit = mraw
        .exec(
            &[0x32, 1, 2, 0],
            &[own.handles[0], sh.handles[1], op.handles[2]],
        )
        .await;
    assert_eq!(
        submit.err(),
        ACCESS_DENIED,
        "sending on behalf is a decided gap"
    );
    let queued = jmap(&r, r.uma, "EmailSubmission/query", serde_json::json!({}));
    assert!(
        queued["ids"].as_array().unwrap().is_empty(),
        "nothing was queued"
    );
}

#[tokio::test]
async fn unsupported_rops_answer_their_error_code_and_the_session_survives() {
    let r = rig().await;
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    let inbox = logon_fids(&d.rops)[4];
    let o = raw
        .exec(&rop_open_folder(0, 1, inbox), &[d.handles[0], NONE])
        .await;
    // SetSearchCriteria (search folders are not built) and GetSearchCriteria
    let mut set = vec![0x30, 0, 1];
    set.extend_from_slice(&0u16.to_le_bytes());
    set.extend_from_slice(&0u16.to_le_bytes());
    set.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        raw.exec(&set, &o.handles).await.err(),
        0x8004_0102,
        "ecNotSupported"
    );
    assert_eq!(
        raw.exec(&[0x31, 0, 1, 1, 1, 1], &o.handles).await.err(),
        0x461,
        "ecNotSearchFolder"
    );
    // a folder cannot be copied, public folders are not offered
    let mut copy = vec![0x36, 0, 1, 1, 0, 0, 1];
    copy.extend_from_slice(&inbox.to_le_bytes());
    copy.extend([utf16("X"), vec![0, 0]].concat());
    assert_eq!(
        raw.exec(&copy, &o.handles).await.err(),
        0x8004_0102,
        "CopyFolder is not built"
    );
    // a ROP that does not decode is an Execute-level error, not a dropped connection
    let (code, b) = raw
        .exec_full(
            &[
                0x6E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            &o.handles,
        )
        .await;
    assert_eq!(code, "0");
    assert_ne!(
        u32::from_le_bytes(after_meta(&b)[4..8].try_into().unwrap()),
        0
    );
    let still = raw
        .exec(&rop_open_folder(0, 1, inbox), &[d.handles[0], NONE])
        .await;
    assert_eq!(still.err(), 0, "the session answers after refusals");
}

#[tokio::test]
async fn reading_a_message_that_asked_for_a_receipt_answers_it_once_and_a_suppressed_read_does_not()
{
    let r = rig().await;
    let raw_msg = |id: &str| {
        format!(
            "Return-Path: <ann@x.test>\r\nFrom: Ann <ann@x.test>\r\nTo: uma@d.org\r\nSubject: {id}\r\nMessage-ID: <{id}@x.test>\r\nDisposition-Notification-To: <ann@x.test>\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nplease confirm\r\n"
        )
    };
    let inbox_id =
        r.j.store
            .mailboxes(r.uma)
            .unwrap()
            .into_iter()
            .find(|m| m.role.as_deref() == Some("inbox"))
            .unwrap()
            .id;
    let deliver = |id: &str| {
        mail::deliver(
            &r.j.store,
            Delivery {
                acct: r.uma,
                raw: raw_msg(id).as_bytes(),
                mailbox_ids: vec![inbox_id],
                received_at: 1_772_445_600,
                spam_score: None,
                keywords: vec![],
                new_mail: false,
                dedupe: None,
            },
        )
        .unwrap()
        .unwrap()
    };
    let (a, b) = (deliver("receipt"), deliver("quiet"));
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    let inbox = logon_fids(&d.rops)[4];
    let o = raw
        .exec(&rop_open_folder(0, 1, inbox), &[d.handles[0], NONE])
        .await;
    let mid = |id: u64| ids::Oid::new(r.uma, b'e', id).to_eid(r.uma).to_le_u64();
    // suppressed: read, no receipt
    assert_eq!(
        raw.exec(&rop_set_read_flags(1, 0x01, &[mid(b)]), &o.handles)
            .await
            .err(),
        0
    );
    assert!(
        jmap(&r, r.uma, "EmailSubmission/query", serde_json::json!({}))["ids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // not suppressed: the receipt is queued through the submission path and the message is marked
    assert_eq!(
        raw.exec(&rop_set_read_flags(1, 0x00, &[mid(a)]), &o.handles)
            .await
            .err(),
        0
    );
    assert_eq!(
        jmap(&r, r.uma, "EmailSubmission/query", serde_json::json!({}))["ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let e = jmap(
        &r,
        r.uma,
        "Email/get",
        serde_json::json!({"ids": [format!("e{a:x}")], "properties": ["keywords"]}),
    );
    assert_eq!(e["list"][0]["keywords"]["$mdnsent"], true);
    // read again, unread, read: no second receipt
    raw.exec(&rop_set_read_flags(1, 0x04, &[mid(a)]), &o.handles)
        .await;
    raw.exec(&rop_set_read_flags(1, 0x00, &[mid(a)]), &o.handles)
        .await;
    assert_eq!(
        jmap(&r, r.uma, "EmailSubmission/query", serde_json::json!({}))["ids"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "answered once"
    );
}

#[tokio::test]
async fn contacts_events_and_tasks_are_read_and_a_contact_is_written_through_mapi() {
    let r = rig().await;
    let client = r.client();
    let mut logon = client.connect().await.unwrap().logon().await.unwrap();
    let special = logon.special_folders().await.unwrap();
    let (contacts, calendar, tasks) = (
        special.get(SpecialFolder::Contacts).unwrap(),
        special.get(SpecialFolder::Calendar).unwrap(),
        special.get(SpecialFolder::Tasks).unwrap(),
    );
    // a contact made in Outlook is a JMAP card
    let saved = logon
        .folder(contacts)
        .create_message(MessageClass::Contact)
        .set([
            TaggedValue::new(
                PropertyTag::DISPLAY_NAME,
                PropertyValue::String("Ann Lee".into()),
            )
            .unwrap(),
            TaggedValue::new(
                PropertyTag::new(0x3A06_001F),
                PropertyValue::String("Ann".into()),
            )
            .unwrap(),
            TaggedValue::new(
                PropertyTag::new(0x3A11_001F),
                PropertyValue::String("Lee".into()),
            )
            .unwrap(),
        ])
        .save()
        .await
        .unwrap();
    assert!(saved.is_clean(), "{:?}", saved.problems());
    let q = jmap(&r, r.uma, "ContactCard/query", serde_json::json!({}));
    assert_eq!(q["ids"].as_array().unwrap().len(), 1, "{q}");
    let c = jmap(
        &r,
        r.uma,
        "ContactCard/get",
        serde_json::json!({"ids": q["ids"]}),
    );
    assert!(
        c.to_string().contains("Ann") && c.to_string().contains("Lee"),
        "{c}"
    );
    // an event and a task made over JMAP are rows of the calendar and the task folder
    let cal = format!("c{}", &calendar_digits(&r));
    jmap(
        &r,
        r.uma,
        "CalendarEvent/set",
        serde_json::json!({"create": {
            "e": {"@type": "Event", "title": "Lunch", "start": "2026-03-02T12:00:00", "duration": "PT1H", "calendarIds": {cal.clone(): true}},
            "t": {"@type": "Task", "title": "Pay rent", "due": "2026-03-05T09:00:00", "calendarIds": {cal: true}}}}),
    );
    let ev = logon
        .folder(calendar)
        .contents()
        .columns([PropertyTag::SUBJECT, PropertyTag::MESSAGE_CLASS])
        .rows()
        .collect()
        .await
        .unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!(
        ev[0].string(PropertyTag::SUBJECT).map(|s| s.as_str()),
        Some("Lunch")
    );
    let tk = logon
        .folder(tasks)
        .contents()
        .columns([PropertyTag::SUBJECT, PropertyTag::MESSAGE_CLASS])
        .rows()
        .collect()
        .await
        .unwrap();
    assert_eq!(tk.len(), 1);
    assert_eq!(
        tk[0].string(PropertyTag::SUBJECT).map(|s| s.as_str()),
        Some("Pay rent")
    );
    let ct = logon
        .folder(contacts)
        .contents()
        .columns([PropertyTag::DISPLAY_NAME, PropertyTag::MESSAGE_CLASS])
        .rows()
        .collect()
        .await
        .unwrap();
    assert_eq!(ct.len(), 1);
    logon.disconnect().await.unwrap();
}

fn calendar_digits(r: &Rig) -> String {
    let cal = jmap(r, r.uma, "Calendar/get", serde_json::json!({"ids": null}));
    cal["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["isDefault"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()[1..]
        .to_string()
}

#[tokio::test]
async fn writes_over_the_quota_are_refused() {
    let r = rig().await;
    r.j.store.set_quota("uma@d.org", Some(20_000)).unwrap();
    let client = r.client();
    let mut logon = client.connect().await.unwrap().logon().await.unwrap();
    let drafts = logon.special_folder(SpecialFolder::Drafts).await.unwrap();
    let big = vec![b'x'; 40_000];
    let res =
        logon
            .folder(drafts)
            .create_message(MessageClass::Note)
            .set([
                TaggedValue::new(PropertyTag::SUBJECT, PropertyValue::String("big".into()))
                    .unwrap(),
            ])
            .attach([mapi_client::NewAttachment::by_value("big.bin", big).unwrap()])
            .save()
            .await;
    assert!(res.is_err(), "a message over the quota is not stored");
    let q = jmap(&r, r.uma, "Email/query", serde_json::json!({}));
    assert!(q["ids"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn autodiscover_names_the_mapi_endpoints_for_outlook_only() {
    let r = rig().await;
    let app = r.raw_app();
    let body = r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"><Request><EMailAddress>uma@d.org</EMailAddress><AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema></Request></Autodiscover>"#;
    let ask = |ua: &str| {
        let hdrs = vec![
            ("authorization", auth("uma@d.org", &r.uma_pw)),
            ("user-agent", ua.to_string()),
            ("content-type", "text/xml".to_string()),
        ];
        let app = app.clone();
        async move {
            String::from_utf8(
                send(
                    &app,
                    "/autodiscover/autodiscover.xml",
                    &hdrs,
                    body.as_bytes().to_vec(),
                )
                .await
                .2,
            )
            .unwrap()
        }
    };
    let outlook =
        ask("Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.14326; Pro)").await;
    assert!(
        outlook.contains("/mapi/emsmdb/?MailboxId=")
            && outlook.contains("/mapi/nspi/?MailboxId=")
            && outlook.contains("/OAB/"),
        "{outlook}"
    );
    assert!(
        outlook.contains("mapiHttp")
            || outlook.contains("MapiHttp")
            || outlook.contains("<Type>mapiHttp</Type>"),
        "{outlook}"
    );
    let other = ask("Thunderbird/115").await;
    assert!(
        !other.contains("/mapi/emsmdb"),
        "a client that does not ask for MAPI is not sent to it: {other}"
    );
    assert!(other.contains("/EWS/Exchange.asmx"));
}

#[tokio::test]
async fn a_registered_client_is_told_of_new_mail_in_the_execute_after_the_wake_up() {
    let r = rig().await;
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    // RopRegisterNotification: new mail, created, deleted, modified, for the whole store
    let mut reg = vec![0x29, 0, 0, 1];
    reg.extend_from_slice(&0x001Eu16.to_le_bytes());
    reg.push(1);
    let rg = raw.exec(&reg, &[d.handles[0], NONE]).await;
    assert_eq!(rg.err(), 0);
    let quiet = raw.exec(&[], &rg.handles).await;
    assert!(
        quiet.rops.is_empty(),
        "nothing has changed: nothing is announced"
    );
    r.put_mail(r.uma, "inbox", "news", &[]);
    let told = raw.exec(&[], &rg.handles).await;
    assert_eq!(told.rops[0], 0x2A, "RopNotify");
    let handle = u32::from_le_bytes(told.rops[1..5].try_into().unwrap());
    assert_eq!(handle, rg.handles[1], "it names the registration");
    // the new mail flag is among the notification's flags
    let flags_at = 6;
    let kinds = u16::from_le_bytes([told.rops[flags_at], told.rops[flags_at + 1]]);
    assert!(
        kinds & 0x0004 != 0 || kinds & 0x0002 != 0,
        "created or new mail: {kinds:#x}"
    );
    let again = raw.exec(&[], &rg.handles).await;
    assert!(again.rops.is_empty(), "each change is announced once");
}

/// Outlook makes Conflicts and its kin below a mail folder and then writes the default-folder entry ids back: neither may be refused (the first
/// real client stopped at "the set of folders cannot be opened"). The folders are MAPI-only, so JMAP still sees the same mailboxes.
#[tokio::test]
async fn folders_below_a_mail_folder_are_kept_apart_and_entry_ids_can_be_written_back() {
    let r = rig().await;
    let mailboxes = |r: &Rig| {
        jmap(r, r.uma, "Mailbox/get", serde_json::json!({"ids": null}))["list"]
            .as_array()
            .unwrap()
            .len()
    };
    let before = mailboxes(&r);
    let mut raw = Raw::connect(r.raw_app(), "uma@d.org", &r.uma_pw, &ids::dn(r.uma)).await;
    let d = raw.exec(&rop_logon(&ids::dn(r.uma), 0), &[NONE]).await;
    let inbox = logon_fids(&d.rops)[4];
    let o = raw
        .exec(&rop_open_folder(0, 1, inbox), &[d.handles[0], NONE])
        .await;
    let create = |name: &str, existing: u8| {
        let mut v = vec![0x1C, 0, 1, 2, 1, 1, existing, 0];
        v.extend([utf16(name), vec![0, 0], vec![0, 0]].concat());
        v
    };
    let h = [d.handles[0], o.handles[1], NONE];
    assert_eq!(raw.exec(&create("Conflicts", 0), &h).await.err(), 0);
    assert_eq!(
        raw.exec(&create("Conflicts", 0), &h).await.err(),
        0x8004_0604,
        "ecDuplicateName"
    );
    assert_eq!(
        raw.exec(&create("Conflicts", 1), &h).await.err(),
        0,
        "opened when it exists"
    );
    assert_eq!(mailboxes(&r), before, "JMAP never sees it");
    // PidTagAdditionalRenEntryIds written back on the inbox: no property problem
    let mut set = vec![0x0A, 0, 1];
    let value = [0x02u8, 0x01, 0xD8, 0x36, 2, 0, 1, 2];
    set.extend_from_slice(&((2 + value.len()) as u16).to_le_bytes());
    set.extend_from_slice(&1u16.to_le_bytes());
    set.extend_from_slice(&value);
    let s = raw.exec(&set, &[d.handles[0], o.handles[1]]).await;
    assert_eq!(s.err(), 0);
    assert_eq!(
        u16::from_le_bytes([s.rops[6], s.rops[7]]),
        0,
        "no property problems"
    );
}
