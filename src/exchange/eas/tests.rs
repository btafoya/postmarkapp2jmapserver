// SPDX-License-Identifier: AGPL-3.0-only
//! Handler tests: the axum router driven with `oneshot` against a tempfile store, WBXML requests built with exchange-proto's Encoder, answers checked
//! as decoded XML. Every guard has a named test; the mutation checks are listed in the report.

use super::*;
use crate::{exchange::model, mail, store::now};
use axum::{body::Body, http::Request};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use exchange_proto::eas::{
    tokens::tag::{airsync as sy, folder_hierarchy as fh, ping as pg, settings as st},
    wbxml::{Encoder, dom::Document},
};
use serde_json::json;
use tower::ServiceExt;

struct Env {
    _dir: tempfile::TempDir,
    j: Jmap,
    app: Router,
    uma: String,
    max: String,
}

fn setup_with(lim: Limits) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    store.create_domain("d1.org").unwrap();
    store.create_domain("d2.org").unwrap();
    for a in ["uma@d1.org", "max@d1.org", "eve@d2.org"] {
        store.create_account(a).unwrap();
    }
    let j = Jmap::new(
        store.clone(),
        "https://mail.test",
        Arc::new(tokio::sync::Notify::new()),
    );
    let uma = store
        .exchange_credential_create("uma@d1.org", "phone")
        .unwrap();
    let max = store
        .exchange_credential_create("max@d1.org", "phone")
        .unwrap();
    Env {
        _dir: dir,
        app: router_with(j.clone(), lim),
        j,
        uma,
        max,
    }
}

fn setup() -> Env {
    setup_with(Limits::default())
}

fn basic(user: &str, pw: &str) -> String {
    format!("Basic {}", B64.encode(format!("{user}:{pw}")))
}

fn enc(f: impl FnOnce(&mut Encoder)) -> Vec<u8> {
    let mut e = Encoder::new(ProtocolVersion::V141);
    f(&mut e);
    e.finish().into_vec()
}

async fn call(
    e: &Env,
    cmd: &str,
    who: (&str, &str),
    dev: &str,
    ver: &str,
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let uri = format!(
        "/Microsoft-Server-ActiveSync?Cmd={cmd}&User={}&DeviceId={dev}&DeviceType=Test",
        who.0
    );
    let r = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::AUTHORIZATION, basic(who.0, who.1))
        .header("MS-ASProtocolVersion", ver)
        .header(header::CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
        .body(Body::from(body))
        .unwrap();
    let resp = e.app.clone().oneshot(r).await.unwrap();
    let (s, h) = (resp.status(), resp.headers().clone());
    (
        s,
        h,
        axum::body::to_bytes(resp.into_body(), 1 << 26)
            .await
            .unwrap()
            .to_vec(),
    )
}

async fn xml(e: &Env, cmd: &str, dev: &str, body: Vec<u8>) -> String {
    let (s, _, b) = call(e, cmd, ("uma@d1.org", &e.uma.clone()), dev, "14.1", body).await;
    assert_eq!(s, StatusCode::OK);
    if b.is_empty() {
        return String::new();
    }
    Document::parse(&b, &WbxmlLimits::DEFAULT).unwrap().to_xml()
}

fn folder_sync(key: &str) -> Vec<u8> {
    enc(|e| {
        e.start(fh::FOLDER_SYNC).text_str(fh::SYNC_KEY, key).end();
    })
}

fn sync_body(
    id: &str,
    key: &str,
    window: Option<u32>,
    commands: impl FnOnce(&mut Encoder),
) -> Vec<u8> {
    enc(|e| {
        e.start(sy::SYNC)
            .start(sy::COLLECTIONS)
            .start(sy::COLLECTION)
            .text_str(sy::SYNC_KEY, key)
            .text_str(sy::COLLECTION_ID, id);
        if let Some(w) = window {
            e.text_u64(sy::WINDOW_SIZE, u64::from(w));
        }
        commands(e);
        e.end().end().end();
    })
}

fn inbox(e: &Env, acct: &str) -> (u32, String) {
    let a = e.j.store.account_by_email(acct).unwrap().unwrap();
    (
        a,
        format!(
            "m{:x}",
            e.j.store.mailbox_by_role(a, "inbox").unwrap().unwrap().id
        ),
    )
}

fn put_mail(e: &Env, acct: &str, subject: &str) -> u64 {
    let (a, _) = inbox(e, acct);
    let raw = format!(
        "From: Ann <ann@x.test>\r\nTo: {acct}\r\nSubject: {subject}\r\nMessage-ID: <{subject}@x.test>\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\n\r\nhello {subject}\r\n"
    );
    let id = e.j.store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
    mail::deliver(
        &e.j.store,
        mail::Delivery {
            acct: a,
            raw: raw.as_bytes(),
            mailbox_ids: vec![id],
            received_at: now(),
            spam_score: None,
            keywords: vec![],
            new_mail: true,
            dedupe: None,
        },
    )
    .unwrap()
    .unwrap()
}

/// Folder sync, then Sync key 0 and the first real Sync of the inbox: returns (inbox id, key to use next).
async fn prime(e: &Env) -> (String, String) {
    xml(e, "FolderSync", "d1", folder_sync("0")).await;
    let (_, id) = inbox(e, "uma@d1.org");
    let x = xml(e, "Sync", "d1", sync_body(&id, "0", None, |_| {})).await;
    assert!(x.contains("<SyncKey>1</SyncKey>"), "{x}");
    (id, "1".into())
}

// ---------------------------------------------------------------- the gate

#[tokio::test]
async fn eas_requires_an_app_password() {
    let e = setup();
    let uri =
        "/Microsoft-Server-ActiveSync?Cmd=FolderSync&User=uma@d1.org&DeviceId=d1&DeviceType=T";
    let r = Request::builder()
        .method("POST")
        .uri(uri)
        .header("MS-ASProtocolVersion", "14.1")
        .body(Body::from(folder_sync("0")))
        .unwrap();
    let resp = e.app.clone().oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        resp.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    // another account's app password does not open this one
    let (s, _, _) = call(
        &e,
        "FolderSync",
        ("uma@d1.org", &e.max.clone()),
        "d1",
        "14.1",
        folder_sync("0"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(
        &e,
        "FolderSync",
        ("uma@d1.org", &e.uma.clone()),
        "d1",
        "14.1",
        folder_sync("0"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn options_names_versions_and_commands_and_needs_auth() {
    let e = setup();
    let mk = |auth: Option<String>| {
        let mut r = Request::builder()
            .method("OPTIONS")
            .uri("/Microsoft-Server-ActiveSync");
        if let Some(a) = auth {
            r = r.header(header::AUTHORIZATION, a);
        }
        r.body(Body::empty()).unwrap()
    };
    assert_eq!(
        e.app.clone().oneshot(mk(None)).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let resp = e
        .app
        .clone()
        .oneshot(mk(Some(basic("uma@d1.org", &e.uma))))
        .await
        .unwrap();
    assert_eq!(resp.headers()["MS-ASProtocolVersions"], "14.1,16.1");
    assert!(
        resp.headers()["MS-ASProtocolCommands"]
            .to_str()
            .unwrap()
            .contains("FolderSync")
    );
}

#[tokio::test]
async fn versions_below_14_1_are_refused() {
    let e = setup();
    for v in ["14.0", "12.1", "2.5", "", "nonsense"] {
        let (s, h, _) = call(
            &e,
            "FolderSync",
            ("uma@d1.org", &e.uma.clone()),
            "d1",
            v,
            folder_sync("0"),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(h["MS-ASProtocolVersions"], "14.1,16.1");
    }
    let (s, _, _) = call(
        &e,
        "FolderSync",
        ("uma@d1.org", &e.uma.clone()),
        "d1",
        "16.1",
        folder_sync("0"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn body_size_and_wbxml_depth_limits() {
    let e = setup_with(Limits {
        max_body: 64,
        max_depth: 3,
        ..Limits::default()
    });
    let (s, _, _) = call(
        &e,
        "FolderSync",
        ("uma@d1.org", &e.uma.clone()),
        "d1",
        "14.1",
        vec![0; 200],
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let deep = enc(|x| {
        x.start(sy::SYNC)
            .start(sy::COLLECTIONS)
            .start(sy::COLLECTION)
            .start(sy::OPTIONS)
            .end()
            .end()
            .end()
            .end();
    });
    let x = xml(&e, "Sync", "d1", deep).await;
    assert!(
        x.contains("<Status>102</Status>") || x.contains("<Status>4</Status>"),
        "{x}"
    );
}

#[tokio::test]
async fn too_many_devices_per_account_answers_177() {
    let e = setup();
    for i in 0..state::MAX_DEVICES {
        let (s, _, _) = call(
            &e,
            "FolderSync",
            ("uma@d1.org", &e.uma.clone()),
            &format!("dev{i}"),
            "14.1",
            folder_sync("0"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    let x = xml(&e, "FolderSync", "one-too-many", folder_sync("0")).await;
    assert!(x.contains("<Status>177</Status>"), "{x}");
    // a known device still works
    assert!(
        xml(&e, "FolderSync", "dev0", folder_sync("0"))
            .await
            .contains("<Status>1</Status>")
    );
}

// ---------------------------------------------------------------- folders

#[tokio::test]
async fn foldersync_lists_the_five_classes_and_tracks_keys() {
    let e = setup();
    let x = xml(&e, "FolderSync", "d1", folder_sync("0")).await;
    for ty in [2, 3, 4, 5, 7, 8, 9, 10] {
        assert!(x.contains(&format!("<Type>{ty}</Type>")), "type {ty}: {x}");
    }
    assert!(x.contains("<SyncKey>1</SyncKey>"));
    let x = xml(&e, "FolderSync", "d1", folder_sync("1")).await;
    assert!(
        x.contains("<Count>0</Count>") && x.contains("<SyncKey>2</SyncKey>"),
        "{x}"
    );
    // a key that is not the current one: status 9, the device starts over
    let x = xml(&e, "FolderSync", "d1", folder_sync("1")).await;
    assert!(x.contains("<Status>9</Status>"), "{x}");
    let x = xml(&e, "FolderSync", "d1", folder_sync("garbage")).await;
    assert!(x.contains("<Status>9</Status>"), "{x}");
}

#[tokio::test]
async fn folders_can_be_created_renamed_and_deleted_but_special_ones_cannot() {
    let e = setup();
    xml(&e, "FolderSync", "d1", folder_sync("0")).await;
    let create = enc(|x| {
        x.start(fh::FOLDER_CREATE)
            .text_str(fh::SYNC_KEY, "1")
            .text_str(fh::PARENT_ID, "0")
            .text_str(fh::DISPLAY_NAME, "Projects")
            .text_u64(fh::TYPE, 12)
            .end();
    });
    let x = xml(&e, "FolderCreate", "d1", create).await;
    assert!(
        x.contains("<Status>1</Status>") && x.contains("<SyncKey>2</SyncKey>"),
        "{x}"
    );
    let id = x
        .split("<ServerId>")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap()
        .to_string();
    let upd = enc(|x| {
        x.start(fh::FOLDER_UPDATE)
            .text_str(fh::SYNC_KEY, "2")
            .text_str(fh::SERVER_ID, &id)
            .text_str(fh::PARENT_ID, "0")
            .text_str(fh::DISPLAY_NAME, "Work")
            .end();
    });
    assert!(
        xml(&e, "FolderUpdate", "d1", upd)
            .await
            .contains("<SyncKey>3</SyncKey>")
    );
    let (_, inbox_id) = inbox(&e, "uma@d1.org");
    let del = |key: &str, id: &str| {
        enc(|x| {
            x.start(fh::FOLDER_DELETE)
                .text_str(fh::SYNC_KEY, key)
                .text_str(fh::SERVER_ID, id)
                .end();
        })
    };
    assert!(
        xml(&e, "FolderDelete", "d1", del("3", &inbox_id))
            .await
            .contains("<Status>3</Status>")
    );
    assert!(
        xml(&e, "FolderDelete", "d1", del("3", &id))
            .await
            .contains("<Status>1</Status>")
    );
    // a stale key
    assert!(
        xml(&e, "FolderDelete", "d1", del("3", &id))
            .await
            .contains("<Status>9</Status>")
    );
}

// ---------------------------------------------------------------- Sync, mail

#[tokio::test]
async fn mail_syncs_changes_and_deletes() {
    let e = setup();
    put_mail(&e, "uma@d1.org", "first");
    let (id, key) = prime(&e).await;
    let x = xml(&e, "Sync", "d1", sync_body(&id, &key, None, |_| {})).await;
    assert!(
        x.contains("Subject>first</")
            && x.contains("<SyncKey>2</SyncKey>")
            && x.contains("Read>0</"),
        "{x}"
    );
    let sid = x
        .split("<ServerId>")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap()
        .to_string();
    // nothing new
    let x = xml(&e, "Sync", "d1", sync_body(&id, "2", None, |_| {})).await;
    assert!(
        !x.contains("<Add>") && x.contains("<SyncKey>3</SyncKey>"),
        "{x}"
    );
    // the device marks it read: a Change command, answered without echoing it back
    let change = sync_body(&id, "3", None, |x| {
        x.start(sy::COMMANDS)
            .start(sy::CHANGE)
            .text_str(sy::SERVER_ID, &sid)
            .start(sy::APPLICATION_DATA)
            .text_str(exchange_proto::eas::tokens::tag::email::READ, "1")
            .end()
            .end()
            .end();
    });
    let x = xml(&e, "Sync", "d1", change).await;
    assert!(
        x.contains("<Status>1</Status>") && !x.contains("<Commands>"),
        "{x}"
    );
    let (a, _) = inbox(&e, "uma@d1.org");
    let acct = Acct {
        store: &e.j.store,
        id: a,
    };
    let kw = acct
        .call(
            "Email/get",
            json!({"ids": [sid.clone()], "properties": ["keywords"]}),
        )
        .unwrap();
    assert_eq!(kw["list"][0]["keywords"]["$seen"], true);
    // a server-side flag is a Change for the device
    acct.call(
        "Email/set",
        json!({"update": {sid.clone(): {"keywords/$flagged": true}}}),
    )
    .unwrap();
    let x = xml(&e, "Sync", "d1", sync_body(&id, "4", None, |_| {})).await;
    assert!(
        x.contains("<Change>") && x.contains("Flag for follow up"),
        "{x}"
    );
    // a server-side delete is a Delete
    acct.call("Email/set", json!({"destroy": [sid.clone()]}))
        .unwrap();
    let x = xml(&e, "Sync", "d1", sync_body(&id, "5", None, |_| {})).await;
    assert!(x.contains("<Delete>"), "{x}");
}

#[tokio::test]
async fn a_stale_or_unknown_sync_key_is_status_3() {
    let e = setup();
    let (id, _) = prime(&e).await;
    for k in ["7", "garbage", "-1"] {
        let x = xml(&e, "Sync", "d1", sync_body(&id, k, None, |_| {})).await;
        assert!(x.contains("<Status>3</Status>"), "{k}: {x}");
    }
    // after status 3 the folder has no state: only key 0 starts it again
    let x = xml(&e, "Sync", "d1", sync_body(&id, "1", None, |_| {})).await;
    assert!(x.contains("<Status>3</Status>"), "{x}");
}

#[tokio::test]
async fn a_repeated_request_gets_the_stored_answer() {
    let e = setup();
    put_mail(&e, "uma@d1.org", "once");
    let (id, key) = prime(&e).await;
    let body = sync_body(&id, &key, None, |_| {});
    let first = xml(&e, "Sync", "d1", body.clone()).await;
    assert!(first.contains("Subject>once</"));
    // the answer was lost: the same request again gets the same batch, not an empty one and not status 3
    let again = xml(&e, "Sync", "d1", body).await;
    assert_eq!(first, again);
}

#[tokio::test]
async fn windows_split_a_large_folder_and_say_more_is_available() {
    let e = setup();
    for i in 0..5 {
        put_mail(&e, "uma@d1.org", &format!("m{i}"));
    }
    let (id, key) = prime(&e).await;
    let x = xml(&e, "Sync", "d1", sync_body(&id, &key, Some(2), |_| {})).await;
    assert_eq!(x.matches("<Add>").count(), 2, "{x}");
    assert!(x.contains("<MoreAvailable"), "{x}");
    let x = xml(&e, "Sync", "d1", sync_body(&id, "2", Some(2), |_| {})).await;
    assert_eq!(x.matches("<Add>").count(), 2, "{x}");
    let x = xml(&e, "Sync", "d1", sync_body(&id, "3", Some(2), |_| {})).await;
    assert_eq!(x.matches("<Add>").count(), 1, "{x}");
    assert!(!x.contains("<MoreAvailable"), "{x}");
}

#[tokio::test]
async fn a_device_cannot_read_another_accounts_folders_or_items() {
    let e = setup();
    let uma_item = put_mail(&e, "uma@d1.org", "secret");
    // an id that exists only in uma's account
    let (_, uma_inbox) = inbox(&e, "uma@d1.org");
    let max = ("max@d1.org", e.max.clone());
    let max_call = |cmd: &'static str, body: Vec<u8>| {
        let (e, max) = (&e, &max);
        async move {
            let (s, _, b) = call(e, cmd, (max.0, &max.1), "dm", "14.1", body).await;
            assert_eq!(s, StatusCode::OK);
            Document::parse(&b, &WbxmlLimits::DEFAULT).unwrap().to_xml()
        }
    };
    max_call("FolderSync", folder_sync("0")).await;
    let (_, max_inbox) = inbox(&e, "max@d1.org");
    // the shared numbering means the ids may coincide; what matters is that the item itself is not there
    let sid = format!("e{uma_item:x}");
    let fetch = enc(|x| {
        use exchange_proto::eas::tokens::tag::item_operations as io;
        x.start(io::ITEM_OPERATIONS)
            .start(io::FETCH)
            .text_str(io::STORE, "Mailbox")
            .text_str(sy::COLLECTION_ID, &max_inbox)
            .text_str(sy::SERVER_ID, &sid)
            .end()
            .end();
    });
    let x = max_call("ItemOperations", fetch).await;
    assert!(
        !x.contains("secret") && x.contains("<Status>6</Status>"),
        "{x}"
    );
    // uma's collection id is not a max folder unless the numbers coincide, and then it is max's own inbox
    let x = max_call("Sync", sync_body("m9999", "0", None, |_| {})).await;
    assert!(x.contains("<Status>12</Status>"), "{x}");
    let _ = uma_inbox;
}

#[tokio::test]
async fn items_of_one_kind_cannot_be_named_in_another_kinds_folder() {
    let e = setup();
    let (id, key) = prime(&e).await;
    put_mail(&e, "uma@d1.org", "x");
    // a contacts folder, and a delete naming a mail id in it
    let x = xml(&e, "FolderSync", "d1", folder_sync("1")).await;
    let _ = x;
    let a = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
    let acct = Acct {
        store: &e.j.store,
        id: a,
    };
    let book = model::folders(&acct)
        .unwrap()
        .into_iter()
        .find(|f| f.kind == model::Kind::Contacts)
        .unwrap()
        .id;
    xml(&e, "Sync", "d1", sync_body(&book, "0", None, |_| {})).await;
    let del = sync_body(&book, "1", None, |x| {
        x.start(sy::COMMANDS)
            .start(sy::DELETE)
            .text_str(sy::SERVER_ID, "e1")
            .end()
            .end();
    });
    let x = xml(&e, "Sync", "d1", del).await;
    assert!(x.contains("<Status>8</Status>"), "{x}");
    let _ = (id, key);
}

// ---------------------------------------------------------------- Sync, other classes

#[tokio::test]
async fn a_contact_added_by_the_device_reaches_jmap_and_syncs_back() {
    use exchange_proto::eas::commands::appdata::Contact;
    let e = setup();
    xml(&e, "FolderSync", "d1", folder_sync("0")).await;
    let a = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
    let acct = Acct {
        store: &e.j.store,
        id: a,
    };
    let book = model::folders(&acct)
        .unwrap()
        .into_iter()
        .find(|f| f.kind == model::Kind::Contacts && f.default)
        .unwrap()
        .id;
    xml(&e, "Sync", "d1", sync_body(&book, "0", None, |_| {})).await;
    let add = sync_body(&book, "1", None, |x| {
        let c = Contact {
            first_name: Some("Ann".into()),
            last_name: Some("Lee".into()),
            email1_address: Some("ann@x.test".into()),
            ..Default::default()
        };
        x.start(sy::COMMANDS)
            .start(sy::ADD)
            .text_str(sy::CLIENT_ID, "c1")
            .start(sy::APPLICATION_DATA);
        c.encode_fields(x);
        x.end().end().end();
    });
    let x = xml(&e, "Sync", "d1", add).await;
    assert!(
        x.contains("<ClientId>c1</ClientId>") && x.contains("<Status>1</Status>"),
        "{x}"
    );
    let r = acct
        .call(
            "ContactCard/query",
            json!({"filter": {"inAddressBook": book}}),
        )
        .unwrap();
    assert_eq!(r["ids"].as_array().unwrap().len(), 1);
    // it is not echoed back, and a second device receives it
    let x = xml(&e, "Sync", "d1", sync_body(&book, "2", None, |_| {})).await;
    assert!(!x.contains("<Add>"), "{x}");
    xml(&e, "Sync", "d2", sync_body(&book, "0", None, |_| {})).await;
    let x = xml(&e, "Sync", "d2", sync_body(&book, "1", None, |_| {})).await;
    assert!(
        x.contains("<FirstName>Ann</FirstName>") || x.contains("Lee"),
        "{x}"
    );
}

#[tokio::test]
async fn an_event_and_a_task_added_by_the_device_are_stored() {
    use exchange_proto::eas::{
        commands::appdata::{Calendar, Compact, Task},
        types::EasDateTime,
    };
    let e = setup();
    xml(&e, "FolderSync", "d1", folder_sync("0")).await;
    let a = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
    let acct = Acct {
        store: &e.j.store,
        id: a,
    };
    let fs = model::folders(&acct).unwrap();
    let (cal, tasks) = (
        fs.iter()
            .find(|f| f.kind == model::Kind::Calendar && f.default)
            .unwrap()
            .clone(),
        fs.iter()
            .find(|f| f.kind == model::Kind::Tasks)
            .unwrap()
            .clone(),
    );
    let t = |s: &str| EasDateTime::parse(s.as_bytes()).unwrap();
    xml(&e, "Sync", "d1", sync_body(&cal.id, "0", None, |_| {})).await;
    let add = sync_body(&cal.id, "1", None, |x| {
        let c = Calendar {
            subject: Some("Lunch".into()),
            start_time: Some(Compact(t("20260302T120000Z"))),
            end_time: Some(Compact(t("20260302T130000Z"))),
            uid: Some("ev-1".into()),
            dt_stamp: Some(Compact(t("20260301T000000Z"))),
            ..Default::default()
        };
        x.start(sy::COMMANDS)
            .start(sy::ADD)
            .text_str(sy::CLIENT_ID, "e1")
            .start(sy::APPLICATION_DATA);
        c.encode_fields(x);
        x.end().end().end();
    });
    let x = xml(&e, "Sync", "d1", add).await;
    assert!(
        x.contains("<Status>1</Status>") && x.contains("<ServerId>v"),
        "{x}"
    );
    assert_eq!(model::members(&acct, &cal).unwrap().len(), 1);
    xml(&e, "Sync", "d1", sync_body(&tasks.id, "0", None, |_| {})).await;
    let add = sync_body(&tasks.id, "1", None, |x| {
        let tk = Task {
            subject: Some("Pay".into()),
            ..Default::default()
        };
        x.start(sy::COMMANDS)
            .start(sy::ADD)
            .text_str(sy::CLIENT_ID, "t1")
            .start(sy::APPLICATION_DATA);
        tk.encode_fields(x);
        x.end().end().end();
    });
    let x = xml(&e, "Sync", "d1", add).await;
    assert!(x.contains("<Status>1</Status>"), "{x}");
    assert_eq!(model::members(&acct, &tasks).unwrap().len(), 1);
    assert_eq!(
        model::members(&acct, &cal).unwrap().len(),
        1,
        "a task is not an event"
    );
}

#[tokio::test]
async fn a_note_is_a_mail_in_the_notes_mailbox() {
    use exchange_proto::eas::commands::appdata::{Body, note::Note};
    let e = setup();
    xml(&e, "FolderSync", "d1", folder_sync("0")).await;
    let a = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
    let acct = Acct {
        store: &e.j.store,
        id: a,
    };
    let notes = model::folders(&acct)
        .unwrap()
        .into_iter()
        .find(|f| f.kind == model::Kind::Notes)
        .unwrap();
    xml(&e, "Sync", "d1", sync_body(&notes.id, "0", None, |_| {})).await;
    let add = sync_body(&notes.id, "1", None, |x| {
        let n = Note {
            subject: Some("Todo".into()),
            body: Some(Body {
                body_type: Some(1),
                data: Some(exchange_proto::eas::commands::appdata::Blob::Slice(
                    "remember".as_bytes().into(),
                )),
                ..Default::default()
            }),
            ..Default::default()
        };
        x.start(sy::COMMANDS)
            .start(sy::ADD)
            .text_str(sy::CLIENT_ID, "n1")
            .start(sy::APPLICATION_DATA);
        n.encode_fields(x);
        x.end().end().end();
    });
    let x = xml(&e, "Sync", "d1", add).await;
    assert!(x.contains("<Status>1</Status>"), "{x}");
    assert_eq!(model::members(&acct, &notes).unwrap().len(), 1);
}

// ---------------------------------------------------------------- Ping and long polls

fn ping_body(hb: u32, id: &str) -> Vec<u8> {
    enc(|x| {
        x.start(pg::PING)
            .text_u64(pg::HEARTBEAT_INTERVAL, u64::from(hb))
            .start(pg::FOLDERS)
            .start(pg::FOLDER)
            .text_str(pg::ID, id)
            .text_str(pg::CLASS, "Email")
            .end()
            .end()
            .end();
    })
}

fn quick() -> Limits {
    Limits {
        min_heartbeat: 1,
        max_heartbeat: 5,
        recheck: Duration::from_millis(100),
        ..Limits::default()
    }
}

#[tokio::test]
async fn ping_answers_when_mail_arrives_and_expires_otherwise() {
    let e = setup_with(quick());
    let (id, key) = prime(&e).await;
    let _ = key;
    let t = std::time::Instant::now();
    let x = xml(&e, "Ping", "d1", ping_body(1, &id)).await;
    assert!(
        x.contains("<Status>1</Status>") && t.elapsed() >= Duration::from_millis(900),
        "{x}"
    );
    let (e2, id2) = (Arc::new(e), id.clone());
    let waiter = {
        let (e3, id3) = (e2.clone(), id2.clone());
        tokio::spawn(async move { xml(&e3, "Ping", "d1", ping_body(4, &id3)).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    put_mail(&e2, "uma@d1.org", "push");
    let x = waiter.await.unwrap();
    assert!(x.contains("<Status>2</Status>") && x.contains(&id2), "{x}");
}

#[tokio::test]
async fn ping_heartbeat_outside_the_clamp_is_status_5_and_empty_is_status_3() {
    let e = setup_with(quick());
    let (id, _) = prime(&e).await;
    let x = xml(&e, "Ping", "d1", ping_body(99, &id)).await;
    assert!(
        x.contains("<Status>5</Status>") && x.contains("<HeartbeatInterval>5</HeartbeatInterval>"),
        "{x}"
    );
    let x = xml(
        &e,
        "Ping",
        "dnew",
        enc(|x| {
            x.start(pg::PING).end();
        }),
    )
    .await;
    assert!(x.contains("<Status>3</Status>"), "{x}");
    // an unknown folder: the device must FolderSync
    let x = xml(&e, "Ping", "d1", ping_body(1, "m99999")).await;
    assert!(x.contains("<Status>7</Status>"), "{x}");
}

#[tokio::test]
async fn long_poll_caps_total_account_and_time() {
    let e = Arc::new(setup_with(Limits {
        held_per_account: 1,
        ..quick()
    }));
    let (id, _) = prime(&e).await;
    let first = {
        let (e2, id2) = (e.clone(), id.clone());
        tokio::spawn(async move { xml(&e2, "Ping", "d1", ping_body(2, &id2)).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    // the account's second held poll is refused at once
    let (s, h, _) = call(
        &e,
        "Ping",
        ("uma@d1.org", &e.uma.clone()),
        "d2",
        "14.1",
        ping_body(2, &id),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(h.contains_key(header::RETRY_AFTER));
    // another account is not affected by uma's cap
    let (s, _, _) = call(
        &e,
        "FolderSync",
        ("max@d1.org", &e.max.clone()),
        "dm",
        "14.1",
        folder_sync("0"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // and the first one ends within its heartbeat
    let x = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert!(x.contains("<Status>1</Status>"), "{x}");
    // the slot is given back
    let (s, _, _) = call(
        &e,
        "Ping",
        ("uma@d1.org", &e.uma.clone()),
        "d2",
        "14.1",
        ping_body(1, &id),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn revoked_credential_stops_an_open_long_poll() {
    let e = Arc::new(setup_with(Limits {
        max_heartbeat: 30,
        ..quick()
    }));
    let (id, _) = prime(&e).await;
    let waiter = {
        let (e2, id2) = (e.clone(), id.clone());
        tokio::spawn(async move {
            call(
                &e2,
                "Ping",
                ("uma@d1.org", &e2.uma.clone()),
                "d1",
                "14.1",
                ping_body(30, &id2),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let a = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
    let cid = e.j.store.exchange_credentials(a).unwrap()[0].0;
    assert!(e.j.store.exchange_credential_delete(a, cid).unwrap());
    // a change wakes the poll, or the periodic check does; either way it ends long before 30 s
    let (s, _, _) = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sync_with_wait_holds_until_something_changes() {
    let e = Arc::new(setup_with(quick()));
    let (id, key) = prime(&e).await;
    let body = |k: &str| {
        enc(|x| {
            x.start(sy::SYNC)
                .start(sy::COLLECTIONS)
                .start(sy::COLLECTION)
                .text_str(sy::SYNC_KEY, k)
                .text_str(sy::COLLECTION_ID, &id)
                .end()
                .end()
                .text_u64(sy::HEARTBEAT_INTERVAL, 3)
                .end();
        })
    };
    let w = {
        let (e2, b) = (e.clone(), body(&key));
        tokio::spawn(async move { xml(&e2, "Sync", "d1", b).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    put_mail(&e, "uma@d1.org", "waited");
    let x = tokio::time::timeout(Duration::from_secs(5), w)
        .await
        .unwrap()
        .unwrap();
    assert!(x.contains("Subject>waited</"), "{x}");
    // with nothing to report the held request ends empty after its heartbeat and the key is still good
    let t = std::time::Instant::now();
    let x = xml(&e, "Sync", "d1", body("2")).await;
    assert!(
        x.is_empty() && t.elapsed() >= Duration::from_millis(2500),
        "{x}"
    );
    assert!(
        xml(&e, "Sync", "d1", sync_body(&id, "2", None, |_| {}))
            .await
            .contains("<SyncKey>3</SyncKey>")
    );
    // a heartbeat out of range is answered with the limit (status 14)
    let bad = enc(|x| {
        x.start(sy::SYNC)
            .start(sy::COLLECTIONS)
            .start(sy::COLLECTION)
            .text_str(sy::SYNC_KEY, "3")
            .text_str(sy::COLLECTION_ID, &id)
            .end()
            .end()
            .text_u64(sy::HEARTBEAT_INTERVAL, 99)
            .end();
    });
    let x = xml(&e, "Sync", "d1", bad).await;
    assert!(
        x.contains("<Status>14</Status>") && x.contains("<Limit>5</Limit>"),
        "{x}"
    );
}

// ---------------------------------------------------------------- the rest

#[tokio::test]
async fn provision_hands_out_an_empty_policy() {
    use exchange_proto::eas::tokens::tag::provision as pv;
    let e = setup();
    let body = enc(|x| {
        x.start(pv::PROVISION)
            .start(pv::POLICIES)
            .start(pv::POLICY)
            .text_str(pv::POLICY_TYPE, "MS-EAS-Provisioning-WBXML")
            .end()
            .end()
            .end();
    });
    let x = xml(&e, "Provision", "d1", body).await;
    assert!(
        x.contains("<PolicyKey>1</PolicyKey>") && x.contains("EASProvisionDoc"),
        "{x}"
    );
    let body = enc(|x| {
        x.start(pv::PROVISION)
            .start(pv::POLICIES)
            .start(pv::POLICY)
            .text_str(pv::POLICY_TYPE, "Nope")
            .end()
            .end()
            .end();
    });
    assert!(
        xml(&e, "Provision", "d1", body)
            .await
            .contains("<Status>3</Status>")
    );
}

#[tokio::test]
async fn out_of_office_is_the_vacation_response() {
    let e = setup();
    let set = enc(|x| {
        x.start(st::SETTINGS)
            .start(st::OOF)
            .start(st::SET)
            .text_u64(st::OOF_STATE, 1)
            .start(st::OOF_MESSAGE)
            .empty(st::APPLIES_TO_INTERNAL)
            .text_str(st::ENABLED, "1")
            .text_str(st::REPLY_MESSAGE, "Away")
            .text_str(st::BODY_TYPE, "TEXT")
            .end()
            .end()
            .end()
            .end();
    });
    let x = xml(&e, "Settings", "d1", set).await;
    assert!(x.contains("<Status>1</Status>"), "{x}");
    let a = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
    let v = Acct {
        store: &e.j.store,
        id: a,
    }
    .call("VacationResponse/get", json!({"ids": ["singleton"]}))
    .unwrap();
    assert_eq!(
        (
            v["list"][0]["isEnabled"].as_bool(),
            v["list"][0]["textBody"].as_str()
        ),
        (Some(true), Some("Away"))
    );
    let get = enc(|x| {
        x.start(st::SETTINGS)
            .start(st::OOF)
            .start(st::GET)
            .text_str(st::BODY_TYPE, "Text")
            .end()
            .end()
            .end();
    });
    let x = xml(&e, "Settings", "d1", get).await;
    assert!(
        x.contains("<ReplyMessage>Away</ReplyMessage>") && x.contains("<OofState>1</OofState>"),
        "{x}"
    );
    let info = enc(|x| {
        x.start(st::SETTINGS)
            .start(st::USER_INFORMATION)
            .empty(st::GET)
            .end()
            .end();
    });
    assert!(xml(&e, "Settings", "d1", info).await.contains("uma@d1.org"));
}

#[tokio::test]
async fn send_mail_only_as_the_accounts_own_address() {
    use exchange_proto::eas::tokens::tag::compose_mail as cm;
    let e = setup();
    let send = |from: &str| {
        let mime = format!(
            "From: {from}\r\nTo: bob@x.test\r\nSubject: hi\r\nMessage-ID: <a@d1.org>\r\n\r\nbody\r\n"
        );
        enc(|x| {
            x.start(cm::SEND_MAIL)
                .text_str(cm::CLIENT_ID, "c1")
                .empty(cm::SAVE_IN_SENT_ITEMS)
                .opaque(cm::MIME, mime.as_bytes())
                .end();
        })
    };
    let (s, _, b) = call(
        &e,
        "SendMail",
        ("uma@d1.org", &e.uma.clone()),
        "d1",
        "14.1",
        send("uma@d1.org"),
    )
    .await;
    assert!(s == StatusCode::OK && b.is_empty());
    let queued: i64 =
        e.j.store
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM submissions", [], |r| r.get(0))?))
            .unwrap();
    assert_eq!(queued, 1);
    let x = xml(&e, "SendMail", "d1", send("max@d1.org")).await;
    assert!(x.contains("<Status>120</Status>"), "{x}");
    let queued: i64 =
        e.j.store
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM submissions", [], |r| r.get(0))?))
            .unwrap();
    assert_eq!(queued, 1, "nothing queued for a foreign From");
}

#[tokio::test]
async fn move_items_between_folders_and_refusals() {
    use exchange_proto::eas::tokens::tag::move_items as mv;
    let e = setup();
    let item = put_mail(&e, "uma@d1.org", "mv");
    xml(&e, "FolderSync", "d1", folder_sync("0")).await;
    let (a, inbox_id) = inbox(&e, "uma@d1.org");
    let trash = format!(
        "m{:x}",
        e.j.store.mailbox_by_role(a, "trash").unwrap().unwrap().id
    );
    let body = |src: &str, dst: &str, id: &str| {
        enc(|x| {
            x.start(mv::MOVE_ITEMS)
                .start(mv::MOVE)
                .text_str(mv::SRC_MSG_ID, id)
                .text_str(mv::SRC_FLD_ID, src)
                .text_str(mv::DST_FLD_ID, dst)
                .end()
                .end();
        })
    };
    let sid = format!("e{item:x}");
    assert!(
        xml(&e, "MoveItems", "d1", body(&inbox_id, &inbox_id, &sid))
            .await
            .contains("<Status>4</Status>")
    );
    assert!(
        xml(&e, "MoveItems", "d1", body(&inbox_id, "m9999", &sid))
            .await
            .contains("<Status>2</Status>")
    );
    assert!(
        xml(&e, "MoveItems", "d1", body(&trash, &inbox_id, &sid))
            .await
            .contains("<Status>1</Status>"),
        "not in that folder"
    );
    assert!(
        xml(&e, "MoveItems", "d1", body(&inbox_id, &trash, &sid))
            .await
            .contains("<Status>3</Status>")
    );
    let r = Acct {
        store: &e.j.store,
        id: a,
    }
    .call(
        "Email/get",
        json!({"ids": [sid], "properties": ["mailboxIds"]}),
    )
    .unwrap();
    assert_eq!(r["list"][0]["mailboxIds"][&trash], true);
}

#[tokio::test]
async fn gal_search_and_resolve_stay_inside_the_domain() {
    use exchange_proto::eas::tokens::tag::{resolve_recipients as rr, search as se};
    let e = setup();
    let gal = enc(|x| {
        x.start(se::SEARCH)
            .start(se::STORE)
            .text_str(se::NAME, "GAL")
            .text_str(se::QUERY, "@")
            .start(se::OPTIONS)
            .text_str(se::RANGE, "0-9")
            .end()
            .end()
            .end();
    });
    let x = xml(&e, "Search", "d1", gal).await;
    assert!(x.contains("max@d1.org") && !x.contains("eve@d2.org"), "{x}");
    let res = |who: &str| {
        enc(|x| {
            x.start(rr::RESOLVE_RECIPIENTS).text_str(rr::TO, who).end();
        })
    };
    assert!(
        xml(&e, "ResolveRecipients", "d1", res("max@d1.org"))
            .await
            .contains("<EmailAddress>max@d1.org</EmailAddress>")
    );
    assert!(
        xml(&e, "ResolveRecipients", "d1", res("eve@d2.org"))
            .await
            .contains("<Status>4</Status>")
    );
}

#[tokio::test]
async fn meeting_response_goes_through_the_event_path_and_queues_the_reply() {
    use exchange_proto::eas::tokens::tag::meeting_response as mr;
    let e = setup();
    xml(&e, "FolderSync", "d1", folder_sync("0")).await;
    let a = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
    let acct = Acct {
        store: &e.j.store,
        id: a,
    };
    let cal = model::folders(&acct)
        .unwrap()
        .into_iter()
        .find(|f| f.kind == model::Kind::Calendar && f.default)
        .unwrap()
        .id;
    let r = acct
        .call("CalendarEvent/set", json!({"create": {"n": {"@type": "Event", "title": "Sync", "start": "2026-03-02T10:00:00", "timeZone": "UTC", "duration": "PT1H",
            "calendarIds": {cal.clone(): true}, "replyTo": {"imip": "mailto:org@x.test"},
            "participants": {"o": {"@type": "Participant", "email": "org@x.test", "roles": {"owner": true}, "sendTo": {"imip": "mailto:org@x.test"}},
                             "m": {"@type": "Participant", "email": "uma@d1.org", "roles": {"attendee": true}, "participationStatus": "needs-action", "expectReply": true, "sendTo": {"imip": "mailto:uma@d1.org"}}}}}}))
        .unwrap();
    let ev = r["created"]["n"]["id"].as_str().unwrap().to_string();
    let body = enc(|x| {
        x.start(mr::MEETING_RESPONSE)
            .start(mr::REQUEST)
            .text_u64(mr::USER_RESPONSE, 1)
            .text_str(mr::COLLECTION_ID, &cal)
            .text_str(mr::REQUEST_ID, &ev)
            .end()
            .end();
    });
    let x = xml(&e, "MeetingResponse", "d1", body).await;
    assert!(x.contains("<Status>1</Status>"), "{x}");
    let got = acct
        .call("CalendarEvent/get", json!({"ids": [ev]}))
        .unwrap();
    assert_eq!(
        got["list"][0]["participants"]["m"]["participationStatus"],
        "accepted"
    );
    let queued: i64 =
        e.j.store
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM submissions", [], |r| r.get(0))?))
            .unwrap();
    assert_eq!(
        queued, 1,
        "the REPLY to the organizer is queued by the existing path"
    );
}

#[tokio::test]
async fn get_item_estimate_counts_pending_items() {
    use exchange_proto::eas::tokens::tag::get_item_estimate as ge;
    let e = setup();
    let (id, key) = prime(&e).await;
    put_mail(&e, "uma@d1.org", "est");
    let body = enc(|x| {
        x.start(ge::GET_ITEM_ESTIMATE)
            .start(ge::COLLECTIONS)
            .start(ge::COLLECTION)
            .text_str(sy::SYNC_KEY, &key)
            .text_str(ge::COLLECTION_ID, &id)
            .end()
            .end()
            .end();
    });
    let x = xml(&e, "GetItemEstimate", "d1", body).await;
    assert!(x.contains("<Estimate>1</Estimate>"), "{x}");
}
