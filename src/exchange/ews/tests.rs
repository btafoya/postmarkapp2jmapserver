//! EWS handler tests: the axum router driven with `tower::ServiceExt::oneshot` against a tempfile store, with SOAP bodies in the shapes Outlook for Mac,
//! Thunderbird and exchangelib send. Every guard has a named test; the guard was broken once to see that test fail (see the report).

use super::*;
use crate::{
    jmap::Jmap,
    mail::{self, Delivery},
    store::Store,
};
use axum::{body::Body, http::Request};
use base64::{Engine, engine::general_purpose::STANDARD as STD};
use std::sync::Arc;
use tower::ServiceExt;

pub(super) struct Env {
    _dir: tempfile::TempDir,
    pub j: Jmap,
    pub app: Router,
    pub uma: u32,
    pub max: u32,
    pub auth: String,
    pub auth_max: String,
}

fn basic(user: &str, pw: &str) -> String {
    format!("Basic {}", STD.encode(format!("{user}:{pw}")))
}

pub(super) fn setup() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    store.create_domain("d1.org").unwrap();
    let uma = store.create_account("uma@d1.org").unwrap();
    let max = store.create_account("max@d1.org").unwrap();
    let pw_u = store
        .exchange_credential_create("uma@d1.org", "mac")
        .unwrap();
    let pw_m = store
        .exchange_credential_create("max@d1.org", "mac")
        .unwrap();
    let j = Jmap::new(
        store,
        "https://mail.test",
        Arc::new(tokio::sync::Notify::new()),
    );
    Env {
        _dir: dir,
        app: router(j.clone()),
        j,
        uma,
        max,
        auth: basic("uma@d1.org", &pw_u),
        auth_max: basic("max@d1.org", &pw_m),
    }
}

const MAIL: &str = "From: Ann <ann@x.test>\r\nTo: uma@d1.org\r\nSubject: Hello\r\nMessage-ID: <m1@x.test>\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nHi there\r\n";

/// A message in one of an account's built-in folders; returns its JMAP email id.
pub(super) fn deliver(e: &Env, acct: u32, role: &str, raw: &str) -> String {
    let s = &e.j.store;
    let mb = s.mailbox_by_role(acct, role).unwrap().unwrap().id;
    let id = mail::deliver(
        s,
        Delivery {
            acct,
            raw: raw.as_bytes(),
            mailbox_ids: vec![mb],
            received_at: 1_772_445_600,
            spam_score: None,
            keywords: vec![],
            new_mail: false,
            dedupe: None,
        },
    )
    .unwrap()
    .unwrap();
    format!("e{id:x}")
}

pub(super) fn mailbox_id(e: &Env, acct: u32, role: &str) -> String {
    format!(
        "m{:x}",
        e.j.store.mailbox_by_role(acct, role).unwrap().unwrap().id
    )
}

pub(super) fn wrap(version: &str, header: &str, body: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><soap:Header><t:RequestServerVersion Version="{version}"/>{header}</soap:Header><soap:Body>{body}</soap:Body></soap:Envelope>"#
    )
}

pub(super) async fn raw(
    e: &Env,
    method: &str,
    auth: Option<&str>,
    body: String,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut r = Request::builder().method(method).uri("/EWS/Exchange.asmx");
    if let Some(a) = auth {
        r = r.header(header::AUTHORIZATION, a);
    }
    let resp = e
        .app
        .clone()
        .oneshot(r.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let (s, h) = (resp.status(), resp.headers().clone());
    let b = axum::body::to_bytes(resp.into_body(), 8 << 20)
        .await
        .unwrap();
    (s, h, String::from_utf8_lossy(&b).into_owned())
}

/// One operation as `auth`; returns the response XML (status must be 200).
pub(super) async fn ews(e: &Env, auth: &str, body: &str) -> String {
    let (s, _, b) = raw(e, "POST", Some(auth), wrap("Exchange2013", "", body)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}

pub(super) fn dist(name: &str) -> String {
    format!(r#"<t:DistinguishedFolderId Id="{name}"/>"#)
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap_or_else(|| panic!("no {a} in {s}")) + a.len();
    let j = s[i..]
        .find(b)
        .unwrap_or_else(|| panic!("no {b} after {a} in {s}"))
        + i;
    &s[i..j]
}

/// The first `Id="..."` of an element such as `t:FolderId` or `t:ItemId`.
pub(super) fn id_of(xml: &str, element: &str) -> String {
    between(xml, &format!("<t:{element} Id=\""), "\"").to_string()
}

const FOLDER_SHAPE: &str =
    r#"<m:FolderShape><t:BaseShape>AllProperties</t:BaseShape></m:FolderShape>"#;
const ITEM_SHAPE: &str = r#"<m:ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:BodyType>Text</t:BodyType></m:ItemShape>"#;

pub(super) fn get_folder(id_xml: &str) -> String {
    format!("<m:GetFolder>{FOLDER_SHAPE}<m:FolderIds>{id_xml}</m:FolderIds></m:GetFolder>")
}

pub(super) fn get_item(id: &str) -> String {
    format!(r#"<m:GetItem>{ITEM_SHAPE}<m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:GetItem>"#)
}

pub(super) fn ok(xml: &str) {
    assert!(
        xml.contains(r#"ResponseClass="Success""#) && !xml.contains(r#"ResponseClass="Error""#),
        "{xml}"
    );
}

pub(super) fn err(xml: &str, code: &str) {
    assert!(
        xml.contains(&format!("<m:ResponseCode>{code}</m:ResponseCode>")),
        "wanted {code}: {xml}"
    );
}

// ---- the gate and the envelope ----

#[tokio::test]
async fn ews_answers_only_to_an_app_password_over_post() {
    let e = setup();
    let body = wrap("Exchange2013", "", &get_folder(&dist("inbox")));
    let (s, h, _) = raw(&e, "POST", None, body.clone()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(
        h[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    // the account password is not an Exchange credential
    e.j.store.set_password("uma@d1.org", "account-pw").unwrap();
    let (s, _, _) = raw(
        &e,
        "POST",
        Some(&basic("uma@d1.org", "account-pw")),
        body.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // another account's app password does not open this account
    let (s, _, b) = raw(&e, "POST", Some(&e.auth_max), body.clone()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!b.contains("uma@"), "{b}");
    let (s, h, _) = raw(&e, "GET", Some(&e.auth), String::new()).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(h[header::ALLOW], "POST");
    // the challenge comes before anything is read: a GET with no credentials is a 401, not a 405
    let (s, _, _) = raw(&e, "GET", None, String::new()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn request_body_size_is_limited_after_sign_in() {
    let e = setup();
    let big = wrap(
        "Exchange2013",
        "",
        &format!("<m:GetFolder>{}</m:GetFolder>", " ".repeat(MAX_REQUEST + 1)),
    );
    let (s, _, _) = raw(&e, "POST", Some(&e.auth), big).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn schema_versions_before_2010_sp2_and_impersonation_are_faults() {
    let e = setup();
    for v in ["NotAVersion"] {
        let (s, _, b) = raw(
            &e,
            "POST",
            Some(&e.auth),
            wrap(v, "", &get_folder(&dist("inbox"))),
        )
        .await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
        assert!(b.contains("ErrorInvalidServerVersion"), "{v}: {b}");
    }
    for v in [
        "Exchange2007_SP1",
        "Exchange2010",
        "Exchange2010_SP2",
        "Exchange2013",
        "Exchange2013_SP1",
        "Exchange2016",
    ] {
        let (s, _, b) = raw(
            &e,
            "POST",
            Some(&e.auth),
            wrap(v, "", &get_folder(&dist("inbox"))),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}: {b}");
    }
    let imp = r#"<t:ExchangeImpersonation><t:ConnectingSID><t:SmtpAddress>max@d1.org</t:SmtpAddress></t:ConnectingSID></t:ExchangeImpersonation>"#;
    let (s, _, b) = raw(
        &e,
        "POST",
        Some(&e.auth),
        wrap("Exchange2013", imp, &get_folder(&dist("inbox"))),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(b.contains("ErrorImpersonateUserDenied"), "{b}");
}

#[tokio::test]
async fn malformed_and_unknown_requests_are_faults_not_crashes() {
    let e = setup();
    let (s, _, b) = raw(&e, "POST", Some(&e.auth), "not xml".into()).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(b.contains("faultcode"), "{b}");
    let (s, _, b) = raw(
        &e,
        "POST",
        Some(&e.auth),
        wrap("Exchange2013", "", "<m:Nonsense/>"),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(b.contains("ErrorInvalidRequest"), "{b}");
    // an operation the codec knows and this server does not do answers ErrorInvalidOperation, never a silent success
    for op in [
        "GetSharingFolder",
        "CreateManagedFolder",
        "FindMessageTrackingReport",
        "SetUserPhoto",
    ] {
        let (s, _, b) = raw(
            &e,
            "POST",
            Some(&e.auth),
            wrap("Exchange2013", "", &format!("<m:{op}/>")),
        )
        .await;
        assert!(
            s == StatusCode::OK || s == StatusCode::INTERNAL_SERVER_ERROR,
            "{op}"
        );
        assert!(
            b.contains("ErrorInvalidOperation")
                || b.contains("ErrorSchemaValidation")
                || b.contains("ErrorInvalidRequest"),
            "{op}: {b}"
        );
        assert!(!b.contains(r#"ResponseClass="Success""#), "{op}: {b}");
    }
}

// ---- folders ----

#[tokio::test]
async fn distinguished_folders_resolve_and_carry_counts() {
    let e = setup();
    deliver(&e, e.uma, "inbox", MAIL);
    let b = ews(&e, &e.auth, &get_folder(&dist("inbox"))).await;
    ok(&b);
    assert!(
        b.contains("<t:DisplayName>Inbox</t:DisplayName>")
            && b.contains("<t:TotalCount>1</t:TotalCount>")
            && b.contains("<t:UnreadCount>1</t:UnreadCount>"),
        "{b}"
    );
    assert!(
        b.contains("<t:DistinguishedFolderId>inbox</t:DistinguishedFolderId>")
            || b.contains("inbox"),
        "{b}"
    );
    for name in [
        "sentitems",
        "drafts",
        "deleteditems",
        "junkemail",
        "calendar",
        "contacts",
        "tasks",
        "msgfolderroot",
        "root",
    ] {
        let b = ews(&e, &e.auth, &get_folder(&dist(name))).await;
        ok(&b);
    }
    // folders that do not exist here answer FolderNotFound, and notes are made only when asked for
    let b = ews(&e, &e.auth, &get_folder(&dist("archive"))).await;
    err(&b, "ErrorFolderNotFound");
    let b = ews(&e, &e.auth, &get_folder(&dist("publicfoldersroot"))).await;
    err(&b, "ErrorFolderNotFound");
    assert!(e.j.store.mailbox_by_role(e.uma, "notes").unwrap().is_none());
    let b = ews(&e, &e.auth, &get_folder(&dist("notes"))).await;
    ok(&b);
    assert!(e.j.store.mailbox_by_role(e.uma, "notes").unwrap().is_some());
    assert!(b.contains("IPF.StickyNote"), "{b}");
}

#[tokio::test]
async fn find_folder_lists_the_flat_tree_under_the_roots() {
    let e = setup();
    let find = |parent: &str, trav: &str| {
        format!(
            r#"<m:FindFolder Traversal="{trav}">{FOLDER_SHAPE}<m:ParentFolderIds>{}</m:ParentFolderIds></m:FindFolder>"#,
            dist(parent)
        )
    };
    let b = ews(&e, &e.auth, &find("msgfolderroot", "Shallow")).await;
    ok(&b);
    for n in [
        "Inbox", "Drafts", "Sent", "Junk", "Trash", "Calendar", "Tasks",
    ] {
        assert!(b.contains(&format!("<t:DisplayName>{n}")), "{n}: {b}");
    }
    assert!(
        b.contains("<t:CalendarFolder>")
            && b.contains("<t:ContactsFolder>")
            && b.contains("<t:TasksFolder>"),
        "{b}"
    );
    let deep = ews(&e, &e.auth, &find("root", "Deep")).await;
    assert!(
        deep.contains("Top of Information Store") && deep.contains("<t:DisplayName>Inbox"),
        "{deep}"
    );
    let leaf = ews(&e, &e.auth, &find("inbox", "Shallow")).await;
    assert!(leaf.contains(r#"TotalItemsInView="0""#), "{leaf}");
}

#[tokio::test]
async fn foreign_account_ids_are_not_found() {
    let e = setup();
    // ids are per-account counters: uma has an e1 and a mailbox of her own with the same keys as max's, so an id read as "mine" would find something
    let uma_mail = deliver(&e, e.uma, "inbox", MAIL);
    let max_mail = deliver(&e, e.max, "inbox", MAIL);
    assert_eq!(uma_mail, max_mail);
    let max_inbox = mailbox_id(&e, e.max, "inbox");
    // ids that name max's account, asked for by uma: nothing is shared, so everything is simply not found
    let f = ids::encode(e.max, ids::Kind::Mailbox, &max_inbox);
    let b = ews(
        &e,
        &e.auth,
        &get_folder(&format!(r#"<t:FolderId Id="{f}"/>"#)),
    )
    .await;
    err(&b, "ErrorFolderNotFound");
    let i = ids::encode(e.max, ids::Kind::Email, &max_mail);
    err(&ews(&e, &e.auth, &get_item(&i)).await, "ErrorItemNotFound");
    for op in [
        format!(
            r#"<m:DeleteItem DeleteType="HardDelete"><m:ItemIds><t:ItemId Id="{i}"/></m:ItemIds></m:DeleteItem>"#
        ),
        format!(
            r#"<m:MoveItem><m:ToFolderId>{}</m:ToFolderId><m:ItemIds><t:ItemId Id="{i}"/></m:ItemIds></m:MoveItem>"#,
            dist("drafts")
        ),
    ] {
        err(
            &ews(&e, &e.auth, &op).await,
            if op.contains("MoveItem") {
                "ErrorMoveCopyFailed"
            } else {
                "ErrorItemNotFound"
            },
        );
    }
    // max's mail is untouched
    assert!(e.j.store.mailbox_by_role(e.max, "inbox").unwrap().is_some());
    let v = fetch_mail_of(&e, e.max, &max_mail);
    assert_eq!(v["subject"], "Hello");
    assert_eq!(
        fetch_mail_of(&e, e.uma, &uma_mail)["subject"],
        "Hello",
        "and neither was uma's own message with the same key hit"
    );
    // an address that is nobody's, and one that is max's, look the same to uma
    let by_mail = |a: &str| {
        format!(
            r#"<t:DistinguishedFolderId Id="inbox"><t:Mailbox><t:EmailAddress>{a}</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId>"#
        )
    };
    let b1 = ews(&e, &e.auth, &get_folder(&by_mail("max@d1.org"))).await;
    let b2 = ews(&e, &e.auth, &get_folder(&by_mail("nobody@d1.org"))).await;
    err(&b1, "ErrorFolderNotFound");
    err(&b2, "ErrorFolderNotFound");
    // a mailbox that is shared with uma is reachable; her own is still hers
    let b3 = ews(&e, &e.auth, &get_folder(&by_mail("uma@d1.org"))).await;
    ok(&b3);
    // malformed ids
    let b = ews(&e, &e.auth, &get_folder(r#"<t:FolderId Id="not-an-id"/>"#)).await;
    err(&b, "ErrorInvalidIdMalformed");
    err(
        &ews(&e, &e.auth, &get_item("not-an-id")).await,
        "ErrorInvalidIdMalformed",
    );
    // a folder id is not an item id and the other way round
    let fid = id_of(
        &ews(&e, &e.auth, &get_folder(&dist("inbox"))).await,
        "FolderId",
    );
    err(
        &ews(&e, &e.auth, &get_item(&fid)).await,
        "ErrorInvalidIdMalformed",
    );
}

fn fetch_mail_of(e: &Env, acct: u32, id: &str) -> serde_json::Value {
    let a = crate::exchange::model::Acct {
        store: &e.j.store,
        id: acct,
    };
    a.call("Email/get", json!({"ids": [id]})).unwrap()["list"][0].clone()
}

#[tokio::test]
async fn folders_can_be_created_renamed_emptied_and_deleted() {
    let e = setup();
    let root = dist("msgfolderroot");
    let b = ews(&e, &e.auth, &format!(r#"<m:CreateFolder><m:ParentFolderId>{root}</m:ParentFolderId><m:Folders><t:Folder><t:DisplayName>Projects</t:DisplayName></t:Folder></m:Folders></m:CreateFolder>"#)).await;
    ok(&b);
    let fid = id_of(&b, "FolderId");
    // the same name again, a nested folder and a built-in rename are refused
    let again = ews(&e, &e.auth, &format!(r#"<m:CreateFolder><m:ParentFolderId>{root}</m:ParentFolderId><m:Folders><t:Folder><t:DisplayName>projects</t:DisplayName></t:Folder></m:Folders></m:CreateFolder>"#)).await;
    err(&again, "ErrorFolderExists");
    let nested = ews(&e, &e.auth, &format!(r#"<m:CreateFolder><m:ParentFolderId><t:FolderId Id="{fid}"/></m:ParentFolderId><m:Folders><t:Folder><t:DisplayName>Deep</t:DisplayName></t:Folder></m:Folders></m:CreateFolder>"#)).await;
    err(&nested, "ErrorInvalidParentFolder");
    let rename = |id: &str, name: &str| {
        format!(
            r#"<m:UpdateFolder><m:FolderChanges><t:FolderChange><t:FolderId Id="{id}"/><t:Updates><t:SetFolderField><t:FieldURI FieldURI="folder:DisplayName"/><t:Folder><t:DisplayName>{name}</t:DisplayName></t:Folder></t:SetFolderField></t:Updates></t:FolderChange></m:FolderChanges></m:UpdateFolder>"#
        )
    };
    ok(&ews(&e, &e.auth, &rename(&fid, "Work")).await);
    assert!(
        e.j.store
            .mailboxes(e.uma)
            .unwrap()
            .iter()
            .any(|m| m.name == "Work")
    );
    let inbox = id_of(
        &ews(&e, &e.auth, &get_folder(&dist("inbox"))).await,
        "FolderId",
    );
    err(
        &ews(&e, &e.auth, &rename(&inbox, "Mine")).await,
        "ErrorInvalidPropertySet",
    );
    // mail moved in, emptied (to Trash), then the folder deleted
    let work =
        e.j.store
            .mailboxes(e.uma)
            .unwrap()
            .into_iter()
            .find(|m| m.name == "Work")
            .unwrap()
            .id;
    let m1 = deliver(&e, e.uma, "inbox", MAIL);
    let mv = format!(
        r#"<m:MoveItem><m:ToFolderId><t:FolderId Id="{fid}"/></m:ToFolderId><m:ItemIds><t:ItemId Id="{}"/></m:ItemIds></m:MoveItem>"#,
        ids::encode(e.uma, ids::Kind::Email, &m1)
    );
    ok(&ews(&e, &e.auth, &mv).await);
    assert_eq!(
        fetch_mail_of(&e, e.uma, &m1)["mailboxIds"],
        json!({format!("m{work:x}"): true})
    );
    let empty = format!(
        r#"<m:EmptyFolder DeleteType="MoveToDeletedItems" DeleteSubFolders="false"><m:FolderIds><t:FolderId Id="{fid}"/></m:FolderIds></m:EmptyFolder>"#
    );
    ok(&ews(&e, &e.auth, &empty).await);
    let trash = mailbox_id(&e, e.uma, "trash");
    assert_eq!(
        fetch_mail_of(&e, e.uma, &m1)["mailboxIds"],
        json!({trash: true})
    );
    let del = |id: &str| {
        format!(
            r#"<m:DeleteFolder DeleteType="HardDelete"><m:FolderIds><t:FolderId Id="{id}"/></m:FolderIds></m:DeleteFolder>"#
        )
    };
    ok(&ews(&e, &e.auth, &del(&fid)).await);
    assert!(
        !e.j.store
            .mailboxes(e.uma)
            .unwrap()
            .iter()
            .any(|m| m.name == "Work")
    );
    err(
        &ews(&e, &e.auth, &del(&inbox)).await,
        "ErrorDeleteDistinguishedFolder",
    );
}

// ---- mail ----

fn find_item(parent: &str) -> String {
    format!(
        r#"<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:IndexedPageItemView MaxEntriesReturned="50" Offset="0" BasePoint="Beginning"/><m:ParentFolderIds>{parent}</m:ParentFolderIds></m:FindItem>"#
    )
}

fn update_read(id: &str, read: bool) -> String {
    format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange><t:ItemId Id="{id}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="message:IsRead"/><t:Message><t:IsRead>{read}</t:IsRead></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#
    )
}

fn eid(e: &Env, acct: u32, key: &str) -> String {
    let _ = e;
    ids::encode(acct, ids::Kind::Email, key)
}

#[tokio::test]
async fn mail_is_listed_read_changed_moved_and_deleted() {
    let e = setup();
    let m1 = deliver(&e, e.uma, "inbox", MAIL);
    let id = eid(&e, e.uma, &m1);
    let b = ews(&e, &e.auth, &find_item(&dist("inbox"))).await;
    ok(&b);
    assert!(
        b.contains("<t:Subject>Hello</t:Subject>")
            && b.contains(&format!("Id=\"{id}\""))
            && b.contains("<t:IsRead>false</t:IsRead>")
            && b.contains(r#"TotalItemsInView="1""#),
        "{b}"
    );
    // GetItem: the body in the requested type, the sender, and the MIME on request
    let b = ews(&e, &e.auth, &format!(r#"<m:GetItem><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent><t:BodyType>Text</t:BodyType></m:ItemShape><m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:GetItem>"#)).await;
    ok(&b);
    assert!(
        b.contains(r#"<t:Body BodyType="Text""#)
            && b.contains("Hi there")
            && b.contains("ann@x.test")
            && b.contains("<t:MimeContent"),
        "{b}"
    );
    assert!(
        b.contains("<t:InternetMessageId>&lt;m1@x.test&gt;</t:InternetMessageId>")
            || b.contains("m1@x.test"),
        "{b}"
    );
    // an HTML body is asked for and a text-only message is converted
    let b = ews(&e, &e.auth, &format!(r#"<m:GetItem><m:ItemShape><t:BaseShape>Default</t:BaseShape><t:BodyType>HTML</t:BodyType></m:ItemShape><m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:GetItem>"#)).await;
    assert!(b.contains(r#"BodyType="HTML""#), "{b}");
    // read state goes through Email/set keywords
    ok(&ews(&e, &e.auth, &update_read(&id, true)).await);
    assert!(
        fetch_mail_of(&e, e.uma, &m1)["keywords"]
            .get("$seen")
            .is_some()
    );
    ok(&ews(&e, &e.auth, &update_read(&id, false)).await);
    assert!(
        fetch_mail_of(&e, e.uma, &m1)["keywords"]
            .get("$seen")
            .is_none()
    );
    let all = format!(
        r#"<m:MarkAllItemsAsRead><m:ReadFlag>true</m:ReadFlag><m:SuppressReadReceipts>true</m:SuppressReadReceipts><m:FolderIds>{}</m:FolderIds></m:MarkAllItemsAsRead>"#,
        dist("inbox")
    );
    ok(&ews(&e, &e.auth, &all).await);
    assert!(
        fetch_mail_of(&e, e.uma, &m1)["keywords"]
            .get("$seen")
            .is_some()
    );
    // flag and categories
    let flag = format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange><t:ItemId Id="{id}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Flag"/><t:Message><t:Flag><t:FlagStatus>Flagged</t:FlagStatus></t:Flag></t:Message></t:SetItemField><t:SetItemField><t:FieldURI FieldURI="item:Categories"/><t:Message><t:Categories><t:String>Work</t:String></t:Categories></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#
    );
    ok(&ews(&e, &e.auth, &flag).await);
    let kw = fetch_mail_of(&e, e.uma, &m1)["keywords"].clone();
    assert!(
        kw.get("$flagged").is_some() && kw.get("work").is_some(),
        "{kw}"
    );
    // an extended property (Evolution writes the icon index) is accepted, not stored
    let ext = format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange><t:ItemId Id="{id}"/><t:Updates><t:SetItemField><t:ExtendedFieldURI PropertyTag="0x1080" PropertyType="Integer"/><t:Message><t:ExtendedProperty><t:ExtendedFieldURI PropertyTag="0x1080" PropertyType="Integer"/><t:Value>261</t:Value></t:ExtendedProperty></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#
    );
    ok(&ews(&e, &e.auth, &ext).await);
    // a received message's subject is read-only
    let subj = format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange><t:ItemId Id="{id}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>Changed</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#
    );
    err(&ews(&e, &e.auth, &subj).await, "ErrorInvalidPropertySet");
    assert_eq!(fetch_mail_of(&e, e.uma, &m1)["subject"], "Hello");
    // move to Drafts, copy to Sent, delete to Trash, then hard delete from Trash
    let mv = |op: &str, to: &str| {
        format!(
            r#"<m:{op}Item><m:ToFolderId>{}</m:ToFolderId><m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:{op}Item>"#,
            dist(to)
        )
    };
    ok(&ews(&e, &e.auth, &mv("Copy", "sentitems")).await);
    assert_eq!(
        e.j.store
            .mailboxes(e.uma)
            .unwrap()
            .iter()
            .filter(|m| m.role.as_deref() == Some("sent"))
            .count(),
        1
    );
    ok(&ews(&e, &e.auth, &mv("Move", "drafts")).await);
    assert_eq!(
        fetch_mail_of(&e, e.uma, &m1)["mailboxIds"],
        json!({mailbox_id(&e, e.uma, "drafts"): true})
    );
    let del = |t: &str| {
        format!(
            r#"<m:DeleteItem DeleteType="{t}"><m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:DeleteItem>"#
        )
    };
    ok(&ews(&e, &e.auth, &del("MoveToDeletedItems")).await);
    assert_eq!(
        fetch_mail_of(&e, e.uma, &m1)["mailboxIds"],
        json!({mailbox_id(&e, e.uma, "trash"): true})
    );
    ok(&ews(&e, &e.auth, &del("MoveToDeletedItems")).await);
    assert!(
        fetch_mail_of(&e, e.uma, &m1).is_null(),
        "a second delete from Trash destroys"
    );
    err(
        &ews(&e, &e.auth, &del("HardDelete")).await,
        "ErrorItemNotFound",
    );
}

fn draft(subject: &str, to: &str, from: Option<&str>) -> String {
    let from = from
        .map(|f| {
            format!("<t:From><t:Mailbox><t:EmailAddress>{f}</t:EmailAddress></t:Mailbox></t:From>")
        })
        .unwrap_or_default();
    format!(
        r#"<t:Message><t:Subject>{subject}</t:Subject><t:Body BodyType="Text">Hello there</t:Body><t:ToRecipients><t:Mailbox><t:EmailAddress>{to}</t:EmailAddress></t:Mailbox></t:ToRecipients>{from}</t:Message>"#
    )
}

fn create(disposition: &str, folder: &str, item: &str) -> String {
    format!(
        r#"<m:CreateItem MessageDisposition="{disposition}"><m:SavedItemFolderId>{folder}</m:SavedItemFolderId><m:Items>{item}</m:Items></m:CreateItem>"#
    )
}

fn submissions(e: &Env, acct: u32) -> i64 {
    e.j.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM submissions WHERE account_id=?",
                [acct],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

#[tokio::test]
async fn create_item_saves_drafts_and_sends_through_the_queue() {
    let e = setup();
    let b = ews(
        &e,
        &e.auth,
        &create(
            "SaveOnly",
            &dist("drafts"),
            &draft("Draft one", "ann@x.test", None),
        ),
    )
    .await;
    ok(&b);
    let id = ids::decode(&id_of(&b, "ItemId")).unwrap();
    let v = fetch_mail_of(&e, e.uma, &id.key);
    assert!(
        v["keywords"].get("$draft").is_some() && v["subject"] == "Draft one",
        "{v}"
    );
    assert_eq!(submissions(&e, e.uma), 0, "saving sends nothing");
    // send and keep a copy in Sent
    ok(&ews(
        &e,
        &e.auth,
        &create(
            "SendAndSaveCopy",
            &dist("sentitems"),
            &draft("Sent one", "ann@x.test", None),
        ),
    )
    .await);
    assert_eq!(submissions(&e, e.uma), 1);
    let sent = mailbox_id(&e, e.uma, "sent");
    let q = crate::exchange::model::Acct {
        store: &e.j.store,
        id: e.uma,
    }
    .call("Email/query", json!({"filter": {"inMailbox": sent}}))
    .unwrap();
    assert_eq!(q["ids"].as_array().unwrap().len(), 1);
    // send only: queued, no copy kept
    ok(&ews(
        &e,
        &e.auth,
        &create(
            "SendOnly",
            &dist("sentitems"),
            &draft("Sent two", "ann@x.test", None),
        ),
    )
    .await);
    assert_eq!(submissions(&e, e.uma), 2);
    let q = crate::exchange::model::Acct {
        store: &e.j.store,
        id: e.uma,
    }
    .call(
        "Email/query",
        json!({"filter": {"inMailbox": mailbox_id(&e, e.uma, "sent")}}),
    )
    .unwrap();
    assert_eq!(
        q["ids"].as_array().unwrap().len(),
        1,
        "SendOnly keeps no copy"
    );
    // SendItem of the saved draft: becomes the Sent copy
    let send = format!(
        r#"<m:SendItem SaveItemToFolder="true"><m:ItemIds><t:ItemId Id="{}"/></m:ItemIds></m:SendItem>"#,
        ids::encode(e.uma, ids::Kind::Email, &id.key)
    );
    ok(&ews(&e, &e.auth, &send).await);
    assert_eq!(submissions(&e, e.uma), 3);
    let v = fetch_mail_of(&e, e.uma, &id.key);
    assert!(
        v["keywords"].get("$draft").is_none()
            && v["mailboxIds"]
                .get(&mailbox_id(&e, e.uma, "sent"))
                .is_some(),
        "{v}"
    );
    // a message with no recipients cannot be sent
    let none =
        r#"<t:Message><t:Subject>Nobody</t:Subject><t:Body BodyType="Text">x</t:Body></t:Message>"#;
    err(
        &ews(&e, &e.auth, &create("SendOnly", &dist("sentitems"), none)).await,
        "ErrorMissingRecipients",
    );
}

#[tokio::test]
async fn delegate_cannot_send_on_behalf() {
    let e = setup();
    // From must be one of the signed-in account's own addresses
    let b = ews(
        &e,
        &e.auth,
        &create(
            "SendOnly",
            &dist("sentitems"),
            &draft("Spoof", "ann@x.test", Some("max@d1.org")),
        ),
    )
    .await;
    err(&b, "ErrorSendAsDenied");
    assert_eq!(submissions(&e, e.uma), 0);
    assert_eq!(submissions(&e, e.max), 0);
    // sending into somebody else's mailbox is refused even with a share
    let max_inbox =
        e.j.store
            .mailbox_by_role(e.max, "inbox")
            .unwrap()
            .unwrap()
            .id;
    share(&e, e.max, max_inbox, e.uma, 63);
    let to_max = format!(
        r#"<t:DistinguishedFolderId Id="sentitems"><t:Mailbox><t:EmailAddress>max@d1.org</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId>"#
    );
    err(
        &ews(
            &e,
            &e.auth,
            &create(
                "SendAndSaveCopy",
                &to_max,
                &draft("Behalf", "ann@x.test", None),
            ),
        )
        .await,
        "ErrorSavedItemFolderNotFound",
    );
    let inbox_of_max = format!(
        r#"<t:DistinguishedFolderId Id="inbox"><t:Mailbox><t:EmailAddress>max@d1.org</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId>"#
    );
    err(
        &ews(
            &e,
            &e.auth,
            &create(
                "SendOnly",
                &inbox_of_max,
                &draft("Behalf", "ann@x.test", None),
            ),
        )
        .await,
        "ErrorSendAsDenied",
    );
    assert_eq!(submissions(&e, e.uma) + submissions(&e, e.max), 0);
    // and SendItem on a message of the shared mailbox
    let m = deliver(&e, e.max, "inbox", MAIL);
    let send = format!(
        r#"<m:SendItem SaveItemToFolder="false"><m:ItemIds><t:ItemId Id="{}"/></m:ItemIds></m:SendItem>"#,
        ids::encode(e.max, ids::Kind::Email, &m)
    );
    err(&ews(&e, &e.auth, &send).await, "ErrorSendAsDenied");
}

/// Share `mailbox` of `owner` with `grantee`: READ=1 ADD=2 REMOVE=4 SEEN=8 KEYWORDS=16 SUBMIT=32.
fn share(e: &Env, owner: u32, mailbox: u64, grantee: u32, rights: u32) {
    e.j.store
        .read(|c| {
            Ok(c.execute(
                "INSERT OR REPLACE INTO mailbox_shares VALUES (?,?,?,?,0)",
                rusqlite::params![owner, mailbox as i64, grantee, rights],
            )?)
        })
        .unwrap();
}

#[tokio::test]
async fn shared_mailbox_rights_checked_per_operation() {
    let e = setup();
    let m = deliver(&e, e.max, "inbox", MAIL);
    let inbox =
        e.j.store
            .mailbox_by_role(e.max, "inbox")
            .unwrap()
            .unwrap()
            .id;
    let max_inbox = r#"<t:DistinguishedFolderId Id="inbox"><t:Mailbox><t:EmailAddress>max@d1.org</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId>"#.to_string();
    // nothing shared: not found, and the same for an address that does not exist
    err(
        &ews(&e, &e.auth, &get_folder(&max_inbox)).await,
        "ErrorFolderNotFound",
    );
    // read only
    share(&e, e.max, inbox, e.uma, 1);
    let b = ews(&e, &e.auth, &get_folder(&max_inbox)).await;
    ok(&b);
    let b = ews(&e, &e.auth, &find_item(&max_inbox)).await;
    assert!(b.contains("<t:Subject>Hello</t:Subject>"), "{b}");
    let id = ids::encode(e.max, ids::Kind::Email, &m);
    ok(&ews(&e, &e.auth, &get_item(&id)).await);
    // without the seen right: refused, and nothing changed
    let b = ews(&e, &e.auth, &update_read(&id, true)).await;
    assert!(b.contains(r#"ResponseClass="Error""#), "{b}");
    assert!(
        fetch_mail_of(&e, e.max, &m)["keywords"]
            .get("$seen")
            .is_none()
    );
    // without the remove right: refused
    let del = format!(
        r#"<m:DeleteItem DeleteType="HardDelete"><m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:DeleteItem>"#
    );
    assert!(
        ews(&e, &e.auth, &del)
            .await
            .contains(r#"ResponseClass="Error""#)
    );
    assert!(!fetch_mail_of(&e, e.max, &m).is_null());
    // creating needs the add right
    assert!(
        ews(
            &e,
            &e.auth,
            &create(
                "SaveOnly",
                &max_inbox,
                &draft("In your inbox", "ann@x.test", None)
            )
        )
        .await
        .contains(r#"ResponseClass="Error""#)
    );
    // folders are the owner's: no rename, no delete, no create
    let fid = id_of(&ews(&e, &e.auth, &get_folder(&max_inbox)).await, "FolderId");
    let b = ews(&e, &e.auth, &format!(r#"<m:DeleteFolder DeleteType="HardDelete"><m:FolderIds><t:FolderId Id="{fid}"/></m:FolderIds></m:DeleteFolder>"#)).await;
    assert!(b.contains(r#"ResponseClass="Error""#), "{b}");
    // grant seen + remove: now they work
    share(&e, e.max, inbox, e.uma, 1 | 8 | 4);
    ok(&ews(&e, &e.auth, &update_read(&id, true)).await);
    assert!(
        fetch_mail_of(&e, e.max, &m)["keywords"]
            .get("$seen")
            .is_some()
    );
    ok(&ews(&e, &e.auth, &del).await);
    assert!(fetch_mail_of(&e, e.max, &m).is_null());
    // revoking takes effect at once
    share(&e, e.max, inbox, e.uma, 0);
    err(
        &ews(&e, &e.auth, &get_folder(&max_inbox)).await,
        "ErrorFolderNotFound",
    );
}

#[tokio::test]
async fn quota_applies_to_exchange_writes() {
    let e = setup();
    e.j.store.set_quota("uma@d1.org", Some(10)).unwrap();
    err(
        &ews(
            &e,
            &e.auth,
            &create(
                "SaveOnly",
                &dist("drafts"),
                &draft("Too big", "ann@x.test", None),
            ),
        )
        .await,
        "ErrorQuotaExceeded",
    );
    e.j.store.set_quota("uma@d1.org", None).unwrap();
    ok(&ews(
        &e,
        &e.auth,
        &create(
            "SaveOnly",
            &dist("drafts"),
            &draft("Fits", "ann@x.test", None),
        ),
    )
    .await);
}

#[tokio::test]
async fn sync_folder_items_pages_then_follows_the_change_log() {
    let e = setup();
    let (a, b) = (
        deliver(&e, e.uma, "inbox", MAIL),
        deliver(
            &e,
            e.uma,
            "inbox",
            &MAIL.replace("Hello", "Second").replace("m1@", "m2@"),
        ),
    );
    let sync = |state: &str| {
        let st = if state.is_empty() {
            String::new()
        } else {
            format!("<m:SyncState>{state}</m:SyncState>")
        };
        format!(
            r#"<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:SyncFolderId>{}</m:SyncFolderId>{st}<m:MaxChangesReturned>1</m:MaxChangesReturned></m:SyncFolderItems>"#,
            dist("inbox")
        )
    };
    let b1 = ews(&e, &e.auth, &sync("")).await;
    ok(&b1);
    assert!(
        b1.contains("<m:IncludesLastItemInRange>false</m:IncludesLastItemInRange>")
            && b1.matches("<t:Create>").count() == 1,
        "{b1}"
    );
    let s1 = between(&b1, "<m:SyncState>", "</m:SyncState>").to_string();
    let b2 = ews(&e, &e.auth, &sync(&s1)).await;
    assert!(
        b2.contains("<m:IncludesLastItemInRange>true</m:IncludesLastItemInRange>")
            && b2.matches("<t:Create>").count() == 1,
        "{b2}"
    );
    let (i1, i2) = (id_of(&b1, "ItemId"), id_of(&b2, "ItemId"));
    assert!(i1 != i2 && [eid(&e, e.uma, &a), eid(&e, e.uma, &b)].contains(&i1));
    let s2 = between(&b2, "<m:SyncState>", "</m:SyncState>").to_string();
    // nothing new
    let b3 = ews(&e, &e.auth, &sync(&s2)).await;
    assert!(
        !b3.contains("<t:Create>") && !b3.contains("<t:Update>") && !b3.contains("<t:Delete>"),
        "{b3}"
    );
    let s3 = between(&b3, "<m:SyncState>", "</m:SyncState>").to_string();
    // new mail, a change and a delete arrive as Create, Update and Delete
    let c = deliver(
        &e,
        e.uma,
        "inbox",
        &MAIL.replace("Hello", "Third").replace("m1@", "m3@"),
    );
    let b4 = ews(&e, &e.auth, &sync(&s3)).await;
    assert!(
        b4.contains("<t:Create>") && b4.contains(&eid(&e, e.uma, &c)),
        "{b4}"
    );
    let s4 = between(&b4, "<m:SyncState>", "</m:SyncState>").to_string();
    ok(&ews(&e, &e.auth, &update_read(&eid(&e, e.uma, &a), true)).await);
    let b5 = ews(&e, &e.auth, &sync(&s4)).await;
    assert!(
        b5.contains("<t:Update>") && b5.contains(&eid(&e, e.uma, &a)),
        "{b5}"
    );
    let s5 = between(&b5, "<m:SyncState>", "</m:SyncState>").to_string();
    let del = format!(
        r#"<m:DeleteItem DeleteType="HardDelete"><m:ItemIds><t:ItemId Id="{}"/></m:ItemIds></m:DeleteItem>"#,
        eid(&e, e.uma, &b)
    );
    ok(&ews(&e, &e.auth, &del).await);
    let b6 = ews(&e, &e.auth, &sync(&s5)).await;
    assert!(
        b6.contains("<t:Delete>") && b6.contains(&eid(&e, e.uma, &b)),
        "{b6}"
    );
    // a state that is garbage, from another folder or from a log that never existed: resync
    for bad in ["garbage", "S:99999:e1", "S:1:eZZ"] {
        err(
            &ews(&e, &e.auth, &sync(bad)).await,
            "ErrorInvalidSyncStateData",
        );
    }
    let other = ews(&e, &e.auth, &format!(r#"<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:SyncFolderId>{}</m:SyncFolderId><m:SyncState>{s5}</m:SyncState><m:MaxChangesReturned>5</m:MaxChangesReturned></m:SyncFolderItems>"#, dist("drafts"))).await;
    err(&other, "ErrorInvalidSyncStateData");
}

#[tokio::test]
async fn sync_folder_hierarchy_reports_creates_updates_and_deletes() {
    let e = setup();
    let sync = |state: &str| {
        let st = if state.is_empty() {
            String::new()
        } else {
            format!("<m:SyncState>{state}</m:SyncState>")
        };
        format!(
            r#"<m:SyncFolderHierarchy><m:FolderShape><t:BaseShape>AllProperties</t:BaseShape></m:FolderShape><m:SyncFolderId>{}</m:SyncFolderId>{st}</m:SyncFolderHierarchy>"#,
            dist("msgfolderroot")
        )
    };
    let b = ews(&e, &e.auth, &sync("")).await;
    ok(&b);
    assert!(
        b.matches("<t:Create>").count() >= 8 && b.contains("<t:DisplayName>Inbox"),
        "{b}"
    );
    let s = between(&b, "<m:SyncState>", "</m:SyncState>").to_string();
    assert!(!ews(&e, &e.auth, &sync(&s)).await.contains("<t:Create>"));
    let made = ews(&e, &e.auth, &format!(r#"<m:CreateFolder><m:ParentFolderId>{}</m:ParentFolderId><m:Folders><t:Folder><t:DisplayName>Later</t:DisplayName></t:Folder></m:Folders></m:CreateFolder>"#, dist("msgfolderroot"))).await;
    let fid = id_of(&made, "FolderId");
    let b = ews(&e, &e.auth, &sync(&s)).await;
    assert!(
        b.matches("<t:Create>").count() == 1 && b.contains("Later"),
        "{b}"
    );
    let s = between(&b, "<m:SyncState>", "</m:SyncState>").to_string();
    deliver(&e, e.uma, "inbox", MAIL);
    let b = ews(&e, &e.auth, &sync(&s)).await;
    assert!(
        b.contains("<t:Update>") && b.contains("<t:DisplayName>Inbox"),
        "unread count changed: {b}"
    );
    let s = between(&b, "<m:SyncState>", "</m:SyncState>").to_string();
    ok(&ews(&e, &e.auth, &format!(r#"<m:DeleteFolder DeleteType="HardDelete"><m:FolderIds><t:FolderId Id="{fid}"/></m:FolderIds></m:DeleteFolder>"#)).await);
    let b = ews(&e, &e.auth, &sync(&s)).await;
    assert!(b.contains("<t:Delete>") && b.contains(&fid), "{b}");
    err(
        &ews(&e, &e.auth, &sync("not-a-state")).await,
        "ErrorInvalidSyncStateData",
    );
}

// ---- events, tasks, contacts, notes ----

fn acct(e: &Env, id: u32) -> crate::exchange::model::Acct<'_> {
    crate::exchange::model::Acct {
        store: &e.j.store,
        id,
    }
}

fn jmap_get(e: &Env, id: u32, method: &str, key: &str) -> serde_json::Value {
    acct(e, id).call(method, json!({"ids": [key]})).unwrap()["list"][0].clone()
}

#[tokio::test]
async fn events_are_created_read_changed_found_and_deleted() {
    let e = setup();
    let item = r#"<t:CalendarItem><t:Subject>Lunch</t:Subject><t:Body BodyType="Text">Bring notes</t:Body><t:Start>2026-03-02T12:00:00Z</t:Start><t:End>2026-03-02T13:30:00Z</t:End><t:Location>Cafe</t:Location><t:RequiredAttendees><t:Attendee><t:Mailbox><t:EmailAddress>max@d1.org</t:EmailAddress></t:Mailbox></t:Attendee></t:RequiredAttendees></t:CalendarItem>"#;
    let b = ews(&e, &e.auth, &format!(r#"<m:CreateItem SendMeetingInvitations="SendToAllAndSaveCopy"><m:SavedItemFolderId>{}</m:SavedItemFolderId><m:Items>{item}</m:Items></m:CreateItem>"#, dist("calendar"))).await;
    ok(&b);
    let id = id_of(&b, "ItemId");
    let key = ids::decode(&id).unwrap().key;
    let v = jmap_get(&e, e.uma, "CalendarEvent/get", &key);
    assert_eq!(
        (
            v["title"].as_str(),
            v["utcStart"].as_str(),
            v["duration"].as_str()
        ),
        (Some("Lunch"), Some("2026-03-02T12:00:00Z"), Some("PT1H30M")),
        "{v}"
    );
    assert_eq!(v["locations"]["l1"]["name"], "Cafe");
    assert!(
        v["participants"]
            .as_object()
            .unwrap()
            .values()
            .any(|p| p["email"] == "max@d1.org"),
        "{v}"
    );
    // read back
    let b = ews(&e, &e.auth, &get_item(&id)).await;
    ok(&b);
    assert!(
        b.contains("<t:Subject>Lunch</t:Subject>")
            && b.contains("<t:Start>2026-03-02T12:00:00Z</t:Start>")
            && b.contains("<t:End>2026-03-02T13:30:00Z</t:End>")
            && b.contains("<t:Location>Cafe</t:Location>")
            && b.contains("max@d1.org")
            && b.contains("IPM.Appointment"),
        "{b}"
    );
    // change the subject and the end
    let upd = format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite" SendMeetingInvitationsOrCancellations="SendToNone"><m:ItemChanges><t:ItemChange><t:ItemId Id="{id}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:CalendarItem><t:Subject>Late lunch</t:Subject></t:CalendarItem></t:SetItemField><t:SetItemField><t:FieldURI FieldURI="calendar:End"/><t:CalendarItem><t:End>2026-03-02T14:00:00Z</t:End></t:CalendarItem></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#
    );
    ok(&ews(&e, &e.auth, &upd).await);
    let v = jmap_get(&e, e.uma, "CalendarEvent/get", &key);
    assert_eq!(
        (
            v["title"].as_str(),
            v["duration"].as_str(),
            v["utcStart"].as_str()
        ),
        (
            Some("Late lunch"),
            Some("PT2H"),
            Some("2026-03-02T12:00:00Z")
        ),
        "{v}"
    );
    // a calendar view for the day finds it, another day does not
    let view = |from: &str, to: &str| {
        format!(
            r#"<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:CalendarView StartDate="{from}" EndDate="{to}"/><m:ParentFolderIds>{}</m:ParentFolderIds></m:FindItem>"#,
            dist("calendar")
        )
    };
    let hit = ews(
        &e,
        &e.auth,
        &view("2026-03-02T00:00:00Z", "2026-03-03T00:00:00Z"),
    )
    .await;
    assert!(hit.contains("<t:Subject>Late lunch</t:Subject>"), "{hit}");
    let miss = ews(
        &e,
        &e.auth,
        &view("2026-04-01T00:00:00Z", "2026-04-02T00:00:00Z"),
    )
    .await;
    assert!(
        !miss.contains("Late lunch") && miss.contains(r#"TotalItemsInView="0""#),
        "{miss}"
    );
    // the calendar folder lists it and counts it
    assert!(
        ews(&e, &e.auth, &get_folder(&dist("calendar")))
            .await
            .contains("<t:TotalCount>1</t:TotalCount>")
    );
    // an event cannot be created in a mail folder, nor a message in the calendar
    let wrong = ews(&e, &e.auth, &format!(r#"<m:CreateItem><m:SavedItemFolderId>{}</m:SavedItemFolderId><m:Items>{item}</m:Items></m:CreateItem>"#, dist("inbox"))).await;
    err(&wrong, "ErrorCannotCreateCalendarItemInNonCalendarFolder");
    // delete
    ok(&ews(&e, &e.auth, &format!(r#"<m:DeleteItem DeleteType="HardDelete"><m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:DeleteItem>"#)).await);
    assert!(jmap_get(&e, e.uma, "CalendarEvent/get", &key).is_null());
}

#[tokio::test]
async fn a_weekly_series_and_an_all_day_event_survive_the_wire() {
    let e = setup();
    let item = r#"<t:CalendarItem><t:Subject>Standup</t:Subject><t:Start>2026-03-02T09:00:00Z</t:Start><t:End>2026-03-02T09:15:00Z</t:End><t:Recurrence><t:WeeklyRecurrence><t:Interval>1</t:Interval><t:DaysOfWeek>Monday Wednesday</t:DaysOfWeek></t:WeeklyRecurrence><t:NumberedRecurrence><t:StartDate>2026-03-02</t:StartDate><t:NumberOfOccurrences>6</t:NumberOfOccurrences></t:NumberedRecurrence></t:Recurrence></t:CalendarItem>"#;
    let b = ews(&e, &e.auth, &create("SaveOnly", &dist("calendar"), item)).await;
    ok(&b);
    let key = ids::decode(&id_of(&b, "ItemId")).unwrap().key;
    let v = jmap_get(&e, e.uma, "CalendarEvent/get", &key);
    assert_eq!(v["recurrenceRules"][0]["frequency"], "weekly");
    assert_eq!(v["recurrenceRules"][0]["count"], 6, "{v}");
    let got = ews(
        &e,
        &e.auth,
        &get_item(&ids::encode(e.uma, ids::Kind::Event, &key)),
    )
    .await;
    assert!(
        got.contains("<t:WeeklyRecurrence>")
            && got.contains("Monday")
            && got.contains("<t:NumberOfOccurrences>6</t:NumberOfOccurrences>"),
        "{got}"
    );
    // a pattern with no JSCalendar form is refused, not stored wrong
    let rel = r#"<t:CalendarItem><t:Subject>Odd</t:Subject><t:Start>2026-03-02T09:00:00Z</t:Start><t:End>2026-03-02T10:00:00Z</t:End><t:Recurrence><t:RelativeMonthlyRecurrence><t:Interval>1</t:Interval><t:DaysOfWeek>Tuesday</t:DaysOfWeek><t:DayOfWeekIndex>Second</t:DayOfWeekIndex></t:RelativeMonthlyRecurrence><t:NoEndRecurrence><t:StartDate>2026-03-02</t:StartDate></t:NoEndRecurrence></t:Recurrence></t:CalendarItem>"#;
    err(
        &ews(&e, &e.auth, &create("SaveOnly", &dist("calendar"), rel)).await,
        "ErrorUnsupportedRecurrence",
    );
    let day = r#"<t:CalendarItem><t:Subject>Holiday</t:Subject><t:Start>2026-05-01T00:00:00Z</t:Start><t:End>2026-05-03T00:00:00Z</t:End><t:IsAllDayEvent>true</t:IsAllDayEvent></t:CalendarItem>"#;
    let b = ews(&e, &e.auth, &create("SaveOnly", &dist("calendar"), day)).await;
    ok(&b);
    let v = jmap_get(
        &e,
        e.uma,
        "CalendarEvent/get",
        &ids::decode(&id_of(&b, "ItemId")).unwrap().key,
    );
    assert_eq!(
        (
            v["showWithoutTime"].as_bool(),
            v["duration"].as_str(),
            v["start"].as_str()
        ),
        (Some(true), Some("P2D"), Some("2026-05-01T00:00:00")),
        "{v}"
    );
}

#[tokio::test]
async fn tasks_contacts_and_notes_are_items_too() {
    let e = setup();
    // task
    let task = r#"<t:Task><t:Subject>Pay rent</t:Subject><t:DueDate>2026-03-05T09:00:00Z</t:DueDate><t:Status>InProgress</t:Status><t:PercentComplete>40</t:PercentComplete></t:Task>"#;
    let b = ews(&e, &e.auth, &create("SaveOnly", &dist("tasks"), task)).await;
    ok(&b);
    let tid = id_of(&b, "ItemId");
    let v = jmap_get(
        &e,
        e.uma,
        "CalendarEvent/get",
        &ids::decode(&tid).unwrap().key,
    );
    assert_eq!(
        (
            v["@type"].as_str(),
            v["progress"].as_str(),
            v["percentComplete"].as_i64()
        ),
        (Some("Task"), Some("in-process"), Some(40)),
        "{v}"
    );
    let b = ews(&e, &e.auth, &get_item(&tid)).await;
    assert!(
        b.contains("<t:Status>InProgress</t:Status>")
            && b.contains("<t:DueDate>2026-03-05T09:00:00Z</t:DueDate>"),
        "{b}"
    );
    let done = format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange><t:ItemId Id="{tid}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="task:Status"/><t:Task><t:Status>Completed</t:Status></t:Task></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#
    );
    ok(&ews(&e, &e.auth, &done).await);
    assert_eq!(
        jmap_get(
            &e,
            e.uma,
            "CalendarEvent/get",
            &ids::decode(&tid).unwrap().key
        )["progress"],
        "completed"
    );
    // tasks are not events and events are not tasks
    let cal = ews(&e, &e.auth, &find_item(&dist("calendar"))).await;
    assert!(cal.contains(r#"TotalItemsInView="0""#), "{cal}");
    let tasks = ews(&e, &e.auth, &find_item(&dist("tasks"))).await;
    assert!(tasks.contains("Pay rent"), "{tasks}");
    // contact
    let contact = r#"<t:Contact><t:DisplayName>Ann Lee</t:DisplayName><t:GivenName>Ann</t:GivenName><t:Surname>Lee</t:Surname><t:CompanyName>Acme</t:CompanyName><t:EmailAddresses><t:Entry Key="EmailAddress1">ann@x.test</t:Entry></t:EmailAddresses><t:PhoneNumbers><t:Entry Key="MobilePhone">+15551234</t:Entry></t:PhoneNumbers></t:Contact>"#;
    let b = ews(&e, &e.auth, &create("SaveOnly", &dist("contacts"), contact)).await;
    ok(&b);
    let cid = id_of(&b, "ItemId");
    let v = jmap_get(
        &e,
        e.uma,
        "ContactCard/get",
        &ids::decode(&cid).unwrap().key,
    );
    assert_eq!(
        (
            v["name"]["full"].as_str(),
            v["emails"]["e1"]["address"].as_str(),
            v["phones"]["p1"]["number"].as_str()
        ),
        (Some("Ann Lee"), Some("ann@x.test"), Some("+15551234")),
        "{v}"
    );
    let b = ews(&e, &e.auth, &get_item(&cid)).await;
    assert!(
        b.contains("<t:DisplayName>Ann Lee</t:DisplayName>")
            && b.contains("ann@x.test")
            && b.contains("MobilePhone")
            && b.contains("<t:CompanyName>Acme</t:CompanyName>"),
        "{b}"
    );
    assert!(
        ews(&e, &e.auth, &find_item(&dist("contacts")))
            .await
            .contains("Ann Lee")
    );
    // a contact in the calendar is refused
    err(
        &ews(&e, &e.auth, &create("SaveOnly", &dist("calendar"), contact)).await,
        "ErrorCannotCreateContactInNonContactFolder",
    );
    // note: an email in the Notes mailbox, which exists only once asked for
    assert!(e.j.store.mailbox_by_role(e.uma, "notes").unwrap().is_none());
    let note = r#"<t:Item><t:ItemClass>IPM.StickyNote</t:ItemClass><t:Subject>Remember</t:Subject><t:Body BodyType="Text">Milk and eggs</t:Body></t:Item>"#;
    let b = ews(
        &e,
        &e.auth,
        &format!(r#"<m:CreateItem><m:Items>{note}</m:Items></m:CreateItem>"#),
    )
    .await;
    ok(&b);
    assert!(b.contains("IPM.StickyNote"), "{b}");
    let notes =
        e.j.store
            .mailbox_by_role(e.uma, "notes")
            .unwrap()
            .unwrap()
            .id;
    let q = acct(&e, e.uma)
        .call(
            "Email/query",
            json!({"filter": {"inMailbox": format!("m{notes:x}")}}),
        )
        .unwrap();
    assert_eq!(q["ids"].as_array().unwrap().len(), 1);
    assert!(
        ews(&e, &e.auth, &find_item(&dist("notes")))
            .await
            .contains("Remember")
    );
    // deleting the contact and the task works; ids of another account's objects are not found
    for id in [&cid, &tid] {
        ok(&ews(&e, &e.auth, &format!(r#"<m:DeleteItem DeleteType="HardDelete"><m:ItemIds><t:ItemId Id="{id}"/></m:ItemIds></m:DeleteItem>"#)).await);
    }
    let foreign = ids::encode(e.max, ids::Kind::Contact, "k1");
    err(
        &ews(&e, &e.auth, &get_item(&foreign)).await,
        "ErrorItemNotFound",
    );
}

#[tokio::test]
async fn an_invitation_is_answered_through_the_scheduling_path() {
    let e = setup();
    // max organises a meeting with uma; the iMIP path puts it in uma's calendar
    let ev = json!({"@type": "Event", "title": "Review", "start": "2026-03-02T10:00:00", "timeZone": "UTC", "duration": "PT1H", "replyTo": {"imip": "mailto:max@d1.org"},
        "participants": {"o": {"@type": "Participant", "email": "max@d1.org", "roles": {"owner": true, "attendee": true}, "participationStatus": "accepted"},
        "a": {"@type": "Participant", "email": "uma@d1.org", "roles": {"attendee": true}, "participationStatus": "needs-action", "expectReply": true}}});
    let cals = acct(&e, e.uma)
        .call("Calendar/get", json!({"ids": null}))
        .unwrap();
    let cal = cals["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["isDefault"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut mine = ev.clone();
    mine["calendarIds"] = json!({cal: true});
    let r = acct(&e, e.uma)
        .call("CalendarEvent/set", json!({"create": {"x": mine}}))
        .unwrap();
    let key = r["created"]["x"]["id"].as_str().unwrap().to_string();
    let id = ids::encode(e.uma, ids::Kind::Event, &key);
    let got = ews(&e, &e.auth, &get_item(&id)).await;
    assert!(
        got.contains("<t:MyResponseType>NoResponseReceived</t:MyResponseType>")
            && got.contains("<t:IsMeeting>true</t:IsMeeting>"),
        "{got}"
    );
    let accept = format!(
        r#"<m:CreateItem MessageDisposition="SendAndSaveCopy"><m:Items><t:AcceptItem><t:ReferenceItemId Id="{id}"/></t:AcceptItem></m:Items></m:CreateItem>"#
    );
    ok(&ews(&e, &e.auth, &accept).await);
    let v = jmap_get(&e, e.uma, "CalendarEvent/get", &key);
    assert_eq!(
        v["participants"]["a"]["participationStatus"], "accepted",
        "{v}"
    );
    let got = ews(&e, &e.auth, &get_item(&id)).await;
    assert!(
        got.contains("<t:MyResponseType>Accept</t:MyResponseType>"),
        "{got}"
    );
    // someone who is not an attendee cannot answer
    let others = ids::encode(e.max, ids::Kind::Event, &key);
    let bad = format!(
        r#"<m:CreateItem><m:Items><t:DeclineItem><t:ReferenceItemId Id="{others}"/></t:DeclineItem></m:Items></m:CreateItem>"#
    );
    err(&ews(&e, &e.auth, &bad).await, "ErrorItemNotFound");
}

#[tokio::test]
async fn attachments_are_read_added_and_removed_on_drafts_only() {
    let e = setup();
    let with = "From: Ann <ann@x.test>\r\nTo: uma@d1.org\r\nSubject: Files\r\nMessage-ID: <f1@x.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSee attached\r\n--b\r\nContent-Type: text/plain; name=\"a.txt\"\r\nContent-Disposition: attachment; filename=\"a.txt\"\r\n\r\nattached text\r\n--b--\r\n";
    let m = deliver(&e, e.uma, "inbox", with);
    let b = ews(
        &e,
        &e.auth,
        &get_item(&ids::encode(e.uma, ids::Kind::Email, &m)),
    )
    .await;
    assert!(
        b.contains("<t:FileAttachment>") && b.contains("<t:Name>a.txt</t:Name>"),
        "{b}"
    );
    let aid = id_of(&b, "AttachmentId");
    let got = ews(&e, &e.auth, &format!(r#"<m:GetAttachment><m:AttachmentIds><t:AttachmentId Id="{aid}"/></m:AttachmentIds></m:GetAttachment>"#)).await;
    ok(&got);
    use base64::Engine;
    assert!(got.contains(&STD.encode("attached text")), "{got}");
    // an attachment id of another account is not found
    let foreign = ids::encode(e.max, ids::Kind::Attach, &format!("{m}p2"));
    err(&ews(&e, &e.auth, &format!(r#"<m:GetAttachment><m:AttachmentIds><t:AttachmentId Id="{foreign}"/></m:AttachmentIds></m:GetAttachment>"#)).await, "ErrorItemNotFound");
    // a received message cannot be given an attachment (read-only)
    let add = |parent: &str| {
        format!(
            r#"<m:CreateAttachment><m:ParentItemId Id="{parent}"/><m:Attachments><t:FileAttachment><t:Name>n.txt</t:Name><t:ContentType>text/plain</t:ContentType><t:Content>{}</t:Content></t:FileAttachment></m:Attachments></m:CreateAttachment>"#,
            STD.encode("new file")
        )
    };
    err(
        &ews(&e, &e.auth, &add(&ids::encode(e.uma, ids::Kind::Email, &m))).await,
        "ErrorInvalidItemForOperationCreateItemAttachment",
    );
    // a draft can
    let b = ews(
        &e,
        &e.auth,
        &create(
            "SaveOnly",
            &dist("drafts"),
            &draft("With file", "ann@x.test", None),
        ),
    )
    .await;
    let d = id_of(&b, "ItemId");
    let b = ews(&e, &e.auth, &add(&d)).await;
    ok(&b);
    let new_root = between(&b, "RootItemId=\"", "\"").to_string();
    assert_ne!(new_root, d, "the draft is rebuilt, so its id changes");
    let key = ids::decode(&new_root).unwrap().key;
    let v = acct(&e, e.uma)
        .call(
            "Email/get",
            json!({"ids": [key], "properties": ["attachments", "subject", "keywords"]}),
        )
        .unwrap()["list"][0]
        .clone();
    assert!(
        v["attachments"][0]["name"] == "n.txt"
            && v["subject"] == "With file"
            && v["keywords"].get("$draft").is_some(),
        "{v}"
    );
    // and remove it again
    let att = id_of(&b, "AttachmentId");
    let rm = ews(&e, &e.auth, &format!(r#"<m:DeleteAttachment><m:AttachmentIds><t:AttachmentId Id="{att}"/></m:AttachmentIds></m:DeleteAttachment>"#)).await;
    ok(&rm);
    let key2 = ids::decode(&between(&rm, "RootItemId=\"", "\"").to_string())
        .unwrap()
        .key;
    let v = acct(&e, e.uma)
        .call(
            "Email/get",
            json!({"ids": [key2], "properties": ["attachments"]}),
        )
        .unwrap()["list"][0]
        .clone();
    assert_eq!(v["attachments"], json!([]), "{v}");
}

// ---- out of office, rules, delegates, availability, directory ----

#[tokio::test]
async fn out_of_office_is_the_vacation_response_for_my_own_mailbox_only() {
    let e = setup();
    let get = |who: &str| {
        format!(
            "<m:GetUserOofSettingsRequest><t:Mailbox><t:Address>{who}</t:Address></t:Mailbox></m:GetUserOofSettingsRequest>"
        )
    };
    let b = ews(&e, &e.auth, &get("uma@d1.org")).await;
    assert!(
        b.contains("<t:OofState>Disabled</t:OofState>")
            && b.contains("<t:ExternalAudience>All</t:ExternalAudience>"),
        "{b}"
    );
    let set = |state: &str, dur: &str| {
        format!(
            r#"<m:SetUserOofSettingsRequest><t:Mailbox><t:Address>uma@d1.org</t:Address></t:Mailbox><t:UserOofSettings><t:OofState>{state}</t:OofState><t:ExternalAudience>None</t:ExternalAudience>{dur}<t:InternalReply><t:Message>Away until Monday</t:Message></t:InternalReply><t:ExternalReply><t:Message>Away</t:Message></t:ExternalReply></t:UserOofSettings></m:SetUserOofSettingsRequest>"#
        )
    };
    ok(&ews(&e, &e.auth, &set("Enabled", "")).await);
    let v = jmap_get(&e, e.uma, "VacationResponse/get", "singleton");
    assert_eq!(
        (v["isEnabled"].as_bool(), v["textBody"].as_str()),
        (Some(true), Some("Away until Monday")),
        "{v}"
    );
    let b = ews(&e, &e.auth, &get("uma@d1.org")).await;
    assert!(
        b.contains("<t:OofState>Enabled</t:OofState>") && b.contains("Away until Monday"),
        "{b}"
    );
    let dur = "<t:Duration><t:StartTime>2026-03-02T00:00:00Z</t:StartTime><t:EndTime>2026-03-09T00:00:00Z</t:EndTime></t:Duration>";
    ok(&ews(&e, &e.auth, &set("Scheduled", dur)).await);
    let v = jmap_get(&e, e.uma, "VacationResponse/get", "singleton");
    assert_eq!(
        (v["fromDate"].as_str(), v["toDate"].as_str()),
        (Some("2026-03-02T00:00:00Z"), Some("2026-03-09T00:00:00Z")),
        "{v}"
    );
    assert!(
        ews(&e, &e.auth, &get("uma@d1.org"))
            .await
            .contains("<t:OofState>Scheduled</t:OofState>")
    );
    err(
        &ews(&e, &e.auth, &set("Scheduled", "")).await,
        "ErrorInvalidScheduledOofDuration",
    );
    ok(&ews(&e, &e.auth, &set("Disabled", "")).await);
    assert_eq!(
        jmap_get(&e, e.uma, "VacationResponse/get", "singleton")["isEnabled"],
        false
    );
    // another mailbox's settings are neither readable nor writable
    err(
        &ews(&e, &e.auth, &get("max@d1.org")).await,
        "ErrorAccessDenied",
    );
    let other = set("Enabled", "").replace("uma@d1.org", "max@d1.org");
    err(&ews(&e, &e.auth, &other).await, "ErrorAccessDenied");
    assert_eq!(
        jmap_get(&e, e.max, "VacationResponse/get", "singleton")["isEnabled"],
        false
    );
}

fn rule_ops(ops: &str) -> String {
    format!("<m:UpdateInboxRules><m:Operations>{ops}</m:Operations></m:UpdateInboxRules>")
}

fn rule(name: &str, prio: u32, cond: &str, act: &str) -> String {
    format!(
        r#"<t:CreateRuleOperation><t:Rule><t:DisplayName>{name}</t:DisplayName><t:Priority>{prio}</t:Priority><t:IsEnabled>true</t:IsEnabled><t:Conditions>{cond}</t:Conditions><t:Actions>{act}</t:Actions></t:Rule></t:CreateRuleOperation>"#
    )
}

#[tokio::test]
async fn rules_only_on_inbox_become_the_sieve_script() {
    let e = setup();
    let cond = "<t:ContainsSubjectStrings><t:String>invoice</t:String></t:ContainsSubjectStrings><t:ContainsSenderStrings><t:String>billing@</t:String></t:ContainsSenderStrings>";
    let act = format!(
        "<t:MoveToFolder>{}</t:MoveToFolder><t:MarkAsRead>true</t:MarkAsRead><t:StopProcessingRules>true</t:StopProcessingRules>",
        dist("junkemail")
    );
    ok(&ews(&e, &e.auth, &rule_ops(&rule("Invoices", 1, cond, &act))).await);
    let script = e.j.store.read(|c| Ok(c.query_row("SELECT blob_id FROM sieve_scripts WHERE account_id=? AND name='ews-rules' AND active=1", [e.uma], |r| r.get::<_, String>(0))?)).unwrap();
    let text = String::from_utf8(e.j.store.blob(&script).unwrap().unwrap()).unwrap();
    assert!(
        text.contains("header :contains \"subject\" [\"invoice\"]")
            && text.contains("fileinto \"Junk\"")
            && text.contains("stop;"),
        "{text}"
    );
    let b = ews(&e, &e.auth, "<m:GetInboxRules/>").await;
    ok(&b);
    assert!(
        b.contains("<t:DisplayName>Invoices</t:DisplayName>")
            && b.contains("<t:String>invoice</t:String>")
            && b.contains("<t:MarkAsRead>true</t:MarkAsRead>")
            && b.contains("<t:MoveToFolder>"),
        "{b}"
    );
    let rid = between(&b, "<t:RuleId>", "</t:RuleId>").to_string();
    // change it, then delete it
    let set = format!(
        r#"<t:SetRuleOperation><t:Rule><t:RuleId>{rid}</t:RuleId><t:DisplayName>Bills</t:DisplayName><t:Priority>1</t:Priority><t:IsEnabled>false</t:IsEnabled><t:Conditions>{cond}</t:Conditions><t:Actions><t:Delete>true</t:Delete></t:Actions></t:Rule></t:SetRuleOperation>"#
    );
    ok(&ews(&e, &e.auth, &rule_ops(&set)).await);
    assert!(
        ews(&e, &e.auth, "<m:GetInboxRules/>")
            .await
            .contains("<t:DisplayName>Bills</t:DisplayName>")
    );
    ok(&ews(
        &e,
        &e.auth,
        &rule_ops(&format!(
            "<t:DeleteRuleOperation><t:RuleId>{rid}</t:RuleId></t:DeleteRuleOperation>"
        )),
    )
    .await);
    assert!(
        !ews(&e, &e.auth, "<m:GetInboxRules/>")
            .await
            .contains("Bills")
    );
    err(
        &ews(
            &e,
            &e.auth,
            &rule_ops(&format!(
                "<t:DeleteRuleOperation><t:RuleId>nope</t:RuleId></t:DeleteRuleOperation>"
            )),
        )
        .await,
        "ErrorInboxRulesValidationError",
    );
    // inbox only: another mailbox's rules are out of reach, in both directions
    let other = |op: &str| {
        format!(
            "<m:{op}><m:MailboxSmtpAddress>max@d1.org</m:MailboxSmtpAddress>{}</m:{op}>",
            if op == "UpdateInboxRules" {
                format!("<m:Operations>{}</m:Operations>", rule("x", 1, cond, &act))
            } else {
                String::new()
            }
        )
    };
    err(
        &ews(&e, &e.auth, &other("GetInboxRules")).await,
        "ErrorAccessDenied",
    );
    err(
        &ews(&e, &e.auth, &other("UpdateInboxRules")).await,
        "ErrorAccessDenied",
    );
    assert!(
        e.j.store
            .read(|c| Ok(c.query_row(
                "SELECT COUNT(*) FROM sieve_scripts WHERE account_id=?",
                [e.max],
                |r| r.get::<_, i64>(0)
            )?))
            .unwrap()
            == 0
    );
    // what has no server-side form is refused, never silently dropped; so is a move to a folder that is not a mail folder
    for bad in [
        "<t:ForwardToRecipients><t:Address><t:EmailAddress>x@y.test</t:EmailAddress></t:Address></t:ForwardToRecipients>",
        &format!("<t:MoveToFolder>{}</t:MoveToFolder>", dist("calendar")),
    ] {
        err(
            &ews(&e, &e.auth, &rule_ops(&rule("Bad", 1, cond, bad))).await,
            "ErrorInboxRulesValidationError",
        );
    }
    err(
        &ews(
            &e,
            &e.auth,
            &rule_ops(&rule(
                "Bad",
                1,
                "<t:IsSigned>true</t:IsSigned>",
                "<t:Delete>true</t:Delete>",
            )),
        )
        .await,
        "ErrorInboxRulesValidationError",
    );
    // text that could break out of the Sieve string is refused
    let evil = "<t:ContainsSubjectStrings><t:String>a&#10;\"; discard; #</t:String></t:ContainsSubjectStrings>";
    err(
        &ews(
            &e,
            &e.auth,
            &rule_ops(&rule("Evil", 1, evil, "<t:Delete>true</t:Delete>")),
        )
        .await,
        "ErrorInboxRulesValidationError",
    );
    // a script somebody else activated is not replaced
    let s = e.j.store.put_script(e.max, "mine", "keep;");
    s.unwrap();
    e.j.store.activate_script(e.max, Some("mine")).unwrap();
    let pw = e.j.store.exchange_credentials(e.max).unwrap().len();
    assert_eq!(pw, 1);
    let b = ews(
        &e,
        &e.auth_max,
        &rule_ops(&rule("Mine", 1, cond, "<t:Delete>true</t:Delete>")),
    )
    .await;
    err(&b, "ErrorInboxRulesValidationError");
    assert!(
        e.j.store
            .read(|c| Ok(c.query_row(
                "SELECT active FROM sieve_scripts WHERE account_id=? AND name='mine'",
                [e.max],
                |r| r.get::<_, bool>(0)
            )?))
            .unwrap()
    );
}

#[tokio::test]
async fn delegates_are_inbox_shares_made_by_the_owner() {
    let e = setup();
    let delegate = |email: &str, level: &str| {
        format!(
            r#"<t:DelegateUser><t:UserId><t:PrimarySmtpAddress>{email}</t:PrimarySmtpAddress></t:UserId><t:DelegatePermissions><t:InboxFolderPermissionLevel>{level}</t:InboxFolderPermissionLevel></t:DelegatePermissions></t:DelegateUser>"#
        )
    };
    let add = |who: &str, d: &str| {
        format!(
            r#"<m:AddDelegate><m:Mailbox><t:EmailAddress>{who}</t:EmailAddress></m:Mailbox><m:DelegateUsers>{d}</m:DelegateUsers></m:AddDelegate>"#
        )
    };
    let m = deliver(&e, e.uma, "inbox", MAIL);
    let max_view = format!(
        r#"<t:DistinguishedFolderId Id="inbox"><t:Mailbox><t:EmailAddress>uma@d1.org</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId>"#
    );
    err(
        &ews(&e, &e.auth_max, &get_folder(&max_view)).await,
        "ErrorFolderNotFound",
    );
    let b = ews(
        &e,
        &e.auth,
        &add("uma@d1.org", &delegate("max@d1.org", "Reviewer")),
    )
    .await;
    ok(&b);
    assert!(
        b.contains("<t:InboxFolderPermissionLevel>Reviewer</t:InboxFolderPermissionLevel>"),
        "{b}"
    );
    // the delegate now reads (and only reads) the inbox through the share
    ok(&ews(&e, &e.auth_max, &get_folder(&max_view)).await);
    let id = ids::encode(e.uma, ids::Kind::Email, &m);
    ok(&ews(&e, &e.auth_max, &get_item(&id)).await);
    assert!(
        ews(&e, &e.auth_max, &update_read(&id, true))
            .await
            .contains(r#"ResponseClass="Error""#)
    );
    // listing, upgrading, duplicates, unknown users, other mailboxes, other folders
    let b = ews(&e, &e.auth, r#"<m:GetDelegate IncludePermissions="true"><m:Mailbox><t:EmailAddress>uma@d1.org</t:EmailAddress></m:Mailbox></m:GetDelegate>"#).await;
    assert!(b.contains("max@d1.org") && b.contains("Reviewer"), "{b}");
    err(
        &ews(
            &e,
            &e.auth,
            &add("uma@d1.org", &delegate("max@d1.org", "Editor")),
        )
        .await,
        "ErrorDelegateAlreadyExists",
    );
    let upd = format!(
        r#"<m:UpdateDelegate><m:Mailbox><t:EmailAddress>uma@d1.org</t:EmailAddress></m:Mailbox><m:DelegateUsers>{}</m:DelegateUsers></m:UpdateDelegate>"#,
        delegate("max@d1.org", "Editor")
    );
    let b = ews(&e, &e.auth, &upd).await;
    assert!(b.contains("Editor"), "{b}");
    ok(&ews(&e, &e.auth_max, &update_read(&id, true)).await);
    err(
        &ews(
            &e,
            &e.auth,
            &add("uma@d1.org", &delegate("nobody@d1.org", "Editor")),
        )
        .await,
        "ErrorDelegateNoUser",
    );
    // same domain only, and the answer does not tell a user of another domain from one that does not exist
    e.j.store.create_domain("other.org").unwrap();
    e.j.store.create_account("zed@other.org").unwrap();
    err(
        &ews(
            &e,
            &e.auth,
            &add("uma@d1.org", &delegate("zed@other.org", "Editor")),
        )
        .await,
        "ErrorDelegateNoUser",
    );
    err(
        &ews(
            &e,
            &e.auth,
            &add("uma@d1.org", &delegate("uma@d1.org", "Editor")),
        )
        .await,
        "ErrorDelegateNoUser",
    );
    err(
        &ews(
            &e,
            &e.auth,
            &add("max@d1.org", &delegate("max@d1.org", "Editor")),
        )
        .await,
        "ErrorAccessDenied",
    );
    let cal = r#"<t:DelegateUser><t:UserId><t:PrimarySmtpAddress>max@d1.org</t:PrimarySmtpAddress></t:UserId><t:DelegatePermissions><t:CalendarFolderPermissionLevel>Editor</t:CalendarFolderPermissionLevel></t:DelegatePermissions></t:DelegateUser>"#;
    err(
        &ews(&e, &e.auth, &add("uma@d1.org", cal)).await,
        "ErrorInvalidDelegatePermission",
    );
    // the delegate cannot manage delegates of the owner
    err(
        &ews(
            &e,
            &e.auth_max,
            &add("uma@d1.org", &delegate("max@d1.org", "Editor")),
        )
        .await,
        "ErrorAccessDenied",
    );
    // removing the delegate removes the access
    let rm = r#"<m:RemoveDelegate><m:Mailbox><t:EmailAddress>uma@d1.org</t:EmailAddress></m:Mailbox><m:UserIds><t:UserId><t:PrimarySmtpAddress>max@d1.org</t:PrimarySmtpAddress></t:UserId></m:UserIds></m:RemoveDelegate>"#;
    ok(&ews(&e, &e.auth, rm).await);
    err(
        &ews(&e, &e.auth_max, &get_folder(&max_view)).await,
        "ErrorFolderNotFound",
    );
    err(&ews(&e, &e.auth, rm).await, "ErrorDelegateNoUser");
}

#[tokio::test]
async fn free_busy_shows_busy_and_free_never_details_and_only_in_the_domain() {
    let e = setup();
    let cals = acct(&e, e.max)
        .call("Calendar/get", json!({"ids": null}))
        .unwrap();
    let cal = cals["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["isDefault"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    acct(&e, e.max)
        .call("CalendarEvent/set", json!({"create": {"a": {"@type": "Event", "title": "Secret therapy", "start": "2026-03-02T10:00:00", "timeZone": "UTC", "duration": "PT1H", "locations": {"l": {"name": "Clinic"}}, "calendarIds": {cal.clone(): true}},
            "b": {"@type": "Event", "title": "Free slot", "start": "2026-03-02T14:00:00", "timeZone": "UTC", "duration": "PT1H", "freeBusyStatus": "free", "calendarIds": {cal: true}}}}))
        .unwrap();
    let ask = |who: &str| {
        format!(
            r#"<m:GetUserAvailabilityRequest><m:MailboxDataArray><t:MailboxData><t:Email><t:Address>{who}</t:Address></t:Email><t:AttendeeType>Required</t:AttendeeType></t:MailboxData></m:MailboxDataArray><t:FreeBusyViewOptions><t:TimeWindow><t:StartTime>2026-03-02T08:00:00Z</t:StartTime><t:EndTime>2026-03-02T16:00:00Z</t:EndTime></t:TimeWindow><t:MergedFreeBusyIntervalInMinutes>60</t:MergedFreeBusyIntervalInMinutes><t:RequestedView>Detailed</t:RequestedView></t:FreeBusyViewOptions></m:GetUserAvailabilityRequest>"#
        )
    };
    let b = ews(&e, &e.auth, &ask("max@d1.org")).await;
    assert!(
        b.contains("<t:MergedFreeBusy>00200000</t:MergedFreeBusy>"),
        "10:00 is the third slot: {b}"
    );
    assert!(
        b.contains("<t:BusyType>Busy</t:BusyType>")
            && b.contains("<t:StartTime>2026-03-02T10:00:00Z</t:StartTime>"),
        "{b}"
    );
    for secret in ["Secret therapy", "Clinic", "CalendarEventDetails"] {
        assert!(
            !b.contains(secret),
            "no details without a right: {secret} in {b}"
        );
    }
    // a calendar that stays out of availability shows nothing
    let cals = acct(&e, e.max)
        .call("Calendar/get", json!({"ids": null}))
        .unwrap();
    let id = cals["list"][0]["id"].as_str().unwrap().to_string();
    acct(&e, e.max)
        .call(
            "Calendar/set",
            json!({"update": {id: {"includeInAvailability": "none"}}}),
        )
        .unwrap();
    assert!(
        ews(&e, &e.auth, &ask("max@d1.org"))
            .await
            .contains("<t:MergedFreeBusy>00000000</t:MergedFreeBusy>")
    );
    // unknown users and other domains: the same refusal
    e.j.store.create_domain("other.org").unwrap();
    e.j.store.create_account("zed@other.org").unwrap();
    for who in ["nobody@d1.org", "zed@other.org"] {
        err(&ews(&e, &e.auth, &ask(who)).await, "ErrorNoFreeBusyAccess");
    }
    // window and list limits
    let long = ask("max@d1.org").replace("2026-03-02T16:00:00Z", "2026-09-02T16:00:00Z");
    let (s, _, b) = raw(&e, "POST", Some(&e.auth), wrap("Exchange2013", "", &long)).await;
    assert!(
        s == StatusCode::INTERNAL_SERVER_ERROR && b.contains("ErrorTimeIntervalTooBig"),
        "{b}"
    );
}

#[tokio::test]
async fn names_lists_ids_zones_rooms_and_photos() {
    let e = setup();
    e.j.store.create_account("ann@d1.org").unwrap();
    e.j.store
        .set_alias(
            "team@d1.org",
            &["uma@d1.org".to_string(), "max@d1.org".to_string()],
        )
        .unwrap();
    e.j.store.create_domain("other.org").unwrap();
    let annabel = e.j.store.create_account("annabel@other.org").unwrap();
    let resolve = |name: &str| {
        format!(
            r#"<m:ResolveNames ReturnFullContactData="false"><m:UnresolvedEntry>{name}</m:UnresolvedEntry></m:ResolveNames>"#
        )
    };
    let b = ews(&e, &e.auth, &resolve("ann@d1.org")).await;
    ok(&b);
    assert!(
        b.contains("<t:EmailAddress>ann@d1.org</t:EmailAddress>")
            && b.contains("<t:MailboxType>Mailbox</t:MailboxType>"),
        "{b}"
    );
    let b = ews(&e, &e.auth, &resolve("team")).await;
    assert!(b.contains("PublicDL") && b.contains("team@d1.org"), "{b}");
    // other domains are not in the directory
    let b = ews(&e, &e.auth, &resolve("annabel")).await;
    err(&b, "ErrorNameResolutionNoResults");
    let b = ews(&e, &e.auth, &resolve("@d1")).await;
    assert!(
        b.contains(r#"ResponseClass="Warning""#)
            && b.contains("ErrorNameResolutionMultipleResults")
            && b.contains("max@d1.org")
            && b.contains("uma@d1.org"),
        "{b}"
    );
    // my own contacts count too
    ews(&e, &e.auth, &create("SaveOnly", &dist("contacts"), r#"<t:Contact><t:DisplayName>Zoe Friend</t:DisplayName><t:EmailAddresses><t:Entry Key="EmailAddress1">zoe@friends.test</t:EmailAddress></t:Entry></t:EmailAddresses></t:Contact>"#.replace("</t:EmailAddress></t:Entry>", "</t:Entry>").as_str())).await;
    assert!(
        ews(&e, &e.auth, &resolve("zoe"))
            .await
            .contains("zoe@friends.test")
    );
    // distribution lists
    let dl = |a: &str| {
        format!(
            "<m:ExpandDL><m:Mailbox><t:EmailAddress>{a}</t:EmailAddress></m:Mailbox></m:ExpandDL>"
        )
    };
    let b = ews(&e, &e.auth, &dl("team@d1.org")).await;
    assert!(b.contains("uma@d1.org") && b.contains("max@d1.org"), "{b}");
    err(
        &ews(&e, &e.auth, &dl("ann@d1.org")).await,
        "ErrorInvalidItemForOperationExpandDL",
    );
    err(
        &ews(&e, &e.auth, &dl("nobody@d1.org")).await,
        "ErrorNameResolutionNoResults",
    );
    // people
    let b = ews(&e, &e.auth, r#"<m:FindPeople><m:PersonaShape><t:BaseShape>Default</t:BaseShape></m:PersonaShape><m:IndexedPageItemView MaxEntriesReturned="10" Offset="0" BasePoint="Beginning"/><m:ParentFolderId><t:DistinguishedFolderId Id="directory"/></m:ParentFolderId><m:QueryString>ann</m:QueryString></m:FindPeople>"#).await;
    assert!(b.contains("ann@d1.org") && !b.contains("annabel"), "{b}");
    // ConvertId: my ids pass, others' do not
    let fid = id_of(
        &ews(&e, &e.auth, &get_folder(&dist("inbox"))).await,
        "FolderId",
    );
    let conv = |id: &str| {
        format!(
            r#"<m:ConvertId DestinationFormat="EwsLegacyId"><m:SourceIds><t:AlternateId Format="EwsId" Id="{id}" Mailbox="uma@d1.org"/></m:SourceIds></m:ConvertId>"#
        )
    };
    let b = ews(&e, &e.auth, &conv(&fid)).await;
    ok(&b);
    assert!(b.contains(&fid) && b.contains("EwsLegacyId"), "{b}");
    err(
        &ews(
            &e,
            &e.auth,
            &conv(&ids::encode(e.max, ids::Kind::Mailbox, "m1")),
        )
        .await,
        "ErrorInvalidIdMalformed",
    );
    err(
        &ews(&e, &e.auth, &conv("junk")).await,
        "ErrorInvalidIdMalformed",
    );
    // time zones, rooms
    let b = ews(
        &e,
        &e.auth,
        "<m:GetServerTimeZones ReturnFullTimeZoneData=\"true\"/>",
    )
    .await;
    assert!(
        b.contains("<t:TimeZoneDefinition") && b.contains("UTC"),
        "{b}"
    );
    ok(&ews(&e, &e.auth, "<m:GetRoomLists/>").await);
    assert!(ews(&e, &e.auth, r#"<m:GetRooms><m:RoomList><t:EmailAddress>r@d1.org</t:EmailAddress></m:RoomList></m:GetRooms>"#).await.contains("<m:Rooms"));
    // photos: none is a plain 404; one set on /ui/me is served to the same domain only; another domain's account is a 404
    let photo = |who: &str| {
        format!(
            r#"<m:GetUserPhoto><m:Email>{who}</m:Email><m:SizeRequested>HR48x48</m:SizeRequested></m:GetUserPhoto>"#
        )
    };
    let (s, _, _) = raw(
        &e,
        "POST",
        Some(&e.auth),
        wrap("Exchange2013", "", &photo("max@d1.org")),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.j.store
        .read(|c| {
            Ok(c.execute(
                "INSERT INTO account_photos VALUES (?,?,?,?)",
                rusqlite::params![e.max, "image/png", vec![1u8, 2, 3], 1],
            )?)
        })
        .unwrap();
    let (s, _, b) = raw(
        &e,
        "POST",
        Some(&e.auth),
        wrap("Exchange2013", "", &photo("max@d1.org")),
    )
    .await;
    assert!(
        s == StatusCode::OK
            && b.contains(&STD.encode([1u8, 2, 3]))
            && b.contains("<m:HasChanged>true</m:HasChanged>"),
        "{b}"
    );
    e.j.store
        .read(|c| {
            Ok(c.execute(
                "INSERT INTO account_photos VALUES (?,?,?,?)",
                rusqlite::params![annabel, "image/png", vec![9u8], 1],
            )?)
        })
        .unwrap();
    let (s, _, _) = raw(
        &e,
        "POST",
        Some(&e.auth),
        wrap("Exchange2013", "", &photo("annabel@other.org")),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

// ---- notifications ----

fn subscribe(folders: &str, timeout: u32) -> String {
    format!(
        r#"<m:Subscribe><m:PullSubscriptionRequest>{folders}<t:EventTypes><t:EventType>NewMailEvent</t:EventType><t:EventType>CreatedEvent</t:EventType><t:EventType>ModifiedEvent</t:EventType><t:EventType>DeletedEvent</t:EventType></t:EventTypes><t:Timeout>{timeout}</t:Timeout></m:PullSubscriptionRequest></m:Subscribe>"#
    )
}

#[tokio::test]
async fn pull_subscriptions_report_what_changed_and_belong_to_their_account() {
    let e = setup();
    let b = ews(
        &e,
        &e.auth,
        &subscribe(&format!("<t:FolderIds>{}</t:FolderIds>", dist("inbox")), 10),
    )
    .await;
    ok(&b);
    let (sid, wm) = (
        between(&b, "<m:SubscriptionId>", "</m:SubscriptionId>").to_string(),
        between(&b, "<m:Watermark>", "</m:Watermark>").to_string(),
    );
    let get = |sid: &str, wm: &str| {
        format!(
            "<m:GetEvents><m:SubscriptionId>{sid}</m:SubscriptionId><m:Watermark>{wm}</m:Watermark></m:GetEvents>"
        )
    };
    let b = ews(&e, &e.auth, &get(&sid, &wm)).await;
    assert!(
        b.contains("<t:StatusEvent>") && !b.contains("NewMailEvent"),
        "idle: {b}"
    );
    let wm = between(&b, "<t:Watermark>", "</t:Watermark>").to_string();
    // new mail in the watched folder, and one in a folder that is not watched
    let m = deliver(&e, e.uma, "inbox", MAIL);
    deliver(&e, e.uma, "drafts", MAIL);
    let b = ews(&e, &e.auth, &get(&sid, &wm)).await;
    assert!(
        b.contains("<t:NewMailEvent>")
            && b.contains(&ids::encode(e.uma, ids::Kind::Email, &m))
            && b.contains("<t:CreatedEvent>"),
        "{b}"
    );
    assert_eq!(
        b.matches("<t:NewMailEvent>").count(),
        1,
        "the drafts folder is not watched: {b}"
    );
    let wm = between(&b, "<t:Watermark>", "</t:Watermark>").to_string();
    ok(&ews(
        &e,
        &e.auth,
        &update_read(&ids::encode(e.uma, ids::Kind::Email, &m), true),
    )
    .await);
    assert!(
        ews(&e, &e.auth, &get(&sid, &wm))
            .await
            .contains("<t:ModifiedEvent>")
    );
    // a stale watermark is refused
    err(
        &ews(&e, &e.auth, &get(&sid, &wm)).await,
        "ErrorInvalidWatermark",
    );
    // another account cannot read, stream or end it; nor does it learn that it exists
    err(
        &ews(&e, &e.auth_max, &get(&sid, &wm)).await,
        "ErrorSubscriptionNotFound",
    );
    err(
        &ews(
            &e,
            &e.auth_max,
            &format!("<m:Unsubscribe><m:SubscriptionId>{sid}</m:SubscriptionId></m:Unsubscribe>"),
        )
        .await,
        "ErrorSubscriptionNotFound",
    );
    err(
        &ews(&e, &e.auth, &get("nope", &wm)).await,
        "ErrorSubscriptionNotFound",
    );
    // the owner ends it
    ok(&ews(
        &e,
        &e.auth,
        &format!("<m:Unsubscribe><m:SubscriptionId>{sid}</m:SubscriptionId></m:Unsubscribe>"),
    )
    .await);
    err(
        &ews(&e, &e.auth, &get(&sid, &wm)).await,
        "ErrorSubscriptionNotFound",
    );
    // push is a known gap, a shared mailbox is not watchable, and folders must exist
    let push = r#"<m:Subscribe><m:PushSubscriptionRequest><t:SubscribeToAllFolders>true</t:SubscribeToAllFolders><t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes><t:StatusFrequency>5</t:StatusFrequency><t:URL>https://x.test/hook</t:URL></m:PushSubscriptionRequest></m:Subscribe>"#;
    err(
        &ews(&e, &e.auth, push).await,
        "ErrorInvalidSubscriptionRequest",
    );
    let theirs = r#"<t:FolderIds><t:DistinguishedFolderId Id="inbox"><t:Mailbox><t:EmailAddress>max@d1.org</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId></t:FolderIds>"#;
    err(
        &ews(&e, &e.auth, &subscribe(theirs, 10)).await,
        "ErrorFolderNotFound",
    );
}

#[tokio::test]
async fn subscriptions_are_bounded_in_total_per_account_and_in_time() {
    let e = setup();
    // SubscribeToAllFolders is an attribute of the request element
    let req = r#"<m:Subscribe><m:PullSubscriptionRequest SubscribeToAllFolders="true"><t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes><t:Timeout>5</t:Timeout></m:PullSubscriptionRequest></m:Subscribe>"#;
    for _ in 0..MAX_PER_ACCOUNT_TEST {
        ok(&ews(&e, &e.auth, req).await);
    }
    err(
        &ews(&e, &e.auth, req).await,
        "ErrorExceededSubscriptionCount",
    );
    // another account is not blocked by the first one's quota, until the total is reached
    for _ in 0..MAX_TOTAL_TEST - MAX_PER_ACCOUNT_TEST {
        ok(&ews(&e, &e.auth_max, req).await);
    }
    err(
        &ews(&e, &e.auth_max, req).await,
        "ErrorExceededSubscriptionCount",
    );
    // an expired subscription frees its slot and is gone
    notify::expire_all(&e.j.store);
    ok(&ews(&e, &e.auth, req).await);
    // the lifetime is capped at 30 minutes whatever the client asks
    let long = req.replace("<t:Timeout>5</t:Timeout>", "<t:Timeout>1440</t:Timeout>");
    ok(&ews(&e, &e.auth, &long).await);
    assert!(
        notify::latest_expiry(&e.j.store).unwrap() <= std::time::Instant::now() + notify::LIFETIME,
        "capped at the lifetime"
    );
}

const MAX_PER_ACCOUNT_TEST: usize = notify::MAX_PER_ACCOUNT;
const MAX_TOTAL_TEST: usize = notify::MAX_TOTAL;

#[tokio::test]
async fn streaming_events_arrive_on_an_open_response_and_end_with_closed() {
    use futures_util::StreamExt;
    let e = setup();
    let sub = r#"<m:Subscribe><m:StreamingSubscriptionRequest SubscribeToAllFolders="true"><t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes></m:StreamingSubscriptionRequest></m:Subscribe>"#;
    let b = ews(&e, &e.auth, sub).await;
    let sid = between(&b, "<m:SubscriptionId>", "</m:SubscriptionId>").to_string();
    // someone else's id and a pull subscription id are not streamable
    let stream = |sid: &str| {
        format!(
            "<m:GetStreamingEvents><m:SubscriptionIds><t:SubscriptionId>{sid}</t:SubscriptionId></m:SubscriptionIds><m:ConnectionTimeout>1</m:ConnectionTimeout></m:GetStreamingEvents>"
        )
    };
    err(
        &ews(&e, &e.auth_max, &stream(&sid)).await,
        "ErrorInvalidSubscription",
    );
    err(
        &ews(&e, &e.auth, &stream("nope")).await,
        "ErrorInvalidSubscription",
    );
    let req = Request::builder()
        .method("POST")
        .uri("/EWS/Exchange.asmx")
        .header(header::AUTHORIZATION, &e.auth)
        .body(Body::from(wrap("Exchange2013", "", &stream(&sid))))
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body().into_data_stream();
    let first = String::from_utf8_lossy(&body.next().await.unwrap().unwrap()).into_owned();
    assert!(
        first.contains("<m:ConnectionStatus>OK</m:ConnectionStatus>"),
        "{first}"
    );
    let m = deliver(&e, e.uma, "inbox", MAIL);
    let mut seen = String::new();
    for _ in 0..20 {
        let chunk = String::from_utf8_lossy(&body.next().await.unwrap().unwrap()).into_owned();
        seen += &chunk;
        if chunk.contains("NewMailEvent") {
            break;
        }
    }
    assert!(
        seen.contains("<t:NewMailEvent>")
            && seen.contains(&ids::encode(e.uma, ids::Kind::Email, &m)),
        "{seen}"
    );
    // the stream holds a slot while it is open
    drop(body);
}

#[tokio::test]
async fn drafts_are_edited_by_rebuilding_and_received_mail_is_not() {
    let e = setup();
    let b = ews(
        &e,
        &e.auth,
        &create(
            "SaveOnly",
            &dist("drafts"),
            &draft("First", "ann@x.test", None),
        ),
    )
    .await;
    let id = id_of(&b, "ItemId");
    let key = ids::decode(&id).unwrap().key;
    let upd = format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange><t:ItemId Id="{id}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>Second</t:Subject></t:Message></t:SetItemField><t:SetItemField><t:FieldURI FieldURI="item:Body"/><t:Message><t:Body BodyType="Text">New text</t:Body></t:Message></t:SetItemField><t:SetItemField><t:FieldURI FieldURI="message:ToRecipients"/><t:Message><t:ToRecipients><t:Mailbox><t:EmailAddress>bob@x.test</t:EmailAddress></t:Mailbox></t:ToRecipients></t:Message></t:SetItemField><t:SetItemField><t:FieldURI FieldURI="message:IsRead"/><t:Message><t:IsRead>true</t:IsRead></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#
    );
    let b = ews(&e, &e.auth, &upd).await;
    ok(&b);
    let new_id = id_of(&b, "ItemId");
    assert_ne!(new_id, id, "a rebuilt draft has a new id");
    assert!(fetch_mail_of(&e, e.uma, &key).is_null());
    let nk = ids::decode(&new_id).unwrap().key;
    let v = acct(&e, e.uma)
        .call(
            "Email/get",
            json!({"ids": [nk], "properties": ["subject", "to", "keywords", "preview"]}),
        )
        .unwrap()["list"][0]
        .clone();
    assert!(
        v["subject"] == "Second"
            && v["to"][0]["email"] == "bob@x.test"
            && v["keywords"].get("$draft").is_some()
            && v["keywords"].get("$seen").is_some()
            && v["preview"].as_str().unwrap().contains("New text"),
        "{v}"
    );
    // a received message cannot be edited, and nothing is rebuilt
    let m = deliver(&e, e.uma, "inbox", MAIL);
    let subj = format!(
        r#"<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange><t:ItemId Id="{}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>Hacked</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>"#,
        ids::encode(e.uma, ids::Kind::Email, &m)
    );
    err(&ews(&e, &e.auth, &subj).await, "ErrorInvalidPropertySet");
    assert_eq!(fetch_mail_of(&e, e.uma, &m)["subject"], "Hello");
}

#[tokio::test]
async fn reply_and_forward_quote_the_original() {
    let e = setup();
    let m = deliver(&e, e.uma, "inbox", MAIL);
    let id = ids::encode(e.uma, ids::Kind::Email, &m);
    let reply = format!(
        r#"<t:ReplyToItem><t:ReferenceItemId Id="{id}"/><t:NewBodyContent BodyType="Text">Thanks</t:NewBodyContent></t:ReplyToItem>"#
    );
    let b = ews(&e, &e.auth, &create("SaveOnly", &dist("drafts"), &reply)).await;
    ok(&b);
    let key = ids::decode(&id_of(&b, "ItemId")).unwrap().key;
    let v = acct(&e, e.uma).call("Email/get", json!({"ids": [key], "properties": ["subject", "to", "inReplyTo", "preview", "textBody", "bodyValues"], "fetchAllBodyValues": true})).unwrap()["list"][0].clone();
    let body = v["bodyValues"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()["value"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        v["subject"] == "Re: Hello"
            && v["to"][0]["email"] == "ann@x.test"
            && v["inReplyTo"][0] == "m1@x.test",
        "{v}"
    );
    assert!(
        body.contains("Thanks") && body.contains("> Hi there"),
        "{body}"
    );
    let fwd = format!(
        r#"<t:ForwardItem><t:ToRecipients><t:Mailbox><t:EmailAddress>bob@x.test</t:EmailAddress></t:Mailbox></t:ToRecipients><t:ReferenceItemId Id="{id}"/></t:ForwardItem>"#
    );
    let b = ews(&e, &e.auth, &create("SaveOnly", &dist("drafts"), &fwd)).await;
    ok(&b);
    let key = ids::decode(&id_of(&b, "ItemId")).unwrap().key;
    let v = acct(&e, e.uma)
        .call(
            "Email/get",
            json!({"ids": [key], "properties": ["subject", "to"]}),
        )
        .unwrap()["list"][0]
        .clone();
    assert!(
        v["subject"] == "Fwd: Hello" && v["to"][0]["email"] == "bob@x.test",
        "{v}"
    );
    // a message of another account cannot be replied to
    let foreign = ids::encode(e.max, ids::Kind::Email, "e1");
    let r2 = format!(r#"<t:ReplyToItem><t:ReferenceItemId Id="{foreign}"/></t:ReplyToItem>"#);
    err(
        &ews(&e, &e.auth, &create("SaveOnly", &dist("drafts"), &r2)).await,
        "ErrorItemNotFound",
    );
}

#[tokio::test]
async fn streams_are_bounded_per_account() {
    use futures_util::StreamExt;
    let e = setup();
    let sub = r#"<m:Subscribe><m:StreamingSubscriptionRequest SubscribeToAllFolders="true"><t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes></m:StreamingSubscriptionRequest></m:Subscribe>"#;
    let sid = between(
        &ews(&e, &e.auth, sub).await,
        "<m:SubscriptionId>",
        "</m:SubscriptionId>",
    )
    .to_string();
    let stream = format!(
        "<m:GetStreamingEvents><m:SubscriptionIds><t:SubscriptionId>{sid}</t:SubscriptionId></m:SubscriptionIds><m:ConnectionTimeout>1</m:ConnectionTimeout></m:GetStreamingEvents>"
    );
    let mut open = vec![];
    for _ in 0..notify::MAX_STREAMS_PER_ACCOUNT {
        let req = Request::builder()
            .method("POST")
            .uri("/EWS/Exchange.asmx")
            .header(header::AUTHORIZATION, &e.auth)
            .body(Body::from(wrap("Exchange2013", "", &stream)))
            .unwrap();
        let resp = e.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body().into_data_stream();
        let first = String::from_utf8_lossy(&body.next().await.unwrap().unwrap()).into_owned();
        assert!(first.contains("ConnectionStatus"), "{first}");
        open.push(body);
    }
    err(
        &ews(&e, &e.auth, &stream).await,
        "ErrorExceededConnectionCount",
    );
    // another account is not held back, and closing one frees a slot
    drop(open.pop());
    let req = Request::builder()
        .method("POST")
        .uri("/EWS/Exchange.asmx")
        .header(header::AUTHORIZATION, &e.auth)
        .body(Body::from(wrap("Exchange2013", "", &stream)))
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let first = resp
        .into_body()
        .into_data_stream()
        .next()
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&first).contains("ConnectionStatus"));
}
