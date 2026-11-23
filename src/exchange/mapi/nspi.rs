// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC
//
// SPDX-License-Identifier: AGPL-3.0-only

//! NSPI, the address book of MAPI over HTTP: one container, the Global Address List, made of the same-domain accounts (and the aliases that name one account
//! or several, which are the distribution lists). The wire layout of each request follows Stalwart's `nspi/mod.rs`; the book itself is built from `accounts`
//! and `aliases` on every request, so nothing here goes stale and a hidden domain is never listed.
//!
//! Implemented: Bind, Unbind, GetSpecialTable, UpdateStat, QueryColumns, GetPropList, GetProps, QueryRows, SeekEntries, GetMatches (restriction, and list members),
//! ResortRestriction, CompareMinIds, DnToMinId, ResolveNames, GetMailboxUrl, GetAddressBookUrl. GetTemplateInfo answers InvalidLocale (no templates), ModProps and
//! ModLinkAtt answer AccessDenied (the book is read-only).

use super::{
    Cookies, Env, Mapi, Reply,
    ids::{self},
};
use exchange_proto::{
    ids::{
        entryid::{AddressBookEntryId, EntryId, EphemeralEntryId},
        essdn::GAL_DN,
    },
    mapi::{
        ErrorCode, RequestType, ResponseCode, StatusCode,
        emsmdb::write_failure_body,
        http::EXPIRATION_MS,
        nspi::{
            AbkCell, AbkListWriter, AbkRowWriter, MinimalId, NspiLimits, NspiRequest, NspiStatus,
            Stat,
            tags::{
                AB_RECIPIENTS, AB_UNMODIFIABLE, ACCOUNT, ANR, CONTAINER_FLAGS, CONTAINER_ID,
                DISPLAY_NAME_PRINTABLE, DISPLAY_TYPE_EX, DT_CONTAINER, IS_MASTER,
                OBJECT_DISTINGUISHED_NAME, PROXY_ADDRESSES,
            },
            verbs::{
                BIND_ANONYMOUS, EPH_ID, QUERY_COLUMNS_UNICODE, SKIP_OBJECTS, parse_nspi, write_has,
                write_mids, write_nspi_success, write_prop_tags, write_server_guid, write_state,
                write_u32_opt, write_url,
            },
        },
        prop::{CodePage, OwnedPropValue, PropTag, PropType, PropValue, tags},
        restriction::{RelOp, Restriction, RestrictionBytes, RestrictionNode},
    },
};
use std::{cmp::Ordering, time::Instant};

const MAX_ROWS: usize = 4096;
const MAX_COLUMNS: usize = 512;
const MAX_NAMES: usize = 256;
const GAL_DISPLAY_NAME: &str = "Global Address List";
const MEMBER_PROP_ID: u16 = 0x8009;
const THUMBNAIL: PropTag = PropTag(0x8C9E_0102);

/// One address book entry: a mailbox, or a distribution list.
pub struct Entry {
    pub mid: MinimalId,
    pub list: bool,
    pub acct: u32,
    pub name: String,
    pub smtp: String,
    pub dn: String,
    pub proxies: Vec<Box<str>>,
    pub members: Vec<u32>,
    perm: Vec<u8>,
    eph: Vec<u8>,
}

fn mid_of(list: bool, n: u32) -> MinimalId {
    MinimalId::from_principal(
        if list {
            MinimalId::KIND_LIST
        } else {
            MinimalId::KIND_ADDRESS
        },
        n,
    )
    .unwrap_or(MinimalId(0))
}

fn list_dn(i: u32) -> String {
    ids::dn(0).replace("cn=u00000000", &format!("cn=l{i:08x}"))
}

/// The address book as the account sees it: its own domain only.
pub fn gal(m: &Mapi, acct: u32) -> Vec<Entry> {
    let s = &m.j.store;
    let Some(row) = s.account_row(acct).ok().flatten() else {
        return Vec::new();
    };
    let mut out: Vec<Entry> = Vec::new();
    let accounts = s.accounts_in_domain(row.domain_id).unwrap_or_default();
    let aliases = s.aliases(row.domain_id).unwrap_or_default();
    for a in accounts
        .iter()
        .filter(|a| a.enabled && a.email.contains('@'))
    {
        let dn = ids::dn(a.id);
        let mut proxies: Vec<Box<str>> = vec![format!("SMTP:{}", a.email).into()];
        let mut by_alias = Vec::new();
        for al in aliases
            .iter()
            .filter(|al| al.targets.len() == 1 && al.targets[0] == a.email)
        {
            by_alias.push(al.address.clone());
            proxies.push(format!("smtp:{}", al.address).into());
        }
        let mid = mid_of(false, a.id);
        out.push(Entry {
            mid,
            list: false,
            acct: a.id,
            name: a.email.clone(),
            smtp: a.email.clone(),
            perm: entry_id(&dn, 0),
            eph: eph_id(mid, 0),
            dn,
            proxies,
            members: Vec::new(),
        });
    }
    for (i, al) in aliases
        .iter()
        .enumerate()
        .filter(|(_, al)| al.targets.len() > 1)
    {
        let i = i as u32;
        let dn = list_dn(i);
        let mid = mid_of(true, i);
        let members: Vec<u32> = al
            .targets
            .iter()
            .filter_map(|t| accounts.iter().find(|a| &a.email == t).map(|a| a.id))
            .collect();
        out.push(Entry {
            mid,
            list: true,
            acct: 0,
            name: al.address.clone(),
            smtp: al.address.clone(),
            perm: entry_id(&dn, 1),
            eph: eph_id(mid, 1),
            dn,
            proxies: vec![format!("SMTP:{}", al.address).into()],
            members,
        });
    }
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.mid.cmp(&b.mid))
    });
    out
}

fn entry_id(dn: &str, display_type: u32) -> Vec<u8> {
    let mut v = Vec::new();
    let _ = EntryId::AddressBook(AddressBookEntryId {
        flags: 0,
        display_type,
        dn: std::borrow::Cow::Borrowed(dn.as_bytes()),
    })
    .encode(&mut v);
    v
}

fn eph_id(mid: MinimalId, display_type: u32) -> Vec<u8> {
    let mut v = Vec::new();
    let _ = EntryId::Ephemeral(EphemeralEntryId {
        server: ids::server_guid(),
        display_type,
        mid,
    })
    .encode(&mut v);
    v
}

// --- values ---

fn text_cell(s: &str) -> AbkCell<'_> {
    AbkCell::Text(s)
}

fn cell<'e>(m: &Mapi, e: &'e Entry, tag: PropTag, ephemeral: bool) -> AbkCell<'e> {
    let id = tag.id();
    let is = |t: PropTag| id == t.id();
    let acct_name = e.smtp.split('@').next().unwrap_or_default();
    if is(tags::DISPLAY_NAME)
        || is(DISPLAY_NAME_PRINTABLE)
        || is(tags::TRANSMITTABLE_DISPLAY_NAME)
        || is(tags::ADDRESS_BOOK_DISPLAY_NAME_PRINTABLE)
    {
        text_cell(&e.name)
    } else if is(ACCOUNT) {
        text_cell(acct_name)
    } else if is(tags::ADDRESS_TYPE) {
        text_cell("EX")
    } else if is(tags::EMAIL_ADDRESS) || is(OBJECT_DISTINGUISHED_NAME) {
        text_cell(&e.dn)
    } else if is(tags::SMTP_ADDRESS) {
        text_cell(&e.smtp)
    } else if is(tags::ENTRY_ID) {
        AbkCell::Value(PropValue::Binary(if ephemeral { &e.eph } else { &e.perm }))
    } else if is(tags::SEARCH_KEY) {
        AbkCell::Value(PropValue::Binary(&e.perm))
    } else if is(tags::INSTANCE_KEY) {
        AbkCell::Value(PropValue::Binary(&e.perm))
    } else if is(tags::OBJECT_TYPE) {
        AbkCell::Value(PropValue::I32(if e.list { 8 } else { 6 }))
    } else if is(tags::DISPLAY_TYPE) {
        AbkCell::Value(PropValue::I32(i32::from(e.list)))
    } else if is(DISPLAY_TYPE_EX) {
        AbkCell::Value(PropValue::I32(if e.list { 1 } else { 0x4000_0000 }))
    } else if is(tags::SEND_RICH_INFO) {
        AbkCell::Value(PropValue::Bool(false))
    } else if is(tags::SEND_INTERNET_ENCODING) {
        AbkCell::Value(PropValue::I32(0))
    } else if is(PROXY_ADDRESSES) {
        AbkCell::Texts(&e.proxies)
    } else if is(THUMBNAIL) && !e.list {
        // the photo, when the account has one: read by the caller of `with_photo`, a row stays valid without it
        let _ = m;
        AbkCell::Error(ErrorCode::NOT_FOUND)
    } else {
        AbkCell::Error(ErrorCode::NOT_FOUND)
    }
}

/// Tags every entry can answer, in the order of a default row.
pub const DEFAULT_COLUMNS: [PropTag; 12] = [
    tags::ENTRY_ID,
    tags::OBJECT_TYPE,
    tags::DISPLAY_TYPE,
    DISPLAY_NAME_PRINTABLE,
    tags::DISPLAY_NAME,
    tags::ADDRESS_TYPE,
    tags::EMAIL_ADDRESS,
    tags::SMTP_ADDRESS,
    tags::SEARCH_KEY,
    tags::INSTANCE_KEY,
    DISPLAY_TYPE_EX,
    ACCOUNT,
];

fn all_tags(list: bool) -> Vec<PropTag> {
    let mut v = DEFAULT_COLUMNS.to_vec();
    v.push(PROXY_ADDRESSES);
    v.push(tags::SEND_RICH_INFO);
    v.push(OBJECT_DISTINGUISHED_NAME);
    let _ = list;
    v
}

/// The value of a tag as an owned value, for restrictions.
fn owned(e: &Entry, tag: PropTag) -> Option<OwnedPropValue> {
    let id = tag.id();
    let t = |s: &str| Some(OwnedPropValue::Unicode(s.into()));
    if id == tags::DISPLAY_NAME.id() || id == DISPLAY_NAME_PRINTABLE.id() {
        t(&e.name)
    } else if id == ACCOUNT.id() {
        t(e.smtp.split('@').next().unwrap_or_default())
    } else if id == tags::SMTP_ADDRESS.id() {
        t(&e.smtp)
    } else if id == tags::EMAIL_ADDRESS.id() {
        t(&e.dn)
    } else if id == tags::ADDRESS_TYPE.id() {
        t("EX")
    } else if id == tags::OBJECT_TYPE.id() {
        Some(OwnedPropValue::I32(if e.list { 8 } else { 6 }))
    } else if id == tags::DISPLAY_TYPE.id() {
        Some(OwnedPropValue::I32(i32::from(e.list)))
    } else {
        None
    }
}

fn fold(s: &str) -> String {
    s.to_lowercase()
}

/// Does an entry satisfy a restriction? ANR matches the name, account or address.
fn matches(r: &Restriction<'_>, node: u16, e: &Entry) -> bool {
    let Some(n) = r.nodes.get(usize::from(node)) else {
        return false;
    };
    let kids = |range: &std::ops::Range<u16>| {
        r.children
            .get(usize::from(range.start)..usize::from(range.end))
            .unwrap_or_default()
            .to_vec()
    };
    match n {
        RestrictionNode::And(range) => kids(range).into_iter().all(|c| matches(r, c, e)),
        RestrictionNode::Or(range) => kids(range).into_iter().any(|c| matches(r, c, e)),
        RestrictionNode::Not(c) => !matches(r, *c, e),
        RestrictionNode::Content { fuzzy, tag, value } => {
            let want = match value.to_owned_value() {
                OwnedPropValue::Unicode(s) => fold(&s),
                OwnedPropValue::String8(b) => fold(&String::from_utf8_lossy(&b)),
                _ => return false,
            };
            let hay: Vec<String> = if tag.id() == ANR.id() {
                vec![
                    fold(&e.name),
                    fold(e.smtp.split('@').next().unwrap_or_default()),
                    fold(&e.smtp),
                ]
            } else {
                owned(e, *tag)
                    .map(|v| vec![fold(&super::table::text_of_value(&v))])
                    .unwrap_or_default()
            };
            hay.iter().any(|h| match fuzzy & 0xFFFF {
                1 => h.contains(&want),
                2 => h.starts_with(&want),
                _ => *h == want,
            })
        }
        RestrictionNode::Property { op, tag, value } => owned(e, *tag).is_some_and(|h| {
            let v = value.to_owned_value();
            match (op, super::table::ord(&h, &v)) {
                (RelOp::Eq, Some(Ordering::Equal))
                | (RelOp::Ge, Some(Ordering::Greater | Ordering::Equal))
                | (RelOp::Le, Some(Ordering::Less | Ordering::Equal)) => true,
                (RelOp::Gt, Some(Ordering::Greater)) | (RelOp::Lt, Some(Ordering::Less)) => true,
                (RelOp::Ne, o) => o != Some(Ordering::Equal),
                _ => false,
            }
        }),
        RestrictionNode::Exist(tag) => owned(e, *tag).is_some(),
        RestrictionNode::Comment { child, .. } => child.is_none_or(|c| matches(r, c, e)),
        _ => false,
    }
}

// --- the request loop ---

fn status_body(out: &mut Vec<u8>, request: RequestType, status: NspiStatus) {
    write_nspi_success(out, status, |out| {
        if request == RequestType::Bind {
            write_server_guid(out, &ids::server_guid());
        }
        let (fixed, flags) = match request {
            RequestType::CompareMinIds => (4, 0),
            RequestType::GetSpecialTable => (4, 2),
            RequestType::GetProps | RequestType::GetTemplateInfo => (4, 1),
            RequestType::ResolveNames => (4, 2),
            RequestType::GetMailboxUrl | RequestType::GetAddressBookUrl => (2, 0),
            RequestType::GetMatches => (0, 3),
            RequestType::QueryRows
            | RequestType::SeekEntries
            | RequestType::ResortRestriction
            | RequestType::UpdateStat => (0, 2),
            RequestType::GetPropList | RequestType::QueryColumns | RequestType::DnToMinId => (0, 1),
            _ => (0, 0),
        };
        out.extend(std::iter::repeat_n(0u8, fixed + flags));
    });
}

fn code_page(v: u32) -> Result<CodePage, NspiStatus> {
    if v == 0 || v == Stat::CP_WINUNICODE {
        Ok(CodePage::WINDOWS_1252)
    } else {
        CodePage::from_identifier(v).ok_or(NspiStatus::INVALID_CODEPAGE)
    }
}

fn index_of(es: &[Entry], mid: MinimalId) -> Option<usize> {
    es.iter().position(|e| e.mid == mid)
}

/// Where a stat points: a row index.
fn start_of(es: &[Entry], stat: &Stat, strict: bool) -> Result<usize, NspiStatus> {
    let n = es.len();
    let base = match MinimalId(stat.current_rec) {
        MinimalId::BEGINNING_OF_TABLE => 0,
        MinimalId::END_OF_TABLE => n,
        MinimalId::CURRENT => (stat.num_pos as usize).min(n),
        mid => match index_of(es, mid) {
            Some(i) => i,
            None if strict => return Err(NspiStatus::NOT_FOUND),
            None => (stat.num_pos as usize).min(n),
        },
    };
    Ok((base as i64 + i64::from(stat.delta)).clamp(0, n as i64) as usize)
}

fn set_position(stat: &mut Stat, es: &[Entry], at: usize) {
    stat.total_recs = es.len() as u32;
    stat.num_pos = at.min(es.len()) as u32;
    stat.current_rec = es.get(at).map_or(MinimalId::END_OF_TABLE.0, |e| e.mid.0);
    stat.delta = 0;
}

fn container_ok(stat: &Stat) -> Result<(), NspiStatus> {
    if stat.container_id == 0 {
        Ok(())
    } else {
        Err(NspiStatus::INVALID_BOOKMARK)
    }
}

fn write_rows(
    out: &mut Vec<u8>,
    m: &Mapi,
    columns: &[PropTag],
    rows: &[&Entry],
    stat_cp: u32,
    form_eph: bool,
    photos: bool,
) {
    let cp = code_page(stat_cp).unwrap_or(CodePage::WINDOWS_1252);
    let mut w = AbkRowWriter::begin(out, columns, u32::MAX).with_code_page(cp);
    for e in rows {
        let photo = if photos && !e.list && columns.iter().any(|c| c.id() == THUMBNAIL.id()) {
            m.j.store.photo(e.acct).ok().flatten().map(|(_, b)| b)
        } else {
            None
        };
        let cells: Vec<AbkCell<'_>> = columns
            .iter()
            .map(|c| match (&photo, c.id() == THUMBNAIL.id()) {
                (Some(b), true) => AbkCell::Value(PropValue::Binary(b)),
                _ => cell(m, e, *c, form_eph),
            })
            .collect();
        w.row(&cells);
    }
    w.finish();
}

fn columns_of(
    c: Option<&exchange_proto::mapi::nspi::PropTagList<'_>>,
) -> Result<Vec<PropTag>, NspiStatus> {
    match c {
        None => Ok(DEFAULT_COLUMNS.to_vec()),
        Some(l) if l.len() > MAX_COLUMNS => Err(NspiStatus::TABLE_TOO_BIG),
        Some(l) => Ok(l.iter().collect()),
    }
}

fn name_of_dn(dn: &[u8]) -> Option<String> {
    std::str::from_utf8(dn)
        .ok()
        .map(|s| s.trim_end_matches('\0').to_string())
}

pub fn handle(m: &Mapi, acct: u32, env: &Env, body: &[u8]) -> Reply {
    let rt = env.request_type;
    if rt == RequestType::Ping {
        return match m.nspi_touch(acct, env) {
            Ok(key) => nspi_reply(Vec::new(), Some(key), false),
            Err(c) => Reply::code(c),
        };
    }
    let request = match parse_nspi(rt, body, &NspiLimits::DEFAULT) {
        Ok(p) => p.request,
        Err(e) => {
            let code = e.response_code();
            if code != ResponseCode::Success {
                return Reply::code(code);
            }
            let mut b = Vec::new();
            status_body(&mut b, rt, e.status());
            return nspi_reply(b, m.nspi_touch(acct, env).ok(), false);
        }
    };
    match request {
        NspiRequest::Bind(b) => {
            let mut out = Vec::new();
            if b.flags & BIND_ANONYMOUS != 0 {
                status_body(&mut out, rt, NspiStatus::NOT_SUPPORTED);
                return nspi_reply(out, None, false);
            }
            if b.state.is_some_and(|s| {
                s.code_page == Stat::CP_WINUNICODE || code_page(s.code_page).is_err()
            }) {
                write_nspi_success(&mut out, NspiStatus::INVALID_CODEPAGE, |o| {
                    write_server_guid(o, &ids::server_guid())
                });
                return nspi_reply(out, None, false);
            }
            match m.nspi_open(acct, env) {
                Some(key) => {
                    write_nspi_success(&mut out, NspiStatus::SUCCESS, |o| {
                        write_server_guid(o, &ids::server_guid())
                    });
                    nspi_reply(out, Some(key), false)
                }
                None => {
                    write_failure_body(&mut out, StatusCode::SERVER_TOO_BUSY);
                    nspi_reply(out, None, false)
                }
            }
        }
        NspiRequest::Unbind => {
            let key = m.nspi_close(acct, env);
            let mut out = Vec::new();
            write_nspi_success(&mut out, NspiStatus::UNBIND_SUCCESS, |_| {});
            nspi_reply(out, key, true)
        }
        other => {
            let key = match m.nspi_touch(acct, env) {
                Ok(k) => k,
                Err(c) => return Reply::code(c),
            };
            let mut out = Vec::new();
            if let Err(st) = dispatch(m, acct, rt, other, &mut out) {
                out.clear();
                status_body(&mut out, rt, st);
            }
            nspi_reply(out, Some(key), false)
        }
    }
}

fn nspi_reply(body: Vec<u8>, key: Option<String>, expired: bool) -> Reply {
    Reply {
        body,
        code: ResponseCode::Success,
        cookies: key.map(|context| Cookies {
            context,
            sequence: None,
            expired,
        }),
        expiration: Some(EXPIRATION_MS),
    }
}

fn dispatch(
    m: &Mapi,
    acct: u32,
    rt: RequestType,
    req: NspiRequest<'_>,
    out: &mut Vec<u8>,
) -> Result<(), NspiStatus> {
    use NspiRequest as N;
    match req {
        N::GetMailboxUrl(_) => {
            let url = format!("{}/mapi/emsmdb/", m.j.base);
            write_nspi_success(out, NspiStatus::SUCCESS, |o| write_url(o, &url));
        }
        N::GetAddressBookUrl(_) => {
            let url = format!("{}/mapi/nspi/", m.j.base);
            write_nspi_success(out, NspiStatus::SUCCESS, |o| write_url(o, &url));
        }
        N::GetSpecialTable(r) => {
            let stat = r.state.unwrap_or_default();
            let unicode = r.flags & 0x4 != 0 && r.flags & 0x2 == 0;
            let used = if unicode {
                Stat::CP_WINUNICODE
            } else {
                stat.code_page
            };
            let eid = entry_id(GAL_DN, DT_CONTAINER);
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                o.extend_from_slice(&used.to_le_bytes());
                write_u32_opt(o, r.version.map(|_| 1));
                write_has(o, true);
                o.extend_from_slice(&1u32.to_le_bytes());
                let mut row = AbkListWriter::begin(o);
                row.value(tags::ENTRY_ID, &PropValue::Binary(&eid));
                row.value(
                    CONTAINER_FLAGS,
                    &PropValue::I32((AB_RECIPIENTS | AB_UNMODIFIABLE) as i32),
                );
                row.value(tags::DEPTH, &PropValue::I32(0));
                row.value(CONTAINER_ID, &PropValue::I32(0));
                row.text(
                    if unicode {
                        tags::DISPLAY_NAME
                    } else {
                        tags::DISPLAY_NAME.with_type(PropType::String8)
                    },
                    GAL_DISPLAY_NAME,
                    CodePage::WINDOWS_1252,
                );
                row.value(IS_MASTER, &PropValue::Bool(false));
                row.finish();
            });
        }
        N::UpdateStat(r) => {
            let mut stat = r.state.ok_or(NspiStatus::INVALID_PARAMETER)?;
            container_ok(&stat)?;
            let es = gal(m, acct);
            let at = start_of(&es, &stat, true)?;
            let before = (stat.num_pos as i64).min(es.len() as i64);
            set_position(&mut stat, &es, at);
            let delta = (at as i64 - before) as i32;
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                write_state(o, Some(&stat));
                write_u32_opt(o, r.delta_requested.then_some(delta as u32));
            });
        }
        N::QueryColumns(r) => {
            let unicode = r.flags & QUERY_COLUMNS_UNICODE != 0;
            let cols: Vec<PropTag> = all_tags(false)
                .into_iter()
                .map(|t| if unicode { t } else { string8(t) })
                .collect();
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                write_prop_tags(o, Some(&cols))
            });
        }
        N::GetPropList(r) => {
            let cols: Vec<PropTag> = all_tags(false)
                .into_iter()
                .filter(|t| r.flags & SKIP_OBJECTS == 0 || t.ptype() != PropType::Object)
                .map(string8)
                .collect();
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                write_prop_tags(o, Some(&cols))
            });
        }
        N::GetProps(r) => {
            let stat = r.state.ok_or(NspiStatus::INVALID_PARAMETER)?;
            let cols = match r.tags {
                Some(l) if l.len() > MAX_COLUMNS => return Err(NspiStatus::TABLE_TOO_BIG),
                Some(l) => l.iter().collect::<Vec<_>>(),
                None => all_tags(false),
            };
            let cp = code_page(stat.code_page)?;
            let es = gal(m, acct);
            let e = es.iter().find(|e| e.mid.0 == stat.current_rec);
            let eph = r.flags & EPH_ID != 0;
            let status = if e.is_some()
                && cols
                    .iter()
                    .all(|c| e.is_some_and(|e| !matches!(cell(m, e, *c, eph), AbkCell::Error(_))))
            {
                NspiStatus::SUCCESS
            } else {
                NspiStatus::ERRORS_RETURNED
            };
            write_nspi_success(out, status, |o| {
                o.extend_from_slice(&stat.code_page.to_le_bytes());
                write_has(o, true);
                let mut list = AbkListWriter::begin(o);
                for c in &cols {
                    match e.map(|e| cell(m, e, *c, eph)) {
                        Some(AbkCell::Text(t)) => list.text(*c, t, cp),
                        Some(AbkCell::Texts(t)) => list.texts(*c, t, cp),
                        Some(AbkCell::Value(v)) => list.value(*c, &v),
                        _ => {
                            list.value(
                                c.with_type(PropType::Error),
                                &PropValue::Error(ErrorCode::NOT_FOUND),
                            );
                        }
                    }
                }
                list.finish();
            });
        }
        N::QueryRows(r) => {
            let columns = columns_of(r.columns.as_ref())?;
            let count = (r.row_count as usize).min(MAX_ROWS);
            let eph = r.flags & EPH_ID != 0;
            let es = gal(m, acct);
            if !r.explicit_table.is_empty() {
                let rows: Vec<&Entry> = r
                    .explicit_table
                    .iter()
                    .take(count)
                    .filter_map(|mid| es.iter().find(|e| e.mid == mid))
                    .collect();
                let cp = r.state.unwrap_or_default().code_page;
                write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                    write_state(o, r.state.as_ref());
                    write_rows(o, m, &columns, &rows, cp, eph, true);
                });
            } else {
                let mut stat = r.state.ok_or(NspiStatus::INVALID_PARAMETER)?;
                container_ok(&stat)?;
                let start = start_of(&es, &stat, false)?;
                let end = (start + count).min(es.len());
                let rows: Vec<&Entry> = es[start..end].iter().collect();
                let cp = stat.code_page;
                set_position(&mut stat, &es, end);
                write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                    write_state(o, Some(&stat));
                    write_rows(o, m, &columns, &rows, cp, eph, true);
                });
            }
        }
        N::SeekEntries(r) => {
            let mut stat = r.state.ok_or(NspiStatus::INVALID_PARAMETER)?;
            container_ok(&stat)?;
            let (tag, value) = r.target.ok_or(NspiStatus::INVALID_PARAMETER)?;
            let target = match value.to_owned_value() {
                OwnedPropValue::Unicode(s) if tag.id() == tags::DISPLAY_NAME.id() => fold(&s),
                OwnedPropValue::String8(b) if tag.id() == tags::DISPLAY_NAME.id() => {
                    fold(&String::from_utf8_lossy(&b))
                }
                _ => return Err(NspiStatus::GENERAL_FAILURE),
            };
            let es = gal(m, acct);
            let table: Vec<&Entry> = match &r.explicit_table {
                Some(t) if !t.is_empty() => t
                    .iter()
                    .filter_map(|mid| es.iter().find(|e| e.mid == mid))
                    .collect(),
                _ => es.iter().collect(),
            };
            let at = table
                .iter()
                .position(|e| fold(&e.name) >= target)
                .ok_or(NspiStatus::NOT_FOUND)?;
            stat.current_rec = table[at].mid.0;
            stat.num_pos = at as u32;
            stat.total_recs = table.len() as u32;
            let cols = r.columns.as_ref().map(|l| l.iter().collect::<Vec<_>>());
            let rows: Vec<&Entry> = table[at..].iter().take(50).copied().collect();
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                write_state(o, Some(&stat));
                match &cols {
                    Some(c) => write_rows(o, m, c, &rows, stat.code_page, true, true),
                    None => AbkRowWriter::absent(o),
                }
            });
        }
        N::GetMatches(r) => {
            let input = r.state.ok_or(NspiStatus::INVALID_PARAMETER)?;
            let limit = (r.row_count as usize).min(MAX_ROWS);
            let es = gal(m, acct);
            let cols = r.columns.as_ref().map(|l| l.iter().collect::<Vec<_>>());
            let found: Vec<&Entry> = match &r.filter {
                Some(f) => {
                    container_ok(&input)?;
                    if r.mids.is_some() {
                        return Err(NspiStatus::TOO_COMPLEX);
                    }
                    let restriction = decode_filter(f)?;
                    let hits: Vec<&Entry> = es
                        .iter()
                        .filter(|e| matches(&restriction, restriction.root, e))
                        .collect();
                    if hits.len() > limit && limit > 0 {
                        return Err(NspiStatus::TABLE_TOO_BIG);
                    }
                    hits
                }
                None => {
                    let obj = es
                        .iter()
                        .find(|e| e.mid.0 == input.current_rec)
                        .ok_or(NspiStatus::GENERAL_FAILURE)?;
                    if PropTag(input.container_id).id().0 == MEMBER_PROP_ID && obj.list {
                        es.iter()
                            .filter(|e| !e.list && obj.members.contains(&e.acct))
                            .collect()
                    } else {
                        vec![obj]
                    }
                }
            };
            let mids: Vec<MinimalId> = found.iter().map(|e| e.mid).collect();
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                write_state(o, Some(&input));
                write_mids(o, Some(&mids));
                match &cols {
                    Some(c) => write_rows(o, m, c, &found, input.code_page, true, true),
                    None => AbkRowWriter::absent(o),
                }
            });
        }
        N::ResortRestriction(r) => {
            let mut stat = r.state.ok_or(NspiStatus::INVALID_PARAMETER)?;
            let es = gal(m, acct);
            let mut kept: Vec<&Entry> = r
                .mids
                .iter()
                .flat_map(|l| l.iter())
                .filter_map(|mid| es.iter().find(|e| e.mid == mid))
                .collect();
            kept.sort_by(|a, b| fold(&a.name).cmp(&fold(&b.name)).then(a.mid.cmp(&b.mid)));
            kept.dedup_by_key(|e| e.mid);
            let mids: Vec<MinimalId> = kept.iter().map(|e| e.mid).collect();
            stat.total_recs = mids.len() as u32;
            if !mids.contains(&MinimalId(stat.current_rec)) {
                stat.current_rec = MinimalId::BEGINNING_OF_TABLE.0;
                stat.num_pos = 0;
            }
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                write_state(o, Some(&stat));
                write_mids(o, Some(&mids));
            });
        }
        N::CompareMinIds(r) => {
            let es = gal(m, acct);
            let (a, b) = (index_of(&es, r.mid1), index_of(&es, r.mid2));
            let (Some(a), Some(b)) = (a, b) else {
                return Err(NspiStatus::GENERAL_FAILURE);
            };
            let v: i32 = match a.cmp(&b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                o.extend_from_slice(&v.to_le_bytes())
            });
        }
        N::DnToMinId(r) => {
            let es = gal(m, acct);
            let mids: Vec<MinimalId> = r
                .names
                .iter()
                .flat_map(|n| n.iter())
                .map(|dn| {
                    name_of_dn(dn)
                        .and_then(|d| {
                            es.iter()
                                .find(|e| e.dn.eq_ignore_ascii_case(&d))
                                .map(|e| e.mid)
                        })
                        .unwrap_or(MinimalId(0))
                })
                .collect();
            write_nspi_success(out, NspiStatus::SUCCESS, |o| write_mids(o, Some(&mids)));
        }
        N::ResolveNames(r) => {
            let stat = r.state.unwrap_or_default();
            container_ok(&stat)?;
            let columns = columns_of(r.tags.as_ref())?;
            let es = gal(m, acct);
            let Some(names) = r.names else {
                write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                    o.extend_from_slice(&stat.code_page.to_le_bytes());
                    write_mids(o, None);
                    AbkRowWriter::absent(o);
                });
                return Ok(());
            };
            if names.len() as usize > MAX_NAMES {
                return Err(NspiStatus::OUT_OF_RESOURCES);
            }
            let mut mids = Vec::new();
            let mut resolved: Vec<&Entry> = Vec::new();
            for n in names.iter() {
                let mut s = String::new();
                n.to_string_lossy(&mut s);
                let key = fold(s.trim());
                let hits: Vec<&Entry> = if key.is_empty() {
                    vec![]
                } else if key.starts_with("/o=") {
                    es.iter().filter(|e| fold(&e.dn) == key).collect()
                } else if key.contains('@') {
                    let by_addr: Vec<&Entry> = es
                        .iter()
                        .filter(|e| {
                            fold(&e.smtp) == key
                                || e.proxies
                                    .iter()
                                    .any(|p| fold(p.split_once(':').map_or(p, |x| x.1)) == key)
                        })
                        .collect();
                    by_addr
                } else {
                    let exact: Vec<&Entry> = es
                        .iter()
                        .filter(|e| {
                            fold(&e.name) == key
                                || fold(e.smtp.split('@').next().unwrap_or_default()) == key
                        })
                        .collect();
                    if exact.len() == 1 {
                        exact
                    } else {
                        es.iter()
                            .filter(|e| {
                                fold(&e.name).starts_with(&key)
                                    || fold(e.smtp.split('@').next().unwrap_or_default())
                                        .starts_with(&key)
                            })
                            .collect()
                    }
                };
                match hits.len() {
                    0 => mids.push(MinimalId::UNRESOLVED),
                    1 => {
                        mids.push(MinimalId::RESOLVED);
                        resolved.push(hits[0]);
                    }
                    _ => mids.push(MinimalId::AMBIGUOUS),
                }
            }
            write_nspi_success(out, NspiStatus::SUCCESS, |o| {
                o.extend_from_slice(&stat.code_page.to_le_bytes());
                write_mids(o, Some(&mids));
                write_rows(o, m, &columns, &resolved, stat.code_page, false, true);
            });
        }
        N::GetTemplateInfo(_) => return Err(NspiStatus::INVALID_LOCALE),
        N::ModProps(_) | N::ModLinkAtt(_) => return Err(NspiStatus::ACCESS_DENIED),
        N::Bind(_) | N::Unbind => return Err(NspiStatus::GENERAL_FAILURE),
    }
    let _ = rt;
    Ok(())
}

fn decode_filter<'a>(f: &RestrictionBytes<'a>) -> Result<Restriction<'a>, NspiStatus> {
    f.decode(
        exchange_proto::mapi::prop::CountWidth::Wide,
        true,
        NspiLimits::DEFAULT.restriction_depth,
    )
    .map_err(|_| NspiStatus::TOO_COMPLEX)?
    .ok_or(NspiStatus::INVALID_PARAMETER)
}

fn string8(t: PropTag) -> PropTag {
    if t.ptype() == PropType::Unicode {
        t.with_type(PropType::String8)
    } else {
        t
    }
}

impl Mapi {
    /// Start an address book session. None when too many are open.
    pub(super) fn nspi_open(&self, acct: u32, env: &Env) -> Option<String> {
        let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
        reg.sweep();
        if let Some(k) = env.context.as_deref() {
            if reg.nspi.get(k).is_some_and(|(o, _)| *o == acct) {
                reg.nspi.remove(k);
            }
        }
        let mine = reg.nspi.values().filter(|(o, _)| *o == acct).count();
        if reg.nspi.len() >= super::MAX_SESSIONS || mine >= super::MAX_SESSIONS_PER_ACCOUNT {
            return None;
        }
        let key = crate::store::random_hex(16).ok()?;
        reg.nspi.insert(key.clone(), (acct, Instant::now()));
        Some(key)
    }

    pub(super) fn nspi_touch(&self, acct: u32, env: &Env) -> Result<String, ResponseCode> {
        let key = env.context.as_deref().ok_or(ResponseCode::MissingCookie)?;
        let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
        reg.sweep();
        match reg.nspi.get_mut(key) {
            Some((o, t)) if *o == acct => {
                *t = Instant::now();
                Ok(key.to_string())
            }
            _ => Err(ResponseCode::ContextNotFound),
        }
    }

    fn nspi_close(&self, acct: u32, env: &Env) -> Option<String> {
        let k = env.context.clone()?;
        let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
        if reg.nspi.get(&k).is_some_and(|(o, _)| *o == acct) {
            reg.nspi.remove(&k);
            return Some(k);
        }
        None
    }
}
