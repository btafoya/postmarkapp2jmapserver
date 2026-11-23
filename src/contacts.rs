//! JMAP Contacts (RFC 9610): AddressBook and ContactCard, with JSContact (RFC 9553) cards stored as the client sent them.
use crate::{
    jmap_mail::{M, MErr, bad, id, parse_id, parse_rfc3339, rfc3339},
    store::{Kind, Result as StoreResult, Store, TY_ABOOK, TY_CONTACT, Txn, now},
};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as Sql};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub const CAPABILITY: &str = "urn:ietf:params:jmap:contacts";
/// Largest card accepted (photos can travel inline as data: URIs).
const MAX_CARD: usize = 2 << 20;
const MAX_BOOKS: i64 = 100;
const MAX_OBJECTS: usize = 500;
const DEFAULT_BOOK: &str = "Personal Address Book";
const KINDS: [&str; 6] = [
    "individual",
    "group",
    "org",
    "location",
    "device",
    "application",
];
/// JSContact properties that are maps of objects.
const MAPS: [&str; 15] = [
    "emails",
    "phones",
    "onlineServices",
    "addresses",
    "organizations",
    "titles",
    "nicknames",
    "notes",
    "media",
    "anniversaries",
    "personalInfo",
    "links",
    "directories",
    "cryptoKeys",
    "calendars",
];
/// JSContact maps of `true`.
const SETS: [&str; 2] = ["keywords", "members"];

pub fn capability() -> Value {
    json!({"maxAddressBooksPerCard": null, "mayCreateAddressBook": true})
}

fn rights(is_default: bool) -> Value {
    json!({"mayRead": true, "mayWrite": true, "mayShare": false, "mayDelete": !is_default})
}

fn nul(m: Map<String, Value>) -> Value {
    if m.is_empty() {
        Value::Null
    } else {
        Value::Object(m)
    }
}

fn invalid(props: &[&str], why: &str) -> Value {
    json!({"type": "invalidProperties", "properties": props, "description": why})
}

// ---- address books ----

struct Book {
    id: u64,
    name: String,
    description: Option<String>,
    sort_order: i64,
    color: Option<String>,
    is_default: bool,
}

impl Book {
    fn json(&self) -> Value {
        json!({"id": id('r', self.id), "name": self.name, "description": self.description, "sortOrder": self.sort_order, "color": self.color,
            "isDefault": self.is_default, "isSubscribed": true, "shareWith": null, "myRights": rights(self.is_default)})
    }
}

fn load_books(c: &Connection, acct: u32) -> StoreResult<Vec<Book>> {
    let mut s = c.prepare("SELECT id, name, description, sort_order, color, is_default FROM address_books WHERE account_id=? ORDER BY sort_order, id")?;
    let r = s.query_map([acct], |r| {
        Ok(Book {
            id: r.get::<_, i64>(0)? as u64,
            name: r.get(1)?,
            description: r.get(2)?,
            sort_order: r.get(3)?,
            color: r.get(4)?,
            is_default: r.get(5)?,
        })
    })?;
    Ok(r.collect::<std::result::Result<_, _>>()?)
}

impl Store {
    /// Every account has a default address book; it is made the first time contacts are touched.
    fn ensure_default_book(&self, acct: u32) -> StoreResult<()> {
        self.txn(|t| {
            let n: i64 = t.tx.query_row(
                "SELECT COUNT(*) FROM address_books WHERE account_id=?",
                [acct],
                |r| r.get(0),
            )?;
            if n == 0 {
                let book = t.next_id(acct, TY_ABOOK)?;
                t.tx.execute(
                    "INSERT INTO address_books (account_id, id, name, is_default) VALUES (?,?,?,1)",
                    params![acct, book as i64, DEFAULT_BOOK],
                )?;
                t.change(acct, TY_ABOOK, book, Kind::Created);
            }
            Ok(())
        })
    }
}

fn parse_book_props(
    o: &Map<String, Value>,
    creating: bool,
) -> Result<
    (
        Option<String>,
        Option<Option<String>>,
        Option<i64>,
        Option<Option<String>>,
    ),
    Value,
> {
    let (mut name, mut desc, mut sort, mut color) = (None, None, None, None);
    for (k, v) in o {
        match k.as_str() {
            "name" => {
                name = Some(
                    v.as_str()
                        .map(str::trim)
                        .filter(|n| {
                            !n.is_empty() && n.len() <= 255 && !n.chars().any(char::is_control)
                        })
                        .ok_or_else(|| {
                            invalid(&["name"], "a name of 1 to 255 characters is required")
                        })?
                        .to_string(),
                )
            }
            "description" => {
                desc = Some(match v {
                    Value::Null => None,
                    Value::String(d) if d.len() <= 4000 => Some(d.clone()),
                    _ => {
                        return Err(invalid(
                            &["description"],
                            "a text of up to 4000 characters or null",
                        ));
                    }
                })
            }
            "sortOrder" => {
                sort = Some(
                    v.as_u64()
                        .filter(|n| *n <= u32::MAX as u64)
                        .ok_or_else(|| invalid(&["sortOrder"], "a non-negative whole number"))?
                        as i64,
                )
            }
            // ponytail: subscription is accepted but not stored; every address book is reported subscribed.
            "isSubscribed" if v.is_boolean() => {}
            "color" => {
                color = Some(match v {
                    Value::Null => None,
                    Value::String(c) if c.len() <= 32 => Some(c.clone()),
                    _ => return Err(invalid(&["color"], "a short text or null")),
                })
            }
            "isDefault" => {
                return Err(invalid(
                    &["isDefault"],
                    "isDefault is set with onSuccessSetIsDefault",
                ));
            }
            k if k == "shareWith" || k.starts_with("shareWith/") => {
                return Err(invalid(&["shareWith"], "sharing is not supported"));
            }
            other => return Err(invalid(&[other], "unknown or read-only property")),
        }
    }
    if creating && name.is_none() {
        return Err(invalid(&["name"], "a name is required"));
    }
    Ok((name, desc, sort, color))
}

pub fn address_book_get(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_book(acct)?;
    let books = s.read(|c| load_books(c, acct))?;
    let keep: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let pick = |mut v: Value| {
        if let (Some(k), Some(o)) = (&keep, v.as_object_mut()) {
            o.retain(|name, _| name == "id" || k.contains(&name.as_str()));
        }
        v
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    match args["ids"].as_array() {
        None => list = books.iter().map(|b| pick(b.json())).collect(),
        Some(ids) => {
            for raw in ids.iter().filter_map(Value::as_str) {
                match parse_id('r', raw).and_then(|n| books.iter().find(|b| b.id == n)) {
                    Some(b) => list.push(pick(b.json())),
                    None => not_found.push(raw.to_string()),
                }
            }
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_ABOOK)?.to_string(), "list": list, "notFound": not_found}),
    )
}

pub fn address_book_set(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_book(acct)?;
    let old = s.state(acct, TY_ABOOK)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let remove_contents = args["onDestroyRemoveContents"].as_bool() == Some(true);
    let (mut created, mut not_created, mut updated, mut not_updated) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    let mut made: Map<String, Value> = Map::new();
    let mut default_changed: Vec<u64> = vec![];
    s.txn(|t| {
        for (cid, o) in args["create"].as_object().into_iter().flatten() {
            let count: i64 = t.tx.query_row("SELECT COUNT(*) FROM address_books WHERE account_id=?", [acct], |r| r.get(0))?;
            let res = o.as_object().ok_or_else(|| invalid(&["*"], "an object is required")).and_then(|m| parse_book_props(m, true));
            match res {
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                }
                Ok(_) if count >= MAX_BOOKS => {
                    not_created.insert(cid.clone(), json!({"type": "overQuota", "description": "too many address books"}));
                }
                Ok((name, desc, sort, color)) => {
                    let n = t.next_id(acct, TY_ABOOK)?;
                    t.tx.execute(
                        "INSERT INTO address_books (account_id, id, name, description, sort_order, color) VALUES (?,?,?,?,?,?)",
                        params![acct, n as i64, name, desc.flatten(), sort.unwrap_or(0), color.flatten()],
                    )?;
                    t.change(acct, TY_ABOOK, n, Kind::Created);
                    made.insert(cid.clone(), json!(id('r', n)));
                    created.insert(cid.clone(), json!({"id": id('r', n), "isDefault": false, "isSubscribed": true, "myRights": rights(false)}));
                }
            }
        }
        for (raw, patch) in args["update"].as_object().into_iter().flatten() {
            let cur = parse_id('r', raw).and_then(|n| t.tx.query_row("SELECT 1 FROM address_books WHERE account_id=? AND id=?", params![acct, n as i64], |_| Ok(n)).optional().ok().flatten());
            let Some(n) = cur else {
                not_updated.insert(raw.clone(), json!({"type": "notFound"}));
                continue;
            };
            match patch.as_object().ok_or_else(|| invalid(&["*"], "an object is required")).and_then(|m| parse_book_props(m, false)) {
                Err(e) => {
                    not_updated.insert(raw.clone(), e);
                }
                Ok((name, desc, sort, color)) => {
                    if let Some(v) = name {
                        t.tx.execute("UPDATE address_books SET name=? WHERE account_id=? AND id=?", params![v, acct, n as i64])?;
                    }
                    if let Some(v) = desc {
                        t.tx.execute("UPDATE address_books SET description=? WHERE account_id=? AND id=?", params![v, acct, n as i64])?;
                    }
                    if let Some(v) = sort {
                        t.tx.execute("UPDATE address_books SET sort_order=? WHERE account_id=? AND id=?", params![v, acct, n as i64])?;
                    }
                    if let Some(v) = color {
                        t.tx.execute("UPDATE address_books SET color=? WHERE account_id=? AND id=?", params![v, acct, n as i64])?;
                    }
                    t.change(acct, TY_ABOOK, n, Kind::Updated);
                    updated.insert(raw.clone(), Value::Null);
                }
            }
        }
        for raw in args["destroy"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let row = parse_id('r', raw).and_then(|n| t.tx.query_row("SELECT is_default FROM address_books WHERE account_id=? AND id=?", params![acct, n as i64], |r| r.get::<_, bool>(0)).optional().ok().flatten().map(|d| (n, d)));
            let Some((n, is_default)) = row else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let members: Vec<i64> = {
                let mut st = t.tx.prepare("SELECT contact_id FROM contact_books WHERE account_id=? AND book_id=?")?;
                st.query_map(params![acct, n as i64], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
            };
            if is_default {
                not_destroyed.insert(raw.to_string(), json!({"type": "forbidden", "description": "the default address book cannot be deleted; make another one the default first"}));
            } else if !members.is_empty() && !remove_contents {
                not_destroyed.insert(raw.to_string(), json!({"type": "addressBookHasContents"}));
            } else {
                // A card that is also in another book only leaves this one; a card that is nowhere else is deleted.
                for cidn in members {
                    t.tx.execute("DELETE FROM contact_books WHERE account_id=? AND contact_id=? AND book_id=?", params![acct, cidn, n as i64])?;
                    let left: i64 = t.tx.query_row("SELECT COUNT(*) FROM contact_books WHERE account_id=? AND contact_id=?", params![acct, cidn], |r| r.get(0))?;
                    if left == 0 {
                        t.tx.execute("DELETE FROM contacts WHERE account_id=? AND id=?", params![acct, cidn])?;
                        t.change(acct, TY_CONTACT, cidn as u64, Kind::Destroyed);
                    } else {
                        t.change(acct, TY_CONTACT, cidn as u64, Kind::Updated);
                    }
                }
                t.tx.execute("DELETE FROM address_books WHERE account_id=? AND id=?", params![acct, n as i64])?;
                t.change(acct, TY_ABOOK, n, Kind::Destroyed);
                destroyed.push(raw.to_string());
            }
        }
        if let Some(target) = args["onSuccessSetIsDefault"].as_str() {
            let resolved = made.get(target.trim_start_matches('#')).and_then(Value::as_str).filter(|_| target.starts_with('#')).unwrap_or(target);
            if let Some(n) = parse_id('r', resolved) {
                let prev: Option<i64> = t.tx.query_row("SELECT id FROM address_books WHERE account_id=? AND is_default=1", [acct], |r| r.get(0)).optional()?;
                if t.tx.query_row("SELECT 1 FROM address_books WHERE account_id=? AND id=?", params![acct, n as i64], |_| Ok(())).optional()?.is_some() && prev != Some(n as i64) {
                    t.tx.execute("UPDATE address_books SET is_default=0 WHERE account_id=?", [acct])?;
                    t.tx.execute("UPDATE address_books SET is_default=1 WHERE account_id=? AND id=?", params![acct, n as i64])?;
                    for b in prev.map(|p| p as u64).into_iter().chain([n]) {
                        t.change(acct, TY_ABOOK, b, Kind::Updated);
                        default_changed.push(b);
                    }
                }
            }
        }
        Ok(())
    })?;
    let new = s.state(acct, TY_ABOOK)?;
    let mut out = json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": new.to_string(), "created": nul(created), "updated": nul(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) }, "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)});
    // RFC 9610: changing the default is reported as an implicit AddressBook/set under the same call id.
    if !default_changed.is_empty() {
        let books = s.read(|c| load_books(c, acct))?;
        let upd: Map<String, Value> = books
            .iter()
            .filter(|b| default_changed.contains(&b.id))
            .map(|b| (id('r', b.id), json!({"isDefault": b.is_default})))
            .collect();
        out["__implicit"] = json!([["AddressBook/set", {"accountId": args["accountId"], "oldState": new.to_string(), "newState": new.to_string(), "updated": upd}]]);
    }
    Ok(out)
}

// ---- cards ----

/// A card as the client sees it: the stored JSContact object plus the server-owned properties.
struct Row {
    id: u64,
    uid: String,
    created: i64,
    updated: i64,
    card: Map<String, Value>,
    books: BTreeSet<u64>,
}

impl Row {
    fn json(&self) -> Value {
        let mut o = self.card.clone();
        o.insert("id".into(), json!(id('k', self.id)));
        o.insert("uid".into(), json!(self.uid));
        o.insert(
            "addressBookIds".into(),
            Value::Object(
                self.books
                    .iter()
                    .map(|b| (id('r', *b), Value::Bool(true)))
                    .collect(),
            ),
        );
        o.insert("created".into(), json!(rfc3339(self.created)));
        o.insert("updated".into(), json!(rfc3339(self.updated)));
        Value::Object(o)
    }
}

fn load_card(c: &Connection, acct: u32, n: u64) -> StoreResult<Option<Row>> {
    let row = c
        .query_row(
            "SELECT uid, card, created, updated FROM contacts WHERE account_id=? AND id=?",
            params![acct, n as i64],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((uid, card, created, updated)) = row else {
        return Ok(None);
    };
    let mut s =
        c.prepare("SELECT book_id FROM contact_books WHERE account_id=? AND contact_id=?")?;
    let books = s
        .query_map(params![acct, n as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(Some(Row {
        id: n,
        uid,
        created,
        updated,
        card: serde_json::from_str(&card)?,
        books,
    }))
}

/// The JSContact properties a client can break: wrong shapes are refused, unknown (vendor) properties are kept.
fn validate(card: &Map<String, Value>) -> Result<(), Vec<String>> {
    let mut bad: Vec<String> = vec![];
    let is_obj_of_obj = |v: &Value| {
        v.as_object()
            .is_some_and(|m| m.values().all(Value::is_object))
    };
    for (k, v) in card {
        let ok = match k.as_str() {
            "@type" => v == "Card",
            "version" | "language" | "prodId" => v.is_string(),
            "kind" => v.as_str().is_some_and(|k| KINDS.contains(&k)),
            "name" => v.is_object(),
            "speakToAs" | "relatedTo" => v.is_object(),
            k if MAPS.contains(&k) => is_obj_of_obj(v),
            "preferredLanguages" | "schedulingAddresses" => is_obj_of_obj(v),
            k if SETS.contains(&k) => v
                .as_object()
                .is_some_and(|m| m.values().all(|x| x == &Value::Bool(true))),
            _ => true,
        };
        if !ok {
            bad.push(k.clone());
        }
    }
    if bad.is_empty() { Ok(()) } else { Err(bad) }
}

/// Lowercase search text: (name, email, phone, organization, everything).
fn texts(card: &Map<String, Value>) -> (String, String, String, String, String) {
    let strs = |prop: &str, field: &str| -> Vec<String> {
        card.get(prop)
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|o| o.get(field).and_then(Value::as_str))
            .map(str::to_lowercase)
            .collect()
    };
    let mut name: Vec<String> = card
        .get("name")
        .and_then(|n| n.get("full"))
        .and_then(Value::as_str)
        .map(str::to_lowercase)
        .into_iter()
        .collect();
    name.extend(
        card.get("name")
            .and_then(|n| n.get("components"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("value").and_then(Value::as_str))
            .map(str::to_lowercase),
    );
    name.extend(strs("nicknames", "name"));
    let email = strs("emails", "address");
    let phone = strs("phones", "number");
    let mut org = strs("organizations", "name");
    org.extend(
        card.get("organizations")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values())
            .flat_map(|o| {
                o.get("units")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
            })
            .filter_map(|u| u.get("name").and_then(Value::as_str))
            .map(str::to_lowercase),
    );
    let mut all: Vec<String> = name
        .iter()
        .chain(&email)
        .chain(&phone)
        .chain(&org)
        .cloned()
        .collect();
    all.extend(strs("titles", "name"));
    all.extend(strs("notes", "note"));
    all.extend(strs("addresses", "full"));
    all.extend(strs("onlineServices", "uri"));
    all.extend(
        card.get("addresses")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values())
            .flat_map(|a| {
                a.get("components")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
            })
            .filter_map(|c| c.get("value").and_then(Value::as_str))
            .map(str::to_lowercase),
    );
    all.extend(
        card.get("keywords")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.keys())
            .map(|k| k.to_lowercase()),
    );
    let j = |v: Vec<String>| v.join(" ");
    (j(name), j(email), j(phone), j(org), j(all))
}

/// Apply one key of a JMAP patch (RFC 8620 §5.3) to the card with its server-owned properties. Intermediate objects must exist.
fn patch_doc(doc: &mut Map<String, Value>, key: &str, val: Value) -> Result<(), ()> {
    let parts: Vec<String> = key
        .split('/')
        .map(|p| p.replace("~1", "/").replace("~0", "~"))
        .collect();
    let (last, parents) = parts.split_last().ok_or(())?;
    let target = match parents.split_first() {
        None => doc,
        Some((first, rest)) => {
            let mut cur = doc.get_mut(first).ok_or(())?;
            for p in rest {
                cur = cur.as_object_mut().ok_or(())?.get_mut(p).ok_or(())?;
            }
            cur.as_object_mut().ok_or(())?
        }
    };
    if val.is_null() {
        target.remove(last);
    } else {
        target.insert(last.clone(), val);
    }
    Ok(())
}

/// Book ids named by an `addressBookIds` map; an error value if it is malformed, names no book, or a book that does not exist.
fn book_ids(v: &Value, have: &BTreeSet<u64>) -> Result<BTreeSet<u64>, Value> {
    let m = v
        .as_object()
        .ok_or_else(|| invalid(&["addressBookIds"], "a map of address book ids"))?;
    let mut out = BTreeSet::new();
    for (k, on) in m {
        if on == &Value::Bool(true) {
            let n = parse_id('r', k)
                .filter(|n| have.contains(n))
                .ok_or_else(|| invalid(&["addressBookIds"], "no such address book"))?;
            out.insert(n);
        }
    }
    if out.is_empty() {
        return Err(invalid(
            &["addressBookIds"],
            "Contact has to belong to at least one address book",
        ));
    }
    Ok(out)
}

fn write_card(
    t: &mut Txn,
    acct: u32,
    n: u64,
    uid: &str,
    card: &Map<String, Value>,
    books: &BTreeSet<u64>,
    created: i64,
    updated: i64,
    new: bool,
) -> StoreResult<()> {
    let (name, email, phone, org, all) = texts(card);
    let kind = card
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("individual");
    let text = serde_json::to_string(card)?;
    if new {
        t.tx.execute(
            "INSERT INTO contacts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                acct, n as i64, uid, kind, text, created, updated, name, email, phone, org, all
            ],
        )?;
    } else {
        t.tx.execute(
            "UPDATE contacts SET kind=?, card=?, updated=?, name_t=?, email_t=?, phone_t=?, org_t=?, text_t=? WHERE account_id=? AND id=?",
            params![kind, text, updated, name, email, phone, org, all, acct, n as i64],
        )?;
        t.tx.execute(
            "DELETE FROM contact_books WHERE account_id=? AND contact_id=?",
            params![acct, n as i64],
        )?;
    }
    for b in books {
        t.tx.execute(
            "INSERT INTO contact_books VALUES (?,?,?)",
            params![acct, n as i64, *b as i64],
        )?;
    }
    Ok(())
}

pub fn contact_set(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_book(acct)?;
    let old = s.state(acct, TY_CONTACT)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let (mut created, mut not_created, mut updated, mut not_updated) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    s.txn(|t| {
        let have: BTreeSet<u64> = load_books(&t.tx, acct)?.into_iter().map(|b| b.id).collect();
        for (cid, o) in args["create"].as_object().into_iter().flatten() {
            let res = (|| -> Result<(String, Map<String, Value>, BTreeSet<u64>), Value> {
                let mut card = o.as_object().cloned().ok_or_else(|| invalid(&["*"], "an object is required"))?;
                let books = book_ids(card.get("addressBookIds").unwrap_or(&Value::Null), &have)?;
                let uid = match card.get("uid") {
                    None | Some(Value::Null) => format!("urn:uuid:{}", uuid()),
                    Some(Value::String(u)) if !u.is_empty() && u.len() <= 255 => u.clone(),
                    _ => return Err(invalid(&["uid"], "a uid of 1 to 255 characters")),
                };
                for k in ["id", "uid", "addressBookIds", "created", "updated"] {
                    card.remove(k); // server-owned
                }
                card.entry("@type").or_insert(json!("Card"));
                card.entry("version").or_insert(json!("1.0"));
                validate(&card).map_err(|p| json!({"type": "invalidProperties", "properties": p}))?;
                if serde_json::to_string(&card).map_or(0, |s| s.len()) > MAX_CARD {
                    return Err(json!({"type": "tooLarge"}));
                }
                Ok((uid, card, books))
            })();
            match res {
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                }
                Ok((uid, card, books)) => {
                    let dup = t.tx.query_row("SELECT 1 FROM contacts WHERE account_id=? AND uid=?", params![acct, uid], |_| Ok(())).optional()?.is_some();
                    if dup {
                        not_created.insert(cid.clone(), invalid(&["uid"], "a contact with that uid exists"));
                        continue;
                    }
                    let (n, ts) = (t.next_id(acct, TY_CONTACT)?, now());
                    write_card(t, acct, n, &uid, &card, &books, ts, ts, true)?;
                    t.change(acct, TY_CONTACT, n, Kind::Created);
                    created.insert(cid.clone(), json!({"id": id('k', n), "uid": uid, "created": rfc3339(ts), "updated": rfc3339(ts)}));
                }
            }
        }
        for (raw, patch) in args["update"].as_object().into_iter().flatten() {
            let Some(cur) = parse_id('k', raw).map(|n| load_card(&t.tx, acct, n)).transpose()?.flatten() else {
                not_updated.insert(raw.clone(), json!({"type": "notFound"}));
                continue;
            };
            let res = (|| -> Result<(Map<String, Value>, BTreeSet<u64>), Value> {
                let Some(p) = patch.as_object() else { return Err(invalid(&["*"], "an object is required")) };
                let mut doc = cur.json().as_object().cloned().unwrap_or_default();
                for (k, v) in p {
                    // The server's own properties may be echoed back unchanged but never changed.
                    if let Some(prop @ ("id" | "uid" | "created" | "updated")) = Some(k.as_str()) {
                        if doc.get(prop) != Some(v) {
                            return Err(invalid(&[prop], &format!("The {prop} property cannot be changed.")));
                        }
                        continue;
                    }
                    patch_doc(&mut doc, k, v.clone()).map_err(|_| json!({"type": "invalidPatch", "description": format!("cannot apply {k}")}))?;
                }
                let books = book_ids(doc.get("addressBookIds").unwrap_or(&Value::Null), &have)?;
                for k in ["id", "uid", "addressBookIds", "created", "updated"] {
                    doc.remove(k);
                }
                doc.entry("@type").or_insert(json!("Card"));
                validate(&doc).map_err(|p| json!({"type": "invalidProperties", "properties": p}))?;
                if serde_json::to_string(&doc).map_or(0, |s| s.len()) > MAX_CARD {
                    return Err(json!({"type": "tooLarge"}));
                }
                Ok((doc, books))
            })();
            match res {
                Err(e) => {
                    not_updated.insert(raw.clone(), e);
                }
                Ok((card, books)) => {
                    let ts = now();
                    write_card(t, acct, cur.id, &cur.uid, &card, &books, cur.created, ts, false)?;
                    t.change(acct, TY_CONTACT, cur.id, Kind::Updated);
                    updated.insert(raw.clone(), json!({"updated": rfc3339(ts)}));
                }
            }
        }
        for raw in args["destroy"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let n = parse_id('k', raw);
            let gone = match n {
                Some(n) => {
                    crate::softdelete::keep(&t.tx, acct, "contact", n as i64, crate::store::now())?; // a no-op unless the domain keeps audit copies
                    t.tx.execute("DELETE FROM contact_books WHERE account_id=? AND contact_id=?", params![acct, n as i64])?;
                    t.tx.execute("DELETE FROM contacts WHERE account_id=? AND id=?", params![acct, n as i64])? > 0
                }
                None => false,
            };
            if gone {
                t.change(acct, TY_CONTACT, n.unwrap_or(0), Kind::Destroyed);
                destroyed.push(raw.to_string());
            } else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
            }
        }
        Ok(())
    })?;
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_CONTACT)?.to_string(), "created": nul(created), "updated": nul(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) }, "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}

/// A random RFC 4122 version 4 UUID.
fn uuid() -> String {
    let mut b = crate::store::random_bytes(16).unwrap_or_else(|_| vec![0; 16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

pub fn contact_get(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_book(acct)?;
    let keep: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let pick = |mut v: Value| {
        if let (Some(k), Some(o)) = (&keep, v.as_object_mut()) {
            o.retain(|name, _| name == "id" || k.contains(&name.as_str()));
        }
        v
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    s.read(|c| {
        match args["ids"].as_array() {
            None => {
                let mut st =
                    c.prepare("SELECT id FROM contacts WHERE account_id=? ORDER BY id LIMIT ?")?;
                let ids: Vec<i64> = st
                    .query_map(params![acct, MAX_OBJECTS as i64], |r| r.get(0))?
                    .collect::<std::result::Result<_, _>>()?;
                for n in ids {
                    if let Some(r) = load_card(c, acct, n as u64)? {
                        list.push(pick(r.json()));
                    }
                }
            }
            Some(ids) if ids.len() > MAX_OBJECTS => return Err("too many ids".into()),
            Some(ids) => {
                for raw in ids.iter().filter_map(Value::as_str) {
                    match parse_id('k', raw)
                        .map(|n| load_card(c, acct, n))
                        .transpose()?
                        .flatten()
                    {
                        Some(r) => list.push(pick(r.json())),
                        None => not_found.push(raw.to_string()),
                    }
                }
            }
        }
        Ok(())
    })
    .map_err(|e| {
        if e.to_string() == "too many ids" {
            MErr("requestTooLarge", "too many ids".into())
        } else {
            MErr::from(e)
        }
    })?;
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_CONTACT)?.to_string(), "list": list, "notFound": not_found}),
    )
}

// ---- query ----

fn like(s: &str) -> String {
    format!(
        "%{}%",
        s.to_lowercase()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

fn filter_sql(f: &Value, p: &mut Vec<Sql>) -> Result<String, MErr> {
    let o = f
        .as_object()
        .ok_or_else(|| bad("filter must be an object"))?;
    if let Some(op) = o.get("operator") {
        let parts = o["conditions"]
            .as_array()
            .ok_or_else(|| bad("conditions"))?
            .iter()
            .map(|c| filter_sql(c, p))
            .collect::<Result<Vec<_>, _>>()?;
        if parts.is_empty() {
            return Ok("1".into());
        }
        return Ok(match op.as_str() {
            Some("AND") => format!("({})", parts.join(" AND ")),
            Some("OR") => format!("({})", parts.join(" OR ")),
            Some("NOT") => format!("NOT ({})", parts.join(" OR ")),
            _ => return Err(bad("operator")),
        });
    }
    let mut c: Vec<String> = vec![];
    let text = |p: &mut Vec<Sql>, col: &str, v: &Value| -> Result<String, MErr> {
        p.push(Sql::Text(like(
            v.as_str()
                .ok_or_else(|| bad("filter value must be a string"))?,
        )));
        Ok(format!("c.{col} LIKE ? ESCAPE '\\'"))
    };
    let component = |p: &mut Vec<Sql>, kind: &str, v: &Value| -> Result<String, MErr> {
        p.push(Sql::Text(kind.into()));
        p.push(Sql::Text(like(
            v.as_str()
                .ok_or_else(|| bad("filter value must be a string"))?,
        )));
        Ok("EXISTS (SELECT 1 FROM json_each(c.card, '$.name.components') j WHERE json_extract(j.value, '$.kind') = ? AND lower(json_extract(j.value, '$.value')) LIKE ? ESCAPE '\\')".into())
    };
    let date = |p: &mut Vec<Sql>, v: &Value, col: &str, op: &str| -> Result<String, MErr> {
        p.push(Sql::Integer(
            parse_rfc3339(v.as_str().unwrap_or("")).ok_or_else(|| bad("date"))?,
        ));
        Ok(format!("c.{col} {op} ?"))
    };
    for (k, v) in o {
        c.push(match k.as_str() {
            "inAddressBook" => {
                p.push(Sql::Integer(parse_id('r', v.as_str().unwrap_or("")).ok_or_else(|| bad("inAddressBook"))? as i64));
                "EXISTS (SELECT 1 FROM contact_books b WHERE b.account_id=c.account_id AND b.contact_id=c.id AND b.book_id=?)".into()
            }
            "uid" => {
                p.push(Sql::Text(v.as_str().ok_or_else(|| bad("uid"))?.to_string()));
                "c.uid = ?".into()
            }
            "kind" => {
                p.push(Sql::Text(v.as_str().ok_or_else(|| bad("kind"))?.to_string()));
                "c.kind = ?".into()
            }
            "hasMember" => {
                p.push(Sql::Text(v.as_str().ok_or_else(|| bad("hasMember"))?.to_string()));
                "EXISTS (SELECT 1 FROM json_each(c.card, '$.members') j WHERE j.key = ?)".into()
            }
            "text" => text(p, "text_t", v)?,
            "name" => text(p, "name_t", v)?,
            "email" => text(p, "email_t", v)?,
            "phone" => text(p, "phone_t", v)?,
            "organization" => text(p, "org_t", v)?,
            "name/given" => component(p, "given", v)?,
            "name/surname" => component(p, "surname", v)?,
            "createdAfter" => date(p, v, "created", ">=")?,
            "createdBefore" => date(p, v, "created", "<")?,
            "updatedAfter" => date(p, v, "updated", ">=")?,
            "updatedBefore" => date(p, v, "updated", "<")?,
            _ => return Err(MErr("unsupportedFilter", format!("unsupported filter {k}"))),
        });
    }
    Ok(if c.is_empty() {
        "1".into()
    } else {
        format!("({})", c.join(" AND "))
    })
}

fn order_sql(args: &Value) -> Result<String, MErr> {
    let sorts = match &args["sort"] {
        Value::Array(a) if !a.is_empty() => a.clone(),
        _ => return Ok("c.id".into()),
    };
    let comp = |kind: &str| {
        format!(
            "(SELECT lower(json_extract(j.value, '$.value')) FROM json_each(c.card, '$.name.components') j WHERE json_extract(j.value, '$.kind') = '{kind}' LIMIT 1)"
        )
    };
    let mut parts = vec![];
    for s in sorts {
        let col = match s["property"].as_str() {
            Some("created") => "c.created".to_string(),
            Some("updated") => "c.updated".to_string(),
            Some("name/given") => comp("given"),
            Some("name/surname") => comp("surname"),
            _ => return Err(MErr("unsupportedSort", "unsupported sort property".into())),
        };
        parts.push(format!(
            "{col} {}",
            if s["isAscending"].as_bool().unwrap_or(true) {
                "ASC"
            } else {
                "DESC"
            }
        ));
    }
    parts.push("c.id".into());
    Ok(parts.join(", "))
}

pub fn contact_query(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_book(acct)?;
    let mut p = vec![Sql::Integer(acct as i64)];
    let filt = match &args["filter"] {
        Value::Null => "1".to_string(),
        f => filter_sql(f, &mut p)?,
    };
    let order = order_sql(args)?;
    let where_ = format!("c.account_id = ? AND {filt}");
    let pos = args["position"].as_i64().unwrap_or(0);
    let limit = args["limit"]
        .as_u64()
        .unwrap_or(MAX_OBJECTS as u64)
        .min(MAX_OBJECTS as u64);
    let (ids, total, position) = s.read(|c| {
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM contacts c WHERE {where_}"),
            params_from_iter(p.iter()),
            |r| r.get(0),
        )?;
        let position = if pos < 0 { (total + pos).max(0) } else { pos };
        let mut q = p.clone();
        q.push(Sql::Integer(limit as i64));
        q.push(Sql::Integer(position));
        let mut st = c.prepare(&format!(
            "SELECT c.id FROM contacts c WHERE {where_} ORDER BY {order} LIMIT ? OFFSET ?"
        ))?;
        let ids: Vec<u64> = st
            .query_map(params_from_iter(q.iter()), |r| {
                Ok(r.get::<_, i64>(0)? as u64)
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok((ids, total, position))
    })?;
    // `total` is sent even when not asked for: Bulwark reads it to know when to stop paging.
    Ok(
        json!({"accountId": args["accountId"], "queryState": s.state(acct, TY_CONTACT)?.to_string(), "canCalculateChanges": false, "position": position,
        "ids": ids.into_iter().map(|i| id('k', i)).collect::<Vec<_>>(), "total": total}),
    )
}
