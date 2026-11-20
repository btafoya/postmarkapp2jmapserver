//! JMAP FileNode (draft-ietf-jmap-filenode): a tree of folders and files whose content is an uploaded blob.
//! Written to what Bulwark's client uses: get, query, set (create, rename, move, replace content, destroy). A folder is a node without a blob.
use crate::{
    jmap_mail::{M, MErr, bad, id, parse_id, parse_rfc3339, rfc3339},
    store::{Kind, Result as StoreResult, Store, TY_FILENODE, Txn, now},
};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as Sql};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub const CAPABILITY: &str = "urn:ietf:params:jmap:filenode";
const MAX_NAME_BYTES: usize = 255;
const MAX_DEPTH: usize = 32;
const MAX_OBJECTS: usize = 500;
/// Query pages can be larger than get batches: they are ids only.
const MAX_QUERY: usize = 5000;
/// Characters a name may not contain (besides control characters).
const FORBIDDEN_CHARS: &str = "/\\";
/// Reserved device names, matched ignoring case against the whole name and the part before its first dot.
const FORBIDDEN_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Naming rules and limits. `supportedNodeTypes` is left out on purpose: its absence makes Bulwark use the older create shape
/// (`type` and `blobId`, a node without a blob is a folder), which this server follows; the newer `@type`/`mediaType` shape is accepted too.
pub fn capability() -> Value {
    json!({"maxFileNodeDepth": MAX_DEPTH, "maxSizeFileNodeName": MAX_NAME_BYTES, "forbiddenNameChars": FORBIDDEN_CHARS, "forbiddenNodeNames": FORBIDDEN_NAMES})
}

fn invalid(prop: &str, why: &str) -> Value {
    json!({"type": "invalidProperties", "properties": [prop], "description": why})
}

fn nul(m: Map<String, Value>) -> Value {
    if m.is_empty() {
        Value::Null
    } else {
        Value::Object(m)
    }
}

/// Why a name is not acceptable, if it is not.
fn name_problem(n: &str) -> Option<String> {
    if n.is_empty() || n == "." || n == ".." {
        return Some("a name is required".into());
    }
    if n.len() > MAX_NAME_BYTES {
        return Some(format!("a name is at most {MAX_NAME_BYTES} bytes"));
    }
    if n.chars()
        .any(|c| c.is_control() || FORBIDDEN_CHARS.contains(c))
    {
        return Some("the name contains a character that is not allowed".into());
    }
    let lower = n.to_lowercase();
    let stem = lower.split('.').next().unwrap_or("");
    if FORBIDDEN_NAMES.contains(&lower.as_str()) || FORBIDDEN_NAMES.contains(&stem) {
        return Some("that name is reserved".into());
    }
    None
}

#[derive(Clone)]
struct Node {
    id: u64,
    parent: u64,
    name: String,
    blob: Option<String>,
    media: Option<String>,
    size: i64,
    created: i64,
    modified: i64,
}

impl Node {
    fn is_dir(&self) -> bool {
        self.blob.is_none()
    }

    fn json(&self) -> Value {
        let dir = self.is_dir();
        json!({"id": id('f', self.id), "parentId": if self.parent == 0 { Value::Null } else { json!(id('f', self.parent)) }, "name": self.name,
            "blobId": self.blob, "type": self.media, "mediaType": self.media, "size": self.size, "created": rfc3339(self.created), "modified": rfc3339(self.modified),
            "nodeType": if dir { "directory" } else { "file" }, "@type": if dir { "Directory" } else { "File" }, "shareWith": null,
            // Both rights vocabularies, since Bulwark reads whichever the server's capability implies.
            "myRights": {"mayRead": true, "mayAddChildren": dir, "mayRename": true, "mayDelete": true, "mayModifyContent": !dir, "mayShare": false, "mayWrite": true}})
    }
}

const COLS: &str = "id, parent_id, name, blob_id, media_type, size, created, modified";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Node> {
    Ok(Node {
        id: r.get::<_, i64>(0)? as u64,
        parent: r.get::<_, i64>(1)? as u64,
        name: r.get(2)?,
        blob: r.get(3)?,
        media: r.get(4)?,
        size: r.get(5)?,
        created: r.get(6)?,
        modified: r.get(7)?,
    })
}

fn load(c: &Connection, acct: u32, n: u64) -> StoreResult<Option<Node>> {
    Ok(c.query_row(
        &format!("SELECT {COLS} FROM file_nodes WHERE account_id=? AND id=?"),
        params![acct, n as i64],
        row,
    )
    .optional()?)
}

/// Number of folders from the root down to and including `parent` (0 = the root itself).
fn depth_of(c: &Connection, acct: u32, mut parent: u64) -> StoreResult<usize> {
    let mut d = 0;
    while parent != 0 && d <= MAX_DEPTH {
        parent = load(c, acct, parent)?.map_or(0, |n| n.parent);
        d += 1;
    }
    Ok(d)
}

/// How many levels of folders sit below `n` (0 for a file or an empty folder).
fn height_of(c: &Connection, acct: u32, n: u64) -> StoreResult<usize> {
    let mut h = 0;
    let mut level = vec![n as i64];
    while !level.is_empty() && h <= MAX_DEPTH {
        let mut next = vec![];
        for p in &level {
            let mut s = c.prepare(
                "SELECT id FROM file_nodes WHERE account_id=? AND parent_id=? AND blob_id IS NULL",
            )?;
            next.extend(
                s.query_map(params![acct, p], |r| r.get::<_, i64>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?,
            );
        }
        if !next.is_empty() {
            h += 1;
        }
        level = next;
    }
    Ok(h)
}

fn is_inside(c: &Connection, acct: u32, mut node: u64, ancestor: u64) -> StoreResult<bool> {
    for _ in 0..=MAX_DEPTH + 1 {
        if node == ancestor {
            return Ok(true);
        }
        match load(c, acct, node)? {
            Some(n) if n.parent != 0 => node = n.parent,
            _ => return Ok(false),
        }
    }
    Ok(false)
}

fn name_taken(
    c: &Connection,
    acct: u32,
    parent: u64,
    name: &str,
    except: Option<u64>,
) -> StoreResult<bool> {
    let hit = c.query_row("SELECT id FROM file_nodes WHERE account_id=? AND parent_id=? AND name=? COLLATE NOCASE", params![acct, parent as i64, name], |r| r.get::<_, i64>(0)).optional()?;
    Ok(hit.is_some_and(|h| Some(h as u64) != except))
}

/// `report.pdf` taken: `report (1).pdf`, `report (2).pdf`, ...
fn numbered(
    c: &Connection,
    acct: u32,
    parent: u64,
    name: &str,
    except: Option<u64>,
) -> StoreResult<String> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for n in 1..1000 {
        let suffix = format!(" ({n})");
        // The stem is cut to make room. If the extension alone leaves (almost) none, the whole name is treated as the stem instead,
        // so the cut always has room: this must never loop, it runs while the store's lock is held.
        let (s, e) = if MAX_NAME_BYTES > suffix.len() + ext.len() + 4 {
            (stem, ext)
        } else {
            (name, "")
        };
        let room = MAX_NAME_BYTES - suffix.len() - e.len();
        let mut end = s.len().min(room);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        let candidate = format!("{}{suffix}{e}", &s[..end]);
        if !name_taken(c, acct, parent, &candidate, except)? {
            return Ok(candidate);
        }
    }
    Err("no free name".into())
}

/// An uploaded blob a node may point at: its size and recorded media type. Looked up before the transaction, which holds the store's lock.
fn upload_info(s: &Store, acct: u32, blob: &str) -> StoreResult<Option<(i64, String)>> {
    s.read(|c| {
        Ok(c.query_row(
            "SELECT size, type FROM uploads WHERE account_id=? AND blob_id=?",
            params![acct, blob],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
    })
}

pub fn get(s: &Store, acct: u32, args: &Value) -> M {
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
                let n: i64 = c.query_row(
                    "SELECT COUNT(*) FROM file_nodes WHERE account_id=?",
                    [acct],
                    |r| r.get(0),
                )?;
                if n as usize > MAX_OBJECTS {
                    // Bulwark answers this by paging FileNode/query and getting in batches.
                    return Err("requestTooLarge".into());
                }
                let mut st = c.prepare(&format!(
                    "SELECT {COLS} FROM file_nodes WHERE account_id=? ORDER BY id"
                ))?;
                for n in st.query_map([acct], row)? {
                    list.push(pick(n?.json()));
                }
            }
            Some(ids) if ids.len() > MAX_OBJECTS => return Err("requestTooLarge".into()),
            Some(ids) => {
                for raw in ids.iter().filter_map(Value::as_str) {
                    match parse_id('f', raw)
                        .map(|n| load(c, acct, n))
                        .transpose()?
                        .flatten()
                    {
                        Some(n) => list.push(pick(n.json())),
                        None => not_found.push(raw.to_string()),
                    }
                }
            }
        }
        Ok(())
    })
    .map_err(|e| {
        if e.to_string() == "requestTooLarge" {
            MErr(
                "requestTooLarge",
                "ask for fewer nodes, or page with FileNode/query".into(),
            )
        } else {
            MErr::from(e)
        }
    })?;
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_FILENODE)?.to_string(), "list": list, "notFound": not_found}),
    )
}

// ---- query ----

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
    for (k, v) in o {
        c.push(match k.as_str() {
            "parentId" => match v {
                Value::Null => "n.parent_id = 0".into(),
                Value::String(s) => {
                    p.push(Sql::Integer(
                        parse_id('f', s).ok_or_else(|| bad("parentId"))? as i64,
                    ));
                    "n.parent_id = ?".into()
                }
                _ => return Err(bad("parentId")),
            },
            "name" => {
                p.push(Sql::Text(
                    v.as_str().ok_or_else(|| bad("name"))?.to_string(),
                ));
                "n.name = ? COLLATE NOCASE".into()
            }
            "type" => {
                p.push(Sql::Text(
                    v.as_str().ok_or_else(|| bad("type"))?.to_lowercase(),
                ));
                "lower(n.media_type) = ?".into()
            }
            "hasBlobId" => format!(
                "n.blob_id IS {}NULL",
                if v.as_bool().ok_or_else(|| bad("hasBlobId"))? {
                    "NOT "
                } else {
                    ""
                }
            ),
            "minSize" | "maxSize" => {
                p.push(Sql::Integer(v.as_i64().ok_or_else(|| bad("size"))?));
                format!("n.size {} ?", if k == "minSize" { ">=" } else { "<" })
            }
            "modifiedAfter" | "modifiedBefore" => {
                p.push(Sql::Integer(
                    parse_rfc3339(v.as_str().unwrap_or("")).ok_or_else(|| bad("date"))?,
                ));
                format!(
                    "n.modified {} ?",
                    if k == "modifiedAfter" { ">=" } else { "<" }
                )
            }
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
        _ => return Ok("n.id".into()),
    };
    let mut parts = vec![];
    for s in sorts {
        let col = match s["property"].as_str() {
            Some("name") => "n.name COLLATE NOCASE",
            Some("size") => "n.size",
            Some("created") => "n.created",
            Some("modified") => "n.modified",
            Some("type") => "n.media_type",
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
    parts.push("n.id".into());
    Ok(parts.join(", "))
}

pub fn query(s: &Store, acct: u32, args: &Value) -> M {
    let mut p = vec![Sql::Integer(acct as i64)];
    let filt = match &args["filter"] {
        Value::Null => "1".to_string(),
        f => filter_sql(f, &mut p)?,
    };
    let order = order_sql(args)?;
    let where_ = format!("n.account_id = ? AND {filt}");
    let pos = args["position"].as_i64().unwrap_or(0);
    let limit = args["limit"]
        .as_u64()
        .unwrap_or(MAX_QUERY as u64)
        .min(MAX_QUERY as u64);
    let (ids, total, position) = s.read(|c| {
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM file_nodes n WHERE {where_}"),
            params_from_iter(p.iter()),
            |r| r.get(0),
        )?;
        let position = if pos < 0 { (total + pos).max(0) } else { pos };
        let mut q = p.clone();
        q.extend([Sql::Integer(limit as i64), Sql::Integer(position)]);
        let mut st = c.prepare(&format!(
            "SELECT n.id FROM file_nodes n WHERE {where_} ORDER BY {order} LIMIT ? OFFSET ?"
        ))?;
        let ids: Vec<u64> = st
            .query_map(params_from_iter(q.iter()), |r| {
                Ok(r.get::<_, i64>(0)? as u64)
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok((ids, total, position))
    })?;
    Ok(
        json!({"accountId": args["accountId"], "queryState": s.state(acct, TY_FILENODE)?.to_string(), "canCalculateChanges": false, "position": position,
        "ids": ids.into_iter().map(|i| id('f', i)).collect::<Vec<_>>(), "total": total}),
    )
}

// ---- set ----

/// Properties a client may send. Several are accepted only so that a whole node echoed back does not fail.
const WRITABLE: [&str; 13] = [
    "name",
    "parentId",
    "blobId",
    "type",
    "mediaType",
    "@type",
    "size",
    "created",
    "modified",
    "accessed",
    "executable",
    "isSubscribed",
    "nodeType",
];

fn parent_of(v: Option<&Value>) -> Result<u64, Value> {
    match v {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(s)) => {
            parse_id('f', s).ok_or_else(|| invalid("parentId", "no such folder"))
        }
        _ => Err(invalid("parentId", "a folder id or null")),
    }
}

fn media_of(o: &Map<String, Value>, fallback: &str) -> Result<String, Value> {
    match o.get("type").or_else(|| o.get("mediaType")) {
        None | Some(Value::Null) => Ok(fallback.to_string()),
        Some(Value::String(t)) if !t.is_empty() && t.len() <= 255 && t.contains('/') => {
            Ok(t.clone())
        }
        _ => Err(invalid("type", "a media type such as text/plain")),
    }
}

pub fn set(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.state(acct, TY_FILENODE)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let rename = args["onExists"].as_str() == Some("rename");
    let remove_children = args["onDestroyRemoveChildren"].as_bool() == Some(true);
    // Blobs are looked up before the transaction opens: it holds the store's lock.
    let mut blobs: HashMap<String, Option<(i64, String)>> = HashMap::new();
    for o in args["create"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .chain(
            args["update"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values()),
        )
    {
        if let Some(b) = o["blobId"].as_str() {
            if !blobs.contains_key(b) {
                blobs.insert(b.to_string(), upload_info(s, acct, b)?);
            }
        }
    }
    let quota = s.quota(acct)?;
    let (mut created, mut not_created, mut updated, mut not_updated) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    s.txn(|t| {
        // Read inside the transaction, under the lock that protects the inserts below: two uploads cannot both pass a check made before either was written.
        let mut used = if quota.is_some() { crate::jmap_account::used_bytes_in(&t.tx, acct)? } else { 0 };
        for (cid, o) in args["create"].as_object().into_iter().flatten() {
            match create_one(t, acct, o, rename, &blobs, quota, &mut used)? {
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                }
                Ok(n) => {
                    created.insert(cid.clone(), json!({"id": id('f', n.id), "name": n.name, "blobId": n.blob, "type": n.media, "size": n.size, "created": rfc3339(n.created), "modified": rfc3339(n.modified)}));
                }
            }
        }
        for (raw, patch) in args["update"].as_object().into_iter().flatten() {
            match update_one(t, acct, raw, patch, rename, &blobs, quota, &mut used)? {
                Err(e) => {
                    not_updated.insert(raw.clone(), e);
                }
                Ok(extra) => {
                    updated.insert(raw.clone(), extra);
                }
            }
        }
        for raw in args["destroy"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let Some(n) = parse_id('f', raw).map(|n| load(&t.tx, acct, n)).transpose()?.flatten() else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let kids: i64 = t.tx.query_row("SELECT COUNT(*) FROM file_nodes WHERE account_id=? AND parent_id=?", params![acct, n.id as i64], |r| r.get(0))?;
            if kids > 0 && !remove_children {
                not_destroyed.insert(raw.to_string(), json!({"type": "nodeHasChildren"}));
                continue;
            }
            // The node and everything below it, deepest first.
            let mut doomed = vec![n.id];
            let mut at = 0;
            while at < doomed.len() {
                let mut st = t.tx.prepare("SELECT id FROM file_nodes WHERE account_id=? AND parent_id=?")?;
                let below: Vec<i64> = st.query_map(params![acct, doomed[at] as i64], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
                doomed.extend(below.into_iter().map(|i| i as u64));
                at += 1;
            }
            for d in doomed.into_iter().rev() {
                t.tx.execute("DELETE FROM file_nodes WHERE account_id=? AND id=?", params![acct, d as i64])?;
                t.change(acct, TY_FILENODE, d, Kind::Destroyed);
            }
            destroyed.push(raw.to_string());
        }
        Ok(())
    })?;
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_FILENODE)?.to_string(), "created": nul(created), "updated": nul(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) }, "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}

/// Checks shared by create and update for a node that gets (new) content: the blob exists and fits the quota.
fn content(
    blobs: &HashMap<String, Option<(i64, String)>>,
    blob: &Value,
    quota: Option<u64>,
    used: &mut u64,
    replacing: i64,
) -> Result<(String, i64, String), Value> {
    let b = blob
        .as_str()
        .ok_or_else(|| invalid("blobId", "a blob id"))?;
    let (size, ty) = blobs
        .get(b)
        .cloned()
        .flatten()
        .ok_or_else(|| json!({"type": "blobNotFound"}))?;
    if quota.is_some_and(|q| used.saturating_sub(replacing.max(0) as u64) + size as u64 > q) {
        return Err(json!({"type": "overQuota"}));
    }
    Ok((b.to_string(), size, ty))
}

fn create_one(
    t: &mut Txn,
    acct: u32,
    o: &Value,
    rename: bool,
    blobs: &HashMap<String, Option<(i64, String)>>,
    quota: Option<u64>,
    used: &mut u64,
) -> StoreResult<Result<Node, Value>> {
    let Some(m) = o.as_object() else {
        return Ok(Err(invalid("*", "an object is required")));
    };
    if let Some(k) = m.keys().find(|k| !WRITABLE.contains(&k.as_str())) {
        return Ok(Err(if k == "shareWith" || k.starts_with("shareWith/") {
            invalid("shareWith", "sharing is not supported")
        } else {
            invalid(k, "unknown or read-only property")
        }));
    }
    let Some(name) = m.get("name").and_then(Value::as_str).map(str::to_string) else {
        return Ok(Err(invalid("name", "a name is required")));
    };
    if let Some(why) = name_problem(&name) {
        return Ok(Err(invalid("name", &why)));
    }
    let parent = match parent_of(m.get("parentId")) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    if parent != 0 && !load(&t.tx, acct, parent)?.is_some_and(|p| p.is_dir()) {
        return Ok(Err(invalid("parentId", "no such folder")));
    }
    if depth_of(&t.tx, acct, parent)? + 1 > MAX_DEPTH {
        return Ok(Err(invalid(
            "parentId",
            &format!("the folder is nested too deeply (depth limit {MAX_DEPTH})"),
        )));
    }
    // A node with a blob is a file; without one it is a folder. `@type` may say so too.
    let is_file = m.get("blobId").is_some_and(|b| !b.is_null());
    match (m.get("@type").and_then(Value::as_str), is_file) {
        (Some("Directory"), true) => return Ok(Err(invalid("blobId", "a folder has no content"))),
        (Some("File"), false) => return Ok(Err(invalid("blobId", "a file needs a blob"))),
        (Some(other), _) if other != "Directory" && other != "File" => {
            return Ok(Err(invalid("@type", "File or Directory")));
        }
        _ => {}
    }
    let (blob, size, media) = if is_file {
        let (b, size, ty) = match content(blobs, &m["blobId"], quota, used, 0) {
            Ok(c) => c,
            Err(e) => return Ok(Err(e)),
        };
        match media_of(m, &ty) {
            Ok(media) => (Some(b), size, Some(media)),
            Err(e) => return Ok(Err(e)),
        }
    } else {
        (None, 0, None)
    };
    let name = if name_taken(&t.tx, acct, parent, &name, None)? {
        if !rename {
            return Ok(Err(invalid(
                "name",
                "a node with that name already exists in this folder",
            )));
        }
        numbered(&t.tx, acct, parent, &name, None)?
    } else {
        name
    };
    let (n, ts) = (t.next_id(acct, TY_FILENODE)?, now());
    t.tx.execute(
        "INSERT INTO file_nodes VALUES (?,?,?,?,?,?,?,?,?)",
        params![
            acct,
            n as i64,
            parent as i64,
            name,
            blob,
            media,
            size,
            ts,
            ts
        ],
    )?;
    t.change(acct, TY_FILENODE, n, Kind::Created);
    *used += size as u64;
    Ok(Ok(Node {
        id: n,
        parent,
        name,
        blob,
        media,
        size,
        created: ts,
        modified: ts,
    }))
}

#[allow(clippy::too_many_arguments)]
fn update_one(
    t: &mut Txn,
    acct: u32,
    raw: &str,
    patch: &Value,
    rename: bool,
    blobs: &HashMap<String, Option<(i64, String)>>,
    quota: Option<u64>,
    used: &mut u64,
) -> StoreResult<Result<Value, Value>> {
    let Some(cur) = parse_id('f', raw)
        .map(|n| load(&t.tx, acct, n))
        .transpose()?
        .flatten()
    else {
        return Ok(Err(json!({"type": "notFound"})));
    };
    let Some(p) = patch.as_object() else {
        return Ok(Err(invalid("*", "an object is required")));
    };
    let mut next = cur.clone();
    for (k, v) in p {
        let res: Result<(), Value> = match k.as_str() {
            "name" => match v.as_str() {
                Some(n) => match name_problem(n) {
                    Some(why) => Err(invalid("name", &why)),
                    None => {
                        next.name = n.to_string();
                        Ok(())
                    }
                },
                None => Err(invalid("name", "a name is required")),
            },
            "parentId" => match parent_of(Some(v)) {
                Err(e) => Err(e),
                Ok(np) => {
                    if np != 0 && !load(&t.tx, acct, np)?.is_some_and(|d| d.is_dir()) {
                        Err(invalid("parentId", "no such folder"))
                    } else if is_inside(&t.tx, acct, np, cur.id)? {
                        Err(invalid("parentId", "a folder cannot be moved into itself"))
                    } else if depth_of(&t.tx, acct, np)? + 1 + height_of(&t.tx, acct, cur.id)?
                        > MAX_DEPTH
                    {
                        Err(invalid(
                            "parentId",
                            &format!(
                                "the move would nest folders too deeply (depth limit {MAX_DEPTH})"
                            ),
                        ))
                    } else {
                        next.parent = np;
                        Ok(())
                    }
                }
            },
            "blobId" if cur.is_dir() => Err(invalid("blobId", "a folder has no content")),
            "blobId" => match content(blobs, v, quota, used, cur.size) {
                Ok((b, size, ty)) => {
                    next.blob = Some(b);
                    next.size = size;
                    next.media = Some(
                        next.media
                            .clone()
                            .filter(|_| p.contains_key("type") || p.contains_key("mediaType"))
                            .unwrap_or(ty),
                    );
                    next.modified = now();
                    Ok(())
                }
                Err(e) => Err(e),
            },
            "type" | "mediaType" if cur.is_dir() => Err(invalid(k, "a folder has no media type")),
            "type" | "mediaType" => media_of(&Map::from_iter([(k.clone(), v.clone())]), "")
                .map(|m| next.media = Some(m)),
            // null asks the server to stamp the change itself (Bulwark sends it with new content)
            "modified" => match v {
                Value::Null => {
                    next.modified = now();
                    Ok(())
                }
                Value::String(d) => parse_rfc3339(d)
                    .map(|ts| next.modified = ts)
                    .ok_or_else(|| invalid("modified", "a UTC date")),
                _ => Err(invalid("modified", "a UTC date")),
            },
            // ponytail: accepted so a whole node can be echoed back, but not stored.
            "accessed" | "executable" | "isSubscribed" | "size" | "created" | "id" | "nodeType"
            | "@type" => Ok(()),
            k if k == "shareWith" || k.starts_with("shareWith/") => {
                Err(invalid("shareWith", "sharing is not supported"))
            }
            other => Err(invalid(other, "unknown or read-only property")),
        };
        if let Err(e) = res {
            return Ok(Err(e));
        }
    }
    if (next.name != cur.name || next.parent != cur.parent)
        && name_taken(&t.tx, acct, next.parent, &next.name, Some(cur.id))?
    {
        if !rename {
            return Ok(Err(invalid(
                "name",
                "a node with that name already exists in this folder",
            )));
        }
        next.name = numbered(&t.tx, acct, next.parent, &next.name, Some(cur.id))?;
    }
    if next.blob != cur.blob
        || next.name != cur.name
        || next.parent != cur.parent
        || next.media != cur.media
        || next.modified != cur.modified
    {
        t.tx.execute(
            "UPDATE file_nodes SET parent_id=?, name=?, blob_id=?, media_type=?, size=?, modified=? WHERE account_id=? AND id=?",
            params![next.parent as i64, next.name, next.blob, next.media, next.size, next.modified, acct, cur.id as i64],
        )?;
        *used = used.saturating_sub(cur.size as u64) + next.size as u64;
        t.change(acct, TY_FILENODE, cur.id, Kind::Updated);
    }
    // The server may have changed the name (a rename on conflict) or stamped the date: tell the client what it ended up as.
    let mut extra = Map::new();
    if next.name != p.get("name").and_then(Value::as_str).unwrap_or(&next.name)
        || next.name != cur.name
    {
        extra.insert("name".into(), json!(next.name));
    }
    // Always when the client left the date to us or replaced the content: it needs to know what was stamped, even if the second did not change.
    if next.modified != cur.modified || p.contains_key("modified") || next.blob != cur.blob {
        extra.insert("modified".into(), json!(rfc3339(next.modified)));
    }
    if next.size != cur.size {
        extra.insert("size".into(), json!(next.size));
    }
    Ok(Ok(if extra.is_empty() {
        Value::Null
    } else {
        Value::Object(extra)
    }))
}
