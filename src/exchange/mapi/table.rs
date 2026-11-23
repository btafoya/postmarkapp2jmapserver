// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Tables: hierarchy, contents, attachments, permissions and rules, with column sets, sorting, restrictions, bookmarks and paging. A table is a snapshot of its
//! rows taken when first read (or when a sort or restriction changes), so paging is stable while the mailbox moves.

use super::{
    emsmdb::{Ctx, Fol, Obj, RopError, RopResult},
    ids::Oid,
    mbox::{FKind, Fi},
    props::{BagExt, cell, folder_props, mail_env},
};
use exchange_proto::mapi::sort::SortDirection;
use exchange_proto::{
    convert::model::PropBag,
    mapi::{
        ErrorCode,
        prop::{OwnedPropValue, PropKeyRef, PropTag, row::RowSetLayout, tags, value::CountWidth},
        restriction::{RelOp, Restriction, RestrictionBytes, RestrictionNode},
        rop::{
            DecodedRop, ResponseHeader,
            requests::{
                FindRow, QueryRows, Restrict, SeekRow, SeekRowBookmark, SeekRowFractional,
                SetColumns, SortTable,
            },
            responses::{
                CreateBookmarkResponse, QueryPositionResponse, RestrictResponse,
                SeekRowBookmarkResponse, SeekRowResponse, SetColumnsResponse, SortTableResponse,
                table_row_options,
            },
            writer::RopResponse,
        },
    },
};
use std::{cmp::Ordering, sync::Arc as Rc};

/// Rows held per table. ponytail: a folder larger than this shows its first rows only; page by restriction, or raise it.
pub const MAX_ROWS: usize = 20_000;
/// Calendar, contact and task rows need a full conversion each, so those folders are capped lower.
pub const MAX_OBJECT_ROWS: usize = 5_000;
const BOOKMARK_BEGIN: u8 = 0;
const BOOKMARK_CURRENT: u8 = 1;
const BOOKMARK_END: u8 = 2;

pub enum TKind {
    Hier { fol: Fol, deep: bool },
    Contents { fol: Fol, assoc: bool },
    Attach { msg: u32 },
    Perms { fol: Fol },
    Rules { fol: Fol },
}

#[derive(Clone)]
pub struct Row {
    pub key: u64,
    pub bag: PropBag,
}

pub struct Table {
    pub kind: TKind,
    pub cols: Vec<PropTag>,
    pub sort: Vec<(PropTag, bool)>,
    pub restr: Option<Vec<u8>>,
    pub unicode: bool,
    src: Option<Rc<Vec<Row>>>,
    view: Option<Vec<usize>>,
    pub pos: usize,
    bookmarks: Vec<(u32, u64, usize)>,
    next_bm: u32,
}

impl Table {
    pub fn new(kind: TKind, unicode: bool) -> Self {
        Table {
            kind,
            cols: Vec::new(),
            sort: Vec::new(),
            restr: None,
            unicode,
            src: None,
            view: None,
            pos: 0,
            bookmarks: Vec::new(),
            next_bm: 1,
        }
    }
}

struct Raw(Vec<u8>);

impl RopResponse for Raw {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    fn encoded_len_hint(&self) -> usize {
        self.0.len()
    }
}

// --- comparison and restrictions ---

fn as_text(v: &OwnedPropValue) -> Option<String> {
    match v {
        OwnedPropValue::Unicode(s) => Some(s.to_string()),
        OwnedPropValue::String8(b) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

fn as_int(v: &OwnedPropValue) -> Option<i64> {
    Some(match v {
        OwnedPropValue::I16(x) => i64::from(*x),
        OwnedPropValue::I32(x) => i64::from(*x),
        OwnedPropValue::I64(x) | OwnedPropValue::Currency(x) => *x,
        OwnedPropValue::Bool(x) => i64::from(*x),
        OwnedPropValue::Time(t) => t.0 as i64,
        OwnedPropValue::Error(e) => i64::from(e.0),
        _ => return None,
    })
}

pub fn text_of_value(v: &OwnedPropValue) -> String {
    as_text(v).unwrap_or_default()
}

pub fn ord(a: &OwnedPropValue, b: &OwnedPropValue) -> Option<Ordering> {
    if let (Some(x), Some(y)) = (as_text(a), as_text(b)) {
        return Some(x.to_lowercase().cmp(&y.to_lowercase()));
    }
    if let (Some(x), Some(y)) = (as_int(a), as_int(b)) {
        return Some(x.cmp(&y));
    }
    match (a, b) {
        (OwnedPropValue::F64(x), OwnedPropValue::F64(y))
        | (OwnedPropValue::AppTime(x), OwnedPropValue::AppTime(y)) => x.partial_cmp(y),
        (OwnedPropValue::Binary(x), OwnedPropValue::Binary(y)) => Some(x.cmp(y)),
        (OwnedPropValue::Guid(x), OwnedPropValue::Guid(y)) => Some(x.0.cmp(&y.0)),
        _ => None,
    }
}

type Getter<'g> = &'g mut dyn FnMut(PropTag) -> Option<OwnedPropValue>;

fn compare(op: RelOp, a: &OwnedPropValue, b: &OwnedPropValue) -> bool {
    match (op, ord(a, b)) {
        (RelOp::Eq, Some(Ordering::Equal))
        | (RelOp::Le, Some(Ordering::Less | Ordering::Equal))
        | (RelOp::Ge, Some(Ordering::Greater | Ordering::Equal)) => true,
        (RelOp::Lt, Some(Ordering::Less)) | (RelOp::Gt, Some(Ordering::Greater)) => true,
        (RelOp::Ne, o) => o != Some(Ordering::Equal),
        _ => false,
    }
}

fn content_match(fuzzy: u32, have: &OwnedPropValue, want: &OwnedPropValue) -> bool {
    let (Some(h), Some(w)) = (as_text(have), as_text(want)) else {
        return ord(have, want) == Some(Ordering::Equal);
    };
    let (h, w) = if fuzzy & 0x10000 != 0 || fuzzy & 0x40000 != 0 {
        (h.to_lowercase(), w.to_lowercase())
    } else {
        (h, w)
    };
    match fuzzy & 0xFFFF {
        1 => h.contains(&w),
        2 => h.starts_with(&w),
        _ => h == w,
    }
}

/// Evaluate a restriction node against a row's properties.
pub fn eval(r: &Restriction<'_>, node: u16, get: Getter<'_>) -> bool {
    let Some(n) = r.nodes.get(usize::from(node)) else {
        return false;
    };
    let kids = |range: &std::ops::Range<u16>| -> Vec<u16> {
        r.children
            .get(usize::from(range.start)..usize::from(range.end))
            .unwrap_or_default()
            .to_vec()
    };
    match n {
        RestrictionNode::And(range) => kids(range).into_iter().all(|c| eval(r, c, get)),
        RestrictionNode::Or(range) => kids(range).into_iter().any(|c| eval(r, c, get)),
        RestrictionNode::Not(c) => !eval(r, *c, get),
        RestrictionNode::Content { fuzzy, tag, value } => {
            get(*tag).is_some_and(|h| content_match(*fuzzy, &h, &value.to_owned_value()))
        }
        RestrictionNode::Property { op, tag, value } => {
            get(*tag).is_some_and(|h| compare(*op, &h, &value.to_owned_value()))
        }
        RestrictionNode::CompareProps { op, a, b } => match (get(*a), get(*b)) {
            (Some(x), Some(y)) => compare(*op, &x, &y),
            _ => false,
        },
        RestrictionNode::Bitmask { all_set, tag, mask } => {
            get(*tag).and_then(|v| as_int(&v)).is_some_and(|v| {
                let m = i64::from(*mask);
                if *all_set { v & m == m } else { v & m == 0 }
            })
        }
        RestrictionNode::Size { op, tag, size } => get(*tag).is_some_and(|v| {
            let len = match &v {
                OwnedPropValue::Unicode(s) => s.len() as i64,
                OwnedPropValue::String8(b) => b.len() as i64,
                OwnedPropValue::Binary(b) => b.len() as i64,
                _ => 0,
            };
            compare(
                *op,
                &OwnedPropValue::I64(len),
                &OwnedPropValue::I64(i64::from(*size)),
            )
        }),
        RestrictionNode::Exist(tag) => get(*tag).is_some(),
        RestrictionNode::Comment { child, .. } => child.is_none_or(|c| eval(r, c, get)),
        RestrictionNode::Count { child, .. } => eval(r, *child, get),
        // ponytail: sub-object restrictions (recipients, attachments) match nothing
        RestrictionNode::Sub { .. } => false,
    }
}

fn parse_restriction(bytes: &[u8]) -> Result<Option<Restriction<'_>>, ErrorCode> {
    RestrictionBytes(bytes)
        .decode(CountWidth::Rop, false, 32)
        .map_err(|_| ErrorCode::INVALID_PARAM)
}

// --- the ROPs ---

impl Ctx<'_, '_> {
    fn table(&mut self, index: u8) -> Result<&mut Table, RopError> {
        match self.obj_mut(index)? {
            Obj::Table(t) => Ok(t),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    pub fn open_table(
        &mut self,
        index: u8,
        out_index: u8,
        kind: TKind,
        unicode: bool,
    ) -> Result<u32, RopError> {
        let _ = index;
        self.set_output(out_index, Obj::Table(Box::new(Table::new(kind, unicode))))
    }

    /// The source rows of a table, read once.
    fn source(&mut self, index: u8) -> Result<Rc<Vec<Row>>, RopError> {
        if let Some(s) = &self.table(index)?.src {
            return Ok(s.clone());
        }
        let kind = match &self.table(index)?.kind {
            TKind::Hier { fol, deep } => TKind::Hier {
                fol: fol.clone(),
                deep: *deep,
            },
            TKind::Contents { fol, assoc } => TKind::Contents {
                fol: fol.clone(),
                assoc: *assoc,
            },
            TKind::Attach { msg } => TKind::Attach { msg: *msg },
            TKind::Perms { fol } => TKind::Perms { fol: fol.clone() },
            TKind::Rules { fol } => TKind::Rules { fol: fol.clone() },
        };
        let rows = Rc::new(self.build_rows(&kind)?);
        self.table(index)?.src = Some(rows.clone());
        Ok(rows)
    }

    fn build_rows(&mut self, kind: &TKind) -> Result<Vec<Row>, RopError> {
        match kind {
            TKind::Hier { fol, deep } => {
                let mb = self.mb(fol.owner);
                let all = self.folders(fol.owner)?.clone();
                let mut out = Vec::new();
                let mut stack = vec![(fol.oid, 0i32)];
                let mut first = true;
                while let Some((p, depth)) = stack.pop() {
                    let mut kids: Vec<&Fi> = all.iter().filter(|c| c.parent == Some(p)).collect();
                    kids.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                    // depth-first: children are pushed in reverse so they pop in order
                    let mut batch = Vec::new();
                    for k in kids {
                        let mut bag = folder_props(&mb, k, &all);
                        bag.put_i32(tags::DEPTH, depth);
                        out.push(Row {
                            key: k.oid.counter(),
                            bag,
                        });
                        if *deep && out.len() < MAX_ROWS {
                            batch.push((k.oid, depth + 1));
                        }
                    }
                    let _ = &mut first;
                    stack.extend(batch.into_iter().rev());
                    if !*deep {
                        break;
                    }
                }
                Ok(out)
            }
            TKind::Contents { fol, assoc } => {
                if *assoc {
                    return Ok(Vec::new());
                }
                let f = self.folder(fol.owner, &fol.oid)?;
                if !f.has_items() && f.oid.n != super::ids::fixed::OUTBOX {
                    return Ok(Vec::new());
                }
                let mb = self.mb(fol.owner);
                match f.kind {
                    FKind::Mail | FKind::Notes => {
                        if !f.can(crate::sharing::READ) {
                            return Err(RopError::Code(ErrorCode::NOT_FOUND));
                        }
                        let mut ids = mb.members(&f)?;
                        ids.truncate(MAX_ROWS);
                        Ok(mb
                            .emails(&ids)?
                            .iter()
                            .filter_map(|e| {
                                let oid = Oid::from_jmap(fol.owner, e["id"].as_str()?)?;
                                Some(Row {
                                    key: oid.counter(),
                                    bag: mail_env(&mb, &f, e),
                                })
                            })
                            .collect())
                    }
                    FKind::Fixed => Ok(Vec::new()),
                    _ => {
                        let mut ids = mb.members(&f)?;
                        ids.truncate(MAX_OBJECT_ROWS);
                        let mut out = Vec::new();
                        let mut named = std::mem::take(&mut self.s.named);
                        for id in ids {
                            if let Some(oid) = Oid::from_jmap(fol.owner, &id) {
                                if let Ok(l) = super::items::load(&mb, &f, &oid, &mut named) {
                                    let mut bag = l.content.props;
                                    bag.put_i64(
                                        tags::FOLDER_ID,
                                        super::props::eid_i64(&f.oid, self.s.acct),
                                    );
                                    out.push(Row {
                                        key: oid.counter(),
                                        bag,
                                    });
                                }
                            }
                        }
                        self.s.named = named;
                        Ok(out)
                    }
                }
            }
            TKind::Attach { msg } => {
                let Some(Obj::Message(m)) = self.s.objs.get(msg) else {
                    return Err(RopError::Code(ErrorCode::NULL_OBJECT));
                };
                Ok(m.content
                    .attachments
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        let mut bag = a.props.clone();
                        bag.put_i32(tags::ATTACH_NUMBER, i as i32);
                        Row { key: i as u64, bag }
                    })
                    .collect())
            }
            TKind::Perms { fol } => self.permission_rows(fol),
            TKind::Rules { fol } => self.rule_rows(fol),
        }
    }

    /// The rows after restriction and sort, as indexes into the source.
    fn view(&mut self, index: u8) -> Result<(Rc<Vec<Row>>, Vec<usize>), RopError> {
        let src = self.source(index)?;
        if let Some(v) = &self.table(index)?.view {
            return Ok((src, v.clone()));
        }
        let (restr, sort) = {
            let t = self.table(index)?;
            (t.restr.clone(), t.sort.clone())
        };
        let (store, acct) = (self.j, self.s.acct);
        let mut named = std::mem::take(&mut self.s.named);
        let mut idx: Vec<usize> = (0..src.len()).collect();
        if let Some(bytes) = &restr {
            let r = parse_restriction(bytes)?;
            if let Some(r) = r {
                idx.retain(|i| {
                    let bag = &src[*i].bag;
                    eval(&r, r.root, &mut |t| {
                        named.lookup(&store.store, acct, bag, t)
                    })
                });
            }
        }
        if !sort.is_empty() {
            let keys: Vec<Vec<Option<OwnedPropValue>>> = src
                .iter()
                .map(|r| {
                    sort.iter()
                        .map(|(t, _)| named.lookup(&store.store, acct, &r.bag, *t))
                        .collect()
                })
                .collect();
            idx.sort_by(|a, b| {
                for (n, (_, desc)) in sort.iter().enumerate() {
                    let o = match (&keys[*a][n], &keys[*b][n]) {
                        (Some(x), Some(y)) => ord(x, y).unwrap_or(Ordering::Equal),
                        (None, Some(_)) => Ordering::Less,
                        (Some(_), None) => Ordering::Greater,
                        (None, None) => Ordering::Equal,
                    };
                    let o = if *desc { o.reverse() } else { o };
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                Ordering::Equal
            });
        }
        self.s.named = named;
        self.table(index)?.view = Some(idx.clone());
        Ok((src, idx))
    }

    pub fn get_hierarchy_table(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &exchange_proto::mapi::rop::requests::GetHierarchyTable,
    ) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.folder(owner, &oid)?;
        let kids = self
            .folders(owner)?
            .iter()
            .filter(|c| c.parent == Some(f.oid))
            .count() as u32;
        let deep = r.table_flags & 0x04 != 0;
        let h = self.open_table(
            rop.header.input_handle,
            r.output_handle_index,
            TKind::Hier {
                fol: Fol { owner, oid },
                deep,
            },
            r.table_flags & 0x40 != 0,
        )?;
        let n = if deep {
            let t = self.source(r.output_handle_index)?.len() as u32;
            t
        } else {
            kids
        };
        let _ = h;
        self.respond(
            rop,
            r.output_handle_index,
            &exchange_proto::mapi::rop::responses::GetHierarchyTableResponse { row_count: n },
        )
    }

    pub fn get_contents_table(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &exchange_proto::mapi::rop::requests::GetContentsTable,
    ) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.folder(owner, &oid)?;
        let assoc = r.table_flags & 0x02 != 0;
        self.open_table(
            rop.header.input_handle,
            r.output_handle_index,
            TKind::Contents {
                fol: Fol { owner, oid },
                assoc,
            },
            r.table_flags & 0x40 != 0,
        )?;
        let n = if assoc || f.kind == FKind::Fixed {
            0
        } else {
            self.source(r.output_handle_index)?.len() as u32
        };
        self.respond(
            rop,
            r.output_handle_index,
            &exchange_proto::mapi::rop::responses::GetContentsTableResponse { row_count: n },
        )
    }

    pub fn get_attachment_table(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &exchange_proto::mapi::rop::requests::GetAttachmentTable,
    ) -> RopResult {
        let msg = self.input(rop.header.input_handle)?;
        if !matches!(self.s.objs.get(&msg), Some(Obj::Message(_))) {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        self.open_table(
            rop.header.input_handle,
            r.output_handle_index,
            TKind::Attach { msg },
            true,
        )?;
        self.respond_empty(rop, r.output_handle_index)
    }

    pub fn set_columns(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &SetColumns<'_>,
    ) -> RopResult {
        let t = self.table(rop.header.input_handle)?;
        t.cols = r.property_tags.iter().collect();
        self.respond(rop, index, &SetColumnsResponse { table_status: 0 })
    }

    pub fn sort_table(&mut self, rop: &DecodedRop<'_>, index: u8, r: &SortTable<'_>) -> RopResult {
        // ponytail: category headers are not built; a categorised sort lists the rows flat, in the sort order
        let sort: Vec<(PropTag, bool)> = r
            .sort_orders
            .orders
            .iter()
            .map(|o| (o.tag, o.direction == SortDirection::Descending))
            .collect();
        let t = self.table(rop.header.input_handle)?;
        t.sort = sort;
        t.view = None;
        t.pos = 0;
        t.bookmarks.clear();
        self.respond(rop, index, &SortTableResponse { table_status: 0 })
    }

    pub fn restrict(&mut self, rop: &DecodedRop<'_>, index: u8, r: &Restrict<'_>) -> RopResult {
        parse_restriction(r.restriction_data.0)?;
        let t = self.table(rop.header.input_handle)?;
        t.restr = (!r.restriction_data.0.is_empty()).then(|| r.restriction_data.0.to_vec());
        t.view = None;
        t.pos = 0;
        t.bookmarks.clear();
        self.respond(rop, index, &RestrictResponse { table_status: 0 })
    }

    pub fn query_rows(&mut self, rop: &DecodedRop<'_>, index: u8, r: &QueryRows) -> RopResult {
        let ti = rop.header.input_handle;
        if self.table(ti)?.cols.is_empty() {
            return Err(RopError::Code(ErrorCode::NULL_OBJECT));
        }
        let (src, idx) = self.view(ti)?;
        let (cols, unicode, pos, acct) = {
            let t = self.table(ti)?;
            (t.cols.clone(), t.unicode, t.pos.min(idx.len()), self.s.acct)
        };
        let len = idx.len();
        let count = usize::from(r.row_count);
        let (range, origin) = if r.forward_read {
            let end = (pos + count).min(len);
            (
                pos..end,
                if end == len {
                    BOOKMARK_END
                } else {
                    BOOKMARK_CURRENT
                },
            )
        } else {
            let start = pos.saturating_sub(count);
            (
                start..pos,
                if start == 0 {
                    BOOKMARK_END
                } else {
                    BOOKMARK_CURRENT
                },
            )
        };
        let selected: Vec<usize> = if r.forward_read {
            idx[range].to_vec()
        } else {
            idx[range].iter().rev().copied().collect()
        };
        let options = table_row_options(unicode, self.s.code_page());
        let mut named = std::mem::take(&mut self.s.named);
        let store = &self.j.store;
        let kept = {
            let w = &mut self.w;
            let mut rows = w.row_writer(
                ResponseHeader::new(rop.header.id.response_id(), index, ErrorCode::SUCCESS),
                RowSetLayout::QueryRows { origin },
                options,
            );
            let res = match rows.as_mut() {
                Ok(rows) => {
                    for i in selected {
                        let bag = &src[i].bag;
                        let Ok(mut row) = rows.row(&cols, true) else {
                            break;
                        };
                        for tag in &cols {
                            cell(
                                &mut row,
                                *tag,
                                named.lookup(store, acct, bag, *tag).as_ref(),
                            );
                        }
                    }
                    true
                }
                Err(_) => false,
            };
            let finished = match rows {
                Ok(rw) => rw.finish(),
                Err(o) => Err(o),
            };
            self.s.named = named;
            if !res {
                return Err(RopError::Overflow);
            }
            finished?
        };
        if r.query_rows_flags & 1 == 0 {
            let t = self.table(ti)?;
            t.pos = if r.forward_read {
                pos + kept as usize
            } else {
                pos.saturating_sub(kept as usize)
            };
        }
        Ok(())
    }

    pub fn query_position(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let (_, idx) = self.view(rop.header.input_handle)?;
        let pos = self.table(rop.header.input_handle)?.pos.min(idx.len());
        self.respond(
            rop,
            index,
            &QueryPositionResponse {
                numerator: pos as u32,
                denominator: idx.len() as u32,
            },
        )
    }

    pub fn seek_row(&mut self, rop: &DecodedRop<'_>, index: u8, r: &SeekRow) -> RopResult {
        let (_, idx) = self.view(rop.header.input_handle)?;
        let len = idx.len() as i64;
        let t = self.table(rop.header.input_handle)?;
        let base = match r.origin {
            BOOKMARK_BEGIN => 0,
            BOOKMARK_CURRENT => t.pos as i64,
            BOOKMARK_END => len,
            _ => return Err(RopError::Code(ErrorCode::INVALID_PARAM)),
        };
        let want = base + i64::from(r.row_count);
        let got = want.clamp(0, len);
        t.pos = got as usize;
        self.respond(
            rop,
            index,
            &SeekRowResponse {
                has_sought_less: got != want,
                rows_sought: (got - base) as i32,
            },
        )
    }

    pub fn seek_row_fractional(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &SeekRowFractional,
    ) -> RopResult {
        let (_, idx) = self.view(rop.header.input_handle)?;
        if r.denominator == 0 {
            return Err(RopError::Code(ErrorCode::INVALID_PARAM));
        }
        let at = (idx.len() as u64 * u64::from(r.numerator.min(r.denominator))
            / u64::from(r.denominator)) as usize;
        self.table(rop.header.input_handle)?.pos = at;
        self.respond_empty(rop, index)
    }

    pub fn create_bookmark(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let (src, idx) = self.view(rop.header.input_handle)?;
        let t = self.table(rop.header.input_handle)?;
        if t.bookmarks.len() >= 64 {
            return Err(RopError::Code(ErrorCode::TOO_MANY_OPEN_OBJECTS));
        }
        let pos = t.pos.min(idx.len());
        let key = idx.get(pos).map(|i| src[*i].key).unwrap_or(u64::MAX);
        let id = t.next_bm;
        t.next_bm += 1;
        t.bookmarks.push((id, key, pos));
        self.respond(
            rop,
            index,
            &CreateBookmarkResponse {
                bookmark: &id.to_le_bytes(),
            },
        )
    }

    pub fn free_bookmark(&mut self, rop: &DecodedRop<'_>, index: u8, bookmark: &[u8]) -> RopResult {
        let id = bm_id(bookmark)?;
        self.table(rop.header.input_handle)?
            .bookmarks
            .retain(|b| b.0 != id);
        self.respond_empty(rop, index)
    }

    pub fn seek_row_bookmark(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &SeekRowBookmark<'_>,
    ) -> RopResult {
        let id = bm_id(r.bookmark)?;
        let (src, idx) = self.view(rop.header.input_handle)?;
        let t = self.table(rop.header.input_handle)?;
        let (_, key, pos) = *t
            .bookmarks
            .iter()
            .find(|b| b.0 == id)
            .ok_or(RopError::Code(ErrorCode::INVALID_BOOKMARK))?;
        // follow the row if it moved; if it is gone the bookmark falls back to its position
        let at = idx.iter().position(|i| src[*i].key == key);
        let base = at.unwrap_or(pos.min(idx.len())) as i64;
        let want = base + i64::from(r.row_count);
        let got = want.clamp(0, idx.len() as i64);
        t.pos = got as usize;
        self.respond(
            rop,
            index,
            &SeekRowBookmarkResponse {
                row_no_longer_visible: at.is_none() && key != u64::MAX,
                has_sought_less: got != want,
                rows_sought: (got - base) as u32,
            },
        )
    }

    pub fn find_row(&mut self, rop: &DecodedRop<'_>, index: u8, r: &FindRow<'_>) -> RopResult {
        let ti = rop.header.input_handle;
        let (src, idx) = self.view(ti)?;
        let restr = parse_restriction(r.restriction_data.0)?;
        let Some(restr) = restr else {
            return Err(RopError::Code(ErrorCode::INVALID_PARAM));
        };
        let (cols, unicode, cur) = {
            let t = self.table(ti)?;
            (t.cols.clone(), t.unicode, t.pos)
        };
        let start = match r.origin {
            BOOKMARK_BEGIN => 0,
            BOOKMARK_END => idx.len(),
            BOOKMARK_CURRENT => cur,
            _ => {
                let id = bm_id(r.bookmark)?;
                self.table(ti)?
                    .bookmarks
                    .iter()
                    .find(|b| b.0 == id)
                    .map(|b| b.2)
                    .ok_or(RopError::Code(ErrorCode::INVALID_BOOKMARK))?
            }
        };
        let backward = r.find_row_flags & 1 != 0;
        let acct = self.s.acct;
        let mut named = std::mem::take(&mut self.s.named);
        let store = &self.j.store;
        let mut test = |n: usize| {
            let bag = &src[idx[n]].bag;
            eval(&restr, restr.root, &mut |t| {
                named.lookup(store, acct, bag, t)
            })
        };
        let found = if backward {
            (0..start.min(idx.len())).rev().find(|n| test(*n))
        } else {
            (start.min(idx.len())..idx.len()).find(|n| test(*n))
        };
        self.s.named = named;
        let options = table_row_options(unicode, self.s.code_page());
        let mut named = std::mem::take(&mut self.s.named);
        let store = &self.j.store;
        {
            let mut rows = self.w.row_writer(
                ResponseHeader::new(rop.header.id.response_id(), index, ErrorCode::SUCCESS),
                RowSetLayout::FindRow {
                    no_longer_visible: false,
                },
                options,
            )?;
            if let Some(n) = found {
                let bag = &src[idx[n]].bag;
                if let Ok(mut row) = rows.row(&cols, true) {
                    for tag in &cols {
                        cell(
                            &mut row,
                            *tag,
                            named.lookup(store, acct, bag, *tag).as_ref(),
                        );
                    }
                }
            }
            let _ = rows.finish();
        }
        self.s.named = named;
        match found {
            Some(n) => {
                self.table(ti)?.pos = n;
                Ok(())
            }
            None => Err(RopError::Code(ErrorCode::NOT_FOUND)),
        }
    }

    pub fn reset_table(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let t = self.table(rop.header.input_handle)?;
        t.cols.clear();
        t.sort.clear();
        t.restr = None;
        t.src = None;
        t.view = None;
        t.pos = 0;
        t.bookmarks.clear();
        self.respond_empty(rop, index)
    }

    pub fn query_columns_all(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let (src, _) = self.view(rop.header.input_handle)?;
        let mut seen: Vec<PropTag> = Vec::new();
        for r in src.iter().take(200) {
            for (k, v) in r.bag.iter() {
                if let PropKeyRef::Tag(id) = k.as_ref() {
                    let t = PropTag::new(id, v.ptype());
                    if !seen.contains(&t) {
                        seen.push(t);
                    }
                }
            }
        }
        seen.truncate(2048);
        let mut b = (seen.len() as u16).to_le_bytes().to_vec();
        for t in seen {
            b.extend_from_slice(&t.0.to_le_bytes());
        }
        self.respond(rop, index, &Raw(b))
    }

    /// The folder a handle names (an open folder or the logon, which is the root of the store).
    pub fn folder_target(&self, index: u8) -> Result<(u32, Oid), RopError> {
        match self.obj(index)? {
            Obj::Folder(f) => Ok((f.owner, f.oid)),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }
}

fn bm_id(b: &[u8]) -> Result<u32, RopError> {
    b.get(..4)
        .and_then(|x| x.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(RopError::Code(ErrorCode::INVALID_BOOKMARK))
}
