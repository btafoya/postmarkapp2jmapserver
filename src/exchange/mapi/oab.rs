// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC
//
// SPDX-License-Identifier: AGPL-3.0-only

//! The offline address book (OAB v4, full details) of a domain: `/OAB/<guid>/oab.xml`, the compressed full file and the template file. The data is the same
//! list NSPI serves. It is built on demand and kept by its fingerprint, so the sequence number moves only when the list does. ponytail: rebuilt for every
//! download request, cached by fingerprint; no byte ranges and no differential files (Outlook then fetches the full file).

use super::{Mapi, ids, nspi::gal};
use crate::exchange::gate;
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use exchange_proto::{
    common::{Braces, Guid, HexCase},
    ids::essdn::GAL_DN,
    oab::{
        ADDRESS_BOOK_MEMBER, GAL_NAME, HEADER_PROPS, ManifestFile, OBJECT_PROPS, OabFile,
        OabHeader, OabManifest, OabRequest, OabValue, TEMPLATE, full_head, manifest::SHA1_LEN,
        wrap, write_manifest, write_record,
    },
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

const EPOCH_2020: i64 = 1_577_836_800;

struct Generated {
    seq: u32,
    fingerprint: u32,
    full: Vec<u8>,
    full_len: usize,
    template: Vec<u8>,
}

fn cache() -> &'static Mutex<HashMap<String, Arc<Generated>>> {
    static C: OnceLock<Mutex<HashMap<String, Arc<Generated>>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// The stable GUID of a domain's address list.
pub fn guid_for(domain: &str) -> Guid {
    let h = crate::store::hash(&["oab", &domain.to_lowercase()]);
    let mut g = [0u8; 16];
    g.copy_from_slice(&h[..16]);
    g[7] = (g[7] & 0x0F) | 0x40;
    g[8] = (g[8] & 0x3F) | 0x80;
    Guid(g)
}

/// The URL Autodiscover hands out for a domain's OAB.
pub fn url(base: &str, domain: &str) -> String {
    let mut g = Vec::new();
    guid_for(domain).write_text(&mut g, HexCase::Lower, Braces::None);
    format!("{base}/OAB/{}/", String::from_utf8_lossy(&g))
}

fn sha1(data: &[u8]) -> [u8; SHA1_LEN] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, b) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; SHA1_LEN];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn build(m: &Mapi, acct: u32, domain: &str) -> Option<Arc<Generated>> {
    let entries = gal(m, acct);
    let mut records = Vec::new();
    let mut count = 0u32;
    for e in &entries {
        let local = e.smtp.split('@').next().unwrap_or_default().to_string();
        write_record(&mut records, &OBJECT_PROPS, |tag| {
            let id = tag.id().0;
            Some(match id {
                0x3003 => OabValue::Text(&e.dn),
                0x39FE => OabValue::Text(&e.smtp),
                0x3001 | 0x3004 => OabValue::Text(&e.name),
                0x3A00 => OabValue::Text(&local),
                0x800F => OabValue::Texts(&e.proxies),
                0x3900 => OabValue::Int(u32::from(e.list)),
                0x0FFE => OabValue::Int(if e.list { 8 } else { 6 }),
                0x3905 => OabValue::Int(if e.list { 1 } else { 0x4000_0000 }),
                0x3A40 => OabValue::Bool(false),
                _ if tag == ADDRESS_BOOK_MEMBER && e.list => OabValue::Online,
                _ => return None,
            })
        })
        .ok()?;
        count += 1;
    }
    let fingerprint = exchange_proto::oab::crc(&[&records]);
    let mut cache = cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(g) = cache.get(domain).filter(|g| g.fingerprint == fingerprint) {
        return Some(g.clone());
    }
    let prev = cache.get(domain).map(|g| g.seq).unwrap_or(0);
    let by_time = u32::try_from(((crate::store::now() - EPOCH_2020) / 3600).max(1)).unwrap_or(1);
    let seq = by_time.max(prev + 1).min(i32::MAX as u32);
    let mut guid = Vec::new();
    guid_for(domain).write_text(&mut guid, HexCase::Lower, Braces::None);
    let guid_s = String::from_utf8(guid).unwrap_or_default();
    let header = OabHeader {
        name: GAL_NAME,
        distinguished_name: GAL_DN,
        sequence: seq,
        container_guid: &guid_s,
    };
    let head = full_head(&header, &HEADER_PROPS, &OBJECT_PROPS, &records, count).ok()?;
    let full_len = head.len() + records.len();
    let mut full = Vec::new();
    wrap(&[&head, &records], &mut full).ok()?;
    let mut template = Vec::new();
    wrap(&[&TEMPLATE], &mut template).ok()?;
    let g = Arc::new(Generated {
        seq,
        fingerprint,
        full,
        full_len,
        template,
    });
    // ponytail: one cached list per domain, kept for the life of the process
    cache.insert(domain.to_string(), g.clone());
    Some(g)
}

pub async fn serve(State(m): State<Mapi>, uri: Uri, h: HeaderMap) -> Response {
    let acct = match gate(&m.j, &h) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(req) = OabRequest::parse(uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(row) = m.j.store.account_row(acct).ok().flatten() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let domain = row
        .email
        .split_once('@')
        .map(|(_, d)| d.to_string())
        .unwrap_or_default();
    // a client may fetch its own domain's list only
    if req.guid != guid_for(&domain) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(g) = build(&m, acct, &domain) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let (ctype, body) = match req.file {
        OabFile::Manifest => {
            let file = |seq, data: &[u8], len| ManifestFile {
                seq,
                size: data.len() as u32,
                uncompressed: len as u32,
                sha1: sha1(data),
            };
            let mut out = Vec::new();
            write_manifest(
                &mut out,
                &OabManifest {
                    guid: req.guid,
                    name: GAL_NAME,
                    distinguished_name: GAL_DN,
                    full: file(g.seq, &g.full, g.full_len),
                    template: file(g.seq, &g.template, TEMPLATE.len()),
                },
            );
            ("text/xml", out)
        }
        OabFile::Full { seq } if seq == g.seq => ("application/octet-stream", g.full.clone()),
        OabFile::Template { seq } if seq == g.seq => {
            ("application/octet-stream", g.template.clone())
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let mut r = (StatusCode::OK, body).into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=60"),
    );
    let _ = ids::server_guid;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_the_known_vectors() {
        let hex = |d: [u8; 20]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(sha1(&[b'a'; 1000])),
            "291e9a6c66994949b57ba5e650361e98fc36b1ba"
        );
    }

    #[test]
    fn a_domain_has_one_stable_address_list_guid() {
        assert_eq!(guid_for("D.org"), guid_for("d.org"));
        assert_ne!(guid_for("d.org"), guid_for("e.org"));
        assert!(url("https://m.test", "d.org").starts_with("https://m.test/OAB/"));
    }
}
