//! FID/MID/CN encoding (DESIGN-exchange.md section 4). An Exchange id is a replica id plus a 48-bit counter. Counter = `tag << 40 | n`, where `tag` is the
//! ASCII letter of the JMAP id (`m` mailbox, `e` email, `c` calendar, `v` event or task, `r` address book, `k` contact, `t` tasks folder, `f` fixed folder)
//! and `n` the JMAP number. The replica id says whose data it is: 1 is the signed-in account, `FOREIGN_BASE + account` a mailbox shared with it.
//! Nothing is invented that JMAP does not have, so ids survive restarts, restores and re-imports.

use exchange_proto::{
    common::Guid,
    ids::{Eid, Globcnt, ReplId},
};

/// Replica ids of other accounts' shared mailboxes. ponytail: owner account ids must be below `FOREIGN_MAX`; lift by mapping owners per session.
pub const FOREIGN_BASE: u16 = 0x4000;
pub const FOREIGN_MAX: u32 = 0x3FFF;
const N_MASK: u64 = (1 << 40) - 1;

/// Fixed (virtual) folders, tag `f`.
pub mod fixed {
    pub const ROOT: u64 = 1;
    pub const IPM_SUBTREE: u64 = 2;
    pub const DEFERRED_ACTION: u64 = 3;
    pub const SPOOLER_QUEUE: u64 = 4;
    pub const OUTBOX: u64 = 5;
    pub const COMMON_VIEWS: u64 = 6;
    pub const SCHEDULE: u64 = 7;
    pub const FINDER: u64 = 8;
    pub const VIEWS: u64 = 9;
    pub const SHORTCUTS: u64 = 10;
}

/// What an id names: whose data, which kind, which number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Oid {
    pub owner: u32,
    pub tag: u8,
    pub n: u64,
}

impl Oid {
    pub fn new(owner: u32, tag: u8, n: u64) -> Self {
        Oid { owner, tag, n }
    }

    pub fn fixed(owner: u32, n: u64) -> Self {
        Oid::new(owner, b'f', n)
    }

    /// From a JMAP id such as `m1a`; the tag is the first letter.
    pub fn from_jmap(owner: u32, id: &str) -> Option<Self> {
        let tag = *id.as_bytes().first()?;
        let n = u64::from_str_radix(id.get(1..)?, 16).ok()?;
        (tag.is_ascii_lowercase() && n <= N_MASK).then_some(Oid { owner, tag, n })
    }

    pub fn jmap(&self) -> String {
        format!("{}{:x}", self.tag as char, self.n)
    }

    pub fn counter(&self) -> u64 {
        (u64::from(self.tag) << 40) | self.n
    }

    pub fn to_eid(&self, me: u32) -> Eid {
        let repl = if self.owner == me {
            1
        } else {
            FOREIGN_BASE.saturating_add(self.owner as u16)
        };
        Eid::new(
            ReplId(repl),
            Globcnt::new(self.counter()).unwrap_or(Globcnt::from_wire([0; 6])),
        )
    }

    /// The id a client sent, seen from account `me`. None for a replica that is not ours or a counter we never issued.
    pub fn from_eid(me: u32, e: Eid) -> Option<Self> {
        let owner = match e.replid.0 {
            1 => me,
            r if r > FOREIGN_BASE && u32::from(r - FOREIGN_BASE) <= FOREIGN_MAX => {
                u32::from(r - FOREIGN_BASE)
            }
            _ => return None,
        };
        let c = e.counter.get();
        let tag = u8::try_from(c >> 40).ok().filter(u8::is_ascii_lowercase)?;
        Some(Oid {
            owner,
            tag,
            n: c & N_MASK,
        })
    }

    pub fn eid_le(&self, me: u32) -> u64 {
        self.to_eid(me).to_le_u64()
    }
}

/// The ESSDN that names an account in MAPI (the same one Autodiscover hands out).
pub fn dn(acct: u32) -> String {
    crate::exchange::legacy_dn(acct)
}

/// The account a DN names: the last `cn=` is `u` plus eight hex digits, optionally followed by `-name`.
pub fn acct_from_dn(dn: &[u8]) -> Option<u32> {
    let dn = std::str::from_utf8(dn).ok()?;
    let last = dn.rsplit("/cn=").next()?;
    let hex = last.strip_prefix('u')?.split('-').next()?;
    (hex.len() == 8)
        .then(|| u32::from_str_radix(hex, 16).ok())
        .flatten()
}

/// Stable per-mailbox GUIDs (mailbox, and the replica the ids belong to).
pub fn mailbox_guid(acct: u32) -> Guid {
    guid_of("mailbox", acct)
}

pub fn replica_guid(acct: u32) -> Guid {
    guid_of("replica", acct)
}

/// The GUID the address book reports for this server.
pub fn server_guid() -> Guid {
    guid_of("server", 0)
}

fn guid_of(what: &str, acct: u32) -> Guid {
    let h = crate::store::hash(&[what, &acct.to_string()]);
    let mut g = [0u8; 16];
    g.copy_from_slice(&h[..16]);
    g[7] = (g[7] & 0x0F) | 0x40;
    g[8] = (g[8] & 0x3F) | 0x80;
    Guid(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jmap_ids_round_trip_through_eids() {
        let o = Oid::from_jmap(5, "e1a2b").unwrap();
        assert_eq!(o.jmap(), "e1a2b");
        let e = o.to_eid(5);
        assert_eq!(e.replid.0, 1);
        assert_eq!(Oid::from_eid(5, e), Some(o));
        // the same bytes seen by another account name nothing of the first account's
        assert_eq!(Oid::from_eid(6, e).unwrap().owner, 6);
    }

    #[test]
    fn a_shared_mailbox_carries_its_owner_and_kinds_never_collide() {
        let o = Oid::from_jmap(9, "m3").unwrap();
        let e = o.to_eid(5);
        assert_eq!(e.replid.0, FOREIGN_BASE + 9);
        assert_eq!(Oid::from_eid(5, e), Some(o));
        let (m, ev) = (
            Oid::from_jmap(5, "m3").unwrap(),
            Oid::from_jmap(5, "e3").unwrap(),
        );
        assert_ne!(m.counter(), ev.counter());
    }

    #[test]
    fn foreign_garbage_ids_are_refused() {
        let bad =
            |repl: u16, c: u64| Oid::from_eid(5, Eid::new(ReplId(repl), Globcnt::new(c).unwrap()));
        assert!(bad(2, 5).is_none(), "unknown replica");
        assert!(bad(0, 5).is_none());
        assert!(bad(1, 5).is_none(), "no kind tag");
        assert!(
            bad(FOREIGN_BASE, (u64::from(b'm') << 40) | 1).is_none(),
            "foreign base itself is not an owner"
        );
        assert!(bad(1, (u64::from(b'M') << 40) | 1).is_none());
        assert!(
            Oid::from_jmap(5, "e").is_none()
                && Oid::from_jmap(5, "").is_none()
                && Oid::from_jmap(5, "exyz").is_none()
        );
    }

    #[test]
    fn the_dn_autodiscover_hands_out_names_the_account() {
        assert_eq!(acct_from_dn(dn(0x2a).as_bytes()), Some(0x2a));
        assert_eq!(
            acct_from_dn(b"/o=x/ou=y/cn=Recipients/cn=u0000002a-uma"),
            Some(0x2a)
        );
        assert_eq!(acct_from_dn(b"/o=x/cn=Recipients/cn=nobody"), None);
        assert_eq!(acct_from_dn(b""), None);
        assert_ne!(mailbox_guid(1), mailbox_guid(2));
        assert_ne!(mailbox_guid(1), replica_guid(1));
    }
}
