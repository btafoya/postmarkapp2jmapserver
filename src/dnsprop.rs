//! Proposals for DNS records we do not own (a foreign SPF or DMARC): the merged value is stored, the owner decides, and
//! adopting re-reads the record first so a concurrent edit is never overwritten (DESIGN-mail-dns.md section 13.6).

use crate::{
    mailcfg::DomainMail,
    spf,
    store::{Result, Store, hash, now},
};
use rusqlite::{OptionalExtension, params};

#[derive(Clone, Debug, PartialEq)]
pub struct Proposal {
    pub id: i64,
    pub kind: String,
    pub name: String,
    pub record_id: String,
    pub current: String,
    pub proposed: String,
    /// open | adopted | skipped | stale
    pub state: String,
}

/// What our value would be if merged into the foreign record, or None when the record already says it.
/// SPF: our include added, `all` never loosened, ten lookups at most. DMARC: the existing policy kept, our report address
/// added when there is none.
pub fn merge(
    kind: &str,
    current: &str,
    mail: &DomainMail,
    domain: &str,
) -> std::result::Result<Option<String>, String> {
    let cur = current.trim().trim_matches('"').to_string();
    let merged = match kind {
        "spf" => spf::merge_checked(&cur, &["spf.mtasv.net"], &mail.spf_all, &|_| None)?,
        "dmarc" => {
            if mail.report_account.is_none() || cur.to_lowercase().contains("rua=") {
                cur.clone()
            } else {
                format!(
                    "{}; rua=mailto:dmarc@{domain}",
                    cur.trim_end_matches(';').trim_end()
                )
            }
        }
        _ => return Err("unknown proposal kind".into()),
    };
    Ok((merged != cur).then_some(merged))
}

/// The text an owner may adopt: grammar and, for SPF, the lookup ceiling, checked before any write.
pub fn valid(kind: &str, text: &str) -> std::result::Result<(), String> {
    let t = text.trim();
    if t.len() > 1000 || t.chars().any(|c| c.is_control()) {
        return Err("the record is too long or has control characters".into());
    }
    match kind {
        "spf" => {
            if !t.to_lowercase().starts_with("v=spf1") {
                return Err("an SPF record starts with v=spf1".into());
            }
            let n = spf::lookups(t, &|_| None);
            if n > spf::MAX_LOOKUPS {
                return Err(format!(
                    "that SPF record needs more than {} DNS lookups",
                    spf::MAX_LOOKUPS
                ));
            }
            Ok(())
        }
        "dmarc" => {
            let tags: Vec<&str> = t.split(';').map(str::trim).collect();
            if tags
                .first()
                .is_none_or(|v| !v.eq_ignore_ascii_case("v=DMARC1"))
            {
                return Err("a DMARC record starts with v=DMARC1".into());
            }
            if !tags.iter().any(|x| x.to_lowercase().starts_with("p=")) {
                return Err("a DMARC record needs a p= policy".into());
            }
            Ok(())
        }
        _ => Err("unknown proposal kind".into()),
    }
}

impl Store {
    /// Make `proposed` the open proposal for this record. A proposal for another value of the same name is superseded
    /// (stale); one the owner skipped for this exact pair stays skipped and None is returned.
    pub fn propose_dns(
        &self,
        domain_id: u32,
        kind: &str,
        name: &str,
        record_id: &str,
        current: &str,
        proposed: &str,
    ) -> Result<Option<Proposal>> {
        let rh = hash(&[current]);
        self.txn(|t| {
            let same: Option<(i64, String, String)> = t
                .tx
                .query_row(
                    "SELECT id, state, proposed FROM dns_proposals WHERE domain_id=? AND name=? AND record_hash=? AND proposed=? ORDER BY id DESC LIMIT 1",
                    params![domain_id, name, rh, proposed],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((id, state, _)) = same {
                if state == "skipped" {
                    return Ok(None);
                }
                if state == "open" {
                    return Ok(Some(row(&t.tx, id)?));
                }
            }
            t.tx.execute(
                "UPDATE dns_proposals SET state='stale' WHERE domain_id=? AND name=? AND state='open'",
                params![domain_id, name],
            )?;
            t.tx.execute(
                "INSERT INTO dns_proposals (domain_id, kind, name, record_id, current, record_hash, proposed, created_at) VALUES (?,?,?,?,?,?,?,?)",
                params![domain_id, kind, name, record_id, current, rh, proposed, now()],
            )?;
            let id = t.tx.last_insert_rowid();
            Ok(Some(row(&t.tx, id)?))
        })
    }

    pub fn dns_proposals(&self, domain_id: u32) -> Result<Vec<Proposal>> {
        self.read(|c| {
            let mut s = c.prepare("SELECT id, kind, name, record_id, current, proposed, state FROM dns_proposals WHERE domain_id=? AND state='open' ORDER BY id")?;
            let rows = s.query_map([domain_id], map)?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
    }

    pub fn dns_proposal(&self, domain_id: u32, id: i64) -> Result<Option<Proposal>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT id, kind, name, record_id, current, proposed, state FROM dns_proposals WHERE domain_id=? AND id=?",
                params![domain_id, id],
                map,
            )
            .optional()?)
        })
    }

    pub fn set_proposal_state(&self, id: i64, state: &str) -> Result<()> {
        self.read(|c| {
            Ok(c.execute(
                "UPDATE dns_proposals SET state=? WHERE id=?",
                params![state, id],
            )?)
        })?;
        Ok(())
    }
}

fn map(r: &rusqlite::Row) -> rusqlite::Result<Proposal> {
    Ok(Proposal {
        id: r.get(0)?,
        kind: r.get(1)?,
        name: r.get(2)?,
        record_id: r.get(3)?,
        current: r.get(4)?,
        proposed: r.get(5)?,
        state: r.get(6)?,
    })
}

fn row(tx: &rusqlite::Transaction, id: i64) -> rusqlite::Result<Proposal> {
    tx.query_row(
        "SELECT id, kind, name, record_id, current, proposed, state FROM dns_proposals WHERE id=?",
        [id],
        map,
    )
}

/// The proof an adopt is checked against: the hash of the record content as the proposal saw it.
pub fn content_hash(current: &str) -> Vec<u8> {
    hash(&[current])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail() -> DomainMail {
        DomainMail::default()
    }

    #[test]
    fn spf_merge_adds_our_include_and_says_nothing_when_it_is_already_there() {
        let m = merge(
            "spf",
            "\"v=spf1 include:_spf.google.com -all\"",
            &mail(),
            "example.com",
        )
        .unwrap();
        assert_eq!(
            m.as_deref(),
            Some("v=spf1 include:_spf.google.com include:spf.mtasv.net -all")
        );
        assert_eq!(
            merge(
                "spf",
                "v=spf1 include:spf.mtasv.net -all",
                &mail(),
                "example.com"
            )
            .unwrap(),
            None
        );
        assert!(
            merge(
                "spf",
                "v=spf1 a mx a mx a mx a mx a mx",
                &mail(),
                "example.com"
            )
            .is_err()
        ); // would pass ten lookups
    }

    #[test]
    fn dmarc_merge_keeps_the_policy_and_adds_a_report_address_only_when_one_is_wanted() {
        let with = DomainMail {
            report_account: Some(1),
            ..Default::default()
        };
        assert_eq!(
            merge("dmarc", "v=DMARC1; p=reject;", &with, "example.com")
                .unwrap()
                .as_deref(),
            Some("v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
        );
        assert_eq!(
            merge(
                "dmarc",
                "v=DMARC1; p=reject; rua=mailto:x@y.org",
                &with,
                "example.com"
            )
            .unwrap(),
            None
        );
        assert_eq!(
            merge("dmarc", "v=DMARC1; p=reject", &mail(), "example.com").unwrap(),
            None
        );
    }

    #[test]
    fn what_an_owner_may_adopt_is_checked() {
        assert!(valid("spf", "v=spf1 ip4:192.0.2.1 ~all").is_ok());
        assert!(valid("spf", "v=spf1 a mx a mx a mx a mx a mx a ~all").is_err()); // eleven
        assert!(valid("spf", "v=spf1 a mx a mx a mx a mx a mx ~all").is_ok()); // ten is the limit
        assert!(valid("spf", "hello").is_err());
        assert!(valid("spf", "v=spf1 -all\r\nX").is_err());
        assert!(valid("dmarc", "v=DMARC1; p=none").is_ok());
        assert!(valid("dmarc", "v=DMARC1; rua=mailto:a@b.c").is_err());
        assert!(valid("dmarc", "p=none").is_err());
        assert!(valid("txt", "x").is_err());
    }

    #[test]
    fn proposals_are_deduplicated_superseded_and_a_skip_is_remembered() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let dom = s.create_domain("example.com").unwrap();
        let a = s
            .propose_dns(
                dom,
                "spf",
                "example.com",
                "r1",
                "v=spf1 -all",
                "v=spf1 include:x -all",
            )
            .unwrap()
            .unwrap();
        // the same again is the same proposal
        let again = s
            .propose_dns(
                dom,
                "spf",
                "example.com",
                "r1",
                "v=spf1 -all",
                "v=spf1 include:x -all",
            )
            .unwrap()
            .unwrap();
        assert_eq!(a.id, again.id);
        assert_eq!(s.dns_proposals(dom).unwrap().len(), 1);
        // the record changed: the old proposal goes stale and a new one is open
        let b = s
            .propose_dns(
                dom,
                "spf",
                "example.com",
                "r1",
                "v=spf1 ~all",
                "v=spf1 include:x ~all",
            )
            .unwrap()
            .unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(s.dns_proposal(dom, a.id).unwrap().unwrap().state, "stale");
        assert_eq!(s.dns_proposals(dom).unwrap(), [b.clone()]);
        // skipped for this exact pair: not proposed again; a different record is
        s.set_proposal_state(b.id, "skipped").unwrap();
        assert!(
            s.propose_dns(
                dom,
                "spf",
                "example.com",
                "r1",
                "v=spf1 ~all",
                "v=spf1 include:x ~all"
            )
            .unwrap()
            .is_none()
        );
        assert!(
            s.propose_dns(
                dom,
                "spf",
                "example.com",
                "r1",
                "v=spf1 ?all",
                "v=spf1 include:x ?all"
            )
            .unwrap()
            .is_some()
        );
    }
}
