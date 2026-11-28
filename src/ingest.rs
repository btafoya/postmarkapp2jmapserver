//! Delivery of one inbound message to the mailboxes behind an envelope recipient.
//! Shared by the Postmark webhook and the direct SMTP listener, so both apply the same
//! dedupe, quota, spam tier, Sieve and scheduling rules (DESIGN-mail-dns.md sections 3 and 5).

use crate::{
    mail,
    store::{Result, Store, hash},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Via {
    Postmark,
    Smtp,
}

pub struct Inbound<'a> {
    /// Envelope recipient, already lowercased and with the plus-tag removed.
    pub rcpt: &'a str,
    /// The message as it will be stored.
    pub raw: &'a [u8],
    /// Postmark's MessageID, or `smtp:<session id>`.
    pub source_id: &'a str,
    pub spam: Option<f64>,
    /// A valid signature from the author's own domain.
    pub authentic: bool,
    pub via: Via,
    /// SMTP only: hex SHA-256 of the message before any header was stamped on it. The dedupe key
    /// of a message that has no Message-ID (it can only match a retry on this path, never a Postmark copy).
    pub body_key: Option<&'a str>,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// Stored in a mailbox with this role ("inbox" for plain mail).
    Stored(&'static str),
    Dup,
    /// A Sieve script threw it away.
    Discarded,
    NoSuchRcpt,
    OverQuota,
    DiskFull,
}

/// Why a recipient is refused at RCPT time: the SMTP reply, and whether the sender may retry later.
#[derive(Debug, PartialEq)]
pub struct Reject {
    pub reply: &'static str,
    /// The address does not exist here: counts toward the client's error budget.
    pub unknown: bool,
}

/// RCPT-time policy for direct delivery (DESIGN-mail-dns.md section 6): the domain is ours and receives directly,
/// the address resolves to an enabled account, and nobody it reaches is over quota. Returns the accounts it reaches.
pub fn check_rcpt(store: &Store, rcpt: &str) -> Result<std::result::Result<Vec<u32>, Reject>> {
    let no = |reply, unknown| Ok(Err(Reject { reply, unknown }));
    let rcpt = crate::webhook::base_address(rcpt);
    let Some((_, domain)) = rcpt.rsplit_once('@') else {
        return no("553 5.1.3 bad recipient address", false);
    };
    let Some(id) = store.domain_id(domain)? else {
        return no("554 5.7.1 relay access denied", false);
    };
    if !store.domain_mail(id)?.direct() {
        return no(
            "550 5.7.1 this domain does not accept direct delivery",
            false,
        );
    }
    let targets = store.resolve_recipient(&rcpt)?;
    if targets.is_empty() {
        return no("550 5.1.1 no such user here", true);
    }
    if !store.has_space()? {
        return no("452 4.3.1 insufficient system storage", false);
    }
    // One full mailbox must not refuse the other recipients of an alias, but when none can take it the sender must retry.
    let mut open = vec![];
    for a in targets {
        if !store.over_quota(a)? {
            open.push(a);
        }
    }
    if open.is_empty() {
        return no("452 4.2.2 mailbox full, try again later", false);
    }
    Ok(Ok(open))
}

/// The Message-ID header, trimmed and lowercased, when there is one.
fn rfc_id(raw: &[u8]) -> Option<String> {
    let m = mail_parser::MessageParser::default().parse(raw)?;
    let id = m.message_id()?.trim().to_lowercase();
    (!id.is_empty()).then_some(id)
}

/// One outcome per target account; a single `NoSuchRcpt` / `DiskFull` entry (account 0) when nothing can be tried.
pub fn deliver(store: &Store, m: &Inbound) -> Result<Vec<(u32, Outcome)>> {
    if !store.has_space()? {
        return Ok(vec![(0, Outcome::DiskFull)]);
    }
    // The recipient is an account, an alias (one or more accounts) or the domain catch-all.
    let targets = store.resolve_recipient(m.rcpt)?;
    if targets.is_empty() {
        return Ok(vec![(0, Outcome::NoSuchRcpt)]);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let rfc = rfc_id(m.raw);
    let mut out = Vec::new();
    for acct in targets {
        let a = acct.to_string();
        let mut keys = Vec::new();
        if m.via == Via::Postmark {
            keys.push(hash(&[m.source_id, m.rcpt, &a])); // the key from before the SMTP path existed
        }
        match (&rfc, m.body_key) {
            (Some(id), _) => keys.push(hash(&["rfc", id, m.rcpt, &a])),
            (None, Some(b)) if m.via == Via::Smtp => keys.push(hash(&["body", b, m.rcpt, &a])),
            _ => {}
        }
        // Stored by an earlier try: nothing to do, and it must not be judged against a quota it may itself have filled.
        let mut seen = false;
        for k in &keys {
            seen |= store.delivered(k)?;
        }
        if seen {
            out.push((acct, Outcome::Dup));
            continue;
        }
        // One full mailbox must not hold back the other recipients of an alias.
        if store.over_quota(acct)? {
            out.push((acct, Outcome::OverQuota));
            continue;
        }
        let (role, name) = store.spam_target(acct, m.spam)?;
        let default = store.mailbox_id_or_create(acct, role, name)?;
        // Quarantined mail skips Sieve: a script may file or flag mail, never resurrect it (F6a).
        let routed = if role == "quarantine" {
            Some((vec![default], vec![]))
        } else {
            store.sieve_route(acct, m.raw, m.spam, default, m.rcpt, m.source_id)?
        };
        let Some((mailbox_ids, keywords)) = routed else {
            out.push((acct, Outcome::Discarded));
            continue;
        };
        // Per target, so a retry after a partial failure delivers only to the targets still missing.
        let stored = mail::deliver(
            store,
            mail::Delivery {
                acct,
                raw: m.raw,
                mailbox_ids,
                received_at: now,
                spam_score: m.spam,
                keywords,
                new_mail: true,
                dedupe: Some(keys),
            },
        )?;
        if stored.is_none() {
            out.push((acct, Outcome::Dup));
            continue;
        }
        // Calendar replies, updates and cancellations act on the calendar, once per message (not on a retry),
        // never for spam or quarantined mail. The mail is already stored, so a problem here is only logged.
        if role == "inbox" {
            if let Err(e) = store.process_itip(acct, m.raw, m.authentic) {
                tracing::warn!("scheduling mail: {e}");
            }
        }
        // Reports to dmarc@ and tlsrpt@ are also read for the statistics; the mail itself stays as delivered.
        crate::reports::tap(store, m.rcpt, m.raw);
        out.push((acct, Outcome::Stored(role)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: Option<&str>) -> Vec<u8> {
        let mid = id
            .map(|i| format!("Message-ID: <{i}>\r\n"))
            .unwrap_or_default();
        format!("From: a@x.org\r\nTo: bob@example.com\r\nSubject: s\r\n{mid}\r\nhi\r\n")
            .into_bytes()
    }

    fn one(store: &Store, raw: &[u8], source: &str, via: Via, body_key: Option<&str>) -> Outcome {
        let m = Inbound {
            rcpt: "bob@example.com",
            raw,
            source_id: source,
            spam: None,
            authentic: false,
            via,
            body_key,
        };
        deliver(store, &m).unwrap().pop().unwrap().1
    }

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        s.create_account("bob@example.com").unwrap();
        (d, s)
    }

    #[test]
    fn same_message_id_over_postmark_then_smtp_is_stored_once() {
        let (_d, s) = store();
        let raw = msg(Some("A@X.org"));
        assert_eq!(
            one(&s, &raw, "pm-1", Via::Postmark, None),
            Outcome::Stored("inbox")
        );
        // Postmark's copy carries different headers and another id; the Message-ID is what matches.
        assert_eq!(one(&s, &raw, "smtp:9", Via::Smtp, Some("ab")), Outcome::Dup);
    }

    #[test]
    fn same_message_id_over_smtp_then_postmark_is_stored_once() {
        let (_d, s) = store();
        let raw = msg(Some("b@x.org"));
        assert_eq!(
            one(&s, &raw, "smtp:1", Via::Smtp, None),
            Outcome::Stored("inbox")
        );
        assert_eq!(one(&s, &raw, "pm-2", Via::Postmark, None), Outcome::Dup);
    }

    #[test]
    fn the_postmark_key_from_before_the_upgrade_still_dedupes() {
        let (_d, s) = store();
        let acct = s.resolve_recipient("bob@example.com").unwrap()[0];
        // What the old webhook recorded: one key, no Message-ID key.
        s.txn(|t| {
            t.tx.execute(
                "INSERT INTO dedupe VALUES (?,0)",
                [hash(&["pm-3", "bob@example.com", &acct.to_string()])],
            )?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            one(&s, &msg(Some("c@x.org")), "pm-3", Via::Postmark, None),
            Outcome::Dup
        );
    }

    #[test]
    fn no_message_id_dedupes_an_smtp_retry_by_body_only() {
        let (_d, s) = store();
        let raw = msg(None);
        assert_eq!(
            one(&s, &raw, "smtp:1", Via::Smtp, Some("h1")),
            Outcome::Stored("inbox")
        );
        assert_eq!(one(&s, &raw, "smtp:2", Via::Smtp, Some("h1")), Outcome::Dup);
        assert_eq!(
            one(&s, &raw, "smtp:3", Via::Smtp, Some("h2")),
            Outcome::Stored("inbox")
        );
    }

    #[test]
    fn a_report_to_the_report_address_is_delivered_and_counted_and_garbage_is_still_delivered() {
        let (_d, s) = store();
        s.create_account("dmarc@example.com").unwrap();
        let xml = "<feedback><report_metadata><org_name>g</org_name><report_id>r9</report_id></report_metadata><policy_published><domain>example.com</domain></policy_published><record><row><source_ip>192.0.2.1</source_ip><count>2</count></row></record></feedback>";
        let mail = |att: &str, id: &str| {
            format!("From: n@g.com\r\nTo: dmarc@example.com\r\nSubject: r\r\nMessage-ID: <{id}@g.com>\r\nContent-Type: application/xml; name=\"r.xml\"\r\nContent-Disposition: attachment; filename=\"r.xml\"\r\n\r\n{att}\r\n").into_bytes()
        };
        for (att, id, reports) in [(xml, "a", 1), ("not a report", "b", 1)] {
            let raw = mail(att, id);
            let m = Inbound {
                rcpt: "dmarc@example.com",
                raw: &raw,
                source_id: id,
                spam: None,
                authentic: false,
                via: Via::Smtp,
                body_key: None,
            };
            assert_eq!(deliver(&s, &m).unwrap()[0].1, Outcome::Stored("inbox"));
            let n: i64 = s
                .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM dmarc_reports", [], |r| r.get(0))?))
                .unwrap();
            assert_eq!(n, reports);
        }
    }

    #[test]
    fn unknown_recipient_is_reported() {
        let (_d, s) = store();
        let m = Inbound {
            rcpt: "nobody@example.com",
            raw: &msg(None),
            source_id: "x",
            spam: None,
            authentic: false,
            via: Via::Smtp,
            body_key: None,
        };
        assert_eq!(deliver(&s, &m).unwrap(), [(0, Outcome::NoSuchRcpt)]);
    }
}
