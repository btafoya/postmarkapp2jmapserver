//! mbox import and export (F25), the format every mail program reads. mboxrd quoting: a body line that starts with `From ` (after any `>`) gets one more `>`.
//! Messages are written as stored (bytes untouched, so signatures survive); a message in several mailboxes is written to each of them.

use crate::store::{Result, Store};
use std::{
    io::{BufRead, Write},
    path::Path,
};

/// Same ceiling as inbound mail and Email/import.
const MAX_MESSAGE: usize = 35 * 1024 * 1024;

/// A file name for a mailbox: letters, digits, `-` and `_`; the rest becomes `_` (so a hostile name cannot leave the directory).
fn file_name(name: &str, id: u64) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(60)
        .collect();
    format!("{safe}-{id}.mbox")
}

fn quote(raw: &[u8], out: &mut impl Write) -> std::io::Result<()> {
    for line in raw.split_inclusive(|b| *b == b'\n') {
        let rest = line
            .iter()
            .position(|b| *b != b'>')
            .map_or(&line[line.len()..], |p| &line[p..]);
        if rest.starts_with(b"From ") {
            out.write_all(b">")?;
        }
        out.write_all(line)?;
    }
    if !raw.ends_with(b"\n") {
        out.write_all(b"\n")?;
    }
    out.write_all(b"\n") // the blank line that ends a message
}

/// Write every mailbox of the account as `<name>-<id>.mbox` into `dir`, which must be new or empty; nothing is overwritten. Returns the number of messages written.
pub fn export(s: &Store, acct: u32, dir: &Path) -> Result<usize> {
    std::fs::create_dir_all(dir)?;
    if std::fs::read_dir(dir)?.next().is_some() {
        return Err(format!(
            "{} is not empty; export into a new directory",
            dir.display()
        )
        .into());
    }
    let mut total = 0;
    for mb in s.mailboxes(acct)? {
        let mut f = std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(file_name(&mb.name, mb.id)))?,
        );
        for e in crate::mail::query_mailbox(s, acct, mb.id)?
            .into_iter()
            .rev()
        {
            let Some(m) = crate::mail::email(s, acct, e)? else {
                continue;
            };
            let Some(raw) = s.blob(&m.blob_id)? else {
                continue;
            };
            let from = m
                .from
                .first()
                .map(|a| a.email.as_str())
                .filter(|a| !a.is_empty() && !a.contains(char::is_whitespace))
                .unwrap_or("MAILER-DAEMON");
            writeln!(
                f,
                "From {from} {}",
                crate::jmap_mail::rfc3339(m.received_at)
            )?;
            quote(&raw, &mut f)?;
            total += 1;
        }
        f.flush()?;
    }
    Ok(total)
}

pub struct Imported {
    pub added: usize,
    pub duplicates: usize,
    pub skipped: usize,
}

/// Read an mbox file into the named mailbox (created if missing; Inbox, Drafts and the other built-in folders by their names). Imported mail is marked read.
/// Re-running the same import adds nothing: a message already imported from the same content is recognised. Messages over 35 MB or past the account's quota are skipped and counted.
pub fn import(s: &Store, acct: u32, mailbox: &str, file: &Path) -> Result<Imported> {
    let mb = s
        .mailbox_named(acct, mailbox, true)?
        .ok_or("no such mailbox")?;
    let mut r = std::io::BufReader::new(std::fs::File::open(file)?);
    let (mut out, mut cur, mut started) = (
        Imported {
            added: 0,
            duplicates: 0,
            skipped: 0,
        },
        Vec::<u8>::new(),
        false,
    );
    let flush = |cur: &mut Vec<u8>, out: &mut Imported| -> Result<()> {
        // the blank line that ends a message belongs to the format, not the message
        if cur.ends_with(b"\r\n\r\n") {
            cur.truncate(cur.len() - 2)
        } else if cur.ends_with(b"\n\n") {
            cur.truncate(cur.len() - 1)
        }
        if cur.is_empty() {
            return Ok(());
        }
        if cur.len() > MAX_MESSAGE
            || s.quota(acct)?
                .is_some_and(|q| s.used_bytes(acct).unwrap_or(0) + cur.len() as u64 > q)
        {
            out.skipped += 1;
            cur.clear();
            return Ok(());
        }
        let received = mail_parser::MessageParser::default()
            .parse(cur.as_slice())
            .and_then(|m| m.date().map(|d| d.to_timestamp()))
            .unwrap_or_else(crate::store::now);
        let key = crate::store::hash(&[
            "import",
            &acct.to_string(),
            &mb.to_string(),
            &String::from_utf8_lossy(&crate::store::hash(&[&String::from_utf8_lossy(cur)]))
                .into_owned(),
        ]);
        match crate::mail::deliver(
            s,
            crate::mail::Delivery {
                acct,
                raw: cur,
                mailbox_ids: vec![mb],
                received_at: received,
                spam_score: None,
                keywords: vec!["$seen".into()],
                new_mail: false,
                dedupe: Some(vec![key]),
            },
        ) {
            Ok(Some(_)) => out.added += 1,
            Ok(None) => out.duplicates += 1,
            Err(_) => out.skipped += 1, // not a parseable message
        }
        cur.clear();
        Ok(())
    };
    let mut line = Vec::new();
    loop {
        line.clear();
        if r.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.starts_with(b"From ") {
            if started {
                flush(&mut cur, &mut out)?;
            }
            started = true;
            continue;
        }
        if !started {
            continue; // anything before the first "From " line is not a message
        }
        // undo mboxrd quoting
        let gt = line.iter().take_while(|b| **b == b'>').count();
        if gt > 0 && line[gt..].starts_with(b"From ") {
            line.remove(0);
        }
        cur.extend_from_slice(&line);
        if cur.len() > MAX_MESSAGE + 1024 {
            // stop buffering a runaway message: it will be counted as skipped when it ends
            cur.truncate(MAX_MESSAGE + 1);
        }
    }
    if started {
        flush(&mut cur, &mut out)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail;

    fn put(s: &Store, acct: u32, raw: &[u8], boxes: &[u64]) -> u64 {
        mail::deliver(
            s,
            mail::Delivery {
                acct,
                raw,
                mailbox_ids: boxes.to_vec(),
                received_at: 1_700_000_000,
                spam_score: None,
                keywords: vec![],
                new_mail: false,
                dedupe: None,
            },
        )
        .unwrap()
        .unwrap()
    }

    fn two_accounts() -> (tempfile::TempDir, Store, u32, u32) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let (a, b) = (
            s.create_account("bob@example.com").unwrap(),
            s.create_account("ann@example.com").unwrap(),
        );
        (dir, s, a, b)
    }

    fn all_raw(s: &Store, acct: u32, mailbox: &str) -> Vec<Vec<u8>> {
        let id = s.mailbox_named(acct, mailbox, false).unwrap().unwrap();
        let mut v: Vec<Vec<u8>> = mail::query_mailbox(s, acct, id)
            .unwrap()
            .into_iter()
            .map(|e| {
                s.blob(&mail::email(s, acct, e).unwrap().unwrap().blob_id)
                    .unwrap()
                    .unwrap()
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn export_then_import_gives_back_the_same_bytes_including_awkward_lines() {
        let (d, s, a, b) = two_accounts();
        let inbox = s.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let odd: &[u8] = b"From: x@x.org\r\nTo: bob@example.com\r\nSubject: odd\r\nMessage-ID: <odd@x>\r\n\r\nFrom the desk of nobody\r\n>From quoted\r\n>>From twice\r\nFrom\r\n From indented\r\nlast line without newline";
        let plain: &[u8] = b"From: y@y.org\nTo: bob@example.com\nSubject: lf only\nMessage-ID: <lf@y>\n\nbody\n\n\nthree newlines above\n";
        put(&s, a, odd, &[inbox]);
        put(&s, a, plain, &[inbox]);
        let r = s
            .mailbox_named(a, "Archive/2020 ../x", true)
            .unwrap()
            .unwrap();
        put(
            &s,
            a,
            b"From: z@z.org\r\nSubject: twice\r\nMessage-ID: <twice@z>\r\n\r\nin both\r\n",
            &[inbox, r],
        );

        let out = d.path().join("out");
        assert_eq!(export(&s, a, &out).unwrap(), 4); // the message in two mailboxes is written to both
        let names: Vec<String> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names
                .iter()
                .all(|n| n.ends_with(".mbox") && !n.contains('/') && !n.contains("..")),
            "{names:?}"
        );
        assert!(export(&s, a, &out).is_err()); // never into a directory that has files
        let inbox_file = out.join(names.iter().find(|n| n.starts_with("Inbox-")).unwrap());

        let res = import(&s, b, "Imported", &inbox_file).unwrap();
        assert_eq!((res.added, res.duplicates, res.skipped), (3, 0, 0));
        let mut odd_ended = odd.to_vec();
        odd_ended.push(b'\n'); // mbox cannot end a message without a newline, so a message that lacked one gains it
        let mut want = vec![
            odd_ended,
            plain.to_vec(),
            b"From: z@z.org\r\nSubject: twice\r\nMessage-ID: <twice@z>\r\n\r\nin both\r\n".to_vec(),
        ];
        want.sort();
        assert_eq!(all_raw(&s, b, "Imported"), want);
        let res = import(&s, b, "Imported", &inbox_file).unwrap();
        assert_eq!((res.added, res.duplicates), (0, 3)); // again changes nothing
        // imported mail is marked read and keeps its own date
        let id = s.mailbox_named(b, "Imported", false).unwrap().unwrap();
        let m = mail::email(&s, b, mail::query_mailbox(&s, b, id).unwrap()[0])
            .unwrap()
            .unwrap();
        assert!(m.keywords.contains(&"$seen".to_string()));
        // nothing leaked into the other account
        assert_eq!(
            mail::query_mailbox(
                &s,
                a,
                s.mailbox_named(a, "Imported", true).unwrap().unwrap()
            )
            .unwrap()
            .len(),
            0
        );
    }

    #[test]
    fn import_skips_what_does_not_fit_and_ignores_text_before_the_first_message() {
        let (d, s, _a, b) = two_accounts();
        let file = d.path().join("in.mbox");
        let mut text =
            b"this is not mail\nFrom nobody Thu Jan  1 00:00:00 1970\nSubject: small\n\nhello\n\n"
                .to_vec();
        text.extend_from_slice(b"From big Thu Jan  1 00:00:00 1970\nSubject: big\n\n");
        text.extend(std::iter::repeat_n(b'x', MAX_MESSAGE + 10));
        text.extend_from_slice(
            b"\n\nFrom nobody Thu Jan  1 00:00:00 1970\nSubject: after\n\nstill read\n",
        );
        std::fs::write(&file, text).unwrap();
        let r = import(&s, b, "Inbox", &file).unwrap();
        assert_eq!((r.added, r.skipped), (2, 1));
        let inbox = s.mailbox_by_role(b, "inbox").unwrap().unwrap().id;
        assert_eq!(mail::query_mailbox(&s, b, inbox).unwrap().len(), 2); // "Inbox" is the built-in folder, not a new one
        // a quota the file does not fit in stops the import without error
        s.set_quota("ann@example.com", Some(10)).unwrap();
        let file2 = d.path().join("in2.mbox");
        std::fs::write(
            &file2,
            b"From a Thu Jan  1 00:00:00 1970\nSubject: more\n\nmore text\n",
        )
        .unwrap();
        let r = import(&s, b, "Inbox", &file2).unwrap();
        assert_eq!((r.added, r.skipped), (0, 1));
    }
}
