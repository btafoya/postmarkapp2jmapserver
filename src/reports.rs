//! DMARC aggregate and TLS-RPT reports that other servers mail to `dmarc@<domain>` and `tlsrpt@<domain>`
//! (DESIGN-mail-dns.md section 14). The mail is delivered like any other; this reads the attachment, keeps the
//! counts, and never fails the delivery. This is the one place we decompress data an outsider chose, so every step is bounded.

use crate::store::{Result, Store, now};
use rusqlite::params;
use std::io::{Cursor, Read};

/// Unpacked size past which a report is skipped, never read further (zip bomb guard).
const MAX_UNPACKED: u64 = 16 << 20;
/// Largest attachment looked at.
const MAX_PACKED: usize = 4 << 20;
const KEEP_SECS: i64 = 30 * 24 * 3600;

#[derive(Debug, PartialEq, Default)]
pub struct DmarcReport {
    pub org: String,
    pub id: String,
    pub begin: i64,
    pub end: i64,
    /// The domain the report is about (`policy_published/domain`).
    pub domain: String,
    pub rows: Vec<DmarcRow>,
}

#[derive(Debug, PartialEq, Default, Clone)]
pub struct DmarcRow {
    pub ip: String,
    pub count: i64,
    pub disposition: String,
    pub dkim: String,
    pub spf: String,
    pub header_from: String,
}

#[derive(Debug, PartialEq, Default)]
pub struct TlsReport {
    pub org: String,
    pub id: String,
    pub begin: i64,
    pub end: i64,
    /// (policy type, policy domain, successes, failures)
    pub policies: Vec<(String, String, i64, i64)>,
}

/// gzip, zip (one entry) or plain text, by content, with the unpacked size capped.
pub fn unpack(data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    if data.len() > MAX_PACKED {
        return Err("attachment too large".into());
    }
    let mut out = Vec::new();
    let too_big = |out: &Vec<u8>| out.len() as u64 > MAX_UNPACKED;
    if data.starts_with(&[0x1f, 0x8b]) {
        flate2::read::GzDecoder::new(data)
            .take(MAX_UNPACKED + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("gzip: {e}"))?;
    } else if data.starts_with(b"PK") {
        let mut z = zip::ZipArchive::new(Cursor::new(data)).map_err(|e| format!("zip: {e}"))?;
        if z.len() != 1 {
            return Err("a report zip holds exactly one file".into());
        }
        z.by_index(0)
            .map_err(|e| format!("zip: {e}"))?
            .take(MAX_UNPACKED + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("zip: {e}"))?;
    } else {
        out = data.to_vec();
    }
    if too_big(&out) {
        return Err("report too large when unpacked".into());
    }
    Ok(out)
}

pub fn parse_dmarc(xml: &[u8]) -> std::result::Result<DmarcReport, String> {
    use quick_xml::{Reader, events::Event};
    let mut rd = Reader::from_reader(xml);
    let (mut path, mut rep, mut row) = (
        Vec::<String>::new(),
        DmarcReport::default(),
        DmarcRow::default(),
    );
    loop {
        match rd.read_event().map_err(|e| format!("xml: {e}"))? {
            Event::Start(e) => {
                path.push(e.name().as_ref().to_string());
                if path.join("/") == "feedback/record" {
                    row = DmarcRow::default();
                }
            }
            Event::End(_) => {
                if path.join("/") == "feedback/record" {
                    rep.rows.push(std::mem::take(&mut row));
                }
                path.pop();
            }
            Event::Text(t) => {
                let v = t.xml10_content().trim().to_string();
                match path.join("/").as_str() {
                    "feedback/report_metadata/org_name" => rep.org = v,
                    "feedback/report_metadata/report_id" => rep.id = v,
                    "feedback/report_metadata/date_range/begin" => {
                        rep.begin = v.parse().unwrap_or(0)
                    }
                    "feedback/report_metadata/date_range/end" => rep.end = v.parse().unwrap_or(0),
                    "feedback/policy_published/domain" => rep.domain = v.to_lowercase(),
                    "feedback/record/row/source_ip" => row.ip = v,
                    "feedback/record/row/count" => row.count = v.parse().unwrap_or(0),
                    "feedback/record/row/policy_evaluated/disposition" => row.disposition = v,
                    "feedback/record/row/policy_evaluated/dkim" => row.dkim = v,
                    "feedback/record/row/policy_evaluated/spf" => row.spf = v,
                    "feedback/record/identifiers/header_from" => row.header_from = v.to_lowercase(),
                    _ => {}
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if rep.org.is_empty() || rep.id.is_empty() || rep.domain.is_empty() {
        return Err("not a DMARC aggregate report".into());
    }
    Ok(rep)
}

fn ts(v: &serde_json::Value) -> i64 {
    v.as_str()
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .map_or(0, |t| t.as_second())
}

pub fn parse_tlsrpt(json: &[u8]) -> std::result::Result<TlsReport, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| format!("json: {e}"))?;
    let (org, id) = (
        v["organization-name"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        v["report-id"].as_str().unwrap_or_default().to_string(),
    );
    if org.is_empty() || id.is_empty() {
        return Err("not a TLS-RPT report".into());
    }
    let mut r = TlsReport {
        org,
        id,
        begin: ts(&v["date-range"]["start-datetime"]),
        end: ts(&v["date-range"]["end-datetime"]),
        policies: vec![],
    };
    for p in v["policies"].as_array().into_iter().flatten() {
        r.policies.push((
            p["policy"]["policy-type"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            p["policy"]["policy-domain"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase(),
            p["summary"]["total-successful-session-count"]
                .as_i64()
                .unwrap_or(0),
            p["summary"]["total-failure-session-count"]
                .as_i64()
                .unwrap_or(0),
        ));
    }
    Ok(r)
}

fn same_domain(report_domain: &str, ours: &str) -> bool {
    report_domain == ours || report_domain.ends_with(&format!(".{ours}"))
}

impl Store {
    /// Keep a parsed DMARC report; false when the same report (domain, sender, id) is already stored.
    pub fn add_dmarc_report(&self, domain_id: u32, r: &DmarcReport) -> Result<bool> {
        self.txn(|t| {
            let n = t.tx.execute(
                "INSERT OR IGNORE INTO dmarc_reports (domain_id, org, report_id, begin_at, end_at, received_at) VALUES (?,?,?,?,?,?)",
                params![domain_id, r.org, r.id, r.begin, r.end, now()],
            )?;
            if n == 0 {
                return Ok(false);
            }
            let id = t.tx.last_insert_rowid();
            for w in &r.rows {
                t.tx.execute(
                    "INSERT INTO dmarc_rows VALUES (?,?,?,?,?,?,?)",
                    params![id, w.ip, w.count, w.disposition, w.dkim, w.spf, w.header_from],
                )?;
            }
            if id % 256 == 0 {
                prune(&t.tx)?;
            }
            Ok(true)
        })
    }

    pub fn add_tls_report(&self, domain_id: u32, r: &TlsReport) -> Result<bool> {
        self.txn(|t| {
            let n = t.tx.execute(
                "INSERT OR IGNORE INTO tlsrpt_reports (domain_id, org, report_id, begin_at, end_at, received_at) VALUES (?,?,?,?,?,?)",
                params![domain_id, r.org, r.id, r.begin, r.end, now()],
            )?;
            if n == 0 {
                return Ok(false);
            }
            let id = t.tx.last_insert_rowid();
            for (ty, dom, ok, bad) in &r.policies {
                t.tx.execute(
                    "INSERT INTO tlsrpt_rows VALUES (?,?,?,?,?)",
                    params![id, ty, dom, ok, bad],
                )?;
            }
            if id % 256 == 0 {
                prune(&t.tx)?;
            }
            Ok(true)
        })
    }
}

/// What other servers say they saw, last 30 days. Figures are as reported by those servers, not verified by us.
#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    /// (domain, messages that passed DMARC, messages that failed it)
    pub dmarc: Vec<(String, i64, i64)>,
    /// Sources with the most failing messages: (ip, domain, count)
    pub failing: Vec<(String, String, i64)>,
    /// (policy type, successful sessions, failed sessions)
    pub tls: Vec<(String, i64, i64)>,
    pub last: Option<i64>,
}

/// Counts for the domains in `scope`. A message passes DMARC when DKIM or SPF passed in the report row.
pub fn summary(store: &Store, scope: &crate::events::Scope) -> Result<Summary> {
    let cut = now() - KEEP_SECS;
    let dom_d = scope.sql("r.domain_id");
    store.read(|c| {
        let mut s = Summary::default();
        let mut q = c.prepare(&format!(
            "SELECT d.name, SUM(CASE WHEN w.dkim='pass' OR w.spf='pass' THEN w.count ELSE 0 END), SUM(CASE WHEN w.dkim='pass' OR w.spf='pass' THEN 0 ELSE w.count END)
             FROM dmarc_rows w JOIN dmarc_reports r ON r.id=w.report JOIN domains d ON d.id=r.domain_id
             WHERE r.received_at>=? AND {dom_d} GROUP BY d.name ORDER BY d.name"
        ))?;
        s.dmarc = q
            .query_map([cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?;
        let mut q = c.prepare(&format!(
            "SELECT w.source_ip, d.name, SUM(w.count) AS n
             FROM dmarc_rows w JOIN dmarc_reports r ON r.id=w.report JOIN domains d ON d.id=r.domain_id
             WHERE r.received_at>=? AND NOT (w.dkim='pass' OR w.spf='pass') AND {dom_d}
             GROUP BY w.source_ip, d.name ORDER BY n DESC LIMIT 10"
        ))?;
        s.failing = q
            .query_map([cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?;
        let mut q = c.prepare(&format!(
            "SELECT w.policy_type, SUM(w.success), SUM(w.failure)
             FROM tlsrpt_rows w JOIN tlsrpt_reports r ON r.id=w.report
             WHERE r.received_at>=? AND {dom_d} GROUP BY w.policy_type ORDER BY w.policy_type"
        ))?;
        s.tls = q
            .query_map([cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?;
        s.last = c.query_row(
            &format!(
                "SELECT MAX(t) FROM (SELECT MAX(received_at) AS t FROM dmarc_reports r WHERE {dom_d} UNION ALL SELECT MAX(received_at) FROM tlsrpt_reports r WHERE {dom_d})"
            ),
            [],
            |r| r.get(0),
        )?;
        Ok(s)
    })
}

fn prune(tx: &rusqlite::Transaction) -> Result<()> {
    let cut = now() - KEEP_SECS;
    for (rows, reports) in [
        ("dmarc_rows", "dmarc_reports"),
        ("tlsrpt_rows", "tlsrpt_reports"),
    ] {
        tx.execute(&format!("DELETE FROM {rows} WHERE report IN (SELECT id FROM {reports} WHERE received_at < ?)"), [cut])?;
        tx.execute(
            &format!("DELETE FROM {reports} WHERE received_at < ?"),
            [cut],
        )?;
    }
    Ok(())
}

/// A message was just delivered to `rcpt`: when that is a domain's `dmarc@` or `tlsrpt@`, read its report.
/// Best effort. A problem is logged and the mail stays delivered.
pub fn tap(store: &Store, rcpt: &str, raw: &[u8]) {
    let Some((local, domain)) = rcpt.rsplit_once('@') else {
        return;
    };
    let tls = match local {
        "dmarc" => false,
        "tlsrpt" => true,
        _ => return,
    };
    let Ok(Some(domain_id)) = store.domain_id(domain) else {
        return;
    };
    let Some(msg) = mail_parser::MessageParser::default().parse(raw) else {
        return;
    };
    for part in msg.attachments() {
        let body = part.decoded();
        let done = unpack(&body).and_then(|plain| {
            if tls {
                let r = parse_tlsrpt(&plain)?;
                if !r.policies.iter().all(|p| same_domain(&p.1, domain)) {
                    return Err("report is for another domain".into());
                }
                store
                    .add_tls_report(domain_id, &r)
                    .map_err(|e| e.to_string())
            } else {
                let r = parse_dmarc(&plain)?;
                if !same_domain(&r.domain, domain) {
                    return Err("report is for another domain".into());
                }
                store
                    .add_dmarc_report(domain_id, &r)
                    .map_err(|e| e.to_string())
            }
        });
        match done {
            Ok(_) => return,
            Err(e) => tracing::info!("report to {rcpt} skipped: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    const XML: &str = r#"<?xml version="1.0"?><feedback>
<report_metadata><org_name>google.com</org_name><report_id>r1</report_id><date_range><begin>1700000000</begin><end>1700086400</end></date_range></report_metadata>
<policy_published><domain>Example.com</domain><p>none</p></policy_published>
<record><row><source_ip>192.0.2.1</source_ip><count>3</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers></record>
<record><row><source_ip>203.0.113.9</source_ip><count>1</count><policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers></record>
</feedback>"#;

    const TLS: &str = r#"{"organization-name":"Google Inc.","report-id":"t1","date-range":{"start-datetime":"2024-01-01T00:00:00Z","end-datetime":"2024-01-01T23:59:59Z"},
"policies":[{"policy":{"policy-type":"sts","policy-domain":"example.com"},"summary":{"total-successful-session-count":10,"total-failure-session-count":2}}]}"#;

    fn gz(b: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(vec![], Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    fn zipped(name: &str, b: &[u8]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(vec![]));
        w.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(b).unwrap();
        w.finish().unwrap().into_inner()
    }

    /// A mail from a report sender carrying `att` as its attachment.
    fn mail(att: &[u8], name: &str) -> Vec<u8> {
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, att);
        format!("From: noreply@google.com\r\nTo: x@example.com\r\nSubject: Report\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--b\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--b--\r\n").into_bytes()
    }

    fn rig() -> (tempfile::TempDir, Store, u32) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let id = s.create_domain("example.com").unwrap();
        (d, s, id)
    }

    fn count(s: &Store, table: &str) -> i64 {
        s.read(|c| Ok(c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?))
            .unwrap()
    }

    #[test]
    fn parses_a_dmarc_report_and_a_tls_report() {
        let r = parse_dmarc(XML.as_bytes()).unwrap();
        assert_eq!(
            (r.org.as_str(), r.id.as_str(), r.domain.as_str(), r.begin),
            ("google.com", "r1", "example.com", 1700000000)
        );
        assert_eq!(r.rows.len(), 2);
        assert_eq!(
            (
                r.rows[1].ip.as_str(),
                r.rows[1].count,
                r.rows[1].disposition.as_str()
            ),
            ("203.0.113.9", 1, "reject")
        );
        let t = parse_tlsrpt(TLS.as_bytes()).unwrap();
        assert_eq!(
            t.policies,
            [("sts".to_string(), "example.com".to_string(), 10, 2)]
        );
        assert!(t.begin > 0 && t.end > t.begin);
        assert!(parse_dmarc(b"<html/>").is_err() && parse_tlsrpt(b"{}").is_err());
    }

    #[test]
    fn gzip_and_zip_reports_are_stored_once_and_duplicates_ignored() {
        let (_d, s, _) = rig();
        tap(
            &s,
            "dmarc@example.com",
            &mail(&gz(XML.as_bytes()), "r.xml.gz"),
        );
        assert_eq!(
            (count(&s, "dmarc_reports"), count(&s, "dmarc_rows")),
            (1, 2)
        );
        tap(
            &s,
            "dmarc@example.com",
            &mail(&zipped("r.xml", XML.as_bytes()), "r.zip"),
        ); // same report again
        assert_eq!(count(&s, "dmarc_reports"), 1);
        tap(
            &s,
            "tlsrpt@example.com",
            &mail(&gz(TLS.as_bytes()), "t.json.gz"),
        );
        assert_eq!(
            (count(&s, "tlsrpt_reports"), count(&s, "tlsrpt_rows")),
            (1, 1)
        );
    }

    #[test]
    fn a_zip_bomb_a_wrong_domain_and_garbage_are_skipped_without_a_panic() {
        let (_d, s, _) = rig();
        // 20 MiB of zeros compresses to a few KiB: past the unpack cap, so it is dropped unread
        let bomb = gz(&vec![0u8; 20 << 20]);
        assert!(bomb.len() < 100 << 10);
        assert!(unpack(&bomb).unwrap_err().contains("too large"));
        tap(&s, "dmarc@example.com", &mail(&bomb, "bomb.gz"));
        // a report about another domain cannot write into this one's statistics
        tap(
            &s,
            "dmarc@example.com",
            &mail(
                &gz(XML.replace("Example.com", "other.org").as_bytes()),
                "o.gz",
            ),
        );
        tap(&s, "dmarc@example.com", &mail(b"not a report", "x.txt"));
        tap(&s, "dmarc@unknown.org", &mail(&gz(XML.as_bytes()), "r.gz"));
        tap(
            &s,
            "someone@example.com",
            &mail(&gz(XML.as_bytes()), "r.gz"),
        );
        assert_eq!(count(&s, "dmarc_reports"), 0);
        // two files in one zip are refused
        let mut w = zip::ZipWriter::new(Cursor::new(vec![]));
        for n in ["a", "b"] {
            w.start_file(n, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"x").unwrap();
        }
        assert!(
            unpack(&w.finish().unwrap().into_inner())
                .unwrap_err()
                .contains("exactly one")
        );
    }

    #[test]
    fn the_summary_counts_pass_and_fail_and_respects_the_domain_scope() {
        use crate::events::Scope;
        let (_d, s, a) = rig();
        let b = s.create_domain("other.org").unwrap();
        let rep = parse_dmarc(XML.as_bytes()).unwrap(); // 3 pass (dkim), 1 fail
        s.add_dmarc_report(a, &rep).unwrap();
        let mut o = parse_dmarc(XML.as_bytes()).unwrap();
        o.org = "yahoo".into();
        o.rows[0].count = 7;
        s.add_dmarc_report(b, &o).unwrap();
        s.add_tls_report(a, &parse_tlsrpt(TLS.as_bytes()).unwrap())
            .unwrap();

        let all = summary(&s, &Scope(None)).unwrap();
        assert_eq!(
            all.dmarc,
            [
                ("example.com".to_string(), 3, 1),
                ("other.org".to_string(), 7, 1)
            ]
        );
        assert_eq!(all.failing[0].0, "203.0.113.9");
        assert_eq!(all.tls, [("sts".to_string(), 10, 2)]);
        assert!(all.last.is_some());
        // a domain admin sees only their own domain; with no domains, nothing
        let mine = summary(&s, &Scope(Some(vec![b]))).unwrap();
        assert_eq!(mine.dmarc, [("other.org".to_string(), 7, 1)]);
        assert!(mine.tls.is_empty());
        assert_eq!(
            summary(&s, &Scope(Some(vec![]))).unwrap(),
            Summary::default()
        );
    }

    #[test]
    fn old_reports_are_pruned() {
        let (_d, s, id) = rig();
        let r = parse_dmarc(XML.as_bytes()).unwrap();
        assert!(s.add_dmarc_report(id, &r).unwrap());
        s.read(|c| {
            Ok(c.execute(
                "UPDATE dmarc_reports SET received_at = received_at - 40*86400",
                [],
            )?)
        })
        .unwrap();
        s.txn(|t| prune(&t.tx)).unwrap();
        assert_eq!(
            (count(&s, "dmarc_reports"), count(&s, "dmarc_rows")),
            (0, 0)
        );
    }
}
