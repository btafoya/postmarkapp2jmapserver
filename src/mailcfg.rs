//! Per-domain mail settings: where inbound mail arrives (Postmark, direct SMTP or both) and the SPF, DMARC and
//! MTA-STS values the wizard publishes. No row means Postmark with defaults, so existing databases behave as before.

use crate::store::{Result, Store};
use rusqlite::{OptionalExtension, params};

#[derive(Clone, Debug, PartialEq)]
pub struct DomainMail {
    /// postmark | direct | both
    pub mode: String,
    /// `~all` or `-all`
    pub spf_all: String,
    /// none | quarantine | reject
    pub dmarc_policy: String,
    pub dmarc_pct: u8,
    pub dmarc_sp: Option<String>,
    /// testing | enforce | none
    pub mtasts_mode: String,
    pub mtasts_max_age: u32,
    /// The account that receives `dmarc@` and `tlsrpt@`.
    pub report_account: Option<u32>,
    pub caa_manage: bool,
    pub greylist: bool,
}

impl Default for DomainMail {
    fn default() -> Self {
        DomainMail {
            mode: "postmark".into(),
            spf_all: "~all".into(),
            dmarc_policy: "none".into(),
            dmarc_pct: 100,
            dmarc_sp: None,
            mtasts_mode: "testing".into(),
            mtasts_max_age: 86400,
            report_account: None,
            caa_manage: true,
            greylist: false,
        }
    }
}

impl DomainMail {
    /// Refuse a combination that must never be stored.
    pub fn check(&self) -> std::result::Result<(), String> {
        let one_of = |what: &str, v: &str, ok: &[&str]| {
            ok.contains(&v)
                .then_some(())
                .ok_or(format!("{what} must be one of {}", ok.join(", ")))
        };
        one_of("mode", &self.mode, &["postmark", "direct", "both"])?;
        one_of("spf_all", &self.spf_all, &["~all", "-all"])?;
        one_of(
            "dmarc_policy",
            &self.dmarc_policy,
            &["none", "quarantine", "reject"],
        )?;
        one_of(
            "mtasts_mode",
            &self.mtasts_mode,
            &["testing", "enforce", "none"],
        )?;
        if let Some(sp) = &self.dmarc_sp {
            one_of("dmarc_sp", sp, &["none", "quarantine", "reject"])?;
        }
        if !(1..=100).contains(&self.dmarc_pct) {
            return Err("dmarc_pct must be 1 to 100".into());
        }
        if !(1..=31_557_600).contains(&self.mtasts_max_age) {
            return Err("mtasts_max_age must be 1 to 31557600 seconds".into());
        }
        // Postmark's backup MX does not verify TLS, so a policy that requires it would refuse mail it should deliver.
        if self.mode == "both" && self.mtasts_mode == "enforce" {
            return Err(
                "MTA-STS enforce is not allowed while Postmark is the backup MX (mode both)".into(),
            );
        }
        Ok(())
    }

    /// Mail arrives on our own port 25 for this domain.
    pub fn direct(&self) -> bool {
        self.mode != "postmark"
    }
}

impl Store {
    pub fn domain_mail(&self, domain_id: u32) -> Result<DomainMail> {
        let row = self.read(|c| {
            Ok(c.query_row(
                "SELECT mode, spf_all, dmarc_policy, dmarc_pct, dmarc_sp, mtasts_mode, mtasts_max_age, report_account, caa_manage, greylist FROM domain_mail WHERE domain_id=?",
                [domain_id],
                |r| {
                    Ok(DomainMail {
                        mode: r.get(0)?,
                        spf_all: r.get(1)?,
                        dmarc_policy: r.get(2)?,
                        dmarc_pct: r.get::<_, i64>(3)? as u8,
                        dmarc_sp: r.get(4)?,
                        mtasts_mode: r.get(5)?,
                        mtasts_max_age: r.get::<_, i64>(6)? as u32,
                        report_account: r.get::<_, Option<i64>>(7)?.map(|a| a as u32),
                        caa_manage: r.get(8)?,
                        greylist: r.get(9)?,
                    })
                },
            )
            .optional()?)
        })?;
        Ok(row.unwrap_or_default())
    }

    /// The Junk threshold of the domain an address belongs to, when it has one.
    pub fn junk_threshold(&self, address: &str) -> Result<Option<f64>> {
        let Some((_, domain)) = address.rsplit_once('@') else {
            return Ok(None);
        };
        self.read(|c| {
            Ok(c.query_row(
                "SELECT junk FROM spam_settings WHERE domain_id=(SELECT id FROM domains WHERE name=?)",
                [domain],
                |r| r.get::<_, Option<f64>>(0),
            )
            .optional()?
            .flatten())
        })
    }

    pub fn set_domain_mail(&self, domain_id: u32, m: &DomainMail) -> Result<()> {
        m.check()?;
        self.read(|c| {
            Ok(c.execute(
                "INSERT INTO domain_mail VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
                 ON CONFLICT(domain_id) DO UPDATE SET mode=?2, spf_all=?3, dmarc_policy=?4, dmarc_pct=?5, dmarc_sp=?6,
                   mtasts_mode=?7, mtasts_max_age=?8, report_account=?9, caa_manage=?10, greylist=?11",
                params![
                    domain_id,
                    m.mode,
                    m.spf_all,
                    m.dmarc_policy,
                    m.dmarc_pct as i64,
                    m.dmarc_sp,
                    m.mtasts_mode,
                    m.mtasts_max_age as i64,
                    m.report_account.map(|a| a as i64),
                    m.caa_manage,
                    m.greylist
                ],
            )?)
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_row_means_postmark_and_a_row_round_trips() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let id = s.create_domain("example.com").unwrap();
        assert_eq!(s.domain_mail(id).unwrap(), DomainMail::default());
        let m = DomainMail {
            mode: "direct".into(),
            dmarc_policy: "quarantine".into(),
            dmarc_pct: 25,
            dmarc_sp: Some("reject".into()),
            mtasts_mode: "enforce".into(),
            report_account: Some(7),
            greylist: true,
            ..Default::default()
        };
        s.set_domain_mail(id, &m).unwrap();
        assert_eq!(s.domain_mail(id).unwrap(), m);
        assert!(m.direct() && !DomainMail::default().direct());
    }

    #[test]
    fn enforce_is_refused_in_both_mode_and_bad_values_never_reach_the_table() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let id = s.create_domain("example.com").unwrap();
        let bad = |f: fn(&mut DomainMail)| {
            let mut m = DomainMail::default();
            f(&mut m);
            assert!(s.set_domain_mail(id, &m).is_err());
        };
        bad(|m| {
            m.mode = "both".into();
            m.mtasts_mode = "enforce".into();
        });
        bad(|m| m.mode = "relay".into());
        bad(|m| m.dmarc_pct = 0);
        bad(|m| m.spf_all = "+all".into());
        bad(|m| m.mtasts_max_age = 0);
        assert_eq!(s.domain_mail(id).unwrap(), DomainMail::default());
    }
}
