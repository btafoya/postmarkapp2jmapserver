//! Domains, roles, aliases and recipient routing.
use crate::store::{Result, Store};
use rusqlite::{OptionalExtension, params};

/// local and domain parts of a plain address; None when it is not one.
pub fn split_email(e: &str) -> Option<(&str, &str)> {
    let (l, d) = e.split_once('@')?;
    let plain = |s: &str| {
        !s.is_empty()
            && s.len() <= 254
            && !s
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "<>,;\"@()[]\\".contains(c))
    };
    (plain(l) && plain(d) && valid_domain(d)).then_some((l, d))
}

/// The login of a console (web-UI-only) administrator: lowercase, 3 to 32 of a-z 0-9 . _ -, so never an address.
pub fn valid_username(u: &str) -> bool {
    (3..=32).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

pub fn valid_domain(d: &str) -> bool {
    d.contains('.')
        && d.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Stable JMAP identity id for a sending address (the primary address and each alias are identities).
pub fn identity_id(email: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "i{}",
        Sha256::digest(email.to_lowercase().as_bytes())[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

#[derive(Clone, Debug, PartialEq)]
pub struct Domain {
    pub id: u32,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AccountRow {
    pub id: u32,
    pub email: String,
    pub role: String,
    pub enabled: bool,
    pub domain_id: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Alias {
    pub address: String,
    pub targets: Vec<String>,
}

impl Store {
    pub fn create_domain(&self, name: &str) -> Result<u32> {
        let name = name.trim().to_lowercase();
        if !valid_domain(&name) {
            return Err(format!("invalid domain {name:?}").into());
        }
        self.read(|c| {
            c.execute("INSERT OR IGNORE INTO domains (name) VALUES (?)", [&name])?;
            Ok(c.query_row("SELECT id FROM domains WHERE name=?", [&name], |r| r.get(0))?)
        })
    }

    pub fn domain_id(&self, name: &str) -> Result<Option<u32>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT id FROM domains WHERE name=?",
                [name.to_lowercase()],
                |r| r.get(0),
            )
            .optional()?)
        })
    }

    pub fn domains(&self) -> Result<Vec<Domain>> {
        self.read(|c| {
            let mut s = c.prepare("SELECT id, name FROM domains ORDER BY name")?;
            let r = s.query_map([], |r| {
                Ok(Domain {
                    id: r.get(0)?,
                    name: r.get(1)?,
                })
            })?;
            Ok(r.collect::<std::result::Result<_, _>>()?)
        })
    }

    pub fn role_of(&self, acct: u32) -> Result<String> {
        self.read(
            |c| Ok(c.query_row("SELECT role FROM accounts WHERE id=?", [acct], |r| r.get(0))?),
        )
    }

    pub fn set_role(&self, email: &str, role: &str) -> Result<()> {
        if !["user", "superadmin"].contains(&role) {
            return Err("role must be user or superadmin".into());
        }
        let n = self.read(|c| {
            Ok(c.execute(
                "UPDATE accounts SET role=? WHERE email=?",
                params![role, email.to_lowercase()],
            )?)
        })?;
        if n == 0 {
            Err("no such account".into())
        } else {
            Ok(())
        }
    }

    pub fn set_domain_admin(&self, email: &str, domain: &str, on: bool) -> Result<()> {
        let acct = self.account_by_email(email)?.ok_or("no such account")?;
        let did = self.domain_id(domain)?.ok_or("no such domain")?;
        self.read(|c| {
            if on {
                c.execute(
                    "INSERT OR IGNORE INTO domain_admins VALUES (?,?)",
                    params![acct, did],
                )?;
            } else {
                c.execute(
                    "DELETE FROM domain_admins WHERE account_id=? AND domain_id=?",
                    params![acct, did],
                )?;
            }
            Ok(())
        })
    }

    /// Domains this account administers: all of them for a superadmin.
    pub fn admin_domains(&self, acct: u32) -> Result<Vec<u32>> {
        self.read(|c| {
            let sql = if c.query_row(
                "SELECT role='superadmin' FROM accounts WHERE id=?",
                [acct],
                |r| r.get::<_, bool>(0),
            )? {
                "SELECT id FROM domains WHERE ?1=?1 ORDER BY id"
            } else {
                "SELECT domain_id FROM domain_admins WHERE account_id=?1 ORDER BY domain_id"
            };
            let mut s = c.prepare(sql)?;
            let r = s.query_map([acct], |r| r.get(0))?;
            Ok(r.collect::<std::result::Result<_, _>>()?)
        })
    }

    pub fn set_enabled(&self, email: &str, on: bool) -> Result<()> {
        let n = self.read(|c| {
            Ok(c.execute(
                "UPDATE accounts SET enabled=? WHERE email=?",
                params![on, email.to_lowercase()],
            )?)
        })?;
        if !on {
            // A disabled account must stop sending change notices to the relays of its devices.
            self.read(|c| Ok(c.execute("DELETE FROM push_subscriptions WHERE account_id=(SELECT id FROM accounts WHERE email=?)", [email.to_lowercase()])?))?;
        }
        if n == 0 {
            Err("no such account".into())
        } else {
            Ok(())
        }
    }

    /// Create or replace an alias: `local@domain` or the catch-all `*@domain`, delivering to the given accounts.
    pub fn set_alias(&self, address: &str, targets: &[String]) -> Result<()> {
        let address = address.trim().to_lowercase();
        let (local, domain) = address.split_once('@').ok_or("invalid alias address")?;
        if local != "*" && split_email(&address).is_none() || local == "*" && !valid_domain(domain)
        {
            return Err("invalid alias address".into());
        }
        if targets.is_empty() || targets.len() > 50 {
            return Err("an alias needs between 1 and 50 targets".into());
        }
        let did = self
            .domain_id(domain)?
            .ok_or("no such domain: create it first")?;
        let ids = targets
            .iter()
            .map(|t| {
                self.account_by_email(t)?
                    .ok_or_else(|| format!("no such account {t}").into())
            })
            .collect::<Result<Vec<u32>>>()?;
        self.read(|c| {
            if c.query_row(
                "SELECT EXISTS(SELECT 1 FROM accounts WHERE email=?)",
                [&address],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(format!("{address} is an account, not an alias").into());
            }
            c.execute(
                "INSERT OR REPLACE INTO aliases VALUES (?,?,?)",
                params![address, did, serde_json::to_string(&ids)?],
            )?;
            Ok(())
        })
    }

    pub fn delete_alias(&self, address: &str) -> Result<()> {
        self.read(|c| {
            Ok(c.execute(
                "DELETE FROM aliases WHERE address=?",
                [address.to_lowercase()],
            )
            .map(|_| ())?)
        })
    }

    pub fn aliases(&self, domain_id: u32) -> Result<Vec<Alias>> {
        self.read(|c| {
            let mut s = c.prepare(
                "SELECT address, targets FROM aliases WHERE domain_id=? ORDER BY address",
            )?;
            let rows: Vec<(String, String)> = s
                .query_map([domain_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<_, _>>()?;
            rows.into_iter()
                .map(|(address, t)| {
                    let ids: Vec<u32> = serde_json::from_str(&t)?;
                    let targets = ids
                        .iter()
                        .filter_map(|i| {
                            c.query_row("SELECT email FROM accounts WHERE id=?", [i], |r| r.get(0))
                                .ok()
                        })
                        .collect();
                    Ok(Alias { address, targets })
                })
                .collect()
        })
    }

    /// Enabled accounts that receive mail for `address`: the account itself, else the alias, else the domain catch-all.
    pub fn resolve_recipient(&self, address: &str) -> Result<Vec<u32>> {
        let a = address.trim().to_lowercase();
        let Some((_, domain)) = split_email(&a) else {
            return Ok(vec![]);
        };
        self.read(|c| {
            let enabled = |id: u32| {
                c.query_row("SELECT enabled FROM accounts WHERE id=?", [id], |r| {
                    r.get::<_, bool>(0)
                })
                .unwrap_or(false)
            };
            if let Some(id) = c
                .query_row("SELECT id FROM accounts WHERE email=?", [&a], |r| {
                    r.get::<_, u32>(0)
                })
                .optional()?
            {
                return Ok(if enabled(id) { vec![id] } else { vec![] });
            }
            for key in [a.clone(), format!("*@{domain}")] {
                if let Some(t) = c
                    .query_row("SELECT targets FROM aliases WHERE address=?", [&key], |r| {
                        r.get::<_, String>(0)
                    })
                    .optional()?
                {
                    let mut ids: Vec<u32> = serde_json::from_str(&t)?;
                    ids.retain(|i| enabled(*i));
                    ids.sort_unstable();
                    ids.dedup();
                    return Ok(ids);
                }
            }
            Ok(vec![])
        })
    }

    pub fn domain_name(&self, id: u32) -> Result<Option<String>> {
        self.read(|c| {
            Ok(
                c.query_row("SELECT name FROM domains WHERE id=?", [id], |r| r.get(0))
                    .optional()?,
            )
        })
    }

    /// (id, email, role, enabled, domain id) of one account.
    pub fn account_row(&self, acct: u32) -> Result<Option<AccountRow>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT id, email, role, enabled, domain_id FROM accounts WHERE id=?",
                [acct],
                |r| {
                    Ok(AccountRow {
                        id: r.get(0)?,
                        email: r.get(1)?,
                        role: r.get(2)?,
                        enabled: r.get(3)?,
                        domain_id: r.get(4)?,
                    })
                },
            )
            .optional()?)
        })
    }

    pub fn accounts_in_domain(&self, domain_id: u32) -> Result<Vec<AccountRow>> {
        self.read(|c| {
            let mut s = c.prepare("SELECT id, email, role, enabled, domain_id FROM accounts WHERE domain_id=? ORDER BY email")?;
            let r = s.query_map([domain_id], |r| Ok(AccountRow { id: r.get(0)?, email: r.get(1)?, role: r.get(2)?, enabled: r.get(3)?, domain_id: r.get(4)? }))?;
            Ok(r.collect::<std::result::Result<_, _>>()?)
        })
    }

    pub fn domain_admin_emails(&self, domain_id: u32) -> Result<Vec<String>> {
        self.read(|c| {
            let mut s = c.prepare("SELECT a.email FROM domain_admins d JOIN accounts a ON a.id=d.account_id WHERE d.domain_id=? ORDER BY a.email")?;
            let r = s.query_map([domain_id], |r| r.get(0))?;
            Ok(r.collect::<std::result::Result<_, _>>()?)
        })
    }

    /// (identity id, address) for every sending identity of the account.
    pub fn identities(&self, acct: u32) -> Result<Vec<(String, String)>> {
        Ok(self
            .sendable(acct)?
            .into_iter()
            .map(|e| (identity_id(&e), e))
            .collect())
    }

    /// Addresses the account may send as: its own and every named alias that delivers to it (never a catch-all).
    pub fn sendable(&self, acct: u32) -> Result<Vec<String>> {
        self.read(|c| {
            let own: String = c.query_row("SELECT email FROM accounts WHERE id=?", [acct], |r| r.get(0))?;
            if !own.contains('@') {
                return Ok(vec![]); // a console account has no address to send as
            }
            let mut s = c.prepare("SELECT address, targets FROM aliases WHERE address NOT LIKE '*@%' ORDER BY address")?;
            let rows: Vec<(String, String)> = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
            let mut out = vec![own];
            for (addr, t) in rows {
                if serde_json::from_str::<Vec<u32>>(&t)?.contains(&acct) {
                    out.push(addr);
                }
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    #[test]
    fn address_and_domain_validation() {
        assert_eq!(split_email("ann@example.com"), Some(("ann", "example.com")));
        for bad in [
            "",
            "ann",
            "@example.com",
            "ann@",
            "a b@example.com",
            "ann@example",
            "ann@exa mple.com",
            "a@@b.com",
            "<a>@b.com",
            "ann@-x.com",
            "ann@x..com",
            "a\r\n@b.com",
        ] {
            assert_eq!(split_email(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn accounts_create_domains_and_roles() {
        let (_d, s) = store();
        assert!(s.create_account("not-an-address").is_err());
        let a = s.create_account("Ann@Example.com").unwrap();
        assert_eq!(
            s.domains().unwrap(),
            vec![Domain {
                id: 1,
                name: "example.com".into()
            }]
        );
        assert_eq!(s.create_domain("EXAMPLE.com").unwrap(), 1); // idempotent
        assert!(s.create_domain("nodots").is_err());
        assert_eq!(s.role_of(a).unwrap(), "user");
        assert!(s.admin_domains(a).unwrap().is_empty());
        s.set_domain_admin("ann@example.com", "example.com", true)
            .unwrap();
        assert_eq!(s.admin_domains(a).unwrap(), vec![1]);
        s.create_domain("other.org").unwrap();
        s.set_role("ann@example.com", "superadmin").unwrap(); // a superadmin administers every domain
        assert_eq!(s.admin_domains(a).unwrap(), vec![1, 2]);
        assert!(s.set_role("ann@example.com", "root").is_err());
        s.set_domain_admin("ann@example.com", "example.com", false)
            .unwrap();
    }

    #[test]
    fn routing_accounts_aliases_catch_all_and_disabled() {
        let (_d, s) = store();
        let (ann, bob, cat) = (
            s.create_account("ann@example.com").unwrap(),
            s.create_account("bob@example.com").unwrap(),
            s.create_account("cat@example.com").unwrap(),
        );
        assert_eq!(s.resolve_recipient("Ann@Example.com").unwrap(), vec![ann]);
        assert!(
            s.resolve_recipient("nobody@example.com")
                .unwrap()
                .is_empty()
        );
        assert!(s.resolve_recipient("x@unknown.org").unwrap().is_empty());
        // alias to several accounts; an alias cannot shadow an account and vice versa
        s.set_alias(
            "team@example.com",
            &["ann@example.com".into(), "bob@example.com".into()],
        )
        .unwrap();
        assert_eq!(
            s.resolve_recipient("team@example.com").unwrap(),
            vec![ann, bob]
        );
        assert!(
            s.set_alias("ann@example.com", &["bob@example.com".into()])
                .is_err()
        );
        assert!(s.create_account("team@example.com").is_err());
        assert!(
            s.set_alias("x@nodomain.org", &["bob@example.com".into()])
                .is_err()
        );
        assert!(
            s.set_alias("y@example.com", &["ghost@example.com".into()])
                .is_err()
        );
        assert!(s.set_alias("y@example.com", &[]).is_err());
        // catch-all is the last resort, an exact alias wins over it
        s.set_alias("*@example.com", &["cat@example.com".into()])
            .unwrap();
        assert_eq!(
            s.resolve_recipient("random@example.com").unwrap(),
            vec![cat]
        );
        assert_eq!(
            s.resolve_recipient("team@example.com").unwrap(),
            vec![ann, bob]
        );
        // disabled accounts receive nothing, directly or through an alias
        s.set_enabled("bob@example.com", false).unwrap();
        assert!(s.resolve_recipient("bob@example.com").unwrap().is_empty());
        assert_eq!(s.resolve_recipient("team@example.com").unwrap(), vec![ann]);
        // sending identities: own address plus named aliases that deliver to the account, never the catch-all
        assert_eq!(
            s.sendable(ann).unwrap(),
            vec!["ann@example.com", "team@example.com"]
        );
        assert_eq!(s.sendable(cat).unwrap(), vec!["cat@example.com"]);
        let d = s.domain_id("example.com").unwrap().unwrap();
        assert_eq!(s.aliases(d).unwrap().len(), 2);
        s.delete_alias("TEAM@example.com").unwrap();
        assert_eq!(s.aliases(d).unwrap().len(), 1);
    }
}
