//! DNS ownership: every record we write carries `managed by postmark2jmap @ <host>`, so several servers
//! sharing one Cloudflare account never touch each other's records (DESIGN-mail-dns.md section 13.1).

/// Start of the comment on every record we create.
pub const PREFIX: &str = "managed by postmark2jmap @ ";
/// What older versions wrote, without a host. Adopted once by whichever server finds it.
pub const LEGACY: &str = "managed by postmark2jmap";
/// Written by ServanaGo for the hostnames it serves; never ours to change.
pub const SERVANAGO: &str = "managed by servanago";
/// Cloudflare Free allows 100 characters per comment (paid plans 500).
const MAX_COMMENT: usize = 100;

#[derive(Clone, Debug, PartialEq)]
pub struct Owner {
    pub tag: String,
}

#[derive(Debug, PartialEq)]
pub enum Own {
    Ours,
    /// The old comment without a host: ours to adopt (re-comment only).
    Legacy,
    /// Tagged by another server of ours.
    Other(String),
    Servanago,
    Foreign,
}

impl Owner {
    /// `host` as `P2J_HOSTNAME` or the host of `P2J_PUBLIC_URL`. Too long a tag is refused, never truncated:
    /// a truncated tag could collide between two hosts.
    pub fn new(host: &str) -> Result<Owner, String> {
        let h = host.trim().trim_end_matches('.').to_lowercase();
        if h.is_empty() || !h.is_ascii() || h.contains(char::is_whitespace) {
            return Err(format!(
                "P2J_HOSTNAME {host:?} must be an ASCII host name (use the punycode form for an IDN)"
            ));
        }
        let tag = format!("{PREFIX}{h}");
        if tag.len() > MAX_COMMENT {
            return Err(
                "set a shorter P2J_HOSTNAME: the DNS comment would pass 100 characters".into(),
            );
        }
        Ok(Owner { tag })
    }

    pub fn classify(&self, comment: Option<&str>) -> Own {
        match comment.map(str::trim) {
            Some(c) if c == self.tag => Own::Ours,
            Some(c) if c == LEGACY => Own::Legacy,
            Some(c) if c == SERVANAGO => Own::Servanago,
            Some(c) => match c.strip_prefix(PREFIX) {
                Some(host) => Own::Other(host.to_string()),
                None => Own::Foreign,
            },
            None => Own::Foreign,
        }
    }

    /// Ours or adoptable: records this server may change.
    pub fn owns(&self, comment: Option<&str>) -> bool {
        matches!(self.classify(comment), Own::Ours | Own::Legacy)
    }
}

impl Default for Owner {
    /// Only until `P2J_HOSTNAME` is known (tests, unconfigured installs).
    fn default() -> Self {
        Owner::new("localhost").expect("valid")
    }
}

use crate::cloudflare::{Batch, Desired, Record, is_wanted, norm};
use serde_json::json;

fn in_domain(name: &str, domain: &str) -> bool {
    let (n, d) = (norm(name), norm(domain));
    n == d || n.ends_with(&format!(".{d}"))
}

/// SPF, DMARC and CAA are policy: they stay useful when a feature is switched off, so clean-up leaves them unless asked.
fn is_policy(r: &Record) -> bool {
    let c = norm(&r.content);
    r.kind == "CAA" || (r.kind == "TXT" && (c.starts_with("v=spf1") || c.starts_with("v=dmarc1")))
}

/// Records of `domain` that we own and nothing wants any more (after a mode change, a switched-off feature).
/// `tagged` comes from the server's filter and is checked again here: only Ours and Legacy are ever returned.
pub fn unwanted<'a>(
    owner: &Owner,
    domain: &str,
    tagged: &'a [Record],
    wanted: &[Desired],
    with_policy: bool,
) -> Vec<&'a Record> {
    tagged
        .iter()
        .filter(|r| owner.owns(r.comment.as_deref()) && in_domain(&r.name, domain))
        .filter(|r| with_policy || !is_policy(r))
        .filter(|r| !wanted.iter().any(|d| is_wanted(d, r)))
        .collect()
}

/// Records of `domain` tagged by an older host name (or with the host-less comment) that this server now wants to own.
pub fn foreign_tags<'a>(owner: &Owner, domain: &str, tagged: &'a [Record]) -> Vec<&'a Record> {
    tagged
        .iter()
        .filter(|r| in_domain(&r.name, domain))
        .filter(|r| {
            matches!(
                owner.classify(r.comment.as_deref()),
                Own::Other(_) | Own::Legacy
            )
        })
        .collect()
}

/// Re-tag: only the comment changes.
pub fn retag(owner: &Owner, recs: &[&Record]) -> Batch {
    Batch {
        patches: recs
            .iter()
            .map(|r| json!({"id": r.id, "comment": owner.tag}))
            .collect(),
        ..Default::default()
    }
}

/// Delete exactly these. Anything not ours is refused here, whatever the caller passes (DA10).
pub fn removal(owner: &Owner, recs: &[&Record]) -> Result<Batch, String> {
    if let Some(r) = recs.iter().find(|r| !owner.owns(r.comment.as_deref())) {
        return Err(format!(
            "{} {} is not ours; refusing to delete it",
            r.kind, r.name
        ));
    }
    Ok(Batch {
        deletes: recs.iter().map(|r| r.id.clone()).collect(),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_every_comment_shape() {
        let o = Owner::new("A.Example.com.").unwrap();
        assert_eq!(o.tag, "managed by postmark2jmap @ a.example.com");
        let c = |s: &str| o.classify(Some(s));
        assert_eq!(c("managed by postmark2jmap @ a.example.com"), Own::Ours);
        assert_eq!(c("managed by postmark2jmap"), Own::Legacy);
        assert_eq!(
            c("managed by postmark2jmap @ b.example.com"),
            Own::Other("b.example.com".into())
        );
        assert_eq!(c("managed by servanago"), Own::Servanago);
        assert_eq!(c("hand made"), Own::Foreign);
        assert_eq!(o.classify(None), Own::Foreign);
        // a lookalike that merely starts the same is not ours
        assert_eq!(
            c("managed by postmark2jmap @ a.example.com.evil"),
            Own::Other("a.example.com.evil".into())
        );
        assert!(o.owns(Some("managed by postmark2jmap")) && !o.owns(Some("managed by servanago")));
    }

    #[test]
    fn refuses_hosts_that_cannot_make_a_safe_tag() {
        assert!(Owner::new(&"a".repeat(80)).unwrap_err().contains("shorter"));
        assert!(Owner::new("münchen.example").is_err());
        assert!(Owner::new("").is_err());
        assert!(Owner::new(&"a".repeat(72)).is_ok()); // 27 + 72 = 99
    }
}
