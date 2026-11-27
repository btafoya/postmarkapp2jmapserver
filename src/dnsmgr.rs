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
