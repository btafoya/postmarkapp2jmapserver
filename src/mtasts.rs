//! MTA-STS (RFC 8461): the policy text and the id in the `_mta-sts` TXT record, which changes exactly when the policy does.

use sha2::{Digest, Sha256};

/// The policy file served at `https://mta-sts.<domain>/.well-known/mta-sts.txt`.
/// `mx` lists the hostnames that may receive the domain's mail.
pub fn policy(mode: &str, mx: &[&str], max_age: u32) -> String {
    let mut s = format!("version: STSv1\r\nmode: {mode}\r\n");
    for h in mx {
        s += &format!("mx: {h}\r\n");
    }
    s + &format!("max_age: {max_age}\r\n")
}

/// First 16 hex digits of the policy's SHA-256: a stable id that changes only with the policy.
pub fn id(policy: &str) -> String {
    Sha256::digest(policy.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_id_changes_when_and_only_when_the_policy_does() {
        let a = policy("testing", &["mail.example.com"], 86400);
        assert_eq!(id(&a), id(&policy("testing", &["mail.example.com"], 86400)));
        assert_eq!(id(&a).len(), 16);
        for other in [
            policy("enforce", &["mail.example.com"], 86400),
            policy(
                "testing",
                &["mail.example.com", "inbound.postmarkapp.com"],
                86400,
            ),
            policy("testing", &["mail.example.com"], 604800),
            policy("testing", &["mail2.example.com"], 86400),
        ] {
            assert_ne!(id(&a), id(&other));
        }
    }

    #[test]
    fn the_policy_is_crlf_lines_in_the_rfc_order() {
        assert_eq!(
            policy("testing", &["a.example"], 60),
            "version: STSv1\r\nmode: testing\r\nmx: a.example\r\nmax_age: 60\r\n"
        );
    }
}
