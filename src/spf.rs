//! SPF records (RFC 7208) as text we edit and count, not evaluate: build, merge into a foreign record,
//! count DNS lookups, split for the 255-character TXT limit (DESIGN-mail-dns.md section 13.4).

/// Lookups SPF allows in one evaluation (RFC 7208 section 4.6.4).
pub const MAX_LOOKUPS: u32 = 10;

fn terms(record: &str) -> Vec<&str> {
    record.split_whitespace().skip(1).collect() // the first is `v=spf1`
}

fn is_spf(record: &str) -> bool {
    record
        .split_whitespace()
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))
}

fn is_all(t: &str) -> bool {
    t.trim_start_matches(['+', '-', '~', '?'])
        .eq_ignore_ascii_case("all")
}

/// How strict an `all` term is; a merge never lowers it.
fn strength(all: &str) -> u8 {
    match all.chars().next() {
        Some('-') => 3,
        Some('~') => 2,
        Some('?') => 1,
        _ => 0, // `all` and `+all` accept everything
    }
}

fn mechanism(t: &str) -> &str {
    let t = t.trim_start_matches(['+', '-', '~', '?']);
    t.split([':', '/', '=']).next().unwrap_or(t)
}

pub fn has_ptr(record: &str) -> bool {
    terms(record)
        .iter()
        .any(|t| mechanism(t).eq_ignore_ascii_case("ptr"))
}

/// A new record: our includes, then `all` (`~all` or `-all`).
pub fn build(includes: &[&str], all: &str) -> String {
    let mut s = String::from("v=spf1");
    for i in includes {
        s += &format!(" include:{i}");
    }
    s + " " + all
}

/// `existing` with our includes added and `all` no weaker than `want_all`. Every other term is kept as it is.
/// A record that redirects has no `all` of its own, so none is added.
pub fn merge(existing: &str, includes: &[&str], want_all: &str) -> Result<String, String> {
    if !is_spf(existing) {
        return Err("not an SPF record".into());
    }
    let mut kept: Vec<String> = vec![];
    let mut all: Option<String> = None;
    for t in terms(existing) {
        if is_all(t) {
            all = Some(t.to_lowercase());
        } else {
            kept.push(t.to_string());
        }
    }
    for i in includes {
        let want = format!("include:{i}");
        if !kept
            .iter()
            .any(|t| t.trim_start_matches('+').eq_ignore_ascii_case(&want))
        {
            kept.push(want);
        }
    }
    let redirects = kept
        .iter()
        .any(|t| mechanism(t).eq_ignore_ascii_case("redirect"));
    let all = match all {
        Some(a) if strength(&a) >= strength(want_all) => Some(a),
        _ if redirects => None,
        _ => Some(want_all.to_string()),
    };
    kept.extend(all);
    Ok(format!("v=spf1 {}", kept.join(" ")).replace("v=spf1  ", "v=spf1 "))
}

/// DNS lookups this record costs, following `include` and `redirect` through `txt` (the SPF text of a domain).
/// Stops past the limit: the answer then only says "too many", not the exact total.
pub fn lookups(record: &str, txt: &dyn Fn(&str) -> Option<String>) -> u32 {
    fn walk(record: &str, txt: &dyn Fn(&str) -> Option<String>, depth: u32, n: &mut u32) {
        for t in terms(record) {
            let m = mechanism(t).to_lowercase();
            if !matches!(
                m.as_str(),
                "include" | "a" | "mx" | "ptr" | "exists" | "redirect"
            ) {
                continue;
            }
            *n += 1;
            if *n > MAX_LOOKUPS || depth >= MAX_LOOKUPS {
                *n = (*n).max(MAX_LOOKUPS + 1);
                return;
            }
            if matches!(m.as_str(), "include" | "redirect") {
                let target = t.split_once([':', '=']).map_or("", |x| x.1);
                if let Some(inner) = txt(target).filter(|r| is_spf(r)) {
                    walk(&inner, txt, depth + 1, n);
                }
            }
        }
    }
    let mut n = 0;
    walk(record, txt, 0, &mut n);
    n
}

/// `merge`, refused when the result passes ten lookups, naming the count.
pub fn merge_checked(
    existing: &str,
    includes: &[&str],
    want_all: &str,
    txt: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let m = merge(existing, includes, want_all)?;
    let n = lookups(&m, txt);
    if n > MAX_LOOKUPS {
        return Err(format!(
            "that SPF record would need more than {MAX_LOOKUPS} DNS lookups ({n}{}); receivers reject it",
            if n > MAX_LOOKUPS { "+" } else { "" }
        ));
    }
    Ok(m)
}

/// Strings of at most 255 bytes, as a TXT record carries a long value.
pub fn split_txt(s: &str) -> Vec<&str> {
    s.as_bytes()
        .chunks(255)
        .map(|c| std::str::from_utf8(c).expect("SPF text is ASCII"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn builds_a_fresh_record() {
        assert_eq!(
            build(&["spf.mtasv.net"], "~all"),
            "v=spf1 include:spf.mtasv.net ~all"
        );
        assert_eq!(build(&[], "-all"), "v=spf1 -all");
    }

    #[test]
    fn merge_keeps_foreign_terms_and_adds_ours_once() {
        let m = merge(
            "v=spf1 ip4:192.0.2.0/24 include:_spf.google.com ~all",
            &["spf.mtasv.net"],
            "~all",
        )
        .unwrap();
        assert_eq!(
            m,
            "v=spf1 ip4:192.0.2.0/24 include:_spf.google.com include:spf.mtasv.net ~all"
        );
        assert_eq!(merge(&m, &["spf.mtasv.net"], "~all").unwrap(), m); // again: no change
    }

    #[test]
    fn merge_never_loosens_all() {
        let hard = merge("v=spf1 include:a.example -all", &["spf.mtasv.net"], "~all").unwrap();
        assert!(hard.ends_with(" -all"), "{hard}");
        // a weaker one is raised to what was asked
        assert!(
            merge("v=spf1 +all", &[], "~all")
                .unwrap()
                .ends_with(" ~all")
        );
        assert!(
            merge("v=spf1 mx", &[], "-all")
                .unwrap()
                .ends_with(" mx -all")
        );
    }

    #[test]
    fn a_redirect_gets_no_all_added() {
        let m = merge(
            "v=spf1 redirect=_spf.example.net",
            &["spf.mtasv.net"],
            "~all",
        )
        .unwrap();
        assert_eq!(m, "v=spf1 redirect=_spf.example.net include:spf.mtasv.net");
        assert!(merge("v=DMARC1; p=none", &[], "~all").is_err());
    }

    #[test]
    fn counts_lookups_through_includes_and_stops_at_the_limit() {
        let txt = |d: &str| match d {
            "a.example" => Some("v=spf1 include:b.example mx ~all".to_string()),
            "b.example" => Some("v=spf1 a a a ~all".to_string()),
            "loop.example" => Some("v=spf1 include:loop.example ~all".to_string()),
            _ => None,
        };
        // include a (1) + b (1) + its mx (1) + b's three a (3) + our own `a` (1)
        assert_eq!(
            lookups("v=spf1 include:a.example a ip4:192.0.2.1 ~all", &txt),
            7
        );
        assert_eq!(
            lookups("v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 -all", &none),
            0
        );
        assert!(lookups("v=spf1 include:loop.example ~all", &txt) > MAX_LOOKUPS); // a loop ends, over the limit
    }

    #[test]
    fn a_merge_over_ten_lookups_is_refused_with_the_count() {
        let existing = "v=spf1 a mx a mx a mx a mx a mx ~all"; // already ten
        let e = merge_checked(existing, &["spf.mtasv.net"], "~all", &none).unwrap_err();
        assert!(e.contains("more than 10") && e.contains("11"), "{e}");
        assert!(merge_checked("v=spf1 mx ~all", &["spf.mtasv.net"], "~all", &none).is_ok());
    }

    #[test]
    fn long_values_split_at_255_and_ptr_is_flagged() {
        let s = format!("v=spf1 {} ~all", "ip4:192.0.2.1 ".repeat(30));
        let parts = split_txt(&s);
        assert!(parts.len() > 1 && parts.iter().all(|p| p.len() <= 255));
        assert_eq!(parts.concat(), s);
        assert!(has_ptr("v=spf1 ptr -all") && !has_ptr("v=spf1 ip4:1.2.3.4 -all"));
    }
}
