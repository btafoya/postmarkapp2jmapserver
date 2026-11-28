//! The web hostnames this server needs (`autodiscover.<d>`, `exchange.<d>`, `mta-sts.<d>`, the mail host) as sites on
//! ServanaGo, which writes their address records and certificates (DESIGN-mail-dns.md section 21.3 to 21.5).
//! A site is ours when its notes start with this server's owner comment and name the same role; anything else is never touched.

use crate::{
    dnsmgr::{Own, Owner},
    servanago::{Client, SgError, Site, Spec},
};

#[derive(Debug, Clone, PartialEq)]
pub struct Want {
    /// `domain <name>` or `mailhost`
    pub role: String,
    pub hostnames: Vec<String>,
    /// Copy the certificates to the export directory (the mail host: our SMTP listener reads them).
    pub cert_export: bool,
}

pub struct Target<'a> {
    pub owner: &'a Owner,
    /// Our HTTP listener, on this host.
    pub port: u16,
    pub ip: Option<&'a str>,
    pub ip6: Option<&'a str>,
    /// A full (unscoped) ServanaGo token may be used.
    pub allow_full: bool,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    /// Not a failure: try again later.
    Wait(String),
    /// Needs a person.
    Block(String),
}

impl From<SgError> for Stop {
    fn from(e: SgError) -> Stop {
        match e {
            SgError::Auth => {
                Stop::Block("ServanaGo refused the token: enter it again under Integrations".into())
            }
            SgError::Rejected(m) => Stop::Block(format!("ServanaGo: {m}")),
            e => Stop::Wait(format!("{e}; will retry")),
        }
    }
}

/// The two lines every site of ours starts its notes with.
pub fn notes(owner: &Owner, role: &str) -> String {
    format!("{}\nrole: {role}", owner.tag)
}

/// (who wrote the notes, the role) of a site.
fn marker(owner: &Owner, s: &Site) -> (Own, String) {
    let mut lines = s.notes.lines();
    let who = owner.classify(lines.next());
    let role = lines
        .next()
        .and_then(|l| l.strip_prefix("role: "))
        .unwrap_or("")
        .trim()
        .to_string();
    (who, role)
}

fn sorted(v: &[String]) -> Vec<String> {
    let mut v: Vec<String> = v.iter().map(|h| h.to_lowercase()).collect();
    v.sort();
    v
}

/// What the site must look like; the fields it differs in are the update.
fn wanted(t: &Target, w: &Want) -> Spec {
    Spec {
        hostnames: Some(w.hostnames.clone()),
        kind: Some("proxy".into()),
        scheme: Some("http".into()),
        upstream_host: Some("127.0.0.1".into()),
        upstream_port: Some(t.port),
        enabled: Some(true),
        record_ip: t.ip.map(String::from),
        record_ip6: t.ip6.map(String::from),
        notes: Some(notes(t.owner, &w.role)),
        cert_export: Some(w.cert_export),
    }
}

/// Only what differs from the existing site.
fn diff(want: &Spec, have: &Site) -> Spec {
    let same_ip = |w: &Option<String>, h: &str| w.as_deref().is_none_or(|w| w == h);
    Spec {
        hostnames: want
            .hostnames
            .clone()
            .filter(|h| sorted(h) != sorted(&have.hostnames)),
        upstream_host: None,
        upstream_port: None,
        enabled: want.enabled.filter(|e| *e != have.enabled),
        record_ip: want
            .record_ip
            .clone()
            .filter(|_| !same_ip(&want.record_ip, &have.record_ip)),
        record_ip6: want
            .record_ip6
            .clone()
            .filter(|_| !same_ip(&want.record_ip6, &have.record_ip6)),
        notes: want.notes.clone().filter(|n| *n != have.notes),
        cert_export: want.cert_export.filter(|c| *c != have.cert_export),
        kind: None,
        scheme: None,
    }
    .with_upstream(want, have)
}

impl Spec {
    fn with_upstream(mut self, want: &Spec, have: &Site) -> Spec {
        let up = format!(
            "{}:{}",
            want.upstream_host.as_deref().unwrap_or(""),
            want.upstream_port.unwrap_or(0)
        );
        if up != have.upstream {
            self.upstream_host = want.upstream_host.clone();
            self.upstream_port = want.upstream_port;
        }
        self
    }

    fn is_empty(&self) -> bool {
        *self == Spec::default()
    }
}

/// Make the site for `w` exist and match, then report whether ServanaGo has finished its DNS and certificate work.
/// Every call is idempotent: a second run against an unchanged site makes no write.
pub async fn sync(client: &Client, t: &Target<'_>, w: &Want) -> Result<String, Stop> {
    let v = client.version().await?;
    match v.scope.as_str() {
        "scoped" => {}
        _ if t.allow_full => {}
        _ => {
            return Err(Stop::Block(
                "this is the full ServanaGo token; make a scoped one (it can only touch this server's sites) or set P2J_SERVANAGO_ALLOW_FULL_TOKEN=on".into(),
            ));
        }
    }
    if w.cert_export && !v.capabilities.iter().any(|c| c == "cert_export") {
        return Err(Stop::Block(
            "this ServanaGo cannot export certificates: update it".into(),
        ));
    }
    let want = wanted(t, w);
    let sites = client.list_sites().await?;
    let mine = sites.iter().find(|s| {
        let (who, role) = marker(t.owner, s);
        who == Own::Ours && role == w.role
    });
    let id = match mine {
        None => match client.create_site(&want).await {
            Ok(id) => id,
            Err(SgError::Rejected(m)) if m.contains("already belongs to a site") => {
                return Err(Stop::Block(format!(
                    "{m}. If that site is yours, paste these two lines at the start of its notes in ServanaGo so this server takes it over:\n{}",
                    notes(t.owner, &w.role)
                )));
            }
            Err(e) => return Err(e.into()),
        },
        Some(s) => {
            let d = diff(&want, s);
            if !d.is_empty() {
                client.update_site(s.id, &d).await?;
            }
            s.id
        }
    };
    let site = client.get_site(id).await?;
    if let Some(r) = site
        .dns
        .iter()
        .find(|r| matches!(r.state.as_str(), "error" | "conflict"))
    {
        return Err(Stop::Block(format!(
            "ServanaGo cannot set up {}: {} {}",
            r.hostname, r.state, r.error
        )));
    }
    if site.dns.iter().any(|r| r.state == "pending") {
        return Err(Stop::Wait(format!(
            "ServanaGo is still setting up {}; will retry",
            w.hostnames.join(", ")
        )));
    }
    Ok(format!("{} served by ServanaGo", w.hostnames.join(", ")))
}

/// Delete one of our own sites. The marker is checked on the list the server returns now, so a stale id or a site
/// someone re-labelled is refused. ServanaGo removes the records it wrote itself.
pub async fn remove(client: &Client, owner: &Owner, id: i64) -> Result<(), Stop> {
    let sites = client.list_sites().await?;
    let site = sites
        .iter()
        .find(|s| s.id == id)
        .filter(|s| marker(owner, s).0 == Own::Ours)
        .ok_or_else(|| Stop::Block("that site is not one this server made".into()))?;
    client.delete_site(site.id).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::servanago::tests::{S, TOKEN, serve};

    fn owner() -> Owner {
        Owner::new("mail.example.net").unwrap()
    }

    fn target(o: &Owner) -> Target<'_> {
        Target {
            owner: o,
            port: 18097,
            ip: Some("192.0.2.10"),
            ip6: None,
            allow_full: false,
        }
    }

    fn mta(d: &str) -> Want {
        Want {
            role: format!("domain {d}"),
            hostnames: vec![format!("mta-sts.{d}")],
            cert_export: false,
        }
    }

    async fn rig() -> (S, Client) {
        let s: S = Default::default();
        let c = Client::new(&serve(s.clone()).await, TOKEN).unwrap();
        (s, c)
    }

    #[tokio::test]
    async fn a_site_is_made_once_and_a_second_run_writes_nothing() {
        let (s, c) = rig().await;
        let o = owner();
        let w = Want {
            role: "mailhost".into(),
            hostnames: vec!["mx.example.net".into(), "mail.example.net".into()],
            cert_export: true,
        };
        let msg = sync(&c, &target(&o), &w).await.unwrap();
        assert!(msg.contains("mx.example.net"), "{msg}");
        let (n, site) = {
            let m = s.lock().unwrap();
            (m.writes, m.sites[0].clone())
        };
        assert_eq!(n, 1);
        assert_eq!(site["upstream"], "127.0.0.1:18097");
        assert_eq!(site["cert_export"], true);
        assert_eq!(site["record_ip"], "192.0.2.10");
        assert_eq!(
            site["notes"],
            "managed by postmark2jmap @ mail.example.net\nrole: mailhost"
        );
        sync(&c, &target(&o), &w).await.unwrap();
        assert_eq!(
            s.lock().unwrap().writes,
            1,
            "nothing changed, so nothing was written"
        );
    }

    #[tokio::test]
    async fn only_the_fields_that_drifted_are_updated() {
        let (s, c) = rig().await;
        let o = owner();
        sync(&c, &target(&o), &mta("example.com")).await.unwrap();
        s.lock().unwrap().sites[0]["upstream"] = "127.0.0.1:9999".into();
        s.lock().unwrap().sites[0]["enabled"] = false.into();
        let w0 = s.lock().unwrap().writes;
        sync(&c, &target(&o), &mta("example.com")).await.unwrap();
        let m = s.lock().unwrap();
        assert_eq!(m.writes, w0 + 1);
        assert_eq!(
            (
                m.sites[0]["upstream"].as_str(),
                m.sites[0]["enabled"].as_bool()
            ),
            (Some("127.0.0.1:18097"), Some(true))
        );
    }

    #[tokio::test]
    async fn a_hostname_held_by_another_site_blocks_with_the_lines_to_paste() {
        let (s, c) = rig().await;
        s.lock()
            .unwrap()
            .foreign_hosts
            .push("mta-sts.example.com".into());
        let o = owner();
        let Err(Stop::Block(m)) = sync(&c, &target(&o), &mta("example.com")).await else {
            panic!()
        };
        assert!(
            m.contains("already belongs to a site")
                && m.contains(
                    "managed by postmark2jmap @ mail.example.net\nrole: domain example.com"
                ),
            "{m}"
        );
    }

    #[tokio::test]
    async fn another_hosts_site_is_never_changed_and_blocks_instead() {
        let (s, c) = rig().await;
        s.lock().unwrap().next = 1;
        s.lock().unwrap().sites.push(serde_json::json!({"id": 1, "kind": "proxy", "hostnames": ["mta-sts.example.com"], "enabled": true,
            "notes": "managed by postmark2jmap @ other.example\nrole: domain example.com", "cert_export": false, "upstream": "127.0.0.1:1"}));
        let o = owner();
        assert!(matches!(
            sync(&c, &target(&o), &mta("example.com")).await,
            Err(Stop::Block(_))
        ));
        assert_eq!(
            s.lock().unwrap().sites[0]["upstream"],
            "127.0.0.1:1",
            "left as it was"
        );
        assert!(remove(&c, &o, 1).await.is_err(), "and never deleted");
        assert_eq!(s.lock().unwrap().sites.len(), 1);
    }

    #[tokio::test]
    async fn dns_that_is_pending_waits_and_an_error_blocks_with_ServanaGos_words() {
        let (s, c) = rig().await;
        let o = owner();
        s.lock().unwrap().dns_state = "pending".into();
        assert!(matches!(
            sync(&c, &target(&o), &mta("example.com")).await,
            Err(Stop::Wait(_))
        ));
        {
            let mut m = s.lock().unwrap();
            m.dns_state = "conflict".into();
            m.dns_error = "a CNAME already sits there".into();
        }
        let Err(Stop::Block(m)) = sync(&c, &target(&o), &mta("example.com")).await else {
            panic!()
        };
        assert!(
            m.contains("a CNAME already sits there") && m.contains("mta-sts.example.com"),
            "{m}"
        );
    }

    #[tokio::test]
    async fn a_server_that_is_down_waits_and_a_wrong_token_blocks() {
        let (s, c) = rig().await;
        let o = owner();
        s.lock().unwrap().down = true;
        assert!(matches!(
            sync(&c, &target(&o), &mta("example.com")).await,
            Err(Stop::Wait(_))
        ));
        s.lock().unwrap().down = false;
        let wrong = Client::new(&serve(s.clone()).await, "nope").unwrap();
        assert!(
            matches!(sync(&wrong, &target(&o), &mta("example.com")).await, Err(Stop::Block(m)) if m.contains("refused the token"))
        );
    }

    #[tokio::test]
    async fn remove_deletes_only_a_site_that_carries_our_marker() {
        let (s, c) = rig().await;
        let o = owner();
        sync(&c, &target(&o), &mta("example.com")).await.unwrap();
        assert!(remove(&c, &o, 99).await.is_err());
        remove(&c, &o, 1).await.unwrap();
        assert!(s.lock().unwrap().sites.is_empty());
    }
}
