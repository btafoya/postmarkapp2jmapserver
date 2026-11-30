mod auth;
mod calendar;
mod cloudflare;
mod contacts;
mod directory;
mod dnsmgr;
mod dnsprop;
mod doctor;
mod events;
mod exchange;
mod filenode;
mod filter;
mod icsparse;
mod ingest;
mod init;
mod install;
mod itip;
mod jmap;
mod jmap_account;
mod jmap_events;
mod jmap_mail;
mod jmap_mailbox;
mod jmap_sieve;
mod mail;
mod mailcfg;
mod mbox;
mod mtasts;
mod mx;
mod oauth;
mod outbound;
mod passkeys;
mod photos;
mod pm_admin;
mod push;
mod recovery;
mod reminders;
mod reports;
mod secrets;
mod servanago;
mod sharing;
mod smtp;
mod softdelete;
mod spf;
mod store;
mod totp;
mod ui;
mod uninstall;
mod upgrade;
mod web_sites;
mod webauthn;
mod webhook;
mod wizard;

use std::{env, path::Path, sync::Arc, time::Duration};

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

// ponytail: configuration is environment-only; a TOML file comes with the systemd packaging (N1).
fn var(k: &str) -> store::Result<String> {
    env::var(k).map_err(|_| format!("{k} is not set").into())
}

async fn run() -> store::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    // Installing touches the host, not the mail data: it must not open (and so create) a database.
    if args.first().map(String::as_str) == Some("install") {
        std::process::exit(install::cli(&args[1..])?);
    }
    if args.first().map(String::as_str) == Some("uninstall") {
        std::process::exit(uninstall::cli(&args[1..])?);
    }
    if args.first().map(String::as_str) == Some("upgrade") {
        std::process::exit(upgrade::cli(&args[1..]).await?);
    }
    if args.first().map(String::as_str) == Some("init") {
        std::process::exit(init::cli(&args[1..])?);
    }
    if args.first().map(String::as_str) == Some("doctor") {
        std::process::exit(doctor::cli(&args[1..]).await?);
    }
    let store = Arc::new(store::Store::open(Path::new(
        &env::var("P2J_DATA").unwrap_or_else(|_| "data".into()),
    ))?);
    // Calendar replies, updates and cancellations that arrive by mail change events only if the sender's own domain signed the message (DKIM).
    // "off" accepts them from any sender, which lets anyone forge an attendee's answer or an organizer's change: use it only if your senders cannot sign.
    if env::var("P2J_IMIP_AUTH").is_ok_and(|v| v.eq_ignore_ascii_case("off")) {
        tracing::warn!(
            "P2J_IMIP_AUTH=off: scheduling mail is accepted without checking who sent it"
        );
        store.set_imip_auth(false);
    }
    // How long a message the user deleted can still be restored (days; 0 = deleted is deleted).
    if let Ok(d) = env::var("P2J_RECOVERY_DAYS") {
        store.set_recovery_days(
            d.parse::<u64>()
                .map_err(|_| "P2J_RECOVERY_DAYS must be a whole number of days")?,
        );
    }
    if let Ok(mb) = env::var("P2J_MIN_FREE_MB") {
        store.set_min_free(
            mb.parse::<u64>()
                .map_err(|_| "P2J_MIN_FREE_MB must be a whole number")?
                << 20,
        );
    }
    match (args.first().map(String::as_str), args.get(1)) {
        (Some("account"), Some(email)) => println!("created account {} (id {})", email, store.create_account(email)?),
        (Some("password"), Some(email)) => {
            // From the environment or stdin, never argv (visible in process lists).
            let pw = match env::var("P2J_PASSWORD") {
                Ok(p) => p,
                Err(_) => std::io::read_to_string(std::io::stdin())?.trim_end_matches(['\n', '\r']).to_string(),
            };
            if pw.chars().count() < 8 {
                return Err("password must be at least 8 characters".into());
            }
            store.set_password(email, &pw)?;
            println!("password set for {email}");
        }
        (Some("keygen"), Some(path)) => {
            crate::secrets::generate_key_file(Path::new(path))?;
            println!("wrote a new key to {path} (mode 600); set P2J_KEY_FILE={path} and back it up: without it stored tokens cannot be read");
        }
        (Some("domain"), Some(name)) => println!("domain {name} (id {})", store.create_domain(name)?),
        (Some("domain-mode"), Some(name)) => {
            // domain-mode <domain> <postmark|direct|both>: where inbound mail arrives. Run the setup again afterwards to publish the DNS.
            let mode = args.get(2).ok_or("usage: domain-mode <domain> <postmark|direct|both>")?;
            let id = store.domain_id(name)?.ok_or("no such domain")?;
            let mut m = store.domain_mail(id)?;
            m.set("mode", mode)?;
            store.set_domain_mail(id, &m)?;
            println!("{name}: inbound mode is now {mode}");
        }
        (Some("domain-mail"), Some(name)) if args.len() > 3 => {
            // domain-mail <domain> <key> <value>; report_account takes an email address.
            let id = store.domain_id(name)?.ok_or("no such domain")?;
            let mut m = store.domain_mail(id)?;
            if args[2] == "report_account" {
                m.report_account = Some(store.account_by_email(&args[3])?.ok_or("no such account")?);
            } else {
                m.set(&args[2], &args[3])?;
            }
            store.set_domain_mail(id, &m)?;
            println!("{name}: {} = {}", args[2], args[3]);
        }
        (Some("alias"), Some(address)) if args.len() > 2 => {
            store.set_alias(address, &args[2..])?;
            println!("alias {address} -> {}", args[2..].join(", "));
        }
        (Some("admin"), Some(email)) => {
            store.set_role(email, "superadmin")?;
            println!("{email} is now a superadmin");
        }
        (Some("client"), Some(_)) => {
            // client [--first-party] <id> <redirect_uri>...; first-party clients always get JMAP scopes.
            let first_party = args[1..].iter().any(|a| a == "--first-party").then_some(true);
            let rest: Vec<String> = args[1..].iter().filter(|a| *a != "--first-party").cloned().collect();
            let (id, uris) = rest.split_first().ok_or("usage: client [--first-party] <id> <redirect_uri>...")?;
            store.register_client(id, uris, first_party)?;
            println!("registered client {id} with {} redirect URI(s){}", uris.len(), if first_party.is_some() { " (first-party)" } else { "" });
        }
        (Some("quota"), Some(email)) => {
            // quota <email> <megabytes|->: "-" removes the limit. Over it, inbound mail is refused until space is freed.
            match args.get(2).map(String::as_str) {
                Some("-") => store.set_quota(email, None)?,
                Some(mb) => store.set_quota(email, Some(mb.parse::<u64>().map_err(|_| "quota must be a whole number of megabytes, or -")? << 20))?,
                None => return Err("usage: quota <email> <megabytes|->".into()),
            }
            println!("quota updated for {email}");
        }
        (Some("export"), Some(email)) => {
            // export <email> <new-dir>: one mbox file per mailbox (refuses a directory that already has files).
            let dest = args.get(2).ok_or("usage: export <email> <new-directory>")?;
            let acct = store.account_by_email(email)?.ok_or("no such account")?;
            println!("exported {} message(s) to {dest}", mbox::export(&store, acct, Path::new(dest))?);
        }
        (Some("import"), Some(email)) => {
            // import <email> <mailbox> <file.mbox>: adds the messages to that mailbox (created if missing), marked read; repeating it adds nothing.
            let (mailbox, file) = (args.get(2).ok_or("usage: import <email> <mailbox> <file.mbox>")?, args.get(3).ok_or("usage: import <email> <mailbox> <file.mbox>")?);
            let acct = store.account_by_email(email)?.ok_or("no such account")?;
            let r = mbox::import(&store, acct, mailbox, Path::new(file))?;
            println!("imported {} message(s), {} already there, {} skipped (too large, over quota or unreadable)", r.added, r.duplicates, r.skipped);
        }
        (Some("reindex"), _) => println!("indexed {} messages for search", store.reindex_search()?),
        (Some("backup"), Some(dest)) => {
            store.backup(Path::new(dest))?;
            println!("backup written to {dest} (a data directory: point P2J_DATA at it to restore; the key file is not included)");
        }
        (Some("spam"), Some(domain)) => {
            // spam <domain> <junk|-> <discard|-> [days]: scores at or above a threshold go to Junk / Quarantine; "-" turns a tier off.
            let tier = |i: usize| -> store::Result<Option<f64>> {
                match args.get(i).map(String::as_str) {
                    Some("-") => Ok(None),
                    Some(v) => Ok(Some(v.parse()?)),
                    None => Err("usage: spam <domain> <junk|-> <discard|-> [days]".into()),
                }
            };
            let days = args.get(4).map(|d| d.parse()).transpose()?.unwrap_or(30);
            store.set_spam(domain, tier(2)?, tier(3)?, days)?;
            println!("spam tiers set for {domain} (quarantine kept {days} days)");
        }
        (Some("sieve"), Some(email)) => {
            // sieve <email> <file|->: validate, store as "main" and activate; "-" reads stdin. Use "off" to turn filtering off.
            let acct = store.account_by_email(email)?.ok_or("no such account")?;
            match args.get(2).map(String::as_str) {
                Some("off") => {
                    store.activate_script(acct, None)?;
                    println!("sieve filtering is off for {email}");
                }
                Some(src) => {
                    let text = if src == "-" { std::io::read_to_string(std::io::stdin())? } else { std::fs::read_to_string(src)? };
                    store.put_script(acct, "main", &text)?;
                    store.activate_script(acct, Some("main"))?;
                    println!("sieve script active for {email}");
                }
                None => return Err("usage: sieve <email> <file|-|off>".into()),
            }
        }
        (Some("totp-reset"), Some(email)) => {
            // Lost authenticator and recovery codes: the operator turns 2FA off; a superadmin must enrol again at next sign-in.
            store.two_factor_reset(store.account_by_email(email)?.ok_or("no such account")?)?;
            println!("two-factor authentication (authenticator and passkeys) is off for {email}");
        }
        (Some("exchange"), Some(email)) => {
            let name = args.get(2).ok_or("usage: exchange <email> <device name>")?;
            println!("{}", store.exchange_credential_create(email, name)?);
        }
        (Some("token"), Some(email)) => {
            let acct = store.account_by_email(email)?.ok_or("no such account")?;
            println!("{}", store.create_token(acct)?);
        }
        (None | Some("serve"), _) => {
            // Postmark is set up from the web UI: each domain sends with its own server token, read from the vault when it sends.
            let vault = secrets::Vault::from_env()?;
            let pm = outbound::Postmark::new(&env::var("P2J_POSTMARK_URL").unwrap_or_else(|_| "https://api.postmarkapp.com".into()), vault.clone());
            let notify = Arc::new(tokio::sync::Notify::new());
            tokio::spawn({
                let (store, notify) = (store.clone(), notify.clone());
                async move {
                    loop {
                        while outbound::send_due(&store, &pm, store::now()).await > 0 {}
                        tokio::select! { _ = notify.notified() => {}, _ = tokio::time::sleep(Duration::from_secs(10)) => {} }
                    }
                }
            });
            tokio::spawn({
                let store = store.clone();
                async move {
                    loop {
                        match store.purge_quarantine(store::now()) {
                            Ok(n) if n > 0 => tracing::info!("purged {n} quarantined message(s)"),
                            Err(e) => tracing::warn!("quarantine purge: {e}"),
                            _ => {}
                        }
                        match store.purge_deleted(store::now()) {
                            Ok(n) if n > 0 => tracing::info!("forgot {n} deleted message(s) past the recovery window"),
                            Err(e) => tracing::warn!("recovery purge: {e}"),
                            _ => {}
                        }
                        match store.purge_kept(store::now()) {
                            Ok(n) if n > 0 => tracing::info!("forgot {n} audit copy(ies) past their retention"),
                            Err(e) => tracing::warn!("audit copy purge: {e}"),
                            _ => {}
                        }
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                    }
                }
            });
            let integrations = wizard::Integrations {
                cf_base: env::var("P2J_CLOUDFLARE_URL").unwrap_or_else(|_| cloudflare::DEFAULT_BASE.into()),
                pm_base: env::var("P2J_POSTMARK_URL").unwrap_or_else(|_| pm_admin::DEFAULT_BASE.into()),
                exchange: env::var("P2J_EXCHANGE").is_ok_and(|v| v == "on"),
                mx_host: env::var("P2J_MX_HOSTNAME").ok().filter(|h| !h.is_empty()),
                servanago_url: env::var("P2J_SERVANAGO_URL").unwrap_or_else(|_| "http://127.0.0.1:8080/mcp".into()),
                listen_port: env::var("P2J_LISTEN").ok().and_then(|l| l.parse::<std::net::SocketAddr>().ok()).map_or(8080, |a| a.port()),
                public_ip: env::var("P2J_PUBLIC_IP").ok().filter(|v| !v.is_empty()),
                public_ip6: env::var("P2J_PUBLIC_IP6").ok().filter(|v| !v.is_empty()),
                servanago_allow_full: env::var("P2J_SERVANAGO_ALLOW_FULL_TOKEN").is_ok_and(|v| v == "on"),
                caa_issuers: env::var("P2J_CAA_ISSUERS")
                    .unwrap_or_else(|_| "letsencrypt.org".into())
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                owner: {
                    let url = var("P2J_PUBLIC_URL")?;
                    let host = env::var("P2J_HOSTNAME").unwrap_or_else(|_| {
                        let h = url.split_once("://").map_or(url.as_str(), |(_, h)| h);
                        h.split(['/', ':']).next().unwrap_or(h).to_string()
                    });
                    dnsmgr::Owner::new(&host)?
                },
            };
            tokio::spawn(push::run(store.clone(), push::Pusher::new()));
            tokio::spawn(reminders::run(store.clone()));
            let j = jmap::Jmap::new(store.clone(), &var("P2J_PUBLIC_URL")?, notify).with_vault(vault.clone());
            let mut j = j;
            if let Ok(mb) = env::var("P2J_MAX_UPLOAD_MB") {
                j.max_upload = (mb.parse::<usize>().map_err(|_| "P2J_MAX_UPLOAD_MB must be a whole number")?).clamp(1, 100) << 20; // uploads are held in memory while they arrive, so there is a ceiling
            }
            let j = j.with_integrations(integrations);
            // SMTP submission for local apps: off unless P2J_SMTP_LISTEN names local addresses; a bad value stops the start rather than listening somewhere unintended.
            if let Ok(list) = env::var("P2J_SMTP_LISTEN") {
                let addrs = smtp::parse_listen(&list).map_err(|e| format!("P2J_SMTP_LISTEN: {e}"))?;
                tokio::spawn(smtp::run(smtp::Server::new(store.clone(), vault.clone(), j.limiter.clone(), j.notify.clone()), addrs));
            }
            // Direct SMTP inbound (port 25): off unless P2J_MX_LISTEN is set; unlike submission it may be public.
            if let Ok(list) = env::var("P2J_MX_LISTEN") {
                let addrs: Vec<std::net::SocketAddr> = list
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.parse().map_err(|_| format!("P2J_MX_LISTEN: {s:?} is not an address and port like 0.0.0.0:25")))
                    .collect::<Result<_, _>>()?;
                if addrs.is_empty() {
                    return Err("P2J_MX_LISTEN: no address given".into());
                }
                let host = var("P2J_MX_HOSTNAME").map_err(|_| "P2J_MX_LISTEN needs P2J_MX_HOSTNAME (the name in the MX record)")?;
                let mb: usize = match env::var("P2J_MX_MAX_MESSAGE_MB") {
                    Ok(v) => v.parse().map_err(|_| "P2J_MX_MAX_MESSAGE_MB must be a whole number")?,
                    Err(_) => 50,
                };
                // The certificate is a file we only read (ServanaGo's export by default); a missing or wrong one stops the start.
                let cert = env::var("P2J_MX_CERT").unwrap_or_else(|_| format!("/var/lib/servanago-certs/{host}.crt"));
                let key = env::var("P2J_MX_KEY").unwrap_or_else(|_| format!("/var/lib/servanago-certs/{host}.key"));
                let tls = mx::Tls::start(cert.into(), key.into(), host.clone()).map_err(|e| format!("P2J_MX_CERT/P2J_MX_KEY: {e}"))?;
                let mut srv = mx::Server::new(store.clone(), &host, mb.clamp(1, 150) << 20);
                srv.tls = Some(tls);
                // Addresses that skip greylisting, the rate limit and the recipient-guessing ban (CIDRs, comma separated).
                srv.gate = Arc::new(mx::gate::Gate::new(mx::gate::parse_allow(&env::var("P2J_MX_ALLOW").unwrap_or_default()).map_err(|e| format!("P2J_MX_ALLOW: {e}"))?));
                srv.dns = Some(Arc::new(mx::verdict::Dns::system()?));
                tokio::spawn(mx::run(srv, addrs));
            }
            // Setup runs that were waiting on DNS are retried every five minutes.
            tokio::spawn({
                let j = j.clone();
                async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        let env = wizard::Env { store: &j.store, vault: &j.vault, cfg: &j.integrations, public_base: &j.base };
                        if let Err(e) = wizard::retry_waiting(&env).await {
                            tracing::warn!("setup retry: {e}");
                        }
                    }
                }
            });
            let j_exchange = j.clone();
            let app = webhook::router(webhook::Hooks { store: store.clone(), vault })
                .merge(jmap::router(j.clone()))
                .merge(ui::router(j.clone()))
                .merge(oauth::router(oauth::Oauth::load(j)?));
            // MTA-STS policies (served on mta-sts.<domain>) exist only while the MX listener is on; off, the path answers 404.
            let app = match (env::var("P2J_MX_LISTEN"), env::var("P2J_MX_HOSTNAME")) {
                (Ok(_), Ok(mx_host)) => app.merge(mtasts::router(mtasts::Policies { store: store.clone(), mx_host })),
                _ => app,
            };
            // Exchange protocols (DESIGN-exchange.md): off unless asked for, and then the paths exist; off, they answer 404 like any unknown path.
            let app = if env::var("P2J_EXCHANGE").is_ok_and(|v| v == "on") { app.merge(exchange::router(j_exchange)) } else { app };
            let app = app
                .layer(axum::middleware::from_fn(access_log))
                .layer(axum::middleware::from_fn(events::stamp));
            let listen = env::var("P2J_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            tracing::info!("listening on {listen}");
            notify_ready();
            axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
        _ => return Err("usage: postmark2jmap [serve] | keygen <path> | domain <name> | account <email> | alias <address|*@domain> <account>... | admin <email> | password <email> | client [--first-party] <id> <redirect_uri>... | quota <email> <megabytes|-> | reindex | backup <empty-dir> | uninstall [--dry-run] [--yes] [--purge [--backup|--no-backup]] | upgrade [--dry-run] [--yes] [--no-backup] [--force] [--from FILE] | init [--username NAME] | doctor [--offline] [--root DIR] | install [--dry-run] [--yes] [--prefix DIR] [--root DIR] [--public-url URL] [--listen ADDR:PORT] [--smtp-listen ADDR:PORT[,ADDR:PORT...]] | export <email> <new-dir> | import <email> <mailbox> <file.mbox> | spam <domain> <junk|-> <discard|-> [days] | sieve <email> <file|-|off> | totp-reset <email> | token <email> | exchange <email> <device name>".into()),
    }
    Ok(())
}

/// Ctrl-C, or SIGTERM which is what systemd sends on stop.
// ponytail: the WAL is not checkpointed on exit; SQLite replays it at the next open, so nothing acknowledged is lost.
async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
}

/// Tell systemd (`Type=notify`) the listener is up. A no-op outside systemd.
fn notify_ready() {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    };
    let Ok(path) = env::var("NOTIFY_SOCKET") else {
        return;
    };
    let addr = match path.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&path),
    };
    match (addr, UnixDatagram::unbound()) {
        (Ok(a), Ok(s)) => {
            if let Err(e) = s.send_to_addr(b"READY=1", &a) {
                tracing::warn!("systemd notify: {e}");
            }
        }
        _ => tracing::warn!("systemd notify: bad NOTIFY_SOCKET"),
    }
}

/// One line per request: method, path (no query: it can carry OAuth codes), status, milliseconds.
async fn access_log(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let (m, p, t) = (
        req.method().clone(),
        req.uri().path().to_string(),
        std::time::Instant::now(),
    );
    let res = next.run(req).await;
    tracing::info!(
        "{m} {p} {} {}ms",
        res.status().as_u16(),
        t.elapsed().as_millis()
    );
    res
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
