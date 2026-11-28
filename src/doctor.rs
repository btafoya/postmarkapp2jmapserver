//! `postmark2jmap doctor`: read-only checks that say what is wrong with an install before a deploy fails in a confusing way (stage 7.2).
//! Exit code 0 all good, 1 warnings, 2 problems. It changes nothing, opens the database read-only (immutable, so it can never leave a root-owned file next to
//! the service's), and never prints or decrypts a secret: only variable names and whether a stored token exists.

use crate::install::{SERVICE_USER, service_user_ids};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, PartialOrd, Debug)]
pub enum Level {
    Ok,
    Skipped,
    Warn,
    Problem,
}

#[derive(Debug)]
pub struct Finding {
    pub level: Level,
    pub text: String,
}

pub struct Doctor {
    /// "/" for the real system; anything else is a staged tree.
    pub root: PathBuf,
    /// Ask systemd about the unit (needs the real `systemctl`).
    pub exec: bool,
    pub systemctl: String,
    pub journalctl: String,
    /// Skip the checks that leave this machine (the public URL, Postmark).
    pub offline: bool,
    /// Where to look for the public URL instead of the configured one (tests; the configured value is still checked for shape).
    pub public_override: Option<String>,
}

// Values the env template ships with; a variable still holding one has not been set up.
const PLACEHOLDER_HOSTS: [&str; 1] = ["mail.example.com"];

struct Report(Vec<Finding>);

impl Report {
    fn add(&mut self, level: Level, text: impl Into<String>) {
        self.0.push(Finding {
            level,
            text: text.into(),
        });
    }
    fn ok(&mut self, text: impl Into<String>) {
        self.add(Level::Ok, text);
    }
    fn warn(&mut self, text: impl Into<String>) {
        self.add(Level::Warn, text);
    }
    fn problem(&mut self, text: impl Into<String>) {
        self.add(Level::Problem, text);
    }
    fn skipped(&mut self, text: impl Into<String>) {
        self.add(Level::Skipped, text);
    }
}

pub fn exit_code(findings: &[Finding]) -> i32 {
    match findings
        .iter()
        .map(|f| f.level)
        .fold(Level::Ok, |a, b| if b > a { b } else { a })
    {
        Level::Problem => 2,
        Level::Warn => 1,
        _ => 0,
    }
}

pub fn render(findings: &[Finding]) -> Vec<String> {
    let mut lines: Vec<String> = findings
        .iter()
        .map(|f| {
            let tag = match f.level {
                Level::Ok => "ok     ",
                Level::Skipped => "skipped",
                Level::Warn => "WARN   ",
                Level::Problem => "PROBLEM",
            };
            format!("{tag} {}", f.text)
        })
        .collect();
    let count = |l: Level| findings.iter().filter(|f| f.level == l).count();
    lines.push(format!(
        "{} problem(s), {} warning(s)",
        count(Level::Problem),
        count(Level::Warn)
    ));
    lines
}

fn at(d: &Doctor, absolute: &str) -> PathBuf {
    d.root.join(absolute.trim_start_matches('/'))
}

/// `KEY=VALUE` lines of a systemd env file (comments and blank lines skipped, one pair of quotes removed).
pub(crate) fn parse_env(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (k, v) = l.split_once('=').filter(|_| !l.starts_with('#'))?;
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                .unwrap_or(v);
            Some((k.trim().to_string(), v.to_string()))
        })
        .collect()
}

/// `Environment=A=1 B=2` lines of a unit, and the credential path of the key.
/// The settings the service runs with: the unit's `Environment=` lines, then the env file on top (systemd's order).
pub(crate) fn read_vars(root: &Path) -> HashMap<String, String> {
    let unit = fs::read_to_string(root.join("etc/systemd/system/postmark2jmap.service")).ok();
    let mut vars = unit.as_deref().map(parse_unit).unwrap_or_default().0;
    if let Ok(text) = fs::read_to_string(root.join("etc/postmark2jmap.env")) {
        vars.extend(parse_env(&text));
    }
    vars
}

pub(crate) fn parse_unit(text: &str) -> (HashMap<String, String>, Option<String>) {
    let mut env = HashMap::new();
    let mut key = None;
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("Environment=") {
            for pair in rest.split_whitespace() {
                if let Some((k, v)) = pair.split_once('=') {
                    env.insert(k.to_string(), v.to_string());
                }
            }
        }
        if let Some(rest) = l.strip_prefix("LoadCredential=p2j-key:") {
            key = Some(rest.trim().to_string());
        }
    }
    (env, key)
}

fn mode(m: &fs::Metadata) -> u32 {
    m.permissions().mode() & 0o777
}

fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0)
        .then(|| s.f_bavail as u64 * s.f_frsize as u64)
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client")
}

/// Output of a command if it ran, trimmed (stdout only: a stopped unit makes `systemctl is-active` exit non-zero while still printing its state).
fn command_out(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub async fn check(d: &Doctor) -> Vec<Finding> {
    let mut r = Report(vec![]);
    let service_user = service_user_ids(&d.root).ok().flatten();
    match service_user {
        Some((uid, _)) => r.ok(format!("the system user {SERVICE_USER} exists (uid {uid})")),
        None => r.problem(format!(
            "the system user {SERVICE_USER} does not exist: run `postmark2jmap install`"
        )),
    }

    // ---- the unit ----
    let unit_path = at(d, "/etc/systemd/system/postmark2jmap.service");
    let unit = fs::read_to_string(&unit_path).ok();
    let mut active: Option<bool> = None;
    match &unit {
        None => r.problem(format!(
            "{} is not installed: run `postmark2jmap install`",
            unit_path.display()
        )),
        Some(_) if !d.exec => r.skipped("the service state is not checked outside the real system"),
        Some(_) => {
            match command_out(&d.systemctl, &["is-enabled", "postmark2jmap"]).as_deref() {
                Some("enabled") => r.ok("the service is enabled at boot"),
                Some(other) => r.warn(format!(
                    "the service is not enabled at boot ({other}): systemctl enable postmark2jmap"
                )),
                None => r.skipped("systemctl could not be run"),
            }
            match command_out(&d.systemctl, &["is-active", "postmark2jmap"]).as_deref() {
                Some("active") => {
                    active = Some(true);
                    r.ok("the service is running");
                }
                Some(state) => {
                    active = Some(false);
                    let tail = command_out(
                        &d.journalctl,
                        &["-u", "postmark2jmap", "-n", "15", "--no-pager", "-o", "cat"],
                    )
                    .unwrap_or_default();
                    let tail: Vec<String> = tail
                        .lines()
                        .rev()
                        .take(15)
                        .map(|l| l.chars().take(200).collect::<String>())
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    r.problem(format!(
                        "the service is {state}: systemctl start postmark2jmap{}",
                        if tail.is_empty() {
                            String::new()
                        } else {
                            format!("; last log lines:\n        {}", tail.join("\n        "))
                        }
                    ));
                }
                None => r.skipped("systemctl could not be run"),
            }
        }
    }

    // ---- configuration: the unit's own Environment=, then the env file on top (the order systemd uses) ----
    let (mut vars, unit_key) = unit.as_deref().map(parse_unit).unwrap_or_default();
    let env_path = at(d, "/etc/postmark2jmap.env");
    match fs::read_to_string(&env_path) {
        Ok(text) => {
            vars.extend(parse_env(&text));
            match fs::metadata(&env_path) {
                Ok(m) if mode(&m) & 0o077 != 0 => r.problem(format!(
                    "{} is readable by others (mode {:o}): chmod 600 {}",
                    env_path.display(),
                    mode(&m),
                    env_path.display()
                )),
                Ok(m) if m.uid() != 0 && d.root == Path::new("/") => r.warn(format!(
                    "{} is not owned by root: chown root {}",
                    env_path.display(),
                    env_path.display()
                )),
                Ok(_) => r.ok(format!("{} is private", env_path.display())),
                Err(_) => {}
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            r.skipped(format!("{} cannot be read: run doctor as root to check the settings; using this shell's environment instead", env_path.display()));
            vars.extend(std::env::vars().filter(|(k, _)| k.starts_with("P2J_")));
        }
        Err(_) => {
            r.problem(format!(
                "{} is missing: run `postmark2jmap install`",
                env_path.display()
            ));
            vars.extend(std::env::vars().filter(|(k, _)| k.starts_with("P2J_")));
        }
    }
    let var = |k: &str| vars.get(k).filter(|v| !v.is_empty()).cloned();

    let public = var("P2J_PUBLIC_URL");
    match &public {
        None => r.problem(
            "P2J_PUBLIC_URL is not set: the https address users and Postmark reach this server at",
        ),
        Some(u) => {
            let host = u.strip_prefix("https://");
            if host.is_none() {
                r.problem("P2J_PUBLIC_URL must start with https:// (Postmark only calls https hooks and sign-in cookies need it)");
            } else if host.is_some_and(|h| h.contains('/') || h.is_empty()) {
                r.problem("P2J_PUBLIC_URL must be just the address, like https://mail.example.com (no path or trailing slash)");
            } else if host.is_some_and(|h| PLACEHOLDER_HOSTS.contains(&h)) {
                r.problem("P2J_PUBLIC_URL still holds the template value: set your own address");
            } else {
                r.ok("P2J_PUBLIC_URL looks right");
            }
        }
    }
    // Postmark and Cloudflare are set up from the web UI; these older settings are ignored now.
    for k in ["P2J_POSTMARK_TOKEN", "P2J_INBOUND_AUTH"] {
        if var(k).is_some() {
            r.warn(format!("{k} is no longer used (Postmark is set up from the web UI): remove it from the env file"));
        }
    }
    for k in ["P2J_MIN_FREE_MB", "P2J_MAX_UPLOAD_MB", "P2J_RECOVERY_DAYS"] {
        if var(k).is_some_and(|v| v.parse::<u64>().is_err()) {
            r.problem(format!("{k} must be a whole number"));
        }
    }
    if var("P2J_IMIP_AUTH").is_some_and(|v| v.eq_ignore_ascii_case("off")) {
        r.warn("P2J_IMIP_AUTH=off: calendar replies and updates are accepted from any sender (anyone can forge an answer)");
    }

    // ---- the key ----
    let key_path = unit_key
        .map(|k| at(d, &k))
        .or_else(|| var("P2J_KEY_FILE").map(PathBuf::from));
    match key_path {
        None => r.warn("no key file is configured (LoadCredential=p2j-key in the unit, or P2J_KEY_FILE): stored integration secrets cannot be encrypted"),
        Some(p) => match (fs::metadata(&p), fs::read_to_string(&p)) {
            (Ok(m), Ok(text)) => {
                let t = text.trim();
                if mode(&m) & 0o077 != 0 {
                    r.problem(format!("the key {} is readable by others (mode {:o}): chmod 600 {}", p.display(), mode(&m), p.display()));
                } else if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
                    r.problem(format!("the key {} is not 64 hex characters: make a new one with `postmark2jmap keygen` (stored secrets from the old key are lost)", p.display()));
                } else {
                    r.ok(format!("the key {} is private and well formed", p.display()));
                }
            }
            (Err(e), _) if e.kind() == std::io::ErrorKind::NotFound => r.problem(format!("the key {} is missing: run `postmark2jmap keygen {}`", p.display(), p.display())),
            _ => r.skipped(format!("the key {} cannot be read: run doctor as root", p.display())),
        },
    }

    // ---- the data directory ----
    let data = PathBuf::from(var("P2J_DATA").unwrap_or_else(|| "data".into()));
    let data = if data.is_absolute() {
        at(d, &data.to_string_lossy())
    } else {
        data
    };
    match fs::metadata(&data) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => r.problem(format!("the data directory {} does not exist: run `postmark2jmap install` (or start the service once)", data.display())),
        Err(_) => r.skipped(format!("the data directory {} cannot be read: run doctor as root or as {SERVICE_USER}", data.display())),
        Ok(m) => {
            let mut wrong_owner: Vec<String> = vec![];
            if let Some((uid, _)) = service_user {
                let entries = fs::read_dir(&data).into_iter().flatten().flatten().map(|e| e.path()).chain(std::iter::once(data.clone()));
                wrong_owner = entries.filter(|p| fs::metadata(p).is_ok_and(|m| m.uid() != uid)).map(|p| p.display().to_string()).collect();
            }
            if !wrong_owner.is_empty() {
                r.problem(format!("{} is not owned by {SERVICE_USER} (a root-owned database cannot be written by the service): chown -R {SERVICE_USER}:{SERVICE_USER} {}", wrong_owner.join(", "), data.display()));
            } else if mode(&m) & 0o077 != 0 {
                r.warn(format!("the data directory {} is open to others (mode {:o}): chmod 700 {}", data.display(), mode(&m), data.display()));
            } else {
                r.ok(format!("the data directory {} exists with the right owner", data.display()));
            }
            let min_mb = var("P2J_MIN_FREE_MB").and_then(|v| v.parse::<u64>().ok()).unwrap_or(100);
            match free_bytes(&data) {
                Some(f) if f >> 20 < min_mb => r.problem(format!("only {} MB free where the data lives; inbound mail is refused below {min_mb} MB (P2J_MIN_FREE_MB)", f >> 20)),
                Some(f) if f >> 20 < min_mb * 2 => r.warn(format!("{} MB free where the data lives, close to the {min_mb} MB limit below which inbound mail is refused", f >> 20)),
                Some(f) => r.ok(format!("{} MB free where the data lives", f >> 20)),
                None => r.skipped("free disk space could not be read"),
            }
        }
    }

    // ---- is it answering ----
    let listen = var("P2J_LISTEN").unwrap_or_else(|| "127.0.0.1:8080".into());
    if active == Some(false) {
        r.skipped("the health check is skipped while the service is not running");
    } else {
        match client().get(format!("http://{listen}/healthz")).send().await {
            Ok(resp) if resp.status().is_success() => r.ok(format!("{listen}/healthz answers (database and disk are fine)")),
            Ok(resp) => r.problem(format!("{listen}/healthz answered {} (the database or the disk is not fine; see the journal)", resp.status().as_u16())),
            Err(_) => r.problem(format!("nothing answers on {listen}: is the service running, and is P2J_LISTEN right?")),
        }
    }

    // ---- SMTP submission for local apps (only when switched on) ----
    if let Some(list) = var("P2J_SMTP_LISTEN") {
        match crate::smtp::parse_listen(&list) {
            Err(e) => r.problem(format!("P2J_SMTP_LISTEN: {e}")),
            Ok(_) if active == Some(false) => {
                r.skipped("the SMTP listener check is skipped while the service is not running")
            }
            Ok(addrs) => {
                for a in addrs {
                    let banner = async {
                        use tokio::io::AsyncReadExt;
                        let mut s = tokio::net::TcpStream::connect(a).await.ok()?;
                        let mut b = [0u8; 3];
                        s.read_exact(&mut b).await.ok()?;
                        Some(b == *b"220")
                    };
                    match tokio::time::timeout(std::time::Duration::from_secs(3), banner).await {
                        Ok(Some(true)) => r.ok(match crate::smtp::reach_hint(a) {
                            Some(h) => format!("SMTP submission answers on {a} ({h})"),
                            None => format!("SMTP submission answers on {a}"),
                        }),
                        _ => r.warn(format!("nothing answers SMTP on {a}: is the address up (a docker bridge may come up after the service), and is the service running?")),
                    }
                }
            }
        }
    }

    // ---- direct SMTP inbound (only when switched on) ----
    if let Some(list) = var("P2J_MX_LISTEN") {
        let addrs: Result<Vec<std::net::SocketAddr>, _> =
            list.split(',').map(|s| s.trim().parse()).collect();
        match (addrs, var("P2J_MX_HOSTNAME")) {
            (Err(_), _) => r.problem(format!(
                "P2J_MX_LISTEN {list:?} is not a list of ADDR:PORT: the server will not start"
            )),
            (_, None) => {
                r.problem("P2J_MX_LISTEN needs P2J_MX_HOSTNAME: the server will not start")
            }
            (Ok(addrs), Some(host)) => {
                let cert = var("P2J_MX_CERT")
                    .unwrap_or_else(|| format!("/var/lib/servanago-certs/{host}.crt"));
                let key = var("P2J_MX_KEY")
                    .unwrap_or_else(|| format!("/var/lib/servanago-certs/{host}.key"));
                let (cert, key) = (at(d, &cert), at(d, &key));
                match crate::mx::check_certificate(&cert, &key, &host) {
                    Ok(()) => r.ok(format!("the SMTP certificate covers {host}")),
                    Err(e) => r.problem(format!(
                        "the SMTP certificate cannot be used ({e}): the server will not start"
                    )),
                }
                // A key anyone can read is a stolen identity; ServanaGo exports it 0640 for the certs group.
                if fs::metadata(&key).is_ok_and(|m| mode(&m) & 0o004 != 0) {
                    r.problem(format!("{} is readable by everyone", key.display()));
                }
                if addrs.iter().any(|a| a.port() < 1024)
                    && !unit
                        .as_deref()
                        .is_some_and(|u| u.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"))
                {
                    r.problem("a port below 1024 needs AmbientCapabilities=CAP_NET_BIND_SERVICE in the unit: run `postmark2jmap install --mx-listen ... --mx-host ...` on a fresh unit, or add it by hand");
                }
                if active == Some(false) {
                    r.skipped(
                        "the SMTP listener check is skipped while the service is not running",
                    );
                } else {
                    for a in addrs {
                        // A wildcard listener is reached through loopback.
                        let target = if a.ip().is_unspecified() {
                            std::net::SocketAddr::from(([127, 0, 0, 1], a.port()))
                        } else {
                            a
                        };
                        let banner = async {
                            use tokio::io::AsyncReadExt;
                            let mut s = tokio::net::TcpStream::connect(target).await.ok()?;
                            let mut b = [0u8; 3];
                            s.read_exact(&mut b).await.ok()?;
                            Some(b == *b"220")
                        };
                        match tokio::time::timeout(std::time::Duration::from_secs(3), banner).await {
                            Ok(Some(true)) => r.ok(format!("SMTP inbound answers on {a}")),
                            _ => r.warn(format!("nothing answers SMTP on {a}: is the service running, and does the host firewall allow the port (ufw allow {}/tcp)?", a.port())),
                        }
                    }
                }
            }
        }
    }

    // ---- what the rest of the world sees ----
    if d.offline {
        r.skipped("the public URL is not checked (--offline)");
    } else {
        let base = d
            .public_override
            .clone()
            .or_else(|| public.clone().filter(|u| u.starts_with("https://")));
        match base {
            None => r.skipped("the public URL is not checked until P2J_PUBLIC_URL is valid"),
            Some(b) => match client().get(format!("{}/.well-known/jmap", b.trim_end_matches('/'))).send().await {
                Ok(resp) if resp.status().is_redirection() && resp.headers().get("location").and_then(|l| l.to_str().ok()).is_some_and(|l| l.ends_with("/jmap/session")) => {
                    r.ok("the public URL reaches this server (/.well-known/jmap redirects to the session)")
                }
                Ok(resp) => r.problem(format!("the public URL answered {} for /.well-known/jmap instead of redirecting to the session: is the reverse proxy (Caddy) pointed at this server?", resp.status().as_u16())),
                Err(_) => r.problem("the public URL cannot be reached: check DNS, the reverse proxy and the firewall"),
            },
        }
    }

    // ---- Exchange protocols (only when switched on) ----
    let exchange_on = var("P2J_EXCHANGE").as_deref() == Some("on");
    if exchange_on && !d.offline {
        let base = d
            .public_override
            .clone()
            .or_else(|| public.clone().filter(|u| u.starts_with("https://")));
        match base {
            None => r.skipped("the Exchange paths are not checked until P2J_PUBLIC_URL is valid"),
            Some(b) => {
                // Any answer but 404 (401 and 405 are normal for an unauthenticated GET) means the proxy sends the path to this server.
                for (path, what) in [
                    (
                        "/autodiscover/autodiscover.json?Email=doctor@example.org&Protocol=AutodiscoverV1",
                        "Autodiscover",
                    ),
                    ("/Microsoft-Server-ActiveSync", "ActiveSync"),
                    ("/EWS/Exchange.asmx", "EWS"),
                    ("/mapi/emsmdb/", "MAPI over HTTP"),
                    ("/mapi/nspi/", "the MAPI address book"),
                ] {
                    match client().get(format!("{}{path}", b.trim_end_matches('/'))).send().await {
                        Ok(resp) if resp.status().as_u16() == 404 => r.problem(format!("{what}: {path} answered 404: send /mapi /EWS /Microsoft-Server-ActiveSync /autodiscover /Autodiscover /OAB to this server in the reverse proxy (prefix kept, long read timeout)")),
                        Ok(_) => r.ok(format!("{what} reaches this server")),
                        Err(_) => r.problem(format!("{what}: {path} cannot be reached")),
                    }
                }
            }
        }
    }

    // ---- is there anything to sign in to ----
    let db = data.join("db.sqlite");
    if !db.exists() {
        r.warn("there is no database yet: start the service once, then create the first administrator with `postmark2jmap init`");
    } else {
        // Stopped service: immutable reads the file as it is, with no -wal or -shm created beside it.
        // Running service (both exist, so the service has the database open): immutable would ignore the WAL and miss recent writes,
        // and a plain read-only open creates nothing.
        let live = ["db.sqlite-wal", "db.sqlite-shm"]
            .iter()
            .all(|f| data.join(f).exists());
        let mode = if live { "mode=ro" } else { "immutable=1" };
        let uri = format!(
            "file:{}?{mode}",
            db.to_string_lossy()
                .replace('%', "%25")
                .replace('?', "%3f")
                .replace('#', "%23")
        );
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI;
        match rusqlite::Connection::open_with_flags(uri, flags) {
            Err(_) => {
                r.skipped("the database cannot be read: run doctor as root or as the service user")
            }
            Ok(c) => {
                let count = |sql: &str| c.query_row(sql, [], |row| row.get::<_, i64>(0));
                match (
                    count("SELECT COUNT(*) FROM domains"),
                    count("SELECT COUNT(*) FROM accounts WHERE role='superadmin'"),
                ) {
                    (Ok(0), _) => {
                        r.warn("no domain exists yet: add one under Domains in the web UI")
                    }
                    (Ok(_), Ok(0)) => {
                        r.warn("no superadmin exists yet: create one with `postmark2jmap init`")
                    }
                    (Ok(_), Ok(_)) => r.ok("a domain and a superadmin exist"),
                    _ => r.warn("the database has no tables yet: start the service once"),
                }
                // Exchange clients find the server at autodiscover.<domain>.
                if exchange_on && !d.offline {
                    let domains: Vec<String> = c
                        .prepare("SELECT name FROM domains ORDER BY name")
                        .and_then(|mut st| {
                            st.query_map([], |row| row.get(0))
                                .and_then(|rows| rows.collect())
                        })
                        .unwrap_or_default();
                    for host in domains.iter().flat_map(|name| {
                        ["autodiscover", "exchange"].map(|l| format!("{l}.{name}"))
                    }) {
                        let resolves = tokio::net::lookup_host((host.as_str(), 443))
                            .await
                            .is_ok_and(|mut a| a.next().is_some());
                        match resolves {
                            true => r.ok(format!("{host} resolves")),
                            false => r.warn(format!("{host} does not resolve: Exchange clients find the server there; add a CNAME to the mail host (the Cloudflare setup does it) and give it a certificate")),
                        }
                    }
                }
                // Presence only: the tokens are encrypted and doctor never decrypts anything.
                if count("SELECT COUNT(*) FROM domains").is_ok_and(|n| n > 0) {
                    for (name, label) in [
                        ("postmark_account_token", "Postmark Account token"),
                        ("cloudflare_token", "Cloudflare token"),
                    ] {
                        match c.query_row(
                            "SELECT EXISTS(SELECT 1 FROM secrets WHERE name=?)",
                            [name],
                            |row| row.get::<_, bool>(0),
                        ) {
                            Ok(true) => r.ok(format!("the {label} is set")),
                            Ok(false) => r.warn(format!(
                                "the {label} is not set: add it under Integrations in the web UI"
                            )),
                            Err(_) => {}
                        }
                    }
                }
            }
        }
    }
    r.0
}

/// `postmark2jmap doctor [--offline] [--root DIR]`; returns the exit code.
pub async fn cli(args: &[String]) -> crate::store::Result<i32> {
    let (mut offline, mut root) = (false, PathBuf::from("/"));
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--offline" => offline = true,
            "--root" => root = PathBuf::from(it.next().ok_or("--root needs a directory")?),
            _ => return Err("usage: doctor [--offline] [--root DIR]".into()),
        }
    }
    let real = root == Path::new("/");
    let d = Doctor {
        root,
        exec: real,
        systemctl: std::env::var("P2J_SYSTEMCTL").unwrap_or_else(|_| "systemctl".into()),
        journalctl: std::env::var("P2J_JOURNALCTL").unwrap_or_else(|_| "journalctl".into()),
        offline,
        public_override: None,
    };
    let findings = check(&d).await;
    for l in render(&findings) {
        println!("{l}");
    }
    Ok(exit_code(&findings))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{install, store::Store};
    use axum::{
        Router,
        extract::State,
        http::{HeaderMap, StatusCode, header},
        response::IntoResponse,
        routing::get,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    };

    #[derive(Default)]
    pub(crate) struct Mock {
        pub(crate) hits: AtomicUsize,
        pub(crate) health: AtomicU16,
        pub(crate) redirect: AtomicU16, // 0 = redirect to the session as expected, anything else = answer 200
    }

    pub(crate) struct Fx {
        pub(crate) dir: tempfile::TempDir,
        pub(crate) root: PathBuf,
        pub(crate) mock: Arc<Mock>,
        pub(crate) port: u16,
    }

    pub(crate) fn script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    async fn healthz(State(m): State<Arc<Mock>>) -> StatusCode {
        m.hits.fetch_add(1, Ordering::SeqCst);
        StatusCode::from_u16(m.health.load(Ordering::SeqCst)).unwrap()
    }

    async fn well_known(State(m): State<Arc<Mock>>) -> axum::response::Response {
        m.hits.fetch_add(1, Ordering::SeqCst);
        if m.redirect.load(Ordering::SeqCst) == 0 {
            (
                StatusCode::PERMANENT_REDIRECT,
                [(header::LOCATION, "/jmap/session")],
            )
                .into_response()
        } else {
            StatusCode::OK.into_response()
        }
    }

    /// A staged install made by the installer itself, filled in like an operator would, with a database, a key, mock services and a stand-in systemctl.
    pub(crate) async fn fixture() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        fs::write(
            root.join("etc/passwd"),
            format!("postmark2jmap:x:{uid}:{gid}::/nonexistent:/usr/sbin/nologin\n"),
        )
        .unwrap();
        let exe = dir.path().join("binary");
        fs::write(&exe, b"binary").unwrap();
        let host = install::Host {
            root: root.clone(),
            exec: false,
            chown: false,
            systemctl: "x".into(),
            useradd: "x".into(),
            exe,
        };
        install::run(
            &host,
            &install::Options {
                yes: true,
                ..Default::default()
            },
            &|| true,
        )
        .unwrap();

        let mock = Arc::new(Mock::default());
        mock.health.store(200, Ordering::SeqCst);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let app = Router::new()
            .route("/healthz", get(healthz))
            .route("/.well-known/jmap", get(well_known))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let env_path = root.join("etc/postmark2jmap.env");
        let env = fs::read_to_string(&env_path).unwrap().replace(
            "P2J_PUBLIC_URL=https://mail.example.com",
            "P2J_PUBLIC_URL=https://mail.example.org",
        );
        fs::write(&env_path, format!("{env}P2J_LISTEN=127.0.0.1:{port}\n")).unwrap();

        let data = root.join("var/lib/postmark2jmap");
        let s = Store::open(&data).unwrap();
        s.create_domain("example.org").unwrap();
        s.create_account("admin@example.org").unwrap();
        s.set_role("admin@example.org", "superadmin").unwrap();
        // the two tokens entered in the web UI (encrypted rows; doctor only looks that they exist)
        s.read(|c| Ok(c.execute("INSERT INTO secrets VALUES ('postmark_account_token', x'00'), ('cloudflare_token', x'00')", [])?)).unwrap();
        drop(s);

        fs::write(dir.path().join("enabled"), "enabled").unwrap();
        fs::write(dir.path().join("active"), "active").unwrap();
        script(
            &dir.path().join("systemctl"),
            &format!(
                "case \"$1\" in is-enabled) cat {d}/enabled;; is-active) cat {d}/active;; esac",
                d = dir.path().display()
            ),
        );
        script(
            &dir.path().join("journalctl"),
            "echo 'booting'; echo 'P2J_PUBLIC_URL is not set'",
        );
        Fx {
            dir,
            root,
            mock,
            port,
        }
    }

    impl Fx {
        pub(crate) fn doctor(&self) -> Doctor {
            Doctor {
                root: self.root.clone(),
                exec: true,
                systemctl: self.dir.path().join("systemctl").display().to_string(),
                journalctl: self.dir.path().join("journalctl").display().to_string(),
                offline: false,
                public_override: Some(format!("http://127.0.0.1:{}", self.port)),
            }
        }
        fn env_path(&self) -> PathBuf {
            self.root.join("etc/postmark2jmap.env")
        }
        fn edit_env(&self, from: &str, to: &str) {
            let t = fs::read_to_string(self.env_path()).unwrap();
            assert!(t.contains(from), "{from} not in env");
            fs::write(self.env_path(), t.replace(from, to)).unwrap();
        }
        fn append_env(&self, line: &str) {
            let mut t = fs::read_to_string(self.env_path()).unwrap();
            t.push_str(line);
            t.push('\n');
            fs::write(self.env_path(), t).unwrap();
        }
        async fn check(&self) -> Vec<Finding> {
            check(&self.doctor()).await
        }
    }

    fn has(f: &[Finding], level: Level, needle: &str) -> bool {
        f.iter()
            .any(|x| x.level == level && x.text.contains(needle))
    }

    fn only_this_is_wrong(f: &[Finding], level: Level, needle: &str) {
        let bad: Vec<&Finding> = f.iter().filter(|x| x.level >= Level::Warn).collect();
        assert!(
            bad.len() == 1 && bad[0].level == level && bad[0].text.contains(needle),
            "expected exactly one {level:?} about {needle:?}, got {bad:#?}"
        );
    }

    #[tokio::test]
    async fn a_correct_install_is_all_ok_and_prints_no_secret() {
        let fx = fixture().await;
        let f = fx.check().await;
        assert_eq!(
            exit_code(&f),
            0,
            "{:#?}",
            f.iter()
                .filter(|x| x.level != Level::Ok)
                .collect::<Vec<_>>()
        );
        let text = render(&f).join("\n");
        for want in [
            "system user",
            "enabled at boot",
            "running",
            "private",
            "P2J_PUBLIC_URL looks right",
            "Postmark Account token is set",
            "Cloudflare token is set",
            "healthz answers",
            "public URL reaches",
            "a domain and a superadmin",
        ] {
            assert!(text.contains(want), "{want} missing:\n{text}");
        }
        assert_eq!(text.lines().last().unwrap(), "0 problem(s), 0 warning(s)");
    }

    #[tokio::test]
    async fn unset_or_template_settings_are_problems_with_the_variable_named() {
        let fx = fixture().await;
        fx.edit_env(
            "P2J_PUBLIC_URL=https://mail.example.org",
            "P2J_PUBLIC_URL=https://mail.example.com",
        );
        only_this_is_wrong(
            &fx.check().await,
            Level::Problem,
            "P2J_PUBLIC_URL still holds the template value",
        );
        for (url, why) in [
            ("http://mail.example.org", "must start with https://"),
            ("https://mail.example.org/mail", "just the address"),
            ("https://mail.example.org/", "just the address"),
        ] {
            let fx = fixture().await;
            fx.edit_env(
                "P2J_PUBLIC_URL=https://mail.example.org",
                &format!("P2J_PUBLIC_URL={url}"),
            );
            assert!(has(&fx.check().await, Level::Problem, why), "{url}");
        }
        // the old Postmark settings are ignored now: left in the file, they are only a warning each, and never printed
        let fx = fixture().await;
        fx.append_env(
            "P2J_POSTMARK_TOKEN=tok-REALLYSECRET-123\nP2J_INBOUND_AUTH=postmark:hook-SECRET-456",
        );
        let f = fx.check().await;
        assert!(
            has(&f, Level::Warn, "P2J_POSTMARK_TOKEN is no longer used")
                && has(&f, Level::Warn, "P2J_INBOUND_AUTH is no longer used")
        );
        assert_eq!(exit_code(&f), 1);
        assert!(
            !render(&f).join("\n").contains("REALLYSECRET")
                && !render(&f).join("\n").contains("hook-SECRET")
        );
        let fx = fixture().await;
        fx.append_env("P2J_RECOVERY_DAYS=soon");
        only_this_is_wrong(
            &fx.check().await,
            Level::Problem,
            "P2J_RECOVERY_DAYS must be a whole number",
        );
        let fx = fixture().await;
        fx.append_env("P2J_IMIP_AUTH=off");
        only_this_is_wrong(&fx.check().await, Level::Warn, "P2J_IMIP_AUTH=off");
    }

    #[tokio::test]
    async fn file_modes_owners_and_the_key_are_checked() {
        let fx = fixture().await;
        fs::set_permissions(fx.env_path(), fs::Permissions::from_mode(0o644)).unwrap();
        only_this_is_wrong(&fx.check().await, Level::Problem, "readable by others");
        let fx = fixture().await;
        let key = fx.root.join("etc/postmark2jmap.key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        only_this_is_wrong(&fx.check().await, Level::Problem, "key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&key, "not a key\n").unwrap();
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "not 64 hex characters"
        ));
        fs::remove_file(&key).unwrap();
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "is missing: run `postmark2jmap keygen"
        ));
        // a data directory (and the database in it) owned by someone else than the service user
        let fx = fixture().await;
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        fs::write(
            fx.root.join("etc/passwd"),
            format!(
                "postmark2jmap:x:{}:{gid}::/nonexistent:/usr/sbin/nologin\n",
                uid + 1
            ),
        )
        .unwrap();
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "is not owned by postmark2jmap"
        ));
        // no such user at all
        fs::write(fx.root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "system user postmark2jmap does not exist"
        ));
        // a data directory open to others
        let fx = fixture().await;
        fs::set_permissions(
            fx.root.join("var/lib/postmark2jmap"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        only_this_is_wrong(&fx.check().await, Level::Warn, "open to others");
        let fx = fixture().await;
        fs::remove_dir_all(fx.root.join("var/lib/postmark2jmap")).unwrap();
        assert!(has(&fx.check().await, Level::Problem, "data directory"));
        // little free space is a problem, a margin a warning
        let fx = fixture().await;
        fx.append_env("P2J_MIN_FREE_MB=999999999");
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "inbound mail is refused below"
        ));
    }

    #[tokio::test]
    async fn the_service_state_and_health_are_checked_and_a_failed_start_shows_the_log() {
        let fx = fixture().await;
        fs::write(fx.dir.path().join("enabled"), "disabled").unwrap();
        only_this_is_wrong(&fx.check().await, Level::Warn, "not enabled at boot");
        let fx = fixture().await;
        fs::write(fx.dir.path().join("active"), "failed").unwrap();
        let f = fx.check().await;
        assert!(
            has(&f, Level::Problem, "the service is failed")
                && has(&f, Level::Problem, "P2J_PUBLIC_URL is not set"),
            "the journal tail is shown: {f:#?}"
        );
        assert!(has(&f, Level::Skipped, "health check is skipped")); // no second complaint about the same cause
        let fx = fixture().await;
        fx.mock.health.store(503, Ordering::SeqCst);
        only_this_is_wrong(&fx.check().await, Level::Problem, "answered 503");
        let fx = fixture().await;
        fx.append_env("P2J_LISTEN=127.0.0.1:1");
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "nothing answers on 127.0.0.1:1"
        ));
        let fx = fixture().await;
        fs::remove_file(fx.root.join("etc/systemd/system/postmark2jmap.service")).unwrap();
        assert!(has(&fx.check().await, Level::Problem, "is not installed"));
    }

    #[tokio::test]
    async fn the_public_url_is_checked_and_offline_makes_no_call() {
        let fx = fixture().await;
        fx.mock.redirect.store(1, Ordering::SeqCst);
        only_this_is_wrong(
            &fx.check().await,
            Level::Problem,
            "instead of redirecting to the session",
        );
        let mut d = fx.doctor();
        d.public_override = Some("http://127.0.0.1:1".into());
        assert!(has(
            &check(&d).await,
            Level::Problem,
            "public URL cannot be reached"
        ));
        // offline: only the local health check calls anything
        let fx = fixture().await;
        let mut d = fx.doctor();
        d.offline = true;
        let f = check(&d).await;
        assert_eq!(exit_code(&f), 0);
        assert_eq!(fx.mock.hits.load(Ordering::SeqCst), 1, "just /healthz");
        assert!(has(&f, Level::Skipped, "--offline"));
    }

    #[tokio::test]
    async fn direct_smtp_inbound_is_checked_only_when_switched_on() {
        use std::os::unix::fs::PermissionsExt;
        let silent = fixture().await.check().await;
        assert!(
            !silent.iter().any(|x| x.text.contains("SMTP")),
            "silent when off"
        );

        let fx = fixture().await;
        fx.append_env("P2J_MX_LISTEN=0.0.0.0:2525");
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "needs P2J_MX_HOSTNAME"
        ));
        let fx = fixture().await;
        fx.append_env("P2J_MX_LISTEN=nonsense\nP2J_MX_HOSTNAME=mx.example.net");
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "not a list of ADDR:PORT"
        ));

        // a missing certificate is a problem: the server would not start
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let gone = free.local_addr().unwrap();
        drop(free);
        let fx = fixture().await;
        fx.append_env(&format!("P2J_MX_LISTEN={gone}\nP2J_MX_HOSTNAME=mx.example.net\nP2J_MX_CERT=/etc/mx.crt\nP2J_MX_KEY=/etc/mx.key"));
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "certificate cannot be used"
        ));

        // a good pair with nothing listening: fine certificate, a warning about the port
        let etc = fx.root.join("etc");
        let (c, k) = (etc.join("mx.crt"), etc.join("mx.key"));
        crate::mx::tls::tests::make(&etc, &["mx.example.net"]);
        fs::rename(etc.join("c.pem"), &c).unwrap();
        fs::rename(etc.join("k.pem"), &k).unwrap();
        fs::set_permissions(&k, fs::Permissions::from_mode(0o640)).unwrap();
        let f = fx.check().await;
        assert!(
            has(&f, Level::Ok, "certificate covers mx.example.net"),
            "{f:#?}"
        );
        assert!(has(&f, Level::Warn, "nothing answers SMTP"), "{f:#?}");
        // a key everyone can read is a problem
        fs::set_permissions(&k, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "readable by everyone"
        ));
        fs::set_permissions(&k, fs::Permissions::from_mode(0o640)).unwrap();

        // something answering 220 on the port: ok
        let l = tokio::net::TcpListener::bind(gone).await.unwrap();
        tokio::spawn(async move {
            loop {
                if let Ok((mut s, _)) = l.accept().await {
                    use tokio::io::AsyncWriteExt;
                    let _ = s.write_all(b"220 mx ESMTP\r\n").await;
                }
            }
        });
        assert!(has(&fx.check().await, Level::Ok, "SMTP inbound answers"));

        // port 25 without the bind capability in the unit
        let fx = fixture().await;
        fx.append_env("P2J_MX_LISTEN=0.0.0.0:25\nP2J_MX_HOSTNAME=mx.example.net");
        assert!(has(
            &fx.check().await,
            Level::Problem,
            "CAP_NET_BIND_SERVICE"
        ));
    }

    #[tokio::test]
    async fn missing_integration_tokens_are_a_warning_once_there_is_a_domain() {
        let fx = fixture().await;
        let s = Store::open(&fx.root.join("var/lib/postmark2jmap")).unwrap();
        s.read(|c| Ok(c.execute("DELETE FROM secrets", [])?))
            .unwrap();
        drop(s);
        let f = fx.check().await;
        assert!(
            has(&f, Level::Warn, "Postmark Account token is not set")
                && has(&f, Level::Warn, "Cloudflare token is not set"),
            "{f:#?}"
        );
        assert_eq!(exit_code(&f), 1);
    }

    #[tokio::test]
    async fn an_empty_database_and_a_missing_one_are_warnings() {
        let fx = fixture().await;
        let data = fx.root.join("var/lib/postmark2jmap");
        let s = Store::open(&data).unwrap();
        s.read(|c| Ok(c.execute("DELETE FROM accounts WHERE role='superadmin'", [])?))
            .unwrap();
        drop(s);
        only_this_is_wrong(&fx.check().await, Level::Warn, "no superadmin exists yet");
        let s = Store::open(&data).unwrap();
        s.read(|c| Ok(c.execute("DELETE FROM domains", [])?))
            .unwrap();
        drop(s);
        only_this_is_wrong(&fx.check().await, Level::Warn, "no domain exists yet");
        for f in ["db.sqlite", "db.sqlite-wal", "db.sqlite-shm"] {
            let _ = fs::remove_file(data.join(f));
        }
        only_this_is_wrong(&fx.check().await, Level::Warn, "no database yet");
    }

    #[tokio::test]
    async fn a_live_service_whose_writes_are_still_in_the_wal_is_read_correctly() {
        let fx = fixture().await;
        let data = fx.root.join("var/lib/postmark2jmap");
        let s = Store::open(&data).unwrap(); // stays open, like the running service: its writes sit in db.sqlite-wal
        s.read(|c| Ok(c.execute("DELETE FROM domains", [])?))
            .unwrap();
        assert!(
            data.join("db.sqlite-wal").metadata().unwrap().len() > 0,
            "the write is still only in the WAL"
        );
        only_this_is_wrong(&fx.check().await, Level::Warn, "no domain exists yet");
        drop(s);
    }

    #[tokio::test]
    async fn the_smtp_listener_is_checked_only_when_it_is_switched_on() {
        use tokio::io::AsyncWriteExt;
        // off: nothing about SMTP is said
        let fx = fixture().await;
        let f = fx.check().await;
        assert!(
            !f.iter().any(|x| x.text.contains("SMTP")),
            "silent when it is not configured"
        );
        // on, with something that greets like SMTP on the address
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if let Ok((mut s, _)) = l.accept().await {
                    let _ = s.write_all(b"220 hi\r\n").await;
                }
            }
        });
        let fx = fixture().await;
        fx.append_env(&format!("P2J_SMTP_LISTEN={addr}"));
        assert!(has(&fx.check().await, Level::Ok, "SMTP submission answers"));
        // on, but nothing there: a warning (a docker bridge can come up after the service)
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let gone = free.local_addr().unwrap();
        drop(free);
        let fx = fixture().await;
        fx.append_env(&format!("P2J_SMTP_LISTEN={gone}"));
        assert!(has(&fx.check().await, Level::Warn, "nothing answers SMTP"));
        // a public or wildcard address is a problem: the server would refuse to start
        for bad in ["0.0.0.0:2525", "8.8.8.8:2525", "nonsense"] {
            let fx = fixture().await;
            fx.append_env(&format!("P2J_SMTP_LISTEN={bad}"));
            assert!(
                has(&fx.check().await, Level::Problem, "P2J_SMTP_LISTEN"),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn the_exchange_paths_are_checked_only_when_switched_on() {
        let fx = fixture().await;
        let f = fx.check().await;
        assert!(
            !f.iter()
                .any(|x| x.text.contains("Exchange") || x.text.contains("ActiveSync")),
            "silent when it is off"
        );
        fx.append_env("P2J_EXCHANGE=on");
        // the mock answers 404 for every Exchange path: the proxy is not sending them here
        let f = fx.check().await;
        assert!(
            has(
                &f,
                Level::Problem,
                "ActiveSync: /Microsoft-Server-ActiveSync answered 404"
            ),
            "{f:#?}"
        );
        // a server that answers them (405 for a GET is normal) is fine
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(
                l,
                Router::new().fallback(|| async { StatusCode::METHOD_NOT_ALLOWED }),
            )
            .await
            .unwrap()
        });
        let mut d = fx.doctor();
        d.public_override = Some(format!("http://127.0.0.1:{port}"));
        let f = check(&d).await;
        assert!(
            has(&f, Level::Ok, "EWS reaches this server")
                && has(&f, Level::Ok, "MAPI over HTTP reaches this server"),
            "{f:#?}"
        );
        // offline: nothing is called
        d.offline = true;
        assert!(
            !check(&d)
                .await
                .iter()
                .any(|x| x.text.contains("reaches this server"))
        );
    }

    #[tokio::test]
    async fn doctor_changes_nothing_on_disk() {
        let fx = fixture().await;
        let snapshot = |root: &Path| {
            let mut v = vec![];
            let mut stack = vec![root.to_path_buf()];
            while let Some(d) = stack.pop() {
                for e in fs::read_dir(&d).unwrap().flatten() {
                    let p = e.path();
                    let m = fs::metadata(&p).unwrap();
                    if m.is_dir() {
                        stack.push(p)
                    } else {
                        v.push((p, m.len(), mode(&m), m.mtime()))
                    }
                }
            }
            v.sort();
            v
        };
        let before = snapshot(&fx.root);
        fx.check().await;
        fx.check().await;
        assert_eq!(
            before,
            snapshot(&fx.root),
            "no file was created, changed or touched"
        );
    }

    #[tokio::test]
    async fn an_unreadable_env_file_is_skipped_not_guessed_when_not_root() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root can read anything
        }
        let fx = fixture().await;
        fs::set_permissions(fx.env_path(), fs::Permissions::from_mode(0o000)).unwrap();
        let f = fx.check().await;
        assert!(has(
            &f,
            Level::Skipped,
            "cannot be read: run doctor as root"
        ));
        fs::set_permissions(fx.env_path(), fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn exit_codes_follow_the_worst_finding() {
        let f = |l: Level| {
            vec![
                Finding {
                    level: Level::Ok,
                    text: String::new(),
                },
                Finding {
                    level: l,
                    text: String::new(),
                },
            ]
        };
        assert_eq!(
            (
                exit_code(&f(Level::Ok)),
                exit_code(&f(Level::Skipped)),
                exit_code(&f(Level::Warn)),
                exit_code(&f(Level::Problem))
            ),
            (0, 0, 1, 2)
        );
        assert_eq!(
            parse_env("# c\nA=1\nB=\"two words\"\nC='x'\n\nD = spaced \n")
                .get("B")
                .map(String::as_str),
            Some("two words")
        );
        let (env, key) =
            parse_unit("Environment=P2J_DATA=/d P2J_LISTEN=1.2.3.4:9\nLoadCredential=p2j-key:/k\n");
        assert_eq!(
            (
                env["P2J_DATA"].as_str(),
                env["P2J_LISTEN"].as_str(),
                key.as_deref()
            ),
            ("/d", "1.2.3.4:9", Some("/k"))
        );
    }
}
