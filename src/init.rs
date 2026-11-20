//! `postmark2jmap init`: the first-run setup after `install` (stage 7.3): the first domain, a superadmin with a password, and what to do next.
//!
//! The database work runs as the service user (when started as root it re-runs itself through `runuser`), so the files it creates are never root-owned.
//! The password comes from `P2J_PASSWORD` or a prompt, never from the command line. Existing domains and accounts are kept as they are, never changed.

use crate::{
    directory::{split_email, valid_domain},
    install::{SERVICE_USER, service_user_ids},
    store::{Result, Store},
};
use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
    process::Command,
};

const USAGE: &str = "usage: init --domain example.com --admin admin@example.com [--show-secret]   (the password is read from P2J_PASSWORD or asked for, never given on the command line)";
const MIN_PASSWORD: usize = 8;

#[derive(Debug, Default, Clone)]
pub struct Opts {
    pub domain: String,
    pub admin: String,
    pub show_secret: bool,
    /// Internal: this process is the copy started as the service user.
    pub as_service_user: bool,
}

/// What the service is configured with, as systemd gives it to the service.
#[derive(Debug, Default)]
pub struct Cfg {
    pub data: PathBuf,
    pub public_url: Option<String>,
    pub inbound_auth: Option<String>,
}

pub fn read_config(root: &Path) -> Cfg {
    let unit = std::fs::read_to_string(root.join("etc/systemd/system/postmark2jmap.service")).ok();
    let (mut vars, _) = unit.as_deref().map(crate::doctor::parse_unit).unwrap_or_default();
    if let Ok(text) = std::fs::read_to_string(root.join("etc/postmark2jmap.env")) {
        vars.extend(crate::doctor::parse_env(&text));
    }
    let data = PathBuf::from(vars.get("P2J_DATA").cloned().unwrap_or_else(|| "data".into()));
    Cfg {
        data: if data.is_absolute() { root.join(data.strip_prefix("/").unwrap_or(&data)) } else { data },
        public_url: vars.get("P2J_PUBLIC_URL").cloned().filter(|v| !v.is_empty()),
        inbound_auth: vars.get("P2J_INBOUND_AUTH").cloned().filter(|v| !v.is_empty()),
    }
}

#[derive(Debug, PartialEq)]
pub enum Mode {
    /// Do the database work in this process.
    Direct,
    /// Started as root: run the work as the service user.
    ViaServiceUser,
}

pub fn mode(euid: u32, as_service_user: bool, service_user_exists: bool) -> Result<Mode> {
    if as_service_user || euid != 0 {
        Ok(Mode::Direct)
    } else if service_user_exists {
        Ok(Mode::ViaServiceUser)
    } else {
        Err(format!("the system user {SERVICE_USER} does not exist: run `postmark2jmap install` first (init runs as that user so the database is never root-owned)").into())
    }
}

/// The password: from the environment if set, else from `read` (a prompt or a pipe).
fn password_from(env: Option<String>, read: impl FnOnce() -> Result<String>) -> Result<String> {
    match env {
        Some(p) => Ok(p),
        None => read(),
    }
}

fn trim_line(s: &str) -> String {
    s.trim_end_matches(['\n', '\r']).to_string()
}

/// One line from the terminal without echoing it, or from a pipe.
fn read_secret_line(prompt: &str) -> Result<String> {
    let tty = unsafe { libc::isatty(0) } == 1;
    let mut line = String::new();
    if !tty {
        std::io::stdin().lock().read_line(&mut line)?;
        return Ok(trim_line(&line));
    }
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    let have = unsafe { libc::tcgetattr(0, &mut t) } == 0;
    let saved = t;
    if have {
        t.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
    }
    let res = std::io::stdin().lock().read_line(&mut line);
    if have {
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &saved) };
    }
    eprintln!();
    res?;
    Ok(trim_line(&line))
}

fn prompt_password() -> Result<String> {
    let first = read_secret_line("Password for the new superadmin (min 8 characters): ")?;
    if unsafe { libc::isatty(0) } == 1 && read_secret_line("Repeat it: ")? != first {
        return Err("the two passwords differ".into());
    }
    Ok(first)
}

/// The database work. `password` is only asked for when the account has to be created, and before anything is written, so a bad password leaves nothing behind.
pub fn setup(store: &Store, o: &Opts, password: &dyn Fn() -> Result<String>) -> Result<Vec<String>> {
    let domain = o.domain.trim().to_lowercase();
    let admin = o.admin.trim().to_lowercase();
    if !valid_domain(&domain) {
        return Err(format!("{:?} is not a valid domain name", o.domain).into());
    }
    match split_email(&admin) {
        Some((_, d)) if d == domain => {}
        Some(_) => return Err(format!("the admin address must be in the domain {domain}").into()),
        None => return Err(format!("{:?} is not a valid email address", o.admin).into()),
    }
    let existing = store.account_by_email(&admin)?;
    let pw = match existing {
        Some(_) => None,
        None => {
            let p = password()?;
            if p.chars().count() < MIN_PASSWORD {
                return Err(format!("the password must be at least {MIN_PASSWORD} characters").into());
            }
            Some(p)
        }
    };
    let mut out = vec![];
    let had_domain = store.domain_id(&domain)?.is_some();
    let id = store.create_domain(&domain)?;
    out.push(format!("domain {domain}: {} (id {id})", if had_domain { "already there" } else { "created" }));
    match (existing, pw) {
        (None, Some(p)) => {
            store.create_account(&admin)?;
            store.set_password(&admin, &p)?;
            store.set_role(&admin, "superadmin")?;
            out.push(format!("admin {admin}: created as a superadmin, password set"));
        }
        (Some(acct), _) => {
            let role = store.account_row(acct)?.map(|r| r.role).unwrap_or_default();
            if role == "superadmin" {
                out.push(format!("admin {admin}: already a superadmin; left as it is (the password was not changed)"));
            } else {
                out.push(format!("admin {admin}: the account exists but is not a superadmin; left as it is. To make it one: postmark2jmap admin {admin}"));
            }
        }
        _ => unreachable!("a missing account always comes with a password"),
    }
    Ok(out)
}

/// What to do next, with the Postmark webhook addresses. The hook password is hidden unless asked for.
pub fn guidance(cfg: &Cfg, o: &Opts) -> Vec<String> {
    let mut s = vec![String::new()];
    let hooks = match (&cfg.public_url, &cfg.inbound_auth) {
        (Some(url), Some(auth)) => url.strip_prefix("https://").filter(|h| !h.is_empty() && !h.contains('/')).zip(auth.split_once(':').filter(|(u, p)| !u.is_empty() && !p.is_empty())),
        _ => None,
    };
    match hooks {
        Some((host, (user, pass))) => {
            let shown = if o.show_secret { crate::oauth::pct(pass) } else { "*****".to_string() };
            s.push("Postmark webhooks (the setup page sets these for you; to do it by hand, paste them into the Postmark server):".into());
            s.push(format!("  inbound: https://{}:{shown}@{host}/hooks/inbound", crate::oauth::pct(user)));
            s.push(format!("  events:  https://{host}/hooks/events   (HTTP auth: user {user}, the same password)"));
            if !o.show_secret {
                s.push("  (the password is hidden; --show-secret prints it, or read P2J_INBOUND_AUTH in /etc/postmark2jmap.env)".into());
            }
        }
        None => s.push("Postmark webhooks: set P2J_PUBLIC_URL (https://your.host) and P2J_INBOUND_AUTH (user:password) in /etc/postmark2jmap.env first; then run init again to see the addresses.".into()),
    }
    let ui = cfg.public_url.as_deref().map(|u| format!("{}/ui", u.trim_end_matches('/'))).unwrap_or_else(|| "https://your.host/ui".into());
    s.extend([
        String::new(),
        "Next:".into(),
        "  1. systemctl enable --now postmark2jmap".into(),
        format!("  2. sign in at {ui} as {} (superadmins must turn on two-factor authentication before anything else)", o.admin.trim().to_lowercase()),
        format!("  3. let the server create the DNS records and Postmark settings (the domain's Setup page; it needs a Cloudflare token and a Postmark account token on the Integrations page), or by hand: an MX record for the inbound address ({} or an inbound subdomain if the domain already receives mail elsewhere) pointing at inbound.postmarkapp.com, priority 10, plus the sending records Postmark shows for the domain", o.domain.trim().to_lowercase()),
        "  4. postmark2jmap doctor".into(),
    ]);
    s
}

/// Re-run this command as the service user. The password is not passed on the command line (the child reads P2J_PASSWORD or the terminal itself).
fn run_as_service_user(runuser: &str, exe: &Path, data: &Path, o: &Opts) -> Result<i32> {
    let status = Command::new(runuser)
        .args(["-u", SERVICE_USER, "--"])
        .arg(exe)
        .args(["init", "--as-service-user", "--domain", &o.domain, "--admin", &o.admin])
        .env("P2J_DATA", data)
        .status()
        .map_err(|e| format!("{runuser}: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

fn parse(args: &[String]) -> Result<Opts> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| format!("{a} needs a value; {USAGE}"));
        match a.as_str() {
            "--domain" => o.domain = value()?,
            "--admin" => o.admin = value()?,
            "--show-secret" => o.show_secret = true,
            "--as-service-user" => o.as_service_user = true,
            _ => return Err(USAGE.into()),
        }
    }
    if o.domain.is_empty() || o.admin.is_empty() {
        return Err(USAGE.into());
    }
    Ok(o)
}

/// Returns the exit code.
pub fn cli(args: &[String]) -> Result<i32> {
    let o = parse(args)?;
    let euid = unsafe { libc::geteuid() };
    let root = Path::new("/");
    match mode(euid, o.as_service_user, service_user_ids(root)?.is_some())? {
        Mode::ViaServiceUser => {
            let cfg = read_config(root);
            let runuser = std::env::var("P2J_RUNUSER").unwrap_or_else(|_| "runuser".into());
            let code = run_as_service_user(&runuser, &std::env::current_exe()?, &cfg.data, &o)?;
            if code != 0 {
                return Ok(code);
            }
            for l in guidance(&cfg, &o) {
                println!("{l}");
            }
            Ok(0)
        }
        Mode::Direct => {
            let data = std::env::var("P2J_DATA").unwrap_or_else(|_| "data".into());
            let store = Store::open(Path::new(&data))?;
            let env = std::env::var("P2J_PASSWORD").ok();
            let ask = || password_from(env.clone(), prompt_password);
            for l in setup(&store, &o, &ask)? {
                println!("{l}");
            }
            if !o.as_service_user {
                // a development run: the settings are in this shell's environment
                let cfg = Cfg { data: data.into(), public_url: std::env::var("P2J_PUBLIC_URL").ok(), inbound_auth: std::env::var("P2J_INBOUND_AUTH").ok() };
                for l in guidance(&cfg, &o) {
                    println!("{l}");
                }
            }
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Limiter, Login, login};
    use std::os::unix::fs::PermissionsExt;

    fn opts() -> Opts {
        Opts { domain: "Example.org".into(), admin: "Admin@example.org".into(), ..Default::default() }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    fn signs_in(s: &Store, pw: &str) -> bool {
        matches!(login(s, &Limiter::default(), "admin@example.org", pw).unwrap(), Login::Ok(_))
    }

    #[test]
    fn a_first_run_creates_the_domain_and_a_superadmin_who_can_sign_in() {
        let (_d, s) = store();
        let out = setup(&s, &opts(), &|| Ok("correct horse battery".into())).unwrap();
        assert_eq!(out, vec!["domain example.org: created (id 1)".to_string(), "admin admin@example.org: created as a superadmin, password set".to_string()]);
        let acct = s.account_by_email("admin@example.org").unwrap().unwrap();
        assert_eq!(s.account_row(acct).unwrap().unwrap().role, "superadmin");
        assert!(signs_in(&s, "correct horse battery") && !signs_in(&s, "something else"));
        assert!(!out.join("\n").contains("correct horse"), "the password is not printed");
        // a superadmin is held to two-factor enrolment before anything else
        assert!(s.must_enrol(acct).unwrap());
    }

    #[test]
    fn a_second_run_changes_nothing_and_never_asks_for_a_password() {
        let (_d, s) = store();
        setup(&s, &opts(), &|| Ok("correct horse battery".into())).unwrap();
        let out = setup(&s, &opts(), &|| panic!("an existing account needs no password")).unwrap();
        assert!(out[0].contains("already there") && out[1].contains("already a superadmin") && out[1].contains("password was not changed"), "{out:?}");
        assert!(signs_in(&s, "correct horse battery"));
        assert_eq!(s.accounts_in_domain(s.domain_id("example.org").unwrap().unwrap()).unwrap().len(), 1);
    }

    #[test]
    fn an_existing_ordinary_account_is_not_promoted_behind_the_operators_back() {
        let (_d, s) = store();
        s.create_account("admin@example.org").unwrap();
        s.set_password("admin@example.org", "an old password").unwrap();
        let out = setup(&s, &opts(), &|| panic!("no password needed")).unwrap();
        assert!(out[1].contains("not a superadmin") && out[1].contains("postmark2jmap admin admin@example.org"), "{out:?}");
        let acct = s.account_by_email("admin@example.org").unwrap().unwrap();
        assert_eq!(s.account_row(acct).unwrap().unwrap().role, "user");
        assert!(signs_in(&s, "an old password"));
    }

    #[test]
    fn bad_input_is_refused_before_anything_is_written() {
        let (_d, s) = store();
        let nothing_written = |s: &Store| s.domain_id("example.org").unwrap().is_none() && s.account_by_email("admin@example.org").unwrap().is_none();
        for (domain, admin) in [("nodots", "a@nodots"), ("example.org", "admin@other.org"), ("example.org", "not-an-email"), ("exa mple.org", "a@exa mple.org"), ("example.org", "")] {
            let o = Opts { domain: domain.into(), admin: admin.into(), ..Default::default() };
            assert!(setup(&s, &o, &|| Ok("correct horse battery".into())).is_err(), "{domain} {admin}");
        }
        assert!(setup(&s, &opts(), &|| Ok("short".into())).unwrap_err().to_string().contains("at least 8"));
        assert!(setup(&s, &opts(), &|| Err("no terminal".into())).is_err());
        assert!(nothing_written(&s), "a refused run leaves no domain or account behind");
    }

    #[test]
    fn the_password_comes_from_the_environment_or_the_reader_and_never_from_arguments() {
        assert_eq!(password_from(Some("from env".into()), || panic!("not asked")).unwrap(), "from env");
        assert_eq!(password_from(None, || Ok("typed".into())).unwrap(), "typed");
        assert_eq!(trim_line("secret\r\n"), "secret");
        let a = |v: &[&str]| parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(a(&["--domain", "e.org", "--admin", "a@e.org", "--password", "x"]).is_err());
        assert!(a(&["--domain", "e.org"]).is_err());
        assert!(a(&["--domain"]).unwrap_err().to_string().contains("needs a value"));
        let o = a(&["--domain", "e.org", "--admin", "a@e.org", "--show-secret"]).unwrap();
        assert!(o.show_secret && !o.as_service_user);
    }

    #[test]
    fn started_as_root_it_hands_over_to_the_service_user_and_needs_it_to_exist() {
        assert_eq!(mode(0, false, true).unwrap(), Mode::ViaServiceUser);
        assert_eq!(mode(0, true, true).unwrap(), Mode::Direct); // already the re-run copy
        assert_eq!(mode(1000, false, true).unwrap(), Mode::Direct);
        assert_eq!(mode(1000, false, false).unwrap(), Mode::Direct);
        assert!(mode(0, false, false).unwrap_err().to_string().contains("run `postmark2jmap install` first"));
    }

    #[test]
    fn the_handover_runs_the_service_users_copy_without_the_password_on_the_command_line() {
        let dir = tempfile::tempdir().unwrap();
        let (log, runuser) = (dir.path().join("log"), dir.path().join("runuser"));
        let run = |exit: i32| {
            std::fs::write(&runuser, format!("#!/bin/sh\necho \"$@\" > {log}\necho \"P2J_DATA=$P2J_DATA\" >> {log}\nexit {exit}\n", log = log.display())).unwrap();
            std::fs::set_permissions(&runuser, std::fs::Permissions::from_mode(0o755)).unwrap();
            run_as_service_user(runuser.to_str().unwrap(), Path::new("/usr/local/bin/postmark2jmap"), Path::new("/var/lib/postmark2jmap"), &opts()).unwrap()
        };
        assert_eq!(run(0), 0);
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(text.lines().next().unwrap(), "-u postmark2jmap -- /usr/local/bin/postmark2jmap init --as-service-user --domain Example.org --admin Admin@example.org");
        assert!(text.contains("P2J_DATA=/var/lib/postmark2jmap") && !text.to_lowercase().contains("password"));
        assert_eq!(run(3), 3); // the child's failure is the exit code
        assert!(run_as_service_user("/nonexistent/runuser", Path::new("x"), Path::new("x"), &opts()).is_err());
    }

    #[test]
    fn the_settings_are_read_like_the_service_sees_them() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        std::fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
        std::fs::write(r.join("etc/systemd/system/postmark2jmap.service"), "[Service]\nEnvironment=P2J_DATA=/var/lib/postmark2jmap P2J_LISTEN=127.0.0.1:8080\n").unwrap();
        std::fs::write(r.join("etc/postmark2jmap.env"), "P2J_PUBLIC_URL=https://m.example.org\nP2J_INBOUND_AUTH=postmark:abc123\n").unwrap();
        let c = read_config(r);
        assert_eq!((c.data, c.public_url.as_deref(), c.inbound_auth.as_deref()), (r.join("var/lib/postmark2jmap"), Some("https://m.example.org"), Some("postmark:abc123")));
        let none = read_config(&r.join("empty"));
        assert_eq!((none.data, none.public_url, none.inbound_auth), (PathBuf::from("data"), None, None));
    }

    #[test]
    fn the_hook_password_is_hidden_unless_asked_for_and_the_next_steps_are_given() {
        let cfg = Cfg { data: "d".into(), public_url: Some("https://m.example.org".into()), inbound_auth: Some("postmark:p@ss/word 1".into()) };
        let hidden = guidance(&cfg, &opts()).join("\n");
        assert!(hidden.contains("https://postmark:*****@m.example.org/hooks/inbound") && hidden.contains("https://m.example.org/hooks/events"));
        assert!(!hidden.contains("p@ss") && !hidden.contains("p%40ss") && hidden.contains("--show-secret"));
        let shown = guidance(&cfg, &Opts { show_secret: true, ..opts() }).join("\n");
        assert!(shown.contains("https://postmark:p%40ss%2Fword%201@m.example.org/hooks/inbound"), "the shown address is percent-encoded so it parses: {shown}");
        for want in ["systemctl enable --now postmark2jmap", "https://m.example.org/ui as admin@example.org", "two-factor", "inbound.postmarkapp.com", "postmark2jmap doctor"] {
            assert!(hidden.contains(want), "{want} missing:\n{hidden}");
        }
        // nothing configured, or not https: it says what to set instead of printing a broken address
        for bad in [Cfg::default(), Cfg { public_url: Some("http://m.example.org".into()), inbound_auth: Some("a:b".into()), ..Default::default() }, Cfg { public_url: Some("https://m.example.org/x".into()), inbound_auth: Some("a:b".into()), ..Default::default() }, Cfg { public_url: Some("https://m.example.org".into()), inbound_auth: Some("nocolon".into()), ..Default::default() }] {
            let t = guidance(&bad, &opts()).join("\n");
            assert!(t.contains("set P2J_PUBLIC_URL") && !t.contains("/hooks/inbound"), "{t}");
        }
    }
}
