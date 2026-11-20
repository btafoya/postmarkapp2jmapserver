//! `postmark2jmap init`: the first-run setup after `install`: the first administrator, who signs in to the web UI with a username and a password, and what to do next.
//!
//! The administrator belongs to no domain and has no mailbox: domains, the Postmark Account token and the Cloudflare token are all added in the web UI afterwards.
//! The database work runs as the service user (when started as root it re-runs itself through `runuser`), so the files it creates are never root-owned.
//! The password comes from `P2J_PASSWORD` or a prompt, never from the command line. An existing account is kept as it is, never changed.

use crate::{
    directory::valid_username,
    install::{SERVICE_USER, service_user_ids},
    store::{Result, Store},
};
use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
    process::Command,
};

const USAGE: &str = "usage: init [--username NAME]   (the username is asked for if left out; the password is read from P2J_PASSWORD or asked for, never given on the command line)";
const MIN_PASSWORD: usize = 8;

#[derive(Debug, Default, Clone)]
pub struct Opts {
    pub username: String,
    /// Internal: this process is the copy started as the service user.
    pub as_service_user: bool,
}

/// What the service is configured with, as systemd gives it to the service.
#[derive(Debug, Default)]
pub struct Cfg {
    pub data: PathBuf,
    pub public_url: Option<String>,
}

pub fn read_config(root: &Path) -> Cfg {
    let unit = std::fs::read_to_string(root.join("etc/systemd/system/postmark2jmap.service")).ok();
    let (mut vars, _) = unit
        .as_deref()
        .map(crate::doctor::parse_unit)
        .unwrap_or_default();
    if let Ok(text) = std::fs::read_to_string(root.join("etc/postmark2jmap.env")) {
        vars.extend(crate::doctor::parse_env(&text));
    }
    let data = PathBuf::from(
        vars.get("P2J_DATA")
            .cloned()
            .unwrap_or_else(|| "data".into()),
    );
    Cfg {
        data: if data.is_absolute() {
            root.join(data.strip_prefix("/").unwrap_or(&data))
        } else {
            data
        },
        public_url: vars
            .get("P2J_PUBLIC_URL")
            .cloned()
            .filter(|v| !v.is_empty()),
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
    let first = read_secret_line("Password for the new administrator (min 8 characters): ")?;
    if unsafe { libc::isatty(0) } == 1 && read_secret_line("Repeat it: ")? != first {
        return Err("the two passwords differ".into());
    }
    Ok(first)
}

fn prompt_username() -> Result<String> {
    eprint!("Administrator username (3 to 32 of a-z, 0-9, dot, underscore, hyphen): ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(trim_line(&line))
}

/// The database work. `password` is only asked for when the account has to be created, and before anything is written, so a bad password leaves nothing behind.
pub fn setup(
    store: &Store,
    o: &Opts,
    password: &dyn Fn() -> Result<String>,
) -> Result<Vec<String>> {
    let name = o.username.trim().to_lowercase();
    if !valid_username(&name) {
        return Err(format!(
            "{:?} is not a valid username: 3 to 32 of a-z, 0-9, dot, underscore and hyphen, no @",
            o.username
        )
        .into());
    }
    if store.account_by_email(&name)?.is_some() {
        return Ok(vec![format!(
            "admin {name}: already there; left as it is (the password was not changed)"
        )]);
    }
    let p = password()?;
    if p.chars().count() < MIN_PASSWORD {
        return Err(format!("the password must be at least {MIN_PASSWORD} characters").into());
    }
    store.create_console_admin(&name)?;
    store.set_password(&name, &p)?;
    Ok(vec![format!(
        "admin {name}: created as a superadmin, password set"
    )])
}

/// What to do next: everything else is set up from the web UI.
pub fn guidance(cfg: &Cfg, o: &Opts) -> Vec<String> {
    let ui = cfg
        .public_url
        .as_deref()
        .map(|u| format!("{}/ui", u.trim_end_matches('/')))
        .unwrap_or_else(|| "https://your.host/ui".into());
    vec![
        String::new(),
        "Next:".into(),
        "  1. systemctl enable --now postmark2jmap".into(),
        format!("  2. sign in at {ui} as {} (superadmins must turn on two-factor authentication before anything else)", o.username.trim().to_lowercase()),
        "  3. Integrations: add the Postmark Account API token and the Cloudflare API token (encrypted, never shown again)".into(),
        "  4. Domains: add a domain and run its Setup page; it creates the Postmark server, its webhooks and the DNS records".into(),
        "  5. postmark2jmap doctor".into(),
    ]
}

/// Re-run this command as the service user. The password is not passed on the command line (the child reads P2J_PASSWORD or the terminal itself).
fn run_as_service_user(runuser: &str, exe: &Path, data: &Path, o: &Opts) -> Result<i32> {
    let status = Command::new(runuser)
        .args(["-u", SERVICE_USER, "--"])
        .arg(exe)
        .args(["init", "--as-service-user", "--username", &o.username])
        .env("P2J_DATA", data)
        .status()
        .map_err(|e| format!("{runuser}: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

fn parse(args: &[String]) -> Result<Opts> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value; {USAGE}"))
        };
        match a.as_str() {
            "--username" => o.username = value()?,
            "--as-service-user" => o.as_service_user = true,
            _ => return Err(USAGE.into()),
        }
    }
    Ok(o)
}

/// Returns the exit code.
pub fn cli(args: &[String]) -> Result<i32> {
    let mut o = parse(args)?;
    if o.username.is_empty() {
        o.username = prompt_username()?;
    }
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
                let cfg = Cfg {
                    data: data.into(),
                    public_url: std::env::var("P2J_PUBLIC_URL").ok(),
                };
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
        Opts {
            username: "Admin.One".into(),
            ..Default::default()
        }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    fn signs_in(s: &Store, pw: &str) -> bool {
        matches!(
            login(s, &Limiter::default(), "admin.one", pw).unwrap(),
            Login::Ok(_)
        )
    }

    #[test]
    fn a_first_run_creates_a_domainless_superadmin_who_can_sign_in_and_has_no_mailbox() {
        let (_d, s) = store();
        let out = setup(&s, &opts(), &|| Ok("correct horse battery".into())).unwrap();
        assert_eq!(
            out,
            vec!["admin admin.one: created as a superadmin, password set".to_string()]
        );
        let acct = s.account_by_email("admin.one").unwrap().unwrap();
        let row = s.account_row(acct).unwrap().unwrap();
        assert_eq!(row.role, "superadmin");
        assert!(signs_in(&s, "correct horse battery") && !signs_in(&s, "something else"));
        assert!(
            !out.join("\n").contains("correct horse"),
            "the password is not printed"
        );
        // no domain, no Postmark or Cloudflare work, no mailbox, nothing to send as
        assert!(s.domains().unwrap().is_empty());
        assert!(
            s.is_console(acct).unwrap()
                && s.mailbox_by_role(acct, "inbox").unwrap().is_none()
                && s.sendable(acct).unwrap().is_empty()
        );
        // a superadmin is held to two-factor enrolment before anything else
        assert!(s.must_enrol(acct).unwrap());
    }

    #[test]
    fn a_second_run_changes_nothing_and_never_asks_for_a_password() {
        let (_d, s) = store();
        setup(&s, &opts(), &|| Ok("correct horse battery".into())).unwrap();
        let out = setup(&s, &opts(), &|| {
            panic!("an existing account needs no password")
        })
        .unwrap();
        assert!(
            out[0].contains("already there") && out[0].contains("password was not changed"),
            "{out:?}"
        );
        assert!(signs_in(&s, "correct horse battery"));
    }

    #[test]
    fn bad_input_is_refused_before_anything_is_written() {
        let (_d, s) = store();
        let nothing_written = |s: &Store| {
            s.account_by_email("ab").unwrap().is_none()
                && s.account_by_email("admin.one").unwrap().is_none()
        };
        for name in [
            "",
            "ab",
            "admin@example.org",
            "has space",
            "x".repeat(33).as_str(),
            "ünï-code",
            "a/b",
            "a\nb",
        ] {
            let o = Opts {
                username: name.into(),
                ..Default::default()
            };
            assert!(
                setup(&s, &o, &|| Ok("correct horse battery".into())).is_err(),
                "{name:?}"
            );
        }
        assert!(
            setup(&s, &opts(), &|| Ok("short".into()))
                .unwrap_err()
                .to_string()
                .contains("at least 8")
        );
        assert!(setup(&s, &opts(), &|| Err("no terminal".into())).is_err());
        assert!(
            nothing_written(&s),
            "a refused run leaves no account behind"
        );
    }

    #[test]
    fn the_password_comes_from_the_environment_or_the_reader_and_never_from_arguments() {
        assert_eq!(
            password_from(Some("from env".into()), || panic!("not asked")).unwrap(),
            "from env"
        );
        assert_eq!(password_from(None, || Ok("typed".into())).unwrap(), "typed");
        assert_eq!(trim_line("secret\r\n"), "secret");
        let a = |v: &[&str]| parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(a(&["--username", "root1", "--password", "x"]).is_err());
        assert!(
            a(&["--username"])
                .unwrap_err()
                .to_string()
                .contains("needs a value")
        );
        let o = a(&["--username", "root1", "--as-service-user"]).unwrap();
        assert!(o.username == "root1" && o.as_service_user);
        assert!(a(&[]).unwrap().username.is_empty(), "left out: asked for");
    }

    #[test]
    fn started_as_root_it_hands_over_to_the_service_user_and_needs_it_to_exist() {
        assert_eq!(mode(0, false, true).unwrap(), Mode::ViaServiceUser);
        assert_eq!(mode(0, true, true).unwrap(), Mode::Direct); // already the re-run copy
        assert_eq!(mode(1000, false, true).unwrap(), Mode::Direct);
        assert_eq!(mode(1000, false, false).unwrap(), Mode::Direct);
        assert!(
            mode(0, false, false)
                .unwrap_err()
                .to_string()
                .contains("run `postmark2jmap install` first")
        );
    }

    #[test]
    fn the_handover_runs_the_service_users_copy_without_the_password_on_the_command_line() {
        let dir = tempfile::tempdir().unwrap();
        let (log, runuser) = (dir.path().join("log"), dir.path().join("runuser"));
        let run = |exit: i32| {
            std::fs::write(&runuser, format!("#!/bin/sh\necho \"$@\" > {log}\necho \"P2J_DATA=$P2J_DATA\" >> {log}\nexit {exit}\n", log = log.display())).unwrap();
            std::fs::set_permissions(&runuser, std::fs::Permissions::from_mode(0o755)).unwrap();
            run_as_service_user(
                runuser.to_str().unwrap(),
                Path::new("/usr/local/bin/postmark2jmap"),
                Path::new("/var/lib/postmark2jmap"),
                &opts(),
            )
            .unwrap()
        };
        assert_eq!(run(0), 0);
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            text.lines().next().unwrap(),
            "-u postmark2jmap -- /usr/local/bin/postmark2jmap init --as-service-user --username Admin.One"
        );
        assert!(
            text.contains("P2J_DATA=/var/lib/postmark2jmap")
                && !text.to_lowercase().contains("password")
        );
        assert_eq!(run(3), 3); // the child's failure is the exit code
        assert!(
            run_as_service_user(
                "/nonexistent/runuser",
                Path::new("x"),
                Path::new("x"),
                &opts()
            )
            .is_err()
        );
    }

    #[test]
    fn the_settings_are_read_like_the_service_sees_them() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        std::fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
        std::fs::write(
            r.join("etc/systemd/system/postmark2jmap.service"),
            "[Service]\nEnvironment=P2J_DATA=/var/lib/postmark2jmap P2J_LISTEN=127.0.0.1:8080\n",
        )
        .unwrap();
        std::fs::write(
            r.join("etc/postmark2jmap.env"),
            "P2J_PUBLIC_URL=https://m.example.org\n",
        )
        .unwrap();
        let c = read_config(r);
        assert_eq!(
            (c.data, c.public_url.as_deref()),
            (
                r.join("var/lib/postmark2jmap"),
                Some("https://m.example.org")
            )
        );
        let none = read_config(&r.join("empty"));
        assert_eq!((none.data, none.public_url), (PathBuf::from("data"), None));
    }

    #[test]
    fn the_next_steps_lead_through_the_web_ui() {
        let cfg = Cfg {
            data: "d".into(),
            public_url: Some("https://m.example.org/".into()),
        };
        let t = guidance(&cfg, &opts()).join("\n");
        for want in [
            "systemctl enable --now postmark2jmap",
            "https://m.example.org/ui as admin.one",
            "two-factor",
            "Integrations",
            "Postmark Account API token",
            "Cloudflare",
            "Domains",
            "postmark2jmap doctor",
        ] {
            assert!(t.contains(want), "{want} missing:\n{t}");
        }
        assert!(
            !t.contains("P2J_INBOUND_AUTH")
                && !t.contains("P2J_POSTMARK_TOKEN")
                && !t.contains("/hooks/"),
            "no env settings to edit: {t}"
        );
        assert!(
            guidance(&Cfg::default(), &opts())
                .join("\n")
                .contains("https://your.host/ui")
        );
    }
}
