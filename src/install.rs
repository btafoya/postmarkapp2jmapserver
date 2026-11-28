//! `postmark2jmap install`: put a stopped, ready-to-configure systemd service on the host (stage 7.1).
//!
//! The unit and env template come from `deploy/` (embedded, one source). It never overwrites a file: one that is already there is left alone, and a unit or binary
//! that differs from ours is reported as a conflict. It plans first, shows the plan (`--dry-run` stops there), asks once, then applies. Every path goes through
//! `Host`, so tests run against a temporary root with stand-ins for `systemctl` and `useradd`.

use crate::store::Result;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

const UNIT: &str = include_str!("../deploy/postmark2jmap.service");
const ENV_TEMPLATE: &str = include_str!("../deploy/postmark2jmap.env.example");
const DEFAULT_BIN: &str = "/usr/local/bin/postmark2jmap";
pub const SERVICE_USER: &str = "postmark2jmap";

// The template lines the installer fills in; a test checks they are still in the template.
const PLACEHOLDER_URL: &str = "P2J_PUBLIC_URL=https://mail.example.com";

pub struct Host {
    /// "/" for the real system; anything else is a staged tree (nothing is run, nobody is chowned).
    pub root: PathBuf,
    /// Run `useradd` and `systemctl`.
    pub exec: bool,
    /// Give files to the service user and group (only possible as root).
    pub chown: bool,
    pub systemctl: String,
    pub useradd: String,
    /// The binary to install.
    pub exe: PathBuf,
}

#[derive(Default)]
pub struct Options {
    pub dry_run: bool,
    pub yes: bool,
    /// Binary goes to `<prefix>/bin/postmark2jmap`; default `/usr/local`.
    pub prefix: Option<String>,
    pub public_url: Option<String>,
    /// Written to the env file as `P2J_LISTEN`, which overrides the unit's default.
    pub listen: Option<String>,
    /// Written as `P2J_SMTP_LISTEN` (local addresses only): turns the SMTP submission listener for local apps on.
    pub smtp_listen: Option<String>,
    /// Written as `P2J_MX_LISTEN`: receive mail for domains in direct mode (any address, normally 0.0.0.0:25). A port below 1024
    /// gives the unit the one capability that allows it. Needs `mx_host`.
    pub mx_listen: Option<String>,
    /// Written as `P2J_MX_HOSTNAME`: the name in the MX record and on the certificate.
    pub mx_host: Option<String>,
}

#[derive(Debug)]
pub struct Outcome {
    pub lines: Vec<String>,
    /// Files left alone because they differ from what would be installed.
    pub conflicts: usize,
}

enum Action {
    CreateUser,
    Dir {
        path: PathBuf,
        mode: u32,
        owned: bool,
    },
    File {
        path: PathBuf,
        bytes: Vec<u8>,
        mode: u32,
        what: String,
    },
    Key {
        path: PathBuf,
    },
    Reload,
}

impl Action {
    fn describe(&self, h: &Host) -> String {
        let p = |p: &Path| p.display().to_string();
        match self {
            Action::CreateUser => format!("create the system user and group {SERVICE_USER}"),
            Action::Dir { path, mode, .. } => format!(
                "create {} (mode {mode:o}, owned by {SERVICE_USER})",
                p(path)
            ),
            Action::File {
                path, mode, what, ..
            } => format!("write {} (mode {mode:o}; {what})", p(path)),
            Action::Key { path } => format!("generate the key {} (mode 600)", p(path)),
            Action::Reload => format!("run `{} daemon-reload`", h.systemctl),
        }
    }
}

fn at(h: &Host, absolute: &str) -> PathBuf {
    h.root.join(absolute.trim_start_matches('/'))
}

/// Characters allowed where a value ends up in a systemd unit or env file: nothing that could end the line, quote, expand or be read as a specifier.
fn safe(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c) || extra.contains(c))
}

fn validate(o: &Options) -> Result<()> {
    if let Some(p) = &o.prefix {
        if !p.starts_with('/') || !safe(p, "/") || p.contains("..") {
            return Err("--prefix must be an absolute path of letters, digits and . _ - /".into());
        }
    }
    if let Some(u) = &o.public_url {
        let host_ok = u
            .strip_prefix("https://")
            .is_some_and(|h| !h.is_empty() && !h.ends_with('/') && !h.contains("//"));
        if !host_ok || !safe(u, ":/") {
            return Err(
                "--public-url must look like https://mail.example.com (https, no path, no spaces)"
                    .into(),
            );
        }
    }
    if let Some(l) = &o.listen {
        if l.parse::<std::net::SocketAddr>().is_err() {
            return Err("--listen must be an address and port like 127.0.0.1:8080".into());
        }
    }
    if let Some(l) = &o.smtp_listen {
        crate::smtp::parse_listen(l).map_err(|e| format!("--smtp-listen: {e}"))?;
    }
    match (&o.mx_listen, &o.mx_host) {
        (None, None) => {}
        (Some(l), Some(h)) => {
            mx_ports(l).map_err(|e| format!("--mx-listen: {e}"))?;
            if !crate::directory::valid_domain(h) || !safe(h, "") {
                return Err("--mx-host must be a host name like mx.example.com".into());
            }
        }
        _ => return Err("--mx-listen and --mx-host go together".into()),
    }
    Ok(())
}

/// The ports of a `--mx-listen` list (`ADDR:PORT[,ADDR:PORT...]`, any address).
fn mx_ports(list: &str) -> std::result::Result<Vec<u16>, String> {
    let ports: Vec<u16> = list
        .split(',')
        .map(str::trim)
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .map(|a| a.port())
                .map_err(|_| format!("{s:?} is not an address and port like 0.0.0.0:25"))
        })
        .collect::<std::result::Result<_, _>>()?;
    if ports.is_empty() {
        return Err("no address given".into());
    }
    Ok(ports)
}

/// (uid, gid) of the service user, from the passwd file of the target root.
fn user_ids(h: &Host) -> Result<Option<(u32, u32)>> {
    service_user_ids(&h.root)
}

/// The same, for a root directory (shared with `doctor`).
pub(crate) fn service_user_ids(root: &Path) -> Result<Option<(u32, u32)>> {
    let Ok(text) = fs::read_to_string(root.join("etc/passwd")) else {
        return Ok(None);
    };
    Ok(text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&SERVICE_USER) && f.len() >= 4)
            .then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
    }))
}

fn digest(path: &Path) -> Result<Vec<u8>> {
    let mut f = fs::File::open(path)?;
    let (mut h, mut buf) = (Sha256::new(), [0u8; 65536]);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(h.finalize().to_vec());
        }
        h.update(&buf[..n]);
    }
}

/// The unit as installed: ours, with the binary path replaced if a prefix was given.
fn unit_text(o: &Options) -> String {
    let t = match &o.prefix {
        Some(p) => UNIT.replace(
            DEFAULT_BIN,
            &format!("{}/bin/postmark2jmap", p.trim_end_matches('/')),
        ),
        None => UNIT.to_string(),
    };
    // Port 25 is a privileged port: this one capability, and nothing else, lets the unprivileged user bind it.
    let low = o
        .mx_listen
        .as_deref()
        .and_then(|l| mx_ports(l).ok())
        .is_some_and(|p| p.iter().any(|p| *p < 1024));
    if low {
        t.replace(
            "NoNewPrivileges=yes\n",
            "NoNewPrivileges=yes\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
        )
    } else {
        t
    }
}

/// The env file as installed: the URL and listen address if they were given (placeholder URL otherwise). It holds no secret:
/// Postmark and Cloudflare are set up from the web UI.
fn env_text(o: &Options) -> Result<String> {
    let mut t = ENV_TEMPLATE.to_string();
    if let Some(u) = &o.public_url {
        t = t.replace(PLACEHOLDER_URL, &format!("P2J_PUBLIC_URL={u}"));
    }
    if let Some(l) = &o.listen {
        t = format!("{}\nP2J_LISTEN={l}\n", t.trim_end());
    }
    if let Some(l) = &o.smtp_listen {
        t = format!("{}\nP2J_SMTP_LISTEN={l}\n", t.trim_end());
    }
    if let (Some(l), Some(h)) = (&o.mx_listen, &o.mx_host) {
        t = format!("{}\nP2J_MX_LISTEN={l}\nP2J_MX_HOSTNAME={h}\n", t.trim_end());
    }
    Ok(t)
}

fn plan(h: &Host, o: &Options) -> Result<(Vec<Action>, Vec<String>, Vec<String>)> {
    let (mut actions, mut kept, mut conflicts) = (vec![], vec![], vec![]);
    let shown = |p: &Path| p.display().to_string();

    if user_ids(h)?.is_some() {
        kept.push(format!("the user {SERVICE_USER} exists"));
    } else if h.exec {
        actions.push(Action::CreateUser);
    } else {
        kept.push(format!(
            "the user {SERVICE_USER} is not created in a staged root: create it on the host"
        ));
    }

    let state = at(h, "/var/lib/postmark2jmap");
    if state.is_dir() {
        kept.push(format!("{} exists", shown(&state)));
    } else {
        actions.push(Action::Dir {
            path: state,
            mode: 0o700,
            owned: true,
        });
    }

    let bin = at(
        h,
        &format!(
            "{}/bin/postmark2jmap",
            o.prefix
                .as_deref()
                .unwrap_or("/usr/local")
                .trim_end_matches('/')
        ),
    );
    if bin.exists() {
        if digest(&bin)? == digest(&h.exe)? {
            kept.push(format!("{} is already this binary", shown(&bin)));
        } else {
            conflicts.push(format!(
                "{} is a different binary; left alone (a later `upgrade` replaces it)",
                shown(&bin)
            ));
        }
    } else {
        actions.push(Action::File {
            path: bin,
            bytes: fs::read(&h.exe).map_err(|e| format!("{}: {e}", h.exe.display()))?,
            mode: 0o755,
            what: "this binary".into(),
        });
    }

    let unit_path = at(h, "/etc/systemd/system/postmark2jmap.service");
    let unit = unit_text(o);
    let mut unit_written = false;
    match fs::read_to_string(&unit_path) {
        Ok(existing) if existing == unit => kept.push(format!("{} is already installed", shown(&unit_path))),
        Ok(_) => conflicts.push(format!(
            "{} differs from this version's unit; left alone. If it is an older hand-made one (DynamicUser), stop the service, `chown -R {SERVICE_USER} /var/lib/postmark2jmap`, and replace the unit with deploy/postmark2jmap.service",
            shown(&unit_path)
        )),
        Err(_) => {
            actions.push(Action::File { path: unit_path, bytes: unit.into_bytes(), mode: 0o644, what: "the service unit".into() });
            unit_written = true;
        }
    }

    let env_path = at(h, "/etc/postmark2jmap.env");
    if env_path.exists() {
        kept.push(format!("{} exists; left alone", shown(&env_path)));
    } else {
        // Read by systemd itself (as root) before the service starts, so root-only is enough.
        actions.push(Action::File {
            path: env_path,
            bytes: env_text(o)?.into_bytes(),
            mode: 0o600,
            what: "with a newly generated inbound secret".into(),
        });
    }

    let key = at(h, "/etc/postmark2jmap.key");
    if key.exists() {
        kept.push(format!("{} exists; left alone", shown(&key)));
    } else {
        actions.push(Action::Key { path: key });
    }

    if unit_written && h.exec {
        actions.push(Action::Reload);
    }
    Ok((actions, kept, conflicts))
}

/// Write a new file: to a temporary name first, then linked into place, so an existing file is never replaced even if one appears in between.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("p2j-new-{}", crate::store::random_hex(4)?));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?; // not subject to the umask
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    linked.map_err(|e| format!("{}: {e}", path.display()).into())
}

fn run_ok(cmd: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "`{cmd} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into())
    }
}

fn apply(h: &Host, actions: &[Action]) -> Result<Vec<String>> {
    let mut done = vec![];
    for a in actions {
        match a {
            Action::CreateUser => run_ok(
                &h.useradd,
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    SERVICE_USER,
                ],
            )?,
            Action::Dir { path, mode, owned } => {
                fs::create_dir_all(path)?;
                fs::set_permissions(path, fs::Permissions::from_mode(*mode))?;
                if *owned && h.chown {
                    let (uid, gid) = user_ids(h)?.ok_or("the service user does not exist")?;
                    std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
                }
            }
            Action::File {
                path, bytes, mode, ..
            } => write_new(path, bytes, *mode)?,
            Action::Key { path } => {
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                }
                crate::secrets::generate_key_file(path)?;
            }
            Action::Reload => run_ok(&h.systemctl, &["daemon-reload"])?,
        }
        done.push(a.describe(h));
    }
    Ok(done)
}

/// Plan, show, (unless a dry run) confirm with `confirm`, apply. Returns what was printed so tests can read it.
pub fn run(h: &Host, o: &Options, confirm: &dyn Fn() -> bool) -> Result<Outcome> {
    validate(o)?;
    if h.exec
        && !o.dry_run
        && Command::new(&h.systemctl)
            .arg("--version")
            .output()
            .is_err()
    {
        return Err(format!(
            "`{}` not found: this host does not run systemd",
            h.systemctl
        )
        .into());
    }
    let (actions, kept, conflicts) = plan(h, o)?;
    let mut lines = vec![];
    for k in &kept {
        lines.push(format!("ok      {k}"));
    }
    for c in &conflicts {
        lines.push(format!("LEFT    {c}"));
    }
    if actions.is_empty() {
        lines.push("nothing to do".into());
    } else if o.dry_run {
        lines.extend(actions.iter().map(|a| format!("would   {}", a.describe(h))));
    } else {
        lines.extend(
            actions
                .iter()
                .map(|a| format!("will     {}", a.describe(h))),
        );
        if !o.yes && !confirm() {
            lines.push("cancelled; nothing was changed".into());
            return Ok(Outcome {
                lines,
                conflicts: conflicts.len(),
            });
        }
        lines.extend(
            apply(h, &actions)?
                .into_iter()
                .map(|d| format!("done    {d}")),
        );
    }
    if !o.dry_run {
        lines.extend(next_steps(h, o));
    }
    Ok(Outcome {
        lines,
        conflicts: conflicts.len(),
    })
}

fn next_steps(h: &Host, o: &Options) -> Vec<String> {
    let mut s = vec![String::new(), "Next:".into()];
    let env = at(h, "/etc/postmark2jmap.env").display().to_string();
    let mut todo = vec![];
    if o.public_url.is_none() {
        todo.push("P2J_PUBLIC_URL (your https address)");
    }
    if !todo.is_empty() {
        s.push(format!("  1. edit {env} and set {}", todo.join(" and ")));
    }
    s.push("  2. systemctl enable --now postmark2jmap".into());
    s.push(format!(
        "  3. create the first administrator: `sudo {DEFAULT_BIN} init`"
    ));
    s.push("  4. sign in to the web UI, turn on two-factor, then add the Postmark Account token and the Cloudflare token under Integrations and add your domains: Postmark and DNS are set up from there".into());
    s
}

/// `postmark2jmap install [--dry-run] [--yes] [--prefix DIR] [--root DIR] [--public-url URL] [--listen ADDR:PORT]`; returns the exit code.
pub fn cli(args: &[String]) -> Result<i32> {
    const USAGE: &str = "usage: install [--dry-run] [--yes] [--prefix DIR] [--root DIR] [--public-url https://HOST] [--listen ADDR:PORT] [--smtp-listen ADDR:PORT[,ADDR:PORT...]] [--mx-listen ADDR:PORT[,ADDR:PORT...] --mx-host HOST]";
    let (mut o, mut root) = (Options::default(), PathBuf::from("/"));
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value; {USAGE}"))
        };
        match a.as_str() {
            "--dry-run" => o.dry_run = true,
            "--yes" | "-y" => o.yes = true,
            "--prefix" => o.prefix = Some(value()?),
            "--root" => root = PathBuf::from(value()?),
            "--public-url" => o.public_url = Some(value()?),
            "--listen" => o.listen = Some(value()?),
            "--smtp-listen" => o.smtp_listen = Some(value()?),
            "--mx-listen" => o.mx_listen = Some(value()?),
            "--mx-host" => o.mx_host = Some(value()?),
            _ => return Err(USAGE.into()),
        }
    }
    let real = root == Path::new("/");
    let is_root = unsafe { libc::geteuid() } == 0;
    if real && !is_root && !o.dry_run {
        return Err("install writes to /etc and /usr/local: run it as root (or with sudo); --dry-run and --root DIR do not need root".into());
    }
    let h = Host {
        root,
        exec: real,
        chown: real && is_root,
        systemctl: std::env::var("P2J_SYSTEMCTL").unwrap_or_else(|_| "systemctl".into()),
        useradd: std::env::var("P2J_USERADD").unwrap_or_else(|_| "useradd".into()),
        exe: std::env::current_exe()?,
    };
    let confirm = || {
        eprint!("Proceed? [y/N] ");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
    };
    let out = run(&h, &o, &confirm)?;
    for l in &out.lines {
        println!("{l}");
    }
    Ok(if out.conflicts > 0 { 1 } else { 0 })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) struct Fixture {
        pub(crate) dir: tempfile::TempDir,
        pub(crate) host: Host,
    }

    pub(crate) fn script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A temporary root, a pretend binary, and stand-ins for `useradd` (adds the passwd line, logs its arguments) and `systemctl` (logs its arguments).
    pub(crate) fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        let exe = dir.path().join("postmark2jmap-binary");
        fs::write(&exe, b"pretend binary").unwrap();
        let (log, bin) = (dir.path().join("calls.log"), dir.path().join("bin"));
        fs::create_dir_all(&bin).unwrap();
        script(
            &bin.join("useradd"),
            &format!(
                "echo \"useradd $@\" >> {log}\necho 'postmark2jmap:x:900:900::/nonexistent:/usr/sbin/nologin' >> {passwd}",
                log = log.display(),
                passwd = root.join("etc/passwd").display()
            ),
        );
        script(
            &bin.join("systemctl"),
            &format!("echo \"systemctl $@\" >> {}", log.display()),
        );
        let host = Host {
            root,
            exec: true,
            chown: false,
            systemctl: bin.join("systemctl").display().to_string(),
            useradd: bin.join("useradd").display().to_string(),
            exe,
        };
        Fixture { dir, host }
    }

    fn yes() -> bool {
        true
    }

    pub(crate) fn calls(f: &Fixture) -> Vec<String> {
        fs::read_to_string(f.dir.path().join("calls.log"))
            .map(|t| {
                t.lines()
                    .filter(|l| !l.ends_with("--version"))
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default() // the probe for systemctl is not a change
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn all_files(root: &Path) -> Vec<PathBuf> {
        let mut out = vec![];
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p)
                } else {
                    out.push(p)
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn the_embedded_templates_are_what_the_installer_expects() {
        assert!(
            ENV_TEMPLATE.lines().any(|l| l == PLACEHOLDER_URL),
            "the env template lost {PLACEHOLDER_URL}"
        );
        // Postmark and Cloudflare are set up from the web UI: nothing about them may come back as a required setting
        assert!(
            !ENV_TEMPLATE
                .lines()
                .any(|l| l.starts_with("P2J_POSTMARK_TOKEN") || l.starts_with("P2J_INBOUND_AUTH"))
        );
        assert!(
            UNIT.contains("User=postmark2jmap")
                && UNIT.contains("Group=postmark2jmap")
                && !UNIT.lines().any(|l| l.starts_with("DynamicUser"))
        );
        assert!(
            UNIT.contains("StateDirectoryMode=0700")
                && UNIT.contains(&format!("ExecStart={DEFAULT_BIN} serve"))
                && UNIT.contains("Type=notify")
        );
    }

    #[test]
    fn a_fresh_root_gets_exactly_the_files_with_the_right_modes_and_a_second_run_changes_nothing() {
        let f = fixture();
        let o = Options {
            yes: true,
            public_url: Some("https://mail.example.org".into()),
            ..Default::default()
        };
        let out = run(&f.host, &o, &yes).unwrap();
        assert_eq!(out.conflicts, 0);
        let r = &f.host.root;
        let files: Vec<String> = all_files(r)
            .iter()
            .map(|p| p.strip_prefix(r).unwrap().display().to_string())
            .collect();
        assert_eq!(
            files,
            [
                "etc/passwd",
                "etc/postmark2jmap.env",
                "etc/postmark2jmap.key",
                "etc/systemd/system/postmark2jmap.service",
                "usr/local/bin/postmark2jmap"
            ]
        );
        assert!(r.join("var/lib/postmark2jmap").is_dir());
        assert_eq!(
            (
                mode(&r.join("etc/postmark2jmap.env")),
                mode(&r.join("etc/postmark2jmap.key")),
                mode(&r.join("usr/local/bin/postmark2jmap")),
                mode(&r.join("etc/systemd/system/postmark2jmap.service")),
                mode(&r.join("var/lib/postmark2jmap"))
            ),
            (0o600, 0o600, 0o755, 0o644, 0o700)
        );
        assert_eq!(
            fs::read(r.join("usr/local/bin/postmark2jmap")).unwrap(),
            b"pretend binary"
        );
        let env = fs::read_to_string(r.join("etc/postmark2jmap.env")).unwrap();
        assert!(
            env.contains("P2J_PUBLIC_URL=https://mail.example.org")
                && !env.contains("P2J_POSTMARK_TOKEN")
                && !env.contains("P2J_INBOUND_AUTH"),
            "{env}"
        );
        assert!(
            out.lines.join("\n").contains("init") && out.lines.join("\n").contains("Integrations"),
            "the next steps point at the web UI"
        );
        assert_eq!(calls(&f), vec!["useradd --system --user-group --no-create-home --shell /usr/sbin/nologin postmark2jmap".to_string(), "systemctl daemon-reload".to_string()]);
        // nothing is started or enabled
        assert!(
            !calls(&f)
                .iter()
                .any(|c| c.contains("enable") || c.contains("start"))
        );

        // again: nothing changes, nothing is run
        let before: Vec<(PathBuf, Vec<u8>)> = all_files(r)
            .into_iter()
            .map(|p| {
                let b = fs::read(&p).unwrap();
                (p, b)
            })
            .collect();
        let again = run(&f.host, &o, &yes).unwrap();
        assert_eq!(again.conflicts, 0);
        assert!(
            again.lines.iter().any(|l| l == "nothing to do"),
            "{:?}",
            again.lines
        );
        let after: Vec<(PathBuf, Vec<u8>)> = all_files(r)
            .into_iter()
            .map(|p| {
                let b = fs::read(&p).unwrap();
                (p, b)
            })
            .collect();
        assert_eq!(before, after);
        assert_eq!(calls(&f).len(), 2);
    }

    #[test]
    fn a_dry_run_writes_and_runs_nothing_and_says_what_it_would_do() {
        let f = fixture();
        let out = run(
            &f.host,
            &Options {
                dry_run: true,
                ..Default::default()
            },
            &|| panic!("a dry run must not ask"),
        )
        .unwrap();
        assert_eq!(all_files(&f.host.root).len(), 0);
        assert!(!f.host.root.join("var").exists() && calls(&f).is_empty());
        let text = out.lines.join("\n");
        for want in [
            "create the system user",
            "postmark2jmap.service",
            "postmark2jmap.env",
            "postmark2jmap.key",
            "daemon-reload",
            "var/lib/postmark2jmap",
        ] {
            assert!(text.contains(want), "{want} missing from:\n{text}");
        }
        assert!(
            text.lines().filter(|l| l.starts_with("would")).count() >= 6 && !text.contains("done")
        );
    }

    #[test]
    fn declining_the_prompt_changes_nothing() {
        let f = fixture();
        let out = run(&f.host, &Options::default(), &|| false).unwrap();
        assert!(out.lines.iter().any(|l| l.starts_with("cancelled")));
        assert_eq!(all_files(&f.host.root).len(), 0);
        assert!(calls(&f).is_empty());
    }

    #[test]
    fn existing_files_are_never_overwritten_and_a_different_unit_or_binary_is_a_conflict() {
        let f = fixture();
        let r = &f.host.root;
        fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
        fs::create_dir_all(r.join("usr/local/bin")).unwrap();
        fs::write(
            r.join("etc/systemd/system/postmark2jmap.service"),
            "[Service]\nDynamicUser=yes\n",
        )
        .unwrap();
        fs::write(r.join("usr/local/bin/postmark2jmap"), b"some other binary").unwrap();
        fs::write(
            r.join("etc/postmark2jmap.env"),
            "P2J_PUBLIC_URL=https://mine.example\n",
        )
        .unwrap();
        fs::write(r.join("etc/postmark2jmap.key"), "my key\n").unwrap();
        let out = run(
            &f.host,
            &Options {
                yes: true,
                ..Default::default()
            },
            &yes,
        )
        .unwrap();
        assert_eq!(out.conflicts, 2); // the unit and the binary differ
        let text = out.lines.join("\n");
        assert!(
            text.contains("DynamicUser") && text.contains("different binary"),
            "{text}"
        );
        assert_eq!(
            fs::read_to_string(r.join("etc/systemd/system/postmark2jmap.service")).unwrap(),
            "[Service]\nDynamicUser=yes\n"
        );
        assert_eq!(
            fs::read(r.join("usr/local/bin/postmark2jmap")).unwrap(),
            b"some other binary"
        );
        assert_eq!(
            fs::read_to_string(r.join("etc/postmark2jmap.env")).unwrap(),
            "P2J_PUBLIC_URL=https://mine.example\n"
        );
        assert_eq!(
            fs::read_to_string(r.join("etc/postmark2jmap.key")).unwrap(),
            "my key\n"
        );
        // no daemon-reload: the unit was not written
        assert!(!calls(&f).iter().any(|c| c.contains("daemon-reload")));
    }

    #[test]
    fn an_existing_user_is_not_created_again() {
        let f = fixture();
        fs::write(
            f.host.root.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\npostmark2jmap:x:123:456::/nonexistent:/usr/sbin/nologin\n",
        )
        .unwrap();
        run(
            &f.host,
            &Options {
                yes: true,
                ..Default::default()
            },
            &yes,
        )
        .unwrap();
        assert!(!calls(&f).iter().any(|c| c.starts_with("useradd")));
        assert_eq!(user_ids(&f.host).unwrap(), Some((123, 456)));
    }

    #[test]
    fn a_failing_command_stops_the_install_with_its_message() {
        let f = fixture();
        script(
            Path::new(&f.host.useradd),
            "echo 'useradd: group exists' >&2; exit 9",
        );
        let e = run(
            &f.host,
            &Options {
                yes: true,
                ..Default::default()
            },
            &yes,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("group exists"), "{e}");
        assert!(
            !f.host.root.join("etc/postmark2jmap.env").exists(),
            "nothing after the failed step was written"
        );
    }

    #[test]
    fn listen_goes_into_the_env_file_and_only_a_socket_address_is_accepted() {
        let f = fixture();
        let o = Options {
            yes: true,
            listen: Some("127.0.0.1:18097".into()),
            ..Default::default()
        };
        run(&f.host, &o, &yes).unwrap();
        let env = fs::read_to_string(f.host.root.join("etc/postmark2jmap.env")).unwrap();
        assert!(
            env.lines().any(|l| l == "P2J_LISTEN=127.0.0.1:18097"),
            "{env}"
        );
        let g = fixture();
        let bad = |l: &str| {
            run(
                &g.host,
                &Options {
                    yes: true,
                    listen: Some(l.into()),
                    ..Default::default()
                },
                &yes,
            )
            .unwrap_err()
            .to_string()
        };
        for l in [
            "18097",
            "localhost:80",
            "127.0.0.1:18097\nP2J_INBOUND_AUTH=x:y",
            "127.0.0.1:99999",
            "",
        ] {
            assert!(bad(l).contains("--listen"), "{l:?}");
        }
    }

    #[test]
    fn mx_listen_gets_the_bind_capability_only_for_a_low_port_and_needs_a_host() {
        let unit = |f: &Fixture| {
            fs::read_to_string(f.host.root.join("etc/systemd/system/postmark2jmap.service"))
                .unwrap()
        };
        let go = |l: &str, h: Option<&str>| {
            let f = fixture();
            let r = run(
                &f.host,
                &Options {
                    yes: true,
                    mx_listen: Some(l.into()),
                    mx_host: h.map(Into::into),
                    ..Default::default()
                },
                &yes,
            );
            (f, r)
        };
        let (f, r) = go("0.0.0.0:25,[::]:25", Some("mx.example.com"));
        r.unwrap();
        let u = unit(&f);
        assert!(u.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"), "{u}");
        let env = fs::read_to_string(f.host.root.join("etc/postmark2jmap.env")).unwrap();
        assert!(
            env.lines().any(|l| l == "P2J_MX_LISTEN=0.0.0.0:25,[::]:25"),
            "{env}"
        );
        assert!(
            env.lines().any(|l| l == "P2J_MX_HOSTNAME=mx.example.com"),
            "{env}"
        );
        // a high port needs no privilege
        let (f, r) = go("0.0.0.0:2525", Some("mx.example.com"));
        r.unwrap();
        assert!(!unit(&f).contains("Capabilit"));
        // one without the other, or something that is not an address or a host name
        for (l, h) in [
            ("0.0.0.0:25", None),
            ("25", Some("mx.example.com")),
            ("0.0.0.0:25", Some("mx example")),
            ("0.0.0.0:25", Some("mx.example.com\nP2J_X=1")),
        ] {
            assert!(go(l, h).1.is_err(), "{l:?} {h:?}");
        }
    }

    #[test]
    fn smtp_listen_goes_into_the_env_file_and_only_local_addresses_are_accepted() {
        let f = fixture();
        run(
            &f.host,
            &Options {
                yes: true,
                smtp_listen: Some("127.0.0.1:2525,172.17.0.1:2525".into()),
                ..Default::default()
            },
            &yes,
        )
        .unwrap();
        let env = fs::read_to_string(f.host.root.join("etc/postmark2jmap.env")).unwrap();
        assert!(
            env.lines()
                .any(|l| l == "P2J_SMTP_LISTEN=127.0.0.1:2525,172.17.0.1:2525"),
            "{env}"
        );
        let g = fixture();
        for l in [
            "0.0.0.0:2525",
            "8.8.8.8:2525",
            "2525",
            "127.0.0.1:2525\nP2J_INBOUND_AUTH=x:y",
            "",
        ] {
            let e = run(
                &g.host,
                &Options {
                    yes: true,
                    smtp_listen: Some(l.into()),
                    ..Default::default()
                },
                &yes,
            )
            .unwrap_err()
            .to_string();
            assert!(e.contains("--smtp-listen"), "{l:?}: {e}");
        }
        // without the option the env file says nothing about SMTP
        let h = fixture();
        run(
            &h.host,
            &Options {
                yes: true,
                ..Default::default()
            },
            &yes,
        )
        .unwrap();
        assert!(
            !fs::read_to_string(h.host.root.join("etc/postmark2jmap.env"))
                .unwrap()
                .lines()
                .any(|l| l.starts_with("P2J_SMTP_LISTEN=")),
            "only the commented example is there"
        );
    }

    #[test]
    fn options_that_could_break_the_unit_or_env_file_are_refused() {
        let f = fixture();
        let bad = |o: Options| {
            run(&f.host, &Options { yes: true, ..o }, &yes)
                .unwrap_err()
                .to_string()
        };
        for url in [
            "http://mail.example.org",
            "https://mail.example.org/path/",
            "https://mail.example.org\nP2J_INBOUND_AUTH=x:y",
            "https://a b",
            "mail.example.org",
            "https://x\"y",
            "https://",
        ] {
            assert!(
                bad(Options {
                    public_url: Some(url.into()),
                    ..Default::default()
                })
                .contains("--public-url"),
                "{url}"
            );
        }
        for prefix in [
            "usr/local",
            "/opt/a b",
            "/opt/../etc",
            "/opt/%h",
            "/opt/x\n",
            "",
        ] {
            assert!(
                bad(Options {
                    prefix: Some(prefix.into()),
                    ..Default::default()
                })
                .contains("--prefix"),
                "{prefix:?}"
            );
        }
        assert_eq!(
            all_files(&f.host.root).len(),
            0,
            "a refused option writes nothing"
        );
    }

    #[test]
    fn the_prefix_and_url_options_are_used() {
        let f = fixture();
        let o = Options {
            yes: true,
            prefix: Some("/opt/p2j".into()),
            public_url: Some("https://m.example.org".into()),
            ..Default::default()
        };
        let out = run(&f.host, &o, &yes).unwrap();
        let r = &f.host.root;
        assert!(
            fs::read_to_string(r.join("etc/systemd/system/postmark2jmap.service"))
                .unwrap()
                .contains("ExecStart=/opt/p2j/bin/postmark2jmap serve")
        );
        assert!(r.join("opt/p2j/bin/postmark2jmap").is_file());
        let text = out.lines.join("\n");
        assert!(
            !text.contains("edit"),
            "nothing left to edit when the URL was given: {text}"
        );
        // and without it the next steps say what to edit
        let f2 = fixture();
        let out2 = run(
            &f2.host,
            &Options {
                yes: true,
                ..Default::default()
            },
            &yes,
        )
        .unwrap();
        assert!(
            out2.lines.join("\n").contains("P2J_PUBLIC_URL")
                && out2
                    .lines
                    .join("\n")
                    .contains("systemctl enable --now postmark2jmap")
        );
    }

    #[test]
    fn a_staged_root_runs_nothing_and_says_the_user_must_be_created_on_the_host() {
        let f = fixture();
        let staged = Host {
            exec: false,
            ..Host {
                root: f.host.root.clone(),
                exec: false,
                chown: false,
                systemctl: "/nonexistent/systemctl".into(),
                useradd: "/nonexistent/useradd".into(),
                exe: f.host.exe.clone(),
            }
        };
        let out = run(
            &staged,
            &Options {
                yes: true,
                ..Default::default()
            },
            &yes,
        )
        .unwrap();
        assert!(
            out.lines
                .join("\n")
                .contains("not created in a staged root")
        );
        assert!(staged.root.join("etc/postmark2jmap.env").is_file() && calls(&f).is_empty());
    }

    #[test]
    fn cli_arguments_are_checked() {
        let a = |v: &[&str]| cli(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(
            a(&["--nonsense"])
                .unwrap_err()
                .to_string()
                .starts_with("usage")
        );
        assert!(
            a(&["--prefix"])
                .unwrap_err()
                .to_string()
                .contains("needs a value")
        );
        // not root, real root, not a dry run: refused before anything is touched
        if unsafe { libc::geteuid() } != 0 {
            assert!(a(&[]).unwrap_err().to_string().contains("as root"));
        }
        // a dry run on the real root is allowed for anyone and writes nothing
        assert_eq!(a(&["--dry-run"]).unwrap(), 0);
    }
}
