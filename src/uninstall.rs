//! `postmark2jmap uninstall`: remove what `install` added, and nothing else, without losing mail by accident (stage 7.5).
//!
//! The default stops and disables the service and removes the unit and the binary; the mail data, the env file, the key and the system user stay.
//! `--purge` also removes those four, only after the user types the data directory's path (`--yes` does not skip that) and after a backup is offered.
//! Backups already made are never removed. A data directory that does not look like ours (no `db.sqlite`), is a symlink, or is `/` is refused before anything is changed.

use crate::{
    install::{SERVICE_USER, service_user_ids},
    store::Result,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

pub struct Host {
    pub root: PathBuf,
    /// Run `systemctl`, `userdel`, `runuser` (false for a staged tree).
    pub exec: bool,
    pub chown: bool,
    pub systemctl: String,
    pub userdel: String,
    pub runuser: String,
    pub free: fn(&Path) -> Option<u64>,
}

#[derive(Default)]
pub struct Options {
    pub dry_run: bool,
    pub yes: bool,
    pub purge: bool,
    /// Some(true): back up first; Some(false): do not; None: ask.
    pub backup: Option<bool>,
}

#[derive(Debug)]
pub struct Outcome {
    pub lines: Vec<String>,
    pub ok: bool,
}

#[derive(Debug)]
enum Act {
    Backup,
    Stop,
    Remove { path: PathBuf, what: &'static str },
    Reload,
    RemoveData(PathBuf),
    DeleteUser,
}

fn at(h: &Host, absolute: &str) -> PathBuf {
    h.root.join(absolute.trim_start_matches('/'))
}

impl Act {
    fn describe(&self, h: &Host) -> String {
        match self {
            Act::Backup => format!(
                "back the data up into {} (as {SERVICE_USER})",
                at(h, "/var/lib/postmark2jmap-backup").display()
            ),
            Act::Stop => "stop and disable the service (systemctl disable --now)".into(),
            Act::Remove { path, what } => format!("remove {} ({what})", path.display()),
            Act::Reload => format!("run `{} daemon-reload`", h.systemctl),
            Act::RemoveData(p) => format!(
                "DELETE the data directory {} and everything in it (all mail)",
                p.display()
            ),
            Act::DeleteUser => format!("remove the system user and group {SERVICE_USER}"),
        }
    }
}

/// A data directory is only deleted if it is clearly ours: an absolute path that is not `/`, a real directory (not a link), holding a `db.sqlite`.
fn check_data_dir(p: &Path) -> std::result::Result<(), String> {
    let meta = fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if p.components().count() < 3 {
        return Err(format!(
            "{} is too close to the root of the disk to delete",
            p.display()
        ));
    }
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "{} is not a plain directory (a link or a file); delete it yourself if you mean to",
            p.display()
        ));
    }
    if !p.join("db.sqlite").is_file() {
        return Err(format!(
            "{} does not look like a postmark2jmap data directory (no db.sqlite); delete it yourself if you mean to",
            p.display()
        ));
    }
    Ok(())
}

struct Plan {
    acts: Vec<Act>,
    kept: Vec<String>,
    data: PathBuf,
}

fn plan(h: &Host, o: &Options, want_backup: bool) -> Result<Plan> {
    let vars = crate::doctor::read_vars(&h.root);
    let unit_path = at(h, "/etc/systemd/system/postmark2jmap.service");
    let unit = fs::read_to_string(&unit_path).ok();
    let bin = at(
        h,
        &unit
            .as_deref()
            .and_then(|u| u.lines().find_map(|l| l.strip_prefix("ExecStart=")))
            .and_then(|r| r.split_whitespace().next())
            .unwrap_or("/usr/local/bin/postmark2jmap")
            .to_string(),
    );
    let key = at(
        h,
        &unit
            .as_deref()
            .map(crate::doctor::parse_unit)
            .and_then(|(_, k)| k)
            .unwrap_or_else(|| "/etc/postmark2jmap.key".into()),
    );
    let env = at(h, "/etc/postmark2jmap.env");
    let data = PathBuf::from(
        vars.get("P2J_DATA")
            .cloned()
            .unwrap_or_else(|| "/var/lib/postmark2jmap".into()),
    );
    if !data.is_absolute() {
        return Err(format!("P2J_DATA is {:?}, not an absolute path: uninstall will not guess which directory that is", data).into());
    }
    let data = at(h, &data.to_string_lossy());

    // Everything that can fail is checked before the first change.
    if o.purge && data.exists() {
        check_data_dir(&data)?;
    }
    let mut acts = vec![];
    if o.purge && want_backup && data.join("db.sqlite").is_file() && bin.is_file() {
        acts.push(Act::Backup);
    }
    if unit.is_some() && h.exec {
        acts.push(Act::Stop);
    }
    let mut unit_removed = false;
    if unit.is_some() {
        acts.push(Act::Remove {
            path: unit_path,
            what: "the service unit",
        });
        unit_removed = true;
    }
    for (p, what) in [
        (bin.clone(), "the binary"),
        (
            bin.with_file_name("postmark2jmap.prev"),
            "the previous binary kept by upgrade",
        ),
        (
            bin.with_file_name("postmark2jmap.new"),
            "an unfinished upgrade",
        ),
    ] {
        if p.exists() {
            acts.push(Act::Remove { path: p, what });
        }
    }
    if unit_removed && h.exec {
        acts.push(Act::Reload);
    }
    let mut kept = vec![];
    if o.purge {
        if data.exists() {
            acts.push(Act::RemoveData(data.clone()));
        }
        for (p, what) in [(env, "the env file"), (key, "the key")] {
            if p.exists() {
                acts.push(Act::Remove { path: p, what });
            }
        }
        if service_user_ids(&h.root)?.is_some() && h.exec {
            acts.push(Act::DeleteUser);
        }
    } else {
        for p in [data.clone(), env, key] {
            if p.exists() {
                kept.push(format!("kept    {} (--purge removes it)", p.display()));
            }
        }
        if service_user_ids(&h.root)?.is_some() {
            kept.push(format!(
                "kept    the system user {SERVICE_USER} (--purge removes it)"
            ));
        }
    }
    let backups = at(h, "/var/lib/postmark2jmap-backup");
    if backups.exists() {
        kept.push(format!(
            "kept    {} (backups are never removed by uninstall)",
            backups.display()
        ));
    }
    Ok(Plan { acts, kept, data })
}

fn run_ok(cmd: &str, args: &[&str]) -> std::result::Result<(), String> {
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
        ))
    }
}

/// `typed` is what the user types when asked to confirm a purge; `want_backup` answers "take a backup first?" when the options did not say.
pub fn run(
    h: &Host,
    o: &Options,
    confirm: &dyn Fn() -> bool,
    typed: &dyn Fn() -> String,
    want_backup: &dyn Fn() -> bool,
) -> Result<Outcome> {
    // The backup question is only asked for a real purge that will go ahead.
    let ask_backup = o.purge && !o.dry_run && o.backup.is_none();
    let p0 = plan(h, o, o.backup.unwrap_or(true))?;
    let mut lines = vec![];
    if p0.acts.is_empty() {
        lines.extend(p0.kept);
        lines.push("nothing to remove".into());
        return Ok(Outcome { lines, ok: true });
    }
    let will = if o.dry_run { "would  " } else { "will   " };
    lines.extend(p0.acts.iter().map(|a| format!("{will} {}", a.describe(h))));
    lines.extend(p0.kept.iter().cloned());
    if o.dry_run {
        return Ok(Outcome { lines, ok: true });
    }
    if o.purge {
        // A purge deletes mail for good: the path has to be typed, whatever --yes says.
        eprintln!(
            "This permanently deletes the mail data in {}.",
            p0.data.display()
        );
        eprint!("Type that path to confirm: ");
        if typed().trim() != p0.data.to_string_lossy() {
            lines.push("the path did not match; cancelled, nothing was changed".into());
            return Ok(Outcome { lines, ok: true });
        }
    } else if !o.yes && !confirm() {
        lines.push("cancelled; nothing was changed".into());
        return Ok(Outcome { lines, ok: true });
    }
    // Plan again with the real answer about the backup.
    let backup = if ask_backup {
        want_backup()
    } else {
        o.backup.unwrap_or(true)
    };
    let plan = if backup == o.backup.unwrap_or(true) {
        p0
    } else {
        self::plan(h, o, backup)?
    };
    for a in &plan.acts {
        match a {
            Act::Backup => {
                let bin = plan.acts.iter().find_map(|x| match x {
                    Act::Remove {
                        path,
                        what: "the binary",
                    } => Some(path.clone()),
                    _ => None,
                });
                let bin = bin.ok_or("no installed binary to take the backup with")?;
                match crate::upgrade::backup(&h.root, h.chown, h.free, &h.runuser, &bin, &plan.data)
                {
                    Ok(dest) => lines.push(format!("done    backup written to {}", dest.display())),
                    Err(e) => {
                        lines.push(format!("FAILED  {e}"));
                        lines.push("nothing was removed (take the backup yourself and run again with --no-backup)".into());
                        return Ok(Outcome { lines, ok: false });
                    }
                }
            }
            Act::Stop => {
                run_ok(&h.systemctl, &["disable", "--now", "postmark2jmap"])?;
                let active = Command::new(&h.systemctl)
                    .args(["is-active", "postmark2jmap"])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
                    .unwrap_or(false);
                if active {
                    lines.push("FAILED  the service is still running after `disable --now`; nothing more was removed".into());
                    return Ok(Outcome { lines, ok: false });
                }
                lines.push("done    the service is stopped and disabled".into());
            }
            Act::Remove { path, what } => {
                fs::remove_file(path)?;
                lines.push(format!("done    removed {} ({what})", path.display()));
            }
            Act::Reload => {
                run_ok(&h.systemctl, &["daemon-reload"])?;
                lines.push("done    systemd reloaded".into());
            }
            Act::RemoveData(p) => {
                check_data_dir(p)?; // again, right before deleting
                fs::remove_dir_all(p)?;
                lines.push(format!("done    removed {}", p.display()));
            }
            Act::DeleteUser => {
                run_ok(&h.userdel, &[SERVICE_USER])?;
                lines.push(format!("done    removed the system user {SERVICE_USER}"));
            }
        }
    }
    lines.extend(plan.kept);
    Ok(Outcome { lines, ok: true })
}

const USAGE: &str =
    "usage: uninstall [--dry-run] [--yes] [--purge [--backup | --no-backup]] [--root DIR]";

/// Returns the exit code.
pub fn cli(args: &[String]) -> Result<i32> {
    let (mut o, mut root) = (Options::default(), PathBuf::from("/"));
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dry-run" => o.dry_run = true,
            "--yes" | "-y" => o.yes = true,
            "--purge" => o.purge = true,
            "--backup" => o.backup = Some(true),
            "--no-backup" => o.backup = Some(false),
            "--root" => {
                root = PathBuf::from(
                    it.next()
                        .ok_or_else(|| format!("--root needs a directory; {USAGE}"))?,
                )
            }
            _ => return Err(USAGE.into()),
        }
    }
    if o.backup.is_some() && !o.purge {
        return Err(format!("--backup and --no-backup go with --purge; {USAGE}").into());
    }
    let real = root == Path::new("/");
    let is_root = unsafe { libc::geteuid() } == 0;
    if real && !is_root && !o.dry_run {
        return Err("uninstall removes files under /etc and /usr/local and stops the service: run it as root (or with sudo); --dry-run and --root DIR do not need root".into());
    }
    let h = Host {
        root,
        exec: real,
        chown: real && is_root,
        systemctl: std::env::var("P2J_SYSTEMCTL").unwrap_or_else(|_| "systemctl".into()),
        userdel: std::env::var("P2J_USERDEL").unwrap_or_else(|_| "userdel".into()),
        runuser: std::env::var("P2J_RUNUSER").unwrap_or_else(|_| "runuser".into()),
        free: |p| {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
            let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
            (unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0)
                .then(|| s.f_bavail as u64 * s.f_frsize as u64)
        },
    };
    let ask = |prompt: &str| {
        eprint!("{prompt}");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        line.trim().to_string()
    };
    let out = run(
        &h,
        &o,
        &|| matches!(ask("Proceed? [y/N] ").to_lowercase().as_str(), "y" | "yes"),
        &|| ask(""),
        &|| {
            !matches!(
                ask("Take a backup of the data first? [Y/n] ")
                    .to_lowercase()
                    .as_str(),
                "n" | "no"
            )
        },
    )?;
    for l in &out.lines {
        println!("{l}");
    }
    Ok(if out.ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::{
        self,
        tests::{fixture, script},
    };
    use std::os::unix::fs::PermissionsExt;

    struct T {
        fx: install::tests::Fixture,
        log: PathBuf,
    }

    /// A staged install made by the installer, with data in it, decoys beside every path that matters, and stand-ins for systemctl, userdel and runuser.
    fn setup() -> T {
        let fx = fixture();
        let r = fx.host.root.clone();
        let d = fx.dir.path().to_path_buf();
        install::run(
            &fx.host,
            &install::Options {
                yes: true,
                ..Default::default()
            },
            &|| true,
        )
        .unwrap();
        fs::write(r.join("usr/local/bin/postmark2jmap.prev"), b"previous").unwrap();
        // mail data and the things beside it that must survive
        fs::create_dir_all(r.join("var/lib/postmark2jmap/blobs/ab")).unwrap();
        fs::write(r.join("var/lib/postmark2jmap/db.sqlite"), b"database").unwrap();
        fs::write(r.join("var/lib/postmark2jmap/blobs/ab/cd"), b"a message").unwrap();
        fs::create_dir_all(r.join("var/lib/other")).unwrap();
        fs::write(r.join("var/lib/other/file"), b"not ours").unwrap();
        fs::create_dir_all(r.join("var/lib/postmark2jmap-backup/20260101T000000Z")).unwrap();
        fs::write(
            r.join("var/lib/postmark2jmap-backup/20260101T000000Z/db.sqlite"),
            b"old backup",
        )
        .unwrap();
        fs::write(r.join("etc/other.conf"), b"x").unwrap();
        fs::write(r.join("etc/postmark2jmap.env.bak"), b"x").unwrap();
        fs::write(r.join("usr/local/bin/other"), b"x").unwrap();
        let log = d.join("calls2.log");
        fs::write(d.join("active"), "active").unwrap();
        script(
            &d.join("systemctl"),
            &format!(
                "echo \"systemctl $@\" >> {log}\ncase \"$1\" in is-active) cat {d}/active;; disable) [ -e {d}/stay-active ] || echo inactive > {d}/active;; esac",
                log = log.display(),
                d = d.display()
            ),
        );
        script(
            &d.join("userdel"),
            &format!(
                "echo \"userdel $@\" >> {log}\ngrep -v '^postmark2jmap:' {pw} > {d}/pw.tmp; cat {d}/pw.tmp > {pw}",
                log = log.display(),
                pw = r.join("etc/passwd").display(),
                d = d.display()
            ),
        );
        script(
            &d.join("runuser"),
            &format!(
                "echo \"runuser $@\" >> {log}\nif [ -e {d}/backup-fail ]; then echo 'disk full' >&2; exit 1; fi\nfor last; do :; done\nmkdir -p \"$last\" && echo db > \"$last/db.sqlite\"",
                log = log.display(),
                d = d.display()
            ),
        );
        T { fx, log }
    }

    impl T {
        fn host(&self) -> Host {
            let d = self.fx.dir.path();
            Host {
                root: self.fx.host.root.clone(),
                exec: true,
                chown: false,
                systemctl: d.join("systemctl").display().to_string(),
                userdel: d.join("userdel").display().to_string(),
                runuser: d.join("runuser").display().to_string(),
                free: |_| Some(u64::MAX / 2),
            }
        }
        fn r(&self, p: &str) -> PathBuf {
            self.fx.host.root.join(p)
        }
        fn calls(&self) -> Vec<String> {
            fs::read_to_string(&self.log)
                .map(|t| t.lines().map(String::from).collect())
                .unwrap_or_default()
        }
        fn go(&self, o: Options, typed: &str) -> Outcome {
            let typed = typed.to_string();
            run(&self.host(), &o, &|| true, &move || typed.clone(), &|| true).unwrap()
        }
        fn decoys_survive(&self) {
            for p in [
                "var/lib/other/file",
                "etc/other.conf",
                "etc/postmark2jmap.env.bak",
                "usr/local/bin/other",
                "var/lib/postmark2jmap-backup/20260101T000000Z/db.sqlite",
            ] {
                assert!(self.r(p).exists(), "{p} must survive");
            }
        }
        fn data_path(&self) -> String {
            self.r("var/lib/postmark2jmap").display().to_string()
        }
    }

    fn text(o: &Outcome) -> String {
        o.lines.join("\n")
    }

    #[test]
    fn the_default_removes_the_service_and_binaries_and_keeps_the_mail_secrets_and_user() {
        let t = setup();
        let out = t.go(
            Options {
                yes: true,
                ..Default::default()
            },
            "",
        );
        assert!(out.ok, "{}", text(&out));
        for gone in [
            "etc/systemd/system/postmark2jmap.service",
            "usr/local/bin/postmark2jmap",
            "usr/local/bin/postmark2jmap.prev",
        ] {
            assert!(!t.r(gone).exists(), "{gone}");
        }
        for kept in [
            "var/lib/postmark2jmap/db.sqlite",
            "var/lib/postmark2jmap/blobs/ab/cd",
            "etc/postmark2jmap.env",
            "etc/postmark2jmap.key",
        ] {
            assert!(t.r(kept).exists(), "{kept}");
        }
        assert_eq!(
            fs::read(t.r("var/lib/postmark2jmap/db.sqlite")).unwrap(),
            b"database"
        );
        assert!(
            fs::read_to_string(t.r("etc/passwd"))
                .unwrap()
                .contains("postmark2jmap:"),
            "the user stays"
        );
        t.decoys_survive();
        assert_eq!(
            t.calls(),
            vec![
                "systemctl disable --now postmark2jmap",
                "systemctl is-active postmark2jmap",
                "systemctl daemon-reload"
            ]
        );
        let s = text(&out);
        assert!(
            s.contains("--purge removes it") && s.contains("backups are never removed"),
            "{s}"
        );
    }

    #[test]
    fn running_it_again_finds_nothing_to_remove_and_runs_nothing() {
        let t = setup();
        t.go(
            Options {
                yes: true,
                ..Default::default()
            },
            "",
        );
        let before = t.calls().len();
        let out = t.go(
            Options {
                yes: true,
                ..Default::default()
            },
            "",
        );
        assert!(
            out.ok && text(&out).contains("nothing to remove"),
            "{}",
            text(&out)
        );
        assert_eq!(t.calls().len(), before);
        t.decoys_survive();
    }

    #[test]
    fn a_purge_needs_the_path_typed_and_removes_exactly_the_listed_things() {
        let t = setup();
        let wrong = t.go(
            Options {
                yes: true,
                purge: true,
                backup: Some(false),
                ..Default::default()
            },
            "yes",
        );
        assert!(
            wrong.ok && text(&wrong).contains("did not match"),
            "{}",
            text(&wrong)
        );
        assert!(
            t.r("var/lib/postmark2jmap/db.sqlite").exists()
                && t.r("usr/local/bin/postmark2jmap").exists()
                && t.calls().is_empty(),
            "nothing at all happens on a wrong answer"
        );
        // --yes does not stand in for the typed path
        let out = t.go(
            Options {
                yes: true,
                purge: true,
                backup: Some(false),
                ..Default::default()
            },
            &t.data_path(),
        );
        assert!(out.ok, "{}", text(&out));
        for gone in [
            "var/lib/postmark2jmap",
            "etc/postmark2jmap.env",
            "etc/postmark2jmap.key",
            "etc/systemd/system/postmark2jmap.service",
            "usr/local/bin/postmark2jmap",
        ] {
            assert!(!t.r(gone).exists(), "{gone}");
        }
        t.decoys_survive();
        assert!(
            !fs::read_to_string(t.r("etc/passwd"))
                .unwrap()
                .contains("postmark2jmap:")
        );
        assert!(t.calls().contains(&"userdel postmark2jmap".to_string()));
        assert!(text(&out).contains("backups are never removed"));
    }

    #[test]
    fn a_purge_backs_up_first_and_stops_everything_if_the_backup_fails() {
        let t = setup();
        let out = t.go(
            Options {
                yes: true,
                purge: true,
                backup: Some(true),
                ..Default::default()
            },
            &t.data_path(),
        );
        assert!(
            out.ok && text(&out).contains("backup written to"),
            "{}",
            text(&out)
        );
        let calls = t.calls();
        assert!(
            calls[0].starts_with("runuser -u postmark2jmap -- ") && calls[0].contains("backup "),
            "the backup comes first: {calls:?}"
        );
        assert!(
            calls.iter().position(|c| c.starts_with("runuser"))
                < calls
                    .iter()
                    .position(|c| c.starts_with("systemctl disable"))
        );
        let made = fs::read_dir(t.r("var/lib/postmark2jmap-backup"))
            .unwrap()
            .count();
        assert_eq!(made, 2, "the old backup and the new one");
        // a failed backup: nothing is stopped or removed
        let t = setup();
        fs::write(t.fx.dir.path().join("backup-fail"), "").unwrap();
        let out = t.go(
            Options {
                yes: true,
                purge: true,
                backup: Some(true),
                ..Default::default()
            },
            &t.data_path(),
        );
        assert!(
            !out.ok
                && text(&out).contains("disk full")
                && text(&out).contains("nothing was removed"),
            "{}",
            text(&out)
        );
        assert!(
            t.r("var/lib/postmark2jmap/db.sqlite").exists()
                && t.r("usr/local/bin/postmark2jmap").exists()
        );
        assert!(
            !t.calls().iter().any(|c| c.starts_with("systemctl")),
            "the service was not stopped"
        );
        // asked when the options do not say, and "no" skips it
        let t = setup();
        let typed = t.data_path();
        let out = run(
            &t.host(),
            &Options {
                purge: true,
                ..Default::default()
            },
            &|| true,
            &|| typed.clone(),
            &|| false,
        )
        .unwrap();
        assert!(out.ok && !t.calls().iter().any(|c| c.starts_with("runuser")));
    }

    #[test]
    fn a_data_directory_that_is_not_clearly_ours_is_never_deleted() {
        // no database in it
        let t = setup();
        fs::remove_file(t.r("var/lib/postmark2jmap/db.sqlite")).unwrap();
        fs::write(t.r("var/lib/postmark2jmap/precious"), b"x").unwrap();
        let e = run(
            &t.host(),
            &Options {
                yes: true,
                purge: true,
                backup: Some(false),
                ..Default::default()
            },
            &|| true,
            &|| t.data_path(),
            &|| true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("does not look like a postmark2jmap data directory"),
            "{e}"
        );
        assert!(
            t.r("var/lib/postmark2jmap/precious").exists()
                && t.r("usr/local/bin/postmark2jmap").exists()
                && t.calls().is_empty(),
            "refused before anything changed"
        );
        // a link
        let t = setup();
        let real = t.fx.dir.path().join("elsewhere");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("db.sqlite"), b"x").unwrap();
        fs::remove_dir_all(t.r("var/lib/postmark2jmap")).unwrap();
        std::os::unix::fs::symlink(&real, t.r("var/lib/postmark2jmap")).unwrap();
        let e = run(
            &t.host(),
            &Options {
                yes: true,
                purge: true,
                backup: Some(false),
                ..Default::default()
            },
            &|| true,
            &|| t.data_path(),
            &|| true,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("not a plain directory"), "{e}");
        assert!(real.join("db.sqlite").exists());
        // a relative or root-ish P2J_DATA
        for bad in ["data", "/", "/var"] {
            let t = setup();
            let env = fs::read_to_string(t.r("etc/postmark2jmap.env")).unwrap();
            fs::write(
                t.r("etc/postmark2jmap.env"),
                format!("{env}P2J_DATA={bad}\n"),
            )
            .unwrap();
            let e = run(
                &t.host(),
                &Options {
                    yes: true,
                    purge: true,
                    backup: Some(false),
                    ..Default::default()
                },
                &|| true,
                &|| String::new(),
                &|| true,
            );
            assert!(e.is_err(), "{bad}: {e:?}");
            assert!(t.r("usr/local/bin/postmark2jmap").exists() && t.calls().is_empty());
        }
    }

    #[test]
    fn paths_near_the_root_of_the_disk_are_refused_by_themselves() {
        for p in ["/", "/tmp", "/var"] {
            let e = check_data_dir(Path::new(p)).unwrap_err();
            assert!(e.contains("too close to the root"), "{p}: {e}");
        }
    }

    #[test]
    fn a_dry_run_and_a_no_change_nothing() {
        let t = setup();
        let out = run(
            &t.host(),
            &Options {
                dry_run: true,
                purge: true,
                ..Default::default()
            },
            &|| panic!("no question in a dry run"),
            &|| panic!("no question in a dry run"),
            &|| panic!("no question"),
        )
        .unwrap();
        assert!(
            out.ok
                && text(&out)
                    .lines()
                    .filter(|l| l.starts_with("would"))
                    .count()
                    >= 6
                && text(&out).contains("DELETE the data directory"),
            "{}",
            text(&out)
        );
        assert!(
            t.calls().is_empty()
                && t.r("usr/local/bin/postmark2jmap").exists()
                && t.r("var/lib/postmark2jmap/db.sqlite").exists()
        );
        let out = run(
            &t.host(),
            &Options::default(),
            &|| false,
            &|| String::new(),
            &|| true,
        )
        .unwrap();
        assert!(out.ok && text(&out).contains("cancelled"));
        assert!(t.calls().is_empty() && t.r("usr/local/bin/postmark2jmap").exists());
    }

    #[test]
    fn a_service_that_will_not_stop_leaves_the_rest_in_place() {
        let t = setup();
        fs::write(t.fx.dir.path().join("stay-active"), "").unwrap();
        let out = t.go(
            Options {
                yes: true,
                ..Default::default()
            },
            "",
        );
        assert!(
            !out.ok && text(&out).contains("still running"),
            "{}",
            text(&out)
        );
        assert!(
            t.r("usr/local/bin/postmark2jmap").exists()
                && t.r("etc/systemd/system/postmark2jmap.service").exists()
        );
    }

    #[test]
    fn a_staged_root_is_cleaned_without_running_anything() {
        let t = setup();
        let mut h = t.host();
        h.exec = false;
        let out = run(
            &h,
            &Options {
                yes: true,
                purge: true,
                backup: Some(false),
                ..Default::default()
            },
            &|| true,
            &|| t.data_path(),
            &|| true,
        )
        .unwrap();
        assert!(
            out.ok
                && !t.r("usr/local/bin/postmark2jmap").exists()
                && !t.r("var/lib/postmark2jmap").exists()
        );
        assert!(t.calls().is_empty());
        assert!(
            fs::read_to_string(t.r("etc/passwd"))
                .unwrap()
                .contains("postmark2jmap:"),
            "no userdel in a staged root"
        );
    }

    #[test]
    fn arguments_and_root_are_checked() {
        let a = |v: &[&str]| cli(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(
            a(&["--nonsense"])
                .unwrap_err()
                .to_string()
                .starts_with("usage")
        );
        assert!(
            a(&["--backup"])
                .unwrap_err()
                .to_string()
                .contains("go with --purge")
        );
        assert!(
            a(&["--root"])
                .unwrap_err()
                .to_string()
                .contains("needs a directory")
        );
        if unsafe { libc::geteuid() } != 0 {
            assert!(a(&[]).unwrap_err().to_string().contains("as root"));
            assert!(a(&["--purge"]).unwrap_err().to_string().contains("as root"));
        }
        assert_eq!(a(&["--dry-run"]).unwrap(), 0);
        let _ = fs::Permissions::from_mode(0o644);
    }
}
