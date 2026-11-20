//! `postmark2jmap upgrade`: replace the installed binary safely (stage 7.4).
//!
//! The binary being run (or `--from FILE`) becomes the installed one. Order: check the install is healthy (`doctor --offline`), back the data up as the service user,
//! put the new binary in place atomically keeping the old as `.prev`, restart, wait until the service is healthy; if it does not come up, put the old one back and restart.
//! A failed backup or a failed check stops everything before the binary is touched.
//! Schema changes are additive (`CREATE ... IF NOT EXISTS`, a test guards that), so the previous binary still opens the database after a rollback.

use crate::{
    doctor::{self, Doctor, Level},
    install::SERVICE_USER,
    store::Result,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

pub struct Up {
    pub root: PathBuf,
    /// Give the backup directory to the service user (real root only).
    pub chown: bool,
    pub systemctl: String,
    pub journalctl: String,
    pub runuser: String,
    pub new_binary: PathBuf,
    /// How long the restarted service has to become healthy, and how often it is looked at.
    pub wait: Duration,
    pub poll: Duration,
    /// Free bytes where a path lives (replaceable in tests).
    pub free: fn(&Path) -> Option<u64>,
}

#[derive(Default)]
pub struct UpOpts {
    pub dry_run: bool,
    pub yes: bool,
    pub no_backup: bool,
    /// Go ahead although the health check found problems (a broken install a new binary may repair); they are listed as ignored.
    pub force: bool,
}

#[derive(Debug)]
pub struct Outcome {
    pub lines: Vec<String>,
    pub ok: bool,
}

fn at(u: &Up, absolute: &str) -> PathBuf {
    u.root.join(absolute.trim_start_matches('/'))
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

fn dir_size(p: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(p) else { return 0 };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// The binary the unit starts: the first word after `ExecStart=`.
fn exec_start(unit: &str) -> Option<String> {
    unit.lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .and_then(|r| r.split_whitespace().next())
        .map(String::from)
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

fn state(u: &Up) -> String {
    Command::new(&u.systemctl)
        .args(["is-active", "postmark2jmap"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn journal_tail(u: &Up) -> String {
    let out = Command::new(&u.journalctl)
        .args(["-u", "postmark2jmap", "-n", "10", "--no-pager", "-o", "cat"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    out.lines()
        .map(|l| format!("        {}", l.chars().take(200).collect::<String>()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Restart and wait until systemd says active and `/healthz` answers. Err carries what went wrong.
async fn restart_and_wait(u: &Up, listen: &str) -> std::result::Result<(), String> {
    run_ok(&u.systemctl, &["restart", "postmark2jmap"])?; // Type=notify: returns once the service reported READY, or failed
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .expect("http client");
    let deadline = Instant::now() + u.wait;
    loop {
        let s = state(u);
        if s == "failed" {
            return Err("the service failed to start".into());
        }
        if s == "active"
            && client
                .get(format!("http://{listen}/healthz"))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "the service was not healthy within {} seconds (systemd says {})",
                u.wait.as_secs(),
                if s.is_empty() { "nothing".into() } else { s }
            ));
        }
        tokio::time::sleep(u.poll).await;
    }
}

/// Put the new binary beside the old, keep the old as `.prev` (a hard link: the running file is never modified), and move the new one into place in one rename.
fn replace(bin: &Path, new: &Path) -> Result<PathBuf> {
    let (tmp, prev) = (
        bin.with_file_name("postmark2jmap.new"),
        bin.with_file_name("postmark2jmap.prev"),
    );
    let _ = fs::remove_file(&tmp); // left by an earlier aborted run
    fs::copy(new, &tmp)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    let _ = fs::remove_file(&prev);
    fs::hard_link(bin, &prev)?;
    fs::rename(&tmp, bin)?;
    Ok(prev)
}

/// Back the data up into `<root>/var/lib/postmark2jmap-backup/<timestamp>` as the service user (shared with `uninstall --purge`).
pub(crate) fn backup(
    root: &Path,
    chown: bool,
    free: fn(&Path) -> Option<u64>,
    runuser: &str,
    bin: &Path,
    data: &Path,
) -> Result<PathBuf> {
    let parent = root.join("var/lib/postmark2jmap-backup");
    fs::create_dir_all(&parent)?;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
    if chown {
        let (uid, gid) =
            crate::install::service_user_ids(root)?.ok_or("the service user does not exist")?;
        std::os::unix::fs::chown(&parent, Some(uid), Some(gid))?;
    }
    let need = dir_size(data);
    match free(&parent) {
        Some(free) if free < need + need / 10 + (64 << 20) => {
            return Err(format!(
                "not enough free space for a backup: {} MB needed, {} MB free where {} is",
                (need >> 20) + 64,
                free >> 20,
                parent.display()
            )
            .into());
        }
        Some(_) => {}
        None => return Err("free disk space for the backup could not be read".into()),
    }
    let stamp: String = crate::jmap_mail::rfc3339(crate::store::now())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let dest = parent.join(stamp);
    if dest.exists() {
        return Err(format!(
            "{} already exists; wait a second and run again",
            dest.display()
        )
        .into());
    }
    // As the service user: opening the database as root could leave root-owned files beside it.
    let dest_s = dest.to_string_lossy().to_string();
    let status = Command::new(runuser)
        .args(["-u", SERVICE_USER, "--"])
        .arg(bin)
        .args(["backup", &dest_s])
        .env("P2J_DATA", data)
        .output()
        .map_err(|e| format!("{runuser}: {e}"))?;
    if !status.status.success() {
        return Err(format!(
            "the backup failed: {}",
            String::from_utf8_lossy(&status.stderr).trim()
        )
        .into());
    }
    if !dest.join("db.sqlite").is_file() {
        return Err("the backup did not produce a database file".into());
    }
    Ok(dest)
}

pub async fn run(u: &Up, o: &UpOpts, confirm: &dyn Fn() -> bool) -> Result<Outcome> {
    let mut lines = vec![];
    let unit = fs::read_to_string(at(u, "/etc/systemd/system/postmark2jmap.service")).map_err(
        |_| "postmark2jmap is not installed (no unit): run `postmark2jmap install` first",
    )?;
    let bin = at(u, &exec_start(&unit).ok_or("the unit has no ExecStart")?);
    if !bin.is_file() {
        return Err(format!(
            "{} is missing: run `postmark2jmap install` first",
            bin.display()
        )
        .into());
    }
    if fs::metadata(&u.new_binary)
        .map(|m| m.len() == 0 || !m.is_file())
        .unwrap_or(true)
    {
        return Err(format!("{} is not a usable binary", u.new_binary.display()).into());
    }
    if digest(&bin)? == digest(&u.new_binary)? {
        lines.push(format!(
            "{} is already this binary: nothing to upgrade",
            bin.display()
        ));
        return Ok(Outcome { lines, ok: true });
    }

    // The install must be healthy before it is changed: otherwise a failure afterwards could not be told from one that was already there.
    let findings = doctor::check(&Doctor {
        root: u.root.clone(),
        exec: true,
        systemctl: u.systemctl.clone(),
        journalctl: u.journalctl.clone(),
        offline: true,
        public_override: None,
    })
    .await;
    let problems: Vec<String> = findings
        .iter()
        .filter(|f| f.level == Level::Problem)
        .map(|f| format!("PROBLEM {}", f.text))
        .collect();
    if problems.is_empty() {
        lines.push("ok      the install is healthy".into());
    } else if o.force {
        lines.extend(problems.iter().map(|p| p.replacen("PROBLEM", "ignored", 1)));
        lines.push(
            "--force: going on although the install is not healthy; a failed restart still puts the old binary back"
                .into(),
        );
    } else {
        lines.extend(problems);
        lines.push("fix these first (see `postmark2jmap doctor`), or run again with --force; nothing was changed".into());
        return Ok(Outcome { lines, ok: false });
    }

    let vars = doctor::read_vars(&u.root);
    let listen = vars
        .get("P2J_LISTEN")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:8080".into());
    let data = PathBuf::from(
        vars.get("P2J_DATA")
            .cloned()
            .unwrap_or_else(|| "data".into()),
    );
    let data = if data.is_absolute() {
        at(u, &data.to_string_lossy())
    } else {
        data
    };

    let steps = [
        (!o.no_backup).then(|| {
            format!(
                "back up {} (as {SERVICE_USER}) into {}",
                data.display(),
                at(u, "/var/lib/postmark2jmap-backup").display()
            )
        }),
        Some(format!(
            "replace {} with {} (the old one stays as postmark2jmap.prev)",
            bin.display(),
            u.new_binary.display()
        )),
        Some(format!(
            "restart the service and wait up to {} seconds for it to be healthy; if it is not, put the old binary back",
            u.wait.as_secs()
        )),
    ];
    if o.dry_run {
        lines.extend(steps.iter().flatten().map(|s| format!("would   {s}")));
        return Ok(Outcome { lines, ok: true });
    }
    lines.extend(steps.iter().flatten().map(|s| format!("will    {s}")));
    if !o.yes && !confirm() {
        lines.push("cancelled; nothing was changed".into());
        return Ok(Outcome { lines, ok: true });
    }

    let mut backed_up = None;
    if !o.no_backup {
        match backup(&u.root, u.chown, u.free, &u.runuser, &bin, &data) {
            Ok(dest) => {
                lines.push(format!("done    backup written to {}", dest.display()));
                backed_up = Some(dest);
            }
            Err(e) => {
                lines.push(format!("FAILED  {e}"));
                lines.push("the binary was not touched".into());
                return Ok(Outcome { lines, ok: false });
            }
        }
    }
    let prev = replace(&bin, &u.new_binary)?;
    lines.push(format!(
        "done    {} replaced; the old one is {}",
        bin.display(),
        prev.display()
    ));

    match restart_and_wait(u, &listen).await {
        Ok(()) => {
            lines.push("done    the service restarted and is healthy".into());
            Ok(Outcome { lines, ok: true })
        }
        Err(why) => {
            lines.push(format!("FAILED  {why}"));
            let tail = journal_tail(u);
            if !tail.is_empty() {
                lines.push(format!("        last log lines:\n{tail}"));
            }
            fs::rename(&prev, &bin)?;
            lines.push(format!(
                "done    the old binary is back at {}",
                bin.display()
            ));
            match restart_and_wait(u, &listen).await {
                Ok(()) => lines.push(
                    "done    rolled back: the service is running again on the previous version"
                        .into(),
                ),
                Err(e) => {
                    lines.push(format!("ROLLBACK FAILED  {e}"));
                    lines.push("the old binary is in place but the service is not healthy: check `journalctl -u postmark2jmap`".into());
                    if let Some(b) = backed_up {
                        lines.push(format!("a backup of the data is in {}", b.display()));
                    }
                }
            }
            Ok(Outcome { lines, ok: false })
        }
    }
}

const USAGE: &str = "usage: upgrade [--dry-run] [--yes] [--no-backup] [--force] [--from NEW_BINARY]   (run the NEW binary, or point --from at it)";

/// Returns the exit code.
pub async fn cli(args: &[String]) -> Result<i32> {
    let (mut o, mut from) = (UpOpts::default(), None::<PathBuf>);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dry-run" => o.dry_run = true,
            "--yes" | "-y" => o.yes = true,
            "--no-backup" => o.no_backup = true,
            "--force" => o.force = true,
            "--from" => {
                from = Some(PathBuf::from(
                    it.next()
                        .ok_or_else(|| format!("--from needs a file; {USAGE}"))?,
                ))
            }
            _ => return Err(USAGE.into()),
        }
    }
    let is_root = unsafe { libc::geteuid() } == 0;
    if !is_root && !o.dry_run {
        return Err("upgrade replaces a file under /usr/local and restarts the service: run it as root (or with sudo); --dry-run does not need root".into());
    }
    let u = Up {
        root: PathBuf::from("/"),
        chown: is_root,
        systemctl: std::env::var("P2J_SYSTEMCTL").unwrap_or_else(|_| "systemctl".into()),
        journalctl: std::env::var("P2J_JOURNALCTL").unwrap_or_else(|_| "journalctl".into()),
        runuser: std::env::var("P2J_RUNUSER").unwrap_or_else(|_| "runuser".into()),
        new_binary: from.unwrap_or(std::env::current_exe()?),
        wait: Duration::from_secs(30),
        poll: Duration::from_millis(500),
        free: |p| {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
            let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
            (unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0)
                .then(|| s.f_bavail as u64 * s.f_frsize as u64)
        },
    };
    let confirm = || {
        eprint!("Proceed? [y/N] ");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
    };
    let out = run(&u, &o, &confirm).await?;
    for l in &out.lines {
        println!("{l}");
    }
    Ok(if out.ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::tests::{Fx, fixture, script};
    use std::os::unix::fs::PermissionsExt;

    const OLD: &[u8] = b"binary"; // what the fixture installed

    /// The doctor fixture with a stand-in systemctl that reacts to the installed binary (BAD: refuses to start, SLOW: starts but never becomes active)
    /// and a stand-in runuser that makes the backup directory (or fails when asked to).
    struct Up_ {
        fx: Fx,
        new: PathBuf,
        log: PathBuf,
    }

    async fn setup() -> Up_ {
        let fx = fixture().await;
        let (d, bin) = (
            fx.dir.path().to_path_buf(),
            fx.root.join("usr/local/bin/postmark2jmap"),
        );
        let log = d.join("calls.log");
        script(
            &d.join("systemctl"),
            &format!(
                "case \"$1\" in\n is-enabled) cat {d}/enabled;;\n is-active) cat {d}/active;;\n restart) echo restart >> {log}\n  if [ -e {d}/restart-fail ]; then echo failed > {d}/active; echo 'Job failed' >&2; exit 1; fi\n  if grep -q BAD {bin}; then echo failed > {d}/active; echo 'Job failed' >&2; exit 1; fi\n  if grep -q SLOW {bin}; then echo activating > {d}/active; exit 0; fi\n  echo active > {d}/active;;\nesac",
                d = d.display(),
                log = log.display(),
                bin = bin.display()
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
        let new = d.join("new-binary");
        fs::write(&new, b"NEW v2").unwrap();
        Up_ { fx, new, log }
    }

    impl Up_ {
        fn up(&self) -> Up {
            let d = self.fx.dir.path();
            Up {
                root: self.fx.root.clone(),
                chown: false,
                systemctl: d.join("systemctl").display().to_string(),
                journalctl: d.join("journalctl").display().to_string(),
                runuser: d.join("runuser").display().to_string(),
                new_binary: self.new.clone(),
                wait: Duration::from_millis(1500),
                poll: Duration::from_millis(50),
                free: |_| Some(u64::MAX / 2),
            }
        }
        fn bin(&self) -> PathBuf {
            self.fx.root.join("usr/local/bin/postmark2jmap")
        }
        fn calls(&self) -> Vec<String> {
            fs::read_to_string(&self.log)
                .map(|t| t.lines().map(String::from).collect())
                .unwrap_or_default()
        }
        fn backups(&self) -> Vec<PathBuf> {
            fs::read_dir(self.fx.root.join("var/lib/postmark2jmap-backup"))
                .map(|r| r.flatten().map(|e| e.path()).collect())
                .unwrap_or_default()
        }
        fn set_new(&self, bytes: &[u8]) {
            fs::write(&self.new, bytes).unwrap();
        }
        async fn go(&self, o: UpOpts) -> Outcome {
            run(&self.up(), &UpOpts { yes: true, ..o }, &|| true)
                .await
                .unwrap()
        }
        fn untouched(&self) {
            assert_eq!(
                fs::read(self.bin()).unwrap(),
                OLD,
                "the installed binary must be unchanged"
            );
            assert!(
                !self.bin().with_file_name("postmark2jmap.prev").exists()
                    && !self.bin().with_file_name("postmark2jmap.new").exists()
            );
        }
    }

    fn text(o: &Outcome) -> String {
        o.lines.join("\n")
    }

    #[tokio::test]
    async fn a_good_upgrade_backs_up_replaces_keeps_the_old_one_and_restarts_once() {
        let t = setup().await;
        let out = t.go(UpOpts::default()).await;
        assert!(out.ok, "{}", text(&out));
        assert_eq!(fs::read(t.bin()).unwrap(), b"NEW v2");
        assert_eq!(
            fs::read(t.bin().with_file_name("postmark2jmap.prev")).unwrap(),
            OLD
        );
        assert_eq!(
            fs::metadata(t.bin()).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!t.bin().with_file_name("postmark2jmap.new").exists());
        let backups = t.backups();
        assert_eq!(backups.len(), 1);
        assert!(backups[0].join("db.sqlite").is_file());
        // the backup is taken as the service user with the installed (old) binary, before the restart, and the restart happens once
        let calls = t.calls();
        assert!(
            calls[0].starts_with("runuser -u postmark2jmap -- ")
                && calls[0].contains("/usr/local/bin/postmark2jmap backup "),
            "{calls:?}"
        );
        assert_eq!(calls.iter().filter(|c| *c == "restart").count(), 1);
        assert!(
            calls.iter().position(|c| c.starts_with("runuser"))
                < calls.iter().position(|c| c == "restart")
        );
        assert!(text(&out).contains("restarted and is healthy"));
    }

    #[tokio::test]
    async fn the_same_binary_is_already_up_to_date() {
        let t = setup().await;
        t.set_new(OLD);
        let out = t.go(UpOpts::default()).await;
        assert!(out.ok && text(&out).contains("nothing to upgrade"));
        assert!(t.calls().is_empty() && t.backups().is_empty());
        t.untouched();
    }

    #[tokio::test]
    async fn a_binary_that_will_not_start_is_rolled_back_and_the_service_runs_again() {
        let t = setup().await;
        t.set_new(b"BAD binary");
        let out = t.go(UpOpts::default()).await;
        assert!(!out.ok);
        let s = text(&out);
        assert!(
            s.contains("FAILED")
                && s.contains("rolled back")
                && s.contains("last log lines")
                && s.contains("P2J_PUBLIC_URL is not set"),
            "{s}"
        );
        assert_eq!(fs::read(t.bin()).unwrap(), OLD);
        assert_eq!(t.calls().iter().filter(|c| *c == "restart").count(), 2);
        assert_eq!(
            fs::read_to_string(t.fx.dir.path().join("active"))
                .unwrap()
                .trim(),
            "active"
        );
        assert_eq!(t.backups().len(), 1, "the backup stays");
    }

    #[tokio::test]
    async fn one_that_starts_but_never_gets_healthy_is_rolled_back_too() {
        let t = setup().await;
        t.set_new(b"SLOW binary");
        let out = t.go(UpOpts::default()).await;
        assert!(
            !out.ok
                && text(&out).contains("not healthy within")
                && text(&out).contains("rolled back"),
            "{}",
            text(&out)
        );
        assert_eq!(fs::read(t.bin()).unwrap(), OLD);
        // and one whose health check fails while systemd says active
        let t = setup().await;
        t.fx.mock
            .health
            .store(503, std::sync::atomic::Ordering::SeqCst);
        let out = t.go(UpOpts::default()).await;
        // the doctor check already refuses an unhealthy install, so nothing was touched
        assert!(
            !out.ok && text(&out).contains("fix these first"),
            "{}",
            text(&out)
        );
        t.untouched();
    }

    #[tokio::test]
    async fn if_the_rollback_cannot_restart_either_it_says_so_loudly_with_the_backup() {
        let t = setup().await;
        t.set_new(b"BAD binary");
        fs::write(t.fx.dir.path().join("restart-fail"), "").unwrap();
        let out = t.go(UpOpts::default()).await;
        let s = text(&out);
        assert!(
            !out.ok
                && s.contains("ROLLBACK FAILED")
                && s.contains("a backup of the data is in")
                && s.contains("journalctl"),
            "{s}"
        );
        assert_eq!(
            fs::read(t.bin()).unwrap(),
            OLD,
            "the old binary is back even when the service will not start"
        );
    }

    #[tokio::test]
    async fn a_failed_backup_or_too_little_space_stops_before_the_binary_is_touched() {
        let t = setup().await;
        fs::write(t.fx.dir.path().join("backup-fail"), "").unwrap();
        let out = t.go(UpOpts::default()).await;
        assert!(
            !out.ok
                && text(&out).contains("the backup failed: disk full")
                && text(&out).contains("not touched"),
            "{}",
            text(&out)
        );
        t.untouched();
        assert!(!t.calls().iter().any(|c| c == "restart"));
        let t = setup().await;
        let mut up = t.up();
        up.free = |_| Some(1024);
        let out = run(
            &up,
            &UpOpts {
                yes: true,
                ..Default::default()
            },
            &|| true,
        )
        .await
        .unwrap();
        assert!(
            !out.ok && text(&out).contains("not enough free space"),
            "{}",
            text(&out)
        );
        t.untouched();
        assert!(
            t.calls().is_empty(),
            "no backup attempt without room for it"
        );
        // a runuser that "succeeds" without making a database is not a backup
        let t = setup().await;
        script(&t.fx.dir.path().join("runuser"), "exit 0");
        let out = t.go(UpOpts::default()).await;
        assert!(
            !out.ok && text(&out).contains("did not produce a database"),
            "{}",
            text(&out)
        );
        t.untouched();
    }

    #[tokio::test]
    async fn no_backup_skips_it_and_a_dry_run_or_a_no_changes_nothing() {
        let t = setup().await;
        let out = t
            .go(UpOpts {
                no_backup: true,
                ..Default::default()
            })
            .await;
        assert!(
            out.ok && t.backups().is_empty() && !t.calls().iter().any(|c| c.starts_with("runuser"))
        );
        let t = setup().await;
        let out = run(
            &t.up(),
            &UpOpts {
                dry_run: true,
                ..Default::default()
            },
            &|| panic!("a dry run does not ask"),
        )
        .await
        .unwrap();
        assert!(
            out.ok
                && text(&out)
                    .lines()
                    .filter(|l| l.starts_with("would"))
                    .count()
                    == 3,
            "{}",
            text(&out)
        );
        t.untouched();
        assert!(t.calls().is_empty() && t.backups().is_empty());
        let t = setup().await;
        let out = run(&t.up(), &UpOpts::default(), &|| false).await.unwrap();
        assert!(out.ok && text(&out).contains("cancelled"));
        t.untouched();
        assert!(t.calls().is_empty());
    }

    #[tokio::test]
    async fn an_unhealthy_or_missing_install_is_refused_before_anything_happens() {
        let t = setup().await;
        fs::set_permissions(
            t.fx.root.join("etc/postmark2jmap.env"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let out = t.go(UpOpts::default()).await;
        assert!(
            !out.ok
                && text(&out).contains("readable by others")
                && text(&out).contains("nothing was changed"),
            "{}",
            text(&out)
        );
        t.untouched();
        assert!(t.calls().is_empty());
        let t = setup().await;
        fs::write(t.fx.dir.path().join("active"), "inactive").unwrap();
        assert!(
            !t.go(UpOpts::default()).await.ok,
            "a stopped service is not upgraded blindly"
        );
        t.untouched();
        let t = setup().await;
        fs::remove_file(t.fx.root.join("etc/systemd/system/postmark2jmap.service")).unwrap();
        let e = run(
            &t.up(),
            &UpOpts {
                yes: true,
                ..Default::default()
            },
            &|| true,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("not installed"), "{e}");
        let t = setup().await;
        fs::remove_file(t.bin()).unwrap();
        assert!(
            run(
                &t.up(),
                &UpOpts {
                    yes: true,
                    ..Default::default()
                },
                &|| true
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("is missing")
        );
        let t = setup().await;
        fs::write(&t.new, b"").unwrap();
        assert!(
            run(
                &t.up(),
                &UpOpts {
                    yes: true,
                    ..Default::default()
                },
                &|| true
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("not a usable binary")
        );
    }

    #[tokio::test]
    async fn force_upgrades_a_broken_install_and_says_what_it_ignored() {
        // a failed service, a loose env file: refused without --force, nothing touched
        let t = setup().await;
        fs::write(t.fx.dir.path().join("active"), "failed").unwrap();
        fs::set_permissions(
            t.fx.root.join("etc/postmark2jmap.env"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let out = t.go(UpOpts::default()).await;
        assert!(!out.ok && text(&out).contains("PROBLEM"), "{}", text(&out));
        t.untouched();
        // with --force the new binary goes in, the restart brings the service back, and the ignored problems are listed
        let out = t
            .go(UpOpts {
                force: true,
                ..Default::default()
            })
            .await;
        assert!(out.ok, "{}", text(&out));
        assert!(
            text(&out).contains("ignored")
                && text(&out).contains("readable by others")
                && !text(&out).contains("PROBLEM"),
            "{}",
            text(&out)
        );
        assert_eq!(fs::read(t.bin()).unwrap(), b"NEW v2");
        assert_eq!(
            fs::read(t.bin().with_file_name("postmark2jmap.prev")).unwrap(),
            OLD
        );
        // --force changes nothing for a healthy install
        let t = setup().await;
        let out = t
            .go(UpOpts {
                force: true,
                ..Default::default()
            })
            .await;
        assert!(
            out.ok && !text(&out).contains("ignored") && text(&out).contains("is healthy"),
            "{}",
            text(&out)
        );
    }

    #[tokio::test]
    async fn leftovers_of_an_earlier_run_are_replaced_and_two_upgrades_chain() {
        let t = setup().await;
        fs::write(t.bin().with_file_name("postmark2jmap.new"), b"half written").unwrap();
        fs::write(
            t.bin().with_file_name("postmark2jmap.prev"),
            b"two versions ago",
        )
        .unwrap();
        assert!(
            t.go(UpOpts {
                no_backup: true,
                ..Default::default()
            })
            .await
            .ok
        );
        assert_eq!(fs::read(t.bin()).unwrap(), b"NEW v2");
        assert_eq!(
            fs::read(t.bin().with_file_name("postmark2jmap.prev")).unwrap(),
            OLD
        );
        t.set_new(b"NEW v3");
        assert!(
            t.go(UpOpts {
                no_backup: true,
                ..Default::default()
            })
            .await
            .ok
        );
        assert_eq!(
            (
                fs::read(t.bin()).unwrap(),
                fs::read(t.bin().with_file_name("postmark2jmap.prev")).unwrap()
            ),
            (b"NEW v3".to_vec(), b"NEW v2".to_vec())
        );
    }

    #[tokio::test]
    async fn healthy_means_active_and_the_health_check_answering() {
        let t = setup().await;
        let listen = format!("127.0.0.1:{}", t.fx.port);
        assert!(restart_and_wait(&t.up(), &listen).await.is_ok());
        t.fx.mock
            .health
            .store(503, std::sync::atomic::Ordering::SeqCst);
        let e = restart_and_wait(&t.up(), &listen).await.unwrap_err();
        assert!(e.contains("not healthy within"), "{e}");
        assert!(
            restart_and_wait(&t.up(), "127.0.0.1:1").await.is_err(),
            "nothing answering is not healthy"
        );
    }

    #[test]
    fn small_helpers() {
        assert_eq!(
            exec_start("[Service]\nExecStart=/opt/p2j/bin/postmark2jmap serve\n").as_deref(),
            Some("/opt/p2j/bin/postmark2jmap")
        );
        assert_eq!(exec_start("[Service]\n"), None);
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("a/b")).unwrap();
        fs::write(d.path().join("a/x"), vec![0; 100]).unwrap();
        fs::write(d.path().join("a/b/y"), vec![0; 23]).unwrap();
        assert_eq!(dir_size(d.path()), 123);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let a = |v: &[&str]| {
            let args: Vec<String> = v.iter().map(|s| s.to_string()).collect();
            rt.block_on(async move { cli(&args).await })
        };
        assert!(
            a(&["--nonsense"])
                .unwrap_err()
                .to_string()
                .starts_with("usage")
        );
        assert!(
            a(&["--from"])
                .unwrap_err()
                .to_string()
                .contains("needs a file")
        );
        if unsafe { libc::geteuid() } != 0 {
            assert!(a(&[]).unwrap_err().to_string().contains("as root"));
        }
    }
}
