//! Encrypted secrets (Postmark and Cloudflare tokens) and the audit log.
//! XChaCha20-Poly1305; the key comes from a root-only file or a systemd credential, never from the database.
use crate::store::{Result, Store, now, random_bytes};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rusqlite::params;
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
};

#[derive(Clone, Default)]
pub struct Vault {
    key: Option<Arc<[u8; 32]>>,
}

impl Vault {
    pub fn none() -> Vault {
        Vault { key: None }
    }

    /// `P2J_KEY_FILE`, else the systemd credential `p2j-key`; no key means integrations stay disabled.
    pub fn from_env() -> Result<Vault> {
        if let Ok(p) = std::env::var("P2J_KEY_FILE") {
            return Vault::from_file(Path::new(&p));
        }
        match std::env::var("CREDENTIALS_DIRECTORY") {
            Ok(d) => Ok(Vault::from_credentials_dir(Path::new(&d))?.unwrap_or_else(Vault::none)),
            Err(_) => Ok(Vault::none()),
        }
    }

    /// The systemd credential `p2j-key`, if present. systemd hands a `User=` service its credential as mode 0440
    /// root:root with an ACL for the user, inside a directory others cannot enter, so the 0600 check does not apply.
    fn from_credentials_dir(dir: &Path) -> Result<Option<Vault>> {
        let p = dir.join("p2j-key");
        p.exists().then(|| Vault::load(&p)).transpose()
    }

    pub fn from_file(path: &Path) -> Result<Vault> {
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} must not be readable by group or others (chmod 600)",
                path.display()
            )
            .into());
        }
        Vault::load(path)
    }

    fn load(path: &Path) -> Result<Vault> {
        let raw = fs::read(path)?;
        let text = String::from_utf8_lossy(&raw);
        let text = text.trim();
        let bytes: Vec<u8> = if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            (0..64)
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or(0))
                .collect()
        } else if raw.len() == 32 {
            raw
        } else {
            return Err("the key file must hold 32 bytes, or 64 hex characters".into());
        };
        Ok(Vault {
            key: Some(Arc::new(bytes.try_into().map_err(|_| "bad key length")?)),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_tests() -> Vault {
        Vault {
            key: Some(Arc::new([7u8; 32])),
        }
    }

    pub fn available(&self) -> bool {
        self.key.is_some()
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305> {
        let key = self
            .key
            .as_ref()
            .ok_or("no encryption key is configured (set P2J_KEY_FILE)")?;
        Ok(XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|e| e.to_string())?)
    }

    pub fn put(&self, s: &Store, name: &str, plaintext: &str) -> Result<()> {
        let nonce = random_bytes(24)?;
        // The name is authenticated, so a ciphertext copied to another row will not decrypt.
        let ct = self
            .cipher()?
            .encrypt(
                &XNonce::try_from(&nonce[..]).map_err(|_| "nonce")?,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| "encryption failed")?;
        let blob: Vec<u8> = nonce.into_iter().chain(ct).collect();
        s.read(|c| {
            Ok(c.execute(
                "INSERT OR REPLACE INTO secrets VALUES (?,?)",
                params![name, blob],
            )?)
        })?;
        Ok(())
    }

    pub fn get(&self, s: &Store, name: &str) -> Result<Option<String>> {
        let blob: Option<Vec<u8>> = s.read(|c| {
            Ok(rusqlite::OptionalExtension::optional(c.query_row(
                "SELECT value FROM secrets WHERE name=?",
                [name],
                |r| r.get(0),
            ))?)
        })?;
        let Some(blob) = blob else { return Ok(None) };
        if blob.len() < 24 + 16 {
            return Err("stored secret is malformed".into());
        }
        let pt = self
            .cipher()?
            .decrypt(
                &XNonce::try_from(&blob[..24]).map_err(|_| "nonce")?,
                Payload {
                    msg: &blob[24..],
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| "cannot decrypt the stored secret (wrong key, or the row was altered)")?;
        Ok(Some(String::from_utf8(pt)?))
    }
}

/// Whether a secret row exists. Needs no key, so the UI can show status without decrypting.
pub fn is_set(s: &Store, name: &str) -> Result<bool> {
    s.read(|c| {
        Ok(c.query_row(
            "SELECT EXISTS(SELECT 1 FROM secrets WHERE name=?)",
            [name],
            |r| r.get(0),
        )?)
    })
}

pub fn remove(s: &Store, name: &str) -> Result<()> {
    s.read(|c| {
        Ok(c.execute("DELETE FROM secrets WHERE name=?", [name])
            .map(|_| ())?)
    })
}

/// Create a new key file (mode 0600). Never overwrites.
pub fn generate_key_file(path: &Path) -> Result<()> {
    let key: String = random_bytes(32)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(f, "{key}")?;
    Ok(())
}

impl Store {
    pub fn audit(&self, actor: &str, event: &str) {
        let _ = self.read(|c| {
            Ok(c.execute(
                "INSERT INTO audit (at, actor, event) VALUES (?,?,?)",
                params![now(), actor, event],
            )?)
        });
    }

    /// (time, actor, event), newest first.
    pub fn recent_audit(&self, n: u32) -> Result<Vec<(i64, String, String)>> {
        self.read(|c| {
            let mut s = c.prepare("SELECT at, actor, event FROM audit ORDER BY id DESC LIMIT ?")?;
            let r = s.query_map([n], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            Ok(r.collect::<std::result::Result<_, _>>()?)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_file(dir: &Path, mode: u32) -> std::path::PathBuf {
        let p = dir.join(format!("key{mode:o}"));
        generate_key_file(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn secrets_are_encrypted_bound_to_their_name_and_tamper_evident() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let v = Vault::from_file(&key_file(dir.path(), 0o600)).unwrap();
        v.put(&s, "cloudflare_token", "cf-secret-value").unwrap();
        v.put(&s, "postmark_account_token", "pm-secret-value")
            .unwrap();
        assert_eq!(
            v.get(&s, "cloudflare_token").unwrap().as_deref(),
            Some("cf-secret-value")
        );
        assert_eq!(v.get(&s, "nothing").unwrap(), None);
        assert!(is_set(&s, "cloudflare_token").unwrap());
        // the database never holds the plaintext
        let raw: Vec<u8> = s
            .read(|c| {
                Ok(c.query_row(
                    "SELECT value FROM secrets WHERE name='cloudflare_token'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("cf-secret-value"));
        // overwriting gives a fresh nonce
        v.put(&s, "cloudflare_token", "cf-secret-value").unwrap();
        let raw2: Vec<u8> = s
            .read(|c| {
                Ok(c.query_row(
                    "SELECT value FROM secrets WHERE name='cloudflare_token'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_ne!(raw[..24], raw2[..24]);
        // another key cannot read it; a ciphertext moved to another name does not decrypt; flipped bits are caught
        let other = Vault::from_file(&key_file(dir.path(), 0o400)).unwrap();
        assert!(other.get(&s, "cloudflare_token").is_err());
        s.read(|c| Ok(c.execute("UPDATE secrets SET value=(SELECT value FROM secrets WHERE name='cloudflare_token') WHERE name='postmark_account_token'", [])?)).unwrap();
        assert!(v.get(&s, "postmark_account_token").is_err());
        s.read(|c| Ok(c.execute("UPDATE secrets SET value=substr(value,1,30) || X'FF' || substr(value,32) WHERE name='cloudflare_token'", [])?)).unwrap();
        assert!(v.get(&s, "cloudflare_token").is_err());
        remove(&s, "cloudflare_token").unwrap();
        assert!(!is_set(&s, "cloudflare_token").unwrap());
        // without a key nothing can be stored or read
        assert!(Vault::none().put(&s, "cloudflare_token", "x").is_err());
    }

    #[test]
    fn a_systemd_credential_loads_at_mode_0440_but_a_key_file_does_not() {
        // systemd gives a User= service its credential as 0440 root:root plus an ACL for the user
        let dir = tempfile::tempdir().unwrap();
        let cred = dir.path().join("creds");
        fs::create_dir(&cred).unwrap();
        let k = key_file(dir.path(), 0o600);
        fs::copy(&k, cred.join("p2j-key")).unwrap();
        fs::set_permissions(cred.join("p2j-key"), fs::Permissions::from_mode(0o440)).unwrap();
        assert!(
            Vault::from_credentials_dir(&cred)
                .unwrap()
                .unwrap()
                .available()
        );
        assert!(
            Vault::from_credentials_dir(dir.path()).unwrap().is_none(),
            "no credential means no key"
        );
        fs::set_permissions(&k, fs::Permissions::from_mode(0o440)).unwrap();
        assert!(
            Vault::from_file(&k).is_err(),
            "the strict check still applies to a key file"
        );
    }

    #[test]
    fn key_files_must_be_private_well_formed_and_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Vault::from_file(&key_file(dir.path(), 0o644)).is_err()); // readable by others
        assert!(Vault::from_file(&key_file(dir.path(), 0o640)).is_err());
        assert!(
            Vault::from_file(&key_file(dir.path(), 0o600))
                .unwrap()
                .available()
        );
        let short = dir.path().join("short");
        fs::write(&short, "abc").unwrap();
        fs::set_permissions(&short, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Vault::from_file(&short).is_err());
        let raw = dir.path().join("raw");
        fs::write(&raw, [7u8; 32]).unwrap();
        fs::set_permissions(&raw, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Vault::from_file(&raw).unwrap().available()); // 32 raw bytes also work
        let existing = dir.path().join("existing");
        generate_key_file(&existing).unwrap();
        let before = fs::read(&existing).unwrap();
        assert!(generate_key_file(&existing).is_err()); // refuses to overwrite
        assert_eq!(fs::read(&existing).unwrap(), before);
        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(Vault::none().available() == false);
    }

    #[test]
    fn audit_log_lists_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.audit("root@d1.org", "first");
        s.audit("root@d1.org", "second");
        assert_eq!(
            s.recent_audit(10)
                .unwrap()
                .iter()
                .map(|r| r.2.as_str())
                .collect::<Vec<_>>(),
            ["second", "first"]
        );
        assert_eq!(s.recent_audit(1).unwrap().len(), 1);
    }
}
