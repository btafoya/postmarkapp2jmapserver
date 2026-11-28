//! TLS for the MX listener: the certificate and key are files (by default the ones ServanaGo exports) that this app
//! only reads. A renewed pair is picked up within a minute; a half-written or mismatched one is ignored and the old
//! certificate keeps serving (DESIGN-mail-dns.md section 11).

use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

const CHECK_EVERY: Duration = Duration::from_secs(60);

/// Build a server config from the files; refuses a certificate that does not cover `host` or a key that does not belong to it.
pub fn load(cert: &Path, key: &Path, host: &str) -> Result<Arc<ServerConfig>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    let leaf = chain
        .first()
        .ok_or_else(|| format!("{} holds no certificate", cert.display()))?;
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("{host:?} is not a host name"))?;
    webpki::EndEntityCert::try_from(leaf)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .verify_is_valid_for_subject_name(&name)
        .map_err(|_| format!("the certificate does not cover {host}"))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("certificate and key do not fit together: {e}"))?;
    Ok(Arc::new(cfg))
}

fn stamp(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// The current server config, swapped when the files change.
#[derive(Clone)]
pub struct Tls {
    cur: watch::Receiver<Arc<ServerConfig>>,
}

impl Tls {
    /// Load now (a bad pair stops the start) and keep watching the files.
    pub fn start(cert: PathBuf, key: PathBuf, host: String) -> Result<Tls, String> {
        Self::start_every(cert, key, host, CHECK_EVERY)
    }

    pub(crate) fn start_every(
        cert: PathBuf,
        key: PathBuf,
        host: String,
        every: Duration,
    ) -> Result<Tls, String> {
        let (tx, rx) = watch::channel(load(&cert, &key, &host)?);
        let mut seen = (stamp(&cert), stamp(&key));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let now = (stamp(&cert), stamp(&key));
                if now == seen {
                    continue;
                }
                // A renewal writes two files: a pair that does not fit yet is retried at the next look.
                match load(&cert, &key, &host) {
                    Ok(c) => {
                        seen = now;
                        tracing::info!("mx: certificate reloaded");
                        if tx.send(c).is_err() {
                            return;
                        }
                    }
                    Err(e) => tracing::warn!("mx: keeping the old certificate: {e}"),
                }
            }
        });
        Ok(Tls { cur: rx })
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.cur.borrow().clone())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A self-signed certificate for `names` written as `<dir>/c.pem` and `<dir>/k.pem`; returns the DER of the certificate.
    pub(crate) fn make(dir: &Path, names: &[&str]) -> CertificateDer<'static> {
        let ck = rcgen::generate_simple_self_signed(
            names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        std::fs::write(dir.join("c.pem"), ck.cert.pem()).unwrap();
        std::fs::write(dir.join("k.pem"), ck.signing_key.serialize_pem()).unwrap();
        ck.cert.der().clone()
    }

    #[test]
    fn accepts_a_matching_pair_and_refuses_a_wrong_name_a_foreign_key_and_garbage() {
        let d = tempfile::tempdir().unwrap();
        make(d.path(), &["mx.example.net"]);
        let (c, k) = (d.path().join("c.pem"), d.path().join("k.pem"));
        assert!(load(&c, &k, "mx.example.net").is_ok());
        assert!(
            load(&c, &k, "other.example.net")
                .unwrap_err()
                .contains("does not cover")
        );
        // a key from another certificate
        let o = tempfile::tempdir().unwrap();
        make(o.path(), &["mx.example.net"]);
        assert!(
            load(&c, &o.path().join("k.pem"), "mx.example.net")
                .unwrap_err()
                .contains("fit together")
        );
        std::fs::write(&c, "not a certificate").unwrap();
        assert!(load(&c, &k, "mx.example.net").is_err());
        assert!(load(&d.path().join("missing.pem"), &k, "mx.example.net").is_err());
    }

    #[tokio::test]
    async fn a_renewed_pair_is_picked_up_and_a_bad_one_keeps_the_old_certificate() {
        let d = tempfile::tempdir().unwrap();
        make(d.path(), &["mx.example.net"]);
        let (c, k) = (d.path().join("c.pem"), d.path().join("k.pem"));
        let tls = Tls::start_every(
            c.clone(),
            k.clone(),
            "mx.example.net".into(),
            Duration::from_millis(20),
        )
        .unwrap();
        let first = Arc::as_ptr(&tls.cur.borrow()) as usize;
        // half-written renewal: the cert is replaced, the key still belongs to the old one
        let other = tempfile::tempdir().unwrap();
        make(other.path(), &["mx.example.net"]);
        std::fs::copy(other.path().join("c.pem"), &c).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            Arc::as_ptr(&tls.cur.borrow()) as usize,
            first,
            "old config kept"
        );
        // the key arrives: now it swaps
        std::fs::copy(other.path().join("k.pem"), &k).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_ne!(
            Arc::as_ptr(&tls.cur.borrow()) as usize,
            first,
            "new config served"
        );
    }
}
