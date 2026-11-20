//! WebAuthn passkeys as a second factor (F51): registration and assertion checks, ES256 only (the algorithm every platform authenticator and security key offers).
//! Attestation is not requested and not checked ("none"): we need the public key to be bound to this site, not to know who made the authenticator.
//! Hand-written because the CBOR needed is tiny and a WebAuthn crate would bring a TLS stack for nothing.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const MAX_DEPTH: usize = 6;
const MAX_ITEMS: usize = 32;
/// Largest authenticator payload looked at: real ones are a few hundred bytes.
pub const MAX_INPUT: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Simple,
}

impl Cbor {
    fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

type R<T> = Result<T, &'static str>;

/// One CBOR item (definite lengths only, no tags: all WebAuthn needs). Returns it and moves `pos` past it.
pub fn decode(buf: &[u8], pos: &mut usize, depth: usize) -> R<Cbor> {
    if depth > MAX_DEPTH {
        return Err("cbor nested too deeply");
    }
    let first = *buf.get(*pos).ok_or("cbor truncated")?;
    *pos += 1;
    let (major, info) = (first >> 5, first & 0x1f);
    let arg: u64 = match info {
        0..=23 => info as u64,
        24..=27 => {
            let n = 1usize << (info - 24);
            let bytes = buf.get(*pos..*pos + n).ok_or("cbor truncated")?;
            *pos += n;
            bytes.iter().fold(0u64, |a, b| (a << 8) | *b as u64)
        }
        _ => return Err("cbor form not supported"),
    };
    let take = |pos: &mut usize, n: u64| -> R<&[u8]> {
        let n = usize::try_from(n).map_err(|_| "cbor too long")?;
        let end = pos.checked_add(n).ok_or("cbor too long")?;
        let s = buf.get(*pos..end).ok_or("cbor truncated")?;
        *pos = end;
        Ok(s)
    };
    Ok(match major {
        0 => Cbor::Int(i64::try_from(arg).map_err(|_| "cbor integer too large")?),
        1 => Cbor::Int(-1 - i64::try_from(arg).map_err(|_| "cbor integer too large")?),
        2 => Cbor::Bytes(take(pos, arg)?.to_vec()),
        3 => Cbor::Text(
            String::from_utf8(take(pos, arg)?.to_vec()).map_err(|_| "cbor text is not UTF-8")?,
        ),
        4 | 5 => {
            if arg as usize > MAX_ITEMS {
                return Err("cbor collection too large");
            }
            if major == 4 {
                Cbor::Array(
                    (0..arg)
                        .map(|_| decode(buf, pos, depth + 1))
                        .collect::<R<_>>()?,
                )
            } else {
                Cbor::Map(
                    (0..arg)
                        .map(|_| Ok((decode(buf, pos, depth + 1)?, decode(buf, pos, depth + 1)?)))
                        .collect::<R<_>>()?,
                )
            }
        }
        7 if (20..=22).contains(&info) => Cbor::Simple,
        _ => return Err("cbor type not supported"),
    })
}

struct AuthData {
    rp_hash: [u8; 32],
    flags: u8,
    count: u32,
    /// (credential id, COSE key) when the data carries a new credential.
    credential: Option<(Vec<u8>, Cbor)>,
}

fn auth_data(ad: &[u8]) -> R<AuthData> {
    if ad.len() < 37 {
        return Err("authenticator data too short");
    }
    let (rp_hash, flags, count) = (
        <[u8; 32]>::try_from(&ad[..32]).unwrap(),
        ad[32],
        u32::from_be_bytes(ad[33..37].try_into().unwrap()),
    );
    let credential = if flags & FLAG_AT != 0 {
        let rest = ad.get(37 + 16..).ok_or("authenticator data too short")?; // skip the AAGUID
        let len = u16::from_be_bytes(
            rest.get(..2)
                .ok_or("authenticator data too short")?
                .try_into()
                .unwrap(),
        ) as usize;
        let id = rest
            .get(2..2 + len)
            .ok_or("authenticator data too short")?
            .to_vec();
        if id.is_empty() || len > 1023 {
            return Err("bad credential id");
        }
        let mut pos = 0;
        let key = decode(&rest[2 + len..], &mut pos, 0)?;
        Some((id, key))
    } else {
        None
    };
    Ok(AuthData {
        rp_hash,
        flags,
        count,
        credential,
    })
}

/// The browser's `clientDataJSON`: right kind of ceremony, our challenge, our origin, not framed cross-origin.
fn check_client_data(raw: &[u8], kind: &str, challenge: &[u8], origin: &str) -> R<()> {
    let v: Value = serde_json::from_slice(raw).map_err(|_| "clientDataJSON is not JSON")?;
    if v["type"] != kind {
        return Err("wrong ceremony type");
    }
    if v["challenge"]
        .as_str()
        .and_then(|c| B64.decode(c).ok())
        .as_deref()
        != Some(challenge)
    {
        return Err("wrong challenge");
    }
    if v["origin"] != origin {
        return Err("wrong origin");
    }
    if v["crossOrigin"].as_bool() == Some(true) {
        return Err("cross-origin ceremony");
    }
    Ok(())
}

fn check_rp(ad: &AuthData, rp_id: &str) -> R<()> {
    if ad.rp_hash[..] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err("wrong relying party");
    }
    if ad.flags & FLAG_UP == 0 {
        return Err("user presence missing");
    }
    Ok(())
}

#[derive(Debug)]
pub struct NewCredential {
    pub id: Vec<u8>,
    /// SEC1 uncompressed P-256 point.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

fn cose_p256(k: &Cbor) -> R<Vec<u8>> {
    let int = |n: i64| Cbor::Int(n);
    if k.get(&int(1)) != Some(&int(2))
        || k.get(&int(3)) != Some(&int(-7))
        || k.get(&int(-1)) != Some(&int(1))
    {
        return Err("only ES256 (P-256) keys are supported");
    }
    let coord = |n: i64| match k.get(&int(n)) {
        Some(Cbor::Bytes(b)) if b.len() == 32 => Ok(b.clone()),
        _ => Err("bad public key"),
    };
    let mut sec1 = vec![4u8];
    sec1.extend(coord(-2)?);
    sec1.extend(coord(-3)?);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "public key is not on the curve")?;
    Ok(sec1)
}

/// Check what the browser returned from `navigator.credentials.create` for the challenge we issued.
pub fn verify_registration(
    rp_id: &str,
    origin: &str,
    challenge: &[u8],
    client_data: &[u8],
    attestation_object: &[u8],
) -> R<NewCredential> {
    check_client_data(client_data, "webauthn.create", challenge, origin)?;
    let mut pos = 0;
    let att = decode(attestation_object, &mut pos, 0)?;
    let Some(Cbor::Bytes(ad)) = att.get(&Cbor::Text("authData".into())) else {
        return Err("no authenticator data");
    };
    let ad = auth_data(ad)?;
    check_rp(&ad, rp_id)?;
    let (id, key) = ad.credential.ok_or("no credential in the registration")?;
    Ok(NewCredential {
        id,
        public_key: cose_p256(&key)?,
        sign_count: ad.count,
    })
}

/// Check a sign-in assertion; returns the authenticator's new signature counter.
/// A counter that does not move forward (when either side uses one) means a cloned authenticator, and is refused.
/// `require_uv`: the authenticator must have checked the user (PIN or biometric); a passkey that signs in alone needs it, a second factor does not.
pub fn verify_assertion(
    rp_id: &str,
    origin: &str,
    challenge: &[u8],
    public_key: &[u8],
    stored_count: u32,
    client_data: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    require_uv: bool,
) -> R<u32> {
    check_client_data(client_data, "webauthn.get", challenge, origin)?;
    let ad = auth_data(authenticator_data)?;
    check_rp(&ad, rp_id)?;
    if require_uv && ad.flags & FLAG_UV == 0 {
        return Err("user verification missing");
    }
    let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| "stored key unusable")?;
    let sig = Signature::from_der(signature).map_err(|_| "bad signature encoding")?;
    let mut signed = authenticator_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(client_data));
    key.verify(&signed, &sig)
        .map_err(|_| "signature does not verify")?;
    if (ad.count != 0 || stored_count != 0) && ad.count <= stored_count {
        return Err("signature counter went backwards");
    }
    Ok(ad.count)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};

    pub const RP: &str = "mail.test";
    pub const ORIGIN: &str = "https://mail.test";

    /// A software authenticator for tests: one key, makes registrations and assertions the way a browser hands them over.
    pub struct Authenticator {
        pub key: SigningKey,
        pub cred_id: Vec<u8>,
        pub count: u32,
    }

    fn cbor_bytes(b: &[u8]) -> Vec<u8> {
        assert!(b.len() < 256 * 256);
        let mut v = if b.len() < 24 {
            vec![0x40 | b.len() as u8]
        } else if b.len() < 256 {
            vec![0x58, b.len() as u8]
        } else {
            vec![0x59, (b.len() >> 8) as u8, b.len() as u8]
        };
        v.extend_from_slice(b);
        v
    }

    fn cbor_text(t: &str) -> Vec<u8> {
        let mut v = vec![0x60 | t.len() as u8];
        v.extend_from_slice(t.as_bytes());
        v
    }

    impl Authenticator {
        pub fn new(seed: u8) -> Authenticator {
            Authenticator {
                key: SigningKey::from_bytes(&[seed; 32].into()).unwrap(),
                cred_id: vec![seed; 16],
                count: 0,
            }
        }

        fn auth_data(&self, rp: &str, flags: u8, attested: bool) -> Vec<u8> {
            let mut ad = Sha256::digest(rp.as_bytes()).to_vec();
            ad.push(flags);
            ad.extend_from_slice(&self.count.to_be_bytes());
            if attested {
                ad.extend_from_slice(&[0u8; 16]);
                ad.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
                ad.extend_from_slice(&self.cred_id);
                let point = self.key.verifying_key().to_sec1_point(false);
                // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
                ad.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]);
                ad.extend(cbor_bytes(point.x().unwrap()));
                ad.push(0x22);
                ad.extend(cbor_bytes(point.y().unwrap()));
            }
            ad
        }

        pub fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
            serde_json::json!({"type": kind, "challenge": B64.encode(challenge), "origin": origin, "crossOrigin": false}).to_string().into_bytes()
        }

        /// (clientDataJSON, attestationObject)
        pub fn register(&self, rp: &str, origin: &str, challenge: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let mut att = vec![0xa3];
            att.extend(cbor_text("fmt"));
            att.extend(cbor_text("none"));
            att.extend(cbor_text("attStmt"));
            att.push(0xa0);
            att.extend(cbor_text("authData"));
            att.extend(cbor_bytes(&self.auth_data(rp, FLAG_UP | FLAG_AT, true)));
            (Self::client_data("webauthn.create", challenge, origin), att)
        }

        /// (clientDataJSON, authenticatorData, signature); the counter goes up by one each time, as a real one does.
        pub fn assert(
            &mut self,
            rp: &str,
            origin: &str,
            challenge: &[u8],
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            self.assert_flags(FLAG_UP, rp, origin, challenge)
        }

        /// Like `assert`, but the user was verified too (PIN or biometric).
        pub fn assert_uv(
            &mut self,
            rp: &str,
            origin: &str,
            challenge: &[u8],
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            self.assert_flags(FLAG_UP | FLAG_UV, rp, origin, challenge)
        }

        fn assert_flags(
            &mut self,
            flags: u8,
            rp: &str,
            origin: &str,
            challenge: &[u8],
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            self.count += 1;
            let cd = Self::client_data("webauthn.get", challenge, origin);
            let ad = self.auth_data(rp, flags, false);
            let mut signed = ad.clone();
            signed.extend_from_slice(&Sha256::digest(&cd));
            let sig: Signature = self.key.sign(&signed);
            (cd, ad, sig.to_der().as_bytes().to_vec())
        }
    }

    #[test]
    fn cbor_reads_the_shapes_webauthn_uses_and_refuses_the_rest() {
        let mut p = 0;
        let v = decode(&[0xa2, 0x01, 0x02, 0x26, 0x41, 0xff], &mut p, 0).unwrap();
        assert_eq!(
            (p, v),
            (
                6,
                Cbor::Map(vec![
                    (Cbor::Int(1), Cbor::Int(2)),
                    (Cbor::Int(-7), Cbor::Bytes(vec![0xff]))
                ])
            )
        );
        for bad in [
            &[0x5f][..],
            &[0x58][..],
            &[0xc1, 0x01][..],
            &[0x9f][..],
            &[0x19, 0x01][..],
            &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
        ] {
            assert!(decode(bad, &mut 0, 0).is_err(), "{bad:?}");
        }
        // a huge declared length must not allocate or overrun
        assert!(decode(&[0x5a, 0xff, 0xff, 0xff, 0xff, 1], &mut 0, 0).is_err());
        // nesting is bounded
        let deep = vec![0x81; 50];
        assert!(decode(&deep, &mut 0, 0).is_err());
        // so is the number of items
        let mut big = vec![0x98, 200];
        big.extend(vec![0x01; 200]);
        assert!(decode(&big, &mut 0, 0).is_err());
    }

    #[test]
    fn registration_and_assertion_round_trip_and_each_check_bites() {
        let mut a = Authenticator::new(7);
        let ch = b"0123456789abcdef0123456789abcdef";
        let (cd, att) = a.register(RP, ORIGIN, ch);
        let cred = verify_registration(RP, ORIGIN, ch, &cd, &att).unwrap();
        assert_eq!(
            (cred.id.clone(), cred.public_key.len(), cred.sign_count),
            (a.cred_id.clone(), 65, 0)
        );
        let bad_reg = |rp: &str, origin: &str, challenge: &[u8]| {
            verify_registration(rp, origin, challenge, &cd, &att).unwrap_err()
        };
        assert_eq!(bad_reg("evil.test", ORIGIN, ch), "wrong relying party");
        assert_eq!(bad_reg(RP, "https://evil.test", ch), "wrong origin");
        assert_eq!(bad_reg(RP, ORIGIN, b"another challenge"), "wrong challenge");
        assert!(
            verify_registration(
                RP,
                ORIGIN,
                ch,
                &Authenticator::client_data("webauthn.get", ch, ORIGIN),
                &att
            )
            .is_err()
        ); // wrong ceremony
        assert!(verify_registration(RP, ORIGIN, ch, &cd, &att[..att.len() - 5]).is_err());

        let sign = b"fedcba9876543210fedcba9876543210";
        let (cd, ad, sig) = a.assert(RP, ORIGIN, sign);
        assert_eq!(
            verify_assertion(RP, ORIGIN, sign, &cred.public_key, 0, &cd, &ad, &sig, false).unwrap(),
            1
        );
        assert_eq!(
            verify_assertion(RP, ORIGIN, sign, &cred.public_key, 0, &cd, &ad, &sig, true)
                .unwrap_err(),
            "user verification missing"
        ); // presence alone is not enough to sign in alone
        let check = |rp: &str,
                     origin: &str,
                     challenge: &[u8],
                     count: u32,
                     cd: &[u8],
                     ad: &[u8],
                     sig: &[u8]| {
            verify_assertion(
                rp,
                origin,
                challenge,
                &cred.public_key,
                count,
                cd,
                ad,
                sig,
                false,
            )
            .unwrap_err()
        };
        assert_eq!(
            check("evil.test", ORIGIN, sign, 0, &cd, &ad, &sig),
            "wrong relying party"
        );
        assert_eq!(
            check(RP, "https://evil.test", sign, 0, &cd, &ad, &sig),
            "wrong origin"
        );
        assert_eq!(check(RP, ORIGIN, ch, 0, &cd, &ad, &sig), "wrong challenge");
        assert_eq!(
            check(RP, ORIGIN, sign, 1, &cd, &ad, &sig),
            "signature counter went backwards"
        ); // a replay of count 1 after 1 was seen
        assert_eq!(
            check(RP, ORIGIN, sign, 5, &cd, &ad, &sig),
            "signature counter went backwards"
        );
        let mut tampered = ad.clone();
        tampered[32] |= 0x04; // flip a flag: the signature no longer covers it
        assert_eq!(
            check(RP, ORIGIN, sign, 0, &cd, &tampered, &sig),
            "signature does not verify"
        );
        let mut other_client = cd.clone();
        other_client.push(b' ');
        assert_eq!(
            check(RP, ORIGIN, sign, 0, &other_client, &ad, &sig),
            "signature does not verify"
        );
        // another authenticator's signature
        let mut b = Authenticator::new(9);
        b.count = 1;
        let (cd2, ad2, sig2) = b.assert(RP, ORIGIN, sign);
        assert_eq!(
            check(RP, ORIGIN, sign, 0, &cd2, &ad2, &sig2),
            "signature does not verify"
        );
        assert_eq!(
            check(RP, ORIGIN, sign, 0, &cd, &ad, &sig[..sig.len() - 2]),
            "bad signature encoding"
        );
        // no user presence
        let mut a3 = Authenticator::new(7);
        a3.count = 1;
        let no_up = a3.auth_data(RP, 0, false);
        let mut signed = no_up.clone();
        signed.extend_from_slice(&Sha256::digest(&cd));
        let s: Signature = a3.key.sign(&signed);
        assert_eq!(
            check(RP, ORIGIN, sign, 0, &cd, &no_up, s.to_der().as_bytes()),
            "user presence missing"
        );
        // authenticators without a counter (always 0) are fine
        let mut a4 = Authenticator::new(7);
        a4.count = 0;
        let ad0 = a4.auth_data(RP, FLAG_UP, false);
        let mut signed = ad0.clone();
        signed.extend_from_slice(&Sha256::digest(&cd));
        let s: Signature = a4.key.sign(&signed);
        assert_eq!(
            verify_assertion(
                RP,
                ORIGIN,
                sign,
                &cred.public_key,
                0,
                &cd,
                &ad0,
                s.to_der().as_bytes(),
                false
            )
            .unwrap(),
            0
        );
    }
}
