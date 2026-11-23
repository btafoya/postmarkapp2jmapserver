//! EWS ids (DESIGN-exchange.md section 4): base64url of `<owner hex>:<kind>:<jmap id>`. The owner is the account the object lives in, so a request for
//! somebody else's id goes through `sharing::call` and is checked on every use; the id itself grants nothing.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};

/// What an id names. Folders: `m` mail folder (notes included), `c` calendar, `a` address book, `t` tasks, `r` the two synthetic roots.
/// Items: `e` email (a note is an email), `v` event or task (a calendar object), `k` contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Mailbox,
    Calendar,
    Book,
    Tasks,
    Root,
    Email,
    Event,
    Contact,
    /// A file attachment: `<email key>p<part id>`.
    Attach,
    /// A directory or contact persona: the hex of its address.
    Persona,
}

impl Kind {
    fn letter(self) -> char {
        match self {
            Kind::Mailbox => 'm',
            Kind::Calendar => 'c',
            Kind::Book => 'a',
            Kind::Tasks => 't',
            Kind::Root => 'r',
            Kind::Email => 'e',
            Kind::Event => 'v',
            Kind::Contact => 'k',
            Kind::Attach => 'x',
            Kind::Persona => 'p',
        }
    }

    fn from_letter(c: char) -> Option<Self> {
        Some(match c {
            'm' => Kind::Mailbox,
            'c' => Kind::Calendar,
            'a' => Kind::Book,
            't' => Kind::Tasks,
            'r' => Kind::Root,
            'e' => Kind::Email,
            'v' => Kind::Event,
            'k' => Kind::Contact,
            'x' => Kind::Attach,
            'p' => Kind::Persona,
            _ => return None,
        })
    }

    pub fn is_folder(self) -> bool {
        matches!(
            self,
            Kind::Mailbox | Kind::Calendar | Kind::Book | Kind::Tasks | Kind::Root
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Id {
    pub owner: u32,
    pub kind: Kind,
    /// The JMAP id (`m3`, `e1a`, ...); for a Tasks folder `t` plus its calendar's digits, for a root `root` or `msgroot`.
    pub key: String,
}

pub fn encode(owner: u32, kind: Kind, key: &str) -> String {
    B64.encode(format!("{owner:x}:{}:{key}", kind.letter()))
}

/// Only the exact form `encode` writes: anything else (padding, whitespace, a different case) is not an id of ours.
pub fn decode(s: &str) -> Option<Id> {
    if s.len() > 200 {
        return None;
    }
    let raw = String::from_utf8(B64.decode(s).ok()?).ok()?;
    let mut it = raw.splitn(3, ':');
    let owner = u32::from_str_radix(it.next()?, 16).ok()?;
    let mut k = it.next()?.chars();
    let kind = Kind::from_letter(k.next()?)?;
    if k.next().is_some() {
        return None;
    }
    let key = it.next()?.to_string();
    let ok = !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric());
    (ok && encode(owner, kind, &key) == s).then_some(Id { owner, kind, key })
}

/// Change keys only need to change when the object does; a short digest of what the client could have seen.
pub fn change_key(seed: &str) -> String {
    let h = crate::store::hash(&[seed]);
    base64::engine::general_purpose::STANDARD.encode(&h[..9])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_reject_anything_else() {
        for (o, k, key) in [
            (1, Kind::Email, "e1a"),
            (4095, Kind::Mailbox, "m3"),
            (2, Kind::Tasks, "t1"),
            (7, Kind::Root, "msgroot"),
        ] {
            let id = encode(o, k, key);
            assert_eq!(
                decode(&id),
                Some(Id {
                    owner: o,
                    kind: k,
                    key: key.into()
                })
            );
        }
        let good = encode(1, Kind::Email, "e1");
        assert!(decode(&format!("{good}=")).is_none(), "padding");
        assert!(decode(&B64.encode("1:z:e1")).is_none(), "unknown kind");
        assert!(decode(&B64.encode("1:e:")).is_none(), "empty key");
        assert!(decode(&B64.encode("zz:e:e1")).is_none(), "owner not hex");
        assert!(
            decode(&B64.encode("1:e:e1:x")).is_none(),
            "key with a separator"
        );
        assert!(
            decode(&B64.encode("01:e:e1")).is_none(),
            "not the canonical form"
        );
        assert!(decode("%%%").is_none() && decode("").is_none());
        assert!(decode(&"A".repeat(400)).is_none());
        assert_eq!(change_key("a"), change_key("a"));
        assert_ne!(change_key("a"), change_key("b"));
    }
}
