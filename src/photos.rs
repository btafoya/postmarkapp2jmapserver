//! Account photos for the Exchange address lists (GetUserPhoto, NSPI thumbnails, ActiveSync GAL pictures). One JPEG or PNG per account, set on `/ui/me`.
//! ponytail: the image is checked (signature, size, dimensions read from its header) but never decoded or re-encoded here; it is served with a fixed
//! content type and `nosniff`, and the clients decode it. Add a decoder if a hostile-image check ever matters.

use crate::store::{Result, Store, now};
use rusqlite::{OptionalExtension, params};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_SIDE: u32 = 648;

/// The media type of a JPEG or PNG within the size and dimension limits; Err carries a message fit to show.
pub fn validate(b: &[u8]) -> std::result::Result<&'static str, String> {
    if b.len() > MAX_BYTES {
        return Err(format!(
            "The photo must be at most {} KiB.",
            MAX_BYTES / 1024
        ));
    }
    let (mime, w, h) =
        if b.starts_with(b"\x89PNG\r\n\x1a\n") && b.len() >= 24 && &b[12..16] == b"IHDR" {
            (
                "image/png",
                u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
                u32::from_be_bytes([b[20], b[21], b[22], b[23]]),
            )
        } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
            let (w, h) = jpeg_size(b).ok_or("That is not a readable JPEG.")?;
            ("image/jpeg", w, h)
        } else {
            return Err("The photo must be a JPEG or a PNG.".into());
        };
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
        return Err(format!(
            "The photo must be at most {MAX_SIDE} x {MAX_SIDE} pixels."
        ));
    }
    Ok(mime)
}

/// (width, height) from the first start-of-frame marker.
fn jpeg_size(b: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2;
    while i + 4 <= b.len() {
        if b[i] != 0xFF {
            return None;
        }
        let marker = b[i + 1];
        if marker == 0xFF {
            i += 1; // fill byte
            continue;
        }
        if (0xD0..=0xD9).contains(&marker) || marker == 0x01 {
            i += 2; // markers without a length
            continue;
        }
        let len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        if (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            let s = b.get(i + 5..i + 9)?;
            return Some((
                u32::from(u16::from_be_bytes([s[2], s[3]])),
                u32::from(u16::from_be_bytes([s[0], s[1]])),
            ));
        }
        if len < 2 {
            return None;
        }
        i += 2 + len;
    }
    None
}

impl Store {
    pub fn set_photo(&self, acct: u32, bytes: &[u8]) -> std::result::Result<(), String> {
        let mime = validate(bytes)?;
        self.read(|c| {
            Ok(c.execute(
                "INSERT INTO account_photos VALUES (?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET mime=excluded.mime, bytes=excluded.bytes, updated=excluded.updated",
                params![acct, mime, bytes, now()],
            )?)
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// (media type, bytes).
    pub fn photo(&self, acct: u32) -> Result<Option<(String, Vec<u8>)>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT mime, bytes FROM account_photos WHERE account_id=?",
                [acct],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })
    }

    pub fn clear_photo(&self, acct: u32) -> Result<()> {
        self.read(|c| {
            Ok(
                c.execute("DELETE FROM account_photos WHERE account_id=?", [acct])
                    .map(|_| ())?,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut b = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        b.extend(w.to_be_bytes());
        b.extend(h.to_be_bytes());
        b.extend([8, 2, 0, 0, 0]);
        b
    }

    fn jpeg(w: u16, h: u16) -> Vec<u8> {
        // SOI, an APP0 segment to skip, then SOF0 carrying the size
        let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x4A, 0x46];
        b.extend([0xFF, 0xC0, 0x00, 0x11, 8]);
        b.extend(h.to_be_bytes());
        b.extend(w.to_be_bytes());
        b.extend([3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        b
    }

    #[test]
    fn only_small_jpeg_and_png_within_the_limits_are_accepted() {
        assert_eq!(validate(&png(648, 648)), Ok("image/png"));
        assert_eq!(validate(&jpeg(648, 100)), Ok("image/jpeg"));
        assert!(
            validate(&png(649, 10)).is_err()
                && validate(&png(10, 649)).is_err()
                && validate(&png(0, 10)).is_err()
        );
        assert!(validate(&jpeg(700, 10)).is_err());
        assert!(
            validate(b"GIF89a....").is_err()
                && validate(b"<svg onload=alert(1)>").is_err()
                && validate(b"").is_err()
        );
        let mut big = png(10, 10);
        big.resize(MAX_BYTES + 1, 0);
        assert!(validate(&big).is_err());
        // a truncated or looping JPEG header is refused, never a hang or a panic
        assert!(validate(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00]).is_err());
        assert!(validate(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x00]).is_err());
    }

    #[test]
    fn a_photo_is_stored_replaced_and_cleared_per_account() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.create_domain("d.org").unwrap();
        let (a, b) = (
            s.create_account("uma@d.org").unwrap(),
            s.create_account("max@d.org").unwrap(),
        );
        assert!(s.photo(a).unwrap().is_none());
        s.set_photo(a, &png(10, 10)).unwrap();
        s.set_photo(a, &jpeg(20, 20)).unwrap();
        assert_eq!(s.photo(a).unwrap().unwrap().0, "image/jpeg");
        assert!(s.photo(b).unwrap().is_none());
        assert!(s.set_photo(a, b"nope").is_err());
        s.clear_photo(a).unwrap();
        assert!(s.photo(a).unwrap().is_none());
    }
}
