//! On-disk container format for obfuscated files.
//!
//! Layout:
//! ```text
//! offset  size  field
//! 0       8     magic      "RUSTUCAT"
//! 8       1     version    = 1
//! 9       16    salt       random per file
//! 25      8     key_check  u64 little-endian (detects wrong key / corruption)
//! 33      ..    payload    keystream-XORed file contents
//! ```

use std::fmt;

pub const MAGIC: &[u8; 8] = b"RUSTUCAT";
pub const VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
/// Size of everything before the payload.
pub const HEADER_LEN: usize = 8 + 1 + SALT_LEN + 8;

/// Errors that can occur while decoding an obfuscated file.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Input is shorter than a valid header.
    TooShort,
    /// Magic bytes did not match; this is not a rustucate file.
    BadMagic,
    /// File uses a format version this build does not understand.
    UnsupportedVersion(u8),
    /// Header integrity / key check failed: wrong key or corrupted file.
    WrongKeyOrCorrupt,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooShort => write!(f, "input is too short to be a rustucate file"),
            Error::BadMagic => write!(f, "not a rustucate file (bad magic header)"),
            Error::UnsupportedVersion(v) => {
                write!(f, "unsupported format version {v} (this build understands version {VERSION})")
            }
            Error::WrongKeyOrCorrupt => {
                write!(f, "wrong key or corrupted file (key check failed)")
            }
        }
    }
}

impl std::error::Error for Error {}

/// The parsed header plus a view of the remaining payload.
#[derive(Debug)]
pub struct Parsed<'a> {
    pub salt: [u8; SALT_LEN],
    pub key_check: u64,
    pub payload: &'a [u8],
}

/// Serialize a header into a fresh buffer. The payload is appended by the caller.
pub fn write_header(buf: &mut Vec<u8>, salt: &[u8; SALT_LEN], key_check: u64) {
    buf.extend_from_slice(MAGIC);
    buf.push(VERSION);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(&key_check.to_le_bytes());
}

/// Parse and validate the header, returning it with the payload slice.
pub fn parse(input: &[u8]) -> Result<Parsed<'_>, Error> {
    if input.len() < HEADER_LEN {
        return Err(Error::TooShort);
    }
    if &input[0..8] != MAGIC {
        return Err(Error::BadMagic);
    }
    let version = input[8];
    if version != VERSION {
        return Err(Error::UnsupportedVersion(version));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&input[9..9 + SALT_LEN]);

    let mut kc = [0u8; 8];
    kc.copy_from_slice(&input[9 + SALT_LEN..HEADER_LEN]);
    let key_check = u64::from_le_bytes(kc);

    Ok(Parsed {
        salt,
        key_check,
        payload: &input[HEADER_LEN..],
    })
}

/// Produce a random 16-byte salt.
///
/// Prefers the operating system CSPRNG (`/dev/urandom`). If that is
/// unavailable, falls back to mixing several entropy sources — enough to keep
/// salts unique, which is all the format requires of them.
pub fn random_salt() -> [u8; SALT_LEN] {
    if let Some(salt) = os_random() {
        return salt;
    }
    fallback_random()
}

fn os_random() -> Option<[u8; SALT_LEN]> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").ok()?;
    let mut salt = [0u8; SALT_LEN];
    f.read_exact(&mut salt).ok()?;
    Some(salt)
}

fn fallback_random() -> [u8; SALT_LEN] {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let stack_addr = &nanos as *const u64 as u64;
    let pid = std::process::id() as u64;

    // SplitMix64-style scramble of the combined entropy.
    let mut state = nanos ^ count.rotate_left(17) ^ stack_addr ^ pid.rotate_left(33);
    let mut out = [0u8; SALT_LEN];
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_header() {
        let salt = [7u8; SALT_LEN];
        let mut buf = Vec::new();
        write_header(&mut buf, &salt, 0xdead_beef_1234_5678);
        buf.extend_from_slice(b"payload");

        let parsed = parse(&buf).unwrap();
        assert_eq!(parsed.salt, salt);
        assert_eq!(parsed.key_check, 0xdead_beef_1234_5678);
        assert_eq!(parsed.payload, b"payload");
    }

    #[test]
    fn rejects_short() {
        assert_eq!(parse(b"short").unwrap_err(), Error::TooShort);
    }

    #[test]
    fn rejects_bad_magic() {
        let input = [0u8; HEADER_LEN + 1];
        assert_eq!(parse(&input).unwrap_err(), Error::BadMagic);
    }

    #[test]
    fn rejects_version() {
        let mut buf = Vec::new();
        write_header(&mut buf, &[0u8; SALT_LEN], 0);
        buf[8] = 99; // tamper version
        assert_eq!(parse(&buf).unwrap_err(), Error::UnsupportedVersion(99));
    }

    #[test]
    fn salts_differ() {
        assert_ne!(random_salt(), random_salt());
    }

    #[test]
    fn fallback_salts_differ() {
        assert_ne!(fallback_random(), fallback_random());
    }
}
