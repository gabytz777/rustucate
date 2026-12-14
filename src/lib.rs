//! # rustucate
//!
//! A small, dependency-free file obfuscator. It transforms a file's bytes with
//! a keystream derived from a key, and reverses the transform exactly given the
//! same key.
//!
//! ```
//! let key = b"correct horse battery staple";
//! let secret = b"the eagle lands at noon";
//!
//! let hidden = rustucate::obfuscate(secret, key);
//! assert_ne!(hidden, secret);
//!
//! let revealed = rustucate::deobfuscate(&hidden, key).unwrap();
//! assert_eq!(revealed, secret);
//! ```
//!
//! ## Security caveats
//!
//! This is an *obfuscation* tool. It applies a keystream cipher
//! (`xoshiro256**` seeded from a lightly stretched key) and a key check that
//! detects a wrong key or a damaged header. It is **not** an authenticated
//! encryption scheme: it does not detect tampering of the payload, the key
//! stretching is light, and the generator is not a cryptographic CSPRNG. For
//! protecting genuinely sensitive data, use a vetted tool such as `age` or GPG.

mod cipher;
mod format;

pub use format::Error;

use cipher::Keystream;
use format::Parsed;

/// Obfuscate `plaintext` with `key`, returning a self-describing container
/// (magic + version + random salt + key check + transformed payload).
///
/// Each call uses a fresh random salt, so obfuscating the same input twice
/// yields different output.
pub fn obfuscate(plaintext: &[u8], key: &[u8]) -> Vec<u8> {
    let salt = format::random_salt();
    let key_check = Keystream::key_check(key, &salt);

    let mut out = Vec::with_capacity(format::HEADER_LEN + plaintext.len());
    format::write_header(&mut out, &salt, key_check);

    let payload_start = out.len();
    out.extend_from_slice(plaintext);
    Keystream::new(key, &salt).apply(&mut out[payload_start..]);

    out
}

/// Reverse [`obfuscate`], recovering the original bytes.
///
/// Returns an [`Error`] if the input is not a rustucate container, uses an
/// unknown version, or the key check fails (wrong key or corrupted file).
pub fn deobfuscate(obfuscated: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    let Parsed {
        salt,
        key_check,
        payload,
    } = format::parse(obfuscated)?;

    if Keystream::key_check(key, &salt) != key_check {
        return Err(Error::WrongKeyOrCorrupt);
    }

    let mut plaintext = payload.to_vec();
    Keystream::new(key, &salt).apply(&mut plaintext);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = b"s3cr3t";
        let data = b"attack at dawn";
        let obf = obfuscate(data, key);
        assert_eq!(deobfuscate(&obf, key).unwrap(), data);
    }

    #[test]
    fn empty_input_roundtrips() {
        let key = b"k";
        let obf = obfuscate(b"", key);
        assert_eq!(deobfuscate(&obf, key).unwrap(), b"");
    }

    #[test]
    fn output_differs_from_input() {
        let data = b"plain and visible text";
        let obf = obfuscate(data, b"key");
        // The payload portion must not equal the plaintext.
        assert_ne!(&obf[format::HEADER_LEN..], &data[..]);
    }

    #[test]
    fn same_input_twice_differs() {
        let data = b"repeatable";
        let a = obfuscate(data, b"key");
        let b = obfuscate(data, b"key");
        assert_ne!(a, b, "random salt should make outputs differ");
        // ...but both decode to the same thing.
        assert_eq!(deobfuscate(&a, b"key").unwrap(), data);
        assert_eq!(deobfuscate(&b, b"key").unwrap(), data);
    }

    #[test]
    fn wrong_key_is_detected() {
        let obf = obfuscate(b"data", b"right-key");
        assert_eq!(
            deobfuscate(&obf, b"wrong-key").unwrap_err(),
            Error::WrongKeyOrCorrupt
        );
    }

    #[test]
    fn corrupted_payload_decodes_wrong_but_header_ok() {
        // The key check covers the key, not the payload, so a flipped payload
        // byte still passes the check (documented limitation) but yields a
        // different result than the original.
        let mut obf = obfuscate(b"hello world", b"key");
        let last = obf.len() - 1;
        obf[last] ^= 0xff;
        let decoded = deobfuscate(&obf, b"key").unwrap();
        assert_ne!(decoded, b"hello world");
    }

    #[test]
    fn large_input_roundtrips() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i * 31 + 7) as u8).collect();
        let key = b"big-file-key";
        let obf = obfuscate(&data, key);
        assert_eq!(deobfuscate(&obf, key).unwrap(), data);
    }
}
