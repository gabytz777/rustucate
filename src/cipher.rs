//! Keystream cipher used to obfuscate file contents.
//!
//! The construction is deliberately small and fully specified so that the
//! output format is stable across platforms and Rust versions (unlike, say,
//! `std`'s `DefaultHasher`, which is not guaranteed stable):
//!
//! * A key and a per-file 16-byte salt are folded together with FNV-1a and a
//!   fixed number of mixing rounds to derive a 256-bit state (a lightweight
//!   key-derivation step).
//! * That state seeds an `xoshiro256**` generator, whose output is the
//!   keystream. Plaintext is XORed with the keystream byte for byte.
//!
//! This is a reversible obfuscation layer, not a vetted authenticated cipher.
//! See the crate docs for the security caveats.

/// Number of mixing rounds in the key-derivation step. Higher means a little
/// more work per guess for an attacker brute-forcing the key.
const KDF_ROUNDS: usize = 200_000;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a hash over a byte slice. Stable and simple; used only for mixing.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// SplitMix64 — a well-known seeding generator used to expand a single 64-bit
/// seed into the four words `xoshiro256**` needs.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The `xoshiro256**` pseudo-random generator (public-domain design by
/// Blackman & Vigna). It is fast, has a long period, and produces a
/// well-distributed 64-bit keystream.
pub struct Keystream {
    s: [u64; 4],
    /// Leftover keystream bytes from the most recent 64-bit word.
    buf: [u8; 8],
    buf_len: usize,
}

impl Keystream {
    /// Derive a keystream from a key and per-file salt.
    pub fn new(key: &[u8], salt: &[u8]) -> Keystream {
        let mut state = fnv1a(salt);
        state ^= fnv1a(key);

        // Key stretching: repeatedly fold the key back in so each round
        // depends on the whole key, not just the running state.
        let key_hash = fnv1a(key);
        for _ in 0..KDF_ROUNDS {
            state ^= key_hash;
            state = splitmix64(&mut state);
        }

        // Expand the derived 64-bit state into the generator's 256-bit state.
        let mut seed = state;
        let s = [
            splitmix64(&mut seed),
            splitmix64(&mut seed),
            splitmix64(&mut seed),
            splitmix64(&mut seed),
        ];

        Keystream {
            s,
            buf: [0; 8],
            buf_len: 0,
        }
    }

    /// A short value derived from the key+salt, stored in the header so a wrong
    /// key (or corrupted header) can be detected before producing garbage.
    pub fn key_check(key: &[u8], salt: &[u8]) -> u64 {
        // Fresh generator so consuming the check does not disturb the keystream
        // used for the payload.
        let mut ks = Keystream::new(key, salt);
        ks.next_u64() ^ 0xa5a5_a5a5_5a5a_5a5a
    }

    fn next_u64(&mut self) -> u64 {
        let result = self.s[1]
            .wrapping_mul(5)
            .rotate_left(7)
            .wrapping_mul(9);

        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }

    /// XOR `data` in place with the next bytes of the keystream.
    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.buf_len == 0 {
                self.buf = self.next_u64().to_le_bytes();
                self.buf_len = 8;
            }
            let k = self.buf[8 - self.buf_len];
            self.buf_len -= 1;
            *byte ^= k;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystream_is_deterministic() {
        let mut a = Keystream::new(b"hunter2", b"0123456789abcdef");
        let mut b = Keystream::new(b"hunter2", b"0123456789abcdef");
        let mut x = [0u8; 64];
        let mut y = [0u8; 64];
        a.apply(&mut x);
        b.apply(&mut y);
        assert_eq!(x, y);
        assert_ne!(x, [0u8; 64], "keystream should not be all zeros");
    }

    #[test]
    fn different_key_differs() {
        let mut a = Keystream::new(b"key-a", b"0123456789abcdef");
        let mut b = Keystream::new(b"key-b", b"0123456789abcdef");
        let mut x = [0u8; 64];
        let mut y = [0u8; 64];
        a.apply(&mut x);
        b.apply(&mut y);
        assert_ne!(x, y);
    }

    #[test]
    fn different_salt_differs() {
        let mut a = Keystream::new(b"key", b"salt-aaaaaaaaaaa");
        let mut b = Keystream::new(b"key", b"salt-bbbbbbbbbbb");
        let mut x = [0u8; 64];
        let mut y = [0u8; 64];
        a.apply(&mut x);
        b.apply(&mut y);
        assert_ne!(x, y);
    }

    #[test]
    fn apply_in_chunks_matches_one_shot() {
        let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();

        let mut one = data.clone();
        Keystream::new(b"k", b"ssssssssssssssss").apply(&mut one);

        let mut chunked = data.clone();
        let mut ks = Keystream::new(b"k", b"ssssssssssssssss");
        // Apply across arbitrary chunk boundaries (not multiples of 8).
        ks.apply(&mut chunked[0..5]);
        ks.apply(&mut chunked[5..17]);
        ks.apply(&mut chunked[17..]);

        assert_eq!(one, chunked);
    }

    #[test]
    fn key_check_depends_on_inputs() {
        assert_ne!(
            Keystream::key_check(b"a", b"0123456789abcdef"),
            Keystream::key_check(b"b", b"0123456789abcdef")
        );
        assert_ne!(
            Keystream::key_check(b"a", b"0123456789abcdef"),
            Keystream::key_check(b"a", b"fedcba9876543210")
        );
    }
}
