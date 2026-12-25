//! SipHash-2-4 (Aumasson and Bernstein): numbers that nobody can foretell without the key.

use crate::arch::rand_u64;
use crate::sync::Once;

type Key = (u64, u64);

fn siphash(key: Key, words: &[u64]) -> u64 {
    let mut v = [
        key.0 ^ 0x736f_6d65_7073_6575,
        key.1 ^ 0x646f_7261_6e64_6f6d,
        key.0 ^ 0x6c79_6765_6e65_7261,
        key.1 ^ 0x7465_6462_7974_6573,
    ];
    let round = |v: &mut [u64; 4]| {
        v[0] = v[0].wrapping_add(v[1]);
        v[2] = v[2].wrapping_add(v[3]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[1]);
        v[0] = v[0].wrapping_add(v[3]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].rotate_left(32);
    };
    // The last word tells the length in bytes, which is a multiple of 8 here.
    let last = (words.len() as u64 * 8) << 56;
    for m in words.iter().copied().chain([last]) {
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

static KEY: Once<Key> = Once::new();

pub fn init() {
    if KEY.get().is_none() {
        KEY.set((rand_u64(), rand_u64()));
    }
}

/// A hash of `words` with a key that lasts as long as the machine runs.
pub fn secret(words: &[u64]) -> u64 {
    siphash(*KEY, words)
}

#[cfg(feature = "selftest")]
pub fn selftest() {
    // Bytes 00, 01, 02 and so on, 0, 8 and 16 of them, as in the reference implementation's list.
    let key = (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
    assert_eq!(siphash(key, &[]), 0x726f_db47_dd0e_0e31);
    assert_eq!(siphash(key, &[0x0706_0504_0302_0100]), 0x93f5_f579_9a93_2462);
    assert_eq!(siphash(key, &[0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908]), 0x3f2a_cc7f_57c2_9bdb);
}
