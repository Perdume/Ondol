//! Random numbers: ChaCha20 keyed from the CPU's generator, the clocks and earlier output.

use super::cpu::{rdrand, rdtsc};
use crate::sync::KCell;

struct Pool {
    key: [u32; 8],
    block: [u8; 64],
    left: usize,
    counter: u64,
}

static POOL: KCell<Pool> = KCell::new(Pool { key: [0; 8], block: [0; 64], left: 0, counter: 0 });

fn chacha(key: &[u32; 8], counter: u64, nonce: u64) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    s[4..12].copy_from_slice(key);
    s[12..].copy_from_slice(&[counter as u32, (counter >> 32) as u32, nonce as u32, (nonce >> 32) as u32]);
    let start = s;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    };
    for _ in 0..10 {
        quarter(0, 4, 8, 12);
        quarter(1, 5, 9, 13);
        quarter(2, 6, 10, 14);
        quarter(3, 7, 11, 15);
        quarter(0, 5, 10, 15);
        quarter(1, 6, 11, 12);
        quarter(2, 7, 8, 13);
        quarter(3, 4, 9, 14);
    }
    let mut out = [0; 64];
    for (i, w) in s.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.wrapping_add(start[i]).to_le_bytes());
    }
    out
}

impl Pool {
    fn refill(&mut self) {
        self.counter += 1;
        let nonce = rdtsc() ^ rdrand().unwrap_or(0);
        let out = chacha(&self.key, self.counter, nonce);
        // The first half becomes the next key, so old output cannot be recomputed.
        for (k, b) in self.key.iter_mut().zip(out.chunks(4)) {
            *k = u32::from_le_bytes(b.try_into().unwrap());
        }
        self.block = out;
        self.left = 32;
    }
}

pub fn init() {
    POOL.with(|p| {
        for k in &mut p.key {
            *k ^= rdrand().unwrap_or(0) as u32 ^ rdtsc() as u32 ^ super::realtime_ns() as u32;
            p.counter += 1;
        }
        p.refill();
    });
}

pub fn fill_random(out: &mut [u8]) {
    POOL.with(|p| {
        for b in out {
            if p.left == 0 {
                p.refill();
            }
            p.left -= 1;
            *b = core::mem::take(&mut p.block[32 + p.left]);
        }
    });
}

pub fn rand_u64() -> u64 {
    let mut b = [0; 8];
    fill_random(&mut b);
    u64::from_le_bytes(b)
}
