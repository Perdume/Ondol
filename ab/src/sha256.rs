//! SHA-256 (FIPS 180-4).

/// The first 32 bits of the fractional parts of the cube roots of the first 64 primes.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, //
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, //
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, //
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, //
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, //
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, //
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, //
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Of the square roots of the first 8 primes.
const START: [u32; 8] =
    [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

fn block(h: &mut [u32; 8], b: &[u8]) {
    let mut w = [0u32; 64];
    for (w, c) in w.iter_mut().zip(b.chunks_exact(4)) {
        *w = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ w[i - 15] >> 3;
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ w[i - 2] >> 10;
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut i] = *h;
    for (k, w) in K.iter().zip(w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = i.wrapping_add(s1).wrapping_add(e & f ^ !e & g).wrapping_add(*k).wrapping_add(w);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add(a & b ^ a & c ^ b & c);
        (i, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
    }
    for (h, v) in h.iter_mut().zip([a, b, c, d, e, f, g, i]) {
        *h = h.wrapping_add(v);
    }
}

/// The same with the instructions that many processors have for it.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn blocks_by_hand(h: &mut [u32; 8], data: &[u8]) {
    use std::arch::x86_64::*;
    let round = |s0: &mut __m128i, s1: &mut __m128i, w: __m128i, i: usize| {
        let k = _mm_set_epi32(K[i + 3] as i32, K[i + 2] as i32, K[i + 1] as i32, K[i] as i32);
        let m = _mm_add_epi32(w, k);
        *s1 = _mm_sha256rnds2_epu32(*s1, *s0, m);
        *s0 = _mm_sha256rnds2_epu32(*s0, *s1, _mm_shuffle_epi32(m, 0x0e));
    };
    // The instructions want the words in the order ABEF and CDGH.
    let [a, b, c, d, e, f, g, i] = h.map(|x| x as i32);
    let (mut s0, mut s1) = (_mm_set_epi32(a, b, e, f), _mm_set_epi32(c, d, g, i));
    for block in data.chunks_exact(64) {
        let (old0, old1) = (s0, s1);
        let mut w = [_mm_setzero_si128(); 4];
        for (w, b) in w.iter_mut().zip(block.chunks_exact(16)) {
            let b: [i32; 4] = core::array::from_fn(|i| i32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]));
            *w = _mm_set_epi32(b[3], b[2], b[1], b[0]);
        }
        for i in 0..4 {
            round(&mut s0, &mut s1, w[i], 4 * i);
        }
        for i in 4..16 {
            let t = _mm_add_epi32(_mm_sha256msg1_epu32(w[0], w[1]), _mm_alignr_epi8(w[3], w[2], 4));
            let next = _mm_sha256msg2_epu32(t, w[3]);
            w = [w[1], w[2], w[3], next];
            round(&mut s0, &mut s1, next, 4 * i);
        }
        (s0, s1) = (_mm_add_epi32(s0, old0), _mm_add_epi32(s1, old1));
    }
    let words = |s: __m128i| [_mm_extract_epi32(s, 3), _mm_extract_epi32(s, 2), _mm_extract_epi32(s, 1), _mm_extract_epi32(s, 0)];
    let ([a, b, e, f], [c, d, g, i]) = (words(s0), words(s1));
    *h = [a, b, c, d, e, f, g, i].map(|x| x as u32);
}

/// Hashes whole blocks of 64 bytes.
fn blocks(h: &mut [u32; 8], data: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("sha") && is_x86_feature_detected!("sse4.1") && is_x86_feature_detected!("ssse3") {
        // SAFETY: the processor has them.
        return unsafe { blocks_by_hand(h, data) };
    }
    data.chunks_exact(64).for_each(|b| block(h, b));
}

pub struct Sha256 {
    h: [u32; 8],
    /// What does not fill a block yet.
    rest: Vec<u8>,
    bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Sha256 {
        Sha256 { h: START, rest: Vec::with_capacity(128), bytes: 0 }
    }
}

impl Sha256 {
    pub fn update(&mut self, mut data: &[u8]) {
        self.bytes += data.len() as u64;
        if !self.rest.is_empty() {
            let (more, after) = data.split_at(data.len().min(64 - self.rest.len()));
            self.rest.extend(more);
            data = after;
            if self.rest.len() < 64 {
                return;
            }
            blocks(&mut self.h, &self.rest);
            self.rest.clear();
        }
        let (whole, rest) = data.split_at(data.len() / 64 * 64);
        blocks(&mut self.h, whole);
        self.rest.extend(rest);
    }

    pub fn finish(mut self) -> [u8; 32] {
        self.rest.push(0x80);
        self.rest.resize((self.rest.len() + 8).next_multiple_of(64) - 8, 0);
        self.rest.extend((self.bytes * 8).to_be_bytes());
        blocks(&mut self.h, &self.rest);
        let mut out = [0; 32];
        for (o, h) in out.chunks_exact_mut(4).zip(self.h) {
            o.copy_from_slice(&h.to_be_bytes());
        }
        out
    }
}

/// The hash of `data` in hexadecimal digits.
pub fn hex(data: &[u8]) -> String {
    let mut h = Sha256::default();
    h.update(data);
    h.finish().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::{START, Sha256, block, blocks, hex};

    #[test]
    fn known() {
        assert_eq!(hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let two = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(hex(two), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        assert_eq!(hex(&[b'a'; 1_000_000]), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
    }

    #[test]
    fn in_pieces() {
        let data = noise(5000);
        for step in [1, 3, 63, 64, 65, 127, 128, 1000] {
            let mut h = Sha256::default();
            data.chunks(step).for_each(|c| h.update(c));
            assert_eq!(h.finish().map(|b| format!("{b:02x}")).concat(), hex(&data), "{step}");
        }
    }

    /// On a processor with the instructions, both ways lead to the same.
    #[test]
    fn both_ways() {
        let data = noise(64 * 100);
        let (mut a, mut b) = (START, START);
        blocks(&mut a, &data);
        data.chunks_exact(64).for_each(|c| block(&mut b, c));
        assert_eq!(a, b);
    }
}
