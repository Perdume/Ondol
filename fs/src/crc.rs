//! Checksums, eight bytes at a time.
//!
//! Two different polynomials, because a CRC over something that ends in its own CRC is a
//! constant. Inode and directory blocks carry a CRC-32C inside. Were the log to check its
//! copies of them with CRC-32C as well, every intact version of the block would match, the one
//! left over from an earlier round of the log included.

type Tables = [[u32; 256]; 8];

/// Castagnoli, for everything that carries its own checksum.
static CRC32C: Tables = tables(0x82F6_3B78);
/// IEEE 802.3, for the copies in the log.
static CRC32: Tables = tables(0xEDB8_8320);

const fn tables(poly: u32) -> Tables {
    let mut t = [[0; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 == 1 { c >> 1 ^ poly } else { c >> 1 };
            bit += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut n = 1;
    while n < 8 {
        let mut i = 0;
        while i < 256 {
            let c = t[n - 1][i];
            t[n][i] = c >> 8 ^ t[0][(c & 0xFF) as usize];
            i += 1;
        }
        n += 1;
    }
    t
}

fn update(t: &Tables, mut c: u32, data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        let v = u64::from_le_bytes(*w) ^ c as u64;
        c = 0;
        let mut k = 0;
        while k < 8 {
            c ^= t[7 - k][(v >> (8 * k)) as usize & 0xFF];
            k += 1;
        }
    }
    for &b in rest {
        c = c >> 8 ^ t[0][(c as u8 ^ b) as usize];
    }
    c
}

/// The checksum of some bytes.
pub(crate) fn crc(data: &[u8]) -> u32 {
    !update(&CRC32C, !0, data)
}

/// The checksum of a block copy in the log.
pub(crate) fn copy_sum(data: &[u8]) -> u32 {
    !update(&CRC32, !0, data)
}

/// `copy_sum` of something that comes in pieces.
pub(crate) struct Sum(u32);

impl Sum {
    pub fn new() -> Sum {
        Sum(!0)
    }
    pub fn add(&mut self, data: &[u8]) {
        self.0 = update(&CRC32, self.0, data);
    }
    pub fn end(self) -> u32 {
        !self.0
    }
}

/// The checksum of a number followed by some bytes, so a block copied to the wrong owner fails.
pub(crate) fn crc_for(owner: u32, data: &[u8]) -> u32 {
    !update(&CRC32C, update(&CRC32C, !0, &owner.to_le_bytes()), data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(crc(b"123456789"), 0xE306_9283);
        assert_eq!(crc(&[0; 32]), 0x8A91_36AA);
        assert_eq!(crc(b""), 0);
        assert_eq!(crc_for(0x3433_3231, b"56789"), 0xE306_9283);
        assert_eq!(copy_sum(b"123456789"), 0xCBF4_3926);
        let mut pieces = Sum::new();
        [&b"1234"[..], b"", b"56789"].iter().for_each(|p| pieces.add(p));
        assert_eq!(pieces.end(), 0xCBF4_3926);
    }

    #[test]
    fn sealed_blocks_with_different_contents_have_different_sums() {
        let sealed = |fill: u8| {
            let mut b = [fill; 256];
            let c = crc_for(7, &b[..252]);
            b[252..].copy_from_slice(&c.to_le_bytes());
            b
        };
        assert_eq!(crc(&sealed(1)), crc(&sealed(2)), "why the log needs another polynomial");
        assert_ne!(copy_sum(&sealed(1)), copy_sum(&sealed(2)));
    }
}
