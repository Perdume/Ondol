//! Unpacking gzip (RFC 1952) and deflate (RFC 1951).

use crate::{Res, fail};

/// Where what was unpacked goes.
pub type Sink<'a> = &'a mut dyn FnMut(&[u8]) -> Res<()>;

const DAMAGED: &str = "the compressed data are damaged";

struct Bits<'a> {
    from: &'a [u8],
    at: usize,
    have: u64,
    n: u32,
}

impl Bits<'_> {
    /// Sees to it that there are at least 48 bits, zeros behind the end.
    fn fill(&mut self) {
        while self.n <= 56 {
            let b = self.from.get(self.at).copied().unwrap_or(0);
            self.have |= (b as u64) << self.n;
            self.at += 1;
            self.n += 8;
        }
    }

    fn drop(&mut self, n: u32) {
        self.have >>= n;
        self.n -= n;
    }

    fn take(&mut self, n: u32) -> usize {
        if self.n < n {
            self.fill();
        }
        let v = self.have & ((1 << n) - 1);
        self.drop(n);
        v as usize
    }

    /// Goes on with the next whole byte, and says where in `from` that is.
    fn align(&mut self) -> usize {
        self.at -= (self.n / 8) as usize;
        (self.have, self.n) = (0, 0);
        self.at
    }
}

/// Codes of up to `FAST` bits are looked up at once, longer ones bit by bit.
const FAST: u32 = 10;

struct Code {
    /// Symbol and length; length 0: longer than this table knows.
    fast: Vec<(u16, u8)>,
    /// How many codes there are of each length, and the symbols in the order of their codes.
    count: [u16; 16],
    symbols: Vec<u16>,
}

impl Code {
    fn new(lengths: &[u8]) -> Res<Code> {
        let mut count = [0u16; 16];
        lengths.iter().for_each(|&l| count[l as usize] += 1);
        count[0] = 0;
        let (mut first, mut place) = ([0u32; 16], [0u16; 16]);
        for l in 1..16 {
            first[l] = (first[l - 1] + count[l - 1] as u32) << 1;
            place[l] = place[l - 1] + count[l - 1];
            if first[l] + count[l] as u32 > 1 << l {
                return fail(DAMAGED);
            }
        }
        let mut code = Code { fast: vec![(0, 0); 1 << FAST], count, symbols: vec![0; place[15] as usize + count[15] as usize] };
        let mut next = first;
        for (s, &l) in lengths.iter().enumerate().filter(|e| *e.1 != 0) {
            let l = l as usize;
            code.symbols[(place[l] as u32 + next[l] - first[l]) as usize] = s as u16;
            if l as u32 <= FAST {
                // The first bit of a code comes first, so in our numbers it is the lowest.
                let low = (next[l] << (32 - l)).reverse_bits() as usize;
                code.fast.iter_mut().skip(low).step_by(1 << l).for_each(|f| *f = (s as u16, l as u8));
            }
            next[l] += 1;
        }
        Ok(code)
    }

    /// The next symbol. There must be 15 bits.
    fn next(&self, b: &mut Bits) -> Res<usize> {
        let (s, l) = self.fast[(b.have & ((1 << FAST) - 1)) as usize];
        if l != 0 {
            b.drop(l as u32);
            return Ok(s as usize);
        }
        let (mut code, mut first, mut place) = (0u32, 0u32, 0u32);
        for l in 1..16 {
            code = code << 1 | (b.have >> (l - 1) & 1) as u32;
            let n = self.count[l] as u32;
            if code < first + n {
                b.drop(l as u32);
                return Ok(self.symbols[(place + code - first) as usize] as usize);
            }
            (first, place) = ((first + n) << 1, place + n);
        }
        fail(DAMAGED)
    }
}

/// What comes out is kept as long as something may refer to it.
const WINDOW: usize = 32 << 10;
const KEEP: usize = 256 << 10;

struct Out<'a> {
    v: Vec<u8>,
    /// How much of that the sink has got.
    told: usize,
    sink: Sink<'a>,
}

impl Out<'_> {
    fn tell(&mut self) -> Res<()> {
        (self.sink)(&self.v[self.told..])?;
        self.told = self.v.len();
        if self.v.len() > KEEP {
            self.v.drain(..self.v.len() - WINDOW);
            self.told = self.v.len();
        }
        Ok(())
    }

    fn again(&mut self, back: usize, n: usize) -> Res<()> {
        let from = self.v.len().checked_sub(back).ok_or(DAMAGED)?;
        if back >= n {
            self.v.extend_from_within(from..from + n);
        } else {
            (from..from + n).for_each(|i| self.v.push(self.v[i]));
        }
        Ok(())
    }
}

fn block(b: &mut Bits, out: &mut Out, literals: &Code, distances: &Code) -> Res<()> {
    loop {
        b.fill();
        let s = literals.next(b)?;
        match s {
            0..256 => out.v.push(s as u8),
            256 => return Ok(()),
            257..286 => {
                let s = s - 257;
                let n = match s {
                    0..8 => s + 3,
                    28 => 258,
                    _ => {
                        let extra = s / 4 - 1;
                        (4 + s % 4 << extra) + 3 + b.take(extra as u32)
                    }
                };
                b.fill();
                let d = distances.next(b)?;
                let back = match d {
                    0..4 => d + 1,
                    4..30 => {
                        let extra = d / 2 - 1;
                        (2 + d % 2 << extra) + 1 + b.take(extra as u32)
                    }
                    _ => return fail(DAMAGED),
                };
                out.again(back, n)?;
            }
            _ => return fail(DAMAGED),
        }
        if out.v.len() > KEEP {
            out.tell()?;
            if b.at > b.from.len() + 8 {
                return fail("the compressed data end too early");
            }
        }
    }
}

/// The two codes of a block that brings its own.
fn codes(b: &mut Bits) -> Res<(Code, Code)> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let (literals, distances, n) = (b.take(5) + 257, b.take(5) + 1, b.take(4) + 4);
    let mut lengths = [0u8; 19];
    for &i in &ORDER[..n] {
        lengths[i] = b.take(3) as u8;
    }
    let code = Code::new(&lengths)?;
    let mut all: Vec<u8> = Vec::with_capacity(320);
    while all.len() < literals + distances {
        b.fill();
        let s = code.next(b)?;
        let (what, times) = match s {
            0..16 => (s as u8, 1),
            16 => (*all.last().ok_or(DAMAGED)?, b.take(2) + 3),
            17 => (0, b.take(3) + 3),
            _ => (0, b.take(7) + 11),
        };
        all.extend(std::iter::repeat_n(what, times));
    }
    if all.len() > literals + distances {
        return fail(DAMAGED);
    }
    Ok((Code::new(&all[..literals])?, Code::new(&all[literals..])?))
}

/// Unpacks deflated data, and says how many bytes of `from` they were.
fn inflate(from: &[u8], sink: Sink) -> Res<usize> {
    let mut b = Bits { from, at: 0, have: 0, n: 0 };
    let mut out = Out { v: Vec::with_capacity(2 * KEEP), told: 0, sink };
    loop {
        let last = b.take(1) == 1;
        match b.take(2) {
            0 => {
                let at = b.align();
                let head = from.get(at..at + 4).ok_or(DAMAGED)?;
                let n = u16::from_le_bytes([head[0], head[1]]);
                if n != !u16::from_le_bytes([head[2], head[3]]) {
                    return fail(DAMAGED);
                }
                b.at = at + 4 + n as usize;
                out.v.extend(from.get(at + 4..b.at).ok_or(DAMAGED)?);
            }
            1 => {
                let lengths: Vec<u8> = (0..288).map(|i| match i { 0..144 => 8, 144..256 => 9, 256..280 => 7, _ => 8 }).collect();
                block(&mut b, &mut out, &Code::new(&lengths)?, &Code::new(&[5; 30])?)?;
            }
            2 => {
                let (literals, distances) = codes(&mut b)?;
                block(&mut b, &mut out, &literals, &distances)?;
            }
            _ => return fail(DAMAGED),
        }
        out.tell()?;
        if b.at - (b.n / 8) as usize > from.len() {
            return fail("the compressed data end too early");
        }
        if last {
            return Ok(b.align());
        }
    }
}

fn crc(before: u32, data: &[u8]) -> u32 {
    static TABLE: std::sync::LazyLock<[u32; 256]> = std::sync::LazyLock::new(|| {
        std::array::from_fn(|i| (0..8).fold(i as u32, |c, _| if c & 1 != 0 { 0xedb8_8320 ^ c >> 1 } else { c >> 1 }))
    });
    let table = &*TABLE;
    !data.iter().fold(!before, |c, b| table[((c ^ *b as u32) & 255) as usize] ^ c >> 8)
}

/// Unpacks the one gzip member at the beginning of `from`, and says how many bytes that was.
pub fn unpack(from: &[u8], sink: Sink) -> Res<usize> {
    let h = from.get(..10).ok_or("no gzip data")?;
    if h[..3] != [0x1f, 0x8b, 8] {
        return fail("no gzip data");
    }
    let (flags, mut at) = (h[3], 10);
    if flags & 4 != 0 {
        let n = from.get(at..at + 2).ok_or(DAMAGED)?;
        at += 2 + u16::from_le_bytes([n[0], n[1]]) as usize;
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            let rest = from.get(at..).ok_or(DAMAGED)?;
            at += rest.iter().position(|&b| b == 0).ok_or(DAMAGED)? + 1;
        }
    }
    at += if flags & 2 != 0 { 2 } else { 0 };
    let (mut sum, mut len) = (0, 0u32);
    at += inflate(from.get(at..).ok_or(DAMAGED)?, &mut |b| {
        (sum, len) = (crc(sum, b), len.wrapping_add(b.len() as u32));
        sink(b)
    })?;
    let end = from.get(at..at + 8).ok_or(DAMAGED)?;
    if end[..4] != sum.to_le_bytes() || end[4..] != len.to_le_bytes() {
        return fail(DAMAGED);
    }
    Ok(at + 8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn pack(data: &[u8], level: &str) -> Vec<u8> {
        let mut p = Command::new("gzip").args(["-c", level]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut to = p.stdin.take().unwrap();
        let data = data.to_vec();
        let t = std::thread::spawn(move || to.write_all(&data));
        let out = p.wait_with_output().unwrap().stdout;
        t.join().unwrap().unwrap();
        out
    }

    fn samples() -> Vec<Vec<u8>> {
        let mut x = 1u64;
        let mut random = move || {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            x >> 40
        };
        let noise: Vec<u8> = (0..300_000).map(|_| random() as u8).collect();
        let words: Vec<u8> = (0..200_000).flat_map(|_| format!("{} ", random() % 1000).into_bytes()).collect();
        let runs: Vec<u8> = (0..3000).flat_map(|_| vec![random() as u8; random() as usize % 2000]).collect();
        vec![vec![], b"a".to_vec(), vec![0; 1_000_000], noise, words, runs]
    }

    #[test]
    fn whatever_gzip_packs() {
        for s in samples() {
            for level in ["-1", "-6", "-9"] {
                let mut packed = pack(&s, level);
                let n = packed.len();
                packed.extend(b"something else");
                let mut out: Vec<u8> = Vec::new();
                assert_eq!(unpack(&packed, &mut |b| Ok(out.extend(b))).unwrap(), n);
                assert!(out == s);
            }
        }
    }

    #[test]
    fn damage_is_noticed() {
        let s = &samples()[4][..20_000];
        let packed = pack(s, "-9");
        for i in 0..packed.len() {
            let mut out: Vec<u8> = Vec::new();
            assert!(unpack(&packed[..i], &mut |b| Ok(out.extend(b))).is_err());
            let mut bad = packed.clone();
            bad[i] ^= 1 << (i % 8);
            // Some bits do not matter: the time, the kind of system, and those behind the last code.
            let mut out: Vec<u8> = Vec::new();
            assert!(unpack(&bad, &mut |b| Ok(out.extend(b))).is_err() || out == s, "byte {i}");
        }
    }
}
