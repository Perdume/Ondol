//! Segments as they come in (RFC 9293), the options in them (RFC 7323, RFC 2018), and numbers that
//! wrap around.

use crate::net::packet::{be16, be32, put16, put32};

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;

pub const HEADER: usize = 20;

/// Is sequence number `a` before `b`?
pub fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub fn after(a: u32, b: u32) -> bool {
    before(b, a)
}

pub type Range = (u32, u32);

#[derive(Clone, Copy, Default, Debug)]
pub struct Options {
    pub mss: Option<u16>,
    pub scale: Option<u8>,
    pub sack_ok: bool,
    /// Its own clock, and ours as it saw it last.
    pub stamps: Option<(u32, u32)>,
    pub sacks: [Range; 4],
    pub sack_count: usize,
    /// They make no sense.
    pub broken: bool,
}

impl Options {
    pub fn sacks(&self) -> &[Range] {
        &self.sacks[..self.sack_count]
    }

    fn parse(mut b: &[u8]) -> Options {
        let mut o = Options::default();
        while let Some(&kind) = b.first() {
            if kind == 0 {
                break;
            }
            if kind == 1 {
                b = &b[1..];
                continue;
            }
            let len = b.get(1).copied().unwrap_or(0) as usize;
            if len < 2 || len > b.len() {
                o.broken = true;
                break;
            }
            let v = &b[2..len];
            match (kind, v.len()) {
                (2, 2) => o.mss = Some(be16(v, 0)),
                (3, 1) => o.scale = Some(v[0].min(14)),
                (4, 0) => o.sack_ok = true,
                (5, 8 | 16 | 24 | 32) => {
                    o.sack_count = v.len() / 8;
                    for (i, s) in v.chunks_exact(8).enumerate() {
                        o.sacks[i] = (be32(s, 0), be32(s, 4));
                    }
                }
                (8, 8) => o.stamps = Some((be32(v, 0), be32(v, 4))),
                (2 | 3 | 4 | 5 | 8, _) => o.broken = true,
                _ => {}
            }
            b = &b[len..];
        }
        o
    }

    /// The bytes that these options take in a segment.
    pub fn len(&self) -> usize {
        let mut n = 0;
        if self.mss.is_some() {
            n += 4;
        }
        if self.scale.is_some() {
            n += 4;
        }
        n += match (self.stamps.is_some(), self.sack_ok) {
            (true, _) => 12, // with SACK-permitted in place of the padding
            (false, true) => 4,
            _ => 0,
        };
        if self.sack_count > 0 {
            n += 4 + 8 * self.sack_count;
        }
        n
    }

    pub fn write(&self, b: &mut [u8]) {
        let mut at = 0;
        let mut put = |v: &[u8]| {
            b[at..at + v.len()].copy_from_slice(v);
            at += v.len();
        };
        if let Some(m) = self.mss {
            put(&[2, 4, (m >> 8) as u8, m as u8]);
        }
        match (self.stamps, self.sack_ok) {
            (Some(_), true) => put(&[4, 2]),
            (Some(_), false) => put(&[1, 1]),
            (None, true) => put(&[1, 1, 4, 2]),
            _ => {}
        }
        if let Some((own, theirs)) = self.stamps {
            put(&[8, 10]);
            put(&own.to_be_bytes());
            put(&theirs.to_be_bytes());
        }
        if let Some(s) = self.scale {
            put(&[1, 3, 3, s]);
        }
        if self.sack_count > 0 {
            put(&[1, 1, 5, 2 + 8 * self.sack_count as u8]);
            for (from, to) in self.sacks() {
                put(&from.to_be_bytes());
                put(&to.to_be_bytes());
            }
        }
    }
}

/// What the header of a segment says.
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub from: u16,
    pub to: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: Options,
    /// The bytes of the header with its options, and those behind it.
    pub header: usize,
    pub len: usize,
}

impl Segment {
    pub fn parse(b: &[u8]) -> Option<Segment> {
        if b.len() < HEADER {
            return None;
        }
        let header = (b[12] >> 4) as usize * 4;
        if header < HEADER || header > b.len() {
            return None;
        }
        Some(Segment {
            from: be16(b, 0),
            to: be16(b, 2),
            seq: be32(b, 4),
            ack: be32(b, 8),
            flags: b[13],
            window: be16(b, 14),
            options: Options::parse(&b[HEADER..header]),
            header,
            len: b.len() - header,
        })
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// The number behind its last byte. SYN and FIN count as one.
    pub fn end(&self) -> u32 {
        let extra = self.has(SYN) as u32 + self.has(FIN) as u32;
        self.seq.wrapping_add(self.len as u32 + extra)
    }
}

/// Writes a header, without its checksum.
pub fn write_header(b: &mut [u8], ports: (u16, u16), seq: u32, ack: u32, flags: u8, window: u16, len: usize) {
    put16(b, 0, ports.0);
    put16(b, 2, ports.1);
    put32(b, 4, seq);
    put32(b, 8, ack);
    b[12] = ((len / 4) as u8) << 4;
    b[13] = flags;
    put16(b, 14, window);
}
