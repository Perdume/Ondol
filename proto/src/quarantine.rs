//! Channel 2: one file goes in, raw pixels and a report come out (docs/CONTRACT_V5.md, section 4). There are no
//! frames, only these heads and what follows them, each once.
//!
//! What is checked here is what can be seen from the bytes alone. Whether they fit the job is up to the host.

use crate::wire::{Bad, Dec, Result};

/// The guest is ready.
pub const HELLO: [u8; 16] = *b"ONDH\x01\0\0\0\0\0\0\0\0\0\0\0";

/// The largest file.
pub const MOST_FILE: u64 = 32 << 20;
/// The longest side of a page.
pub const MOST_SIDE: u32 = 4096;
/// The longest report.
pub const MOST_REPORT: u32 = 256 << 10;
/// All pixels of one job together, in bytes.
pub const MOST_PIXELS: u64 = 1 << 30;

/// The longest name of a file in an archive, in bytes.
pub const MOST_NAME: usize = 1024;

/// Characters that nobody sees, or that change how others are read. No report has any.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c as u32, 0xad | 0x34f | 0x61c | 0x115f..=0x1160 | 0x17b4..=0x17b5 | 0x180b..=0x180f | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f
            | 0x3164 | 0xe000..=0xf8ff | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xfff0..=0xfffb | 0x1d173..=0x1d17a | 0xe0000..=0x10ffff)
        || c as u32 & 0xfffe == 0xfffe
}

/// What the name of the file promised. The guest looks for itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hint {
    None,
    Pdf,
    Picture,
    Zip,
}

const HINTS: [Hint; 4] = [Hint::None, Hint::Pdf, Hint::Picture, Hint::Zip];

/// Followed by the file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Job {
    pub hint: Hint,
    /// The answer has to repeat it.
    pub id: u64,
    pub len: u64,
    /// The longest side of a page that is wanted, and how many pages.
    pub side: u32,
    pub pages: u32,
    /// How much an archive may unpack to.
    pub limit: u64,
}

impl Job {
    pub const LEN: usize = 64;

    pub fn to_bytes(&self) -> [u8; 64] {
        let mut b = [0; 64];
        b[..4].copy_from_slice(b"ONDQ");
        b[4..8].copy_from_slice(&(self.hint as u32).to_le_bytes());
        b[8..16].copy_from_slice(&self.id.to_le_bytes());
        b[16..24].copy_from_slice(&self.len.to_le_bytes());
        b[24..28].copy_from_slice(&self.side.to_le_bytes());
        b[28..32].copy_from_slice(&self.pages.to_le_bytes());
        b[32..40].copy_from_slice(&self.limit.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8; 64]) -> Result<Job> {
        let mut d = head(b, b"ONDQ")?;
        let hint = *HINTS.get(d.u32()? as usize).ok_or(Bad)?;
        let job = Job { hint, id: d.u64()?, len: d.u64()?, side: d.u32()?, pages: d.u32()?, limit: d.u64()? };
        if !(1..=MOST_SIDE).contains(&job.side) || job.pages == 0 || b[40..].iter().any(|&b| b != 0) {
            return Err(Bad);
        }
        Ok(job)
    }
}

/// How it went, with the whole file or with one page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Good,
    /// Nothing that could be shown.
    Unknown,
    Broken,
    TooLarge,
    Late,
}

const ALL: [Status; 5] = [Status::Good, Status::Unknown, Status::Broken, Status::TooLarge, Status::Late];

fn status(n: u32) -> Result<Status> {
    ALL.get(n as usize).copied().ok_or(Bad)
}

/// Followed by the report.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Answer {
    pub status: Status,
    pub id: u64,
    pub report: u32,
    pub pages: u32,
}

impl Answer {
    pub const LEN: usize = 24;

    pub fn to_bytes(&self) -> [u8; 24] {
        let mut b = [0; 24];
        b[..4].copy_from_slice(b"ONDR");
        b[4..8].copy_from_slice(&(self.status as u32).to_le_bytes());
        b[8..16].copy_from_slice(&self.id.to_le_bytes());
        b[16..20].copy_from_slice(&self.report.to_le_bytes());
        b[20..24].copy_from_slice(&self.pages.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8; 24]) -> Result<Answer> {
        let mut d = head(b, b"ONDR")?;
        let a = Answer { status: status(d.u32()?)?, id: d.u64()?, report: d.u32()?, pages: d.u32()? };
        if a.report > MOST_REPORT || a.status != Status::Good && a.pages != 0 {
            return Err(Bad);
        }
        Ok(a)
    }
}

/// In front of each page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    /// Followed by width × height × 4 bytes: red, green, blue and how opaque it is.
    Shown { index: u32, width: u32, height: u32 },
    /// Followed by nothing.
    Lost { index: u32, why: Status },
}

impl Page {
    pub const LEN: usize = 32;

    pub fn to_bytes(&self) -> [u8; 32] {
        let mut b = [0; 32];
        let (magic, words, len) = match *self {
            Page::Shown { index, width, height } => (b"ONDP", [index, width, height], width as u64 * height as u64 * 4),
            Page::Lost { index, why } => (b"ONDL", [index, why as u32, 0], 0),
        };
        b[..4].copy_from_slice(magic);
        for (to, w) in b[4..16].chunks_exact_mut(4).zip(words) {
            to.copy_from_slice(&w.to_le_bytes());
        }
        b[16..24].copy_from_slice(&len.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8; 32]) -> Result<Page> {
        let lost = b.starts_with(b"ONDL");
        let mut d = head(b, if lost { b"ONDL" } else { b"ONDP" })?;
        let (index, x, y, len, zeros) = (d.u32()?, d.u32()?, d.u32()?, d.u64()?, d.u64()?);
        if zeros != 0 {
            return Err(Bad);
        }
        if lost {
            let why = status(x)?;
            return if why == Status::Good || y != 0 || len != 0 { Err(Bad) } else { Ok(Page::Lost { index, why }) };
        }
        let fine = |side| (1..=MOST_SIDE).contains(&side);
        // Two sides of at most 4096 cannot overflow.
        if !fine(x) || !fine(y) || len != x as u64 * y as u64 * 4 {
            return Err(Bad);
        }
        Ok(Page::Shown { index, width: x, height: y })
    }
}

fn head<'a>(b: &'a [u8], magic: &[u8; 4]) -> Result<Dec<'a>> {
    if b.starts_with(magic) { Ok(Dec::new(&b[4..])) } else { Err(Bad) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_come_back_as_they_were() {
        let job = Job { hint: Hint::Zip, id: 7 << 40, len: 5, side: 4096, pages: 3, limit: 1 << 28 };
        assert_eq!(Job::parse(&job.to_bytes()), Ok(job));
        for s in ALL {
            let a = Answer { status: s, id: 9, report: MOST_REPORT, pages: if s == Status::Good { 4 } else { 0 } };
            assert_eq!(Answer::parse(&a.to_bytes()), Ok(a));
        }
        for p in [Page::Shown { index: 1, width: 4096, height: 1 }, Page::Lost { index: 0, why: Status::Late }] {
            assert_eq!(Page::parse(&p.to_bytes()), Ok(p));
        }
    }

    #[test]
    fn every_byte_counts() {
        // Whatever byte changes, what comes out changes with it or is refused.
        let job = Job { hint: Hint::Pdf, id: 1, len: 1, side: 1, pages: 1, limit: 1 };
        for i in 0..64 {
            let mut b = job.to_bytes();
            b[i] ^= 0x80;
            assert_ne!(Job::parse(&b), Ok(job), "byte {i}");
        }
        let page = Page::Shown { index: 0, width: 8, height: 8 };
        for i in 0..32 {
            let mut b = page.to_bytes();
            b[i] ^= 0x80;
            let p = Page::parse(&b);
            assert!(p != Ok(page) && (p.is_err() || (4..8).contains(&i)), "byte {i}");
        }
    }

    #[test]
    fn sizes_that_lie() {
        let make = |w: u32, h: u32, len: u64| {
            let mut b = Page::Shown { index: 0, width: 1, height: 1 }.to_bytes();
            b[8..12].copy_from_slice(&w.to_le_bytes());
            b[12..16].copy_from_slice(&h.to_le_bytes());
            b[16..24].copy_from_slice(&len.to_le_bytes());
            Page::parse(&b)
        };
        assert!(make(4096, 4096, 4096 * 4096 * 4).is_ok());
        for (w, h, len) in [(4097, 1, 4097 * 4), (0, 0, 0), (0, 5, 0), (65536, 65536, 0), (0x4000_0001, 16, 64), (8, 8, 255), (8, 8, 192), (8, 8, u64::MAX)] {
            assert_eq!(make(w, h, len), Err(Bad), "{w} x {h}, {len}");
        }
    }
}
