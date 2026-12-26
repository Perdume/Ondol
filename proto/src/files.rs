//! Channel 1: the folder of the host that the guest sees at /mnt/host.
//!
//! The guest asks, and the host answers with the same id. Files are named by handles, which the host gives out:
//! 1 is the folder itself. The same file has the same handle as long as the guest has it, and no number is given
//! out twice. A name is always one part of a path, so the host never follows a path for the guest.

use crate::wire::{Bad, Dec, Enc, Result};

pub const ROOT: u64 = 1;
const MOST_NAME: usize = 255;
/// The most bytes that one request reads or writes.
pub const MOST_DATA: u32 = 256 << 10;

/// The numbers of the requests.
pub mod ask {
    pub const LOOKUP: u8 = 1;
    pub const GET_ATTR: u8 = 2;
    pub const READ: u8 = 3;
    pub const WRITE: u8 = 4;
    pub const CREATE: u8 = 5;
    pub const UNLINK: u8 = 6;
    pub const RENAME: u8 = 7;
    pub const TRUNCATE: u8 = 8;
    pub const READ_DIR: u8 = 9;
    pub const SYNC: u8 = 10;
    pub const SET_TIME: u8 = 11;
    pub const FORGET: u8 = 12;
    pub const STAT_FS: u8 = 13;
    pub const SET_MODE: u8 = 14;
    pub const CLOSE: u8 = 15;
}

/// And those of the answers.
pub mod tell {
    pub const ERROR: u8 = 128;
    pub const DONE: u8 = 129;
    pub const HANDLE: u8 = 130;
    pub const ATTR: u8 = 131;
    pub const DATA: u8 = 132;
    pub const WRITTEN: u8 = 133;
    pub const NAMES: u8 = 134;
    pub const SPACE: u8 = 135;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Folder,
}

impl Kind {
    pub fn put(self, e: Enc) -> Enc {
        e.u8(self as u8)
    }

    pub fn take(d: &mut Dec) -> Result<Kind> {
        Ok(if d.flag()? { Kind::Folder } else { Kind::File })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attr {
    pub kind: Kind,
    /// The same as long as the file exists.
    pub ino: u64,
    pub size: u64,
    /// Nanoseconds since 1970.
    pub mtime: i64,
    pub read_only: bool,
    pub executable: bool,
}

impl Attr {
    pub fn put(&self, e: Enc) -> Enc {
        self.kind.put(e).u64(self.ino).u64(self.size).i64(self.mtime).u8(self.read_only as u8 | (self.executable as u8) << 1)
    }

    pub fn take(d: &mut Dec) -> Result<Attr> {
        let (kind, ino, size, mtime, flags) = (Kind::take(d)?, d.u64()?, d.u64()?, d.i64()?, d.u8()?);
        if flags > 3 {
            return Err(Bad);
        }
        Ok(Attr { kind, ino, size, mtime, read_only: flags & 1 != 0, executable: flags & 2 != 0 })
    }
}

/// Is it one part of a path? A host may refuse more than this.
pub fn is_name(n: &[u8]) -> bool {
    !matches!(n, b"" | b"." | b"..") && n.len() <= MOST_NAME && !n.iter().any(|c| matches!(c, b'/' | 0))
}

/// Where a name stands in the listing of its folder. The answer to `READ_DIR` has the names in this order, so a
/// listing can go on behind any of them, whatever has come and gone. Places are above 2 and below 2^63.
pub fn place(name: &[u8]) -> u64 {
    // FNV-1a, and then a few steps so that short names differ in the upper bits, too.
    let h = name.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, c| (h ^ u64::from(*c)).wrapping_mul(0x100_0000_01b3));
    let h = (h ^ h >> 32).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((h ^ h >> 29) >> 2) + 3
}

/// A request, as the host reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request<'a> {
    Lookup { folder: u64, name: &'a [u8] },
    GetAttr { file: u64 },
    Read { file: u64, at: u64, len: u32 },
    Write { file: u64, at: u64, data: &'a [u8] },
    Create { folder: u64, name: &'a [u8], kind: Kind },
    Unlink { folder: u64, name: &'a [u8], kind: Kind },
    Rename { folder: u64, name: &'a [u8], to_folder: u64, to_name: &'a [u8], replace: bool },
    Truncate { file: u64, len: u64 },
    ReadDir { folder: u64, after: u64 },
    Sync { file: u64 },
    SetTime { file: u64, mtime: i64 },
    /// Gives back what one answer has given out. There is no answer to this.
    Forget { file: u64 },
    StatFs,
    SetMode { file: u64, executable: bool },
    /// Nobody in the guest can write to the file any more, so the host may let others run it. No answer either.
    Close { file: u64 },
}

impl<'a> Request<'a> {
    /// The names in it are not checked: a bad one is an error to be answered, not the end.
    pub fn parse(kind: u8, body: &'a [u8]) -> Result<Request<'a>> {
        let mut d = Dec::new(body);
        let r = match kind {
            ask::LOOKUP => Request::Lookup { folder: d.u64()?, name: d.bytes()? },
            ask::GET_ATTR => Request::GetAttr { file: d.u64()? },
            ask::READ => Request::Read { file: d.u64()?, at: d.u64()?, len: d.u32()? },
            ask::WRITE => Request::Write { file: d.u64()?, at: d.u64()?, data: d.bytes()? },
            ask::CREATE => Request::Create { folder: d.u64()?, name: d.bytes()?, kind: Kind::take(&mut d)? },
            ask::UNLINK => Request::Unlink { folder: d.u64()?, name: d.bytes()?, kind: Kind::take(&mut d)? },
            ask::RENAME => {
                Request::Rename { folder: d.u64()?, name: d.bytes()?, to_folder: d.u64()?, to_name: d.bytes()?, replace: d.flag()? }
            }
            ask::TRUNCATE => Request::Truncate { file: d.u64()?, len: d.u64()? },
            ask::READ_DIR => Request::ReadDir { folder: d.u64()?, after: d.u64()? },
            ask::SYNC => Request::Sync { file: d.u64()? },
            ask::SET_TIME => Request::SetTime { file: d.u64()?, mtime: d.i64()? },
            ask::FORGET => Request::Forget { file: d.u64()? },
            ask::STAT_FS => Request::StatFs,
            ask::SET_MODE => Request::SetMode { file: d.u64()?, executable: d.flag()? },
            ask::CLOSE => Request::Close { file: d.u64()? },
            _ => return Err(Bad),
        };
        d.end()?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::HEADER;
    use alloc::collections::BTreeSet;
    use alloc::format;

    #[test]
    fn attributes_come_back() {
        for (kind, read_only, executable) in [(Kind::File, false, true), (Kind::Folder, true, false), (Kind::File, true, true)] {
            let a = Attr { kind, ino: u64::MAX, size: 1 << 40, mtime: -1, read_only, executable };
            let f = a.put(Enc::frame()).end(0, 0, 0);
            assert_eq!(f.len(), HEADER + 26);
            assert_eq!(Attr::take(&mut Dec::new(&f[HEADER..])), Ok(a));
        }
    }

    #[test]
    fn what_is_too_long_or_too_short_is_no_request() {
        let whole = Enc::frame().u64(1).bytes(b"name").u8(1).end(0, 0, 0);
        let body = &whole[HEADER..];
        assert_eq!(Request::parse(ask::CREATE, body), Ok(Request::Create { folder: 1, name: b"name", kind: Kind::Folder }));
        for n in 0..body.len() {
            assert_eq!(Request::parse(ask::CREATE, &body[..n]), Err(Bad));
        }
        assert_eq!(Request::parse(ask::LOOKUP, body), Err(Bad), "something is behind it");
        assert_eq!(Request::parse(0, b""), Err(Bad));
        assert_eq!(Request::parse(16, b""), Err(Bad));
    }

    #[test]
    fn names_are_one_part_of_a_path() {
        for good in [&b"a"[..], b"...", b"a b", "가".as_bytes(), &[b'x'; 255], b"\xff"] {
            assert!(is_name(good));
        }
        for bad in [&b""[..], b".", b"..", b"/", b"a/b", b"a\0", &[b'x'; 256]] {
            assert!(!is_name(bad));
        }
    }

    #[test]
    fn places_differ() {
        let places: BTreeSet<u64> = (0..100_000).map(|i| place(format!("{i}").as_bytes())).collect();
        assert_eq!(places.len(), 100_000);
        assert!(*places.first().unwrap() > 2 && *places.last().unwrap() < 1 << 63);
        // They are all over the range, or else a part of a listing would not be a part of the folder.
        assert!(places.range(..1 << 61).count().abs_diff(50_000) < 2000);
    }
}
