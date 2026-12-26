//! Channel 0: programs and terminals, snapshots, and the end of the machine. The table is in KERNEL_INVARIANTS.md,
//! section 7.
//!
//! A session is a program that the host has asked for. Its number is chosen by the host, and is free again after
//! `EXIT`. All sessions share the channel, so neither side sends data that the other has not made room for: a
//! session that nobody reads from must not hold up the others.

use crate::wire::{Dec, Enc, HEADER, MOST_BODY, Result};
use alloc::vec::Vec;

pub const VERSION: u16 = 1;
/// What each side may send of a session's data before it hears of more room.
pub const WINDOW: u32 = 256 << 10;
/// The most data in one frame, so that others get their turn.
pub const MOST_PIECE: usize = 64 << 10;

/// From the host.
pub mod ask {
    pub const OPEN: u8 = 1;
    pub const IN: u8 = 2;
    pub const IN_END: u8 = 3;
    pub const RESIZE: u8 = 4;
    pub const SIGNAL: u8 = 5;
    pub const CREDIT: u8 = 6;
    pub const CLOSE: u8 = 7;
    pub const SNAP: u8 = 8;
    pub const REWIND: u8 = 9;
    pub const SNAPS: u8 = 10;
    pub const POWER_OFF: u8 = 11;
}

/// From the guest.
pub mod tell {
    pub const READY: u8 = 129;
    pub const OUT: u8 = 130;
    pub const ERR: u8 = 131;
    pub const CREDIT: u8 = 132;
    pub const EXIT: u8 = 133;
    pub const DONE: u8 = 134;
    pub const NAMES: u8 = 135;
}

/// Rows and columns.
pub type Size = (u16, u16);

/// A program to run.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Open<'a> {
    /// In a terminal of this size, or with three pipes.
    pub terminal: Option<Size>,
    /// `NAME=value`, in addition to what every program gets.
    pub env: Vec<&'a [u8]>,
    /// The program and its arguments. None: a shell.
    pub args: Vec<&'a [u8]>,
}

impl<'a> Open<'a> {
    /// The whole frame. None if it is too long for one.
    pub fn frame(&self, id: u32) -> Option<Vec<u8>> {
        let bytes = |l: &[&[u8]]| l.iter().fold(4usize, |n, s| n.saturating_add(s.len() + 4));
        if bytes(&self.env).saturating_add(bytes(&self.args)) > MOST_BODY - HEADER {
            return None;
        }
        let (rows, columns) = self.terminal.unwrap_or_default();
        let e = Enc::frame().u8(self.terminal.is_some() as u8).u16(rows).u16(columns);
        Some(e.list(self.env.iter()).list(self.args.iter()).end(ask::OPEN, id, 0))
    }

    pub fn parse(body: &'a [u8]) -> Result<Open<'a>> {
        let mut d = Dec::new(body);
        let (has, size) = (d.flag()?, (d.u16()?, d.u16()?));
        let o = Open { terminal: has.then_some(size), env: d.list(MOST_BODY)?, args: d.list(MOST_BODY)? };
        d.end()?;
        Ok(o)
    }
}

/// A snapshot may have this name: something that can be typed on any keyboard and shown in any terminal.
pub fn is_snapshot_name(name: &[u8]) -> bool {
    let fine = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    (1..=64).contains(&name.len()) && name.iter().all(fine) && name[0].is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_program_comes_through() {
        let o = Open { terminal: Some((24, 80)), env: vec![b"TERM=x"], args: vec![b"echo", b"", b"\xff\xfe"] };
        let f = o.frame(7).unwrap();
        assert_eq!(Open::parse(&f[HEADER..]), Ok(o));
        assert!(Open::parse(&f[HEADER..f.len() - 1]).is_err());
        assert_eq!(Open::parse(&Open::default().frame(1).unwrap()[HEADER..]), Ok(Open::default()));
        let long = vec![b'x'; MOST_BODY];
        assert_eq!(Open { args: vec![&long], ..Default::default() }.frame(1), None);
    }

    #[test]
    fn names_of_snapshots() {
        assert!([&b"first"[..], b"a", b"v1.2_b-3", &[b'x'; 64]].iter().all(|n| is_snapshot_name(n)));
        assert!(![&b""[..], b".x", b"-x", b"a b", b"a/b", "처음".as_bytes(), &[b'x'; 65]].iter().any(|n| is_snapshot_name(n)));
    }
}
