//! A disk behind a socket, as QEMU's `nbd+unix:` means it: the smallest client that reads, writes and flushes.
//! github.com/NetworkBlockDevice/nbd, doc/proto.md.

use ondol_ab::Bytes;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const HELLO: &[u8; 8] = b"NBDMAGIC";
const OPTION: u64 = 0x4948_4156_454f_5054;
const OPTION_REPLY: u64 = 0x0003_e889_0455_65a9;
const REQUEST: u32 = 0x2560_9513;
const REPLY: u32 = 0x6744_6698;
/// Handshake: fixed newstyle, and no zeros behind it.
const FLAGS: u32 = 3;
const GO: u32 = 7;
const ACK: u32 = 1;
const INFO: u32 = 3;
const READ_ONLY: u16 = 2;
const CAN_FLUSH: u16 = 4;
const READ: u16 = 0;
const WRITE: u16 = 1;
const DISCONNECT: u16 = 2;
const FLUSH: u16 = 3;
/// Every server takes this much at once.
const AT_ONCE: usize = 1 << 20;
/// No server has to understand less.
const SECTOR: usize = 512;

pub struct Nbd {
    s: UnixStream,
    size: u64,
    flags: u16,
    /// Of the next request.
    cookie: u64,
}

fn strange<T>(what: &str) -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, format!("the NBD server {what}")))
}

/// `%2F` and the like are bytes.
fn unescape(s: &str) -> Vec<u8> {
    let (mut out, mut rest) = (Vec::new(), s.as_bytes());
    while let Some((&b, more)) = rest.split_first() {
        let code = more.get(..2).filter(|_| b == b'%').and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        out.push(code.unwrap_or(b));
        rest = if code.is_some() { &more[2..] } else { more };
    }
    out
}

impl Nbd {
    pub fn connect(socket: &str) -> io::Result<Nbd> {
        use std::os::unix::ffi::OsStringExt;
        let s = UnixStream::connect(std::ffi::OsString::from_vec(unescape(socket)))?;
        s.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut n = Nbd { s, size: 0, flags: 0, cookie: 1 };
        let hello: [u8; 18] = n.take()?;
        if hello[..8] != *HELLO || hello[8..16] != OPTION.to_be_bytes() || hello[17] & 1 == 0 {
            return strange("speaks another language");
        }
        let mut ask = FLAGS.to_be_bytes().to_vec();
        ask.extend(OPTION.to_be_bytes());
        ask.extend(GO.to_be_bytes());
        // The name of what it exports, of length zero, and nothing that we want to know besides.
        ask.extend([0, 0, 0, 6, 0, 0, 0, 0, 0, 0]);
        n.s.write_all(&ask)?;
        loop {
            let head: [u8; 20] = n.take()?;
            let word = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().unwrap());
            let (kind, len) = (word(12), word(16));
            if head[..8] != OPTION_REPLY.to_be_bytes() || len > 65536 {
                return strange("speaks another language");
            }
            let mut body = vec![0; len as usize];
            n.s.read_exact(&mut body)?;
            match kind {
                ACK if n.size > 0 => break,
                INFO if body.len() == 12 && body[..2] == [0, 0] => {
                    n.size = u64::from_be_bytes(body[2..10].try_into().unwrap());
                    n.flags = u16::from_be_bytes([body[10], body[11]]);
                }
                INFO => {}
                _ => return strange("has no such disk"),
            }
        }
        if n.flags & READ_ONLY != 0 {
            return strange("does not let us write");
        }
        Ok(n)
    }

    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut b = [0; N];
        self.s.read_exact(&mut b)?;
        Ok(b)
    }

    fn request(&mut self, what: u16, at: u64, len: usize, data: &[u8]) -> io::Result<()> {
        self.cookie += 1;
        let mut b = Vec::with_capacity(28 + data.len());
        b.extend(REQUEST.to_be_bytes());
        b.extend(0u16.to_be_bytes());
        b.extend(what.to_be_bytes());
        b.extend(self.cookie.to_be_bytes());
        b.extend(at.to_be_bytes());
        b.extend((len as u32).to_be_bytes());
        b.extend(data);
        self.s.write_all(&b)
    }

    fn answer(&mut self) -> io::Result<()> {
        let b: [u8; 16] = self.take()?;
        if b[..4] != REPLY.to_be_bytes() || b[8..] != self.cookie.to_be_bytes() {
            return strange("answers something else");
        }
        match u32::from_be_bytes(b[4..8].try_into().unwrap()) {
            0 => Ok(()),
            e => Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
}

impl Bytes for Nbd {
    fn len(&mut self) -> io::Result<u64> {
        Ok(self.size)
    }

    fn read_at(&mut self, at: u64, to: &mut [u8]) -> io::Result<()> {
        let before = at as usize % SECTOR;
        if before != 0 || to.len() % SECTOR != 0 {
            let mut all = vec![0; (before + to.len()).next_multiple_of(SECTOR)];
            self.read_at(at - before as u64, &mut all)?;
            to.copy_from_slice(&all[before..before + to.len()]);
            return Ok(());
        }
        for (i, piece) in to.chunks_mut(AT_ONCE).enumerate() {
            self.request(READ, at + (i * AT_ONCE) as u64, piece.len(), &[])?;
            self.answer()?;
            self.s.read_exact(piece)?;
        }
        Ok(())
    }

    fn write_at(&mut self, at: u64, from: &[u8]) -> io::Result<()> {
        assert!(at as usize % SECTOR == 0 && from.len() % SECTOR == 0);
        for (i, piece) in from.chunks(AT_ONCE).enumerate() {
            self.request(WRITE, at + (i * AT_ONCE) as u64, piece.len(), piece)?;
            self.answer()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        // Who has no such command keeps everything at once.
        if self.flags & CAN_FLUSH == 0 {
            return Ok(());
        }
        self.request(FLUSH, 0, 0, &[])?;
        self.answer()
    }
}

impl Drop for Nbd {
    fn drop(&mut self) {
        // Politeness. There is no answer.
        let _ = self.request(DISCONNECT, 0, 0, &[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_sockets() {
        assert_eq!(unescape("/tmp/a%20b%2"), b"/tmp/a b%2");
        assert_eq!(unescape("%41%zz%"), b"A%zz%");
    }
}
