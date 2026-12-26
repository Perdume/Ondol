//! Frames, and how plain values are put into bytes and taken out again.

use alloc::vec::Vec;

/// The other side has said something that does not follow the rules.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bad;

pub type Result<T> = core::result::Result<T, Bad>;

const MAGIC: u16 = 0x4f44;
pub const HEADER: usize = 16;
/// The longest body of a frame.
pub const MOST_BODY: usize = 1 << 20;

/// In front of everything on the channels 0 and 1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub kind: u8,
    /// Channel 0: the session. Channel 1: the request that is answered.
    pub id: u32,
    pub len: u32,
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HEADER] {
        let mut b = [0; HEADER];
        b[..2].copy_from_slice(&MAGIC.to_le_bytes());
        b[2] = self.kind;
        b[4..8].copy_from_slice(&self.id.to_le_bytes());
        b[8..12].copy_from_slice(&self.len.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8; HEADER]) -> Result<Header> {
        let mut d = Dec::new(b);
        let (magic, kind, zero) = (d.u16()?, d.u8()?, d.u8()?);
        let (id, len, zeros) = (d.u32()?, d.u32()?, d.u32()?);
        if magic != MAGIC || zero != 0 || zeros != 0 || len as usize > MOST_BODY {
            return Err(Bad);
        }
        Ok(Header { kind, id, len })
    }
}

/// Puts values into bytes, one behind the other. For a whole frame it begins with room for the header.
pub struct Enc(Vec<u8>);

impl Enc {
    /// A frame, to be finished with `end`.
    pub fn frame() -> Self {
        let mut v = Vec::with_capacity(64);
        v.resize(HEADER, 0);
        Enc(v)
    }

    /// The finished frame. `more` bytes of its body will follow it.
    pub fn end(mut self, kind: u8, id: u32, more: usize) -> Vec<u8> {
        let len = self.0.len() - HEADER + more;
        assert!(len <= MOST_BODY, "a frame of {len} bytes");
        self.0[..HEADER].copy_from_slice(&Header { kind, id, len: len as u32 }.to_bytes());
        self.0
    }

    pub fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    pub fn u16(mut self, v: u16) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn i64(self, v: i64) -> Self {
        self.u64(v as u64)
    }
    /// As they are, without their number.
    pub fn raw(mut self, v: &[u8]) -> Self {
        self.0.extend_from_slice(v);
        self
    }
    /// Room for `most` bytes, of which `f` fills in some and says how many.
    pub fn space<E>(mut self, most: usize, f: impl FnOnce(&mut [u8]) -> core::result::Result<usize, E>) -> core::result::Result<Self, E> {
        let at = self.0.len();
        self.0.resize(at + most, 0);
        let n = f(&mut self.0[at..])?;
        self.0.truncate(at + n);
        Ok(self)
    }
    /// Their number and the bytes.
    pub fn bytes(self, v: &[u8]) -> Self {
        self.u32(v.len() as u32).raw(v)
    }
    pub fn list<T: AsRef<[u8]>>(self, v: impl ExactSizeIterator<Item = T>) -> Self {
        let first = self.u32(v.len() as u32);
        v.fold(first, |e, x| e.bytes(x.as_ref()))
    }
}

/// Takes values off the front.
pub struct Dec<'a>(&'a [u8]);

impl<'a> Dec<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Dec(b)
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(Bad)?;
        self.0 = b;
        Ok(a)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (a, b) = self.0.split_first_chunk().ok_or(Bad)?;
        self.0 = b;
        Ok(*a)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }
    pub fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }
    pub fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_le_bytes)
    }
    pub fn i64(&mut self) -> Result<i64> {
        self.array().map(i64::from_le_bytes)
    }
    pub fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Bad),
        }
    }
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// At most `most` of them.
    pub fn list(&mut self, most: usize) -> Result<Vec<&'a [u8]>> {
        let n = self.u32()? as usize;
        // Each takes four bytes at least.
        if n > most || n > self.0.len() / 4 {
            return Err(Bad);
        }
        (0..n).map(|_| self.bytes()).collect()
    }
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }
    /// Nothing may be left.
    pub fn end(&self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(Bad) }
    }
}

/// What has arrived of a stream of frames.
#[derive(Default)]
pub struct Inbox {
    bytes: Vec<u8>,
    /// The first that belongs to a frame which has not been handed out.
    at: usize,
}

impl Inbox {
    /// Lets `f` put up to `most` bytes behind the others. It says how many.
    pub fn fill<E>(&mut self, most: usize, f: impl FnOnce(&mut [u8]) -> core::result::Result<usize, E>) -> core::result::Result<usize, E> {
        self.bytes.drain(..self.at);
        self.at = 0;
        let had = self.bytes.len();
        self.bytes.resize(had + most, 0);
        let got = f(&mut self.bytes[had..]);
        self.bytes.truncate(had + got.as_ref().map_or(0, |n| *n));
        got
    }

    /// The next whole frame, if there is one.
    pub fn next(&mut self) -> Result<Option<(Header, &[u8])>> {
        let rest = &self.bytes[self.at..];
        let Some(head) = rest.first_chunk::<HEADER>() else { return Ok(None) };
        let h = Header::parse(head)?;
        let Some(body) = rest.get(HEADER..HEADER + h.len as usize) else { return Ok(None) };
        self.at += HEADER + body.len();
        Ok(Some((h, body)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_header_comes_back_and_a_wrong_one_does_not() {
        let h = Header { kind: 7, id: 0x01020304, len: MOST_BODY as u32 };
        let b = h.to_bytes();
        assert_eq!(b[..4], [0x44, 0x4f, 7, 0]);
        assert_eq!(Header::parse(&b), Ok(h));
        for (at, v) in [(0, 0x45), (1, 0), (3, 1), (8, 1), (12, 1), (15, 128)] {
            let mut bad = b;
            bad[at] = v;
            assert_eq!(Header::parse(&bad), Err(Bad), "byte {at}");
        }
    }

    #[test]
    fn values_come_back() {
        let words = ["", "x", "가나"];
        let f = Enc::frame().u8(1).u16(2).u32(3).u64(4).i64(-5).bytes(b"six").list(words.iter()).raw(b"end").end(9, 8, 100);
        let h = Header::parse(f[..HEADER].try_into().unwrap()).unwrap();
        assert_eq!((h.kind, h.id, h.len as usize), (9, 8, f.len() - HEADER + 100));
        let mut d = Dec::new(&f[HEADER..]);
        assert_eq!((d.u8(), d.u16(), d.u32(), d.u64(), d.i64()), (Ok(1), Ok(2), Ok(3), Ok(4), Ok(-5)));
        assert_eq!(d.bytes(), Ok(&b"six"[..]));
        assert_eq!(d.list(3).unwrap(), words.map(str::as_bytes));
        assert_eq!(d.end(), Err(Bad));
        assert_eq!(d.rest(), b"end");
        assert_eq!((d.end(), d.u8()), (Ok(()), Err(Bad)));
    }

    #[test]
    fn frames_come_out_of_a_stream_however_it_is_cut() {
        let stream: Vec<u8> = (0..5u32).flat_map(|i| Enc::frame().raw(&[i as u8; 9][..i as usize * 2]).end(9, i, 0)).collect();
        for step in 1..stream.len() + 1 {
            let (mut inbox, mut got) = (Inbox::default(), Vec::new());
            for piece in stream.chunks(step) {
                let n = inbox.fill(100, |b| {
                    b[..piece.len()].copy_from_slice(piece);
                    Ok::<_, ()>(piece.len())
                });
                assert_eq!(n, Ok(piece.len()));
                while let Some((h, body)) = inbox.next().unwrap() {
                    got.push((h.id, body.to_vec()));
                }
            }
            assert_eq!(got, (0..5u32).map(|i| (i, vec![i as u8; i as usize * 2])).collect::<Vec<_>>());
        }
        let mut inbox = Inbox::default();
        assert_eq!(inbox.fill(16, |_| Err::<usize, _>("nothing")), Err("nothing"));
        assert_eq!(inbox.next(), Ok(None));
        inbox.fill(16, |b| Ok::<_, ()>(b.len())).unwrap();
        assert_eq!(inbox.next(), Err(Bad));
    }

    #[test]
    fn a_length_is_checked_before_memory_is_taken() {
        let f = Enc::frame().u32(u32::MAX).raw(b"abcd").end(0, 0, 0);
        assert_eq!(Dec::new(&f[HEADER..]).list(usize::MAX), Err(Bad));
        assert_eq!(Dec::new(&f[HEADER..]).bytes(), Err(Bad));
        let two = Enc::frame().list([b"a", b"b"].iter()).end(0, 0, 0);
        assert_eq!(Dec::new(&two[HEADER..]).list(1), Err(Bad));
    }
}
