//! Packets on their way through the layers, and checksums.

use alloc::vec::Vec;

/// Room in front of the payload for all headers: Ethernet, IPv6 and TCP with options.
pub const HEADROOM: usize = 128;
/// The largest payload for which a packet is a small object of the heap.
pub const HANDY: usize = 4064 - HEADROOM;

pub struct Packet {
    v: Vec<u8>,
    at: usize,
    /// It never left this machine, so its checksums need no look and are not even there.
    pub trusted: bool,
}

impl Packet {
    /// A packet with `len` bytes to be filled in and room for headers.
    pub fn new(len: usize) -> Option<Packet> {
        let mut v = Vec::new();
        v.try_reserve_exact(HEADROOM + len).ok()?;
        v.resize(HEADROOM + len, 0);
        Some(Packet { v, at: HEADROOM, trusted: false })
    }

    pub fn of(bytes: &[u8]) -> Option<Packet> {
        let mut p = Packet::new(bytes.len())?;
        p.data_mut().copy_from_slice(bytes);
        Some(p)
    }

    pub fn data(&self) -> &[u8] {
        &self.v[self.at..]
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        &mut self.v[self.at..]
    }

    pub fn len(&self) -> usize {
        self.v.len() - self.at
    }

    /// Adds a header of `n` zero bytes in front.
    pub fn push(&mut self, n: usize) -> &mut [u8] {
        self.at -= n;
        self.v[self.at..self.at + n].fill(0);
        &mut self.v[self.at..self.at + n]
    }

    /// Takes the first `n` bytes away.
    pub fn pull(&mut self, n: usize) {
        assert!(n <= self.len());
        self.at += n;
    }

    /// Puts back what `pull` took.
    pub fn unpull(&mut self, n: usize) {
        self.at -= n;
    }

    pub fn truncate(&mut self, n: usize) {
        self.v.truncate(self.at + n);
    }

    pub fn copy(&self) -> Option<Packet> {
        let mut p = Packet::of(self.data())?;
        p.trusted = self.trusted;
        Some(p)
    }
}

pub fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

pub fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

pub fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// Adds to a sum of 16-bit words. Pieces that are added one after the other have even lengths.
pub fn add(sum: u64, b: &[u8]) -> u64 {
    let mut s = sum;
    let mut chunks = b.chunks_exact(4);
    for c in &mut chunks {
        s += u32::from_ne_bytes([c[0], c[1], c[2], c[3]]) as u64;
    }
    let mut last = [0; 4];
    last[..chunks.remainder().len()].copy_from_slice(chunks.remainder());
    s + u32::from_ne_bytes(last) as u64
}

/// The internet checksum of what was added up, to be stored in the byte order it comes in.
pub fn finish(mut s: u64) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

pub fn checksum(b: &[u8]) -> u16 {
    finish(add(0, b))
}

/// The checksum of TCP, UDP and ICMPv6, which covers the addresses too.
pub fn checksum_with(src: super::Ip, dst: super::Ip, protocol: u8, b: &[u8]) -> u16 {
    let (s, d) = (src.octets(), dst.octets());
    // The leading words of an IPv4 address in the long form add up to nothing if they are left out.
    let skip = if dst.is_v4() { 12 } else { 0 };
    let sum = add(add(0, &s[skip..]), &d[skip..]);
    let len = (b.len() as u32).to_be_bytes();
    finish(add(add(sum + u32::from_ne_bytes([0, 0, 0, protocol]) as u64, &len), b))
}
