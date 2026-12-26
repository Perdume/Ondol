//! A disk with two slots: where everything is, and the one record that decides.

use crate::crc32c::crc32c;
use crate::key::PublicKey;
use crate::meta::{Meta, newest};
use crate::{Refusal, bad, field};
use std::fs::File;
use std::io;

const SECTOR: u64 = 512;
/// In the first partition.
const RECORDS: [u64; 2] = [0, 64 << 10];
const TRUST: u64 = 128 << 10;
/// How long the first partition is.
const META_LEN: u64 = 1 << 20;
/// Of Ondol's partitions in the table.
const KIND: u8 = 0x7f;

/// Something with bytes in it that stay there: a file, a disk, a disk on the other side of a socket.
pub trait Bytes {
    fn len(&mut self) -> io::Result<u64>;
    fn read_at(&mut self, at: u64, to: &mut [u8]) -> io::Result<()>;
    fn write_at(&mut self, at: u64, from: &[u8]) -> io::Result<()>;
    /// Whatever was written so far stays there, come what may.
    fn flush(&mut self) -> io::Result<()>;
}

impl Bytes for File {
    /// Also of a disk, which has no length that `stat` knows.
    fn len(&mut self) -> io::Result<u64> {
        io::Seek::seek(self, io::SeekFrom::End(0))
    }

    #[cfg(unix)]
    fn read_at(&mut self, at: u64, to: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, to, at)
    }

    #[cfg(unix)]
    fn write_at(&mut self, at: u64, from: &[u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::write_all_at(self, from, at)
    }

    #[cfg(windows)]
    fn read_at(&mut self, at: u64, to: &mut [u8]) -> io::Result<()> {
        io::Seek::seek(self, io::SeekFrom::Start(at))?;
        io::Read::read_exact(self, to)
    }

    #[cfg(windows)]
    fn write_at(&mut self, at: u64, from: &[u8]) -> io::Result<()> {
        io::Seek::seek(self, io::SeekFrom::Start(at))?;
        io::Write::write_all(self, from)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

impl<B: Bytes + ?Sized> Bytes for Box<B> {
    fn len(&mut self) -> io::Result<u64> {
        (**self).len()
    }
    fn read_at(&mut self, at: u64, to: &mut [u8]) -> io::Result<()> {
        (**self).read_at(at, to)
    }
    fn write_at(&mut self, at: u64, from: &[u8]) -> io::Result<()> {
        (**self).write_at(at, from)
    }
    fn flush(&mut self) -> io::Result<()> {
        (**self).flush()
    }
}

/// A part of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    pub at: u64,
    pub len: u64,
}

/// The first partition: the records and the key. Within the guest it has a device of its own.
pub struct Records {
    /// Where it begins.
    at: u64,
    pub meta: Meta,
    /// The record that `meta` was read from.
    from: usize,
}

impl Records {
    pub fn read(b: &mut impl Bytes, at: u64) -> Result<Records, Refusal> {
        let mut found = [None; 2];
        for (m, r) in found.iter_mut().zip(RECORDS) {
            let mut one = [0; SECTOR as usize];
            // One that cannot be read is as good as a damaged one, as long as there is the other.
            *m = b.read_at(at + r, &mut one).ok().and_then(|()| Meta::from_bytes(&one));
        }
        match newest(found) {
            Some((from, meta)) => Ok(Records { at, meta, from }),
            None => bad("both records of BOOT_META are damaged"),
        }
    }

    /// Lets `next` be the one that counts. The record that has counted so far stays as it is.
    pub fn commit(&mut self, b: &mut impl Bytes, next: Meta) -> io::Result<()> {
        assert!(next.seq == self.meta.seq + 1);
        b.write_at(self.at + RECORDS[1 - self.from], &next.to_bytes())?;
        b.flush()?;
        (self.meta, self.from) = (next, 1 - self.from);
        Ok(())
    }
}

/// The key whose signatures count here.
pub fn trusted(b: &mut impl Bytes, at: u64) -> Result<PublicKey, Refusal> {
    let mut k = [0; 36];
    b.read_at(at + TRUST, &mut k)?;
    if crc32c(&k[..32]).to_le_bytes() == k[32..] { Ok(PublicKey(field(&k, 0))) } else { bad("the public key on the disk is damaged") }
}

/// A whole disk, from outside.
pub struct Disk<B> {
    pub bytes: B,
    pub parts: [Region; 4],
    pub records: Records,
    pub trust: PublicKey,
}

impl<B: Bytes> Disk<B> {
    pub fn open(mut bytes: B) -> Result<Disk<B>, Refusal> {
        let mut first = [0; SECTOR as usize];
        bytes.read_at(0, &mut first)?;
        let len = bytes.len()?;
        let number = |at: usize| u32::from_le_bytes(field(&first, at)) as u64 * SECTOR;
        let parts = std::array::from_fn(|i| Region { at: number(446 + 16 * i + 8), len: number(446 + 16 * i + 12) });
        let sound = |p: &Region| p.at > 0 && p.len > 0 && p.at + p.len <= len;
        let in_order = parts.windows(2).all(|w| w[0].at + w[0].len <= w[1].at);
        if first[510..] != [0x55, 0xaa] || !parts.iter().all(sound) || !in_order || parts[0].len < META_LEN || parts[1].len != parts[2].len {
            return bad("this is no disk with two slots");
        }
        let records = Records::read(&mut bytes, parts[0].at)?;
        let trust = trusted(&mut bytes, parts[0].at)?;
        Ok(Disk { bytes, parts, records, trust })
    }

    pub fn slot(&self, slot: u8) -> Region {
        self.parts[1 + slot as usize]
    }

    pub fn commit(&mut self, next: Meta) -> io::Result<()> {
        self.records.commit(&mut self.bytes, next)
    }
}

/// Writes what comes before the slots, and says where the four partitions are. Everything else must read as zeros.
pub fn lay_out(b: &mut impl Bytes, slot: u64, data: u64, trust: PublicKey, meta: Meta) -> io::Result<[Region; 4]> {
    let mut at = META_LEN;
    let parts = [META_LEN, slot, slot, data].map(|len| {
        let r = Region { at, len };
        at += len;
        r
    });
    let mut first = [0; SECTOR as usize];
    first[440..444].copy_from_slice(b"ONDL");
    first[510..].copy_from_slice(&[0x55, 0xaa]);
    for (i, p) in parts.iter().enumerate() {
        let sectors = |n: u64| u32::try_from(n / SECTOR).map_err(|_| io::Error::other("a partition table cannot describe more than 2 TiB"));
        let entry = &mut first[446 + 16 * i..][..16];
        entry[1..8].copy_from_slice(&[0xfe, 0xff, 0xff, KIND, 0xfe, 0xff, 0xff]);
        entry[8..12].copy_from_slice(&sectors(p.at)?.to_le_bytes());
        entry[12..].copy_from_slice(&sectors(p.len)?.to_le_bytes());
    }
    b.write_at(0, &first)?;
    b.write_at(parts[0].at + RECORDS[0], &meta.to_bytes())?;
    let mut key = trust.0.to_vec();
    key.extend(crc32c(&trust.0).to_le_bytes());
    b.write_at(parts[0].at + TRUST, &key)?;
    Ok(parts)
}
