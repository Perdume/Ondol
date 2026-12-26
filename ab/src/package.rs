//! A package: a header with a signature, a kernel and a system. In a slot it lies as it came.

use crate::disk::{Bytes, Region};
use crate::key::{PublicKey, SecretKey};
use crate::sha256::Sha256;
use crate::{BLOCK, Refusal, bad, field, u64_at};
use std::io;

const MAGIC: &[u8; 8] = b"ONDOLPK1";
/// Before the header in what is signed, so that no signature for something else fits.
const DOMAIN: &[u8] = b"ondol package v1\n";
const SIGNATURE: usize = BLOCK as usize - 64;
const PIECE: usize = 1 << 20;

/// A kernel or a system: so many bytes with this hash.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Part {
    pub len: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Header {
    pub security: u64,
    pub version: String,
    pub kernel: Part,
    pub system: Part,
}

fn padded(len: u64) -> u64 {
    len.next_multiple_of(BLOCK)
}

fn message(head: &[u8]) -> Vec<u8> {
    [DOMAIN, &head[..SIGNATURE]].concat()
}

impl Header {
    pub fn to_bytes(&self, key: &SecretKey) -> Result<[u8; BLOCK as usize], Refusal> {
        let version = self.version.as_bytes();
        if version.is_empty() || version.len() > 32 || self.version.chars().any(|c| c.is_control()) {
            return bad("a version has 1 to 32 bytes and no control characters");
        }
        let mut b = [0; BLOCK as usize];
        b[..8].copy_from_slice(MAGIC);
        b[8..16].copy_from_slice(&self.security.to_le_bytes());
        b[16..16 + version.len()].copy_from_slice(version);
        for (at, part) in [(48, self.kernel), (88, self.system)] {
            b[at..at + 8].copy_from_slice(&part.len.to_le_bytes());
            b[at + 8..at + 40].copy_from_slice(&part.sha256);
        }
        let signature = key.sign(&message(&b));
        b[SIGNATURE..].copy_from_slice(&signature);
        Ok(b)
    }

    /// Nothing in it is looked at before the signature is good.
    pub fn from_bytes(b: &[u8; BLOCK as usize], key: &PublicKey) -> Result<Header, Refusal> {
        if b[..8] != *MAGIC {
            return bad("this is no package");
        }
        if !key.is_signed(&message(b), &field(b, SIGNATURE)) {
            return bad("it is not signed by the one whom this system trusts");
        }
        let part = |at: usize| Part { len: u64_at(b, at), sha256: field(b, at + 8) };
        let (kernel, system) = (part(48), part(88));
        let version = b[16..48].split(|b| *b == 0).next().unwrap_or_default();
        const MOST: u64 = 1 << 40;
        match String::from_utf8(version.to_vec()) {
            Ok(version) if (1..MOST).contains(&kernel.len) && (1..MOST).contains(&system.len) && b[128..SIGNATURE].iter().all(|b| *b == 0) => {
                Ok(Header { security: u64_at(b, 8), version, kernel, system })
            }
            _ => bad("its header makes no sense"),
        }
    }

    pub fn kernel_at(&self) -> u64 {
        BLOCK
    }

    pub fn system_at(&self) -> u64 {
        BLOCK + padded(self.kernel.len)
    }

    pub fn len(&self) -> u64 {
        self.system_at() + padded(self.system.len)
    }
}

/// The hash of a region.
pub fn hash(b: &mut impl Bytes, r: Region) -> io::Result<[u8; 32]> {
    let mut h = Sha256::default();
    read_all(b, r, |piece| {
        h.update(piece);
        Ok(())
    })?;
    Ok(h.finish())
}

fn read_all(b: &mut impl Bytes, r: Region, mut to: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
    let mut piece = vec![0; PIECE.min(r.len as usize)];
    let mut at = 0;
    while at < r.len {
        let n = (r.len - at).min(PIECE as u64) as usize;
        b.read_at(r.at + at, &mut piece[..n])?;
        to(&piece[..n])?;
        at += n as u64;
    }
    Ok(())
}

/// One whose header is good, wherever it lies.
pub struct Package {
    pub header: Header,
    /// Its first byte, and how many there are for it.
    pub place: Region,
}

impl Package {
    pub fn open(b: &mut impl Bytes, place: Region, key: &PublicKey) -> Result<Package, Refusal> {
        if place.len < BLOCK {
            return bad("this is no package");
        }
        let mut head = [0; BLOCK as usize];
        b.read_at(place.at, &mut head)?;
        let header = Header::from_bytes(&head, key)?;
        if header.len() > place.len {
            return bad("its end is missing");
        }
        Ok(Package { header, place })
    }

    fn region(&self, at: u64, len: u64) -> Region {
        Region { at: self.place.at + at, len }
    }

    pub fn kernel(&self) -> Region {
        self.region(self.header.kernel_at(), self.header.kernel.len)
    }

    pub fn system(&self) -> Region {
        self.region(self.header.system_at(), self.header.system.len)
    }

    /// Is all of it what was signed?
    pub fn check(&self, b: &mut impl Bytes) -> Result<(), Refusal> {
        for (what, region, part) in [("kernel", self.kernel(), self.header.kernel), ("system", self.system(), self.header.system)] {
            if hash(b, region)? != part.sha256 {
                return bad(format!("its {what} is not the one that was signed"));
            }
            let mut rest = vec![0; (padded(part.len) - part.len) as usize];
            b.read_at(region.at + region.len, &mut rest)?;
            if rest.iter().any(|b| *b != 0) {
                return bad(format!("there is something behind its {what} that was not signed"));
            }
        }
        Ok(())
    }

    /// Writes it to the beginning of `slot`. It is read once more for that, so it may have become another: then
    /// the answer is an error, and what lies there must not be used.
    pub fn copy(&self, from: &mut impl Bytes, to: &mut impl Bytes, slot: Region) -> Result<(), Refusal> {
        let whole = Region { at: self.place.at, len: self.header.len() };
        if whole.len > slot.len {
            return bad("it does not fit in a slot");
        }
        let mut at = slot.at;
        read_all(from, whole, |piece| {
            to.write_at(at, piece)?;
            at += piece.len() as u64;
            Ok(())
        })?;
        to.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::{Disk, lay_out};
    use crate::meta::Meta;

    impl Bytes for Vec<u8> {
        fn len(&mut self) -> io::Result<u64> {
            Ok(Vec::len(self) as u64)
        }
        fn read_at(&mut self, at: u64, to: &mut [u8]) -> io::Result<()> {
            let from = self.get(at as usize..at as usize + to.len()).ok_or(io::ErrorKind::UnexpectedEof)?;
            to.copy_from_slice(from);
            Ok(())
        }
        fn write_at(&mut self, at: u64, from: &[u8]) -> io::Result<()> {
            self.get_mut(at as usize..at as usize + from.len()).ok_or(io::ErrorKind::StorageFull)?.copy_from_slice(from);
            Ok(())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn key(first: char) -> SecretKey {
        let text = format!("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI{first}zNCJso/5banbbDRuwRTg9bijGfNaumJNqM9u1PuKb7\n-----END PRIVATE KEY-----");
        SecretKey::from_pem(&text).ok().unwrap()
    }

    fn package(security: u64) -> Vec<u8> {
        let (kernel, system) = (vec![7u8; 5000], vec![9u8; 12288]);
        let part = |b: &[u8]| Part { len: b.len() as u64, sha256: hash(&mut b.to_vec(), Region { at: 0, len: b.len() as u64 }).unwrap() };
        let h = Header { security, version: "4.1".into(), kernel: part(&kernel), system: part(&system) };
        let mut b = h.to_bytes(&key('E')).ok().unwrap().to_vec();
        b.extend(kernel);
        b.resize(12288, 0);
        b.extend(system);
        assert_eq!(b.len() as u64, h.len());
        b
    }

    fn check(b: &mut Vec<u8>, key: &SecretKey) -> Result<(), Refusal> {
        let place = Region { at: 0, len: b.as_slice().len() as u64 };
        Package::open(b, place, &key.public())?.check(b)
    }

    #[test]
    fn any_change_is_noticed() {
        let good = package(3);
        check(&mut good.clone(), &key('E')).unwrap();
        assert!(check(&mut good.clone(), &key('F')).is_err());
        for at in (0..4096).step_by(37).chain(4032..4096).chain((4096..24576).step_by(491)) {
            let mut b = good.clone();
            b[at] ^= 1 << (at % 8);
            assert!(check(&mut b, &key('E')).is_err(), "{at}");
        }
        for len in [0, 100, 4095, 4096, 12288, 24575] {
            assert!(check(&mut good[..len].to_vec(), &key('E')).is_err(), "{len}");
        }
    }

    #[test]
    fn a_disk() {
        const MIB: u64 = 1 << 20;
        let mut b = vec![0; 9 * MIB as usize];
        assert!(Disk::open(b.clone()).is_err());
        let parts = lay_out(&mut b, 2 * MIB, 3 * MIB, key('E').public(), Meta::first(3)).unwrap();
        assert_eq!(parts[3], Region { at: 6 * MIB, len: 3 * MIB });
        let mut d = Disk::open(b).ok().unwrap();
        assert_eq!((d.parts, d.trust, d.records.meta), (parts, key('E').public(), Meta::first(3)));
        let mut p = package(4);
        let place = Region { at: 0, len: p.len() as u64 };
        let one = Package::open(&mut p, place, &d.trust).ok().unwrap();
        let slot = d.slot(1);
        one.copy(&mut p, &mut d.bytes, slot).unwrap();
        for step in 0..5 {
            let next = if step % 2 == 0 { d.records.meta.installed() } else { d.records.meta.given_up() };
            d.commit(next).unwrap();
            d = Disk::open(d.bytes).ok().unwrap();
            assert_eq!(d.records.meta, next);
        }
        let there = Package::open(&mut d.bytes, slot, &d.trust).ok().unwrap();
        there.check(&mut d.bytes).unwrap();
        assert_eq!(there.header, one.header);
        // The newer record is damaged: the one before it counts.
        let (at, before) = (d.parts[0].at as usize, d.records.meta.seq - 1);
        let newer = if Meta::from_bytes(&d.bytes[at..at + 512]).unwrap().seq > before { at } else { at + 65536 };
        d.bytes[newer + 20] ^= 1;
        assert_eq!(Disk::open(d.bytes.clone()).ok().unwrap().records.meta.seq, before);
        d.bytes[at] = 0;
        d.bytes[at + 65536] = 0;
        assert!(Disk::open(d.bytes).is_err());
    }
}
