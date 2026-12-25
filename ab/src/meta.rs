//! `BOOT_META`: which slot starts next, with which data. Two records take turns, so that a change is one write
//! of one sector and there is always a good one.

use crate::crc32c::crc32c;
use crate::u64_at;

const MAGIC: &[u8; 8] = b"ONDOLBM1";
const NONE: u8 = 0xff;
const CHECK: usize = 252;
/// How often a new system may try to come up.
pub const TRIES: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Meta {
    /// The higher one counts.
    pub seq: u64,
    /// The slot that has proven itself: 0 is A, 1 is B.
    pub active: u8,
    /// The one that may prove itself next. Never the active one.
    pub pending: Option<u8>,
    pub tries: u8,
    /// The data of `active`, and what `pending` will have.
    pub epoch: u64,
    pub pending_epoch: u64,
    /// Nothing older will ever start again.
    pub min_security: u64,
}

pub fn slot_name(slot: u8) -> &'static str {
    if slot == 0 { "A" } else { "B" }
}

impl Meta {
    /// What a disk begins with: a system in slot A, and the first epoch of data.
    pub fn first(security: u64) -> Meta {
        Meta { seq: 1, active: 0, pending: None, tries: 0, epoch: 1, pending_epoch: 0, min_security: security }
    }

    /// None if it is damaged, or never came from here.
    pub fn from_bytes(b: &[u8]) -> Option<Meta> {
        let b = b.get(..CHECK + 4)?;
        if b[..8] != *MAGIC || crc32c(&b[..CHECK]).to_le_bytes() != b[CHECK..] {
            return None;
        }
        let m = Meta {
            seq: u64_at(b, 8),
            active: b[16],
            pending: (b[17] != NONE).then_some(b[17]),
            tries: b[18],
            epoch: u64_at(b, 24),
            pending_epoch: u64_at(b, 32),
            min_security: u64_at(b, 40),
        };
        let ok = m.active <= 1 && m.pending.is_none_or(|p| p == m.other()) && m.epoch > 0 && (m.pending.is_none() || m.pending_epoch > m.epoch);
        ok.then_some(m)
    }

    /// What matters is in the first sector, and disks write a sector as a whole.
    pub fn to_bytes(&self) -> [u8; 4096] {
        let mut b = [0; 4096];
        b[..8].copy_from_slice(MAGIC);
        b[8..16].copy_from_slice(&self.seq.to_le_bytes());
        b[16..19].copy_from_slice(&[self.active, self.pending.unwrap_or(NONE), self.tries]);
        b[24..32].copy_from_slice(&self.epoch.to_le_bytes());
        b[32..40].copy_from_slice(&self.pending_epoch.to_le_bytes());
        b[40..48].copy_from_slice(&self.min_security.to_le_bytes());
        let check = crc32c(&b[..CHECK]);
        b[CHECK..CHECK + 4].copy_from_slice(&check.to_le_bytes());
        b
    }

    /// The slot that is free for a new system.
    pub fn other(&self) -> u8 {
        self.active ^ 1
    }

    fn next(self) -> Meta {
        Meta { seq: self.seq + 1, ..self }
    }

    /// There is a new system in the other slot.
    pub fn installed(self) -> Meta {
        Meta { pending: Some(self.other()), tries: TRIES, pending_epoch: self.epoch + 1, ..self.next() }
    }

    /// It is about to be tried once more. None if it has had its chances.
    pub fn tried(self) -> Option<Meta> {
        self.pending?;
        Some(Meta { tries: self.tries.checked_sub(1)?, ..self.next() })
    }

    /// Everything stays as it was before the installation.
    pub fn given_up(self) -> Meta {
        Meta { pending: None, tries: 0, pending_epoch: 0, ..self.next() }
    }

    /// The new system works. The slot, its data and what is too old from now on change together. None if there is
    /// no new system.
    pub fn confirmed(self, security: u64) -> Option<Meta> {
        let active = self.pending?;
        let min_security = self.min_security.max(security);
        Some(Meta { active, epoch: self.pending_epoch, min_security, ..self.given_up() })
    }
}

/// The number of the record that counts, and what it says. None if both are damaged.
pub fn newest(records: [Option<Meta>; 2]) -> Option<(usize, Meta)> {
    records.into_iter().enumerate().filter_map(|(i, m)| Some((i, m?))).max_by_key(|(_, m)| m.seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_life() {
        let m = Meta::first(5);
        assert_eq!(m.tried(), None);
        assert_eq!(m.confirmed(9), None);
        let m = m.installed();
        assert_eq!(m, Meta { seq: 2, active: 0, pending: Some(1), tries: 3, epoch: 1, pending_epoch: 2, min_security: 5 });
        let one = m.tried().unwrap();
        assert_eq!((one.tries, one.seq), (2, 3));
        assert_eq!(one.tried().unwrap().tried().unwrap().tried(), None);
        assert_eq!(one.given_up(), Meta { seq: 4, ..Meta::first(5) });
        let done = one.confirmed(6).unwrap();
        assert_eq!(done, Meta { seq: 4, active: 1, pending: None, tries: 0, epoch: 2, pending_epoch: 0, min_security: 6 });
        assert_eq!(done.installed().confirmed(3).unwrap().min_security, 6);
    }

    #[test]
    fn on_the_disk() {
        let m = Meta::first(7).installed();
        let b = m.to_bytes();
        assert_eq!(Meta::from_bytes(&b), Some(m));
        assert!(b[256..].iter().all(|b| *b == 0));
        for bit in 0..256 * 8 {
            let mut b = b;
            b[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(Meta::from_bytes(&b), None, "bit {bit}");
        }
        assert_eq!(Meta::from_bytes(&b[..255]), None);
    }

    /// Records with a good check that make no sense.
    #[test]
    fn nonsense() {
        let m = Meta::first(1);
        for bad in [Meta { active: 2, ..m }, Meta { pending: Some(0), pending_epoch: 2, ..m }, Meta { pending: Some(3), pending_epoch: 2, ..m },
            Meta { epoch: 0, ..m }, Meta { pending_epoch: 1, ..m.installed() }]
        {
            assert_eq!(Meta::from_bytes(&bad.to_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn which_one() {
        let (a, b) = (Meta::first(1), Meta::first(1).installed());
        assert_eq!(newest([Some(a), Some(b)]), Some((1, b)));
        assert_eq!(newest([Some(b), Some(a)]), Some((0, b)));
        assert_eq!(newest([None, Some(a)]), Some((1, a)));
        assert_eq!(newest([None, None]), None);
    }
}
