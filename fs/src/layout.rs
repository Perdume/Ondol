//! What the blocks look like on the disk. Everything is little-endian. See docs/FS.md, section 2.

use crate::crc::{crc, crc_for};
use crate::fs::Format;
use crate::types::*;

pub(crate) type Block = [u8; BLOCK];

const SUPER_MAGIC: &[u8; 8] = b"ONDOLFS1";
const HEAD_MAGIC: &[u8; 8] = b"ONDOLJHD";
const TXN_MAGIC: &[u8; 8] = b"ONDOLTXN";
const COMMIT_MAGIC: &[u8; 8] = b"ONDOLCMT";
/// Version 1 had no commit blocks.
const VERSION: u32 = 2;

pub(crate) const MIN_BLOCKS: u64 = 1024;
pub(crate) const MAX_BLOCKS: u64 = 4 << 20;
const BITS_PER_BLOCK: u32 = 8 * BLOCK as u32;

pub(crate) fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn get64(b: &[u8], at: usize) -> u64 {
    get32(b, at) as u64 | (get32(b, at + 4) as u64) << 32
}
pub(crate) fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------- superblock

/// Where everything is. Fixed when the filesystem is made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Geometry {
    pub blocks: u32,
    pub log_start: u32,
    pub log_len: u32,
    pub map_start: u32,
    pub map_len: u32,
    pub table_start: u32,
    pub table_len: u32,
    pub inodes: u32,
    pub data_start: u32,
    pub uuid: [u8; 16],
}

pub(crate) const HEADS: u32 = 1;
const LOG_START: u32 = 3;

/// Most file blocks one write operation covers.
pub(crate) const CHUNK: u64 = 64;
/// Blocks such an operation may add. Between two of the trees of pointer blocks, or in the middle
/// of the last, it needs five of them.
pub(crate) const WRITE_BLOCKS: usize = CHUNK as usize + 5;

impl Geometry {
    pub fn choose(disk_blocks: u64, o: &Format) -> Option<Geometry> {
        if disk_blocks < MIN_BLOCKS {
            return None;
        }
        let blocks = disk_blocks.min(MAX_BLOCKS) as u32;
        let log_len = o.journal.unwrap_or((blocks / 16).clamp(256, 2048));
        let table_len = o.inodes.unwrap_or(blocks / 4).clamp(64, 1 << 24).div_ceil(INODES_PER_BLOCK);
        Self::build(blocks, log_len, table_len, o.uuid)
    }

    fn build(blocks: u32, log_len: u32, table_len: u32, uuid: [u8; 16]) -> Option<Geometry> {
        let map_len = blocks.div_ceil(BITS_PER_BLOCK);
        let map_start = LOG_START.checked_add(log_len)?;
        let table_start = map_start.checked_add(map_len)?;
        let data_start = table_start.checked_add(table_len)?;
        let inodes = table_len.checked_mul(INODES_PER_BLOCK)?;
        let fits = data_start.checked_add(8)? < blocks;
        let g = Geometry {
            blocks,
            log_start: LOG_START,
            log_len,
            map_start,
            map_len,
            table_start,
            table_len,
            inodes,
            data_start,
            uuid,
        };
        (fits && log_len >= 256 && g.max_txn() >= g.largest_operation() && table_len > 0).then_some(g)
    }

    pub fn encode(&self, now: i64, b: &mut Block) {
        b.fill(0);
        b[..8].copy_from_slice(SUPER_MAGIC);
        let words = [
            VERSION,
            BLOCK as u32,
            self.blocks,
            self.log_start,
            self.log_len,
            self.map_start,
            self.map_len,
            self.table_start,
            self.table_len,
            self.inodes,
            self.data_start,
        ];
        for (i, w) in words.into_iter().enumerate() {
            put32(b, 8 + 4 * i, w);
        }
        b[56..72].copy_from_slice(&self.uuid);
        put64(b, 72, now as u64);
        let c = crc(&b[..124]);
        put32(b, 124, c);
    }

    pub fn decode(b: &Block, disk_blocks: u64) -> Option<Geometry> {
        if &b[..8] != SUPER_MAGIC || get32(b, 124) != crc(&b[..124]) || get32(b, 8) != VERSION || get32(b, 12) != BLOCK as u32 {
            return None;
        }
        let mut uuid = [0; 16];
        uuid.copy_from_slice(&b[56..72]);
        let blocks = get32(b, 16);
        if blocks as u64 > disk_blocks || (blocks as u64) < MIN_BLOCKS || blocks as u64 > MAX_BLOCKS {
            return None;
        }
        let g = Self::build(blocks, get32(b, 24), get32(b, 40), uuid)?;
        let same = [g.log_start, g.log_len, g.map_start, g.map_len, g.table_start, g.table_len, g.inodes, g.data_start];
        (0..8).all(|i| get32(b, 20 + 4 * i) == same[i]).then_some(g)
    }

    /// Most block copies in one transaction. Two of the largest fit in the log.
    pub fn max_txn(&self) -> usize {
        (self.log_len as usize / 2).saturating_sub(2).min(500)
    }

    /// Most blocks one operation changes. See the table in docs/FS.md, section 3.
    pub fn largest_operation(&self) -> usize {
        let map = self.map_len as usize;
        (WRITE_BLOCKS + map.min(WRITE_BLOCKS) + 2).max(map + 24)
    }

    /// Whether a block belongs to a file or directory.
    pub fn is_data(&self, b: u32) -> bool {
        b >= self.data_start && b < self.blocks - 1
    }

    /// Table block and byte offset of an inode.
    pub fn inode_at(&self, ino: Ino) -> (u32, usize) {
        let k = ino - 1;
        (self.table_start + k / INODES_PER_BLOCK, (k % INODES_PER_BLOCK) as usize * INODE)
    }
}

// ---------------------------------------------------------------- log

/// One of the two log heads. The valid one with the larger `turn` counts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Head {
    pub turn: u64,
    pub seq: u64,
    pub tail: u32,
}

impl Head {
    pub fn encode(&self, uuid: &[u8; 16], b: &mut Block) {
        b.fill(0);
        b[..8].copy_from_slice(HEAD_MAGIC);
        b[8..24].copy_from_slice(uuid);
        put64(b, 24, self.turn);
        put64(b, 32, self.seq);
        put32(b, 40, self.tail);
        let c = crc(&b[..124]);
        put32(b, 124, c);
    }

    pub fn decode(b: &Block, g: &Geometry) -> Option<Head> {
        let ok = &b[..8] == HEAD_MAGIC && b[8..24] == g.uuid && get32(b, 124) == crc(&b[..124]);
        let h = Head { turn: get64(b, 24), seq: get64(b, 32), tail: get32(b, 40) };
        (ok && h.tail < g.log_len).then_some(h)
    }
}

const TXN_LIST: usize = 64;
const SEAL: usize = BLOCK - 4;

/// Fills the first block of a transaction. `copies` is (home block, checksum).
pub(crate) fn encode_txn(uuid: &[u8; 16], seq: u64, now: i64, copies: impl ExactSizeIterator<Item = (u32, u32)>, b: &mut Block) {
    b.fill(0);
    b[..8].copy_from_slice(TXN_MAGIC);
    b[8..24].copy_from_slice(uuid);
    put64(b, 24, seq);
    put32(b, 32, copies.len() as u32);
    put64(b, 40, now as u64);
    for (i, (home, sum)) in copies.enumerate() {
        put32(b, TXN_LIST + 8 * i, home);
        put32(b, TXN_LIST + 8 * i + 4, sum);
    }
    let c = crc(&b[..SEAL]);
    put32(b, SEAL, c);
}

/// The number of copies, if this is the first block of transaction `seq`.
pub(crate) fn decode_txn(b: &Block, g: &Geometry, seq: u64) -> Option<usize> {
    let ok = &b[..8] == TXN_MAGIC && b[8..24] == g.uuid && get64(b, 24) == seq && get32(b, SEAL) == crc(&b[..SEAL]);
    let n = get32(b, 32) as usize;
    (ok && n >= 1 && n <= g.max_txn()).then_some(n)
}

/// Fills the block that makes a transaction count. It seals the first block, and that one all the
/// copies. What matters is in one sector, so it is there or it is not.
pub(crate) fn encode_commit(txn: &Block, b: &mut Block) {
    b.fill(0);
    b[..8].copy_from_slice(COMMIT_MAGIC);
    b[8..36].copy_from_slice(&txn[8..36]);
    put32(b, 36, get32(txn, SEAL));
    b[40..48].copy_from_slice(&txn[40..48]);
    let c = crc(&b[..124]);
    put32(b, 124, c);
}

/// Whether this is the commit block that belongs to the first block of a transaction.
pub(crate) fn commits(b: &Block, txn: &Block) -> bool {
    let sealed = &b[..8] == COMMIT_MAGIC && get32(b, 124) == crc(&b[..124]);
    sealed && b[8..36] == txn[8..36] && get32(b, 36) == get32(txn, SEAL)
}

/// Home block and checksum of copy `i`.
pub(crate) fn txn_copy(b: &Block, i: usize) -> (u32, u32) {
    (get32(b, TXN_LIST + 8 * i), get32(b, TXN_LIST + 8 * i + 4))
}

// ---------------------------------------------------------------- inodes

pub(crate) const INODE: usize = 256;
pub(crate) const INODES_PER_BLOCK: u32 = (BLOCK / INODE) as u32;
pub(crate) const DIRECT: usize = 12;
pub(crate) const FANOUT: usize = BLOCK / 4;
pub(crate) const INLINE_LINK: usize = 132;
/// Trees of pointer blocks in an inode. Tree `t` has `t + 1` levels of them.
pub(crate) const TREES: usize = 3;
/// Most blocks in a file.
pub(crate) const FILE_BLOCKS: u64 = (DIRECT + FANOUT + FANOUT * FANOUT + FANOUT * FANOUT * FANOUT) as u64;

#[derive(Clone, Copy)]
pub(crate) struct Inode {
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub blocks: u32,
    pub generation: u32,
    pub parent: Ino,
    pub rdev: u32,
    pub direct: [u32; DIRECT],
    /// On the disk the last one is in the place of `link`, so a symbolic link has none.
    pub tree: [u32; TREES],
    pub link: [u8; INLINE_LINK],
}

impl Inode {
    pub const FREE: Inode = Inode {
        mode: 0,
        nlink: 0,
        uid: 0,
        gid: 0,
        size: 0,
        atime: 0,
        mtime: 0,
        ctime: 0,
        blocks: 0,
        generation: 0,
        parent: 0,
        rdev: 0,
        direct: [0; DIRECT],
        tree: [0; TREES],
        link: [0; INLINE_LINK],
    };

    pub fn kind(&self) -> u32 {
        self.mode & S_IFMT
    }
    pub fn is_dir(&self) -> bool {
        self.kind() == S_IFDIR
    }
    /// Blocks the size covers, holes included.
    pub fn span(&self) -> u64 {
        self.size.div_ceil(BLOCK as u64)
    }

    pub fn decode(b: &[u8]) -> Inode {
        let mut n = Inode {
            mode: get32(b, 0),
            nlink: get32(b, 4),
            uid: get32(b, 8),
            gid: get32(b, 12),
            size: get64(b, 16),
            atime: get64(b, 24) as i64,
            mtime: get64(b, 32) as i64,
            ctime: get64(b, 40) as i64,
            blocks: get32(b, 48),
            generation: get32(b, 52),
            parent: get32(b, 56),
            rdev: get32(b, 60),
            tree: [get32(b, 112), get32(b, 116), 0],
            ..Inode::FREE
        };
        for (i, d) in n.direct.iter_mut().enumerate() {
            *d = get32(b, 64 + 4 * i);
        }
        if n.kind() == S_IFLNK {
            n.link.copy_from_slice(&b[120..252]);
        } else {
            n.tree[2] = get32(b, 120);
        }
        n
    }

    pub fn encode(&self, ino: Ino, b: &mut [u8]) {
        for (at, v) in [(0, self.mode), (4, self.nlink), (8, self.uid), (12, self.gid), (48, self.blocks), (52, self.generation)] {
            put32(b, at, v);
        }
        for (at, v) in [(56, self.parent), (60, self.rdev), (112, self.tree[0]), (116, self.tree[1])] {
            put32(b, at, v);
        }
        for (at, v) in [(16, self.size), (24, self.atime as u64), (32, self.mtime as u64), (40, self.ctime as u64)] {
            put64(b, at, v);
        }
        for (i, d) in self.direct.iter().enumerate() {
            put32(b, 64 + 4 * i, *d);
        }
        b[120..252].copy_from_slice(&self.link);
        if self.kind() != S_IFLNK {
            put32(b, 120, self.tree[2]);
        }
        let c = crc_for(ino, &b[..252]);
        put32(b, 252, c);
    }
}

/// Whether every inode in a table block is intact. `first` is the number of the first one.
pub(crate) fn table_block_ok(first: Ino, b: &Block) -> bool {
    b.chunks_exact(INODE).zip(first..).all(|(i, ino)| get32(i, 252) == crc_for(ino, &i[..252]) || i.iter().all(|&x| x == 0))
}

// ---------------------------------------------------------------- directories

const SLOT: usize = 264;
pub(crate) const SLOTS: usize = 15;

/// The entry in a slot: inode, `DT_*` type, name.
pub(crate) fn slot(b: &Block, i: usize) -> Option<(Ino, u8, &[u8])> {
    let s = &b[i * SLOT..][..SLOT];
    let ino = get32(s, 0);
    (ino != 0).then(|| (ino, s[4], &s[8..8 + s[5] as usize]))
}

/// Overwrites a slot and reseals the block. `None` clears it.
pub(crate) fn set_slot(dir: Ino, b: &mut Block, i: usize, entry: Option<(Ino, u8, &[u8])>) {
    let s = &mut b[i * SLOT..][..SLOT];
    s.fill(0);
    if let Some((ino, kind, name)) = entry {
        put32(s, 0, ino);
        s[4] = kind;
        s[5] = name.len() as u8;
        s[8..8 + name.len()].copy_from_slice(name);
    }
    seal_dir(dir, b);
}

pub(crate) fn seal_dir(dir: Ino, b: &mut Block) {
    let c = crc_for(dir, &b[..SEAL]);
    put32(b, SEAL, c);
}

pub(crate) fn dir_block_ok(dir: Ino, b: &Block) -> bool {
    get32(b, SEAL) == crc_for(dir, &b[..SEAL])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Flipping any bit of what a record says must make it invalid.
    fn every_bit_counts(b: &mut Block, used: core::ops::Range<usize>, valid: &dyn Fn(&Block) -> bool) {
        assert!(valid(b));
        for at in used {
            for bit in 0..8 {
                b[at] ^= 1 << bit;
                assert!(!valid(b), "bit {bit} of byte {at} does not matter");
                b[at] ^= 1 << bit;
            }
        }
    }

    #[test]
    fn damaged_records_are_not_accepted() {
        let g = Geometry::choose(8192, &Format { uuid: [7; 16], ..Default::default() }).unwrap();
        let mut b = [0; BLOCK];
        g.encode(5, &mut b);
        every_bit_counts(&mut b, 0..128, &|b| Geometry::decode(b, 8192).is_some());
        Head { turn: 3, seq: 400, tail: 17 }.encode(&g.uuid, &mut b);
        every_bit_counts(&mut b, 0..128, &|b| Head::decode(b, &g).is_some());
        encode_txn(&g.uuid, 400, 6, (0..200).map(|i| (3000 + i, i * 77)), &mut b);
        every_bit_counts(&mut b, 0..BLOCK, &|b| decode_txn(b, &g, 400).is_some());
        assert!(decode_txn(&b, &g, 399).is_none() && decode_txn(&b, &g, 401).is_none());
        let other = Geometry { uuid: [8; 16], ..g };
        assert!(decode_txn(&b, &other, 400).is_none());
        let txn = b;
        encode_commit(&txn, &mut b);
        every_bit_counts(&mut b, 0..128, &|b| commits(b, &txn));
        let mut later = [0; BLOCK];
        encode_txn(&g.uuid, 401, 6, (0..200).map(|i| (3000 + i, i * 77)), &mut later);
        assert!(!commits(&b, &later));
        encode_txn(&g.uuid, 400, 6, (0..200).map(|i| (3000 + i, i * 78)), &mut later);
        assert!(!commits(&b, &later), "the same number, but other copies");
    }
}
