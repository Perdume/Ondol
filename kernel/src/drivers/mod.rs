//! The disk: a virtio-blk device on the PCI bus and the partition with the root filesystem.

mod pci;
#[cfg(feature = "selftest")]
mod test;
mod virtio_blk;

#[cfg(feature = "selftest")]
pub use test::disk as selftest;

use crate::mm::Frame;
use crate::sync::Once;
use ondol_fs::{Disk, Io};
use virtio_blk::{Op, device};

/// Marks our partition in the partition table (docs/BOOT.md).
const PARTITION_TYPE: u8 = 0x7f;

/// The part of the disk that holds the root filesystem, in blocks of 4096 bytes.
#[derive(Clone, Copy)]
pub struct Partition {
    first: u64,
    blocks: u64,
}

static ROOT_DISK: Once<Partition> = Once::new();

impl Partition {
    /// The place on the disk of `count` blocks from `at` on.
    fn locate(&self, at: u64, count: usize) -> Result<u64, Io> {
        let end = at.checked_add(count as u64).ok_or(Io)?;
        if end <= self.blocks { Ok(self.first + at) } else { Err(Io) }
    }
}

impl Disk<Frame> for Partition {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&self, at: u64, pages: &[Frame]) -> Result<(), Io> {
        let first = self.locate(at, pages.len())?;
        device().transfer(Op::Read, pages.len(), |i| (first + i as u64, pages[i].pa()))
    }

    fn write(&self, pages: &[(u64, Frame)]) -> Result<(), Io> {
        for (at, _) in pages {
            self.locate(*at, 1)?;
        }
        device().transfer(Op::Write, pages.len(), |i| (self.first + pages[i].0, pages[i].1.pa()))
    }

    fn flush(&self) -> Result<(), Io> {
        device().flush()
    }
}

/// Starts the disk and finds the partition. Must run in a task, because it waits for the disk.
pub fn init() {
    if let Err(why) = virtio_blk::init() {
        panic!("cannot use the disk: {why}");
    }
    device().describe();
    let sector = Frame::zeroed().expect("no memory to read the partition table");
    device().transfer(Op::Read, 1, |_| (0, sector.pa())).expect("cannot read the partition table");
    match partition(sector.bytes(), device().blocks) {
        Ok(p) => ROOT_DISK.set(p),
        Err(why) => panic!("no root partition: {why}"),
    }
}

pub fn root_disk() -> Partition {
    *ROOT_DISK
}

/// Reads the first entry of the partition table.
fn partition(block: &[u8; 4096], disk_blocks: u64) -> Result<Partition, &'static str> {
    let sector_count = |at: usize| u32::from_le_bytes(block[at..at + 4].try_into().unwrap()) as u64;
    let (first, sectors) = (sector_count(454), sector_count(458));
    if block[510..512] != [0x55, 0xaa] || block[450] != PARTITION_TYPE {
        return Err("the first partition is not ours");
    }
    if !first.is_multiple_of(8) {
        return Err("it does not start at a multiple of 4096 bytes");
    }
    let p = Partition { first: first / 8, blocks: sectors / 8 };
    if p.first == 0 || p.blocks == 0 || p.first + p.blocks > disk_blocks {
        return Err("it does not fit on the disk");
    }
    Ok(p)
}

/// The network card, if there is one.
pub fn network_card() -> Option<alloc::sync::Arc<dyn crate::net::Nic>> {
    None
}
