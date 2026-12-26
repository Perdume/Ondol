//! Drivers, and what is on the disks: whole ones, their partitions, and the one with the root filesystem.

mod pci;
#[cfg(feature = "selftest")]
mod test;
mod virtio;
mod virtio_blk;
mod virtio_console;
mod virtio_net;

#[cfg(feature = "selftest")]
pub use test::disk as selftest;

use crate::cmdline;
use crate::mm::Frame;
use crate::sync::Once;
use alloc::vec::Vec;
use core::fmt;
use ondol_fs::{Disk, Io};
pub use virtio_blk::Call;
use virtio_blk::{Device, Op};
pub use virtio_console::{Port, init as channels, port};
pub use virtio_net::network_card;

/// The device number of a disk: this, and 16 for each one before it plus the number of the partition.
pub const MAJOR: u32 = 254;
const MINORS: u32 = 16;
/// The number, among those of its disk, of a system that is only a part of its partition.
const IN_A_SLOT: u32 = 15;
const BLOCK: usize = 4096;

/// A disk or a part of one, in blocks of 4096 bytes.
#[derive(Clone, Copy)]
pub struct Partition {
    device: &'static Device,
    /// The low part of the device number.
    pub minor: u32,
    first: u64,
    blocks: u64,
}

/// By disk: all of it, and then the four partitions that a table can have.
static DISKS: Once<Vec<[Option<Partition>; 5]>> = Once::new();

/// Its name in /dev.
impl fmt::Display for Partition {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.minor % MINORS == IN_A_SLOT {
            return f.write_str("root");
        }
        write!(f, "vd{}", (b'a' + (self.minor / MINORS) as u8) as char)?;
        match self.minor % MINORS {
            0 => Ok(()),
            n => write!(f, "{n}"),
        }
    }
}

impl fmt::Debug for Partition {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Partition {
    /// The place on the disk of `count` blocks from `at` on.
    fn locate(&self, at: u64, count: usize) -> Result<u64, Io> {
        let end = at.checked_add(count as u64).ok_or(Io)?;
        if end <= self.blocks { Ok(self.first + at) } else { Err(Io) }
    }

    pub fn is_read_only(&self) -> bool {
        self.device.read_only
    }

    /// Do they have a block in common?
    pub fn overlaps(&self, o: &Partition) -> bool {
        core::ptr::eq(self.device, o.device) && self.first < o.first + o.blocks && o.first < self.first + self.blocks
    }
}

impl Partition {
    /// The number of the disk that it is on.
    pub fn disk(&self) -> u32 {
        self.minor / MINORS
    }
}

/// For `mm::swap`. Writing goes step by step there, because none of it may sleep or use the heap.
impl Partition {
    /// Keeps what writing needs, for so many tasks that wait for it at the same time. Returns how many
    /// requests are set aside.
    pub fn prepare_for_swap(&self, tasks: usize) -> usize {
        self.device.prepare_for_swap(tasks)
    }

    pub fn done_with_swap(&self) {
        self.device.done_with_swap();
    }

    /// See `virtio_blk::Device::swap_turn`. `get(i)` gives the block of the partition and the
    /// physical address of page `i`.
    pub fn swap_turn(&self, call: &'static Call, count: usize, done: &mut usize, get: impl Fn(usize) -> (u64, u64)) -> (Option<Result<(), Io>>, bool) {
        if (0..count).any(|i| self.locate(get(i).0, 1).is_err()) {
            return (Some(Err(Io)), false);
        }
        self.device.swap_turn(call, count, done, |i| (self.first + get(i).0, get(i).1))
    }

    /// Reads `count` blocks of the partition, whose places `get` gives like for `swap_turn`.
    pub fn swap_read(&self, count: usize, get: impl Fn(usize) -> (u64, u64)) -> Result<(), Io> {
        for i in 0..count {
            self.locate(get(i).0, 1)?;
        }
        self.device.transfer(Op::Read, count, |i| (self.first + get(i).0, get(i).1))
    }

    /// Tells others what a `swap_turn` has found out about their requests.
    pub fn tell_all(&self) {
        self.device.tell_all();
    }

    pub fn wait_for_swap<R>(&self, turn: impl FnMut() -> Option<R>) -> R {
        self.device.wait_for_swap(turn)
    }

    pub fn poke_swappers(&self) {
        self.device.poke_swappers();
    }
}

impl Disk<Frame> for Partition {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&self, at: u64, pages: &[Frame]) -> Result<(), Io> {
        let first = self.locate(at, pages.len())?;
        self.device.transfer(Op::Read, pages.len(), |i| (first + i as u64, pages[i].pa()))
    }

    fn write(&self, pages: &[(u64, Frame)]) -> Result<(), Io> {
        for (at, _) in pages {
            self.locate(*at, 1)?;
        }
        self.device.transfer(Op::Write, pages.len(), |i| (self.first + pages[i].0, pages[i].1.pa()))
    }

    fn flush(&self) -> Result<(), Io> {
        self.device.flush()
    }
}

/// Starts the disks and looks at their partition tables. Must run in a task, because it waits for them.
pub fn init() {
    if let Err(why) = virtio_blk::init() {
        panic!("cannot use the disk: {why}");
    }
    let sector = Frame::zeroed().expect("no memory to read the partition tables");
    let look = |(n, device): (usize, &'static Device)| {
        let whole = Partition { device, minor: n as u32 * MINORS, first: 0, blocks: device.blocks };
        kprintln!("disk: {whole}, {}", device.describe());
        let mut parts = [Some(whole), None, None, None, None];
        if device.transfer(Op::Read, 1, |_| (0, sector.pa())).is_ok() {
            (1..5).for_each(|i| parts[i] = partition(sector.bytes(), &whole, i));
        }
        parts
    };
    DISKS.set(virtio_blk::disks().iter().enumerate().map(look).collect());
}

/// Where the system is, and whether somebody has asked for it by name, who then wants it unchanged. Otherwise it
/// is the first partition of the first disk, from which the boot loader has come.
pub fn root_disk() -> (Partition, bool) {
    let Some(r) = cmdline::get().root else {
        return (DISKS[0][1].expect("the first disk has no partition for the system"), false);
    };
    let p = disk(r.minor).expect("there is no such partition as the command line has for the system");
    let Some((first, blocks)) = r.part else { return (p, true) };
    let last = first.checked_add(blocks).filter(|n| *n <= p.blocks);
    assert!(last.is_some(), "the partition for the system is smaller than the command line says");
    (Partition { minor: r.minor / MINORS * MINORS + IN_A_SLOT, first: p.first + first, blocks, ..p }, true)
}

/// The disk or partition with this number.
pub fn disk(minor: u32) -> Option<Partition> {
    *DISKS.get()?.get((minor / MINORS) as usize)?.get((minor % MINORS) as usize)?
}

/// All that there are, in order.
pub fn all_disks() -> impl Iterator<Item = Partition> {
    DISKS.get().into_iter().flatten().flatten().flatten().copied()
}

/// Reads an entry of the partition table. None if there is nothing, or nothing that we can use: it has to
/// begin and end with a block.
fn partition(block: &[u8; BLOCK], whole: &Partition, i: usize) -> Option<Partition> {
    let entry = &block[446 + 16 * (i - 1)..][..16];
    let sectors = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap()) as u64;
    let (first, len) = (sectors(8), sectors(12));
    if block[510..512] != [0x55, 0xaa] || entry[4] == 0 || first == 0 || len < 8 || first % 8 != 0 {
        return None;
    }
    let p = Partition { minor: whole.minor + i as u32, first: first / 8, blocks: len / 8, ..*whole };
    (p.first + p.blocks <= whole.blocks).then_some(p)
}
