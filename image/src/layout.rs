//! Puts the boot code, the kernel and the partition table at their fixed places.
//! boot/layout.inc repeats these numbers for the assembler.

use crate::write_at;
use std::fs::File;
use std::io;

pub const SECTOR: u64 = 512;
const STAGE2_LBA: u64 = 1;
const HEADER_LBA: u64 = 64;
const ALIGN: u64 = 2048; // partition start, 1 MiB
const PARTITION_TYPE: u8 = 0x7f;
const TABLE: usize = 446;
/// Where a disk has its number, and which one ours have.
const ID: usize = 440;
const ONDOL: &[u8; 4] = b"ONDL";

/// Partition 1 in 4096-byte blocks.
#[derive(Debug, PartialEq)]
pub struct Partition {
    pub first_block: u64,
    pub blocks: u64,
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Write everything that comes before partition 1. `kernel` is the header sector plus
/// the flat image, as made by `Kernel::to_disk`. The image must read as zeros so far.
pub fn place(image: &File, bytes: u64, mbr: &[u8], stage2: &[u8], kernel: &[u8]) -> io::Result<Partition> {
    if mbr.len() != 512 || mbr[510..] != [0x55, 0xaa] || mbr[440..510].iter().any(|&b| b != 0) {
        return Err(bad("the boot sector must be 512 bytes with a free partition table"));
    }
    if stage2.len() as u64 > (HEADER_LBA - STAGE2_LBA) * SECTOR {
        return Err(bad(format!("stage2 is {} bytes and does not fit before the kernel", stage2.len())));
    }
    let start = (HEADER_LBA + (kernel.len() as u64).div_ceil(SECTOR)).next_multiple_of(ALIGN);
    let mut first = [0; 512];
    first.copy_from_slice(mbr);
    let part = divide(&mut first, bytes, start, true)?;

    write_at(image, &first, 0)?;
    write_at(image, stage2, STAGE2_LBA * SECTOR)?;
    write_at(image, kernel, HEADER_LBA * SECTOR)?;
    Ok(part)
}

/// Write the partition table of a disk that does not boot and has one partition for data.
pub fn place_data(image: &File, bytes: u64) -> io::Result<Partition> {
    let mut first = [0; 512];
    first[510..].copy_from_slice(&[0x55, 0xaa]);
    let part = divide(&mut first, bytes, ALIGN, false)?;
    write_at(image, &first, 0)?;
    Ok(part)
}

/// The first sector of a disk that does not boot and has these partitions, given in bytes. They are whole blocks.
pub fn table(parts: &[(u64, u64)]) -> [u8; 512] {
    let mut first = [0; 512];
    first[510..].copy_from_slice(&[0x55, 0xaa]);
    first[ID..ID + 4].copy_from_slice(ONDOL);
    for (i, (at, len)) in parts.iter().enumerate() {
        enter(&mut first, i, at / SECTOR, len / SECTOR, false);
    }
    first
}

/// Whether this is the first sector of such a disk.
pub fn is_ours(first: &[u8; 512]) -> bool {
    first[510..] == [0x55, 0xaa] && first[ID..ID + 4] == *ONDOL && first[TABLE + 4] == PARTITION_TYPE
}

/// Everything from sector `start` on becomes partition 1.
fn divide(first: &mut [u8; 512], bytes: u64, start: u64, active: bool) -> io::Result<Partition> {
    let total = bytes / SECTOR;
    if total > u64::from(u32::MAX) {
        return Err(bad("an MBR partition table cannot describe more than 2 TiB"));
    }
    let sectors = total.saturating_sub(start) / 8 * 8;
    if sectors == 0 {
        return Err(bad(format!("what comes before the partition alone needs {} MiB", (start * SECTOR) >> 20)));
    }
    first[ID..ID + 4].copy_from_slice(ONDOL);
    enter(first, 0, start, sectors, active);
    Ok(Partition { first_block: start / 8, blocks: sectors / 8 })
}

fn enter(first: &mut [u8; 512], i: usize, start: u64, sectors: u64, active: bool) {
    let entry = &mut first[TABLE + 16 * i..][..16];
    entry[0] = if active { 0x80 } else { 0 };
    entry[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]); // no CHS address, use the LBA
    entry[4] = PARTITION_TYPE;
    entry[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
    entry[8..12].copy_from_slice(&(start as u32).to_le_bytes());
    entry[12..16].copy_from_slice(&(sectors as u32).to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mbr() -> Vec<u8> {
        let mut m = vec![0; 512];
        m[0] = 0xfa;
        m[510..].copy_from_slice(&[0x55, 0xaa]);
        m
    }

    fn run(bytes: u64, stage2: usize, kernel: usize) -> (io::Result<Partition>, Vec<u8>) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!("layout-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let f = File::options().read(true).write(true).create_new(true).open(&path).unwrap();
        f.set_len(bytes).unwrap();
        let r = place(&f, bytes, &mbr(), &vec![2; stage2], &vec![3; kernel]);
        let data = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        (r, data)
    }

    #[test]
    fn small_kernel_starts_the_partition_at_1_mib() {
        let (r, d) = run(8 << 20, 32256, 1024);
        assert_eq!(r.unwrap(), Partition { first_block: 256, blocks: 2048 - 256 });
        assert_eq!(d.len(), 8 << 20);
        assert_eq!((d[0], d[512], d[32767], d[32768], d[33791], d[33792]), (0xfa, 2, 2, 3, 3, 0));
        assert_eq!(d[446..462], [0x80, 0xfe, 0xff, 0xff, 0x7f, 0xfe, 0xff, 0xff, 0, 8, 0, 0, 0, 0x38, 0, 0]);
        assert!(d[462..510].iter().all(|&b| b == 0) && d[510..512] == [0x55, 0xaa]);
    }

    #[test]
    fn partition_moves_past_a_large_kernel() {
        let room = ((2048 - 64) * 512) as usize;
        assert_eq!(run(4 << 20, 1, room).0.unwrap().first_block, 256);
        assert_eq!(run(4 << 20, 1, room + 1).0.unwrap().first_block, 512);
    }

    #[test]
    fn rejects_what_does_not_fit() {
        assert!(run(1 << 20, 1, 512).0.is_err());
        assert!(run(2 << 20, 1, 2 << 20).0.is_err());
        assert!(run(8 << 20, 32257, 512).0.is_err());
    }
}
