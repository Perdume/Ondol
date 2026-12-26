//! The disk of an instance: what `ondold` finds as /dev/vdb (docs/GUEST.md). The first partition is for the data and
//! the second one for the swap. The swap comes first on the disk, so that there can be more behind the data one day.

use crate::layout::{self, SECTOR};
use crate::{read_at, rootfs, write_at};
use std::fs::File;
use std::io;
use std::ops::Range;

const MIB: u64 = 1 << 20;
const PAGE: u64 = 4096;
const DATA: u64 = 8 << 30;
/// Where a file takes as much of the disk as it is long: on the FAT and exFAT of a USB stick. A file of FAT32 cannot be
/// longer than 4 GiB anyway.
const DATA_IF_WHOLE: u64 = 1 << 30;
const SWAP: u64 = 128 * MIB;
/// In the place of the partition table until everything else is there.
const UNFINISHED: &[u8] = b"Ondol is not done with this disk";

/// Makes the disk if the file is empty, or if somebody was interrupted while making it. Nobody else may be at it.
/// A file with something else in it is left alone, and is an error of the kind `InvalidData`. `sparse`: only what is
/// written to it takes place on the disk.
pub fn prepare(image: &File, sparse: bool) -> io::Result<()> {
    let mut first = [0; SECTOR as usize];
    if image.metadata()?.len() > 0 {
        let whole = read_at(image, &mut first, 0).is_ok();
        if whole && layout::is_ours(&first) {
            return Ok(());
        }
        if !whole || !first.starts_with(UNFINISHED) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "this is no disk of Ondol"));
        }
    }
    image.set_len(0)?;
    first = [0; SECTOR as usize];
    first[..UNFINISHED.len()].copy_from_slice(UNFINISHED);
    write_at(image, &first, 0)?;
    image.sync_all()?;
    make(image, if sparse { DATA } else { DATA_IF_WHOLE })
}

fn make(image: &File, size: u64) -> io::Result<()> {
    let (swap, data) = (MIB, MIB + SWAP);
    image.set_len(data + size)?;
    rootfs::build_empty(image, data / PAGE, size / PAGE, &[])?;
    // What mkswap writes: version 1, the last page, no bad ones, and the magic at the end of the page.
    let mut header = [0; PAGE as usize];
    header[1024..1028].copy_from_slice(&1u32.to_le_bytes());
    header[1028..1032].copy_from_slice(&((SWAP / PAGE) as u32 - 1).to_le_bytes());
    header[PAGE as usize - 10..].copy_from_slice(b"SWAPSPACE2");
    write_at(image, &header, swap)?;
    image.sync_all()?;
    write_at(image, &layout::table(&[(data, size), (swap, SWAP)]), 0)?;
    image.sync_all()
}

/// Copies a disk to an empty file. `written`: where there is something in it, so that its holes are holes in the copy.
/// Nobody else may be at it.
pub fn copy(from: &File, written: &[Range<u64>], to: &File) -> io::Result<()> {
    let mut b = vec![0; MIB as usize];
    to.set_len(from.metadata()?.len())?;
    for part in written {
        for at in part.clone().step_by(b.len()) {
            let piece = &mut b[..(part.end - at).min(MIB) as usize];
            read_at(from, piece, at)?;
            // Not every disk knows where its holes are.
            if piece.iter().any(|c| *c != 0) {
                write_at(to, piece, at)?;
            }
        }
    }
    to.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Temporary(PathBuf, File);

    impl Temporary {
        fn new(name: &str) -> Temporary {
            let path = std::env::temp_dir().join(format!("ondol-{name}-{}", std::process::id()));
            let f = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
            Temporary(path, f)
        }
    }

    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn sector(f: &File) -> [u8; 512] {
        let mut b = [0; 512];
        read_at(f, &mut b, 0).unwrap();
        b
    }

    #[test]
    fn a_disk_is_made_once() {
        let t = Temporary::new("once");
        prepare(&t.1, true).unwrap();
        let first = sector(&t.1);
        assert!(layout::is_ours(&first));
        write_at(&t.1, b"mine", MIB + SWAP + DATA - 4096).unwrap();
        prepare(&t.1, true).unwrap();
        let mut b = [0; 4];
        read_at(&t.1, &mut b, MIB + SWAP + DATA - 4096).unwrap();
        assert_eq!((&b, sector(&t.1)), (b"mine", first));
    }

    #[test]
    fn one_that_was_not_finished_is_made_again() {
        let t = Temporary::new("again");
        write_at(&t.1, UNFINISHED, 0).unwrap();
        t.1.set_len(3 << 20).unwrap();
        write_at(&t.1, b"rest", 2 << 20).unwrap();
        prepare(&t.1, true).unwrap();
        let mut b = [1; 4];
        read_at(&t.1, &mut b, 2 << 20).unwrap();
        assert_eq!(b, [0; 4]);
        assert!(layout::is_ours(&sector(&t.1)));
    }

    #[test]
    fn it_is_smaller_where_all_of_it_takes_place() {
        let t = Temporary::new("whole");
        prepare(&t.1, false).unwrap();
        assert!(layout::is_ours(&sector(&t.1)));
        assert_eq!(t.1.metadata().unwrap().len(), MIB + SWAP + DATA_IF_WHOLE);
        // It keeps its size wherever it goes.
        prepare(&t.1, true).unwrap();
        assert_eq!(t.1.metadata().unwrap().len(), MIB + SWAP + DATA_IF_WHOLE);
    }

    #[test]
    fn a_copy_is_the_same_and_not_larger() {
        let (a, b) = (Temporary::new("from"), Temporary::new("to"));
        prepare(&a.1, true).unwrap();
        let far = MIB + SWAP + DATA - 5;
        write_at(&a.1, b"there", far).unwrap();
        write_at(&a.1, b"across", 300 * MIB - 3).unwrap();
        let len = a.1.metadata().unwrap().len();
        // One long part is what there is to know on some disks. That takes longer here than anything else.
        copy(&a.1, &[0..310 * MIB, len - 2 * MIB..len], &b.1).unwrap();
        assert_eq!((b.1.metadata().unwrap().len(), sector(&b.1)), (len, sector(&a.1)));
        let mut got = [0; 6];
        read_at(&b.1, &mut got, 300 * MIB - 3).unwrap();
        assert_eq!(&got, b"across");
        read_at(&b.1, &mut got[..5], far).unwrap();
        assert_eq!(&got[..5], b"there");
        #[cfg(unix)]
        assert!(std::os::unix::fs::MetadataExt::blocks(&b.1.metadata().unwrap()) * 512 < 16 * MIB);
    }

    #[test]
    fn what_is_not_ours_stays() {
        for content in [&b"x"[..], &[7; 5000], &[0; 512]] {
            let t = Temporary::new("other");
            write_at(&t.1, content, 0).unwrap();
            assert_eq!(prepare(&t.1, true).unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(std::fs::read(&t.0).unwrap(), content);
        }
    }
}
