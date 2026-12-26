//! One behaviour per test, on a small disk.
mod common;
use common::{model::*, *};
use ondol_fs::*;

fn checked(fs: &TestFs, disk: &SimDisk) {
    fs.checkpoint().unwrap();
    check::check(&disk.image()).unwrap();
}

#[test]
fn a_new_disk_has_an_empty_root() {
    let (disk, fs) = fresh(1024);
    let a = fs.attr(ROOT).unwrap();
    assert_eq!((a.mode, a.nlink, a.mtime), (S_IFDIR | 0o755, 2, now()));
    Model::new(now()).compare(&fs).unwrap();
    checked(&fs, &disk);
}

#[test]
fn mount_refuses_a_disk_without_a_filesystem() {
    assert_eq!(TestFs::mount(SimDisk::new(1024), PLENTY).err(), Some(Errno::EINVAL));
}

#[test]
fn mount_uses_the_copy_when_the_superblock_is_damaged() {
    let (disk, fs) = fresh(1024);
    fs.create(ROOT, b"f", 0o644, 0, 0, 0).unwrap();
    fs.sync().unwrap();
    disk.state().image[0] = std::sync::Arc::new([0x55; BLOCK]);
    let (_, fs, _) = remount(disk.image());
    fs.lookup(ROOT, b"f").unwrap();
}

#[test]
fn a_file_keeps_what_was_written_across_a_remount() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"hello", 0o600, 0, 1, 2).unwrap();
    assert_eq!(fs.write(f, 0, b"hi there").unwrap(), 8);
    fs.unmount().unwrap();
    check::check(&disk.image()).unwrap();
    let (_, fs, rec) = remount(disk.image());
    assert_eq!(rec.transactions, 0, "unmount leaves nothing to replay");
    assert_eq!(fs.lookup(ROOT, b"hello").unwrap(), (f, DT_REG));
    assert_eq!(read_all(&fs, f), b"hi there");
}

#[test]
fn writes_reach_every_level_of_the_block_tree() {
    let (disk, fs) = fresh(4096);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    // Blocks 0, 12, 1036 and `far` begin the four parts of the tree.
    let far = 12 + 1024 + 1024 * 1024u64;
    let last = (far + (1 << 30)) * 4096 - 1;
    let places = [0, 11 * 4096, 12 * 4096 - 3, 1036 * 4096 - 1, 1036 * 4096 + 5, 2060 * 4096 - 2, 5 << 30];
    let far_places = [far * 4096 - 4, (far + 1024) * 4096 - 1, (far + (1 << 20)) * 4096 - 1, 1 << 40, last];
    for (i, off) in places.into_iter().chain(far_places).enumerate() {
        let len = if off == last { 1 } else { 9 };
        assert_eq!(fs.write(f, off, &[i as u8 + 1; 9]).unwrap(), len);
        let mut b = [0; 9];
        assert_eq!(fs.read(f, off, &mut b).unwrap(), len);
        assert_eq!(b[..len], [i as u8 + 1; 9][..len]);
    }
    assert_eq!(fs.attr(f).unwrap().size, last + 1);
    assert_eq!(fs.write(f, last + 1, b"x"), Err(Errno::EFBIG));
    assert_eq!(fs.truncate(f, last + 2), Err(Errno::EFBIG));
    let mut hole = [7; 4096];
    for idx in [5, 1030, 5000, far + 5, far + (1 << 25)] {
        assert_eq!(fs.read(f, idx * 4096, &mut hole).unwrap(), 4096);
        assert_eq!(hole, [0; 4096]);
    }
    checked(&fs, &disk);
    let sizes = [far + (1 << 28), far + (1 << 20) + 1, far + (1 << 20), far + 1024, far + 1, far, 1 << 20, 1037, 1036, 500, 12];
    for size in sizes.into_iter().flat_map(|b| [b * 4096 + 7, b * 4096]).chain([11 * 4096 + 1, 0]) {
        fs.truncate(f, size).unwrap();
        checked(&fs, &disk);
        let (_, again, _) = remount(disk.image());
        assert_eq!(again.attr(f), fs.attr(f));
        for (i, off) in places.into_iter().chain(far_places).enumerate() {
            let have = size.saturating_sub(off).min(1) as usize;
            let mut b = [0];
            assert_eq!(again.read(f, off, &mut b).unwrap(), have);
            assert!(have == 0 || b[0] == i as u8 + 1, "size {size}: byte {off}");
        }
    }
    assert_eq!(fs.attr(f).unwrap().blocks, 0);
}

#[test]
fn large_writes_cross_from_one_part_of_the_tree_to_the_next() {
    let (disk, fs) = fresh(4096);
    let far = 12 + 1024 + 1024 * 1024u64;
    let mut data = vec![0; 64 * BLOCK];
    Rng(5).fill(&mut data);
    for (i, edge) in [12, 1036, 1036 + 1024, far, far + 1024, far + (1 << 20), far + (5 << 20)].into_iter().enumerate() {
        let name = [b'a' + i as u8];
        let empty = fs.statfs().free_blocks;
        let f = fs.create(ROOT, &name, 0, 0, 0, 0).unwrap();
        let before = fs.statfs().free_blocks;
        let off = edge * 4096 - 12 * 4096;
        assert_eq!(fs.write(f, off, &data).unwrap(), data.len());
        fs.sync().unwrap();
        fs.shrink(usize::MAX);
        let mut back = vec![0; data.len()];
        assert_eq!(fs.read(f, off, &mut back).unwrap(), data.len());
        assert!(back == data, "around block {edge}");
        let a = fs.attr(f).unwrap();
        assert_eq!(a.blocks / 8, before - fs.statfs().free_blocks, "around block {edge}");
        checked(&fs, &disk);
        fs.unlink(ROOT, &name).unwrap();
        assert_eq!(fs.statfs().free_blocks, empty);
    }
}

#[test]
fn data_in_pieces_is_written_like_data_in_one() {
    let (disk, fs) = fresh(4000);
    let mut r = Rng(5);
    let mut data = vec![0; 150 * BLOCK];
    r.fill(&mut data);
    // The second time nothing is a hole, and the third time nothing is cached either.
    let f = fs.create(ROOT, b"f", S_IFREG | 0o644, 0, 0, 0).unwrap();
    for round in 0..3u8 {
        data.iter_mut().for_each(|b| *b ^= round);
        let mut pieces: Vec<&[u8]> = vec![&[]];
        let mut rest = &data[..];
        while !rest.is_empty() {
            let (one, others) = rest.split_at(rest.len().min(r.below(9000) as usize));
            pieces.push(one);
            rest = others;
        }
        pieces.push(&[]);
        assert_eq!(fs.write_pieces(f, 1234, &pieces), Ok(data.len()));
        assert_eq!(read_all(&fs, f)[1234..], data);
        fs.checkpoint().unwrap();
        if round == 1 {
            fs.shrink(usize::MAX);
        }
    }
    // Nothing to write is still a question about the file.
    assert_eq!(fs.write_pieces(f, u64::MAX, &[]), Ok(0));
    assert_eq!(fs.write_pieces(f, 0, &[&[], &[]]), Ok(0));
    assert_eq!(fs.write_pieces(ROOT, 0, &[]), Err(Errno::EISDIR));
    assert_eq!(fs.write(ROOT, 0, b"x"), Err(Errno::EISDIR));
    assert_eq!(fs.write(ROOT, u64::MAX, b"x"), Err(Errno::EISDIR));
    assert_eq!(fs.write(f, u64::MAX, b"x"), Err(Errno::EFBIG));
    checked(&fs, &disk);
}

#[test]
fn cut_bytes_read_as_zero_after_growing_again() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, &[9; 5000]).unwrap();
    fs.truncate(f, 100).unwrap();
    fs.write(f, 6000, b"z").unwrap();
    let got = read_all(&fs, f);
    assert!(got[..100].iter().all(|&b| b == 9) && got[100..6000].iter().all(|&b| b == 0) && got[6000] == b'z');
    checked(&fs, &disk);
}

#[test]
fn space_and_inodes_come_back() {
    let (_, fs) = fresh(2048);
    fs.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap();
    let before = fs.statfs();
    let (d, _) = fs.lookup(ROOT, b"d").unwrap();
    let used = |s: StatFs| (s.free_blocks, s.free_inodes);
    let f = fs.create(d, b"f", 0, 0, 0, 0).unwrap();
    for i in 0..20 {
        fs.write(f, i * 200_000, &[1; 100_000]).unwrap();
    }
    fs.symlink(d, b"s", &[b'x'; 3000], 0, 0).unwrap();
    assert_ne!(used(fs.statfs()), used(before));
    fs.unlink(d, b"f").unwrap();
    fs.unlink(d, b"s").unwrap();
    fs.rmdir(ROOT, b"d").unwrap();
    fs.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap();
    assert_eq!(used(fs.statfs()), used(before));
}

#[test]
fn a_directory_gets_shorter() {
    let (disk, fs) = fresh(4096);
    let blocks = |d| fs.attr(d).unwrap().size / 4096;
    let name = |i: u32| format!("name{i}").into_bytes();
    let d = fs.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap();
    let e = fs.mkdir(ROOT, b"e", 0o755, 0, 0).unwrap();
    // More than fit without pointer blocks.
    const MANY: u32 = 400;
    let before = fs.statfs();
    for i in 0..MANY {
        fs.create(d, &name(i), 0o644, 0, 0, 0).unwrap();
    }
    let most = blocks(d);
    let per = (MANY as u64).div_ceil(most) as u32;
    assert!(most > 14);
    // Holes in the middle stay, those at the end go, and then the ones before them.
    for i in per..2 * per {
        fs.unlink(d, &name(i)).unwrap();
    }
    assert_eq!(blocks(d), most);
    for i in 3 * per..MANY {
        match i % 3 {
            0 => fs.unlink(d, &name(i)).unwrap(),
            1 => fs.rename(d, &name(i), e, &name(i), 0).unwrap(),
            _ => fs.rename(d, &name(i), d, b"one", 0).unwrap(),
        }
    }
    assert_eq!(blocks(d), 3);
    checked(&fs, &disk);
    fs.unlink(d, b"one").unwrap();
    for i in (0..per).chain(2 * per..3 * per) {
        fs.unlink(d, &name(i)).unwrap();
        let last = if i + 1 < 3 * per { 3 } else { 0 };
        assert_eq!(blocks(d), last);
    }
    for i in (3 * per..MANY).filter(|i| i % 3 == 1).rev() {
        fs.unlink(e, &name(i)).unwrap();
    }
    fs.sync().unwrap();
    assert_eq!((blocks(e), fs.statfs()), (0, before));
    fs.create(d, b"again", 0o644, 0, 0, 0).unwrap();
    assert_eq!(blocks(d), 1);
    checked(&fs, &disk);
}

#[test]
fn a_full_disk_says_so_and_stays_sound() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    let (mut at, buf) = (0, vec![3u8; 50_000]);
    let e = loop {
        match fs.write(f, at, &buf) {
            Ok(n) => at += n as u64,
            Err(e) => break e,
        }
    };
    assert_eq!(e, Errno::ENOSPC);
    assert_eq!(fs.statfs().free_blocks, 0, "a short write uses the last block");
    assert_eq!(fs.attr(f).unwrap().size, at);
    assert_eq!(fs.mkdir(ROOT, b"d", 0, 0, 0).map(|_| ()), Ok(()), "an empty directory needs only an inode");
    let (d, _) = fs.lookup(ROOT, b"d").unwrap();
    assert_eq!(fs.create(d, b"g", 0, 0, 0, 0), Err(Errno::ENOSPC));
    assert_eq!(fs.symlink(ROOT, b"s", &[b'a'; 200], 0, 0), Err(Errno::ENOSPC));
    checked(&fs, &disk);
    assert_eq!(fs.write(f, 5, b"over").unwrap(), 4, "writing over old data needs no space");
    fs.unlink(ROOT, b"f").unwrap();
    fs.create(d, b"g", 0, 0, 0, 0).unwrap();
    checked(&fs, &disk);
}

#[test]
fn running_out_of_inodes_says_so() {
    let disk = SimDisk::new(1024);
    format::<Mem, _>(&disk, &Format { inodes: Some(64), ..Default::default() }).unwrap();
    let (fs, _) = TestFs::mount(disk.clone(), PLENTY).unwrap();
    for i in 0..63 {
        fs.create(ROOT, format!("{i}").as_bytes(), 0, 0, 0, 0).unwrap();
    }
    assert_eq!(fs.create(ROOT, b"one more", 0, 0, 0, 0), Err(Errno::ENOSPC));
    fs.unlink(ROOT, b"7").unwrap();
    fs.create(ROOT, b"one more", 0, 0, 0, 0).unwrap();
    checked(&fs, &disk);
}

#[test]
fn a_deleted_file_lives_until_the_last_close() {
    let (disk, fs) = fresh(1024);
    let free = fs.statfs().free_blocks;
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.open(f).unwrap();
    fs.open(f).unwrap();
    fs.unlink(ROOT, b"f").unwrap();
    fs.close(f).unwrap();
    fs.write(f, 0, b"still here").unwrap();
    assert_eq!(read_all(&fs, f), b"still here");
    assert_eq!(fs.attr(f).unwrap().nlink, 0);
    // A crash now: the next mount removes it.
    fs.sync().unwrap();
    let (disk2, fs2, rec) = remount(disk.image());
    assert_eq!(rec.orphans, 1);
    checked(&fs2, &disk2);
    fs.close(f).unwrap();
    checked(&fs, &disk);
    assert_eq!(fs.statfs().free_blocks, free);
}

#[test]
fn removing_while_listing_misses_nothing() {
    let (_, fs) = fresh(2048);
    let d = fs.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap();
    for i in 0..100 {
        fs.create(d, format!("file{i}").as_bytes(), 0, 0, 0, 0).unwrap();
    }
    let (mut cookie, mut seen) = (0, 0);
    loop {
        let mut batch = vec![];
        fs.readdir(d, cookie, &mut |n, _, _, next| {
            if batch.len() == 7 {
                return false;
            }
            cookie = next;
            batch.push(n.to_vec());
            true
        })
        .unwrap();
        if batch.is_empty() {
            break;
        }
        for n in batch.iter().filter(|n| n[0] != b'.') {
            fs.unlink(d, n).unwrap();
            seen += 1;
        }
    }
    assert_eq!(seen, 100);
    fs.rmdir(ROOT, b"d").unwrap();
}

#[test]
fn names_are_checked() {
    let (_, fs) = fresh(1024);
    let long = [b'x'; 256];
    assert_eq!(fs.create(ROOT, &long, 0, 0, 0, 0), Err(Errno::ENAMETOOLONG));
    assert_eq!(fs.lookup(ROOT, &long), Err(Errno::ENAMETOOLONG));
    fs.create(ROOT, &long[..255], 0, 0, 0, 0).unwrap();
    for bad in [&b""[..], b"a/b", b"a\0b"] {
        assert_eq!(fs.create(ROOT, bad, 0, 0, 0, 0), Err(Errno::EINVAL));
    }
    for dot in [&b"."[..], b".."] {
        assert_eq!(fs.create(ROOT, dot, 0, 0, 0, 0), Err(Errno::EEXIST));
        assert_eq!(fs.lookup(ROOT, dot), Ok((ROOT, DT_DIR)));
        assert_eq!(fs.rename(ROOT, dot, ROOT, b"q", 0), Err(Errno::EINVAL));
        assert_eq!(fs.unlink(ROOT, dot), Err(Errno::EISDIR));
    }
    assert_eq!(fs.rmdir(ROOT, b"."), Err(Errno::EINVAL));
    assert_eq!(fs.rmdir(ROOT, b".."), Err(Errno::ENOTEMPTY));
    assert_eq!(fs.symlink(ROOT, b"s", b"", 0, 0), Err(Errno::ENOENT));
    assert_eq!(fs.symlink(ROOT, b"s", &[b'a'; 4096], 0, 0), Err(Errno::ENAMETOOLONG));
}

#[test]
fn mapped_pages_are_the_cache_pages() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.open(f).unwrap();
    fs.write(f, 4096, b"page one").unwrap();
    assert!(fs.page(f, 0).unwrap().is_none(), "a hole");
    assert_eq!(fs.page(f, 2).err(), Some(Errno::ENXIO));
    let ro = fs.page(f, 1).unwrap().unwrap();
    fs.write(f, 4100, b"2222").unwrap();
    assert_eq!(&ro.bytes()[..8], b"page2222", "a mapping sees later writes");

    let rw = fs.map_shared(f, 1).unwrap();
    fs.sync().unwrap();
    // SAFETY: nobody else holds the contents.
    unsafe { rw.bytes_mut()[0] = b'P' };
    let mut b = [0; 4];
    fs.read(f, 4096, &mut b).unwrap();
    assert_eq!(&b, b"Page", "reads see stores into the mapping");
    fs.fsync(f).unwrap();
    let (_, other, _) = remount(disk.image());
    assert_eq!(&read_all(&other, f)[4096..], b"Page2222", "fsync saves them");

    // Stores after the end of the file must not come back when it grows.
    unsafe { rw.bytes_mut()[..101].copy_from_slice(&[0xEE; 101]) };
    fs.write(f, 4096, b"Page2222").unwrap();
    fs.fsync(f).unwrap();
    let (_, other, _) = remount(disk.image());
    other.truncate(f, 8192).unwrap();
    assert_eq!(read_all(&other, f)[4096 + 8..], [0; 4088], "not after a power cut either");
    fs.unmap_shared(f, 1, &rw);
    fs.truncate(f, 8192).unwrap();
    assert_eq!(read_all(&fs, f)[4096 + 100], 0);
    // SAFETY: as above.
    unsafe { rw.bytes_mut()[1] = b'?' };
    assert_eq!(fs.map_shared(f, 0).unwrap().bytes(), &[0; BLOCK], "a hole is filled for a shared mapping");
    checked(&fs, &disk);
}

#[test]
fn a_store_that_is_undone_during_a_checkpoint_does_not_stay_at_home() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.truncate(f, BLOCK as u64).unwrap();
    let p = fs.map_shared(f, 0).unwrap();
    p.store(7, 1);
    fs.fsync(f).unwrap();
    // Something to commit first, so that the checkpoint has looked at the mapping by then.
    fs.create(ROOT, b"g", 0, 0, 0, 0).unwrap();
    // Two flushes for the commit, one for the blocks at home, one for the head of the log.
    let n = disk.flushes();
    for (at, v) in [(2, 2), (3, 1)] {
        let p = p.clone();
        disk.state().meanwhile.insert(n + at, Box::new(move || p.store(7, v)));
    }
    fs.checkpoint().unwrap();
    assert_eq!(disk.flushes(), n + 4);
    fs.fsync(f).unwrap();
    let (_, fs, _) = remount(disk.image());
    assert_eq!(read_all(&fs, f)[7], 1);
}

#[test]
fn a_stale_mapping_does_not_touch_the_new_file() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, b"old").unwrap();
    let old = fs.map_shared(f, 0).unwrap();
    fs.truncate(f, 0).unwrap();
    fs.write(f, 0, b"new").unwrap();
    // SAFETY: nobody else holds the contents.
    unsafe { old.bytes_mut()[0] = b'X' };
    fs.unmap_shared(f, 0, &old);
    assert_eq!(read_all(&fs, f), b"new");
    checked(&fs, &disk);
}

#[test]
fn a_big_shared_mapping_is_saved_in_pieces() {
    let (disk, fs) = fresh(4096);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.truncate(f, 700 * 4096).unwrap();
    let pages: Vec<Mem> = (0..700).map(|i| fs.map_shared(f, i).unwrap()).collect();
    for (i, p) in pages.iter().enumerate() {
        // SAFETY: nobody else holds the contents.
        unsafe { p.bytes_mut()[7] = i as u8 };
    }
    fs.fsync(f).unwrap();
    let (_, other, _) = remount(disk.image());
    let got = read_all(&other, f);
    assert!((0..700).all(|i| got[i * 4096 + 7] == i as u8));
    for (i, p) in pages.iter().enumerate() {
        fs.unmap_shared(f, i as u64, p);
    }
    checked(&fs, &disk);
}

#[test]
fn memory_is_given_back() {
    let live = LIVE.get();
    let (_, fs) = fresh(4096);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    for i in 0..1000 {
        fs.write(f, i * 4096, &[1; 4096]).unwrap();
    }
    assert!(fs.cached_pages() >= 1000);
    let gone = fs.shrink(usize::MAX);
    assert!(gone >= 1000, "{gone}");
    assert!(fs.cached_pages() < 50 && fs.dirty_pages() <= fs.cached_pages());
    assert_eq!(read_all(&fs, f).len(), 4_096_000);
    drop(fs);
    assert_eq!(LIVE.get(), live);
}

/// A deleted file whose removal had to wait for memory. Its space counts as free as soon as
/// somebody needs it, not only after the next tick.
#[test]
fn space_of_a_removal_that_waited_for_memory_is_found() {
    type Need = fn(&TestFs, Ino, Ino) -> Res<()>;
    let needs: [(&str, Need); 6] = [
        ("write", |fs, f, _| fs.write(f, 0, &[1; 4 * BLOCK]).map(|n| assert_eq!(n, 4 * BLOCK))),
        ("map", |fs, f, _| fs.map_shared(f, 1).map(|p| fs.unmap_shared(f, 1, &p))),
        ("mkdir", |fs, _, full| fs.mkdir(full, b"new", 0o755, 0, 0).map(|_| ())),
        ("symlink", |fs, _, _| fs.symlink(ROOT, b"long", &[b'x'; 2000], 0, 0).map(|_| ())),
        ("link", |fs, f, full| fs.link(f, full, b"new")),
        ("rename", |fs, _, full| fs.rename(ROOT, b"f", full, b"new", 0)),
    ];
    for (what, need) in needs {
        let (disk, fs) = fresh(2048);
        let f = fs.create(ROOT, b"f", 0o600, 0, 0, 0).unwrap();
        fs.truncate(f, 8 * BLOCK as u64).unwrap();
        // A directory without room for one more name.
        let grown = fs.mkdir(ROOT, b"grown", 0o755, 0, 0).unwrap();
        let full = fs.mkdir(ROOT, b"full", 0o755, 0, 0).unwrap();
        for i in 0.. {
            let name = format!("n{i}");
            fs.link(f, grown, name.as_bytes()).unwrap();
            if fs.attr(grown).unwrap().size > BLOCK as u64 {
                break;
            }
            fs.link(f, full, name.as_bytes()).unwrap();
        }
        let big = fs.create(ROOT, b"big", 0o600, 0, 0, 0).unwrap();
        fs.open(big).unwrap();
        let mut end = 0;
        while let Ok(n) = fs.write(big, end, &[7; 16 * BLOCK]) {
            end += n as u64;
        }
        assert_eq!(fs.statfs().free_blocks, 0);
        fs.unlink(ROOT, b"big").unwrap();
        assert_eq!(need(&fs, f, full), Err(Errno::ENOSPC), "{what} needs no space");
        fs.shrink(usize::MAX);
        BUDGET.set(0);
        assert_eq!(fs.close(big), Ok(()));
        BUDGET.set(isize::MAX);
        assert_eq!(fs.statfs().free_blocks, 0, "the removal did not have to wait");
        assert_eq!(need(&fs, f, full), Ok(()), "{what}");
        fs.checkpoint().unwrap();
        check::check(&disk.image()).unwrap();
    }
}

/// Everything cached waits to be written home and there is no more memory. That is no reason to
/// give up, or to put off a removal: writing it home makes room.
#[test]
fn a_cache_full_of_changes_makes_room() {
    type Act = fn(&TestFs, Ino) -> Res<()>;
    const BIG: u64 = 1120;
    let acts: [(&str, u64, Act); 5] = [
        ("close", BIG, |fs, big| fs.unlink(ROOT, b"big").and_then(|_| fs.close(big))),
        ("unlink", BIG, |fs, big| fs.close(big).and_then(|_| fs.unlink(ROOT, b"big"))),
        ("truncate", BIG, |fs, big| fs.truncate(big, 0)),
        ("read", 0, |fs, big| fs.read(big, (BIG - 1) * BLOCK as u64, &mut [0; 9]).map(|n| assert_eq!(n, 9))),
        ("write", 0, |fs, big| fs.write(big, (BIG - 1) * BLOCK as u64, &[3; 9]).map(|n| assert_eq!(n, 9))),
    ];
    for (what, freed, act) in acts {
        let (disk, fs) = fresh(2048);
        let f = fs.create(ROOT, b"f", 0o600, 0, 0, 0).unwrap();
        fs.write(f, 0, &[1; 12 * BLOCK]).unwrap();
        let big = fs.create(ROOT, b"big", 0o600, 0, 0, 0).unwrap();
        fs.open(big).unwrap();
        for i in 0..BIG / 16 {
            fs.write(big, i * 16 * BLOCK as u64, &[7; 16 * BLOCK]).unwrap();
        }
        let before = fs.statfs().free_blocks;
        fs.shrink(usize::MAX);
        fs.write(f, 0, &[2; 12 * BLOCK]).unwrap();
        assert_eq!(fs.dirty_pages(), fs.cached_pages());
        CAP.set(LIVE.get());
        let done = act(&fs, big);
        CAP.set(isize::MAX);
        assert_eq!(done, Ok(()), "{what}");
        assert!(fs.statfs().free_blocks >= before + freed, "{what}: the removal waits");
        assert_eq!(read_all(&fs, f), [2; 12 * BLOCK], "{what}");
        fs.checkpoint().unwrap();
        check::check(&disk.image()).unwrap();
    }
}

/// Whatever a commit needs was set aside at mount.
#[test]
fn a_commit_takes_no_memory() {
    let (disk, fs) = fresh(2048);
    let m = fs.create(ROOT, b"m", 0o600, 0, 0, 0).unwrap();
    fs.write(m, 0, &[1; BLOCK]).unwrap();
    // Far enough away for its inode to be in another block.
    let f = (0..40).map(|i| fs.create(ROOT, format!("f{i}").as_bytes(), 0o600, 0, 0, 0).unwrap()).last().unwrap();
    let page = fs.map_shared(m, 0).unwrap();
    fs.shrink(usize::MAX);
    // SAFETY: this is what a program does that has the page mapped.
    unsafe { page.bytes_mut() }.fill(9);
    fs.write(f, 0, &[2; 12 * BLOCK]).unwrap();
    CAP.set(LIVE.get());
    let synced = fs.sync();
    CAP.set(isize::MAX);
    assert_eq!(synced, Ok(()));
    let (_, after, _) = remount(disk.image());
    assert_eq!(read_all(&after, m), [9; BLOCK]);
    assert_eq!(read_all(&after, f), [2; 12 * BLOCK]);
    fs.unmap_shared(m, 0, &page);
    fs.checkpoint().unwrap();
    check::check(&disk.image()).unwrap();
}

#[test]
fn running_out_of_memory_leaves_the_filesystem_usable() {
    let (disk, fs) = fresh(2048);
    let mut model = Model::new(now());
    let mut r = Rng(5);
    for step in 0..3000 {
        let op = model.random_op(&mut r, 20_000);
        if step % 50 == 0 {
            fs.shrink(usize::MAX);
        }
        let short = r.chance(30);
        // Either there will be a few more pages and then none, or only as many at a time, so that
        // the operation can go on as long as the cache finds something to give up.
        if short && r.chance(50) {
            BUDGET.set(r.below(6) as isize);
        } else if short {
            CAP.set(LIVE.get() + r.below(3) as isize);
        }
        let got = run(&fs, &op);
        BUDGET.set(isize::MAX);
        CAP.set(isize::MAX);
        match got {
            Err(Errno::ENOMEM) if short => {
                model.compare(&fs).unwrap();
            }
            Ok(n) => {
                let op = match op {
                    Op::Write { ino, off, data } => Op::Write { ino, off, data: data[..n as usize].to_vec() },
                    op => op,
                };
                model.apply(&op, n, now()).unwrap();
            }
            Err(e) => assert_eq!(model.clone().apply(&op, 0, now()), Err(e), "{op:?}"),
        }
        if step % 100 == 0 {
            model.compare(&fs).unwrap();
        }
    }
    model.compare(&fs).unwrap();
    fs.maintain().unwrap();
    for ino in model.nodes.iter().filter(|(_, n)| n.opens > 0).map(|(i, _)| *i).collect::<Vec<_>>() {
        while fs.close(ino).is_ok() {}
    }
    checked(&fs, &disk);
}

#[test]
fn a_failed_flush_is_never_reported_as_success() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, b"safe").unwrap();
    fs.fsync(f).unwrap();
    fs.write(f, 0, b"lost").unwrap();
    disk.state().fail_writes_after = Some(2);
    assert_eq!(fs.fsync(f), Err(Errno::EIO));
    disk.state().fail_writes_after = None;
    assert_eq!(fs.fsync(f), Err(Errno::EIO), "the data is still not on the disk");
    assert_eq!(fs.write(f, 0, b"more"), Err(Errno::EROFS));
    assert_eq!(fs.create(ROOT, b"g", 0, 0, 0, 0), Err(Errno::EROFS));
    let (_, fs, _) = remount(disk.image());
    let got = read_all(&fs, f);
    assert!(got == b"safe" || got == b"lost");
}

#[test]
fn a_failed_read_is_an_error_and_changes_nothing() {
    let (disk, fs) = fresh(2048);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, &[1; 200_000]).unwrap();
    fs.write(f, 6_000_000, &[1; 1]).unwrap();
    fs.checkpoint().unwrap();
    fs.shrink(usize::MAX);
    disk.state().fail_reads = true;
    assert_eq!(fs.read(f, 0, &mut [0; 10]), Err(Errno::EIO));
    assert_eq!(fs.write(f, 100, &[2; 10]), Err(Errno::EIO));
    assert_eq!(fs.truncate(f, 100), Err(Errno::EIO));
    assert_eq!(fs.unlink(ROOT, b"f"), Err(Errno::EIO));
    disk.state().fail_reads = false;
    assert_eq!(&read_all(&fs, f)[..200_000], &[1; 200_000][..]);
    fs.unlink(ROOT, b"f").unwrap();
    checked(&fs, &disk);
}

#[test]
fn a_damaged_inode_is_an_error() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.unmount().unwrap();
    let mut img = disk.image();
    let itable = u32::from_le_bytes(img[0][36..40].try_into().unwrap()) as usize;
    let mut b = *img[itable];
    b[(f as usize - 1) * 256 + 16] ^= 1;
    img[itable] = std::sync::Arc::new(b);
    // The table is scanned at mount. The root shares the block, so refusing to mount is right.
    assert_eq!(TestFs::mount(SimDisk::from_image(img), PLENTY).err(), Some(Errno::EIO));
}

#[test]
fn after_unmount_only_reading_works() {
    let (_, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, b"abc").unwrap();
    fs.unmount().unwrap();
    assert_eq!(read_all(&fs, f), b"abc");
    assert_eq!(fs.write(f, 0, b"x"), Err(Errno::EROFS));
    assert_eq!(fs.unlink(ROOT, b"f"), Err(Errno::EROFS));
    assert_eq!(fs.sync(), Ok(()));
}

#[test]
fn a_mount_for_reading_writes_nothing() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, b"abc").unwrap();
    fs.sync().unwrap();
    // What is only in the log so far would have to be brought home.
    let unclean = SimDisk::from_image(disk.image());
    assert_eq!(TestFs::mount_read_only(unclean, PLENTY).err(), Some(Errno::EROFS));
    fs.unmount().unwrap();
    let disk = SimDisk::from_image(disk.image());
    disk.start_recording();
    let (fs, _) = TestFs::mount_read_only(disk.clone(), PLENTY).unwrap();
    assert_eq!(read_all(&fs, f), b"abc");
    fs.open(f).unwrap();
    assert_eq!(fs.write(f, 0, b"x"), Err(Errno::EROFS));
    assert_eq!(fs.unlink(ROOT, b"f"), Err(Errno::EROFS));
    assert_eq!(fs.create(ROOT, b"g", 0, 0, 0, 0), Err(Errno::EROFS));
    fs.close(f).unwrap();
    fs.maintain().unwrap();
    fs.sync().unwrap();
    fs.unmount().unwrap();
    assert_eq!((disk.events(), disk.flushes()), (0, 0));
}

#[test]
fn a_temporary_file_never_reaches_the_disk() {
    let (disk, fs) = fresh(2048);
    let f = fs.create(ROOT, b"tmp", 0, 0, 0, 0).unwrap();
    fs.open(f).unwrap();
    fs.unlink(ROOT, b"tmp").unwrap();
    disk.start_recording();
    for i in 0..20 {
        fs.write(f, i * 4096, &[0xD7; 4096]).unwrap();
    }
    fs.close(f).unwrap();
    fs.sync().unwrap();
    let data = disk.state().events.iter().filter(|e| matches!(e, DiskEvent::Write(_, b) if b[0] == 0xD7)).count();
    assert_eq!(data, 0);
}

#[test]
fn maintaining_commits_what_is_a_second_old() {
    set_now(1_000);
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, b"x").unwrap();
    let n = disk.flushes();
    set_now(500_000_000);
    fs.maintain().unwrap();
    assert_eq!(disk.flushes(), n);
    set_now(1_100_000_000);
    fs.maintain().unwrap();
    assert_eq!(disk.flushes(), n + 2);
    fs.maintain().unwrap();
    assert_eq!(disk.flushes(), n + 2);
}

#[test]
fn a_commit_is_two_flushes() {
    let (disk, fs) = fresh(1024);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    fs.write(f, 0, &[1; 9000]).unwrap();
    let n = disk.flushes();
    fs.fsync(f).unwrap();
    assert_eq!(disk.flushes(), n + 2);
    fs.fsync(f).unwrap();
    assert_eq!(disk.flushes(), n + 2, "nothing changed since");
    fs.unlink(ROOT, b"f").unwrap();
    fs.settle(fs.ticket()).unwrap();
    assert_eq!(disk.flushes(), n + 4);
}

#[test]
fn reading_a_long_file_takes_few_requests() {
    let (disk, fs) = fresh(2048);
    let f = fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    for i in 0..512 {
        fs.write(f, i * 4096, &[i as u8; 4096]).unwrap();
    }
    fs.checkpoint().unwrap();
    fs.shrink(usize::MAX);
    disk.state().reads = 0;
    let mut b = [0; 4096];
    for i in 0..512 {
        fs.read(f, i * 4096, &mut b).unwrap();
        assert_eq!(b, [i as u8; 4096]);
    }
    let n = disk.state().reads;
    assert!(n < 40, "{n} requests for 512 blocks");
}

#[test]
fn opaque_directories() {
    let (disk, fs) = fresh(1024);
    let d = fs.mkdir(ROOT, b"d", 0o755, 0, 0).unwrap();
    let f = fs.create(ROOT, b"f", 0o644, 0, 0, 0).unwrap();
    let opaque = |on| SetAttr { opaque: Some(on), ..Default::default() };
    assert!(!fs.attr(d).unwrap().opaque);
    fs.set_attr(d, &opaque(true)).unwrap();
    fs.set_attr(f, &opaque(true)).unwrap();
    // It does not show in the mode, and a new mode does not end it.
    fs.set_attr(d, &SetAttr { mode: Some(0o1700), ..Default::default() }).unwrap();
    let a = fs.attr(d).unwrap();
    assert_eq!((a.mode, a.opaque), (0o041700, true));
    assert!(!fs.attr(f).unwrap().opaque, "only directories can be");
    fs.unmount().unwrap();
    let (_, fs, _) = remount(disk.image());
    assert!(fs.attr(d).unwrap().opaque);
    fs.set_attr(d, &opaque(false)).unwrap();
    assert_eq!(fs.attr(d).unwrap().mode, 0o041700);
    assert!(!fs.attr(d).unwrap().opaque);
}

/// The inode table's first block, as the superblock says.
fn table_start(image: &Image) -> usize {
    u32::from_le_bytes(image[0][36..40].try_into().unwrap()) as usize
}

#[test]
fn a_mount_knows_which_inodes_were_never_used() {
    let (disk, fs) = fresh(4096);
    let made: Vec<_> = (0..100).map(|i| fs.create(ROOT, format!("{i}").as_bytes(), 0, 0, 0, 0).unwrap()).collect();
    // A block of the table in which nothing is in use any more, but was.
    (15..31).for_each(|i| fs.unlink(ROOT, format!("{i}").as_bytes()).unwrap());
    let free = fs.statfs().free_inodes;
    fs.unmount().unwrap();
    let (disk2, fs2, _) = remount(disk.image());
    assert_eq!(fs2.statfs().free_inodes, free);
    checked(&fs2, &disk2);
    assert_eq!(fs2.create(ROOT, b"new", 0, 0, 0, 0).unwrap(), made[15]);
}

#[test]
fn a_lost_block_of_inodes_does_not_take_the_others_with_it() {
    let (disk, fs) = fresh(4096);
    let made: Vec<_> = (0..200).map(|i| fs.create(ROOT, format!("{i}").as_bytes(), 0, 0, 0, 0).unwrap()).collect();
    fs.unmount().unwrap();
    let mut image = disk.image();
    let lost = table_start(&image) + 3;
    image[lost] = std::sync::Arc::new([0; BLOCK]);
    let (_, fs, _) = remount(image);
    for ino in made {
        assert_eq!(fs.attr(ino).is_ok(), !(49..65).contains(&ino), "inode {ino}");
    }
    assert_eq!(fs.create(ROOT, b"new", 0, 0, 0, 0).unwrap(), 49);
    assert!(fs.create(ROOT, b"another", 0, 0, 0, 0).unwrap() < 65);
}

#[test]
fn a_blank_disk_needs_no_zeros() {
    let disk = SimDisk::new(4096);
    format::<Mem, _>(&disk, &Format { blank: true, ..Default::default() }).unwrap();
    let (fs, _) = TestFs::mount(disk.clone(), PLENTY).unwrap();
    fs.create(ROOT, b"f", 0, 0, 0, 0).unwrap();
    checked(&fs, &disk);
}
