//! Checks a raw image against docs/FS.md. Shares no code with the filesystem on purpose.
//! Expects a log with nothing left to replay.

use super::{Block, Image};
use std::collections::{BTreeMap, BTreeSet};

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// CRC-32C one bit at a time.
pub fn crc(parts: &[&[u8]]) -> u32 {
    let mut c = !0u32;
    for p in parts {
        for &x in *p {
            c ^= x as u32;
            for _ in 0..8 {
                c = if c & 1 == 1 { c >> 1 ^ 0x82F6_3B78 } else { c >> 1 };
            }
        }
    }
    !c
}

pub struct Report {
    pub files: usize,
    pub used_blocks: usize,
}

macro_rules! ensure {
    ($cond:expr, $($why:tt)*) => { if !$cond { return Err(format!($($why)*)); } };
}

pub fn check(img: &Image) -> Result<Report, String> {
    let n = img.len() as u32;
    let sb: &Block = &img[0];
    ensure!(&sb[..8] == b"ONDOLFS1", "superblock magic");
    ensure!(u32_at(sb, 124) == crc(&[&sb[..124]]), "superblock checksum");
    ensure!(img[n as usize - 1][..] == sb[..], "superblock copy differs");
    ensure!(u32_at(sb, 16) == n && u32_at(sb, 12) == 4096 && u32_at(sb, 8) == 2, "superblock geometry");
    let f = |i: usize| u32_at(sb, 20 + 4 * i);
    let (js, jl, bs, bl, is, il, icount, data) = (f(0), f(1), f(2), f(3), f(4), f(5), f(6), f(7));
    ensure!(js == 3 && bs == js + jl && is == bs + bl && data == is + il && icount == il * 16, "regions do not follow each other");

    // The log must hold nothing that a mount would replay.
    let uuid = &sb[56..72];
    let head = [1usize, 2]
        .iter()
        .map(|&b| &img[b])
        .filter(|h| &h[..8] == b"ONDOLJHD" && &h[8..24] == uuid && u32_at(&h[..], 124) == crc(&[&h[..124]]))
        .max_by_key(|h| u64_at(&h[..], 24))
        .ok_or("no valid log head")?;
    let t = &img[(js + u32_at(&head[..], 40) % jl) as usize];
    let live = &t[..8] == b"ONDOLTXN" && &t[8..24] == uuid && u64_at(&t[..], 24) == u64_at(&head[..], 32) && u32_at(&t[..], 4092) == crc(&[&t[..4092]]);
    ensure!(!live, "the log is not empty");

    let inode = |ino: u32| -> &[u8] { &img[(is + (ino - 1) / 16) as usize][((ino - 1) % 16) as usize * 256..][..256] };
    let mut owner: BTreeMap<u32, String> = BTreeMap::new();
    let mut names: BTreeMap<u32, u32> = BTreeMap::new();
    let mut subdirs: BTreeMap<u32, u32> = BTreeMap::new();
    let mut parents: BTreeMap<u32, u32> = BTreeMap::from([(1, 1)]);
    let mut dirs = BTreeSet::new();
    let mut files = 0;
    for ino in 1..=icount {
        let i = inode(ino);
        if i.iter().all(|&b| b == 0) {
            continue;
        }
        ensure!(u32_at(i, 252) == crc(&[&ino.to_le_bytes(), &i[..252]]), "inode {ino}: checksum");
        let mode = u32_at(i, 0);
        if mode == 0 {
            ensure!(i[..52].iter().chain(&i[56..252]).all(|&b| b == 0), "inode {ino}: free but not cleared");
            continue;
        }
        files += 1;
        ensure!(u32_at(i, 4) != 0, "inode {ino}: no names, should have been removed");
        let size = u64_at(i, 16);
        let blocks = size.div_ceil(4096);
        // Collect data and indirect blocks, with their file position.
        let mut count = 0u32;
        let mut at: BTreeMap<u64, u32> = BTreeMap::new();
        let mut take = |b: u32, what: String| -> Result<(), String> {
            ensure!(b >= data && b < n - 1, "inode {ino}: {what} points outside the data area ({b})");
            count += 1;
            match owner.insert(b, format!("inode {ino} {what}")) {
                Some(o) => Err(format!("block {b}: used by {o} and by inode {ino} {what}")),
                None => Ok(()),
            }
        };
        for k in 0..12 {
            let b = u32_at(i, 64 + 4 * k);
            if b != 0 {
                take(b, format!("block {k}"))?;
                at.insert(k as u64, b);
            }
        }
        // Pointer blocks still to look at: the block, how many levels of pointers it starts, and
        // the first file block below it. The third tree shares its place with short link targets.
        let third = if mode & 0o170000 == 0o120000 { 0 } else { u32_at(i, 120) };
        let mut tables = vec![(u32_at(i, 112), 1u32, 12u64), (u32_at(i, 116), 2, 12 + 1024), (third, 3, 12 + 1024 + (1 << 20))];
        tables.retain(|t| t.0 != 0);
        while let Some((b, levels, first)) = tables.pop() {
            take(b, format!("{levels}-level pointers from {first}"))?;
            let mut any = false;
            for k in 0..1024 {
                let below = u32_at(&img[b as usize][..], 4 * k);
                if below == 0 {
                    continue;
                }
                any = true;
                let first = first + ((k as u64) << (10 * (levels - 1)));
                if levels > 1 {
                    tables.push((below, levels - 1, first));
                } else {
                    take(below, format!("block {first}"))?;
                    at.insert(first, below);
                }
            }
            ensure!(any, "inode {ino}: empty pointer block");
        }
        ensure!(count == u32_at(i, 48), "inode {ino}: says {} blocks, has {count}", u32_at(i, 48));
        let kind = mode & 0o170000;
        if let Some((&last, _)) = at.last_key_value() {
            ensure!(kind == 0o120000 || last < blocks, "inode {ino}: block {last} is past the end ({size} bytes)");
        }
        let tail = (size % 4096) as usize;
        if tail != 0
            && kind == 0o100000
            && let Some(&b) = at.get(&(blocks - 1))
        {
            ensure!(img[b as usize][tail..].iter().all(|&x| x == 0), "inode {ino}: bytes after the end are not zero");
        }
        match kind {
            0o040000 => {
                dirs.insert(ino);
                ensure!(tail == 0 && at.len() as u64 == blocks, "directory {ino}: hole or odd size");
                let mut here = BTreeSet::new();
                for (k, &b) in at.values().enumerate() {
                    let d = &img[b as usize][..];
                    ensure!(u32_at(d, 4092) == crc(&[&ino.to_le_bytes(), &d[..4092]]), "directory {ino}: checksum of block {k}");
                    ensure!(d[3960..4092].iter().all(|&x| x == 0), "directory {ino}: junk after the slots");
                    for s in d[..3960].chunks(264) {
                        let t = u32_at(s, 0);
                        if t == 0 {
                            ensure!(s.iter().all(|&x| x == 0), "directory {ino}: free slot not cleared");
                            continue;
                        }
                        let len = s[5] as usize;
                        let name = s[8..8 + len].to_vec();
                        ensure!(len > 0 && s[6..8] == [0, 0] && s[8 + len..].iter().all(|&x| x == 0), "directory {ino}: malformed slot");
                        ensure!(!name.contains(&0) && !name.contains(&b'/') && name != b"." && name != b"..", "directory {ino}: bad name");
                        ensure!(here.insert(name.clone()), "directory {ino}: a name twice");
                        ensure!(t <= icount && u32_at(inode(t), 0) != 0, "directory {ino}: {} points to a free inode", String::from_utf8_lossy(&name));
                        let m = u32_at(inode(t), 0);
                        ensure!(s[4] as u32 == m >> 12, "directory {ino}: wrong type for {}", String::from_utf8_lossy(&name));
                        *names.entry(t).or_default() += 1;
                        if m & 0o170000 == 0o040000 {
                            *subdirs.entry(ino).or_default() += 1;
                            ensure!(parents.insert(t, ino).is_none(), "directory {t}: two names");
                            ensure!(u32_at(inode(t), 56) == ino, "directory {t}: wrong parent");
                        }
                    }
                }
            }
            0o120000 => {
                ensure!(size > 0 && size < 4096, "link {ino}: size {size}");
                ensure!((size > 132) == (at.len() == 1), "link {ino}: target in the wrong place");
            }
            0o100000 => {}
            _ => ensure!(size == 0 && at.is_empty(), "node {ino}: has contents"),
        }
    }
    for ino in 1..=icount {
        let (mode, nlink) = (u32_at(inode(ino), 0), u32_at(inode(ino), 4));
        if mode == 0 {
            continue;
        }
        let want = if dirs.contains(&ino) { 2 + subdirs.get(&ino).unwrap_or(&0) } else { *names.get(&ino).unwrap_or(&0) };
        ensure!(nlink == want, "inode {ino}: link count {nlink}, should be {want}");
        ensure!(ino == 1 || names.contains_key(&ino), "inode {ino}: in no directory");
        if dirs.contains(&ino) {
            let mut d = ino;
            for _ in 0..=dirs.len() {
                d = parents[&d];
            }
            ensure!(d == 1, "directory {ino}: not below the root");
        }
    }
    let mut used = 0;
    for b in 0..bl * 32768 {
        let set = img[(bs + b / 32768) as usize][(b % 32768 / 8) as usize] >> (b % 8) & 1 == 1;
        let want = b < data || b >= n - 1 || owner.contains_key(&b);
        used += (set && b < n) as usize;
        ensure!(set == want, "block {b}: bitmap says {set}, but it is {}", owner.get(&b).cloned().unwrap_or("unused".into()));
    }
    Ok(Report { files, used_blocks: used })
}
