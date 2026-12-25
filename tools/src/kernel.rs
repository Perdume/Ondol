//! Turns the kernel ELF into the header sector and flat image that stage2 loads, and
//! refuses kernels that stage2 or the memory layout could not handle (docs/BOOT.md 6).

const BASE: u64 = 0xffff_ffff_8020_0000;
const LIMIT: u64 = 0xffff_ffff_c000_0000;
const LOAD_PA: u64 = 0x20_0000;
const PAGE: u64 = 4096;
const SECTOR: usize = 512;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const PF_W: u32 = 2;

pub struct Kernel {
    entry: u64,
    mem_bytes: u64,
    image: Vec<u8>,
}

struct Segment {
    flags: u32,
    offset: u64,
    start: u64,
    filesz: u64,
    end: u64,
}

fn field<const N: usize>(b: &[u8], at: u64) -> Result<[u8; N], String> {
    usize::try_from(at).ok()
        .and_then(|at| b.get(at..at.checked_add(N)?))
        .map(|s| s.try_into().unwrap())
        .ok_or_else(|| "the ELF file is cut short".into())
}
fn u16_at(b: &[u8], at: u64) -> Result<u16, String> {
    field(b, at).map(u16::from_le_bytes)
}
fn u32_at(b: &[u8], at: u64) -> Result<u32, String> {
    field(b, at).map(u32::from_le_bytes)
}
fn u64_at(b: &[u8], at: u64) -> Result<u64, String> {
    field(b, at).map(u64::from_le_bytes)
}

impl Kernel {
    pub fn from_elf(elf: &[u8]) -> Result<Kernel, String> {
        if elf.get(..7) != Some(b"\x7fELF\x02\x01\x01") || u16_at(elf, 18)? != 62 {
            return Err("not a little-endian x86-64 ELF file".into());
        }
        // ET_EXEC, or ET_DYN for a kernel that moves itself to another place (arch/boot.rs).
        if !matches!(u16_at(elf, 16)?, 2 | 3) {
            return Err("not an executable".into());
        }
        let entry = u64_at(elf, 24)?;
        let (phoff, phentsize, phnum) = (u64_at(elf, 32)?, u16_at(elf, 54)?, u16_at(elf, 56)?);
        if phentsize != 56 {
            return Err(format!("unexpected program header size {phentsize}"));
        }

        let mut segs: Vec<Segment> = Vec::new();
        for i in 0..u64::from(phnum) {
            let ph = phoff.checked_add(i * 56).ok_or("bad program header offset")?;
            let (kind, flags) = (u32_at(elf, ph)?, u32_at(elf, ph + 4)?);
            let (offset, start) = (u64_at(elf, ph + 8)?, u64_at(elf, ph + 16)?);
            let (filesz, memsz) = (u64_at(elf, ph + 32)?, u64_at(elf, ph + 40)?);
            match kind {
                PT_INTERP | PT_DYNAMIC => return Err("the kernel must not need a dynamic linker".into()),
                PT_LOAD if memsz > 0 => {}
                _ => continue,
            }
            let end = start.checked_add(memsz).filter(|&e| start >= BASE && e <= LIMIT)
                .ok_or_else(|| format!("segment at {start:#x} is outside the kernel's range"))?;
            if filesz > memsz || offset.checked_add(filesz).is_none_or(|e| e > elf.len() as u64) {
                return Err(format!("segment at {start:#x} has impossible sizes"));
            }
            if flags & PF_W != 0 && flags & PF_X != 0 {
                return Err(format!("segment at {start:#x} is both writable and executable"));
            }
            if let Some(prev) = segs.last() {
                if start < prev.end {
                    return Err(format!("segment at {start:#x} overlaps or is out of order"));
                }
                if flags != prev.flags && start / PAGE == (prev.end - 1) / PAGE {
                    return Err(format!("segment at {start:#x} shares a page with one of other permissions"));
                }
            }
            segs.push(Segment { flags, offset, start, filesz, end });
        }
        match segs.first() {
            None => return Err("no loadable segment".into()),
            Some(s) if s.start != BASE => return Err(format!("the first segment is at {:#x}, not {BASE:#x}", s.start)),
            _ => {}
        }

        let mut image = Vec::new();
        for s in segs.iter().filter(|s| s.filesz > 0) {
            image.resize((s.start - BASE) as usize, 0);
            image.extend_from_slice(&elf[s.offset as usize..(s.offset + s.filesz) as usize]);
        }
        if !segs.iter().any(|s| s.flags & PF_X != 0 && (s.start..s.start + s.filesz).contains(&entry)) {
            return Err(format!("entry point {entry:#x} is not in executable code"));
        }
        let mem_bytes = (segs.last().unwrap().end - BASE).next_multiple_of(PAGE);
        Ok(Kernel { entry, mem_bytes, image })
    }

    pub fn file_bytes(&self) -> usize {
        self.image.len()
    }

    /// The header sector followed by the image, padded to whole sectors.
    pub fn to_disk(&self) -> Vec<u8> {
        let mut d = Vec::with_capacity(SECTOR * 2 + self.image.len());
        d.extend_from_slice(b"ONDOLKRN");
        for v in [self.entry, LOAD_PA, self.image.len() as u64, self.mem_bytes] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.extend_from_slice(&crc32(&self.image).to_le_bytes());
        let header_crc = crc32(&d);
        d.extend_from_slice(&header_crc.to_le_bytes());
        d.resize(SECTOR, 0);
        d.extend_from_slice(&self.image);
        d.resize(d.len().next_multiple_of(SECTOR), 0);
        d
    }
}

/// The part of an ELF file that is loaded, for a package: without symbols and what debuggers want. Nothing else is
/// asked of it, for whoever signs a package answers for the kernel.
pub fn stripped(elf: &[u8]) -> Result<Vec<u8>, String> {
    if elf.get(..6) != Some(b"\x7fELF\x02\x01") || u16_at(elf, 18)? != 62 || u16_at(elf, 54)? != 56 {
        return Err("not a little-endian x86-64 ELF file".into());
    }
    let (phoff, phnum) = (u64_at(elf, 32)?, u64::from(u16_at(elf, 56)?));
    let mut end = phoff.checked_add(phnum * 56).ok_or("bad program header offset")?.max(64);
    for i in 0..phnum {
        let ph = phoff + i * 56;
        let (offset, filesz) = (u64_at(elf, ph + 8)?, u64_at(elf, ph + 32)?);
        end = end.max(offset.checked_add(filesz).ok_or("a segment has impossible sizes")?);
    }
    let mut out = elf.get(..end as usize).ok_or("its end is missing")?.to_vec();
    out[40..48].fill(0); // e_shoff
    out[60..64].fill(0); // e_shnum, e_shstrndx
    Ok(out)
}

/// CRC-32 (IEEE 802.3, reflected).
fn crc32(data: &[u8]) -> u32 {
    let table: [u32; 256] = std::array::from_fn(|i| {
        (0..8).fold(i as u32, |c, _| if c & 1 != 0 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 })
    });
    !data.iter().fold(!0, |c, &b| c >> 8 ^ table[(c as u8 ^ b) as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: u32 = 4;
    const RX: u32 = 5;
    const RW: u32 = 6;

    /// (type, flags, address, file bytes, memory size)
    type Ph = (u32, u32, u64, Vec<u8>, u64);

    fn elf(kind: u16, entry: u64, phs: &[Ph]) -> Vec<u8> {
        let mut e = b"\x7fELF\x02\x01\x01".to_vec();
        e.resize(16, 0);
        e.extend(kind.to_le_bytes());
        e.extend(62u16.to_le_bytes());
        e.extend(1u32.to_le_bytes());
        e.extend(entry.to_le_bytes());
        e.extend(64u64.to_le_bytes());
        e.extend([0; 12]);
        e.extend(64u16.to_le_bytes());
        e.extend(56u16.to_le_bytes());
        e.extend((phs.len() as u16).to_le_bytes());
        e.extend([0; 6]);
        let mut at = 64 + 56 * phs.len() as u64;
        for (kind, flags, addr, data, memsz) in phs {
            e.extend(kind.to_le_bytes());
            e.extend(flags.to_le_bytes());
            for v in [at, *addr, 0xdead, data.len() as u64, *memsz, PAGE] {
                e.extend(v.to_le_bytes());
            }
            at += data.len() as u64;
        }
        phs.iter().for_each(|p| e.extend(&p.3));
        e
    }

    fn good() -> Vec<Ph> {
        vec![
            (PT_LOAD, RX, BASE, vec![1; 100], 100),
            (PT_LOAD, R, BASE + 0x1000, vec![2; 10], 10),
            (0x6474_e551, RW, 0, vec![], 0),
            (PT_LOAD, RW, BASE + 0x2000, vec![3; 5], 0x5001),
        ]
    }

    #[test]
    fn crc_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn flattens_segments_and_writes_the_header() {
        let k = Kernel::from_elf(&elf(2, BASE + 4, &good())).unwrap();
        assert_eq!((k.image.len(), k.mem_bytes), (0x2005, 0x8000));
        assert_eq!((k.image[99], k.image[100], k.image[0x1000], k.image[0x100a], k.image[0x2004]), (1, 0, 2, 0, 3));
        assert_eq!(Kernel::from_elf(&elf(3, BASE + 4, &good())).unwrap().image, k.image);
        let d = k.to_disk();
        assert_eq!(d.len(), 512 + 0x2200);
        assert_eq!(&d[..8], b"ONDOLKRN");
        assert_eq!(u64_at(&d, 8).unwrap(), BASE + 4);
        assert_eq!((u64_at(&d, 16).unwrap(), u64_at(&d, 24).unwrap(), u64_at(&d, 32).unwrap()), (LOAD_PA, 0x2005, 0x8000));
        assert_eq!(u32_at(&d, 40).unwrap(), crc32(&d[512..512 + 0x2005]));
        assert_eq!(u32_at(&d, 44).unwrap(), crc32(&d[..44]));
    }

    #[test]
    fn strips_what_is_not_loaded() {
        let mut e = elf(2, BASE + 4, &good());
        let whole = stripped(&e).unwrap();
        e[40] = 1;
        e[60] = 9;
        e.extend([0xaa; 5000]);
        assert_eq!(stripped(&e).unwrap(), whole);
        assert!(whole.len() < e.len());
        assert_eq!(Kernel::from_elf(&whole).unwrap().image, Kernel::from_elf(&e).unwrap().image);
        assert!(stripped(&whole[..whole.len() - 1]).is_err());
        assert!(stripped(b"MZ").is_err());
    }

    #[test]
    fn rejects_unusable_kernels() {
        let reject = |why: &str, kind, entry, change: &dyn Fn(&mut Vec<Ph>)| {
            let mut phs = good();
            change(&mut phs);
            let e = Kernel::from_elf(&elf(kind, entry, &phs)).err().unwrap_or_else(|| panic!("accepted: {why}"));
            assert!(e.contains(why), "expected {why:?}, got {e:?}");
        };
        let entry = BASE + 4;
        reject("not an executable", 1, entry, &|_| {});
        reject("dynamic linker", 2, entry, &|p| p.push((PT_DYNAMIC, R, BASE, vec![], 0)));
        reject("dynamic linker", 2, entry, &|p| p.push((PT_INTERP, R, BASE, vec![], 0)));
        reject("writable and executable", 2, entry, &|p| p[0].1 = 7);
        reject("outside", 2, entry, &|p| p[0].2 = 0x20_0000);
        reject("outside", 2, entry, &|p| p[3].4 = LIMIT - BASE);
        reject("first segment", 2, entry, &|p| { p.remove(0); });
        reject("overlaps", 2, entry, &|p| p[1].2 = BASE + 50);
        reject("overlaps", 2, entry, &|p| p.swap(0, 1));
        reject("shares a page", 2, entry, &|p| p[1].2 = BASE + 200);
        reject("impossible sizes", 2, entry, &|p| p[0].4 = 99);
        reject("not in executable", 2, BASE + 0x1000, &|_| {});
        reject("not in executable", 2, BASE + 100, &|_| {});
        reject("no loadable", 2, entry, &|p| p.clear());
        let whole = elf(2, entry, &good());
        for n in 0..whole.len() {
            assert!(Kernel::from_elf(&whole[..n]).is_err(), "accepted a file cut to {n} bytes");
        }
    }
}
