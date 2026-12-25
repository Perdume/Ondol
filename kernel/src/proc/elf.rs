//! ELF64 header parsing. Pure functions over bytes, no kernel types, so the
//! rules can be tested on the host.

/// Not an ELF executable for this machine, or damaged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bad;

pub const PAGE: u64 = 4096;
pub const EHDR_SIZE: usize = 64;
pub const PHDR_SIZE: usize = 56;
/// Linux refuses program header tables larger than 64 KiB; one page is plenty
/// and keeps the read bounded.
pub const MAX_PHDRS: usize = 64;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

#[derive(Clone, Copy, Debug)]
pub struct Header {
    /// ET_DYN: a position-independent program that we place ourselves.
    pub pie: bool,
    pub entry: u64,
    pub phoff: u64,
    pub phnum: usize,
}

/// One PT_LOAD segment.
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

impl Segment {
    pub fn page_start(&self) -> u64 {
        self.vaddr & !(PAGE - 1)
    }

    /// End of the segment in memory, rounded up to a page.
    pub fn page_end(&self) -> u64 {
        (self.vaddr + self.memsz + PAGE - 1) & !(PAGE - 1)
    }
}

/// What the program headers say, independent of where the program is placed.
#[derive(Debug)]
pub struct Layout {
    /// Lowest and highest page boundaries covered by the segments.
    pub start: u64,
    pub end: u64,
    /// End of the highest segment without rounding: where the heap begins.
    pub brk: u64,
    /// Largest alignment any segment asks for (at least a page).
    pub align: u64,
    /// Address of the program headers in memory, before the load bias.
    pub phdr: u64,
    /// Offset and length in the file of the name of the dynamic linker, its NUL included.
    pub interpreter: Option<(u64, u64)>,
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u32_at(b, off) as u64 | (u32_at(b, off + 4) as u64) << 32
}

/// Parses the file header. `b` is the beginning of the file.
pub fn header(b: &[u8]) -> Result<Header, Bad> {
    if b.len() < EHDR_SIZE || b[..4] != *b"\x7fELF" {
        return Err(Bad);
    }
    // 64-bit, little endian, current version.
    if b[4] != 2 || b[5] != 1 || b[6] != 1 {
        return Err(Bad);
    }
    let kind = u16_at(b, 16);
    if (kind != 2 && kind != 3) || u16_at(b, 18) != 62 {
        return Err(Bad);
    }
    let phnum = u16_at(b, 56) as usize;
    if u16_at(b, 54) as usize != PHDR_SIZE || phnum == 0 || phnum > MAX_PHDRS {
        return Err(Bad);
    }
    let phoff = u64_at(b, 32);
    if phoff > i64::MAX as u64 - (MAX_PHDRS * PHDR_SIZE) as u64 {
        return Err(Bad);
    }
    Ok(Header { pie: kind == 3, entry: u64_at(b, 24), phoff, phnum })
}

/// The loadable segments of a program header table.
pub fn segments(table: &[u8]) -> impl Iterator<Item = Segment> + '_ {
    table.chunks_exact(PHDR_SIZE).filter(|p| u32_at(p, 0) == PT_LOAD).map(|p| Segment {
        flags: u32_at(p, 4),
        offset: u64_at(p, 8),
        vaddr: u64_at(p, 16),
        filesz: u64_at(p, 32),
        memsz: u64_at(p, 40),
    }).filter(|s| s.memsz != 0)
}

/// Checks every segment and sums up the program's shape. `limit` is the end of
/// the user half: nothing may reach it even before a load bias is added.
pub fn layout(hdr: &Header, table: &[u8], limit: u64) -> Result<Layout, Bad> {
    let mut out = Layout { start: u64::MAX, end: 0, brk: 0, align: PAGE, phdr: 0, interpreter: None };
    let mut declared_phdr = None;
    for p in table.chunks_exact(PHDR_SIZE) {
        match u32_at(p, 0) {
            // The first one counts, as on Linux.
            PT_INTERP if out.interpreter.is_none() => out.interpreter = Some((u64_at(p, 8), u64_at(p, 32))),
            PT_PHDR => declared_phdr = Some(u64_at(p, 16)),
            PT_LOAD => {
                let align = u64_at(p, 48);
                if align.is_power_of_two() && align <= 1 << 30 {
                    out.align = out.align.max(align);
                }
            }
            _ => {}
        }
    }
    for s in segments(table) {
        if s.filesz > s.memsz || s.offset % PAGE != s.vaddr % PAGE {
            return Err(Bad);
        }
        let end = s.vaddr.checked_add(s.memsz).ok_or(Bad)?;
        if end > limit || s.offset.checked_add(s.filesz).is_none_or(|e| e > i64::MAX as u64) {
            return Err(Bad);
        }
        out.start = out.start.min(s.page_start());
        out.end = out.end.max(s.page_end());
        out.brk = out.brk.max(end);
        // The segment that holds the table tells where it lands in memory.
        if s.offset <= hdr.phoff && hdr.phoff - s.offset < s.filesz {
            out.phdr = hdr.phoff - s.offset + s.vaddr;
        }
    }
    if out.end == 0 {
        return Err(Bad);
    }
    if let Some(at) = declared_phdr {
        out.phdr = at;
    }
    Ok(out)
}

/// Splits a `#!` line into the interpreter and its optional single argument.
/// `None` means the line is not a usable script header.
pub fn shebang(b: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let rest = b.strip_prefix(b"#!")?;
    let blank = |c: &u8| *c == b' ' || *c == b'\t';
    let line = match rest.iter().position(|&c| c == b'\n') {
        Some(n) => &rest[..n],
        // No newline in the window: fine for a short file, but if the window
        // is full the interpreter's name itself must have ended inside it.
        None if b.len() < 256 => rest,
        None => {
            let start = rest.iter().position(|c| !blank(c))?;
            rest[start..].iter().position(blank)?;
            rest
        }
    };
    let line = &line[..line.iter().position(|&c| c == 0).unwrap_or(line.len())];
    let start = line.iter().position(|c| !blank(c))?;
    let end = line.iter().rposition(|c| !blank(c))? + 1;
    let line = &line[start..end];
    match line.iter().position(blank) {
        None => Some((line, None)),
        Some(n) => {
            let arg = &line[n..];
            let skip = arg.iter().position(|c| !blank(c))?;
            Some((&line[..n], Some(&arg[skip..])))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_lines() {
        assert_eq!(shebang(b"#!/bin/sh\necho"), Some((&b"/bin/sh"[..], None)));
        assert_eq!(shebang(b"#! /bin/sh  -e x \n"), Some((&b"/bin/sh"[..], Some(&b"-e x"[..]))));
        assert_eq!(shebang(b"#!/bin/sh"), Some((&b"/bin/sh"[..], None)));
        assert_eq!(shebang(b"#!\n"), None);
        assert_eq!(shebang(b"#!  \t \n"), None);
        assert_eq!(shebang(b"echo"), None);
        let mut long = std::vec![b'a'; 256];
        long[0] = b'#';
        long[1] = b'!';
        assert_eq!(shebang(&long), None);
        long[100] = b' ';
        assert_eq!(shebang(&long).map(|(i, _)| i.len()), Some(98));
    }

    fn program(segs: &[(u32, u32, u64, u64, u64, u64, u64)]) -> std::vec::Vec<u8> {
        let mut t = std::vec::Vec::new();
        for &(kind, flags, off, va, filesz, memsz, align) in segs {
            t.extend(kind.to_le_bytes());
            t.extend(flags.to_le_bytes());
            for v in [off, va, va, filesz, memsz, align] {
                t.extend(v.to_le_bytes());
            }
        }
        t
    }

    #[test]
    fn layouts() {
        let hdr = Header { pie: true, entry: 0, phoff: 64, phnum: 2 };
        let limit = 0x7fff_ffff_f000;
        let t = program(&[(1, 5, 0, 0, 0x2345, 0x2345, 4096), (1, 6, 0x2ff0, 0x3ff0, 0x20, 0x5000, 4096)]);
        let l = layout(&hdr, &t, limit).unwrap();
        assert_eq!((l.start, l.end, l.brk, l.phdr), (0, 0x9000, 0x8ff0, 64));
        // Misaligned offset, file part larger than memory part, wrap-around.
        for bad in [(1, 5, 1, 0, 1, 1, 4096), (1, 5, 0, 0, 2, 1, 4096), (1, 5, 0, u64::MAX - 4095, 1, 4096, 4096)] {
            assert_eq!(layout(&hdr, &program(&[bad]), limit).unwrap_err(), Bad);
        }
        let t = program(&[(3, 4, 0x238, 0x238, 28, 28, 1), (1, 5, 0, 0, 0x2345, 0x2345, 4096)]);
        assert_eq!(layout(&hdr, &t, limit).unwrap().interpreter, Some((0x238, 28)));
        assert_eq!(layout(&hdr, &program(&[]), limit).unwrap_err(), Bad);
    }
}
