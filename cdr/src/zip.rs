//! ZIP: what is in an archive, and the contents of one file at a time. Nothing is ever written under a name that comes
//! from an archive.

use crate::pdf::is_pdf;
use crate::photo::{Format, behind};
use crate::report::{Found, What, harmless};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF};
use ondol_proto::quarantine::Status;

/// More than that are not looked at, only counted.
const MOST_ENTRIES: usize = 65536;
/// As much of a file as it takes to see what it is.
const PEEK: usize = 1029;

pub fn is_zip(d: &[u8]) -> bool {
    // The second is an archive with nothing in it.
    d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Folder,
    Pdf,
    Picture,
    /// With what makes it dangerous, if anything does.
    Other(Option<&'static str>),
}

/// One line of the directory.
#[derive(Debug)]
pub struct Item {
    /// As it may be shown.
    pub name: String,
    pub size: u64,
    pub kind: Kind,
    /// Where its data is, and how it is packed. Nothing if it is locked, or packed in a way that is not known.
    data: Option<(u32, u32, Method)>,
    crc: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Method {
    Stored,
    Deflated,
}

pub struct Archive<'a> {
    d: &'a [u8],
    pub items: Vec<Item>,
}

fn le16(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*d.get(at..)?.first_chunk()?) as usize)
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*d.get(at..)?.first_chunk()?))
}

fn le64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*d.get(at..)?.first_chunk()?))
}

/// Where the directory is, and how many lines it has.
struct Directory {
    at: usize,
    count: u64,
    /// Bytes in front of the archive, which its numbers do not know of.
    before: usize,
    comment: bool,
    /// Behind the archive and its comment.
    end: usize,
}

fn directory(d: &[u8]) -> Option<Directory> {
    const END: usize = 22;
    // Anything may stand behind the archive, so the last of them that makes sense counts.
    let mut top = d.len().checked_sub(END)? + 4;
    loop {
        let at = d[..top].windows(4).rposition(|w| w == b"PK\x05\x06")?;
        if let Some(found) = directory_of(d, at) {
            return Some(found);
        }
        top = at + 3;
    }
}

fn directory_of(d: &[u8], end: usize) -> Option<Directory> {
    let comment = le16(d, end + 20)?;
    let (mut count, mut size, mut from) = (le16(d, end + 10)? as u64, le32(d, end + 12)? as u64, le32(d, end + 16)? as u64);
    let mut behind = end;
    // The large format has the same numbers in another place, which a pointer in front of this one leads to.
    if (count == 0xffff || size == 0xffff_ffff || from == 0xffff_ffff)
        && let Some(at) = end.checked_sub(20 + 56)
        && d[at + 56..].starts_with(b"PK\x06\x07")
        && d[at..].starts_with(b"PK\x06\x06")
    {
        (count, size, from) = (le64(d, at + 32)?, le64(d, at + 40)?, le64(d, at + 48)?);
        behind = at;
    }
    let at = behind.checked_sub(usize::try_from(size).ok()?)?;
    let before = at.checked_sub(usize::try_from(from).ok()?)?;
    let fine = if count == 0 { size == 0 } else { d[at..].starts_with(b"PK\x01\x02") };
    fine.then_some(Directory { at, count, before, comment: comment > 0, end: (end + 22 + comment).min(d.len()) })
}

impl<'a> Archive<'a> {
    pub fn open(d: &'a [u8], found: &mut Found) -> Result<Archive<'a>, Status> {
        let dir = directory(d).ok_or(Status::Broken)?;
        behind(&d[..dir.before], found);
        behind(&d[dir.end..], found);
        let mut items = Vec::new();
        let mut at = dir.at;
        for _ in 0..dir.count.min(MOST_ENTRIES as u64) {
            let (item, next) = line(d, at, dir.before, found).ok_or(Status::Broken)?;
            items.push(item);
            at = next;
        }
        found.many(What::Unlisted, u32::try_from(dir.count - items.len() as u64).unwrap_or(u32::MAX));
        found.many(What::Comment, dir.comment as u32);
        let mut a = Archive { d, items };
        let mut unpacker = Box::<DecompressorOxide>::default();
        for i in 0..a.items.len() {
            if a.items[i].kind != Kind::Folder {
                let mut start = [0; PEEK];
                let n = a.peek(&a.items[i], &mut unpacker, &mut start);
                a.items[i].kind = kind(&a.items[i].name, &start[..n]);
            }
        }
        Ok(a)
    }

    /// The first bytes of a file, and how many there are.
    fn peek(&self, item: &Item, unpacker: &mut DecompressorOxide, out: &mut [u8]) -> usize {
        let most = out.len().min(usize::try_from(item.size).unwrap_or(usize::MAX));
        let out = &mut out[..most];
        match item.data {
            None => 0,
            Some((from, len, Method::Stored)) => {
                let n = most.min(len as usize);
                out[..n].copy_from_slice(&self.d[from as usize..][..n]);
                n
            }
            Some((from, len, Method::Deflated)) => {
                unpacker.init();
                decompress(unpacker, &self.d[from as usize..][..len as usize], out, 0, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF).2
            }
        }
    }

    /// Everything that is in a file, which has exactly as much as the directory says.
    pub fn unpack(&self, item: &Item) -> Result<Vec<u8>, Status> {
        let (from, len, method) = item.data.ok_or(Status::Unknown)?;
        let packed = &self.d[from as usize..][..len as usize];
        let size = usize::try_from(item.size).map_err(|_| Status::TooLarge)?;
        let out = match method {
            Method::Stored if packed.len() == size => packed.to_vec(),
            Method::Stored => return Err(Status::Broken),
            Method::Deflated => {
                let mut out = vec![0; size];
                let mut unpacker = Box::<DecompressorOxide>::default();
                let (how, _, n) = decompress(&mut unpacker, packed, &mut out, 0, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
                if how != TINFLStatus::Done || n != size {
                    return Err(Status::Broken);
                }
                out
            }
        };
        if crc32fast::hash(&out) == item.crc { Ok(out) } else { Err(Status::Broken) }
    }
}

/// The line at `at`, and where the next one begins.
fn line(d: &[u8], at: usize, before: usize, found: &mut Found) -> Option<(Item, usize)> {
    const LOCKED: usize = 1;
    const UTF8: usize = 1 << 11;
    if !d.get(at..)?.starts_with(b"PK\x01\x02") {
        return None;
    }
    let (flags, method, crc) = (le16(d, at + 8)?, le16(d, at + 10)?, le32(d, at + 16)?);
    let (mut packed, mut size, mut from) = (le32(d, at + 20)? as u64, le32(d, at + 24)? as u64, le32(d, at + 42)? as u64);
    let (name, extra, comment) = (le16(d, at + 28)?, le16(d, at + 30)?, le16(d, at + 32)?);
    let raw = d.get(at + 46..at + 46 + name)?;
    let extras = d.get(at + 46 + name..at + 46 + name + extra)?;
    let mut shown = None;
    let mut rest = extras;
    while let (Some(id), Some(len)) = (le16(rest, 0), le16(rest, 2)) {
        let Some(body) = rest.get(4..4 + len) else { break };
        match id {
            // Those numbers that had no room above, in this order.
            1 => {
                let mut at = 0;
                for n in [&mut size, &mut packed, &mut from] {
                    if *n == 0xffff_ffff {
                        *n = le64(body, at)?;
                        at += 8;
                    }
                }
            }
            // The name once more, in Unicode, and a sum that says which name it stands for.
            0x7075 if body.first() == Some(&1) && le32(body, 1) == Some(crc32fast::hash(raw)) => shown = std::str::from_utf8(&body[5..]).ok().map(String::from),
            _ => {}
        }
        rest = &rest[4 + len..];
    }
    let folder = raw.last().is_some_and(|b| matches!(b, b'/' | b'\\'));
    let (name, wrong) = harmless(&shown.unwrap_or_else(|| text(raw, flags & UTF8 != 0)));
    found.many(What::WrongName, wrong as u32);
    found.many(What::Comment, (comment > 0) as u32);
    let locked = flags & LOCKED != 0;
    found.many(What::Locked, locked as u32);
    let method = match method {
        0 if !locked => Some(Method::Stored),
        8 if !locked => Some(Method::Deflated),
        _ => None,
    };
    let data = method.and_then(|m| {
        let at = before.checked_add(usize::try_from(from).ok()?)?;
        if !d.get(at..)?.starts_with(b"PK\x03\x04") {
            return None;
        }
        let start = at + 30 + le16(d, at + 26)? + le16(d, at + 28)?;
        let len = usize::try_from(packed).ok()?;
        d.get(start..start.checked_add(len)?)?;
        // The whole file is far smaller than that.
        Some((start as u32, len as u32, m))
    });
    let kind = if folder { Kind::Folder } else { Kind::Other(None) };
    Some((Item { name, size, kind, data, crc }, at + 46 + raw.len() + extra + comment))
}

/// A name in whatever was usual where the archive comes from.
fn text(raw: &[u8], utf8: bool) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.into(),
        Err(_) if !utf8 => cp949(raw).unwrap_or_else(|| String::from_utf8_lossy(raw).into()),
        Err(_) => String::from_utf8_lossy(raw).into(),
    }
}

/// Korean Windows. Nothing if it is not that.
fn cp949(raw: &[u8]) -> Option<String> {
    static TABLE: &[u8] = include_bytes!("../assets/cp949.bin");
    const COLUMNS: usize = 0xfe - 0x41 + 1;
    let mut out = String::new();
    let mut bytes = raw.iter().map(|&b| b as usize);
    while let Some(a) = bytes.next() {
        if a < 0x80 {
            out.push(a as u8 as char);
            continue;
        }
        let b = bytes.next()?;
        let at = (a.checked_sub(0x81)? * COLUMNS + b.checked_sub(0x41).filter(|&b| b < COLUMNS)?) * 2;
        out.push(char::from_u32(le16(TABLE, at)? as u32).filter(|&c| c != '\0')?);
    }
    Some(out)
}

fn kind(name: &str, start: &[u8]) -> Kind {
    if Format::of(start).is_some() {
        Kind::Picture
    } else if is_pdf(start) {
        Kind::Pdf
    } else {
        Kind::Other(danger(name, start))
    }
}

const PROGRAM: &str = "실행 파일";
const SCRIPT: &str = "스크립트";
const SHORTCUT: &str = "바로 가기";
const MACROS: &str = "매크로가 든 문서";
const IMAGE: &str = "디스크 이미지";

/// What Windows, macOS or Linux would run, or let run, if somebody opened it.
fn danger(name: &str, start: &[u8]) -> Option<&'static str> {
    const ENDINGS: [(&str, &[&str]); 5] = [
        (PROGRAM, &["exe", "com", "scr", "pif", "cpl", "dll", "ocx", "sys", "drv", "msi", "msp", "mst", "msix", "msixbundle", "appx", "appxbundle", "appinstaller", "gadget", "xll", "wll", "jar", "apk", "aab", "ipa", "pkg", "deb", "rpm", "appimage", "run", "elf", "so", "dylib"]),
        (SCRIPT, &["bat", "cmd", "ps1", "psm1", "psd1", "ps1xml", "vbs", "vbe", "vb", "js", "jse", "mjs", "wsf", "wsh", "wsc", "sct", "hta", "chm", "reg", "inf", "msc", "sh", "bash", "zsh", "command", "csh", "ksh", "py", "pyc", "pyw", "pyz", "rb", "pl", "lua", "ahk", "applescript", "scpt", "settingcontent-ms", "library-ms", "search-ms"]),
        (SHORTCUT, &["lnk", "url", "website", "scf", "desktop", "webloc", "jnlp", "application", "appref-ms"]),
        (MACROS, &["docm", "dotm", "xlsm", "xlsb", "xltm", "xlam", "pptm", "potm", "ppsm", "ppam", "sldm", "accde", "accdb", "mdb", "mde", "one"]),
        (IMAGE, &["iso", "img", "vhd", "vhdx", "vmdk", "dmg", "udf"]),
    ];
    const STARTS: [(&str, &[u8]); 10] = [
        (PROGRAM, b"MZ"),
        (PROGRAM, b"\x7fELF"),
        (PROGRAM, b"\xfe\xed\xfa\xce"),
        (PROGRAM, b"\xfe\xed\xfa\xcf"),
        (PROGRAM, b"\xce\xfa\xed\xfe"),
        (PROGRAM, b"\xcf\xfa\xed\xfe"),
        (PROGRAM, b"\xca\xfe\xba\xbe"),
        (PROGRAM, b"dex\n"),
        (SCRIPT, b"#!"),
        (SHORTCUT, b"\x4c\0\0\0\x01\x14\x02\0"),
    ];
    // Windows passes over dots and spaces at the end.
    let name = name.trim_end_matches(['.', ' ']);
    let ending = name.rsplit('/').next().and_then(|n| n.rsplit_once('.')).map(|(_, e)| e.trim().to_ascii_lowercase());
    let by_name = ending.and_then(|e| ENDINGS.iter().find(|(_, all)| all.contains(&e.as_str())));
    by_name.map(|d| d.0).or_else(|| STARTS.iter().find(|(_, s)| start.starts_with(s)).map(|s| s.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file that is to be packed, as those who make archives write it down.
    #[derive(Clone, Default)]
    struct File<'a> {
        name: &'a [u8],
        data: &'a [u8],
        flags: u16,
        deflate: bool,
        /// The sizes and the place are in the part for large archives.
        large: bool,
        unicode: Option<&'a str>,
        comment: &'a [u8],
        /// What the directory says instead of the truth.
        lie: Option<u32>,
    }

    fn pack(files: &[File], before: &[u8], comment: &[u8], large: bool) -> Vec<u8> {
        let mut out = before.to_vec();
        let mut lines = Vec::new();
        let words = |to: &mut Vec<u8>, all: &[u32]| all.iter().for_each(|n| to.extend(n.to_le_bytes()));
        let halves = |to: &mut Vec<u8>, all: &[u16]| all.iter().for_each(|n| to.extend(n.to_le_bytes()));
        for f in files {
            let at = (out.len() - before.len()) as u32;
            let packed = if f.deflate { miniz_oxide::deflate::compress_to_vec(f.data, 6) } else { f.data.to_vec() };
            let method = if f.deflate { 8 } else { 0 };
            // As it is when whoever writes it does not know the end yet: the sizes come behind the data.
            out.extend(b"PK\x03\x04");
            halves(&mut out, &[20, f.flags | 8, method, 0, 0]);
            words(&mut out, &[0, 0, 0]);
            halves(&mut out, &[f.name.len() as u16, 4]);
            out.extend(f.name);
            halves(&mut out, &[0xcafe, 0]);
            out.extend(&packed);
            out.extend(b"PK\x07\x08");
            let (crc, size) = (crc32fast::hash(f.data), f.lie.unwrap_or(f.data.len() as u32));
            words(&mut out, &[crc, packed.len() as u32, size]);

            let mut extra = Vec::new();
            if f.large {
                halves(&mut extra, &[1, 24]);
                [size, packed.len() as u32, at].iter().for_each(|n| extra.extend((*n as u64).to_le_bytes()));
            }
            if let Some(name) = f.unicode {
                halves(&mut extra, &[0x7075, 5 + name.len() as u16]);
                extra.push(1);
                words(&mut extra, &[crc32fast::hash(f.name)]);
                extra.extend(name.as_bytes());
            }
            let number = |n: u32| if f.large { u32::MAX } else { n };
            lines.extend(b"PK\x01\x02");
            halves(&mut lines, &[20, 20, f.flags | 8, method, 0, 0]);
            words(&mut lines, &[crc, number(packed.len() as u32), number(size)]);
            halves(&mut lines, &[f.name.len() as u16, extra.len() as u16, f.comment.len() as u16, 0, 0]);
            words(&mut lines, &[0, number(at)]);
            lines.extend(f.name);
            lines.extend(extra);
            lines.extend(f.comment);
        }
        let (at, count) = ((out.len() - before.len()) as u32, files.len());
        out.extend(&lines);
        if large {
            let end = out.len() as u64;
            out.extend(b"PK\x06\x06");
            out.extend(44u64.to_le_bytes());
            halves(&mut out, &[45, 45]);
            words(&mut out, &[0, 0]);
            [count as u64, count as u64, lines.len() as u64, at as u64].iter().for_each(|n| out.extend(n.to_le_bytes()));
            out.extend(b"PK\x06\x07");
            words(&mut out, &[0]);
            out.extend((end - before.len() as u64).to_le_bytes());
            words(&mut out, &[1]);
        }
        out.extend(b"PK\x05\x06");
        let count = if large { 0xffff } else { count as u16 };
        halves(&mut out, &[0, 0, count, count]);
        words(&mut out, &if large { [u32::MAX; 2] } else { [lines.len() as u32, at] });
        halves(&mut out, &[comment.len() as u16]);
        out.extend(comment);
        out
    }

    fn found(f: &Found, what: What) -> u32 {
        f.0.iter().find(|(w, _)| *w == what).map_or(0, |f| f.1)
    }

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n and what belongs to it";

    #[test]
    fn whoever_made_it() {
        let files = [
            File { name: b"a/one.png", data: PNG, ..File::default() },
            File { name: b"two.pdf", data: b"%PDF-1.7 two two two two two two two", deflate: true, ..File::default() },
            File { name: b"a/", ..File::default() },
        ];
        for large in [false, true] {
            let files = files.clone().map(|f| File { large, ..f });
            for (before, comment) in [(&b""[..], &b""[..]), (b"MZ a program that unpacks itself", b"PK\x05\x06 is not the end")] {
                let d = pack(&files, before, comment, large);
                let mut f = Found::default();
                let a = Archive::open(&d, &mut f).expect("a good archive");
                let all: Vec<_> = a.items.iter().map(|i| (i.name.as_str(), i.size, i.kind)).collect();
                assert_eq!(all, [("a/one.png", PNG.len() as u64, Kind::Picture), ("two.pdf", 36, Kind::Pdf), ("a", 0, Kind::Folder)], "{large}");
                for (i, file) in a.items.iter().zip(&files) {
                    assert_eq!(a.unpack(i).as_deref(), Ok(file.data), "{large}");
                }
                assert_eq!((found(&f, What::Behind), found(&f, What::Comment)), (!before.is_empty() as u32, !comment.is_empty() as u32));
            }
        }
    }

    #[test]
    fn names_from_everywhere() {
        // In Korean Windows, in Unicode with and without saying so, and one with both.
        let korean = b"\xb9\xae\xbc\xad/\xb0\xa1.txt";
        let files = [
            File { name: korean, ..File::default() },
            File { name: "문서/가.txt".as_bytes(), flags: 1 << 11, ..File::default() },
            File { name: "문서/가.txt".as_bytes(), ..File::default() },
            File { name: korean, unicode: Some("문서/뷁.txt"), ..File::default() },
            File { name: b"\xff\xff", ..File::default() },
            File { name: "보고서\u{202e}fdp.exe".as_bytes(), comment: b"hello", ..File::default() },
        ];
        let d = pack(&files, b"", b"", false);
        let mut f = Found::default();
        let a = Archive::open(&d, &mut f).expect("a good archive");
        let names: Vec<_> = a.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["문서/가.txt", "문서/가.txt", "문서/가.txt", "문서/뷁.txt", "\u{fffd}\u{fffd}", "보고서fdp.exe"]);
        assert_eq!(a.items[5].kind, Kind::Other(Some(PROGRAM)));
        assert_eq!((found(&f, What::WrongName), found(&f, What::Comment)), (1, 1));
    }

    #[test]
    fn what_cannot_be_unpacked() {
        let long = [7; 5000];
        let files = [
            File { name: b"locked.pdf", data: b"%PDF", flags: 1, ..File::default() },
            File { name: b"small.pdf", data: &long, deflate: true, lie: Some(100), ..File::default() },
            File { name: b"large.pdf", data: &long, deflate: true, lie: Some(5001), ..File::default() },
            File { name: b"stored.pdf", data: &long, lie: Some(4999), ..File::default() },
        ];
        let mut d = pack(&files, b"", b"", false);
        let mut f = Found::default();
        let results = |d: &[u8], f: &mut Found| Archive::open(d, f).map(|a| a.items.iter().map(|i| a.unpack(i).map(|_| ())).collect::<Vec<_>>());
        assert_eq!(results(&d, &mut f), Ok(vec![Err(Status::Unknown), Err(Status::Broken), Err(Status::Broken), Err(Status::Broken)]));
        assert_eq!(found(&f, What::Locked), 1);
        // A byte that is not what it was, in the middle of the data.
        d = pack(&[File { name: b"a", data: &long, ..File::default() }], b"", b"", false);
        assert_eq!(results(&d, &mut f), Ok(vec![Ok(())]));
        d[1000] ^= 1;
        assert_eq!(results(&d, &mut f), Ok(vec![Err(Status::Broken)]));
    }

    #[test]
    fn whatever_is_cut_off_or_changed() {
        let files = [File { name: b"a.png", data: PNG, large: true, ..File::default() }, File { name: b"b.pdf", data: b"%PDF-1.7", deflate: true, comment: b"c", ..File::default() }];
        for large in [false, true] {
            let whole = pack(&files, b"front", b"comment", large);
            let look = |d: &[u8]| {
                if let Ok(a) = Archive::open(d, &mut Found::default()) {
                    a.items.iter().filter(|i| i.size < 1 << 20).for_each(|i| drop(a.unpack(i)));
                }
            };
            (0..whole.len()).for_each(|n| look(&whole[..n]));
            for i in 0..whole.len() {
                for x in [0, 1, 0x7f, 0x80, 0xff] {
                    let mut d = whole.clone();
                    d[i] = x;
                    look(&d);
                }
            }
        }
    }
}
