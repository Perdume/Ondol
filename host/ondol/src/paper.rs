//! Safe copies: a PNG with nothing in it but pixels, or a PDF that has one picture on each page. All that comes from
//! outside is numbers that have been checked and pixels.

use miniz_oxide::deflate::core::{CompressorOxide, TDEFLFlush, compress_to_output, create_comp_flags_from_zip_params};
use ondol_sys::Unfinished;
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};

/// Red, green, blue, and how opaque it is, in lines from the top.
pub struct Page {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// A page as it is kept: the lines of a PNG, compressed.
pub struct Sheet {
    pub width: u32,
    pub height: u32,
    /// With a fourth value for how opaque it is, or lying on white paper.
    is_glass: bool,
    data: Vec<u8>,
}

impl Sheet {
    /// `may_be_glass`: what can be seen through stays like that. A PDF has no such pages.
    pub fn new(page: &Page, may_be_glass: bool) -> Sheet {
        let is_glass = may_be_glass && page.pixels.as_chunks::<4>().0.iter().any(|p| p[3] != 255);
        let data = if is_glass { pack::<4>(page) } else { pack::<3>(page) };
        Sheet { width: page.width, height: page.height, is_glass, data }
    }
}

/// How a page is drawn in a window: blue, green, red and nothing, in lines from the top.
#[cfg(windows)]
impl ondol_window::Page for Sheet {
    fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn pixels(&self) -> Vec<u8> {
        fn turn<const C: usize>(s: &Sheet, colours: impl Fn(&[u8; C]) -> [u8; 3]) -> Option<Vec<u8>> {
            let data = unpack::<C>(&s.data, s.width as usize)?;
            Some(data.as_chunks::<C>().0.iter().flat_map(|p| { let [r, g, b] = colours(p); [b, g, r, 0] }).collect())
        }
        let made = if self.is_glass { turn::<4>(self, |p| colours(*p)) } else { turn::<3>(self, |p| *p) };
        made.expect("it was made here")
    }
}

/// The files that are being made. They get their names all at once when everything is in them.
pub enum Paper {
    Pdf(Pdf),
    /// The name of the first one, and all of them.
    Png(PathBuf, Vec<Unfinished>),
}

impl Paper {
    /// `pdf`, or else PNG.
    pub fn new(target: &Path, pdf: bool) -> io::Result<Paper> {
        if target.is_dir() {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        let first = Unfinished::new(target)?;
        if pdf { Pdf::new(first).map(Paper::Pdf) } else { Ok(Paper::Png(target.into(), vec![first])) }
    }

    pub fn add(&mut self, number: u32, sheet: &Sheet) -> io::Result<()> {
        match self {
            Paper::Pdf(p) => p.add(sheet),
            Paper::Png(target, files) => {
                if number > 0 {
                    files.push(Unfinished::new(&numbered(target, number + 1))?);
                }
                let file = files.last_mut().expect("there is one from the beginning").file();
                png(file, sheet)
            }
        }
    }

    /// Gives the names of what is there now.
    pub fn finish(self) -> io::Result<Vec<PathBuf>> {
        let files = match self {
            Paper::Pdf(p) => vec![p.end()?],
            Paper::Png(_, files) => files,
        };
        files.into_iter().map(Unfinished::finish).collect()
    }
}

#[cfg(windows)]
impl Paper {
    /// As above, for only one file: with the first of these names that is free.
    pub fn finish_as_new(self, names: impl Iterator<Item = PathBuf>) -> io::Result<PathBuf> {
        let file = match self {
            Paper::Pdf(p) => p.end()?,
            Paper::Png(_, mut files) => files.swap_remove(0),
        };
        file.finish_as_new(names)
    }
}

/// `a.png` becomes `a-2.png`.
fn numbered(target: &Path, number: u32) -> PathBuf {
    let mut name = target.file_stem().unwrap_or_default().to_owned();
    name.push(format!("-{number}"));
    if let Some(e) = target.extension() {
        name.push(".");
        name.push(e);
    }
    target.with_file_name(name)
}

// --- PNG -----------------------------------------------------------------------------------------------------------

fn png(out: &mut impl Write, sheet: &Sheet) -> io::Result<()> {
    out.write_all(b"\x89PNG\r\n\x1a\n")?;
    let mut chunk = |name: &[u8; 4], data: &[u8]| {
        out.write_all(&(data.len() as u32).to_be_bytes())?;
        out.write_all(name)?;
        out.write_all(data)?;
        out.write_all(&(!crc(crc(!0, name), data)).to_be_bytes())
    };
    let (width, height) = (sheet.width.to_be_bytes(), sheet.height.to_be_bytes());
    let head = [&width[..], &height, &[8, if sheet.is_glass { 6 } else { 2 }, 0, 0, 0]].concat();
    chunk(b"IHDR", &head)?;
    // One chunk may not be longer than 2^31 - 1. No page comes near that.
    chunk(b"IDAT", &sheet.data)?;
    chunk(b"IEND", &[])
}

/// The sum at the end of every chunk, before it is turned around.
fn crc(start: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0; 256];
        let mut n = 0;
        while n < 256 {
            let (mut c, mut k) = (n as u32, 0);
            while k < 8 {
                c = if c & 1 == 1 { 0xedb8_8320 ^ c >> 1 } else { c >> 1 };
                k += 1;
            }
            t[n] = c;
            n += 1;
        }
        t
    };
    data.iter().fold(start, |c, b| TABLE[((c ^ *b as u32) & 0xff) as usize] ^ c >> 8)
}

// --- Compressed lines, which PNG and PDF have in common ------------------------------------------------------------

const ADLER: u32 = 65521;

/// The checksum of zlib: of the bytes, and as it would be behind others.
fn adler(data: &[u8]) -> (u32, u32) {
    let (mut a, mut b) = (0u32, 0u32);
    // After so many bytes neither can have become larger than 2^32.
    for part in data.chunks(5000) {
        for x in part {
            a = a.wrapping_add(*x as u32);
            b = b.wrapping_add(a);
        }
        a %= ADLER;
        b %= ADLER;
    }
    (a, b)
}

/// Lines with `C` colours in the format of PNG: in front of each a byte that says what it is the difference to. One
/// zlib stream, which is made in several parts at once.
fn pack<const C: usize>(page: &Page) -> Vec<u8> {
    let (width, height) = (page.width as usize, page.height as usize);
    let max_threads = if crate::machine::is_low_spec() { 1 } else { 8 };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(max_threads).min(height.div_ceil(64)).max(1);
    let each = height.div_ceil(threads);
    let parts: Vec<Vec<u8>> = std::thread::scope(|s| {
        let all: Vec<_> = (0..height).step_by(each).map(|from| s.spawn(move || band::<C>(page, width, from, (from + each).min(height)))).collect();
        all.into_iter().map(|t| t.join().expect("this program aborts when a thread panics")).collect()
    });
    // A window of 32 KiB, and no dictionary.
    let mut out = vec![0x78, 0x01];
    let (mut a, mut b) = (1, 0);
    for part in &parts {
        let (data, sums) = part.split_at(part.len() - 12);
        let word = |i: usize| u32::from_le_bytes([sums[i], sums[i + 1], sums[i + 2], sums[i + 3]]);
        let (more_a, more_b, len) = (word(0), word(4), word(8));
        out.extend_from_slice(data);
        b = ((b as u64 + a as u64 * (len % ADLER) as u64 + more_b as u64) % ADLER as u64) as u32;
        a = (a + more_a) % ADLER;
    }
    out.extend_from_slice(&(b << 16 | a).to_be_bytes());
    out
}

/// Lines `from..to`, and behind them what is needed for the checksum of the whole.
fn band<const C: usize>(page: &Page, width: usize, from: usize, to: usize) -> Vec<u8> {
    /// Fast, and good enough for pages that are mostly white.
    const LEVEL: i32 = 2;
    const NO_HEADER: i32 = -15;
    let mut packer = CompressorOxide::new(create_comp_flags_from_zip_params(LEVEL, NO_HEADER, 0));
    let mut out = Vec::new();
    let (mut a, mut b, mut len) = (0u32, 0u32, 0u32);
    let line = |y: usize, to: &mut [u8]| {
        let from = page.pixels[y * width * 4..][..width * 4].as_chunks::<4>().0;
        to.as_chunks_mut::<C>().0.iter_mut().zip(from).for_each(|(to, p)| *to = colours(*p));
    };
    let (mut above, mut now) = (vec![0; width * C], vec![0; width * C]);
    let (mut best, mut other) = (vec![0; 1 + width * C], vec![0; 1 + width * C]);
    if from > 0 {
        line(from - 1, &mut above);
    }
    for y in from..to {
        line(y, &mut now);
        // Whichever has the smallest numbers will take the least room, most of the time.
        let mut least = usize::MAX;
        for how in [2, 1, 0] {
            let (first, rest) = other.split_at_mut(1);
            first[0] = how;
            match how {
                2 => difference(rest, &now, &above),
                1 => {
                    rest[..C].copy_from_slice(&now[..C]);
                    difference(&mut rest[C..], &now[C..], &now);
                }
                _ => rest.copy_from_slice(&now),
            }
            let size = rest.iter().fold(0usize, |s, x| s.wrapping_add((*x as i8).unsigned_abs() as usize));
            if size < least {
                least = size;
                std::mem::swap(&mut best, &mut other);
            }
            if least == 0 {
                break;
            }
        }
        let (more_a, more_b) = adler(&best);
        b = ((b as u64 + a as u64 * best.len() as u64 + more_b as u64) % ADLER as u64) as u32;
        a = (a + more_a) % ADLER;
        len += best.len() as u32;
        let last = y + 1 == to;
        // Parts end at a whole byte, so that the next one can be put behind.
        let flush = if !last { TDEFLFlush::None } else if to as u32 == page.height { TDEFLFlush::Finish } else { TDEFLFlush::Sync };
        compress_to_output(&mut packer, &best, flush, |part| {
            out.extend_from_slice(part);
            true
        });
        std::mem::swap(&mut above, &mut now);
    }
    [a, b, len].iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
    out
}

/// The other way round. For the lines that are made here, nothing else.
#[cfg(any(windows, test))]
fn unpack<const C: usize>(data: &[u8], width: usize) -> Option<Vec<u8>> {
    let lines = miniz_oxide::inflate::decompress_to_vec_zlib(data).ok()?;
    let mut out: Vec<u8> = Vec::with_capacity(lines.len());
    for line in lines.chunks(1 + width * C) {
        let start = out.len();
        out.extend_from_slice(&line[1..]);
        match line[0] {
            2 if start > 0 => {
                let (above, now) = out[start - width * C..].split_at_mut(width * C);
                now.iter_mut().zip(above).for_each(|(x, a)| *x = x.wrapping_add(*a));
            }
            1 => (start + C..out.len()).for_each(|i| out[i] = out[i].wrapping_add(out[i - C])),
            _ => {}
        }
    }
    Some(out)
}

fn difference(to: &mut [u8], a: &[u8], b: &[u8]) {
    to.iter_mut().zip(a.iter().zip(b)).for_each(|(to, (a, b))| *to = a.wrapping_sub(*b));
}

/// Three colours are what is to be seen on white paper.
fn colours<const C: usize>(p: [u8; 4]) -> [u8; C] {
    std::array::from_fn(|i| {
        if C == 4 || p[3] == 255 {
            return p[i];
        }
        let alpha = p[3] as u32;
        ((p[i] as u32 * alpha + 255 * (255 - alpha) + 127) / 255) as u8
    })
}

// --- PDF -----------------------------------------------------------------------------------------------------------

/// Object 1 is the catalogue and 2 the list of pages. Each page has three: itself, what to do, and its picture.
pub struct Pdf {
    file: Unfinished,
    /// Where the objects from 3 on begin.
    places: Vec<u64>,
}

const HEAD: &[u8] = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n";

impl Pdf {
    fn new(mut file: Unfinished) -> io::Result<Pdf> {
        file.file().write_all(HEAD)?;
        Ok(Pdf { file, places: Vec::new() })
    }

    fn object(&mut self, text: &str, stream: Option<&[u8]>) -> io::Result<()> {
        let f = self.file.file();
        self.places.push(f.stream_position()?);
        write!(f, "{} 0 obj\n{text}\n", self.places.len() + 2)?;
        if let Some(data) = stream {
            f.write_all(b"stream\n")?;
            f.write_all(data)?;
            f.write_all(b"\nendstream\n")?;
        }
        f.write_all(b"endobj\n")
    }

    fn add(&mut self, sheet: &Sheet) -> io::Result<()> {
        if sheet.is_glass {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (w, h) = (sheet.width, sheet.height);
        // 150 pixels are an inch, and an inch is 72 points.
        let points = |n: u32| n as f64 * 72.0 / 150.0;
        let (across, down) = (points(w), points(h));
        let first = self.places.len() + 3;
        let (what, picture) = (first + 1, first + 2);
        self.object(&format!("<</Type/Page/Parent 2 0 R/MediaBox[0 0 {across:.2} {down:.2}]/Resources<</XObject<</I {picture} 0 R>>>>/Contents {what} 0 R>>"), None)?;
        let draw = format!("q {across:.2} 0 0 {down:.2} 0 0 cm /I Do Q");
        self.object(&format!("<</Length {}>>", draw.len()), Some(draw.as_bytes()))?;
        self.object(
            &format!(
                "<</Type/XObject/Subtype/Image/Width {w}/Height {h}/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/FlateDecode/DecodeParms<</Predictor 15/Colors 3/BitsPerComponent 8/Columns {w}>>/Length {}>>",
                sheet.data.len()
            ),
            Some(&sheet.data),
        )
    }

    fn end(mut self) -> io::Result<Unfinished> {
        let f = self.file.file();
        let mut places = vec![f.stream_position()?];
        f.write_all(b"1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n")?;
        places.push(f.stream_position()?);
        let pages: String = (0..self.places.len()).step_by(3).map(|i| format!("{} 0 R ", i + 3)).collect();
        write!(f, "2 0 obj\n<</Type/Pages/Count {}/Kids[{}]>>\nendobj\n", self.places.len() / 3, pages.trim_end())?;
        places.append(&mut self.places);
        let start = f.stream_position()?;
        write!(f, "xref\n0 {}\n0000000000 65535 f \n", places.len() + 1)?;
        let table: String = places.iter().map(|p| format!("{p:010} 00000 n \n")).collect();
        f.write_all(table.as_bytes())?;
        write!(f, "trailer\n<</Size {}/Root 1 0 R>>\nstartxref\n{start}\n%%EOF\n", places.len() + 1)?;
        Ok(self.file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(width: u32, height: u32, seed: u32) -> Page {
        let mut x = seed | 1;
        let mut next = || {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            x >> 24
        };
        let pixels = (0..width * height * 4).map(|i| if i / 4 % 50 < 25 { 200 } else { next() as u8 }).collect();
        Page { width, height, pixels }
    }

    #[test]
    fn pixels_come_back() {
        for (w, h) in [(1, 1), (1, 1000), (1000, 1), (3, 65), (257, 129), (640, 1000)] {
            let p = page(w, h, w * h);
            assert!(unpack::<4>(&pack::<4>(&p), w as usize).unwrap() == p.pixels, "{w} x {h}");
            let white: Vec<u8> = p.pixels.as_chunks::<4>().0.iter().flat_map(|p| colours::<3>(*p)).collect();
            assert!(unpack::<3>(&pack::<3>(&p), w as usize).unwrap() == white, "{w} x {h}");
        }
    }

    #[test]
    fn glass_on_white_paper() {
        assert_eq!(colours::<3>([10, 20, 30, 255]), [10, 20, 30]);
        assert_eq!(colours::<3>([10, 20, 30, 0]), [255; 3]);
        assert_eq!(colours::<3>([0, 255, 100, 51]), [204, 255, 224]);
        assert_eq!(colours::<4>([10, 20, 30, 0]), [10, 20, 30, 0]);
    }

    #[test]
    fn sums() {
        assert_eq!(!crc(!0, b"123456789"), 0xcbf4_3926);
        let (a, b) = adler(b"Wikipedia");
        assert_eq!((b + 9) << 16 | (a + 1), 0x11e6_0398);
    }

    #[test]
    fn names_with_numbers() {
        assert_eq!(numbered(Path::new("a/b.c.png"), 2), Path::new("a/b.c-2.png"));
        assert_eq!(numbered(Path::new("한글 'x'.PNG"), 13), Path::new("한글 'x'-13.PNG"));
    }
}
