//! A document or a picture, and the process that has it open. That one opens it, says how many pages there are and how
//! large they are, and draws those that it is asked for, each in a process of its own: a page that goes wrong takes
//! nothing along but itself.

use crate::pdf::{Document, is_pdf};
use crate::photo::{Format, Photo};
use crate::picture::fit;
use crate::report::{Found, What};
use ondol_calls::{self as calls, Side};
use ondol_proto::{Bad, Dec};
use ondol_proto::quarantine::{Page, Status};
use std::fs::File;
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::ops::Range;
use std::sync::Arc;

/// What it may be. The host is told these names.
const KINDS: [&str; 4] = ["pdf", "png", "jpeg", "webp"];

/// What is known of a source before anything is drawn.
#[derive(PartialEq, Debug)]
pub struct Outline {
    pub kind: &'static str,
    pub found: Found,
    /// How many pages there are in all.
    pub pages: u32,
    /// The first of them, as many as are wanted: points if it is a document, or else pixels.
    pub sizes: Vec<(f32, f32)>,
}

impl Outline {
    /// How large the pages become. `fine`: as large as is good for reading, or as small as is good enough.
    pub fn pixels(&self, side: u32, fine: bool) -> impl Iterator<Item = (u32, u32)> {
        let paper = self.kind == "pdf";
        self.sizes.iter().map(move |&(w, h)| if paper { on_screen(w, h, side, fine) } else { fit(w as u32, h as u32, side) })
    }

    fn to_bytes(&self) -> Vec<u8> {
        let kind = KINDS.iter().position(|k| *k == self.kind).unwrap_or(0);
        let mut b = vec![0, kind as u8, self.found.0.len() as u8];
        for (what, count) in &self.found.0 {
            b.push(*what as u8);
            b.extend(count.to_le_bytes());
        }
        b.extend(self.pages.to_le_bytes());
        b.extend((self.sizes.len() as u32).to_le_bytes());
        for (w, h) in &self.sizes {
            b.extend(w.to_le_bytes());
            b.extend(h.to_le_bytes());
        }
        b
    }

    /// The process that has said this may have been taken over. All it can do is to say something wrong.
    fn parse(b: &[u8]) -> Result<Outline, Bad> {
        let mut d = Dec::new(b);
        let (_, kind, count) = (d.u8()?, d.u8()?, d.u8()?);
        let kind = KINDS.get(kind as usize).ok_or(Bad)?;
        let mut found = Found::default();
        for _ in 0..count {
            found.many(What::numbered(d.u8()?).ok_or(Bad)?, d.u32()?);
        }
        let (pages, count) = (d.u32()?, d.u32()?);
        let sizes = (0..count).map(|_| Ok((f32::from_bits(d.u32()?), f32::from_bits(d.u32()?)))).collect::<Result<Vec<_>, Bad>>()?;
        Ok(Outline { kind, found, pages, sizes })
    }
}

/// 150 dots to an inch, but not so many or so few that it is too large or cannot be read.
fn on_screen(w: f32, h: f32, side: u32, fine: bool) -> (u32, u32) {
    const LEAST: f32 = 1200.0;
    let side = side as f32;
    let long = w.max(h);
    if !(long.is_finite() && w > 0.0 && h > 0.0) {
        return (1, 1);
    }
    let scale = if fine { long * (150.0 / 72.0) } else { LEAST }.max(LEAST).min(side) / long;
    let pixels = |n: f32| (n * scale).round().clamp(1.0, side) as u32;
    (pixels(w), pixels(h))
}

enum Source {
    Document(Document),
    Photo(Photo, &'static [u8]),
}

impl Source {
    fn open(d: &'static [u8], found: &mut Found) -> Result<(Source, &'static str), Status> {
        if let Some(format) = Format::of(d) {
            Ok((Source::Photo(Photo::open(d, format, found)?, d), format.name()))
        } else if is_pdf(d) {
            Ok((Source::Document(Document::open(Arc::new(d).into(), found)?), "pdf"))
        } else {
            Err(Status::Unknown)
        }
    }

    fn outline(&self, kind: &'static str, found: Found, most: u32) -> Outline {
        match self {
            Source::Document(d) => {
                let pages = d.count() as u32;
                Outline { kind, found, pages, sizes: (0..pages.min(most)).map(|n| d.size(n as usize)).collect() }
            }
            Source::Photo(p, _) => {
                let (w, h) = p.turn.size(p.width, p.height);
                Outline { kind, found, pages: 1, sizes: vec![(w as f32, h as f32)] }
            }
        }
    }

    /// Draws a page and only then sends it. `begin` is called in between.
    fn send(&self, page: usize, index: u32, size: (u32, u32), side: u32, mut to: &File, begin: impl FnOnce() -> io::Result<()>) -> io::Result<Result<(), Status>> {
        let (pixels, turn) = match self {
            Source::Document(d) => (d.draw(page, size), crate::picture::Turn::NONE),
            Source::Photo(p, d) => match p.pixels(d, side) {
                Ok(pixels) => (pixels, p.turn),
                Err(why) => return Ok(Err(why)),
            },
        };
        let (width, height) = turn.size(pixels.width, pixels.height);
        begin()?;
        to.write_all(&Page::Shown { index, width, height }.to_bytes())?;
        pixels.write(turn, &mut to)?;
        Ok(Ok(()))
    }
}

/// What became of a process that has not said it itself.
pub fn why(end: u32) -> Status {
    const KILLED: u32 = 128 + 9;
    // Nobody but the kernel kills one of them, when there is no more memory.
    if end == KILLED { Status::TooLarge } else { Status::Broken }
}

/// Exit codes from here on are a `Status`.
const CODES: u32 = 16;
const ALL: [Status; 5] = [Status::Good, Status::Unknown, Status::Broken, Status::TooLarge, Status::Late];

/// Another process, which ends when this one does.
fn child(what: impl FnOnce() -> io::Result<Result<(), Status>>) -> io::Result<i32> {
    match calls::split()? {
        Side::Parent(pid) => Ok(pid),
        Side::Child => std::process::exit(match calls::end_with_parent().and_then(|()| what()) {
            Ok(Ok(())) => 0,
            Ok(Err(status)) => (CODES + status as u32) as i32,
            Err(_) => 1,
        }),
    }
}

/// A page begins to be sent, and it is over with a page.
const BEGIN: u8 = b'b';
const END: u8 = b'e';

/// The process that has a source open, as seen from the one that has the job.
pub struct Reader {
    pid: i32,
    from: PipeReader,
    to: PipeWriter,
}

impl Reader {
    /// `most`: how many pages are wanted. `load` is called in the new process.
    pub fn start(most: u32, side: u32, host: &File, load: impl FnOnce() -> Result<&'static [u8], Status>) -> io::Result<Result<(Reader, Outline), Status>> {
        let ((from, up), (down, to)) = (io::pipe()?, io::pipe()?);
        let mut ends = Some((from, to));
        let pid = child(|| {
            // They would keep each other alive.
            drop(ends.take());
            read(most, side, host, load, up, down)
        })?;
        // The other ends are open in the child alone now, and so its end can be seen.
        let (from, to) = ends.expect("only the child has let go of them");
        let mut r = Reader { pid, from, to };
        let mut len = [0; 4];
        let outline = r.from.read_exact(&mut len).and_then(|()| {
            let mut b = vec![0; u32::from_le_bytes(len).min(16 << 20) as usize];
            r.from.read_exact(&mut b)?;
            Outline::parse(&b).map_err(|_| io::ErrorKind::InvalidData.into())
        });
        match outline {
            Ok(o) => Ok(Ok((r, o))),
            Err(_) => {
                let end = calls::end_of(r.pid)?;
                let status = end.checked_sub(CODES).and_then(|n| ALL.get(n as usize)).copied().filter(|s| *s != Status::Good);
                Ok(Err(status.unwrap_or(why(end))))
            }
        }
    }

    /// It was only to have a look.
    pub fn leave(self) -> io::Result<()> {
        drop(self.to);
        calls::end_of(self.pid).map(drop)
    }

    /// The first pages go to the host in these sizes, and `first` is the number of the first one there. Those that
    /// cannot be drawn are lost. An error if the host would not know any more where it is.
    pub fn show(mut self, first: u32, sizes: &[(u32, u32)], host: &File) -> io::Result<()> {
        let mut words = vec![first, sizes.len() as u32];
        words.extend(sizes.iter().flat_map(|s| [s.0, s.1]));
        let words: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        // If it has ended already, that shows soon enough.
        let _ = self.to.write_all(&words);
        drop(self.to);
        let mut told = Vec::new();
        self.from.read_to_end(&mut told)?;
        let end = calls::end_of(self.pid)?;
        if told.last() == Some(&BEGIN) {
            return Err(io::Error::other("a page has ended in the middle"));
        }
        let done = told.iter().filter(|b| **b == END).count();
        lose(first + done as u32..first + sizes.len() as u32, why(end), host)
    }
}

/// Tells the host that it does not get these pages.
pub fn lose(mut pages: Range<u32>, why: Status, mut host: &File) -> io::Result<()> {
    pages.try_for_each(|index| host.write_all(&Page::Lost { index, why }.to_bytes()))
}

/// The same process from within.
fn read(most: u32, side: u32, host: &File, load: impl FnOnce() -> Result<&'static [u8], Status>, mut up: PipeWriter, mut down: PipeReader) -> io::Result<Result<(), Status>> {
    let mut found = Found::default();
    let (source, kind) = match load().and_then(|d| Source::open(d, &mut found)) {
        Ok(s) => s,
        Err(status) => return Ok(Err(status)),
    };
    let outline = source.outline(kind, found, most).to_bytes();
    up.write_all(&(outline.len() as u32).to_le_bytes())?;
    up.write_all(&outline)?;
    let mut words = Vec::new();
    down.read_to_end(&mut words)?;
    let words: Vec<u32> = words.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b)).collect();
    let [first, count, ref sizes @ ..] = words[..] else { return Ok(Ok(())) };
    for (i, &[w, h]) in sizes.as_chunks().0.iter().take(count as usize).enumerate() {
        let index = first + i as u32;
        let (mut begun, begin) = io::pipe()?;
        let pid = child(|| {
            source.send(i, index, (w, h), side, host, || {
                up.write_all(&[BEGIN])?;
                (&begin).write_all(&[BEGIN])
            })
        })?;
        drop(begin);
        let begun = begun.read(&mut [0])? > 0;
        let end = calls::end_of(pid)?;
        if end != 0 {
            if begun {
                return Err(io::Error::other("a page has ended in the middle"));
            }
            up.write_all(&[BEGIN])?;
            let why = end.checked_sub(CODES).and_then(|n| ALL.get(n as usize)).copied().filter(|s| *s != Status::Good).unwrap_or(why(end));
            lose(index..index + 1, why, host)?;
        }
        up.write_all(&[END])?;
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_on_the_screen() {
        // A4 and a page as wide as a wall, and some that make no sense.
        assert_eq!(on_screen(595.0, 842.0, 4096, true), (1240, 1754));
        assert_eq!(on_screen(595.0, 842.0, 4096, false), (848, 1200));
        assert_eq!(on_screen(14400.0, 100.0, 4096, true), (4096, 28));
        assert_eq!(on_screen(100.0, 50.0, 4096, true), (1200, 600));
        assert_eq!(on_screen(100.0, 50.0, 300, true), (300, 150));
        assert_eq!(on_screen(1e9, 1.0, 4096, true), (4096, 1));
        for (w, h) in [(0.0, 5.0), (f32::NAN, 5.0), (5.0, f32::NAN), (f32::INFINITY, 1.0), (-5.0, -5.0)] {
            assert_eq!(on_screen(w, h, 4096, true), (1, 1), "{w} x {h}");
        }
    }

    #[test]
    fn an_outline_comes_back_as_it_was() {
        let mut o = Outline { kind: "jpeg", found: Found::default(), pages: 70000, sizes: vec![(1.5, 2.0), (3.0, 4.0)] };
        o.found.many(What::Script, 7);
        o.found.add(What::Unlisted);
        let b = o.to_bytes();
        assert_eq!(Outline::parse(&b), Ok(o));
        for n in 0..b.len() {
            assert!(Outline::parse(&b[..n]).is_err(), "{n}");
        }
    }
}
