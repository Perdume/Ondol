//! Reading tar archives piece by piece, as they come out of `gzip::unpack`.

use crate::{Res, fail};

const BLOCK: usize = 512;
/// The longest name, or list of attributes, that we put up with.
const LONGEST: usize = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File,
    /// Another name of a file that came before.
    Link(String),
    Symlink(String),
    Dir,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    pub mode: u32,
    pub owner: (u32, u32),
    pub time: u64,
}

/// Gets what is in the archive: each entry, then its bytes, then its end.
pub trait Taker {
    fn begin(&mut self, e: &Entry) -> Res<()>;
    fn data(&mut self, b: &[u8]) -> Res<()>;
    fn end(&mut self) -> Res<()>;
}

/// What the bytes that come next belong to.
enum What {
    /// The entry of the taker.
    Theirs,
    /// Something about the entry after this: attributes, its name, or where it points to.
    About(u8, Vec<u8>),
    Nothing,
}

/// What came before an entry and is about it.
#[derive(Default)]
struct About {
    name: Option<String>,
    target: Option<String>,
    size: Option<u64>,
}

pub struct Tar<T: Taker> {
    pub taker: T,
    head: Vec<u8>,
    what: What,
    /// Bytes that belong to `what`, and those behind them up to the next block.
    left: u64,
    padding: u64,
    about: About,
}

fn text(b: &[u8]) -> Res<String> {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    Ok(std::str::from_utf8(&b[..n]).or(fail("a name in the archive is not UTF-8"))?.to_string())
}

fn number(b: &[u8]) -> Res<u64> {
    if b[0] & 0x80 != 0 {
        return Ok(b.iter().skip(1).fold((b[0] & 0x7f) as u64, |n, &c| n << 8 | c as u64)); // GNU: for large ones
    }
    let s = text(b)?;
    let s = s.trim();
    if s.is_empty() { Ok(0) } else { u64::from_str_radix(s, 8).or(fail("a bad number in the archive")) }
}

impl<T: Taker> Tar<T> {
    pub fn new(taker: T) -> Tar<T> {
        Tar { taker, head: Vec::new(), what: What::Nothing, left: 0, padding: 0, about: About::default() }
    }

    pub fn feed(&mut self, mut b: &[u8]) -> Res<()> {
        while !b.is_empty() {
            if self.left > 0 {
                let n = b.len().min(self.left as usize);
                match &mut self.what {
                    What::Theirs => self.taker.data(&b[..n])?,
                    What::About(_, v) => v.extend(&b[..n]),
                    What::Nothing => {}
                }
                self.left -= n as u64;
                b = &b[n..];
                if self.left == 0 {
                    self.finished()?;
                }
            } else if self.padding > 0 {
                let n = b.len().min(self.padding as usize);
                self.padding -= n as u64;
                b = &b[n..];
            } else {
                let n = b.len().min(BLOCK - self.head.len());
                self.head.extend(&b[..n]);
                b = &b[n..];
                if self.head.len() == BLOCK {
                    let h = std::mem::take(&mut self.head);
                    self.header(&h)?;
                }
            }
        }
        Ok(())
    }

    /// Says whether the archive ended where an entry ends.
    pub fn finish(self) -> Res<T> {
        if self.left + self.padding > 0 || !self.head.is_empty() {
            return fail("the archive ends too early");
        }
        Ok(self.taker)
    }

    fn header(&mut self, h: &[u8]) -> Res<()> {
        if h.iter().all(|&b| b == 0) {
            return Ok(()); // the end, or what is between two archives
        }
        let sum: u64 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { b as u64 }).sum();
        if number(&h[148..156])? != sum {
            return fail("a header of the archive is damaged");
        }
        let kind = h[156];
        let about = if matches!(kind, b'x' | b'g' | b'L' | b'K') { About::default() } else { std::mem::take(&mut self.about) };
        let size = about.size.map_or_else(|| number(&h[124..136]), Ok)?;
        self.left = size;
        self.padding = size.wrapping_neg() % BLOCK as u64;
        self.what = match kind {
            b'x' | b'L' | b'K' if size as usize > LONGEST => return fail("too many attributes in the archive"),
            b'x' | b'L' | b'K' => What::About(kind, Vec::new()),
            b'g' => What::Nothing,
            _ => {
                let mut name = text(&h[..100])?;
                let prefix = text(&h[345..500])?;
                if &h[257..263] == b"ustar\0" && !prefix.is_empty() {
                    name = format!("{prefix}/{name}");
                }
                let target = about.target.map_or_else(|| text(&h[157..257]), Ok)?;
                let e = Entry {
                    name: about.name.unwrap_or(name),
                    kind: match kind {
                        b'0' | 0 | b'7' => Kind::File,
                        b'1' => Kind::Link(target),
                        b'2' => Kind::Symlink(target),
                        b'5' => Kind::Dir,
                        _ => return fail("the archive has something in it that is no file"),
                    },
                    mode: number(&h[100..108])? as u32 & 0o7777,
                    owner: (number(&h[108..116])? as u32, number(&h[116..124])? as u32),
                    time: number(&h[136..148])?,
                };
                if e.kind != Kind::File && size != 0 {
                    return fail("only files have contents");
                }
                self.taker.begin(&e)?;
                What::Theirs
            }
        };
        if size == 0 { self.finished() } else { Ok(()) }
    }

    /// All bytes of `what` have come.
    fn finished(&mut self) -> Res<()> {
        match std::mem::replace(&mut self.what, What::Nothing) {
            What::Theirs => self.taker.end(),
            What::About(b'L', v) => text(&v).map(|n| self.about.name = Some(n)),
            What::About(b'K', v) => text(&v).map(|n| self.about.target = Some(n)),
            What::About(_, v) => self.attributes(&v),
            What::Nothing => Ok(()),
        }
    }

    /// Lines of the form `LENGTH NAME=VALUE`.
    fn attributes(&mut self, mut v: &[u8]) -> Res<()> {
        const BAD: &str = "the archive has bad attributes";
        while !v.is_empty() {
            let space = v.iter().position(|&b| b == b' ').ok_or(BAD)?;
            let n: usize = text(&v[..space])?.parse().or(fail(BAD))?;
            let line = v.get(space + 1..n.max(1) - 1).ok_or(BAD)?;
            let at = line.iter().position(|&b| b == b'=').ok_or(BAD)?;
            match &line[..at] {
                b"path" => self.about.name = Some(text(&line[at + 1..])?),
                b"linkpath" => self.about.target = Some(text(&line[at + 1..])?),
                b"size" => self.about.size = Some(text(&line[at + 1..])?.parse().or(fail(BAD))?),
                _ => {}
            }
            v = &v[n..];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[derive(Default)]
    struct List(Vec<(Entry, Vec<u8>)>, usize);

    impl Taker for List {
        fn begin(&mut self, e: &Entry) -> Res<()> {
            self.0.push((e.clone(), Vec::new()));
            Ok(())
        }
        fn data(&mut self, b: &[u8]) -> Res<()> {
            self.0.last_mut().unwrap().1.extend(b);
            Ok(())
        }
        fn end(&mut self) -> Res<()> {
            self.1 += 1;
            Ok(())
        }
    }

    #[test]
    fn whatever_tar_packs() {
        let dir = std::env::temp_dir().join(format!("ondol-tar-{}", std::process::id()));
        let long = format!("{}/{}", "d".repeat(120), "f".repeat(150));
        std::fs::create_dir_all(dir.join("d".repeat(120))).unwrap();
        for (n, len) in [("empty", 0), ("one", 1), ("block", 512), ("more", 5000), (&long, 700)] {
            std::fs::write(dir.join(n), vec![len as u8; len]).unwrap();
        }
        std::os::unix::fs::symlink(&long, dir.join("symlink")).unwrap();
        std::fs::hard_link(dir.join("more"), dir.join("same")).unwrap();
        for format in ["--format=pax", "--format=gnu"] {
            let args = [format, "--sort=name", "-cf", "-", "block", "empty", "more", "one", &long, "same", "symlink", &"d".repeat(120)];
            let packed = Command::new("tar").current_dir(&dir).args(args).output().unwrap().stdout;
            for step in [1, 7, 512, 100_000] {
                let mut t = Tar::new(List::default());
                packed.chunks(step).for_each(|c| t.feed(c).unwrap());
                let List(list, ends) = t.finish().unwrap();
                assert_eq!(ends, list.len());
                let find = |n: &str| list.iter().find(|e| e.0.name == n).unwrap();
                for (n, len) in [("empty", 0), ("one", 1), ("block", 512), ("more", 5000), (&long, 700)] {
                    assert_eq!((find(n).1.len(), &find(n).0.kind), (len, &Kind::File));
                    assert!(find(n).1.iter().all(|&b| b == len as u8));
                }
                assert_eq!(find("symlink").0.kind, Kind::Symlink(long.clone()));
                assert_eq!(find("same").0.kind, Kind::Link("more".into()));
                assert_eq!(find(&format!("{}/", "d".repeat(120))).0.kind, Kind::Dir);
            }
            let mut t = Tar::new(List::default());
            t.feed(&packed[..1000]).unwrap();
            assert!(t.finish().is_err());
            let mut bad = packed.clone();
            bad[3] ^= 1;
            assert!(Tar::new(List::default()).feed(&bad).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
