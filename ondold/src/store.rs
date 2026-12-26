//! The disk of the instance: what has been changed, and the snapshots of it.
//!
//! - `epochs/N/up`: the upper layer of the overlay that is in use, or was in use before the last rewind.
//! - `layers/N`: a copy of an upper layer, made for a snapshot. Never changed again.
//! - `state`: which of them are what. Everything that it does not name is garbage.
//!
//! A snapshot is a pile of layers. It is taken by copying the upper layer, and gone back to by putting an empty upper
//! layer on top of its pile. So going back takes no longer when there is more to go back over, and what happens to
//! `state` is a single `rename`.

use ondol_calls::{self as calls, copy};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const DATA: &str = "/data";
/// A longer pile is copied into one layer: every name that is looked for goes through all of them.
const HIGHEST_PILE: usize = 8;

/// Error numbers, as they go to the host.
const EIO: i32 = 5;
const ENOENT: i32 = 2;
const EEXIST: i32 = 17;

#[derive(Clone, PartialEq, Eq, Debug, Default)]
struct State {
    /// The next number for an epoch or a layer. None is used twice.
    next: u64,
    epoch: u64,
    /// The pile below the epoch, the uppermost first.
    pile: Vec<u64>,
    /// In the order in which they were made.
    snaps: Vec<(String, Vec<u64>)>,
}

impl State {
    fn to_text(&self) -> String {
        let pile = |p: &[u64]| p.iter().map(|n| format!(" {n}")).collect::<String>();
        let snaps: String = self.snaps.iter().map(|(name, p)| format!("snap {name}{}\n", pile(p))).collect();
        format!("ondol 1\nnext {}\nepoch {}{}\n{snaps}end\n", self.next, self.epoch, pile(&self.pile))
    }

    fn parse(text: &str) -> Option<State> {
        let mut lines = text.lines().map(|l| l.split(' ').collect::<Vec<_>>());
        let pile = |words: &[&str]| words.iter().map(|w| w.parse().ok()).collect::<Option<Vec<u64>>>();
        if lines.next()? != ["ondol", "1"] {
            return None;
        }
        let mut s = State::default();
        for l in lines {
            match l[..] {
                ["next", n] => s.next = n.parse().ok()?,
                ["epoch", n, ref p @ ..] => (s.epoch, s.pile) = (n.parse().ok()?, pile(p)?),
                ["snap", name, ref p @ ..] => s.snaps.push((name.into(), pile(p)?)),
                ["end"] => return Some(s),
                _ => return None,
            }
        }
        None
    }

    fn uses(&self, kind: &str, n: u64) -> bool {
        match kind {
            "epochs" => n == self.epoch,
            _ => self.pile.contains(&n) || self.snaps.iter().any(|s| s.1.contains(&n)),
        }
    }
}

pub struct Store {
    top: PathBuf,
    state: State,
}

fn number(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(EIO)
}

impl Store {
    pub fn open() -> Result<Store, String> {
        Store::at(Path::new(DATA)).map_err(|e| format!("{DATA}: {e}"))
    }

    fn at(top: &Path) -> io::Result<Store> {
        let mut s = Store { top: top.into(), state: State { next: 1, ..State::default() } };
        for kind in ["epochs", "layers"] {
            fs::create_dir_all(top.join(kind))?;
        }
        match fs::read_to_string(top.join("state")) {
            Ok(text) => s.state = State::parse(&text).ok_or_else(|| io::Error::other("the state of the snapshots is broken"))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => s.begin(Vec::new())?,
            Err(e) => return Err(e),
        }
        Ok(s)
    }

    fn layer(&self, n: u64) -> PathBuf {
        self.top.join("layers").join(n.to_string())
    }

    fn epoch(&self) -> PathBuf {
        self.top.join("epochs").join(self.state.epoch.to_string())
    }

    /// Makes this the state, for good: it survives a power cut from here on.
    fn save(&mut self, new: State) -> io::Result<()> {
        let path = self.top.join("state.new");
        let mut f = File::create(&path)?;
        f.write_all(new.to_text().as_bytes())?;
        f.sync_all()?;
        fs::rename(path, self.top.join("state"))?;
        File::open(&self.top)?.sync_all()?;
        self.state = new;
        Ok(())
    }

    /// An empty upper layer on this pile.
    fn begin(&mut self, pile: Vec<u64>) -> io::Result<()> {
        let n = self.state.next;
        let new = State { next: n + 1, epoch: n, pile, ..self.state.clone() };
        let place = self.top.join("epochs").join(n.to_string());
        remove(&place)?;
        for part in ["up", "work"] {
            fs::create_dir_all(place.join(part))?;
        }
        // The programs see the rights of this one as those of their root.
        fs::set_permissions(place.join("up"), fs::Permissions::from_mode(0o755))?;
        self.save(new)
    }

    /// What the overlay is made of, for `mount`.
    pub fn options(&self) -> String {
        let below: String = self.state.pile.iter().map(|n| format!("{}:", self.layer(*n).display())).collect();
        let epoch = self.epoch();
        format!("lowerdir={below}/,upperdir={0}/up,workdir={0}/work", epoch.display())
    }

    /// Makes a snapshot of what is there now. Nobody may be changing it.
    pub fn snap(&mut self, name: &str) -> Result<(), i32> {
        if self.state.snaps.iter().any(|s| s.0 == name) {
            return Err(EEXIST);
        }
        let n = self.state.next;
        let (up, to) = (self.epoch().join("up"), self.layer(n));
        let mut from = vec![up];
        let mut pile = vec![n];
        if self.state.pile.len() < HIGHEST_PILE {
            pile.extend(&self.state.pile);
        } else {
            from.extend(self.state.pile.iter().map(|n| self.layer(*n)));
        }
        // What a try before this one may have left.
        let done = remove(&to).and_then(|()| copy::copy(&from, &to).map_err(|f| {
            eprintln!("ondold: a snapshot: {f}");
            f.error
        }));
        let saved = done.and_then(|()| {
            calls::sync();
            let mut new = State { next: n + 1, ..self.state.clone() };
            new.snaps.push((name.into(), pile));
            self.save(new)
        });
        saved.map_err(|e| {
            let _ = remove(&to);
            number(&e)
        })
    }

    pub fn has(&self, name: &str) -> bool {
        self.state.snaps.iter().any(|s| s.0 == name)
    }

    /// Goes back. Whoever uses the files has to be gone, and has to mount them again.
    pub fn rewind(&mut self, name: &str) -> Result<(), i32> {
        let pile = self.state.snaps.iter().find(|s| s.0 == name).ok_or(ENOENT)?.1.clone();
        self.begin(pile).map_err(|e| number(&e))
    }

    pub fn names(&self) -> impl ExactSizeIterator<Item = &str> {
        self.state.snaps.iter().map(|s| s.0.as_str())
    }

    /// What nobody needs any more: epochs that were left, and layers that were never finished.
    pub fn garbage(&self) -> Vec<PathBuf> {
        let mut all = Vec::new();
        for kind in ["epochs", "layers"] {
            for e in fs::read_dir(self.top.join(kind)).into_iter().flatten().flatten() {
                let n = e.file_name().to_str().and_then(|n| n.parse().ok());
                if !n.is_some_and(|n| self.state.uses(kind, n)) {
                    all.push(e.path());
                }
            }
        }
        all
    }
}

/// A folder with everything in it, if it is there.
pub fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_comes_back_and_half_of_one_does_not() {
        let s = State { next: 9, epoch: 8, pile: vec![5, 3], snaps: vec![("first".into(), vec![3]), ("b".into(), vec![5, 3]), ("empty".into(), vec![])] };
        let text = s.to_text();
        assert_eq!(State::parse(&text), Some(s));
        for n in 0..text.len() - 1 {
            assert_eq!(State::parse(&text[..n]), None, "{n}");
        }
        assert_eq!(State::parse(&text.replace("ondol 1", "ondol 2")), None);
    }

    #[test]
    fn snapshots_and_the_way_back() {
        let top = std::env::temp_dir().join(format!("ondol-store-{}", std::process::id()));
        let mut s = Store::at(&top).unwrap();
        let up = |s: &Store| s.epoch().join("up");
        for i in 0..20 {
            fs::write(up(&s).join(format!("f{i}")), format!("{i}")).unwrap();
            assert_eq!(s.snap(&format!("s{i}")), Ok(()));
            assert_eq!(s.rewind(&format!("s{i}")), Ok(()));
            assert!(s.state.pile.len() <= HIGHEST_PILE, "{:?}", s.state);
            assert_eq!(fs::read_dir(up(&s)).unwrap().count(), 0);
        }
        assert_eq!((s.snap("s3"), s.rewind("s20")), (Err(EEXIST), Err(ENOENT)));
        assert_eq!(s.names().collect::<Vec<_>>(), (0..20).map(|i| format!("s{i}")).collect::<Vec<_>>());
        // All that was ever written can be found in one of the layers.
        let below = |s: &Store| {
            let mut all: Vec<_> = s.state.pile.iter().flat_map(|n| fs::read_dir(s.layer(*n)).unwrap()).map(|e| e.unwrap().file_name()).collect();
            all.sort();
            all.len()
        };
        assert_eq!(below(&s), 20);
        s.rewind("s6").unwrap();
        assert_eq!(below(&s), 7);
        fs::create_dir(s.layer(1000)).unwrap();
        let garbage = s.garbage();
        assert_eq!(garbage.len(), 21 + 1, "all epochs but one, and a layer that no snapshot has");
        garbage.iter().for_each(|p| remove(p).unwrap());
        assert_eq!(Store::at(&top).unwrap().state, s.state);
        assert!(s.garbage().is_empty() && s.options().starts_with(&format!("lowerdir={}", top.display())));
        fs::remove_dir_all(&top).unwrap();
    }
}
