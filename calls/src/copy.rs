//! A copy of a folder that nobody is changing, with everything that a program could notice. Of several folders that
//! are layers of an overlay, it is one folder that hides and shows the same as all of them together.

use crate as calls;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, lchown, symlink};
use std::path::{Path, PathBuf};

const BLOCK: usize = 4096;

/// What could not be copied, and why.
#[derive(Debug)]
pub struct Failure {
    pub path: PathBuf,
    pub error: io::Error,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.error)
    }
}

/// Copies the folders `from`, the uppermost first, to one folder `to`, which must not exist.
pub fn copy(from: &[impl AsRef<Path>], to: &Path) -> Result<(), Failure> {
    let (all, hides) = stack(from.iter().map(|p| p.as_ref().into()))?;
    let top = from.first().map(AsRef::as_ref).unwrap_or(Path::new(""));
    if all.first().is_none_or(|p| p != top) {
        return Err(Failure { path: top.into(), error: io::ErrorKind::NotADirectory.into() });
    }
    Copy { links: HashMap::new(), buffer: vec![0; 64 * BLOCK] }.folder(&all, hides, to)
}

struct Copy {
    /// Where the first name of a file with several of them went.
    links: HashMap<(u64, u64), PathBuf>,
    buffer: Vec<u8>,
}

/// What an upper layer has in place of a name that has been removed.
fn is_whiteout(m: &Metadata) -> bool {
    m.file_type().is_char_device() && m.rdev() == 0
}

/// One folder in several layers: those of these places, the uppermost first, that make up what one sees there. And
/// whether they hide something below them.
fn stack(places: impl Iterator<Item = PathBuf>) -> Result<(Vec<PathBuf>, bool), Failure> {
    let mut all = Vec::new();
    for path in places {
        match path.symlink_metadata() {
            Ok(m) if m.is_dir() => {
                let last = calls::is_opaque(&path);
                all.push(path);
                match last {
                    Ok(false) => {}
                    Ok(true) => return Ok((all, true)),
                    Err(error) => return Err(Failure { path: all.pop().unwrap(), error }),
                }
            }
            Ok(_) => return Ok((all, true)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(Failure { path, error }),
        }
    }
    Ok((all, false))
}

impl Copy {
    fn folder(&mut self, layers: &[PathBuf], hides: bool, to: &Path) -> Result<(), Failure> {
        let at = |e| Failure { path: layers[0].clone(), error: e };
        let mut seen = HashSet::<OsString>::new();
        fs::create_dir(to).map_err(at)?;
        for (i, layer) in layers.iter().enumerate() {
            for e in fs::read_dir(layer).map_err(at)? {
                let name = e.map_err(at)?.file_name();
                if !seen.contains(&name) {
                    self.one(&layers[i..], &name, &to.join(&name))?;
                    seen.insert(name);
                }
            }
        }
        if hides {
            calls::make_opaque(to).map_err(at)?;
        }
        layers[0].symlink_metadata().and_then(|m| self.finish(&m, to)).map_err(at)
    }

    /// Something in a folder. The first of these layers has it.
    fn one(&mut self, layers: &[PathBuf], name: &OsString, to: &Path) -> Result<(), Failure> {
        let from = layers[0].join(name);
        let at = |e| Failure { path: from.clone(), error: e };
        let m = from.symlink_metadata().map_err(at)?;
        if m.is_dir() {
            let (all, hides) = stack(layers.iter().map(|l| l.join(name)))?;
            return self.folder(&all, hides, to);
        }
        if m.nlink() > 1 && !is_whiteout(&m) {
            if let Some(first) = self.links.get(&(m.dev(), m.ino())) {
                return fs::hard_link(first, to).map_err(at);
            }
            self.links.insert((m.dev(), m.ino()), to.into());
        }
        if m.is_file() {
            self.content(&from, to, &m).map_err(at)?;
        } else if m.is_symlink() {
            fs::read_link(&from).and_then(|target| symlink(target, to)).map_err(at)?;
        } else {
            let t = m.file_type();
            let device = if t.is_block_device() || t.is_char_device() { m.rdev() } else { 0 };
            calls::make_node(to, m.mode(), device).map_err(at)?;
        }
        self.finish(&m, to).map_err(at)
    }

    /// The owner first: changing it takes some of the rights away. The time last.
    fn finish(&self, m: &Metadata, to: &Path) -> io::Result<()> {
        lchown(to, Some(m.uid()), Some(m.gid()))?;
        if !m.is_symlink() {
            fs::set_permissions(to, fs::Permissions::from_mode(m.mode() & 0o7777))?;
        }
        calls::set_times(to, [m.atime(), m.atime_nsec(), m.mtime(), m.mtime_nsec()])
    }

    /// Holes stay holes.
    fn content(&mut self, from: &Path, to: &Path, m: &Metadata) -> io::Result<()> {
        let mut from = File::open(from)?;
        let to = OpenOptions::new().write(true).create_new(true).mode(0o600).open(to)?;
        let has_holes = m.blocks() * 512 < m.len();
        let mut at = 0;
        loop {
            let n = from.read(&mut self.buffer)?;
            if n == 0 {
                break;
            }
            if has_holes {
                for (i, piece) in self.buffer[..n].chunks(BLOCK).enumerate().filter(|(_, p)| p.iter().any(|b| *b != 0)) {
                    to.write_all_at(piece, at + (i * BLOCK) as u64)?;
                }
            } else {
                to.write_all_at(&self.buffer[..n], at)?;
            }
            at += n as u64;
        }
        to.set_len(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn everything_is_the_same() {
        let top = std::env::temp_dir().join(format!("ondol-copy-{}", std::process::id()));
        let (a, b) = (top.join("a"), top.join("b"));
        fs::create_dir_all(a.join("d/e")).unwrap();
        fs::write(a.join("f"), vec![7; 300_001]).unwrap();
        fs::write(a.join("empty"), "").unwrap();
        fs::hard_link(a.join("f"), a.join("d/f2")).unwrap();
        symlink("../nowhere", a.join("d/link")).unwrap();
        let hole = File::create(a.join("hole")).unwrap();
        hole.write_all_at(b"x", 5 << 20).unwrap();
        hole.set_len(9 << 20).unwrap();
        drop(UnixListener::bind(a.join("d/socket")).unwrap());
        fs::set_permissions(a.join("d/e"), fs::Permissions::from_mode(0o1710)).unwrap();
        fs::set_permissions(a.join("f"), fs::Permissions::from_mode(0o4751)).unwrap();
        calls::set_times(&a.join("d/link"), [5, 6, 7, 8]).unwrap();
        calls::set_times(&a.join("d"), [1, 2, 3, 4]).unwrap();
        copy(&[&a], &b).unwrap();
        let about = |p: &Path| {
            let m = p.symlink_metadata().unwrap();
            (m.mode(), m.uid(), m.gid(), m.nlink(), m.mtime(), m.mtime_nsec(), if m.is_dir() { 0 } else { m.len() })
        };
        for p in ["", "f", "empty", "d", "d/e", "d/f2", "d/link", "d/socket", "hole"] {
            assert_eq!(about(&a.join(p)), about(&b.join(p)), "{p}");
        }
        for p in ["f", "empty", "hole"] {
            assert!(fs::read(a.join(p)).unwrap() == fs::read(b.join(p)).unwrap(), "{p}");
        }
        assert_eq!(b.join("f").metadata().unwrap().ino(), b.join("d/f2").metadata().unwrap().ino());
        assert!(b.join("hole").metadata().unwrap().blocks() < 100);
        assert_eq!(fs::read_link(b.join("d/link")).unwrap(), Path::new("../nowhere"));
        assert!(copy(&[&a], &b).is_err(), "over something that is there");
        fs::remove_dir_all(&top).unwrap();
    }

    /// Three layers, and what they come to. Needs the rights to make whiteouts and marks.
    #[test]
    fn layers_become_one() {
        let top = std::env::temp_dir().join(format!("ondol-layers-{}", std::process::id()));
        fs::create_dir_all(&top).unwrap();
        if calls::make_opaque(&top).is_err() || calls::make_node(&top.join("w"), 0o20000, 0).is_err() {
            eprintln!("not tried: no rights to");
            return fs::remove_dir_all(&top).unwrap();
        }
        let layers: Vec<PathBuf> = ["2", "1", "0"].iter().map(|n| top.join(n)).collect();
        let put = |layer: usize, name: &str| {
            let p = layers[2 - layer].join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, format!("{layer} {name}")).unwrap();
        };
        let gone = |layer: usize, name: &str| {
            let p = layers[2 - layer].join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            calls::make_node(&p, 0o20000, 0).unwrap();
        };
        let folder = |layer: usize, name: &str| {
            let p = layers[2 - layer].join(name);
            fs::create_dir_all(&p).unwrap();
            p
        };
        for name in ["low", "both", "removed", "d/x", "d/y", "hidden/x", "file-then-folder", "folder-then-file/x", "again/x"] {
            put(0, name);
        }
        for name in ["both", "d/y", "d/z", "folder-then-file", "hidden/z"] {
            put(1, name);
        }
        gone(1, "removed");
        gone(1, "of the base");
        gone(1, "again");
        calls::make_opaque(&folder(1, "hidden")).unwrap();
        put(2, "file-then-folder/x");
        put(2, "again/y");
        put(2, "hidden/y");
        gone(2, "d/z");
        fs::set_permissions(folder(2, "d"), fs::Permissions::from_mode(0o750)).unwrap();
        let to = top.join("all");
        copy(&layers, &to).unwrap();
        let mut found = Vec::new();
        fn look(p: &Path, top: &Path, found: &mut Vec<String>) {
            let m = p.symlink_metadata().unwrap();
            let name = p.strip_prefix(top).unwrap().display();
            if m.is_dir() {
                found.push(format!("{name}/{}", if calls::is_opaque(p).unwrap() { " alone" } else { "" }));
                fs::read_dir(p).unwrap().for_each(|e| look(&e.unwrap().path(), top, found));
            } else {
                found.push(format!("{name}: {}", if is_whiteout(&m) { "gone".into() } else { fs::read_to_string(p).unwrap() }));
            }
        }
        look(&to, &to, &mut found);
        found.sort();
        assert_eq!(found, [
            "/", "again/ alone", "again/y: 2 again/y", "both: 1 both", "d/", "d/x: 0 d/x", "d/y: 1 d/y", "d/z: gone", "file-then-folder/ alone",
            "file-then-folder/x: 2 file-then-folder/x", "folder-then-file: 1 folder-then-file", "hidden/ alone", "hidden/y: 2 hidden/y", "hidden/z: 1 hidden/z",
            "low: 0 low", "of the base: gone", "removed: gone",
        ]);
        assert_eq!(to.join("d").metadata().unwrap().mode() & 0o777, 0o750);
        fs::remove_dir_all(&top).unwrap();
    }
}
