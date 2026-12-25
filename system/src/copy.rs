//! A copy of a folder that nobody is changing, with everything that a program could notice.

use ondol_calls as calls;
use std::collections::HashMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, lchown, symlink};
use std::path::{Path, PathBuf};

const BLOCK: usize = 4096;

/// Copies `from`, whatever it is, to `to`, which must not exist.
pub fn copy(from: &Path, to: &Path) -> Result<(), String> {
    Copy { links: HashMap::new(), buffer: vec![0; 64 * BLOCK] }.one(from, to)
}

struct Copy {
    /// Where the first name of a file with several of them went.
    links: HashMap<(u64, u64), PathBuf>,
    buffer: Vec<u8>,
}

impl Copy {
    fn one(&mut self, from: &Path, to: &Path) -> Result<(), String> {
        let at = |e: io::Error| format!("{}: {e}", from.display());
        let m = from.symlink_metadata().map_err(at)?;
        if !m.is_dir() && m.nlink() > 1 {
            if let Some(first) = self.links.get(&(m.dev(), m.ino())) {
                return fs::hard_link(first, to).map_err(at);
            }
            self.links.insert((m.dev(), m.ino()), to.into());
        }
        if m.is_dir() {
            fs::create_dir(to).map_err(at)?;
            for e in fs::read_dir(from).map_err(at)? {
                let name = e.map_err(at)?.file_name();
                self.one(&from.join(&name), &to.join(&name))?;
            }
        } else if m.is_file() {
            self.content(from, to, &m).map_err(at)?;
        } else if m.is_symlink() {
            fs::read_link(from).and_then(|target| symlink(target, to)).map_err(at)?;
        } else {
            let t = m.file_type();
            let device = if t.is_block_device() || t.is_char_device() { m.rdev() } else { 0 };
            calls::make_node(to, m.mode(), device).map_err(at)?;
        }
        // The owner first: changing it takes some of the rights away. The time last.
        lchown(to, Some(m.uid()), Some(m.gid())).map_err(at)?;
        if !m.is_symlink() {
            fs::set_permissions(to, fs::Permissions::from_mode(m.mode() & 0o7777)).map_err(at)?;
        }
        calls::set_times(to, [m.atime(), m.atime_nsec(), m.mtime(), m.mtime_nsec()]).map_err(at)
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
        copy(&a, &b).unwrap();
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
        assert!(copy(&a, &b).is_err(), "over something that is there");
        fs::remove_dir_all(&top).unwrap();
    }
}
