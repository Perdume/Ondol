//! Linux. A file that the guest has a handle for is held by a descriptor that names it and can do nothing else
//! (O_PATH). /proc/self/fd leads from there to the file itself, whatever its name is now, and to the names in a
//! folder. The last part of a path is never followed if it is a link.

use crate::{Access, Errno, Item, Result, Space};
use ondol_proto::files::{Attr, Kind};
use std::ffi::{CString, OsStr, c_char, c_int, c_long, c_uint};
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirEntryExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const O_NOCTTY: c_int = 0o400;
const O_NONBLOCK: c_int = 0o4000;
const O_DIRECTORY: c_int = 0o200000;
const O_NOFOLLOW: c_int = 0o400000;
const O_CLOEXEC: c_int = 0o2000000;
const O_PATH: c_int = 0o10000000;
const ELOOP: i32 = 40;

unsafe extern "C" {
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
    /// The structure has 14 words, or a few less.
    fn fstatvfs(fd: c_int, to: *mut [u64; 16]) -> c_int;
}

pub fn errno(e: &io::Error) -> Errno {
    match e.raw_os_error() {
        Some(ELOOP) => Errno::EACCES,
        Some(n @ 1..=133) => Errno(n as u32),
        _ => Errno::EIO,
    }
}

/// The device and the number of the file. Nobody else gets them while the file is held.
pub type Id = (u64, u64);

pub struct Root(Arc<File>);

pub struct Node {
    root: Arc<File>,
    /// Only names the file.
    file: Arc<File>,
    id: Id,
    kind: Kind,
    /// The contents, while the guest is busy with them.
    open: Option<(Access, File)>,
}

fn to(fd: RawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{fd}"))
}

/// Does not touch the file: a pipe would wait for its other end. (The standard library cannot do this: with musl it
/// drops O_PATH from the flags.)
fn name_only(path: &Path, flags: c_int) -> io::Result<File> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: the path ends with a zero.
    let fd = unsafe { open(path.as_ptr(), O_PATH | O_CLOEXEC | flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: it is new, and nobody else knows it.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn kind_of(m: &Metadata) -> Result<Kind> {
    match m.file_type() {
        t if t.is_dir() => Ok(Kind::Folder),
        // A file with a second name may be one that nobody wanted to share.
        t if t.is_file() && m.nlink() < 2 => Ok(Kind::File),
        _ => Err(Errno::EACCES),
    }
}

impl Root {
    pub fn open(folder: &Path) -> io::Result<(Root, Node)> {
        let root = Arc::new(name_only(folder, O_DIRECTORY)?);
        // Everything here goes through it.
        fs::read_link(to(root.as_raw_fd()))?;
        let m = root.metadata()?;
        let node = Node { root: root.clone(), file: root.clone(), id: (m.dev(), m.ino()), kind: Kind::Folder, open: None };
        Ok((Root(root), node))
    }

    pub fn space(&self) -> Result<Space> {
        let mut s = [0; 16];
        // SAFETY: the descriptor is open, and there is more room than the call needs.
        if unsafe { fstatvfs(self.0.as_raw_fd(), &mut s) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let [_, block, all, _, free, ..] = s;
        Ok(Space { block: u32::try_from(block).map_err(|_| Errno::EIO)?, all, free })
    }
}

impl Node {
    /// A file without a name can still be opened by its descriptor.
    pub const NEEDS_NAME: bool = false;

    pub fn keep_contents(&mut self) -> Result<()> {
        Ok(())
    }

    pub fn id(&self) -> Id {
        self.id
    }

    pub fn attr(&self) -> Result<Attr> {
        let m = self.file.metadata()?;
        Ok(Attr {
            kind: self.kind,
            ino: m.ino(),
            size: m.size(),
            mtime: m.mtime().saturating_mul(1_000_000_000).saturating_add(m.mtime_nsec()),
            read_only: m.mode() & 0o200 == 0,
            executable: m.mode() & 0o100 != 0,
        })
    }

    pub fn rest(&mut self) {
        self.open = None;
    }

    /// Nothing that is open here is in anybody's way.
    pub fn let_go(&mut self) {}

    /// The same folder once more.
    pub fn twin(&self) -> Result<Node> {
        Ok(Node { root: self.root.clone(), file: self.file.clone(), id: self.id, kind: self.kind, open: None })
    }

    /// Where a name in this folder is. ESTALE if somebody has moved the folder out of the shared one.
    fn at(&self, name: &[u8]) -> Result<PathBuf> {
        if self.kind != Kind::Folder {
            return Err(Errno::ENOTDIR);
        }
        let me = to(self.file.as_raw_fd());
        let (root, here) = (fs::read_link(to(self.root.as_raw_fd()))?, fs::read_link(&me)?);
        if !here.starts_with(&root) && !self.file_is_root() {
            return Err(Errno::ESTALE);
        }
        Ok(me.join(OsStr::from_bytes(name)))
    }

    fn file_is_root(&self) -> bool {
        Arc::ptr_eq(&self.root, &self.file)
    }

    pub fn lookup(&self, name: &[u8]) -> Result<Node> {
        let file = name_only(&self.at(name)?, O_NOFOLLOW)?;
        let m = file.metadata()?;
        let kind = kind_of(&m)?;
        // Something else is mounted there, maybe a /proc.
        if m.dev() != self.id.0 {
            return Err(Errno::EACCES);
        }
        Ok(Node { root: self.root.clone(), file: Arc::new(file), id: (m.dev(), m.ino()), kind, open: None })
    }

    pub fn create(&self, name: &[u8], kind: Kind) -> Result<Node> {
        let at = self.at(name)?;
        match kind {
            Kind::Folder => fs::create_dir(&at)?,
            Kind::File => drop(OpenOptions::new().write(true).create_new(true).custom_flags(O_NOCTTY).open(&at)?),
        }
        self.lookup(name)
    }

    pub fn remove(&self, name: &[u8], kind: Kind) -> Result<()> {
        let at = self.at(name)?;
        self.lookup(name)?;
        Ok(match kind {
            Kind::Folder => fs::remove_dir(at)?,
            Kind::File => fs::remove_file(at)?,
        })
    }

    pub fn rename(&self, name: &[u8], folder: &Node, new: &[u8], replace: bool) -> Result<()> {
        const RENAMEAT2: c_long = 316;
        const NOREPLACE: c_uint = 1;
        let (from, to) = (self.at(name)?, folder.at(new)?);
        self.lookup(name)?;
        match folder.lookup(new) {
            Ok(_) if !replace => return Err(Errno::EEXIST),
            Err(e) if e != Errno(2) => return Err(e),
            _ => {}
        }
        if !replace {
            let c = |p: PathBuf| CString::new(p.into_os_string().into_vec()).map_err(|_| Errno::EINVAL);
            let (a, b) = (c(from.clone())?, c(to.clone())?);
            // SAFETY: both are strings that live until the call is over.
            let r = unsafe { syscall(RENAMEAT2, -100 as c_long, a.as_ptr() as *const c_char, -100 as c_long, b.as_ptr() as *const c_char, NOREPLACE) };
            match if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) } {
                // The file system does not know it. Nothing had the name a moment ago.
                Err(e) if matches!(e.raw_os_error(), Some(22 | 38 | 95)) => {}
                r => return Ok(r?),
            }
        }
        Ok(fs::rename(from, to)?)
    }

    pub fn list(&self) -> Result<Vec<Item>> {
        let mut all = Vec::new();
        for e in fs::read_dir(self.at(b"")?)? {
            let e = e?;
            let t = e.file_type()?;
            // Whatever else there is has a name, and cannot be opened.
            let kind = if t.is_dir() { Kind::Folder } else { Kind::File };
            all.push(Item { name: e.file_name().into_vec(), ino: e.ino(), kind });
        }
        Ok(all)
    }

    /// The contents. It is known to be a plain file, so opening it does nothing to it.
    fn contents(&mut self, need: Access) -> Result<&File> {
        if self.kind != Kind::File {
            return Err(Errno::EISDIR);
        }
        if self.open.as_ref().is_none_or(|(a, _)| *a < need) {
            // Not every file that may be written may be read.
            let mut how = OpenOptions::new();
            how.write(need == Access::Write).custom_flags(O_NONBLOCK | O_NOCTTY);
            let at = to(self.file.as_raw_fd());
            let f = match how.read(true).open(&at) {
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied && need == Access::Write => how.read(false).open(&at)?,
                f => f?,
            };
            // It may have got a second name since.
            kind_of(&f.metadata()?)?;
            self.open = Some((need, f));
        }
        self.open.as_ref().map(|(_, f)| f).ok_or(Errno::EIO)
    }

    pub fn read(&mut self, at: u64, to: &mut [u8]) -> Result<usize> {
        let f = self.contents(Access::Read)?;
        let mut done = 0;
        while done < to.len() {
            match f.read_at(&mut to[done..], at + done as u64) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) if done > 0 => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(done)
    }

    pub fn write(&mut self, at: u64, data: &[u8]) -> Result<usize> {
        let f = self.contents(Access::Write)?;
        loop {
            match f.write_at(data, at) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return Ok(r?),
            }
        }
    }

    pub fn truncate(&mut self, len: u64) -> Result<()> {
        Ok(self.contents(Access::Write)?.set_len(len)?)
    }

    /// Opens a file or a folder for something other than its contents.
    fn aside(&self) -> io::Result<File> {
        OpenOptions::new().read(true).custom_flags(O_NONBLOCK | O_NOCTTY).open(to(self.file.as_raw_fd()))
    }

    pub fn sync(&mut self) -> Result<()> {
        Ok(match &self.open {
            Some((_, f)) => f.sync_all()?,
            None => self.aside()?.sync_all()?,
        })
    }

    pub fn set_time(&mut self, mtime: i64) -> Result<()> {
        let (d, zero) = (Duration::from_nanos(mtime.unsigned_abs()), SystemTime::UNIX_EPOCH);
        let t = if mtime < 0 { zero.checked_sub(d) } else { zero.checked_add(d) }.ok_or(Errno::EINVAL)?;
        Ok(match &self.open {
            Some((_, f)) => f.set_modified(t)?,
            None => self.aside()?.set_modified(t)?,
        })
    }

    /// Whoever may read it may also run it, or nobody may.
    pub fn set_executable(&mut self, on: bool) -> Result<()> {
        let mode = self.file.metadata()?.permissions().mode() & 0o7777;
        let mode = if on { mode | (mode & 0o444) >> 2 } else { mode & !0o111 };
        Ok(fs::set_permissions(to(self.file.as_raw_fd()), Permissions::from_mode(mode))?)
    }
}
