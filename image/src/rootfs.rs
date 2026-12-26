//! Root filesystem builder: formats the partition and fills it (docs/FS.md section 7).

use ondol_fs::{BLOCK, Disk, Errno, Event, Format, Fs, Host, Ino, Io, Limits, Lock, Page, ROOT, S_IFBLK, S_IFCHR, S_IFREG, SetAttr};
use crate::{read_at, write_at};
use std::cell::UnsafeCell;
use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
struct Buf(Arc<UnsafeCell<[u8; BLOCK]>>);

// SAFETY: this program has one thread. The filesystem insists on types for several.
unsafe impl Send for Buf {}
// SAFETY: as above.
unsafe impl Sync for Buf {}

impl Page for Buf {
    fn zeroed() -> Option<Self> {
        Some(Buf(Arc::new(UnsafeCell::new([0; BLOCK]))))
    }
    fn bytes(&self) -> &[u8; BLOCK] {
        // SAFETY: single-threaded, and the filesystem never reads a page while it writes it.
        unsafe { &*self.0.get() }
    }
    unsafe fn bytes_mut(&self) -> &mut [u8; BLOCK] {
        // SAFETY: the caller promises that no other reference to the content is in use.
        unsafe { &mut *self.0.get() }
    }
    fn copy_in(&self, at: usize, from: &[u8]) {
        // SAFETY: no reference to the content outlives a call, and `from` is never in a page here.
        let to = unsafe { self.bytes_mut() };
        to[at..at + from.len()].copy_from_slice(from);
    }
    fn copy_out(&self, at: usize, to: &mut [u8]) {
        to.copy_from_slice(&self.bytes()[at..at + to.len()]);
    }
    fn copy_from(&self, from: &Self) {
        self.copy_in(0, from.bytes());
    }
    fn refs(&self) -> u32 {
        Arc::strong_count(&self.0) as u32
    }
}

/// What the filesystem finds in this program.
struct Tool;

impl Host for Tool {
    type Page = Buf;
    type Lock<T: Send + 'static> = StdLock<T>;
    type Event = Count;

    fn now() -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as i64)
    }
    fn nudge() {}
}

struct StdLock<T>(Mutex<T>);

impl<T: Send + 'static> Lock<T> for StdLock<T> {
    type Guard<'a> = MutexGuard<'a, T>;

    fn new(value: T) -> Self {
        StdLock(Mutex::new(value))
    }
    fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// There is nobody to wait for.
struct Count(AtomicU64);

impl Event for Count {
    fn new() -> Self {
        Count(AtomicU64::new(0))
    }
    fn seen(&self) -> u64 {
        self.0.load(SeqCst)
    }
    fn wait(&self, _: u64) {}
    fn raise(&self) {
        self.0.fetch_add(1, SeqCst);
    }
}

/// Pages that the filesystem keeps in memory.
const LIMITS: Limits = Limits { cache_pages: 8192 };

/// The blocks of the image that belong to the filesystem.
struct Partition<'a> {
    image: &'a File,
    first: u64,
    blocks: u64,
}

impl Partition<'_> {
    fn offset(&self, block: u64) -> Result<u64, Io> {
        if block < self.blocks { Ok((self.first + block) * BLOCK as u64) } else { Err(Io) }
    }
}

impl Disk<Buf> for Partition<'_> {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&self, at: u64, pages: &[Buf]) -> Result<(), Io> {
        for (block, p) in (at..).zip(pages) {
            // SAFETY: the filesystem hands over pages that nobody else is using.
            read_at(self.image, unsafe { p.bytes_mut() }, self.offset(block)?).map_err(|_| Io)?;
        }
        Ok(())
    }
    fn write(&self, pages: &[(u64, Buf)]) -> Result<(), Io> {
        pages.iter().try_for_each(|(block, p)| write_at(self.image, p.bytes(), self.offset(*block)?).map_err(|_| Io))
    }
    fn flush(&self) -> Result<(), Io> {
        // The image only counts once it is finished and renamed, so the order does not matter.
        Ok(())
    }
}

const DIRS: [(&str, u32); 17] = [
    ("/bin", 0o755),
    ("/dev", 0o755),
    ("/dev/shm", 0o1777),
    ("/etc", 0o755),
    ("/root", 0o755),
    ("/data", 0o755),
    ("/var", 0o755),
    ("/var/tmp", 0o1777),
    ("/usr", 0o755),
    ("/usr/bin", 0o755),
    ("/sbin", 0o755),
    ("/usr/sbin", 0o755),
    ("/tmp", 0o1777),
    ("/run", 0o755),
    // Where the kernel mounts procfs, sysfs and devpts.
    ("/proc", 0o555),
    ("/sys", 0o555),
    ("/dev/pts", 0o755),
];

/// Name, permissions, major and minor number.
const DEVICES: [(&str, u32, u32, u32); 9] = [
    ("/dev/console", 0o600, 5, 1),
    ("/dev/ttyS0", 0o600, 4, 64),
    ("/dev/tty", 0o666, 5, 0),
    ("/dev/ptmx", 0o666, 5, 2),
    ("/dev/null", 0o666, 1, 3),
    ("/dev/zero", 0o666, 1, 5),
    ("/dev/full", 0o666, 1, 7),
    ("/dev/random", 0o666, 1, 8),
    ("/dev/urandom", 0o666, 1, 9),
];

/// Disks and partitions that have a name, by major and minor number. Those that are not there cannot be opened.
const DISKS: u32 = 16;
const PARTITIONS: u32 = 4;
const DISK_MAJOR: u32 = 254;
const MINORS: u32 = 16;

const LINKS: [(&str, &str); 4] = [
    ("/dev/fd", "/proc/self/fd"),
    ("/dev/stdin", "/proc/self/fd/0"),
    ("/dev/stdout", "/proc/self/fd/1"),
    ("/dev/stderr", "/proc/self/fd/2"),
];

/// Left out when the caller brings a file of the same name.
const FILES: [(&str, &str); 3] = [
    ("/etc/inittab", "ttyS0::respawn:/bin/busybox sh\n"),
    ("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"),
    ("/etc/group", "root:x:0:\n"),
];

type RootFs<'a> = Fs<Tool, Partition<'a>>;

/// Formats `blocks` blocks of the image from `first_block` on and puts in the standard
/// directories and devices and then `files`, given as (path in the guest, path here), and symbolic `links`.
pub fn build(image: &File, first_block: u64, blocks: u64, files: &[(String, PathBuf)], links: &[(String, &str)]) -> io::Result<()> {
    let part = Partition { image, first: first_block, blocks };
    format(&part, Format::default())?;
    let (fs, _) = RootFs::mount(part, LIMITS).map_err(|e| failed("mounting", e))?;
    standard(&fs, |path| files.iter().any(|(dest, _)| dest == path))?;
    for (path, target) in links {
        at(&fs, path, |fs, dir, name| fs.symlink(dir, name, target.as_bytes(), 0, 0).map(drop))?;
    }
    for (dest, src) in files {
        bring(&fs, dest, src, 0o755)?;
    }
    fs.unmount().map_err(|e| failed("finishing", e))
}

/// What every system has. `has` says which files the caller brings.
fn standard(fs: &RootFs, has: impl Fn(&str) -> bool) -> io::Result<()> {
    for (path, mode) in DIRS {
        at(fs, path, |fs, dir, name| fs.mkdir(dir, name, mode, 0, 0).map(drop))?;
    }
    for (path, mode, major, minor) in DEVICES {
        at(fs, path, |fs, dir, name| fs.create(dir, name, S_IFCHR | mode, major << 8 | minor, 0, 0).map(drop))?;
    }
    for (disk, part) in (0..DISKS).flat_map(|d| (0..=PARTITIONS).map(move |p| (d, p))) {
        let name = format!("/dev/vd{}{}", (b'a' + disk as u8) as char, if part == 0 { String::new() } else { part.to_string() });
        let rdev = DISK_MAJOR << 8 | disk * MINORS + part;
        at(fs, &name, |fs, dir, name| fs.create(dir, name, S_IFBLK | 0o600, rdev, 0, 0).map(drop))?;
    }
    for (path, target) in LINKS {
        at(fs, path, |fs, dir, name| fs.symlink(dir, name, target.as_bytes(), 0, 0).map(drop))?;
    }
    for (path, content) in FILES.into_iter().filter(|(path, _)| !has(path)) {
        at(fs, path, |fs, dir, name| put(fs, dir, name, 0o644, content.as_bytes()))?;
    }
    Ok(())
}

fn bring(fs: &RootFs, dest: &str, src: &Path, mode: u32) -> io::Result<()> {
    let content = std::fs::read(src).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", src.display())))?;
    at(fs, dest, |fs, dir, name| put(fs, dir, name, mode, &content))
}

#[cfg(unix)]
fn mode_of(m: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o7777
}

/// Nobody makes a system here.
#[cfg(windows)]
fn mode_of(_: &std::fs::Metadata) -> u32 {
    0o755
}

/// What a folder here has in it, by its path in the guest.
#[derive(Default)]
pub struct Tree {
    dirs: Vec<(String, u32)>,
    files: Vec<(String, u32, PathBuf)>,
    links: Vec<(String, Vec<u8>)>,
    /// How many blocks all of it takes, at the most.
    blocks: u64,
}

impl Tree {
    pub fn read(top: &Path) -> io::Result<Tree> {
        let mut t = Tree::default();
        t.walk(top, "")?;
        Ok(t)
    }

    fn walk(&mut self, here: &Path, there: &str) -> io::Result<()> {
        let mut names = std::fs::read_dir(here)?.map(|e| e.map(|e| e.file_name())).collect::<Result<Vec<_>, _>>()?;
        names.sort();
        // An entry is smaller than its name and 32 bytes, and blocks that split are half full.
        let bytes: usize = names.iter().map(|n| n.len() + 32).sum();
        self.blocks += (2 * bytes).div_ceil(BLOCK) as u64 + 2;
        for name in names {
            let (from, name) = (here.join(&name), name.to_str().ok_or_else(|| io::Error::other(format!("{name:?} is not UTF-8")))?);
            let (path, m) = (format!("{there}/{name}"), from.symlink_metadata()?);
            let mode = mode_of(&m);
            if m.is_dir() {
                self.dirs.push((path.clone(), mode));
                self.walk(&from, &path)?;
            } else if m.is_symlink() {
                self.links.push((path, std::fs::read_link(&from)?.into_os_string().into_encoded_bytes()));
                self.blocks += 1;
            } else if m.is_file() {
                let blocks = m.len().div_ceil(BLOCK as u64);
                self.blocks += blocks + blocks / 512 + 3;
                self.files.push((path, mode, from));
            } else {
                return Err(io::Error::other(format!("{}: neither file, folder nor link", from.display())));
            }
        }
        Ok(())
    }

    fn has(&self, path: &str) -> bool {
        self.files.iter().any(|(p, ..)| p == path)
    }

    /// How to format the place for it, and how many blocks that has to have.
    pub fn format(&self) -> (Format, u64) {
        // The smallest that there can be.
        const JOURNAL: u32 = 256;
        const LEAST: u64 = 1024;
        let inodes = (self.dirs.len() + self.files.len() + self.links.len() + 256) as u32;
        let own = u64::from(JOURNAL) + u64::from(inodes) / 16 + self.blocks / 32768 + 64;
        (Format { journal: Some(JOURNAL), inodes: Some(inodes), ..Format::default() }, (self.blocks + own).max(LEAST))
    }
}

/// The devices of the channels, by the number of the channel (docs/CHANNELS.md). CH1 is not for programs.
const CHANNELS: [(&str, u32); 2] = [("/dev/ondol/ch0", 0), ("/dev/ondol/ch2", 2)];
const CHANNEL_MAJOR: u32 = 240;

/// The system for `ondol`: what every system has, the devices of the channels, and `tree`.
pub fn build_base(image: &File, first_block: u64, blocks: u64, tree: &Tree) -> io::Result<()> {
    let part = Partition { image, first: first_block, blocks };
    format(&part, tree.format().0)?;
    let (fs, _) = RootFs::mount(part, LIMITS).map_err(|e| failed("mounting", e))?;
    standard(&fs, |path| tree.has(path))?;
    for (path, n) in CHANNELS {
        at(&fs, path, |fs, dir, name| fs.create(dir, name, S_IFCHR | 0o600, CHANNEL_MAJOR << 8 | n, 0, 0).map(drop))?;
    }
    for (path, mode) in &tree.dirs {
        at(&fs, path, |fs, dir, name| match fs.lookup(dir, name) {
            Ok((ino, _)) => fs.set_attr(ino, &SetAttr { mode: Some(*mode), ..SetAttr::default() }),
            Err(Errno::ENOENT) => fs.mkdir(dir, name, *mode, 0, 0).map(drop),
            Err(e) => Err(e),
        })?;
    }
    for (path, target) in &tree.links {
        at(&fs, path, |fs, dir, name| fs.symlink(dir, name, target, 0, 0).map(drop))?;
    }
    for (path, mode, src) in &tree.files {
        bring(&fs, path, src, *mode)?;
    }
    fs.unmount().map_err(|e| failed("finishing", e))
}

/// Formats the blocks and puts nothing in but these directories.
pub fn build_empty(image: &File, first_block: u64, blocks: u64, dirs: &[&str]) -> io::Result<()> {
    let part = Partition { image, first: first_block, blocks };
    format(&part, Format::default())?;
    if dirs.is_empty() {
        return Ok(());
    }
    let (fs, _) = RootFs::mount(part, LIMITS).map_err(|e| failed("mounting", e))?;
    for path in dirs {
        at(&fs, path, |fs, dir, name| fs.mkdir(dir, name, 0o755, 0, 0).map(drop))?;
    }
    fs.unmount().map_err(|e| failed("finishing", e))
}

/// The image is new.
fn format(part: &Partition, options: Format) -> io::Result<()> {
    // The keys of these are random. The number only has to be another one for every disk.
    let halves = [0, 1].map(|n: u8| RandomState::new().hash_one(n).to_le_bytes());
    let uuid = std::array::from_fn(|i| halves[i / 8][i % 8]);
    ondol_fs::format(part, &Format { uuid, now: Tool::now(), blank: true, ..options })
        .map_err(|e| failed(&format!("formatting {} blocks", part.blocks), e))
}

fn failed(what: &str, e: Errno) -> io::Error {
    let e = io::Error::from_raw_os_error(e.0);
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Runs `make` with the directory and the last name of `path`. Missing directories are made.
fn at(fs: &RootFs, path: &str, make: impl FnOnce(&RootFs, Ino, &[u8]) -> Result<(), Errno>) -> io::Result<()> {
    let (dirs, name) = path.rsplit_once('/').unwrap_or(("", path));
    let mut dir = ROOT;
    for part in dirs.split('/').filter(|p| !p.is_empty()) {
        dir = match fs.lookup(dir, part.as_bytes()) {
            Ok((ino, _)) => ino,
            Err(Errno::ENOENT) => fs.mkdir(dir, part.as_bytes(), 0o755, 0, 0).map_err(|e| failed(path, e))?,
            Err(e) => return Err(failed(path, e)),
        };
    }
    make(fs, dir, name.as_bytes()).map_err(|e| failed(path, e))
}

fn put(fs: &RootFs, dir: Ino, name: &[u8], mode: u32, content: &[u8]) -> Result<(), Errno> {
    let ino = fs.create(dir, name, S_IFREG | mode, 0, 0, 0)?;
    let mut done = 0;
    while done < content.len() {
        done += fs.write(ino, done as u64, &content[done..])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ondol_fs::Attr;
    use std::fs;

    const FIRST: u64 = 300;
    const BLOCKS: u64 = 4096;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Builds an image with these files and, if that worked, hands the mounted partition to `check`.
    fn image(name: &str, blocks: u64, files: &[(&str, &[u8])], check: impl FnOnce(&RootFs)) -> io::Result<()> {
        let dir = Dir(std::env::temp_dir().join(format!("ondol-rootfs-{name}-{}", std::process::id())));
        fs::create_dir_all(&dir.0)?;
        let image = File::options().read(true).write(true).create_new(true).open(dir.0.join("img"))?;
        image.set_len((FIRST + blocks + 7) * BLOCK as u64)?;
        let mut list = Vec::new();
        for (i, (dest, content)) in files.iter().enumerate() {
            let src = dir.0.join(format!("src{i}"));
            fs::write(&src, content)?;
            list.push((dest.to_string(), src));
        }
        let built = build(&image, FIRST, blocks, &list, &[("/sbin/link".into(), "bin")]);
        for at in [0, FIRST - 1, FIRST + blocks, FIRST + blocks + 6] {
            let mut b = [1; BLOCK];
            read_at(&image, &mut b, at * BLOCK as u64)?;
            assert!(b.iter().all(|&x| x == 0), "block {at} is outside the partition and was written");
        }
        built?;
        let (fs, recovery) = RootFs::mount(Partition { image: &image, first: FIRST, blocks }, LIMITS).unwrap();
        assert_eq!(recovery.transactions, 0, "the log was not emptied");
        check(&fs);
        Ok(())
    }

    fn walk(fs: &RootFs, path: &str) -> Attr {
        let ino = path.split('/').filter(|n| !n.is_empty()).fold(ROOT, |dir, name| {
            fs.lookup(dir, name.as_bytes()).unwrap_or_else(|e| panic!("{path}: {e:?}")).0
        });
        fs.attr(ino).unwrap()
    }

    fn content(fs: &RootFs, path: &str) -> Vec<u8> {
        let a = walk(fs, path);
        let mut v = vec![0; a.size as usize + 1];
        let n = fs.read(a.ino, 0, &mut v).unwrap();
        v.truncate(n);
        v
    }

    #[test]
    fn has_the_directories_devices_and_links_of_the_spec() {
        image("base", BLOCKS, &[], |fs| {
            for d in ["", "/bin", "/dev", "/etc", "/root", "/data", "/var", "/usr", "/usr/bin", "/sbin", "/usr/sbin"] {
                assert_eq!(walk(fs, d).mode, 0o040755, "{d}");
            }
            assert_eq!(walk(fs, "/tmp").mode, 0o041777);
            assert_eq!(walk(fs, "/var/tmp").mode, 0o041777);
            assert_eq!(walk(fs, "/dev/shm").mode, 0o041777);
            assert_eq!(walk(fs, "/proc").mode, 0o040555);
            assert_eq!(walk(fs, "/sys").mode, 0o040555);
            assert_eq!(walk(fs, "/dev/pts").mode, 0o040755);
            for (name, mode, major, minor) in [
                ("console", 0o600, 5, 1),
                ("ttyS0", 0o600, 4, 64),
                ("tty", 0o666, 5, 0),
                ("ptmx", 0o666, 5, 2),
                ("null", 0o666, 1, 3),
                ("zero", 0o666, 1, 5),
                ("full", 0o666, 1, 7),
                ("random", 0o666, 1, 8),
                ("urandom", 0o666, 1, 9),
            ] {
                let a = walk(fs, &format!("/dev/{name}"));
                assert_eq!((a.mode, a.rdev), (0o020000 | mode, major << 8 | minor), "{name}");
            }
            for (name, minor) in [("vda", 0), ("vda1", 1), ("vda4", 4), ("vdb", 16), ("vdc1", 33), ("vdd4", 52), ("vdp4", 244)] {
                let a = walk(fs, &format!("/dev/{name}"));
                assert_eq!((a.mode, a.rdev), (0o060600, 254 << 8 | minor), "{name}");
            }
            for (name, target) in [("fd", ""), ("stdin", "/0"), ("stdout", "/1"), ("stderr", "/2")] {
                let ino = walk(fs, &format!("/dev/{name}")).ino;
                assert_eq!(fs.readlink(ino).unwrap(), format!("/proc/self/fd{target}").as_bytes());
            }
            assert_eq!(content(fs, "/etc/inittab"), b"ttyS0::respawn:/bin/busybox sh\n");
            assert_eq!(content(fs, "/etc/passwd"), b"root:x:0:0:root:/root:/bin/sh\n");
            assert_eq!(content(fs, "/etc/group"), b"root:x:0:\n");
            assert_eq!(walk(fs, "/etc/passwd").mode, 0o100644);
        })
        .unwrap();
    }

    #[test]
    fn puts_files_in_unchanged_and_makes_their_directories() {
        let big: Vec<u8> = (0..3_000_001u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
        let files: &[(&str, &[u8])] =
            &[("/bin/busybox", &big), ("/a/b/c/empty", b""), ("/a/b/one", b"1"), ("/etc/inittab", b"mine\n")];
        image("files", BLOCKS, files, |fs| {
            for (path, bytes) in files {
                assert!(content(fs, path) == *bytes, "{path}");
                let a = walk(fs, path);
                assert_eq!((a.mode, a.uid, a.gid, a.nlink), (0o100755, 0, 0, 1), "{path}");
            }
            assert_eq!(walk(fs, "/a/b").mode, 0o040755);
            assert!(walk(fs, "/a").mtime > 1_700_000_000_000_000_000);
        })
        .unwrap();
    }

    #[test]
    fn says_which_file_did_not_fit() {
        let big = vec![7; 6 << 20];
        let e = image("full", 1024, &[("/ok", b"x"), ("/big", &big)], |_| ()).unwrap_err();
        assert!(e.to_string().contains("/big") && e.to_string().contains("space"), "{e}");
        let e = image("tiny", 100, &[], |_| ()).unwrap_err();
        assert!(e.to_string().contains("100"), "{e}");
    }

    #[test]
    fn a_file_in_the_place_of_a_directory_is_an_error() {
        let e = image("clash", BLOCKS, &[("/a", b"x"), ("/a/b", b"y")], |_| ()).unwrap_err();
        assert!(e.to_string().contains("/a/b"), "{e}");
        let e = image("dir", BLOCKS, &[("/bin", b"x")], |_| ()).unwrap_err();
        assert!(e.to_string().contains("/bin"), "{e}");
    }
}
