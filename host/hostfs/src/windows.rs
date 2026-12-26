//! Windows. Everything is opened by NtCreateFile below a folder that is open already, one part of a path at a time, and
//! what leads elsewhere (a reparse point: links, junctions, mounted folders) is opened as itself and then refused. After
//! that Windows is asked for the path of what was opened, which has to begin with that of the shared folder, and to end
//! with the very name that was asked for: Windows takes README for readme and PROGRA~1 for Program Files.
//!
//! To look at a file needs a right that is in nobody's way and fetches nothing from a cloud. To read or write it, the
//! same file is opened once more by its handle, whatever its name is now.
//!
//! What Windows does differently: a file that is about to lose its name has to be open already, or else nobody can open
//! it any more (`keep_contents`). And a folder cannot get another name while anything in it is open, whoever wants to
//! give it one. The guest remembers hundreds of files, so what it has is a number, and nothing is open that it is not
//! busy with (`Slot`).

use crate::{Access, Errno, Item, Result, Space};
use ondol_proto::files::{Attr, Kind};
use ondol_win32::*;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

const SHARE_ALL: i32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Enough to know what something is.
const LOOK: i32 = FILE_READ_ATTRIBUTES;
/// Files that this program has moved out of the way begin like this.
const OURS: &str = ".ondol-gone-";
/// 1970, in units of 100 ns since 1601.
const EPOCH: i64 = 116_444_736_000_000_000;

const ENOENT: Errno = Errno(2);
const ENOMEM: Errno = Errno(12);
const EBUSY: Errno = Errno(16);
const EXDEV: Errno = Errno(18);
const ENOSPC: Errno = Errno(28);
const EROFS: Errno = Errno(30);
const ENAMETOOLONG: Errno = Errno(36);
const ENOTEMPTY: Errno = Errno(39);
const EOPNOTSUPP: Errno = Errno(95);
const EDQUOT: Errno = Errno(122);

pub fn errno(e: &io::Error) -> Errno {
    let Some(code) = e.raw_os_error() else { return Errno::EIO };
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_INVALID_DRIVE | ERROR_BAD_NETPATH => ENOENT,
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD | ERROR_NETWORK_ACCESS_DENIED | ERROR_VIRUS_INFECTED | ERROR_VIRUS_DELETED => Errno::EACCES,
        ERROR_CANT_ACCESS_FILE | ERROR_STOPPED_ON_SYMLINK | ERROR_REPARSE_TAG_INVALID => Errno::EACCES,
        ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_USER_MAPPED_FILE | ERROR_DELETE_PENDING | ERROR_BUSY => EBUSY,
        ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS => Errno::EEXIST,
        ERROR_NOT_SAME_DEVICE => EXDEV,
        ERROR_DIRECTORY => Errno::ENOTDIR,
        ERROR_INVALID_NAME | ERROR_INVALID_PARAMETER | ERROR_BAD_PATHNAME | ERROR_NEGATIVE_SEEK => Errno::EINVAL,
        ERROR_TOO_MANY_OPEN_FILES | ERROR_NO_SYSTEM_RESOURCES => Errno::ENFILE,
        ERROR_NOT_ENOUGH_MEMORY | ERROR_OUTOFMEMORY => ENOMEM,
        ERROR_FILE_TOO_LARGE => Errno::EFBIG,
        ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL => ENOSPC,
        ERROR_DISK_QUOTA_EXCEEDED => EDQUOT,
        ERROR_WRITE_PROTECT => EROFS,
        ERROR_FILENAME_EXCED_RANGE => ENAMETOOLONG,
        ERROR_DIR_NOT_EMPTY => ENOTEMPTY,
        ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION | ERROR_CALL_NOT_IMPLEMENTED => EOPNOTSUPP,
        _ => Errno::EIO,
    }
}

fn last() -> Errno {
    io::Error::last_os_error().into()
}

fn check(ok: BOOL) -> Result<()> {
    if ok == 0 { Err(last()) } else { Ok(()) }
}

/// What the kernel says, in the words of the rest of Windows. It does not leave them for GetLastError.
fn error(s: NTSTATUS) -> io::Error {
    // SAFETY: looks into a table.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(s) } as i32)
}

fn code(s: NTSTATUS) -> Errno {
    match s {
        // The table of Windows says "access denied" for these.
        STATUS_DELETE_PENDING => EBUSY,
        STATUS_FILE_IS_A_DIRECTORY => Errno::EISDIR,
        STATUS_NOT_A_DIRECTORY => Errno::ENOTDIR,
        s => error(s).into(),
    }
}

fn status(s: NTSTATUS) -> Result<()> {
    if s < 0 { Err(code(s)) } else { Ok(()) }
}

/// Does the file system not know such a request, as opposed to refusing this one?
fn is_unknown(s: NTSTATUS) -> bool {
    matches!(s, STATUS_INVALID_INFO_CLASS | STATUS_INVALID_PARAMETER | STATUS_NOT_SUPPORTED | STATUS_NOT_IMPLEMENTED | STATUS_INVALID_DEVICE_REQUEST)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// --- Names ---------------------------------------------------------------------------------------------------------

/// Names that open a device in every folder, with any ending: "nul.txt", "com¹ .log".
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    if matches!(&*stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$") {
        return true;
    }
    let Some(rest) = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")) else { return false };
    let mut digits = rest.chars();
    matches!((digits.next(), digits.next()), (Some('0'..='9' | '¹' | '²' | '³'), None))
}

/// The name for Windows, if it stands for itself there. Others would be changed (dots and spaces at the end), lead
/// elsewhere (devices, streams) or cannot be stored.
fn wide(name: &[u8]) -> Result<Vec<u16>> {
    let s = std::str::from_utf8(name).map_err(|_| Errno::EINVAL)?;
    let is_bad = |c: char| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*');
    if s.is_empty() || s == "." || s == ".." || s.chars().any(is_bad) || s.ends_with(['.', ' ']) || is_device(s) {
        return Err(Errno::EINVAL);
    }
    let w: Vec<u16> = s.encode_utf16().collect();
    if w.len() > 255 { Err(ENAMETOOLONG) } else { Ok(w) }
}

fn is_same(a: &[u16], b: &[u16]) -> bool {
    // Folders may tell capital letters from small ones, so we always do.
    // SAFETY: two texts with their lengths.
    unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 0) == CSTR_EQUAL }
}

const SLASH: u16 = b'\\' as u16;

/// What comes after the folder in the path. Nothing if it is the folder itself, None if it is somewhere else.
fn below<'a>(folder: &[u16], path: &'a [u16]) -> Option<&'a [u16]> {
    let (start, rest) = path.split_at_checked(folder.len())?;
    let ends_with_one = folder.last() == Some(&SLASH);
    match rest.first() {
        _ if !is_same(folder, start) => None,
        None => Some(rest),
        // The path of a drive has a backslash at its end already.
        Some(c) if *c != SLASH => ends_with_one.then_some(rest),
        Some(_) => Some(&rest[1..]),
    }
}

// --- Handles -------------------------------------------------------------------------------------------------------

struct Handle(OwnedHandle);

/// Opens a name in a folder, or the same thing once more if the name is empty.
fn open(folder: Option<&Handle>, name: &[u16], access: i32, how: i32, options: i32) -> std::result::Result<Handle, NTSTATUS> {
    let bytes = u16::try_from(size_of_val(name)).map_err(|_| STATUS_NAME_TOO_LONG)?;
    let mut name = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr().cast_mut() };
    let mut what = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: folder.map_or(null_mut(), |f| f.0.as_raw_handle()),
        ObjectName: &mut name,
        // Otherwise there could be a "readme" beside a "README", and most programs could not tell them apart.
        Attributes: OBJ_CASE_INSENSITIVE as u32,
        ..Default::default()
    };
    let (mut h, mut done) = (null_mut(), IO_STATUS_BLOCK::default());
    // Windows refuses the last of these together with FILE_DIRECTORY_FILE. What has it is a new folder, the shared one
    // itself, or one that `kind` has seen already.
    let recall = if options & FILE_DIRECTORY_FILE == 0 { FILE_OPEN_NO_RECALL } else { 0 };
    let options = options | FILE_SYNCHRONOUS_IO_NONALERT | recall;
    // SAFETY: everything that is pointed to lives until the call is over, and nothing goes on after it.
    let s = unsafe {
        NtCreateFile(&mut h, (access | SYNCHRONIZE) as u32, &mut what, &mut done, null_mut(), FILE_ATTRIBUTE_NORMAL as u32, SHARE_ALL as u32, how as u32, options as u32, null_mut(), 0)
    };
    if s < 0 {
        return Err(s);
    }
    // SAFETY: it is new, and nobody else knows it.
    Ok(Handle(unsafe { OwnedHandle::from_raw_handle(h) }))
}

/// As above, and what leads elsewhere is only opened itself.
fn open_in(folder: &Handle, name: &[u16], access: i32, how: i32, options: i32) -> Result<Handle> {
    open(Some(folder), name, access, how, options | FILE_OPEN_REPARSE_POINT).map_err(code)
}

/// A place in a file, in the words of ReadFile and WriteFile.
fn place(at: u64) -> OVERLAPPED {
    let mut o = OVERLAPPED::default();
    o.Anonymous.Anonymous = OVERLAPPED_0_0 { Offset: at as u32, OffsetHigh: (at >> 32) as u32 };
    o
}

impl Handle {
    /// Where it is now.
    fn path(&self, volume: i32) -> io::Result<Vec<u16>> {
        let mut b = vec![0u16; 512];
        loop {
            // SAFETY: there is room for as many characters as is said.
            let n = unsafe { GetFinalPathNameByHandleW(self.0.as_raw_handle(), b.as_mut_ptr(), b.len() as u32, (FILE_NAME_NORMALIZED | volume) as u32) } as usize;
            match n {
                0 => return Err(io::Error::last_os_error()),
                n if n < b.len() => {
                    b.truncate(n);
                    return Ok(b);
                }
                // Somebody may make it longer in the meantime.
                n => b.resize(n + 64, 0),
            }
        }
    }

    fn info(&self) -> Result<BY_HANDLE_FILE_INFORMATION> {
        let mut i = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the structure that the function fills in.
        check(unsafe { GetFileInformationByHandle(self.0.as_raw_handle(), &mut i) })?;
        Ok(i)
    }

    /// Has it something in it that is not for us? Then it is an error.
    fn kind(&self) -> Result<(Kind, BY_HANDLE_FILE_INFORMATION)> {
        let i = self.info()?;
        let is_any = |bits: i32| i.dwFileAttributes & bits as u32 != 0;
        // What is only in a cloud comes when Windows wants it to, and maybe never.
        if is_any(FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE | FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) {
            return Err(Errno::EACCES);
        }
        match is_any(FILE_ATTRIBUTE_DIRECTORY) {
            true => Ok((Kind::Folder, i)),
            // A file with a second name may be one that nobody wanted to share.
            false if i.nNumberOfLinks > 1 => Err(Errno::EACCES),
            false => Ok((Kind::File, i)),
        }
    }

    fn set<T>(&self, class: FILE_INFO_BY_HANDLE_CLASS, mut value: T) -> BOOL {
        // SAFETY: whoever calls this gives the structure of the class.
        unsafe { SetFileInformationByHandle(self.0.as_raw_handle(), class, (&raw mut value).cast(), size_of::<T>() as u32) }
    }

    /// Gives it a name in a folder. It has to be open for deleting.
    fn rename(&self, folder: &Handle, name: &[u16], how: Rename) -> NTSTATUS {
        /// Of the classes with this structure, these are the ones that take an open folder and a name in it.
        const FILE_RENAME_INFORMATION: FILE_INFORMATION_CLASS = 10;
        const FILE_RENAME_INFORMATION_EX: FILE_INFORMATION_CLASS = 65;
        let len = size_of::<FILE_RENAME_INFO>() + size_of_val(name);
        let mut b = vec![0u64; len.div_ceil(8)];
        let info = b.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        let mut done = IO_STATUS_BLOCK::default();
        let (class, flags) = match how {
            Rename::Posix { replace } => (FILE_RENAME_INFORMATION_EX, FILE_RENAME_FLAG_POSIX_SEMANTICS | if replace { FILE_RENAME_FLAG_REPLACE_IF_EXISTS } else { 0 }),
            // The only thing that it knows is where the flag for the same thing is.
            Rename::Plain { replace } => (FILE_RENAME_INFORMATION, i32::from(replace)),
        };
        // SAFETY: the memory is aligned, and has room for the structure and the name that begins in it.
        unsafe {
            (*info).Anonymous.Flags = flags as u32;
            (*info).RootDirectory = folder.0.as_raw_handle();
            (*info).FileNameLength = size_of_val(name) as u32;
            name.as_ptr().copy_to_nonoverlapping((&raw mut (*info).FileName).cast(), name.len());
            NtSetInformationFile(self.0.as_raw_handle(), &mut done, info.cast(), len as u32, class)
        }
    }

    /// Deletes it. It has to be open for that, and has this name in this folder.
    fn delete(&self, folder: &Handle, name: &[u16]) -> Result<()> {
        // The name goes at once, also while others have the file open.
        let flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
        for more in [FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, 0] {
            if self.set(FileDispositionInfoEx, FILE_DISPOSITION_INFO_EX { Flags: (flags | more) as u32 }) != 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if ![ERROR_INVALID_PARAMETER, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED].map(Some).contains(&e.raw_os_error()) {
                return Err(e.into());
            }
        }
        // FAT and exFAT: the name stays until everybody has closed the file. So the file gets another one first.
        let moved = self.rename(folder, &unused_name(), Rename::Plain { replace: false }) >= 0;
        if self.set(FileDispositionInfo, FILE_DISPOSITION_INFO { DeleteFile: 1 }) != 0 {
            return Ok(());
        }
        // A folder that is not empty, most of the time.
        let e = last();
        if moved {
            status(self.rename(folder, name, Rename::Plain { replace: false }))?;
        }
        Err(e)
    }

    /// Also of a folder.
    fn sync(&self) -> Result<()> {
        // SAFETY: an open handle.
        check(unsafe { FlushFileBuffers(self.0.as_raw_handle()) })
    }
}

/// For a file that is in the way and will be gone in a moment.
fn unused_name() -> Vec<u16> {
    static LAST: AtomicU64 = AtomicU64::new(0);
    format!("{OURS}{}-{}", std::process::id(), LAST.fetch_add(1, Ordering::Relaxed)).encode_utf16().collect()
}

#[derive(Clone, Copy)]
enum Rename {
    /// Who else has the files open does not matter.
    Posix { replace: bool },
    Plain { replace: bool },
}

// --- The shared folder ---------------------------------------------------------------------------------------------

/// What all that the guest has handles for have in common.
struct Share {
    root: Handle,
    /// How paths on this volume are written. One without a letter only has a long number.
    volume: i32,
    /// The path of the shared folder, when it was last asked for.
    base: Mutex<Vec<u16>>,
    /// The number of the volume, if files on it keep theirs whatever happens to their names.
    serial: Option<u32>,
    /// Files can be opened by their number, and one that is gone never leaves it to another.
    by_number: bool,
    slots: Mutex<Vec<Weak<Mutex<Slot>>>>,
}

/// What is open of a file that the guest has. All of it below a folder has to be closed for a moment while that folder
/// gets another name.
struct Slot {
    number: u64,
    /// For looking. None if it is opened by its number whenever it is needed, or if it was not there any more after a
    /// folder above it had got another name.
    look: Option<Handle>,
    /// The contents, while the guest is busy with them.
    contents: Option<(Access, Handle)>,
    /// It has lost its name, or is about to, and nobody can open it again.
    stays_open: bool,
}

impl Slot {
    fn any(&self) -> Option<&Handle> {
        self.look.as_ref().or(self.contents.as_ref().map(|(_, h)| h))
    }
}

impl Share {
    /// The path, if it still is in the shared folder.
    fn inside(&self, h: &Handle) -> Result<Vec<u16>> {
        let path = h.path(self.volume)?;
        let mut base = lock(&self.base);
        if below(&base, &path).is_none() {
            // Maybe the shared folder has another name now.
            *base = self.root.path(self.volume)?;
            below(&base, &path).ok_or(Errno::ESTALE)?;
        }
        Ok(path)
    }

    /// The file with this number, if it still is in the shared folder.
    fn again(&self, number: u64) -> Result<Handle> {
        // It takes the place of the name.
        let name = [0, 16, 32, 48].map(|n| (number >> n) as u16);
        let gone = |e| if matches!(e, ENOENT | EBUSY | Errno::EINVAL) { Errno::ESTALE } else { e };
        let h = open_in(&self.root, &name, LOOK, FILE_OPEN, FILE_OPEN_BY_FILE_ID).map_err(gone)?;
        self.inside(&h)?;
        Ok(h)
    }

    /// Does something with a file that the guest has.
    fn with<T>(&self, s: &Slot, f: impl FnOnce(&Handle) -> Result<T>) -> Result<T> {
        match s.any() {
            Some(h) => f(h),
            None if self.by_number => f(&self.again(s.number)?),
            None => Err(Errno::ESTALE),
        }
    }

    /// Whatever Windows takes for this name, with its path.
    fn find(&self, folder: &Handle, name: &[u16], access: i32) -> Result<(Handle, Vec<u16>)> {
        let h = open_in(folder, name, access, FILE_OPEN, 0)?;
        let path = self.inside(&h)?;
        Ok((h, path))
    }

    /// Only what is called exactly like this, and only what is shared.
    fn exactly(&self, folder: &Handle, name: &[u16], access: i32) -> Result<(Handle, Vec<u16>)> {
        let (h, path) = self.find(folder, name, access)?;
        if !is_same(own_name(&path), name) {
            return Err(ENOENT);
        }
        h.kind()?;
        Ok((h, path))
    }

    fn node(self: &Arc<Self>, h: Handle, contents: Option<(Access, Handle)>) -> Result<Node> {
        static LAST: AtomicU64 = AtomicU64::new(0);
        let (kind, i) = h.kind()?;
        let id = match self.serial {
            Some(serial) => (serial.into(), number(&i)),
            // The number could be that of another file by now. So nobody ever has the same one.
            None => (u64::MAX, LAST.fetch_add(1, Ordering::Relaxed)),
        };
        let slot = Arc::new(Mutex::new(Slot { number: number(&i), look: Some(h), contents, stays_open: false }));
        let mut slots = lock(&self.slots);
        if slots.len() == slots.capacity() {
            slots.retain(|s| s.strong_count() > 0);
            let n = slots.len();
            slots.reserve(n + 64);
        }
        slots.push(Arc::downgrade(&slot));
        Ok(Node { share: self.clone(), slot, id, kind })
    }
}

fn number(i: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    (i.nFileIndexHigh as u64) << 32 | i.nFileIndexLow as u64
}

fn own_name(path: &[u16]) -> &[u16] {
    path.rsplit(|c| *c == SLASH).next().unwrap_or(path)
}

/// The volume and the number of the file. Nobody else gets them while the file is held.
pub type Id = (u64, u64);

pub struct Root(Arc<Share>);

impl Root {
    pub fn open(folder: &Path) -> io::Result<(Root, Node)> {
        // The way in which the kernel writes the path. Links in it are the choice of whoever shares the folder.
        let path: Vec<u16> = std::path::absolute(folder)?.as_os_str().encode_wide().collect();
        let text = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        let (long, network, kernel) = (text(r"\\?\"), text(r"\\"), text(r"\??\"));
        let path = if let Some(rest) = path.strip_prefix(&long[..]) {
            [&kernel[..], rest].concat()
        } else if let Some(rest) = path.strip_prefix(&network[..]) {
            [&kernel[..], &text(r"UNC\"), rest].concat()
        } else {
            [&kernel[..], &path].concat()
        };
        let access = FILE_LIST_DIRECTORY | FILE_TRAVERSE | LOOK;
        let refused = |s| if s == STATUS_NOT_A_DIRECTORY { io::ErrorKind::NotADirectory.into() } else { error(s) };
        let root = open(None, &path, access, FILE_OPEN, FILE_DIRECTORY_FILE).map_err(refused)?;
        // Without a path nobody could say what is in the folder and what is not.
        let (volume, base) = match root.path(VOLUME_NAME_DOS) {
            Ok(base) => (VOLUME_NAME_DOS, base),
            Err(_) => (VOLUME_NAME_GUID, root.path(VOLUME_NAME_GUID)?),
        };
        let (mut serial, mut system) = (0, [0u16; 32]);
        // SAFETY: there is room for as many characters as is said, and nothing else is asked for.
        let ok = unsafe { GetVolumeInformationByHandleW(root.0.as_raw_handle(), null_mut(), 0, &mut serial, null_mut(), null_mut(), system.as_mut_ptr(), system.len() as u32) };
        let len = system.iter().position(|c| *c == 0).unwrap_or(0);
        let is = |name: &str| ok != 0 && text(name)[..] == system[..len];
        let is_steady = is("NTFS") || is("ReFS");
        let me = open(Some(&root), &[], access, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT).map_err(refused)?;
        let mut share = Share { root, volume, base: Mutex::new(base), serial: is_steady.then_some(serial), by_number: false, slots: Mutex::default() };
        // The numbers of ReFS are longer than what we have of them. Another computer may say that it has NTFS, and not
        // open anything by a number.
        share.by_number = is("NTFS") && me.info().is_ok_and(|i| share.again(number(&i)).is_ok());
        let share = Arc::new(share);
        // It can be looked at, so what is left is that it is a link, or in a cloud.
        let node = share.node(me, None).map_err(|_| io::Error::other("링크이거나, 이 컴퓨터에 없고 클라우드에만 있는 폴더입니다"))?;
        Ok((Root(share), node))
    }

    pub fn space(&self) -> Result<Space> {
        const BLOCK: u32 = 4096;
        let mut path = self.0.root.path(self.0.volume)?;
        path.push(0);
        let (mut free, mut all) = (ULARGE_INTEGER::default(), ULARGE_INTEGER::default());
        // SAFETY: a text with a zero at its end, and two places for numbers.
        check(unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut free, &mut all, null_mut()) })?;
        // SAFETY: Windows has filled in both.
        let [all, free] = [all, free].map(|n| unsafe { n.QuadPart } / BLOCK as u64);
        Ok(Space { block: BLOCK, all, free })
    }
}

pub struct Node {
    share: Arc<Share>,
    slot: Arc<Mutex<Slot>>,
    id: Id,
    kind: Kind,
}

impl Node {
    /// Once a file has no name, nobody can open it.
    pub const NEEDS_NAME: bool = true;

    /// The file is about to lose its name.
    pub fn keep_contents(&mut self) -> Result<()> {
        if self.kind == Kind::File {
            // With all the rights that there are to have.
            [Access::Write, Access::Read].into_iter().any(|a| self.contents(a, |_| Ok(())).is_ok());
            let mut s = lock(&self.slot);
            if s.look.is_none() {
                s.look = self.share.with(&s, |me| open_in(me, &[], LOOK, FILE_OPEN, 0)).ok();
            }
            s.stays_open = true;
        }
        Ok(())
    }

    pub fn id(&self) -> Id {
        self.id
    }

    pub fn attr(&self) -> Result<Attr> {
        let i = self.share.with(&lock(&self.slot), Handle::info)?;
        let time = (i.ftLastWriteTime.dwHighDateTime as i64) << 32 | i.ftLastWriteTime.dwLowDateTime as i64;
        Ok(Attr {
            kind: self.kind,
            ino: number(&i),
            size: if self.kind == Kind::File { (i.nFileSizeHigh as u64) << 32 | i.nFileSizeLow as u64 } else { 0 },
            mtime: time.saturating_sub(EPOCH).saturating_mul(100),
            // For a folder it means something else here.
            read_only: self.kind == Kind::File && i.dwFileAttributes & FILE_ATTRIBUTE_READONLY as u32 != 0,
            // Windows does not say what is a program.
            executable: true,
        })
    }

    pub fn rest(&mut self) {
        let mut s = lock(&self.slot);
        if !s.stays_open {
            s.contents = None;
        }
    }

    /// Closes what can be opened again, because nobody else can rename a folder while something in it is open. What the
    /// guest writes to stays open until it says that it is done.
    pub fn let_go(&mut self) {
        let mut s = lock(&self.slot);
        if s.stays_open {
            return;
        }
        if self.share.by_number {
            s.look = None;
        }
        if matches!(s.contents, Some((Access::Read, _))) {
            s.contents = None;
        }
    }

    /// The same folder once more.
    pub fn twin(&self) -> Result<Node> {
        Ok(Node { share: self.share.clone(), slot: self.slot.clone(), id: self.id, kind: self.kind })
    }

    /// Does something in this folder. ESTALE if somebody has moved it out of the shared one.
    fn within<T>(&self, f: impl FnOnce(&Handle) -> Result<T>) -> Result<T> {
        if self.kind != Kind::Folder {
            return Err(Errno::ENOTDIR);
        }
        self.share.with(&lock(&self.slot), |me| {
            self.share.inside(me)?;
            f(me)
        })
    }

    pub fn lookup(&self, name: &[u8]) -> Result<Node> {
        let name = wide(name)?;
        let r = self.within(|me| self.share.exactly(me, &name, LOOK));
        // To look is in nobody's way. So this is one that is being deleted.
        let (h, _) = r.map_err(|e| if e == EBUSY { ENOENT } else { e })?;
        self.share.node(h, None)
    }

    pub fn create(&self, name: &[u8], kind: Kind) -> Result<Node> {
        let name = wide(name)?;
        let (h, contents) = self.within(|me| match kind {
            Kind::Folder => Ok((open_in(me, &name, FILE_LIST_DIRECTORY | FILE_TRAVERSE | LOOK, FILE_CREATE, FILE_DIRECTORY_FILE)?, None)),
            Kind::File => {
                let h = open_in(me, &name, FILE_GENERIC_READ | FILE_GENERIC_WRITE, FILE_CREATE, FILE_NON_DIRECTORY_FILE)?;
                let look = open_in(&h, &[], LOOK, FILE_OPEN, 0)?;
                Ok((look, Some((Access::Write, h))))
            }
        })?;
        self.share.inside(&h)?;
        self.share.node(h, contents)
    }

    pub fn remove(&self, name: &[u8], kind: Kind) -> Result<()> {
        let name = wide(name)?;
        self.within(|me| {
            let (h, _) = self.share.exactly(me, &name, LOOK | DELETE)?;
            match (h.kind()?.0, kind) {
                (Kind::Folder, Kind::File) => Err(Errno::EISDIR),
                (Kind::File, Kind::Folder) => Err(Errno::ENOTDIR),
                _ => h.delete(me, &name),
            }
        })
    }

    pub fn rename(&self, name: &[u8], folder: &Node, new: &[u8], replace: bool) -> Result<()> {
        let (name, new) = (wide(name)?, wide(new)?);
        let (h, path) = self.within(|me| self.share.exactly(me, &name, LOOK | DELETE))?;
        let kind = h.kind()?.0;
        // Another handle of the folder: what is open below `h` may have to be closed.
        let to = folder.within(|to| open_in(to, &[], FILE_LIST_DIRECTORY | FILE_TRAVERSE | LOOK, FILE_OPEN, FILE_DIRECTORY_FILE))?;
        if kind == Kind::Folder && below(&path, &self.share.inside(&to)?).is_some() {
            return Err(Errno::EINVAL);
        }
        let old = match self.share.find(&to, &new, LOOK | DELETE) {
            Err(ENOENT) => None,
            Err(e) => return Err(e),
            Ok((_, at)) if is_same(&at, &path) => {
                if is_same(&name, &new) {
                    return Ok(());
                }
                // Only small letters become capital ones, or the other way round.
                None
            }
            Ok((old, at)) => {
                // Whoever says "readme" does not mean "README", and must not lose it.
                if !replace || !is_same(own_name(&at), &new) {
                    return Err(Errno::EEXIST);
                }
                match (kind, old.kind()?.0) {
                    (Kind::Folder, Kind::File) => return Err(Errno::ENOTDIR),
                    (Kind::File, Kind::Folder) => return Err(Errno::EISDIR),
                    // Windows never replaces a folder. This fails unless it is empty.
                    (Kind::Folder, Kind::Folder) => {
                        old.delete(&to, &new)?;
                        None
                    }
                    (Kind::File, Kind::File) => Some(old),
                }
            }
        };
        let go = |old: Option<&Handle>| {
            let replace = old.is_some();
            let s = match h.rename(&to, &new, Rename::Posix { replace }) {
                s if is_unknown(s) => h.rename(&to, &new, Rename::Plain { replace }),
                s => s,
            };
            match old {
                Some(old) if s == STATUS_ACCESS_DENIED => replace_in_steps(&h, &to, &new, old),
                _ => s,
            }
        };
        match go(old.as_ref()) {
            STATUS_ACCESS_DENIED if kind == Kind::Folder => status(self.share.with_nothing_open_below(&h, &path, || go(None))),
            s => status(s),
        }
    }

    pub fn list(&self) -> Result<Vec<Item>> {
        // How far a listing has come belongs to the handle, so it gets one of its own.
        let folder = self.within(|me| open_in(me, &[], FILE_LIST_DIRECTORY, FILE_OPEN, FILE_DIRECTORY_FILE))?;
        let mut b = vec![0u64; 8 << 10];
        let mut all = Vec::new();
        loop {
            // SAFETY: the memory is aligned, and as long as is said.
            let r = check(unsafe { GetFileInformationByHandleEx(folder.0.as_raw_handle(), FileIdBothDirectoryInfo, b.as_mut_ptr().cast(), size_of_val(&b[..]) as u32) });
            if r.is_err() {
                return if io::Error::last_os_error().raw_os_error() == Some(ERROR_NO_MORE_FILES) { Ok(all) } else { r.map(|()| all) };
            }
            let mut p = b.as_ptr().cast::<u8>();
            loop {
                let e = p.cast::<FILE_ID_BOTH_DIR_INFO>();
                // SAFETY: Windows has filled the memory with entries, each at an aligned place, with its name behind it, and
                // with the way to the next one.
                let (next, attributes, ino, name) = unsafe {
                    let name = std::slice::from_raw_parts((&raw const (*e).FileName).cast::<u16>(), (*e).FileNameLength as usize / 2);
                    ((*e).NextEntryOffset, (*e).FileAttributes, (*e).FileId.QuadPart as u64, name)
                };
                let name = String::from_utf16_lossy(name).into_bytes();
                if name != b"." && name != b".." {
                    // A link that leads to a folder is something that cannot be opened, like a link to a file.
                    let is_folder = attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) as u32 == FILE_ATTRIBUTE_DIRECTORY as u32;
                    all.push(Item { name, ino, kind: if is_folder { Kind::Folder } else { Kind::File } });
                }
                if next == 0 {
                    break;
                }
                // SAFETY: the next one is in the same memory.
                p = unsafe { p.add(next as usize) };
            }
        }
    }

    /// Does something with the contents.
    fn contents<T>(&self, need: Access, f: impl FnOnce(HANDLE) -> Result<T>) -> Result<T> {
        if self.kind != Kind::File {
            return Err(Errno::EISDIR);
        }
        let mut s = lock(&self.slot);
        if s.contents.as_ref().is_none_or(|(a, _)| *a < need) {
            let h = self.share.with(&s, |me| {
                let again = |access| open_in(me, &[], access, FILE_OPEN, FILE_NON_DIRECTORY_FILE);
                // Not every file that may be written may be read.
                match (need, again(if need == Access::Write { FILE_GENERIC_READ | FILE_GENERIC_WRITE } else { FILE_GENERIC_READ })) {
                    (Access::Write, Err(Errno::EACCES)) => again(FILE_GENERIC_WRITE | LOOK),
                    (_, h) => h,
                }
            })?;
            // It may have got a second name since, or have gone to a cloud.
            h.kind()?;
            s.contents = Some((need, h));
        }
        s.contents.as_ref().map_or(Err(Errno::EIO), |(_, h)| f(h.0.as_raw_handle()))
    }

    pub fn read(&mut self, at: u64, to: &mut [u8]) -> Result<usize> {
        self.contents(Access::Read, |h| {
            let mut done = 0;
            while done < to.len() {
                let (rest, mut n, mut o) = (&mut to[done..], 0, place(at + done as u64));
                // SAFETY: there is room for as many bytes as is said, and nothing goes on after the call.
                let r = check(unsafe { ReadFile(h, rest.as_mut_ptr().cast(), rest.len() as u32, &mut n, &mut o) });
                match r {
                    Ok(()) if n > 0 => done += n as usize,
                    Err(_) if done == 0 && io::Error::last_os_error().raw_os_error() != Some(ERROR_HANDLE_EOF) => return r.map(|()| 0),
                    _ => break,
                }
            }
            Ok(done)
        })
    }

    pub fn write(&mut self, at: u64, data: &[u8]) -> Result<usize> {
        self.contents(Access::Write, |h| {
            let (mut n, mut o) = (0, place(at));
            // SAFETY: there are as many bytes as is said, and nothing goes on after the call.
            check(unsafe { WriteFile(h, data.as_ptr().cast_mut().cast(), data.len() as u32, &mut n, &mut o) })?;
            Ok(n as usize)
        })
    }

    pub fn truncate(&mut self, len: u64) -> Result<()> {
        self.contents(Access::Write, |h| {
            let mut end = FILE_END_OF_FILE_INFO::default();
            end.EndOfFile.QuadPart = len as i64;
            // SAFETY: the structure of this class.
            check(unsafe { SetFileInformationByHandle(h, FileEndOfFileInfo, (&raw mut end).cast(), size_of_val(&end) as u32) })
        })
    }

    /// Opens it for something other than its contents.
    fn aside(&self, access: i32) -> Result<Handle> {
        self.share.with(&lock(&self.slot), |me| open_in(me, &[], access, FILE_OPEN, 0))
    }

    pub fn sync(&mut self) -> Result<()> {
        if let Some((Access::Write, h)) = &lock(&self.slot).contents {
            return h.sync();
        }
        // To flush needs the right to write, which for a folder is the one to add files.
        match self.aside(if self.kind == Kind::Folder { FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY } else { FILE_GENERIC_WRITE }) {
            // Whoever may not write has nothing to flush.
            Err(Errno::EACCES) => Ok(()),
            h => h?.sync(),
        }
    }

    pub fn set_time(&mut self, mtime: i64) -> Result<()> {
        let t = mtime.div_euclid(100).checked_add(EPOCH).filter(|t| *t > 0).ok_or(Errno::EINVAL)?;
        let mut t = FILETIME { dwLowDateTime: t as u32, dwHighDateTime: (t >> 32) as u32 };
        let set = |h: HANDLE, t: &mut FILETIME| {
            // SAFETY: an open handle and a time.
            check(unsafe { SetFileTime(h, null_mut(), null_mut(), t) })
        };
        // One without a name cannot be opened again.
        if let Some((Access::Write, h)) = &lock(&self.slot).contents {
            return set(h.0.as_raw_handle(), &mut t);
        }
        set(self.aside(FILE_WRITE_ATTRIBUTES)?.0.as_raw_handle(), &mut t)
    }

    /// Everything can be run here.
    pub fn set_executable(&mut self, _: bool) -> Result<()> {
        Ok(())
    }
}

/// For file systems that replace no file that somebody has open. The old one is there, under one name or another, until
/// the new one has its place.
fn replace_in_steps(h: &Handle, folder: &Handle, name: &[u16], old: &Handle) -> NTSTATUS {
    let (keep, other) = (Rename::Plain { replace: false }, unused_name());
    if old.rename(folder, &other, keep) < 0 {
        return STATUS_ACCESS_DENIED;
    }
    let s = h.rename(folder, name, keep);
    if s < 0 {
        old.rename(folder, name, keep);
    } else {
        // If that fails, something is left that everybody can see and delete.
        let _ = old.delete(folder, &other);
    }
    s
}

impl Share {
    /// Closes everything below a folder, does something, and opens it again, wherever the folder is then.
    fn with_nothing_open_below(&self, folder: &Handle, path: &[u16], f: impl FnOnce() -> NTSTATUS) -> NTSTATUS {
        let slots: Vec<_> = lock(&self.slots).iter().filter_map(Weak::upgrade).collect();
        let mut closed = Vec::new();
        for slot in &slots {
            let mut s = lock(slot);
            let Some(at) = s.any().and_then(|h| h.path(self.volume).ok()) else { continue };
            if let Some(rest) = below(path, &at).filter(|r| !r.is_empty()) {
                (s.look, s.contents) = (None, None);
                if !self.by_number {
                    closed.push((slot, rest.to_vec()));
                }
            }
        }
        let r = f();
        for (slot, rest) in closed {
            lock(slot).look = self.follow(folder, &rest).ok();
        }
        r
    }

    /// Opens something below a folder, with all that is checked when the guest does it part by part.
    fn follow(&self, folder: &Handle, rest: &[u16]) -> Result<Handle> {
        let mut at: Option<Handle> = None;
        for part in rest.split(|c| *c == SLASH) {
            at = Some(self.exactly(at.as_ref().unwrap_or(folder), part, LOOK)?.0);
        }
        at.ok_or(Errno::ESTALE)
    }
}
