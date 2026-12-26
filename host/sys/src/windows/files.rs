//! Files.

use super::{check, is, wide};
use ondol_win32::*;
use std::fs::{File, OpenOptions};
use std::io;
use std::ops::Range;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};

/// False if another process has it. The lock goes when the file is closed.
pub fn lock(f: &File) -> io::Result<bool> {
    // Others could not read what is locked. So it is one byte where no file ever has any.
    let mut o = OVERLAPPED::default();
    o.Anonymous.Anonymous.OffsetHigh = 1 << 30;
    // SAFETY: an open file, and the call is over when it comes back.
    let r = check(unsafe { LockFileEx(f.as_raw_handle(), (LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY) as u32, 0, 1, 0, &mut o) });
    match r {
        Err(e) if is(&e, ERROR_LOCK_VIOLATION as u32) || is(&e, ERROR_IO_PENDING as u32) => Ok(false),
        r => r.map(|()| true),
    }
}

/// Only what has been written takes place on the disk. False where that cannot be: FAT and exFAT have nothing like it.
pub fn make_sparse(f: &File) -> io::Result<bool> {
    let mut n = 0;
    // SAFETY: an open file; nothing is given and nothing comes back.
    let r = check(unsafe { DeviceIoControl(f.as_raw_handle(), FSCTL_SET_SPARSE as u32, null_mut(), 0, null_mut(), 0, &mut n, null_mut()) });
    if r.as_ref().is_err_and(|e| is(e, ERROR_INVALID_FUNCTION as u32) || is(e, ERROR_NOT_SUPPORTED as u32)) { Ok(false) } else { r.map(|()| true) }
}

/// Where something has been written to a file, in this order. Everywhere else it is full of zeros.
pub fn written(f: &File) -> io::Result<Vec<Range<u64>>> {
    let len = f.metadata()?.len();
    let mut all = Vec::new();
    let mut at = 0;
    while at < len {
        let mut ask = FILE_ALLOCATED_RANGE_BUFFER::default();
        ask.FileOffset.QuadPart = at as i64;
        ask.Length.QuadPart = (len - at) as i64;
        let mut found = [FILE_ALLOCATED_RANGE_BUFFER::default(); 256];
        let mut bytes = 0;
        // SAFETY: an open file, and two places of the sizes that are said.
        let r = check(unsafe {
            DeviceIoControl(
                f.as_raw_handle(),
                FSCTL_QUERY_ALLOCATED_RANGES as u32,
                (&raw mut ask).cast(),
                size_of_val(&ask) as u32,
                found.as_mut_ptr().cast(),
                size_of_val(&found) as u32,
                &mut bytes,
                null_mut(),
            )
        });
        let there_is_more = match r {
            Ok(()) => false,
            Err(e) if is(&e, ERROR_MORE_DATA as u32) => true,
            // There are no holes on this disk.
            Err(e) if is(&e, ERROR_INVALID_FUNCTION as u32) || is(&e, ERROR_NOT_SUPPORTED as u32) => return Ok(vec![0..len]),
            Err(e) => return Err(e),
        };
        let before = at;
        for r in &found[..bytes as usize / size_of::<FILE_ALLOCATED_RANGE_BUFFER>()] {
            // SAFETY: Windows has filled in both.
            let (start, n) = unsafe { (r.FileOffset.QuadPart as u64, r.Length.QuadPart as u64) };
            at = start + n;
            all.push(start..at.min(len));
        }
        if !there_is_more || at <= before {
            break;
        }
    }
    Ok(all)
}

/// The path without links in it, as people write it.
pub fn canonical(path: &Path) -> io::Result<PathBuf> {
    // Some drives that are no real ones cannot say where they are.
    let long = path.canonicalize().or_else(|_| std::path::absolute(path))?;
    // Windows gives the kind that many programs do not understand, and that nobody writes.
    let short = long.to_str().and_then(|p| match p.strip_prefix(r"\\?\UNC\") {
        Some(rest) => Some(format!(r"\\{rest}")),
        None => p.strip_prefix(r"\\?\").filter(|p| p.as_bytes().get(1) == Some(&b':')).map(String::from),
    });
    Ok(short.map_or(long, PathBuf::from))
}

fn not_a_file() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "보통 파일이 아닙니다")
}

/// An ordinary file that is only read. Anything else is an error, and nobody waits for it.
pub fn open_to_read(path: &Path) -> io::Result<File> {
    // Whoever is behind a name like \\.\pipe\x may learn who we are, and may not act in our name.
    let f = OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE) as u32)
        .custom_flags((FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_BACKUP_SEMANTICS) as u32)
        .security_qos_flags(SECURITY_IDENTIFICATION as u32)
        .open(path)?;
    // SAFETY: an open file.
    if unsafe { GetFileType(f.as_raw_handle()) } != FILE_TYPE_DISK as u32 {
        return Err(not_a_file());
    }
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the structure that is asked for.
    check(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) })?;
    let is_any = |bits: i32| i.dwFileAttributes & bits as u32 != 0;
    if is_any(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE) {
        return Err(not_a_file());
    }
    if is_any(FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) {
        // To fetch it could take forever, and is not for us to decide.
        return Err(io::Error::other("이 컴퓨터에 없고 클라우드에만 있습니다. 탐색기에서 `항상 이 디바이스에 유지`를 고르고 내려받은 뒤 다시 해 주세요"));
    }
    Ok(f)
}

/// A file that is being written. If it is never finished, whatever the reason, nothing is left of it.
pub struct Unfinished {
    /// None once it is finished.
    file: Option<File>,
    target: PathBuf,
    meanwhile: PathBuf,
}

impl Unfinished {
    pub fn new(target: &Path) -> io::Result<Unfinished> {
        let meanwhile = beside(target);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE as u32 | DELETE as u32)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_DELETE) as u32)
            .open(&meanwhile)?;
        // From now on Windows removes it when it is closed, also if this process is killed.
        mark(&file, true)?;
        Ok(Unfinished { file: Some(file), target: target.into(), meanwhile })
    }

    pub fn file(&mut self) -> &mut File {
        self.file.as_mut().expect("it is not finished")
    }

    /// Now it has its name, and what had it before is gone.
    pub fn finish(mut self) -> io::Result<PathBuf> {
        let target = std::mem::take(&mut self.target);
        self.name(target, true)
    }

    /// Now it has the first of these names that nobody else has.
    pub fn finish_as_new(mut self, names: impl Iterator<Item = PathBuf>) -> io::Result<PathBuf> {
        for name in names {
            match self.name(name, false) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                r => return r,
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    fn name(&mut self, name: PathBuf, replace: bool) -> io::Result<PathBuf> {
        mark(self.file(), false)?;
        if let Err(e) = rename(self.file(), &name, replace) {
            // Nobody is told of a file that is not there.
            let _ = mark(self.file(), true);
            return Err(e);
        }
        self.file = None;
        Ok(name)
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            drop(file);
            // It is gone already, unless the file system knows no such thing.
            let _ = std::fs::remove_file(&self.meanwhile);
        }
    }
}

/// Is the file to go when it is closed?
fn mark(f: &File, goes: bool) -> io::Result<()> {
    let mut d = FILE_DISPOSITION_INFO { DeleteFile: goes.into() };
    // SAFETY: the structure that this class asks for.
    check(unsafe { SetFileInformationByHandle(f.as_raw_handle(), FileDispositionInfo, (&raw mut d).cast(), size_of_val(&d) as u32) })
}

/// Gives an open file another name, which nobody can take away in between.
fn rename(f: &File, to: &Path, replace: bool) -> io::Result<()> {
    let name = wide(std::path::absolute(to)?)?;
    let bytes = size_of_val(&name[..name.len() - 1]);
    let len = size_of::<FILE_RENAME_INFO>() + bytes;
    let mut b = vec![0u64; len.div_ceil(8)];
    let info = b.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    let set = |class, flags: u32| {
        // SAFETY: the memory is aligned, and has room for the structure and for the name that begins in it. The flag for
        // replacing is where the older class has its only field, and means the same.
        check(unsafe {
            (*info).Anonymous.Flags = flags;
            (*info).FileNameLength = bytes as u32;
            name.as_ptr().copy_to_nonoverlapping((&raw mut (*info).FileName).cast(), name.len());
            SetFileInformationByHandle(f.as_raw_handle(), class, info.cast(), len as u32)
        })
    };
    // With the rules of POSIX the other file may also be open.
    let flags = if replace { FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS } else { 0 };
    match set(FileRenameInfoEx, flags as u32) {
        Err(e) if [ERROR_INVALID_PARAMETER, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED].iter().any(|c| is(&e, *c as u32)) => set(FileRenameInfo, replace.into()),
        r => r,
    }
}

/// A name in the same folder that nobody else has.
fn beside(target: &Path) -> PathBuf {
    static LAST: AtomicU32 = AtomicU32::new(0);
    target.with_file_name(format!(".ondol-{}-{}", std::process::id(), LAST.fetch_add(1, Ordering::Relaxed)))
}

pub fn is_program(path: &Path) -> bool {
    path.is_file()
}
