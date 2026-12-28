//! Windows.

mod console;
mod files;
mod identity;
mod pipes;
mod processes;
mod registration;

pub use console::{Output, Terminal, close_output, close_own_console, listen_for_events};
pub use files::{Unfinished, canonical, is_program, lock, make_sparse, open_to_read, written};
pub use pipes::{Channel, Listener, Stream, address, connect, inherited};
pub use processes::{Child, can_virtualize, computer, give_up_rights, is_raised, start, start_background};
pub use registration::{UserPath, desktop, expand, folder_for_programs};

use ondol_win32::*;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

/// Has to be called once, at the beginning of the program.
pub fn begin() {
    // Many a library of Windows loads others by their mere names. Without this the folder of the program would come
    // first, and people unpack this one next to files that they do not trust.
    // SAFETY: no memory involved.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 as u32) };
    console::complete();
    show_placeholders();
}

fn show_placeholders() {
    type SetMode = unsafe extern "system" fn(i8) -> i8;
    /// PHCM_EXPOSE_PLACEHOLDERS
    const SHOWN: i8 = 2;
    let name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    // Windows may hide from a program that a file is only in the cloud, and then waits for it as long as it takes.
    // SAFETY: this library is always there. The function has the type that Microsoft's documentation gives it, and sets
    // one value of this process. It is missing in old versions, which have no such files.
    unsafe {
        if let Some(f) = GetProcAddress(GetModuleHandleW(name.as_ptr()), c"RtlSetProcessPlaceholderCompatibilityMode".as_ptr().cast()) {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, SetMode>(f)(SHOWN);
        }
    }
}

/// So many files this program may have open. Windows itself has no limit that matters.
pub fn most_files() -> usize {
    1 << 16
}

/// Total physical memory of this computer in MiB, if Windows tells us.
pub fn total_memory_mib() -> Option<u64> {
    #[repr(C)]
    struct MemoryStatusEx {
        len: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> BOOL;
    }
    let mut s = MemoryStatusEx {
        len: size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    // SAFETY: `s.len` matches `size_of::<MemoryStatusEx>()`, and `s` is valid for writes.
    (unsafe { GlobalMemoryStatusEx(&raw mut s) } != 0 && s.total_phys > 0).then_some(s.total_phys >> 20)
}

fn check(ok: BOOL) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

/// Takes over a handle that a function has just returned.
///
/// # Safety
/// `h` is open and nothing else closes it, or it is null or INVALID_HANDLE_VALUE, and the last error says why.
unsafe fn own(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: by this function's contract.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// Text with a zero at its end. One in the middle would cut it off.
fn wide(s: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut v: Vec<u16> = s.as_ref().encode_wide().collect();
    if v.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a zero in a text"));
    }
    v.push(0);
    Ok(v)
}

/// Memory that has to be given back with LocalFree.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: from a function that says so, or null.
        unsafe { LocalFree(self.0) };
    }
}
