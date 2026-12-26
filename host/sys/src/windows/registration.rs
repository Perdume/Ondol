//! Where Windows looks for programs of this user. Nothing here needs an administrator.

use super::wide;
use ondol_win32::*;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::null_mut;

fn checked(code: LSTATUS) -> io::Result<()> {
    if code == ERROR_SUCCESS as LSTATUS { Ok(()) } else { Err(io::Error::from_raw_os_error(code)) }
}

fn strange(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// `HKEY_CURRENT_USER\Environment`.
struct Environment(HKEY);

impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: an open key.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Environment {
    fn open() -> io::Result<Environment> {
        let name = wide("Environment")?;
        let mut key = null_mut();
        // SAFETY: a text with a zero at its end; `key` receives a handle that is ours.
        checked(unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                name.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE as u32,
                (KEY_QUERY_VALUE | KEY_SET_VALUE) as u32,
                null_mut(),
                &mut key,
                null_mut(),
            )
        })?;
        Ok(Environment(key))
    }
}

/// The folders in which programs are looked for, as this user has set them, exactly as they are stored.
#[derive(Clone, PartialEq, Eq)]
pub struct UserPath {
    pub text: OsString,
    /// Whether %variables% in it stand for something. That must never change: they would mean something else.
    pub expands: bool,
}

const PATH: &str = "Path";

impl UserPath {
    /// None if the user has set none.
    pub fn read() -> io::Result<Option<UserPath>> {
        let (key, name) = (Environment::open()?, wide(PATH)?);
        let mut b = vec![0u16; 4096];
        loop {
            let (mut kind, mut size) = (0, size_of_val(&b[..]) as u32);
            // SAFETY: `b` has `size` bytes.
            let r = unsafe { RegQueryValueExW(key.0, name.as_ptr(), null_mut(), &mut kind, b.as_mut_ptr().cast(), &mut size) };
            match r {
                r if r == ERROR_FILE_NOT_FOUND as LSTATUS => return Ok(None),
                // Programs that cut it off here have cost many their PATH.
                r if r == ERROR_MORE_DATA as LSTATUS => {
                    b = vec![0; size as usize / 2 + 256];
                    continue;
                }
                r => checked(r)?,
            }
            let expands = kind == REG_EXPAND_SZ as u32;
            if !expands && kind != REG_SZ as u32 || !size.is_multiple_of(2) {
                return Err(strange("the user's Path is no text"));
            }
            b.truncate(size as usize / 2);
            // There may be no zero at the end, or one, or several.
            while b.pop_if(|c| *c == 0).is_some() {}
            if b.contains(&0) {
                return Err(strange("the user's Path has a zero in it"));
            }
            return Ok(Some(UserPath { text: OsString::from_wide(&b), expands }));
        }
    }

    pub fn write(&self) -> io::Result<()> {
        let (key, name, text) = (Environment::open()?, wide(PATH)?, wide(&self.text)?);
        let kind = if self.expands { REG_EXPAND_SZ } else { REG_SZ };
        // SAFETY: there are as many bytes as is said.
        checked(unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, kind as u32, text.as_ptr().cast_mut().cast(), size_of_val(&text[..]) as u32) })
    }

    pub fn remove() -> io::Result<()> {
        let (key, name) = (Environment::open()?, wide(PATH)?);
        // SAFETY: a text with a zero at its end.
        checked(unsafe { RegDeleteValueW(key.0, name.as_ptr()) })
    }

    /// Tells the others, so that programs that they start see the change.
    pub fn announce() {
        let what: Vec<u16> = "Environment\0".encode_utf16().collect();
        // SAFETY: the text lives until the call is over. It waits for no window longer than this.
        unsafe { SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE as u32, 0, what.as_ptr() as isize, SMTO_ABORTIFHUNG as u32, 1000, null_mut()) };
    }
}

/// With what the %variables% stand for.
pub fn expand(text: &OsStr) -> io::Result<OsString> {
    let from = wide(text)?;
    let mut b = vec![0u16; 1024];
    loop {
        // SAFETY: a text with a zero at its end, and room for as many characters as is said.
        let n = unsafe { ExpandEnvironmentStringsW(from.as_ptr(), b.as_mut_ptr(), b.len() as u32) } as usize;
        match n {
            0 => return Err(io::Error::last_os_error()),
            n if n > b.len() => b.resize(n, 0),
            // It counts the zero.
            n => return Ok(OsString::from_wide(&b[..n - 1])),
        }
    }
}

/// Where programs keep what they need for this user on this computer.
pub fn folder_for_programs() -> io::Result<PathBuf> {
    folder(CSIDL_LOCAL_APPDATA)
}

pub fn desktop() -> io::Result<PathBuf> {
    folder(CSIDL_DESKTOPDIRECTORY)
}

fn folder(which: i32) -> io::Result<PathBuf> {
    let mut b = [0u16; 300];
    // SAFETY: it wants room for 260 characters.
    let r = unsafe { SHGetFolderPathW(null_mut(), which, null_mut(), 0, b.as_mut_ptr()) };
    if r < 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    let len = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    Ok(OsString::from_wide(&b[..len]).into())
}
