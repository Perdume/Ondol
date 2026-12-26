//! Who a program runs as.

use super::{Local, check, own};
use ondol_win32::*;
use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::null_mut;

/// The level of ordinary programs. Those that a browser does not trust are below it.
pub const MEDIUM: u32 = 0x2000;
pub const LOW: u32 = 0x1000;

#[derive(PartialEq, Eq, Clone)]
pub struct Identity {
    /// Such as S-1-5-21-…
    pub user: String,
    /// The last part of the integrity level: 4096 low, 8192 medium, 12288 high.
    pub level: u32,
}

/// # Safety
/// `sid` points to a valid SID.
pub unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: a valid SID; the result is given back below.
    check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
    let _free = Local(text.cast());
    // SAFETY: the function has returned a string with a zero at its end.
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    // SAFETY: `len` characters have just been read.
    Ok(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) }))
}

/// # Safety
/// `sid` points to a valid SID.
pub unsafe fn last_part(sid: PSID) -> u32 {
    // SAFETY: a valid SID, and the index is the last one.
    unsafe {
        match *GetSidSubAuthorityCount(sid) {
            0 => 0,
            n => *GetSidSubAuthority(sid, n as u32 - 1),
        }
    }
}

impl Identity {
    pub fn of_token(token: &OwnedHandle) -> io::Result<Identity> {
        let info = |class| {
            // Aligned for the pointers in it, which lead to other places in it: it must never move. The longest SID has 68
            // bytes.
            let mut b = vec![0u64; 32];
            let mut len = 0;
            // SAFETY: `b` has the size that is given.
            check(unsafe { GetTokenInformation(token.as_raw_handle(), class, b.as_mut_ptr().cast(), size_of_val(&b[..]) as u32, &mut len) })?;
            io::Result::Ok(b)
        };
        let (user, level) = (info(TokenUser)?, info(TokenIntegrityLevel)?);
        // SAFETY: Windows has filled in these structures, whose SIDs are in the same memory.
        unsafe {
            Ok(Identity {
                user: sid_text((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)?,
                level: last_part((*level.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid),
            })
        }
    }

    pub fn of_process(process: &OwnedHandle) -> io::Result<Identity> {
        // SAFETY: an open process.
        Self::of_token(&unsafe { token(process.as_raw_handle(), TOKEN_QUERY as u32) }?)
    }

    pub fn mine() -> io::Result<Identity> {
        Self::of_token(&my_token(TOKEN_QUERY as u32)?)
    }

    /// Is it the same user, and trusted at least this much?
    pub fn is_ours(&self, me: &Identity, level: u32) -> bool {
        self.user == me.user && self.level >= level.max(MEDIUM)
    }
}

/// # Safety
/// `process` is open.
unsafe fn token(process: HANDLE, rights: u32) -> io::Result<OwnedHandle> {
    let mut t = null_mut();
    // SAFETY: `t` receives a handle that is ours.
    unsafe {
        check(OpenProcessToken(process, rights, &mut t))?;
        own(t)
    }
}

pub fn my_token(rights: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the handle that stands for this process is always open.
    unsafe { token(GetCurrentProcess(), rights) }
}

/// Lowers a token to the level of programs that nobody trusts. There is no way back.
pub fn lower(token: &OwnedHandle) -> io::Result<()> {
    let text: Vec<u16> = format!("S-1-16-{LOW}\0").encode_utf16().collect();
    let mut sid = null_mut();
    // SAFETY: a string with a zero at its end; the SID is given back below.
    check(unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) })?;
    let _free = Local(sid);
    let mut label = TOKEN_MANDATORY_LABEL::default();
    label.Label.Attributes = SE_GROUP_INTEGRITY as u32;
    label.Label.Sid = sid;
    // SAFETY: the structure that this class asks for, and its SID behind it in the count.
    check(unsafe {
        let len = size_of_val(&label) as u32 + GetLengthSid(sid);
        SetTokenInformation(token.as_raw_handle(), TokenIntegrityLevel, (&raw mut label).cast(), len)
    })
}
