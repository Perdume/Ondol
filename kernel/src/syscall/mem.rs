//! Memory system calls: argument checks in the order Linux makes them. The work is in `mm::space`.

use crate::errno::{Errno, Res};
use crate::mm::space::{Backing, MapFlags, PAGE, Prot, Space};
use crate::vfs::{MapKind, NOEXEC};
use crate::{proc, sched};
use alloc::sync::Arc;

const O_ACCMODE: u32 = 3;
const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;

fn space() -> Arc<Space> {
    sched::current().space()
}

/// The same, for calls that may add mappings to it.
fn changing() -> Arc<Space> {
    let s = space();
    s.make_way();
    s
}

fn round_up(len: u64) -> Option<u64> {
    len.checked_next_multiple_of(PAGE)
}

/// 9: mmap(addr, len, prot, flags, fd, off)
pub fn mmap([addr, len, prot, flags, fd, off]: [u64; 6]) -> Res<u64> {
    const SHARED: u64 = 1;
    const PRIVATE: u64 = 2;
    const SHARED_VALIDATE: u64 = 3;
    const FIXED: u64 = 0x10;
    const ANONYMOUS: u64 = 0x20;
    const BIT32: u64 = 0x40;
    const GROWSDOWN: u64 = 0x100;
    const LOCKED: u64 = 0x2000;
    const NORESERVE: u64 = 0x4000;
    const POPULATE: u64 = 0x8000;
    const NONBLOCK: u64 = 0x1_0000;
    const HUGETLB: u64 = 0x4_0000;
    const FIXED_NOREPLACE: u64 = 0x10_0000;
    // What MAP_SHARED_VALIDATE accepts: the flags older than itself, and the huge page size bits.
    const LEGACY: u64 = 0x7c07_f970 | SHARED_VALIDATE;

    if !off.is_multiple_of(PAGE) {
        return Err(Errno::EINVAL);
    }
    let file = if flags & ANONYMOUS == 0 { Some(proc::current().files.with(|f| f.clone()).get(fd as i32)?) } else { None };
    if file.as_ref().is_some_and(|f| f.status().is_path()) {
        return Err(Errno::EBADF);
    }
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    if flags & HUGETLB != 0 {
        return Err(Errno::ENOMEM);
    }
    let kind = flags & 0xf;
    let mut how = [
        (FIXED, MapFlags::FIXED),
        (FIXED_NOREPLACE, MapFlags::NOREPLACE),
        (BIT32, MapFlags::LOW32),
        (GROWSDOWN, MapFlags::GROWSDOWN),
        (NORESERVE, MapFlags::NORESERVE),
        (LOCKED, MapFlags::POPULATE),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .fold(MapFlags::NONE, |a, (_, f)| a | *f);
    if flags & (POPULATE | NONBLOCK) == POPULATE {
        how = how | MapFlags::POPULATE;
    }
    let prot = Prot::from_bits(prot);
    let Some(file) = file else {
        match kind {
            PRIVATE => {}
            SHARED => how = how | MapFlags::SHARED,
            _ => return Err(Errno::EINVAL),
        }
        return changing().map(addr, len, prot, how, Backing::Anon);
    };
    let end = round_up(len).ok_or(Errno::ENOMEM)?.checked_add(off);
    if end.is_none_or(|e| e > i64::MAX as u64) {
        // Only regular files have a size limit to overflow.
        let regular = file.inode().is_some_and(|i| i.map_kind() == MapKind::File);
        return Err(if regular { Errno::EOVERFLOW } else { Errno::ENODEV });
    }
    let mode = file.status().flags() & O_ACCMODE;
    match kind {
        PRIVATE => {}
        SHARED_VALIDATE if flags & !LEGACY != 0 => return Err(Errno::EOPNOTSUPP),
        SHARED | SHARED_VALIDATE => {
            how = how | MapFlags::SHARED;
            if mode == O_RDONLY {
                if prot.w() {
                    return Err(Errno::EACCES);
                }
                how = how | MapFlags::RDONLY_FD;
            }
            if file.inode().is_some_and(|i| i.is_on_host()) {
                // The host would not hear of what a program stores there.
                if prot.w() {
                    return Err(Errno::ENODEV);
                }
                how = how | MapFlags::RDONLY_FD;
            }
        }
        _ => return Err(Errno::EINVAL),
    }
    if mode == O_WRONLY {
        return Err(Errno::EACCES);
    }
    let file = file.place().ok_or(Errno::ENODEV)?;
    if prot.x() && file.mount.has(NOEXEC) {
        return Err(Errno::EPERM);
    }
    let back = match file.map_kind() {
        MapKind::File => Backing::File { file: file.for_mapping(), off, valid: u64::MAX },
        MapKind::Zero => Backing::Anon,
        MapKind::No => return Err(Errno::ENODEV),
    };
    changing().map(addr, len, prot, how, back)
}

/// 10: mprotect(addr, len, prot)
pub fn mprotect([addr, len, prot, ..]: [u64; 6]) -> Res<u64> {
    const GROWSDOWN: u64 = 0x0100_0000;
    const GROWSUP: u64 = 0x0200_0000;
    let (s, p) = (changing(), Prot::from_bits(prot));
    // Bit 3 is PROT_SEM, which means nothing here either.
    if prot & !(0xf | GROWSDOWN | GROWSUP) != 0 || prot & GROWSUP != 0 {
        return Err(Errno::EINVAL);
    }
    if prot & GROWSDOWN != 0 && addr.is_multiple_of(PAGE) && len != 0 {
        let start = s.grows_down_from(addr).ok_or(Errno::EINVAL)?;
        let len = len.checked_add(addr - start).ok_or(Errno::ENOMEM)?;
        return s.protect(start, len, p).map(|()| 0);
    }
    s.protect(addr, len, p).map(|()| 0)
}

/// 11: munmap(addr, len)
pub fn munmap([addr, len, ..]: [u64; 6]) -> Res<u64> {
    changing().unmap(addr, len).map(|()| 0)
}

/// 12: brk(addr). Never fails: it reports where the break is.
pub fn brk([addr, ..]: [u64; 6]) -> Res<u64> {
    Ok(changing().brk(addr))
}

/// 25: mremap(old, old_len, new_len, flags, new)
pub fn mremap([old, old_len, new_len, flags, new, _]: [u64; 6]) -> Res<u64> {
    let flags = u32::try_from(flags).map_err(|_| Errno::EINVAL)?;
    changing().remap(old, old_len, new_len, flags, new)
}

/// 26: msync(addr, len, flags)
pub fn msync([addr, len, flags, ..]: [u64; 6]) -> Res<u64> {
    space().msync(addr, len, flags as u32).map(|()| 0)
}

/// 27: mincore(addr, len, vec)
pub fn mincore([addr, len, vec, ..]: [u64; 6]) -> Res<u64> {
    if !addr.is_multiple_of(PAGE) {
        return Err(Errno::EINVAL);
    }
    let s = space();
    let len = round_up(len).filter(|l| addr.checked_add(*l).is_some()).ok_or(Errno::ENOMEM)?;
    for (i, va) in (addr..addr + len).step_by(PAGE as usize).enumerate() {
        let here = s.resident(va).ok_or(Errno::ENOMEM)?;
        s.put(vec + i as u64, &u8::from(here))?;
        if i % 1024 == 1023 && proc::breathe() {
            return Err(Errno::EINTR);
        }
    }
    Ok(0)
}

/// 28: madvise(addr, len, advice)
pub fn madvise([addr, len, advice, ..]: [u64; 6]) -> Res<u64> {
    changing().advise(addr, len, advice as u32).map(|()| 0)
}

/// The page-aligned range that mlock and munlock mean; they accept any address.
fn lock_range(addr: u64, len: u64) -> Res<(u64, u64)> {
    let start = addr & !(PAGE - 1);
    let len = len.checked_add(addr - start).and_then(round_up).ok_or(Errno::EINVAL)?;
    start.checked_add(len).ok_or(Errno::EINVAL)?;
    Ok((start, len))
}

/// How much the caller may lock into memory: as much as he likes if he is root.
fn may_lock() -> Res<()> {
    let p = proc::current();
    let ok = p.cred().euid == 0 || p.rlimit(proc::RLIMIT_MEMLOCK as u32).0 != 0;
    if ok { Ok(()) } else { Err(Errno::EPERM) }
}

/// 149: mlock(addr, len)
pub fn mlock([addr, len, ..]: [u64; 6]) -> Res<u64> {
    lock(addr, len, true)
}

fn lock(addr: u64, len: u64, now: bool) -> Res<u64> {
    let (s, (addr, len)) = (space(), lock_range(addr, len)?);
    may_lock()?;
    s.lock(addr, len, true)?;
    if now {
        s.populate(addr, len, None)?;
    }
    Ok(0)
}

/// 150: munlock(addr, len)
pub fn munlock([addr, len, ..]: [u64; 6]) -> Res<u64> {
    let (addr, len) = lock_range(addr, len)?;
    changing().lock(addr, len, false).map(|()| 0)
}

/// 151: mlockall(flags)
pub fn mlockall([flags, ..]: [u64; 6]) -> Res<u64> {
    const CURRENT: u64 = 1;
    const FUTURE: u64 = 2;
    const ONFAULT: u64 = 4;
    if flags == 0 || flags & !7 != 0 || flags == ONFAULT {
        return Err(Errno::EINVAL);
    }
    may_lock()?;
    let s = changing();
    let now = flags & CURRENT != 0;
    s.lock_all(now.then_some(true), flags & FUTURE != 0)?;
    if now && flags & ONFAULT == 0 {
        s.populate_all();
    }
    Ok(0)
}

/// 152: munlockall()
pub fn munlockall(_: [u64; 6]) -> Res<u64> {
    changing().lock_all(Some(false), false).map(|()| 0)
}

/// 325: mlock2(addr, len, flags)
pub fn mlock2([addr, len, flags, ..]: [u64; 6]) -> Res<u64> {
    const ONFAULT: u64 = 1;
    if flags & !ONFAULT != 0 { Err(Errno::EINVAL) } else { lock(addr, len, flags & ONFAULT == 0) }
}
