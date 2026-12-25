//! Copies between the kernel and user memory. The kernel never uses a user address directly: every
//! page is looked up, pinned, and reached through the direct map.
//!
//! Other threads of the program may run on other processors meanwhile and change what is being
//! copied. So nothing here borrows user memory as a slice, and whoever looks at it twice must
//! expect two answers: copy first, then check the copy.

use crate::errno::{Errno, Res};
use crate::mm::frame::Frame;
use crate::mm::space::{PAGE, Space, USER_END};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering::{Acquire, Release};
use core::sync::atomic::{AtomicU32, AtomicU64};

/// Largest transfer of one read or write, as on Linux.
const MAX_TRANSFER: usize = 0x7fff_f000;
const MAX_SEGMENTS: usize = 1024;

/// Types that may be copied to and from user memory byte by byte.
///
/// # Safety
/// Every bit pattern must be a valid value and there must be no padding.
pub unsafe trait Pod: Copy {}

macro_rules! pod {
    ($($t:ty)*) => { $(
        // SAFETY: plain integers have no padding and no invalid values.
        unsafe impl Pod for $t {}
    )* };
}
pod!(u8 i8 u16 i16 u32 i32 u64 i64 usize isize);
// SAFETY: an array of such values has neither padding nor invalid values.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

/// The first check of every user pointer. It does not depend on what is mapped, and it applies even
/// to empty ranges.
pub fn check_range(va: u64, len: usize) -> Res<()> {
    match va.checked_add(len as u64) {
        Some(end) if end <= USER_END => Ok(()),
        _ => Err(Errno::EFAULT),
    }
}

/// A piece of one user page (or of a kernel frame standing in for one), held in memory.
pub struct Pinned {
    frame: Frame,
    off: usize,
    len: usize,
}

impl Pinned {
    pub fn len(&self) -> usize {
        self.len
    }
    /// Copies out of the piece, from `at` bytes into it.
    pub fn load(&self, at: usize, to: &mut [u8]) {
        assert!(at + to.len() <= self.len);
        self.frame.load(self.off + at, to);
    }
    /// Copies into the piece, which must have been pinned for writing.
    pub fn store(&mut self, at: usize, from: &[u8]) {
        assert!(at + from.len() <= self.len);
        self.frame.store(self.off + at, from);
    }
    /// Fills the piece from byte `off` of a frame, or with zeros. The piece must be pinned for writing.
    pub fn copy_from(&mut self, from: Option<&Frame>, off: usize) {
        match from {
            Some(f) => Frame::copy(f, off, &self.frame, self.off, self.len),
            None => self.frame.clear(self.off, self.len),
        }
    }
    /// The piece itself, for `ondol_fs::Fs::write`, which copies it once and byte by byte in
    /// machine code. Other programs may be writing to it, so nobody may look at it twice.
    pub fn slice(&self) -> &[u8] {
        &self.frame.bytes()[self.off..self.off + self.len]
    }
}

impl Space {
    /// Call `f` with each page piece of a user range, in order.
    fn pieces(&self, va: u64, len: usize, write: bool, mut f: impl FnMut(usize, &mut Pinned)) -> Res<()> {
        check_range(va, len)?;
        let mut done = 0;
        while done < len {
            let mut p = self.piece(va + done as u64, len - done, write)?;
            f(done, &mut p);
            done += p.len;
        }
        Ok(())
    }

    fn piece(&self, va: u64, max: usize, write: bool) -> Res<Pinned> {
        let off = (va % PAGE) as usize;
        Ok(Pinned { frame: self.pin(va, write)?, off, len: max.min(PAGE as usize - off) })
    }

    pub fn copy_in(&self, va: u64, to: &mut [u8]) -> Res<()> {
        self.pieces(va, to.len(), false, |at, p| p.load(0, &mut to[at..at + p.len]))
    }

    pub fn copy_out(&self, va: u64, from: &[u8]) -> Res<()> {
        self.pieces(va, from.len(), true, |at, p| p.store(0, &from[at..at + p.len]))
    }

    /// A NUL-terminated string, without the NUL. ENAMETOOLONG if there is none in `max` bytes.
    pub fn cstr(&self, va: u64, max: usize) -> Res<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < max {
            let at = va.checked_add(out.len() as u64).ok_or(Errno::EFAULT)?;
            let p = self.piece(at, max - out.len(), false)?;
            let from = out.len();
            out.try_reserve(p.len).map_err(|_| Errno::ENOMEM)?;
            out.resize(from + p.len, 0);
            p.load(0, &mut out[from..]);
            if let Some(n) = out[from..].iter().position(|b| *b == 0) {
                out.truncate(from + n);
                return Ok(out);
            }
        }
        Err(Errno::ENAMETOOLONG)
    }

    /// Aligned values of 4 and 8 bytes are read in one piece, as a processor would.
    pub fn get<T: Pod>(&self, va: u64) -> Res<T> {
        let mut v = MaybeUninit::<T>::zeroed();
        // SAFETY: the bytes are initialized (zeroed) and belong to `v` alone.
        let bytes = unsafe { core::slice::from_raw_parts_mut(v.as_mut_ptr().cast::<u8>(), size_of::<T>()) };
        match bytes.len() {
            4 if va.is_multiple_of(4) => bytes.copy_from_slice(&self.word_at::<AtomicU32>(va, false)?.get().load(Acquire).to_ne_bytes()),
            8 if va.is_multiple_of(8) => bytes.copy_from_slice(&self.word_at::<AtomicU64>(va, false)?.get().load(Acquire).to_ne_bytes()),
            _ => self.copy_in(va, bytes)?,
        }
        // SAFETY: `T: Pod`, so any initialized bytes are a value.
        Ok(unsafe { v.assume_init() })
    }

    /// Aligned values of 4 and 8 bytes are written in one piece.
    pub fn put<T: Pod>(&self, va: u64, v: &T) -> Res<()> {
        // SAFETY: `T: Pod`, so all of its bytes are initialized.
        let bytes = unsafe { core::slice::from_raw_parts(core::ptr::from_ref(v).cast::<u8>(), size_of::<T>()) };
        if va.is_multiple_of(4) && let Ok(b) = bytes.try_into() {
            self.word_at::<AtomicU32>(va, true)?.get().store(u32::from_ne_bytes(b), Release);
        } else if va.is_multiple_of(8) && let Ok(b) = bytes.try_into() {
            self.word_at::<AtomicU64>(va, true)?.get().store(u64::from_ne_bytes(b), Release);
        } else {
            return self.copy_out(va, bytes);
        }
        Ok(())
    }

    /// An aligned word of user memory, held in memory.
    fn word_at<A: Atomic>(&self, va: u64, write: bool) -> Res<Word<A>> {
        check_range(va, size_of::<A>())?;
        Ok(Word { frame: self.pin(va, write)?, off: (va % PAGE) as usize, kind: PhantomData })
    }
}

/// Values that user code and the kernel may read and write at the same time.
trait Atomic {}
impl Atomic for AtomicU32 {}
impl Atomic for AtomicU64 {}

struct Word<A> {
    frame: Frame,
    /// Aligned for `A`.
    off: usize,
    kind: PhantomData<A>,
}

impl<A: Atomic> Word<A> {
    fn get(&self) -> &A {
        // SAFETY: an aligned place inside a frame that we hold, and any bytes are a value.
        unsafe { &*self.frame.ptr().add(self.off).cast::<A>() }
    }
}

enum Source {
    One(Arc<Space>, u64, usize),
    Many(Arc<Space>, Vec<(u64, usize)>),
    Kernel(Vec<(Frame, usize, usize)>),
}

/// The memory side of a read or write: where the bytes go to or come from, handed out one page
/// piece at a time. Pin a piece first, then take locks, then copy.
pub struct Uio {
    src: Source,
    /// The kernel will store into this memory.
    write: bool,
    left: usize,
    done: usize,
    seg: usize,
    /// Position inside segment `seg`.
    at: usize,
}

impl Uio {
    fn new(src: Source, write: bool, left: usize) -> Uio {
        Uio { src, write, left, done: 0, seg: 0, at: 0 }
    }

    /// One buffer. `write` means that the kernel stores into it, as for read(2).
    pub fn from_buf(space: &Arc<Space>, va: u64, len: usize, write: bool) -> Res<Uio> {
        check_range(va, len)?;
        let len = len.min(MAX_TRANSFER);
        Ok(Uio::new(Source::One(space.clone(), va, len), write, len))
    }

    /// The buffers of a `struct iovec` array in user memory.
    pub fn from_iovec(space: &Arc<Space>, iov: u64, count: usize, write: bool) -> Res<Uio> {
        if count > MAX_SEGMENTS {
            return Err(Errno::EINVAL);
        }
        let mut segs = Vec::new();
        segs.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
        check_range(iov, count * 16)?;
        let mut left = 0;
        for i in 0..count as u64 {
            let [base, len] = space.get::<[u64; 2]>(iov + i * 16)?;
            if len > i64::MAX as u64 {
                return Err(Errno::EINVAL);
            }
            check_range(base, len as usize)?;
            let len = (len as usize).min(MAX_TRANSFER - left);
            left += len;
            segs.push((base, len));
        }
        Ok(Uio::new(Source::Many(space.clone(), segs), write, left))
    }

    /// Frames held by the kernel in place of user memory, each with offset and length. For data
    /// going out only: `slice_mut` on them would change the file they came from.
    pub fn kernel(frames: Vec<(Frame, usize, usize)>) -> Uio {
        let left = frames.iter().map(|f| f.2).sum();
        Uio::new(Source::Kernel(frames), false, left)
    }

    /// Bytes not handed out yet.
    pub fn remaining(&self) -> usize {
        self.left
    }
    /// Bytes handed out so far.
    #[cfg(test)]
    pub fn done(&self) -> usize {
        self.done
    }

    fn seg_len(&self, i: usize) -> usize {
        match &self.src {
            Source::One(_, _, len) => *len,
            Source::Many(_, v) => v[i].1,
            Source::Kernel(v) => v[i].2,
        }
    }

    /// The next piece of at most `max` bytes, `None` at the end. After an error nothing has moved:
    /// whoever already transferred something reports that instead of the error.
    pub fn next(&mut self, max: usize) -> Res<Option<Pinned>> {
        let max = max.min(self.left);
        if max == 0 {
            return Ok(None);
        }
        while self.at == self.seg_len(self.seg) {
            (self.seg, self.at) = (self.seg + 1, 0);
        }
        let max = max.min(self.seg_len(self.seg) - self.at);
        let p = match &self.src {
            Source::One(s, va, _) => s.piece(va + self.at as u64, max, self.write)?,
            Source::Many(s, v) => s.piece(v[self.seg].0 + self.at as u64, max, self.write)?,
            Source::Kernel(v) => {
                let (f, off, _) = &v[self.seg];
                Pinned { frame: f.clone(), off: off + self.at, len: max }
            }
        };
        self.at += p.len;
        self.left -= p.len;
        self.done += p.len;
        Ok(Some(p))
    }

    /// Give back the last `n` bytes handed out, because they were not used.
    pub fn back(&mut self, mut n: usize) {
        self.left += n;
        self.done -= n;
        while n > self.at {
            n -= self.at;
            self.seg -= 1;
            self.at = self.seg_len(self.seg);
        }
        self.at -= n;
    }

    /// Copy from a kernel buffer to the user. Returns how much went over; an error only if nothing
    /// did.
    pub fn put(&mut self, from: &[u8]) -> Res<usize> {
        self.transfer(from.len(), |at, p| p.store(0, &from[at..at + p.len]))
    }

    /// Copy from the user to a kernel buffer, like `put`.
    #[cfg(test)]
    pub fn fill(&mut self, to: &mut [u8]) -> Res<usize> {
        self.transfer(to.len(), |at, p| p.load(0, &mut to[at..at + p.len]))
    }

    fn transfer(&mut self, len: usize, mut f: impl FnMut(usize, &mut Pinned)) -> Res<usize> {
        let mut n = 0;
        while n < len {
            match self.next(len - n) {
                Ok(Some(mut p)) => {
                    f(n, &mut p);
                    n += p.len;
                }
                Ok(None) => break,
                Err(e) if n == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(n)
    }
}
