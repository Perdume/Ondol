//! Pipes and named FIFOs: a ring of 64 KiB, or what a program asks for, between those who write and those who read.
//!
//! One lock per pipe covers the bytes and the number of open ends, so "empty, and nobody is left
//! to write" is one look and not two: between two, a writer on another CPU could still write and
//! leave, and its bytes would be lost behind an end of file.  User pages are pinned before the lock
//! is taken, and whoever has to be woken is woken after it is released.

use alloc::format;
use alloc::sync::{Arc, Weak};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::errno::{Errno, Res};
use crate::mm::memcg::{Charge, Kind};
use crate::mm::pieces::Pieces;
use crate::mm::user::Uio;
use crate::mm::{Frame, PAGE, frame, reserve};
use crate::proc;
use crate::sched::POLL;
use crate::sync::{KCell, WaitQueue};
use crate::vfs::abi::*;
use crate::vfs::{File, Locks, Stat, Status};

/// Writes up to this size go in as one piece.
const PIPE_BUF: usize = 4096;
/// The size of a new pipe.
const PAGES: usize = 16;
/// The largest size, in bytes, that a program can ask for.
pub const MOST: usize = 1 << 20;

/// Pages in all pipes together. Beyond a quarter of the memory, a pipe takes only one page more.
static PAGES_IN_USE: AtomicUsize = AtomicUsize::new(0);

fn is_crowded() -> bool {
    PAGES_IN_USE.load(Ordering::Relaxed) > frame::total_pages() / 4
}

/// A page of pipe data, counted.
struct Page(Frame);

impl Page {
    /// Leaves the kernel what it needs for itself: this memory has no process that could be killed
    /// for it. The group of whoever writes pays.
    fn new() -> Option<Page> {
        if !reserve::has_room(0) {
            return None;
        }
        let charge = Charge::now(PAGE, Kind::Pipe).ok()?;
        let f = Frame::alloc()?;
        charge.pin_to(&f);
        PAGES_IN_USE.fetch_add(1, Ordering::Relaxed);
        Some(Page(f))
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        PAGES_IN_USE.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The bytes on their way. Frames are there only while they hold something, except for one that
/// is kept so that a stream of small messages does not allocate all the time.
struct Ring {
    frames: Vec<Option<Page>>,
    /// Total bytes ever read and written; their difference is what is in the pipe.
    read: usize,
    written: usize,
}

impl Ring {
    /// Makes an empty ring of this many pages.
    fn new(pages: usize) -> Res<Ring> {
        let mut frames = Vec::new();
        frames.try_reserve_exact(pages).map_err(|_| Errno::ENOMEM)?;
        frames.resize_with(pages, || None);
        Ok(Ring { frames, read: 0, written: 0 })
    }

    fn capacity(&self) -> usize {
        self.frames.len() * PAGE
    }

    /// Copies what is in it to another, empty ring, which must have the size and the memory for that.
    fn copy_to(&self, to: &mut Ring) -> bool {
        let len = self.len();
        if len > to.capacity() || len > 0 && !to.prepare(len) {
            return false;
        }
        while to.written < len {
            let (from, at) = (self.read + to.written, to.written);
            let n = (len - at).min(PAGE - from % PAGE).min(PAGE - at % PAGE);
            let old = self.frames[from / PAGE % self.frames.len()].as_ref().expect("pipe data without a frame");
            let new = to.frames[at / PAGE].as_ref().expect("pipe frame not prepared");
            // SAFETY: the frame belongs to `to` alone, which is borrowed mutably.
            unsafe { new.0.bytes_mut()[at % PAGE..at % PAGE + n].copy_from_slice(&old.0.bytes()[from % PAGE..from % PAGE + n]) };
            to.written += n;
        }
        true
    }

    fn len(&self) -> usize {
        self.written - self.read
    }

    fn room(&self) -> usize {
        if is_crowded() { PIPE_BUF.saturating_sub(self.len()) } else { self.capacity() - self.len() }
    }

    /// Takes as many bytes as there are, up to the size of `to`.
    fn take(&mut self, to: &mut Pieces) -> usize {
        let (pages, capacity) = (self.frames.len(), self.capacity());
        let total = self.len().min(to.len());
        let mut done = 0;
        while done < total {
            let (i, off) = (self.read / PAGE % pages, self.read % PAGE);
            let n = (total - done).min(PAGE - off);
            let page = self.frames[i].as_ref().expect("pipe data without a frame");
            to.store(&page.0.bytes()[off..off + n]);
            done += n;
            self.read += n;
            // In a full ring the newest bytes may already lie at the start of the same frame.
            if self.read.is_multiple_of(PAGE) && self.written <= self.read - PAGE + capacity {
                self.frames[i] = None;
            }
        }
        if self.len() == 0 {
            // Start over at the beginning of the frame at hand.
            let i = self.read / PAGE % pages;
            let kept = self.frames[i].take();
            (self.read, self.written) = (0, 0);
            self.frames[0] = kept;
        }
        total
    }

    /// Makes sure that `n` more bytes have frames to go to. They must fit.
    fn prepare(&mut self, n: usize) -> bool {
        let (first, last) = (self.written / PAGE, (self.written + n - 1) / PAGE);
        (first..=last).all(|i| {
            let i = i % self.frames.len();
            let slot = &mut self.frames[i];
            if slot.is_none() {
                *slot = Page::new();
            }
            slot.is_some()
        })
    }

    /// Adds the next `n` bytes of `from`, for which `prepare` has found room.
    fn put(&mut self, from: &mut Pieces, n: usize) {
        let mut done = 0;
        while done < n {
            let (i, off) = (self.written / PAGE % self.frames.len(), self.written % PAGE);
            let k = (n - done).min(PAGE - off);
            let page = self.frames[i].as_ref().expect("pipe frame not prepared");
            // SAFETY: the frame belongs to this ring alone, which is borrowed mutably.
            from.load(unsafe { &mut page.0.bytes_mut()[off..off + k] });
            self.written += k;
            done += k;
        }
    }
}

/// Everything about a pipe that changes.
struct State {
    ring: Ring,
    readers: u32,
    writers: u32,
    /// How many ever opened each side; a FIFO's `open` waits for the other count to move.
    readers_seen: u32,
    writers_seen: u32,
    /// A `poll` was told that there is no data, or no room. It has to hear when there is.
    told_empty: bool,
    told_full: bool,
    /// See `File::news`: every write, and every time that there is room again.
    news: u64,
}

impl State {
    /// May a `read` go on? With data, or with the certainty that none will come.
    fn can_read(&self) -> bool {
        self.ring.len() > 0 || self.writers == 0
    }

    fn can_write(&self, n: usize) -> bool {
        self.ring.room() >= n || self.readers == 0
    }
}

struct Pipe {
    state: KCell<State>,
    /// Those who wait for data, for room, and for somebody to open the other end.
    for_data: WaitQueue,
    for_room: WaitQueue,
    for_peer: WaitQueue,
    ino: u64,
    locks: Locks,
}

/// What came of an attempt to write.
enum Put {
    Done(usize),
    NoReaders,
    NoRoom,
    /// There is room, but no frame to fill it with.
    NoMemory,
}

impl Pipe {
    fn new() -> Res<Arc<Pipe>> {
        static NEXT_INO: AtomicU64 = AtomicU64::new(1);
        Ok(Arc::new(Pipe {
            state: KCell::new(State {
                ring: Ring::new(PAGES)?,
                readers: 0,
                writers: 0,
                readers_seen: 0,
                writers_seen: 0,
                told_empty: false,
                told_full: false,
                news: 0,
            }),
            for_data: WaitQueue::new(),
            for_room: WaitQueue::new(),
            for_peer: WaitQueue::new(),
            ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
            locks: Locks::new(),
        }))
    }

    /// Opens one end, or both with O_RDWR.
    fn end(self: &Arc<Pipe>, flags: u32, named: bool) -> Res<Arc<End>> {
        let status = Status::new(flags)?;
        let (r, w) = (flags & O_ACCMODE != O_WRONLY, flags & O_ACCMODE != O_RDONLY);
        let before_writers = self.state.with(|s| {
            if r {
                s.readers += 1;
                s.readers_seen = s.readers_seen.wrapping_add(1);
            }
            if w {
                s.writers += 1;
                s.writers_seen = s.writers_seen.wrapping_add(1);
            }
            let early = named && !w && flags & O_NONBLOCK != 0 && s.writers == 0;
            early.then_some(s.writers_seen)
        });
        if named {
            self.for_peer.wake_all();
            POLL.wake_all();
        }
        Ok(Arc::new(End { pipe: self.clone(), status, named, before_writers }))
    }

    /// Takes what is there, up to the size of `to`.
    fn take(&self, to: &mut Pieces) -> usize {
        let roomy = |s: &State| s.ring.room() >= PIPE_BUF;
        let (n, is_roomy, wake_poll) = self.state.with(|s| {
            let was_roomy = roomy(s);
            let n = s.ring.take(to);
            if !was_roomy && roomy(s) {
                s.news += NEWS_OUT;
            }
            (n, roomy(s), roomy(s) && core::mem::take(&mut s.told_full))
        });
        // Writers sleep until there is room for any small write, not for a byte at a time. There
        // is at the latest when the pipe is empty.
        if is_roomy {
            self.for_room.wake_all();
        }
        if wake_poll {
            POLL.wake_all();
        }
        n
    }

    /// Adds bytes of `from`: all of them or none if `whole`, else as many as there is room for.
    fn put(&self, from: &mut Pieces, whole: bool) -> Put {
        let left = from.len();
        let (put, was_empty, wake_poll) = self.state.with(|s| {
            if s.readers == 0 {
                return (Put::NoReaders, false, false);
            }
            let n = left.min(s.ring.room());
            if n == 0 || (whole && n < left) {
                return (Put::NoRoom, false, false);
            }
            if !s.ring.prepare(n) {
                return (Put::NoMemory, false, false);
            }
            let was_empty = s.ring.len() == 0;
            s.ring.put(from, n);
            s.news += NEWS_IN;
            (Put::Done(n), was_empty, core::mem::take(&mut s.told_empty))
        });
        // Nobody sleeps for data while there is some.
        if was_empty {
            self.for_data.wake_all();
        }
        if wake_poll {
            POLL.wake_all();
        }
        put
    }

    /// Changes the size, to at least `size` bytes. Returns the new one.
    fn resize(&self, size: usize) -> Res {
        let pages = size.div_ceil(PAGE).max(1).next_power_of_two();
        if pages * PAGE > MOST && proc::current().cred().euid != 0 {
            return Err(Errno::EPERM);
        }
        if pages * PAGE > 1 << 30 {
            return Err(Errno::EINVAL);
        }
        let mut ring = Ring::new(pages)?;
        let moved = self.state.with(|s| {
            let fits = s.ring.copy_to(&mut ring);
            if fits {
                core::mem::swap(&mut s.ring, &mut ring);
                s.news += NEWS_OUT;
            }
            fits
        });
        self.for_room.wake_all();
        POLL.wake_all();
        if moved { Ok(pages * PAGE) } else { Err(Errno::EBUSY) }
    }

    /// Finds frames after an attempt to write has found none. If programs have taken all memory,
    /// some of it has to come back; if it is the pipes themselves, there is no more.
    fn make_room(&self) -> Res<()> {
        if is_crowded() { Err(Errno::ENOMEM) } else { reserve::make_room(PAGES) }
    }
}

/// An open end of a pipe.
struct End {
    pipe: Arc<Pipe>,
    status: Status,
    named: bool,
    /// For a FIFO that was opened for reading without waiting for a writer: how many there had
    /// been before.
    before_writers: Option<u32>,
}

impl End {
    /// Sleeps because the pipe is full or empty, until `ready`. O_NONBLOCK counts only here:
    /// others who share the pipe may change it, and that must not end a call that sleeps.
    fn wait(&self, q: &WaitQueue, ready: impl Fn(&State) -> bool) -> Res<()> {
        if self.status.nonblock() {
            return Err(Errno::EAGAIN);
        }
        q.wait_int(None, || self.pipe.state.with(|s| ready(s).then_some(()))).map_err(|_| Errno::ERESTARTSYS)
    }

    /// Without readers there is nobody to write to, and a program that ignores the error is
    /// meant to die of the signal.
    fn no_readers(&self) -> Errno {
        proc::raise(proc::signal::SIGPIPE);
        Errno::EPIPE
    }
}

impl File for End {
    fn status(&self) -> &Status {
        &self.status
    }

    fn locks(&self) -> Option<&Locks> {
        Some(&self.pipe.locks)
    }

    fn stat(&self) -> Res<Stat> {
        let c = proc::current().cred();
        Ok(Stat { dev: DEV_ANON, ino: self.pipe.ino, nlink: 1, mode: S_IFIFO | 0o600, uid: c.uid, gid: c.gid, ..Stat::default() })
    }

    /// Takes in one go what the pipe holds, so two readers never share a message between them.
    fn read(&self, u: &mut Uio) -> Res {
        let pipe = &self.pipe;
        while u.remaining() > 0 {
            let (len, can_read) = pipe.state.with(|s| (s.ring.len(), s.can_read()));
            if !can_read {
                self.wait(&pipe.for_data, State::can_read)?;
                continue;
            }
            if len == 0 {
                break;
            }
            // First make sure the bytes have a place to go, then take them out. Finding the pages
            // may sleep, and somebody else may empty the pipe meanwhile.
            let mut to = Pieces::pin(u, len)?;
            let got = pipe.take(&mut to);
            u.back(to.len() - got);
            if got > 0 {
                return Ok(got);
            }
        }
        Ok(0)
    }

    fn write(&self, u: &mut Uio) -> Res {
        let pipe = &self.pipe;
        // A small write goes in all at once or not yet. Of a large one, all that there is room for
        // goes in at once, so that a reader that sleeps for it does not get a single page.
        let whole = u.remaining() <= PIPE_BUF;
        let mut done = 0;
        while u.remaining() > 0 {
            let most = if whole { PIPE_BUF } else { pipe.state.with(|s| s.ring.room()).max(PAGE) };
            let mut from = match Pieces::pin(u, most) {
                Ok(p) => p,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            };
            let len = from.len();
            let put = pipe.put(&mut from, whole);
            drop(from); // no page stays pinned while we sleep
            let r = match put {
                Put::Done(n) => {
                    u.back(len - n);
                    done += n;
                    if whole {
                        break; // what lies behind a bad address does not count
                    }
                    continue;
                }
                Put::NoReaders => Err(self.no_readers()),
                Put::NoRoom => {
                    let least = if whole { len } else { 1 };
                    self.wait(&pipe.for_room, |s| s.can_write(least))
                }
                Put::NoMemory => pipe.make_room(),
            };
            u.back(len);
            match r {
                Ok(()) => {}
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    fn poll(&self) -> u32 {
        self.pipe.state.with(|s| {
            let mut e = 0;
            if self.status.readable() {
                if s.ring.len() > 0 {
                    e |= POLLIN | POLLRDNORM;
                } else {
                    s.told_empty = true;
                }
                // The last writer has left. As long as there has not been one yet, this is not
                // called a hang-up.
                if s.writers == 0 && self.before_writers != Some(s.writers_seen) {
                    e |= POLLHUP;
                }
            }
            if self.status.writable() {
                if s.ring.room() >= PIPE_BUF {
                    e |= POLLOUT | POLLWRNORM;
                } else {
                    s.told_full = true;
                }
                if s.readers == 0 {
                    e |= POLLERR;
                }
            }
            e
        })
    }

    fn news(&self) -> u64 {
        self.pipe.state.with(|s| s.news)
    }

    fn pipe_size(&self, new: Option<usize>) -> Res {
        match new {
            Some(size) => self.pipe.resize(size),
            None => Ok(self.pipe.state.with(|s| s.ring.capacity())),
        }
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        if cmd != FIONREAD {
            return Err(Errno::ENOTTY);
        }
        let n = self.pipe.state.with(|s| s.ring.len()) as u32;
        proc::space().copy_out(arg, &n.to_le_bytes())?;
        Ok(0)
    }

    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        open_end(&self.pipe, flags, self.named)
    }

    fn label(&self) -> String {
        format!("pipe:[{}]", self.pipe.ino)
    }
}

impl Drop for End {
    fn drop(&mut self) {
        let p = &self.pipe;
        p.locks.drop_file(self.status.id);
        p.state.with(|s| {
            s.readers -= self.status.readable() as u32;
            s.writers -= self.status.writable() as u32;
            s.news += NEWS_IN | NEWS_OUT;
        });
        // Whoever waits for the other side has to notice that it may never come.
        p.for_data.wake_all();
        p.for_room.wake_all();
        POLL.wake_all();
    }
}

/// An unnamed pipe: the end to read from and the end to write to.
pub fn new(flags: u32) -> Res<(Arc<dyn File>, Arc<dyn File>)> {
    let pipe = Pipe::new()?;
    let mode = flags & O_NONBLOCK;
    Ok((pipe.end(O_RDONLY | mode, false)?, pipe.end(O_WRONLY | mode, false)?))
}

/// What an inode of type FIFO keeps: the pipe, as long as anybody has it open.
#[derive(Default)]
pub struct FifoSlot(KCell<Weak<Pipe>>);

pub fn open_fifo(slot: &FifoSlot, flags: u32) -> Res<Arc<dyn File>> {
    // Looking and putting a new one there are one step, or two programs that open the name at
    // the same time would talk past each other.
    let fresh = Pipe::new()?;
    let pipe = slot.0.with(|w| {
        w.upgrade().unwrap_or_else(|| {
            *w = Arc::downgrade(&fresh);
            fresh.clone()
        })
    });
    open_end(&pipe, flags, true)
}

/// Opening one side of a FIFO waits until the other side is open too.
fn open_end(pipe: &Arc<Pipe>, flags: u32, named: bool) -> Res<Arc<dyn File>> {
    let nonblock = flags & O_NONBLOCK != 0;
    // How many have the other side open, and how many ever had.
    let peers: fn(&State) -> (u32, u32) = match flags & O_ACCMODE {
        O_RDONLY => |s| (s.writers, s.writers_seen),
        O_WRONLY => |s| (s.readers, s.readers_seen),
        O_RDWR => return Ok(pipe.end(flags, named)?),
        _ => return Err(Errno::EINVAL),
    };
    let (there, before) = pipe.state.with(|s| peers(s));
    if named && nonblock && there == 0 && flags & O_ACCMODE == O_WRONLY {
        return Err(Errno::ENXIO);
    }
    let end = pipe.end(flags, named)?;
    // Whoever was there has been let go by our end, may leave at once and is not to be waited for
    // again. A peer that came and went while we slept counts as well.
    // An unnamed pipe, opened again through /proc/PID/fd, waits for nobody.
    if named && !nonblock && there == 0 {
        let met = || pipe.state.with(|s| peers(s).0 > 0 || peers(s).1 != before).then_some(());
        pipe.for_peer.wait_int(None, met).map_err(|_| Errno::ERESTARTSYS)?;
    }
    Ok(end)
}
