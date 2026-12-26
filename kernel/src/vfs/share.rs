//! The folder of the host that `mount -t hostfs` shows. See docs/CHANNELS.md, section 4.
//!
//! The files are on the host, and everything that is done with them is a question to it through channel 1. An
//! `Entry` stands for a file that the host has given us a handle for. What is written goes to the host at
//! once, and what is read is kept in the page index of the inode until the file is opened again.
//!
//! What the host has said about names and attributes is only believed until the end of the system call in
//! which it was asked. Every question has a number that grows, and every system call begins by noting the next
//! one: an answer to a question with that number or a higher one is new enough.

use super::abi::*;
use super::inode::{Inode, Node, Stat, inode_of};
use super::tmpfs::fresh_number;
use super::{Entry as Each, edit};
use crate::drivers::{self, Port};
use crate::errno::{Errno, Res};
use crate::mm::frame::Frame;
use crate::mm::memcg::Charge;
use crate::sched;
use crate::sync::{KCell, Once, SleepMutex};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use ondol_fs::{RENAME_EXCHANGE, SetAttr, StatFs};
use ondol_proto::files::{self, Attr, Kind, MOST_DATA, ask, is_name, place, tell};
use ondol_proto::wire::HEADER;
use ondol_proto::{Bad, Dec, Enc, Header};

pub use files::ROOT;
pub const MAGIC: u64 = 0x4f4e_4448; // "ONDH"
const PAGE: usize = 4096;
/// Entries that nobody uses but that may be wanted again.
const IDLE: usize = 512;
/// Positions in a listing: these two, and above them `place`.
const DOT: u64 = 1;
const DOTS: u64 = 2;

type Name = Arc<[u8]>;

struct State {
    /// The folder and the name in it, where it was found last.
    at: Option<(Arc<Entry>, Name)>,
    /// The number of the question that told us so.
    at_known: u64,
    attr: Attr,
    attr_known: u64,
    /// We have changed the file. What was asked before this number does not count.
    changed: u64,
    /// We have taken its name away.
    gone: bool,
    /// The host has the file open for writing.
    written: bool,
    /// The table does not know it any more, and the host has been told.
    ended: bool,
}

impl State {
    fn new(attr: Attr, known: u64) -> State {
        State { at: None, at_known: 0, attr, attr_known: known, changed: 0, gone: false, written: false, ended: false }
    }
}

pub struct Entry {
    handle: u64,
    kind: Kind,
    state: KCell<State>,
    _charge: Charge,
}

/// The lines of an entry in the two maps of the table, whose nodes are half full, and its name.
const LINES: usize = 2 * (size_of::<(u64, Weak<Entry>)>() + size_of::<((u64, Name), Weak<Entry>)>()) + 64;

struct Table {
    by_handle: BTreeMap<u64, Weak<Entry>>,
    /// By the handle of the folder and the name.
    by_name: BTreeMap<(u64, Name), Weak<Entry>>,
    /// Those that stay for a while.
    kept: Vec<Arc<Entry>>,
    /// Once there are more of them it is time to throw some out.
    enough: usize,
}

static TABLE: KCell<Table> =
    KCell::new(Table { by_handle: BTreeMap::new(), by_name: BTreeMap::new(), kept: Vec::new(), enough: IDLE });
static CROWDED: AtomicBool = AtomicBool::new(false);

/// The number of the device that programs see, and the folder itself.
struct Share {
    number: u32,
    top: Arc<Entry>,
}

static SHARE: Once<Share> = Once::new();

/// The number of the next question.
static CLOCK: AtomicU64 = AtomicU64::new(1);

/// What a system call notes when it begins.
pub fn now() -> u64 {
    CLOCK.load(Ordering::SeqCst)
}

fn tick() -> u64 {
    CLOCK.fetch_add(1, Ordering::SeqCst)
}

// --- talking to the host ----------------------------------------------------------------------------

/// What the host does not have to answer: `FORGET` for handles that we do not need any more, once for each time
/// that it has given one out, and `CLOSE`. Closing a file must not sleep, and so this waits for the next question.
struct Notes {
    queue: Vec<(u8, u64)>,
    /// Entries that will need two slots in `queue`. The room is reserved when they are made.
    live: usize,
}

static NOTES: KCell<Notes> = KCell::new(Notes { queue: Vec::new(), live: 0 });
/// The host should hear of some of them soon, because it keeps files open that others may want.
static LEFT: AtomicBool = AtomicBool::new(false);

impl Notes {
    fn expect(&mut self) {
        self.live += 1;
        self.reserve();
    }

    fn reserve(&mut self) {
        self.queue.reserve(2 * self.live);
    }
}

struct Line {
    port: Option<&'static Port>,
    next: u32,
}

/// One question at a time. Nobody takes another lock that one may sleep for while holding this one.
static LINE: SleepMutex<Line> = SleepMutex::new(Line { port: None, next: 0 });

/// The host is gone, or has said something that makes no sense. That cannot be mended.
struct Lost;

impl From<Bad> for Lost {
    fn from(_: Bad) -> Lost {
        Lost
    }
}

fn send(port: &Port, parts: &[&[u8]]) -> Result<(), Lost> {
    let mut rest = parts.iter().flat_map(|p| p.chunks(PAGE));
    let mut now: &[u8] = &[];
    let mut left: usize = parts.iter().map(|p| p.len()).sum();
    while left > 0 {
        if !port.is_connected() {
            return Err(Lost);
        }
        left -= port.put(left, &mut |mut to| {
            while !to.is_empty() {
                if now.is_empty() {
                    now = rest.next().unwrap_or_default();
                }
                let n = now.len().min(to.len());
                let (a, b) = core::mem::take(&mut to).split_at_mut(n);
                a.copy_from_slice(&now[..n]);
                (now, to) = (&now[n..], b);
            }
        });
        if left > 0 {
            port.wait_for_room(false);
        }
    }
    Ok(())
}

fn receive(port: &Port, mut left: usize, f: &mut dyn FnMut(&[u8])) -> Result<(), Lost> {
    while left > 0 {
        let n = port.take(left, f);
        left -= n;
        if n == 0 && !port.has_data(false) {
            if !port.is_connected() {
                return Err(Lost);
            }
            port.wait_for_data(false);
        }
    }
    Ok(())
}

impl Line {
    fn notes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some((kind, file)) = NOTES.with(|n| n.queue.pop()) {
            out.extend_from_slice(&Enc::frame().u64(file).end(kind, 0, 0));
        }
        out
    }

    /// Asks the host and waits for the answer, which must be of the kind `want` and have at most `most` bytes. They
    /// go to `f` piece by piece, with a spinlock held.
    fn ask(&mut self, port: &Port, q: Question, want: u8, most: usize, f: &mut dyn FnMut(&[u8])) -> Result<Res<usize>, Lost> {
        self.next = self.next.wrapping_add(1);
        let head = q.head.end(q.kind, self.next, q.data.len());
        send(port, &[&self.notes(), &head, q.data])?;
        let mut head = Vec::with_capacity(HEADER);
        receive(port, HEADER, &mut |b| head.extend_from_slice(b))?;
        let h = Header::parse(head[..].try_into().map_err(|_| Lost)?)?;
        let len = h.len as usize;
        if h.id != self.next {
            return Err(Lost);
        }
        if h.kind == tell::ERROR && len == 4 {
            let mut body = Vec::with_capacity(4);
            receive(port, len, &mut |b| body.extend_from_slice(b))?;
            // Some numbers mean something else in here.
            let e = Dec::new(&body).u32()?;
            return Ok(Err(if (1..=133).contains(&e) { Errno(e as i32) } else { Errno::EIO }));
        }
        if h.kind != want || len > most {
            return Err(Lost);
        }
        receive(port, len, f)?;
        Ok(Ok(len))
    }
}

/// The values of a question, and the bytes that come last if there are many.
struct Question<'a> {
    kind: u8,
    head: Enc,
    data: &'a [u8],
}

fn question(kind: u8, file: u64) -> Question<'static> {
    Question { kind, head: Enc::frame().u64(file), data: &[] }
}

impl Question<'_> {
    fn with(self, f: impl FnOnce(Enc) -> Enc) -> Self {
        Question { head: f(self.head), ..self }
    }

    fn put(self, want: u8, most: usize, f: &mut dyn FnMut(&[u8])) -> Res<usize> {
        let mut line = LINE.lock();
        let port = line.port.ok_or(Errno::EIO)?;
        line.ask(port, self, want, most, f).unwrap_or_else(|Lost| {
            kprintln!("hostfs: the host does not answer any more");
            line.port = None;
            Err(Errno::EIO)
        })
    }

    /// The answer has only a few values, which `f` reads.
    fn answer<T>(self, want: u8, f: impl FnOnce(&mut Dec) -> Result<T, Bad>) -> Res<T> {
        let mut body = Vec::with_capacity(64);
        self.put(want, 64, &mut |b| body.extend_from_slice(b))?;
        let mut d = Dec::new(&body);
        f(&mut d).and_then(|v| d.end().map(|()| v)).map_err(|Bad| Errno::EIO)
    }

    fn done(self) -> Res<()> {
        self.answer(tell::DONE, |_| Ok(()))
    }
}

/// Tells the host what we have closed. At the end of a system call, when no lock is held.
pub fn settle() {
    if LEFT.load(Ordering::Acquire) && LEFT.swap(false, Ordering::AcqRel) {
        let line = LINE.lock();
        let out = line.notes();
        if let Some(port) = line.port {
            // If it is gone, the next question finds out.
            let _ = send(port, &[&out]);
        }
    }
}

// --- files --------------------------------------------------------------------------------------------

fn attr(d: &mut Dec) -> Result<Attr, Bad> {
    Attr::take(d).and_then(|a| if a.size <= i64::MAX as u64 { Ok(a) } else { Err(Bad) })
}

fn bits(kind: Kind) -> u32 {
    if kind == Kind::Folder { S_IFDIR } else { S_IFREG }
}

pub fn entry(handle: u64) -> Res<Arc<Entry>> {
    TABLE.with(|t| t.by_handle.get(&handle).and_then(Weak::upgrade)).ok_or(Errno::ENOENT)
}

/// The top of what is shared. ENODEV if the host shares nothing. The tree of names must be locked for it.
pub fn root() -> Res<Arc<Inode>> {
    if SHARE.get().is_none() {
        let port = drivers::port(ondol_proto::FILES).ok_or(Errno::ENODEV)?;
        port.open();
        LINE.lock().port = Some(port);
        let known = tick();
        let a = question(ask::GET_ATTR, ROOT).answer(tell::ATTR, attr)?;
        if a.kind != Kind::Folder {
            return Err(Errno::ENOTDIR);
        }
        let state = KCell::new(State::new(a, known));
        let top = Arc::new(Entry { handle: ROOT, kind: a.kind, state, _charge: Charge::default() });
        TABLE.with(|t| t.by_handle.insert(ROOT, Arc::downgrade(&top)));
        SHARE.set(Share { number: fresh_number(), top });
    }
    inode_of(SHARE.top.node())
}

impl Entry {
    pub fn node(&self) -> Node {
        Node::Host(self.handle)
    }

    pub fn kind(&self) -> u32 {
        bits(self.kind)
    }

    fn at(&self) -> Option<(Arc<Entry>, Name)> {
        self.state.with(|s| s.at.clone())
    }

    pub fn dev_ino(&self) -> (u64, u64) {
        (makedev(0, SHARE.number) as u64, self.state.with(|s| s.attr.ino))
    }

    /// The attributes, as the host has them now.
    pub fn attr(&self) -> Res<Attr> {
        let since = sched::current().began();
        if let Some(a) = self.state.with(|s| (s.attr_known >= since.max(s.changed)).then_some(s.attr)) {
            return Ok(a);
        }
        let known = tick();
        let a = question(ask::GET_ATTR, self.handle).answer(tell::ATTR, attr)?;
        if a.kind != self.kind {
            return Err(Errno::ESTALE);
        }
        self.learn(a, known);
        Ok(a)
    }

    fn learn(&self, a: Attr, known: u64) {
        self.state.with(|s| {
            if known > s.attr_known {
                (s.attr, s.attr_known) = (a, known);
            }
        });
    }

    /// We have just changed something about it.
    fn touch(&self) {
        self.state.with(|s| s.changed = now());
    }

    pub fn stat(&self) -> Res<Stat> {
        let (last, gone) = self.state.with(|s| (s.attr, s.gone));
        let a = match self.attr() {
            Err(_) if gone => last,
            a => a?,
        };
        let mode = match a.kind {
            Kind::Folder => 0o755,
            Kind::File if a.executable => 0o755,
            Kind::File => 0o644,
        };
        Ok(Stat {
            dev: makedev(0, SHARE.number),
            ino: a.ino,
            mode: bits(a.kind) | if a.read_only { mode & !0o222 } else { mode },
            // Nobody has counted the folders in a folder.
            nlink: !gone as u32,
            size: a.size,
            blocks: a.size.div_ceil(512),
            atime: a.mtime,
            mtime: a.mtime,
            ctime: a.mtime,
            ..Stat::default()
        })
    }

    /// Reads from `at` into the frames, which are full of zeros, as far as the file goes. Returns how much.
    pub fn read(&self, at: u64, to: &[Frame]) -> Res<usize> {
        let most = to.len() * PAGE;
        let mut done = 0;
        question(ask::READ, self.handle).with(|e| e.u64(at).u32(most as u32)).put(tell::DATA, most, &mut |mut b| {
            while !b.is_empty() {
                let n = b.len().min(PAGE - done % PAGE);
                to[done / PAGE].store(done % PAGE, &b[..n]);
                (b, done) = (&b[n..], done + n);
            }
        })
    }

    /// Writes at most `MOST_DATA` bytes. The host may take less.
    pub fn write(&self, at: u64, data: &[u8]) -> Res<usize> {
        let q = question(ask::WRITE, self.handle).with(|e| e.u64(at).u32(data.len() as u32));
        self.state.with(|s| s.written = true);
        let n = Question { data, ..q }.answer(tell::WRITTEN, |d| d.u32()).inspect(|_| self.touch())? as usize;
        if n <= data.len() { Ok(n) } else { Err(Errno::EIO) }
    }

    /// Nobody can write to it any more. Must not sleep.
    pub fn close(&self) {
        if self.state.with(|s| core::mem::take(&mut s.written)) {
            NOTES.with(|n| n.queue.push((ask::CLOSE, self.handle)));
            LEFT.store(true, Ordering::Release);
        }
    }

    pub fn truncate(&self, len: u64) -> Res<()> {
        self.state.with(|s| s.written = true);
        question(ask::TRUNCATE, self.handle).with(|e| e.u64(len)).done().inspect(|()| self.touch())
    }

    pub fn sync(&self) -> Res<()> {
        question(ask::SYNC, self.handle).done()
    }

    /// The folder can still be reached by a name.
    fn check(&self) -> Res<()> {
        if self.kind != Kind::Folder {
            return Err(Errno::ENOTDIR);
        }
        if self.state.with(|s| s.gone) { Err(Errno::ENOENT) } else { Ok(()) }
    }

    /// Is `top` this folder, or one above it?
    fn is_in(self: &Arc<Self>, top: &Arc<Entry>) -> bool {
        let mut e = self.clone();
        while !Arc::ptr_eq(&e, top) {
            let Some((up, _)) = e.at() else { return false };
            e = up;
        }
        true
    }

    /// Notes where it is, as the question `known` has told us. The host may have moved folders into each other in a way
    /// that does not fit with what we knew of others. Then these have to be looked up first.
    fn moves(self: &Arc<Self>, dir: &Arc<Entry>, name: &[u8], known: u64) -> Res<()> {
        let same = |s: &mut State| s.at.as_ref().is_some_and(|(d, n)| Arc::ptr_eq(d, dir) && **n == *name);
        if self.kind == Kind::Folder && !self.state.with(same) && dir.is_in(self) {
            return Err(Errno::ELOOP);
        }
        let name = Name::from(name);
        // What was there is dropped when the locks are free again.
        let _old = TABLE.with(|t| {
            let old = self.state.with(|s| {
                (s.at_known, s.gone) = (known, false);
                s.at.replace((dir.clone(), name.clone()))
            });
            if let Some((d, n)) = &old {
                t.strike(d.handle, n, Arc::as_ptr(self));
            }
            t.by_name.insert((dir.handle, name), Arc::downgrade(self));
            old
        });
        Ok(())
    }

    /// Its name is gone. Whoever has it open can go on with it, and nobody else needs it.
    fn leaves(self: &Arc<Self>) {
        let _kept = TABLE.with(|t| {
            self.state.with(|s| {
                s.gone = true;
                if let Some((d, n)) = &s.at {
                    t.strike(d.handle, n, Arc::as_ptr(self));
                }
            });
            t.kept.iter().position(|e| Arc::ptr_eq(e, self)).map(|i| t.kept.swap_remove(i))
        });
    }
}

impl Table {
    /// Forgets a name, if it is still that of this entry.
    fn strike(&mut self, dir: u64, name: &Name, e: *const Entry) {
        let key = (dir, name.clone());
        if self.by_name.get(&key).is_some_and(|w| core::ptr::eq(w.as_ptr(), e)) {
            self.by_name.remove(&key);
        }
    }
}

impl Entry {
    /// Takes it out of the table and gives its handle back. Returns where it was.
    fn end(&mut self) -> Option<(Arc<Entry>, Name)> {
        let me = core::ptr::from_ref(self);
        let state = self.state.get_mut();
        if core::mem::replace(&mut state.ended, true) {
            return None;
        }
        let at = state.at.take();
        TABLE.with(|t| {
            // Another one may have come in its place.
            if t.by_handle.get(&self.handle).is_some_and(|w| core::ptr::eq(w.as_ptr(), me)) {
                t.by_handle.remove(&self.handle);
            }
            if let Some((d, n)) = &at {
                t.strike(d.handle, n, me);
            }
        });
        NOTES.with(|n| {
            n.live -= 1;
            n.queue.push((ask::FORGET, self.handle));
        });
        LEFT.store(true, Ordering::Release);
        at
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        // One after the other: a tree may be deeper than the stack.
        let mut next = self.end();
        while let Some((dir, _)) = next {
            next = Arc::into_inner(dir).and_then(|mut d| d.end());
        }
    }
}

/// The entry for a handle that the host has just given us as the answer to the question `known`.
fn enter(dir: &Arc<Entry>, name: &[u8], (handle, a): (u64, Attr), known: u64, _charge: Charge) -> Res<Arc<Entry>> {
    let there = entry(handle).ok();
    let e = match there {
        Some(e) => {
            NOTES.with(|n| {
                n.queue.push((ask::FORGET, handle));
                n.reserve();
            });
            e
        }
        None => {
            NOTES.with(Notes::expect);
            let new = Arc::new(Entry { handle, kind: a.kind, state: KCell::new(State::new(a, known)), _charge });
            // Somebody else may have asked at the same time and been faster.
            let faster = TABLE.with(|t| {
                let faster = t.by_handle.get(&handle).and_then(Weak::upgrade);
                if faster.is_none() {
                    t.by_handle.insert(handle, Arc::downgrade(&new));
                    t.kept.push(new.clone());
                    if t.kept.len() > t.enough {
                        CROWDED.store(true, Ordering::Release);
                    }
                }
                faster
            });
            faster.unwrap_or(new)
        }
    };
    if e.kind != a.kind || handle == ROOT {
        return Err(Errno::EIO);
    }
    e.learn(a, known);
    e.moves(dir, name, known)?;
    Ok(e)
}

fn given(d: &mut Dec) -> Result<(u64, Attr), Bad> {
    Ok((d.u64()?, attr(d)?))
}

fn look(dir: &Arc<Entry>, name: &[u8]) -> Res<Arc<Entry>> {
    dir.check()?;
    let since = sched::current().began();
    let there = TABLE.with(|t| t.by_name.get(&(dir.handle, name.into())).and_then(Weak::upgrade));
    if let Some(e) = there
        && e.state.with(|s| s.at_known >= since)
    {
        return Ok(e);
    }
    let charge = Charge::object::<Entry>(LINES)?;
    let known = tick();
    let new = question(ask::LOOKUP, dir.handle).with(|e| e.bytes(name)).answer(tell::HANDLE, given)?;
    enter(dir, name, new, known, charge)
}

pub fn find(dir: u64, name: &[u8]) -> Res<(Node, u32)> {
    let e = look(&entry(dir)?, name)?;
    Ok((e.node(), e.kind()))
}

pub fn above(file: u64) -> Res<Node> {
    let e = entry(file)?;
    Ok(e.at().map_or_else(|| e.node(), |(up, _)| up.node()))
}

pub fn name_of(file: u64) -> Res<(Node, Vec<u8>)> {
    let (dir, name) = entry(file)?.at().ok_or(Errno::ENOENT)?;
    Ok((dir.node(), name.to_vec()))
}

pub fn list(dir: u64, cookie: u64, each: &mut Each) -> Res<()> {
    let e = entry(dir)?;
    e.check()?;
    let above = e.at().map_or_else(|| e.dev_ino().1, |(up, _)| up.dev_ino().1);
    if cookie < DOT && !each(b".", e.dev_ino().1, dt_of(S_IFDIR), DOT) || cookie < DOTS && !each(b"..", above, dt_of(S_IFDIR), DOTS) {
        return Ok(());
    }
    let mut after = if cookie <= DOTS { 0 } else { cookie };
    loop {
        let mut body = Vec::new();
        question(ask::READ_DIR, dir).with(|e| e.u64(after)).put(tell::NAMES, 64 << 10, &mut |b| body.extend_from_slice(b))?;
        let mut d = Dec::new(&body);
        let next = d.u64()?;
        for _ in 0..d.u32()? {
            let (name, ino, kind) = (d.bytes()?, d.u64()?, Kind::take(&mut d)?);
            if !is_name(name) || place(name) <= after {
                return Err(Errno::EIO);
            }
            after = place(name);
            if !each(name, ino, dt_of(bits(kind)), after) {
                return Ok(());
            }
        }
        d.end()?;
        if next == 0 {
            return Ok(());
        }
        // It must not go in circles.
        if next < after {
            return Err(Errno::EIO);
        }
        after = next;
    }
}

impl From<Bad> for Errno {
    fn from(_: Bad) -> Errno {
        Errno::EIO
    }
}

/// Makes a file or a folder, the only kinds that there are.
pub fn create(dir: u64, name: &[u8], mode: u32) -> Res<Node> {
    let kind = match mode & S_IFMT {
        S_IFREG => Kind::File,
        S_IFDIR => Kind::Folder,
        _ => return Err(Errno::EPERM),
    };
    let d = entry(dir)?;
    d.check()?;
    let charge = Charge::object::<Entry>(LINES)?;
    let known = tick();
    let new = question(ask::CREATE, dir).with(|e| kind.put(e.bytes(name))).answer(tell::HANDLE, given)?;
    d.touch();
    let e = enter(&d, name, new, known, charge)?;
    if kind == Kind::File && mode & 0o100 != 0 {
        e.set_executable(true)?;
    }
    Ok(e.node())
}

pub fn unlink(dir: u64, name: &[u8], folder: bool) -> Res<()> {
    let d = entry(dir)?;
    let e = look(&d, name)?;
    match e.kind {
        Kind::Folder if !folder => return Err(Errno::EISDIR),
        Kind::File if folder => return Err(Errno::ENOTDIR),
        _ => {}
    }
    question(ask::UNLINK, dir).with(|q| e.kind.put(q.bytes(name))).done()?;
    d.touch();
    e.leaves();
    Ok(())
}

/// The caller has looked after RENAME_NOREPLACE. There is no way to exchange two names on every host.
pub fn rename(from: (u64, &[u8]), to: (u64, &[u8]), flags: u32) -> Res<()> {
    if flags & RENAME_EXCHANGE != 0 {
        return Err(Errno::EINVAL);
    }
    let (a, b) = (entry(from.0)?, entry(to.0)?);
    let src = look(&a, from.1)?;
    let dst = match look(&b, to.1) {
        Ok(e) => Some(e),
        Err(Errno::ENOENT) => None,
        Err(e) => return Err(e),
    };
    if src.kind == Kind::Folder && b.is_in(&src) {
        return Err(Errno::EINVAL);
    }
    if from == to {
        return Ok(());
    }
    let names = |e: Enc| e.bytes(from.1).u64(to.0).bytes(to.1).u8(dst.is_some() as u8);
    question(ask::RENAME, from.0).with(names).done()?;
    a.touch();
    b.touch();
    // Where big and small letters are the same, this may only have changed those.
    if let Some(d) = dst.filter(|d| !Arc::ptr_eq(d, &src)) {
        d.leaves();
    }
    src.touch();
    src.moves(&b, to.1, tick())
}

impl Entry {
    fn set_executable(&self, on: bool) -> Res<()> {
        question(ask::SET_MODE, self.handle).with(|e| e.u8(on as u8)).done().inspect(|()| self.touch())
    }
}

/// The host keeps only one bit of the mode, whether a file is a program, and only the time of the last change.
pub fn set_attr(file: u64, set: &SetAttr) -> Res<()> {
    let e = entry(file)?;
    if [set.uid, set.gid].into_iter().flatten().any(|id| id != 0) {
        return Err(Errno::EPERM);
    }
    if set.opaque.is_some() {
        return Err(Errno::EOPNOTSUPP);
    }
    if let Some(mode) = set.mode
        && e.kind == Kind::File
        && e.attr()?.executable != (mode & 0o100 != 0)
    {
        e.set_executable(mode & 0o100 != 0)?;
    }
    if let Some(t) = set.mtime {
        question(ask::SET_TIME, file).with(|e| e.i64(t)).done()?;
        e.touch();
    }
    Ok(())
}

pub fn statfs() -> Res<StatFs> {
    let q = Question { kind: ask::STAT_FS, head: Enc::frame(), data: &[] };
    let (block, all, free) = q.answer(tell::SPACE, |d| Ok((d.u32()?, d.u64()?, d.u64()?)))?;
    let pages = |n: u64| (n as u128 * block as u128 / PAGE as u128).min(i64::MAX as u128) as u64;
    Ok(StatFs { blocks: pages(all), free_blocks: pages(free), ..StatFs::default() })
}

/// Is the table to be tidied up?
pub fn is_crowded() -> bool {
    CROWDED.load(Ordering::Acquire)
}

/// Throws out entries that nobody uses. While the tree of names is locked for it, nobody can have the number of
/// one of them.
pub fn tidy() {
    CROWDED.store(false, Ordering::Release);
    let _alone = edit();
    loop {
        let idle = TABLE.with(|t| {
            let (idle, used): (Vec<_>, Vec<_>) = core::mem::take(&mut t.kept).into_iter().partition(|e| Arc::strong_count(e) == 1);
            t.enough = IDLE.max(used.len() * 2);
            t.kept = used;
            idle
        });
        // Then the folders that they were in may be idle, too.
        if idle.is_empty() {
            break;
        }
    }
}

const _: () = assert!(super::inode::AT_ONCE <= MOST_DATA as usize);
