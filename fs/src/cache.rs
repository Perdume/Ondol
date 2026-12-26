//! What is in memory, and the rules that make an operation all-or-nothing there.
//!
//! [`Core`] is everything behind the filesystem's lock. Nobody waits for the disk with it. An
//! operation first plans: it looks at what it needs and may fail freely, because it has changed
//! nothing yet. If something is missing it says what, in a [`Stop`]. [`Fs::run`] then lets go of
//! the lock, gets it, and starts the operation from the beginning. Once the plan is complete the
//! operation applies the change without letting go, touching only cached blocks and pages set
//! aside by `begin`, so it cannot run out of anything half way.

use crate::crc::Sum;
use crate::fs::{Fs, State};
use crate::hints::Hints;
use crate::layout::*;
use crate::log::{Log, Logged, Mapped, Txn};
use crate::types::*;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Pages dropped at a time.
const HANDFUL: usize = 64;

/// Attempts to free memory before an operation gives up.
const TRIES: u32 = 3;

pub(crate) struct Entry<P> {
    pub page: P,
    /// Looked at since the last round of `evict`.
    used: bool,
    /// The file page this is, while programs can write to it directly.
    pub owner: Option<(Ino, u64)>,
}

/// How to tell whether a block read from the disk is intact.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    /// File contents and pointer blocks carry no checksum at home.
    Plain,
    Table,
    Dir(Ino),
}

/// Why an operation cannot go on.
pub(crate) enum Stop {
    /// It is over.
    Errno(Errno),
    /// These blocks are not cached. The ones after the first are only expected to be useful.
    Read { at: u32, count: u32, kind: Kind },
    /// Another task is reading a block that it needs.
    Wait,
    /// The open transaction has no room.
    Full,
    /// It needs this many zeroed pages.
    Pages(usize),
    /// There is no memory, and nothing that can be dropped at once.
    Memory,
    /// Files wait for being removed, and could give their space.
    Leaving,
}

impl From<Errno> for Stop {
    fn from(e: Errno) -> Stop {
        Stop::Errno(e)
    }
}

/// Result of a step of an operation.
pub(crate) type Step<T = ()> = Result<T, Stop>;

/// What an operation keeps from one attempt to the next.
pub(crate) struct Kit<P> {
    /// Pages read for it. Holding on to them keeps them in the cache, so each attempt gets further.
    pins: Vec<P>,
    /// Zeroed pages.
    spare: Vec<P>,
    /// It has already tried to remove the files that are waiting for it.
    cleared: bool,
}

impl<P> Kit<P> {
    pub const fn new() -> Self {
        Kit { pins: Vec::new(), spare: Vec::new(), cleared: false }
    }
}

/// Everything behind the lock.
pub(crate) struct Core<P> {
    pub now: fn() -> i64,
    pub geo: Geometry,
    pub state: State,
    /// Pages to keep.
    pub limit: usize,
    /// Most blocks in a transaction.
    pub most: usize,

    pub cache: BTreeMap<u32, Entry<P>>,
    /// Where the next round of `evict` starts.
    hand: u32,
    /// Blocks being read, and who reads them. When a block is freed or taken anew meanwhile, its
    /// entry goes, and the reader throws away what it got.
    reading: BTreeMap<u32, u64>,
    reads: u64,
    /// Belongs to the operation that has the lock.
    pub kit: Kit<P>,
    /// Most blocks the open transaction may have when the current operation is done.
    allowed: usize,

    /// Collects changes.
    pub open: Txn,
    /// On its way to the log.
    pub closing: Option<Txn>,
    /// The newest transaction that is on the disk.
    pub done: u64,
    /// Committed, but not at home yet.
    pub logged: BTreeMap<u32, Logged>,
    pub log: Log,
    /// Some task is writing `closing`.
    pub committing: bool,
    /// Some task is copying committed blocks home.
    pub homing: bool,
    /// File pages in writable shared mappings.
    pub mapped: BTreeMap<(Ino, u64), Mapped>,
    pub mapped_seen: i64,

    /// The block bitmap, always cached.
    pub map: Vec<P>,
    pub free_blocks: u32,
    pub next_block: u32,
    /// One bit per inode, set when free.
    pub free_inodes: Vec<u64>,

    /// Users of inodes.
    pub users: BTreeMap<Ino, u32>,
    /// Closed for the last time but not looked at yet.
    pub leaving: Vec<Ino>,
    /// Tasks that are removing one of them.
    pub removing: u32,
    /// Files read lately and the page expected next.
    pub readers: [(Ino, u64); 8],
    pub hints: Hints,
}

/// Clears part of a page that programs may have mapped.
pub(crate) fn clear<P: Page>(p: &P, from: usize, to: usize) {
    static ZEROS: [u8; BLOCK] = [0; BLOCK];
    p.copy_in(from, &ZEROS[..to - from]);
}

/// The checksum that a copy of a page would get, with nothing after `end`.
pub(crate) fn sum_of<P: Page>(p: &P, end: usize) -> u32 {
    let mut sum = Sum::new();
    let mut piece = [0; 256];
    for at in (0..BLOCK).step_by(piece.len()) {
        let have = end.saturating_sub(at).min(piece.len());
        p.copy_out(at, &mut piece[..have]);
        piece[have..].fill(0);
        sum.add(&piece);
    }
    sum.end()
}

impl<P: Page> Core<P> {
    pub fn new(geo: Geometry, log: Log, limits: Limits, now: fn() -> i64) -> Self {
        let most = geo.max_txn().min(limits.cache_pages / 4).max(geo.largest_operation());
        Core {
            now,
            geo,
            state: State::Good,
            limit: limits.cache_pages,
            most,
            cache: BTreeMap::new(),
            hand: 0,
            reading: BTreeMap::new(),
            reads: 0,
            kit: Kit::new(),
            allowed: 0,
            open: Txn::new(log.seq),
            closing: None,
            done: log.seq - 1,
            logged: BTreeMap::new(),
            log,
            committing: false,
            homing: false,
            mapped: BTreeMap::new(),
            mapped_seen: 0,
            map: Vec::new(),
            free_blocks: 0,
            next_block: geo.data_start,
            free_inodes: alloc::vec![0; geo.inodes.div_ceil(64) as usize],
            users: BTreeMap::new(),
            leaving: Vec::new(),
            hints: Hints::new(),
            removing: 0,
            readers: [(0, 0); 8],
        }
    }

    // ------------------------------------------------------------ operations

    /// Whether changes are possible at all.
    pub fn writable(&self) -> Res {
        if self.state == State::Good { Ok(()) } else { Err(Errno::EROFS) }
    }

    /// Starts a change that dirties at most `blocks` blocks and adds at most `pages` new ones.
    /// Comes before everything else in an operation: this is where old pages are dropped, and
    /// those that the plan looks at must stay. Files whose removal had to wait go first, so that
    /// their space counts as free.
    pub fn begin(&mut self, blocks: usize, pages: usize) -> Step {
        self.writable()?;
        if !self.leaving.is_empty() && !self.kit.cleared {
            return Err(Stop::Leaving);
        }
        self.prepare(blocks, pages)
    }

    /// `begin` without the removals.
    pub fn prepare(&mut self, blocks: usize, pages: usize) -> Step {
        self.writable()?;
        debug_assert!(blocks <= self.most);
        if self.open.dirty.len() + blocks > self.most {
            return Err(Stop::Full);
        }
        while self.kit.spare.len() < pages {
            let p = self.blank().ok_or(Stop::Memory)?;
            self.kit.spare.push(p);
        }
        self.allowed = self.open.dirty.len() + blocks;
        Ok(())
    }

    /// Ends a plan that knows how many new blocks there will be. Making many pages takes longer
    /// than all the rest, so it is done without the lock. Making one or two is less work than
    /// starting again. Nothing is dropped for them, because the plan may have looked at it.
    pub fn stock(&mut self, pages: usize) -> Step {
        let mut missing = pages.saturating_sub(self.kit.spare.len());
        while (1..=2).contains(&missing) {
            self.kit.spare.push(P::zeroed().ok_or(Stop::Pages(pages))?);
            missing -= 1;
        }
        if missing > 0 { Err(Stop::Pages(pages)) } else { Ok(()) }
    }

    /// Runs the second half of an operation. An error here means the plan was wrong and memory
    /// can no longer be trusted, so nothing more may reach the disk.
    pub fn apply<T>(&mut self, change: impl FnOnce(&mut Self) -> Step<T>) -> Step<T> {
        change(self).map_err(|_| {
            self.state = State::Failed;
            Stop::Errno(Errno::EIO)
        })
    }

    // ------------------------------------------------------------ blocks

    /// The page of a block, if cached.
    pub fn cached(&mut self, b: u32) -> Option<P> {
        let e = self.cache.get_mut(&b)?;
        e.used = true;
        Some(e.page.clone())
    }

    /// The page of a block. If it is not here, that is also the reason to stop.
    pub fn load(&mut self, b: u32, kind: Kind) -> Step<P> {
        self.load_run(b, 1, kind)
    }

    /// `load`, expecting that the blocks after it will be needed too.
    pub fn load_run(&mut self, b: u32, count: u32, kind: Kind) -> Step<P> {
        match self.cached(b) {
            Some(p) => Ok(p),
            None if self.reading.contains_key(&b) => Err(Stop::Wait),
            None => Err(Stop::Read { at: b, count, kind }),
        }
    }

    /// Whether a block would have to be read from the disk.
    pub fn is_missing(&self, b: u32) -> bool {
        !self.cache.contains_key(&b) && !self.reading.contains_key(&b)
    }

    fn insert(&mut self, b: u32, page: P) {
        self.cache.insert(b, Entry { page, used: true, owner: None });
    }

    /// Puts a zeroed page in place of whatever the block held.
    pub fn fresh(&mut self, b: u32) -> Step<P> {
        debug_assert!(!self.kit.spare.is_empty(), "an operation added more blocks than it announced");
        let p = self.kit.spare.pop().or_else(P::zeroed).ok_or(Stop::Memory)?;
        self.reading.remove(&b);
        self.insert(b, p.clone());
        self.mark(b);
        Ok(p)
    }

    /// Records that a cached block changed.
    pub fn mark(&mut self, b: u32) {
        self.note(b);
        debug_assert!(self.open.dirty.len() <= self.allowed, "an operation changed more blocks than it announced");
    }

    /// `mark` outside operations.
    pub fn note(&mut self, b: u32) {
        if self.open.dirty.is_empty() {
            self.open.since = (self.now)();
        }
        self.open.dirty.insert(b);
    }

    /// Changes a cached block that no program can see.
    pub fn modify<T>(&mut self, b: u32, change: impl FnOnce(&mut Block) -> T) -> Step<T> {
        let p = self.cached(b).ok_or(Errno::EIO)?;
        self.mark(b);
        // SAFETY: such pages are only used with the lock held, and `change` sees nothing else
        // of the filesystem.
        Ok(change(unsafe { p.bytes_mut() }))
    }

    /// Forgets a block that no longer belongs to anything. Its page may live on in a mapping.
    pub fn forget(&mut self, b: u32) {
        if let Some(owner) = self.cache.remove(&b).and_then(|e| e.owner) {
            self.mapped.remove(&owner);
        }
        self.reading.remove(&b);
        self.open.dirty.remove(&b);
        // Until this is committed, a power cut brings back the file it belonged to. So a committed
        // copy must still go home, and that copy is now only in the log.
        if self.logged.contains_key(&b) || self.closing.as_ref().is_some_and(|t| t.dirty.contains(&b)) {
            self.open.freed.insert(b);
        }
    }

    // ------------------------------------------------------------ memory

    /// A zeroed page. When memory is short, old pages have to give way.
    pub fn blank(&mut self) -> Option<P> {
        loop {
            match P::zeroed() {
                None if self.evict(HANDFUL, usize::MAX) > 0 => {}
                p => return p,
            }
        }
    }

    /// Keeps the cache near its limit, a few pages at a time.
    fn trim(&mut self) {
        let over = self.cache.len().saturating_sub(self.limit);
        if over > 0 {
            self.evict(over.min(HANDFUL), HANDFUL + 4 * over.min(4 * HANDFUL));
        }
    }

    /// Whether the only copy of the contents that counts is the one at home. Whoever else has a
    /// reference may be about to use the page; new ones are only given out with the lock held.
    fn is_spare_copy(&self, b: u32, e: &Entry<P>) -> bool {
        e.page.refs() == 1
            && e.owner.is_none()
            && !self.open.dirty.contains(&b)
            && !self.closing.as_ref().is_some_and(|t| t.dirty.contains(&b))
            && !self.logged.contains_key(&b)
    }

    /// Drops up to `count` pages that can be read back from home and have not been used since the
    /// hand passed them the last time. Looks at no more than `look`, and goes round twice at most.
    pub fn evict(&mut self, count: usize, look: usize) -> usize {
        let look = look.min(2 * self.cache.len());
        let (mut gone, mut looked) = (0, 0);
        while gone < count && looked < look {
            let mut drop = [0; HANDFUL];
            let (mut n, mut last) = (0, None);
            for (&b, e) in self.cache.range(self.hand..).take(HANDFUL.min(look - looked)) {
                last = Some(b);
                looked += 1;
                if !e.used && gone + n < count && self.is_spare_copy(b, e) {
                    drop[n] = b;
                    n += 1;
                }
            }
            let Some(last) = last else {
                if self.hand == 0 {
                    break;
                }
                self.hand = 0;
                continue;
            };
            for (_, e) in self.cache.range_mut(self.hand..=last) {
                e.used = false;
            }
            for b in &drop[..n] {
                self.cache.remove(b);
            }
            gone += n;
            self.hand = last + 1;
        }
        gone
    }

    /// Whether writing things home would make pages free.
    fn has_unwritten(&self) -> bool {
        self.log.used > 0 || !self.open.dirty.is_empty() || self.closing.is_some()
    }
}

impl<H: Host, D: Disk<H::Page>> Fs<H, D> {
    /// Runs an operation. See the top of this file.
    pub(crate) fn run<T>(&self, mut work: impl FnMut(&mut Core<H::Page>) -> Step<T>) -> Res<T> {
        let mut kit = Kit::new();
        let mut tries = 0;
        loop {
            let mut core = self.core.lock();
            core.trim();
            core.kit = kit;
            let r = work(&mut core);
            kit = core::mem::replace(&mut core.kit, Kit::new());
            match r {
                Ok(v) => return Ok(v),
                Err(Stop::Errno(e)) => return Err(e),
                Err(Stop::Read { at, count, kind }) => {
                    if self.fetch(core, at, count, kind, &mut kit)? {
                        continue;
                    }
                }
                Err(Stop::Wait) => {
                    let seen = self.progress.seen();
                    drop(core);
                    self.progress.wait(seen);
                    continue;
                }
                Err(Stop::Full) => {
                    let seq = core.open.seq;
                    drop(core);
                    self.settle(Ticket(seq))?;
                    continue;
                }
                Err(Stop::Pages(count)) => {
                    drop(core);
                    if self.fill(&mut kit.spare, count) {
                        continue;
                    }
                }
                Err(Stop::Leaving) => {
                    drop(core);
                    kit.cleared = true;
                    self.clear_leaving()?;
                    continue;
                }
                Err(Stop::Memory) => drop(core),
            }
            // Out of memory. What waits to be written home can make room.
            tries += 1;
            if tries > TRIES || !self.core.lock().has_unwritten() {
                return Err(Errno::ENOMEM);
            }
            self.checkpoint()?;
        }
    }

    /// Makes zeroed pages until there are `count`. When memory is short, old pages have to give way.
    fn fill(&self, pages: &mut Vec<H::Page>, count: usize) -> bool {
        while pages.len() < count {
            match H::Page::zeroed() {
                Some(p) => pages.push(p),
                None if self.core.lock().evict(HANDFUL, usize::MAX) > 0 => {}
                None => return false,
            }
        }
        true
    }

    /// Reads blocks into the cache, without the lock. False if there is no page for the first.
    fn fetch(&self, mut core: Guard<'_, H>, at: u32, count: u32, kind: Kind, kit: &mut Kit<H::Page>) -> Res<bool> {
        let mut pages = Vec::with_capacity(count as usize);
        while pages.len() < count as usize {
            let Some(p) = core.blank() else { break };
            pages.push(p);
        }
        if pages.is_empty() {
            return Ok(false);
        }
        core.reads += 1;
        let me = core.reads;
        let blocks = at..at + pages.len() as u32;
        core.reading.extend(blocks.clone().map(|b| (b, me)));
        let first_inode = |b: u32| (b - core.geo.table_start) * INODES_PER_BLOCK + 1;
        let table = if matches!(kind, Kind::Table) { first_inode(at) } else { 0 };
        drop(core);

        let done = self.disk.read(at as u64, &pages);
        let good = |i: usize, p: &H::Page| {
            done.is_ok()
                && match kind {
                    Kind::Plain => true,
                    Kind::Table => table_block_ok(table + i as u32 * INODES_PER_BLOCK, p.bytes()),
                    Kind::Dir(ino) => dir_block_ok(ino, p.bytes()),
                }
        };
        let good: Vec<bool> = pages.iter().enumerate().map(|(i, p)| good(i, p)).collect();

        let mut core = self.core.lock();
        let mut bad = false;
        for ((b, p), good) in blocks.zip(pages).zip(good) {
            if core.reading.get(&b) != Some(&me) {
                continue;
            }
            core.reading.remove(&b);
            if good {
                core.insert(b, p.clone());
                if b == at {
                    kit.pins.push(p);
                }
            } else if b == at {
                bad = true;
            }
        }
        drop(core);
        self.progress.raise();
        if bad { Err(Errno::EIO) } else { Ok(true) }
    }

    /// Frames held by the cache.
    pub fn cached_pages(&self) -> usize {
        self.core.lock().cache.len()
    }

    /// Those of them that cannot be given back at once: in use, not yet home, or mapped.
    pub fn dirty_pages(&self) -> usize {
        let core = self.core.lock();
        core.cache.iter().filter(|(b, e)| !core.is_spare_copy(**b, e)).count()
    }

    /// Gives back up to `pages` clean frames, and says how many. Never waits for the disk. The second answer:
    /// would there be more after a `checkpoint`?
    pub fn give_back(&self, pages: usize) -> (usize, bool) {
        let mut core = self.core.lock();
        (core.evict(pages, usize::MAX), core.has_unwritten())
    }

    /// `give_back`, writing dirty pages home if that is not enough.
    pub fn shrink(&self, pages: usize) -> usize {
        let (freed, more) = self.give_back(pages);
        if freed >= pages || !more || self.checkpoint().is_err() {
            return freed;
        }
        freed + self.give_back(pages - freed).0
    }
}

/// The lock on the filesystem, held.
pub(crate) type Guard<'a, H> = <<H as Host>::Lock<Core<<H as Host>::Page>> as Lock<Core<<H as Host>::Page>>>::Guard<'a>;
