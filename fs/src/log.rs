//! The redo log: commit, checkpoint and recovery. See docs/FS.md, section 3.

use crate::cache::{Core, Guard, clear, sum_of};
use crate::crc::copy_sum;
use crate::fs::{Fs, Recovery, State};
use crate::layout::*;
use crate::types::*;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Blocks per request when moving many.
const BATCH: usize = 64;

/// Uncommitted changes older than this are committed by `maintain`.
const OLD_NS: i64 = 1_000_000_000;

/// Changes that become permanent together.
pub(crate) struct Txn {
    /// Its number, one more than that of the transaction before.
    pub seq: u64,
    pub dirty: BTreeSet<u32>,
    /// Blocks that belong to nothing any more, but have a copy in the log from before.
    pub freed: BTreeSet<u32>,
    /// Inodes that changed.
    pub touched: BTreeSet<Ino>,
    /// When the first change was made.
    pub since: i64,
}

impl Txn {
    pub fn new(seq: u64) -> Txn {
        Txn { seq, dirty: BTreeSet::new(), freed: BTreeSet::new(), touched: BTreeSet::new(), since: 0 }
    }
    /// Whether the newest committed contents of a block are no longer the cached ones.
    fn changes(&self, b: u32) -> bool {
        self.dirty.contains(&b) || self.freed.contains(&b)
    }
}

/// The newest committed copy of a block that is not at home yet.
pub(crate) struct Logged {
    seq: u64,
    /// Where it is, counted from the start of the log.
    at: u32,
}

/// What the log on the disk holds.
pub(crate) struct Log {
    /// Where the oldest transaction that still counts starts, counted from the start of the log.
    pub tail: u32,
    /// Blocks from there to the end of the newest.
    pub used: u32,
    /// Number of the transaction at `tail`.
    pub seq: u64,
    /// Number of the newest log head on the disk.
    pub turn: u64,
}

/// A page some program can write to directly.
pub(crate) struct Mapped {
    pub block: u32,
    /// Mappings of it.
    pub count: u32,
    /// Bytes before the end of the file.
    pub end: usize,
    /// Checksum of what is known to be saved, or to be on its way there.
    pub sum: u32,
}

/// Pages that belong to the task with the role, so that writing to the disk takes no memory and
/// nobody changes what is being written.
pub(crate) struct Buffers<P> {
    /// For `committing`: the first block, the commit block, and a copy of each changed block.
    txn: P,
    seal: P,
    copies: Vec<P>,
    /// For `homing`.
    head: P,
    batch: Vec<P>,
}

impl<P: Page> Buffers<P> {
    pub fn new(most: usize) -> Res<Self> {
        let page = || P::zeroed().ok_or(Errno::ENOMEM);
        let pages = |n| (0..n).map(|_| page()).collect::<Res<Vec<P>>>();
        Ok(Buffers { txn: page()?, seal: page()?, copies: pages(most)?, head: page()?, batch: pages(BATCH.min(most))? })
    }
}

impl<P: Page> Core<P> {
    /// Copies a block as it should be saved: a mapped page without what is after the end of the file.
    fn save(&self, b: u32, to: &P) -> Res {
        let e = self.cache.get(&b).ok_or(Errno::EIO)?;
        to.copy_from(&e.page);
        if let Some(m) = e.owner.and_then(|o| self.mapped.get(&o)) {
            clear(to, m.end, BLOCK);
        }
        Ok(())
    }

    fn room(&self) -> u32 {
        self.geo.log_len - self.log.used
    }

    /// Where the next transaction goes.
    fn log_end(&self) -> u32 {
        (self.log.tail + self.log.used) % self.geo.log_len
    }
}

impl<H: Host, D: Disk<H::Page>> Fs<H, D> {
    // ------------------------------------------------------------ waiting for the disk

    /// Stands for every change made so far.
    pub fn ticket(&self) -> Ticket {
        let core = self.core.lock();
        Ticket(match &core.closing {
            _ if !core.open.dirty.is_empty() => core.open.seq,
            Some(t) => t.seq,
            None => core.done,
        })
    }

    /// Returns when the changes that a ticket stands for are permanent. The first task to come
    /// writes them. Those that come meanwhile wait, and one of them writes for all of them next.
    pub fn settle(&self, t: Ticket) -> Res {
        loop {
            let mut core = self.core.lock();
            if core.done >= t.0 {
                return Ok(());
            }
            match core.state {
                State::Failed => return Err(Errno::EIO),
                State::Closed => return Ok(()),
                State::Good => {}
            }
            if core.committing {
                let seen = self.progress.seen();
                drop(core);
                self.progress.wait(seen);
                continue;
            }
            core.committing = true;
            let r = self.commit(core);
            let mut core = self.core.lock();
            core.committing = false;
            if r.is_err() {
                // `closing` stays, so that nothing in it is dropped from the cache.
                core.state = State::Failed;
            }
            drop(core);
            self.progress.raise();
            r?;
        }
    }

    // ------------------------------------------------------------ commit

    /// Closes the open transaction and writes it. Only for the task that is `committing`.
    fn commit(&self, mut core: Guard<'_, H>) -> Res {
        let g = core.geo;
        let next = Txn::new(core.open.seq + 1);
        let t = core::mem::replace(&mut core.open, next);
        let seq = t.seq;
        let copies = &self.buffers.copies[..t.dirty.len()];
        let mut blocks = Vec::with_capacity(copies.len());
        let mut saved = Ok(());
        for (&b, to) in t.dirty.iter().zip(copies) {
            saved = saved.and(core.save(b, to));
            blocks.push(b);
        }
        core.closing = Some(t);
        drop(core);
        saved?;

        let len = blocks.len() as u32 + 2;
        let start = self.make_room(len)?;
        let at = |i: usize| (g.log_start + (start + i as u32) % g.log_len) as u64;
        let list: Vec<(u32, u32)> = blocks.iter().zip(copies).map(|(b, p)| (*b, copy_sum(p.bytes()))).collect();
        // SAFETY: these pages are for the committing task alone.
        let (txn, seal) = unsafe { (self.buffers.txn.bytes_mut(), self.buffers.seal.bytes_mut()) };
        encode_txn(&g.uuid, seq, H::now(), list.iter().copied(), txn);
        encode_commit(txn, seal);
        let body = core::iter::once(&self.buffers.txn).chain(copies);
        let body: Vec<(u64, H::Page)> = body.enumerate().map(|(i, p)| (at(i), p.clone())).collect();
        // The copies must be there before the commit block says so, and that must be there before
        // anybody hears of it, or anything goes home.
        self.disk.write(&body)?;
        self.disk.flush()?;
        self.disk.write(&[(at(body.len()), self.buffers.seal.clone())])?;
        self.disk.flush()?;

        let mut core = self.core.lock();
        let t = core.closing.take().ok_or(Errno::EIO)?;
        for b in &t.freed {
            core.logged.remove(b);
        }
        for (i, (b, sum)) in list.into_iter().enumerate() {
            core.logged.insert(b, Logged { seq, at: (start + 1 + i as u32) % g.log_len });
            if let Some(owner) = core.cache.get(&b).and_then(|e| e.owner)
                && let Some(m) = core.mapped.get_mut(&owner)
            {
                m.sum = sum;
            }
        }
        core.log.used += len;
        core.done = seq;
        let full = core.log.used > g.log_len / 2 && !core.homing;
        drop(core);
        if full {
            H::nudge();
        }
        Ok(())
    }

    /// Waits until the log has room for `len` more blocks, and says where.
    fn make_room(&self, len: u32) -> Res<u32> {
        loop {
            let core = self.core.lock();
            if core.room() >= len {
                return Ok(core.log_end());
            }
            // The closing transaction is not in the log yet, so this can empty it.
            self.go_home(core)?;
        }
    }

    // ------------------------------------------------------------ checkpoint

    /// Copies everything committed home, or waits for the task that is doing it.
    fn go_home(&self, mut core: Guard<'_, H>) -> Res {
        if core.state == State::Failed {
            return Err(Errno::EIO);
        }
        if core.homing {
            let seen = self.progress.seen();
            drop(core);
            self.progress.wait(seen);
            return Ok(());
        }
        core.homing = true;
        drop(core);
        let r = self.write_home();
        let mut core = self.core.lock();
        core.homing = false;
        if r.is_err() {
            core.state = State::Failed;
        }
        drop(core);
        self.progress.raise();
        r
    }

    /// Moves the start of the log to where it ends now. Transactions may be added meanwhile. Only
    /// for the task that is `homing`.
    fn write_home(&self) -> Res {
        let (g, done, used, tail, turn) = {
            let core = self.core.lock();
            (core.geo, core.done, core.log.used, core.log_end(), core.log.turn + 1)
        };
        if used == 0 {
            return Ok(());
        }
        let mut from = 0;
        loop {
            let mut out: Vec<(u64, H::Page)> = Vec::with_capacity(BATCH);
            let mut from_log = Vec::new();
            let core = self.core.lock();
            // What has been committed again since the start is after the new start of the log.
            let old = core.logged.range(from..).filter(|(_, l)| l.seq <= done);
            for ((&b, l), page) in old.zip(&self.buffers.batch) {
                let changed = core.open.changes(b) || core.closing.as_ref().is_some_and(|t| t.changes(b));
                // Stores through a mapping leave no trace. One that is undone before anybody
                // looks for it must not be what remains at home.
                let mapped = core.cache.get(&b).is_some_and(|e| e.owner.is_some());
                if changed || mapped || core.save(b, page).is_err() {
                    from_log.push((l.at, page.clone()));
                }
                out.push((b as u64, page.clone()));
                from = b + 1;
            }
            drop(core);
            if out.is_empty() {
                break;
            }
            for (at, page) in from_log {
                self.disk.read((g.log_start + at) as u64, &[page])?;
            }
            self.disk.write(&out)?;
        }
        self.disk.flush()?;
        // Everything is home. Only when the disk knows that may the place in the log be used again.
        let h = Head { turn, seq: done + 1, tail };
        // SAFETY: the page is for the homing task alone.
        h.encode(&g.uuid, unsafe { self.buffers.head.bytes_mut() });
        self.disk.write(&[((HEADS + (turn % 2) as u32) as u64, self.buffers.head.clone())])?;
        self.disk.flush()?;

        let mut core = self.core.lock();
        core.log = Log { tail, used: core.log.used - used, seq: done + 1, turn };
        core.logged.retain(|_, l| l.seq > done);
        Ok(())
    }

    /// Commits and copies home everything that has changed before.
    pub fn checkpoint(&self) -> Res {
        self.sync()?;
        let done = self.core.lock().done;
        loop {
            let core = self.core.lock();
            if core.state == State::Closed || core.log.used == 0 || core.log.seq > done {
                return Ok(());
            }
            self.go_home(core)?;
        }
    }

    /// `checkpoint`, after which changes are refused with `EROFS`.
    pub fn unmount(&self) -> Res {
        loop {
            self.clear_leaving()?;
            self.checkpoint()?;
            let mut core = self.core.lock();
            if core.open.dirty.is_empty() && core.closing.is_none() && core.log.used == 0 && !core.homing {
                core.state = State::Closed;
                return Ok(());
            }
        }
    }

    // ------------------------------------------------------------ saving

    /// Finds the pages that programs have changed through mappings, of one file or of all, and
    /// adds them to the open transaction. Stores leave no trace, so this compares checksums.
    fn sweep(&self, only: Option<Ino>) -> Res {
        let (mut from, last) = match only {
            Some(ino) => ((ino, 0), (ino, u64::MAX)),
            None => ((0, 0), (Ino::MAX, u64::MAX)),
        };
        loop {
            let core = self.core.lock();
            if core.state != State::Good {
                return Ok(());
            }
            let mut found = Vec::new();
            let mut more = false;
            for (&at, m) in core.mapped.range(from..=last) {
                from = (at.0, at.1 + 1);
                if core.open.dirty.contains(&m.block) {
                    continue;
                }
                found.push((at, core.cache.get(&m.block).ok_or(Errno::EIO)?.page.clone(), m.end));
                if found.len() == 16 {
                    more = true;
                    break;
                }
            }
            drop(core);
            for (at, page, end) in found {
                self.sweep_page(at, sum_of(&page, end))?;
            }
            if !more {
                return Ok(());
            }
        }
    }

    /// Adds one mapped page to the open transaction, unless what it was found to hold is saved.
    fn sweep_page(&self, at: (Ino, u64), sum: u32) -> Res {
        loop {
            let mut core = self.core.lock();
            let Some(m) = core.mapped.get(&at) else { return Ok(()) };
            let block = m.block;
            // Something else may be on its way to the disk.
            let closing = core.closing.as_ref().is_some_and(|t| t.dirty.contains(&block));
            if core.state != State::Good || core.open.dirty.contains(&block) || m.sum == sum && !closing {
                return Ok(());
            }
            if core.open.dirty.len() < core.most {
                core.note(block);
                core.open.touched.insert(at.0);
                return Ok(());
            }
            let seq = core.open.seq;
            drop(core);
            self.settle(Ticket(seq))?;
        }
    }

    /// Makes a file or directory permanent, everything else that changed before along with it.
    pub fn fsync(&self, ino: Ino) -> Res {
        self.sweep(Some(ino))?;
        let core = self.core.lock();
        if core.state == State::Failed {
            return Err(Errno::EIO);
        }
        let touched = |t: &&Txn| t.touched.contains(&ino);
        let Some(seq) = Some(&core.open).filter(touched).or(core.closing.as_ref().filter(touched)).map(|t| t.seq) else {
            return Ok(());
        };
        drop(core);
        self.settle(Ticket(seq))
    }

    /// Makes everything permanent.
    pub fn sync(&self) -> Res {
        self.sweep(None)?;
        if self.core.lock().state == State::Failed {
            return Err(Errno::EIO);
        }
        self.settle(self.ticket())
    }

    /// For a background task, once a second and after each [`Host::nudge`]: commits when the
    /// oldest uncommitted change is over a second old, and empties the log when it is half full.
    /// Cheap otherwise.
    pub fn maintain(&self) -> Res {
        self.clear_leaving()?;
        let now = H::now();
        let mut core = self.core.lock();
        if core.state != State::Good {
            return Ok(());
        }
        // The clock may have been set back.
        core.open.since = core.open.since.min(now);
        core.mapped_seen = core.mapped_seen.min(now);
        let old = !core.open.dirty.is_empty() && now - core.open.since >= OLD_NS;
        let look = !core.mapped.is_empty() && now - core.mapped_seen >= OLD_NS;
        if look {
            core.mapped_seen = now;
        }
        let seq = core.open.seq;
        drop(core);
        if look {
            self.sync()?;
        } else if old {
            self.settle(Ticket(seq))?;
        }
        let core = self.core.lock();
        if core.log.used > core.geo.log_len / 2 { self.go_home(core) } else { Ok(()) }
    }
}

/// Brings home blocks up to date from the log and starts the log afresh. With `look` nothing is written,
/// and EROFS says that something would have to be.
pub(crate) fn recover<P: Page, D: Disk<P>>(disk: &D, g: &Geometry, look: bool) -> Res<(Log, Recovery)> {
    let page = || P::zeroed().ok_or(Errno::ENOMEM);
    let head = {
        let two = [page()?, page()?];
        disk.read(HEADS as u64, &two)?;
        let heads = two.iter().filter_map(|p| Head::decode(p.bytes(), g));
        heads.max_by_key(|h| h.turn).ok_or(Errno::EIO)?
    };
    let mut newest: BTreeMap<u32, P> = BTreeMap::new();
    let (mut at, mut used, mut seq) = (head.tail, 0, head.seq);
    let mut report = Recovery::default();
    let (first, last) = (page()?, page()?);
    // One transaction at a time, up to the first that was not committed.
    while used < g.log_len {
        disk.read((g.log_start + at) as u64, core::slice::from_ref(&first))?;
        let Some(n) = decode_txn(first.bytes(), g, seq) else { break };
        let len = n as u32 + 2;
        if len > g.log_len - used {
            break;
        }
        disk.read((g.log_start + (at + len - 1) % g.log_len) as u64, core::slice::from_ref(&last))?;
        if !commits(last.bytes(), first.bytes()) {
            break;
        }
        let mut pages = Vec::with_capacity(n);
        let mut from = (at + 1) % g.log_len;
        while pages.len() < n {
            let run = (n - pages.len()).min((g.log_len - from) as usize).min(BATCH);
            let start = pages.len();
            for _ in 0..run {
                pages.push(page()?);
            }
            disk.read((g.log_start + from) as u64, &pages[start..])?;
            from = (from + run as u32) % g.log_len;
        }
        for (i, p) in pages.into_iter().enumerate() {
            let (home, sum) = txn_copy(first.bytes(), i);
            // The copies were on the disk before the commit block was written. So no power cut can
            // do this, and going on without them would lose changes that were called permanent.
            if copy_sum(p.bytes()) != sum || home < g.map_start || home >= g.blocks - 1 {
                return Err(Errno::EIO);
            }
            newest.insert(home, p);
        }
        at = (at + len) % g.log_len;
        used += len;
        seq += 1;
        report.transactions += 1;
    }
    report.blocks = newest.len() as u32;
    if look {
        let log = Log { tail: head.tail, used, seq, turn: head.turn };
        return if newest.is_empty() { Ok((log, report)) } else { Err(Errno::EROFS) };
    }
    let mut out = Vec::with_capacity(BATCH.min(newest.len()));
    while let Some((b, p)) = newest.pop_first() {
        out.push((b as u64, p));
        if out.len() == BATCH || newest.is_empty() {
            disk.write(&out)?;
            out.clear();
        }
    }
    if report.blocks > 0 {
        disk.flush()?;
    }
    // Skip far enough ahead that no remains of an unfinished transaction can ever fit.
    let h = Head { turn: head.turn + 1, seq: seq + g.log_len as u64 + 1, tail: 0 };
    // SAFETY: the page is ours alone.
    h.encode(&g.uuid, unsafe { first.bytes_mut() });
    disk.write(&[((HEADS + (h.turn % 2) as u32) as u64, first)])?;
    disk.flush()?;
    Ok((Log { tail: 0, used: 0, seq: h.seq, turn: h.turn }, report))
}
