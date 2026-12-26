//! File contents: the block tree, reading, writing, cutting and mapping.

use crate::cache::{Core, Kind, Step, Stop, clear, sum_of};
use crate::fs::{Fs, State};
use crate::layout::*;
use crate::log::Mapped;
use crate::types::*;
use alloc::vec::Vec;

const PAGE: u64 = BLOCK as u64;
/// Blocks fetched ahead when a file is read in order.
const AHEAD: u64 = 32;
/// Pages that one look at the cache gives to a reader.
const SOME: usize = 16;

/// Where a file block hangs: in the inode itself, or in one of its trees, with the slot to take
/// in each pointer block on the way down.
enum Place {
    Direct(usize),
    Tree(usize, [usize; TREES]),
}

/// `idx` must be below `FILE_BLOCKS`.
fn place(idx: u64) -> Place {
    let mut i = idx as usize;
    if i < DIRECT {
        return Place::Direct(i);
    }
    i -= DIRECT;
    let (mut t, mut size) = (0, FANOUT);
    while i >= size {
        i -= size;
        t += 1;
        size *= FANOUT;
    }
    let mut slots = [0; TREES];
    for s in slots[..=t].iter_mut().rev() {
        *s = i % FANOUT;
        i /= FANOUT;
    }
    Place::Tree(t, slots)
}

/// What is left of the data for a write.
#[derive(Clone, Copy)]
struct Pieces<'a> {
    parts: &'a [&'a [u8]],
    /// Used up in the first part.
    at: usize,
}

impl Pieces<'_> {
    /// The next bytes, at most `len` and at least one, which must be there.
    fn next(&mut self, len: usize) -> &[u8] {
        while self.at == self.parts[0].len() {
            (self.parts, self.at) = (&self.parts[1..], 0);
        }
        let from = self.at;
        self.at += len.min(self.parts[0].len() - from);
        &self.parts[0][from..self.at]
    }

    fn skip(&mut self, mut len: usize) {
        while len > 0 {
            len -= self.next(len).len();
        }
    }

    fn copy<P: Page>(&mut self, to: &P, mut at: usize, mut len: usize) {
        while len > 0 {
            let part = self.next(len);
            to.copy_in(at, part);
            (at, len) = (at + part.len(), len - part.len());
        }
    }
}

/// What has to go when a file keeps only its first blocks.
#[derive(Default)]
pub(crate) struct Cut {
    pub keep: u64,
    free: Vec<u32>,
    /// Pointer blocks that stay, and the slot from which they are cleared.
    clear: Vec<(u32, usize)>,
    /// Trees that go completely.
    trees: [bool; TREES],
}

impl<P: Page> Core<P> {
    fn pointer(&mut self, table: u32, slot: usize) -> Step<u32> {
        if table == 0 {
            return Ok(0);
        }
        Ok(get32(self.load(table, Kind::Plain)?.bytes(), 4 * slot))
    }

    /// The disk block behind a file block, 0 for a hole.
    pub fn block_of(&mut self, n: &Inode, idx: u64) -> Step<u32> {
        if idx >= FILE_BLOCKS {
            return Ok(0);
        }
        let b = match place(idx) {
            Place::Direct(i) => n.direct[i],
            Place::Tree(t, slots) => {
                let mut b = n.tree[t];
                for slot in &slots[..=t] {
                    b = self.pointer(b, *slot)?;
                }
                b
            }
        };
        if b != 0 && !self.geo.is_data(b) { Err(Errno::EIO.into()) } else { Ok(b) }
    }

    /// Gives a hole a zeroed block, and the tree the pointer blocks it needs for that.
    pub fn fill_hole(&mut self, n: &mut Inode, idx: u64) -> Step<(u32, P)> {
        // Continue after the previous block, so files end up in one piece.
        let goal = match idx.checked_sub(1).map(|i| self.block_of(n, i)) {
            Some(Ok(b)) if b != 0 => b + 1,
            _ => self.next_block,
        };
        let (t, slots) = match place(idx) {
            Place::Direct(i) => {
                let (b, p) = self.alloc_block(goal)?;
                n.direct[i] = b;
                n.blocks += 1;
                return Ok((b, p));
            }
            Place::Tree(t, slots) => (t, slots),
        };
        if n.tree[t] == 0 {
            n.tree[t] = self.alloc_block(goal)?.0;
            n.blocks += 1;
        }
        let mut table = n.tree[t];
        for slot in &slots[..t] {
            let mut next = self.pointer(table, *slot)?;
            if next == 0 {
                next = self.alloc_block(goal)?.0;
                n.blocks += 1;
                self.modify(table, |t| put32(t, 4 * slot, next))?;
            }
            table = next;
        }
        let (b, p) = self.alloc_block(goal)?;
        n.blocks += 1;
        self.modify(table, |x| put32(x, 4 * slots[t], b))?;
        Ok((b, p))
    }

    /// How many of the blocks `idx..idx + count` can be had with the free space there is, if the
    /// holes among them are filled, and how many new blocks that takes, pointer blocks included.
    pub fn affordable(&mut self, n: &Inode, idx: u64, count: u64) -> Step<(u64, u32)> {
        let mut need = 0;
        // The way to the last hole. What it needed is paid for.
        let mut paid: Option<(usize, [usize; TREES])> = None;
        for k in 0..count {
            if self.block_of(n, idx + k)? != 0 {
                continue;
            }
            let before = need;
            need += 1;
            if let Place::Tree(t, slots) = place(idx + k) {
                let mut table = n.tree[t];
                for level in 0..=t {
                    let shared = paid.is_some_and(|(u, s)| u == t && s[..level] == slots[..level]);
                    need += (table == 0 && !shared) as u32;
                    table = if level < t { self.pointer(table, slots[level])? } else { 0 };
                }
                paid = Some((t, slots));
            }
            if need > self.free_blocks {
                return Ok((k, before));
            }
        }
        Ok((count, need))
    }

    /// Pointer blocks missing on the way to a file block.
    pub fn missing_pointers(&mut self, n: &Inode, idx: u64) -> Step<u32> {
        let Place::Tree(t, slots) = place(idx) else { return Ok(0) };
        let mut table = n.tree[t];
        for (level, slot) in slots[..t].iter().enumerate() {
            if table == 0 {
                return Ok((t + 1 - level) as u32);
            }
            table = self.pointer(table, *slot)?;
        }
        Ok((table == 0) as u32)
    }

    /// The cached page that holds the end of the file, its block, and the offset of the end in it.
    /// Bytes after the end are zero on the disk, but a mapping may have put something there.
    fn end_page(&mut self, n: &Inode) -> Step<Option<(P, u32, usize)>> {
        let at = (n.size % PAGE) as usize;
        if at == 0 {
            return Ok(None);
        }
        let b = self.block_of(n, n.size / PAGE)?;
        Ok(self.cached(b).map(|p| (p, b, at)))
    }

    /// Clears what is after the end, before the end moves away from there. While the page is
    /// mapped that may be anything. It then belongs to this change, or a copy of it with stores
    /// from after the change could go home without the change.
    fn leave_end(&mut self, end: Option<(P, u32, usize)>) {
        if let Some((p, b, at)) = end {
            clear(&p, at, BLOCK);
            if self.cache.get(&b).is_some_and(|e| e.owner.is_some()) {
                self.mark(b);
            }
        }
    }

    /// Changes the size, also where mapped pages need it.
    fn resize(&mut self, ino: Ino, n: &mut Inode, size: u64) {
        for idx in [n.size / PAGE, size / PAGE] {
            if let Some(m) = self.mapped.get_mut(&(ino, idx)) {
                m.end = end_in(size, idx);
            }
        }
        n.size = size;
    }

    fn regular(&mut self, ino: Ino) -> Step<Inode> {
        let n = self.inode(ino)?;
        match n.kind() {
            S_IFREG => Ok(n),
            S_IFDIR => Err(Errno::EISDIR.into()),
            _ => Err(Errno::EINVAL.into()),
        }
    }

    // ------------------------------------------------------------ reading

    /// The page of a file block that is not a hole. Asks for the following ones too if `ahead`.
    fn data(&mut self, n: &Inode, idx: u64, b: u32, ahead: bool) -> Step<P> {
        if let Some(p) = self.cached(b) {
            return Ok(p);
        }
        let count = if ahead { self.run_of(n, idx, b) } else { 1 };
        self.load_run(b, count, Kind::Plain)
    }

    /// How many blocks from `b`, which is block `idx` of the file, are worth reading in one go.
    pub fn run_of(&mut self, n: &Inode, idx: u64, b: u32) -> u32 {
        let mut count = 1;
        while count < AHEAD.min(n.span() - idx) {
            let next = b + count as u32;
            // The pointers may not be here. Then this is far enough.
            if !matches!(self.block_of(n, idx + count), Ok(x) if x == next) || !self.is_missing(next) {
                break;
            }
            count += 1;
        }
        count as u32
    }

    /// Whether this file seems to be read in order. Remembers the last few files.
    fn in_order(&mut self, ino: Ino, idx: u64) -> bool {
        if let Some(r) = self.readers.iter_mut().find(|r| r.0 == ino) {
            let seq = idx == r.1 || idx + 1 == r.1;
            r.1 = idx + 1;
            return seq || idx == 0;
        }
        self.readers.rotate_right(1);
        self.readers[0] = (ino, idx + 1);
        idx == 0
    }

    /// Finds the pages with the next bytes to be read, holes as `None`. The first one is needed,
    /// the others only taken if they are here. Says how many bytes they have.
    fn look(&mut self, ino: Ino, off: u64, len: usize, out: &mut [Option<P>; SOME]) -> Step<usize> {
        let n = self.regular(ino)?;
        let end = off.saturating_add(len as u64).min(n.size);
        if off >= end {
            return Ok(0);
        }
        let first = off / PAGE;
        let ahead = self.in_order(ino, first);
        let count = (end.div_ceil(PAGE) - first).min(SOME as u64);
        for k in 0..count {
            let idx = first + k;
            let page = match self.block_of(&n, idx) {
                Ok(0) => Ok(None),
                Ok(b) if k == 0 => self.data(&n, idx, b, ahead).map(Some),
                Ok(b) => self.cached(b).ok_or(Stop::Wait).map(Some),
                Err(e) => Err(e),
            };
            match page {
                Ok(p) => out[k as usize] = p,
                Err(e) if k == 0 => return Err(e),
                Err(_) => return Ok((idx * PAGE - off) as usize),
            }
            if k > 0 {
                self.in_order(ino, idx);
            }
        }
        Ok((end.min((first + count) * PAGE) - off) as usize)
    }

    // ------------------------------------------------------------ writing

    fn write_chunk(&mut self, ino: Ino, off: u64, len: usize, mut data: Pieces) -> Step<usize> {
        let first = off / PAGE;
        let want = (off + len as u64).div_ceil(PAGE) - first;
        let new = want as usize + WRITE_BLOCKS - CHUNK as usize;
        self.begin(new + new.min(self.geo.map_len as usize) + 2, 0)?;
        let mut n = self.regular(ino)?;
        let (count, new) = self.affordable(&n, first, want)?;
        if count == 0 {
            return Err(Errno::ENOSPC.into());
        }
        let end = (off + len as u64).min((first + count) * PAGE);
        // Old contents matter only in the pages at either end that are not covered completely.
        for idx in [first, first + count - 1] {
            let covered = off <= idx * PAGE && end >= (idx + 1) * PAGE;
            let b = self.block_of(&n, idx)?;
            if b != 0 && !covered {
                self.load(b, Kind::Plain)?;
            }
        }
        let mut pages = new as usize;
        for idx in first..first + count {
            let b = self.block_of(&n, idx)?;
            pages += (b != 0 && !self.cache.contains_key(&b)) as usize;
        }
        self.stock(pages)?;
        let old_end = if end > n.size { self.end_page(&n)? } else { None };
        let now = (self.now)();
        self.apply(|core| {
            core.leave_end(old_end);
            for idx in first..first + count {
                let start = (idx * PAGE).max(off);
                let p = match core.block_of(&n, idx)? {
                    0 => core.fill_hole(&mut n, idx)?.1,
                    b => match core.cached(b) {
                        Some(p) => {
                            core.mark(b);
                            p
                        }
                        None => core.fresh(b)?,
                    },
                };
                data.copy(&p, (start % PAGE) as usize, (end.min((idx + 1) * PAGE) - start) as usize);
            }
            let size = n.size.max(end);
            core.resize(ino, &mut n, size);
            n.mtime = now;
            n.ctime = now;
            core.put_inode(ino, &n)
        })?;
        Ok((end - off) as usize)
    }

    // ------------------------------------------------------------ cutting

    /// Finds everything after the first `keep` blocks.
    pub fn plan_cut(&mut self, n: &Inode, keep: u64) -> Step<Cut> {
        let mut c = Cut { keep, ..Default::default() };
        if n.blocks == 0 {
            return Ok(c);
        }
        c.free.extend(n.direct.iter().skip(keep as usize).filter(|&&b| b != 0));
        let mut keep = keep.saturating_sub(DIRECT as u64);
        for t in 0..TREES {
            if n.tree[t] != 0 {
                c.trees[t] = self.cut_table(n.tree[t], t, keep, &mut c)?;
            }
            keep = keep.saturating_sub((FANOUT as u64).pow(t as u32 + 1));
        }
        match c.free.iter().all(|&b| self.geo.is_data(b)) {
            true => Ok(c),
            false => Err(Errno::EIO.into()),
        }
    }

    /// Handles a pointer block with `below` more levels of them under it. Says whether it is left
    /// empty and goes as well.
    fn cut_table(&mut self, table: u32, below: usize, keep: u64, c: &mut Cut) -> Step<bool> {
        // File blocks under each slot.
        let each = (FANOUT as u64).pow(below as u32);
        if keep >= each * FANOUT as u64 {
            return Ok(false);
        }
        let page = self.load(table, Kind::Plain)?;
        let (mut stays, mut cleared) = (false, FANOUT);
        for i in 0..FANOUT {
            let b = get32(page.bytes(), 4 * i);
            if b == 0 {
                continue;
            }
            let keep = keep.saturating_sub(i as u64 * each);
            let gone = if below > 0 {
                self.cut_table(b, below - 1, keep, c)?
            } else {
                if keep == 0 {
                    c.free.push(b);
                }
                keep == 0
            };
            if gone {
                cleared = cleared.min(i);
            } else {
                stays = true;
            }
        }
        if !stays {
            c.free.push(table);
        } else if cleared < FANOUT {
            c.clear.push((table, cleared));
        }
        Ok(!stays)
    }

    /// Removes what `plan_cut` found. The caller stores the inode.
    pub fn apply_cut(&mut self, n: &mut Inode, c: &Cut) -> Step {
        for d in n.direct.iter_mut().skip(c.keep as usize) {
            *d = 0;
        }
        for (root, gone) in n.tree.iter_mut().zip(c.trees) {
            if gone {
                *root = 0;
            }
        }
        for &(table, from) in &c.clear {
            self.modify(table, |t| t[4 * from..].fill(0))?;
        }
        n.blocks = n.blocks.checked_sub(c.free.len() as u32).ok_or(Errno::EIO)?;
        for &b in &c.free {
            self.free_block(b)?;
        }
        Ok(())
    }

    fn truncate(&mut self, ino: Ino, size: u64) -> Step {
        self.begin(self.geo.map_len as usize + 5, 0)?;
        let mut n = self.regular(ino)?;
        let cut = self.plan_cut(&n, size.div_ceil(PAGE))?;
        let old_end = if size > n.size { self.end_page(&n)? } else { None };
        // The part of the last page that is cut off must become zero.
        let last = match size % PAGE {
            0 => 0,
            _ if size >= n.size => 0,
            _ => self.block_of(&n, size / PAGE)?,
        };
        if last != 0 {
            self.load(last, Kind::Plain)?;
        }
        let now = (self.now)();
        self.apply(|core| {
            core.leave_end(old_end);
            if last != 0 {
                let p = core.cached(last).ok_or(Errno::EIO)?;
                core.mark(last);
                clear(&p, (size % PAGE) as usize, BLOCK);
            }
            core.apply_cut(&mut n, &cut)?;
            core.resize(ino, &mut n, size);
            n.mtime = now;
            n.ctime = now;
            core.put_inode(ino, &n)
        })
    }

    // ------------------------------------------------------------ shared mappings

    fn map_shared(&mut self, ino: Ino, idx: u64) -> Step<P> {
        self.begin(9, 4)?;
        let mut n = self.regular(ino)?;
        if idx >= n.span() {
            return Err(Errno::ENXIO.into());
        }
        let (b, p) = match self.block_of(&n, idx)? {
            0 => {
                if self.affordable(&n, idx, 1)?.0 == 0 {
                    return Err(Errno::ENOSPC.into());
                }
                self.apply(|core| {
                    let r = core.fill_hole(&mut n, idx)?;
                    core.put_inode(ino, &n)?;
                    Ok(r)
                })?
            }
            b => (b, self.data(&n, idx, b, false)?),
        };
        // Until the first program can write to it, the page holds only what is saved already or
        // belongs to a transaction. The sum of that is what later stores are found by.
        let end = end_in(n.size, idx);
        let m = self.mapped.entry((ino, idx)).or_insert_with(|| Mapped { block: b, count: 0, end, sum: sum_of(&p, end) });
        m.count += 1;
        self.cache.get_mut(&b).ok_or(Errno::EIO)?.owner = Some((ino, idx));
        Ok(p)
    }

    fn unmap_shared(&mut self, ino: Ino, idx: u64, page: &P) -> Step {
        let Some(m) = self.mapped.get(&(ino, idx)) else { return Ok(()) };
        let (b, end) = (m.block, m.end);
        let Some(e) = self.cache.get(&b) else { return Ok(()) };
        if !core::ptr::eq(e.page.bytes(), page.bytes()) {
            return Ok(());
        }
        if m.count == 1 {
            // The mapping may have changed the page since the last commit, and from here on
            // nobody looks for that. Another version may be on its way to the disk.
            let closing = self.closing.as_ref().is_some_and(|t| t.dirty.contains(&b));
            if self.state == State::Good && (closing || m.sum != sum_of(page, end)) {
                self.prepare(1, 0)?;
                self.mark(b);
                self.open.touched.insert(ino);
            }
            // An ordinary page has nothing after the end of the file.
            clear(page, end, BLOCK);
            self.mapped.remove(&(ino, idx));
            if let Some(e) = self.cache.get_mut(&b) {
                e.owner = None;
            }
        } else if let Some(m) = self.mapped.get_mut(&(ino, idx)) {
            m.count -= 1;
        }
        Ok(())
    }
}

/// Bytes of page `idx` that are before the end of the file.
fn end_in(size: u64, idx: u64) -> usize {
    size.saturating_sub(idx * PAGE).min(PAGE) as usize
}

impl<H: Host, D: Disk<H::Page>> Fs<H, D> {
    /// Reads up to the end of the file and says how much.
    pub fn read(&self, ino: Ino, off: u64, buf: &mut [u8]) -> Res<usize> {
        let mut done = 0;
        while done < buf.len() {
            let Some(at) = off.checked_add(done as u64) else { break };
            let mut pages = [const { None }; SOME];
            let len = match self.run(|core| core.look(ino, at, buf.len() - done, &mut pages)) {
                Ok(0) => break,
                Ok(len) => len,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            };
            // Copied without the lock. The references keep the pages, even if the file is cut.
            let mut from = (at % PAGE) as usize;
            let mut rest = &mut buf[done..done + len];
            for page in &pages {
                let (part, others) = rest.split_at_mut(rest.len().min(BLOCK - from));
                match page {
                    Some(p) => p.copy_out(from, part),
                    None => part.fill(0),
                }
                (from, rest) = (0, others);
            }
            done += len;
        }
        if buf.is_empty() {
            self.run(|core| core.regular(ino))?;
        }
        Ok(done)
    }

    /// The cache page behind page `idx` of a file, for read-only mapping. `None` is a hole and
    /// `ENXIO` means past the end. While the page is part of the file this is always the same
    /// one, and once a call that cut it off has returned, it is not given out again.
    pub fn page(&self, ino: Ino, idx: u64) -> Res<Option<H::Page>> {
        self.run(|core| {
            let n = core.regular(ino)?;
            if idx >= n.span() {
                return Err(Errno::ENXIO.into());
            }
            match core.block_of(&n, idx)? {
                0 => Ok(None),
                b => core.data(&n, idx, b, true).map(Some),
            }
        })
    }

    /// The pages from `idx` on, like [`page`](Self::page), as far as they are cached. Says for
    /// how many it knows. Does not wait for the disk.
    pub fn pages(&self, ino: Ino, idx: u64, out: &mut [Option<H::Page>]) -> usize {
        let mut core = self.core.lock();
        let Ok(n) = core.regular(ino) else { return 0 };
        let count = n.span().saturating_sub(idx).min(out.len() as u64);
        for k in 0..count {
            let page = match core.block_of(&n, idx + k) {
                Ok(0) => None,
                Ok(b) => match core.cached(b) {
                    Some(p) => Some(p),
                    None => return k as usize,
                },
                Err(_) => return k as usize,
            };
            out[k as usize] = page;
        }
        count as usize
    }

    /// Writes and says how much. Short when space runs out part way. `data` may be in pages of
    /// this very file, and may change meanwhile.
    pub fn write(&self, ino: Ino, off: u64, data: &[u8]) -> Res<usize> {
        self.write_pieces(ino, off, &[data])
    }

    /// `write` with data that is not in one piece.
    pub fn write_pieces(&self, ino: Ino, off: u64, data: &[&[u8]]) -> Res<usize> {
        let total: usize = data.iter().map(|d| d.len()).sum();
        let mut data = Pieces { parts: data, at: 0 };
        let room = |at: u64| (CHUNK * PAGE - at % PAGE).min((FILE_BLOCKS * PAGE).saturating_sub(at));
        if total == 0 || room(off) == 0 {
            self.run(|core| {
                core.writable()?;
                core.regular(ino)
            })?;
        }
        let mut done = 0;
        while done < total {
            let at = off.checked_add(done as u64).ok_or(Errno::EFBIG)?;
            let len = (total - done).min(room(at) as usize);
            let r = if len == 0 { Err(Errno::EFBIG) } else { self.run(|core| core.write_chunk(ino, at, len, data)) };
            match r {
                Ok(n) => {
                    done += n;
                    data.skip(n);
                    if n < len {
                        break;
                    }
                }
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// Sets the size, cutting or adding zeros.
    pub fn truncate(&self, ino: Ino, size: u64) -> Res {
        self.run(|core| {
            core.writable()?;
            core.regular(ino)?;
            if size > FILE_BLOCKS * PAGE {
                return Err(Errno::EFBIG.into());
            }
            core.truncate(ino, size)
        })
    }

    /// The cache page for a writable shared mapping. Fills a hole. Counted: each call needs one
    /// [`unmap_shared`](Self::unmap_shared). `ENXIO` means past the end.
    pub fn map_shared(&self, ino: Ino, idx: u64) -> Res<H::Page> {
        self.run(|core| core.map_shared(ino, idx))
    }

    /// Ends one writable mapping, when nobody can store through it any more. Does nothing when
    /// `page` is no longer this file's page.
    pub fn unmap_shared(&self, ino: Ino, idx: u64, page: &H::Page) {
        // An error means that the filesystem has failed, and then nothing is saved any more.
        let _ = self.run(|core| core.unmap_shared(ino, idx, page));
    }
}
