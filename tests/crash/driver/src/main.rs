//! Runs lists of calls on the real filesystem crate, on a disk image in a file, and reports
//! every write, every flush and every call, in the order in which they began and ended.
//!
//! `crash-driver format IMAGE` makes a filesystem on the file.
//! `crash-driver run IMAGE THREADS SEED [PAGES]` mounts it and reads calls from standard input.
//! Each thread makes its own calls. With more than one there is another that does what the
//! kernel does in the background. SEED decides how they take turns, see `turns.rs`. With PAGES
//! there is no memory for more pages than that, except to repeat a call that failed for want of
//! it. Such a call must not have changed anything.
//!
//! A call is a u32 thread number from 0 on, a u32 number of fields and then each field as u32
//! length and bytes (little endian). The report on standard output:
//!
//! ```text
//! W u32 id, u64 block, 4096 bytes    a block is being written; one id for all of a request
//! w u32 id                           that request has ended
//! F / f u32 id                       a flush begins / ends
//! G u64 block                        a block was read
//! C u32 thread                       its next call begins
//! R u32 thread, i32 errno            and has returned
//! N                                  a call ran out of memory and is repeated
//! X u32 length, bytes                something the thread read is wrong
//! ```
mod turns;

use ondol_fs::*;
use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Pages in use, and how many there may be.
static LIVE: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Calls that are being repeated. While there are any, nobody is refused a page.
static SPOILT: AtomicUsize = AtomicUsize::new(0);

#[repr(C, align(4096))]
struct Raw(UnsafeCell<[u8; BLOCK]>);

impl Drop for Raw {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

// SAFETY: who may look at the contents and who may change them is for the filesystem to say.
unsafe impl Send for Raw {}
unsafe impl Sync for Raw {}

#[derive(Clone)]
struct Frame(Arc<Raw>);

impl Page for Frame {
    fn zeroed() -> Option<Self> {
        if LIVE.load(Ordering::Relaxed) >= MOST.load(Ordering::Relaxed) && SPOILT.load(Ordering::Relaxed) == 0 {
            return None;
        }
        LIVE.fetch_add(1, Ordering::Relaxed);
        Some(Frame(Arc::new(Raw(UnsafeCell::new([0; BLOCK])))))
    }
    fn bytes(&self) -> &[u8; BLOCK] {
        // SAFETY: one thread runs at a time, and no reference is kept across a write.
        unsafe { &*self.0.0.get() }
    }
    unsafe fn bytes_mut(&self) -> &mut [u8; BLOCK] {
        // SAFETY: the caller promises that nobody else is looking.
        unsafe { &mut *self.0.0.get() }
    }
    fn copy_in(&self, at: usize, from: &[u8]) {
        turns::maybe();
        // SAFETY: one thread runs at a time, and `from` may be in this page.
        unsafe { std::ptr::copy(from.as_ptr(), self.0.0.get().cast::<u8>().add(at), from.len()) };
        turns::maybe();
    }
    fn copy_out(&self, at: usize, to: &mut [u8]) {
        turns::maybe();
        to.copy_from_slice(&self.bytes()[at..at + to.len()]);
        turns::maybe();
    }
    fn copy_from(&self, from: &Self) {
        self.copy_in(0, from.bytes());
    }
    fn refs(&self) -> u32 {
        Arc::strong_count(&self.0) as u32
    }
}

/// The system around the filesystem.
struct System;

impl Host for System {
    type Page = Frame;
    type Lock<T: Send + 'static> = turns::Lock<T>;
    type Event = turns::Event;
    /// Never the same time twice, so that every call leaves its own mark.
    fn now() -> i64 {
        CLOCK.fetch_add(1000, Ordering::Relaxed)
    }
    fn nudge() {
        NUDGED.store(true, Ordering::Relaxed);
    }
}

static CLOCK: AtomicI64 = AtomicI64::new(1_700_000_000_000_000_000);
static NUDGED: AtomicBool = AtomicBool::new(false);

impl<T: Send> ondol_fs::Lock<T> for turns::Lock<T> {
    type Guard<'a>
        = turns::Guard<'a, T>
    where
        T: 'a;
    fn new(value: T) -> Self {
        turns::Lock::new(value)
    }
    fn lock(&self) -> turns::Guard<'_, T> {
        turns::Lock::lock(self)
    }
}

impl Event for turns::Event {
    fn new() -> Self {
        turns::Event::new()
    }
    fn seen(&self) -> u64 {
        turns::Event::seen(self)
    }
    fn wait(&self, seen: u64) {
        turns::Event::wait(self, seen);
    }
    fn raise(&self) {
        turns::Event::raise(self);
    }
}

static REPORT: Mutex<Option<BufWriter<std::io::Stdout>>> = Mutex::new(None);

fn report(kind: u8, fields: &[&[u8]]) {
    let mut lock = REPORT.lock().unwrap();
    let out = lock.get_or_insert_with(|| BufWriter::new(std::io::stdout()));
    out.write_all(&[kind]).and_then(|_| fields.iter().try_for_each(|f| out.write_all(f))).unwrap();
}

static REQUESTS: AtomicU32 = AtomicU32::new(0);

struct Image {
    file: File,
    blocks: u64,
    /// Blocks being read or written: how many read it, or -1.
    busy: Mutex<HashMap<u64, i32>>,
}

impl Image {
    /// The driver may assume that no two requests touch the same block, unless both only read.
    fn begin(&self, blocks: impl Iterator<Item = u64>, write: bool) {
        let mut busy = self.busy.lock().unwrap();
        for block in blocks {
            let users = busy.entry(block).or_insert(0);
            assert!(*users == 0 || *users > 0 && !write, "two requests at a time for block {block}");
            *users += if write { -1 } else { 1 };
        }
    }
    fn end(&self, blocks: impl Iterator<Item = u64>) {
        let mut busy = self.busy.lock().unwrap();
        for block in blocks {
            let users = busy.get_mut(&block).unwrap();
            *users -= users.signum();
        }
    }
}

/// How many turns a request takes at most. Some disks are slow and some are fast.
static SLOW: AtomicU64 = AtomicU64::new(0);

/// A request takes its time, and others get on with their work.
fn transfer() {
    turns::sleep(turns::random(SLOW.load(Ordering::Relaxed)));
}

impl Disk<Frame> for Image {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&self, at: u64, pages: &[Frame]) -> Result<(), Io> {
        let all = at..at + pages.len() as u64;
        self.begin(all.clone(), false);
        let early = turns::random(2) == 0;
        if !early {
            transfer();
        }
        for (block, page) in (at..).zip(pages) {
            // SAFETY: the page was handed over to be filled.
            self.file.read_exact_at(unsafe { page.bytes_mut() }, block * BLOCK as u64).map_err(|_| Io)?;
            report(b'G', &[&block.to_le_bytes()]);
        }
        if early {
            transfer();
        }
        self.end(all);
        Ok(())
    }
    fn write(&self, pages: &[(u64, Frame)]) -> Result<(), Io> {
        self.begin(pages.iter().map(|p| p.0), true);
        let id = REQUESTS.fetch_add(1, Ordering::Relaxed).to_le_bytes();
        for (block, page) in pages {
            assert!(*block < self.blocks, "write to block {block} of {}", self.blocks);
            self.file.write_all_at(page.bytes(), block * BLOCK as u64).map_err(|_| Io)?;
            report(b'W', &[&id, &block.to_le_bytes(), page.bytes()]);
        }
        transfer();
        for (block, page) in pages {
            let mut now = [0; BLOCK];
            self.file.read_exact_at(&mut now, block * BLOCK as u64).map_err(|_| Io)?;
            assert!(now == *page.bytes(), "block {block} was changed while it was being written");
        }
        self.end(pages.iter().map(|p| p.0));
        report(b'w', &[&id]);
        Ok(())
    }
    fn flush(&self) -> Result<(), Io> {
        let id = REQUESTS.fetch_add(1, Ordering::Relaxed).to_le_bytes();
        report(b'F', &[&id]);
        transfer();
        report(b'f', &[&id]);
        Ok(())
    }
}

type Real = Fs<System, Image>;
type Call = Vec<Vec<u8>>;

fn find(fs: &Real, path: &[u8]) -> Res<Ino> {
    path.split(|&c| c == b'/').filter(|n| !n.is_empty()).try_fold(ROOT, |dir, name| Ok(fs.lookup(dir, name)?.0))
}

fn parent<'a>(fs: &Real, path: &'a [u8]) -> Res<(Ino, &'a [u8])> {
    let cut = path.iter().rposition(|&c| c == b'/').ok_or(Errno::EINVAL)?;
    Ok((find(fs, &path[..cut])?, &path[cut + 1..]))
}

fn number(field: &[u8]) -> u64 {
    std::str::from_utf8(field).unwrap().parse().unwrap()
}

/// What a thread has open, and what it has mapped.
#[derive(Default)]
struct Mine {
    open: HashMap<Vec<u8>, Ino>,
    mapped: Vec<(Ino, u64, Frame)>,
    /// The same for the files that everybody quarrels over. Each entry keeps its file open.
    held: Vec<(Ino, Option<(u64, Frame)>)>,
}

/// Held from looking a name up until the call that needs it is made, as the kernel does.
static NAMES: turns::Door = turns::Door::new();

/// The data of a write as the kernel hands it over: cut where the pages of a program end, which
/// is seldom where the pages of the file do.
fn pieces(data: &[u8]) -> Vec<&[u8]> {
    let (first, rest) = data.split_at(data.len().min(4096 - data.len() % 4096));
    [first].into_iter().chain(rest.chunks(4096)).collect()
}

/// Calls on files that all threads create, delete, rename, cut and write to at will. Nobody can
/// say which of them succeed, but none may fail for a reason that has to do with the disk.
fn quarrel(fs: &Real, mine: &mut Mine, call: &[Vec<u8>]) -> Res {
    let arg = |i: usize| call[i].as_slice();
    let named = |change: &dyn Fn() -> Res| {
        fs.settle(NAMES.within(|| change().map(|()| fs.ticket()))?)
    };
    let opened = || {
        NAMES.within(|| {
            let ino = find(fs, arg(1))?;
            fs.open(ino).map(|()| ino)
        })
    };
    let during = |work: &mut dyn FnMut(Ino) -> Res| {
        let ino = opened()?;
        let result = work(ino);
        fs.close(ino)?;
        result
    };
    let result = match arg(0) {
        b"create" => named(&|| fs.create(ROOT, &arg(1)[1..], S_IFREG | 0o644, 0, 0, 0).map(drop)),
        b"unlink" => named(&|| fs.unlink(ROOT, &arg(1)[1..])),
        b"link" => named(&|| fs.link(find(fs, arg(1))?, ROOT, &arg(2)[1..])),
        b"rename" => named(&|| fs.rename(ROOT, &arg(1)[1..], ROOT, &arg(2)[1..], 0)),
        b"write" => during(&mut |ino| fs.write_pieces(ino, number(arg(2)), &pieces(arg(3))).map(drop)),
        b"truncate" => during(&mut |ino| fs.truncate(ino, number(arg(2)))),
        b"fsync" => during(&mut |ino| fs.fsync(ino)),
        b"read" => during(&mut |ino| fs.read(ino, number(arg(2)), &mut [0; 30_000]).map(drop)),
        b"hold" => opened().map(|ino| mine.held.push((ino, None))),
        b"map" => opened().and_then(|ino| match fs.map_shared(ino, number(arg(2))) {
            Ok(frame) => {
                mine.held.push((ino, Some((number(arg(2)), frame))));
                Ok(())
            }
            Err(why) => fs.close(ino).and(Err(why)),
        }),
        // Also into a page that has been cut off the file meanwhile.
        b"store" => {
            for (_, frame) in mine.held.iter().filter_map(|h| h.1.as_ref()) {
                frame.copy_in(number(arg(1)) as usize, arg(2));
            }
            Ok(())
        }
        b"release" if mine.held.is_empty() => Ok(()),
        b"release" => {
            let (ino, page) = mine.held.remove(number(arg(1)) as usize % mine.held.len());
            if let Some((page, frame)) = page {
                fs.unmap_shared(ino, page, &frame);
            }
            fs.close(ino)
        }
        other => panic!("no such call: {}", String::from_utf8_lossy(other)),
    };
    match result {
        Err(Errno::ENOENT | Errno::EEXIST | Errno::ENXIO) => Ok(()),
        other => other,
    }
}

fn call(fs: &Real, mine: &mut Mine, call: &Call) -> Res {
    let arg = |i: usize| call[i].as_slice();
    if arg(0) == b"quarrel" {
        return quarrel(fs, mine, &call[1..]);
    }
    let Mine { open, mapped, .. } = mine;
    match arg(0) {
        b"create" => {
            let (dir, name) = parent(fs, arg(1))?;
            let mode = call.get(2).map_or(0o644, |m| number(m) as u32);
            fs.create(dir, name, S_IFREG | mode, 0, 0, 0)?;
            fs.settle(fs.ticket())
        }
        b"mkdir" => {
            let (dir, name) = parent(fs, arg(1))?;
            fs.mkdir(dir, name, call.get(2).map_or(0o755, |m| number(m) as u32), 0, 0)?;
            fs.settle(fs.ticket())
        }
        b"symlink" => {
            let (dir, name) = parent(fs, arg(1))?;
            fs.symlink(dir, name, arg(2), 0, 0)?;
            fs.settle(fs.ticket())
        }
        b"link" => {
            let ino = find(fs, arg(1))?;
            let (dir, name) = parent(fs, arg(2))?;
            fs.link(ino, dir, name)?;
            fs.settle(fs.ticket())
        }
        b"unlink" => {
            let (dir, name) = parent(fs, arg(1))?;
            fs.unlink(dir, name)?;
            fs.settle(fs.ticket())
        }
        b"rmdir" => {
            let (dir, name) = parent(fs, arg(1))?;
            fs.rmdir(dir, name)?;
            fs.settle(fs.ticket())
        }
        b"rename" => {
            let (from, old) = parent(fs, arg(1))?;
            let (to, new) = parent(fs, arg(2))?;
            fs.rename(from, old, to, new, 0)?;
            fs.settle(fs.ticket())
        }
        b"write" => {
            // An open file can be written after its last name is gone.
            let ino = open.get(arg(1)).copied().map_or_else(|| find(fs, arg(1)), Ok)?;
            let (mut at, mut data) = (number(arg(2)), arg(3));
            while !data.is_empty() {
                let n = fs.write_pieces(ino, at, &pieces(data))?;
                (at, data) = (at + n as u64, &data[n..]);
            }
            Ok(())
        }
        b"truncate" => {
            let ino = find(fs, arg(1))?;
            fs.truncate(ino, number(arg(2)))
        }
        b"chmod" => {
            let ino = find(fs, arg(1))?;
            fs.set_attr(ino, &SetAttr { mode: Some(number(arg(2)) as u32), ..Default::default() })
        }
        b"open" => {
            let ino = find(fs, arg(1))?;
            open.insert(arg(1).to_vec(), ino);
            fs.open(ino)
        }
        b"close" => {
            fs.close(open[arg(1)])?;
            open.remove(arg(1));
            Ok(())
        }
        b"fsync" => {
            let ino = find(fs, arg(1))?;
            fs.fsync(ino)
        }
        b"sync" => fs.sync(),
        b"check" => {
            // Nobody else changes this file, so it must be as this thread left it.
            let ino = open.get(arg(1)).copied().map_or_else(|| find(fs, arg(1)), Ok)?;
            // Its page of the mapped file is at `from`, and may be followed by those of others.
            let (from, size) = (number(arg(2)), number(arg(3)));
            let most = if arg(1) == b"/mapped" { BLOCK - from as usize % BLOCK } else { usize::MAX };
            let (mut data, mut part) = (Vec::new(), vec![0; 20_000]);
            loop {
                let len = part.len().min(most - data.len());
                let n = fs.read(ino, from + data.len() as u64, &mut part[..len])?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&part[..n]);
            }
            if data.len() as u64 != size || crc32(&data) as u64 != number(arg(4)) {
                let what = format!("{} does not read as it was written", String::from_utf8_lossy(arg(1)));
                report(b'X', &[&(what.len() as u32).to_le_bytes(), what.as_bytes()]);
            }
            Ok(())
        }
        b"map" => {
            let (ino, page) = (find(fs, arg(1))?, number(arg(2)));
            mapped.push((ino, page, fs.map_shared(ino, page)?));
            Ok(())
        }
        b"store" => {
            let (at, page) = (number(arg(2)) as usize, number(arg(2)) / BLOCK as u64);
            let (_, _, frame) = mapped.iter().find(|m| m.1 == page).unwrap();
            frame.copy_in(at % BLOCK, arg(3));
            Ok(())
        }
        b"unmap" => {
            let which = mapped.iter().position(|m| m.1 == number(arg(2))).unwrap();
            let (ino, page, frame) = mapped.remove(which);
            fs.unmap_shared(ino, page, &frame);
            Ok(())
        }
        b"maintain" => fs.maintain(),
        b"unmount" => fs.unmount(),
        other => panic!("no such call: {}", String::from_utf8_lossy(other)),
    }
}

/// The same as `zlib.crc32` of Python.
fn crc32(data: &[u8]) -> u32 {
    static TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let (mut value, mut bit) = (i as u32, 0);
            while bit < 8 {
                value = value >> 1 ^ (0xEDB8_8320 * (value & 1));
                bit += 1;
            }
            table[i] = value;
            i += 1;
        }
        table
    };
    !data.iter().fold(!0, |crc, &byte| crc >> 8 ^ TABLE[(crc as u8 ^ byte) as usize])
}

/// The calls of each thread.
fn calls(threads: usize) -> Vec<Vec<Call>> {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut rest = input.as_slice();
    let word = |rest: &mut &[u8]| {
        let (head, tail) = rest.split_at(4);
        *rest = tail;
        u32::from_le_bytes(head.try_into().unwrap()) as usize
    };
    let mut all = vec![Vec::new(); threads];
    while !rest.is_empty() {
        let (thread, count) = (word(&mut rest), word(&mut rest));
        all[thread].push(
            (0..count)
                .map(|_| {
                    let length = word(&mut rest);
                    let (field, tail) = rest.split_at(length);
                    rest = tail;
                    field.to_vec()
                })
                .collect(),
        );
    }
    all
}

/// Makes one call after the other, and reports each.
fn work(fs: &Real, number: usize, calls: &[Call]) {
    let id = (number as u32).to_le_bytes();
    let mut mine = Mine::default();
    for one in calls {
        report(b'C', &[&id]);
        let mut result = call(fs, &mut mine, one);
        if result == Err(Errno::ENOMEM) {
            report(b'N', &[]);
            SPOILT.fetch_add(1, Ordering::Relaxed);
            result = call(fs, &mut mine, one);
            SPOILT.fetch_sub(1, Ordering::Relaxed);
        }
        report(b'R', &[&id, &result.err().map_or(0, |e| e.0).to_le_bytes()]);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let file = File::options().read(true).write(true).open(&args[2]).unwrap();
    let blocks = file.metadata().unwrap().len() / BLOCK as u64;
    let disk = Image { file, blocks, busy: Mutex::default() };
    let count = |i: usize, or| args.get(i).map_or(or, |n| n.parse().unwrap());
    let (threads, seed, most) = (count(3, 1), count(4, 0), count(5, usize::MAX));
    turns::fail_together();
    turns::start(threads + 1, seed as u64);
    SLOW.store([10, 40, 400][turns::random(3) as usize], Ordering::Relaxed);
    if args[1] == "format" {
        format::<Frame, _>(&disk, &Format { uuid: *b"crash test disk.", now: System::now(), journal: None, inodes: None })
            .unwrap();
        return;
    }
    // The mount and the end are calls of the last thread, which has no others.
    let last = (threads as u32).to_le_bytes();
    report(b'C', &[&last]);
    let mounted = Real::mount(disk, Limits { cache_pages: most.min(4096) });
    report(b'R', &[&last, &mounted.as_ref().err().map_or(0, |e| e.0).to_le_bytes()]);
    if let Ok((fs, _)) = mounted {
        let (calls, left) = (calls(threads), AtomicUsize::new(threads));
        let finished = AtomicBool::new(false);
        MOST.store(LIVE.load(Ordering::Relaxed).saturating_add(most), Ordering::Relaxed);
        std::thread::scope(|scope| {
            for (i, mine) in calls.iter().enumerate() {
                let (fs, left, finished) = (&fs, &left, &finished);
                turns::thread(scope, i + 1, move || {
                    work(fs, i, mine);
                    if left.fetch_sub(1, Ordering::Relaxed) == 1 {
                        finished.store(true, Ordering::Relaxed);
                    }
                });
            }
            if threads > 1 {
                turns::thread(scope, threads + 1, || {
                    while !finished.load(Ordering::Relaxed) {
                        turns::sleep(turns::random(400));
                        if !NUDGED.swap(false, Ordering::Relaxed) {
                            CLOCK.fetch_add(turns::random(2_000_000_000) as i64, Ordering::Relaxed);
                        }
                        fs.maintain().unwrap();
                        // What the kernel does when memory runs low.
                        match turns::random(8) {
                            0 => fs.checkpoint().unwrap(),
                            1 | 2 => drop(fs.shrink(turns::random(50) as usize)),
                            _ => {}
                        }
                    }
                });
            }
            turns::leave();
        });
        if threads > 1 && calls.iter().any(|mine| !mine.is_empty()) {
            // Now everything has to be there.
            turns::start(0, 0);
            report(b'C', &[&last]);
            let result = fs.sync();
            report(b'R', &[&last, &result.err().map_or(0, |e| e.0).to_le_bytes()]);
        }
        // The power goes now: nothing is unmounted.
        std::mem::forget(fs);
    }
    REPORT.lock().unwrap().as_mut().unwrap().flush().unwrap();
}
