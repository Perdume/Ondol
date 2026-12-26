//! `mmfuzz.c` once more, operation by operation, on the simulated machine. The same seed has to
//! give the same text as the C program gives on Linux.

use crate::fake::errno::{Errno, Res};
use crate::fake::drivers::Partition;
use crate::fake::frame;
use crate::fake::paging;
use crate::fake::sync;
use crate::fake::vfs::{File, Inode, MapKind, Place};
use crate::fake::{proc, sched};
use crate::mm::reclaim;
use crate::mm::swap;
use crate::mm::space::{Access, Limits, Space};
use crate::mm::user::Uio;
use crate::syscall::mem;
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::Arc;

pub const P: i64 = 4096;
pub const N: i64 = 64;
const FP: i64 = 16;
pub const ARENA: i64 = 0x2000_0000_0000;

const NONE: i64 = 0;
const R: i64 = 1;
const RW: i64 = 3;
const SHARED: i64 = 1;
const PRIVATE: i64 = 2;
const FIXED: i64 = 0x10;
const ANON: i64 = 0x20;

pub fn sys(f: fn([u64; 6]) -> Res<u64>, a: [i64; 6]) -> i64 {
    match f(a.map(|x| x as u64)) {
        Ok(v) => v as i64,
        Err(e) => -i64::from(e.0),
    }
}
fn ret(r: Res<usize>) -> i64 {
    r.map_or_else(|e| -i64::from(e.0), |n| n as i64)
}

pub fn space() -> Arc<Space> {
    sched::current().space()
}

/// What the processor does for a load or store of the program: translate, fault, try again.
pub fn touch(va: u64, write: bool) -> Result<*mut u8, i64> {
    for _ in 0..3 {
        if let Some(pa) = paging::translate(va, write, false) {
            return Ok(pa as *mut u8);
        }
        let how = if write { Access::Write } else { Access::Read };
        if let Err(f) = space().fault(va, how) {
            return Err(i64::from(f.signo * 1000 + f.si_code));
        }
    }
    panic!("the fault at {va:#x} does not end");
}
pub fn load(va: i64) -> i64 {
    match touch(va as u64, false) {
        // SAFETY: `touch` only gives addresses of live frames.
        Ok(p) => i64::from(unsafe { p.read() }),
        Err(e) => -e,
    }
}
pub fn store(va: i64, v: u8) -> i64 {
    match touch(va as u64, true) {
        Ok(p) => {
            // SAFETY: as above, and mapped writable.
            unsafe { p.write(v) };
            0
        }
        Err(e) => -e,
    }
}

/// read(2) and write(2) on a file the way the kernel does them: pin, then file system, then copy.
pub fn pread(i: &Inode, va: i64, len: i64, off: i64) -> Res<usize> {
    let mut u = Uio::from_buf(&space(), va as u64, len as usize, true)?;
    let mut off = off as u64;
    while off < i.size() {
        let part = (4096 - off % 4096).min(i.size() - off) as usize;
        match u.next(part) {
            Ok(Some(mut p)) => {
                let mut data = vec![0; p.len()];
                let n = i.read_at(off, &mut data);
                p.store(0, &data[..n]);
                u.back(p.len() - n);
                off += n as u64;
            }
            Ok(None) => break,
            Err(e) if u.done() == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(u.done())
}
pub fn pwrite(i: &Inode, va: i64, len: i64, off: i64) -> Res<usize> {
    let mut u = Uio::from_buf(&space(), va as u64, len as usize, false)?;
    let mut off = off as u64;
    loop {
        match u.next((4096 - off % 4096) as usize) {
            Ok(Some(p)) => match i.write_at(off, p.slice()) {
                Ok(()) => off += p.len() as u64,
                Err(e) if u.done() == p.len() => return Err(e),
                Err(_) => return Ok(u.done() - p.len()),
            },
            Ok(None) => return Ok(u.done()),
            Err(e) if u.done() == 0 => return Err(e),
            Err(_) => return Ok(u.done()),
        }
    }
}

pub struct Fuzz {
    pub rs: u64,
    hash: u64,
    depth: usize,
    step: usize,
    fpages: [i64; 2],
    tag: [u64; N as usize],
    filed: [bool; N as usize],
    next_tag: u64,
    pipe: VecDeque<u8>,
    pub files: [Arc<Place>; 2],
    pub out: String,
    /// Look at everything after every operation.
    pub audit: bool,
    /// Dice for swapping between the operations, if there is a swap disk.
    pub swap: Option<u64>,
}

/// Turns on a swap disk of so many pages, and swaps something out whenever somebody sleeps.
pub fn swap_on(pages: u64, seed: u64) -> Partition {
    let disk = Partition::swap(pages);
    swap::on(disk, b"/dev/vdb").unwrap();
    let mut dice = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    sync::on_sleep(Some(Box::new(move || {
        let r = roll(&mut dice);
        if r % 4 == 0 {
            reclaim::swap_out((r >> 8) as usize % 40, None);
        }
    })));
    disk
}
pub fn swap_off(disk: &Partition) {
    sync::on_sleep(None);
    swap::audit::audit();
    assert_eq!((swap::stats().used, swap::stats().cached), (0, 0), "slots are lost");
    swap::off(disk).unwrap();
}

pub fn roll(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x >> 11
}

impl Fuzz {
    pub fn new(seed: u64) -> Fuzz {
        let files = [(); 2].map(|()| Place::new(MapKind::File));
        for (i, f) in files.iter().enumerate() {
            for k in 0..8 {
                f.write_at(k * P as u64, &[b'a' + k as u8 + 8 * i as u8; P as usize]).unwrap();
            }
        }
        proc::set_files(files.iter().map(|f| File::new(Some(f.clone()), 2)).collect());
        sched::start(&Space::new(Limits::DEFAULT).unwrap());
        if seed % 2 == 1 {
            space().enter(); // a second thread, for which the kernel has to be more careful
        }
        let r = sys(mem::mmap, [ARENA - P, (N + 2) * P, NONE, PRIVATE | ANON | FIXED, -1, 0]);
        assert_eq!(r, ARENA - P);
        assert_eq!(sys(mem::munmap, [ARENA, N * P, 0, 0, 0, 0]), 0);
        Fuzz {
            rs: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1),
            hash: 0xcbf2_9ce4_8422_2325,
            depth: 0,
            step: 0,
            fpages: [8; 2],
            tag: [0; N as usize],
            filed: [false; N as usize],
            next_tag: 1,
            pipe: VecDeque::new(),
            files,
            out: String::new(),
            audit: true,
            swap: None,
        }
    }
    /// Everything the program had, given back; nothing may be left of it.
    pub fn finish(self) -> String {
        if space().users() > 1 {
            space().leave();
        }
        sched::end(space(), &Space::kernel());
        assert_eq!(self.files.iter().map(|f| f.mapped()).sum::<usize>(), 0, "still counted as mapped");
        proc::set_files(Vec::new());
        self.out
    }

    /// Another thread of the same program: same files, same space, own dice.
    pub fn thread(&self, seed: u64) -> Fuzz {
        Fuzz {
            rs: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            hash: 0,
            depth: 3, // never forks
            step: 0,
            fpages: self.fpages,
            tag: [1; N as usize],
            filed: [true; N as usize],
            next_tag: 2,
            pipe: VecDeque::new(),
            files: self.files.clone(),
            out: String::new(),
            audit: false,
            swap: None,
        }
    }
    /// One operation in the middle of somebody else's.
    pub fn disturb(&mut self) {
        self.tag.fill(1);
        self.fpages = [0, 1].map(|i| self.files[i].size() as i64 / P);
        if self.rnd(3) == 0 {
            self.one();
        }
    }

    pub fn rnd(&mut self, n: i64) -> i64 {
        (roll(&mut self.rs) % n as u64) as i64
    }
    fn fold(&mut self, v: u64) {
        for b in v.to_le_bytes() {
            self.hash = (self.hash ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn line(&mut self, s: std::fmt::Arguments) {
        writeln!(self.out, "{:w$}{s}", "", w = self.depth * 2).unwrap();
    }
    fn rec(&mut self, op: &str, a: i64, b: i64, c: i64, r: i64) {
        let o = op.as_bytes();
        self.fold(u64::from(o[0]) * 256 + u64::from(o[1]));
        self.fold(r as u64);
        let step = self.step;
        self.line(format_args!("{step} {op} {a} {b} {c} = {r}"));
    }
    fn range(p: i64, n: i64) -> std::ops::Range<usize> {
        p as usize..(p + n).min(N) as usize
    }
    fn retag(&mut self, p: i64, n: i64) {
        self.tag[Self::range(p, n)].fill(self.next_tag);
        self.next_tag += 1;
    }
    fn untag(&mut self, p: i64, n: i64) {
        self.tag[Self::range(p, n.max(0))].fill(0);
    }
    fn show(&mut self, p: i64, n: i64, f: bool) {
        self.filed[Self::range(p, n)].fill(f);
    }
    fn shows(&self, p: i64, n: i64) -> bool {
        self.filed[Self::range(p, n)].contains(&true)
    }
    fn disentangle(&self, at: i64, len: i64, o: i64) -> i64 {
        if self.shows(at / P, (at + len - 1) / P - at / P + 1) { o - o % P + at % P } else { o }
    }
    fn uniform(&self, p: i64, n: i64) -> bool {
        let t = &self.tag[Self::range(p, n)];
        t[0] != 0 && t.iter().all(|x| *x == t[0])
    }

    /// Whoever writes to a pipe copies whole pieces first; the pipe itself is not under test.
    fn pipe_write(&mut self, va: i64, len: i64) -> Res<usize> {
        let mut u = Uio::from_buf(&space(), va as u64, len as usize, false)?;
        let mut b = vec![0; len as usize];
        let n = u.fill(&mut b)?;
        self.pipe.extend(&b[..n]);
        Ok(n)
    }
    fn pipe_read(&mut self, va: i64, len: i64) -> Res<usize> {
        let mut u = Uio::from_buf(&space(), va as u64, len as usize, true)?;
        let n = u.put(self.pipe.make_contiguous())?;
        self.pipe.drain(..n);
        Ok(n)
    }

    pub fn snapshot(&mut self) -> u64 {
        let (mut h, mut map) = (0u64, String::new());
        for i in 0..N {
            let r = ret(self.pipe_write(ARENA + i * P, P));
            map.push(if r == P { '#' } else { '.' });
            if r != P {
                h = h.wrapping_mul(31).wrapping_add(-r as u64);
                continue;
            }
            for w in self.pipe.make_contiguous().chunks(8) {
                h = (h ^ u64::from_le_bytes(w.try_into().unwrap())).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                h ^= h >> 29;
            }
            self.pipe.clear();
        }
        self.fold(h);
        let step = self.step;
        self.line(format_args!("{step} snap {map} {h:016x}"));
        h
    }

    fn setsize(&mut self, f: usize, pages: i64) {
        let budget = frame::set_budget(-1);
        let old = self.fpages[f];
        self.files[f].truncate((pages * P) as u64);
        self.fpages[f] = pages;
        if f == 0 {
            for i in old..pages {
                self.files[0].write_at((i * P) as u64, &[0; P as usize]).unwrap();
            }
        }
        frame::set_budget(budget);
    }

    pub fn one(&mut self) {
        let p = self.rnd(N);
        let mut n = 1 + self.rnd(8);
        let prot = [RW, RW, RW, R, NONE][self.rnd(5) as usize];
        let f = self.rnd(2);
        if p + n > N {
            n = N - p;
        }
        let a = ARENA + p * P;
        let map = |at: i64, how: i64, fd: i64, off: i64| {
            let r = sys(mem::mmap, [at, n * P, prot, how | FIXED, fd, off * P]);
            if r == at { 0 } else { r }
        };
        match self.rnd(24) {
            k @ 0..=2 => {
                let r = map(a, if k == 2 { SHARED } else { PRIVATE } | ANON, -1, 0);
                self.retag(p, n);
                self.show(p, n, false);
                self.rec(if k == 2 { "shanon" } else { "anon" }, p, n, prot, r);
            }
            k @ 3..=6 => {
                let off = self.rnd(FP);
                let r = if k < 5 { map(a, SHARED, f, off) } else { map(a, PRIVATE, 0, off) };
                self.retag(p, n);
                self.show(p, n, true);
                self.rec(if k < 5 { "shfile" } else { "prfile" }, p, n, off, r);
            }
            7 => {
                let r = sys(mem::munmap, [a, n * P, 0, 0, 0, 0]);
                self.untag(p, n);
                self.rec("unmap", p, n, 0, r);
            }
            8 | 9 => {
                let r = sys(mem::mprotect, [a, n * P, prot, 0, 0, 0]);
                let mut i = p as usize;
                let end = (p + n) as usize;
                while i < end {
                    let t = self.tag[i];
                    while i < end && self.tag[i] == t {
                        self.tag[i] = if t != 0 { self.next_tag } else { 0 };
                        i += 1;
                    }
                    self.next_tag += 1;
                }
                self.rec("prot", p, n, prot, r);
            }
            10 => {
                let mut m = 1 + self.rnd(8);
                let q = self.rnd(N);
                m = m.min(N - q);
                if !self.uniform(p, n) || (q < p + n && p < q + m) {
                    return;
                }
                let keep = m == n && self.rnd(4) == 0;
                let to = ARENA + q * P;
                let mut r = sys(mem::mremap, [a, n * P, m * P, 3 | if keep { 4 } else { 0 }, to, 0]);
                if r == to {
                    r = 0;
                    if keep { self.retag(p, n) } else { self.untag(p, n) }
                    self.retag(q, m);
                    let f = self.shows(p, n);
                    self.show(q, m, f);
                }
                self.rec(if keep { "mvkeep" } else { "move" }, p * 100 + n, q, m, r);
            }
            11 => {
                let m = (1 + self.rnd(12)).min(N - p);
                if !self.uniform(p, n) {
                    return;
                }
                let mut r = sys(mem::mremap, [a, n * P, m * P, 0, 0, 0]);
                if r == a {
                    r = 0;
                    self.untag(p + m, n - m);
                    if m > n {
                        self.retag(p, m);
                        let f = self.shows(p, n);
                        self.show(p, m, f);
                    }
                }
                self.rec("resize", p, n, m, r);
                if r == -12 {
                    r = sys(mem::mremap, [a, n * P, m * P, 1, 0, 0]);
                    if r > 0 {
                        self.untag(p, n);
                        let s = sys(mem::mremap, [r, m * P, m * P, 3, a, 0]);
                        r = if r == a {
                            1
                        } else if s == a {
                            0
                        } else {
                            s
                        };
                        self.retag(p, m);
                        let f = self.shows(p, n);
                        self.show(p, m, f);
                    }
                    self.rec("roam", p, n, m, r);
                }
            }
            12 => {
                let r = sys(mem::madvise, [a, n * P, 4, 0, 0, 0]);
                self.rec("dontneed", p, n, 0, r);
            }
            13 => {
                let adv = [10, 11, 18, 19][self.rnd(4) as usize];
                let r = sys(mem::madvise, [a, n * P, adv, 0, 0, 0]);
                for t in self.tag[Self::range(p, n)].iter_mut().filter(|t| **t != 0) {
                    *t = self.next_tag;
                    self.next_tag += 1;
                }
                self.rec("forkadv", p, n, adv, r);
            }
            14 => {
                let o = self.rnd(FP * P);
                let at = p * P + self.rnd(P);
                let len = (1 + self.rnd(3 * P)).min(N * P - at);
                let o = self.disentangle(at, len, o);
                let r = ret(pread(&self.files[f as usize].clone(), ARENA + at, len, o));
                self.rec("pread", f, at, o, r);
            }
            15 => {
                let lim = self.fpages[f as usize] * P;
                if lim == 0 {
                    return;
                }
                let o = self.rnd(lim);
                let at = p * P + self.rnd(P);
                let len = (1 + self.rnd(3 * P)).min(lim - o).min(N * P - at);
                let o = self.disentangle(at, len, o);
                let len = len.min(P - o % P).min(P - at % P).min(lim - o);
                if len <= 0 {
                    return;
                }
                let r = ret(pwrite(&self.files[f as usize].clone(), ARENA + at, len, o));
                self.rec("pwrite", f, at, o, r);
            }
            16 => {
                let n = self.rnd(FP + 1);
                self.setsize(f as usize, n);
                self.rec("trunc", f, n, 0, 0);
            }
            17 => {
                if self.depth < 3 && self.rnd(3) == 0 {
                    let k = 5 + self.rnd(60);
                    let seed = self.rnd(1 << 40) + 1;
                    let st = self.fork(k, seed as u64);
                    self.rec("fork", k, 0, 0, st);
                }
            }
            18 => {
                let at = p * P + self.rnd(P);
                let len = 1 + self.rnd(P - at % P);
                let r = ret(self.pipe_write(ARENA + at, len));
                self.rec("pipew", at, len, 0, r);
                if r > 0 {
                    let to = self.rnd(N) * P;
                    let q = ret(self.pipe_read(ARENA + to, len));
                    self.rec("piper", to, len, 0, q);
                    if q < 0 {
                        let q = self.pipe.len() as i64;
                        self.pipe.clear();
                        self.rec("pipej", 0, 0, 0, q);
                    }
                }
            }
            19 => {
                let how = if self.rnd(2) == 1 { 1 } else { 4 };
                let r = sys(mem::msync, [a, n * P, how, 0, 0, 0]);
                self.rec("msync", p, n, 0, r);
            }
            _ => {
                for _ in 0..6 {
                    let at = self.rnd(N) * P;
                    let at = at + self.rnd(P);
                    let v = self.rnd(255) + 1;
                    if self.rnd(2) == 1 {
                        let r = store(ARENA + at, v as u8);
                        self.rec("store", at / P, at % P, v, r);
                    } else {
                        let r = load(ARENA + at);
                        self.rec("load", at / P, at % P, 0, r);
                    }
                }
            }
        }
    }

    fn fork(&mut self, ops: i64, seed: u64) -> i64 {
        let parent = space();
        let child = match parent.fork() {
            Ok(c) => c,
            Err(Errno::ENOMEM) => return -12,
            Err(e) => panic!("fork: {e:?}"),
        };
        frame::set_budget(-1);
        parent.audit();
        child.audit();
        sched::start(&child);
        let saved = (self.rs, self.hash, self.step, self.tag, self.filed, self.next_tag);
        self.depth += 1;
        self.rs = seed;
        self.run(ops);
        self.snapshot();
        let (step, hash) = (self.step, self.hash);
        self.line(format_args!("child {step} {hash:016x}"));
        self.depth -= 1;
        (self.rs, self.hash, self.step, self.tag, self.filed, self.next_tag) = saved;
        sched::end(child, &parent);
        self.fpages = [0, 1].map(|i| self.files[i].size() as i64 / P);
        ((hash & 63) << 8) as i64
    }

    /// Memory gets short now and then.
    pub fn press(&mut self) {
        let Some(dice) = &mut self.swap else { return };
        let r = roll(dice);
        if r % 3 == 0 {
            reclaim::swap_out((r >> 8) as usize % 80, None);
        }
        if r % 7 == 0 {
            swap::audit::audit();
        }
    }

    pub fn run(&mut self, ops: i64) {
        for i in 0..ops {
            self.one();
            self.press();
            if self.audit {
                space().audit();
                paging::check_tlb();
            }
            if i % 32 == 31 {
                self.snapshot();
            }
            if self.depth == 0 && i % 256 == 255 {
                let (step, hash) = (self.step, self.hash);
                self.line(format_args!("step {step} {hash:016x}"));
            }
            self.step += 1;
        }
    }
    /// The whole program.
    pub fn main(seed: u64, ops: i64, swap: Option<u64>) -> String {
        let mut z = Fuzz::new(seed);
        z.swap = swap;
        z.run(ops);
        z.snapshot();
        let hash = z.hash;
        z.line(format_args!("mmfuzz seed {seed} ops {ops} hash {hash:016x}"));
        z.finish()
    }
}

/// Frames in use beyond the two that are always there: the zero page and the kernel's page table.
pub fn used() -> usize {
    Space::kernel();
    frame::FRAMES - 2 - frame::free_pages()
}
