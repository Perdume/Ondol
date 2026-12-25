//! The disk part of the boot-time self test. `tests/disk/run.py` prepares the image and checks
//! afterwards from outside that the blocks really arrived.

use super::root_disk;
use crate::arch::now_ns;
use crate::mm::Frame;
use crate::sched;
use crate::sync::{KCell, WaitQueue};
use alloc::vec::Vec;
use ondol_fs::Disk;

/// More than one batch of requests.
const MANY: u64 = 1000;
const READERS: u32 = 4;
const WRITERS: u32 = 4;
/// Blocks that each writer has for itself, behind those that everybody reads, and its rounds.
const OWN: u64 = 300;
const ROUNDS: u64 = 12;
const ENOUGH: u64 = 5;

static LEFT: KCell<u32> = KCell::new(0);
static NUMBER: KCell<u64> = KCell::new(0);
static TURNS: KCell<u64> = KCell::new(0);
static DONE: WaitQueue = WaitQueue::new();

/// What the test writes to a block: every word depends on its place. `run.py` knows this too.
fn word(block: u64, i: usize) -> u64 {
    (block << 12 | i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

fn full(block: u64) -> Frame {
    let f = Frame::alloc().unwrap();
    // SAFETY: a fresh frame.
    for (i, w) in unsafe { f.bytes_mut() }.chunks_exact_mut(8).enumerate() {
        w.copy_from_slice(&word(block, i).to_le_bytes());
    }
    f
}

fn check(block: u64, f: &Frame) {
    let good = f.bytes().chunks_exact(8).enumerate().all(|(i, w)| w == word(block, i).to_le_bytes());
    assert!(good, "block {block} reads back wrong");
}

fn read_and_check(at: u64, count: usize) {
    let frames: Vec<Frame> = (0..count).map(|_| Frame::zeroed().unwrap()).collect();
    root_disk().0.read(at, &frames).unwrap();
    for (b, f) in (at..).zip(&frames) {
        check(b, f);
    }
}

pub fn disk() {
    let (d, _) = root_disk();
    let end = d.blocks();
    let first = [Frame::alloc().unwrap()];
    d.read(0, &first).unwrap();
    if first[0].bytes().iter().any(|&b| b != 0) {
        kprintln!("selftest: disk: the partition is in use, not writing to it");
        return;
    }

    // Runs, single blocks and jumps back, all in one call. Block 0 stays empty.
    let step = |i: u64| 1 + if i.is_multiple_of(7) { MANY - 1 - i } else { i };
    let mut blocks: Vec<u64> = (0..MANY).map(step).chain((0..MANY).map(|i| 1 + i)).collect();
    blocks.push(end - 1);
    let mut seen = alloc::collections::BTreeSet::new();
    blocks.retain(|b| seen.insert(*b));
    let all: Vec<(u64, Frame)> = blocks.iter().map(|&b| (b, full(b))).collect();
    d.write(&all).unwrap();
    d.flush().unwrap();
    drop(all);
    for (at, count) in [(1, 1), (2, 2), (5, 126), (3, 127), (40, 255), (1, MANY as usize), (end - 1, 1)] {
        read_and_check(at, count);
    }

    // Several tasks at once, and one that needs the CPU now and then: waiting for the disk must
    // leave it free.
    LEFT.set(READERS + WRITERS);
    TURNS.set(0);
    NUMBER.set(0);
    sched::spawn_kernel(ticker);
    for _ in 0..READERS {
        sched::spawn_kernel(reader);
    }
    for _ in 0..WRITERS {
        sched::spawn_kernel(writer);
    }
    DONE.wait(|| (LEFT.get() == 0).then_some(()));
    assert!(TURNS.get() >= ENOUGH, "nobody else ran while the disk was busy");

    // The neighbours of the partition are out of reach.
    let two = [Frame::alloc().unwrap(), Frame::alloc().unwrap()];
    assert!(d.read(end, &two[..1]).is_err());
    assert!(d.read(end - 1, &two).is_err());
    assert!(d.read(u64::MAX, &two).is_err());
    assert!(d.write(&[(end, two[0].clone())]).is_err());
    assert!(d.write(&[(1, full(1)), (u64::MAX - 1, two[0].clone())]).is_err());
    assert!(d.read(1, &[]).is_ok() && d.write(&[]).is_ok());
    read_and_check(end - 1, 1);
}

fn reader() -> ! {
    for round in 0..1000u64 {
        if round >= 20 && TURNS.get() >= ENOUGH {
            break;
        }
        let tid = sched::current_tid() as u64;
        let at = 1 + (tid * 131 + round * 37) % 700;
        read_and_check(at, 1 + (round as usize * 13) % 290);
    }
    LEFT.with(|n| *n -= 1);
    DONE.wake_all();
    sched::exit_current()
}

/// Writes its own blocks again and again, in runs and jumps, and reads them back while the others
/// have requests in the queue as well.
fn writer() -> ! {
    let n = NUMBER.with(|n| core::mem::replace(n, *n + 1));
    let start = 1 + MANY + n * OWN;
    let (d, _) = root_disk();
    for round in 0..ROUNDS {
        // Contents that belong elsewhere until the last round.
        let of = |b: u64| if round + 1 == ROUNDS { b } else { b + (round + 1) * 10_000 };
        let step = [1, 7, 11][round as usize % 3]; // each reaches every block once
        let all: Vec<(u64, Frame)> = (0..OWN).map(|i| start + i * step % OWN).map(|b| (b, full(of(b)))).collect();
        let all = if step == 7 { all.into_iter().take(100).collect() } else { all };
        d.write(&all).unwrap();
        if round % 4 == n % 4 {
            d.flush().unwrap();
        }
        for (b, _) in all.iter().step_by(7) {
            let f = [Frame::alloc().unwrap()];
            d.read(*b, &f).unwrap();
            check(of(*b), &f[0]);
        }
    }
    LEFT.with(|n| *n -= 1);
    DONE.wake_all();
    sched::exit_current()
}

fn ticker() -> ! {
    while LEFT.get() > 0 {
        sched::sleep_until(now_ns() + 1_000_000);
        TURNS.with(|t| *t += 1);
    }
    sched::exit_current()
}
