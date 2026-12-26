//! Pipes, the terminal, the kernel's log and timers (`pipe.rs`, `tty.rs`, `klog.rs`,
//! `proc/timer.rs`) on real CPUs, in the world of `world.rs`. Run by `run.py`.
#![allow(dead_code, unused_imports, clippy::all)]

extern crate alloc;

include!("world.rs");

#[path = "../../kernel/src/pipe.rs"]
mod pipe;
#[path = "../../kernel/src/tty.rs"]
mod tty;

use errno::{Errno, Res};
use mm::user::Uio;
use proc::{current, signal};
use std::sync::Mutex;
use vfs::{File, abi::*};

type Shared = alloc::sync::Arc<dyn File>;

fn read(f: &Shared, b: &mut [u8]) -> Res {
    f.read(&mut Uio::to(b))
}
fn write(f: &Shared, b: &[u8]) -> Res {
    f.write(&mut Uio::from(b))
}
/// An open file that any CPU may take a copy of, until it is closed.
struct Slot(Mutex<Option<Shared>>);
impl Slot {
    fn new(f: Shared) -> Slot {
        Slot(Mutex::new(Some(f)))
    }
    fn get(&self) -> Shared {
        self.0.lock().unwrap().clone().unwrap()
    }
    fn close(&self) {
        let f = self.0.lock().unwrap().take();
        drop(f);
    }
}
/// The last of `n` who come here is told so.
fn is_last(left: &AtomicUsize) -> bool {
    left.fetch_sub(1, SeqCst) == 1
}
fn poll_for(f: &Shared, what: u32) {
    // As `poll` does it: whatever changes afterwards must wake us.
    let r = sched::POLL.wait_int(None, || (f.poll() & (what | POLLHUP | POLLERR) != 0).then_some(()));
    assert!(r.is_ok());
}

/// Mostly small, sometimes big.
fn size(rng: &mut Rng, big: usize, small: usize) -> usize {
    let max = if rng.below(4) == 0 { big } else { small };
    1 + rng.below(max)
}

fn record(cpu: usize, seq: u32, len: usize) -> Vec<u8> {
    let mut b = vec![cpu as u8 ^ seq as u8; len];
    b[..2].copy_from_slice(&(len as u16).to_le_bytes());
    b[2] = cpu as u8;
    b[3..7].copy_from_slice(&seq.to_le_bytes());
    b
}

/// Writes of up to PIPE_BUF bytes arrive in one piece and in the order of their writer. With
/// `poll`, nobody sleeps in the pipe itself.
fn records(n: usize, t: Duration, poll: bool) {
    let n = n.max(2);
    let (r, w) = pipe::new(if poll { O_NONBLOCK } else { 0 }).ok().unwrap();
    let (r, w, writers) = (Slot::new(r), Slot::new(w), AtomicUsize::new(n - 1));
    let (sent, came) = (AtomicU64::new(0), AtomicU64::new(0));
    on_cpus(n, t, |i, rng, go| {
        if i > 0 {
            let f = w.get();
            let mut seq = 0;
            while go() {
                let len = if rng.below(3) == 0 { 7 + rng.below(4090) } else { 7 + rng.below(60) };
                let b = record(i, seq, len);
                match write(&f, &b) {
                    Ok(k) => assert!(k == len),
                    Err(e) => {
                        assert!(poll && e == Errno::EAGAIN);
                        poll_for(&f, POLLOUT);
                        continue;
                    }
                }
                seq += 1;
            }
            sent.fetch_add(seq as u64, SeqCst);
            drop(f);
            if is_last(&writers) {
                w.close();
            }
            return;
        }
        let f = r.get();
        let (mut have, mut next) = (Vec::new(), [0u32; 16]);
        let mut buf = vec![0; 70_000];
        loop {
            let max = size(rng, 70_000, 5000);
            let k = match read(&f, &mut buf[..max]) {
                Ok(0) => break,
                Ok(k) => k,
                Err(e) => {
                    assert!(poll && e == Errno::EAGAIN);
                    poll_for(&f, POLLIN);
                    continue;
                }
            };
            have.extend_from_slice(&buf[..k]);
            let mut at = 0;
            while have.len() - at >= 7 {
                let b = &have[at..];
                let len = u16::from_le_bytes([b[0], b[1]]) as usize;
                assert!((7..=4096).contains(&len), "a record of {len} bytes");
                if b.len() < len {
                    break;
                }
                let (cpu, seq) = (b[2] as usize, u32::from_le_bytes(b[3..7].try_into().unwrap()));
                assert!(next[cpu] == seq, "CPU {cpu} wrote {}, but {seq} came", next[cpu]);
                next[cpu] += 1;
                assert!(b[7..len].iter().all(|&x| x == cpu as u8 ^ seq as u8), "torn record");
                came.fetch_add(1, SeqCst);
                at += len;
            }
            have.drain(..at);
        }
        assert!(have.is_empty());
    });
    assert!(sent.load(SeqCst) == came.load(SeqCst) && came.load(SeqCst) > 100);
}
fn pipe_records(n: usize, t: Duration) {
    records(n, t, false);
}
fn pipe_polled(n: usize, t: Duration) {
    records(n, t, true);
}

/// Everybody writes and reads any size; every byte arrives once, whoever gets it.
fn pipe_crowd(n: usize, t: Duration) {
    let n = n.max(2);
    let (r, w) = pipe::new(0).ok().unwrap();
    let (r, w) = (Slot::new(r), Slot::new(w));
    let (readers, writers) = (AtomicUsize::new(n / 2), AtomicUsize::new(n.div_ceil(2)));
    let (bytes, sum) = (AtomicU64::new(0), AtomicU64::new(0));
    on_cpus(n, t, |i, rng, go| {
        let mut buf = vec![0u8; 200_000];
        let add = |b: &[u8]| b.iter().map(|&x| x as u64).sum::<u64>();
        if i % 2 == 0 {
            let f = w.get();
            while go() {
                let len = size(rng, 200_000, 3000);
                let v = rng.next();
                buf[..len].iter_mut().enumerate().for_each(|(i, b)| *b = (v >> (i % 57)) as u8);
                assert!(write(&f, &buf[..len]) == Ok(len));
                bytes.fetch_add(len as u64, SeqCst);
                sum.fetch_add(add(&buf[..len]), SeqCst);
            }
            drop(f);
            if is_last(&writers) {
                w.close();
            }
        } else {
            let f = r.get();
            loop {
                let max = size(rng, 200_000, 3000);
                let k = read(&f, &mut buf[..max]).ok().unwrap();
                if k == 0 {
                    break;
                }
                bytes.fetch_sub(k as u64, SeqCst);
                sum.fetch_sub(add(&buf[..k]), SeqCst);
            }
        }
    });
    assert!(bytes.load(SeqCst) == 0 && sum.load(SeqCst) == 0);
    r.close();
}

/// Writers whose last reader leaves are told, wherever they are just then.
fn pipe_broken(n: usize, t: Duration) {
    let n = n.max(2);
    let slot = Mutex::new(None::<(Shared, Shared)>);
    let (over, tries) = (AtomicBool::new(false), AtomicU32::new(0));
    let before = mm::frame::free_pages();
    on_cpus(n, t, |i, rng, go| {
        if i == 0 {
            while go() {
                let (r, w) = pipe::new(0).ok().unwrap();
                *slot.lock().unwrap() = Some((r.clone(), w.clone()));
                drop(w);
                let mut b = vec![0; 5000];
                for _ in 0..rng.below(4) {
                    let _ = read(&r, &mut b);
                }
                *slot.lock().unwrap() = None;
                drop(r);
            }
            over.store(true, SeqCst);
            return;
        }
        let b = vec![1; 100_000];
        while !over.load(SeqCst) {
            let Some((r, w)) = slot.lock().unwrap().clone() else { continue };
            drop(r);
            tries.fetch_add(1, SeqCst);
            let mut told = 1;
            loop {
                let len = 1 + rng.below(100_000);
                match write(&w, &b[..len]) {
                    Ok(k) => told += (k < len) as u64, // the signal comes at once, the error next time
                    Err(e) => {
                        assert!(e == Errno::EPIPE);
                        break;
                    }
                }
            }
            assert!(current().seen(signal::SIGPIPE) == told);
        }
    });
    assert!(mm::frame::free_pages() == before);
    assert!(tries.load(SeqCst) > 20);
}

/// What fits into an empty pipe reaches a reader in one go, though it sleeps for the first byte.
fn pipe_whole(n: usize, t: Duration) {
    let n = n.max(2) / 2 * 2;
    let pipes: Vec<(Slot, Slot)> = (0..n / 2)
        .map(|_| {
            let (r, w) = pipe::new(0).ok().unwrap();
            (Slot::new(r), Slot::new(w))
        })
        .collect();
    let sent: Vec<AtomicUsize> = (0..n / 2).map(|_| AtomicUsize::new(0)).collect();
    let seen = AtomicU64::new(0);
    on_cpus(n, t, |i, rng, go| {
        let ((r, w), sent) = (&pipes[i / 2], &sent[i / 2]);
        let mut buf = vec![0u8; 65536];
        if i % 2 == 0 {
            let f = w.get();
            while go() {
                while sent.load(SeqCst) != 0 {
                    std::hint::spin_loop();
                }
                let len = 1 + rng.below(65536) as usize;
                sent.store(len, SeqCst);
                assert!(write(&f, &buf[..len]) == Ok(len));
            }
            drop(f);
            w.close();
        } else {
            let f = r.get();
            loop {
                let k = read(&f, &mut buf).ok().unwrap();
                if k == 0 {
                    break;
                }
                assert!(k == sent.swap(0, SeqCst));
                seen.fetch_add(1, Relaxed);
            }
            drop(f);
            r.close();
        }
    });
    assert!(seen.load(Relaxed) > 20);
}

/// Opening a named pipe brings a reader and a writer together, again and again.
fn fifo(n: usize, t: Duration) {
    let n = n.max(2) / 2 * 2;
    let slots: Vec<pipe::FifoSlot> = (0..n / 2).map(|_| Default::default()).collect();
    let over: Vec<AtomicBool> = (0..n / 2).map(|_| AtomicBool::new(false)).collect();
    let gone: Vec<AtomicBool> = (0..n / 2).map(|_| AtomicBool::new(false)).collect();
    let met = AtomicU64::new(0);
    on_cpus(n, t, |i, _, go| {
        let (slot, over, gone) = (&slots[i / 2], &over[i / 2], &gone[i / 2]);
        let mut b = [0; 100];
        if i % 2 == 0 {
            while go() {
                let f = pipe::open_fifo(slot, O_RDONLY).ok().unwrap();
                while read(&f, &mut b).ok().unwrap() > 0 {}
                met.fetch_add(1, Relaxed);
            }
            over.store(true, SeqCst);
            while !gone.load(SeqCst) {
                let f = pipe::open_fifo(slot, O_RDONLY | O_NONBLOCK).ok().unwrap();
                let _ = read(&f, &mut b);
            }
        } else {
            while !over.load(SeqCst) {
                let f = pipe::open_fifo(slot, O_WRONLY).ok().unwrap();
                let r = write(&f, b"hello");
                assert!(r == Ok(5) || r == Err(Errno::EPIPE));
            }
            gone.store(true, SeqCst);
        }
    });
    assert!(met.load(Relaxed) > 20);
}

/// One reader and one writer who come once: whoever has met the other must not wait for a third.
fn fifo_once(n: usize, t: Duration) {
    let n = n.max(2) / 2 * 2;
    let slots: Vec<pipe::FifoSlot> = (0..n / 2).map(|_| Default::default()).collect();
    // How many meetings each side has begun; the first bit says that this was the last.
    let begun: Vec<[AtomicU64; 2]> = (0..n / 2).map(|_| Default::default()).collect();
    let met = AtomicU64::new(0);
    on_cpus(n, t, |i, rng, go| {
        let (slot, [mine, other]) = (&slots[i / 2], if i % 2 == 0 { [&begun[i / 2][0], &begun[i / 2][1]] } else { [&begun[i / 2][1], &begun[i / 2][0]] });
        let mut b = [0; 100];
        for round in 1.. {
            // The reader says whether there is another round.
            if i % 2 == 0 {
                mine.store(round * 2 + !go() as u64, SeqCst);
            } else {
                mine.store(round * 2, SeqCst);
            }
            while other.load(SeqCst) / 2 < round {
                std::hint::spin_loop();
            }
            if (mine.load(SeqCst) | other.load(SeqCst)) & 1 != 0 {
                break;
            }
            for _ in 0..rng.below(300) {
                std::hint::spin_loop();
            }
            if i % 2 == 0 {
                let f = pipe::open_fifo(slot, O_RDONLY).ok().unwrap();
                assert!(read(&f, &mut b).ok().unwrap() == 5 && read(&f, &mut b) == Ok(0));
                met.fetch_add(1, Relaxed);
            } else {
                let f = pipe::open_fifo(slot, O_WRONLY).ok().unwrap();
                assert!(write(&f, b"hello") == Ok(5));
            }
        }
    });
    assert!(met.load(Relaxed) > 20);
}

const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;

fn terminal() -> Shared {
    tty::open(4, 64, O_RDWR | O_NOCTTY).ok().unwrap()
}
/// Changes the mode flags and VMIN; returns the bytes to go back with.
fn mode(f: &Shared, change: impl Fn(&mut u32, &mut u32, &mut u8)) -> [u8; 36] {
    let mut b = [0u8; 36];
    assert!(f.ioctl(TCGETS, b.as_mut_ptr() as u64).is_ok());
    let old = b;
    let mut flags = [4, 12].map(|i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()));
    let [o, l] = &mut flags;
    change(o, l, &mut b[17 + 6]);
    b[4..8].copy_from_slice(&flags[0].to_le_bytes());
    b[12..16].copy_from_slice(&flags[1].to_le_bytes());
    assert!(f.ioctl(TCSETS, b.as_ptr() as u64).is_ok());
    old
}
const ICANON: u32 = 2;
const ECHO: u32 = 8;

/// Each typed line goes to one reader, whole.
fn tty_lines(n: usize, t: Duration) {
    let n = n.max(2);
    let f = terminal();
    let old = mode(&f, |_, l, _| *l &= !ECHO);
    let (typed, taken, sum) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let readers = AtomicUsize::new(n - 1);
    on_cpus(n, t, |i, rng, go| {
        if i > 0 {
            let mut b = [0; 300];
            loop {
                let k = read(&f, &mut b).ok().unwrap();
                if k == 0 {
                    break;
                }
                let line = std::str::from_utf8(&b[..k]).unwrap().strip_suffix('\n').expect("half a line");
                let (seq, rest) = line.split_once(' ').unwrap();
                let seq: u64 = seq.parse().unwrap();
                assert!(rest.len() as u64 == seq * 7 % 200 && rest.bytes().all(|c| c == b'a' + (seq % 26) as u8), "{line}");
                sum.fetch_sub(seq, SeqCst);
                taken.fetch_add(k as u64, SeqCst);
            }
            readers.fetch_sub(1, SeqCst);
            return;
        }
        let mut seq = 0;
        while go() {
            let line = format!("{seq} {}\n", String::from((b'a' + (seq % 26) as u8) as char).repeat((seq * 7 % 200) as usize));
            while typed.load(SeqCst) - taken.load(SeqCst) > 3000 {
                std::thread::yield_now();
            }
            sum.fetch_add(seq, SeqCst);
            typed.fetch_add(line.len() as u64, SeqCst);
            let (a, b) = line.as_bytes().split_at(rng.below(line.len()));
            tty::uart_input(a);
            tty::uart_input(b);
            seq += 1;
        }
        while readers.load(SeqCst) > 0 {
            if typed.load(SeqCst) == taken.load(SeqCst) {
                tty::uart_input(b"\x04"); // end of file, for one of them
            }
            std::thread::yield_now();
        }
        assert!(seq > 100);
    });
    assert!(sum.load(SeqCst) == 0 && typed.load(SeqCst) == taken.load(SeqCst));
    let _ = f.ioctl(0x540b, 0); // what is left of the end-of-file marks
    assert!(f.ioctl(TCSETS, old.as_ptr() as u64).is_ok());
}

/// Without line editing every byte arrives once, and no read returns less than VMIN.
fn tty_raw(n: usize, t: Duration) {
    let n = n.max(2);
    let f = terminal();
    let old = mode(&f, |_, l, min| {
        *l &= !(ECHO | ICANON);
        *min = 5;
    });
    let (typed, taken, sum) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let (over, readers) = (AtomicBool::new(false), AtomicUsize::new(n - 1));
    on_cpus(n, t, |i, rng, go| {
        if i > 0 {
            while !over.load(SeqCst) {
                let mut b = [0; 100];
                let want = 1 + rng.below(100);
                let k = read(&f, &mut b[..want]).ok().unwrap();
                assert!(k >= want.min(5), "{k} of {want} bytes");
                sum.fetch_sub(b[..k].iter().map(|&x| x as u64).sum(), SeqCst);
                taken.fetch_add(k as u64, SeqCst);
            }
            readers.fetch_sub(1, SeqCst);
            return;
        }
        let mut type_some = |rng: &mut Rng| {
            let b: Vec<u8> = (0..1 + rng.below(16)).map(|_| b'0' + rng.below(70) as u8).collect();
            sum.fetch_add(b.iter().map(|&x| x as u64).sum(), SeqCst);
            typed.fetch_add(b.len() as u64, SeqCst);
            tty::uart_input(&b);
        };
        while go() {
            while typed.load(SeqCst) - taken.load(SeqCst) > 3000 {
                std::thread::yield_now();
            }
            type_some(rng);
        }
        over.store(true, SeqCst);
        while readers.load(SeqCst) > 0 {
            if typed.load(SeqCst) < taken.load(SeqCst) + 3000 {
                type_some(rng);
            }
            std::thread::yield_now();
        }
    });
    let mut left = 0u32;
    assert!(f.ioctl(0x541b, &raw mut left as u64).is_ok());
    assert!(typed.load(SeqCst) == taken.load(SeqCst) + left as u64);
    let _ = f.ioctl(0x540b, 0);
    assert!(f.ioctl(TCSETS, old.as_ptr() as u64).is_ok());
}

/// What one `write` says stays together, even if ^S stops it in the middle.
fn tty_writes(n: usize, t: Duration) {
    let f = terminal();
    arch::LINE.lock().unwrap().clear();
    let (writers, lines) = (AtomicUsize::new(n), AtomicU64::new(0));
    on_cpus(n, t, |i, rng, go| {
        while go() {
            if i == 0 && n > 1 && rng.below(3) == 0 {
                tty::uart_input(b"\x13");
                for _ in 0..rng.below(3000) {
                    core::hint::spin_loop();
                }
                tty::uart_input(b"\x11");
                continue;
            }
            let len = size(rng, 9000, 300);
            let b = format!("{}:{len}\n", String::from((b'a' + i as u8) as char).repeat(len));
            assert!(write(&f, b.as_bytes()) == Ok(b.len()));
            lines.fetch_add(1, SeqCst);
            if arch::LINE.lock().unwrap().len() > 100_000_000 {
                break;
            }
        }
        writers.fetch_sub(1, SeqCst);
    });
    let out = core::mem::take(&mut *arch::LINE.lock().unwrap());
    let mut seen = 0;
    for l in std::str::from_utf8(&out).unwrap().split_terminator("\r\n") {
        let (text, len) = l.split_once(':').unwrap_or_else(|| panic!("mixed up: {l:.300}"));
        assert!(text.len() == len.parse::<usize>().unwrap() && text.bytes().all(|c| c == text.as_bytes()[0]), "mixed up: {l:.300}");
        seen += 1;
    }
    assert!(seen == lines.load(SeqCst) && seen > 0);
}

/// Sessions take the terminal and end; whoever still reads or writes there finds out.
fn tty_hang_ups(n: usize, t: Duration) {
    let n = n.max(2);
    let (others, hung) = (AtomicUsize::new(n - 1), AtomicU64::new(0));
    on_cpus(n, t, |i, rng, go| {
        let me = current();
        if i == 0 {
            while others.load(SeqCst) > 0 {
                let f = tty::open(4, 64, O_RDWR).ok().unwrap();
                if let Some(term) = tty::of(&me) {
                    assert!(term.foreground() == me.pid);
                    if rng.below(2) == 0 {
                        tty::uart_input(b"\x13");
                    }
                    tty::session_ended(me.pid);
                    assert!(tty::of(&me).is_none() && write(&f, b"x") == Err(Errno::EIO));
                    assert!(me.seen(signal::SIGHUP) == 1 && me.seen(signal::SIGCONT) == 1);
                }
                std::thread::yield_now();
            }
            return;
        }
        while go() {
            let f = tty::open(4, 64, O_RDWR | if rng.below(2) == 0 { O_NOCTTY } else { 0 }).ok().unwrap();
            if let Some(term) = tty::of(&me) {
                // Won it: then nobody else has it until the end.
                assert!(term.foreground() == me.pid);
                tty::session_ended(me.pid);
                assert!(me.seen(signal::SIGHUP) == 1);
            } else if rng.below(2) == 0 {
                assert!(read(&f, &mut [0; 10]) == Ok(0));
                hung.fetch_add(1, Relaxed);
            } else {
                while write(&f, &[b'x'; 700]).is_ok() {}
                hung.fetch_add(1, Relaxed);
            }
        }
        others.fetch_sub(1, SeqCst);
    });
    arch::LINE.lock().unwrap().clear();
    assert!(hung.load(Relaxed) > 20);
}

/// Both ends of a new pair.
fn pair() -> (Shared, impl Fn(u32) -> Res<Shared>) {
    let master = tty::open(5, 2, O_RDWR | O_NOCTTY).ok().unwrap();
    let (mut number, unlock) = (0u32, 0i32);
    assert!(master.ioctl(0x8004_5430, &raw mut number as u64).is_ok());
    assert!(tty::open(136, number, O_RDWR | O_NOCTTY).err() == Some(Errno::EIO), "locked, but it opens");
    assert!(master.ioctl(0x4004_5431, &raw const unlock as u64).is_ok());
    (master, move |flags| tty::open(136, number, O_RDWR | flags))
}

/// What is typed at one end of a pair arrives at the other, and what is printed there comes back: every
/// byte once and in order, though both directions are full most of the time.
fn pty_echo(n: usize, t: Duration) {
    let pairs = n.div_ceil(4);
    let ends: Vec<_> = (0..pairs)
        .map(|_| {
            let (master, open) = pair();
            let program = open(O_NOCTTY).ok().unwrap();
            mode(&program, |o, l, min| {
                *o &= !1;
                *l &= !(ECHO | ICANON);
                *min = 1;
            });
            (Slot::new(master), Slot::new(program), AtomicU64::new(0), AtomicU64::new(0))
        })
        .collect();
    let byte = |at: u64| (at.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8;
    let moved = AtomicU64::new(0);
    on_cpus(4 * pairs, t, |i, rng, go| {
        let (master, program, typed, printed) = &ends[i / 4];
        let (from, total, polls) = (if i % 4 < 2 { master } else { program }, if i % 4 < 2 { typed } else { printed }, rng.below(2) == 0);
        if i % 2 == 0 {
            // Writers: the one at the master types, the other prints. A zero says that it is over.
            let f = from.get();
            let mut at = 0;
            while go() {
                let b: Vec<u8> = (at..at + size(rng, 20_000, 300) as u64).map(|x| byte(x) | 0x80).collect();
                if polls {
                    poll_for(&f, POLLOUT);
                }
                assert!(write(&f, &b) == Ok(b.len()));
                at += b.len() as u64;
            }
            total.store(at, SeqCst);
            assert!(write(&f, &[1]) == Ok(1));
            return;
        }
        let f = if i % 4 == 1 { program.get() } else { master.get() };
        let (mut at, mut b) = (0, vec![0; 10_000]);
        loop {
            if polls {
                poll_for(&f, POLLIN);
            }
            let max = size(rng, 10_000, 500);
            let k = read(&f, &mut b[..max]).ok().unwrap();
            assert!(k > 0);
            let over = b[k - 1] == 1;
            for &x in &b[..k - over as usize] {
                assert!(x == byte(at) | 0x80, "byte {at} is wrong");
                at += 1;
            }
            if over {
                break;
            }
        }
        while total.load(SeqCst) == 0 {
            std::thread::yield_now();
        }
        assert!(at == total.load(SeqCst));
        moved.fetch_add(at, Relaxed);
    });
    assert!(moved.load(Relaxed) > 100_000);
}

/// The end for programs is opened and closed all the time, and the master goes away in the middle: nobody
/// waits for ever, and the number is free again at once.
fn pty_hang_ups(n: usize, t: Duration) {
    let n = n.max(2);
    let current: Mutex<Option<u32>> = Mutex::new(None);
    let (others, ended) = (AtomicUsize::new(n - 1), AtomicU64::new(0));
    on_cpus(n, t, |i, rng, go| {
        if i == 0 {
            while others.load(SeqCst) > 0 {
                let master = tty::open(5, 2, O_RDWR | O_NOCTTY | O_NONBLOCK).ok().unwrap();
                let (mut number, unlock) = (0u32, 0i32);
                assert!(master.ioctl(0x8004_5430, &raw mut number as u64).is_ok());
                assert!(number == 0, "pair {number}, though there is no other");
                assert!(master.ioctl(0x4004_5431, &raw const unlock as u64).is_ok());
                *current.lock().unwrap() = Some(number);
                let mut b = [0; 5000];
                for _ in 0..rng.below(200) {
                    match rng.below(3) {
                        0 => _ = write(&master, b"hello\n"),
                        _ => match read(&master, &mut b) {
                            Ok(k) => assert!(k > 0),
                            Err(e) => assert!(e == Errno::EAGAIN || e == Errno::EIO),
                        },
                    }
                    core::hint::spin_loop();
                }
                *current.lock().unwrap() = None;
                drop(master);
            }
            return;
        }
        while go() {
            let Some(number) = *current.lock().unwrap() else { continue };
            let Ok(f) = tty::open(136, number, O_RDWR | O_NOCTTY) else { continue };
            loop {
                // An end of file or an error means that the master is gone.
                let gone = if rng.below(2) == 0 {
                    matches!(read(&f, &mut [0; 10]), Ok(0) | Err(_))
                } else {
                    write(&f, &[b'x'; 700]).is_err()
                };
                if gone {
                    ended.fetch_add(1, Relaxed);
                    break;
                }
                if rng.below(8) == 0 {
                    break;
                }
            }
        }
        others.fetch_sub(1, SeqCst);
    });
    assert!(ended.load(Relaxed) > 20 && tty::pty::list().is_empty());
}

/// Bells ring once at their time, or not at all when they are set to another, whichever CPU looks.
fn bells(n: usize, t: Duration) {
    struct Clock {
        bell: sync::KCell<alarm::Bell>,
        rings: AtomicU64,
    }
    impl alarm::Alarm for Clock {
        fn ring(&self) {
            self.bell.with(|b| b.rung());
            self.rings.fetch_add(1, SeqCst);
        }
    }
    let rung = AtomicU64::new(0);
    on_cpus(n, t, |_, rng, go| {
        let me = alloc::sync::Arc::new(Clock { bell: KCell::new(alarm::Bell::new()), rings: AtomicU64::new(0) });
        let set = |at: u64| {
            let who = alloc::sync::Arc::downgrade(&me);
            me.bell.with(|b| b.set(at, who as alloc::sync::Weak<dyn alarm::Alarm>));
        };
        while go() {
            let before = me.rings.load(SeqCst);
            set(arch::now_ns() + 1 + rng.below(40_000) as u64);
            if rng.below(4) == 0 {
                // Never mind. If another CPU has taken it out already, it still rings, as soon as this computer has
                // time for that thread.
                set(0);
                while alloc::sync::Arc::weak_count(&me) > 0 || alloc::sync::Arc::strong_count(&me) > 1 {
                    alarm::tick(arch::now_ns());
                }
                assert!(me.rings.load(SeqCst) - before <= 1);
                continue;
            }
            let start = arch::now_ns();
            while me.rings.load(SeqCst) == before {
                alarm::tick(arch::now_ns());
                assert!(arch::now_ns() - start < 20_000_000_000, "a bell was lost");
            }
            alarm::tick(arch::now_ns());
            assert!(me.rings.load(SeqCst) == before + 1, "a bell rang twice");
            rung.fetch_add(1, Relaxed);
        }
    });
    assert!(rung.load(Relaxed) > 50);
}

/// An alarm rings once, on whichever CPU: never twice, never not at all.
fn alarms(n: usize, t: Duration) {
    let rung = AtomicU64::new(0);
    on_cpus(n, t, |_, rng, go| {
        let me = current();
        me.seen(signal::SIGALRM);
        let until = |count: u64| {
            let (start, mut got) = (arch::now_ns(), 0);
            while got < count {
                proc::timer::tick(arch::now_ns());
                got += me.seen(signal::SIGALRM);
                assert!(arch::now_ns() - start < 20_000_000_000, "an alarm was lost");
            }
            got
        };
        while go() {
            let old = me.set_itimer(0, 1 + rng.below(40_000) as u64, 0);
            assert!(old == (0, 0));
            for _ in 0..rng.below(20) {
                proc::timer::tick(arch::now_ns());
            }
            match rng.below(4) {
                // Set anew: the first alarm has either rung or never will.
                0 => {
                    let old = me.set_itimer(0, 1 + rng.below(10_000) as u64, 0);
                    assert!(until(1 + (old.0 == 0) as u64) == 1 + (old.0 == 0) as u64);
                }
                1 => {
                    if me.set_itimer(0, 0, 0).0 == 0 {
                        assert!(until(1) == 1);
                    }
                }
                _ => assert!(until(1) == 1),
            }
            rung.fetch_add(1, Relaxed);
            proc::timer::tick(arch::now_ns());
        }
        me.set_itimer(0, 1000, 1000);
        until(3);
        me.stop_timers();
        assert!(me.itimer(0) == (0, 0));
    });
    assert!(rung.load(Relaxed) > 50);
}

/// Messages come out of the log whole and in order, however many CPUs write them.
fn log(n: usize, t: Duration) {
    let n = n.max(2);
    let (writers, lines) = (AtomicUsize::new(n - 1), AtomicU64::new(0));
    on_cpus(n, t, |i, rng, go| {
        if i > 0 {
            let mut seq = 0u64;
            while go() {
                seq += 1;
                klog::add(format_args!("<{i} {seq} {}>\n", "=".repeat((seq % 50) as usize)));
                for _ in 0..rng.below(20_000) {
                    core::hint::spin_loop();
                }
                klog::tick();
            }
            // The reader sleeps until something comes.
            if is_last(&writers) {
                klog::add(format_args!("over\n"));
                klog::tick();
            }
            return;
        }
        let (mut have, mut last) = (String::new(), [0u64; 16]);
        loop {
            let mut b = [0u8; 700];
            let max = 100 + rng.below(600);
            let k = klog::syslog(2, b.as_mut_ptr() as u64, max as i32).ok().unwrap() as usize;
            assert!(k > 0 && k <= max);
            have.push_str(std::str::from_utf8(&b[..k]).unwrap());
            while let Some(end) = have.find('\n') {
                let l: String = have.drain(..=end).collect();
                if l.contains("over") {
                    return;
                }
                // The time in front and the priority belong to the log.
                let l = &l[l.rfind('<').expect("half a message")..];
                let mut w = l.trim_matches(['<', '>', '\n']).split(' ');
                let (cpu, seq) = (w.next().unwrap().parse::<usize>().unwrap(), w.next().unwrap().parse::<u64>().unwrap());
                assert!(w.next().unwrap().len() as u64 == seq % 50 && seq > last[cpu], "{l}");
                last[cpu] = seq;
                lines.fetch_add(1, Relaxed);
            }
        }
    });
    assert!(lines.load(Relaxed) > 20);
}

fn main() {
    tty::init();
    run_all(&[
        ("pipe records", pipe_records),
        ("pipe polled", pipe_polled),
        ("pipe crowd", pipe_crowd),
        ("pipe broken", pipe_broken),
        ("pipe whole", pipe_whole),
        ("fifo", fifo),
        ("fifo once", fifo_once),
        ("tty lines", tty_lines),
        ("tty raw", tty_raw),
        ("tty writes", tty_writes),
        ("tty hang-ups", tty_hang_ups),
        ("pty echo", pty_echo),
        ("pty hang-ups", pty_hang_ups),
        ("bells", bells),
        ("alarms", alarms),
        ("log", log),
    ]);
}
