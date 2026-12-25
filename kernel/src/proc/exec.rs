//! `execve`: building a program's memory from an ELF file and switching over to it.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering::{Relaxed, SeqCst};

use super::elf::{self, Bad, PAGE};
use super::{Cred, exit, signal, wait_killable};
use crate::arch::cpu::Fpu;
use crate::arch::{TrapFrame, fill_random, rand_u64};
use crate::errno::{Errno, Res};
use crate::mm::space::{ArgSpan, Backing, Limits, MapFlags, Prot, Space, USER_END};
use crate::sched::{self, Task};
use crate::vfs::{self, Exe, FsCtx, Inode};

const PATH_MAX: usize = 4096;
/// Longest single argument, its NUL included.
const ARG_MAX: usize = 128 << 10;
/// Position-independent programs start somewhere in the terabyte above this.
const PIE_BASE: u64 = 0x5555_5555_4000;
/// How many scripts may be each other's interpreters.
const SCRIPT_DEPTH: usize = 4;

const AT_EMPTY_PATH: u32 = 0x1000;
const AT_FDCWD: i32 = -100;

/// A list of strings, each ended by a NUL, one after the other.
struct Strings {
    data: Vec<u8>,
    count: usize,
}

impl Strings {
    fn new() -> Self {
        Strings { data: Vec::new(), count: 0 }
    }

    fn from_list(list: &[&[u8]]) -> Res<Self> {
        let mut s = Strings::new();
        for x in list {
            s.push(x)?;
        }
        Ok(s)
    }

    fn push(&mut self, s: &[u8]) -> Res<()> {
        self.data.try_reserve(s.len() + 1).map_err(|_| Errno::ENOMEM)?;
        self.data.extend_from_slice(s);
        self.data.push(0);
        self.count += 1;
        Ok(())
    }

    /// Copies a NULL-terminated array of string pointers. `budget` is what the new stack has left
    /// for strings and pointers.
    fn from_user(space: &Space, array: u64, budget: &mut usize) -> Res<Self> {
        let mut out = Strings::new();
        if array == 0 {
            return Ok(out);
        }
        loop {
            let mut p = [0; 8];
            space.copy_in(array + out.count as u64 * 8, &mut p)?;
            let p = u64::from_le_bytes(p);
            if p == 0 {
                return Ok(out);
            }
            let s = space.cstr(p, ARG_MAX).map_err(|e| if e == Errno::ENAMETOOLONG { Errno::E2BIG } else { e })?;
            *budget = budget.checked_sub(s.len() + 1 + 8).ok_or(Errno::E2BIG)?;
            out.push(&s)?;
        }
    }

    /// Puts other strings in place of the first one, as `#!` lines require.
    fn replace_first(&mut self, with: &[&[u8]]) -> Res<()> {
        let mut out = Strings::new();
        for s in with {
            out.push(s)?;
        }
        if self.count > 0 {
            let first = self.data.iter().position(|&b| b == 0).map_or(0, |n| n + 1);
            out.data.try_reserve(self.data.len()).map_err(|_| Errno::ENOMEM)?;
            out.data.extend_from_slice(&self.data[first..]);
            out.count += self.count - 1;
        }
        *self = out;
        Ok(())
    }

    /// Addresses of the strings if the list starts at `base`.
    fn addresses(&self, base: u64) -> impl Iterator<Item = u64> + '_ {
        let mut next = 0;
        self.data.split_inclusive(|&b| b == 0).map(move |s| {
            let at = base + next as u64;
            next += s.len();
            at
        })
    }
}

/// A program ready to run.
struct Image {
    space: Arc<Space>,
    entry: u64,
    stack: u64,
    exe: Exe,
}

impl From<Bad> for Errno {
    fn from(_: Bad) -> Errno {
        Errno::ENOEXEC
    }
}

/// Reads until the buffer is full or the file ends.
fn read_up_to(f: &Inode, off: u64, buf: &mut [u8]) -> Res<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read_at(off + n as u64, &mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Builds the address space for the program at `path`. Nothing changes for the caller, so any
/// failure is a plain error.
fn load(ctx: &FsCtx, path: &[u8], mut args: Strings, env: Strings, limits: Limits, cred: &Cred) -> Res<Image> {
    let mut file = vfs::open_program(ctx, path)?;
    let mut name = path.to_vec();
    if args.count == 0 {
        args.push(b"")?; // programs rely on argv[0]
    }
    for _ in 0..=SCRIPT_DEPTH {
        let mut head = [0; 256];
        let n = read_up_to(&file, 0, &mut head)?;
        let head = &head[..n];
        if !head.starts_with(b"#!") {
            return load_elf(ctx, file, head, path, &args, &env, limits, cred);
        }
        let (interpreter, arg) = elf::shebang(head).ok_or(Errno::ENOEXEC)?;
        match arg {
            Some(arg) => args.replace_first(&[interpreter, arg, &name])?,
            None => args.replace_first(&[interpreter, &name])?,
        }
        file = vfs::open_program(ctx, interpreter)?;
        name = interpreter.to_vec();
    }
    Err(Errno::ELOOP)
}

/// An ELF file that has been read as far as its program headers, but not mapped yet.
struct Object {
    file: Exe,
    hdr: elf::Header,
    table: Vec<u8>,
    layout: elf::Layout,
}

impl Object {
    fn read(file: Exe, head: &[u8]) -> Res<Object> {
        let hdr = elf::header(head)?;
        let mut table = alloc::vec![0; hdr.phnum * elf::PHDR_SIZE];
        if read_up_to(&file, hdr.phoff, &mut table)? != table.len() {
            return Err(Errno::ENOEXEC);
        }
        let layout = elf::layout(&hdr, &table, USER_END)?;
        Ok(Object { file, hdr, table, layout })
    }

    /// The load bias that puts the file at `base` or a little above, as its alignment wants it.
    fn bias_for(&self, base: u64) -> u64 {
        let l = &self.layout;
        ((base + l.align - 1) & !(l.align - 1)).wrapping_sub(l.start & !(l.align - 1))
    }

    fn map(&self, space: &Space, bias: u64) -> Res<()> {
        let file = self.file.for_mapping();
        for s in elf::segments(&self.table) {
            let start = s.page_start();
            let mut prot = Prot::NONE;
            for (flag, p) in [(elf::PF_R, Prot::R), (elf::PF_W, Prot::W), (elf::PF_X, Prot::X)] {
                if s.flags & flag != 0 {
                    prot = prot | p;
                }
            }
            let in_page = s.vaddr - start;
            let back = if s.filesz == 0 {
                Backing::Anon
            } else {
                // Behind `valid` the mapping reads as zeros: that is the bss.
                let valid = if s.filesz == s.memsz { u64::MAX } else { in_page + s.filesz };
                Backing::File { file: file.clone(), off: s.offset - in_page, valid }
            };
            space.map(bias.wrapping_add(start), s.page_end() - start, prot, MapFlags::FIXED, back)?;
        }
        Ok(())
    }
}

/// The dynamic linker that the program asks for.
fn interpreter(ctx: &FsCtx, program: &Object) -> Res<Option<Object>> {
    let Some((off, len)) = program.layout.interpreter else { return Ok(None) };
    if !(2..=PATH_MAX as u64).contains(&len) {
        return Err(Errno::ENOEXEC);
    }
    let mut name = alloc::vec![0; len as usize];
    if read_up_to(&program.file, off, &mut name)? != name.len() || name.pop() != Some(0) {
        return Err(Errno::ENOEXEC);
    }
    let file = vfs::open_program(ctx, &name)?;
    let mut head = [0; elf::EHDR_SIZE];
    let n = read_up_to(&file, 0, &mut head)?;
    // A damaged linker is not the same as a damaged program.
    let linker = Object::read(file, &head[..n]).map_err(|e| if e == Errno::ENOEXEC { Errno::ELIBBAD } else { e })?;
    Ok(Some(linker))
}

#[allow(clippy::too_many_arguments)]
fn load_elf(ctx: &FsCtx, file: Exe, head: &[u8], path: &[u8], args: &Strings, env: &Strings, limits: Limits, cred: &Cred) -> Res<Image> {
    let program = Object::read(file, head)?;
    let linker = interpreter(ctx, &program)?;
    let bias = if program.hdr.pie { program.bias_for(PIE_BASE + (rand_u64() & 0xfff_ffff) * PAGE) } else { 0 };

    let space = Space::new(limits)?;
    program.map(&space, bias)?;
    let entry = bias.wrapping_add(program.hdr.entry);
    // The linker goes where `mmap` puts things, which is somewhere else in every program.
    let (mut start, mut linker_base) = (entry, 0);
    if let Some(l) = &linker {
        let base = if l.hdr.pie {
            let len = l.layout.end - (l.layout.start & !(l.layout.align - 1)) + l.layout.align - PAGE;
            let hole = space.map(0, len, Prot::NONE, MapFlags::NONE, Backing::Anon)?;
            space.unmap(hole, len)?;
            l.bias_for(hole)
        } else {
            0
        };
        l.map(&space, base)?;
        (start, linker_base) = (base.wrapping_add(l.hdr.entry), base.wrapping_add(l.layout.start));
    }
    let top = space.stack()?;
    let heap_gap = (rand_u64() & 0x1fff) * PAGE;
    space.set_brk(bias.wrapping_add(program.layout.brk).next_multiple_of(PAGE) + heap_gap);

    // The stack, from the top down: the strings, then the vectors that point to them.
    let name_at = top - 8 - (path.len() as u64 + 1);
    let env_at = name_at - env.data.len() as u64;
    let args_at = env_at - args.data.len() as u64;
    let platform_at = args_at - PLATFORM.len() as u64;
    let random_at = (platform_at - 16) & !15;
    space.copy_out(name_at, path)?;
    space.copy_out(env_at, &env.data)?;
    space.copy_out(args_at, &args.data)?;
    space.copy_out(platform_at, PLATFORM)?;
    let mut random = [0; 16];
    fill_random(&mut random);
    space.copy_out(random_at, &random)?;

    let auxv = [
        (3, bias.wrapping_add(program.layout.phdr)), // AT_PHDR
        (4, elf::PHDR_SIZE as u64),          // AT_PHENT
        (5, program.hdr.phnum as u64),               // AT_PHNUM
        (6, PAGE),                           // AT_PAGESZ
        (7, linker_base),                    // AT_BASE
        (8, 0),                              // AT_FLAGS
        (9, entry),                          // AT_ENTRY
        (11, cred.uid as u64),               // AT_UID
        (12, cred.euid as u64),              // AT_EUID
        (13, cred.gid as u64),               // AT_GID
        (14, cred.egid as u64),              // AT_EGID
        (15, platform_at),                   // AT_PLATFORM
        (16, core::arch::x86_64::__cpuid(1).edx as u64), // AT_HWCAP
        (17, 100),                           // AT_CLKTCK
        (23, (cred.uid != cred.euid || cred.gid != cred.egid) as u64), // AT_SECURE
        (25, random_at),                     // AT_RANDOM
        (26, 0),                             // AT_HWCAP2
        (31, name_at),                       // AT_EXECFN
        (51, super::signal::least_stack()),  // AT_MINSIGSTKSZ
        (0, 0),                              // AT_NULL
    ];
    let words = 1 + args.count + 1 + env.count + 1 + auxv.len() * 2;
    let sp = (random_at - words as u64 * 8) & !15;
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(words * 8).map_err(|_| Errno::ENOMEM)?;
    let mut word = |v: u64| out.extend_from_slice(&v.to_le_bytes());
    word(args.count as u64);
    args.addresses(args_at).for_each(&mut word);
    word(0);
    env.addresses(env_at).for_each(&mut word);
    word(0);
    for (kind, value) in auxv {
        word(kind);
        word(value);
    }
    space.copy_out(sp, &out)?;

    space.set_args(ArgSpan { args: (args_at, env_at), env: (env_at, name_at), auxv: (sp + (words - auxv.len() * 2) as u64 * 8, sp + words as u64 * 8) });
    Ok(Image { space, entry: start, stack: sp, exe: program.file })
}

const PLATFORM: &[u8] = b"x86_64\0";

/// `execve`. On success `tf` belongs to the new program.
pub fn execve(tf: &mut TrapFrame, path: u64, argv: u64, envp: u64) -> Res<()> {
    let path = super::space().cstr(path, PATH_MAX)?;
    let ctx = super::current().fs.with(|f| f.clone()).with(|c| c.clone());
    run_user(tf, ctx, &path, argv, envp)
}

pub fn execveat(tf: &mut TrapFrame, dirfd: i32, path: u64, argv: u64, envp: u64, flags: u32) -> Res<()> {
    if flags & !AT_EMPTY_PATH != 0 {
        return Err(Errno::EINVAL);
    }
    let mut path = super::space().cstr(path, PATH_MAX)?;
    let p = super::current();
    let mut ctx = p.fs.with(|f| f.clone()).with(|c| c.clone());
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        path = alloc::format!("/proc/self/fd/{dirfd}").into_bytes();
        p.files.with(|f| f.clone()).get(dirfd)?;
    } else if dirfd != AT_FDCWD && !path.starts_with(b"/") {
        let dir = p.files.with(|f| f.clone()).get(dirfd)?;
        ctx.cwd = dir.place().filter(|p| p.is_dir()).ok_or(Errno::ENOTDIR)?.clone();
    }
    run_user(tf, ctx, &path, argv, envp)
}

/// Starts a program with arguments from the kernel instead of the caller's memory.
pub(super) fn run_kernel(tf: &mut TrapFrame, path: &[u8], args: &[&[u8]], env: &[&[u8]]) -> Res<()> {
    let ctx = super::current().fs.with(|f| f.clone()).with(|c| c.clone());
    run(tf, &ctx, path, Strings::from_list(args)?, Strings::from_list(env)?)
}

fn run_user(tf: &mut TrapFrame, ctx: FsCtx, path: &[u8], argv: u64, envp: u64) -> Res<()> {
    let space = super::space();
    // Strings may take a quarter of the stack, but never more than 6 MiB.
    let stack = super::current().mem_limits().stack;
    let mut budget = (stack / 4).clamp(ARG_MAX as u64, 6 << 20) as usize;
    let args = Strings::from_user(&space, argv, &mut budget)?;
    let env = Strings::from_user(&space, envp, &mut budget)?;
    drop(space);
    run(tf, &ctx, path, args, env)
}

fn run(tf: &mut TrapFrame, ctx: &FsCtx, path: &[u8], args: Strings, env: Strings) -> Res<()> {
    let t = sched::current();
    let p = t.proc();
    let image = load(ctx, path, args, env, p.mem_limits(), &p.cred())?;
    end_other_threads(&t)?;

    // From here on there is no way back: the other threads are gone.
    let files = p.files.with(|f| f.clone());
    let own = match files.is_shared().then(|| files.clone_for_fork()).transpose() {
        Ok(own) => own,
        Err(e) => {
            p.die(signal::SIGKILL as i32);
            return Err(e);
        }
    };
    if t.tid() != p.pid {
        // The program's only thread is its first one, whoever asked for it.
        super::TREE.with(|all| {
            all.tids.remove(&t.tid());
            t.set_tid(p.pid);
            drop(t.th().id.replace(p.id.clone()));
            all.tids.insert(p.pid, t.clone());
        });
    }
    exit::change_space(&t, image.space);
    p.tell_limits(); // they may have changed since `load`
    if let Some(own) = own {
        drop(p.files.replace(own));
        files.leave();
    }
    drop(files);
    p.files.with(|f| f.clone()).close_on_exec();
    p.reset_actions();
    signal::set_altstack(signal::AltStack::NONE);
    p.set_comm(path.rsplit(|&b| b == b'/').next().unwrap_or(path));
    let old_exe = p.exe.replace(Some(image.exe));
    drop(old_exe);
    p.flags.fetch_or(super::EXECED, SeqCst);
    p.exit_signal.store(signal::SIGCHLD, Relaxed);
    sched::set_fs_base(0);
    sched::set_gs_base(0);
    sched::set_fpu(&Fpu::new());
    *tf = TrapFrame::new_user(image.entry, image.stack);
    Ok(())
}

/// A program has one thread when it starts: the one that called `execve`.
fn end_other_threads(t: &Arc<Task>) -> Res<()> {
    let p = t.proc();
    p.sig.with(|s| {
        // Of two threads that want to start a program, the second is ended by the first.
        if signal::is_doomed(t) {
            return Err(Errno::EINTR);
        }
        for other in s.threads.iter().filter(|other| !Arc::ptr_eq(other, t)) {
            let _ = other.th().exiting.compare_exchange(super::STAYS, 0, SeqCst, SeqCst);
            sched::interrupt(other);
        }
        Ok(())
    })?;
    let alone = || p.sig.with(|s| (s.threads.len() == 1).then_some(()));
    wait_killable(&p.thread_gone, alone).ok_or(Errno::EINTR)
}
