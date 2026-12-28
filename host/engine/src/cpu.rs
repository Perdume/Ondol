//! One processor of the guest: finds or makes the translated code to go on with, and does everything that
//! happens between two instructions.

use crate::emit::Asm;
use crate::state::*;
use crate::translate::{Access, Common, Mode, NOTE, ROOM, Translator};
use crate::vm::{LOOK, MAIL, Vm};
use crate::{End, Registers, os};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release, SeqCst};

pub const CR0_PE: u64 = 1;
pub const CR0_WP: u64 = 1 << 16;
pub const CR0_PG: u64 = 1 << 31;
pub const CR4_PGE: u64 = 1 << 7;
pub const CR4_UMIP: u64 = 1 << 11;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;
pub const EFER_LMA: u64 = 1 << 10;
pub const EFER_NXE: u64 = 1 << 11;

pub const TF: u64 = 1 << 8;
pub const IF: u64 = 1 << 9;
pub const DF: u64 = 1 << 10;
pub const NT: u64 = 1 << 14;
pub const RF: u64 = 1 << 16;
pub const AC: u64 = 1 << 18;
const ID: u64 = 1 << 21;
/// Those of RFLAGS that `Cpu::flags` has. The arithmetic ones, DF and AC are in the state.
const KEPT: u64 = TF | IF | 3 << 12 | NT | RF | ID;

/// An exception.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Fault {
    pub vector: u8,
    pub error: Option<u32>,
    /// For CR2.
    pub address: Option<u64>,
}

pub type Res<T> = Result<T, Fault>;

pub const UNDEFINED: Fault = Fault { vector: 6, error: None, address: None };
pub const DIVIDE: Fault = Fault { vector: 0, error: None, address: None };

pub fn protection(error: u32) -> Fault {
    Fault { vector: 13, error: Some(error), address: None }
}

/// What an access is for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Want {
    Read,
    Write,
    Fetch,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Table {
    pub base: u64,
    pub limit: u32,
}

/// Only segments that are used before long mode have a base here.
#[derive(Clone, Copy, Debug, Default)]
pub struct Segment {
    pub selector: u16,
    pub base: u64,
    /// The bits L and D of a code segment.
    pub long: bool,
    pub big: bool,
}

/// A cached translation for fetching instructions.
#[derive(Clone, Copy)]
struct Fetch {
    page: u64,
    user: bool,
    frame: u64,
}

const FETCHES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    pc: u64,
    frame: u64,
    /// The page where the instruction goes on, if it does not end on the first.
    second: u64,
    mode: Mode,
}

/// The keys are numbers that nobody chooses to be bad.
#[derive(Default)]
pub struct Quick(u64);

impl Hasher for Quick {
    fn finish(&self) -> u64 {
        self.0 ^ self.0 >> 32
    }
    fn write(&mut self, b: &[u8]) {
        b.iter().for_each(|b| self.write_u64(*b as u64));
    }
    fn write_u8(&mut self, v: u8) {
        self.write_u64(v as u64);
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

type Map<K, V> = HashMap<K, V, BuildHasherDefault<Quick>>;

/// Numbers for whoever wants to know what the engine does all day.
#[derive(Default, Clone, Debug)]
pub struct Counts {
    pub blocks: u64,
    pub dispatches: u64,
    pub finds: u64,
    pub slow: u64,
    pub steps: u64,
    pub careful: u64,
    pub flushes: u64,
    pub resets: u64,
    pub interrupts: u64,
}

pub struct Cpu {
    pub id: usize,
    /// Counted twice, so that a processor that holds on to it for a moment has a counter of its own: with one
    /// for all, they would wait for each other at every step.
    pub vm: Arc<Arc<Vm>>,
    pub user: bool,
    pub flags: u64,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub sfmask: u64,
    pub cs: Segment,
    /// ES, CS (not used), SS, DS, FS, GS
    pub data: [Segment; 6],
    pub gdt: Table,
    pub idt: Table,
    pub ldt: u16,
    pub task: Segment,
    pub task_limit: u32,
    pub debug: [u64; 8],
    pub halted: bool,
    /// Not started, or put to sleep by INIT.
    pub waits_for_start: bool,
    /// No interrupt before the next instruction is done.
    pub shadow: bool,
    /// Somebody outside has stopped it.
    pub paused: bool,
    /// An exception comes after the instruction, unless that leads into the kernel.
    pub traced: bool,
    in_nmi: bool,
    pub apic: crate::apic::Apic,
    pub counts: Counts,

    code: os::Pages,
    asm: Asm,
    code_begin: usize,
    enter: usize,
    blocks: Map<Key, usize>,
    /// By page, the blocks that have an instruction on it.
    on_page: Map<u64, Vec<Key>>,
    fetches: Vec<Fetch>,
    /// Goes up when blocks are thrown away: holes in them are not there any more.
    generation: u64,
    left_in: u64,
    /// Which parts of the tables have something in them.
    used_tlb: [u64; 2],
    used_codes: [u64; 2],
    /// Something in the kernel's table that a change of CR3 has to remove.
    local: [bool; 2],
    /// The addresses with translations from large pages, of which `invlpg` removes all.
    large: [(u64, u64); 2],
    /// The operand in `State::bounce` that has to be written, and how long it is.
    pending: Option<(u64, usize)>,
}

/// Room for the translated code of one processor, scaled to guest memory so low-spec hosts
/// (especially Windows, where `VirtualAlloc` commits upfront) do not reserve 48 MiB per vCPU unnecessarily.
fn code_size(guest_memory: u64) -> usize {
    if guest_memory <= 96 << 20 {
        12 << 20
    } else if guest_memory <= 192 << 20 {
        16 << 20
    } else if guest_memory <= 512 << 20 {
        24 << 20
    } else {
        48 << 20
    }
}

pub fn canonical(va: u64) -> bool {
    (va as i64) << 16 >> 16 == va as i64
}

impl Cpu {
    pub fn new(vm: Arc<Vm>, id: usize) -> std::io::Result<Box<Cpu>> {
        let code = os::Pages::new(code_size(vm.memory.len()), true)?;
        // SAFETY: only this processor uses it, and `code` stays as long.
        let mut asm = unsafe { Asm::new(code.start(), code.len()) };
        let common = Common::write(&mut asm);
        let c = Box::new(Cpu {
            id,
            vm: Arc::new(vm),
            user: false,
            flags: 0,
            cr0: 0x6000_0010,
            cr2: 0,
            cr3: 0,
            cr4: 0,
            efer: 0,
            star: 0,
            lstar: 0,
            cstar: 0,
            sfmask: 0,
            cs: Segment { selector: 0xf000, base: 0xffff_0000, long: false, big: false },
            data: Default::default(),
            gdt: Table::default(),
            idt: Table { base: 0, limit: 0xffff },
            ldt: 0,
            task: Segment::default(),
            task_limit: 0,
            debug: [0, 0, 0, 0, 0, 0, 0xffff_0ff0, 0x400],
            halted: false,
            waits_for_start: id != 0,
            shadow: false,
            paused: false,
            traced: false,
            in_nmi: false,
            apic: crate::apic::Apic::new(id),
            counts: Counts::default(),
            code_begin: asm.at,
            enter: asm.address(common.enter),
            code,
            asm,
            blocks: Map::default(),
            on_page: Map::default(),
            fetches: vec![Fetch { page: 1, user: false, frame: 0 }; FETCHES],
            generation: 0,
            left_in: 0,
            used_tlb: [!0; 2],
            used_codes: [!0; 2],
            local: [false; 2],
            large: [(u64::MAX, 0); 2],
            pending: None,
        });
        Ok(c)
    }

    /// Runs until the machine ends, on the thread that calls it.
    pub fn run(mut self: Box<Self>) -> Counts {
        let len = size_of::<State>() as u64;
        let cpu: *mut Cpu = &mut *self;
        // SAFETY: `enter` gives `prepare` a piece of this thread's stack that is large enough, and goes on with
        // code that `Common` wrote, which returns when `dispatch` says so.
        unsafe { enter(cpu, prepare, len, self.enter as u64) };
        self.vm.cpus[self.id].kick.store(core::ptr::null_mut(), Release);
        self.counts.clone()
    }

    pub fn is_long(&self) -> bool {
        self.efer & EFER_LMA != 0 && self.cs.long
    }

    // --- flags ------------------------------------------------------------------------------

    pub fn rflags(&self, s: &State) -> u64 {
        let [of, low] = s.flags.to_le_bytes();
        (low & 0xd5) as u64 | ((of & 1) as u64) << 11 | 2 | self.flags | (s.direction as u64) << 10 | (s.ac as u64) << 18
    }

    pub fn set_rflags(&mut self, s: &mut State, v: u64) {
        s.flags = u16::from_le_bytes([(v >> 11 & 1) as u8, (v & 0xd5) as u8 | 2]);
        s.direction = (v & DF != 0) as u8;
        self.set_ac(s, v & AC != 0);
        if v & IF & !self.flags != 0 && self.something_waits() {
            s.kick.fetch_or(LOOK, SeqCst);
        }
        self.flags = v & KEPT;
    }

    /// Is there an interrupt that may have waited for the instruction that is just being made?
    pub fn something_waits(&self) -> bool {
        let mail = &self.vm.cpus[self.id];
        mail.nmi.load(SeqCst) || mail.requested.iter().any(|w| w.load(SeqCst) != 0)
    }

    pub fn set_ac(&mut self, s: &mut State, on: bool) {
        if s.ac != on as u8 {
            s.ac = on as u8;
            if self.cr4 & CR4_SMAP != 0 {
                self.flush_table(s, KERNEL);
            }
        }
    }

    // --- pages ------------------------------------------------------------------------------

    /// Walks through the page tables. Returns the physical address and the flags of the way there, where a
    /// large page has bit 7.
    pub fn walk(&self, va: u64, want: Want, user: bool, ac: bool) -> Res<(u64, u64)> {
        if self.cr0 & CR0_PG == 0 {
            return Ok((va & 0xffff_ffff, 0x67));
        }
        let error = |present: bool| Fault {
            vector: 14,
            error: Some(
                present as u32 | ((want == Want::Write) as u32) << 1 | (user as u32) << 2 | ((want == Want::Fetch && self.efer & EFER_NXE != 0) as u32) << 4,
            ),
            address: Some(va),
        };
        const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
        'again: loop {
            let mut table = self.cr3 & ADDRESS;
            let mut all = 0x6; // writable and for users only if every level says so
            let mut no_execute = 0;
            for level in (0..4).rev() {
                let shift = 12 + 9 * level;
                let entry = self.vm.memory.atomic(table + (va >> shift & 511) * 8).ok_or(error(false))?;
                let e = entry.load(Acquire);
                if e & 1 == 0 {
                    return Err(error(false));
                }
                all &= e;
                no_execute |= e & 1 << 63;
                let leaf = level == 0 || e & 1 << 7 != 0 && level < 3;
                if !leaf {
                    if e & 1 << 5 == 0 && entry.compare_exchange(e, e | 1 << 5, SeqCst, Relaxed).is_err() {
                        continue 'again;
                    }
                    table = e & ADDRESS;
                    continue;
                }
                let (w, u) = (all & 2 != 0, all & 4 != 0);
                let bad = match want {
                    _ if user && !u => true,
                    Want::Fetch => {
                        no_execute != 0 && self.efer & EFER_NXE != 0 || !user && u && self.cr4 & CR4_SMEP != 0
                    }
                    _ if !user && u && self.cr4 & CR4_SMAP != 0 && !ac => true,
                    Want::Write => !w && (user || self.cr0 & CR0_WP != 0),
                    Want::Read => false,
                };
                if bad {
                    return Err(error(true));
                }
                let set = e | 1 << 5 | if want == Want::Write { 1 << 6 } else { 0 };
                if set != e && entry.compare_exchange(e, set, SeqCst, Relaxed).is_err() {
                    continue 'again;
                }
                let inside = (1u64 << shift) - 1;
                let large = if level > 0 { 1 << 7 } else { 0 };
                let writable = w || !user && self.cr0 & CR0_WP == 0;
                let flags = set & (1 << 6 | 1 << 8) | all & 4 | large | if writable { 2 } else { 0 };
                return Ok((e & ADDRESS & !inside | va & inside, flags));
            }
            unreachable!("the last level always has a leaf");
        }
    }

    /// Finds the page and lets translated code find it, too. Returns its physical address, or what `va` is
    /// there if that is not memory.
    fn fill(&mut self, s: &mut State, va: u64, write: bool, user: bool) -> Res<u64> {
        if !canonical(va) {
            return Err(protection(0));
        }
        let want = if write { Want::Write } else { Want::Read };
        let (pa, flags) = self.walk(va, want, user, s.ac != 0)?;
        let frame = pa / PAGE;
        if !self.vm.memory.has_frame(frame) {
            return Ok(pa);
        }
        let table = if user { USER } else { KERNEL };
        let i = tlb_index(va);
        let page = va & !(PAGE - 1);
        self.used_tlb[table] |= 1 << (i / (TLB / 64));
        if flags & 1 << 8 == 0 || self.cr4 & CR4_PGE == 0 {
            self.local[table] = true;
        }
        if flags & 1 << 7 != 0 {
            let (lo, hi) = self.large[table];
            self.large[table] = (lo.min(va & !0x1f_ffff), hi.max(va | 0x1f_ffff));
        }
        let host = self.vm.memory.at(frame * PAGE, PAGE as usize).expect("a page of memory") as u64;
        // A page becomes dirty by the first write, so until then that has to come here.
        let may_write = flags & 1 << 6 != 0 && flags & 2 != 0 && self.vm.mark_writer(frame, self.id);
        s.tlb[table][i] = Entry { read: page, write: if may_write { page } else { no_tag(i) }, host, frame };
        Ok(pa)
    }

    fn flush_table(&mut self, s: &mut State, table: usize) {
        self.counts.flushes += 1;
        let n = TLB / 64;
        let mut used = core::mem::take(&mut self.used_tlb[table]);
        while used != 0 {
            let part = used.trailing_zeros() as usize;
            used &= used - 1;
            for i in part * n..(part + 1) * n {
                s.tlb[table][i] = no_entry(i);
            }
        }
        self.local[table] = false;
        self.large[table] = (u64::MAX, 0);
    }

    fn flush_codes(&mut self, s: &mut State, table: usize) {
        let n = CODES / 64;
        let mut used = core::mem::take(&mut self.used_codes[table]);
        while used != 0 {
            let part = used.trailing_zeros() as usize;
            used &= used - 1;
            for i in part * n..(part + 1) * n {
                s.codes[table][i] = no_code(i);
            }
        }
        self.fetches.iter_mut().filter(|f| f.user == (table == USER)).for_each(|f| f.page = 1);
    }

    /// Forgets all translations, or all that are not global.
    pub fn flush(&mut self, s: &mut State, global: bool) {
        for table in [KERNEL, USER] {
            if global || self.local[table] {
                self.flush_table(s, table);
                self.flush_codes(s, table);
            } else if table == USER {
                self.flush_codes(s, table);
            }
        }
    }

    /// `invlpg`
    pub fn flush_page(&mut self, s: &mut State, va: u64) {
        let i = tlb_index(va);
        for table in [KERNEL, USER] {
            let (lo, hi) = self.large[table];
            if (lo..=hi).contains(&va) {
                self.flush_table(s, table);
                self.flush_codes(s, table);
                continue;
            }
            let e = &mut s.tlb[table][i];
            if e.read == va & !(PAGE - 1) {
                *e = no_entry(i);
            }
            if self.fetches.iter().any(|f| f.user == (table == USER) && f.page == va & !(PAGE - 1)) {
                self.flush_codes(s, table);
            }
        }
    }

    // --- memory, for what is not translated ---------------------------------------------------

    /// Where these bytes are, all of which are on one page. An error if that is not memory.
    pub fn host(&mut self, s: &mut State, va: u64, write: bool, user: bool) -> Res<Result<*mut u8, u64>> {
        let e = &s.tlb[if user { USER } else { KERNEL }][tlb_index(va)];
        let page = va & !(PAGE - 1);
        if (if write { e.write } else { e.read }) == page {
            return Ok(Ok((e.host + va % PAGE) as *mut u8));
        }
        let pa = self.fill(s, va, write, user)?;
        if write && self.vm.memory.has_frame(pa / PAGE) {
            self.vm.spoil(pa / PAGE);
        }
        Ok(self.vm.memory.at(pa, 1).ok_or(pa))
    }

    fn pieces(va: u64, len: usize) -> impl Iterator<Item = (u64, core::ops::Range<usize>)> {
        let first = len.min((PAGE - va % PAGE) as usize);
        core::iter::once((va, 0..first)).chain((first < len).then(|| (va.wrapping_add(first as u64), first..len)))
    }

    /// Up to a page.
    pub fn read(&mut self, s: &mut State, va: u64, to: &mut [u8], user: bool) -> Res<()> {
        for (va, part) in Self::pieces(va, to.len()) {
            let to = &mut to[part];
            match self.host(s, va, false, user)? {
                // SAFETY: inside the guest's memory, on one page.
                Ok(from) => unsafe { core::ptr::copy_nonoverlapping(from, to.as_mut_ptr(), to.len()) },
                Err(pa) => self.read_device(pa, to),
            }
        }
        Ok(())
    }

    /// Up to a page. Either all of it or nothing is written.
    pub fn write(&mut self, s: &mut State, va: u64, from: &[u8], user: bool) -> Res<()> {
        for (va, _) in Self::pieces(va, from.len()).skip(1) {
            let _ = self.host(s, va, true, user)?;
        }
        for (va, part) in Self::pieces(va, from.len()) {
            let from = &from[part];
            match self.host(s, va, true, user)? {
                // SAFETY: as above.
                Ok(to) => unsafe { core::ptr::copy_nonoverlapping(from.as_ptr(), to, from.len()) },
                Err(pa) => self.write_device(pa, from),
            }
        }
        Ok(())
    }

    pub fn read_u64(&mut self, s: &mut State, va: u64, user: bool) -> Res<u64> {
        let mut b = [0; 8];
        self.read(s, va, &mut b, user)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn read_device(&mut self, pa: u64, to: &mut [u8]) {
        for (n, part) in to.chunks_mut(4).enumerate() {
            let at = pa + 4 * n as u64;
            let v = match crate::apic::offset(at) {
                Some(reg) => self.apic.read(&self.vm, reg),
                None => self.vm.board.read_memory(&self.vm, at, part.len()),
            };
            part.copy_from_slice(&v.to_le_bytes()[..part.len()]);
        }
    }

    pub fn write_device(&mut self, pa: u64, from: &[u8]) {
        for (n, part) in from.chunks(4).enumerate() {
            let mut b = [0; 4];
            b[..part.len()].copy_from_slice(part);
            let (at, v) = (pa + 4 * n as u64, u32::from_le_bytes(b));
            match crate::apic::offset(at) {
                Some(reg) => self.apic.write(&self.vm, reg, v),
                None => self.vm.clone().board.write_memory(&self.vm, at, part.len(), v),
            }
        }
    }

    // --- what translated code calls -----------------------------------------------------------

    /// The access to the address in `State::address` needs more than a look into the table. Leaves there where
    /// it can be made. False if the instruction does not go on.
    fn slow(&mut self, s: &mut State) -> bool {
        // SAFETY: the note follows the call that has led here.
        let (pc, access) = unsafe { ((s.back as *const u64).read_unaligned(), Access((s.back as *const u32).add(2).read_unaligned())) };
        s.back += NOTE as u64;
        self.counts.slow += 1;
        match self.make_reachable(s, pc, access) {
            Ok(true) => true,
            Ok(false) => {
                (s.rip, s.why) = (pc, Why::Careful as u32);
                false
            }
            Err(f) => {
                s.rip = pc;
                let nowhere = f == protection(0) && !canonical(s.address);
                let f = if nowhere && self.is_on_stack(pc) { Fault { vector: 12, ..f } } else { f };
                self.raise(s, f);
                false
            }
        }
    }

    /// Does the instruction at `pc` get to its operand through the stack segment?
    fn is_on_stack(&mut self, pc: u64) -> bool {
        let mut b = [0; crate::decode::LONGEST];
        let first = b.len().min((PAGE - pc % PAGE) as usize);
        self.peek(pc, &mut b[..first]);
        if first < b.len() {
            self.peek(pc + first as u64, &mut b[first..]);
        }
        crate::decode::decode(&b, pc).is_some_and(|i| i.is_on_stack())
    }

    fn make_reachable(&mut self, s: &mut State, _pc: u64, access: Access) -> Res<bool> {
        let (va, size, user) = (s.address, access.size(), self.user);
        if access.aligned() && va % 16 != 0 {
            return Err(protection(0));
        }
        if va % PAGE + size as u64 <= PAGE {
            let e = &s.tlb[if user { USER } else { KERNEL }][tlb_index(va)];
            let page = va & !(PAGE - 1);
            if (if access.writes() { e.write } else { e.read }) == page {
                s.address = e.host + va % PAGE;
                return Ok(true);
            }
            let pa = self.fill(s, va, access.writes(), user)?;
            if let Some(host) = self.vm.memory.at(pa, size) {
                if access.writes() && self.vm.spoil(pa / PAGE) & 1 << self.id != 0 && !access.careful() {
                    // Maybe the very code that is running. After this instruction we look again.
                    return Ok(false);
                }
                s.address = host as u64;
                return Ok(true);
            }
        }
        if access.writes() && !access.careful() {
            return Ok(false);
        }
        // Not in one piece, or not memory: through a copy.
        let mut b = [0u8; 32];
        if access.writes() {
            for (va, _) in Self::pieces(va, size) {
                let _ = self.host(s, va, true, user)?;
            }
            self.pending = Some((va, size));
        }
        if access.reads() {
            self.read(s, va, &mut b[..size], user)?;
        }
        for (to, from) in s.bounce.iter_mut().zip(b.chunks_exact(8)) {
            *to = u64::from_le_bytes(from.try_into().unwrap());
        }
        s.address = s.bounce.as_ptr() as u64;
        Ok(true)
    }

    fn commit(&mut self, s: &mut State) {
        if let Some((va, size)) = self.pending.take() {
            let mut b = [0u8; 32];
            for (to, from) in b.chunks_exact_mut(8).zip(s.bounce) {
                to.copy_from_slice(&from.to_le_bytes());
            }
            // It was possible a moment ago, and nothing that this processor knows about pages has changed.
            let _ = self.write(s, va, &b[..size], self.user);
        }
    }

    /// True if translated code goes on after the instruction.
    fn step(&mut self, s: &mut State) -> bool {
        // SAFETY: as in `slow`.
        let (pc, note) = unsafe { ((s.back as *const u64).read_unaligned(), Access((s.back as *const u32).add(2).read_unaligned())) };
        s.back += NOTE as u64;
        s.rip = pc;
        s.why = Why::Go as u32;
        self.counts.steps += 1;
        match crate::step::step(self, s) {
            Ok(goes_on) => goes_on && !note.is_last(),
            Err(f) => {
                s.rip = pc;
                self.raise(s, f);
                false
            }
        }
    }

    // --- exceptions and interrupts --------------------------------------------------------------

    /// The instruction at `rip` has failed.
    pub fn raise(&mut self, s: &mut State, f: Fault) {
        s.why = Why::Raised as u32;
        if let Some(a) = f.address {
            self.cr2 = a;
        }
        if !matches!(f.vector, 1 | 3) {
            self.flags |= RF;
        }
        let r = self.deliver(s, f.vector, f.error, false);
        self.flags &= !RF;
        let Err(second) = r else { return };
        if f.vector == 8 || self.deliver(s, 8, Some(0), false).is_err() {
            self.trace(format_args!("triple fault: {f:?}, then {second:?}, at {:#x}", s.rip));
            self.vm.stop(End::Reset);
        }
    }

    pub fn trace(&self, args: core::fmt::Arguments) {
        self.vm.board.note(&format!("engine: cpu {}: {args}\n", self.id));
    }

    /// Goes through the gate of this vector. `software`: an `int` instruction, which needs permission.
    pub fn deliver(&mut self, s: &mut State, vector: u8, error: Option<u32>, software: bool) -> Res<()> {
        if !self.is_long() {
            return Err(protection(0));
        }
        let at = vector as u64 * 16;
        let bad = protection(at as u32 / 2 | 2);
        if at + 15 > self.idt.limit as u64 {
            return Err(bad);
        }
        let low = self.read_u64(s, self.idt.base.wrapping_add(at), false)?;
        let high = self.read_u64(s, self.idt.base.wrapping_add(at + 8), false)?;
        let kind = low >> 40 & 0x1f;
        if !matches!(kind, 0xe | 0xf) || software && (low >> 45 & 3 < 3) && self.user {
            return Err(bad);
        }
        if low >> 47 & 1 == 0 {
            return Err(Fault { vector: 11, ..bad });
        }
        let to = low & 0xffff | low >> 32 & 0xffff_0000 | high << 32;
        let selector = (low >> 16) as u16;
        let descriptor = self.descriptor(s, selector)?;
        if descriptor >> 43 & 3 != 3 || descriptor >> 45 & 3 != 0 || descriptor >> 53 & 1 == 0 {
            return Err(protection(selector as u32 & !3));
        }
        let ist = low >> 32 & 7;
        let old = s.regs[4];
        let top = if ist != 0 {
            self.read_u64(s, self.task.base + 0x1c + 8 * ist, false)?
        } else if self.user {
            self.read_u64(s, self.task.base + 4, false)?
        } else {
            old
        } & !15;
        let flags = self.rflags(s);
        let mut frame = Vec::with_capacity(48);
        if let Some(e) = error {
            frame.extend((e as u64).to_le_bytes());
        }
        let cs = self.cs.selector as u64;
        for v in [s.rip, cs, flags, old, self.data[2].selector as u64] {
            frame.extend(v.to_le_bytes());
        }
        let sp = top.wrapping_sub(frame.len() as u64);
        self.write(s, sp, &frame, false)?;
        if self.user {
            self.data[2] = Segment::default();
        }
        self.user = false;
        self.cs = Segment { selector: selector & !3, base: 0, long: true, big: false };
        self.flags &= !(TF | NT | RF);
        if kind == 0xe {
            self.flags &= !IF;
        }
        s.regs[4] = sp;
        s.rip = to;
        self.traced = false;
        if vector == 2 {
            self.in_nmi = true;
        }
        Ok(())
    }

    pub fn end_nmi(&mut self, s: &State) {
        self.in_nmi = false;
        if self.something_waits() {
            s.kick.fetch_or(LOOK, SeqCst);
        }
    }

    /// Reads a descriptor from the GDT.
    pub fn descriptor(&mut self, s: &mut State, selector: u16) -> Res<u64> {
        let at = (selector & !7) as u64;
        let bad = protection(selector as u32 & !3);
        if selector & !3 == 0 || selector & 4 != 0 || at + 7 > self.gdt.limit as u64 {
            return Err(bad);
        }
        self.read_u64(s, self.gdt.base.wrapping_add(at), false)
    }

    // --- between blocks -----------------------------------------------------------------------

    pub fn registers(&self, s: &State) -> Registers {
        Registers {
            rip: s.rip,
            rsp: s.regs[4],
            rflags: self.rflags(s),
            cr0: self.cr0,
            cr3: self.cr3,
            cr4: self.cr4,
            efer: self.efer,
            idt: (self.idt.base, self.idt.limit as u16),
            user: self.user,
            halted: self.halted || self.waits_for_start,
        }
    }

    /// Reads what the kernel would find at `va`, on one page. False if there is nothing.
    pub fn inspect(&self, va: u64, to: &mut [u8]) -> bool {
        canonical(va) && self.walk(va, Want::Read, false, true).is_ok_and(|(pa, _)| self.vm.memory.read(pa, to))
    }

    /// Somebody wants something of this processor.
    fn open_mail(&mut self, s: &mut State) {
        let vm = self.vm.clone();
        let mail = &vm.cpus[self.id];
        self.answer_forget(s);
        let stale = core::mem::take(&mut *mail.stale.lock().unwrap());
        for frame in stale {
            self.drop_page(s, frame);
        }
        loop {
            for call in core::mem::take(&mut *mail.calls.lock().unwrap()) {
                call(self, s);
            }
            if !self.paused || vm.stopping.load(SeqCst) {
                break;
            }
            std::thread::park_timeout(os::LONG);
        }
        if mail.init.swap(false, SeqCst) {
            self.waits_for_start = true;
            self.halted = false;
        }
        let start = mail.start.swap(0, SeqCst);
        if start != 0 && self.waits_for_start {
            self.start_at(s, start & 0xff);
        }
    }

    fn answer_forget(&mut self, s: &mut State) {
        let vm = self.vm.clone();
        let mail = &vm.cpus[self.id];
        let n = mail.forget.load(SeqCst);
        if n != mail.forgotten.load(Relaxed) {
            self.forget_writes(s);
            vm.answer_forget(self.id, n);
        }
    }

    fn forget_writes(&mut self, s: &mut State) {
        for t in &mut s.tlb {
            for (i, e) in t.iter_mut().enumerate() {
                e.write = no_tag(i);
            }
        }
    }

    /// What a processor is after INIT and a start-up interrupt.
    fn start_at(&mut self, s: &mut State, page: u32) {
        self.waits_for_start = false;
        self.user = false;
        self.flags = 0;
        (self.cr0, self.cr3, self.cr4, self.efer) = (0x6000_0010, 0, 0, 0);
        self.cs = Segment { selector: (page << 8) as u16, base: (page << 12) as u64, long: false, big: false };
        self.data = Default::default();
        self.idt = Table { base: 0, limit: 0xffff };
        self.gdt = Table::default();
        self.apic.reset();
        self.flush(s, true);
        (s.regs, s.rip) = ([0; 16], 0);
        self.set_rflags(s, 0);
    }

    fn drop_page(&mut self, s: &mut State, frame: u64) {
        let Some(keys) = self.on_page.remove(&frame) else { return };
        for k in keys {
            self.blocks.remove(&k);
        }
        self.generation += 1;
        self.flush_codes(s, KERNEL);
        self.flush_codes(s, USER);
    }

    fn drop_all(&mut self, s: &mut State) {
        self.counts.resets += 1;
        self.blocks.clear();
        self.on_page.clear();
        self.generation += 1;
        self.asm.at = self.code_begin;
        self.flush_codes(s, KERNEL);
        self.flush_codes(s, USER);
    }

    /// The next thing to do: the address of translated code, or 0 at the end of the machine.
    fn dispatch(&mut self, s: &mut State) -> u64 {
        self.counts.dispatches += 1;
        let why = s.why;
        s.why = Why::Go as u32;
        let link = (why == Why::Link as u32).then_some((s.hole, self.generation, s.rip));
        let careful = why == Why::Careful as u32;
        if self.traced && why != Why::Raised as u32 && !careful {
            self.traced = false;
            self.debug[6] |= 1 << 14;
            self.raise(s, Fault { vector: 1, error: None, address: None });
        }
        loop {
            if self.vm.stopping.load(Relaxed) {
                return 0;
            }
            if s.kick.load(Relaxed) != 0 {
                if s.kick.swap(0, SeqCst) & MAIL != 0 {
                    self.open_mail(s);
                }
                if self.waits_for_start {
                    std::thread::park_timeout(os::LONG);
                    s.kick.fetch_or(LOOK | MAIL, SeqCst);
                    continue;
                }
                if careful {
                    s.kick.fetch_or(LOOK, SeqCst);
                } else {
                    self.take_interrupt(s);
                }
            }
            if self.waits_for_start || self.halted {
                std::thread::park_timeout(os::LONG);
                s.kick.fetch_or(LOOK | MAIL, SeqCst);
                continue;
            }
            let after_sti = core::mem::take(&mut self.shadow);
            if after_sti {
                s.kick.fetch_or(LOOK, SeqCst); // after the next one we look again
            }
            if !self.is_long() {
                if let Err(f) = crate::legacy::step(self, s) {
                    self.trace(format_args!("before long mode, at {:#x}+{:#x}: {f:?}", self.cs.base, s.rip));
                    self.vm.stop(End::Reset);
                }
                continue;
            }
            let traced = self.flags & TF != 0;
            let mode = Mode { user: self.user, careful, single: traced || after_sti };
            if link.is_none() && !careful && !mode.single {
                let known = s.codes[if self.user { USER } else { KERNEL }][code_index(s.rip)];
                if known.pc == s.rip {
                    self.traced = false;
                    return known.at;
                }
            }
            match self.find(s, mode) {
                Ok(at) => {
                    self.traced = traced;
                    if careful {
                        self.counts.careful += 1;
                    } else if !mode.single {
                        self.remember(s, at, link);
                    }
                    return at as u64;
                }
                Err(f) => self.raise(s, f),
            }
        }
    }

    /// Lets the way that has led here be shorter the next time.
    fn remember(&mut self, s: &mut State, at: usize, link: Option<(u64, u64, u64)>) {
        let table = if self.user { USER } else { KERNEL };
        let i = code_index(s.rip);
        let old = core::mem::replace(&mut s.codes[table][i], Code { pc: s.rip, at: at as u64 });
        self.used_codes[table] |= 1 << (i / (CODES / 64));
        if old.at != 0 && old.pc != s.rip {
            let i = other_code(i);
            s.codes[table][i] = old;
            self.used_codes[table] |= 1 << (i / (CODES / 64));
        }
        // An interrupt may have come between, and led elsewhere.
        if let Some((hole, generation, to)) = link
            && generation == self.generation
            && to == s.rip
            && self.left_in == 0
        {
            let distance = at as i64 - (hole as i64 + 4);
            // SAFETY: the place of a distance in our own code, which nobody else runs.
            unsafe { (hole as *mut i32).write_unaligned(distance as i32) };
        }
    }

    fn take_interrupt(&mut self, s: &mut State) {
        let vm = self.vm.clone();
        let mail = &vm.cpus[self.id];
        if self.shadow {
            s.kick.fetch_or(LOOK, SeqCst);
            return;
        }
        if !self.in_nmi && mail.nmi.swap(false, SeqCst) {
            self.halted = false;
            self.traced = false;
            if self.deliver(s, 2, None, false).is_err() {
                vm.stop(End::Reset);
            }
            return;
        }
        if self.flags & IF == 0 {
            return;
        }
        if let Some(vector) = self.apic.accept(mail) {
            self.counts.interrupts += 1;
            self.halted = false;
            self.traced = false;
            if let Err(f) = self.deliver(s, vector, None, false) {
                self.raise(s, f);
            }
        }
    }

    /// The frame to fetch instructions from.
    fn fetch(&mut self, va: u64) -> Res<u64> {
        let page = va & !(PAGE - 1);
        let i = (va >> 12) as usize % FETCHES;
        let f = self.fetches[i];
        if f.page == page && f.user == self.user {
            return Ok(f.frame);
        }
        if !canonical(va) {
            return Err(protection(0));
        }
        let (pa, flags) = self.walk(va, Want::Fetch, self.user, false)?;
        let frame = pa / PAGE;
        if !self.vm.memory.has_frame(frame) {
            return Err(protection(0));
        }
        let table = if self.user { USER } else { KERNEL };
        if flags & 1 << 8 == 0 || self.cr4 & CR4_PGE == 0 {
            self.local[table] = true;
        }
        if flags & 1 << 7 != 0 {
            let (lo, hi) = self.large[table];
            self.large[table] = (lo.min(va & !0x1f_ffff), hi.max(va | 0x1f_ffff));
        }
        self.fetches[i] = Fetch { page, user: self.user, frame };
        Ok(frame)
    }

    /// Bytes to be executed at `va`, which are on one page. Returns how many there are.
    pub fn peek(&mut self, va: u64, to: &mut [u8]) -> usize {
        let Ok(frame) = self.fetch(va) else { return 0 };
        if self.vm.memory.read(frame * PAGE + va % PAGE, to) { to.len() } else { 0 }
    }

    /// The code for what is at `rip`.
    fn find(&mut self, s: &mut State, mode: Mode) -> Res<usize> {
        self.counts.finds += 1;
        self.left_in = 0;
        let pc = s.rip;
        let frame = self.fetch(pc)?;
        let mut key = Key { pc, frame, second: 0, mode };
        if let Some(at) = self.blocks.get(&key) {
            return Ok(*at);
        }
        let near_end = pc % PAGE > PAGE - crate::decode::LONGEST as u64;
        if near_end && let Ok(second) = self.fetch((pc | (PAGE - 1)).wrapping_add(1)) {
            if let Some(at) = self.blocks.get(&Key { second: second + 1, ..key }) {
                self.left_in = 1;
                return Ok(*at);
            }
        }
        let mut page = [0u8; 2 * PAGE as usize];
        let first = PAGE as usize;
        self.guard(s, frame);
        self.vm.memory.read(frame * PAGE, &mut page[..first]);
        let mut len = first;
        if near_end && crate::decode::decode(&page[(pc % PAGE) as usize..first], pc).is_none() {
            let second = self.fetch((pc | (PAGE - 1)).wrapping_add(1))?;
            key.second = second + 1;
            self.left_in = 1;
            self.guard(s, second);
            self.vm.memory.read(second * PAGE, &mut page[first..]);
            len = 2 * first;
        }
        if self.asm.left() < ROOM {
            self.drop_all(s);
        }
        let blocks = &self.blocks;
        let find = |to| blocks.get(&Key { pc: to, frame, second: 0, mode }).copied();
        let base = self.asm.address(0);
        let find = |to| find(to).map(|at| at - base);
        let begin = Translator::new(&mut self.asm, mode, &find).block(&page[..len], pc);
        let at = self.asm.address(begin);
        self.counts.blocks += 1;
        self.blocks.insert(key, at);
        self.on_page.entry(frame).or_default().push(key);
        if key.second != 0 {
            self.on_page.entry(key.second - 1).or_default().push(key);
        }
        Ok(at)
    }

    /// From now on, whoever writes to this page tells us.
    fn guard(&mut self, s: &mut State, frame: u64) {
        let who = self.vm.mark_code(frame, self.id);
        if who == 0 {
            return;
        }
        let vm = self.vm.clone();
        if who & 1 << self.id != 0 {
            for t in &mut s.tlb {
                for (i, e) in t.iter_mut().enumerate().filter(|(_, e)| e.frame == frame) {
                    e.write = no_tag(i);
                }
            }
        }
        let others = (0..vm.cpus.len()).filter(|&i| i != self.id && who & 1 << i != 0);
        let asked: Vec<_> = others.map(|i| (i, vm.ask_to_forget(i))).collect();
        for (i, n) in asked {
            while !vm.has_forgotten(i, n) && !vm.stopping.load(Relaxed) {
                // It may be waiting for us.
                self.answer_forget(s);
                std::thread::yield_now();
            }
        }
    }
}

// --- the way in ---------------------------------------------------------------------------------

type Call = extern "sysv64" fn(&mut State) -> u64;

fn cpu(s: &mut State) -> &'static mut Cpu {
    // SAFETY: set by `prepare` to the processor that runs on this thread. Nobody else has a reference to it
    // while `Cpu::run` does not return.
    unsafe { &mut *(s.cpu as *mut Cpu) }
}

extern "sysv64" fn dispatch(s: &mut State) -> u64 {
    cpu(s).dispatch(s)
}

extern "sysv64" fn slow(s: &mut State) -> u64 {
    !cpu(s).slow(s) as u64
}

extern "sysv64" fn step(s: &mut State) -> u64 {
    !cpu(s).step(s) as u64
}

extern "sysv64" fn commit(s: &mut State) -> u64 {
    cpu(s).commit(s);
    0
}

/// Fills in the state, whose memory has anything in it but `host_stack`.
extern "sysv64" fn prepare(c: *mut Cpu, s: *mut State) {
    // SAFETY: `enter` gives us memory for a state that nobody else uses, and any bytes are one.
    let (c, s) = unsafe {
        let host_stack = (*s).host_stack;
        s.write_bytes(0, 1);
        (*s).host_stack = host_stack;
        (&mut *c, &mut *s)
    };
    s.cpu = &raw mut *c as u64;
    s.dispatch = dispatch as Call as *const () as u64;
    s.slow = slow as Call as *const () as u64;
    s.step = step as Call as *const () as u64;
    s.commit = commit as Call as *const () as u64;
    let mut again = {
        // SAFETY: the beginning of our own code, where the same bytes were written before.
        unsafe { Asm::new(c.code.start(), c.code_begin) }
    };
    let common = Common::write(&mut again);
    s.to_slow = again.address(common.to_slow) as u64;
    s.to_step = again.address(common.to_step) as u64;
    s.to_commit = again.address(common.to_commit) as u64;
    s.to_exit = again.address(common.to_exit) as u64;
    c.flush(s, true);
    c.used_tlb = [!0; 2];
    c.used_codes = [!0; 2];
    c.flush(s, true);
    c.set_rflags(s, 0);
    crate::step::reset_media();
    if c.id == 0 {
        c.vm.clone().board.boot.start(c, s);
    }
    let mail = &c.vm.cpus[c.id];
    let _ = mail.thread.set(std::thread::current());
    s.kick.store(LOOK | MAIL, SeqCst);
    mail.kick.store(&raw mut s.kick, Release);
}

/// Makes room for a state of `len` bytes on the stack, page by page as Windows wants it, lets `prepare` fill it in
/// and goes on at `code` with RSP there.
///
/// # Safety
/// `code` keeps RSP and leaves to `State::host_stack`, as `Common` does.
#[unsafe(naked)]
unsafe extern "sysv64" fn enter(c: *mut Cpu, prepare: extern "sysv64" fn(*mut Cpu, *mut State), len: u64, code: u64) {
    core::arch::naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "sub rsp, 24",
        "stmxcsr [rsp]",
        "fnstcw [rsp + 4]",
        "lea rax, [rip + 3f]",
        "push rax",
        "mov rax, rsp",
        "mov r12, rcx",
        "sub rdx, 1",
        "or rdx, 4095",
        "add rdx, 4097",
        "2:",
        "sub rsp, 4096",
        "test [rsp], rsp",
        "sub rdx, 4096",
        "jnz 2b",
        "and rsp, -4096",
        "mov [rsp + {host_stack}], rax",
        "mov rax, rsi",
        "mov rsi, rsp",
        "call rax",
        "jmp r12",
        "3:",
        "fninit",
        "fldcw [rsp + 4]",
        "ldmxcsr [rsp]",
        "add rsp, 24",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        host_stack = const core::mem::offset_of!(State, host_stack),
    )
}
