//! From the guest's instructions to ours (docs/ENGINE.md, section 2).
//!
//! Both are x86-64, so most instructions stay what they are. What changes is where their operands are:
//! memory is behind a table of cached translations, three of the guest's registers are in memory, and three
//! others are in the registers that those have left free, because the translated code needs RSP for itself,
//! and RBX and RBP to find memory with.
//!
//! The flags of the guest are in the flags of the processor or in `State::flags`, or nowhere if nobody looks
//! at them any more.

use crate::decode::{ALL, Act, Info, Inst, Kind, LONGEST, Seg, Use, decode};
use crate::emit::{Asm, Hole, Op, RAX, RBP, RBX, RCX, RDX, RSP, Rm, at, op, op_w};
use crate::state::*;
use core::mem::offset_of;

/// Which register of ours has the guest's. Those with 0xff are in `State::regs`.
pub const HOME: [u8; 16] = [0, 1, 2, 9, 11, 10, 6, 7, 8, AWAY, AWAY, AWAY, 12, 13, 14, 15];
pub const AWAY: u8 = 0xff;

const GRSP: u8 = 4;
const GRBP: u8 = 5;

/// How translated code differs beyond the guest's instructions.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Mode {
    pub user: bool,
    /// One instruction, and none of its accesses goes straight to memory.
    pub careful: bool,
    /// One instruction.
    pub single: bool,
}

/// About an access, for `slow`. In the code it follows the call.
#[derive(Clone, Copy, PartialEq)]
pub struct Access(pub u32);

impl Access {
    pub fn new(size: u8, reads: bool, writes: bool, aligned: bool, careful: bool) -> Access {
        Access(size as u32 | (reads as u32) << 8 | (writes as u32) << 9 | (aligned as u32) << 10 | (careful as u32) << 11)
    }
    pub fn size(self) -> usize {
        (self.0 & 0xff) as usize
    }
    pub fn reads(self) -> bool {
        self.0 & 1 << 8 != 0
    }
    pub fn writes(self) -> bool {
        self.0 & 1 << 9 != 0
    }
    pub fn aligned(self) -> bool {
        self.0 & 1 << 10 != 0
    }
    pub fn careful(self) -> bool {
        self.0 & 1 << 11 != 0
    }
    /// For `step`: there is no translated code behind it to come back to.
    pub fn is_last(self) -> bool {
        self == LAST
    }
}

const LAST: Access = Access(1 << 12);

/// After a call to `slow` or `step`: the address of the instruction, and an `Access`.
pub const NOTE: usize = 12;

const MOST: usize = 96;

/// Translated instructions of one page of the guest.
pub struct Translator<'a> {
    pub a: &'a mut Asm,
    pub mode: Mode,
    /// Where the code is found that a jump within the page leads to.
    pub find: &'a dyn Fn(u64) -> Option<usize>,
    live: Vec<u8>,
    list: Vec<(Inst, Info)>,
    /// Where the flags are: in the processor, or in the state.
    here: bool,
    /// Flags that count after the present instruction.
    after: u8,
    now: Inst,
    /// Rare ways out of the straight line, written behind it.
    asides: Vec<Aside>,
    start: u64,
    /// An instruction that goes on where the page ends. It has a block of its own, to which no jump leads
    /// directly, because the next page may become another one.
    split: Option<u64>,
}

enum Aside {
    /// Asks `slow` for the address, whose tag has been subtracted or not, and goes back.
    Slow { from: Vec<(Hole, bool)>, tag: usize, pc: u64, access: Access, back: usize },
    /// Goes to a constant address, and comes to us on the way.
    Go { from: Hole, to: u64 },
    /// The same, if the address is not in the other place where its code may be found either.
    Far { from: Hole, to: u64, code: usize },
    /// Goes there on the shortest way. What was known about the flags, and which of them count.
    Branch { from: Hole, to: u64, now: Inst, here: bool, after: u8 },
    /// Goes to the address in RBP. RBX has its place in the table, if the first of these jumps is not taken.
    GoRbp { kicked: Hole, other: Hole, table: usize },
    /// Lets `step` do the instruction, after which nothing is known.
    Step { from: Hole, pc: u64 },
}

fn s(offset: usize) -> Rm {
    at(RSP, offset)
}

/// Where a register that has no home is.
fn slot(r: u8) -> Rm {
    s(offset_of!(State, regs) + 8 * r as usize)
}

/// The least that a block takes.
pub const ROOM: usize = MOST * 400;

/// Whether the instruction ends a block.
fn is_end(i: &Info) -> bool {
    use Act::*;
    matches!(i.act, StepAway | Jump | JumpRm | Call | CallRm | Return | Undefined)
}

impl<'a> Translator<'a> {
    pub fn new(a: &'a mut Asm, mode: Mode, find: &'a dyn Fn(u64) -> Option<usize>) -> Self {
        Translator {
            a,
            mode,
            find,
            live: Vec::new(),
            list: Vec::new(),
            here: false,
            after: 0,
            now: Inst::default(),
            asides: Vec::new(),
            start: 0,
            split: None,
        }
    }

    /// Which flags the code from `pc` on looks at before it sets them. `page` has the bytes of the page.
    fn wanted(&self, page: &[u8], mut pc: u64, depth: u32) -> u8 {
        let mut open = ALL;
        let mut wanted = 0;
        for _ in 0..12 {
            if (pc ^ self.start) >= PAGE {
                break;
            }
            let Some(i) = decode(&page[(pc % PAGE) as usize..], pc) else { break };
            let info = i.info();
            wanted |= info.reads & open;
            open &= !info.kills;
            if open == 0 {
                return wanted;
            }
            match info.act {
                Act::Jump => pc = i.target(),
                Act::JumpIf(_) if depth > 0 => {
                    let both = self.wanted(page, i.target(), depth - 1) | self.wanted(page, i.next(), depth - 1);
                    return wanted | both & open;
                }
                Act::JumpIf(_) | Act::JumpCount(_) => break,
                _ if is_end(&info) => break,
                _ => pc = i.next(),
            }
        }
        wanted | open
    }

    /// Translates from `pc` on. `page` is the page that it is on, or more if the first instruction is not on
    /// one page alone, which then is all. Returns where the code begins.
    pub fn block(&mut self, page: &[u8], pc: u64) -> usize {
        self.start = pc;
        let one = self.mode.single || self.mode.careful;
        let mut next = pc;
        while self.list.len() < MOST && (next ^ pc) < PAGE {
            let at = (next % PAGE) as usize;
            let Some(i) = decode(&page[at..page.len().min(at + LONGEST)], next) else {
                self.split = Some(next);
                break;
            };
            let info = i.info();
            next = i.next();
            self.list.push((i, info));
            if one || is_end(&info) || page.len() > PAGE as usize {
                break;
            }
        }
        let begin = self.a.at;
        let Some(&(last, info)) = self.list.last() else {
            // Bytes that are no instruction, or one that goes on where there is no page.
            self.now = Inst { pc, ..Default::default() };
            self.leave_to_step(pc);
            self.finish();
            return begin;
        };
        // From the end to the beginning: which flags count after each instruction?
        self.live = vec![0; self.list.len()];
        let mut count = if is_end(&info) && !matches!(info.act, Act::Jump) { ALL } else { ALL & self.end(page, &last, &info) };
        for n in (0..self.list.len()).rev() {
            let (i, info) = self.list[n];
            if let Act::JumpIf(_) = info.act {
                count |= self.wanted(page, i.target(), 1);
            }
            if let Act::JumpCount(_) = info.act {
                count = ALL;
            }
            self.live[n] = count;
            count = count & !info.kills | info.reads;
        }
        let list = core::mem::take(&mut self.list);
        let mut open = true;
        for (n, (i, info)) in list.iter().enumerate() {
            self.now = *i;
            self.after = self.live[n];
            self.instruction(i, info);
            open = !is_end(info);
        }
        if open {
            self.after = *self.live.last().unwrap();
            self.go(next);
        }
        self.finish();
        begin
    }

    fn end(&self, page: &[u8], last: &Inst, info: &Info) -> u8 {
        let to = if info.act == Act::Jump { last.target() } else { last.next() };
        if page.len() > PAGE as usize { ALL } else { self.wanted(page, to, 2) }
    }

    // --- flags ------------------------------------------------------------------------------

    /// Puts the flags where they stay when the processor's own change. They are needed.
    fn save_flags(&mut self) {
        self.a.mov(RBX, RAX);
        self.a.b(0x9f); // lahf
        self.a.rm(Op { map: 1, ..op(0x90) }, 0, Rm::Reg(RAX)); // seto al
        self.a.rm(Op { p66: true, ..op(0x89) }, RAX, s(offset_of!(State, flags)));
        self.a.mov(RAX, RBX);
    }

    /// Uses no register, because the operands may be in them already.
    fn load_flags(&mut self) {
        let kept = s(offset_of!(State, scratch) + 8);
        self.a.store(kept, RAX);
        self.a.rm(Op { map: 1, ..op(0xb7) }, RAX, s(offset_of!(State, flags)));
        self.a.bytes(&[0x04, 0x7f]); // add al, 0x7f: overflows if it was 1
        self.a.b(0x9e); // sahf
        self.a.load(RAX, kept);
    }

    /// Before something that spoils the processor's flags, if `needed` of them will be looked at.
    fn put_away(&mut self, needed: u8) {
        if self.here && needed != 0 {
            self.save_flags();
        }
        self.here = false;
    }

    /// Flags that count before the present instruction.
    fn before(&self, info: &Info) -> u8 {
        self.after & !info.kills | info.reads
    }

    /// Makes the processor's flags the guest's, as far as the instruction needs them.
    fn bring(&mut self, info: &Info) {
        let through = if info.changes != 0 { self.after & !info.kills } else { 0 };
        if !self.here && info.reads | through != 0 {
            self.load_flags();
            self.here = true;
        }
    }

    fn changed(&mut self, info: &Info) {
        if info.changes != 0 {
            self.here = true;
        }
    }

    // --- memory -----------------------------------------------------------------------------

    /// The guest's register, in one of ours: its home or, loaded, in `spare`.
    fn get(&mut self, r: u8, spare: u8) -> u8 {
        match HOME[r as usize] {
            AWAY => {
                self.a.load(spare, slot(r));
                spare
            }
            h => h,
        }
    }

    fn put(&mut self, r: u8, from: u8) {
        match HOME[r as usize] {
            AWAY => self.a.store(slot(r), from),
            h if h != from => self.a.mov(h, from),
            _ => {}
        }
    }

    /// Computes the address of the operand into `to`, without the base of a segment.
    fn effective(&mut self, i: &Inst, to: u8) {
        let spare = if to == RBP { RBX } else { RBP };
        if i.base.is_none() && i.index.is_none() {
            let v = if i.short { i.disp as u32 as u64 } else { i.disp as u64 };
            return self.a.set(to, v);
        }
        let base = i.base.map(|b| self.get(b, to));
        let index = i.index.map(|(x, scale)| (self.get(x, spare), scale));
        let lea = Op { w: !i.short, ..op(0x8d) };
        match (base, index) {
            (Some(b), None) if i.disp == 0 && !i.short => {
                if b != to {
                    self.a.mov(to, b);
                }
            }
            (Some(b), x) => self.a.rm(lea, to, Rm::Mem(b, x, i.disp as i32)),
            (None, Some((x, scale))) => {
                // Without a base there is another form, with 32 bits of displacement.
                self.a.head(lea, to, x, 0);
                self.a.bytes(&[(to & 7) << 3 | 4, scale << 6 | (x & 7) << 3 | 5]);
                self.a.d(i.disp as u32);
            }
            (None, None) => unreachable!(),
        }
    }

    /// Computes the address of the operand into RBP.
    fn linear(&mut self, i: &Inst) {
        self.effective(i, RBP);
        let base = match i.seg {
            Seg::None => return,
            Seg::Fs => offset_of!(State, fs_base),
            Seg::Gs => offset_of!(State, gs_base),
        };
        self.a.rm(op_w(0x03), RBP, s(base));
    }

    /// Turns the guest's address in RBP into one of ours, where `size` bytes can be reached. Uses RBX. The
    /// flags must have been put away.
    fn reach(&mut self, size: u8, how: Use, aligned: bool) {
        let access = Access::new(size, how.reads(), how.writes(), aligned, self.mode.careful);
        let table = offset_of!(State, tlb) + if self.mode.user { USER } else { KERNEL } * size_of::<[Entry; TLB]>();
        let tag = table + if how.writes() { offset_of!(Entry, write) } else { offset_of!(Entry, read) };
        if self.mode.careful {
            self.a.rm(op(0xff), 2, s(offset_of!(State, to_slow)));
            self.a.q(self.now.pc);
            self.a.d(access.0);
            return;
        }
        let mut from = Vec::new();
        if aligned {
            self.a.bytes(&[0x40, 0xf6, 0xc5, 15]); // test bpl, 15
            from.push((self.a.jump_if(5), false));
        }
        let entry = |offset: usize| Rm::Mem(RSP, Some((RBX, 0)), offset as i32);
        self.a.rm(op(0x8b), RBX, Rm::Reg(RBP));
        self.a.shift(false, 5, RBX, 12 - size_of::<Entry>().trailing_zeros() as u8);
        self.a.alu(false, 4, Rm::Reg(RBX), ((TLB - 1) * size_of::<Entry>()) as i32);
        self.a.rm(op_w(0x2b), RBP, entry(tag));
        self.a.alu(true, 7, Rm::Reg(RBP), PAGE as i32 - size as i32);
        from.push((self.a.jump_if(7), true));
        self.a.rm(op_w(0x03), RBP, entry(table + offset_of!(Entry, host)));
        let back = self.a.at;
        self.asides.push(Aside::Slow { from, tag, pc: self.now.pc, access, back });
    }

    /// After an instruction that has written to the address from `reach`.
    fn written(&mut self) {
        if self.mode.careful {
            self.a.rm(op(0xff), 2, s(offset_of!(State, to_commit)));
        }
    }

    // --- ways out ---------------------------------------------------------------------------

    fn set_rip(&mut self, to: u64, spare: u8) {
        self.a.store_value(s(offset_of!(State, rip)), to, spare);
    }

    fn exit(&mut self, why: Why) {
        self.a.rm(op(0xc7), 0, s(offset_of!(State, why)));
        self.a.d(why as u32);
        self.a.rm(op(0xff), 4, s(offset_of!(State, to_exit)));
    }

    /// Goes on at a constant address.
    fn go(&mut self, to: u64) {
        self.put_away(self.after);
        self.go_clean(to);
    }

    /// The same, when the flags are where they have to be.
    fn go_clean(&mut self, to: u64) {
        if self.mode.careful || self.mode.single {
            self.set_rip(to, RBP);
            return self.exit(Why::Go);
        }
        let far = (to ^ self.start) >= PAGE || self.split == Some(to);
        if far || to <= self.now.pc {
            self.a.alu(false, 7, s(offset_of!(State, kick)), 0);
            let from = self.a.jump_if(5);
            self.asides.push(Aside::Go { from, to });
        }
        if far {
            let user = if self.mode.user { USER } else { KERNEL };
            let code = offset_of!(State, codes) + user * size_of::<[Code; CODES]>() + code_index(to) * size_of::<Code>();
            self.a.set(RBP, to);
            self.a.rm(op_w(0x3b), RBP, s(code));
            let from = self.a.jump_if(5);
            let table = code - code_index(to) * size_of::<Code>();
            self.asides.push(Aside::Far { from, to, code: table + other_code(code_index(to)) * size_of::<Code>() });
            self.a.rm(op(0xff), 4, s(code + offset_of!(Code, at)));
        } else if let Some(at) = (self.find)(to) {
            self.a.jump_to(at);
        } else {
            let h = self.a.jump();
            self.a.fill_here(h);
            self.set_rip(to, RBP);
            self.a.set(RBP, self.a.address(h.0) as u64);
            self.a.store(s(offset_of!(State, hole)), RBP);
            self.exit(Why::Link);
        }
    }

    /// Goes on at the address in RBP.
    fn go_rbp(&mut self) {
        self.put_away(self.after);
        if self.mode.careful || self.mode.single {
            self.a.store(s(offset_of!(State, rip)), RBP);
            return self.exit(Why::Go);
        }
        let user = if self.mode.user { USER } else { KERNEL };
        let table = offset_of!(State, codes) + user * size_of::<[Code; CODES]>();
        self.a.alu(false, 7, s(offset_of!(State, kick)), 0);
        let kicked = self.a.jump_if(5);
        self.a.mov(RBX, RBP);
        self.a.shift(true, 5, RBX, 12);
        self.a.rm(op(0x33), RBX, Rm::Reg(RBP));
        self.a.alu(false, 4, Rm::Reg(RBX), CODES as i32 - 1);
        self.a.shift(false, 4, RBX, size_of::<Code>().trailing_zeros() as u8);
        self.a.rm(op_w(0x3b), RBP, Rm::Mem(RSP, Some((RBX, 0)), table as i32));
        let other = self.a.jump_if(5);
        self.a.rm(op(0xff), 4, Rm::Mem(RSP, Some((RBX, 0)), (table + offset_of!(Code, at)) as i32));
        self.asides.push(Aside::GoRbp { kicked, other, table });
    }

    /// Lets `step` do the instruction at `pc`. The flags are in the state.
    fn go_step(&mut self, pc: u64) {
        self.call_step(pc, Access(0));
    }

    /// The same for an instruction that never comes back here. Another processor may have made another one of it by
    /// then, which would, so `step` has to know.
    fn leave_to_step(&mut self, pc: u64) {
        self.call_step(pc, LAST);
    }

    fn call_step(&mut self, pc: u64, note: Access) {
        self.a.rm(op(0xff), 2, s(offset_of!(State, to_step)));
        self.a.q(pc);
        self.a.d(note.0);
    }

    fn finish(&mut self) {
        while let Some(aside) = self.asides.pop() {
            match aside {
                Aside::Slow { from, tag, pc, access, back } => {
                    let (plain, moved): (Vec<_>, Vec<_>) = from.into_iter().partition(|(_, moved)| !moved);
                    for (h, _) in moved {
                        self.a.fill_here(h);
                        self.a.rm(op_w(0x03), RBP, Rm::Mem(RSP, Some((RBX, 0)), tag as i32));
                    }
                    for (h, _) in plain {
                        self.a.fill_here(h);
                    }
                    self.a.rm(op(0xff), 2, s(offset_of!(State, to_slow)));
                    self.a.q(pc);
                    self.a.d(access.0);
                    self.a.jump_to(back);
                }
                Aside::Branch { from, to, now, here, after } => {
                    self.a.fill_here(from);
                    (self.now, self.here, self.after) = (now, here, after);
                    self.go(to);
                }
                Aside::Go { from, to } => {
                    self.a.fill_here(from);
                    self.set_rip(to, RBP);
                    self.exit(Why::Go);
                }
                Aside::Far { from, to, code } => {
                    self.a.fill_here(from);
                    self.a.rm(op_w(0x3b), RBP, s(code));
                    let none = self.a.jump_if(5);
                    self.a.rm(op(0xff), 4, s(code + offset_of!(Code, at)));
                    self.a.fill_here(none);
                    self.set_rip(to, RBP);
                    self.exit(Why::Go);
                }
                Aside::GoRbp { kicked, other, table } => {
                    self.a.fill_here(other);
                    let place = |at: usize| Rm::Mem(RSP, Some((RBX, 0)), (table + at) as i32);
                    self.a.alu(false, 6, Rm::Reg(RBX), other_code(0) as i32 * size_of::<Code>() as i32);
                    self.a.rm(op_w(0x3b), RBP, place(0));
                    let none = self.a.jump_if(5);
                    self.a.rm(op(0xff), 4, place(offset_of!(Code, at)));
                    self.a.fill_here(none);
                    self.a.fill_here(kicked);
                    self.a.store(s(offset_of!(State, rip)), RBP);
                    self.exit(Why::Go);
                }
                Aside::Step { from, pc } => {
                    self.a.fill_here(from);
                    self.leave_to_step(pc);
                }
            }
        }
    }

    // --- instructions -----------------------------------------------------------------------

    /// The opcode with its prefixes, for other operands.
    fn same(i: &Inst) -> Op {
        Op { lock: i.lock, p66: i.p66, rep: i.rep, w: i.w, map: i.map, op: i.op, rex: false }
    }

    fn immediate(&mut self, i: &Inst) {
        let b = i.imm.to_le_bytes();
        self.a.bytes(&b[..i.imm_len as usize]);
    }

    /// `ah`, `ch`, `dh` or `bh`?
    fn is_high(i: &Inst, k: Kind, r: u8) -> bool {
        k == Kind::General(1) && !i.has_rex && (4..8).contains(&r)
    }

    /// The upper byte of one of the first four registers, in the lowest one of `to`, which is RBX or RBP.
    fn get_high(&mut self, r: u8, to: u8) {
        let whole = self.get(r & 3, to);
        self.a.rm(op_w(0x8b), to, Rm::Reg(whole));
        self.a.rm(Op { rep: 0, ..op_w(0xc1) }, 1, Rm::Reg(to)); // ror, only its flags are not ours
        self.a.b(8);
    }

    /// Puts the lowest byte of `from` there. Leaves the flags alone.
    fn put_high(&mut self, r: u8, from: u8) {
        let home = HOME[(r & 3) as usize];
        self.a.store(s(offset_of!(State, scratch)), home);
        self.a.rm(Op { rex: true, ..op(0x88) }, from, s(offset_of!(State, scratch) + 1));
        self.a.load(home, s(offset_of!(State, scratch)));
    }

    /// An instruction that stays what it is, with its operands where they are now.
    fn plain(&mut self, i: &Inst, info: &Info) {
        let reg_high = Self::is_high(i, info.reg, i.reg);
        let rm_high = i.is_reg && Self::is_high(i, info.rm, i.rm);
        let far = !i.is_reg;
        if far {
            self.put_away(self.before(info));
            self.linear(i);
            self.reach(info.size, info.rm_use, info.aligned);
        } else if reg_high || rm_high {
            self.put_away(self.before(info)); // `ror`
        }
        // RBP is free if the operand is a register, and RBX in any case.
        let general = |k| matches!(k, Kind::General(_));
        let reg = match info.reg {
            _ if reg_high => {
                self.get_high(i.reg, RBX);
                RBX
            }
            Kind::General(_) => self.get(i.reg, RBX),
            _ => i.reg,
        };
        let rm = if far {
            Rm::Mem(RBP, None, 0)
        } else if rm_high {
            self.get_high(i.rm, RBP);
            Rm::Reg(RBP)
        } else if general(info.rm) {
            Rm::Reg(self.get(i.rm, RBP))
        } else {
            Rm::Reg(i.rm)
        };
        self.bring(info);
        let byte = |k: Kind, r: u8| k == Kind::General(1) && r >= 4;
        let rex = byte(info.reg, reg) || matches!(rm, Rm::Reg(r) if byte(info.rm, r));
        self.a.rm(Op { rex, ..Self::same(i) }, reg, rm);
        self.immediate(i);
        self.changed(info);
        if info.reg_use.writes() {
            if reg_high {
                self.put_high(i.reg, RBX);
            } else if general(info.reg) {
                self.put(i.reg, reg);
            }
        }
        if let Rm::Reg(r) = rm
            && info.rm_use.writes()
        {
            if rm_high {
                self.put_high(i.rm, r);
            } else if general(info.rm) {
                self.put(i.rm, r);
            }
        }
        if far && info.rm_use.writes() {
            self.written();
        }
    }

    /// Reaches the word where the stack will begin when it has moved by `by`.
    fn reach_stack(&mut self, by: i32, size: u8, how: Use) {
        self.put_away(self.after);
        self.a.lea(RBP, Rm::Mem(HOME[GRSP as usize], None, by));
        self.reach(size, how, false);
    }

    fn move_stack(&mut self, by: i32) {
        let sp = HOME[GRSP as usize];
        self.a.lea(sp, Rm::Mem(sp, None, by));
    }

    fn push(&mut self, r: u8) {
        self.reach_stack(-8, 8, Use::Write);
        let from = self.get(r, RBX);
        self.a.store(Rm::Mem(RBP, None, 0), from);
        self.written();
        self.move_stack(-8);
    }

    fn push_value(&mut self, v: u64) {
        self.reach_stack(-8, 8, Use::Write);
        self.a.store_value(Rm::Mem(RBP, None, 0), v, RBX);
        self.written();
        self.move_stack(-8);
    }

    /// The operand of 64 bits, in `State::scratch`.
    fn fetch(&mut self, i: &Inst) {
        if i.is_reg {
            let r = self.get(i.rm, RBX);
            self.a.store(s(offset_of!(State, scratch)), r);
        } else {
            self.put_away(self.after);
            self.linear(i);
            self.reach(8, Use::Read, false);
            self.a.load(RBX, Rm::Mem(RBP, None, 0));
            self.a.store(s(offset_of!(State, scratch)), RBX);
        }
    }

    /// `step` raises the exception.
    fn undefined(&mut self) {
        self.put_away(self.after);
        self.leave_to_step(self.now.pc);
    }

    fn instruction(&mut self, i: &Inst, info: &Info) {
        let scratch = s(offset_of!(State, scratch));
        // A lock in front of something that cannot have one, or a size that only the plain forms know.
        let odd = i.lock && (i.is_reg || !info.rm_use.writes() || !matches!(info.act, Act::Same | Act::BitString | Act::CmpXchg16))
            || i.p66 && !i.w && matches!(info.act, Act::Push | Act::Pop | Act::PushRm | Act::PopRm | Act::PushImm | Act::CallRm | Act::JumpRm);
        if odd {
            return self.undefined();
        }
        match info.act {
            Act::Same => self.plain(i, info),
            Act::Verbatim => {
                self.bring(info);
                self.a.rm_free(Self::same(i), i);
                self.immediate(i);
                self.changed(info);
            }
            Act::Nop => {}
            Act::Lea => {
                let to = HOME[i.reg as usize];
                if i.w && to != AWAY && i.index.is_none() {
                    return self.effective(i, to);
                }
                self.effective(i, RBP);
                match i.width() {
                    8 => self.put(i.reg, RBP),
                    size => {
                        let to = self.get(i.reg, RBX);
                        self.a.rm(Op { p66: size == 2, ..op(0x8b) }, to, Rm::Reg(RBP));
                        self.put(i.reg, to);
                    }
                }
            }
            Act::MovImm => self.move_immediate(i),
            Act::Bswap => {
                let r = self.get(i.rm, RBP);
                self.a.head(Op { op: 0xc8 | r & 7, ..Self::same(i) }, 0, 0, r);
                self.put(i.rm, r);
            }
            Act::XchgAx => {
                let r = self.get(i.rm, RBP);
                self.a.rm(Op { op: 0x87, ..Self::same(i) }, RAX, Rm::Reg(r));
                self.put(i.rm, r);
            }
            Act::Push => self.push(i.rm),
            Act::PushImm => self.push_value(i.imm as u64),
            Act::PushRm => {
                self.fetch(i);
                self.reach_stack(-8, 8, Use::Write);
                self.a.load(RBX, scratch);
                self.a.store(Rm::Mem(RBP, None, 0), RBX);
                self.written();
                self.move_stack(-8);
            }
            Act::Pop => {
                self.reach_stack(0, 8, Use::Read);
                self.move_stack(8);
                match HOME[i.rm as usize] {
                    AWAY => {
                        self.a.load(RBX, Rm::Mem(RBP, None, 0));
                        self.put(i.rm, RBX);
                    }
                    h => self.a.load(h, Rm::Mem(RBP, None, 0)),
                }
            }
            Act::PopRm => {
                self.reach_stack(0, 8, Use::Read);
                self.a.load(RBX, Rm::Mem(RBP, None, 0));
                self.a.store(scratch, RBX);
                if i.is_reg {
                    self.move_stack(8);
                    self.a.load(RBX, scratch);
                    return self.put(i.rm, RBX);
                }
                // The address is computed after RSP has moved, but it must not have if this fails.
                self.effective(i, RBP);
                if i.base == Some(GRSP) {
                    self.a.lea(RBP, Rm::Mem(RBP, None, 8));
                }
                if i.seg != Seg::None {
                    let base = if i.seg == Seg::Fs { offset_of!(State, fs_base) } else { offset_of!(State, gs_base) };
                    self.a.rm(op_w(0x03), RBP, s(base));
                }
                self.reach(8, Use::Write, false);
                self.a.load(RBX, scratch);
                self.a.store(Rm::Mem(RBP, None, 0), RBX);
                self.written();
                self.move_stack(8);
            }
            Act::Leave => {
                self.put_away(self.after);
                let bp = HOME[GRBP as usize];
                self.a.mov(RBP, bp);
                self.reach(8, Use::Read, false);
                self.a.lea(HOME[GRSP as usize], Rm::Mem(bp, None, 8));
                self.a.load(bp, Rm::Mem(RBP, None, 0));
            }
            Act::Call => {
                self.push_value(i.next());
                self.go(i.target());
            }
            Act::Jump => self.go(i.target()),
            Act::JumpIf(cc) => self.jump_if(i, info, cc),
            Act::JumpCount(counts) => self.jump_count(i, counts),
            Act::CallRm => {
                self.fetch(i);
                self.push_value(i.next());
                self.a.load(RBP, scratch);
                self.go_rbp();
            }
            Act::JumpRm => {
                self.fetch(i);
                self.put_away(self.after);
                self.a.load(RBP, scratch);
                self.go_rbp();
            }
            Act::Return => {
                self.reach_stack(0, 8, Use::Read);
                self.a.load(RBP, Rm::Mem(RBP, None, 0));
                self.move_stack(8 + i.imm as u16 as i32);
                self.go_rbp();
            }
            Act::BitString => self.bit_string(i, info),
            Act::Divide => self.divide(i, info),
            Act::CmpXchg16 => {
                self.put_away(self.before(info));
                self.linear(i);
                self.reach(info.size, Use::Both, info.aligned);
                self.a.mov(RBX, HOME[3]);
                self.bring(info);
                self.a.rm(Self::same(i), 1, Rm::Mem(RBP, None, 0));
                self.changed(info);
                self.written();
            }
            Act::LoadControl => {
                self.put_away(self.after);
                self.linear(i);
                self.reach(2, Use::Read, false);
                self.a.rm(Op { map: 1, ..op(0xb7) }, RBX, Rm::Mem(RBP, None, 0));
                self.a.alu(false, 1, Rm::Reg(RBX), 0x3f); // no exception ever reaches us
                self.a.rm(Op { p66: true, ..op(0x89) }, RBX, s(offset_of!(State, control)));
                self.a.rm(op(0xd9), 5, s(offset_of!(State, control)));
            }
            Act::LoadMxcsr => {
                self.put_away(self.after);
                self.linear(i);
                self.reach(4, Use::Read, false);
                self.a.rm(op(0x8b), RBX, Rm::Mem(RBP, None, 0));
                self.a.alu(false, 4, Rm::Reg(RBX), 0xffff);
                self.a.alu(false, 1, Rm::Reg(RBX), 0x1f80);
                self.a.rm(op(0x89), RBX, s(offset_of!(State, mxcsr)));
                self.a.rm(Op { map: 1, ..op(0xae) }, 2, s(offset_of!(State, mxcsr)));
            }
            Act::Rdtscp => {
                self.a.bytes(&[0x0f, 0x01, 0xf9]);
                self.a.rm(op(0x8b), RCX, s(offset_of!(State, tsc_aux)));
            }
            Act::Direction(down) => self.a.store_byte(s(offset_of!(State, direction)), down as u8),
            Act::SwapGs if !self.mode.user => {
                let (one, other) = (s(offset_of!(State, gs_base)), s(offset_of!(State, other_gs_base)));
                self.a.load(RBP, one);
                self.a.load(RBX, other);
                self.a.store(one, RBX);
                self.a.store(other, RBP);
            }
            Act::ClearAc if !self.mode.user => {
                self.put_away(self.after);
                self.a.rm(op(0x80), 7, s(offset_of!(State, ac)));
                self.a.b(0);
                let from = self.a.jump_if(5);
                self.asides.push(Aside::Step { from, pc: i.pc });
            }
            Act::Step => {
                let needed = self.before(info) | if info.changes != 0 { self.after } else { 0 };
                self.put_away(needed);
                if matches!(i.op, 0xa4 | 0xa5 | 0xaa | 0xab) && i.map == 0 {
                    return self.fill_or_copy(i);
                }
                self.go_step(i.pc);
            }
            Act::StepAway | Act::Undefined | Act::SwapGs | Act::ClearAc => {
                self.put_away(ALL);
                self.leave_to_step(i.pc);
            }
        }
    }

    fn move_immediate(&mut self, i: &Inst) {
        if i.op < 0xb8 {
            if !i.has_rex && i.rm >= 4 {
                let v = i.imm as u8;
                match HOME[(i.rm & 3) as usize] {
                    r if r < 4 => self.a.bytes(&[0xb4 | r, v]),
                    r => {
                        self.a.store(s(offset_of!(State, scratch)), r);
                        self.a.store_byte(s(offset_of!(State, scratch) + 1), v);
                        self.a.load(r, s(offset_of!(State, scratch)));
                    }
                }
                return;
            }
            let r = self.get(i.rm, RBX);
            self.a.rm(Op { rex: r >= 4, ..op(0xc6) }, 0, Rm::Reg(r));
            self.a.b(i.imm as u8);
            return self.put(i.rm, r);
        }
        match i.width() {
            2 => {
                let r = self.get(i.rm, RBX);
                self.a.rm(Op { p66: true, ..op(0xc7) }, 0, Rm::Reg(r));
                self.a.bytes(&(i.imm as u16).to_le_bytes());
                self.put(i.rm, r);
            }
            size => {
                let v = if size == 8 { i.imm as u64 } else { i.imm as u32 as u64 };
                match HOME[i.rm as usize] {
                    AWAY => self.a.store_value(slot(i.rm), v, RBX),
                    h => self.a.set(h, v),
                }
            }
        }
    }

    fn jump_if(&mut self, i: &Inst, info: &Info, cc: u8) {
        self.bring(info);
        let from = self.a.jump_if(cc);
        self.asides.push(Aside::Branch { from, to: i.target(), now: *i, here: self.here, after: self.after });
    }

    fn jump_count(&mut self, i: &Inst, counts: bool) {
        self.put_away(self.after);
        if i.short {
            return self.undefined();
        }
        if counts {
            self.a.lea(RCX, Rm::Mem(RCX, None, -1));
        }
        self.a.rm(op_w(0x85), RCX, Rm::Reg(RCX));
        let over = self.a.jump_if(if counts { 4 } else { 5 });
        self.go_clean(i.target());
        self.a.fill_here(over);
    }

    /// The bit may be anywhere before or after the operand.
    fn bit_string(&mut self, i: &Inst, info: &Info) {
        self.put_away(self.before(info));
        self.linear(i);
        let size = i.width();
        let from = self.get(i.reg, RBX);
        let wide = Op { w: true, ..op(0) };
        match size {
            8 => self.a.mov(RBX, from),
            4 => self.a.rm(Op { op: 0x63, ..wide }, RBX, Rm::Reg(from)),
            _ => self.a.rm(Op { op: 0xbf, map: 1, ..wide }, RBX, Rm::Reg(from)),
        }
        let bits = size.trailing_zeros() as u8 + 3;
        self.a.shift(true, 7, RBX, bits);
        self.a.lea(RBP, Rm::Mem(RBP, Some((RBX, bits - 3)), 0));
        self.reach(size, info.rm_use, false);
        let from = self.get(i.reg, RBX);
        if from != RBX {
            self.a.mov(RBX, from);
        }
        self.a.alu(false, 4, Rm::Reg(RBX), size as i32 * 8 - 1);
        self.bring(info);
        self.a.rm(Self::same(i), RBX, Rm::Mem(RBP, None, 0));
        self.changed(info);
        if info.rm_use.writes() {
            self.written();
        }
    }

    /// `stos` and `movs`, forwards and within a page. Everything else is left to `step`.
    fn fill_or_copy(&mut self, i: &Inst) {
        let copies = i.op < 0xa8;
        if self.mode.careful || i.short || i.rep == 0xf2 || copies && i.seg != Seg::None {
            return self.go_step(i.pc);
        }
        const RSI: u8 = 6;
        const RDI: u8 = 7;
        let scale = if i.op & 1 == 0 { 0 } else { i.width().trailing_zeros() as u8 };
        let delta = |n: usize| s(offset_of!(State, scratch) + 8 * n);
        let mut unusual = Vec::new();
        self.a.rm(op(0x80), 7, s(offset_of!(State, direction)));
        self.a.b(0);
        unusual.push(self.a.jump_if(5));
        if i.rep != 0 {
            self.a.alu(true, 7, Rm::Reg(RCX), PAGE as i32 >> scale);
            unusual.push(self.a.jump_if(7));
        }
        let table = offset_of!(State, tlb) + if self.mode.user { USER } else { KERNEL } * size_of::<[Entry; TLB]>();
        for (n, r, tag) in [(0, RDI, offset_of!(Entry, write)), (1, RSI, offset_of!(Entry, read))] {
            if r == RSI && !copies {
                continue;
            }
            let entry = |offset: usize| Rm::Mem(RSP, Some((RBX, 0)), (table + offset) as i32);
            self.a.rm(op(0x8b), RBX, Rm::Reg(r));
            self.a.shift(false, 5, RBX, 12 - size_of::<Entry>().trailing_zeros() as u8);
            self.a.alu(false, 4, Rm::Reg(RBX), ((TLB - 1) * size_of::<Entry>()) as i32);
            self.a.mov(RBP, r);
            self.a.rm(op_w(0x2b), RBP, entry(tag));
            if i.rep != 0 {
                self.a.alu(true, 7, Rm::Reg(RBP), PAGE as i32);
                unusual.push(self.a.jump_if(3));
                self.a.lea(RBP, Rm::Mem(RBP, Some((RCX, scale)), 0));
                self.a.alu(true, 7, Rm::Reg(RBP), PAGE as i32);
            } else {
                self.a.alu(true, 7, Rm::Reg(RBP), PAGE as i32 - (1 << scale));
            }
            unusual.push(self.a.jump_if(7));
            self.a.load(RBP, entry(offset_of!(Entry, host)));
            self.a.rm(op_w(0x2b), RBP, entry(tag));
            self.a.store(delta(n), RBP);
        }
        // For a moment the registers have our addresses.
        self.a.rm(op_w(0x03), RDI, delta(0));
        if copies {
            self.a.rm(op_w(0x03), RSI, delta(1));
        }
        self.a.head(Self::same(i), 0, 0, 0);
        self.a.rm(op_w(0x2b), RDI, delta(0));
        if copies {
            self.a.rm(op_w(0x2b), RSI, delta(1));
        }
        let over = self.a.jump();
        unusual.into_iter().for_each(|h| self.a.fill_here(h));
        self.go_step(i.pc);
        self.a.fill_here(over);
    }

    /// Would stop us, not the guest, if the result does not fit. Everything unusual is left to `step`.
    fn divide(&mut self, i: &Inst, info: &Info) {
        self.put_away(self.before(info));
        if info.size < 4 {
            return self.go_step(i.pc);
        }
        // The divisor, in RBX.
        if i.is_reg {
            let r = self.get(i.rm, RBX);
            if r != RBX {
                self.a.rm(Op { w: i.w, ..op(0x8b) }, RBX, Rm::Reg(r));
            }
        } else {
            self.linear(i);
            self.reach(info.size, Use::Read, false);
            self.a.rm(Op { w: i.w, ..op(0x8b) }, RBX, Rm::Mem(RBP, None, 0));
        }
        let o = |b| Op { w: i.w, ..op(b) };
        let mut unusual = Vec::new();
        if i.reg & 7 == 6 {
            // Fits if the upper half is less than the divisor.
            self.a.rm(o(0x3b), RDX, Rm::Reg(RBX));
            unusual.push(self.a.jump_if(3));
        } else {
            // Neither 0 nor -1, and the upper half only extends the sign.
            self.a.rm(o(0x8d), RBP, Rm::Mem(RBX, None, 1));
            self.a.alu(i.w, 7, Rm::Reg(RBP), 1);
            unusual.push(self.a.jump_if(6));
            self.a.rm(o(0x8b), RBP, Rm::Reg(RAX));
            self.a.shift(i.w, 7, RBP, if i.w { 63 } else { 31 });
            self.a.rm(o(0x3b), RBP, Rm::Reg(RDX));
            unusual.push(self.a.jump_if(5));
        }
        self.a.rm(o(0xf7), i.reg & 7, Rm::Reg(RBX));
        let over = self.a.jump();
        unusual.into_iter().for_each(|h| self.a.fill_here(h));
        self.go_step(i.pc);
        self.a.fill_here(over);
        // What a division leaves in the flags means nothing.
        self.here = false;
    }
}

impl Asm {
    /// An instruction without operands of ours, as it was.
    fn rm_free(&mut self, o: Op, i: &Inst) {
        let extended = if i.has_modrm { 0 } else { i.rm & 8 };
        self.head(o, 0, 0, extended);
        if i.has_modrm {
            self.b(0xc0 | (i.reg & 7) << 3 | i.rm & 7);
        }
    }
}

/// The code that all blocks use: the loop around them and the ways to our functions.
pub struct Common {
    pub enter: usize,
    pub to_slow: usize,
    pub to_step: usize,
    pub to_commit: usize,
    pub to_exit: usize,
}

fn save_all(a: &mut Asm) {
    for (r, &home) in HOME.iter().enumerate().filter(|(_, h)| **h != AWAY) {
        a.store(slot(r as u8), home);
    }
    for x in 0..16 {
        a.rm(Op { map: 1, ..op(0x29) }, x, s(offset_of!(State, media) + 16 * x as usize));
    }
}

fn load_all(a: &mut Asm) {
    for (r, &home) in HOME.iter().enumerate().filter(|(_, h)| **h != AWAY) {
        a.load(home, slot(r as u8));
    }
    for x in 0..16 {
        a.rm(Op { map: 1, ..op(0x28) }, x, s(offset_of!(State, media) + 16 * x as usize));
    }
}

impl Common {
    /// `enter` begins with RSP at the state, and leaves to the address at `State::host_stack` with RSP
    /// behind it.
    pub fn write(a: &mut Asm) -> Common {
        const RDI: u8 = 7;
        let call = |a: &mut Asm, f: usize| {
            a.mov(RDI, RSP);
            a.rm(op(0xff), 2, s(f));
            a.rm(op_w(0x85), RAX, Rm::Reg(RAX));
        };
        let enter = a.at;
        call(a, offset_of!(State, dispatch));
        let end = a.jump_if(4);
        a.store(s(offset_of!(State, back)), RAX);
        load_all(a);
        a.rm(op(0xff), 4, s(offset_of!(State, back)));
        a.fill_here(end);
        a.load(RSP, s(offset_of!(State, host_stack)));
        a.b(0xc3);

        let to_exit = a.at;
        save_all(a);
        a.jump_to(enter);

        // These are called, and find where from on the stack.
        let mut way = |f: usize| {
            let begin = a.at;
            a.rm(op(0x8f), 0, s(offset_of!(State, back)));
            a.store(s(offset_of!(State, address)), RBP);
            save_all(a);
            call(a, f);
            let raised = a.jump_if(5);
            a.fill(raised, enter);
            load_all(a);
            a.load(RBP, s(offset_of!(State, address)));
            a.rm(op(0xff), 4, s(offset_of!(State, back)));
            begin
        };
        let to_slow = way(offset_of!(State, slow));
        let to_step = way(offset_of!(State, step));

        let to_commit = a.at;
        a.rm(op(0x8f), 0, s(offset_of!(State, back)));
        a.b(0x9c); // pushfq
        a.rm(op(0x8f), 0, s(offset_of!(State, host_flags)));
        save_all(a);
        call(a, offset_of!(State, commit));
        load_all(a);
        a.rm(op(0xff), 6, s(offset_of!(State, host_flags)));
        a.b(0x9d);
        a.rm(op(0xff), 4, s(offset_of!(State, back)));
        Common { enter, to_slow, to_step, to_commit, to_exit }
    }
}

const _: () = {
    assert!(size_of::<Entry>() == 32 && size_of::<Code>() == 16);
};
