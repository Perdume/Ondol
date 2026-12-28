//! What an instruction of 64-bit mode is made of, and what `translate` has to know about it.

use core::arch::x86_64::{__cpuid, __cpuid_count};
use std::sync::OnceLock;

/// The arithmetic flags, as sets.
pub const CF: u8 = 1;
pub const PF: u8 = 2;
// 4 is AF, which only goes along with the others.
pub const ZF: u8 = 8;
pub const SF: u8 = 16;
pub const OF: u8 = 32;
pub const ALL: u8 = 63;

/// The longest instruction there is.
pub const LONGEST: usize = 15;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Seg {
    #[default]
    None,
    Fs,
    Gs,
}

/// An instruction, taken apart.
#[derive(Clone, Copy, Debug, Default)]
pub struct Inst {
    pub pc: u64,
    pub len: u8,
    pub lock: bool,
    pub p66: bool,
    pub rep: u8,
    pub seg: Seg,
    /// Addresses of 32 bits.
    pub short: bool,
    pub has_rex: bool,
    pub w: bool,
    pub map: u8,
    pub op: u8,
    pub has_modrm: bool,
    /// The operand is a register, not memory.
    pub is_reg: bool,
    pub reg: u8,
    /// The register, or the base. In an opcode that names a register, that one.
    pub rm: u8,
    pub base: Option<u8>,
    pub index: Option<(u8, u8)>,
    /// For an operand relative to the instruction, its address.
    pub disp: i64,
    pub imm: i64,
    pub imm_len: u8,
}

/// Kinds of registers that a field of the instruction names.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Kind {
    /// Not a register but a part of the opcode, or nothing.
    #[default]
    None,
    /// A general register, of so many bytes.
    General(u8),
    /// One that has the same number everywhere: SSE, MMX.
    Other,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Use {
    #[default]
    Read,
    Write,
    Both,
}

impl Use {
    pub fn reads(self) -> bool {
        self != Use::Write
    }
    pub fn writes(self) -> bool {
        self != Use::Read
    }
}

/// What to do with an instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Act {
    /// The processor that we run on does the same with its own registers and `[address]`.
    #[default]
    Same,
    /// The same, but there are no operands to look at.
    Verbatim,
    Nop,
    Lea,
    /// Registers that the opcode names.
    MovImm,
    Bswap,
    XchgAx,
    Push,
    PushImm,
    PushRm,
    Pop,
    PopRm,
    Leave,
    Call,
    Jump,
    JumpIf(u8),
    /// `jrcxz`, `loop`
    JumpCount(bool),
    CallRm,
    JumpRm,
    Return,
    /// `bt` and its relatives with a register that may lead far away from the operand.
    BitString,
    Divide,
    CmpXchg16,
    LoadControl,
    LoadMxcsr,
    Rdtscp,
    Direction(bool),
    ClearAc,
    SwapGs,
    /// Up to `step`, and it goes on after the instruction.
    Step,
    /// Up to `step`, and nobody knows where it goes on.
    StepAway,
    Undefined,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Info {
    pub act: Act,
    pub reg: Kind,
    pub reg_use: Use,
    pub rm: Kind,
    pub rm_use: Use,
    /// Bytes of the operand if it is memory.
    pub size: u8,
    /// It must be a multiple of 16 where the operand is.
    pub aligned: bool,
    pub reads: u8,
    /// Flags that are something new afterwards in any case, and all that may be.
    pub kills: u8,
    pub changes: u8,
}

/// Flags that condition `cc` looks at.
pub const fn condition(cc: u8) -> u8 {
    [OF, CF, ZF, CF | ZF, SF, PF, SF | OF, ZF | SF | OF][(cc >> 1 & 7) as usize]
}

/// What this processor has of what not every one has.
#[derive(Clone, Copy)]
struct Features {
    amd: bool,
    sse3: bool,
    ssse3: bool,
    sse41: bool,
    sse42: bool,
    popcnt: bool,
    cx16: bool,
    aes: bool,
    pclmul: bool,
    sha: bool,
    rdrand: bool,
    rdseed: bool,
}

fn features() -> Features {
    static ONCE: OnceLock<Features> = OnceLock::new();
    *ONCE.get_or_init(|| {
        let top = __cpuid(0);
        let c = __cpuid(1).ecx;
        let b = if top.eax >= 7 { __cpuid_count(7, 0).ebx } else { 0 };
        let has = |word: u32, bit: u32| word >> bit & 1 != 0;
        Features {
            // "AuthenticAMD"
            amd: (top.ebx, top.edx, top.ecx) == (0x6874_7541, 0x6974_6e65, 0x444d_4163),
            sse3: has(c, 0),
            pclmul: has(c, 1),
            ssse3: has(c, 9),
            cx16: has(c, 13),
            sse41: has(c, 19),
            sse42: has(c, 20),
            popcnt: has(c, 23),
            aes: has(c, 25),
            rdrand: has(c, 30),
            rdseed: has(b, 18),
            sha: has(b, 29),
        }
    })
}

struct Reader<'a>(&'a [u8], usize);

impl Reader<'_> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.0.get(self.1)?;
        self.1 += 1;
        Some(b)
    }

    fn signed(&mut self, n: u8) -> Option<i64> {
        let b = self.0.get(self.1..self.1 + n as usize)?;
        self.1 += n as usize;
        Some(match n {
            0 => 0,
            1 => b[0] as i8 as i64,
            2 => i16::from_le_bytes(b.try_into().unwrap()) as i64,
            4 => i32::from_le_bytes(b.try_into().unwrap()) as i64,
            _ => i64::from_le_bytes(b.try_into().unwrap()),
        })
    }
}

/// None if there are not enough bytes.
pub fn decode(bytes: &[u8], pc: u64) -> Option<Inst> {
    let mut r = Reader(bytes, 0);
    let mut i = Inst { pc, ..Default::default() };
    let mut rex = 0;
    loop {
        let b = r.u8()?;
        match b {
            0x66 => i.p66 = true,
            0x67 => i.short = true,
            0xf0 => i.lock = true,
            0xf2 | 0xf3 => i.rep = b,
            0x64 => i.seg = Seg::Fs,
            0x65 => i.seg = Seg::Gs,
            0x26 | 0x2e | 0x36 | 0x3e => {}
            0x40..=0x4f => {
                rex = b;
                continue; // only counts if it is the last
            }
            _ => {
                i.op = b;
                break;
            }
        }
        rex = 0;
    }
    i.has_rex = rex != 0;
    i.w = rex & 8 != 0;
    if i.op == 0x0f {
        i.map = 1;
        i.op = r.u8()?;
        if matches!(i.op, 0x38 | 0x3a) {
            i.map = if i.op == 0x38 { 2 } else { 3 };
            i.op = r.u8()?;
        }
    }
    if i.map == 1 && matches!(i.op, 0xbc | 0xbd) {
        i.rep = 0; // `tzcnt` and `lzcnt` do not exist here, whatever this processor thinks
    }
    i.rm = i.op & 7 | (rex & 1) << 3;
    i.has_modrm = has_modrm(i.map, i.op);
    let mut relative = false;
    if i.has_modrm {
        let m = r.u8()?;
        i.reg = m >> 3 & 7 | (rex & 4) << 1;
        i.rm = m & 7 | (rex & 1) << 3;
        let mode = m >> 6;
        i.is_reg = mode == 3;
        if !i.is_reg {
            i.base = Some(i.rm);
            if m & 7 == 4 {
                let s = r.u8()?;
                let index = s >> 3 & 7 | (rex & 2) << 2;
                i.index = (index != 4).then_some((index, s >> 6));
                i.base = (s & 7 != 5 || mode != 0).then_some(s & 7 | (rex & 1) << 3);
            } else if m & 7 == 5 && mode == 0 {
                i.base = None;
                relative = true;
            }
            i.disp = r.signed(match mode {
                1 => 1,
                2 => 4,
                _ if i.base.is_none() => 4,
                _ => 0,
            })?;
        }
    }
    i.imm_len = immediate(&i);
    i.imm = r.signed(i.imm_len)?;
    if r.1 > LONGEST {
        return None;
    }
    i.len = r.1 as u8;
    if relative {
        i.disp = i.next().wrapping_add(i.disp as u64) as i64;
        if i.short {
            i.disp &= 0xffff_ffff;
        }
    }
    Some(i)
}

fn has_modrm(map: u8, op: u8) -> bool {
    match map {
        0 => matches!(op,
            0x00..=0x03 | 0x08..=0x0b | 0x10..=0x13 | 0x18..=0x1b | 0x20..=0x23 | 0x28..=0x2b | 0x30..=0x33 | 0x38..=0x3b
            | 0x62 | 0x63 | 0x69 | 0x6b | 0x80..=0x8f | 0xc0 | 0xc1 | 0xc4..=0xc7 | 0xd0..=0xd3 | 0xd8..=0xdf | 0xf6 | 0xf7 | 0xfe | 0xff),
        1 => !matches!(op,
            0x05..=0x0c | 0x0e | 0x30..=0x37 | 0x77 | 0x80..=0x8f | 0xa0..=0xa2 | 0xa8..=0xaa | 0xc8..=0xcf),
        _ => true,
    }
}

/// How long the immediate is.
fn immediate(i: &Inst) -> u8 {
    let z = if i.p66 && !i.w { 2 } else { 4 };
    match (i.map, i.op) {
        (0, 0x00..=0x3f) => match i.op & 7 {
            4 => 1,
            5 => z,
            _ => 0,
        },
        (0, 0x68 | 0x69 | 0x81 | 0xa9 | 0xc7) => z,
        (0, 0xe8 | 0xe9) => 4,
        (0, 0x6a | 0x6b | 0x70..=0x7f | 0x80 | 0x83 | 0xa8 | 0xb0..=0xb7 | 0xc0 | 0xc1 | 0xc6 | 0xcd | 0xe0..=0xe7 | 0xeb) => 1,
        (0, 0xa0..=0xa3) if i.short => 4,
        (0, 0xa0..=0xa3) => 8,
        (0, 0xb8..=0xbf) if i.w => 8,
        (0, 0xb8..=0xbf) => z,
        (0, 0xc2 | 0xca) => 2,
        (0, 0xf6) if i.reg & 7 < 2 => 1,
        (0, 0xf7) if i.reg & 7 < 2 => z,
        (1, 0x80..=0x8f) => 4,
        (1, 0x70..=0x73 | 0xa4 | 0xac | 0xba | 0xc2 | 0xc4..=0xc6) => 1,
        (3, _) => 1,
        _ => 0,
    }
}

impl Inst {
    pub fn next(&self) -> u64 {
        self.pc.wrapping_add(self.len as u64)
    }

    /// Where a relative jump leads.
    pub fn target(&self) -> u64 {
        self.next().wrapping_add(self.imm as u64)
    }

    /// Bytes of an operand that is not a byte.
    pub fn width(&self) -> u8 {
        if self.w {
            8
        } else if self.p66 {
            2
        } else {
            4
        }
    }

    /// What does not exist, or not on this processor, is `Undefined`: it must not get into the translation, where it
    /// would end us and not the program.
    pub fn info(&self) -> Info {
        if self.lock && !self.can_lock() || !self.exists() {
            return Info { act: Act::Undefined, ..Default::default() };
        }
        match self.map {
            0 => self.info_one(),
            1 => self.info_0f(),
            2 => self.info_38(),
            _ => self.info_3a(),
        }
    }

    /// Through RSP or RBP, whether they are named or not.
    pub fn is_on_stack(&self) -> bool {
        use Act::*;
        match self.info().act {
            Push | PushImm | Pop | Leave | Call | Return => true,
            _ => self.seg == Seg::None && matches!(self.base, Some(4 | 5)),
        }
    }

    fn can_lock(&self) -> bool {
        let sub = self.reg & 7;
        !self.is_reg
            && match (self.map, self.op) {
                (0, 0x00..=0x37) => self.op & 7 < 2,
                (0, 0x80 | 0x81 | 0x83) => sub != 7,
                (0, 0x86 | 0x87) => true,
                (0, 0xf6 | 0xf7) => sub == 2 || sub == 3,
                (0, 0xfe | 0xff) => sub < 2,
                (1, 0xab | 0xb3 | 0xbb | 0xb0 | 0xb1 | 0xc0 | 0xc1) => true,
                (1, 0xba) => sub > 4,
                (1, 0xc7) => sub == 1,
                _ => false,
            }
    }

    /// Does this prefix go with this opcode, on this processor? Only for what gets there as it is.
    fn exists(&self) -> bool {
        const N: u8 = 1;
        const P66: u8 = 2;
        const F3: u8 = 4;
        const F2: u8 = 8;
        let prefix = match self.rep {
            0xf3 => F3,
            0xf2 => F2,
            _ if self.p66 => P66,
            _ => N,
        };
        let (reg, sub, rm) = (self.is_reg, self.reg & 7, self.rm & 7);
        let ok = |prefixes: u8| prefix & prefixes != 0;
        let has = features();
        match (self.map, self.op) {
            (0, 0xd8..=0xdf) if reg => match (self.op, sub) {
                (0xd9, 2) | (0xdf, 4) => rm == 0,
                (0xd9, 4) => matches!(rm, 0 | 1 | 4 | 5),
                (0xd9, 5) => rm < 7,
                (0xda, 5) | (0xde, 3) => rm == 1,
                (0xda, 4..) | (0xdb, 7) | (0xdd, 6..) | (0xdf, 7) => false,
                (0xdb, 4) => matches!(rm, 2 | 3),
                _ => true,
            },
            (0, 0xdb | 0xdd | 0xdf) if sub == 1 => has.sse3,
            (1, 0x12) => (ok(N) || ok(P66) && !reg) || ok(F3 | F2) && has.sse3,
            (1, 0x16) => (ok(N) || ok(P66) && !reg) || ok(F3) && has.sse3,
            (1, 0x13 | 0x17 | 0x2b | 0xe7) => !reg && ok(N | P66),
            (1, 0x14 | 0x15 | 0x28 | 0x29 | 0x2e | 0x2f | 0x54..=0x57 | 0x60..=0x6b | 0x6e | 0x74..=0x76 | 0xc4 | 0xc6) => ok(N | P66),
            (1, 0x50 | 0xc5 | 0xd7) => reg && ok(N | P66),
            (1, 0x52 | 0x53) => ok(N | F3),
            (1, 0x5b | 0x6f | 0x7e | 0x7f) => ok(N | P66 | F3),
            (1, 0x6c | 0x6d) => ok(P66),
            (1, 0x71 | 0x72) => reg && ok(N | P66) && matches!(sub, 2 | 4 | 6),
            (1, 0x73) => reg && (ok(N | P66) && matches!(sub, 2 | 6) || ok(P66) && matches!(sub, 3 | 7)),
            (1, 0x77) => ok(N),
            (1, 0x7c | 0x7d | 0xd0) => ok(P66 | F2) && has.sse3,
            (1, 0xae) if reg || matches!(sub, 2 | 3) => ok(N),
            (1, 0xb8) => ok(F3) && has.popcnt,
            (1, 0xc3) => !reg && ok(N),
            (1, 0xc7) if reg => ok(N | P66) && if sub == 6 { has.rdrand } else { has.rdseed },
            (1, 0xc7) => !self.w || has.cx16,
            (1, 0xd6) => ok(P66) || reg && ok(F2 | F3),
            (1, 0xe6) => ok(P66 | F2 | F3),
            (1, 0xf0) => !reg && ok(F2) && has.sse3,
            (1, 0xd1..=0xfe) => ok(N | P66),
            (2, 0x00..=0x0b | 0x1c..=0x1e) | (3, 0x0f) => ok(N | P66) && has.ssse3,
            (2, 0x2a) => ok(P66) && !reg && has.sse41,
            (2, 0x37) => ok(P66) && has.sse42,
            (2, 0xc8..=0xcd) | (3, 0xcc) => ok(N) && has.sha,
            (2, 0xdb..=0xdf) | (3, 0xdf) => ok(P66) && has.aes,
            (2, 0xf0 | 0xf1) => ok(F2) && has.sse42,
            (3, 0x44) => ok(P66) && has.pclmul,
            (3, 0x60..=0x63) => ok(P66) && has.sse42,
            (2 | 3, _) => ok(P66) && has.sse41,
            _ => true,
        }
    }

    fn info_one(&self) -> Info {
        use Act::*;
        let act = |act| Info { act, ..Default::default() };
        let v = self.width();
        let sub = self.reg & 7;
        // The operand that `reg` names, and the other.
        let two = |size: u8, reg_use, rm_use| Info {
            reg: Kind::General(size),
            reg_use,
            rm: Kind::General(size),
            rm_use,
            size,
            ..Default::default()
        };
        let one = |size: u8, rm_use| Info { reg: Kind::None, ..two(size, Use::Read, rm_use) };
        let flags = |i: Info, reads, kills, changes| Info { reads, kills, changes, ..i };
        match self.op {
            0x00..=0x3f => {
                let what = self.op >> 3;
                let size = if self.op & 1 == 0 { 1 } else { v };
                let to = if what == 7 { Use::Read } else { Use::Both };
                let i = match self.op & 7 {
                    0 | 1 => two(size, Use::Read, to),
                    2 | 3 => two(size, to, Use::Read),
                    4 | 5 => act(Verbatim),
                    _ => return act(Undefined),
                };
                flags(i, if matches!(what, 2 | 3) { CF } else { 0 }, ALL, ALL)
            }
            0x50..=0x57 => act(Push),
            0x58..=0x5f => act(Pop),
            0x63 => Info { reg: Kind::General(v), reg_use: Use::Write, ..one(4, Use::Read) },
            0x68 | 0x6a => act(PushImm),
            0x69 | 0x6b => flags(two(v, Use::Write, Use::Read), 0, CF | OF, ALL),
            0x70..=0x7f => flags(act(JumpIf(self.op & 15)), condition(self.op & 15), 0, 0),
            0x80 | 0x81 | 0x83 => {
                let size = if self.op == 0x80 { 1 } else { v };
                let i = one(size, if sub == 7 { Use::Read } else { Use::Both });
                flags(i, if matches!(sub, 2 | 3) { CF } else { 0 }, ALL, ALL)
            }
            0x84 => flags(two(1, Use::Read, Use::Read), 0, ALL, ALL),
            0x85 => flags(two(v, Use::Read, Use::Read), 0, ALL, ALL),
            0x86 => two(1, Use::Both, Use::Both),
            0x87 => two(v, Use::Both, Use::Both),
            0x88 => two(1, Use::Read, Use::Write),
            0x89 => two(v, Use::Read, Use::Write),
            0x8a => two(1, Use::Write, Use::Read),
            0x8b => two(v, Use::Write, Use::Read),
            0x8c => act(Step),
            0x8d if !self.is_reg => act(Lea),
            0x8e => act(StepAway),
            0x8f if sub == 0 => act(PopRm),
            // `f3 90` is `pause`, but with REX.B (`rm == 8`) AMD executes `xchg r8, rax` while Intel treats it as `pause`.
            0x90 if self.rm == 0 || (self.rep == 0xf3 && !features().amd) => act(Nop),
            0x90..=0x97 => act(XchgAx),
            0x98 | 0x99 => act(Verbatim),
            0x9b => act(Verbatim),
            0x9c => flags(act(Step), ALL, 0, 0),
            0x9d => flags(act(StepAway), 0, ALL, ALL),
            0x9e => flags(act(Verbatim), 0, ALL & !OF, ALL & !OF),
            0x9f => flags(act(Verbatim), ALL & !OF, 0, 0),
            0xa0..=0xa3 => act(Step),
            0xa4 | 0xa5 | 0xaa | 0xab | 0xac | 0xad => act(Step),
            0xa6 | 0xa7 | 0xae | 0xaf => flags(act(Step), if self.rep != 0 { ALL } else { 0 }, ALL, ALL),
            0xa8 | 0xa9 => flags(act(Verbatim), 0, ALL, ALL),
            0xb0..=0xbf => act(MovImm),
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let i = one(if self.op & 1 == 0 { 1 } else { v }, Use::Both);
                let by = match self.op {
                    0xc0 | 0xc1 => Some(self.imm as u8 & if self.op & 1 == 1 && v == 8 { 63 } else { 31 }),
                    0xd0 | 0xd1 => Some(1),
                    _ => None,
                };
                let carry = if matches!(sub, 2 | 3) { CF } else { 0 };
                match (by, sub) {
                    (Some(0) | None, _) => flags(i, carry, 0, ALL),
                    // For more than one bit nobody promises anything about OF, and processors differ.
                    (Some(1), 0..=3) => flags(i, carry, CF | OF, ALL),
                    (_, 0..=3) => flags(i, carry, CF, ALL),
                    (Some(1), _) => flags(i, 0, CF | PF | ZF | SF | OF, ALL),
                    _ => flags(i, 0, CF | PF | ZF | SF, ALL),
                }
            }
            0xc2 | 0xc3 => act(Return),
            0xc6 if sub == 0 => one(1, Use::Write),
            0xc7 if sub == 0 => one(v, Use::Write),
            0xc9 => act(Leave),
            0xca..=0xcd | 0xcf => flags(act(StepAway), ALL, 0, 0),
            0xd8..=0xdf => self.info_x87(),
            0xe0 | 0xe1 => act(Undefined),
            0xe2 => act(JumpCount(true)),
            0xe3 => act(JumpCount(false)),
            0xe4..=0xe7 | 0xec..=0xef => act(Step),
            0xe8 => act(Call),
            0xe9 | 0xeb => act(Jump),
            0xf4 => act(StepAway),
            0xfa | 0xfb => act(Step),
            0xf5 => flags(act(Verbatim), CF, CF, CF),
            0xf8 | 0xf9 => flags(act(Verbatim), 0, CF, CF),
            0xfc => act(Direction(false)),
            0xfd => act(Direction(true)),
            0xf6 | 0xf7 => {
                let size = if self.op == 0xf6 { 1 } else { v };
                match sub {
                    0 | 1 => flags(one(size, Use::Read), 0, ALL, ALL),
                    2 => one(size, Use::Both),
                    3 => flags(one(size, Use::Both), 0, ALL, ALL),
                    // Only CF and OF are defined for MUL/IMUL; AMD leaves SF/ZF/AF/PF intact.
                    4 | 5 => flags(one(size, Use::Read), 0, CF | OF, ALL),
                    // All arithmetic flags are undefined for DIV/IDIV; AMD leaves them intact.
                    _ => Info { act: Divide, ..flags(one(size, Use::Read), 0, 0, ALL) },
                }
            }
            0xfe | 0xff if sub < 2 => {
                flags(one(if self.op == 0xfe { 1 } else { v }, Use::Both), 0, ALL & !CF, ALL)
            }
            0xff => match sub {
                2 => act(CallRm),
                4 => act(JumpRm),
                6 => act(PushRm),
                _ => act(Undefined),
            },
            _ => act(Undefined),
        }
    }

    fn info_x87(&self) -> Info {
        let sub = self.reg & 7;
        let i = |size, rm_use| Info { size, rm_use, rm: Kind::Other, ..Default::default() };
        if self.is_reg {
            // fcomi and its relatives, and fcmovcc
            let compares = matches!((self.op, sub), (0xdb | 0xdf, 5 | 6));
            let looks = matches!((self.op, sub), (0xda | 0xdb, 0..=3));
            let to_ax = self.op == 0xdf && sub == 4;
            let (kills, reads) = (if compares { ALL } else { 0 }, if looks { CF | ZF | PF } else { 0 });
            let _ = to_ax; // AX is where it is on any processor
            return Info { act: Act::Verbatim, kills, changes: kills, reads, ..Default::default() };
        }
        use Use::{Read, Write};
        match (self.op, sub) {
            (0xd8 | 0xda, _) => i(4, Read),
            (0xd9, 0) => i(4, Read),
            (0xd9, 2 | 3) => i(4, Write),
            (0xd9, 4 | 6) | (0xdd, 4 | 6) => Info { act: Act::Step, ..Default::default() },
            (0xd9, 5) => Info { act: Act::LoadControl, ..i(2, Read) },
            (0xd9, 7) => i(2, Write),
            (0xdb, 0) => i(4, Read),
            (0xdb, 1..=3) => i(4, Write),
            (0xdb, 5) => i(10, Read),
            (0xdb, 7) => i(10, Write),
            (0xdc, _) | (0xdd, 0) => i(8, Read),
            (0xdd, 1..=3) => i(8, Write),
            (0xdd, 7) => i(2, Write),
            (0xde, _) | (0xdf, 0) => i(2, Read),
            (0xdf, 1..=3) => i(2, Write),
            (0xdf, 4) => i(10, Read),
            (0xdf, 5) => i(8, Read),
            (0xdf, 6) => i(10, Write),
            (0xdf, 7) => i(8, Write),
            _ => Info { act: Act::Undefined, ..Default::default() },
        }
    }

    /// Between an SSE or MMX register and another one or memory.
    fn media(&self, size: u8, aligned: bool) -> Info {
        Info { reg: Kind::Other, reg_use: Use::Both, rm: Kind::Other, rm_use: Use::Read, size, aligned, ..Default::default() }
    }

    /// All of a register: 16 bytes, or 8 of MMX.
    fn packed(&self) -> Info {
        if self.p66 || self.rep != 0 { self.media(16, true) } else { self.media(8, false) }
    }

    /// By prefix: all of the register, the first float, the first double.
    fn float(&self) -> Info {
        match self.rep {
            0xf3 => self.media(4, false),
            0xf2 => self.media(8, false),
            _ => self.media(16, true),
        }
    }

    fn info_0f(&self) -> Info {
        use Act::*;
        let act = |act| Info { act, ..Default::default() };
        let v = self.width();
        let sub = self.reg & 7;
        let g = if self.w { 8 } else { 4 };
        let two = |size: u8, reg_use, rm_use| Info {
            reg: Kind::General(size),
            reg_use,
            rm: Kind::General(size),
            rm_use,
            size,
            ..Default::default()
        };
        let flags = |i: Info, reads, kills, changes| Info { reads, kills, changes, ..i };
        let store = |i: Info| Info { reg_use: Use::Read, rm_use: Use::Write, ..i };
        match self.op {
            0x01 if self.is_reg && sub == 7 && self.rm & 7 == 0 => act(SwapGs),
            0x01 if self.is_reg && sub == 7 && self.rm & 7 == 1 => act(Rdtscp),
            0x01 if self.is_reg && sub == 1 && self.rm & 7 == 2 => act(ClearAc),
            0x00 | 0x01 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x20..=0x23 | 0x30 => flags(act(StepAway), ALL, 0, 0),
            0x0b | 0xb9 | 0xff => act(StepAway),
            // 0F 0D (PREFETCH/PREFETCHW) with a register operand raises #UD on AMD processors.
            0x0d if !self.is_reg => act(Nop),
            0x18..=0x1f => act(Nop),
            0x10 => match self.rep {
                0 => self.media(16, false),
                _ => self.float(),
            },
            0x11 => store(match self.rep {
                0 => self.media(16, false),
                _ => self.float(),
            }),
            0x12 | 0x16 => match self.rep {
                0xf3 => self.media(16, true),
                _ => self.media(8, false),
            },
            0x13 | 0x17 => store(self.media(8, false)),
            0x14 | 0x15 => self.media(16, true),
            0x28 => self.media(16, true),
            0x29 | 0x2b => store(self.media(16, true)),
            0x2a if self.rep != 0 => Info { rm: Kind::General(g), ..self.media(g, false) },
            0x2a => self.media(8, false),
            0x2c | 0x2d => match self.rep {
                0xf3 => Info { reg: Kind::General(g), reg_use: Use::Write, ..self.media(4, false) },
                0xf2 => Info { reg: Kind::General(g), reg_use: Use::Write, ..self.media(8, false) },
                _ if self.p66 => self.media(16, true),
                _ => self.media(8, false),
            },
            0x2e | 0x2f => flags(self.media(if self.p66 { 8 } else { 4 }, false), 0, ALL, ALL),
            0x31 => act(Verbatim),
            0x32 | 0x33 | 0xa2 => act(Step),
            0x40..=0x4f => flags(two(v, Use::Both, Use::Read), condition(self.op & 15), 0, 0),
            0x50 if self.is_reg => Info { reg: Kind::General(4), reg_use: Use::Write, ..self.media(16, false) },
            0x5a if self.rep == 0 && !self.p66 => self.media(8, false),
            0x5b => self.media(16, true),
            0x51..=0x5f => self.float(),
            0x60..=0x62 if !self.p66 => self.media(4, false),
            0x6e => Info { rm: Kind::General(g), ..self.media(g, false) },
            0x6f if self.rep == 0xf3 => self.media(16, false),
            0x7e if self.rep == 0xf3 => self.media(8, false),
            0x7e => store(Info { rm: Kind::General(g), ..self.media(g, false) }),
            0x7f if self.rep == 0xf3 => store(self.media(16, false)),
            0x7f => store(self.packed()),
            0x71..=0x73 => Info { reg: Kind::None, ..self.media(16, false) },
            0x77 => act(Verbatim),
            0x60..=0x76 | 0x7c | 0x7d => self.packed(),
            0x80..=0x8f => flags(act(JumpIf(self.op & 15)), condition(self.op & 15), 0, 0),
            0x90..=0x9f => Info {
                rm: Kind::General(1),
                rm_use: Use::Write,
                size: 1,
                reads: condition(self.op & 15),
                ..Default::default()
            },
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let to = if self.op == 0xa3 { Use::Read } else { Use::Both };
                let i = flags(two(v, Use::Read, to), 0, CF, ALL);
                if self.is_reg { i } else { Info { act: BitString, ..i } }
            }
            0xba if sub >= 4 => {
                let i = two(v, Use::Read, if sub == 4 { Use::Read } else { Use::Both });
                flags(Info { reg: Kind::None, ..i }, 0, CF, ALL)
            }
            0xa4 | 0xac if self.imm as u8 & if v == 8 { 63 } else { 31 } != 0 => {
                flags(two(v, Use::Read, Use::Both), 0, CF | PF | ZF | SF, ALL)
            }
            0xa4 | 0xa5 | 0xac | 0xad => flags(two(v, Use::Read, Use::Both), 0, 0, ALL),
            0xae if self.is_reg && self.rep == 0 && sub >= 5 => act(Verbatim),
            0xae if !self.is_reg && self.rep == 0 => match sub {
                0 | 1 => act(Step),
                2 => Info { act: LoadMxcsr, ..self.media(4, false) },
                3 => Info { reg: Kind::None, ..store(self.media(4, false)) },
                7 => act(Nop),
                _ => act(Undefined),
            },
            0xaf => flags(two(v, Use::Both, Use::Read), 0, CF | OF, ALL),
            0xb0 => flags(two(1, Use::Read, Use::Both), 0, ALL, ALL),
            0xb1 => flags(two(v, Use::Read, Use::Both), 0, ALL, ALL),
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let size = 1 + (self.op & 1);
                Info { reg: Kind::General(v), rm: Kind::General(size), size, ..two(v, Use::Write, Use::Read) }
            }
            0xb8 if self.rep == 0xf3 => flags(two(v, Use::Write, Use::Read), 0, ALL, ALL),
            // Without a bit to be found `bsf` and `bsr` leave the register alone; only ZF is defined.
            0xbc | 0xbd => flags(two(v, Use::Both, Use::Read), 0, ZF, ALL),
            0xc0 => flags(two(1, Use::Both, Use::Both), 0, ALL, ALL),
            0xc1 => flags(two(v, Use::Both, Use::Both), 0, ALL, ALL),
            0xc2 => self.float(),
            0xc3 if !self.is_reg => two(g, Use::Read, Use::Write),
            0xc4 => Info { rm: Kind::General(4), ..self.media(2, false) },
            0xc5 if self.is_reg => Info { reg: Kind::General(4), reg_use: Use::Write, ..self.media(16, false) },
            0xc6 => self.media(16, true),
            0xc7 if !self.is_reg && sub == 1 => {
                let size = if self.w { 16 } else { 8 };
                Info { act: CmpXchg16, size, aligned: self.w, rm_use: Use::Both, kills: ZF, changes: ZF, ..Default::default() }
            }
            0xc7 if self.is_reg && sub >= 6 => {
                flags(Info { reg: Kind::None, ..two(v, Use::Read, Use::Write) }, 0, ALL, ALL)
            }
            0xc8..=0xcf => act(Bswap),
            0xd6 if self.rep == 0 => store(self.media(8, false)),
            0xd6 if self.is_reg => self.media(8, false),
            0xd7 if self.is_reg => Info { reg: Kind::General(4), reg_use: Use::Write, ..self.media(16, false) },
            0xe6 if self.rep == 0xf3 => self.media(8, false),
            0xe7 => store(self.packed()),
            0xf0 => self.media(16, false),
            0xf7 => act(Undefined),
            0xd0..=0xfe => self.packed(),
            _ => act(Undefined),
        }
    }

    fn info_38(&self) -> Info {
        let v = self.width();
        match self.op {
            0x00..=0x0b | 0x1c..=0x1e => self.packed(),
            0x10 | 0x14 | 0x15 | 0x28 | 0x29 | 0x2a | 0x2b | 0x37..=0x41 | 0xdb..=0xdf if self.p66 => self.media(16, true),
            0x17 if self.p66 => Info { kills: ALL, changes: ALL, ..self.media(16, true) },
            0x20..=0x25 | 0x30..=0x35 if self.p66 => self.media([8, 4, 2, 8, 4, 8][(self.op & 15) as usize], false),
            // SHA-NI memory operands require 16-byte alignment on Intel, but not on AMD.
            0xc8..=0xcd => self.media(16, !features().amd),
            0xf0 | 0xf1 if self.rep == 0xf2 => {
                let size = if self.op == 0xf0 { 1 } else { v };
                Info {
                    reg: Kind::General(if self.w { 8 } else { 4 }),
                    reg_use: Use::Both,
                    rm: Kind::General(size),
                    size,
                    ..Default::default()
                }
            }
            _ => Info { act: Act::Undefined, ..Default::default() },
        }
    }

    fn info_3a(&self) -> Info {
        let g = if self.w { 8 } else { 4 };
        let out = |size| Info { reg_use: Use::Read, rm: Kind::General(4), rm_use: Use::Write, ..self.media(size, false) };
        match self.op {
            0x0f => self.packed(),
            // SHA1RNDS4 memory operand requires 16-byte alignment on Intel, but not on AMD.
            0xcc => self.media(16, !features().amd),
            _ if !self.p66 => Info { act: Act::Undefined, ..Default::default() },
            0x0a => self.media(4, false),
            0x0b => self.media(8, false),
            0x08..=0x0e | 0x40..=0x42 | 0x44 | 0xdf => self.media(16, true),
            0x14 => out(1),
            0x15 => out(2),
            0x16 => Info { rm: Kind::General(g), ..out(g) },
            0x17 => out(4),
            0x20 => Info { rm: Kind::General(4), ..self.media(1, false) },
            0x21 => self.media(4, false),
            0x22 => Info { rm: Kind::General(g), ..self.media(g, false) },
            0x60..=0x63 => Info { kills: ALL, changes: ALL, ..self.media(16, false) },
            _ => Info { act: Act::Undefined, ..Default::default() },
        }
    }
}
