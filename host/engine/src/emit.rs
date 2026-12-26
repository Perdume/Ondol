//! Writes x86-64 instructions into memory. Only what `translate` needs.

/// Registers of the processor that we run on.
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;

/// Where an operand is.
#[derive(Clone, Copy, Debug)]
pub enum Rm {
    Reg(u8),
    /// Base, index and the binary logarithm of its scale, displacement.
    Mem(u8, Option<(u8, u8)>, i32),
}

/// `[base + disp]`
pub fn at(base: u8, disp: usize) -> Rm {
    Rm::Mem(base, None, disp as i32)
}

/// What comes before and with the opcode.
#[derive(Clone, Copy, Default, Debug)]
pub struct Op {
    pub lock: bool,
    /// The prefix 0x66.
    pub p66: bool,
    /// 0xf2, 0xf3 or 0.
    pub rep: u8,
    pub w: bool,
    /// 0: one byte, 1: after 0f, 2: after 0f 38, 3: after 0f 3a.
    pub map: u8,
    pub op: u8,
    /// A REX prefix even if no bit of it is set: it turns `ah` into `spl` and so on.
    pub rex: bool,
}

pub const fn op(op: u8) -> Op {
    Op { lock: false, p66: false, rep: 0, w: false, map: 0, op, rex: false }
}

pub const fn op_w(o: u8) -> Op {
    Op { w: true, ..op(o) }
}

/// A place in the code that jumps to somewhere not yet known: that of its 32-bit distance.
#[derive(Clone, Copy)]
#[must_use]
pub struct Hole(pub usize);

pub struct Asm {
    base: *mut u8,
    pub at: usize,
    len: usize,
}

// SAFETY: a piece of memory that only this one writes to, wherever it goes (`Asm::new`).
unsafe impl Send for Asm {}

impl Asm {
    /// # Safety
    /// `len` bytes at `base` can be written as long as this lives, and by nobody else.
    pub unsafe fn new(base: *mut u8, len: usize) -> Asm {
        Asm { base, at: 0, len }
    }

    pub fn left(&self) -> usize {
        self.len - self.at
    }

    pub fn here(&self) -> usize {
        self.base as usize + self.at
    }

    pub fn address(&self, at: usize) -> usize {
        self.base as usize + at
    }

    pub fn bytes(&mut self, b: &[u8]) {
        assert!(b.len() <= self.left(), "the code does not fit");
        // SAFETY: inside the memory that is ours.
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), self.base.add(self.at), b.len()) };
        self.at += b.len();
    }

    pub fn b(&mut self, b: u8) {
        self.bytes(&[b]);
    }

    pub fn d(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }

    pub fn q(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }

    /// An instruction with a ModRM byte. What it has of an immediate comes after it.
    pub fn rm(&mut self, o: Op, reg: u8, rm: Rm) {
        let (b, x) = match rm {
            Rm::Reg(r) => (r, 0),
            Rm::Mem(b, i, _) => (b, i.map_or(0, |i| i.0)),
        };
        self.head(o, reg, x, b);
        let reg = (reg & 7) << 3;
        match rm {
            Rm::Reg(r) => self.b(0xc0 | reg | r & 7),
            Rm::Mem(b, i, disp) => {
                let mode = match disp {
                    0 if b & 7 != 5 => 0,
                    -128..=127 => 0x40,
                    _ => 0x80,
                };
                match i {
                    Some((i, scale)) => {
                        assert!(i != RSP);
                        self.bytes(&[mode | reg | 4, scale << 6 | (i & 7) << 3 | b & 7]);
                    }
                    None if b & 7 == 4 => self.bytes(&[mode | reg | 4, 0x24]),
                    None => self.b(mode | reg | b & 7),
                }
                match mode {
                    0 => {}
                    0x40 => self.b(disp as u8),
                    _ => self.d(disp as u32),
                }
            }
        }
    }

    /// Prefixes and opcode.
    pub fn head(&mut self, o: Op, reg: u8, x: u8, b: u8) {
        if o.lock {
            self.b(0xf0);
        }
        if o.p66 {
            self.b(0x66);
        }
        if o.rep != 0 {
            self.b(o.rep);
        }
        let rex = (o.w as u8) << 3 | (reg >> 3) << 2 | (x >> 3) << 1 | b >> 3;
        if rex != 0 || o.rex {
            self.b(0x40 | rex);
        }
        match o.map {
            0 => {}
            1 => self.b(0x0f),
            2 => self.bytes(&[0x0f, 0x38]),
            _ => self.bytes(&[0x0f, 0x3a]),
        }
        self.b(o.op);
    }

    pub fn mov(&mut self, to: u8, from: u8) {
        self.rm(op_w(0x8b), to, Rm::Reg(from));
    }

    pub fn load(&mut self, to: u8, from: Rm) {
        self.rm(op_w(0x8b), to, from);
    }

    pub fn store(&mut self, to: Rm, from: u8) {
        self.rm(op_w(0x89), from, to);
    }

    /// `to = v`, without touching the flags.
    pub fn set(&mut self, to: u8, v: u64) {
        if v <= u32::MAX as u64 {
            self.head(op(0xb8 | to & 7), 0, 0, to);
            self.d(v as u32);
        } else if v as i64 == v as i32 as i64 {
            self.rm(op_w(0xc7), 0, Rm::Reg(to));
            self.d(v as u32);
        } else {
            self.head(op_w(0xb8 | to & 7), 0, 0, to);
            self.q(v);
        }
    }

    /// `[to] = v`, 64 bits. May use `spare`.
    pub fn store_value(&mut self, to: Rm, v: u64, spare: u8) {
        if v as i64 == v as i32 as i64 {
            self.rm(op_w(0xc7), 0, to);
            self.d(v as u32);
        } else {
            self.set(spare, v);
            self.store(to, spare);
        }
    }

    pub fn store_byte(&mut self, to: Rm, v: u8) {
        self.rm(op(0xc6), 0, to);
        self.b(v);
    }

    /// `lea to, from`
    pub fn lea(&mut self, to: u8, from: Rm) {
        self.rm(op_w(0x8d), to, from);
    }

    /// One of the eight operations with an immediate: 0 add, 4 and, 5 sub, 7 cmp.
    pub fn alu(&mut self, w: bool, what: u8, to: Rm, v: i32) {
        let o = |o| Op { w, ..op(o) };
        if v as i8 as i32 == v {
            self.rm(o(0x83), what, to);
            self.b(v as u8);
        } else {
            self.rm(o(0x81), what, to);
            self.d(v as u32);
        }
    }

    /// Shift by a constant: 4 shl, 5 shr, 7 sar.
    pub fn shift(&mut self, w: bool, what: u8, r: u8, by: u8) {
        self.rm(Op { w, ..op(0xc1) }, what, Rm::Reg(r));
        self.b(by);
    }

    pub fn jump(&mut self) -> Hole {
        self.b(0xe9);
        self.d(0);
        Hole(self.at - 4)
    }

    /// `cc` as in the opcode: 4 is `je`, 5 `jne`, 7 `ja`.
    pub fn jump_if(&mut self, cc: u8) -> Hole {
        self.bytes(&[0x0f, 0x80 | cc]);
        self.d(0);
        Hole(self.at - 4)
    }

    /// Lets the jump lead to the place `to` of the code.
    pub fn fill(&mut self, h: Hole, to: usize) {
        assert!(h.0 + 4 <= self.len);
        let distance = (to as i64 - (h.0 + 4) as i64) as i32;
        // SAFETY: inside the memory that is ours.
        unsafe { self.base.add(h.0).cast::<i32>().write_unaligned(distance) };
    }

    pub fn fill_here(&mut self, h: Hole) {
        self.fill(h, self.at);
    }

    pub fn jump_to(&mut self, to: usize) {
        let h = self.jump();
        self.fill(h, to);
    }
}
