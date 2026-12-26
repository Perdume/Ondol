//! The few steps before 64-bit mode: a processor begins in 16 bits, and the direct start of the kernel in 32. This
//! knows the instructions of kernel/src/arch/{pvh,smp}.rs and what is close to them, one at a time.

use crate::cpu::*;
use crate::state::State;
use crate::step::{read_msr, set_control, write_msr};

struct At<'a> {
    c: &'a mut Cpu,
    s: &'a mut State,
    pc: u64,
}

impl At<'_> {
    fn next(&mut self, n: u8) -> Res<u32> {
        let mut b = [0; 4];
        let at = self.c.cs.base.wrapping_add(self.pc) & 0xffff_ffff;
        self.c.read(self.s, at, &mut b[..n as usize], false)?;
        self.pc += n as u64;
        Ok(u32::from_le_bytes(b))
    }

    /// Sign-extended.
    fn signed(&mut self, n: u8) -> Res<u32> {
        let shift = 32 - 8 * n as u32;
        Ok((((self.next(n)? << shift) as i32) >> shift) as u32)
    }
}

enum Place {
    Reg(u8),
    Memory(u64),
}

fn get(c: &mut Cpu, s: &mut State, p: &Place, n: u8) -> Res<u32> {
    let mut b = [0; 4];
    match *p {
        Place::Reg(r) if n == 1 && r >= 4 => return Ok((s.regs[r as usize - 4] >> 8) as u32 & 0xff),
        Place::Reg(r) => b[..n as usize].copy_from_slice(&s.regs[r as usize].to_le_bytes()[..n as usize]),
        Place::Memory(a) => c.read(s, a, &mut b[..n as usize], false)?,
    }
    Ok(u32::from_le_bytes(b))
}

fn put(c: &mut Cpu, s: &mut State, p: &Place, n: u8, v: u32) -> Res<()> {
    match *p {
        Place::Reg(r) => {
            let (r, shift) = if n == 1 && r >= 4 { (r - 4, 8) } else { (r, 0) };
            let mask = if n == 4 { u32::MAX as u64 } else { (1 << (8 * n)) - 1 } << shift;
            let old = &mut s.regs[r as usize];
            *old = (*old & !mask | (v as u64) << shift & mask) & 0xffff_ffff;
            Ok(())
        }
        Place::Memory(a) => c.write(s, a, &v.to_le_bytes()[..n as usize], false),
    }
}

/// One of the eight operations. Sets the flags. None for `cmp`.
fn compute(s: &mut State, what: u8, a: u32, b: u32, n: u8) -> Option<u32> {
    let bits = 8 * n as u32;
    let mask = if n == 4 { u32::MAX } else { (1 << bits) - 1 };
    let carry = (s.flags >> 8 & 1) as u32;
    let (a, b) = (a & mask, b & mask);
    let wide = match what {
        0 => a as u64 + b as u64,
        1 => (a | b) as u64,
        2 => a as u64 + b as u64 + carry as u64,
        3 => (a as u64).wrapping_sub(b as u64 + carry as u64),
        4 => (a & b) as u64,
        6 => (a ^ b) as u64,
        _ => (a as u64).wrapping_sub(b as u64),
    };
    let r = wide as u32 & mask;
    let top = bits - 1;
    let of = match what {
        0 | 2 => (a ^ r) & (b ^ r),
        3 | 5 | 7 => (a ^ b) & (a ^ r),
        _ => 0,
    } >> top & 1;
    let cf = if matches!(what, 1 | 4 | 6) { 0 } else { (wide >> bits & 1) as u32 };
    let low = cf | 2 | (((r as u8).count_ones() % 2 == 0) as u32) << 2 | ((a ^ b ^ r) & 0x10) | ((r == 0) as u32) << 6 | (r >> top & 1) << 7;
    s.flags = u16::from_le_bytes([of as u8, low as u8]);
    (what != 7).then_some(r)
}

fn holds(s: &State, cc: u8) -> bool {
    let [of, low] = s.flags.to_le_bytes();
    let f = |bit: u8| low >> bit & 1 != 0;
    let (cf, pf, zf, sf, of) = (f(0), f(2), f(6), f(7), of != 0);
    [of, cf, zf, cf || zf, sf, pf, sf != of, zf || sf != of][(cc >> 1) as usize] != (cc & 1 != 0)
}

pub fn step(c: &mut Cpu, s: &mut State) -> Res<()> {
    let big = c.cs.big;
    let pc = s.rip;
    let mut a = At { c, s, pc };
    let (mut op32, mut ad32) = (big, big);
    let mut prefix_repeat = false;
    let op = loop {
        match a.next(1)? as u8 {
            0x66 => op32 = !big,
            0x67 => ad32 = !big,
            0xf2 | 0xf3 => prefix_repeat = true,
            0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {}
            b => break b,
        }
    };
    if prefix_repeat {
        return Err(UNDEFINED);
    }
    let v = if op32 { 4 } else { 2 };

    // The register field and the operand of a ModRM byte.
    fn modrm(a: &mut At, ad32: bool) -> Res<(u8, Place)> {
        let m = a.next(1)? as u8;
        let (mode, reg, rm) = (m >> 6, m >> 3 & 7, m & 7);
        if mode == 3 {
            return Ok((reg, Place::Reg(rm)));
        }
        let r = |a: &At, n: u8| a.s.regs[n as usize] as u32;
        let address = if ad32 {
            let mut base = if rm == 4 {
                let sib = a.next(1)? as u8;
                let (scale, index, base) = (sib >> 6, sib >> 3 & 7, sib & 7);
                let x = if index == 4 { 0 } else { r(a, index) << scale };
                x.wrapping_add(if base == 5 && mode == 0 { a.next(4)? } else { r(a, base) })
            } else if rm == 5 && mode == 0 {
                a.next(4)?
            } else {
                r(a, rm)
            };
            base = base.wrapping_add(match mode {
                1 => a.signed(1)?,
                2 => a.next(4)?,
                _ => 0,
            });
            base
        } else {
            let base = match rm {
                0 => r(a, 3).wrapping_add(r(a, 6)),
                1 => r(a, 3).wrapping_add(r(a, 7)),
                2 => r(a, 5).wrapping_add(r(a, 6)),
                3 => r(a, 5).wrapping_add(r(a, 7)),
                4 => r(a, 6),
                5 => r(a, 7),
                6 if mode == 0 => a.next(2)?,
                6 => r(a, 5),
                _ => r(a, 3),
            };
            let more = match mode {
                1 => a.signed(1)?,
                2 => a.next(2)?,
                _ => 0,
            };
            base.wrapping_add(more) & 0xffff
        };
        // All data segments have the same base here.
        Ok((reg, Place::Memory(a.c.data[3].base.wrapping_add(address as u64) & 0xffff_ffff)))
    }

    let mut to = None;
    match op {
        0x00..=0x3f if op & 7 < 6 => {
            let (what, n) = (op >> 3, if op & 1 == 0 { 1 } else { v });
            let (reg, place) = match op & 7 {
                0..=3 => modrm(&mut a, ad32).map(|(r, p)| (Place::Reg(r), p))?,
                _ => {
                    let imm = a.next(n)?;
                    let old = get(a.c, a.s, &Place::Reg(0), n)?;
                    if let Some(r) = compute(a.s, what, old, imm, n) {
                        put(a.c, a.s, &Place::Reg(0), n, r)?;
                    }
                    a.s.rip = a.pc;
                    return Ok(());
                }
            };
            let (dst, src) = if op & 2 == 0 { (place, reg) } else { (reg, place) };
            let (x, y) = (get(a.c, a.s, &dst, n)?, get(a.c, a.s, &src, n)?);
            if let Some(r) = compute(a.s, what, x, y, n) {
                put(a.c, a.s, &dst, n, r)?;
            }
        }
        0x40..=0x4f => {
            let r = Place::Reg(op & 7);
            let old = get(a.c, a.s, &r, v)?;
            let carry = a.s.flags & 1 << 8;
            let new = compute(a.s, if op < 0x48 { 0 } else { 5 }, old, 1, v).unwrap_or(old);
            a.s.flags = a.s.flags & !(1 << 8) | carry;
            put(a.c, a.s, &r, v, new)?;
        }
        0x70..=0x7f => {
            let by = a.signed(1)?;
            to = holds(a.s, op & 15).then_some((a.pc as u32).wrapping_add(by));
        }
        0x80 | 0x81 | 0x83 => {
            let n = if op == 0x80 { 1 } else { v };
            let (what, place) = modrm(&mut a, ad32)?;
            let imm = if op == 0x81 { a.next(v)? } else { a.signed(1)? };
            let old = get(a.c, a.s, &place, n)?;
            if let Some(r) = compute(a.s, what, old, imm, n) {
                put(a.c, a.s, &place, n, r)?;
            }
        }
        0x88..=0x8b => {
            let n = if op & 1 == 0 { 1 } else { v };
            let (reg, place) = modrm(&mut a, ad32)?;
            let (dst, src) = if op & 2 == 0 { (place, Place::Reg(reg)) } else { (Place::Reg(reg), place) };
            let x = get(a.c, a.s, &src, n)?;
            put(a.c, a.s, &dst, n, x)?;
        }
        0x8d => {
            let (reg, place) = modrm(&mut a, ad32)?;
            let Place::Memory(at) = place else { return Err(UNDEFINED) };
            let base = a.c.data[3].base;
            put(a.c, a.s, &Place::Reg(reg), v, at.wrapping_sub(base) as u32)?;
        }
        0x8e => {
            let (reg, place) = modrm(&mut a, ad32)?;
            let sel = get(a.c, a.s, &place, 2)? as u16;
            // Flat in protected mode, 16 bytes to a selector in real mode.
            let base = if a.c.cr0 & CR0_PE == 0 { (sel as u64) << 4 } else { 0 };
            if reg > 5 || reg == 1 {
                return Err(UNDEFINED);
            }
            a.c.data[reg as usize] = Segment { selector: sel, base, long: false, big };
        }
        0x90 => {}
        0xa1 | 0xa3 => {
            let at = a.next(if ad32 { 4 } else { 2 })?;
            let place = Place::Memory(a.c.data[3].base.wrapping_add(at as u64) & 0xffff_ffff);
            let (dst, src) = if op == 0xa1 { (Place::Reg(0), place) } else { (place, Place::Reg(0)) };
            let x = get(a.c, a.s, &src, v)?;
            put(a.c, a.s, &dst, v, x)?;
        }
        0xb0..=0xb7 => {
            let x = a.next(1)?;
            put(a.c, a.s, &Place::Reg(op & 7), 1, x)?;
        }
        0xb8..=0xbf => {
            let x = a.next(v)?;
            put(a.c, a.s, &Place::Reg(op & 7), v, x)?;
        }
        0xc7 => {
            let (_, place) = modrm(&mut a, ad32)?;
            let x = a.next(v)?;
            put(a.c, a.s, &place, v, x)?;
        }
        0xea => {
            let at = a.next(v)?;
            let sel = a.next(2)? as u16;
            far_jump(a.c, a.s, sel, at)?;
            return Ok(());
        }
        0xe9 | 0xeb => {
            let by = a.signed(if op == 0xeb { 1 } else { v })?;
            to = Some((a.pc as u32).wrapping_add(by));
        }
        0xf4 => a.c.halted = true,
        0xfa => a.c.flags &= !IF,
        0xfc => a.s.direction = 0,
        0x0f => match a.next(1)? as u8 {
            0x01 => {
                let (what, place) = modrm(&mut a, ad32)?;
                let (Place::Memory(at), 2 | 3) = (place, what) else { return Err(UNDEFINED) };
                let mut b = [0; 6];
                a.c.read(a.s, at, &mut b, false)?;
                let base = u32::from_le_bytes([b[2], b[3], b[4], b[5]]) & if op32 { u32::MAX } else { 0xff_ffff };
                let t = Table { limit: u16::from_le_bytes([b[0], b[1]]) as u32, base: base as u64 };
                *(if what == 2 { &mut a.c.gdt } else { &mut a.c.idt }) = t;
            }
            0x20 => {
                let (reg, Place::Reg(r)) = modrm(&mut a, ad32)? else { return Err(UNDEFINED) };
                a.s.regs[r as usize] = match reg {
                    0 => a.c.cr0,
                    2 => a.c.cr2,
                    3 => a.c.cr3,
                    4 => a.c.cr4,
                    _ => return Err(UNDEFINED),
                } & 0xffff_ffff;
            }
            0x22 => {
                let (reg, Place::Reg(r)) = modrm(&mut a, ad32)? else { return Err(UNDEFINED) };
                let x = a.s.regs[r as usize];
                set_control(a.c, a.s, reg, x)?;
            }
            0x30 => {
                let (n, x) = (a.s.regs[1] as u32, a.s.regs[2] << 32 | a.s.regs[0]);
                write_msr(a.c, a.s, n, x)?;
            }
            0x32 => {
                let x = read_msr(a.c, a.s, a.s.regs[1] as u32)?;
                (a.s.regs[0], a.s.regs[2]) = (x & 0xffff_ffff, x >> 32);
            }
            more @ 0x80..=0x8f => {
                let by = a.signed(v)?;
                to = holds(a.s, more & 15).then_some((a.pc as u32).wrapping_add(by));
            }
            _ => return Err(UNDEFINED),
        },
        _ => return Err(UNDEFINED),
    }
    let pc = to.map_or(a.pc, |t| t as u64);
    a.s.rip = if big { pc & 0xffff_ffff } else { pc & 0xffff };
    Ok(())
}

fn far_jump(c: &mut Cpu, s: &mut State, selector: u16, to: u32) -> Res<()> {
    if c.cr0 & CR0_PE == 0 {
        c.cs = Segment { selector, base: (selector as u64) << 4, long: false, big: false };
    } else {
        let d = c.descriptor(s, selector)?;
        if d >> 43 & 3 != 3 || d >> 47 & 1 == 0 {
            return Err(protection(selector as u32 & !3));
        }
        let base = d >> 16 & 0xff_ffff | d >> 32 & 0xff00_0000;
        c.cs = Segment { selector, base, long: d >> 53 & 1 != 0, big: d >> 54 & 1 != 0 };
    }
    s.rip = to as u64;
    Ok(())
}
