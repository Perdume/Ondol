//! Instructions that are done here, one at a time, because they are about the processor itself, or work on more
//! memory than one operand.

use crate::cpu::*;
use crate::decode::{Inst, LONGEST, Seg, decode};
use crate::state::{PAGE, State};
use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use std::sync::atomic::Ordering::Relaxed;

/// x87 as after `fninit`, and MXCSR with all exceptions masked.
pub fn reset_media() {
    let mxcsr = 0x1f80u32;
    // SAFETY: no exception can come from this, and no function of ours expects another state of x87.
    unsafe { asm!("fninit", "ldmxcsr [{}]", in(reg) &raw const mxcsr) };
}

fn segment_base(i: &Inst, s: &State) -> u64 {
    match i.seg {
        Seg::None => 0,
        Seg::Fs => s.fs_base,
        Seg::Gs => s.gs_base,
    }
}

/// The address of the operand.
fn address(i: &Inst, s: &State) -> u64 {
    let base = i.base.map_or(0, |b| s.regs[b as usize]);
    let index = i.index.map_or(0, |(x, scale)| s.regs[x as usize] << scale);
    let mut a = base.wrapping_add(index).wrapping_add(i.disp as u64);
    if i.short {
        a &= 0xffff_ffff;
    }
    a.wrapping_add(segment_base(i, s))
}

fn mask(size: u8) -> u64 {
    if size == 8 { !0 } else { (1 << (8 * size as u32)) - 1 }
}

/// Writes a register as an instruction with this operand size does.
fn set(s: &mut State, r: u8, size: u8, v: u64) {
    let to = &mut s.regs[r as usize];
    *to = match size {
        8 => v,
        4 => v as u32 as u64,
        _ => *to & !mask(size) | v & mask(size),
    };
}

fn get_operand(c: &mut Cpu, s: &mut State, i: &Inst, size: u8) -> Res<u64> {
    if i.is_reg {
        let high = size == 1 && !i.has_rex && (4..8).contains(&i.rm);
        let v = if high { s.regs[i.rm as usize & 3] >> 8 } else { s.regs[i.rm as usize] };
        return Ok(v & mask(size));
    }
    let mut b = [0; 8];
    c.read(s, address(i, s), &mut b[..size as usize], c.user)?;
    Ok(u64::from_le_bytes(b))
}

fn set_operand(c: &mut Cpu, s: &mut State, i: &Inst, size: u8, v: u64) -> Res<()> {
    if i.is_reg {
        set(s, i.rm, size, v);
        return Ok(());
    }
    c.write(s, address(i, s), &v.to_le_bytes()[..size as usize], c.user)
}

fn privileged(c: &Cpu) -> Res<()> {
    if c.user { Err(protection(0)) } else { Ok(()) }
}

/// Does the instruction at `rip`, and leaves there where to go on. True if translated code may do that by itself.
pub fn step(c: &mut Cpu, s: &mut State) -> Res<bool> {
    let mut b = [0u8; LONGEST];
    let first = LONGEST.min((PAGE - s.rip % PAGE) as usize);
    // It has been fetched to be translated, so that it can be read is only a question of permissions.
    let mut have = c.peek(s.rip, &mut b[..first]);
    if have == first && first < LONGEST && decode(&b[..first], s.rip).is_none() {
        have += c.peek(s.rip + first as u64, &mut b[first..]);
    }
    let Some(i) = decode(&b[..have], s.rip) else { return Err(if have < LONGEST { UNDEFINED } else { protection(0) }) };
    if i.lock {
        return Err(UNDEFINED);
    }
    let goes_on = match i.map {
        0 => one(c, s, &i),
        1 => two(c, s, &i),
        _ => unknown(c, s, &i, &b),
    }?;
    if goes_on {
        s.rip = i.next();
    }
    Ok(goes_on)
}

fn unknown(c: &Cpu, s: &State, _i: &Inst, b: &[u8]) -> Res<bool> {
    if b[..2] != [0x0f, 0x0b] && !c.user {
        c.trace(format_args!("no such instruction at {:#x}: {b:02x?}", s.rip));
    }
    Err(UNDEFINED)
}

fn one(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<bool> {
    match i.op {
        0x8c => {
            let sel = if i.reg & 7 == 1 { c.cs.selector } else { c.data.get(i.reg as usize & 7).ok_or(UNDEFINED)?.selector };
            set_operand(c, s, i, if i.is_reg { i.width() } else { 2 }, sel as u64)?;
        }
        0x8e => {
            let v = get_operand(c, s, i, 2)? as u16;
            load_segment(c, s, i.reg & 7, v)?;
            s.rip = i.next();
            return Ok(false);
        }
        0x9c => {
            let v = c.rflags(s) & !RF;
            push(c, s, v)?;
        }
        0x9d => {
            let old = c.rflags(s);
            let v = c.read_u64(s, s.regs[4], c.user)?;
            s.regs[4] = s.regs[4].wrapping_add(8);
            // A program changes neither IF nor IOPL.
            let kept = if c.user { IF | 3 << 12 } else { 0 };
            c.set_rflags(s, v & !kept & !RF | old & kept);
            s.rip = i.next();
            return Ok(false);
        }
        0xa0..=0xa3 => {
            let size = if i.op & 1 == 0 { 1 } else { i.width() };
            let a = (i.imm as u64 & if i.short { 0xffff_ffff } else { !0 }).wrapping_add(segment_base(i, s));
            if i.op < 0xa2 {
                let mut b = [0; 8];
                c.read(s, a, &mut b[..size as usize], c.user)?;
                set(s, 0, size, u64::from_le_bytes(b));
            } else {
                c.write(s, a, &s.regs[0].to_le_bytes()[..size as usize], c.user)?;
            }
        }
        0xa4..=0xa7 | 0xaa..=0xaf => {
            if !string(c, s, i)? {
                return Ok(false); // the same again, after a look at who wants something of us
            }
        }
        0xca | 0xcb => {
            let n = if i.w { 8 } else { 4 };
            let mut b = [0; 16];
            c.read(s, s.regs[4], &mut b[..2 * n], c.user)?;
            let mut to = [0; 8];
            to[..n].copy_from_slice(&b[..n]);
            let (to, selector) = (u64::from_le_bytes(to), u16::from_le_bytes([b[n], b[n + 1]]));
            code_segment(c, s, selector)?;
            if selector & 3 != if c.user { 3 } else { 0 } {
                return Err(protection(selector as u32 & !3)); // nobody returns to programs like this
            }
            if !canonical(to) {
                return Err(protection(0));
            }
            c.cs.selector = selector;
            let more = if i.op == 0xca { i.imm as u16 as u64 } else { 0 };
            s.regs[4] = s.regs[4].wrapping_add(2 * n as u64 + more);
            s.rip = to;
            return Ok(false);
        }
        0xcc | 0xcd => {
            let (at, vector) = (s.rip, if i.op == 0xcc { 3 } else { i.imm as u8 });
            s.rip = i.next();
            c.deliver(s, vector, None, true).inspect_err(|_| s.rip = at)?;
            return Ok(false);
        }
        0xcf => {
            privileged(c)?;
            interrupt_return(c, s)?;
            return Ok(false);
        }
        0xe4..=0xe7 | 0xec..=0xef => {
            privileged(c)?;
            let port = if i.op < 0xe8 { i.imm as u8 as u16 } else { s.regs[2] as u16 };
            let size = if i.op & 1 == 0 { 1 } else { i.width().min(4) };
            let vm = c.vm.clone();
            if i.op & 2 == 0 {
                let v = vm.board.port_in(&vm, port, size as usize);
                set(s, 0, size, v as u64);
            } else {
                vm.board.port_out(&vm, port, size as usize, s.regs[0] as u32);
            }
        }
        0xf4 => {
            privileged(c)?;
            c.halted = true;
            s.rip = i.next();
            return Ok(false);
        }
        0xfa => {
            privileged(c)?;
            c.flags &= !IF;
        }
        0xfb => {
            privileged(c)?;
            if c.flags & IF == 0 {
                c.flags |= IF;
                if c.something_waits() {
                    // It has to wait for one more instruction.
                    c.shadow = true;
                    s.kick.fetch_or(crate::vm::LOOK, std::sync::atomic::Ordering::SeqCst);
                    s.rip = i.next();
                    return Ok(false);
                }
            }
        }
        0xf6 | 0xf7 if i.reg & 7 >= 6 => divide(c, s, i)?,
        0xd9 | 0xdd => x87_state(c, s, i)?,
        _ => return unknown(c, s, i, &[i.op, 0]),
    }
    Ok(true)
}

fn push(c: &mut Cpu, s: &mut State, v: u64) -> Res<()> {
    let sp = s.regs[4].wrapping_sub(8);
    c.write(s, sp, &v.to_le_bytes(), c.user)?;
    s.regs[4] = sp;
    Ok(())
}

pub fn load_segment(c: &mut Cpu, s: &mut State, which: u8, selector: u16) -> Res<()> {
    if which == 1 || which > 5 {
        return Err(UNDEFINED);
    }
    let null = selector & !3 == 0;
    if null && which == 2 && (c.user || selector & 3 != 0) {
        return Err(protection(0));
    }
    if !null {
        let d = c.descriptor(s, selector)?;
        let bad = protection(selector as u32 & !3);
        let level = if c.user { 3 } else { 0 };
        let data = d >> 44 & 1 == 1 && (d >> 43 & 1 == 0 || d >> 41 & 1 == 1);
        if !data || (d >> 45 & 3) < level || which == 2 && (d >> 45 & 3) != level {
            return Err(bad);
        }
        if d >> 47 & 1 == 0 {
            return Err(Fault { vector: if which == 2 { 12 } else { 11 }, ..bad });
        }
    }
    c.data[which as usize] = Segment { selector, ..Default::default() };
    match which {
        4 => s.fs_base = 0,
        5 => s.gs_base = 0,
        _ => {}
    }
    Ok(())
}

fn code_segment(c: &mut Cpu, s: &mut State, selector: u16) -> Res<()> {
    let d = c.descriptor(s, selector)?;
    let level = selector as u64 & 3;
    if d >> 43 & 3 != 3 || d >> 53 & 1 == 0 || d >> 45 & 3 != level || level < if c.user { 3 } else { 0 } {
        return Err(protection(selector as u32 & !3));
    }
    if d >> 47 & 1 == 0 {
        return Err(Fault { vector: 11, ..protection(selector as u32 & !3) });
    }
    Ok(())
}

fn interrupt_return(c: &mut Cpu, s: &mut State) -> Res<()> {
    let sp = s.regs[4];
    let mut b = [0u8; 40];
    c.read(s, sp, &mut b, false)?;
    let [rip, cs, flags, rsp, ss] = core::array::from_fn(|n| u64::from_le_bytes(b[8 * n..8 * n + 8].try_into().unwrap()));
    code_segment(c, s, cs as u16)?;
    if !canonical(rip) {
        return Err(protection(0));
    }
    let user = cs & 3 == 3;
    if user || ss as u16 & !3 != 0 {
        let d = c.descriptor(s, ss as u16)?;
        if d >> 43 & 3 != 2 || d >> 41 & 1 == 0 || d >> 45 & 3 != cs & 3 || ss & 3 != cs & 3 {
            return Err(protection(ss as u32 & 0xfffc));
        }
    }
    if user {
        // Segments of the kernel are not for programs.
        for n in [0, 3, 4, 5] {
            let sel = c.data[n].selector;
            if sel & !3 != 0 && c.descriptor(s, sel).is_ok_and(|d| d >> 45 & 3 < 3) {
                c.data[n].selector = 0;
            }
        }
    }
    c.end_nmi(s);
    c.cs = Segment { selector: cs as u16, base: 0, long: true, big: false };
    c.data[2].selector = ss as u16;
    c.user = user;
    s.rip = rip;
    s.regs[4] = rsp;
    c.set_rflags(s, flags);
    Ok(())
}

fn two(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<bool> {
    let sub = i.reg & 7;
    let umip = |c: &Cpu| if c.user && c.cr4 & CR4_UMIP != 0 { Err(protection(0)) } else { Ok(()) };
    match i.op {
        0x00 => match sub {
            0 | 1 => {
                umip(c)?;
                let v = if sub == 0 { c.ldt } else { c.task.selector };
                set_operand(c, s, i, if i.is_reg { i.width() } else { 2 }, v as u64)?;
            }
            2 => {
                privileged(c)?;
                let v = get_operand(c, s, i, 2)? as u16;
                if v & !3 != 0 {
                    return Err(protection(v as u32 & !3)); // nobody has one
                }
                c.ldt = v;
            }
            3 => {
                privileged(c)?;
                let v = get_operand(c, s, i, 2)? as u16;
                let low = c.descriptor(s, v)?;
                let high = c.read_u64(s, c.gdt.base.wrapping_add((v & !7) as u64 + 8), false)?;
                if low >> 40 & 0x1f != 9 || low >> 47 & 1 == 0 {
                    return Err(protection(v as u32 & !3));
                }
                let base = low >> 16 & 0xff_ffff | low >> 32 & 0xff00_0000 | high << 32;
                c.task = Segment { selector: v, base, long: false, big: false };
                c.task_limit = (low & 0xffff) as u32;
                let busy = low | 2 << 40;
                c.write(s, c.gdt.base.wrapping_add((v & !7) as u64), &busy.to_le_bytes(), false)?;
            }
            _ => return Err(UNDEFINED),
        },
        0x01 => return system(c, s, i),
        0x05 => {
            if c.efer & 1 == 0 {
                return Err(UNDEFINED);
            }
            s.regs[1] = i.next();
            s.regs[11] = c.rflags(s) & !RF;
            c.traced = false;
            let flags = s.regs[11] & !c.sfmask;
            c.user = false;
            c.cs = Segment { selector: (c.star >> 32) as u16 & !3, base: 0, long: true, big: false };
            c.data[2].selector = (c.star >> 32) as u16 + 8;
            c.set_rflags(s, flags);
            s.rip = c.lstar;
            return Ok(false);
        }
        0x07 => {
            privileged(c)?;
            if !i.w || !canonical(s.regs[1]) {
                return Err(protection(0));
            }
            c.user = true;
            c.cs = Segment { selector: ((c.star >> 48) as u16 + 16) | 3, base: 0, long: true, big: false };
            c.data[2].selector = ((c.star >> 48) as u16 + 8) | 3;
            c.set_rflags(s, s.regs[11] & !RF);
            s.rip = s.regs[1];
            return Ok(false);
        }
        0x06 => {
            privileged(c)?;
            c.cr0 &= !8;
        }
        0x08 | 0x09 => privileged(c)?,
        0x20 | 0x22 => {
            privileged(c)?;
            control(c, s, i)?;
        }
        0x21 => {
            privileged(c)?;
            s.regs[i.rm as usize] = c.debug[i.reg as usize & 7];
        }
        0x23 => {
            privileged(c)?;
            c.debug[i.reg as usize & 7] = s.regs[i.rm as usize];
        }
        0x30 => {
            privileged(c)?;
            write_msr(c, s, s.regs[1] as u32, s.regs[2] << 32 | s.regs[0] & 0xffff_ffff)?;
        }
        0x32 => {
            privileged(c)?;
            let v = read_msr(c, s, s.regs[1] as u32)?;
            (s.regs[0], s.regs[2]) = (v & 0xffff_ffff, v >> 32);
            return Ok(true);
        }
        0xa2 => {
            let r = cpuid(c, s.regs[0] as u32, s.regs[1] as u32);
            for (reg, v) in [0, 3, 1, 2].into_iter().zip(r) {
                s.regs[reg] = v as u64;
            }
            return Ok(true);
        }
        0xae => {
            fxstate(c, s, i)?;
            return Ok(true);
        }
        _ => return unknown(c, s, i, &[0x0f, i.op]),
    }
    s.rip = i.next();
    Ok(false)
}

fn system(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<bool> {
    let sub = i.reg & 7;
    let umip = |c: &Cpu| if c.user && c.cr4 & CR4_UMIP != 0 { Err(protection(0)) } else { Ok(()) };
    if i.is_reg {
        match (sub, i.rm & 7) {
            (1, 2 | 3) => {
                if c.user || c.cr4 & CR4_SMAP == 0 {
                    return Err(UNDEFINED);
                }
                c.set_ac(s, i.rm & 7 == 3);
            }
            (4, _) => {
                umip(c)?;
                set_operand(c, s, i, i.width(), c.cr0)?;
            }
            (7, 0) => return Err(protection(0)), // by a program
            _ => return Err(UNDEFINED),
        }
        s.rip = i.next();
        return Ok(false);
    }
    let a = address(i, s);
    match sub {
        0 | 1 => {
            umip(c)?;
            let t = if sub == 0 { c.gdt } else { c.idt };
            let mut b = [0; 10];
            b[..2].copy_from_slice(&(t.limit as u16).to_le_bytes());
            b[2..].copy_from_slice(&t.base.to_le_bytes());
            c.write(s, a, &b, c.user)?;
        }
        2 | 3 => {
            privileged(c)?;
            let mut b = [0; 10];
            c.read(s, a, &mut b, false)?;
            let t = Table { limit: u16::from_le_bytes([b[0], b[1]]) as u32, base: u64::from_le_bytes(b[2..].try_into().unwrap()) };
            if !canonical(t.base) {
                return Err(protection(0));
            }
            *(if sub == 2 { &mut c.gdt } else { &mut c.idt }) = t;
        }
        4 => {
            umip(c)?;
            set_operand(c, s, i, 2, c.cr0)?;
        }
        7 => {
            privileged(c)?;
            c.flush_page(s, a);
        }
        _ => return Err(UNDEFINED),
    }
    s.rip = i.next();
    Ok(false)
}

fn control(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<()> {
    let (reg, rm) = (i.reg, i.rm as usize);
    if i.op == 0x20 {
        s.regs[rm] = match reg {
            0 => c.cr0,
            2 => c.cr2,
            3 => c.cr3,
            4 => c.cr4,
            8 => (c.apic.read(&c.vm, 0x80) >> 4) as u64,
            _ => return Err(UNDEFINED),
        };
        return Ok(());
    }
    let v = s.regs[rm];
    set_control(c, s, reg, v)
}

pub fn set_control(c: &mut Cpu, s: &mut State, reg: u8, v: u64) -> Res<()> {
    match reg {
        0 => {
            if v >> 32 != 0 || v & CR0_PG != 0 && v & CR0_PE == 0 {
                return Err(protection(0));
            }
            let turned = c.cr0 ^ v;
            c.cr0 = v | 0x10;
            if turned & CR0_PG != 0 {
                let long = v & CR0_PG != 0 && c.efer & 1 << 8 != 0;
                c.efer = c.efer & !EFER_LMA | if long { EFER_LMA } else { 0 };
            }
            if turned & (CR0_PG | CR0_WP | CR0_PE) != 0 {
                c.flush(s, true);
            }
        }
        2 => c.cr2 = v,
        3 => {
            c.cr3 = v;
            c.flush(s, false);
        }
        4 => {
            // PSE, PAE, MCE, PGE, OSFXSR, OSXMMEXCPT, UMIP, SMEP, SMAP, TSD, DE, PCE, PVI, VME
            const KNOWN: u64 = 0x30_0fff;
            if v & !KNOWN != 0 {
                return Err(protection(0));
            }
            if (c.cr4 ^ v) & (CR4_PGE | CR4_SMEP | CR4_SMAP | 0x30) != 0 {
                c.flush(s, true);
            }
            c.cr4 = v;
        }
        8 => {
            let vm = c.vm.clone();
            c.apic.write(&vm, 0x80, (v as u32 & 15) << 4);
        }
        _ => return Err(UNDEFINED),
    }
    Ok(())
}

pub fn read_msr(c: &Cpu, s: &State, n: u32) -> Res<u64> {
    Ok(match n {
        // SAFETY: every x86-64 processor has the instruction, and programs may use it on all systems we run on.
        0x10 => unsafe { core::arch::x86_64::_rdtsc() },
        0x1b => 0xfee0_0800 | if c.id == 0 { 1 << 8 } else { 0 },
        0x277 => 0x0007_0406_0007_0406,
        0xc000_0080 => c.efer,
        0xc000_0081 => c.star,
        0xc000_0082 => c.lstar,
        0xc000_0083 => c.cstar,
        0xc000_0084 => c.sfmask,
        0xc000_0100 => s.fs_base,
        0xc000_0101 => s.gs_base,
        0xc000_0102 => s.other_gs_base,
        0xc000_0103 => s.tsc_aux as u64,
        _ => return Err(protection(0)),
    })
}

pub fn write_msr(c: &mut Cpu, s: &mut State, n: u32, v: u64) -> Res<()> {
    if matches!(n, 0xc000_0082 | 0xc000_0083 | 0xc000_0100..=0xc000_0102) && !canonical(v) {
        return Err(protection(0));
    }
    match n {
        0xc000_0080 => {
            const KNOWN: u64 = 1 | 1 << 8 | EFER_LMA | EFER_NXE;
            if v & !KNOWN != 0 {
                return Err(protection(0));
            }
            if (c.efer ^ v) & EFER_NXE != 0 {
                c.flush(s, true);
            }
            c.efer = v & !EFER_LMA | c.efer & EFER_LMA;
        }
        0xc000_0081 => c.star = v,
        0xc000_0082 => c.lstar = v,
        0xc000_0083 => c.cstar = v,
        0xc000_0084 => c.sfmask = v & 0xffff_ffff,
        0xc000_0100 => s.fs_base = v,
        0xc000_0101 => s.gs_base = v,
        0xc000_0102 => s.other_gs_base = v,
        0xc000_0103 => s.tsc_aux = v as u32,
        0x1b | 0x277 => {}
        _ => return Err(protection(0)),
    }
    Ok(())
}

/// EAX, EBX, ECX, EDX
fn cpuid(c: &Cpu, leaf: u32, sub: u32) -> [u32; 4] {
    let text = |s: &[u8]| -> [u32; 4] {
        core::array::from_fn(|n| u32::from_le_bytes(s[4 * n..4 * n + 4].try_into().unwrap()))
    };
    let cpus = c.vm.cpus.len() as u32;
    match leaf {
        0 => {
            let [b, d, c, _] = text(b"Ondol Engine    ");
            [7, b, c, d]
        }
        1 => {
            // SSE3, PCLMUL, SSSE3, CMPXCHG16B, SSE4.1, SSE4.2, POPCNT, AES, RDRAND: what our own processor has.
            const SAME: u32 = 1 | 1 << 1 | 1 << 9 | 1 << 13 | 1 << 19 | 1 << 20 | 1 << 23 | 1 << 25 | 1 << 30;
            // FPU PSE TSC MSR PAE CX8 APIC PGE CMOV PAT CLFSH MMX FXSR SSE SSE2, HTT if there are several
            const HAS: u32 = 0x0789_a379;
            let several = if cpus > 1 { 1 << 28 } else { 0 };
            [0x0005_0650, (c.id as u32) << 24 | cpus << 16 | 8 << 8, __cpuid(1).ecx & SAME | 1 << 31, HAS | several]
        }
        7 if sub == 0 => {
            let host = if __cpuid(0).eax >= 7 { __cpuid_count(7, 0).ebx } else { 0 };
            // SMEP, SMAP; RDSEED and SHA if our own has them. UMIP.
            [0, 1 << 7 | 1 << 20 | host & (1 << 18 | 1 << 29), 1 << 2, 0]
        }
        0x4000_0000 => {
            let [b, c, d, _] = text(b"OndolEngine\0    ");
            [0x4000_0000, b, c, d]
        }
        0x8000_0000 => [0x8000_0008, 0, 0, 0],
        // LAHF; SYSCALL, NX, RDTSCP, LM
        0x8000_0001 => [0, 0, 1, 1 << 11 | 1 << 20 | 1 << 27 | 1 << 29],
        0x8000_0002..=0x8000_0004 => {
            let name = b"Ondol Engine, a processor in software           ";
            text(&name[(leaf - 0x8000_0002) as usize * 16..])
        }
        0x8000_0007 => [0, 0, 0, 1 << 8],
        0x8000_0008 => [48 << 8 | 40, 0, 0, 0],
        _ => [0; 4],
    }
}

// --- strings ------------------------------------------------------------------------------------

/// False if it has only done a part, because somebody has knocked.
fn string(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<bool> {
    let size = if i.op & 1 == 0 { 1u64 } else { i.width() as u64 };
    if i.short {
        return Err(UNDEFINED);
    }
    let step = if s.direction != 0 { size.wrapping_neg() } else { size };
    let repeats = i.rep != 0;
    let source = segment_base(i, s);
    let user = c.user;
    // At least one turn, whatever happens, or there would be no end to it.
    let first = s.regs[1];
    let (moves, compares) = (matches!(i.op, 0xa4 | 0xa5), matches!(i.op, 0xa6 | 0xa7 | 0xae | 0xaf));
    while !repeats || s.regs[1] != 0 {
        if repeats && s.kick.load(Relaxed) != 0 && s.regs[1] != first {
            return Ok(false);
        }
        // As many as fit before either address reaches the end of its page.
        let (from, to) = (s.regs[6].wrapping_add(source), s.regs[7]);
        let room = |a: u64| (PAGE - a % PAGE) / size;
        let mut n = 1;
        if repeats && !compares && s.direction == 0 {
            n = room(to).min(if moves { room(from) } else { u64::MAX }).min(s.regs[1]);
        }
        if n > 1 && (moves || matches!(i.op, 0xaa | 0xab)) {
            let host_to = c.host(s, to, true, user)?;
            let host_from = if moves { c.host(s, from, false, user)? } else { Ok(core::ptr::null_mut()) };
            // The first lookup may have been for the same place of the table.
            if let (Ok(to), Ok(from)) = (host_to, host_from) {
                // SAFETY: both are inside the guest's memory as far as `n` elements go. If they overlap, the
                // instruction does with it what it would have done for the guest.
                unsafe {
                    match (moves, size) {
                        (true, 1) => asm!("rep movsb", inout("rcx") n => _, inout("rsi") from => _, inout("rdi") to => _, options(nostack, preserves_flags)),
                        (true, 2) => asm!("rep movsw", inout("rcx") n => _, inout("rsi") from => _, inout("rdi") to => _, options(nostack, preserves_flags)),
                        (true, 4) => asm!("rep movsd", inout("rcx") n => _, inout("rsi") from => _, inout("rdi") to => _, options(nostack, preserves_flags)),
                        (true, _) => asm!("rep movsq", inout("rcx") n => _, inout("rsi") from => _, inout("rdi") to => _, options(nostack, preserves_flags)),
                        (false, 1) => asm!("rep stosb", inout("rcx") n => _, in("rax") s.regs[0], inout("rdi") to => _, options(nostack, preserves_flags)),
                        (false, 2) => asm!("rep stosw", inout("rcx") n => _, in("rax") s.regs[0], inout("rdi") to => _, options(nostack, preserves_flags)),
                        (false, 4) => asm!("rep stosd", inout("rcx") n => _, in("rax") s.regs[0], inout("rdi") to => _, options(nostack, preserves_flags)),
                        (false, _) => asm!("rep stosq", inout("rcx") n => _, in("rax") s.regs[0], inout("rdi") to => _, options(nostack, preserves_flags)),
                    }
                }
                s.regs[1] -= n;
                s.regs[7] = s.regs[7].wrapping_add(n * size);
                if moves {
                    s.regs[6] = s.regs[6].wrapping_add(n * size);
                }
                continue;
            }
        }
        let len = size as usize;
        let mut b = [0u8; 8];
        let mut finished = false;
        match i.op {
            0xa4 | 0xa5 => {
                c.read(s, from, &mut b[..len], user)?;
                c.write(s, to, &b[..len], user)?;
            }
            0xaa | 0xab => c.write(s, to, &s.regs[0].to_le_bytes()[..len], user)?,
            0xac | 0xad => {
                c.read(s, from, &mut b[..len], user)?;
                set(s, 0, size as u8, u64::from_le_bytes(b));
            }
            _ => {
                let mut o = [0u8; 8];
                c.read(s, to, &mut o[..len], user)?;
                if i.op < 0xa8 {
                    c.read(s, from, &mut b[..len], user)?;
                } else {
                    b[..len].copy_from_slice(&s.regs[0].to_le_bytes()[..len]);
                }
                let equal = compare(s, u64::from_le_bytes(b), u64::from_le_bytes(o), size as u8);
                finished = equal != (i.rep == 0xf3);
            }
        }
        if matches!(i.op, 0xa4..=0xa7 | 0xac | 0xad) {
            s.regs[6] = s.regs[6].wrapping_add(step);
        }
        if !matches!(i.op, 0xac | 0xad) {
            s.regs[7] = s.regs[7].wrapping_add(step);
        }
        if !repeats {
            break;
        }
        s.regs[1] -= 1;
        if compares && finished {
            break;
        }
    }
    Ok(true)
}

/// Sets the flags like `cmp a, b`. Returns whether they are equal.
fn compare(s: &mut State, a: u64, b: u64, size: u8) -> bool {
    let shift = 64 - 8 * size as u32;
    // The borrow out of bit 3 is lost by the shift, so that one is computed apart.
    let flags: u64;
    // SAFETY: only touches the stack.
    unsafe {
        asm!("cmp {a}, {b}", "pushfq", "pop {f}", a = in(reg) a << shift, b = in(reg) b << shift, f = out(reg) flags);
    }
    let (af, difference) = ((a & 15) < (b & 15), a.wrapping_sub(b) as u8);
    let low = (flags & 0xc1) as u8 | 2 | (af as u8) << 4 | ((difference.count_ones() % 2 == 0) as u8) << 2;
    s.flags = u16::from_le_bytes([(flags >> 11 & 1) as u8, low]);
    flags & 1 << 6 != 0
}

/// Every division that translated code does not dare.
fn divide(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<()> {
    let size = if i.op == 0xf6 { 1 } else { i.width() };
    let by = get_operand(c, s, i, size)?;
    let bits = 8 * size as u32;
    let (low, high) = if size == 1 { (s.regs[0] & 0xff, s.regs[0] >> 8 & 0xff) } else { (s.regs[0] & mask(size), s.regs[2] & mask(size)) };
    let n = (high as u128) << bits | low as u128;
    let (q, r) = if i.reg & 7 == 6 {
        let q = n.checked_div(by as u128).filter(|q| *q <= mask(size) as u128).ok_or(DIVIDE)?;
        (q as u64, (n % by as u128) as u64)
    } else {
        let extend = |v: u128, bits: u32| (v << (128 - bits)) as i128 >> (128 - bits);
        let (n, by) = (extend(n, 2 * bits), extend(by as u128, bits));
        let q = n.checked_div(by).ok_or(DIVIDE)?;
        if extend(q as u128, bits) != q {
            return Err(DIVIDE);
        }
        (q as u64, (n % by) as u64)
    };
    if size == 1 {
        set(s, 0, 2, q & 0xff | (r & 0xff) << 8);
    } else {
        set(s, 0, size, q);
        set(s, 2, size, r);
    }
    Ok(())
}

// --- x87 and SSE as a whole -----------------------------------------------------------------------

#[repr(C, align(16))]
struct Area([u8; 512]);

/// `fxsave`, `fxrstor`. While we are here, x87 is in the processor and SSE in the state.
fn fxstate(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<()> {
    let a = address(i, s);
    if a % 16 != 0 {
        return Err(protection(0));
    }
    let mut m = Area([0; 512]);
    if i.reg & 7 == 0 {
        // SAFETY: the area is large enough and aligned.
        unsafe { asm!("fxsave64 [{}]", in(reg) &raw mut m) };
        // Where the last x87 instruction was is our own affair.
        m.0[6..24].fill(0);
        for (to, x) in m.0[160..416].chunks_exact_mut(16).zip(&s.media) {
            to[..8].copy_from_slice(&x[0].to_le_bytes());
            to[8..].copy_from_slice(&x[1].to_le_bytes());
        }
        return c.write(s, a, &m.0[..416], c.user);
    }
    c.read(s, a, &mut m.0, c.user)?;
    let mxcsr = u32::from_le_bytes(m.0[24..28].try_into().unwrap());
    if mxcsr & !0xffff != 0 {
        return Err(protection(0));
    }
    m.0[24..28].copy_from_slice(&(mxcsr | 0x1f80).to_le_bytes());
    m.0[0] |= 0x3f; // no exception ever reaches us
    m.0[2] &= 0x7f; // nor one that waits
    m.0[6..24].fill(0);
    for (x, from) in s.media.iter_mut().zip(m.0[160..416].chunks_exact(16)) {
        *x = [u64::from_le_bytes(from[..8].try_into().unwrap()), u64::from_le_bytes(from[8..].try_into().unwrap())];
    }
    // SAFETY: nothing in the area makes the instruction fail, or a later one raise an exception.
    unsafe {
        asm!("fxrstor64 [{}]", in(reg) &raw const m,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _)
    };
    Ok(())
}

/// `fnstenv`, `fldenv`, `fnsave`, `frstor`
fn x87_state(c: &mut Cpu, s: &mut State, i: &Inst) -> Res<()> {
    let a = address(i, s);
    let mut m = Area([0; 512]);
    let p = &raw mut m;
    let all = i.op == 0xdd;
    let len = if all { 108 } else { 28 };
    if i.reg & 7 == 6 {
        // It must be possible to write before anything has changed.
        let mut old = [0; 108];
        c.read(s, a, &mut old[..len], c.user)?;
        c.write(s, a, &old[..len], c.user)?;
        // SAFETY: the area is large enough.
        unsafe { if all { asm!("fnsave [{}]", in(reg) p) } else { asm!("fnstenv [{}]", in(reg) p) } };
        m.0[12..28].fill(0);
        return c.write(s, a, &m.0[..len], c.user);
    }
    c.read(s, a, &mut m.0[..len], c.user)?;
    m.0[0] |= 0x3f;
    m.0[4] &= 0x7f;
    m.0[12..28].fill(0);
    // SAFETY: as in `fxstate`.
    unsafe { if all { asm!("frstor [{}]", in(reg) p) } else { asm!("fldenv [{}]", in(reg) p) } };
    Ok(())
}
