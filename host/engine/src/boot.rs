//! Puts the kernel in memory and tells it what machine this is, as docs/BOOT.md, section 9 wants it: an ELF file
//! with a PVH entry, an `hvm_start_info`, and two ACPI tables.

use crate::board::PCI_LINES;
use crate::cpu::{Cpu, Segment};
use crate::state::State;
use crate::vm::Memory;

const INFO: u64 = 0x1000;
const MAP: u64 = 0x1100;
const LINE: u64 = 0x2000;
const LONGEST_LINE: usize = 0x4000;
const TABLES: u64 = 0xf_0000;
const LOW_END: u64 = 0x9_f000;
const HIGH: u64 = 0x10_0000;

pub struct Boot {
    entry: u64,
    #[cfg(test)]
    instead: Option<fn(&mut Cpu, &mut State)>,
}

fn part<const N: usize>(b: &[u8], at: u64) -> Result<[u8; N], String> {
    let at = usize::try_from(at).ok();
    let part = at.and_then(|at| b.get(at..)).and_then(|b| b.first_chunk::<N>());
    part.copied().ok_or_else(|| "the kernel is cut off".into())
}

fn sum(b: &[u8]) -> u8 {
    b.iter().fold(0u8, |s, b| s.wrapping_add(*b)).wrapping_neg()
}

/// A table with the usual head.
fn table(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut t = name.to_vec();
    t.extend((36 + body.len() as u32).to_le_bytes());
    t.extend([1, 0]);
    t.extend(b"ONDOL ENGINE  ");
    t.extend(1u32.to_le_bytes());
    t.extend(b"ONDL");
    t.extend(1u32.to_le_bytes());
    t.extend(body);
    t[9] = sum(&t);
    t
}

fn processors(cpus: usize) -> Vec<u8> {
    let mut b = 0xfee0_0000u32.to_le_bytes().to_vec();
    b.extend(1u32.to_le_bytes()); // there are old interrupt controllers, too
    for i in 0..cpus as u8 {
        b.extend([0, 8, i, i, 1, 0, 0, 0]);
    }
    b.extend([1, 12, 0, 0]);
    b.extend((crate::apic::IO as u32).to_le_bytes());
    b.extend(0u32.to_le_bytes());
    for line in PCI_LINES {
        b.extend([2, 10, 0, line, line, 0, 0, 0, 0xd, 0]); // held high until served
    }
    b
}

impl Boot {
    pub fn load(m: &Memory, elf: &[u8], line: &str, cpus: usize) -> Result<Boot, String> {
        let put = |pa: u64, b: &[u8]| {
            let to = m.at(pa, b.len()).ok_or("the kernel does not fit in memory")?;
            // SAFETY: inside the memory of the guest, which does not run yet.
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), to, b.len()) };
            Ok::<(), String>(())
        };
        if part::<6>(elf, 0)? != *b"\x7fELF\x02\x01" {
            return Err("the kernel is not an ELF file".into());
        }
        let long = |at| part(elf, at).map(u64::from_le_bytes);
        let word = |at| part(elf, at).map(u32::from_le_bytes);
        let headers = long(32)?;
        let count = u16::from_le_bytes(part(elf, 56)?) as u64;
        let mut entry = None;
        for i in 0..count {
            let h = headers + 56 * i;
            let (kind, from, pa, in_file, in_memory) = (word(h)?, long(h + 8)?, long(h + 24)?, long(h + 32)?, long(h + 40)?);
            let end = from.checked_add(in_file).filter(|e| *e <= elf.len() as u64).ok_or("the kernel is cut off")?;
            let bytes = &elf[from as usize..end as usize];
            match kind {
                1 if in_memory > 0 => {
                    // The rest is zero already.
                    if pa < HIGH || in_memory < in_file || m.at(pa, in_memory as usize).is_none() {
                        return Err("the kernel does not fit in memory".into());
                    }
                    put(pa, bytes)?;
                }
                4 => entry = entry.or(find_entry(bytes)),
                _ => {}
            }
        }
        let entry = entry.ok_or("the kernel has no PVH entry")?;

        if line.len() >= LONGEST_LINE || line.contains('\0') {
            return Err("the command line is too long".into());
        }
        put(LINE, line.as_bytes())?;
        let madt = table(b"APIC", &processors(cpus));
        let rsdt = table(b"RSDT", &(TABLES as u32 + 0x100).to_le_bytes());
        let mut rsdp = b"RSD PTR \0ONDOL \0".to_vec();
        rsdp.extend((TABLES as u32 + 0x40).to_le_bytes());
        rsdp[8] = sum(&rsdp);
        put(TABLES, &rsdp)?;
        put(TABLES + 0x40, &rsdt)?;
        put(TABLES + 0x100, &madt)?;
        put(0x40e, &((LOW_END >> 4) as u16).to_le_bytes())?;

        let mut map = Vec::new();
        for (from, to, kind) in [(0, LOW_END, 1u32), (LOW_END, HIGH, 2), (HIGH, m.len(), 1)] {
            map.extend([from, to - from].iter().flat_map(|v| v.to_le_bytes()));
            map.extend([kind, 0].iter().flat_map(|v| v.to_le_bytes()));
        }
        put(MAP, &map)?;
        let mut info = Vec::new();
        info.extend([0x336e_c578u32, 1, 0, 0].iter().flat_map(|v| v.to_le_bytes()));
        info.extend([0, LINE, TABLES, MAP].iter().flat_map(|v| v.to_le_bytes()));
        info.extend([3u32, 0].iter().flat_map(|v| v.to_le_bytes()));
        put(INFO, &info)?;
        Ok(Boot {
            entry,
            #[cfg(test)]
            instead: None,
        })
    }

    /// Lets a test say how the first processor begins.
    #[cfg(test)]
    pub fn for_test(instead: fn(&mut Cpu, &mut State)) -> Boot {
        Boot { entry: 0, instead: Some(instead) }
    }

    /// The first processor begins in 32 bits, without paging.
    pub fn start(&self, c: &mut Cpu, s: &mut State) {
        #[cfg(test)]
        if let Some(f) = self.instead {
            return f(c, s);
        }
        c.cr0 = 0x11;
        c.cs = Segment { selector: 8, base: 0, long: false, big: true };
        c.data = [Segment { selector: 16, base: 0, long: false, big: true }; 6];
        s.rip = self.entry;
        s.regs[3] = INFO;
    }
}

/// XEN_ELFNOTE_PHYS32_ENTRY
fn find_entry(mut notes: &[u8]) -> Option<u64> {
    loop {
        let (head, rest) = notes.split_first_chunk::<12>()?;
        let [name, len, kind] = [0, 4, 8].map(|i| u32::from_le_bytes(head[i..i + 4].try_into().unwrap()) as usize);
        let value = rest.get(name.next_multiple_of(4)..)?;
        if kind == 18 && rest.starts_with(b"Xen\0") {
            let mut v = [0; 8];
            v.iter_mut().zip(value.get(..len)?).for_each(|(v, b)| *v = *b);
            return Some(u64::from_le_bytes(v));
        }
        notes = value.get(len.next_multiple_of(4)..)?;
    }
}
