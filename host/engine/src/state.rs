//! What translated code finds at its stack pointer: the guest's registers, its cached translations, and
//! where to call us. One for each processor of the guest, on the stack of the thread that runs it.

use core::sync::atomic::AtomicU32;

pub const TLB_BITS: u32 = 11;
pub const TLB: usize = 1 << TLB_BITS;
pub const CODE_BITS: u32 = 12;
pub const CODES: usize = 1 << CODE_BITS;
pub const PAGE: u64 = 4096;

/// Where a page of the guest is in our memory. An access is allowed if its address is on the page that the
/// tag for reading or writing names. A tag that does not belong to its place in the table never fits.
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub struct Entry {
    pub read: u64,
    pub write: u64,
    pub host: u64,
    /// The number of the guest's physical page.
    pub frame: u64,
}

/// Where the translated code for an address is.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Code {
    pub pc: u64,
    pub at: u64,
}

/// In the kernel and in programs, as an index.
pub const KERNEL: usize = 0;
pub const USER: usize = 1;

/// Why the translated code has come back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Why {
    /// To go on at `rip`.
    Go = 0,
    /// The same, and the jump at `hole` may lead there directly from now on.
    Link = 1,
    /// The instruction at `rip` writes where it needs help with every access.
    Careful = 2,
    /// An exception has been raised. `rip` is where it is handled.
    Raised = 3,
}

#[repr(C, align(64))]
pub struct State {
    /// The guest's general registers. While translated code runs, most of them are in registers of the
    /// processor instead (`translate::HOME`).
    pub regs: [u64; 16],
    /// Set by others when there is something to look at before going on.
    pub kick: AtomicU32,
    pub why: u32,
    pub rip: u64,
    /// The arithmetic flags as `lahf` and `seto` leave them in AX.
    pub flags: u16,
    pub direction: u8,
    pub ac: u8,
    pub control: u16,
    pub mxcsr: u32,
    pub tsc_aux: u32,
    pub fs_base: u64,
    pub gs_base: u64,
    pub other_gs_base: u64,
    pub scratch: [u64; 2],
    /// An address from RBP, on the way to `slow` and back.
    pub address: u64,
    /// Where to go on after a call to us.
    pub back: u64,
    pub host_flags: u64,
    pub hole: u64,
    pub host_stack: u64,
    /// Code: saves all registers, calls the function of the same name, loads them again.
    pub to_slow: u64,
    pub to_step: u64,
    pub to_commit: u64,
    pub to_exit: u64,
    /// Functions: extern "sysv64" fn(&mut State) -> u64
    pub dispatch: u64,
    pub slow: u64,
    pub step: u64,
    pub commit: u64,
    pub cpu: u64,
    /// Keeps what follows at a multiple of 16.
    pub _pad: u64,
    pub media: [[u64; 2]; 16],
    /// An operand that is not in one piece anywhere.
    pub bounce: [u64; 4],
    pub tlb: [[Entry; TLB]; 2],
    pub codes: [[Code; CODES]; 2],
}

/// Its place in the table, for both kinds.
pub fn tlb_index(va: u64) -> usize {
    (va >> 12) as usize & (TLB - 1)
}

pub fn code_index(pc: u64) -> usize {
    (pc ^ pc >> 12) as usize & (CODES - 1)
}

/// Where the code goes that has been at this place, when other code comes there.
pub const fn other_code(i: usize) -> usize {
    i ^ 1 << (CODE_BITS - 1)
}

/// A tag for place `i` that no address of this place is near.
pub fn no_tag(i: usize) -> u64 {
    ((i ^ 1) as u64) << 12
}

pub fn no_entry(i: usize) -> Entry {
    Entry { read: no_tag(i), write: no_tag(i), host: 0, frame: u64::MAX }
}

/// Says that there is none. A program may jump to any address at all, even one that is not canonical, so this one must
/// be an address that nobody looks for at place `i`.
pub fn no_code(i: usize) -> Code {
    Code { pc: (i ^ 1) as u64, at: 0 }
}

const _: () = assert!(core::mem::offset_of!(State, media) % 16 == 0 && core::mem::offset_of!(State, tlb) % 32 == 0);
