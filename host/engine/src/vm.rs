//! What the processors of the guest share: memory, the board, and how they reach each other.

use crate::End;
use crate::cpu::Cpu;
use crate::board::Board;
use crate::os::Pages;
use crate::state::{PAGE, State};
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64};
use std::sync::{Mutex, OnceLock};
use std::thread::Thread;

/// The guest's memory. All of it is shared with the guest, which changes it whenever it likes, so nobody ever
/// gets a reference to it.
pub struct Memory {
    pages: Pages,
    /// Processors that have translated code of a page, as bits.
    code: Vec<AtomicU16>,
    /// Processors that may write to a page without telling us.
    writers: Vec<AtomicU16>,
}

impl Memory {
    pub fn new(len: usize) -> std::io::Result<Memory> {
        let bits = || (0..len / PAGE as usize).map(|_| AtomicU16::new(0)).collect();
        Ok(Memory { pages: Pages::new(len, false)?, code: bits(), writers: bits() })
    }

    pub fn len(&self) -> u64 {
        self.pages.len() as u64
    }

    /// Where `len` bytes are, if they are memory.
    pub fn at(&self, pa: u64, len: usize) -> Option<*mut u8> {
        let end = pa.checked_add(len as u64)?;
        // SAFETY: inside the mapping.
        (end <= self.len()).then(|| unsafe { self.pages.start().add(pa as usize) })
    }

    pub fn has_frame(&self, frame: u64) -> bool {
        frame < self.len() / PAGE
    }

    pub fn read(&self, pa: u64, to: &mut [u8]) -> bool {
        let Some(from) = self.at(pa, to.len()) else { return false };
        // SAFETY: inside the mapping. The guest may write there meanwhile, and then we get some mixture, as
        // a device would.
        unsafe { core::ptr::copy_nonoverlapping(from, to.as_mut_ptr(), to.len()) };
        true
    }

    /// One word at a time that the guest may change meanwhile.
    pub fn word<T: Copy>(&self, pa: u64) -> Option<T> {
        // SAFETY: inside the mapping, and `T` is a number wherever this is used.
        self.at(pa, size_of::<T>()).map(|p| unsafe { p.cast::<T>().read_volatile() })
    }

    pub fn atomic(&self, pa: u64) -> Option<&AtomicU64> {
        // SAFETY: inside the mapping and aligned; a number that both sides only use as a whole.
        self.at(pa, 8).filter(|p| p.addr() % 8 == 0).map(|p| unsafe { AtomicU64::from_ptr(p.cast()) })
    }
}

/// Bits of `State::kick`: there may be an interrupt to take, and there may be more in the `Mailbox`.
pub const LOOK: u32 = 1;
pub const MAIL: u32 = 2;

pub type Request = Box<dyn FnOnce(&mut Cpu, &mut State) + Send>;

/// What the others may do to a processor. Two of them do not share what a cache moves.
#[repr(align(128))]
pub struct Mailbox {
    /// `State::kick`, once the processor runs.
    pub kick: AtomicPtr<AtomicU32>,
    pub thread: OnceLock<Thread>,
    /// Interrupts that wait for it, and which of all came from a line that stays up until it is served.
    pub requested: [AtomicU32; 8],
    pub level: [AtomicU32; 8],
    pub nmi: AtomicBool,
    pub init: AtomicBool,
    /// The page to start at, plus one byte that says that there is one.
    pub start: AtomicU32,
    /// What somebody outside wants it to do.
    pub calls: Mutex<Vec<Request>>,
    /// Pages whose code has changed.
    pub stale: Mutex<Vec<u64>>,
    /// How often others have asked it to forget where it may write, and how often it has done so.
    pub forget: AtomicU64,
    pub forgotten: AtomicU64,
}

impl Mailbox {
    fn new() -> Mailbox {
        Mailbox {
            kick: AtomicPtr::new(core::ptr::null_mut()),
            thread: OnceLock::new(),
            requested: Default::default(),
            level: Default::default(),
            nmi: AtomicBool::new(false),
            init: AtomicBool::new(false),
            start: AtomicU32::new(0),
            calls: Mutex::default(),
            stale: Mutex::new(Vec::new()),
            forget: AtomicU64::new(0),
            forgotten: AtomicU64::new(0),
        }
    }

    /// Makes it look at all this soon.
    pub fn kick(&self) {
        // SAFETY: the state of a processor stays until all threads have ended (`Vm::run`).
        if let Some(k) = unsafe { self.kick.load(Acquire).as_ref() } {
            k.fetch_or(LOOK | MAIL, SeqCst);
        }
        if let Some(t) = self.thread.get() {
            t.unpark();
        }
    }
}

pub struct Vm {
    pub memory: Memory,
    pub cpus: Vec<Mailbox>,
    pub board: Board,
    pub stopping: AtomicBool,
    end: OnceLock<End>,
}

impl Vm {
    pub fn new(memory: Memory, cpus: usize, board: Board) -> Vm {
        Vm {
            memory,
            cpus: (0..cpus).map(|_| Mailbox::new()).collect(),
            board,
            stopping: AtomicBool::new(false),
            end: OnceLock::new(),
        }
    }

    /// The machine ends. The first reason counts.
    pub fn stop(&self, why: End) {
        let _ = self.end.set(why);
        self.stopping.store(true, SeqCst);
        self.cpus.iter().for_each(Mailbox::kick);
        self.board.stop();
    }

    pub fn end(&self) -> End {
        self.end.get().cloned().unwrap_or(End::Failed("the machine stopped without a reason".into()))
    }

    /// Lets processor `to` have interrupt `vector`.
    pub fn interrupt(&self, to: usize, vector: u8, level: bool) {
        let Some(c) = self.cpus.get(to) else { return };
        let (word, bit) = ((vector >> 5) as usize, 1 << (vector & 31));
        if level {
            c.level[word].fetch_or(bit, SeqCst);
        } else {
            c.level[word].fetch_and(!bit, SeqCst);
        }
        c.requested[word].fetch_or(bit, SeqCst);
        c.kick();
    }

    /// Writes what is not the doing of translated code.
    pub fn write(&self, pa: u64, from: &[u8]) -> bool {
        let Some(to) = self.memory.at(pa, from.len()) else { return false };
        // SAFETY: inside the mapping.
        unsafe { core::ptr::copy_nonoverlapping(from.as_ptr(), to, from.len()) };
        self.changed(pa, from.len());
        true
    }

    pub fn write_word<T: Copy>(&self, pa: u64, v: T) -> bool {
        let Some(to) = self.memory.at(pa, size_of::<T>()) else { return false };
        // SAFETY: inside the mapping, and aligned where it matters to the guest.
        unsafe { to.cast::<T>().write_volatile(v) };
        self.changed(pa, size_of::<T>());
        true
    }

    /// To be called after something has been written there.
    pub fn changed(&self, pa: u64, len: usize) {
        if len == 0 {
            return;
        }
        for frame in pa / PAGE..=(pa + len as u64 - 1) / PAGE {
            self.spoil(frame);
        }
    }

    /// Translations of code on this page are not valid any more. Returns who had some.
    pub fn spoil(&self, frame: u64) -> u16 {
        let code = &self.memory.code[frame as usize];
        if code.load(SeqCst) == 0 {
            return 0;
        }
        let who = code.swap(0, SeqCst);
        for (_, c) in self.cpus.iter().enumerate().filter(|(i, _)| who & 1 << i != 0) {
            c.stale.lock().unwrap().push(frame);
            c.kick();
        }
        who
    }

    /// Processor `me` is going to translate code of this page, so nobody may write there unnoticed. Returns who
    /// still may.
    pub fn mark_code(&self, frame: u64, me: usize) -> u16 {
        self.memory.code[frame as usize].fetch_or(1 << me, SeqCst);
        // Whoever becomes one after this sees the mark.
        self.memory.writers[frame as usize].swap(0, SeqCst)
    }

    /// Processor `me` would like to write there without telling us. False if there is code.
    pub fn mark_writer(&self, frame: u64, me: usize) -> bool {
        let w = &self.memory.writers[frame as usize];
        if w.load(Relaxed) & 1 << me == 0 {
            w.fetch_or(1 << me, SeqCst);
        }
        self.memory.code[frame as usize].load(SeqCst) == 0
    }

    /// Asks processor `who` to forget where it may write. The answer is to be compared with `forgotten`.
    pub fn ask_to_forget(&self, who: usize) -> u64 {
        let n = self.cpus[who].forget.fetch_add(1, SeqCst) + 1;
        self.cpus[who].kick();
        n
    }

    pub fn has_forgotten(&self, who: usize, n: u64) -> bool {
        self.cpus[who].forgotten.load(Acquire) >= n
    }

    pub fn answer_forget(&self, me: usize, n: u64) {
        self.cpus[me].forgotten.store(n, Release);
    }
}
