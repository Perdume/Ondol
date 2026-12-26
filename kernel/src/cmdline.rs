//! What the host asks for on the kernel's command line (docs/BOOT.md, section 9). It exists
//! only when the host starts the kernel directly; from the boot sector everything is left as it was.
//!
//! Keys that this kernel does not know are ignored. A key that it knows, with a value that it does
//! not understand, ends the start: the host asked for something, maybe for caution, and going on
//! without it would be a guess. The host then goes back to the system that worked.

use crate::arch::pvh;
use crate::sync::Once;

/// Longest command line in bytes. A longer one is refused, not cut.
pub const MAX: usize = 2048;
const MAX_INIT: usize = 255;

#[derive(Clone, Copy, Debug, Default)]
pub struct Cmdline {
    /// What to run as PID 1.
    pub init: Option<&'static str>,
    /// Where the file system of `/` lies. It is mounted for reading only.
    pub root: Option<Root>,
    /// Somebody listens to `launcher::say`.
    pub launcher: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Root {
    /// The low part of the partition's device number.
    pub minor: u32,
    /// Only so many blocks of it, from one on: a slot has a kernel in front of its system.
    pub part: Option<(u64, u64)>,
}

impl Root {
    /// `vdXN` or `vdXN@OFFSET+LENGTH`, in bytes.
    fn parse(text: &str) -> Option<Root> {
        let (name, place) = text.split_once('@').map_or((text, None), |(name, place)| (name, Some(place)));
        let &[disk @ b'a'..=b'p', part @ b'1'..=b'4'] = name.strip_prefix("vd")?.as_bytes() else { return None };
        let blocks_in = |n: &str| n.parse::<u64>().ok().filter(|n| n % 4096 == 0).map(|n| n / 4096);
        let minor = u32::from(disk - b'a') * 16 + u32::from(part - b'0');
        let part = |place: &str| {
            let (first, blocks) = place.split_once('+')?;
            Some((blocks_in(first)?, blocks_in(blocks).filter(|n| *n > 0)?))
        };
        Some(Root { minor, part: place.map(|p| part(p).ok_or(())).transpose().ok()? })
    }
}

static CMDLINE: Once<Cmdline> = Once::new();

/// The whole line, for `/proc/cmdline`.
pub fn text() -> &'static [u8] {
    pvh::direct().map_or(&[], |d| d.command_line())
}

/// All defaults if there was no command line.
pub fn get() -> &'static Cmdline {
    &CMDLINE
}

/// Has the line been read? Until then `get` has nothing to give.
pub fn is_known() -> bool {
    CMDLINE.get().is_some()
}

pub fn init() {
    let mut c = Cmdline::default();
    if pvh::direct().is_some() {
        for word in text().split(u8::is_ascii_whitespace).filter(|w| !w.is_empty()) {
            let (key, value) = match word.iter().position(|&b| b == b'=') {
                Some(at) => (&word[..at], &word[at + 1..]),
                None => (word, &[][..]),
            };
            if c.take(key, value).is_none() {
                let key = core::str::from_utf8(key).unwrap_or("?");
                panic!("the command line has a bad value for {key}");
            }
        }
        kprintln!("boot: started directly, {c:?}");
    }
    CMDLINE.set(c);
}

impl Cmdline {
    /// None if the value is not one of this key's. If a key comes twice, the last one counts.
    fn take(&mut self, key: &[u8], value: &'static [u8]) -> Option<()> {
        let text = core::str::from_utf8(value).ok();
        match key {
            b"ondol.root" => self.root = Some(Root::parse(text?)?),
            b"ondol.launcher" => self.launcher = true,
            b"init" => self.init = Some(text.filter(|p| p.starts_with('/') && p.len() <= MAX_INIT)?),
            _ => {}
        }
        Some(())
    }
}
