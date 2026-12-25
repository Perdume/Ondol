//! What the launcher has said about this start, on the command line of the kernel.

use std::fs;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Boot {
    /// The disk with the two slots, such as /dev/vda.
    pub disk: String,
    /// The slot that this system comes from.
    pub slot: u8,
    /// The data that it works with.
    pub epoch: u64,
    /// This system is on trial, and its data begin as a copy of this epoch.
    pub from: Option<u64>,
}

impl Boot {
    pub fn now() -> Result<Boot, String> {
        let line = fs::read_to_string("/proc/cmdline").map_err(|e| format!("/proc/cmdline: {e}"))?;
        Boot::parse(&line).ok_or("this system does not come from a slot".into())
    }

    /// `ondol.root` is for the kernel as well: the partition, and where in it the file system is.
    fn parse(line: &str) -> Option<Boot> {
        let word = |key: &str| line.split_ascii_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('='));
        let (part, _) = word("ondol.root")?.split_once('@')?;
        let (disk, slot) = match part.split_at_checked(part.len().checked_sub(1)?)? {
            (disk, "2") => (disk, 0),
            (disk, "3") => (disk, 1),
            _ => return None,
        };
        let number = |s: &str| s.parse::<u64>().ok().filter(|n| *n > 0);
        let from = match word("ondol.from") {
            Some(n) => Some(number(n)?),
            None => None,
        };
        Some(Boot { disk: format!("/dev/{disk}"), slot, epoch: number(word("ondol.epoch")?)?, from })
    }

    /// The device of a partition: 1 is `BOOT_META`, 2 and 3 are the slots, 4 is `DATA`.
    pub fn part(&self, n: u8) -> String {
        format!("{}{n}", self.disk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        let b = Boot::parse("init=/sbin/ondol-init ondol.root=vda3@4096+16777216 ondol.epoch=4 ondol.from=3 ondol.launcher\n").unwrap();
        assert_eq!(b, Boot { disk: "/dev/vda".into(), slot: 1, epoch: 4, from: Some(3) });
        assert_eq!(b.part(4), "/dev/vda4");
        assert_eq!(Boot::parse("ondol.root=vda2@0+4096 ondol.epoch=1").unwrap().from, None);
        for bad in ["", "ondol.root=vda2@0+1", "ondol.root=vda1@0+1 ondol.epoch=1", "ondol.root=@ ondol.epoch=1", "ondol.root=vda2@0+1 ondol.epoch=0",
            "ondol.root=vda2@0+1 ondol.epoch=2 ondol.from=x"]
        {
            assert_eq!(Boot::parse(bad), None, "{bad}");
        }
    }
}
