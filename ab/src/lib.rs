//! Signed packages, and the disk that they are installed on (docs/UPDATE.md). The numbers are those of
//! docs/CONTRACT_V4.md, sections 4.1 and 4.2.

pub mod crc32c;
pub mod disk;
pub mod key;
pub mod meta;
pub mod package;
pub mod sha256;

pub use disk::{Bytes, Disk, Region};
pub use key::{PublicKey, SecretKey};
pub use meta::Meta;
pub use package::{Header, Package};

/// Why something is not used or not installed.
#[derive(Debug)]
pub enum Refusal {
    /// It is not what it should be.
    Bad(String),
    /// Nobody can tell, because it could not be read or written.
    Io(std::io::Error),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Refusal::Bad(why) => f.write_str(why),
            Refusal::Io(e) => write!(f, "{e}"),
        }
    }
}

impl From<std::io::Error> for Refusal {
    fn from(e: std::io::Error) -> Refusal {
        Refusal::Io(e)
    }
}

pub fn bad<T>(why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Bad(why.into()))
}

/// The size of a block, on which everything begins.
pub const BLOCK: u64 = 4096;

fn field<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    b[at..at + N].try_into().unwrap()
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(field(b, at))
}
