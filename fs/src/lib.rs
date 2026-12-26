//! The Ondol disk filesystem.
//!
//! Everything that changes, file data included, is written to a redo log first and only
//! later copied to its home block. After a power cut the mounted state is therefore exactly
//! the state after some prefix of the operations, and never earlier than the last
//! synchronising call that returned. `docs/FS.md` is the specification.
//!
//! The crate knows neither the kernel nor the hardware. It needs a [`Page`] type for memory
//! and a [`Disk`] for storage, so the same code runs in the kernel, in `mkimage` and in the
//! host tests that cut the power at every point.
#![no_std]
#![warn(missing_docs)]

extern crate alloc;

mod cache;
mod crc;
mod dir;
mod file;
mod fs;
mod hints;
mod layout;
mod log;
mod space;
mod types;

pub use fs::{Format, Fs, Recovery, format};
pub use types::*;
