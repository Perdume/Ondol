//! What host and guest say to each other (docs/CHANNELS.md). Neither trusts the other: every length is checked
//! before memory is taken for it, and what is not known is an error.
//!
//! All numbers are little endian.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod commands;
pub mod files;
pub mod quarantine;
pub mod wire;

pub use wire::{Bad, Dec, Enc, Header, Inbox};

/// The names of the ports. One that is not there means that the machine does not have what it is for.
pub const COMMANDS: &str = "ondol.ch0";
pub const FILES: &str = "ondol.ch1";
pub const QUARANTINE: &str = "ondol.ch2";
