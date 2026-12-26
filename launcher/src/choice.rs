//! Which slot starts next, and with which data.

use crate::event::{Event, tell};
use crate::nbd::Nbd;
use ondol_ab::package::hash;
use ondol_ab::{Bytes, Disk, Meta, Package, Refusal, Region, bad};
use std::fs::{File, OpenOptions};

/// More than any kernel needs. It has to be in memory as a whole.
const LARGEST_KERNEL: u64 = 256 << 20;

/// What the machine begins with.
pub struct Start {
    pub slot: u8,
    pub epoch: u64,
    /// It is on trial, and its data begin as a copy of these.
    pub from: Option<u64>,
    /// As it is on the disk now.
    pub meta: Meta,
    pub kernel: Vec<u8>,
    /// Where the file system is, within the slot.
    pub system: Region,
}

pub enum Choice {
    Start(Start),
    /// Everybody has been told why.
    Nothing,
}

/// What comes after this in the name of a disk is where its server listens.
const NBD: &str = "nbd+unix:///?socket=";

fn open(disk: &str) -> std::io::Result<Box<dyn Bytes>> {
    Ok(match disk.strip_prefix(NBD) {
        Some(socket) => Box::new(Nbd::connect(socket)?),
        None => Box::new(OpenOptions::new().read(true).write(true).open(disk)?),
    })
}

/// Nobody else starts from this file while the result is there. A server has to see to that by itself.
pub fn reserve(disk: &str) -> Result<Option<File>, String> {
    if disk.starts_with(NBD) {
        return Ok(None);
    }
    let f = File::open(disk).map_err(|e| format!("{disk}: {e}"))?;
    f.try_lock().map_err(|_| format!("{disk} is in use by another ondol-boot"))?;
    Ok(Some(f))
}

/// Reads the disk, writes down what is about to be tried, and lets go of the disk again. An error is one of this
/// machine; whatever is wrong with what is on the disk gets its event here.
pub fn choose(disk: &str) -> Result<Choice, String> {
    let nothing = |slot, why: &Refusal| {
        tell(&Event::Refused { slot, why: &why.to_string() });
        Ok(Choice::Nothing)
    };
    let b = open(disk).map_err(|e| format!("{disk}: {e}"))?;
    let mut d = match Disk::open(b) {
        Ok(d) => d,
        Err(e) => return nothing(None, &e),
    };
    let io = |e: std::io::Error| format!("{disk}: {e}");
    let m = d.records.meta;
    if let Some(slot) = m.pending {
        // The try counts before it begins. Whatever happens to the machine or to this program, there is no fourth.
        if let Some(next) = m.tried() {
            match load(&mut d, slot) {
                Ok((kernel, system)) => {
                    d.commit(next).map_err(io)?;
                    return Ok(Choice::Start(Start { slot, epoch: m.pending_epoch, from: Some(m.epoch), meta: next, kernel, system }));
                }
                Err(why) => tell(&Event::Refused { slot: Some(slot), why: &why.to_string() }),
            }
        }
        d.commit(m.given_up()).map_err(io)?;
        tell(&Event::Rollback { slot: m.active, data_epoch: m.epoch });
    }
    match load(&mut d, m.active) {
        Ok((kernel, system)) => {
            Ok(Choice::Start(Start { slot: m.active, epoch: m.epoch, from: None, meta: d.records.meta, kernel, system }))
        }
        Err(why) => nothing(Some(m.active), &why),
    }
}

/// The kernel in a slot and the place of the system, if everything there is what was signed. The disk may have
/// been in other hands since the system was installed.
fn load(d: &mut Disk<Box<dyn Bytes>>, slot: u8) -> Result<(Vec<u8>, Region), Refusal> {
    let place = d.slot(slot);
    let p = Package::open(&mut d.bytes, place, &d.trust)?;
    let min = d.records.meta.min_security;
    if p.header.security < min {
        return bad(format!("its security epoch is {}, and nothing below {min} may start", p.header.security));
    }
    if p.header.kernel.len > LARGEST_KERNEL {
        return bad("its kernel is too large");
    }
    p.check(&mut d.bytes)?;
    let mut kernel = vec![0; p.header.kernel.len as usize];
    d.bytes.read_at(p.kernel().at, &mut kernel)?;
    // These very bytes are what starts.
    if hash(&mut Memory(&kernel), Region { at: 0, len: kernel.len() as u64 })? != p.header.kernel.sha256 {
        return bad("its kernel is changing");
    }
    let system = Region { at: p.header.system_at(), len: p.header.len() - p.header.system_at() };
    Ok((kernel, system))
}

struct Memory<'a>(&'a [u8]);

impl Bytes for Memory<'_> {
    fn len(&mut self) -> std::io::Result<u64> {
        Ok(self.0.len() as u64)
    }
    fn read_at(&mut self, at: u64, to: &mut [u8]) -> std::io::Result<()> {
        to.copy_from_slice(&self.0[at as usize..][..to.len()]);
        Ok(())
    }
    fn write_at(&mut self, _: u64, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
