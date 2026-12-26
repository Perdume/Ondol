//! The two programs that change `BOOT_META` from within.

use crate::boot::Boot;
use ondol_ab::disk::{Records, trusted};
use ondol_ab::meta::slot_name;
use ondol_ab::{Bytes, Package, Refusal, Region, bad};
use ondol_calls as calls;
use std::fs::{File, OpenOptions};

/// Only one at a time, for as long as the file is open.
fn alone() -> Result<File, String> {
    let lock = File::create("/run/ondol-update.lock").and_then(|f| calls::lock(&f).map(|()| f));
    lock.map_err(|e| format!("/run/ondol-update.lock: {e}"))
}

fn open(path: &str) -> Result<File, Refusal> {
    OpenOptions::new().read(true).write(true).open(path).map_err(|e| Refusal::Bad(format!("{path}: {e}")))
}

fn whole(f: &mut File) -> Result<Region, Refusal> {
    Ok(Region { at: 0, len: f.len()? })
}

/// Puts the package into the slot that is not in use, to be tried at the next start. Says what it has done.
/// Unless everything about the package is right, the disk stays as it is.
pub fn install(path: &str) -> Result<String, String> {
    let refused = |e: Refusal| format!("refused: {e}");
    let boot = Boot::now().map_err(|e| format!("refused: {e}"))?;
    let _lock = alone().map_err(|e| format!("refused: {e}"))?;
    let ready = Ready::check(&boot, path).map_err(refused)?;
    ready.install().map_err(|e| format!("ondol-update: {e}. The next start is with the system that runs now"))
}

/// A package that may be installed.
struct Ready {
    meta: File,
    records: Records,
    package: Package,
    from: File,
    slot: u8,
    to: File,
}

impl Ready {
    fn check(boot: &Boot, path: &str) -> Result<Ready, Refusal> {
        let mut meta = open(&boot.part(1))?;
        let records = Records::read(&mut meta, 0)?;
        let trust = trusted(&mut meta, 0)?;
        if records.meta.active != boot.slot {
            return bad("this system is on trial itself");
        }
        let mut from = File::open(path).map_err(|e| Refusal::Bad(format!("{path}: {e}")))?;
        let place = whole(&mut from)?;
        let package = Package::open(&mut from, place, &trust)?;
        if package.header.security < records.meta.min_security {
            return bad(format!("its security epoch is {}, and nothing below {} may come back", package.header.security, records.meta.min_security));
        }
        if package.header.len() != place.len {
            return bad("there is something behind its end");
        }
        package.check(&mut from)?;
        let slot = records.meta.other();
        let mut to = open(&boot.part(2 + slot))?;
        if whole(&mut to)?.len < place.len {
            return bad("it does not fit in a slot");
        }
        Ok(Ready { meta, records, package, from, slot, to })
    }

    fn install(mut self) -> Result<String, Refusal> {
        if self.records.meta.pending.is_some() {
            // Nobody may start what was there before while it is being replaced.
            let next = self.records.meta.given_up();
            self.records.commit(&mut self.meta, next)?;
        }
        let place = whole(&mut self.to)?;
        self.package.copy(&mut self.from, &mut self.to, place)?;
        // What counts is what lies there now.
        let trust = trusted(&mut self.meta, 0)?;
        let there = Package::open(&mut self.to, place, &trust)?;
        there.check(&mut self.to)?;
        if there.header != self.package.header {
            return bad("the package has changed in the meantime");
        }
        let next = self.records.meta.installed();
        self.records.commit(&mut self.meta, next)?;
        Ok(format!("installed {} slot {}", there.header.version, slot_name(self.slot)))
    }
}

/// If this system is on trial, it has passed: the slot, the data and the lowest security epoch change with one
/// record.
pub fn confirm() -> Result<(), String> {
    let boot = Boot::now()?;
    if boot.from.is_none() {
        return Ok(());
    }
    let _lock = alone()?;
    confirm_now(&boot).map_err(|e| e.to_string())
}

fn confirm_now(boot: &Boot) -> Result<(), Refusal> {
    let mut meta = open(&boot.part(1))?;
    let mut records = Records::read(&mut meta, 0)?;
    let m = records.meta;
    if (m.active, m.epoch) == (boot.slot, boot.epoch) {
        return Ok(());
    }
    if (m.pending, m.pending_epoch) != (Some(boot.slot), boot.epoch) {
        return bad("BOOT_META does not know of this trial");
    }
    let trust = trusted(&mut meta, 0)?;
    let mut slot = File::open(boot.part(2 + boot.slot))?;
    let place = whole(&mut slot)?;
    let security = Package::open(&mut slot, place, &trust)?.header.security;
    // Its data have to be there for good before anything refers to them.
    calls::sync();
    match m.confirmed(security) {
        Some(next) => Ok(records.commit(&mut meta, next)?),
        None => bad("there is no new system"),
    }
}
