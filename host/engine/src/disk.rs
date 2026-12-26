//! A disk: a file of the host, or whatever else keeps bytes.
//!
//! One thread reads and writes, so that the processor that asks can do something else. Another one flushes, because
//! that waits for the hardware.

use crate::os::{read_all_at, write_all_at};
use crate::virtio::{Backend, Bell, Chain, Device, lock};
use crate::vm::Vm;
use std::fs::File;
use std::io;
use std::sync::{Arc, Mutex};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;

const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;

const OK: u8 = 0;
const FAILED: u8 = 1;
const UNKNOWN: u8 = 2;

const SEGMENTS: u64 = 1 << 2;
const READ_ONLY: u64 = 1 << 5;
const BLOCK_SIZE: u64 = 1 << 6;
const HAS_FLUSH: u64 = 1 << 9;

const SECTOR: u64 = 512;
const PIECE: usize = 128 << 10;
/// As many as fit into a queue. A driver that asks for more at once has not waited for the answers.
const MOST_FLUSHES: usize = 256;

/// Bytes that stay. What has been written may be lost with the host's power until `flush` returns.
pub trait Store: Send + Sync {
    /// How many bytes there are, now and later.
    fn size(&self) -> io::Result<u64>;
    fn read_at(&self, to: &mut [u8], at: u64) -> io::Result<()>;
    fn write_at(&self, from: &[u8], at: u64) -> io::Result<()>;
    fn flush(&self) -> io::Result<()>;
}

impl Store for File {
    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn read_at(&self, to: &mut [u8], at: u64) -> io::Result<()> {
        read_all_at(self, to, at)
    }

    fn write_at(&self, from: &[u8], at: u64) -> io::Result<()> {
        write_all_at(self, from, at)
    }

    fn flush(&self) -> io::Result<()> {
        self.sync_data()
    }
}

pub struct Disk {
    store: Arc<dyn Store>,
    read_only: bool,
    sectors: u64,
    config: [u8; 24],
    buffer: Mutex<Vec<u8>>,
    /// Requests to flush: in which life of the device, the first descriptor, and where the answer goes.
    flushes: Mutex<Vec<(u16, u16, u64)>>,
    bell: Bell,
    requests: Bell,
    pub flushes_done: AtomicU64,
}

impl Disk {
    pub fn new(store: Arc<dyn Store>, read_only: bool) -> io::Result<Disk> {
        let sectors = store.size()? / SECTOR;
        let mut config = [0; 24];
        config[..8].copy_from_slice(&sectors.to_le_bytes());
        config[12..16].copy_from_slice(&126u32.to_le_bytes());
        config[20..].copy_from_slice(&(SECTOR as u32).to_le_bytes());
        let (buffer, flushes) = (Mutex::new(vec![0; PIECE]), Mutex::default());
        Ok(Disk { store, read_only, sectors, config, buffer, flushes, bell: Bell::default(), requests: Bell::default(), flushes_done: AtomicU64::new(0) })
    }

    /// Moves the data of a request. Returns how much has been written to memory.
    fn transfer(&self, vm: &Vm, write: bool, sector: u64, parts: &[(u64, u32)]) -> Result<u32, u8> {
        let len: u64 = parts.iter().map(|p| p.1 as u64).sum();
        let end = sector.checked_mul(SECTOR).and_then(|at| at.checked_add(len));
        if end.is_none_or(|end| end > self.sectors * SECTOR) || len % SECTOR != 0 || write && self.read_only {
            return Err(FAILED);
        }
        let mut at = sector * SECTOR;
        let mut b = lock(&self.buffer);
        for &(pa, len) in parts {
            for from in (0..len as usize).step_by(PIECE) {
                let n = PIECE.min(len as usize - from);
                let (b, pa) = (&mut b[..n], pa + from as u64);
                if write {
                    vm.memory.read(pa, b);
                    self.store.write_at(b, at).map_err(|_| FAILED)?;
                } else {
                    self.store.read_at(b, at).map_err(|_| FAILED)?;
                    vm.write(pa, b);
                }
                at += n as u64;
            }
        }
        Ok(if write { 0 } else { len as u32 })
    }

    /// Does what is asked. None if that takes longer.
    fn serve(&self, vm: &Vm, life: u16, mut c: Chain) -> Option<u32> {
        let mut head = [0; 16];
        // The status is the last byte that we may write.
        let Some(last) = c.to.last_mut().filter(|l| l.1 > 0) else { return Some(0) };
        last.1 -= 1;
        let status = last.0 + last.1 as u64;
        let answer = |s: u8| vm.write_word(status, s);
        match c.from.first_mut() {
            Some(first) if first.1 >= 16 => {
                vm.memory.read(first.0, &mut head);
                *first = (first.0 + 16, first.1 - 16);
            }
            _ => {
                answer(FAILED);
                return Some(1);
            }
        }
        let what = u32::from_le_bytes(head[..4].try_into().unwrap());
        let sector = u64::from_le_bytes(head[8..].try_into().unwrap());
        let r = match what {
            READ => self.transfer(vm, false, sector, &c.to),
            WRITE => self.transfer(vm, true, sector, &c.from),
            FLUSH if self.read_only => Ok(0),
            FLUSH => {
                let mut all = lock(&self.flushes);
                if all.len() < MOST_FLUSHES {
                    all.push((life, c.head, status));
                    self.bell.ring();
                    return None;
                }
                Err(FAILED)
            }
            _ => Err(UNKNOWN),
        };
        answer(r.err().unwrap_or(OK));
        Some(r.unwrap_or(0) + 1)
    }

    /// Does what the guest asks for until the machine ends.
    pub fn work(&self, vm: &Vm, me: &Device) {
        while !vm.stopping.load(SeqCst) {
            self.requests.wait();
            loop {
                let Some(c) = me.queue(0).as_mut().and_then(|q| q.pop(&vm.memory)) else { break };
                let (head, life) = (c.head, me.life.load(SeqCst));
                let Some(len) = self.serve(vm, life, c) else { continue };
                let mut q = me.queue(0);
                if let Some(q) = &mut *q
                    && life == me.life.load(SeqCst)
                    && q.push(vm, head, len)
                {
                    me.interrupt(vm);
                }
            }
        }
    }

    /// Does the flushes until the machine ends.
    pub fn run(&self, vm: &Vm, me: &Device) {
        loop {
            self.bell.wait();
            let all = core::mem::take(&mut *lock(&self.flushes));
            if all.is_empty() {
                if vm.stopping.load(SeqCst) {
                    return;
                }
                continue;
            }
            // One is enough for all that were asked for before it.
            let r = if self.store.flush().is_ok() { OK } else { FAILED };
            self.flushes_done.fetch_add(all.len() as u64, SeqCst);
            let mut q = me.queue(0);
            let Some(ring) = &mut *q else { continue };
            let mut tell = false;
            for (life, head, status) in all {
                if life == me.life.load(SeqCst) {
                    vm.write_word(status, r);
                    tell |= ring.push(vm, head, 1);
                }
            }
            if tell {
                me.interrupt(vm);
            }
            drop(q);
            if vm.stopping.load(SeqCst) {
                self.bell.ring();
            }
        }
    }
}

impl Backend for Disk {
    fn kind(&self) -> u16 {
        2
    }

    fn class(&self) -> u32 {
        0x01_00_00
    }

    fn features(&self) -> u64 {
        SEGMENTS | BLOCK_SIZE | HAS_FLUSH | if self.read_only { READ_ONLY } else { 0 }
    }

    fn config(&self) -> &[u8] {
        &self.config
    }

    fn queues(&self) -> usize {
        1
    }

    fn notify(&self, _: &Vm, _: &Device, _: usize) {
        self.requests.ring();
    }

    fn reset(&self) {}

    fn stop(&self) {
        self.requests.ring();
        self.bell.ring();
    }
}
