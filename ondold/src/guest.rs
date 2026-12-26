//! The one who listens to the host: channel 0, docs/GUEST.md.

use crate::Never;
use crate::place::Place;
use crate::session::Session;
use crate::store::{self, Store};
use ondol_calls::{self as calls, Side, Wait};
use ondol_proto::commands::{Open, VERSION, ask, is_snapshot_name, tell};
use ondol_proto::{Dec, Enc, Inbox};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::time::Instant;

const CHANNEL: &str = "/dev/ondol/ch0";
/// As much as is read from the channel at once.
const PIECE: usize = 64 << 10;
const EINVAL: i32 = 22;
const EIO: i32 = 5;

pub struct Guest {
    host: File,
    inbox: Inbox,
    /// Readable when a child has ended.
    ends: File,
    store: Store,
    /// None between a rewind that has gone wrong and the end of the machine.
    place: Option<Place>,
    shares: bool,
    sessions: BTreeMap<u32, Session>,
}

impl Guest {
    pub fn new(shares: bool) -> Result<Guest, String> {
        let host = File::options().read(true).write(true).open(CHANNEL).map_err(|e| format!("{CHANNEL}: {e}"))?;
        let ends = calls::ends_of_children().map_err(|e| format!("signalfd: {e}"))?;
        let store = Store::open()?;
        let place = Place::make(&store.options(), shares).map_err(|e| format!("the place for programs: {e}"))?;
        let g = Guest { host, inbox: Inbox::default(), ends, store, place: Some(place), shares, sessions: BTreeMap::new() };
        g.clean();
        Ok(g)
    }

    /// Until the host turns the machine off, or something is wrong with the channel.
    pub fn serve(mut self) -> Result<Never, String> {
        let e = match self.listen() {
            Ok(never) => return Ok(never),
            Err(e) => e,
        };
        Err(format!("{CHANNEL}: {e}"))
    }

    fn listen(&mut self) -> io::Result<Never> {
        self.host.write_all(&Enc::frame().u16(VERSION).u8(0).end(tell::READY, 0, 0))?;
        let mut waits = Vec::new();
        loop {
            waits.clear();
            waits.extend([Wait::to_read(&self.host), Wait::to_read(&self.ends)]);
            let mut whose = Vec::with_capacity(self.sessions.len());
            for (id, s) in &self.sessions {
                let first = waits.len();
                s.waits(&mut waits);
                whose.push((*id, first..waits.len()));
            }
            let time = self.sessions.values().filter_map(Session::wakes_at).min().map(|t| t.saturating_duration_since(Instant::now()));
            match calls::wait_for(&mut waits, time) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => r?,
            }
            let came = |i: usize| waits[i].came != 0;
            if came(1) {
                let _ = self.ends.read(&mut [0; 128]);
                while let Some((pid, code)) = calls::ended_child() {
                    if let Some(s) = self.sessions.values_mut().find(|s| s.pid() == pid) {
                        s.ended(code);
                    }
                }
            }
            for (id, range) in whose {
                let s = self.sessions.get_mut(&id).expect("nobody has removed one");
                let ready = waits[range].iter().any(|w| w.came != 0);
                if s.go_on(ready, &mut self.host)? {
                    self.sessions.remove(&id);
                }
            }
            if came(0) {
                let host = &mut self.host;
                if self.inbox.fill(PIECE, |b| host.read(b))? == 0 {
                    return Err(io::Error::other("the host has gone"));
                }
                self.hear()?;
            }
        }
    }

    fn hear(&mut self) -> io::Result<()> {
        // Taken out, so that a frame can be looked at while the rest of this one changes.
        let mut inbox = std::mem::take(&mut self.inbox);
        let bad = |_| io::Error::other("a broken frame");
        while let Some((h, body)) = inbox.next().map_err(bad)? {
            self.one(h.kind, h.id, body)?;
        }
        self.inbox = inbox;
        Ok(())
    }

    fn one(&mut self, kind: u8, id: u32, body: &[u8]) -> io::Result<()> {
        let mut d = Dec::new(body);
        let number = |r: Result<(), i32>| r.err().unwrap_or(0) as u32;
        match kind {
            ask::OPEN => return self.open(id, body),
            ask::SNAP => {
                let r = name(&mut d).and_then(|n| self.snap(n));
                return self.tell(tell::DONE, id, |e| e.u32(number(r)));
            }
            ask::REWIND => {
                let r = name(&mut d).and_then(|n| self.rewind(n));
                self.tell(tell::DONE, id, |e| e.u32(number(r)))?;
                if self.place.is_none() {
                    return Err(io::Error::other("there is no place for programs any more"));
                }
                return Ok(());
            }
            ask::SNAPS => {
                let names = Enc::frame().list(self.store.names()).end(tell::NAMES, id, 0);
                return self.host.write_all(&names);
            }
            ask::POWER_OFF => return self.power_off(id),
            _ => {}
        }
        // One that has just ended is no mistake of the host.
        let Some(s) = self.sessions.get_mut(&id) else { return Ok(()) };
        match (kind, d.u32(), Dec::new(body)) {
            (ask::IN, ..) => s.input(body, &mut self.host)?,
            (ask::IN_END, ..) => s.end_input(&mut self.host)?,
            (ask::RESIZE, _, mut d) => {
                if let (Ok(rows), Ok(columns)) = (d.u16(), d.u16()) {
                    s.resize(rows, columns);
                }
            }
            (ask::SIGNAL, Ok(n), _) => s.signal(n as i32),
            (ask::CREDIT, Ok(n), _) => s.add_credit(n),
            (ask::CLOSE, ..) => s.close(),
            _ => {}
        }
        Ok(())
    }

    fn tell(&mut self, kind: u8, id: u32, what: impl FnOnce(Enc) -> Enc) -> io::Result<()> {
        self.host.write_all(&what(Enc::frame()).end(kind, id, 0))
    }

    fn open(&mut self, id: u32, body: &[u8]) -> io::Result<()> {
        let made = match (Open::parse(body), &self.place) {
            (Ok(o), Some(place)) if !self.sessions.contains_key(&id) => Session::open(id, &o, place),
            _ => Err(io::Error::from_raw_os_error(EINVAL)),
        };
        match made {
            Ok(s) => {
                self.sessions.insert(id, s);
                Ok(())
            }
            Err(e) => {
                self.tell(tell::ERR, id, |f| f.raw(format!("ondol: {e}\n").as_bytes()))?;
                self.tell(tell::EXIT, id, |f| f.u32(126))
            }
        }
    }

    fn snap(&mut self, name: &str) -> Result<(), i32> {
        let place = self.place.as_ref().ok_or(EIO)?;
        place.freeze().map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        let r = self.store.snap(name);
        place.thaw();
        r
    }

    /// Everybody is killed, and there is a new place that looks as it did then. The sessions end in the usual way.
    fn rewind(&mut self, name: &str) -> Result<(), i32> {
        if !self.store.has(name) {
            return self.store.rewind(name);
        }
        let said = |e: io::Error| {
            eprintln!("ondold: rewind: {e}");
            e.raw_os_error().unwrap_or(EIO)
        };
        self.place.take().map_or(Ok(()), Place::end).map_err(said)?;
        let r = self.store.rewind(name);
        self.place = Some(Place::make(&self.store.options(), self.shares).map_err(said)?);
        self.clean();
        r
    }

    /// Removes what no snapshot needs, in a process of its own.
    fn clean(&self) {
        let garbage = self.store.garbage();
        if !garbage.is_empty() && calls::split().is_ok_and(|s| s == Side::Child) {
            calls::close_from(3);
            let _ = std::fs::write("/proc/self/comm", "ondol-clean");
            for path in garbage {
                if let Err(e) = store::remove(&path) {
                    eprintln!("ondold: {}: {e}", path.display());
                }
            }
            std::process::exit(0);
        }
    }

    fn power_off(&mut self, id: u32) -> io::Result<()> {
        let r = self.place.take().map_or(Ok(()), Place::end);
        calls::sync();
        self.tell(tell::DONE, id, |e| e.u32(r.map_or(EIO as u32, |()| 0)))?;
        Err(calls::power_off())
    }
}

fn name<'a>(d: &mut Dec<'a>) -> Result<&'a str, i32> {
    let name = d.bytes().ok().filter(|n| is_snapshot_name(n)).ok_or(EINVAL)?;
    std::str::from_utf8(name).map_err(|_| EINVAL)
}
