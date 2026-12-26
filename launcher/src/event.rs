//! What happens, for whoever has started the launcher: a JSON object in a line, on stderr.

use std::fmt::Write as _;
use std::io::Write as _;

pub enum Event<'a> {
    Start { slot: u8, trial: bool, data_epoch: u64, seq: u64, tries_remaining: u8, accel: &'a str, watchdog: u64, pid: u32 },
    Up { ms: u128 },
    End { reason: &'a str },
    /// Without a slot if it is about the whole disk.
    Refused { slot: Option<u8>, why: &'a str },
    Rollback { slot: u8, data_epoch: u64 },
}

/// A string of JSON.
struct Text<'a>(&'a str);

impl std::fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_char('"')?;
        for c in self.0.chars() {
            match c {
                '"' | '\\' => write!(f, "\\{c}")?,
                c if c < ' ' => write!(f, "\\u{:04x}", c as u32)?,
                c => f.write_char(c)?,
            }
        }
        f.write_char('"')
    }
}

impl std::fmt::Display for Event<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Event::Start { slot, trial, data_epoch, seq, tries_remaining, accel, watchdog, pid } => write!(
                f,
                r#"{{"event": "start", "slot": {slot}, "trial": {trial}, "data_epoch": {data_epoch}, "seq": {seq}, "tries_remaining": {tries_remaining}, "accel": {}, "watchdog": {watchdog}, "pid": {pid}}}"#,
                Text(accel)
            ),
            Event::Up { ms } => write!(f, r#"{{"event": "up", "ms": {ms}}}"#),
            Event::End { reason } => write!(f, r#"{{"event": "end", "reason": {}}}"#, Text(reason)),
            Event::Refused { slot: Some(slot), why } => write!(f, r#"{{"event": "refused", "slot": {slot}, "why": {}}}"#, Text(why)),
            Event::Refused { slot: None, why } => write!(f, r#"{{"event": "refused", "slot": null, "why": {}}}"#, Text(why)),
            Event::Rollback { slot, data_epoch } => write!(f, r#"{{"event": "rollback", "slot": {slot}, "data_epoch": {data_epoch}}}"#),
        }
    }
}

/// In one piece, because others write to stderr as well. If nobody listens, the machine goes on all the same.
pub fn tell(e: &Event) {
    let _ = std::io::stderr().write_all(format!("{e}\n").as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json() {
        let e = Event::Refused { slot: None, why: "a \"b\"\\\n온돌" };
        assert_eq!(e.to_string(), r#"{"event": "refused", "slot": null, "why": "a \"b\"\\\u000a온돌"}"#);
        assert_eq!(Event::Rollback { slot: 1, data_epoch: 2 }.to_string(), r#"{"event": "rollback", "slot": 1, "data_epoch": 2}"#);
    }
}
