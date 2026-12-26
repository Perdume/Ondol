//! What a command and the process in the background say to each other: the frames of channel 0 (docs/CHANNELS.md,
//! KERNEL_INVARIANTS.md section 7) for one session, whose number does not matter, and a few of their own.

use crate::machine::Accel;
use ondol_proto::wire::HEADER;
use ondol_proto::{Dec, Enc, Header};
use ondol_sys::Stream;
use std::io::{self, Read, Write};

/// Another one is another protocol. `ask::POWER_OFF` and the first four bytes of `Hello` never change.
const VERSION: u16 = 1;

/// From the background. The first thing there is to read, unless the other one is a stranger.
pub const HELLO: u8 = 200;
/// The end, and why, for a person.
pub const TROUBLE: u8 = 201;
/// To the background: say `tell::DONE` once the guest listens.
pub const WAIT: u8 = 100;

pub struct Hello {
    pub machine: u32,
    pub daemon: u32,
    pub accel: Accel,
}

impl Hello {
    pub fn frame(&self) -> Vec<u8> {
        Enc::frame().u16(VERSION).u16(0).u32(self.machine).u32(self.daemon).bytes(self.accel.name().as_bytes()).end(HELLO, 0, 0)
    }

    /// None for another version.
    fn parse(body: &[u8]) -> Option<Hello> {
        let mut d = Dec::new(body);
        let (VERSION, _) = (d.u16().ok()?, d.u16().ok()?) else { return None };
        Some(Hello { machine: d.u32().ok()?, daemon: d.u32().ok()?, accel: Accel::parse(d.bytes().ok()?)? })
    }
}

fn broken<T>(_: T) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "a broken frame")
}

/// The next frame. None at the end.
pub fn receive(from: &Stream) -> io::Result<Option<(Header, Vec<u8>)>> {
    let mut head = [0; HEADER];
    if let Err(e) = (&mut { from }).read_exact(&mut head) {
        return if e.kind() == io::ErrorKind::UnexpectedEof { Ok(None) } else { Err(e) };
    }
    let h = Header::parse(&head).map_err(broken)?;
    let mut body = vec![0; h.len as usize];
    (&mut { from }).read_exact(&mut body)?;
    Ok(Some((h, body)))
}

pub fn send(to: &Stream, frame: &[u8]) -> io::Result<()> {
    (&mut { to }).write_all(frame)
}

/// The first frame, for a command. None if the other one has hung up without a word.
pub fn receive_hello(from: &Stream) -> Result<Option<Hello>, String> {
    match receive(from) {
        Ok(Some((h, body))) if h.kind == HELLO => {
            Hello::parse(&body).map(Some).ok_or_else(|| "다른 판의 ondol이 켠 기계입니다. `ondol down`으로 끈 뒤 다시 해 주세요.".into())
        }
        Ok(None) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(None),
        Ok(Some(_)) => Err("기계를 맡은 프로세스의 말을 알아들을 수 없습니다.".into()),
        Err(e) => Err(format!("기계를 맡은 프로세스와 이야기할 수 없습니다: {e}")),
    }
}
