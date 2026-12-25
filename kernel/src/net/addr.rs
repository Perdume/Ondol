//! Addresses of machines and of sockets.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::errno::{Errno, Res};

pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// An IPv4 or IPv6 address. The former is kept as `::ffff:a.b.c.d`, which is also how IPv6 sockets
/// show it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ip(u128);

const V4: u128 = 0xffff << 32;

impl Ip {
    /// 0.0.0.0
    pub const ANY4: Ip = Ip(V4);
    /// ::
    pub const ANY6: Ip = Ip(0);
    /// The last one of all.
    pub const HIGHEST: Ip = Ip(u128::MAX);
    pub const LOOPBACK6: Ip = Ip(1);
    pub const BROADCAST: Ip = Ip(V4 | 0xffff_ffff);

    pub const fn v4(a: u32) -> Ip {
        Ip(V4 | a as u128)
    }

    pub fn v6(b: [u8; 16]) -> Ip {
        Ip(u128::from_be_bytes(b))
    }

    pub fn is_v4(self) -> bool {
        self.0 >> 32 == 0xffff
    }

    /// The number of an IPv4 address.
    pub fn as_v4(self) -> u32 {
        self.0 as u32
    }

    pub fn octets(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }

    pub fn is_any(self) -> bool {
        self == Ip::ANY4 || self == Ip::ANY6
    }

    pub fn is_loopback(self) -> bool {
        self == Ip::LOOPBACK6 || self.is_v4() && self.as_v4() >> 24 == 127
    }

    pub fn is_multicast(self) -> bool {
        if self.is_v4() { self.as_v4() >> 28 == 14 } else { self.0 >> 120 == 0xff }
    }

    /// The unspecified address of the same family.
    pub fn any_like(self) -> Ip {
        if self.is_v4() { Ip::ANY4 } else { Ip::ANY6 }
    }

    /// In the notation of /proc/net: words in the byte order of this machine.
    pub fn hex(self, wide: bool) -> String {
        if wide {
            let b = self.octets();
            let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
            alloc::format!("{:08X}{:08X}{:08X}{:08X}", word(0), word(4), word(8), word(12))
        } else {
            alloc::format!("{:08X}", self.as_v4().swap_bytes())
        }
    }
}

impl fmt::Display for Ip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_v4() {
            let [a, b, c, d] = self.as_v4().to_be_bytes();
            write!(f, "{a}.{b}.{c}.{d}")
        } else {
            write!(f, "{}", core::net::Ipv6Addr::from(self.0))
        }
    }
}

impl fmt::Debug for Ip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// An address and a port.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct End {
    pub ip: Ip,
    pub port: u16,
}

impl End {
    /// Reads a `struct sockaddr_in` or `sockaddr_in6` for a socket of one of the two families.
    pub fn parse(b: &[u8], v6: bool) -> Res<End> {
        let family = b.get(..2).map(|f| u16::from_le_bytes([f[0], f[1]])).ok_or(Errno::EINVAL)?;
        let least = if v6 { 24 } else { 16 };
        if b.len() < least {
            return Err(Errno::EINVAL);
        }
        if family != if v6 { AF_INET6 } else { AF_INET } {
            return Err(Errno::EAFNOSUPPORT);
        }
        let port = u16::from_be_bytes([b[2], b[3]]);
        let ip = if v6 {
            Ip::v6(b[8..24].try_into().unwrap())
        } else {
            Ip::v4(u32::from_be_bytes([b[4], b[5], b[6], b[7]]))
        };
        Ok(End { ip, port })
    }

    /// Writes one.
    pub fn bytes(&self, v6: bool) -> Vec<u8> {
        let mut v = Vec::with_capacity(28);
        v.extend(if v6 { AF_INET6 } else { AF_INET }.to_le_bytes());
        v.extend(self.port.to_be_bytes());
        if v6 {
            v.extend([0; 4]);
            v.extend(self.ip.octets());
            v.extend([0; 4]);
        } else {
            v.extend(self.ip.as_v4().to_be_bytes());
            v.extend([0; 8]);
        }
        v
    }

    pub fn is_nowhere(&self) -> bool {
        self.port == 0 && self.ip.is_any()
    }
}

pub const NOWHERE4: End = End { ip: Ip::ANY4, port: 0 };
pub const NOWHERE6: End = End { ip: Ip::ANY6, port: 0 };

/// The end of an unbound socket.
pub fn nowhere(v6: bool) -> End {
    if v6 { NOWHERE6 } else { NOWHERE4 }
}
