//! Interfaces, their addresses, and routes; and the calls that programs like ifconfig and route use.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::addr::{AF_INET, End};
use super::{Ip, NetNs, Nic};
use crate::errno::{Errno, Res};
use crate::proc;

/// How an interface sends.
#[derive(Clone)]
pub enum Kind {
    Loopback,
    Card(Arc<dyn Nic>),
}

/// Frames and bytes, in both directions.
#[derive(Clone, Copy, Default)]
pub struct Traffic {
    pub rx: [u64; 2],
    pub tx: [u64; 2],
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

#[derive(Clone)]
pub struct Iface {
    pub index: u32,
    pub name: String,
    pub kind: Kind,
    pub mac: [u8; 6],
    pub mtu: usize,
    pub up: bool,
    /// Its IPv4 address, and how many leading bits of it are the network. More of them belong to
    /// interfaces called `name:N` in the old calls, and are not supported.
    pub address: Option<(u32, u8)>,
    pub broadcast: u32,
    pub traffic: Traffic,
}

fn mask(bits: u8) -> u32 {
    if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) }
}

impl Iface {
    pub fn is_loopback(&self) -> bool {
        matches!(self.kind, Kind::Loopback)
    }

    pub fn flags(&self) -> u32 {
        const UP: u32 = 1;
        const BROADCAST: u32 = 2;
        const LOOPBACK: u32 = 8;
        const RUNNING: u32 = 0x40;
        const MULTICAST: u32 = 0x1000;
        let kind = if self.is_loopback() { LOOPBACK } else { BROADCAST | MULTICAST };
        kind | if self.up { UP | RUNNING } else { 0 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Route {
    pub net: u32,
    pub bits: u8,
    pub gateway: u32,
    pub iface: u32,
    pub metric: u32,
}

pub struct Ifaces {
    pub list: Vec<Iface>,
    pub routes: Vec<Route>,
}

/// How a packet gets to where it should go.
pub struct Path {
    /// To this machine itself.
    pub local: bool,
    pub kind: Kind,
    pub iface: u32,
    /// Our address on that way, and the one the interface has.
    pub source: Ip,
    pub own: u32,
    pub mac: [u8; 6],
    /// Who gets it next.
    pub hop: u32,
    pub mtu: usize,
}

const LOOPBACK_MTU: usize = 65536;
/// The number of the loopback interface.
pub const LO: u32 = 1;

impl Ifaces {
    /// Only the loopback interface, which is down.
    pub fn new() -> Ifaces {
        let lo = Iface {
            index: LO,
            name: "lo".to_string(),
            kind: Kind::Loopback,
            mac: [0; 6],
            mtu: LOOPBACK_MTU,
            up: false,
            address: None,
            broadcast: 0,
            traffic: Traffic::default(),
        };
        Ifaces { list: Vec::from([lo]), routes: Vec::new() }
    }

    pub fn add_card(&mut self, nic: Arc<dyn Nic>) -> u32 {
        let index = self.list.iter().map(|i| i.index).max().unwrap_or(0) + 1;
        let cards = self.list.iter().filter(|i| !i.is_loopback()).count();
        self.list.push(Iface {
            index,
            name: alloc::format!("eth{cards}"),
            mac: nic.mac(),
            mtu: nic.mtu(),
            kind: Kind::Card(nic),
            up: false,
            address: None,
            broadcast: 0,
            traffic: Traffic::default(),
        });
        index
    }

    pub fn by_index(&mut self, index: u32) -> Option<&mut Iface> {
        self.list.iter_mut().find(|i| i.index == index)
    }

    fn by_name(&mut self, name: &[u8]) -> Res<&mut Iface> {
        self.list.iter_mut().find(|i| i.name.as_bytes() == name).ok_or(Errno::ENODEV)
    }

    /// Does this address belong to this machine?
    pub fn is_ours(&self, ip: Ip) -> bool {
        let up = |i: &&Iface| i.up;
        if !ip.is_v4() {
            return ip == Ip::LOOPBACK6 && self.list.iter().filter(up).any(|i| i.is_loopback());
        }
        let a = ip.as_v4();
        self.list.iter().filter(up).any(|i| {
            i.address.is_some_and(|(own, bits)| own == a || i.is_loopback() && (own ^ a) & mask(bits) == 0)
        })
    }

    /// Is it an address of everybody in one of our networks?
    pub fn is_broadcast(&self, ip: Ip) -> bool {
        if ip == Ip::BROADCAST {
            return true;
        }
        let a = ip.as_v4();
        ip.is_v4()
            && self.list.iter().filter(|i| i.up && !i.is_loopback()).any(|i| {
                i.address.is_some_and(|(own, bits)| bits < 31 && (own ^ a) & mask(bits) == 0 && a | mask(bits) == u32::MAX)
            })
    }

    /// The way to `dst`. `from` is an address that the sender insists on.
    pub fn path(&self, dst: Ip, from: Option<Ip>) -> Res<Path> {
        let dst = match dst {
            Ip::ANY4 => Ip::v4(0x7f00_0001), // like Linux: this machine
            Ip::ANY6 => Ip::LOOPBACK6,
            d => d,
        };
        if self.is_ours(dst) {
            let lo = &self.list[0];
            let source = from.unwrap_or(dst);
            return Ok(Path { local: true, kind: Kind::Loopback, iface: LO, source, own: 0, mac: lo.mac, hop: 0, mtu: lo.mtu });
        }
        if !dst.is_v4() {
            return Err(Errno::ENETUNREACH);
        }
        let a = dst.as_v4();
        let find = |index: u32| self.list.iter().find(|i| i.index == index && i.up);
        let best = self
            .routes
            .iter()
            .filter(|r| (r.net ^ a) & mask(r.bits) == 0 && find(r.iface).is_some())
            .max_by_key(|r| (r.bits, core::cmp::Reverse(r.metric)));
        let (iface, hop) = match best {
            Some(r) => (find(r.iface).ok_or(Errno::ENETUNREACH)?, if r.gateway != 0 { r.gateway } else { a }),
            None if dst == Ip::BROADCAST || dst.is_multicast() => {
                (self.list.iter().find(|i| i.up && !i.is_loopback()).ok_or(Errno::ENETUNREACH)?, a)
            }
            None => return Err(Errno::ENETUNREACH),
        };
        let own = iface.address.map(|(own, _)| Ip::v4(own));
        Ok(Path {
            local: false,
            kind: iface.kind.clone(),
            iface: iface.index,
            source: from.or(own).ok_or(Errno::EADDRNOTAVAIL)?,
            own: own.map_or(0, Ip::as_v4),
            mac: iface.mac,
            hop,
            mtu: iface.mtu,
        })
    }

    /// Routes to the networks that an interface is in come and go with its address.
    fn connect(&mut self, index: u32) {
        let Some(i) = self.by_index(index) else { return };
        let (up, address) = (i.up, i.address);
        let is_loopback = i.is_loopback();
        self.routes.retain(|r| r.iface != index || r.gateway != 0 && up);
        if let Some((own, bits)) = address.filter(|_| up && !is_loopback)
            && bits < 32
        {
            self.routes.push(Route { net: own & mask(bits), bits, gateway: 0, iface: index, metric: 0 });
        }
    }

    fn set_up(&mut self, index: u32, up: bool) {
        if let Some(i) = self.by_index(index) {
            i.up = up;
            if up && i.is_loopback() && i.address.is_none() {
                i.address = Some((0x7f00_0001, 8));
            }
        }
        self.connect(index);
    }

    fn set_address(&mut self, index: u32, new: Option<(u32, u8)>) {
        if let Some(i) = self.by_index(index) {
            i.address = new.filter(|a| a.0 != 0);
            i.broadcast = i.address.filter(|_| !i.is_loopback()).map_or(0, |(a, bits)| a | !mask(bits));
        }
        self.connect(index);
    }
}

/// The prefix that a class of address had before there were masks.
fn classful(a: u32) -> u8 {
    match a >> 28 {
        _ if a == 0 => 0,
        0..8 => 8,
        8..12 => 16,
        12..14 => 24,
        _ => 32,
    }
}

const GIFNAME: u32 = 0x8910;
const GIFCONF: u32 = 0x8912;
const GIFFLAGS: u32 = 0x8913;
const SIFFLAGS: u32 = 0x8914;
const GIFADDR: u32 = 0x8915;
const SIFADDR: u32 = 0x8916;
const GIFDSTADDR: u32 = 0x8917;
const GIFBRDADDR: u32 = 0x8919;
const SIFBRDADDR: u32 = 0x891a;
const GIFNETMASK: u32 = 0x891b;
const SIFNETMASK: u32 = 0x891c;
const GIFMETRIC: u32 = 0x891d;
const GIFMTU: u32 = 0x8921;
const SIFMTU: u32 = 0x8922;
const GIFHWADDR: u32 = 0x8927;
const GIFINDEX: u32 = 0x8933;
const GIFTXQLEN: u32 = 0x8942;
const GIFMAP: u32 = 0x8970;
const ADDRT: u32 = 0x890b;
const DELRT: u32 = 0x890c;

/// `struct ifreq`: a name, and behind it whatever the call is about.
const IFREQ: usize = 40;
const NAME: usize = 16;

fn name_of(b: &[u8]) -> &[u8] {
    let n = &b[..NAME];
    &n[..n.iter().position(|&c| c == 0).unwrap_or(NAME)]
}

/// The calls on interfaces and routes, which every internet socket takes. None if this is not one.
pub fn ioctl(ns: &NetNs, cmd: u32, arg: u64) -> Option<Res> {
    Some(match cmd {
        GIFCONF => list(ns, arg),
        ADDRT | DELRT => route(ns, cmd == ADDRT, arg),
        GIFNAME | GIFFLAGS | SIFFLAGS | GIFADDR | SIFADDR | GIFDSTADDR | GIFBRDADDR | SIFBRDADDR | GIFNETMASK
        | SIFNETMASK | GIFMETRIC | GIFMTU | SIFMTU | GIFHWADDR | GIFINDEX | GIFTXQLEN | GIFMAP => one(ns, cmd, arg),
        _ => return None,
    })
}

fn root_only() -> Res<()> {
    if proc::current().cred().euid == 0 { Ok(()) } else { Err(Errno::EPERM) }
}

fn put_address(b: &mut [u8], a: u32) {
    let e = End { ip: Ip::v4(a), port: 0 };
    b[NAME..NAME + 16].copy_from_slice(&e.bytes(false));
}

fn one(ns: &NetNs, cmd: u32, arg: u64) -> Res {
    let space = proc::space();
    let mut b = [0; IFREQ];
    space.copy_in(arg, &mut b)?;
    let word = |b: &[u8]| u32::from_le_bytes([b[NAME], b[NAME + 1], b[NAME + 2], b[NAME + 3]]);
    if matches!(cmd, SIFFLAGS | SIFADDR | SIFBRDADDR | SIFNETMASK | SIFMTU) {
        root_only()?;
    }
    ns.ifaces.with(|l| -> Res<()> {
        if cmd == GIFNAME {
            let name = l.by_index(word(&b)).ok_or(Errno::ENODEV)?.name.clone();
            b[..NAME].fill(0);
            b[..name.len()].copy_from_slice(name.as_bytes());
            return Ok(());
        }
        let given = || {
            let family = u16::from_le_bytes([b[NAME], b[NAME + 1]]);
            if family != AF_INET { Err(Errno::EINVAL) } else { Ok(u32::from_be_bytes([b[20], b[21], b[22], b[23]])) }
        };
        let i = l.by_name(name_of(&b))?;
        let index = i.index;
        match cmd {
            SIFFLAGS => {
                l.set_up(index, u16::from_le_bytes([b[NAME], b[NAME + 1]]) & 1 != 0);
                return Ok(());
            }
            SIFADDR => {
                let a = given()?;
                let bits = if i.is_loopback() { 8 } else { classful(a) };
                l.set_address(index, Some((a, bits)));
                if a != 0 {
                    l.set_up(index, true);
                }
                return Ok(());
            }
            SIFNETMASK => {
                let m = given()?;
                let (a, _) = i.address.ok_or(Errno::EADDRNOTAVAIL)?;
                if m.leading_ones() + m.trailing_zeros() < 32 {
                    return Err(Errno::EINVAL);
                }
                l.set_address(index, Some((a, m.leading_ones() as u8)));
                return Ok(());
            }
            SIFBRDADDR => {
                i.broadcast = given()?;
                return Ok(());
            }
            SIFMTU => {
                let mtu = word(&b) as usize;
                let most = match &i.kind {
                    Kind::Loopback => LOOPBACK_MTU,
                    Kind::Card(n) => n.mtu(),
                };
                if !(576..=most).contains(&mtu) {
                    return Err(Errno::EINVAL);
                }
                i.mtu = mtu;
                return Ok(());
            }
            _ => {}
        }
        let address = i.address.ok_or(Errno::EADDRNOTAVAIL);
        let (flags, mtu, mac, broadcast, lo) = (i.flags(), i.mtu, i.mac, i.broadcast, i.is_loopback());
        b[NAME..].fill(0);
        match cmd {
            GIFFLAGS => b[NAME..NAME + 2].copy_from_slice(&(flags as u16).to_le_bytes()),
            GIFADDR | GIFDSTADDR => put_address(&mut b, address?.0),
            GIFBRDADDR => put_address(&mut b, address.map(|_| broadcast)?),
            GIFNETMASK => put_address(&mut b, mask(address?.1)),
            GIFMTU => b[NAME..NAME + 4].copy_from_slice(&(mtu as u32).to_le_bytes()),
            GIFINDEX => b[NAME..NAME + 4].copy_from_slice(&index.to_le_bytes()),
            GIFTXQLEN => b[NAME..NAME + 4].copy_from_slice(&1000u32.to_le_bytes()),
            GIFHWADDR => {
                const ETHER: u16 = 1;
                const LOOPBACK: u16 = 772;
                b[NAME..NAME + 2].copy_from_slice(&if lo { LOOPBACK } else { ETHER }.to_le_bytes());
                b[NAME + 2..NAME + 8].copy_from_slice(&mac);
            }
            _ => {} // no metric, and no place in memory to tell
        }
        Ok(())
    })?;
    space.copy_out(arg, &b)?;
    Ok(0)
}

/// SIOCGIFCONF: the interfaces that have an address.
fn list(ns: &NetNs, arg: u64) -> Res {
    let space = proc::space();
    let mut head = [0; 16];
    space.copy_in(arg, &mut head)?;
    let room = u32::from_le_bytes(head[..4].try_into().unwrap()) as usize;
    let to = u64::from_le_bytes(head[8..].try_into().unwrap());
    let mut out = Vec::new();
    ns.ifaces.with(|l| {
        for i in &l.list {
            if let Some((a, _)) = i.address {
                let mut b = [0; IFREQ];
                b[..i.name.len()].copy_from_slice(i.name.as_bytes());
                put_address(&mut b, a);
                out.extend(b);
            }
        }
    });
    if to != 0 {
        out.truncate(room / IFREQ * IFREQ);
        space.copy_out(to, &out)?;
    }
    space.copy_out(arg, &(out.len() as u32).to_le_bytes())?;
    Ok(0)
}

/// `struct rtentry`: destination, gateway and mask as socket addresses, flags, metric, and the name
/// of an interface.
fn route(ns: &NetNs, add: bool, arg: u64) -> Res {
    const GATEWAY: u16 = 2;
    root_only()?;
    let space = proc::space();
    let mut b = [0; 120];
    space.copy_in(arg, &mut b)?;
    let address = |at: usize| u32::from_be_bytes([b[at + 4], b[at + 5], b[at + 6], b[at + 7]]);
    let (net, gateway, m) = (address(8), address(24), address(40));
    let flags = u16::from_le_bytes([b[56], b[57]]);
    let metric = (i16::from_le_bytes([b[80], b[81]]) as i32 - 1).max(0) as u32;
    let device = u64::from_le_bytes(b[88..96].try_into().unwrap());
    let device = if device == 0 { None } else { Some(space.cstr(device, NAME)?) };
    const HOST: u16 = 4;
    let bits = if flags & HOST != 0 { 32 } else { m.leading_ones() as u8 };
    if flags & HOST == 0 && m.leading_ones() + m.trailing_zeros() < 32 || net & !mask(bits) != 0 {
        return Err(Errno::EINVAL);
    }
    let gateway = if flags & GATEWAY != 0 { gateway } else { 0 };
    ns.ifaces.with(|l| {
        let named = device.map(|d| l.by_name(&d).map(|i| i.index)).transpose()?;
        if !add {
            let fits = |r: &Route| {
                (r.net, r.bits) == (net, bits)
                    && (gateway == 0 || r.gateway == gateway)
                    && named.is_none_or(|n| n == r.iface)
            };
            let at = l.routes.iter().position(fits).ok_or(Errno::ESRCH)?;
            l.routes.remove(at);
            return Ok(0);
        }
        let iface = match named {
            Some(n) => n,
            None if gateway != 0 => {
                let p = l.path(Ip::v4(gateway), None).ok().filter(|p| !p.local && p.hop == gateway);
                p.ok_or(Errno::ENETUNREACH)?.iface
            }
            None => return Err(Errno::ENODEV),
        };
        if l.by_index(iface).is_none_or(|i| !i.up) {
            return Err(Errno::ENETDOWN);
        }
        let new = Route { net, bits, gateway, iface, metric };
        if l.routes.iter().any(|r| (r.net, r.bits, r.metric) == (net, bits, metric)) {
            return Err(Errno::EEXIST);
        }
        l.routes.push(new);
        Ok(0)
    })
}
