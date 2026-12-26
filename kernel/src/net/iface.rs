//! Interfaces, their addresses, and routes; and the calls that programs like ifconfig and route use.

use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use super::addr::{AF_INET, End, link_local};
use super::{Ip, NetNs, Nic};
use crate::errno::{Errno, Res};
use crate::proc;

/// How an interface sends.
#[derive(Clone)]
pub enum Kind {
    Loopback,
    Card(Arc<dyn Nic>),
    /// Into another namespace, where it comes out of the interface with this number. Containers will have them
    /// (v4); until then only the selftest makes some.
    #[cfg_attr(not(feature = "selftest"), expect(dead_code))]
    Veth(Weak<NetNs>, u32),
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
    /// Its IPv6 addresses.
    pub wide: Vec<(Ip, u8)>,
    pub traffic: Traffic,
}

fn mask(bits: u8) -> u32 {
    if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) }
}

impl Iface {
    pub fn is_loopback(&self) -> bool {
        matches!(self.kind, Kind::Loopback)
    }

    fn has(&self, ip: Ip) -> bool {
        if !ip.is_v4() {
            return self.wide.iter().any(|w| w.0 == ip);
        }
        self.address.is_some_and(|(own, bits)| own == ip.as_v4() || self.is_loopback() && ip.is_in(Ip::v4(own), bits))
    }

    /// The address of ours with which somebody at `dst` can do something: one of the same reach, and of those
    /// the most similar one.
    fn source_for(&self, dst: Ip) -> Option<Ip> {
        if dst.is_v4() {
            return self.address.map(|(own, _)| Ip::v4(own));
        }
        let near = dst.is_link_local() || dst.is_multicast();
        self.wide.iter().map(|w| w.0).max_by_key(|ip| (ip.is_link_local() == near, ip.common(dst)))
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
    pub net: Ip,
    pub bits: u8,
    pub gateway: Option<Ip>,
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
    /// Our address on that way, and the one with which to ask for the next machine.
    pub source: Ip,
    pub own: Ip,
    pub mac: [u8; 6],
    /// Who gets it next.
    pub hop: Ip,
    /// The largest packet for the whole way, as far as we know, and for the interface.
    pub mtu: usize,
    pub link: usize,
}

const LOOPBACK_MTU: usize = 65536;
const LARGEST_VETH: usize = 65535;
/// The number of the loopback interface.
pub const LO: u32 = 1;

impl Ifaces {
    /// Only the loopback interface, which is down.
    pub fn new() -> Ifaces {
        let mut l = Ifaces { list: Vec::new(), routes: Vec::new() };
        l.add("lo".to_string(), Kind::Loopback, [0; 6], LOOPBACK_MTU);
        l
    }

    /// Adds an interface, which is down, and says its number.
    pub fn add(&mut self, name: String, kind: Kind, mac: [u8; 6], mtu: usize) -> u32 {
        let index = self.list.iter().map(|i| i.index).max().unwrap_or(0) + 1;
        self.list.push(Iface {
            index,
            name,
            kind,
            mac,
            mtu,
            up: false,
            address: None,
            broadcast: 0,
            wide: Vec::new(),
            traffic: Traffic::default(),
        });
        index
    }

    pub fn add_card(&mut self, nic: Arc<dyn Nic>) -> u32 {
        let cards = self.list.iter().filter(|i| !i.is_loopback()).count();
        let (mac, mtu) = (nic.mac(), nic.mtu());
        self.add(alloc::format!("eth{cards}"), Kind::Card(nic), mac, mtu)
    }

    pub fn by_index(&mut self, index: u32) -> Option<&mut Iface> {
        self.list.iter_mut().find(|i| i.index == index)
    }

    fn by_name(&mut self, name: &[u8]) -> Res<&mut Iface> {
        self.list.iter_mut().find(|i| i.name.as_bytes() == name).ok_or(Errno::ENODEV)
    }

    /// Does this address belong to this machine?
    pub fn is_ours(&self, ip: Ip) -> bool {
        self.list.iter().any(|i| i.up && i.has(ip))
    }

    /// Does interface `index` listen to this IPv6 multicast address?
    pub fn listens(&self, index: u32, ip: Ip) -> bool {
        ip == Ip::EVERYBODY6 || self.list.iter().any(|i| i.index == index && i.wide.iter().any(|w| w.0.solicited() == ip))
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
            let (kind, mac, mtu) = (Kind::Loopback, lo.mac, lo.mtu);
            return Ok(Path { local: true, kind, iface: LO, source, own: dst, mac, hop: dst, mtu, link: mtu });
        }
        let find = |index: u32| self.list.iter().find(|i| i.index == index && i.up);
        let best = self
            .routes
            .iter()
            .filter(|r| dst.is_in(r.net, r.bits) && find(r.iface).is_some())
            .max_by_key(|r| (r.bits, core::cmp::Reverse(r.metric)));
        let (iface, hop) = match best {
            Some(r) => (find(r.iface).ok_or(Errno::ENETUNREACH)?, r.gateway.unwrap_or(dst)),
            None if dst == Ip::BROADCAST || dst.is_multicast() => {
                (self.list.iter().find(|i| i.up && !i.is_loopback()).ok_or(Errno::ENETUNREACH)?, dst)
            }
            None => return Err(Errno::ENETUNREACH),
        };
        Ok(Path {
            local: false,
            kind: iface.kind.clone(),
            iface: iface.index,
            source: from.or_else(|| iface.source_for(dst)).ok_or(Errno::EADDRNOTAVAIL)?,
            own: iface.source_for(hop).unwrap_or(if hop.is_v4() { Ip::ANY4 } else { Ip::ANY6 }),
            mac: iface.mac,
            hop,
            mtu: iface.mtu,
            link: iface.mtu,
        })
    }

    /// Routes to the networks that an interface is in come and go with its address.
    fn connect(&mut self, index: u32) {
        let Some(i) = self.by_index(index) else { return };
        let up = i.up;
        let mut nets: Vec<(Ip, u8)> = i.wide.iter().map(|w| (w.0.net(w.1), w.1)).collect();
        nets.extend(i.address.map(|(own, bits)| (Ip::v4(own).net(bits), bits)));
        let silent = !up || i.is_loopback();
        self.routes.retain(|r| r.iface != index || r.gateway.is_some() && up);
        nets.sort();
        nets.dedup();
        for (net, bits) in nets.into_iter().filter(|n| !silent && n.1 < n.0.width()) {
            let metric = if net.is_v4() { 0 } else { USUAL_METRIC6 };
            self.routes.push(Route { net, bits, gateway: None, iface: index, metric });
        }
    }

    pub fn set_up(&mut self, index: u32, up: bool) {
        if let Some(i) = self.by_index(index) {
            i.up = up;
            if up && i.is_loopback() && i.address.is_none() {
                i.address = Some((0x7f00_0001, 8));
            }
            // What every interface has as long as it is up.
            let own = if i.is_loopback() { (Ip::LOOPBACK6, 128) } else { (link_local(i.mac), 64) };
            i.wide.retain(|w| up && *w != own);
            if up {
                i.wide.push(own);
            }
        }
        self.connect(index);
    }

    pub fn set_address(&mut self, index: u32, new: Option<(u32, u8)>) {
        if let Some(i) = self.by_index(index) {
            i.address = new.filter(|a| a.0 != 0);
            i.broadcast = i.address.filter(|_| !i.is_loopback()).map_or(0, |(a, bits)| a | !mask(bits));
        }
        self.connect(index);
    }
}

impl Ifaces {
    pub fn add_address6(&mut self, index: u32, ip: Ip, bits: u8) -> Res<()> {
        let i = self.by_index(index).ok_or(Errno::ENODEV)?;
        if i.wide.iter().any(|w| w.0 == ip) {
            return Err(Errno::EEXIST);
        }
        i.wide.push((ip, bits));
        self.connect(index);
        Ok(())
    }

    fn remove_address6(&mut self, index: u32, ip: Ip, bits: u8) -> Res<()> {
        let i = self.by_index(index).ok_or(Errno::ENODEV)?;
        let at = i.wide.iter().position(|w| *w == (ip, bits)).ok_or(Errno::EADDRNOTAVAIL)?;
        i.wide.remove(at);
        self.connect(index);
        Ok(())
    }
}

/// What Linux gives IPv6 routes for which nobody asks for another one, and those of an interface.
const USUAL_METRIC6: u32 = 256;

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
const DIFADDR: u32 = 0x8936;

/// `struct ifreq`: a name, and behind it whatever the call is about.
const IFREQ: usize = 40;
const NAME: usize = 16;

fn name_of(b: &[u8]) -> &[u8] {
    let n = &b[..NAME];
    &n[..n.iter().position(|&c| c == 0).unwrap_or(NAME)]
}

/// The calls on interfaces and routes, which every internet socket takes; `v6`: an IPv6 socket. None if this
/// is not one.
pub fn ioctl(ns: &NetNs, v6: bool, cmd: u32, arg: u64) -> Option<Res> {
    Some(match cmd {
        SIFADDR | DIFADDR if v6 => address6(ns, cmd == SIFADDR, arg),
        ADDRT | DELRT if v6 => route6(ns, cmd == ADDRT, arg),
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
                    Kind::Veth(..) => LARGEST_VETH,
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
    let gateway = Some(Ip::v4(gateway)).filter(|g| flags & GATEWAY != 0 && *g != Ip::ANY4);
    ns.ifaces.with(|l| {
        let iface = device.map(|d| l.by_name(&d).map(|i| i.index)).transpose()?;
        l.change_route(add, Ip::v4(net), bits, gateway, iface, metric)
    })
}

impl Ifaces {
    /// Adds a route, or takes one away.
    fn change_route(&mut self, add: bool, net: Ip, bits: u8, gateway: Option<Ip>, iface: Option<u32>, metric: u32) -> Res {
        if !add {
            let fits = |r: &Route| {
                (r.net, r.bits) == (net, bits)
                    && (gateway.is_none() || r.gateway == gateway)
                    && iface.is_none_or(|n| n == r.iface)
            };
            let at = self.routes.iter().position(fits).ok_or(Errno::ESRCH)?;
            self.routes.remove(at);
            return Ok(0);
        }
        let iface = match (iface, gateway) {
            (Some(n), _) => n,
            (None, Some(g)) => {
                let p = self.path(g, None).ok().filter(|p| !p.local && p.hop == g);
                p.ok_or(Errno::ENETUNREACH)?.iface
            }
            _ => return Err(Errno::ENODEV),
        };
        if self.by_index(iface).is_none_or(|i| !i.up) {
            return Err(Errno::ENETDOWN);
        }
        if self.routes.iter().any(|r| (r.net, r.bits, r.metric) == (net, bits, metric)) {
            return Err(Errno::EEXIST);
        }
        self.routes.push(Route { net, bits, gateway, iface, metric });
        Ok(0)
    }
}

/// `struct in6_ifreq`: an IPv6 address, the length of its prefix, and the number of an interface.
fn address6(ns: &NetNs, add: bool, arg: u64) -> Res {
    root_only()?;
    let mut b = [0; 24];
    proc::space().copy_in(arg, &mut b)?;
    let ip = Ip::v6(b[..16].try_into().unwrap());
    let bits = u32::from_le_bytes(b[16..20].try_into().unwrap());
    let index = u32::from_le_bytes(b[20..].try_into().unwrap());
    if bits > 128 || ip.is_v4() || ip.is_any() || ip.is_multicast() {
        return Err(Errno::EINVAL);
    }
    ns.ifaces.with(|l| if add { l.add_address6(index, ip, bits as u8) } else { l.remove_address6(index, ip, bits as u8) })?;
    Ok(0)
}

/// `struct in6_rtmsg`: destination, source and gateway, and what else there is to a route.
fn route6(ns: &NetNs, add: bool, arg: u64) -> Res {
    const GATEWAY: u32 = 2;
    root_only()?;
    let mut b = [0; 80];
    proc::space().copy_in(arg, &mut b)?;
    let ip = |at: usize| Ip::v6(b[at..at + 16].try_into().unwrap());
    let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let (net, gateway, bits) = (ip(0), ip(32), u16::from_le_bytes([b[52], b[53]]));
    let (metric, flags, index) = (word(56), word(72), word(76));
    if bits > 128 || net.is_v4() || net.net(bits as u8) != net {
        return Err(Errno::EINVAL);
    }
    let gateway = Some(gateway).filter(|g| flags & GATEWAY != 0 && *g != Ip::ANY6);
    let metric = if metric == 0 && add { 1024 } else { metric };
    ns.ifaces.with(|l| l.change_route(add, net, bits as u8, gateway, Some(index).filter(|&i| i != 0), metric))
}
