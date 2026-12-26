//! What /proc/net tells.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use super::addr::End;
use super::iface::Traffic;
use super::socket::Socket;
use super::{Ip, NetNs, queue, tcp, unix};

/// The ports that are given to those who do not ask for one, from the first to the last.
pub const PORTS: (u32, u32) = (32768, 60999);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum NetFile {
    Arp,
    Dev,
    IfInet6,
    Ipv6Route,
    Raw,
    Raw6,
    Route,
    Snmp,
    Sockstat,
    Tcp,
    Tcp6,
    Udp,
    Udp6,
    Unix,
}

impl NetFile {
    pub const ALL: &[(&str, NetFile)] = &[
        ("arp", NetFile::Arp),
        ("dev", NetFile::Dev),
        ("if_inet6", NetFile::IfInet6),
        ("ipv6_route", NetFile::Ipv6Route),
        ("raw", NetFile::Raw),
        ("raw6", NetFile::Raw6),
        ("route", NetFile::Route),
        ("snmp", NetFile::Snmp),
        ("sockstat", NetFile::Sockstat),
        ("tcp", NetFile::Tcp),
        ("tcp6", NetFile::Tcp6),
        ("udp", NetFile::Udp),
        ("udp6", NetFile::Udp6),
        ("unix", NetFile::Unix),
    ];
}

/// What /sys/class/net/NAME tells.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum IfaceFile {
    Address,
    Carrier,
    Flags,
    Index,
    Mtu,
    State,
    Type,
}

impl IfaceFile {
    pub const ALL: &[(&str, IfaceFile)] = &[
        ("address", IfaceFile::Address),
        ("carrier", IfaceFile::Carrier),
        ("flags", IfaceFile::Flags),
        ("ifindex", IfaceFile::Index),
        ("mtu", IfaceFile::Mtu),
        ("operstate", IfaceFile::State),
        ("type", IfaceFile::Type),
    ];
}

/// The number and the name of each interface.
pub fn ifaces(ns: &NetNs) -> Vec<(u32, String)> {
    ns.ifaces.with(|l| l.list.iter().map(|i| (i.index, i.name.clone())).collect())
}

/// Nothing if the interface is gone.
pub fn iface_text(ns: &NetNs, index: u32, f: IfaceFile) -> Option<String> {
    const ETHERNET: u32 = 1;
    const LOOPBACK: u32 = 772;
    ns.ifaces.with(|l| {
        let i = l.by_index(index)?;
        let [a, b, c, d, e, g] = i.mac;
        Some(match f {
            IfaceFile::Address => format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}\n"),
            IfaceFile::Carrier => format!("{}\n", i.up as u32),
            IfaceFile::Flags => format!("{:#x}\n", i.flags()),
            IfaceFile::Index => format!("{index}\n"),
            IfaceFile::Mtu => format!("{}\n", i.mtu),
            // Nobody can say it of the loopback interface.
            IfaceFile::State => format!("{}\n", if i.is_loopback() { "unknown" } else if i.up { "up" } else { "down" }),
            IfaceFile::Type => format!("{}\n", if i.is_loopback() { LOOPBACK } else { ETHERNET }),
        })
    })
}

pub fn text(ns: &NetNs, f: NetFile) -> String {
    match f {
        NetFile::Arp => arp(ns),
        NetFile::Dev => dev(ns),
        NetFile::IfInet6 => if_inet6(ns),
        NetFile::Ipv6Route => route6(ns),
        NetFile::Raw => dgrams(ns, true, false),
        NetFile::Raw6 => dgrams(ns, true, true),
        NetFile::Route => route(ns),
        NetFile::Snmp => snmp(ns),
        NetFile::Sockstat => sockstat(ns),
        NetFile::Tcp => tcp::show(ns, false),
        NetFile::Tcp6 => tcp::show(ns, true),
        NetFile::Udp => dgrams(ns, false, false),
        NetFile::Udp6 => dgrams(ns, false, true),
        NetFile::Unix => unix::show(ns),
    }
}

/// The name of an interface.
fn name_of(ns: &NetNs, index: u32) -> String {
    ns.ifaces.with(|l| l.by_index(index).map(|i| i.name.clone())).unwrap_or_default()
}

fn arp(ns: &NetNs) -> String {
    let mut out = String::from("IP address       HW type     Flags       HW address            Mask     Device\n");
    for (a, iface, mac) in ns.neighbours().into_iter().filter(|n| n.0.is_v4()) {
        let m = mac.unwrap_or_default().map(|b| format!("{b:02x}")).join(":");
        let flags = if mac.is_some() { 2 } else { 0 };
        let _ = writeln!(out, "{:<16} 0x1         {flags:#x}         {m}     *        {}", format!("{a}"), name_of(ns, iface));
    }
    out
}

fn dev(ns: &NetNs) -> String {
    let mut out = String::from(
        "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    ns.ifaces.with(|l| {
        for i in &l.list {
            let Traffic { rx, tx, rx_dropped, tx_dropped } = i.traffic;
            let _ = writeln!(
                out,
                "{:>6}: {:7} {:7}    0 {rx_dropped:4}    0     0          0         0 {:8} {:7}    0 {tx_dropped:4}    0     0       0          0",
                i.name, rx[1], rx[0], tx[1], tx[0],
            );
        }
    });
    out
}

fn if_inet6(ns: &NetNs) -> String {
    const FOR_GOOD: u32 = 0x80;
    let mut out = String::new();
    ns.ifaces.with(|l| {
        for i in &l.list {
            for (ip, bits) in &i.wide {
                let scope = if ip.is_loopback() { 0x10 } else if ip.is_link_local() { 0x20 } else { 0 };
                let _ = writeln!(out, "{} {:02x} {bits:02x} {scope:02x} {FOR_GOOD:02x} {:>8}", plain(*ip), i.index, i.name);
            }
        }
    });
    out
}

/// An IPv6 address without colons.
fn plain(ip: Ip) -> String {
    ip.octets().map(|b| format!("{b:02x}")).concat()
}

/// Addresses of ours are listed as routes to them over the loopback interface, as Linux does.
fn route6(ns: &NetNs) -> String {
    const UP: u32 = 1;
    const GATEWAY: u32 = 2;
    const LOCAL: u32 = 0x8000_0000;
    let mut out = String::new();
    let mut line = |net: Ip, bits: u8, via: Ip, metric: u32, flags: u32, name: &str| {
        let (net, via, none) = (plain(net), plain(via), plain(Ip::ANY6));
        let _ = writeln!(out, "{net} {bits:02x} {none} 00 {via} {metric:08x} 00000001 00000000 {flags:08x} {name:>8}");
    };
    let (mut routes, own) = ns.ifaces.with(|l| {
        let own: Vec<(Ip, String)> = l.list.iter().flat_map(|i| i.wide.iter().map(|w| (w.0, i.name.clone()))).collect();
        (l.routes.clone(), own)
    });
    routes.retain(|r| !r.net.is_v4());
    routes.sort_by_key(|r| (core::cmp::Reverse(r.bits), r.metric));
    for r in routes {
        let via = r.gateway.unwrap_or(Ip::ANY6);
        let flags = UP | if r.gateway.is_some() { GATEWAY } else { 0 };
        line(r.net, r.bits, via, r.metric, flags, &name_of(ns, r.iface));
    }
    for (ip, name) in own {
        line(ip, 128, Ip::ANY6, 0, LOCAL | UP, &name);
    }
    out
}

fn route(ns: &NetNs) -> String {
    const UP: u32 = 1;
    const GATEWAY: u32 = 2;
    const HOST: u32 = 4;
    let line = |s: String| format!("{s:<127}\n");
    let mut out = line("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT".into());
    let routes = ns.ifaces.with(|l| {
        let mut r = l.routes.clone();
        r.retain(|r| r.net.is_v4());
        r.sort_by_key(|r| (core::cmp::Reverse(r.metric), r.bits));
        r
    });
    for r in routes {
        let mask = if r.bits == 0 { 0 } else { u32::MAX << (32 - r.bits as u32) };
        let flags = UP | if r.gateway.is_some() { GATEWAY } else { 0 } | if r.bits == 32 { HOST } else { 0 };
        let (net, via, mask) = (r.net.hex(false), r.gateway.unwrap_or(Ip::ANY4).hex(false), Ip::v4(mask).hex(false));
        out += &line(format!("{}\t{net}\t{via}\t{flags:04X}\t0\t0\t{}\t{mask}\t0\t0\t0", name_of(ns, r.iface), r.metric));
    }
    out
}

fn dgrams(ns: &NetNs, raw: bool, v6: bool) -> String {
    let mut list = ns.udp.with(|t| t.all(raw));
    list.retain(|s| s.show().4 == v6);
    list.sort_by_key(|s| s.show().0.port);
    let mut out = String::from(if v6 {
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
    } else {
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops             \n"
    });
    for (i, s) in list.iter().enumerate() {
        let (local, remote, connected, waiting, _) = s.show();
        let state = if connected { 1 } else { 7 };
        let end = |e: End| format!("{}:{:04X}", e.ip.hex(v6), e.port);
        let ino = s.common().ino.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "{i:5}: {} {} {state:02X} 00000000:{waiting:08X} 00:00000000 00000000 {:5}        0 {ino} 2 0000000000000000 0",
            end(local), end(remote), s.common().uid,
        );
    }
    out
}

fn sockstat(ns: &NetNs) -> String {
    let (live, waiting) = ns.tcp.with(|t| t.count());
    let listening = tcp::listeners(ns);
    let (udp, raw) = ns.udp.with(|t| (t.all(false).len(), t.all(true).len()));
    let (pieces, bytes) = ns.fragments.with(|f| f.count());
    let (tcp_pages, udp_pages) = (queue::TCP.pages(), queue::UDP.pages());
    let tcp = live + listening;
    let used = tcp + udp + raw + unix::count(ns);
    let orphans = tcp::orphans(ns);
    format!(
        "sockets: used {used}\nTCP: inuse {tcp} orphan {orphans} tw {waiting} alloc {tcp} mem {tcp_pages}\n\
         UDP: inuse {udp} mem {udp_pages}\nUDPLITE: inuse 0\nRAW: inuse {raw}\nFRAG: inuse {pieces} memory {bytes}\n"
    )
}

fn snmp(ns: &NetNs) -> String {
    let c = &ns.counts;
    let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let (live, _) = ns.tcp.with(|t| t.count());
    let mut out = String::from(
        "Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers \
         OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates\n",
    );
    let received = n(&c.ip_in);
    let _ = writeln!(
        out,
        "Ip: 2 {} {received} {} 0 0 0 0 {received} {} 0 {} {} {} {} {} {} 0 0",
        super::ip::TTL, n(&c.ip_bad), n(&c.ip_out), n(&c.ip_no_route), n(&c.reassembly_failed), n(&c.reassembly_wanted),
        n(&c.reassembled), n(&c.reassembly_failed), n(&c.fragmented),
    );
    out += "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs \
            RetransSegs InErrs OutRsts InCsumErrors\n";
    let _ = writeln!(
        out,
        "Tcp: 1 200 120000 -1 {} {} {} {} {live} {} {} {} {} {} {}",
        n(&c.tcp_active), n(&c.tcp_passive), n(&c.tcp_failed), n(&c.tcp_resets), n(&c.tcp_in), n(&c.tcp_out),
        n(&c.tcp_again), n(&c.tcp_bad), n(&c.tcp_rst_out), n(&c.tcp_bad),
    );
    out += "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\n";
    let _ = writeln!(out, "Udp: {} {} {} {} 0 0 0 0 0", n(&c.udp_in), n(&c.udp_no_port), n(&c.udp_bad), n(&c.udp_out));
    out
}
