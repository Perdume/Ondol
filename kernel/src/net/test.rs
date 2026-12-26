//! Two namespaces with a wire between them, for the selftest.

use alloc::string::ToString;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::iface::Kind;
use super::ip::{MOST_INCOMPLETE, PATIENCE, PIECES, Piece, UDP};
use super::{Ip, NetNs, Packet, hash, ip, run, tcp};
use crate::arch::now_ns;
use crate::mm::memcg::Charge;

pub fn run_all() {
    hash::init();
    hash::selftest();
    tcp::selftest();
    wire();
    pieces();
}

/// Connects two namespaces, and gives each end an IPv4 and an IPv6 address.
fn pair(mtu: usize) -> (Arc<NetNs>, Arc<NetNs>) {
    let (a, b) = (NetNs::make(Charge::NONE), NetNs::make(Charge::NONE));
    // Both have the loopback interface only, so this will be number 2 on either side.
    for (n, me, other) in [(1u8, &a, &b), (2, &b, &a)] {
        me.ifaces.with(|l| {
            let index = l.add("eth0".to_string(), Kind::Veth(Arc::downgrade(other), 2), [2, 0, 0, 0, 0, n], mtu);
            assert_eq!(index, 2);
            l.set_address(index, Some((0x0a01_0000 | n as u32, 24)));
            l.set_up(index, true);
            l.add_address6(index, wide(n), 64).unwrap();
        });
    }
    (a, b)
}

fn wide(n: u8) -> Ip {
    Ip::v6([0xfd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n])
}

/// Pings go there and back, in pieces if they have to.
fn wire() {
    let (a, b) = pair(1500);
    let got = |n: &NetNs| (n.counts.ip_in.load(Ordering::Relaxed), n.counts.reassembled.load(Ordering::Relaxed));
    let mut before = (got(&a), got(&b));
    for (to, request, header) in [(Ip::v4(0x0a01_0002), 8, 20), (wide(2), 128, 40)] {
        for len in [8, 1000, 1480, 1481, 9000, 65000] {
            let path = a.path(to, None).unwrap();
            assert!(!path.local && path.hop == to && path.mtu == 1500);
            let mut p = Packet::new(len).unwrap();
            p.data_mut()[0] = request;
            a.send_icmp(&path, to, p);
            run(&a);
            let pieces = if len + header <= 1500 { 1 } else { len.div_ceil((1500 - header - if header == 40 { 8 } else { 0 }) / 8 * 8) };
            let now = (got(&a), got(&b));
            // The first packet of all comes after a question and an answer, which are IPv6 packets there.
            let asked = if len == 8 && header == 40 { 1 } else { 0 };
            for (x, y) in [(now.0, before.0), (now.1, before.1)] {
                assert_eq!(x.0 - y.0, (pieces + asked) as u64, "{to}: {len} bytes");
                assert_eq!(x.1 - y.1, (pieces > 1) as u64, "{to}: {len} bytes");
            }
            before = now;
        }
    }
    assert_eq!(a.neighbours().len(), 2);
    assert_eq!(b.neighbours().len(), 2);
    // A namespace does not see the addresses of another one, and nobody there means that packets are lost.
    assert!(a.path(Ip::v4(0x0a02_0001), None).is_err());
    drop(b);
    let path = a.path(wide(2), None).unwrap();
    a.send_icmp(&path, wide(2), Packet::new(8).unwrap());
    run(&a);
    assert_eq!(got(&a), before.0);
}

/// Pieces that never become whole take up only so much, and go away.
fn pieces() {
    let (a, _b) = pair(1500);
    let head = ip::Head { src: Ip::v4(0x0a01_0002), dst: Ip::v4(0x0a01_0001), protocol: UDP, ttl: 1, tos: 0 };
    let piece = |id, at, len, more| a.reassemble(&head, Piece { id, at, more }, Packet::new(len).unwrap(), &[0; 20]);
    for id in 0..1000 {
        assert!(piece(id, 0, 1480, true).is_none());
        let (n, bytes) = a.fragments.with(|f| f.count());
        assert!(n == (id as usize + 1).min(MOST_INCOMPLETE) && bytes <= PIECES);
    }
    // The last ones can still be completed, in any order. Twice the same is no harm, an overlap is.
    assert_eq!(piece(999, 1480, 8, false).unwrap().len(), 1488);
    assert!(piece(998, 1488, 8, false).is_none() && piece(998, 1488, 8, false).is_none());
    assert_eq!(piece(998, 1480, 8, true).unwrap().len(), 1496);
    assert!(piece(997, 1472, 16, false).is_none() && piece(997, 1480, 8, false).is_none());
    assert!(piece(1, 1480, 8, false).is_none());
    for id in 2000..2100 {
        for at in 0..40 {
            assert!(piece(id, at * 1480, 1480, true).is_none());
            assert!(a.fragments.with(|f| f.count()).1 <= PIECES);
        }
    }
    let now = now_ns();
    assert!(ip::timers(&a, now) > now);
    assert_eq!(ip::timers(&a, now + PATIENCE + 1), u64::MAX);
    assert_eq!(a.fragments.with(|f| f.count()), (0, 0));
}
