//! How large packets can be on the whole way to somebody (RFC 1191, RFC 8201), as far as routers have told.

use alloc::collections::BTreeMap;

use super::{Ip, NetNs};
use crate::arch::now_ns;

/// After this long the way may be wider again.
const GOOD: u64 = 600_000_000_000;
const MOST: usize = 1024;
/// Nobody has to put up with less, and who says so may be up to something (RFC 8200, RFC 791).
const LEAST: usize = 576;
const LEAST6: usize = 1280;

/// By address: the size, and until when that is good.
#[derive(Default)]
pub struct Table(BTreeMap<Ip, (usize, u64)>);

impl NetNs {
    /// The size for packets to `to`, if the interface takes `link`.
    pub(super) fn width(&self, to: Ip, link: usize) -> usize {
        self.pmtu.with(|t| match t.0.get(&to) {
            Some((mtu, until)) if *until > now_ns() => link.min(*mtu),
            _ => link,
        })
    }

    /// A packet of `mtu` bytes at most gets to `to`. The caller has seen to it that whoever says so knows
    /// about packets that we have sent.
    pub(super) fn narrow(&self, to: Ip, mtu: usize, now: u64) {
        let mtu = mtu.max(if to.is_v4() { LEAST } else { LEAST6 });
        self.pmtu.with(|t| {
            if t.0.len() >= MOST && !t.0.contains_key(&to) {
                let oldest = t.0.iter().min_by_key(|e| e.1.1).map(|e| *e.0);
                oldest.map(|o| t.0.remove(&o));
            }
            t.0.insert(to, (mtu, now + GOOD));
        });
    }
}
