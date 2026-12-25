//! How much may be under way: CUBIC (RFC 9438), counted in packets.

/// What is left of the window after a loss, in 1024ths: 0.7.
const BETA: u64 = 717;

#[derive(Clone, Copy, Default)]
pub struct Cubic {
    /// The window when the last loss happened. 0 before any.
    max: u32,
    /// When growth began after it, in ms, or 0; how long it takes to be back at `origin`, in ms.
    epoch: u64,
    k: u64,
    origin: u32,
    /// What Reno would have by now, and the packets it has not counted yet.
    reno: u32,
    reno_acked: u32,
    /// Packets that were acknowledged since the window last grew.
    acked: u32,
}

/// The third root, rounded down.
fn root3(v: u64) -> u64 {
    let (mut lo, mut hi) = (0u64, 1 << 21);
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if mid * mid * mid <= v { lo = mid } else { hi = mid }
    }
    lo
}

impl Cubic {
    /// There was a loss. Says what the slow start threshold is from now on.
    pub fn loss(&mut self, window: u32) -> u32 {
        self.epoch = 0;
        // If it has not come back to where it was, somebody else needs the room.
        self.max = if window < self.max { (window as u64 * (1024 + BETA) / 2048) as u32 } else { window };
        ((window as u64 * BETA / 1024) as u32).max(2)
    }

    /// Everything was lost: begin anew.
    pub fn reset(&mut self) {
        *self = Cubic { max: self.max, ..Cubic::default() };
    }

    /// `n` packets were acknowledged in congestion avoidance. By how much does the window grow?
    pub fn grow(&mut self, window: u32, n: u32, now_ms: u64, min_rtt_ms: u64) -> u32 {
        self.reno_acked += n;
        if self.epoch == 0 {
            self.epoch = now_ms.max(1);
            (self.reno, self.reno_acked) = (window, n);
            (self.k, self.origin) = if self.max > window {
                // K = cbrt((max - window) / 0.4) seconds
                (root3((self.max - window) as u64 * 2_500_000_000), self.max)
            } else {
                (0, window)
            };
        }
        let t = now_ms - self.epoch + min_rtt_ms;
        let off = t.abs_diff(self.k).min(1_000_000);
        // 0.4 * seconds^3
        let delta = (off * off * off / 2_500_000_000).min(1 << 20) as u32;
        let target = if t < self.k { self.origin.saturating_sub(delta) } else { self.origin + delta };
        // One more packet for each so many that arrive.
        let mut every = if target > window { window / (target - window) } else { 100 * window };
        if self.max == 0 {
            every = every.min(20);
        }
        // Never slower than Reno with the same average.
        let step = (window * 15 / 8).max(1);
        while self.reno_acked > step {
            self.reno_acked -= step;
            self.reno += 1;
        }
        if self.reno > window {
            every = every.min(window / (self.reno - window));
        }
        let every = every.max(2);
        self.acked += n;
        let more = self.acked / every;
        self.acked %= every;
        more
    }
}
