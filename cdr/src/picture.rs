//! Pixels: made smaller while they come in, one line after the other, and turned upright while they go out.

use std::io::{self, Write};

/// 8 bits for red, green and blue, and for how opaque it is if there are four channels.
pub struct Pixels {
    pub width: u32,
    pub height: u32,
    pub channels: usize,
    pub data: Vec<u8>,
}

/// The size of a picture whose longer side is `side` at most.
pub fn fit(width: u32, height: u32, side: u32) -> (u32, u32) {
    let long = width.max(height);
    if long <= side {
        return (width, height);
    }
    let small = |n: u32| ((n as u64 * side as u64 + long as u64 / 2) / long as u64).max(1) as u32;
    (small(width), small(height))
}

/// Takes the lines of a picture from the top to the bottom. If it is larger than wanted, every pixel that is kept is
/// the mean of the area it stands for. The large picture is never in memory.
pub struct Shrink {
    from: (u32, u32),
    to: (u32, u32),
    channels: usize,
    out: Vec<u8>,
    /// How many lines have come.
    came: u32,
    /// The line that has just come, as wide as it will be, and what has been added up for the next one that goes.
    /// Colours are multiplied with how opaque they are, up to 255 × 255.
    line: Vec<u32>,
    sum: Vec<u32>,
}

impl Shrink {
    pub fn new(width: u32, height: u32, channels: usize, side: u32) -> Shrink {
        assert!((1..=0xffff).contains(&width) && (1..=0xffff).contains(&height) && (3..=4).contains(&channels), "{width} x {height} x {channels}");
        let to = fit(width, height, side);
        let small = if to == (width, height) { 0 } else { to.0 as usize * 4 };
        Shrink { from: (width, height), to, channels, out: Vec::with_capacity(to.0 as usize * to.1 as usize * channels), came: 0, line: vec![0; small], sum: vec![0; small] }
    }

    pub fn line(&mut self, line: &[u8]) {
        assert!(line.len() == self.from.0 as usize * self.channels && self.came < self.from.1);
        self.came += 1;
        if self.to == self.from {
            self.out.extend_from_slice(line);
            return;
        }
        match self.channels {
            3 => narrow::<3>(line, &mut self.line, self.from.0, self.to.0),
            _ => narrow::<4>(line, &mut self.line, self.from.0, self.to.0),
        }
        // Line n of the picture reaches from n × to.1 to (n + 1) × to.1, one that is kept is from.1 high.
        let (high, small) = (self.from.1, self.to.1);
        let end = self.came as u64 * small as u64;
        let edge = (self.out.len() / (self.to.0 as usize * self.channels)) as u64 * high as u64 + high as u64;
        let rest = end.saturating_sub(edge) as u32;
        add(&mut self.sum, &self.line, small - rest);
        if end >= edge {
            self.emit();
            add(&mut self.sum, &self.line, rest);
        }
    }

    fn emit(&mut self) {
        let high = self.from.1;
        for p in self.sum.chunks_exact_mut(4) {
            let alpha = p[3] / high;
            for c in &p[..3] {
                self.out.push(if alpha == 0 { 0 } else { ((*c / high * 255 + alpha / 2) / alpha).min(255) as u8 });
            }
            if self.channels == 4 {
                self.out.push(((alpha + 127) / 255) as u8);
            }
            p.fill(0);
        }
    }

    /// Nothing if lines are missing.
    pub fn finish(self) -> Option<Pixels> {
        let (width, height) = self.to;
        (self.came == self.from.1).then(|| {
            assert_eq!(self.out.len(), width as usize * height as usize * self.channels);
            Pixels { width, height, channels: self.channels, data: self.out }
        })
    }
}

fn add(sum: &mut [u32], line: &[u32], weight: u32) {
    // The weights of a sum are 65535 together at most, and 255 × 255 × 65535 is less than 2^32.
    for (s, l) in sum.iter_mut().zip(line) {
        *s = s.wrapping_add(l.wrapping_mul(weight));
    }
}

/// The same for one line, from left to right.
fn narrow<const C: usize>(line: &[u8], out: &mut [u32], from: u32, to: u32) {
    let mut out = out.chunks_exact_mut(4);
    let mut sum = [0u32; 4];
    let mut room = from;
    for p in line.as_chunks::<C>().0 {
        let alpha = if C == 4 { p[3] as u32 } else { 255 };
        let p = [p[0] as u32 * alpha, p[1] as u32 * alpha, p[2] as u32 * alpha, alpha * 255];
        let now = room.min(to);
        for (s, v) in sum.iter_mut().zip(p) {
            *s = s.wrapping_add(v.wrapping_mul(now));
        }
        room -= now;
        if room == 0 {
            if let Some(o) = out.next() {
                for (o, s) in o.iter_mut().zip(sum) {
                    *o = s / from;
                }
            }
            let rest = to - now;
            sum = p.map(|v| v.wrapping_mul(rest));
            room = from - rest;
        }
    }
}

/// How a camera was held: the values of the EXIF field, from 1 to 8.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Turn(u8);

impl Turn {
    pub const NONE: Turn = Turn(1);

    pub fn new(n: u32) -> Turn {
        if (1..=8).contains(&n) { Turn(n as u8) } else { Turn::NONE }
    }

    /// The size of the picture when it is upright.
    pub fn size(self, width: u32, height: u32) -> (u32, u32) {
        if self.0 < 5 { (width, height) } else { (height, width) }
    }

    /// Where line `y` of the upright picture begins in the one that is not, and how far apart its pixels are there.
    fn line(self, width: usize, height: usize, y: usize) -> (usize, isize) {
        let (right, down) = (width - 1, height - 1);
        let w = width as isize;
        match self.0 {
            2 => (y * width + right, -1),
            3 => ((down - y) * width + right, -1),
            4 => ((down - y) * width, 1),
            5 => (y, w),
            6 => (down * width + y, -w),
            7 => (down * width + (right - y), -w),
            8 => (right - y, w),
            _ => (y * width, 1),
        }
    }
}

impl Pixels {
    /// Everything, upright, with four channels.
    pub fn write(&self, turn: Turn, out: &mut impl Write) -> io::Result<()> {
        const AT_ONCE: usize = 256 << 10;
        if self.channels == 4 && turn == Turn::NONE {
            return self.data.chunks(AT_ONCE).try_for_each(|part| out.write_all(part));
        }
        let (width, height) = (self.width as usize, self.height as usize);
        let (w, h) = turn.size(self.width, self.height);
        let mut buffer = Vec::with_capacity(AT_ONCE + w as usize * 4);
        for y in 0..h as usize {
            let (mut at, step) = turn.line(width, height, y);
            if self.channels == 3 && step == 1 {
                for p in self.data[at * 3..][..width * 3].as_chunks::<3>().0 {
                    buffer.extend_from_slice(&[p[0], p[1], p[2], 255]);
                }
            } else {
                for _ in 0..w {
                    let p = &self.data[at * self.channels..][..self.channels];
                    buffer.extend_from_slice(&[p[0], p[1], p[2], *p.get(3).unwrap_or(&255)]);
                    at = at.wrapping_add_signed(step);
                }
            }
            if buffer.len() >= AT_ONCE {
                out.write_all(&buffer)?;
                buffer.clear();
            }
        }
        out.write_all(&buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shrink(p: &Pixels, side: u32) -> Pixels {
        let mut s = Shrink::new(p.width, p.height, p.channels, side);
        for l in p.data.chunks_exact(p.width as usize * p.channels) {
            s.line(l);
        }
        s.finish().unwrap()
    }

    #[test]
    fn one_colour_stays_one_colour() {
        for (w, h, side) in [(100, 37, 100), (100, 37, 99), (100, 37, 50), (1000, 3, 7), (3, 1000, 7), (65535, 1, 4096), (1, 65535, 1), (4097, 4096, 4096)] {
            for color in [&[10u8, 200, 255][..], &[10, 200, 255, 128], &[255, 255, 255, 255], &[0, 0, 0, 0]] {
                let p = Pixels { width: w, height: h, channels: color.len(), data: color.repeat(w as usize * h as usize) };
                let s = shrink(&p, side);
                assert_eq!((s.width, s.height), fit(w, h, side));
                assert!(s.data.chunks_exact(color.len()).all(|p| p == color), "{w} x {h} to {side}: {:?}, not {color:?}", &s.data[..color.len()]);
            }
        }
    }

    #[test]
    fn pixels_are_means() {
        let data = (0..16).flat_map(|n| [n * 10, 255 - n * 10, 7]).collect();
        let s = shrink(&Pixels { width: 4, height: 4, channels: 3, data }, 2);
        // The four at the top left are 0, 1, 4 and 5.
        assert_eq!(s.data[..3], [25, 230, 7]);
        assert_eq!(s.data[9..], [125, 130, 7]);
        // What cannot be seen has no part in the colour.
        let s = shrink(&Pixels { width: 2, height: 1, channels: 4, data: vec![200, 100, 50, 255, 9, 9, 9, 0] }, 1);
        assert_eq!(s.data, [200, 100, 50, 127]);
    }

    #[test]
    fn every_way_to_hold_a_camera() {
        // 0 1 2
        // 3 4 5
        let p = Pixels { width: 3, height: 2, channels: 3, data: (0..6).flat_map(|n| [n; 3]).collect() };
        let expected: [[u8; 6]; 8] = [[0, 1, 2, 3, 4, 5], [2, 1, 0, 5, 4, 3], [5, 4, 3, 2, 1, 0], [3, 4, 5, 0, 1, 2], [0, 3, 1, 4, 2, 5], [3, 0, 4, 1, 5, 2], [5, 2, 4, 1, 3, 0], [2, 5, 1, 4, 0, 3]];
        for (n, e) in expected.iter().enumerate() {
            let turn = Turn::new(n as u32 + 1);
            let mut out = Vec::new();
            p.write(turn, &mut out).unwrap();
            assert_eq!(turn.size(3, 2), if n < 4 { (3, 2) } else { (2, 3) });
            assert_eq!(out, e.iter().flat_map(|&n| [n, n, n, 255]).collect::<Vec<_>>(), "{}", n + 1);
        }
    }
}
