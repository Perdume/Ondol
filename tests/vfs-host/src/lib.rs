//! Record-lock arithmetic checked against a plain byte-per-byte model, and the page index against a map.
extern crate alloc;

#[path = "../../../kernel/src/vfs/runs.rs"]
pub mod runs;
#[cfg(test)]
mod runs_test;

#[path = "../../../kernel/src/vfs/ranges.rs"]
pub mod ranges;

#[cfg(test)]
mod tests {
    use super::ranges::*;

    const N: usize = 40;

    /// What each owner holds on each byte: None, Some(false) = read, Some(true) = write.
    struct Model([[Option<bool>; N]; 3]);

    struct Rng(u64);
    impl Rng {
        fn next(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    fn owner(i: usize) -> Owner {
        [Owner::Posix(1), Owner::Posix(2), Owner::Ofd(1)][i]
    }

    fn check(r: &Ranges, m: &Model) {
        let all: Vec<Range> = r.iter().copied().collect();
        for (o, held) in m.0.iter().enumerate() {
            for (b, want) in held.iter().enumerate() {
                let here: Vec<_> = all.iter().filter(|x| x.owner == owner(o) && x.start <= b as u64 && b as u64 <= x.end).collect();
                assert!(here.len() <= 1, "owner holds a byte twice");
                assert_eq!(here.first().map(|x| x.write), *want, "owner {o} byte {b}");
            }
        }
        for w in all.chunk_by(|a, b| a.owner == b.owner) {
            assert!(w.is_sorted_by_key(|r| r.start), "not sorted");
            assert_eq!(w.len(), all.iter().filter(|r| r.owner == w[0].owner).count(), "an owner's locks are scattered");
        }
        for a in &all {
            assert!(a.start <= a.end);
            assert!(!all.iter().any(|b| b.owner == a.owner && b.write == a.write && a.end != MAX && b.start == a.end + 1), "neighbours not merged");
        }
    }

    #[test]
    fn random_operations_match_the_byte_model() {
        let mut rng = Rng(0x9e3779b97f4a7c15);
        for _ in 0..400 {
            let (mut r, mut m) = (Ranges::new(), Model([[None; N]; 3]));
            for _ in 0..250 {
                let (o, a, b) = (rng.next(3) as usize, rng.next(N as u64), rng.next(N as u64));
                let (a, b) = (a.min(b), a.max(b));
                let kind = [None, Some(false), Some(true)][rng.next(3) as usize];
                if rng.next(40) == 0 {
                    let had = m.0[o].iter().any(|x| x.is_some());
                    assert_eq!(r.drop_owner(owner(o)), had);
                    m.0[o] = [None; N];
                    check(&r, &m);
                    continue;
                }
                let bytes = a as usize..=b as usize;
                if let Some(w) = kind {
                    let clash = (0..3).any(|p| p != o && m.0[p][bytes.clone()].iter().any(|x| x.is_some_and(|xw| xw || w)));
                    let got = r.conflict(a, b, w, owner(o));
                    assert_eq!(got.is_some(), clash);
                    if let Some(c) = got {
                        assert!(c.owner != owner(o) && c.start <= b && a <= c.end && (c.write || w));
                        continue;
                    }
                }
                let weaker = m.0[o][bytes.clone()].iter().any(|x| match (x, kind) {
                    (Some(_), None) | (Some(true), Some(false)) => true,
                    _ => false,
                });
                assert_eq!(r.set(a, b, kind, owner(o), 7), weaker);
                m.0[o][bytes].fill(kind);
                check(&r, &m);
            }
        }
    }

    #[test]
    fn end_of_file_ranges_do_not_overflow() {
        let mut r = Ranges::new();
        r.set(5, MAX, Some(true), owner(0), 1);
        r.set(0, 4, Some(true), owner(0), 1);
        assert_eq!(r.iter().count(), 1);
        assert!(r.conflict(MAX, MAX, false, owner(1)).is_some());
        r.set(MAX, MAX, None, owner(0), 1);
        assert_eq!(r.iter().map(|x| (x.start, x.end)).collect::<Vec<_>>(), [(0, MAX - 1)]);
        r.set(0, MAX, None, owner(0), 1);
        assert_eq!(r.iter().count(), 0);
    }

    #[test]
    fn flock_fields_become_ranges() {
        assert_eq!(span(10, 0), Ok((10, MAX)));
        assert_eq!(span(10, 5), Ok((10, 14)));
        assert_eq!(span(6, -3), Ok((3, 5)));
        assert_eq!(span(-1, 1), Err(Span::Negative));
        assert_eq!(span(4, -9), Err(Span::Negative));
        assert_eq!(span(i64::MAX, 2), Err(Span::Overflow));
        assert_eq!(span(i64::MAX, 1), Ok((MAX, MAX)));
    }
}
