//! What has to hold in a space between any two operations (docs/MM.md 2.1). A child module of
//! `space`, so that it can see everything.

use super::*;

impl Space {
    /// Panics if anything is inconsistent. No page may be pinned meanwhile.
    pub fn audit(&self) {
        self.m.with(|m| {
            m.map.check();
            let (mut pages, mut data, mut inside) = (0, 0, 0);
            let entries = m.pt.entries();
            for v in m.map.iter() {
                pages += v.pages();
                data += if v.is_data() { v.pages() } else { 0 };
                for &(va, e) in entries.iter().filter(|(va, _)| (v.start..v.end).contains(va)) {
                    inside += 1;
                    m.audit_entry(v, va, Pte(e));
                }
            }
            assert_eq!((m.pages, m.data), (pages, data), "page counts");
            let away = entries.iter().filter(|(_, e)| e & P == 0).count() as u64;
            assert_eq!((m.rss, m.swapped), (entries.len() as u64 - away, away), "rss and swapped");
            assert_eq!(inside, entries.len(), "pages outside of any mapping");
            assert!(m.brk_lo <= m.brk);
        });
    }

    /// The slots that the entries name.
    pub fn slots(&self) -> Vec<u32> {
        self.m.with(|m| m.pt.entries().iter().filter_map(|(_, e)| Pte(*e).slot()).collect())
    }

    /// Entries that `map_shared` counted.
    pub fn counted(&self) -> usize {
        self.m.with(|m| {
            let entries = m.pt.entries();
            let file = |va| matches!(m.map.find(va), Some(Vma { back: Back::File { .. }, .. }));
            entries.iter().filter(|(va, e)| e & DIRECT != 0 && file(*va)).count()
        })
    }
}

impl Inner {
    fn audit_entry(&self, v: &Vma, va: u64, e: Pte) {
        if e.0 & P == 0 {
            assert!(e.slot().is_some(), "neither present nor swapped out nor empty: {va:#x} {e:?}");
            assert!(!v.back.is_shared(), "a shared page is swapped out: {va:#x}");
            return;
        }
        let pos = va - v.start;
        let f = peek(e);
        assert_eq!(e.0 & U != 0, v.prot != Prot::NONE, "user bit of {va:#x}");
        assert_eq!(e.0 & NX == 0, v.prot.x(), "execute bit of {va:#x}");
        let direct = matches!(state(e), OWN) || e.0 & DIRECT != 0;
        assert_eq!(e.0 & W != 0, v.prot.w() && direct, "write bit of {va:#x}");
        let cached = |inode: &Inode, off: u64| inode.cached((off + pos) / PAGE).map(|f| f.pa());
        match (&v.back, state(e)) {
            (Back::Shm { obj, off }, s) => {
                assert_eq!(s, SHARED | DIRECT);
                let page = obj.page((off + pos) / PAGE, || None).unwrap().expect("mapped but not in the object");
                assert_eq!(page.pa(), f.pa());
            }
            (Back::File { file, off, shared: true, .. }, s) => {
                assert!(s & SHARED != 0 && s & COW == 0);
                assert_eq!(cached(file, *off), Some(f.pa()), "shared page at {va:#x} is not the file's");
            }
            (_, OWN) => {
                assert_eq!(f.refs(), 1, "private page at {va:#x} has other holders");
                assert_eq!(swap::slot_of(&f), None, "the disk has a page that may be written to: {va:#x}");
                assert!(f.has_home(), "nobody will find the page at {va:#x} to swap it out");
            }
            (Back::File { file, off, valid, .. }, COW) if pos < *valid => {
                // The file's own page, a hole, or something a fork left behind.
                assert!((off + pos) < file.size().next_multiple_of(PAGE), "page {va:#x} is past the end");
            }
            (_, COW) => {}
            (_, s) => panic!("state {s:#x} at {va:#x}"),
        }
    }
}
