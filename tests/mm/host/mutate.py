#!/usr/bin/env python3
"""Tests the tests: puts one bug at a time into a copy of the kernel source and expects `cargo test`
to notice. usage: mutate.py [WORDS OF A NAME]"""
import concurrent.futures as cf, os, pathlib, shutil, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPACE, USER, VMA, MEM = "mm/space.rs", "mm/user.rs", "mm/vma.rs", "syscall/mem.rs"
SWAP, RECLAIM = "mm/swap.rs", "mm/reclaim.rs"
BUGS = [
    ("fork does not take write permission away", SPACE, "*e = entry(e.0 & PA, v.prot, COW);", ""),
    ("a frame shared after fork is not copied", SPACE, "if swap::slot_of(&old).is_none() { old.refs() == 1 }", "if swap::slot_of(&old).is_none() { true }"),
    ("fork ignores pins", SPACE, "state(*e) == OWN && old.refs() > 1", "false"),
    ("fork leaves the parent's TLB alone", SPACE, "            presence.shoot(0..USER_END);\n", ""),
    ("unmap leaves the TLB of one thread alone", SPACE, "        if private && gone > 0 {", "        if false {"),
    ("unmap leaves the TLB of several threads alone", SPACE, "            if here {\n                self.presence.shoot(r.clone());\n            }\n", "            let _ = here;\n"),
    ("protect leaves the TLB alone", SPACE, "            self.presence.shoot(r.start..at);\n", ""),
    ("copying leaves the TLB alone", SPACE, "            self.pt.clear(va);\n            self.presence.shoot(va..va + PAGE);\n        }\n        self.pt.set(va, e)?;", "        }\n        self.pt.set(va, e)?;"),
    ("moving leaves the TLB alone", SPACE, "        self.presence.shoot(from.clone());\n", ""),
    ("empty tables go while the processor walks them", SPACE, "|| self.presence.shoot_tables()", "|| ()"),
    ("truncation keeps mapped pages", SPACE, "if from < to {\n                    self.zap(from..to, trash)?;", "if from < to && false {\n                    self.zap(from..to, trash)?;"),
    ("a fetched page is installed though the mapping changed", SPACE, "if self.seq != w.seq || ", "if "),
    ("a fetched page is installed though the file was cut", SPACE, " || w.inode.epoch() != w.epoch {", " {"),
    ("a page fetched too late stays counted", SPACE, "        if !matches!(r, Ok(true)) {\n            w.inode.unmap_shared(w.idx, &f);\n        }\n", ""),
    ("removed shared pages stay counted", SPACE, "            inode.unmap_shared(idx, &f);\n        }\n    }\n}", "            let _ = (inode, idx, f);\n        }\n    }\n}"),
    ("the last user leaves shared pages counted", SPACE, "inode.unmap_shared(first + i as u64, &f);", "let _ = (first, i, f);"),
    ("new memory is not cleared", SPACE, "    unsafe { f.bytes_mut() }.fill(0);\n}", "    let _ = unsafe { f.bytes_mut() };\n}"),
    ("the rest of the last file page is not cleared", SPACE, "    fresh[keep..].fill(0);", "    let _ = fresh;"),
    ("a private page of a file reads past `valid`", SPACE, "(false, false) if keep == PAGE => How::Share { state: COW },", "(false, false) => How::Share { state: COW },"),
    ("neighbours are mapped from the wrong place", SPACE, "&& let Some(f) = w.inode.cached(w.idx.wrapping_add((at / PAGE).wrapping_sub(va / PAGE)))", "&& let Some(f) = w.inode.cached(w.idx.wrapping_add((at / PAGE).wrapping_sub(va / PAGE)) ^ 1)"),
    ("neighbours are mapped past `valid`", SPACE, "let whole = v.start.saturating_add(valid & !(PAGE - 1)).min(v.end);", "let whole = v.end;"),
    ("wiped mappings are inherited", SPACE, "if v.flags.wipe_on_fork || v.back.is_shared()", "if v.back.is_shared()"),
    ("private mappings kept from the child are inherited", SPACE, "map.iter().filter(|v| !v.flags.dont_fork)", "map.iter()"),
    ("a failed move loses pages", SPACE, "                    self.uncarry(from.start, to, va);\n", ""),
    ("moving keeps the old mapping", SPACE, "        if !keep {\n            self.detach(from, trash)?;\n        }\n", ""),
    ("growing in place ignores what is above", SPACE, "e > end && self.map.is_free(end..e) =>", "e > end && self.map.is_free(end..end + PAGE) =>"),
    ("mprotect ignores the hole behind a mapping", SPACE, "let v = self.map.find(r.start).ok_or(Errno::ENOMEM)?;\n        let part", "let Some(v) = self.map.find(r.start) else { return Ok(r.end) };\n        let part"),
    ("the heap touches its neighbour", SPACE, "!self.map.is_free(old_end..new_end + PAGE)", "!self.map.is_free(old_end..new_end)"),
    ("the stack ignores its limit", SPACE, "end - va > self.lim.stack ||", ""),
    ("the stack ignores its gap", SPACE, "va - b.end < STACK_GAP", "va < b.end"),
    ("a split mapping loses its place in the file", VMA, "                file: file.clone(),\n                off: off + by,", "                file: file.clone(),\n                off: *off,"),
    ("neighbours with a gap in the file are joined", VMA, "Arc::ptr_eq(a, b) && x + len == *y && s == t", "Arc::ptr_eq(a, b) && s == t"),
    ("equal neighbours are not joined", VMA, "                self.v[k - 1].end = self.v[k].end;\n                self.v.remove(k);\n", ""),
    ("the kernel writes to read-only memory", SPACE, "let need = if write { P | U | W } else { P | U };", "let need = P | U;"),
    ("the kernel reads PROT_NONE memory", SPACE, "let need = if write { P | U | W } else { P | U };", "let need = if write { P | U | W } else { P };"),
    ("bytes given back are lost at a segment border", USER, "            self.at = self.seg_len(self.seg);\n        }\n        self.at -= n;", "            self.at = self.seg_len(self.seg).max(n);\n        }\n        self.at -= n;"),
    ("the end of user memory is not checked", USER, "Some(end) if end <= USER_END => Ok(()),", "Some(_) => Ok(()),"),
    ("DONTNEED does nothing", SPACE, "self.m.with(|m| m.zap(part, &mut trash))", "self.m.with(|m| m.zap(part.start..part.start, &mut trash))"),
    ("mremap ignores what it may not move", SPACE, "            if old + len > v_end {\n                return Err(Errno::EFAULT);\n            }\n", ""),
    ("fork does not count the slots", SPACE, "if !swap::hold(slot) {\n                        r = Err", "if false {\n                        r = Err"),
    ("programs still write to a page on its way to the disk", SPACE, "        self.presence.shoot(range);\n", ""),
    ("a shared page goes though others still read it", SPACE, "        self.presence.shoot(va..va + PAGE);\n        (self.rss", "        (self.rss"),
    ("a pinned page is swapped out", SPACE, "_ if !alone && state(e) == OWN => Evicted::Stays, // pinned", ""),
    ("a pinned neighbour is swapped out", SPACE, "if f.refs() == 1 && memcg::group_of(&f) == group {", "if memcg::group_of(&f) == group {"),
    ("locked pages are swapped out", SPACE, "|v| !v.flags.locked && !v.back.is_shared()", "|v| !v.back.is_shared()"),
    ("pages without rights never come back", SPACE, "self.satisfy(va, |m, spare| m.step_back(va, spare))", "self.fault(va, Access::Read).or(Ok::<_, Fault>(()))"),
    ("a page that comes back takes the wrong neighbours along", SPACE, "s as u64 + va / PAGE == slot as u64 + at / PAGE", "s as u64 + va / PAGE + 1 >= slot as u64 + at / PAGE"),
    ("a copied page keeps its old home", SPACE, "        self.rehome(to..to + (from.end - from.start).min(len));\n", ""),
    ("a store goes to the page that the disk has, too", SWAP, "        drop(t.remove(slot));\n        true", "        true"),
    ("a page is taken though others need its slot", SWAP, "|| needed {", "{"),
    ("a page is taken from others who map it", SWAP, "if f.refs() != mine + 1 + writing || needed {", "if needed {"),
    ("a changed page is dropped as if the disk had it", SWAP, "if word & DIRTY == 0 || t.count(slot) == 1 {", "if true {"),
    ("a page that could not be written is dropped", SWAP, "if f.refs() == 2 && (good || t.count(slot) == 1) {", "if f.refs() == 2 {"),
    ("a write takes no count of its slot", SWAP, "            if t.add(slot) {\n                f.slot().store(word | WRITING, Relaxed);", "            if true {\n                f.slot().store(word | WRITING, Relaxed);"),
    ("the cache keeps what nobody needs", SWAP, "        if !last {\n            t.tidy(slot);\n        }\n", "        let _ = last;\n"),
    ("a page let go of leaves its slot behind", SWAP, "        if slot != 0\n            && let Some(t) = t\n        {\n            t.tidy(slot);\n        }\n", "        let _ = (slot, t);\n"),
    ("it takes a round for every sharer", RECLAIM, "            used |= look == Some(true);\n            true\n", "            used |= look == Some(true);\n            !used\n"),
    ("the hand skips what it had no room for", RECLAIM, "old.wrapping_add(STEP), old.wrapping_add(i)", "old.wrapping_add(STEP), old.wrapping_add(STEP)"),
]
# Makes no difference to what programs see.
SAME = set()


def attempt(bug, slot):
    name, file, old, new = bug
    top = pathlib.Path(tempfile.gettempdir()) / f"ondol-mutate-{os.getpid()}-{slot}"
    for part in ("kernel/src/mm", "kernel/src/syscall", "tests/mm", "fs"):
        shutil.copytree(ROOT / part, top / part, dirs_exist_ok=True, ignore=shutil.ignore_patterns("target"))
    shutil.copy(ROOT / "Cargo.toml", top)
    path = top / "kernel/src" / file
    text = path.read_text()
    if text.count(old) != 1:
        return name, f"BROKEN: found {text.count(old)} times"
    path.write_text(text.replace(old, new))
    env = dict(os.environ, SEEDS="25", OPS="1000", CARGO_TARGET_DIR=str(top / "target"))
    try:
        r = subprocess.run(["cargo", "test", "--offline"], cwd=top / "tests/mm/host", env=env, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    except subprocess.TimeoutExpired:
        return name, "caught: hangs"
    if "could not compile" in r.stdout:
        return name, "BROKEN: " + next(l for l in r.stdout.splitlines() if l.startswith("error"))
    if r.returncode == 0:
        return name, "fine" if name in SAME else "MISSED"
    by = [l.split()[1].removeprefix("tests::") for l in r.stdout.splitlines() if l.endswith("... FAILED")]
    return name, "WRONGLY caught" if name in SAME else "caught: " + (", ".join(by) or "crash")


def main():
    bugs = [b for b in BUGS if all(w in b[0] for w in sys.argv[1:])]
    slots = min(4, os.cpu_count())
    bad = 0
    with cf.ThreadPoolExecutor(slots) as pool:
        lanes = [bugs[i::slots] for i in range(slots)]
        for done in pool.map(lambda i: [attempt(b, i) for b in lanes[i]], range(slots)):
            for name, result in done:
                bad += result.startswith(("BROKEN", "MISSED", "WRONG"))
                print(f"{name}: {result}", flush=True)
    for i in range(slots):
        shutil.rmtree(pathlib.Path(tempfile.gettempdir()) / f"ondol-mutate-{os.getpid()}-{i}", ignore_errors=True)
    print(f"{len(bugs)} bugs, {bad} not as expected")
    return bad != 0


sys.exit(main())
