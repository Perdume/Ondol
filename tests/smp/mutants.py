#!/usr/bin/env python3
"""Breaks the kernel in one place at a time and sees whether the cases of smpstress notice.

  mutants.py [-j N] [--seconds S] [NAME ...]

Works in copies of the tree in a scratch folder, so the tree itself is not touched. A mutant is
caught if any of its cases fails; it gets three seeds.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
EXIT, EXEC, FORK, SIGNAL, MOD, FUTEX = ("kernel/src/proc/%s.rs" % n for n in ("exit", "exec", "fork", "signal", "mod", "futex"))
TLB, SPACE = "kernel/src/mm/tlb.rs", "kernel/src/mm/space.rs"

# name: ([(file, what is there, what to put there)], the case that has to fail)
MUTANTS = {
    # Two threads find the same dead child, and both take it.
    "claim-in-two-steps": ([
        (EXIT, "    bury(t, me, &c);\n    Ok(Some", "    Ok(Some"),
        (EXIT, "    drop(buried);\n", "    if let Some(c) = &buried { TREE.with(|t| bury(t, &me, c)); }\n    drop(buried);\n"),
    ], "life-claim"),
    # A stop is told to everybody who asks.
    "stop-told-twice": ([(EXIT, "                    s.stop_news = None;\n", "")], "life-news"),
    "continue-not-told": ([(EXIT, "    continued.iter().for_each(announce_continue);\n", ""),
                           (SIGNAL, "self.continue_news |= continued;", "let _ = continued;")], "life-news"),
    # Whoever ignores its children hears of their ends all the same, and has to fetch them.
    "unwanted-kept": ([(EXIT, "    if sig == SIGCHLD && act.discards_children() {", "    if sig == SIGCHLD && false && act.discards_children() {")], "life-unwanted"),
    # Nobody helps the stopped jobs of a dead shell.
    "forsaken": ([(EXIT, "if t.is_orphaned(g) && t.group(g)", "if false && t.is_orphaned(g) && t.group(g)")], "life-forsaken"),
    "forsaken-not-continued": ([(EXIT, "                    if signal::generate(m, None, SigInfo::kernel(SIGCONT)) == Ok(true) {\n                        continued.push(m.clone());\n                    }\n", "")], "life-forsaken"),
    # The parent of a vfork waits for it, whatever happens to itself.
    "vfork-deaf": ([(FORK, "        wait_killable(&gate.queue, || gate.open.load(SeqCst).then_some(()));",
                     "        gate.queue.wait(|| gate.open.load(SeqCst).then_some(()));")], "life-vfork-killed"),
    # The new arguments are announced while the old memory is still there.
    "arguments-too-early": ([(EXEC, "    exit::change_space(&t, image.space);\n",
                              "    sched::current().space().set_args(image.space.args());\n    for _ in 0..1000 { core::hint::spin_loop(); }\n    exit::change_space(&t, image.space);\n")], "life-watched"),
    # An ending thread's time is in neither place for a moment.
    "time-lost": ([
        (EXIT, "            s.past_times.user += user;\n            s.past_times.system += system;\n", ""),
        (EXIT, "    if last {\n        end_process(&p);", "    let (user, system) = me.times();\n    p.sig.with(|s| {\n        s.past_times.user += user;\n        s.past_times.system += system;\n    });\n    if last {\n        end_process(&p);"),
    ], "life-clock"),
    # Numbers are given out again though somebody still has them.
    "numbers-twice": ([(MOD, "                if !used {", "                if !used || t.pids.contains_key(&id) && id > 300 {"),
                       (MOD, "pub const PID_MAX: u32 = 32768;", "pub const PID_MAX: u32 = 310;")], "life-numbers"),
    # The new program goes on with the table of files that it shared.
    "files-still-shared": ([(EXEC, "files.is_shared().then(", "false.then(")], "life-files"),
    # A process closes the files that others still have.
    "files-closed-for-all": ([(FORK, "            f.enter();\n", "")], "life-files"),
    # A signal for a group misses a child that is just joining it.
    "group-missed": ([(FORK, "if parent.group_signals.load(SeqCst) != group_signals {", "if false {")], "life-relay"),
    # The parent forks though it has been hit already. Rare, hence the pause.
    "born-after-the-signal": ([(FORK, "    if signal::signal_pending() {\n        return Err(signal::ERESTARTNOINTR);\n    }\n", ""),
                               (FORK, "    let group_signals = parent", "    for _ in 0..3000 { core::hint::spin_loop(); }\n    let group_signals = parent")], "life-relay"),
    # The status of a process is not that of its last thread.
    "status-of-the-first": ([(EXIT, "Some(th.exiting.load(SeqCst)).filter(|s| *s != STAYS).unwrap_or(0)", "0")], "life-leader"),

    # --- address spaces ---
    # The other processors are told, but nobody waits until they have forgotten.
    "no-answer-awaited": ([(TLB, "while s.done.load(Acquire) != number {", "while false && s.done.load(Acquire) != number {")], "tlb-window"),
    "nobody-told": ([(TLB, "    ask(on & !me, start, end);", "    ask(0 & on & !me, start, end);")], "tlb-window"),
    "answer-without-forgetting": ([(TLB, "        forget(s.start.load(Relaxed), s.end.load(Relaxed));\n", "")], "tlb-window"),
    "first-page-only": ([(TLB, "        forget(s.start.load(Relaxed), s.end.load(Relaxed));\n",
                          "        let (a, b) = (s.start.load(Relaxed), s.end.load(Relaxed));\n        forget(a, if a == KERNEL || b - a > FEW { b } else { a + PAGE as u64 });\n")], "tlb-window"),
    # Pages go away at once, as if no other thread were there.
    "taken-before-told": ([(SPACE, "let private = self.presence.is_private();", "let private = true;")], "tlb-reuse"),
    "protect-tells-nobody": ([(SPACE, "            self.presence.shoot(r.start..at);", "            tlb::forget(r.start, at);")], "tlb-window"),
    "move-tells-nobody": ([(SPACE, "        self.presence.shoot(from.clone());\n", "        tlb::forget(from.start, from.end);\n")], "tlb-window"),
    # One thread writes to the new copy while another still reads the old page.
    "copy-tells-nobody": ([(SPACE, "            self.pt.clear(va);\n            self.presence.shoot(va..va + PAGE);\n", "")], "tlb-cow"),
    # The parent's other threads go on writing to what the child has now.
    "fork-tells-nobody": ([(SPACE, "            presence.shoot(0..USER_END);", "            tlb::forget(0, USER_END);")], "tlb-cow"),
    # A page that was fetched before the file was cut arrives after that.
    "cut-forgotten": ([(SPACE, "if self.seq != w.seq || w.inode.epoch() != w.epoch {", "if self.seq != w.seq {")], "tlb-file"),

    # --- futex and signals ---
    # The word is compared before the thread stands in line.
    "in-line-too-late": ([(FUTEX, """        WAITERS[line(key)].with(|w| {
            let same = is_same()?;
            if same {
                w.push(me.clone());
            }
            Some(same)
        })""", """        let same = is_same()?;
        for _ in 0..1000 { core::hint::spin_loop(); }
        if same {
            WAITERS[line(key)].with(|w| w.push(me.clone()));
        }
        Some(same)""")], "futex-"),
    # Woken and out of time at once: the wake-up is counted but nobody gets it.
    "wake-up-lost-to-timeout": ([(FUTEX, "        if out.is_some() {\n            return Err", "        if out.is_some() || true {\n            return Err")], "futex-"),
    "moved-and-forgotten": ([(FUTEX, "    WAITERS[line(to)].with(|w| w.extend(moving));", "    WAITERS[line(from)].with(|w| w.extend(moving));")], "futex-"),
    # The chosen thread blocks the signal, and the others sleep on.
    "not-chosen-again": ([(SIGNAL, "            p.sig.with(|s| s.retarget(p, more));\n", "")], "signal-process"),
    "stop-after-continue": ([(SIGNAL, "if self.continues != continues || self.stop.is_some()", "if self.stop.is_some()")], "signal-"),
    # The parent hears of the stop when it begins, not when all threads have stopped.
    "stop-told-too-early": ([(SIGNAL, "if self.threads.is_empty() || !self.threads.iter().all(|t| t.th().halted.load(SeqCst)) {", "if self.threads.is_empty() {")], "signal-stop"),
    # Any signal ends a wait that only death may end.
    "vfork-goes-on-early": ([(MOD, "Err(_) if signal::is_doomed(&t) => break None,", "Err(_) => break None,")], "process-vfork"),
}

ap = argparse.ArgumentParser()
ap.add_argument("names", nargs="*")
ap.add_argument("-j", type=int, default=2)
ap.add_argument("--seconds", type=float, default=2)
ap.add_argument("--smp", type=int, default=4)
a = ap.parse_args()
todo = a.names or list(MUTANTS)
work = tempfile.mkdtemp(prefix="mutants-")
lock, missed = threading.Lock(), []


def prepare(i):
    """A copy that shares nothing with the tree but what is only read."""
    top = os.path.join(work, str(i))
    os.makedirs(top)
    for n in os.listdir(TOP):
        if n in ("kernel", "Cargo.toml", "Cargo.lock", ".cargo", "rust-toolchain.toml", "mkimage", "boot", "target", "tests") or os.path.exists(os.path.join(TOP, n, "Cargo.toml")):
            src = os.path.join(TOP, n)
            if n == "tests":
                continue
            shutil.copytree(src, os.path.join(top, n), symlinks=True, ignore=shutil.ignore_patterns("lockcheck")) if os.path.isdir(src) else shutil.copy2(src, top)
    os.symlink(os.path.join(TOP, "targets"), os.path.join(top, "targets"))
    return top


def one(top, name):
    changes, case = MUTANTS[name]
    kept = {}
    for path, old, new in changes:
        path = os.path.join(top, path)
        text = open(path).read()
        kept.setdefault(path, text)
        if text.count(old) != 1:
            return "the place to change is there %d times: %r" % (text.count(old), old[:60])
        open(path, "w").write(text.replace(old, new))
    built = subprocess.run([os.path.join(top, "mkimage"), os.path.join(top, "x.img"), "64", "/bin/busybox=" + os.path.join(TOP, "targets/busybox")],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for path, text in kept.items():
        open(path, "w").write(text)
    if built.returncode:
        return "does not build:\n" + built.stdout.decode()[-1500:]
    kernel = os.path.join(top, "target/x86_64-unknown-none/release/ondol-kernel")
    ran = subprocess.run([sys.executable, os.path.join(HERE, "smpstress.py"), "--kernel", kernel, "--smp", str(a.smp), "--seconds", str(a.seconds),
                          "--rounds", "3", "--stop", "--timeout", "40", case], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = ran.stdout.decode(errors="replace")
    if ran.returncode == 0:
        return "NOT caught by " + case
    why = [line.strip() for line in out.split("\n") if "BAD" in line]
    return "", (why[1] if len(why) > 1 else why[0] if why else out[-300:])


def worker(i):
    top = prepare(i)
    while True:
        with lock:
            if not todo:
                return
            name = todo.pop(0)
        at = time.monotonic()
        got = one(top, name)
        good = isinstance(got, tuple)
        with lock:
            print("%s %-24s %3.0fs  %s" % ("caught" if good else "MISSED", name, time.monotonic() - at, got[1] if good else got), flush=True)
            if not good:
                missed.append(name)


crew = [threading.Thread(target=worker, args=(i,)) for i in range(a.j)]
for t in crew:
    t.start()
for t in crew:
    t.join()
shutil.rmtree(work)
print("all caught" if not missed else "MISSED: " + " ".join(missed))
sys.exit(bool(missed))
