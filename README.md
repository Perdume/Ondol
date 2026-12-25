# Ondol

An x86_64 operating system written from scratch. It runs Linux programs compiled by other people (`busybox` from Alpine, `sqlite3` built from the sqlite.org source, `tcc` built from its official source) **without changing a single byte of them**, and its files and databases survive a reboot or a power cut in the middle of a write.

- The kernel and file system are written in Rust (`no_std`). The only external code in them is the TCP state machine of [smoltcp](vendor/README.md), unmodified and vendored. The boot loader is NASM assembly.
- It runs on several CPUs at once. There is no big kernel lock, and unmapping memory returns only after the other cores' TLBs have been flushed by IPI.
- Inside the guest, `tcc` compiles its own source, and the result is byte-for-byte identical to the one built on the host.
- It uses no source code from other kernels and no OS framework.
- A single disk image boots by itself. That image is both the `virtio-blk` disk and the root file system. There is no RAM disk, and QEMU's `-kernel` option is not used.

## Quick start

You need Rust 1.97 or later with the `x86_64-unknown-none` target, `nasm`, and `qemu-system-x86_64`. On Ubuntu:

```sh
sudo apt install nasm qemu-system-x86
rustup target add x86_64-unknown-none
```

Build a 256 MiB image and boot it with four cores:

```sh
git clone https://github.com/Perdume/Ondol
cd Ondol
./mkimage /tmp/ondol.img 256 /bin/busybox=targets/busybox /bin/sqlite3=targets/sqlite3
qemu-system-x86_64 -machine pc -cpu max -smp 4 -accel tcg,thread=multi -m 512M -nographic -no-reboot -nic none \
  -device virtio-blk-pci,drive=hd0 -drive file=/tmp/ondol.img,if=none,id=hd0,format=raw,cache=writeback
```

When the shell appears, install the command links and look around:

```sh
/bin/busybox --install -s /bin
ls -l /bin
sqlite3 /test.db "create table t(x); insert into t values (42); select * from t;"
poweroff -f
```

Use `poweroff -f` to shut down. Boot the same image again and your files are still there.

## Status and limitations

Ondol has only been run on QEMU's `pc` machine (tested with QEMU 8.2.2 using TCG, its software CPU emulation). It has not been run on real hardware.

- **Disk:** `virtio-blk` is the only disk driver, so it does not boot on real PCs or on virtual machines that do not offer a `virtio-blk` disk.
- **Not implemented:** networking, dynamic linking (`PT_INTERP`), multi-user login, extended attributes, and swap.

## Architecture

```
Disk: MBR → stage2 → kernel ELF → partition 1 (root file system)

User (ring 3)      busybox init → busybox sh → …, sqlite3
──────────────────────────────────── syscalls / faults / interrupts
System calls       syscall/          argument checks and errno per call, in the order Linux does them
Processes          proc/             ELF64 loader, fork/vfork/clone/execve/wait, signals, futexes, timers
Terminal, pipes    tty.rs pipe.rs    line editing, job control, 64 KB pipes and FIFOs
Files              vfs/              path lookup, fd tables, /dev, /proc, poll, record locks
File system        ../fs/            OFS, a custom format whose journal also covers file data;
                                     the kernel and the host tools share this code
Virtual memory     mm/               4-level page tables, demand paging, copy-on-write, mmap,
                                     frame and heap allocators
Scheduler          sched.rs sync.rs  fair, timer-preemptive, one run queue per core; spinlocks,
                                     wait queues, sleeping locks
Disk               drivers/          PCI, virtio-blk (legacy and modern), interrupt-driven completion
Machine            arch/             core startup, per-CPU data, traps, GDT/IDT/TSS, LAPIC/IOAPIC,
                                     PIT/TSC, serial, ACPI
```

Paths are relative to `kernel/src/`.

Rules the kernel keeps:

- **Isolation.** User code runs only in ring 3, with NX, WP, SMEP and SMAP enabled. The kernel never dereferences user addresses directly. It walks the page tables, pins the frame it finds, and reads or writes through that.
- **Parallel kernel.** Each data structure has its own lock. The locking order is in section 3 of [docs/SMP.md](docs/SMP.md). On a single core the kernel is not preempted and takes no interrupts, so a lock holder is never pushed aside.
- **Crash consistency.** Whenever the power fails, the file system is in the state left by the first *k* operations, for some *k*. Data and metadata both go through a checksummed redo log. Not only `fsync` but also create, delete and rename are on disk before they return.

`python3 tools/stats.py` lists the implemented system calls and counts the lines of code directly from the sources.

## Repository layout

| Path | Contents |
|---|---|
| `boot/` | Boot loader |
| `kernel/`, `fs/` | Kernel and file system crates |
| `mkimage`, `tools/` | Disk image builder |
| `targets/`, `targets_v2/` | Locked test binaries and sources, with their origin and build steps ([v1](targets/build/README.md), [v2](targets_v2/build/README.md)) |
| `verify_os.py`, `verify_os_v2.py` | Locked black-box verifiers |
| `nbd_adversary.py` | Locked NBD server that simulates power cuts by dropping, reordering or tearing unflushed writes |
| `tests/` | All other tests |
| `refs/linux/` | Tools that build the real Linux image used as the reference for the verifiers and comparison tests. Not part of Ondol |
| `docs/` | Specifications |

The documents in `docs/` are written in Korean:

- **Kernel:** [boot](docs/BOOT.md), [memory](docs/MM.md), [processes](docs/PROC.md), [files](docs/VFS.md), [file system and disk](docs/FS.md), [shared mappings and page cache](docs/PAGECACHE.md), [Linux ABI](docs/ABI.md), [internal interfaces](docs/INTERFACES.md)
- **Multicore:** [design](docs/SMP.md), [core startup and scheduler](docs/SMP_BOOT.md), [TLB shootdown and threads](docs/SMP_PROC.md), [evidence that there is no big lock](docs/LOCKS.md)
- **Testing:** [verifier v1](docs/VERIFIER.md), [verifier v2](docs/VERIFIER_V2.md), [power-cut tests](docs/CRASH.md), [NBD power cuts](docs/NBD.md), [tcc in the guest](docs/TCC.md)
- **Project contracts:** [v1](docs/CONTRACT.md), [v2](docs/CONTRACT_V2.md)

## Verification

Two black-box verifiers boot the image in QEMU and check it from the outside. They measure speed as well, so run them on an otherwise idle machine.

| Command | What it checks |
|---|---|
| `sha256sum -c LOCKFILE.sha256 LOCKFILE_V2.sha256` | The verifiers and target binaries are unchanged since they were locked, before the matching kernel work began |
| `python3 verify_os_v2.py` | Verifier v2, about 3 to 5 minutes: four cores (G6), shared mappings and SQLite WAL (G7), power cuts on a disk that drops unflushed writes (G8), `tcc` self-compilation (G9), and all v1 gates twice, once as written and once on four cores |
| `python3 verify_os.py` | Verifier v1, about 1 minute: gates G1 to G5 over six boots |
| `tests/v2/official.sh` | The official run: both lock files, v1 once, then v2 three times in a row. It needs a clean git working tree and overwrites `verification_report_v2.log` |

Records of three consecutive passing runs are in [verification_report.log](verification_report.log) (v1) and [verification_report_v2.log](verification_report_v2.log) (v2). The commit IDs and paths in these logs, and those in the documents, refer to the repository where Ondol was first developed.

<details>
<summary>More tests</summary>

| Command | What it checks |
|---|---|
| `python3 tests/abi/run.py -j 3` | Program output matches real Linux character for character |
| `python3 tests/smp/smpstress.py`, `python3 tests/smp/run.py` | About fifty multicore stress tests: TLB, futexes, threads, signals, process creation and exit, files |
| `python3 tests/sync/run.py`, `cargo run --release` in `tests/vfs-smp` | Locks, wait queues, frames, pipes and the VFS, using the unmodified kernel source on several real host cores |
| `python3 tests/tcc/run.py --smp 4`, `python3 tests/tcc/projects.py` | Self-compilation, and randomly generated C projects that must build to the same result in the guest and on the host |
| `python3 tests/v2/cuts.py --smp 4` | Repeated power cuts on a live kernel, looking for lost commits |
| `python3 tests/crash/run.py` | Records the order of disk writes, rebuilds the disk as if power failed between any two of them, recovers it, and compares it with the expected state |
| `python3 tests/stress/run.py` | The kernel survives memory exhaustion, fork storms, full pipes and random system calls |
| `python3 tests/kernel/run.py` | Kernel self-tests, including a correct panic for each deliberate kernel fault |
| `python3 tests/kernel/fuzz.py` | Whether a user program can stop or stall the kernel: 21 targeted attacks, plus random system calls, broken executables and random signal frames |
| `python3 tests/disk/run.py`, `python3 boot/test/run.py` | Disk driver and boot loader |
| `cargo test -p ondol-fs --release` | The file system on the host, with power cuts and random operations |
| `cargo test --release` in `tests/mm/host` and `tests/vfs-host` | Virtual memory and file-lock logic on the host |

`tests/abi`, `tests/stress` and `tests/kernel` accept `--smp 4 --mem 512M`.

</details>

## Locked files

Do not edit the files listed in `LOCKFILE.sha256` and `LOCKFILE_V2.sha256`. Git does not keep read-only permissions, so make them read-only again after cloning:

```sh
awk '{print $2}' LOCKFILE.sha256 LOCKFILE_V2.sha256 | xargs chmod 444
```

## Third-party software

The binaries and sources under `targets/` and `targets_v2/` include BusyBox, SQLite, TinyCC and musl. They are test programs that run on Ondol, not part of the kernel, and each remains under its own license. Where each one came from is recorded in [targets/build/README.md](targets/build/README.md) and [targets_v2/build/README.md](targets_v2/build/README.md).

No open-source license has been chosen for Ondol's own code.
