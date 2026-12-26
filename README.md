# Ondol

A small, portable computer in one folder, for opening files you do not trust. No installation, no administrator rights, no QEMU, and no virtualization support in the BIOS.

- **Ondol Drop** opens a suspicious PDF, image or ZIP inside a disposable machine that has no network and no access to your files. Only pixels come out, and from these the host makes a clean copy (PDF or PNG). The machine is destroyed after every file.
- **`ondol`** is a Linux-compatible command line in the same kind of machine: `python3`, `git`, `sqlite3`, `tcc` and a shell, with snapshots that rewind in well under a second.
- Under both is an **x86_64 operating system written from scratch**. It runs Linux programs compiled by other people (`busybox`, CPython and `git` from Alpine, `sqlite3`, `redis`, `tcc`) without changing a byte of them. It uses no source code from other kernels and no OS framework.
- The machine is run by **Ondol's own engine**, an ordinary process that translates the guest's code. If the computer has KVM or the Windows Hypervisor Platform enabled *and* QEMU is present, that is used instead.

> **Status.** Everything below has been tested on Linux. The Windows version has only been run under Wine; the test for a real Windows 11 is in the bundle (`verify_windows_g17w.ps1`), and until it has passed there, treat the Windows version as untested.

## Quick start

You need Rust 1.97 or later, `nasm`, `gcc`, and for the Windows bundle `gcc-mingw-w64-x86-64`. Every crate is vendored, so a build needs no network.

```sh
rustup target add x86_64-unknown-none x86_64-unknown-linux-musl x86_64-pc-windows-gnu
git clone https://github.com/Perdume/Ondol
cd Ondol
./mkdist                 # dist/ondol-linux/, dist/ondol-win64/ and dist/ondol-win64-portable.zip
```

`./mkdist --linux` or `--windows` makes only one of them. The Linux bundle is three files that can be moved anywhere:

```sh
cd dist/ondol-linux
./ondol quarantine suspicious.pdf --out safe.pdf      # open it in a throwaway machine, keep only what it looks like
./ondol shell                                         # a shell in a machine of its own
./ondol run -- python3 -c 'print(6 * 7)'              # one command, with its input, output and exit code
./ondol up --mount ~/work                             # that folder, and nothing else, appears as /mnt/host
./ondol snap before && ./ondol rewind before          # keep the files as they are now, and go back to them
./ondol doctor                                        # what the machine runs on here, and why
```

On Windows, unpack `ondol-win64-portable.zip` and double-click `ondol.exe`, or run `.\ondol.exe drop --ui`.

### The bare system in QEMU

The system also boots by itself from a disk image, with its own boot loader. This needs `qemu-system-x86_64`.

Build a 256 MiB image and boot it with four cores:

```sh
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

## What keeps a bad file in

1. The host reads the file without interpreting it. The decoders for PDF, JPEG, PNG, WebP and ZIP exist only inside the guest.
2. In the guest, an unprivileged process with no capabilities, no network, 96 MiB of memory and a 64 MiB RAM disk decodes it.
3. That runs on Ondol's kernel, in a machine without a network device and without a shared folder.
4. The machine is a separate process. On Linux a seccomp filter leaves it nothing but the files and connections it already has; on Windows it runs at low integrity and cannot start programs.
5. Its answer is treated as hostile: a fixed header, at most 4096 x 4096 raw RGBA per page, and a strictly parsed report. The host writes the PDF or PNG itself.
6. Ten seconds after it began, whatever has not finished is killed.

No sandbox is perfect. Limits that are known are listed in [docs/ENGINE.md](docs/ENGINE.md), [docs/HOST.md](docs/HOST.md) and section 2 of [REDTEAM_AUDIT_v5.md](REDTEAM_AUDIT_v5.md).

## Limitations

- A safe copy is a picture. Its text cannot be selected or searched.
- Real hardware is not supported: the only drivers are for `virtio` devices, and there is no USB, Wi-Fi, sound or graphical desktop in the guest.
- The computer must be x86-64.
- `ondol.exe` is not signed, so Windows SmartScreen may ask before the first start.

## Architecture

```
Host     ondol            commands, the window of Ondol Drop (Windows), one background process per machine
         host/hostfs      /mnt/host: one folder, one path component at a time, no links
         host/engine      x86-64 to x86-64 translation, virtio devices, user-mode network
──────────────────────── virtio-console: CH0 commands and terminals, CH1 files, CH2 quarantine
Guest    ondold, ondol-cdr
User (ring 3)      busybox init → busybox sh → …, sqlite3
──────────────────────────────────── syscalls / faults / interrupts
System calls       syscall/          argument checks and errno per call, in the order Linux does them
Processes          proc/             ELF64 loader, fork/vfork/clone/execve/wait, signals, futexes, timers
Terminal, pipes    tty.rs pipe.rs    line editing, job control, 64 KB pipes and FIFOs
Files              vfs/              path lookup, fd tables, /dev, /proc, poll, record locks
File system        ../fs/            OFS, a custom format whose journal also covers file data;
                                     the kernel and the host tools share this code
Containers         proc/ vfs/ mm/    namespaces, memory cgroups, OverlayFS
Network            net/              TCP (smoltcp), UDP, ICMP, SYN cookies, bounded reassembly
Virtual memory     mm/               4-level page tables, demand paging, copy-on-write, mmap, swap,
                                     reclaim, frame and heap allocators
Scheduler          sched.rs sync.rs  fair, timer-preemptive, one run queue per core; spinlocks,
                                     wait queues, sleeping locks
Disk               drivers/          PCI, virtio-blk, virtio-net, virtio-console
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
| `host/` | The launcher `ondol`, its engine, the shared folder and the Windows window |
| `ondold/`, `cdr/`, `proto/` | The guest's side of the launcher, the quarantine decoders, and the frames both sides speak |
| `store/`, `launcher/`, `ab/`, `system/` | Packages, containers and signed A/B updates in the guest |
| `mkdist` | Builds the bundles that people get |
| `mkimage`, `tools/` | Disk image builder |
| `vendor/` | Crates of others, unchanged, with [the reason for each](vendor/README.md) |
| `targets/` to `targets_v5/` | Locked test binaries and sources, with their origin and build steps ([v1](targets/build/README.md), [v2](targets_v2/build/README.md)) |
| `verify_os*.py`, `verify_commercial.py` | Locked black-box verifiers |
| `nbd_adversary.py`, `net_adversary.py` | Locked. An NBD server that simulates power cuts by dropping, reordering or tearing unflushed writes, and a hostile network |
| `tests/` | All other tests |
| `refs/linux/` | Tools that build the real Linux image used as the reference for the verifiers and comparison tests. Not part of Ondol |
| `docs/` | Specifications |

The documents in `docs/` are written in Korean:

- **Kernel:** [boot](docs/BOOT.md), [memory](docs/MM.md), [processes](docs/PROC.md), [files](docs/VFS.md), [file system and disk](docs/FS.md), [shared mappings and page cache](docs/PAGECACHE.md), [Linux ABI](docs/ABI.md), [internal interfaces](docs/INTERFACES.md)
- **Launcher and quarantine:** [launcher](docs/HOST.md), [engine](docs/ENGINE.md), [guest side](docs/GUEST.md), [channels](docs/CHANNELS.md), [containers](docs/CONTAINERS.md), [updates](docs/UPDATE.md), [packages](docs/STORE.md)
- **Network and memory:** [network](docs/NET.md), [mounts](docs/MOUNTS.md), [swap and reclaim](docs/SWAP.md)
- **Multicore:** [design](docs/SMP.md), [core startup and scheduler](docs/SMP_BOOT.md), [TLB shootdown and threads](docs/SMP_PROC.md), [evidence that there is no big lock](docs/LOCKS.md)
- **Testing:** [verifier v1](docs/VERIFIER.md), [v2](docs/VERIFIER_V2.md), [v3](docs/VERIFIER_V3.md), [v4](docs/VERIFIER_V4.md), [v5](docs/VERIFIER_V5.md), [power-cut tests](docs/CRASH.md), [NBD power cuts](docs/NBD.md), [tcc in the guest](docs/TCC.md)
- **Project contracts:** [v1](docs/CONTRACT.md), [v2](docs/CONTRACT_V2.md), [v4](docs/CONTRACT_V4.md), [v5](docs/CONTRACT_V5.md)

## Verification

Each stage has a black-box verifier that was written, audited against deliberately broken systems, and locked before the work on that stage began. They measure speed as well, so run them on an otherwise idle machine.

| Command | What it checks |
|---|---|
| `python3 verify_commercial.py` | All five lock files, then every gate from G1 to G17-L, twice in a row from a fresh clone |
| `python3 verify_os_v5.py` | G16: start-up time, memory of four machines, snapshots, warm quarantine. G17-L: portability, terminals, shared folder, quarantine, forged answers, a hostile kernel attacking the engine, the Windows bundle |
| `python3 verify_os_v4.py` | G13: swap and reclaim. G14: kernel exploits. G15: containers and A/B updates |
| `python3 verify_os_v3.py` | G10 to G12: dynamic linking, the Linux ABI, networking under attack |
| `python3 verify_os_v2.py` | G6 to G9: four cores, shared mappings and SQLite WAL, power cuts, `tcc` compiling itself |
| `python3 verify_os.py` | G1 to G5: the basics |
| `verify_windows_g17w.ps1` (in the Windows bundle) | G17-W: what only a real Windows 11 can answer. On Linux it is always reported as `PENDING_WINDOWS_RUNNER` |

What each audit found is in [REDTEAM_AUDIT_v3.md](REDTEAM_AUDIT_v3.md), [v4](REDTEAM_AUDIT_v4.md) and [v5](REDTEAM_AUDIT_v5.md). Records of passing runs are in the `verification_report*.log` files. The commit IDs and paths in the first two of these, and those in the older documents, refer to the repository where Ondol was first developed.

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

Do not edit the files listed in `LOCKFILE.sha256` and `LOCKFILE_V2.sha256` to `LOCKFILE_V5.sha256`. Git does not keep read-only permissions, so make them read-only again after cloning:

```sh
awk '{print $2}' LOCKFILE*.sha256 | xargs chmod 444
```

## Third-party software

The binaries and sources under `targets/` to `targets_v5/` include BusyBox, SQLite, TinyCC, musl and packages of Alpine Linux, among them CPython and git. They run on Ondol and are not part of the kernel. `mkdist` puts some of them into the system image of the bundles. Each remains under its own license. Where each one came from is recorded in [targets/build/README.md](targets/build/README.md) and [targets_v2/build/README.md](targets_v2/build/README.md).

The crates in `vendor/` are under permissive licenses, whose texts are in the bundles at `/usr/share/licenses` of the guest. QEMU is not part of any bundle.

No open-source license has been chosen for Ondol's own code.
