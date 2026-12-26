# The attack programs of `verify_os_v4.py`

`build.sh [DIR]` builds `../guest/{mem,race,jail}.c` as static musl executables into `../bin`. The three
binaries are locked together with their sources in `LOCKFILE_V4.sha256`; the verifier uses them as they are.

| tool | version used |
|---|---|
| gcc | 13.3.0-6ubuntu2~24.04 |
| binutils | 2.42 |
| musl-tools, musl-dev | 1.2.4-2 |

The same versions give the same bytes: `./build.sh /tmp/again && sha256sum /tmp/again/* ../bin/*`.

* `mem`: fork with copy-on-write, `write()`/`read()` with buffers that are swapped out, shared mappings, the
  process that takes everything, and a watch that measures how fast its memory comes back.
* `race`: threads that change the arguments of system calls while another processor reads them, forged signal
  frames, what an ordinary user may not do, and system calls with `RFLAGS.AC` set.
* `jail`: a container runtime in one file (namespaces, overlayfs, `pivot_root`, cgroup v2), the ways out of a
  container, and floods of kernel objects.
