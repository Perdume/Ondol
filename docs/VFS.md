# VFS와 파일 시스콜 설계 (VFS 스레드)

ABI.md 6.3절이 "무엇을"이면 이 문서는 "어떻게"다. 잠금 전에는 글로만 둔다. 커널 코드는 잠금 알림 뒤에 쓴다.
정답은 진짜 리눅스에서 뽑았다: `tests/abi/vfs/vfs_*.c`와 그 출력 `tests/abi/expected/vfs/*.txt`(약 700줄). **이 출력과 바이트까지 같으면 끝이다.** `tests/abi/run.py 'vfs/*'`가 견준다. 아래에서 "정답 파일"은 이것을 말한다.

## 1. 파일과 맡은 일
| 자리 | 하는 일 |
|---|---|
| `vfs/mod.rs` | `init`, `shutdown`, `shrink`, `tick`, `fs()` 잠금 도우미, 미룬 닫기 |
| `vfs/inode.rs` | `Inode`, inode 표, `Stat` |
| `vfs/path.rs` | 경로 찾기, 마운트 표, 권한 검사, `open_exec`, `getcwd` |
| `vfs/file.rs` | `File` 트레이트, `RegFile`, `DirFile`, `PathFile`, `NodeFile` |
| `vfs/fdtable.rs` | `FdTable`, `FsCtx` |
| `vfs/lock.rs` | 레코드 락, OFD 락, flock. 구간 계산은 커널에 기대지 않는 순수 함수로 두어 호스트에서 시험 |
| `vfs/dev.rs` | null, zero, full, random, urandom |
| `vfs/proc.rs` | procfs |
| `vfs/poll.rs` | poll, ppoll, select, pselect6 |
| `syscall/file.rs` | 인자 읽기와 errno 순서만. 일은 위에 맡김 |

## 2. 다른 조각과 맞닿는 모양

### 2.1 주는 것
```rust
pub trait File {                                    // 열린 파일 하나(리눅스의 open file description)
    fn status(&self) -> &Status;                    // 필수. 접근 모드 + O_APPEND|O_NONBLOCK|O_SYNC.. (Cell<u32>)
    fn stat(&self) -> Res<Stat>;                    // 필수. fstat
    fn read(&self, u: &mut Uio) -> Res;             // 기본 EINVAL
    fn write(&self, u: &mut Uio) -> Res;            // 기본 EINVAL
    fn pread(&self, u: &mut Uio, off: u64) -> Res;  // 기본 ESPIPE
    fn pwrite(&self, u: &mut Uio, off: u64) -> Res; // 기본 ESPIPE
    fn seek(&self, off: i64, whence: u32) -> Res<u64>; // 기본 ESPIPE
    fn poll(&self) -> u32;                          // 기본 IN|OUT|RDNORM|WRNORM. 걸러내지 않은 상태 전부
    fn ioctl(&self, cmd: u32, arg: u64) -> Res;     // 기본 ENOTTY
    fn inode(&self) -> Option<&Rc<Inode>>;          // 기본 None
    fn reopen(&self, flags: u32) -> Res<Rc<dyn File>>; // /proc/PID/fd/N을 열 때. 기본 ENXIO
    fn label(&self) -> String;                      // /proc/PID/fd/N의 링크 글자. 기본 "anon_inode:[file]"
}
```
- `read`/`write`가 불릴 때 접근 모드(EBADF)와 길이 0(바로 0)은 이미 걸렀다. 구현은 `status().nonblock()`만 본다.
- 버릴 때 할 일(파이프 끝 닫기 등)은 구현체의 `Drop`. **`Drop`은 잠자지 않는다.**
- tty와 이름 있는 FIFO는 `NodeFile { inode, inner }`가 감싸서 `stat`은 디스크 노드 것을, 나머지는 `inner`를 쓴다. 그래서 `tty::open`이 준 File은 `stat`에 아무 값이나 줘도 된다.

```rust
pub struct FdTable;                                  // Process.files: KCell<Rc<FdTable>>. 안에 KCell이 있어 &self로 씀
impl FdTable {
    pub fn new() -> Rc<Self>;  pub fn clone_for_fork(&self) -> Rc<Self>;  pub fn close_on_exec(&self);
    pub fn get(&self, fd: i32) -> Res<Rc<dyn File>>;                     // 없으면 EBADF
    pub fn install(&self, f: Rc<dyn File>, cloexec: bool) -> Res<i32>;   // 가장 낮은 빈 칸. EMFILE
    pub fn install_pair(&self, a, b, cloexec) -> Res<(i32, i32)>;        // pipe용. 둘 다 되거나 둘 다 안 됨
    pub fn close(&self, fd: i32) -> Res<()>;  pub fn list(&self) -> Vec<(i32, Rc<dyn File>)>;
}   // Drop: 모두 닫음. 레코드 락도 풀림. 그래서 exit는 Rc를 버리기만 하면 된다
#[derive(Clone)] pub struct FsCtx { pub root: Rc<Inode>, pub cwd: Rc<Inode>, pub umask: u32 }  // Process.fs: Rc<KCell<FsCtx>> (CLONE_FS면 Rc 복사)
pub fn open_exec(ctx: &FsCtx, path: &[u8]) -> Res<Rc<Inode>>;            // 보통 파일·실행 비트 검사까지. 폴더와 비실행은 EACCES
pub fn open_console() -> Res<Rc<dyn File>>;                              // PID 1의 0, 1, 2
impl Inode { pub fn read_at(&self, off: u64, &mut [u8]) -> Res; pub fn size(&self) -> u64; pub fn page(&self, idx: u64) -> Res<Option<Frame>> /* 구멍 Ok(None), 파일 끝 너머 Err(ENXIO). 같은 fs 락 안에서 판정 */;
             pub fn map_shared(&self, idx) -> Res<Frame>; pub fn unmap_shared(&self, idx, &Frame); pub fn map_kind(&self) -> MapKind /*File, Zero(/dev/zero는 Anon으로), No(ENODEV)*/;
             pub fn path(&self) -> String /* /proc/PID/{exe,maps}. 지워졌으면 " (deleted)" */; pub fn id(&self) -> (u64 dev, u64 ino); }
```

### 2.2 바라는 것
| 누구 | 무엇 | 까닭 |
|---|---|---|
| 가상 메모리(받아들임, MM.md 1.3절) | `Uio::put(&mut self, &[u8]) -> Res<usize>`, `Uio::fill(&mut self, &mut [u8]) -> Res<usize>` | procfs, 장치, getdents처럼 커널 버퍼에서 바로 옮길 때 |
| 가상 메모리(받아들임) | `Uio::kernel(Vec<(Frame, usize off, usize len)>)` | `sendfile`, `copy_file_range`: 파일 프레임을 파이프·tty·파일의 `write`에 그대로 준다 |
| 시스콜 | `tty::open(major, minor, flags)` | O_NOCTTY와 O_NONBLOCK을 봐야 함 |
| 시스콜 | `pipe::FifoSlot`(Default)과 `pipe::open_fifo(&FifoSlot, flags) -> Res<Rc<dyn File>>` | 이름 있는 FIFO. 슬롯은 `Inode`가 들고 있음. 상대를 기다리는 규칙과 ENXIO는 여기서 |
| 시스콜 | `proc::fatal_pending() -> bool` | 큰 파일 읽기·쓰기는 죽는 시그널에만 끊긴다. `signal_pending`으로 끊으면 SIGCHLD에도 짧은 쓰기가 생김 |
| 시스콜 | 디스패치가 시스콜마다 끝에 `vfs::tick()` | 미룬 닫기 처리와 1초 커밋 |
| 총괄(받아들임) | 커널 태스크 하나: `sched::spawn_kernel(name, fn() -> !)` | 모두 잠든 동안에도 1초마다 `vfs::tick()`. 없으면 프롬프트에 가만히 있을 때 `echo > f`가 디스크에 안 내려감 |
| 파일시스템(받아들임) | `cached_pages()`, `dirty_pages()`, `lookup -> (Ino, kind)` | MemAvailable = 남은 프레임 + (cached - dirty). 경로 찾기에서 종류를 공짜로 앎 |
| 부트로더 | 빈 폴더 `/proc`, 링크 `/dev/fd → /proc/self/fd`, `/dev/stdin,stdout,stderr → /proc/self/fd/0,1,2` | ash의 `<(...)`가 `/dev/fd/N`을 연다 |

## 3. 정한 것과 까닭

1. **이름 캐시(dentry)를 두지 않는다.** 폴더 찾기는 ondol-fs의 캐시된 블록을 훑는 것으로 충분하고(`/bin` 400개가 27블록), 캐시가 없으면 낡은 이름도 없다. 경로 찾기 한 번은 `fs()` 락을 한 번 잡고 끝까지 간다. 그래서 rename과 섞이지 않는다.
2. **중간 폴더는 번호로만 지난다.** 락을 쥐고 있는 동안 번호가 재사용되지 않으므로 `Rc<Inode>`는 마지막 것만 만든다.
3. **inode 표**: `BTreeMap<(dev, ino), Weak<Inode>>`. 넣기는 `fs()` 락을 쥔 채로만 하고, 같은 락 안에서 `open(ino)`까지 부른다. 같은 파일은 늘 같은 `Rc`라서 락, FIFO, 매핑이 한곳에 모인다.
4. **닫기는 미룬다.** `Inode::drop`은 `close(ino)`를 부르지 않고 번호를 목록에 넣기만 한다(목록에 넣는 칸은 만들 때 미리 잡음). 다음 `fs()` 잠금 때, 또는 `tick()`에서 처리한다. 그래서 `Rc<Inode>`는 어디서 버려도 되고, 인터럽트 근처나 `KCell` 안에서 디스크 락을 기다리는 일이 없다. 닫기를 미루는 사이 같은 파일을 다시 열면 열린 수가 2가 됐다가 1이 될 뿐이다.
5. **getcwd와 링크 글자는 그때그때 계산한다.** 폴더는 `..`을 따라 올라가며 부모에서 자기 이름을 찾는다. 파일은 `Inode`가 마지막 (부모, 이름)을 기억하고 rename·unlink가 고친다. 그래서 위쪽 폴더 이름이 바뀌어도 맞다(정답 `cwd after rename`, `fd after rename`, `fd deleted`).
6. **락 순서**: `Inode.wlock`(쓰기 한 건 전체, 덧붙이기가 안 섞이게) 또는 `RegFile.pos` → 유저 페이지 고정 → `fs()` → 복사. 폴트 길은 `fs()`만 잡으므로 돌지 않는다. `wlock` 둘을 함께 잡는 일은 없다(copy_file_range도 한쪽은 읽기).
7. **레코드 락의 주인은 `FdTable`의 고유 번호**다. fork는 새 번호라 물려받지 않고, CLONE_FILES 스레드는 함께 쓰고, exec는 그대로 간다. pid는 F_GETLK의 `l_pid`에만 쓴다. vfork 자식이 fd를 닫아도 부모 락이 풀리지 않는다.
8. `/proc`은 마운트 표의 한 줄이다. 디스크 폴더 번호 → procfs 뿌리. `mount -t proc`과 `umount`도 이 표만 고친다.

## 4. 경로 찾기

`walk(ctx, dirfd, path, how) -> Found { parent, last: Name|Dot|DotDot|Root, slash: bool, target: Option<Node> }`

- 글자 읽기: 4,096바이트 안에 NUL이 없으면 ENAMETOOLONG, 빈 글자는 ENOENT(AT_EMPTY_PATH만 예외), 못 읽으면 EFAULT.
- 시작: 절대 경로는 root(dirfd를 보지도 않음). 아니면 AT_FDCWD는 cwd, 그 밖에는 dirfd(없으면 EBADF, 폴더가 아니면 ENOTDIR).
- 조각마다: 폴더인지(ENOTDIR) → x 권한(EACCES) → 길이 255(ENAMETOOLONG) → `.` `..` → 찾기 → 마운트 넘기 → 심볼릭 링크면 따라감(한 번의 walk에서 40번 넘으면 ELOOP).
- 마지막 조각은 `how.follow`이거나 뒤에 `/`가 있으면 따라간다. `/`가 있는데 폴더가 아니면 ENOTDIR.
- 이름을 만드는 호출(mkdir 말고)에서 새 이름 뒤 `/`는 ENOENT, open(O_CREAT)은 EISDIR. 있으면 EEXIST가 먼저다(`mkdir .`, `mkdir /`, `symlink x .`도 EEXIST).
- 지우기: rmdir의 `.`은 EINVAL, `..`은 ENOTEMPTY, 루트와 마운트 자리는 EBUSY. unlink의 `.` `..` `d/`는 EISDIR, `f/`와 `링크/`는 ENOTDIR.
- rename: 양쪽 마지막 조각이 이름이 아니면 EBUSY. 파일인데 어느 쪽이든 `/`가 있으면 ENOTDIR. 다른 마운트면 EXDEV. 나머지(EINVAL, ENOTEMPTY, EISDIR, ENOTDIR, 같은 inode면 아무 일 없음)는 ondol-fs가 판정하되, 정답과 다르면 여기서 먼저 막는다.
- 권한: 유효 uid 0은 읽기·쓰기·폴더 x가 늘 되고, 파일 x는 실행 비트가 하나라도 있어야 한다. 그 밖의 uid는 주인/그룹/남 순서로 한 칸만 본다. sticky 폴더의 지우기·rename도 본다. `access`는 실제 uid, `faccessat2(AT_EACCESS)`는 유효 uid.

## 5. 열기와 입출력

**open 순서**: 플래그 검사 → EMFILE을 먼저 확인(꽉 찼는데 파일만 생기는 일을 막음, 정답 `not created`) → walk → 있음/없음 판정 → 종류별 열기 → O_TRUNC → fd 넣기.
- `O_CREAT|O_DIRECTORY` EINVAL. O_CREAT에 있는 폴더 EISDIR(EXCL이면 EEXIST). 폴더를 쓰기·O_TRUNC로 열면 EISDIR. O_NOFOLLOW에 링크면 ELOOP(O_DIRECTORY도 있으면 ENOTDIR, O_PATH면 링크 자체를 엶). O_CREAT가 끊긴 링크를 만나면 그 대상을 만든다.
- O_TMPFILE은 EOPNOTSUPP(쓰기 모드가 아니면 EINVAL), O_DIRECT는 EINVAL.
- 새 파일은 `mode & ~umask & 07777`. 방금 만든 파일은 모드 0이어도 이번 열기는 된다.
- F_GETFL은 접근 모드와 상태 플래그에 O_LARGEFILE(0x8000)을 더해 돌려준다(O_PATH 제외). O_CREAT·EXCL·TRUNC·NOCTTY·CLOEXEC은 빠진다. O_DIRECTORY·O_NOFOLLOW는 남는다.
- 종류: 보통 파일 `RegFile`, 폴더 `DirFile`, 문자 장치는 (1,3)(1,5)(1,7)(1,8)(1,9)는 dev.rs, major 4와 5는 `tty::open`, 나머지와 블록 장치는 ENXIO, FIFO는 `pipe::open_fifo`, 소켓은 ENXIO, O_PATH는 `PathFile`(fstat, *at의 dirfd, fchdir, dup, F_GETFL만 되고 나머지 EBADF).

**읽기**: 위치 락 → [유저 조각 최대 16개 고정 → `fs()` → 조각마다 `read` → 락 놓음] 되풀이. 이미 옮긴 것이 있으면 EFAULT여도 그 수를 돌려준다. 위치는 옮긴 만큼만 움직인다. 끝 너머와 구멍은 0.
**쓰기**: `wlock` → O_APPEND면 락을 쥔 채 크기를 읽어 그 자리(pwrite도 덧붙임, 정답 `append pwrite`) → 같은 되풀이 → O_SYNC·O_DSYNC면 `fsync(ino)`. RLIMIT_FSIZE를 넘으면 SIGXFSZ와 EFBIG. 공간이 모자라면 쓴 만큼, 하나도 못 썼으면 ENOSPC.
- 음수 자리 EINVAL, `iovcnt` 0은 0, 1024 초과·음수는 EINVAL, iov 길이가 음수면 EINVAL. 한 번에 0x7ffff000바이트까지.
- lseek: SET CUR END DATA HOLE. DATA는 그대로, HOLE은 파일 끝(구멍을 따로 알리지 않는 것도 규격에 맞음), 끝 너머 DATA·HOLE은 ENXIO. 폴더의 위치는 쿠키다.
- ftruncate: 쓰기로 안 열렸거나 보통 파일이 아니면 EINVAL. truncate는 폴더 EISDIR. 줄이는 길(ftruncate, truncate, O_TRUNC)은 하나의 `Inode::truncate`로 모으고, fs 락을 놓은 뒤 `mm::space::truncated(&inode, new_len)`을 부른다(매핑 떼기와 SIGBUS는 가상 메모리 쪽).
- sendfile: 입력은 보통 파일만(아니면 EINVAL), 출력이 O_APPEND면 EINVAL, 출력은 아무 File. 입력의 `page(idx)` 프레임(구멍은 0 페이지)을 `Uio::kernel`로 넘긴다. 파이프가 막혀도 fs 락을 쥐고 있지 않다. 이미 보낸 것이 있으면 시그널에도 그 수를 돌려준다.
- fallocate 모드 0과 KEEP_SIZE. ondol-fs가 미리 잡기를 하지 않으므로 모드 0은 남은 공간을 확인하고 크기만 늘린다. 그 밖의 모드 EOPNOTSUPP.
- fsync·fdatasync: 디스크 파일과 폴더만. 나머지 EINVAL. `sync`, `syncfs`는 전체 커밋.
- ioctl 공통(File에 묻기 전): FIOCLEX, FIONCLEX(fd), FIONBIO(상태), 보통 파일의 FIONREAD = 크기 - 위치.
- getdents64: ondol-fs `readdir`를 커널 버퍼에 담고 락을 놓은 뒤 복사. 하나도 못 담으면 EINVAL, 지워진 폴더 ENOENT, 파일 ENOTDIR. 옛 `getdents`(78)도 같은 길.
- statx(332), faccessat2(439), fchmodat2(452), close_range(436), openat2(437, resolve 0만), preadv2/pwritev2(327, 328, 플래그 0·DSYNC·SYNC·APPEND)도 준다. xattr 계열은 EOPNOTSUPP. 다만 기계의 주인은 `lgetxattr`과 `lsetxattr`로 `trusted.overlay.opaque`를 읽고 붙일 수 있다(층을 베낄 때). epoll, inotify, eventfd, splice는 ENOSYS.
- st_dev는 루트 254:1, procfs 0:4, 파이프 0:5. blksize 4096. utime 계열은 UTIME_NOW, UTIME_OMIT과 권한(주인이거나 root, 지금 시각이면 쓰기 권한도 됨).

## 6. fd 표
`Vec<Option<{ file, cloexec }>>`. 가장 낮은 빈 칸을 준다. 한도는 부르는 프로세스의 RLIMIT_NOFILE. 표를 고친 뒤 옛 `Rc`는 **`KCell` 빌림 밖에서** 버린다.
- close: 칸을 비움 → `lock::drop_owner(inode, 표 번호)` → Rc 버림. dup2가 덮은 fd도 같다. close는 fsync를 하지 않고 늘 0이다.
- dup2 같은 fd는 그대로(없으면 EBADF), dup3은 EINVAL. 한도 밖 새 fd는 EBADF. F_DUPFD의 최솟값이 한도 밖이면 EINVAL. close_range는 CLOEXEC(4)과 UNSHARE(2).

## 7. 락
`Inode.locks: Vec<Range { start, end(포함), kind, owner: Posix(표 번호, pid) | Ofd(파일 번호) }>`, 시작 순서. 구간 계산(놓기, 바꾸기, 쪼개기, 합치기, 부딪힘 찾기)은 순수 함수이고 호스트에서 바이트 배열 모형과 무작위로 견준다.
- 길이 0은 끝까지(i64::MAX), 음수 길이는 `[start+len, start-1]`, 시작이 음수가 되면 EINVAL, 넘치면 EOVERFLOW. RDLCK는 읽기로, WRLCK는 쓰기로 연 fd여야 한다(EBADF). 부딪히면 EAGAIN.
- F_GETLK는 부딪히는 것 가운데 시작이 가장 앞인 것, 없으면 `l_type`만 F_UNLCK로 고친다. OFD면 l_pid -1. OFD 명령에 l_pid가 0이 아니면 EINVAL.
- F_SETLKW: `Inode.lock_wait`에서 `sleep_int`. 자기 전에 "주인 → 기다리는 상대" 그래프를 따라가 자기에게 돌아오면 EDEADLK. 시그널이면 ERESTARTSYS. 락이 풀리거나 줄 때마다 모두 깨운다.
- flock은 열린 파일 번호가 주인. 종류를 바꾸다 실패하면 원래 락도 잃는다(리눅스와 같음, 정답 `dup holds`). fcntl 락과는 서로 모른다.

## 8. poll과 select
상태는 `File::poll()`로 묻고, 잠은 `sched::POLL` 하나에서 잔다: 모두 묻기 → 있으면 반환 → `proc::deadline`까지 `sleep_int` → 다시. 깨어난 까닭이 시그널이면 `ERESTART_BLOCK`. 커널에 선점이 없어 "묻기 → 잠" 사이에 놓치지 않는다. fd가 1,024개라 한꺼번에 깨워도 값이 싸다.
- 결과 = 상태 & (events | ERR | HUP | NVAL). 음수 fd는 0. 닫힌 fd는 POLLNVAL. nfds > RLIMIT_NOFILE은 EINVAL.
- select: 읽기 = IN|RDNORM|HUP|ERR, 쓰기 = OUT|WRNORM|ERR, 예외 = PRI. 닫힌 fd가 하나라도 있으면 EBADF. 남은 시간을 되돌려 쓴다. pselect6의 여섯째 인자는 `{마스크 주소, 크기}`.
- ppoll, pselect6: 크기 8이 아니면 EINVAL → `proc::temp_sigmask`.

## 9. procfs
열 때가 아니라 **위치 0에서 읽을 때마다** 내용을 만들어 File에 담는다. 그래서 되감아 읽으면 새 값이 나오고(top) 한 바이트씩 읽어도 앞뒤가 맞다. 크기는 0으로 보인다. 지어낸 값은 넣지 않는다: 모르는 칸은 0.

뿌리: `meminfo uptime loadavg stat mounts version cpuinfo filesystems cmdline devices swaps partitions diskstats vmstat interrupts self sys/kernel/{hostname,ostype,osrelease,pid_max}`과 pid 폴더.
`[pid]/`: `stat`(52칸) `status statm cmdline comm maps smaps environ exe cwd root fd/ task/ mounts limits`. `task/TID/`도 같은 파일. `smaps`는 pmap용.
- `meminfo`: MemTotal, MemFree(= 남은 프레임), MemAvailable(= 남은 프레임 + cached - dirty), Buffers 0, Cached, SwapCached, Dirty, Shmem, SReclaimable, SwapTotal, SwapFree. 단위 kB.
- `mounts`: `/dev/vda1 / ondolfs rw,dirsync 0 0`, `proc /proc proc rw 0 0`. busybox df가 이것과 statfs를 쓴다.
- `stat`의 comm은 괄호, 상태 글자는 `proc::state_char`. 시간은 1/100초. 끝난 pid는 ENOENT, 읽는 도중 사라지면 ESRCH. 좀비는 cmdline이 비고 exe·cwd는 ENOENT.
- `fd/N`, `exe`, `cwd`, `root`는 마법 링크: readlink는 글자를 주고, 따라가면 글자를 거치지 않고 그 파일로 간다(지워진 파일도 열림). open은 `File::reopen`이라 위치가 새로 시작한다. 다른 사용자의 것은 root만.
- 쓰기로 여는 것은 권한만 보고, 쓰면 EIO. 만들기 ENOENT, 지우기 EPERM.

## 10. 켜고 끄기
`init`: `drivers::root_disk()` 마운트(복구 결과를 한 줄 찍음, 실패하면 패닉) → inode 표 → `/proc` 마운트(폴더가 없으면 만듦) → 1초마다 `tick()`을 부르는 커널 태스크 `flush`를 띄움.
`shutdown`: 미룬 닫기 → `unmount()`. 뒤의 파일 연산은 EROFS. `shrink(n)`: `fs().shrink(n)`. fs 락을 쥔 태스크는 부르지 않는다.

## 11. 만드는 순서와 시험
한 단계가 끝날 때마다 경고 0개로 빌드하고 정답과 견준 뒤 커밋한다.

| 단계 | 내용 | 끝난 것으로 보는 시험 |
|---|---|---|
| 1 | `lock.rs`의 구간 계산(순수) | 호스트: 바이트 배열 모형과 무작위 10만 번 |
| 2 | File, FdTable, FsCtx, inode 표, 경로 찾기, open/read/write/close/stat, 장치, `open_exec` | init이 셸까지 뜸 |
| 3 | 이름을 바꾸는 시스콜, *at, 시각, 권한, getdents, getcwd | `vfs_path`, `vfs_dir` |
| 4 | dup, fcntl, close_range, 벡터 입출력, truncate, sendfile, fallocate, O_PATH | `vfs_fd`, `vfs_io` |
| 5 | 레코드 락, OFD, flock | `vfs_lock` |
| 6 | poll, select | `vfs_poll` |
| 7 | procfs | `vfs_dev`, 그리고 `ps top free df mount uptime pidof lsof fuser pstree pmap` |
| 8 | 누수: 시험 프로그램마다 되풀이해 돌리고 빈 쪽과 캐시의 합, inode 표 크기, 힙 바이트가 처음과 같은지 | 시험 프로그램 143개를 10번씩: 모두 0 |

**시험이 놓치기 쉬운 것**(그래서 따로 본다)
1. 메모리가 모자란 채 큰 파일 읽기: ENOMEM이나 짧은 읽기지, 멈추거나 패닉하지 않아야 한다.
2. 디스크가 꽉 찬 채 쓰기·만들기·지우기: ENOSPC 뒤에도 지우면 다시 쓸 수 있어야 한다.
3. 막힌 파이프로 sendfile 하는 동안 다른 프로세스의 파일 쓰기: 서로 막지 않아야 한다.
4. 열린 채 지운 파일을 여러 프로세스가 나눠 쥐고 차례로 끝남: 마지막에서만 공간이 돌아와야 한다.
5. 서로 다른 두 프로세스가 같은 파일에 `>>`로 동시에 쓰기: 줄이 섞이거나 사라지지 않아야 한다.

모두 돌려 보았다: 메모리 48MB에서 40MB 파일 읽기·정렬·tar·sqlite3와 메모리를 끝없이 쓰는 프로그램, 24MB 디스크를 여덟 번 채웠다 비우기, 나머지 셋은 C 프로그램으로 세 번씩. 무작위 파일 작업(`fsfuzz`) 120벌은 메모리 256MB와 40MB에서 리눅스와 같다. 지운 디렉터리의 이름 자리는 디렉터리가 지워질 때까지 남으므로, 파일을 다 지워도 빈 블록이 조금 덜 돌아온다(ext4와 같다).
