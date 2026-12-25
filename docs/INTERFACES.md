# Ondol 커널 안쪽 인터페이스 v1 (총괄)

잠금 전에는 **명세**다. 잠금 알림이 오면 이 모양대로 짠다. 자기 조각 안쪽은 자유, 경계의 이름과 뜻만 지킨다.
바꿔야 하면 바꾸고 이 파일 끝의 "바뀐 것"에 한 줄 적은 뒤 상대 스레드에 알린다.

## 1. 조각과 맡은 스레드
| 조각 | 자리 | 맡음 |
|---|---|---|
| 뼈대: 진입, GDT/IDT/TSS, 트랩, PIC, 시간, UART, ACPI 끄기, 프레임, 힙, 페이지 테이블, 스케줄러, 대기열, 락 | `kernel/src/{main,arch/,mm/{frame,heap,paging}.rs,sched.rs,sync.rs,errno.rs}` | 총괄 |
| 주소 공간: VMA, 요구 페이징, COW, mmap/munmap/mprotect/mremap/brk/msync/madvise, 유저 복사 | `kernel/src/mm/{space,user}.rs`, `kernel/src/syscall/mem.rs` | 가상 메모리 스레드 |
| 프로세스: ELF, 초기 스택, fork/vfork/clone/execve/wait4/exit, 시그널, 세션·작업 제어, futex, 시간 시스콜, 디스패치 표 | `kernel/src/proc/`, `kernel/src/syscall/{mod,proc,signal,time,misc}.rs` | 시스콜 스레드 |
| tty 줄 규율과 콘솔, 파이프 | `kernel/src/{tty,pipe}.rs` | 시스콜 스레드 |
| VFS: 경로 찾기, 열린 파일, fd 표, 파일 시스콜, 장치 파일, procfs, poll/select | `kernel/src/vfs/`, `kernel/src/syscall/file.rs` | VFS 스레드 |
| 디스크 파일시스템 크레이트, virtio-blk, PCI | `fs/`, `kernel/src/drivers/` | 파일시스템 스레드 |
| 부트로더(NASM), `mkimage`, `tools/`(mkimage, fsck) | `boot/`, `tools/`, `mkimage` | 부트로더 스레드(바이너리 스레드가 이어서) |
| 크래시 시험(쓰기 기록을 모든 지점에서 되살리기), 독립 fsck, 스트레스 | `tests/crash/` | 검증기 스레드가 이어서 |
| 유저 대조 시험(같은 musl 프로그램을 진짜 리눅스와 Ondol에서 돌려 견줌) | `tests/abi/` | 대조 시험 스레드 |

Cargo: `apps/ondol/Cargo.toml`이 따로 선 작업공간(`members = ["fs", "kernel", "tools"]`). 커널 타깃은 `x86_64-unknown-none`(softfloat이라 커널은 SSE를 쓰지 않음), fs와 tools는 호스트에서도 빌드. 외부 크레이트 0개. 경고 0개. `todo!()`나 거짓 성공을 돌려주는 시스콜 금지: 모르는 시스콜은 `-ENOSYS`와 debugcon 한 줄.
코드 주석은 영어, 문서와 커밋 메시지는 한국어. `unsafe`마다 `// SAFETY:` 한 줄.

## 2. 실행 모델
- CPU 하나. **커널 안에서는 선점 없음, 인터럽트도 꺼짐(IF=0).** 유저 모드와 idle(`sti; hlt`)에서만 인터럽트가 들어온다. 그래서 인터럽트 처리기와 커널 코드가 겹치지 않는다.
- 다른 태스크로 넘어가는 곳은 잠자는 함수(`WaitQueue::sleep*`, `SleepMutex::lock`, 디스크 읽기)뿐이다. 잠잘 수 있는 함수를 부를 때 `KCell` 빌림을 쥐고 있으면 안 된다(실행 중 검사로 패닉).
- 유저 메모리는 커널이 유저 주소로 직접 건드리지 않는다. 항상 페이지 테이블을 걸어 프레임을 고정하고 직접 매핑으로 복사한다. SMEP/SMAP/WP/NX는 있으면 항상 켠다(STAC 안 씀).
- 유저 페이지를 고정(`pin`)하면 폴트가 날 수 있고 폴트는 파일시스템 락을 잡을 수 있다. **그래서 순서는 언제나 "유저 페이지 고정 → 파일시스템 락 → 복사"**. 락을 쥔 채 유저 메모리를 건드리지 않는다.

## 3. 주소 배치
```
유저      0x0000_0000_0001_0000 .. 0x0000_7fff_ffff_f000   (스택 꼭대기 0x7fff_ffff_e000 아래 무작위, mmap은 위에서 아래로)
직접매핑  0xffff_8000_0000_0000 + pa   (RAM 전체, 2MB 페이지, NX, RW. MMIO는 별도)
MMIO      0xffff_c000_0000_0000 ..     (uncached, arch::mmio_map(pa, len) -> va)
커널스택  0xffff_d000_0000_0000 ..     (태스크마다 32KB + 아래에 안 매핑한 가드 페이지)
커널      0xffff_ffff_8020_0000 ..     (물리 0x20_0000에 적재, .text RX / .rodata R / .data RW, W^X)
```

## 4. 부트로더 → 커널
- 이미지: LBA 0 = MBR(부트 코드 + 파티션 표 + 0x55AA), LBA 1.. = stage2, LBA 64 = 커널 머리(512바이트), 이어서 커널 평탄 이미지, 파티션 1(형식 0x7f) = 파일시스템(4096바이트 정렬, 디스크 끝까지). 커널은 MBR 파티션 표로 파일시스템 자리를 찾는다.
- 커널 머리(리틀 엔디언): `"ONDOLKRN"`, u64 entry_va, u64 load_pa(0x200000), u64 file_bytes, u64 mem_bytes(뒤쪽은 0으로 채움), u32 이미지 CRC32. stage2가 CRC를 확인하고 틀리면 시리얼에 `KERNEL PANIC: bad kernel image`.
- 읽기는 BIOS INT 13h AH=42h. A20, E820, 롱 모드 진입은 stage2 몫.
- 진입 때: 롱 모드, 인터럽트 꺼짐, `rdi` = BootInfo의 물리 주소(1MB 아래), 임시 페이지 테이블(1GB까지 항등 + 직접매핑 창 4GB + 0xffff_ffff_8000_0000 창 1GB, 2MB 페이지), 스택은 커널이 바로 자기 것으로 바꿈.
```
#[repr(C)] struct BootInfo { magic: u64 = 0x4c4f444e4f, kernel_pa: u64, kernel_len: u64, e820_len: u32, _pad: u32, e820: [E820; 64] }
#[repr(C)] struct E820 { base: u64, len: u64, kind: u32, attr: u32 }   // kind 1 = 쓸 수 있는 RAM
```
- `mkimage`는 커널 ELF를 평탄 이미지로 바꾸고, `fs` 크레이트로 포맷한 뒤 기본 폴더·장치 파일(`/dev/console` 5:1, `tty` 5:0, `ttyS0` 4:64, `null` 1:3, `zero` 1:5, `full` 1:7, `random` 1:8, `urandom` 1:9)·`/etc/inittab`·`/etc/passwd`·`/etc/group`과 `DEST=SRC`를 넣는다. 장치 파일은 디스크 위의 진짜 노드다(devfs 없음).

## 5. 뼈대가 주는 것 (총괄)
```rust
// errno.rs
pub struct Errno(pub i32);  impl Errno { pub const EPERM..: Errno; }   pub type Res<T=usize> = Result<T, Errno>;
// 시그널로 깨어난 시스콜: Errno::ERESTARTSYS(512) 를 돌려주면 시그널 쪽이 SA_RESTART에 따라 다시 하거나 EINTR로 바꾼다.

// sync.rs
pub struct KCell<T>;      // const new(T); with(|&mut T| -> R) -> R    겹쳐 빌리면 패닉
pub struct SleepMutex<T>; // const new(T); lock() -> Guard (잠잘 수 있음)
pub struct WaitQueue;     // const new()
impl WaitQueue {
  pub fn sleep(&self);                                   // 시그널에도 안 깸. 디스크 대기용
  pub fn sleep_int(&self, deadline: Option<u64>) -> Wake; // Wake::{Woken, Signal, Timeout}, deadline은 now_ns 기준
  pub fn wake_one(&self) -> bool;  pub fn wake_all(&self);
}   // 비선점이라 "조건 보기 → sleep" 사이에 놓치는 깨움이 없다. 깨면 조건을 다시 본다.

// sched.rs
pub struct Task { pub tid: u32, pub proc: Rc<Process>, pub space: KCell<Rc<Space>>, pub fs_base, pub fpu: [u8;512], ... }
pub fn current() -> Rc<Task>;
pub fn new_task(tid, proc: Rc<Process>, space: Rc<Space>, tf: &TrapFrame, fs_base: u64, fpu: &Fpu) -> Res<Rc<Task>>; // 돌아오면 tf 상태로 유저에서 시작
pub fn start(t: &Rc<Task>);         // 실행 대기열에 넣음
pub fn exit_current() -> !;         // 태스크를 버림. 커널 스택은 다음 태스크가 치움
pub fn interrupt(t: &Rc<Task>);     // sleep_int 중이면 Wake::Signal로 깨움
pub fn set_space(s: Rc<Space>);     // 지금 태스크의 주소 공간 바꾸고 CR3 적재(exec)
pub fn yield_now();  pub fn sleep_until(deadline_ns: u64) -> Wake;
pub fn load() / counters            // /proc용: 문맥 전환 수, idle 시간, 태스크별 utime/stime(ns)
pub static POLL: WaitQueue;         // 파이프·tty·프로세스 상태가 바뀌면 wake_all. poll/select는 여기서 잠

// arch
#[repr(C)] pub struct TrapFrame { r15,r14,r13,r12,rbp,rbx,r11,r10,r9,r8,rax,rcx,rdx,rsi,rdi, orig_rax, vec, err, rip,cs,rflags,rsp,ss }  // 모두 u64
//   syscall 진입도 같은 모양. orig_rax = 시스콜 번호(시스콜 아니면 u64::MAX), 복귀는 항상 iretq
pub fn now_ns() -> u64 (부팅부터, TSC);  pub fn realtime_ns() -> u64;  pub fn set_realtime(ns)
pub fn rand_u64() -> u64;  pub fn fill_random(&mut [u8]);
pub fn power_off() -> !;  pub fn reboot() -> !;     // 호출 전에 vfs::shutdown() 책임은 부르는 쪽
pub fn irq_register(irq: u8, f: fn());  pub fn mmio_map(pa, len) -> *mut u8;  pub fn pci_read32/pci_write32(bus,dev,func,off)
pub fn uart_write(&[u8]);           // 폴링 출력
macro kprintln!                     // 유저 진입 전 시리얼+debugcon, 뒤에는 debugcon만

// mm/frame.rs
pub struct Frame;                   // 4KB 물리 프레임. Clone = 참조 +1, Drop = -1, 0이면 반납
impl Frame { pub fn alloc() -> Option<Frame>; pub fn zeroed() -> Option<Frame>; pub fn pa(&self)->u64; pub fn refs(&self)->u32;
             pub fn bytes(&self)->&[u8;4096]; pub unsafe fn bytes_mut(&self)->&mut [u8;4096]; pub fn into_pa(self)->u64; pub unsafe fn from_pa(u64)->Frame; }
pub fn alloc_contig(pages: usize) -> Option<u64>;   // 장치 고리용, 반납 안 함
pub fn free_pages() -> usize;  pub fn total_pages() -> usize;
pub fn zero_page() -> Frame;        // 공유 0 페이지

// mm/paging.rs
pub struct PageTable;  // 유저 절반만 만짐. 커널 절반은 모든 테이블이 공유
impl PageTable { pub fn new() -> Option<Self>; pub fn get(&self, va)->Pte; pub fn set(&mut self, va, Pte)->Result<Pte, NoMem>(옛 값); pub fn clear(&mut self, va)->Pte;
                 pub fn for_each(&mut self, range, |va, &mut Pte|); pub fn free_empty(range); pub fn activate(&self); }
pub struct Pte(u64);   // P W U A D NX + 소프트웨어 비트 COW(9), SHARED(10), 쓰는 쪽이 자유로 쓰는 비트 11
pub fn flush(va); pub fn flush_all();   // 지금 활성 테이블이 아니면 부를 필요 없음
```
트랩이 부르는 것(다른 조각이 줌):
```rust
syscall::dispatch(tf: &mut TrapFrame)                         // 시스콜 스레드. 결과를 tf.rax에
proc::user_trap(tf: &mut TrapFrame, vec, err, cr2)            // 유저 모드 예외. #PF면 먼저 Space::fault, 안 되면 시그널
proc::return_to_user(tf: &mut TrapFrame)                      // 유저로 돌아가기 직전마다. 밀린 시그널 전달
tty::uart_input(byte: u8)                                     // UART 인터럽트에서
proc::start_init()                                            // 뼈대와 드라이버가 준비된 뒤. PID 1 = /bin/busybox init
drivers::init() ; vfs::init()                                 // main이 순서대로 부름
```

## 6. 주소 공간 (가상 메모리 스레드)
```rust
pub struct Space;   // Rc<Space>로 공유(vfork, 스레드). 안쪽은 KCell. 마지막 Rc가 사라지면 매핑과 프레임 반납
impl Space {
  pub fn new() -> Res<Rc<Space>>;           pub fn fork(&self) -> Res<Rc<Space>>;   // COW, MAP_SHARED는 공유
  pub fn map(&self, hint: u64, len: u64, prot: Prot, flags: MapFlags, back: Backing) -> Res<u64>;
  pub fn unmap/protect/remap/msync/advise(...);   pub fn set_brk(&self, base: u64);  pub fn brk(&self, new: u64) -> u64;
  pub fn fault(&self, va: u64, access: Access /*Read|Write|Exec*/) -> Result<(), Fault /*{signo, si_code}*/>;
  pub fn pin(&self, va: u64, write: bool) -> Res<Frame>;    // 그 페이지를 올리고(필요하면 COW까지) 참조를 쥔 프레임. 실패는 EFAULT
  pub fn copy_in(&self, va, &mut [u8]) -> Res<()>; copy_out(&self, va, &[u8]) -> Res<()>; zero(&self, va, len) -> Res<()>;
  pub fn cstr(&self, va, max) -> Res<Vec<u8>>;  pub fn get<T: Pod>(&self, va)->Res<T>; pub fn put<T: Pod>(&self, va, &T)->Res<()>;
  pub fn stats(&self) -> SpaceStats; pub fn maps(&self) -> 순회   // /proc/PID/{statm,maps}
}
pub enum Backing { Anon, File { inode: Rc<Inode>, off: u64, valid: u64 /* 이만큼 뒤는 0 (ELF bss 꼬리) */ } }
pub struct Uio;     // iovec 묶음. UserBuf 하나도 iovec 하나짜리로. 
impl Uio { pub fn from_buf(space, va, len, write_to_user: bool)->Res<Self>; from_iovec(..); pub fn remaining()->usize;
           pub fn next(&mut self, max: usize) -> Res<Option<Pinned>>; }  // Pinned{frame, off, len}: slice()/slice_mut(). 이걸 쥔 뒤에 fs 락
```
메모리가 모자라면(`free_pages() < LOW`) 프레임을 많이 쓰는 길목(폴트, fork, exec, 파일 읽기 시작)에서 `vfs::shrink(target)`를 부른다. 그래도 없으면 시스콜은 ENOMEM, 폴트는 그 프로세스에 SIGKILL.
비공개 파일 매핑은 페이지 캐시 프레임을 읽기 전용으로 바로 매핑하고 쓸 때 복사한다(busybox·sqlite3 본문이 프로세스끼리 공유됨).

## 7. 파일시스템 크레이트 `ondol-fs` (파일시스템 스레드) — 커널과 호스트 도구가 같은 코드
```rust
pub trait Disk { fn blocks(&self)->u64; fn read(&self, at: u64, pages: &[P])->Result<(),Io>; fn write(&self, w: &[(u64, P)])->Result<(),Io>; fn flush(&self)->Result<(),Io>; }  // 4096바이트 블록. 커널 구현은 안에서 잠잠
pub trait Page: Clone { fn zeroed()->Option<Self>; fn bytes(&self)->&[u8;4096]; unsafe fn bytes_mut(&self)->&mut [u8;4096]; fn refs(&self)->u32; }
pub struct Fs<D, P>;   // 메서드는 모두 &mut self. 커널에서는 SleepMutex<Fs<..>> 하나로 지킴
format(disk, params) ; mount(disk) -> (Fs, RecoveryReport) ; unmount
lookup(dir, name)->Ino ; attr(ino)->Attr ; set_attr(ino, &SetAttr) ; truncate(ino, len)
read(ino, off, &mut [u8])->usize ; write(ino, off, &[u8])->usize        // 한 번에 한 유저 페이지 조각씩 불림
page(ino, idx)->Option<P>(구멍이면 None) ; map_shared(ino, idx)->P / unmap_shared(ino, idx)   // MAP_SHARED 쓰기용. 매핑된 동안은 커밋마다 바뀐 것으로 보고 복사본을 기록
create(dir, name, mode, rdev, uid, gid)->Ino ; mkdir ; symlink ; readlink ; link ; unlink ; rmdir ; rename(od, on, nd, nn, flags)
readdir(dir, cookie, |name, ino, kind, next_cookie| -> bool)
open(ino) / close(ino)      // 열린 참조 수. nlink 0이고 닫히면 그때 지움. 크래시 때 남은 것은 orphan 블록으로 마운트 때 정리
fsync(ino) ; sync() ; statfs() ; shrink(pages)->usize ; checkpoint()
```
보장: (1) 크래시 뒤 상태 = 어떤 연산 경계의 상태 그대로(앞부분 일관성). (2) `fsync/fdatasync/sync`와, 이름을 바꾸는 연산(create, unlink, rename, link, mkdir, rmdir, symlink)과 `O_SYNC` 쓰기는 돌아오기 전에 커밋. (3) 어떤 지점에서 끊겨도 마운트는 성공.

## 8. VFS (VFS 스레드)
```rust
pub struct Inode;  // Rc<Inode>, 같은 파일은 같은 Rc(표에서 찾음). 디스크 파일이면 만들 때 fs.open, 버릴 때 fs.close
impl Inode { attr(), read_at(off, &mut [u8]), write_at(off, &[u8]), page(idx)->Res<Option<Frame>>, map_shared/unmap_shared(idx), size(), is_dir().. }
pub trait File { fn read(&self, &mut Uio)->Res; fn write(&self, &mut Uio)->Res; fn poll(&self)->u32 /*POLLIN..*/; fn ioctl(&self, cmd: u32, arg: u64)->Res; fn seek(..); fn inode(&self)->Option<Rc<Inode>>; fn flags/set_flags; ... } // 기본 구현은 맞는 errno
//   파이프와 tty(시스콜 스레드)는 이 트레이트를 구현한다: pipe::new(flags)->Res<(Rc<dyn File>, Rc<dyn File>)>, tty::open(major, minor)->Res<Rc<dyn File>>
pub struct FdTable;  // KCell 안. clone_for_fork(), close_on_exec(), get(fd)->Res<Rc<dyn File>>, install(..), RLIMIT_NOFILE 1024
pub struct FsCtx { cwd, root, umask }
pub fn open_exec(ctx, path) -> Res<Rc<Inode>> ;  pub fn resolve(ctx, dirfd, path, flags)->Res<..> ; pub fn init(); pub fn shrink(pages)->usize; pub fn shutdown();
```
`/proc`: meminfo, uptime, loadavg, stat, mounts, version, cpuinfo, filesystems, `[pid]/{stat,status,statm,cmdline,comm,maps,exe,cwd,fd/}`, self. fcntl 레코드 락(F_SETLK/F_SETLKW/F_GETLK)은 sqlite3에 꼭 필요하다.

## 9. 프로세스 (시스콜 스레드)
`Process { pid, parent, children, files: KCell<Rc<FdTable>>, fsctx, sig, pgid, sid, tty, exit_status, comm, cmdline, rlimits, uid/gid ... }`. `clone`은 CLONE_VM|FILES|FS|SIGHAND|THREAD|VFORK|SETTLS|*TID를 플래그대로 처리(공유는 Rc). `proc::pid_list()`, `proc::find(pid)`를 procfs에 준다.
PID 1이 끝나면 `vfs::shutdown()` 뒤 전원을 끈다.

## 10. 합치는 법
- 잠금 직후 총괄이 뼈대(컴파일되는 빈 모듈 + 위 모양)를 자기 가지에 올린다. 각자 그 위에서 자기 파일만 고친다. 남의 파일은 급하면 고치되 커밋 메시지에 적는다.
- 자주(조각이 컴파일될 때마다) 자기 가지에 올리고 총괄에 커밋을 알린다. 총괄이 합쳐서 다시 올린다.
- 시험 방법: `./mkimage /tmp/t.img 128 /bin/busybox=targets/busybox ...` 뒤 규약의 QEMU 명령.

## 바뀐 것
- 7절(파일시스템 스레드): `mount(disk, now: fn() -> i64)`로 시각을 읽는 함수를 받음. `tick()` 추가: 1초 넘게 커밋 안 된 변경이 있으면 커밋하므로 커널이 가끔 불러야 함(VFS가 시스콜 끝에서 `vfs::tick()`, 또는 idle 전). orphan 블록은 없고 마운트 때 inode 표를 훑음. `rename` flags는 NOREPLACE·EXCHANGE. 나머지 세부는 docs/FS.md 4절.
- 드라이버: `drivers::root_disk() -> Partition`이 `ondol_fs::Disk<Frame>`을 구현. `Frame`의 `ondol_fs::Page` 구현은 `drivers/`에 둠.
- (08:35 KST) 7절과 `docs/FS.md` 4절이 다르면 FS.md가 이긴다. orphan 블록은 없고 마운트 때 inode 표를 훑는다. tools의 포맷·파일 넣기와 fsck.py는 파일시스템 스레드.
- (08:35) inittab은 `ttyS0::respawn:/bin/busybox sh` (id에 ttyS0가 있어야 제어 터미널이 생김).
- (08:35) `sched::interrupt(t)`는 어느 대기열에 있든 `sleep_int` 중이면 빼내서 깨운다. `return_to_user`에서는 잠잘 수 있다(인터럽트에서 돌아갈 때도).
- (08:35) 트랩 쪽 안전망: 유저로 돌아가는 `iretq`에서 난 #GP/#SS는 커널 패닉이 아니라 그 태스크의 SIGSEGV로 바꾼다.
- (시스콜 스레드) 9절 세부는 `docs/PROC.md` 1절의 표가 정본: `proc::{current, signal_pending, raise, deadline, temp_sigmask, tick, find, pid_list}`, `tty::open`, `pipe::new`. `Task`에 `pub th: proc::Thread` 칸을 두고 `new_task`가 받는다. 타이머 인터럽트마다 `proc::tick(now_ns)`를 부른다. `Errno`에 `ERESTARTSYS(512)`, `ERESTARTNOHAND(514)`, `ERESTART_BLOCK(516)`을 둔다. poll/select처럼 시간 제한이 있는 시스콜은 `proc::deadline(timeout)`으로 끝 시각을 얻고 시그널로 깨면 516을 돌려준다.
- (시스콜 스레드) 프로세스가 끝날 때 옛 `Rc<Space>`는 proc 쪽에서 `set_space(커널 전용 빈 공간)` 뒤에 버린다. 그래서 스케줄러가 태스크를 치울 때는 공간이나 파일을 버리느라 잘 일이 없다.
- (총괄 08:42) `sched::spawn_kernel(f: fn() -> !)`를 준다. 커널 태스크는 프로세스가 없으므로 `Task.proc`과 `Task.th`는 칸이 아니라 함수다: `task.proc() -> &Rc<Process>`, `task.th() -> &proc::Thread` (커널 태스크면 패닉), `task.is_kernel()`. `space`도 커널 태스크면 커널 전용 빈 공간.
- (총괄) 커널 태스크 안에서도 규칙은 같다: 비선점, IF=0, 잠자는 함수에서만 전환. `proc::signal_pending()`은 커널 태스크에서 false.
- (가상 메모리 스레드) 6절 세부는 `docs/MM.md`가 정본. 바뀐 모양: `Space::new(Limits)`, `Space::kernel()`(빈 공용 공간), `Space::stack()`, `set_limits`, `key`(futex 열쇠), `mm::space::truncated(inode, new_len)`(파일을 줄인 직후 VFS가 부름). `Uio`에 `put`, `fill`, `back`, `kernel(Vec<(Frame, off, len)>)`. 유저 몫 프레임은 `free_pages()`가 1,024 아래면 주지 않음(커널 힙 몫). `Inode::page(idx)`는 파일 끝 너머면 `Err(ENXIO)`.
- (총괄 09:25) 뼈대가 올라왔고 부팅한다. 실제 모양은 코드가 정본: `kernel/src/{sched,sync,errno,panic}.rs`, `arch/`, `mm/{mod,frame,heap,paging}.rs`. 이 문서와 다른 점:
  - 스케줄러: `new_task(tid, proc, th, space, &tf, fs_base, &fpu)`, `start(&t)`, `fpu()`/`set_fpu(&f)`(sigreturn용은 `Fpu::sanitize` 먼저), `set_fs_base(v)`, `gs_base()/set_gs_base(v)`, `task.space() -> Rc<Space>`, `task.times() -> (user ns, system ns)`, `task.state()`, `task.nice()/set_nice()`, `counters()`, `load()`(1<<16 배율), `running()`.
  - 유저로 돌아가는 모든 길은 `trap::leave`: 밀린 선점 → `proc::return_to_user(tf)` → rflags·cs·ss 정리 → iretq. 새 태스크의 첫 진입도 같다.
  - `Space`가 줘야 하는 것: `Space::kernel() -> Rc<Space>`(항상 같은 하나), `activate(&self)`(문맥 전환마다 부름. 안에서 `PageTable::activate`는 이미 활성이면 아무 일도 안 함).
  - `PageTable::for_each(start, end, |va, &mut Pte|)`, `free_empty(start, end)`, `paging::flush(va)`, `flush_all()`. `Pte::user(pa, user, write, exec)`와 `set_*`/질문 함수들.
  - 힙: 2KB 이하는 슬랩, 그보다 크면 페이지 단위로 따로 매핑. `Frame`은 힙을 쓰지 않는다. 누수 찾기용 `mm::heap::bytes_in_use()`.
  - 빈 조각(`proc/`, `syscall/`, `tty.rs`, `pipe.rs`, `vfs/`, `drivers/`, `mm/space.rs`, `mm/user.rs`)은 자리표시다. 통째로 갈아 끼우면 된다. 하위 모듈 선언은 자기 `mod.rs`에서.
  - 띄워 보기: `./mkimage --no-fs /tmp/t.img 64` 뒤 `docs/CONTRACT.md` 3절의 QEMU 명령. 진단 출력은 `kprintln!`(유저 진입 전에는 시리얼에도, 뒤에는 debugcon에만. 경계는 `arch::uart::console_to_user()`이고 `proc::start_init`이 부른다).
- (뼈대 검토 09:50) 시험으로 확인하고 고친 것 가운데 다른 조각이 알아야 할 것:
  - `KCell`을 빌린 채 잠들면(다른 태스크로 넘어가면) 이제 바로 `KERNEL PANIC: sleeping while a KCell is lent`. 2절의 규칙을 실행 중에 지킨다.
  - `sched::exit_current()`는 돌아오지 않으므로 그때 스택에 남아 있는 소유물(`Rc<Task>`, `Rc<Process>`, `Box`, `Vec`)은 영영 새어 나간다. 부르기 전에 블록을 닫거나 `drop` 할 것. `match sched::current().… { … exit_current() }`처럼 조건식의 임시값도 해당한다.
  - `sched::new_task`는 빈 프레임이 512개 아래면 `ENOMEM`. 커널 힙은 모자라면 패닉이라 그 몫을 남긴다.
  - 비정규 rip으로 돌아가려는 프로그램은 `iretq` 대신 `trap::leave`에서 `user_trap(tf, 13, 0, 0)`을 받는다(그때 `orig_rax`는 `u64::MAX`). 처리 뒤 `return_to_user`를 다시 부르고, rip이 정상이 될 때까지 되풀이한다.
  - QEMU는 유저의 비정규 주소 접근을 #GP가 아니라 #PF(cr2 = 그 주소)로 올린다. 진짜 CPU는 #GP(rsp·rbp로는 #SS). 둘 다 SIGSEGV/SIGBUS로 바꿀 수 있어야 한다.
  - 커널 자체 시험: `tests/kernel/run.py [이름...]`. 이 시험은 `kernel/src/selftest.rs`와 `selftest/{user,crash}.rs`에 있고, 자기 조각의 시험도 여기 표에 한 줄로 더하면 된다.
- (바이너리 스레드) 커널 안에서 오래 걸리는 일은 `proc::breathe()`(시그널로 죽을 차례면 true) 또는 `sched::breathe()`를 쪽 몇십 개마다 부른다. 밀린 인터럽트를 받고 시간이 다 됐으면 양보하므로, `KCell`을 빌린 채로 부르면 패닉이다. 끝나야 하는 태스크는 `sched::hurry(t)`로 줄 맨 앞에 세운다(한 번의 기다림에만 통한다).
- (바이너리 스레드) 줄에 선 태스크의 열쇠는 `Task.place`다. `vruntime`은 줄에 넣은 뒤에도 바뀔 수 있어 열쇠로 쓰지 않는다. 난사 시험은 `tests/kernel/fuzz.py`, 새 공격은 `fuzz.c`의 `attacks[]`에 한 줄.
