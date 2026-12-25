# Ondol 가상 메모리 명세 (Space, 유저 복사, 메모리 시스콜)

상태: 잠금 전 명세 v1 (2026-12-25 KST). 커널 코드는 잠금 뒤에 쓴다. INTERFACES.md 6절의 세부이며, 다르면 이 문서가 이긴다(바뀐 이름은 INTERFACES "바뀐 것"에도 적음).
errno와 시그널은 모두 진짜 리눅스 6.18에서 `tests/mm/mmabi.c`를 돌려 확인한 값이다. 커널 소스를 옮겨 온 것은 없다.

파일: `kernel/src/mm/space.rs`(VMA, 폴트, fork), `kernel/src/mm/user.rs`(유저 복사, Uio), `kernel/src/syscall/mem.rs`(시스콜 껍데기).

## 1. 다른 조각이 알아야 할 것

### 1.1 잠잘 수 있는 것과 없는 것
| 함수 | 잠? | 까닭 |
|---|---|---|
| `fault`, `pin`, `copy_in/out`, `get/put`, `cstr`, `zero`, `Uio::next` | 잠 | 파일 페이지 읽기, 메모리 모자랄 때 `vfs::shrink` |
| `map`, `unmap`, `remap`, `brk`, `advise`, `msync`, `fork`, `truncated` | 잠 | 공유 쓰기 매핑 돌려주기(`unmap_shared`), 메모리 모자랄 때 `vfs::shrink` |
| **마지막 `Rc<Space>`를 버리기** | **잘 수 있음** | 쓰기 가능한 공유 파일 매핑이 남아 있으면 `unmap_shared`가 fs 락을 기다림. `Rc<Inode>` 버리기는 VFS가 닫기를 미루므로 안 잠 |
| `protect`, `stats`, `maps`, `set_limits`, `key` | 안 잠 | |

그래서 **마지막 `Rc<Space>`는 태스크 문맥에서, `KCell` 빌림도 fs 락도 없이** 버려야 한다. 스케줄러가 죽은 태스크를 치우다 버리면 안 된다.
- exit: 유저 메모리에 쓸 것(clear_child_tid)을 다 쓴 뒤 `sched::set_space(Space::kernel())` → vfork 부모 깨우기 → 좀비로 만들고 부모에 알림 → `exit_current()`. 부모가 wait에서 깨어났을 때 메모리가 이미 돌아와 있어 누수 재기가 흔들리지 않는다.
- exec: 새 Space를 다 채운 뒤 `sched::set_space(new)`. 옛 Rc는 이 안에서 CR3를 바꾼 다음 버려진다. 실패하면 새 것만 버린다.
- `Space::kernel()`은 유저 쪽이 빈 공용 공간이다. 항상 하나가 살아 있어 버려지지 않는다.

### 1.2 함수
```rust
pub struct Limits { pub stack: u64, pub data: u64, pub as_: u64 }          // u64::MAX = 무한
impl Space {
  pub fn new(lim: Limits) -> Res<Rc<Space>>;   pub fn kernel() -> Rc<Space>;   pub fn fork(&self) -> Res<Rc<Space>>;
  pub fn set_limits(&self, lim: Limits);                                   // prlimit/setrlimit가 바꿀 때마다
  pub fn stack(&self) -> Res<u64>;                                         // 무작위 자리에 스택 VMA(처음 132KB, 아래로 자람)를 놓고 꼭대기를 돌려줌
  pub fn map(&self, hint: u64, len: u64, prot: Prot, flags: MapFlags, back: Backing) -> Res<u64>;
  pub fn unmap(&self, va, len) -> Res<()>;   pub fn protect(&self, va, len, prot: Prot) -> Res<()>;
  pub fn remap(&self, old, old_len, new_len, flags: u32, new) -> Res<u64>;
  pub fn msync(&self, va, len, flags: u32) -> Res<()>;   pub fn advise(&self, va, len, advice: u32) -> Res<()>;
  pub fn set_brk(&self, base: u64);   pub fn brk(&self, new: u64) -> u64;
  pub fn fault(&self, va: u64, access: Access) -> Result<(), Fault>;       // Fault { signo, si_code }. 메모리 바닥이면 signo = SIGKILL
  pub fn pin / copy_in / copy_out / zero / cstr / get / put                 // INTERFACES 6절 그대로
  pub fn key(&self, va: u64) -> Res<(usize, u64)>;                         // futex 열쇠. 비공개면 (Space, va), 공유면 (객체, 오프셋)
  pub fn stats(&self) -> SpaceStats { size, rss, shared, text, data, stack }  // 페이지 수. statm과 stat의 vsize/rss
  pub fn maps(&self) -> Res<Vec<MapInfo>>;                                 // start,end,prot,shared,off,inode: Option<Rc<Inode>>,kind: Heap|Stack|Anon|File
}
pub fn truncated(inode: &Rc<Inode>, new_len: u64);                         // VFS가 파일을 줄인 직후에 부름 (4.5)
bitflags MapFlags: SHARED FIXED NOREPLACE GROWSDOWN POPULATE LOW32 NORESERVE RDONLY_FD
```
ELF 적재: `map(va, len, prot, FIXED, File { inode, off, valid })`를 구간마다 한 번. `off`와 `va`는 페이지로 내림, `valid`는 va부터 파일 내용인 바이트 수. **bss가 없는 구간(filesz == memsz)은 `valid = u64::MAX`** 로 준다. 그러면 마지막 페이지도 캐시 프레임을 함께 쓴다. bss가 있으면 `valid = 페이지 안 시작 위치 + filesz`이고 그 뒤는 0이 보인다. `len`은 memsz까지 잡아도 된다: `valid`를 넘은 페이지는 익명 페이지처럼 0에서 시작하므로 Anon을 따로 map하지 않아도 된다.

### 1.3 유저 복사
- 범위 검사가 가장 먼저다: `va + len > 0x7fff_ffff_f000`이면 **길이가 0이거나 파일 끝이어도 EFAULT**. 유저 범위 안의 매핑 안 된 주소는 실제로 닿을 때만 EFAULT(길이 0이면 0).
- `Uio::from_iovec`: 개수 > 1024, 음수 길이는 EINVAL. 하나라도 유저 범위를 벗어나면 전체가 EFAULT. 합은 0x7fff_f000에서 자른다.
- `Uio::next(max)`는 유저 페이지 하나를 넘지 않는 조각 하나를 고정해 준다. **이미 옮긴 바이트가 있는데 다음 조각이 `Err`면 부른 쪽은 옮긴 만큼을 성공으로 돌려준다.** 리눅스도 구멍 바로 앞까지 정확히 읽고 쓴다.
- **내용을 꺼내기 전에 먼저 고정한다.** 파이프에서 EFAULT로 실패한 read는 파이프의 자료를 남겨야 한다.
- `Uio::back(n)`: 받은 조각에서 n바이트를 못 썼을 때 되돌림. `Uio::kernel(Vec<(Frame, usize off, usize len)>)`: 커널이 쥔 프레임을 유저 버퍼 대신 씀(sendfile, copy_file_range).
- `Uio::put(&[u8])`, `Uio::fill(&mut [u8])`: 커널 버퍼에서 유저로, 유저에서 커널 버퍼로. 옮긴 만큼 나아가고 그 수를 돌려준다. 하나도 못 옮긴 채 폴트면 EFAULT.
- `pin(write)`한 프레임은 그 프로세스 것으로 확정된 것(COW 끝남)이거나 공유 객체의 것이다. 쥔 채 잠들어도 된다. 그 사이 munmap되면 내용만 버려지고, fork되면 3.4의 규칙이 지킨다.
- 쓰기 매핑이 없는 곳, PROT_NONE, 파일 끝 너머는 모두 EFAULT. 스택은 유저가 짚은 것과 똑같이 자란다.

## 2. 자료 구조

```rust
struct Vma { start: u64, end: u64, prot: Prot, flags: VmFlags /*GROWSDOWN DONTFORK WIPEONFORK HEAP NOWRITE*/, back: Back }
enum Back { Anon, Shm { obj: Rc<Shm>, off }, File { inode: Rc<Inode>, off, valid, shared: bool } }
struct Shm { pages: KCell<Vec<Option<Frame>>> }       // MAP_SHARED|ANON과 /dev/zero 공유 매핑. 크기는 만들 때 고정
struct Inner { pt: PageTable, vmas: Vec<Vma>, seq: u64, brk_lo, brk, base, limits, pages, data_pages, rss }
```
- `vmas`는 시작 주소 순서로 줄 세운 `Vec`, 이분 탐색. `BTreeMap`을 안 쓰는 까닭은 넣기가 실패할 수 없는 모양이라 메모리가 바닥나면 커널이 죽기 때문이다. `try_reserve`로 자리를 먼저 잡고, 잡히면 그 뒤는 실패하지 않는다. 65,530개를 넘으면 ENOMEM.
- 붙어 있고 권한·플래그·뒷받침이 이어지는 VMA는 합친다. brk와 이어진 mmap이 한 개로 남는다.
- `seq`는 VMA가 바뀔 때마다 늘린다. 자고 일어난 쪽이 "그대로인가"를 이것 하나로 본다.

### 2.1 PTE 상태
| 상태 | P U W | COW(9) | SHARED(10) | 11 | 뜻 |
|---|---|---|---|---|---|
| 빈 것 | 0 | | | | 아직 안 올라옴 |
| 내 것 | 1 1 prot | 0 | 0 | 0 | 이 매핑만 가진 익명 프레임. 참조 수 1(고정된 동안은 더 큼) |
| 나눠 씀 | 1 1 0 | 1 | 0 | 0 | 0 페이지, 페이지 캐시, fork로 나눈 프레임. 쓰면 복사 |
| 공유 | 1 1 0 | 0 | 1 | 0 | 아직 읽기만 한 파일 공유 매핑. 쓰면 `map_shared`를 거쳐 아래로 바뀜 |
| 공유 쓰기 | 1 1 prot | 0 | 1 | 1 | Shm 프레임, 또는 `map_shared`로 받은 파일 프레임. 파일이면 뗄 때 `unmap_shared` 한 번 |

PROT_NONE은 `P=1, U=0`으로 두어 내용을 지킨다(권한을 되찾으면 그대로 보임). A와 D는 처음부터 켠다. PTE 하나가 프레임 참조 하나를 쥔다.

**항상 참이어야 하는 것**(시험 빌드에서 연산마다 검사):
1. VMA는 정렬돼 있고 겹치지 않으며, 합칠 수 있는 이웃이 없다.
2. 모든 PTE는 어떤 VMA 안에 있다. W면 그 VMA가 쓰기 가능하고 COW가 아니다.
3. COW=0인 비공개 PTE의 프레임을 다른 PTE나 캐시가 가리키지 않는다.
4. `rss`, `pages`, `data_pages`는 다시 센 값과 같다.
5. 모든 Space가 사라지면 프레임 수가 처음으로 돌아온다.

### 2.2 잠과 빌림
`KCell` 빌림 안에서는 자지 않는다. 자야 하거나 버릴 때 잘 수 있는 것은 빌림 밖으로 들고 나온다.
- 떼어 낸 VMA(안의 `Rc<Inode>`)와 공유 쓰기 PTE의 목록은 빌림이 끝난 뒤에 버린다. 목록 자리는 고치기 전에 `try_reserve`하고, 안 되면 아무것도 바꾸지 않고 ENOMEM.
- **TLB는 빌림을 놓기 전에 비운다.** 놓고 나서 자면 같은 공간의 다른 스레드가 옛 번역으로 돌 수 있다. 32페이지 이하는 `invlpg`, 넘으면 전부. 권한이 늘기만 하면 비우지 않고, 그래서 생기는 헛폴트는 폴트 처리가 "이미 됨"으로 끝낸다.

## 3. 폴트

### 3.1 순서
1. 유저 범위 밖이면 SEGV_MAPERR. (진짜 CPU는 비정규 주소를 #GP로 알리지만 QEMU 8.2의 TCG는 #PF로 알린다. 그때는 `code=1, addr=그 주소`가 되고, 같은 QEMU 위의 리눅스도 그렇다. `mmabi.linux`는 이 값을 정답으로 둔다.)
2. VMA를 찾는다. 없으면 바로 위 VMA가 GROWSDOWN인지 보고 자랄 수 있으면 늘린다(3.3). 아니면 SEGV_MAPERR.
3. 권한: 쓰기는 W, 실행은 X, 읽기는 R·W·X 중 아무것이나(x86에는 쓰기 전용이 없다). 어기면 SEGV_ACCERR.
4. PTE가 이미 그 접근을 허락하면 `flush(va)`하고 끝.
5. 아래 표대로 채운다. 프레임이나 파일 페이지가 필요하면 빌림을 놓고 구한 뒤 `seq`를 다시 본다. 바뀌었으면 받은 것을 돌려주고 1부터.

| 뒷받침 | 읽기·실행 | 쓰기 |
|---|---|---|
| 익명(valid 넘은 파일 페이지 포함) | 0 페이지를 COW로 | 0으로 채운 내 프레임 |
| 비공개 파일 | 캐시 프레임을 COW로. 구멍이면 0 페이지 | 캐시 프레임을 복사한 내 프레임 |
| 비공개 파일에서 `valid`가 걸친 페이지 | 앞부분만 복사하고 나머지 0인 내 프레임 | 같음 |
| Shm | 객체의 프레임(없으면 만들어 넣음). 크기를 넘으면 SIGBUS | 같음 |
| 공유 파일 | 캐시 프레임을 읽기 전용으로. 구멍이면 `map_shared` | `map_shared`로 받은 프레임, 비트 11 |
| COW인데 쓰기 | | 참조 수 1이면 그대로 내 것으로, 아니면 복사 |

파일 끝 너머 페이지는 SIGBUS BUS_ADRERR(2), 읽기 오류와 ENOSPC도 SIGBUS. 커널이 짚었으면 EFAULT.

### 3.2 둘레 페이지 미리 올리기
파일의 읽기·실행 폴트는 64KB로 정렬된 16페이지 창 안에서 같은 VMA의 빈 자리를 함께 올린다(COW, 읽기 전용). `busybox true` 한 번에 리눅스는 이 방식으로 폴트 18번이다. TCG에서 폴트는 비싸고, 디스크에서 처음 읽을 때는 이어 읽기가 된다. 프레임은 하나 받을 때마다 바로 올린다(모아 두면 그 사이 잘린 파일의 프레임을 올릴 수 있다).

### 3.3 스택
- 꼭대기는 `0x7fff_ffff_e000`에서 최대 16GB 아래 무작위. mmap 바닥은 거기서 `max(스택 한도, 128MB)` + 1MB + 무작위 아래.
- 자라기: 새 크기 ≤ RLIMIT_STACK이고 아래쪽 이웃과 **256페이지 이상** 떨어져야 한다(이웃이 PROT_NONE이면 상관없음). 못 자라면 SEGV_MAPERR. rsp와의 거리는 보지 않는다(리눅스도 그렇다).
- 새 mmap 자리를 찾을 때도 GROWSDOWN VMA 아래 256페이지는 비워 둔다.

### 3.4 fork
VMA를 복사하면서(DONTFORK는 빼고) PTE를 옮긴다.
- 내 것: 참조 수가 1이면 양쪽 모두 COW로 바꿔 나눈다. **1보다 크면 누군가 고정해 둔 것이므로 자식 몫을 바로 복사하고 부모는 그대로 둔다.** 안 그러면 다른 스레드의 `read`가 고정한 페이지가 COW로 갈라져, 읽은 내용이 자식에게만 간다.
- 나눠 씀: 참조만 늘려 그대로.
- 공유, 공유 쓰기: 옮기지 않는다. 자식이 짚을 때 객체에서 다시 올린다.
- WIPEONFORK: PTE를 옮기지 않아 0에서 시작.
- 끝나면 부모 TLB를 전부 비운다. 도중에 메모리가 떨어지면 자식을 버리고, `relieve` 뒤 두 번까지 다시 하고, 그래도 안 되면 ENOMEM. 부모에 남은 COW 표시는 해가 없다(참조 수 1이면 복사 없이 되찾음).

### 3.5 메모리가 모자랄 때
커널의 작은 힙 할당은 실패하면 패닉이다. 그래서 거절할 수 있는 것부터 먼저 멈춰 나머지를 남긴다. 기준은 모두 `mm/reserve.rs`에 있다. 한 단위는 RAM의 1/64(400~1,024 프레임, 256MB에서 4MB)이고, 빈 프레임이 다음 수보다 많아야 준다.

| 남은 것 | 더는 안 주는 것 | 못 받으면 |
|---|---|---|
| 3단위(12MB) | 새 태스크, 파이프 내용, 새것을 만드는 시스콜(`makes_things`) | ENOMEM |
| 2단위(8MB) | 프로그램의 페이지 | 누군가 죽음 |
| 1단위(4MB) | 페이지 표, 커널 스택, 시스콜에 들어가기 | 누군가 죽음 |
| 512 | 페이지 캐시(`vfs/disk.rs`) | 제 페이지를 되씀 |
| 128 | 한 페이지가 넘는 힙 블록 | `try_reserve` 실패 |

모자라면 `relieve(refusable)`이 (1) 페이지 캐시를 줄이고 (2) 죽일 공간을 고른다. PID 1은 빼고, RAM의 1/64를 넘는 것 가운데 rss가 가장 큰 것. 그런 것이 없으면 누구 하나의 탓이 아니므로 거절할 수 있는 요청은 거절하고, 아니면 **가장 젊은** 공간이 죽는다. 불어나는 무리 속에서 가장 젊은 것은 늘 그 무리의 하나라서, 오래된 셸은 남는다. 고른 것이 자기 자신이면 스스로 끝낸다(`pin`과 시스콜에서는 ENOMEM).
- 한 번에 한 태스크만 이 일을 한다. 수백 개가 함께 캐시를 줄이고 희생자를 찾으면 정작 죽을 프로세스가 CPU를 못 받는다. 죽을 프로세스의 태스크는 `sched::hurry`로 맨 앞에 세운다.
- 죽기로 한 공간이 사라질 때까지 2초는 다른 것을 죽이지 않고 기다린다.
- 기다릴 때는 `sched::rest_until`을 쓴다. 시그널에 깨는 잠을 쓰면 처리할 시그널이 밀려 있는 태스크가 잠들지 못하고 돌아, 선점이 없는 커널이 멈춘다.
- 사용자가 크기를 정하는 버퍼(fd 표, poll 배열, `/proc/PID/maps`)는 `try_reserve`나 `reserve::is_left`로 실패할 수 있게 한다.

스왑은 없다. 쓰기 가능한 비공개 매핑 하나가 전체 RAM보다 크면 ENOMEM(NORESERVE와 PROT_NONE은 허용). 리눅스 기본 설정과 같다.

## 4. 시스콜

`mem.rs`는 `pub fn mmap(a: [u64; 6]) -> Res<u64>` 꼴의 함수들을 준다. 주소는 결과가 음수로 보이지 않으니 디스패치가 그대로 rax에 넣으면 된다.

### 4.1 mmap(9) — 검사 순서
1. ANON이 아니면 fd 확인: 없으면 EBADF(길이 0이어도 먼저). `off`가 4096의 배수가 아니면 EINVAL(ANON이어도).
2. 길이 0이면 EINVAL. 올림한 길이가 유저 공간보다 크면 ENOMEM.
3. 종류(하위 4비트): SHARED 1, PRIVATE 2, SHARED_VALIDATE 3(모르는 플래그가 있으면 EOPNOTSUPP, ANON이면 EINVAL). 그 밖은 EINVAL.
4. FIXED인데 주소가 정렬 안 됐으면 EINVAL, 유저 범위를 넘으면 ENOMEM, 0x10000 아래면 EPERM. NOREPLACE인데 겹치면 EEXIST. FIXED가 아니면 힌트를 페이지로 내려 비어 있으면 쓰고, 아니면 바닥에서 아래로 첫 구멍.
5. 파일: `off + len`이 2^63을 넘으면 EOVERFLOW. SHARED인데 PROT_WRITE이고 fd가 읽기 전용이면 EACCES(읽기로만 매핑하면 나중에 mprotect로 W를 주는 것도 EACCES). `O_WRONLY`면 EACCES. 그다음 폴더·파이프·tty·`/dev/null`이면 ENODEV. `/dev/zero`는 같은 접근 검사를 지난 뒤 익명 매핑(SHARED면 Shm).
6. RLIMIT_AS, 비공개 쓰기면 RLIMIT_DATA, 전체 RAM: ENOMEM.
7. 겹친 것을 떼고 놓는다. POPULATE와 LOCKED는 미리 올린다(실패해도 성공). HUGETLB는 ENOMEM. 모르는 prot 비트와 옛 플래그(DENYWRITE, STACK 등)는 무시.

### 4.2 munmap(11), mprotect(10), brk(12)
- munmap: 정렬 안 됨, 길이 0, 유저 범위 밖은 EINVAL. 매핑이 없어도 0. 가운데를 떼면 둘로 갈라짐.
- mprotect: 정렬 안 됨, 모르는 prot 비트는 EINVAL. 길이 0은 매핑이 없어도 0. 구멍을 만나면 **그 앞까지는 바꾸고** ENOMEM(구멍에서 시작하면 아무것도 안 바뀜). PROT_GROWSDOWN은 GROWSDOWN VMA에서만, 아니면 EINVAL. 새 W는 COW가 아닌 PTE에만 바로 켠다.
- brk: 바닥보다 낮거나, 한도를 넘거나, **새 끝 + 한 페이지**가 다른 매핑과 겹치면 바꾸지 않고 지금 값을 돌려준다. 값은 페이지로 올리지 않은 그대로 기억한다. 줄이면 바로 떼고 다시 늘리면 0. musl이 첫 페이지를 PROT_NONE으로 덮은 뒤에도 계속 늘어난다.

### 4.3 mremap(25)
| 경우 | 결과 |
|---|---|
| 정렬 안 됨, 새 길이 0, 모르는 플래그, FIXED인데 MAYMOVE 없음, FIXED 목적지가 겹치거나 정렬 안 됨, 새 길이가 유저 공간보다 큼 | EINVAL |
| 옛 범위의 시작에 매핑이 없음, 늘리는데 옛 범위가 VMA 하나를 넘음 | EFAULT |
| 옛 길이 0 | 공유 매핑이면 같은 객체를 하나 더 매핑, 비공개면 EINVAL |
| 줄이기 | 뒤를 떼고 같은 주소(여러 VMA에 걸쳐도 됨) |
| 늘리기 | VMA 끝이고 뒤가 비었으면 제자리. 아니면 MAYMOVE일 때 옮김, 없으면 ENOMEM |
| DONTUNMAP(4) | MAYMOVE와 함께, 길이가 같을 때만(아니면 EINVAL). 페이지만 옮기고 옛 자리는 빈 채 남음 |

옮기기는 PTE만 옮긴다(복사 없음). 목적지 페이지 테이블이 모자라면 옮긴 것을 되돌리고 ENOMEM. 옛 쪽 테이블은 끝까지 지우지 않으므로 되돌리기는 실패하지 않는다. 파일이면 오프셋과 `valid`가 따라간다. 익명 공유를 처음 크기보다 늘린 뒤쪽은 SIGBUS(리눅스와 같음).

### 4.4 나머지
- msync(26): 플래그가 SYNC 4, ASYNC 1, INVALIDATE 2 밖이거나 SYNC와 ASYNC가 함께면 EINVAL, 정렬 안 되면 EINVAL, 길이 0은 0, 구멍이 있으면 나머지를 마친 뒤 ENOMEM. SYNC만 걸친 공유 파일마다 `inode.fsync()`. 매핑한 프레임이 곧 캐시 프레임이라 복사할 것은 없다.
- madvise(28): 정렬 안 됨, 모르는 값은 EINVAL, 길이 0은 0, 구멍은 나머지를 마친 뒤 ENOMEM. DONTNEED(4)는 PTE를 떼서 익명은 0, 비공개 파일은 파일 내용으로 돌아가고 공유는 그대로다. FREE(8)는 익명 비공개에서 DONTNEED와 같게(다른 것은 EINVAL). DONTFORK 10, DOFORK 11, WIPEONFORK 18(익명 비공개만, 아니면 EINVAL), KEEPONFORK 19. POPULATE_READ 22, POPULATE_WRITE 23은 미리 올림. 0~3, 14~17, 20, 21은 받아 두고 0. REMOVE(9)와 그 밖은 EINVAL.
- mincore(27): 정렬 안 됨 EINVAL, 구멍 ENOMEM, 벡터가 나쁘면 EFAULT. 올라온 페이지는 1.
- mlock 149, mlock2 325(플래그 1만), munlock 150, mlockall 151(1~7, 단 4 혼자는 EINVAL), munlockall 152: 스왑이 없으니 미리 올리고 0. 구멍은 ENOMEM. 주소는 정렬 안 돼도 됨.
- remap_file_pages, shmget 계열, mbind 계열: ENOSYS.

### 4.5 파일 줄이기
VFS는 `fs.truncate`가 파일을 줄이고 돌아온 직후 `mm::space::truncated(inode, new_len)`을 부른다(fs 락은 놓은 뒤, 유저로 돌아가기 전). 매핑이 하나도 없으면 바로 돌아온다. 살아 있는 모든 Space에서 그 파일을 매핑한 VMA를 찾아 새 끝 너머 PTE를 뗀다. **쓰면서 복사된 비공개 페이지도 뗀다**(리눅스와 같음, 그 뒤 접근은 SIGBUS). 줄이는 일은 드물고 Space는 수십 개라 inode마다 역방향 목록을 두지 않는다.

## 5. 다른 스레드에 바라는 것
**총괄(paging, frame, sched)**
- `PageTable::for_each`는 0이 아닌 모든 말단 PTE를 돈다(P=1, U=0 포함). `PageTable`을 버리면 테이블 프레임만 돌려주고 말단 프레임은 건드리지 않는다(참조는 Space가 셈).
- `sched::set_space`는 CR3를 바꾼 **뒤에**, 스케줄러 빌림 밖에서 옛 Rc를 버린다. `Task`가 버려질 때 그 안의 `space`는 이미 `Space::kernel()`이어야 한다.
- 페이지 폴트의 err 비트: 4(I) → Exec, 1(W) → Write, 그 밖 Read. 3(RSVD)이면 커널 버그이므로 패닉.

**VFS**
- `Inode::page(idx)`: `Ok(Some)` 캐시 프레임, `Ok(None)` 파일 안의 구멍, **`Err(ENXIO)` 파일 끝 너머**. 끝인지는 fs 락 안에서 같이 판단해야 자르기와 엇갈리지 않는다.
- 파일을 줄이는 모든 길(ftruncate, truncate, O_TRUNC)에서 `truncated`를 부른다.
- mem.rs가 쓰는 것: `File::inode()`, `File::status()`의 접근 모드, `Inode::map_kind()`. 접근 모드(EACCES)를 먼저 보고 그다음 `map_kind`가 No면 ENODEV다. O_PATH fd는 EBADF.

**파일시스템**
- 캐시 프레임은 쓰기 때 **제자리에서** 고친다. 새 프레임으로 바꾸면 이미 매핑한 쪽이 옛 내용을 본다.
- 비우거나 캐시에서 뺀 블록의 프레임은 놓기만 하고 다시 쓰지 않는다. 같은 번호가 다시 할당되면 새 프레임을 쓴다. 아직 매핑돼 있을 수 있다.
- `unmap_shared(ino, idx, &frame)`: 지금 캐시의 그 페이지가 이 프레임이 아니면(잘렸다가 다시 생긴 경우) 아무 일도 하지 않는다. 맞으면 마지막으로 한 번 바뀐 것으로 표시하고 센 수를 줄인다.
- 파일 끝 뒤 꼬리는 매핑한 쪽이 더럽힐 수 있으니, 커밋 사본에서 0으로 지우고 파일을 늘릴 때도 0으로 지운다.
- `page()`도 `read()`처럼 이어진 블록을 미리 읽으면 exec가 빨라진다.

**시스콜·프로세스**
- `proc::oom_kill(space: &Rc<Space>)`: 그 공간을 쓰는 모든 프로세스에 SIGKILL.
- 유저 #PF: `space.fault(cr2, access)`가 Err면 `Fault`의 signo, si_code에 `si_addr = cr2`로 시그널. signo가 SIGKILL이면 막을 수 없이 죽인다.

## 6. 리눅스와 일부러 다른 것
- 0x10000 아래는 root여도 매핑할 수 없다(EPERM). NULL 근처 역참조가 늘 죽게.
- PROT_EXEC만 준 페이지도 읽힌다(보호 키를 쓰지 않음).
- MADV_FREE는 바로 비운다(허용된 동작).
- 비공개로 매핑한 파일의 **구멍**에 누가 나중에 쓰면, 이미 읽은 쪽은 0을 계속 본다(POSIX가 정하지 않은 부분).
- THP, 스왑, NUMA, userfaultfd는 없다.

## 7. 시험
1. **`tests/mm/mmabi.c`**: 규칙을 하나씩 찍는 musl 정적 프로그램. 주소를 찍지 않으므로 리눅스와 Ondol의 출력이 한 글자도 다르지 않아야 한다. 리눅스 6.18의 출력은 `tests/mm/mmabi.linux`.
2. **`tests/mm/mmfuzz.c`**: 씨앗 하나로 mmap·munmap·mprotect·mremap·madvise·fork·truncate·pread·pwrite·파이프·직접 접근을 섞고 결과와 메모리 내용을 해시로 찍음. 리눅스에서 씨앗 40개 × 4,000번이 두 번씩 같은 출력. Ondol 출력과 견줘 다르면 `-v`로 첫 차이를 찾는다.
3. **호스트 시험 `tests/mm/host`**: `vma.rs`, `space.rs`, `user.rs`, `reserve.rs`, `reclaim.rs`, `swap.rs`, `syscall/mem.rs`를 고치지 않고 가짜 frame·paging·inode·스왑 디스크 위에서 `cargo test`로 돌린다. `mmfuzz.c`를 그 자리에서 빌드해 같은 씨앗의 출력이 리눅스와 한 글자까지 같은지 보고, 연산마다 2.1의 불변식과 TLB를 검사한다. 할당이 아무 데서나 실패하는 경우, 잠자는 곳마다 다른 스레드가 매핑을 바꾸는 경우, 고정과 fork, ELF bss, 스택, 힙, 파일 자르기, `Uio`는 따로 시험한다. `SEED`, `SEEDS`, `OPS` 환경 변수로 더 오래 돌린다.
4. **시험을 시험하기**: `tests/mm/host/mutate.py`가 커널 소스 사본에 버그를 하나씩 심고(58가지) 위 시험이 잡는지 본다.
5. **`tests/mm/squeeze.c`**: Ondol 안에서 메모리를 열두 가지로 바닥낸다. RAM보다 큰 프로세스 여럿, 페이지 표만 먹기, 매핑 65,530개, fork와 스레드 폭주, 가득 찬 파이프, 더러운 파일, 공유 메모리, 긴 인자, 열린 파일, 그리고 모두 한꺼번에. 죽거나 거절당하는 것은 괜찮지만, 살아남은 프로그램의 내용이 틀리거나(WRONG) 끝난 뒤 메모리가 돌아오지 않으면(LEAK) 실패. 64MB, 256MB, 1GB에서 돌려 보았다. RAM이 크면 느리다(1GB에서 `mixed` 1분 20초).
