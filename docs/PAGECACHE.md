# 페이지 캐시, 공유 매핑, 바이트 락, 여러 코어에서 안전한 VFS

[SMP.md](SMP.md) 8절의 세부다. v1의 [VFS.md](VFS.md)와 [MM.md](MM.md)에서 여기 적지 않은 것은 그대로다. 구현된 대로 적었다(12-25).

**출발점**: v1에는 이미 통합 페이지 캐시가 있다. `ondol-fs`가 쥔 블록 프레임을 `read`, `write`, `mmap`, `exec`이 함께 쓰고, `MAP_SHARED`는 그 프레임을 그대로 매핑한다. 레코드 락도 있다. v1 커널로 SQLite WAL(쓰는 프로세스 넷, 읽는 프로세스 둘, 체크포인트)을 돌리면 코어 하나에서는 결과가 다 맞는다(`tests/wal/run.py`, 240커밋씩 세 번). 그래서 할 일은 새 캐시가 아니라 **코어가 넷이어도 틀리지 않고 줄 서지 않게** 하는 것이다.

## 1. 정한 것과 까닭
| 정한 것 | 까닭 |
|---|---|
| 캐시의 정본은 `ondol-fs` 하나. `Inode`는 같은 프레임을 가리키는 **색인**만 둔다 | 사본을 두면 `write`와 매핑이 갈라지고, "전원이 꺼지면 앞에서 k번째 작업까지"라는 약속도 깨진다 |
| 색인은 언제 버려도 되는 지름길이다. 없으면 크레이트에 묻는다 | 메모리 회수가 간단해지고, 틀릴 수 있는 곳이 자르기 하나로 줄어든다 |
| 매핑으로 바뀐 내용은 커밋할 때 검사값(CRC)으로 찾는다. PTE의 D 비트는 쓰지 않는다 | D 비트를 지우면 다른 코어의 TLB가 옛 D=1을 들고 있어 다음 저장이 흔적을 안 남긴다. 그래서 지울 때마다 슛다운이 든다. 검사값은 IPI가 없고, 사본을 뜨는 김에 계산한다. SQLite의 `-shm`은 8쪽이라 값도 싸다 |
| 이름 트리는 `SleepRw` 하나. 찾기는 함께, 고치기는 혼자 | v1의 "경로 찾기 한 번은 한 락 안"이 주던 두 가지(rename이 안 끼어듦, 폴더 번호가 재사용되지 않음)를 그대로 지키면서 찾기끼리는 나란히 간다. **FLUSH는 이 락을 놓고 기다린다** |
| 파일마다 `wlock` 하나로 `write`, `truncate`, `fallocate`를 한 줄로 | 리눅스의 `i_rwsem`과 같은 몫. 덧붙이기가 섞이지 않는다. `read`와 폴트는 이 락을 잡지 않는다 |
| `fstat`은 크레이트의 짧은 락을 한 번 잡는다. 크기만 `Inode`에 원자 변수로 둔다 | 속성 사본을 하나 더 두면 무효로 만들 자리가 열 군데 생긴다. `read`, `lseek`, 폴트에 필요한 것은 크기뿐이다 |

## 2. 구조
```rust
pub struct Inode {
    pub id: u64,                              // 전역 셈, 다시 쓰지 않음. 프로세스 사이 futex의 열쇠
    pub node: Node, kind: u32, rdev: u32,     // 안 바뀜
    size: AtomicU64,                          // 보통 파일만. wlock을 쥔 쪽만 고침
    index: Index,                             // 잘릴 때마다 커지는 epoch와, 파일 쪽 번호 -> Frame
    wlock: SleepMutex<()>,
    writers: AtomicI32,                       // 양수: 쓰려고 연 수, 음수: 실행 중인 프로그램 수
    pub(crate) locks: Locks,                  // 5절
    pub(crate) fifo: FifoSlot, seen: KCell<..>,
}
struct Index { epoch: AtomicU64, runs: KCell<Runs<Frame>> }          // index.rs. epoch는 락 안에서만 바뀜
struct Runs<F> { runs: BTreeMap<u64 /* 쪽 번호 / 64 */, Box<Run>> }  // runs.rs. 드문드문한 파일도 작게
struct Run { used: u64 /* 최근에 쓴 칸 */, slots: [Option<F>; 64] }
```
| 파일(`kernel/src/vfs/`) | 하는 일 |
|---|---|
| `mod.rs` | 이름 트리의 락(`names`, `edit`, `change`), 마운트, 1초마다 도는 태스크, 미룬 닫기 |
| `index.rs`, `runs.rs` | 색인과 회수. `runs.rs`는 커널에 기대지 않는다 |
| `inode.rs` | `Inode`, inode 표, 읽기·쓰기·자르기, `Exe` |
| `lock.rs`, `ranges.rs` | 바이트 락과 `flock`, 교착 찾기. `ranges.rs`는 v1 그대로 |
| `fdtable.rs`, `file.rs`, `path.rs`, `proc.rs` | fd 표, 열린 파일, 경로, /proc |
| `disk.rs` | 크레이트가 커널에 바라는 것(프레임, 락, 사건, 배경 태스크). 파일시스템 스레드 몫 |

색인 칸은 프레임 참조를 하나 쥔다. 크레이트는 `refs() == 1`인 쪽만 버리므로 **색인에 있는 동안 그 쪽의 프레임은 바뀌지 않는다**(파일시스템 스레드의 약속 1번).

가상 메모리 쪽이 부르는 것:
```rust
inode.epoch() -> u64
inode.cached(idx) -> Option<Frame>          // 색인만 봄. 잠자지 않음. Space.m을 쥔 채 불러도 됨
inode.page(idx) -> Res<Option<Frame>>       // 색인 → 크레이트. 구멍 Ok(None), 파일 끝 너머 ENXIO. 잠잘 수 있음
inode.map_shared(idx) -> Res<Frame>;  inode.unmap_shared(idx, &Frame);   // v1 그대로. 잠잘 수 있음
inode.fsync() -> Res<()>
```

## 3. 색인 규약
**읽기**(`page`): `idx`가 `size` 밖이면 ENXIO → 색인에 있으면 끝 → `e = epoch` → 크레이트에서 받음 → 색인 락 안에서 `epoch == e`일 때만 넣음. 크레이트에는 먼저 `pages`로 뒤이은 열여섯 쪽까지 캐시에 있는 만큼 한꺼번에 묻고, 첫 쪽도 없을 때만 디스크를 기다리는 `page`를 부른다.

**자르기**(`truncate`, O_TRUNC). `wlock`을 쥔 채 이 순서로:
1. `size`를 줄인다. 이때부터 새 `read`와 폴트는 파일 끝을 본다.
2. 크레이트의 `truncate`. 이때부터 크레이트는 옛 프레임을 내주지 않는다.
3. 색인 락 안에서 `epoch`를 올리고 잘린 칸을 비운다(놓는 것은 락 밖에서).
4. `mm::space::truncated(inode, len)`: 공간마다 `Space.m`을 잡아 PTE를 떼고, 슛다운하고, 프레임을 놓는다.

실패하면 `size`를 크레이트의 값으로 되돌리고 3, 4는 그대로 한다.

**폴트**(가상 메모리 쪽이 지킬 것):
- 빠른 길: `Space.m`을 쥔 채 `inode.cached(idx)`가 주면 바로 PTE에 넣는다. 자르기의 3이 뒤에 오면 4가 이 공간을 들르므로 `epoch`를 볼 필요가 없다. 이웃 쪽 미리 매핑(fault-around)도 이걸로 한다.
- 느린 길: `e = inode.epoch()` → 락 없이 `inode.page(idx)`나 `map_shared(idx)` → `Space.m`을 잡고 매핑이 그대로이고 **`inode.epoch() == e`일 때만** 넣는다. 아니면 처음부터.
- 까닭: 4가 이 공간을 먼저 지나갔다면 `epoch`는 이미 올라 있고, 아직이라면 방금 넣은 PTE를 4가 뗀다.
- 공유 쓰기 매핑을 떼는 순서: PTE를 지움 → 슛다운 끝 → `unmap_shared` → 프레임을 놓음. 슛다운 전에 부르면 다른 코어의 마지막 저장이 "바뀐 것 없음"으로 지나갈 수 있다.

`tests/pagecache/model.py`가 이 규약의 모든 끼어들기를 훑는다(자르기 둘, 폴트 둘, 읽기, 떼기, 회수의 일곱 조합). 넷 가운데 하나라도 빼면(epoch를 안 올림, 보지 않고 색인에 넣음, 보지 않고 매핑함, 쓰는 중인 쪽을 버림) 틀린 상태가 나온다.

## 4. 읽기, 쓰기, 디스크에 남기기
- **읽기**: 유저 쪽을 고정 → `cached`/`page` → 프레임에서 프레임으로 복사. 캐시에 있으면 파일시스템 락도 `wlock`도 잡지 않는다. 같은 쪽을 누가 쓰는 중이면 4KB 안에서 섞인 것이 보일 수 있다(리눅스 ext4와 같다).
- **쓰기**: `wlock` → 유저 쪽을 64KB까지 모아 고정 → 크레이트의 `write_pieces` → `size`를 키움. 모으다가 나쁜 주소를 만나면 거기까지만 쓴다. `write`가 돌아온 뒤에 시작한 `read`와 매핑 읽기는 새 내용을 본다. 원본이 유저 메모리이므로 한 번만 읽고, 원본과 대상이 같은 프레임일 수도 있으니 겹쳐도 되는 복사를 쓴다.
- 프레임의 내용은 `&[u8]`로 빌리지 않는다. 다른 코어의 유저가 바꾸는 중일 수 있어서다. `Frame::load(off, &mut [u8])`, `store(off, &[u8])`, `Frame::copy(from, off, to, off, len)`만 쓴다. 예외는 하나, 크레이트의 `write_pieces`에 넘기는 원본(`Pinned::slice`)이고, 크레이트는 그것을 `store`로 한 번만 읽는다.
- **`fsync(fd)`, `fdatasync`, `msync(MS_SYNC)`, O_SYNC 쓰기**: 부르기 전에 끝난 `write`와 매핑에 한 저장이 모두 디스크에 간 뒤 돌아온다. 크레이트가 그 파일의 매핑된 쪽을 사본으로 떠 검사값을 견주고, 바뀐 것을 커밋에 넣는다. 저널과 FLUSH의 순서는 [FS.md](FS.md).
- `msync`는 범위와 상관없이 파일 전체를 남긴다(더 하는 것은 틀린 것이 아니다). `MS_ASYNC`, `MS_INVALIDATE`는 할 일이 없다. 매핑이 곧 캐시다.
- `fsync` 없이 바뀐 매핑은 1초마다 도는 커밋이 거둔다. 그래서 WAL의 `fdatasync`가 `-shm`까지 쓰지 않는다.

## 5. 바이트 범위 락
바이트 락과 `flock`을 `Locks`의 한 `KCell`에 둔다. 주인은 v1처럼 fd 표의 고유 번호(POSIX)나 열린 파일 번호(OFD)다.

- **부딪힘을 보는 것과 거는 것을 한 락 안에서 한다.** v1은 둘을 따로 빌렸다. 코어가 둘이면 두 프로세스가 함께 쓰기 락을 얻는다.
- `F_SETLKW`는 `waiters.wait_int`의 조건 함수 안에서 위의 한 걸음을 되풀이한다. 시그널이면 `ERESTARTSYS`.
- **교착 찾기**: 전역 표 `BLOCKED: KCell<Vec<(기다리는 주인, 막은 주인, 파일)>>`. 순서는 `BLOCKED` → `Locks`. 막힌 쪽만 이 표를 잡고, 그 안에서 다시 보고 → 되면 걸고 → 안 되면 고리를 살핀 뒤 자기 줄을 적는다. 락을 푸는 쪽은 `sleepers`가 0이 아닐 때만 표를 잡아 자기를 가리키는 줄을 지운다. 지우지 않으면 이미 풀린 락 때문에 엉뚱한 `EDEADLK`가 난다. **v1에 실제로 있는 결함이다**: 코어가 하나여도 세 구간을 늘 같은 순서로 거는 프로세스 여섯이 `EDEADLK`를 받는다(`filestress lock`, 씨앗 0xe00a4662). 지워진 줄의 주인은 함께 깨어나 다시 보므로, 아직 막혀 있으면 그때 줄을 다시 적고 고리도 그때 찾는다.
- **`close`와 겨루기**: 한 스레드가 `F_SETLK`를 거는 사이 다른 스레드가 그 fd를 닫으면 락이 주인 없이 남는다. 건 뒤에 fd가 아직 같은 파일인지 다시 보고, 아니면 풀고 `EBADF`(리눅스의 `fcntl_setlk`와 같다).
- **끝난 프로세스의 락**: 부모가 `wait`으로 죽음을 알기 **전에** 풀려 있어야 한다(shmtest의 SIGKILL 시험). 6절의 `leave`가 이것을 맡는다.

## 6. fd 표와 열린 파일
- 칸은 `Free | Kept | Open { file, cloexec }`. `open`, `pipe`, `dup`은 **먼저 번호를 맡아 두고**(`reserve() -> Seat`) 파일을 만든 뒤 채운다(`Seat::fill`). 표가 꽉 찼는데 파일만 생기는 일이 스레드 여럿에서도 없다. `Seat`를 버리면 칸이 돌아온다. 맡아 둔 칸의 `get`은 EBADF, 그 위로 `dup2`는 EBUSY.
- 표에서 꺼낸 `Arc<dyn File>`은 늘 락 밖에서 놓는다.
- **`FdTable::enter()` / `leave()`**: 표를 쓰는 프로세스의 수를 `Arc`의 참조 수와 따로 센다. 마지막 `leave`가 그 자리에서 모든 fd를 닫고 락을 푼다. `/proc/PID/fd`를 읽던 다른 코어가 `Arc`를 잠깐 쥐고 있어도 닫기가 미뤄지지 않는다. **프로세스 쪽은 좀비로 보이기 전에 `leave`를 부른다.** `fork`와 `CLONE_FILES`는 `enter`, `exec`이 함께 쓰던 표를 가르면 새 표에 `enter`, 옛 표에 `leave`.
- `Status.flags`와 `fresh_id`는 원자 변수. 파일 위치 `pos`는 지금처럼 `SleepMutex`이고 `pread`, `pwrite`는 잡지 않는다.
- **실행 중인 파일에 쓰기 막기(ETXTBSY)**: v1은 쓰는 쪽이 프로세스 표를 훑고 `exec`은 `writers`를 봤다. 그 사이가 틈이다. `Inode.writers` 하나로 바꾼다. 쓰려고 열면 0 이상일 때만 +1, `exec`은 0 이하일 때만 -1. 프로세스는 `Exe`(버리면 +1, 복사하면 -1)를 들고 있는다. `open_program`이 준다.

## 7. 이름 트리
```rust
fn names() -> ReadGuard<Names>;     // 찾기. 서로 함께
fn edit()  -> WriteGuard<Names>;    // chmod, chown, utimes: 디스크에 곧 가지 않아도 되는 것
fn change(f: impl FnOnce(&Names) -> Res<R>) -> Res<R>;   // 이름 바꾸기: f → ticket → 락을 놓음 → settle
```
- `Names`는 트리가 잠겨 있다는 표시다. 그동안 이름이 안 바뀌고, 찾은 파일의 번호가 다른 파일에 다시 쓰이지 않는다. 크레이트로 가는 문이기도 하다. 이름을 다루는 함수는 모두 `&Names`를 받는다.
- 찾기, `stat`, `access`, `readlink`, `getdents`, `getcwd`는 `names()`. 이름을 바꾸는 호출은 `change` 안에서 찾기와 고치기를 함께 한다. `settle`을 부르는 곳이 `change` 하나뿐이라 빠뜨릴 수 없다(빠지면 전원 차단 때 끝난 `unlink`가 되돌아오고, sqlite의 롤백 저널 커밋이 사라진다).
- `open(O_CREAT)`은 먼저 `names()`로 찾고, 없을 때만 `change`로 처음부터 다시 한다. SQLite는 있는 파일도 늘 O_CREAT로 연다.
- `settle(t)`는 표를 받을 때까지의 변경이 든 커밋만 기다린다. `sync()`와 달리 공유 매핑을 훑지 않는다.
- 이름 연산은 돌아오기 전에 디스크에 가 있다(v1의 약속). 커밋을 기다리는 동안 다른 코어의 찾기는 계속된다. 새 이름이 디스크보다 먼저 보이는 것은 리눅스와 같다.
- `names()`는 겹쳐 부르지 않는다. 쓰는 쪽이 기다리면 두 번째 읽기가 그 뒤에 서서 스스로를 막는다. `match f(&names())`는 `match`가 끝날 때까지 락을 쥐므로 `let`으로 먼저 받는다.
- 찾은 것이 열린 파일이면(`/proc/PID/fd/N`, 이름 없는 파일) 경로 찾기가 `Arc<Inode>`를 그대로 준다(`Target::Inode`, `Target::Open`).
- **inode 표**: 찾기와 넣기는 표 락 안에서. 두 코어가 함께 만들면 먼저 넣은 것을 쓴다. `Inode::drop`은 **표에 있는 것이 자기일 때만** 지운다. 참조가 0이 된 옛 것을 지우는 사이 다른 코어가 같은 번호로 새것을 넣었을 수 있다. 크기를 읽고 표에 넣는 사이에 다른 코어가 그 파일을 열어 늘리고 닫았을 수도 있어서, 표를 떠난 수(`gone`, 번호로 나눈 64칸)가 그대로일 때만 넣고 아니면 다시 읽는다.
- 미룬 닫기(`tick`)는 원자 변수 `UNCLOSED`로 개수를 먼저 보고, 0이 아닐 때만 줄을 잡는다. 시스콜마다 전역 락을 잡지 않는다. 다른 코어가 닫는 중이면 끝나기를 기다린다. 그래서 `unlink`나 마지막 `close`가 돌아왔을 때 자리는 이미 돌아와 있다.

## 8. 락 순서
```
잠자는 락:  RegFile.pos → Inode.wlock → 이름 트리 → (크레이트 안)
스핀락:     BLOCKED → Locks → FdTable, FsCtx
            Space.m → Inode.index
            (크레이트 안의 짧은 락) → inode 표 → Inode.index → 힙, 프레임
```
- 이름 트리나 크레이트 락을 쥔 채 유저 메모리를 만지지 않는다. `wlock`과 `pos`를 쥔 채 만지는 것은 된다. 폴트는 이 둘과 트리를 잡지 않는다.
- 크레이트를 부르는 함수는 잠잘 수 있으므로 스핀락을 쥔 채 부르지 않는다. `cached`, `epoch`만 예외다.

## 9. 메모리가 모자랄 때
- 크레이트 캐시의 한도는 `Fs::mount`에 넘긴다: RAM의 8분의 1. 색인 칸의 수는 전역 원자 변수로 세고(더하기는 색인 락 안에서. 밖에서 더하면 그 사이 비워져 0 아래로 내려간다), 그 한도의 절반까지만 둔다(색인이 쥔 쪽은 크레이트가 못 버리므로). 넘으면 시계 방식으로(최근에 쓴 칸은 한 번 봐주고) 놓는다.
- `vfs::shrink(n)`: 색인을 n칸 놓음 → 크레이트의 `shrink(n)`(모자라면 커밋하고 제자리에 쓴 뒤 버림).
- 크레이트가 스스로 새 쪽을 얻다가 모자라면(`Frame::zeroed`) 색인을 64칸 놓고 `None`을 준다. 크레이트가 그다음에 버릴 것을 찾는다. 여기서는 스핀락만 잡으므로 크레이트 락 안에서도 된다.
- 매핑된 쪽은 색인에서 빠져도 크레이트가 버리지 않는다. 매핑이 참조를 쥐고 있다.

## 10. 다른 조각과의 약속
| 누구 | 무엇 |
|---|---|
| `mm/space.rs` | 3절의 폴트 규칙, 공유 매핑을 떼는 순서, `truncated`가 돌아올 때 슛다운이 끝나 있을 것. 12-25에 코드와 견주어 맞는 것을 확인함 |
| `proc/` | `FdTable::enter/leave`를 좀비가 되기 전에. 프로세스는 `Exe`를 쥔다 |
| `fs/`(크레이트) | `&self`인 호출, 참조가 있는 동안 프레임이 안 바뀜, 이름 연산은 커밋하지 않고 돌아오기와 `ticket`/`settle`, 겹친 커밋 나눠 쓰기, `pages`, `write`의 원본은 한 번만 읽기, 1초마다와 깨울 때 부르는 `maintain` |

## 11. 시험
| 자리 | 무엇 |
|---|---|
| `tests/pagecache/model.py` | 3절의 모든 끼어들기를 훑는 모형 |
| `tests/vfs-host` | `runs.rs`를 단순한 모형과 견줌 |
| `tests/vfs-smp` | 커널의 `vfs/`, 파일 시스콜, `sync.rs`, `frame.rs`를 고치지 않고 호스트의 스레드 넷에서, 디스크와 tmpfs와 오버레이 위로 돌림. QEMU보다 훨씬 잦게 부딪힌다. `sabotage.py`는 결함 열다섯을 심어 모두 찾는지 본다 |
| `tests/smp/filestress.c` | 게스트 안의 프로세스와 스레드. 아래 표 |
| `tests/wal/run.py` | SQLite WAL: 쓰는 프로세스 넷, 읽는 프로세스 둘, 체크포인트 |
| `tests/abi/run.py 'vfs/*' 'fuzz/fs*'` | 리눅스와 한 글자씩 견줌 |

`filestress`는 리눅스(4코어)에서 먼저 통과했다. 여러 프로세스와 스레드가 스스로 틀린 것을 찾는다. `python3 tests/smp/run.py --smp 4 [시험…]`. 온돌도 네 코어에서 모두 통과한다. `-j 4`는 기계 넷을 나란히 띄운다. 가상 코어가 아무 데서나 멈춰서, 조용한 컴퓨터에서 30초 동안 안 보이던 결함(폴트가 `epoch`를 안 봄)이 1초 안에 드러났다. `sabotage.py`는 커널에 결함 다섯을 심어 이 시험들이 찾는지 본다.
| 시험 | 무엇이면 실패 |
|---|---|
| `map` | 한 파일을 매핑, `pread`, `pwrite`, `ftruncate`로 함께 만질 때, 한쪽이 끝낸 것을 다른 쪽이 못 봄 |
| `cut` | 파일이 잘리는 순간에 폴트한 쪽이 잘려 나간 쪽을 계속 매핑하고 있음 |
| `count` | 공유 매핑의 원자 덧셈이 하나라도 사라짐(`fsync`가 함께 돎) |
| `append` | O_APPEND로 쓴 기록이 섞이거나 사라짐 |
| `lock` | 겹치는 범위의 락을 둘이 얻음, 고리가 없는데 `EDEADLK`, 끝난 뒤 락이 남음 |
| `kill` | SIGKILL로 죽은 프로세스의 락이 `wait` 뒤에도 남음 |
| `name` | 늘 있는 이름이 잠깐이라도 `ENOENT`, O_EXCL을 둘이 얻음 |
| `fd` | 스레드들이 받은 번호가 겹치거나 샘 |
| `press` | 메모리의 한 배 반인 파일을 읽고 쓰고 매핑할 때(쪽이 계속 버려지고 다시 읽힘) 옛 내용이나 다른 쪽이 보임. `--mem 24M`에서도 돌린다 |

v1 커널(코어 하나)은 `lock`만 빼고 모두 통과한다. `lock`은 5절의 결함 때문이다.

## 바뀐 것
- 12-25: 자르기와 폴트의 겨루기는 파일마다의 `epoch` 하나로 정함(총괄. SMP_PROC.md의 전역 `CUTS`는 두지 않음). `Inode.id`를 더함. 시험을 `filestress` 하나로 모음.
- 12-25 구현: `Tree`/`TreeMut` 대신 `names`, `edit`, `change`. `settle`을 부르는 자리가 하나라서 시험 빌드의 패닉이 필요 없어짐. inode 표에 `gone`을 더함(vfs-smp가 찾을 수 있는 결함). `/proc/cpuinfo`, `/proc/stat`, `/proc/PID/stat`의 코어 번호가 진짜 값임.
- 남은 것: `poll`은 아직 전역 줄 하나에서 기다린다.
