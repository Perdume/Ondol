# Ondol v2: 주소 공간·프로세스·스레드를 여러 코어에서 (스레드·TLB 스레드, 2026-12-25)

`SMP.md`가 정본이고, 이 문서는 그 3절(락 순서)과 4절(슛다운)을 `mm/{tlb,space,vma,user}.rs`와 `proc/`에 풀어 쓴 것이다. 코드보다 먼저 쓰고, 구현을 마친 뒤 달라진 곳을 구현에 맞췄다. 7절은 v1 코드에서 여러 코어가 함께 부르면 깨지던 곳의 목록이다(줄 번호는 v1, 20b1e4e).

## 1. 슛다운 (`mm/tlb.rs`)

### 1.1 자료
```rust
#[repr(align(64))]
struct Slot { start: AtomicU64, end: AtomicU64, asked: AtomicU64, done: AtomicU64 }
pub struct Cpu {                    // percpu::Cpu의 `tlb` 칸
    inbox: AtomicU64,               // 부탁해 둔 코어들의 비트
    active: AtomicPtr<AtomicU64>,   // 지금 CR3에 올린 공간의 `cpus`
    slots: [Slot; MAX_CPUS],        // 보내는 코어마다 하나
    served: AtomicU64,              // 들어준 수. 자체 시험이 봄
}
```
자리 하나는 보내는 코어만 쓴다. 보내는 코어는 앞 부탁이 끝나기 전에 새 부탁을 하지 않고, 기다리는 동안 다른 태스크로 바뀌지 않으므로(커널 비선점) 락이 필요 없다.

### 1.2 보내기: `shoot(cpus, start, end)`
1. (부른 쪽이) PTE를 원자적으로 고친 뒤
2. `fence(SeqCst)`
3. 이 코어를 스스로 비움. 32페이지까지는 `invlpg`, 넘으면 CR3 재적재
4. `targets = cpus.load(SeqCst) & !나`
5. 받는 코어의 내 자리에 `start`, `end`를 쓰고 `asked += 1`(Release), `inbox.fetch_or(내 비트, SeqCst)`. 다 쓴 뒤 IPI 0xF2를 한꺼번에
6. 모두 `done == asked`(Acquire)가 될 때까지 `service()`를 부르며 돔. 20초가 넘으면 `KERNEL PANIC: tlb shootdown timeout`과 답하지 않은 코어, 기다리던 코어의 번호

### 1.3 받기: `service()`
`inbox.swap(0, SeqCst)`로 비트를 거두고, 비트마다 자리의 구간을 읽어 **실제로 비운 뒤** `done = asked`(Release). 어떤 락도 잡지 않고 할당도 하지 않는다. 비트가 없으면 읽기 한 번으로 끝난다. IPI 처리기는 `service()`와 EOI뿐이다. 고리에서 먼저 처리해 버린 부탁의 IPI가 나중에 와도 할 일이 없을 뿐이다.

### 1.4 왜 맞나
- **놓치는 코어가 없다.** 올리는 쪽은 `cpus`에 비트를 넣고(SeqCst RMW) CR3를 올린다. 쏘는 쪽은 PTE를 고치고 SeqCst 장벽을 지나 `cpus`를 읽는다. 쏘는 쪽이 비트를 못 봤다면 그 코어의 표 걷기는 새 PTE를 본다. 내리는 쪽은 다른 CR3를 올린 **뒤에** 비트를 뺀다. 비트가 없는 코어에는 이 공간의 항목이 없다. 커널은 유저 구간에 전역(G) 항목을 만들지 않는다.
- **교착이 없다.** 기다리는 코어는 모두 `service()`를 돌리므로, 두 코어가 서로에게 쏘거나, 내가 쥔 락을 상대가 돌며 기다려도 답이 온다. 돌지 않고 길게 일하는 코어는 늦을 뿐이고 `leave`, `breathe`, idle, 유저 모드(IF=1)에서 반드시 답한다.
- **프레임은 응답 뒤에만 놓는다.** 다른 코어가 옛 항목으로 읽고 쓸 수 있는 동안에는 참조가 남아 있다.

모든 끼어들기 순서를 따지는 모형 검사는 `tests/smp/model.py`(3코어, x86 저장 버퍼, CPU가 멋대로 앞서 표를 걷는 것까지. 4초). 다섯 장면에서 맞고, 규칙 여덟 가지(장벽, 부탁 비트, 비운 뒤 답하기, 답을 받은 뒤 놓기, 올릴 때와 내릴 때의 비트 순서, 기다리며 답하기, 락을 돌며 답하기) 가운데 하나를 빼면 반드시 깨진다.

모형이 알려 준 것 하나: "비운 뒤 답하기"와 "CR3를 바꾼 뒤 비트 빼기"는 유저 페이지만 보면 어겨도 드러나지 않는다(그 사이 커널에 있으므로). **페이지 표 프레임을 버릴 때** 드러난다. CPU는 커널 모드에서도 유저 쪽 표를 앞서 걸을 수 있고, 버려진 표에 A·D 비트를 써 버린다.

### 1.5 다른 두 가지
- `shoot_tables(cpus)`: 페이지 표 프레임을 버리기 전. 구간 대신 "전부"를 부탁한다. x86은 `invlpg`로도 상위 단계 캐시를 비우지만 여러 자리일 때 헷갈리지 않게 통째로 비운다.
- `shoot_kernel()`: 온라인 코어 모두, 전역 항목까지(CR4.PGE를 껐다 켬). 힙 락이나 스택 창고 락을 쥔 채 불러도 된다. 자주 부르면 느리므로 `heap`·`paging` 쪽에서 모아 부른다(SMP.md 7절).

### 1.6 스케줄러와의 약속
- 유저 공간의 CR3를 바꾸는 곳은 `Space::activate()` → `tlb::activate()` 하나. 락을 잡지 않고(뿌리 주소는 만들 때 정해지는 원자값) `tlb`의 비트를 함께 고친다. 스케줄러 락 안에서 불러도 된다.
- **idle은 커널 공간으로 바꾼다.** 앞 태스크의 공간을 올린 채 쉬면 그 공간이 버려질 때 뿌리 표가 남의 메모리가 된다. 마지막 태스크가 나갈 때 `cpus == 0`이 아니면 패닉한다.
- 벡터 0xF2는 유저 모드, idle, `breathe`에서 `tlb::service()`만 부르고 돌아간다. 스케줄러를 거치지 않는다.

## 2. 주소 공간 (`mm/space.rs`)

### 2.1 무엇이 어디에
| 칸 | 지키는 것 |
|---|---|
| `id: u64` | 만들 때 한 번. 다시 쓰지 않는 번호. futex 열쇠 |
| `root` | 만들 때 한 번 |
| `presence.cpus: AtomicU64` | 1.4의 순서 |
| `presence.users: AtomicUsize` | 이 공간에서 도는 태스크 수(2.5) |
| `condemned: AtomicU64` | 고른 시각. `compare_exchange`로 OOM이 두 번 고르지 않게 |
| `limits`, 구역 표, 페이지 표 내용, `used` | `Space.m`(순서 5) |

페이지 표 안의 살아 있는 항목은 `m`을 쥐고도 원자적으로만 고친다. 다른 코어의 CPU가 읽고 있다. A·D 비트는 처음부터 켜 두어 CPU가 항목을 고칠 일이 없다.

### 2.2 떼기(`zap`)는 두 걸음
프레임을 담아 둘 목록을 따로 할당하지 않는다. 항목 자체를 목록으로 쓴다.
1. 구간의 살아 있는 항목마다 P 비트만 끔(주소와 소프트웨어 비트는 남김)
2. `shoot` 한 번
3. 구간을 다시 걸으며 항목을 0으로 하고 프레임을 놓음

모두 `m` 안에서 한다. 그 사이 다른 코어의 폴트는 `m`을 돌며 기다리고 `service()`로 답한다. 부르는 태스크가 이 공간의 하나뿐인 태스크이면(`users == 1`이고 지금 올라 있는 공간이 이것) 한 걸음으로 줄인다(`Presence::is_private`). 태스크를 늘릴 수 있는 이가 나뿐이라 그동안 다른 코어가 올릴 수 없다. `cpus`에 나뿐인지로 정하면 안 된다. 보고 나서 떼는 사이에 다른 코어가 올릴 수 있다.

프레임을 놓다가 `Drop`이 밖으로 부르는 것(`Trash.direct`, 공유 매핑의 `unmap_shared`)은 `m`을 놓은 뒤에.

### 2.3 갈아 끼우기와 권한
| 일 | 슛다운 | 까닭 |
|---|---|---|
| 빈 자리 채우기 | 없음 | 없는 항목은 캐시되지 않는다 |
| 같은 프레임, 권한 늘리기 | 없음 | 다른 코어의 쓸데없는 폴트는 "이미 됨"으로 돌아간다 |
| COW로 다른 프레임(`install`이 항목을 덮음) | 항목 0 → 쏨 → 새 항목 → 옛 참조 놓음 | 새 항목부터 쓰면 한 스레드가 새 값을 본 뒤 다른 스레드가 옛 값을 읽을 수 있다 |
| `mprotect`로 줄임 | 구간을 다 고친 뒤 한 번, 돌아가기 전 | G6 시험 A |
| `MAP_FIXED` 덮기 | `zap`과 같음 | G6 시험 B |
| `mremap`의 옮기기(`carry`) | 옛 구간 쏨 → `m`을 놓음 | 옛 주소로 쓰면 안 된다 |
| fork 때 부모를 읽기 전용으로 | 자식이 태어나기 전, 부모의 `m` 안 | 늦으면 부모의 다른 스레드가 자식의 메모리에 쓴다 |
| 표 프레임 버리기(`free_empty`) | 항목 0 → `shoot_tables` → 버림 | 다른 코어가 그 표를 걷는 중일 수 있다 |

`refs() == 1`이면 COW에서 그냥 쓰게 하는 지름길은 `m` 안에서만 맞다. 이 프레임을 새로 얻을 길이 `m`뿐이기 때문이다. 다른 공간이 참조를 놓아 2에서 1이 되는 순간과 겹쳐도, 그쪽은 이미 슛다운을 마친 뒤라 안전하다.

### 2.4 파일 줄이기와의 겨루기
폴트는 `m` 밖에서 페이지를 얻고(잠잘 수 있음) `m` 안에서 꽂는다. 그 사이 다른 코어가 파일을 줄이고 `truncated()`로 매핑을 걷어 내면, 잘려 나간 페이지가 뒤늦게 꽂힌다.
- 규약은 [PAGECACHE.md](PAGECACHE.md) 3절. 자르는 쪽은 `inode.epoch()`를 올리고 색인을 비운 **뒤에** `truncated()`를 부르고, `truncated()`는 모든 공간의 슛다운을 마치고 돌아온다.
- 빠른 길: `m`을 쥔 채 `inode.cached(idx)`가 준 프레임은 바로 꽂는다. 이웃 페이지 미리 꽂기도 같다.
- 느린 길: `e = epoch()` → `m` 밖에서 `page`나 `map_shared` → `m` 안에서 구역이 그대로이고 `epoch() == e`일 때만 꽂음. 아니면 처음부터.
- 공유 쓰기 매핑 떼기: 항목 지움 → 슛다운 → `m`을 놓음 → `unmap_shared` → 프레임 놓음.
- `Shm`(이름 없는 공유 매핑)의 페이지는 "없으면 만들기"를 그 락 안에서 한 번에. 따로 보고 넣으면 두 공간이 같은 자리에 다른 프레임을 만든다.

### 2.5 마지막에 나가는 이
"프로세스가 끝났다고 알려지면 메모리와 fd는 이미 놓였다"가 v1의 약속이고 G6의 누수 검사가 여기에 기댄다. v1은 `Rc`의 마지막 참조로 이것을 지켰지만, 이제 `/proc`을 읽는 다른 코어가 `Arc`를 잠깐 쥐고 있을 수 있다. **`Arc::strong_count`로 정하는 곳은 모두 없앤다**(`exec.rs:300`, `exit.rs:74`).
```rust
Space::enter(&self)     // CLONE_VM으로 태스크가 늘 때
Space::leave(&self)     // set_space로 떠난 뒤. 마지막이면 여기서 모두 떼고, 그다음부터 폴트·복사는 EFAULT
FdTable::enter/leave    // 같은 모양(PAGECACHE.md 6절). 마지막이면 모든 fd를 닫음
```
`change_space`의 `clear_tid`는 `users > 1`일 때만 쓰고 깨운다(리눅스와 같음).

### 2.6 유저 메모리 읽기 (`mm/user.rs`)
유저는 다른 코어에서 그 메모리를 고치고 있다.
- `cstr`는 유저 메모리에서 끝을 찾은 뒤 다시 읽는다. 먼저 복사하고 복사본에서 찾는다.
- 자리가 맞는 4·8바이트는 원자 명령 하나로 읽고 쓴다(futex 낱말, `clear_tid`, `PARENT_SETTID`).
- 유저 프레임을 `&[u8]`로 빌려주지 않는다. 원시 포인터 복사만.
- `Space::word(va) -> Option<u32>`: `m` 안에서 표를 걸어 있으면 원자적으로 읽음. 잠자지 않음. futex용.

## 3. 프로세스 (`proc/mod.rs`): 락 나누기

### 3.1 `TREE` (순서 1)
```rust
pub(super) struct Tree { pids, tids, next_id, held_ids }
static TREE: KCell<Tree>;

/// 프로세스 안에 있지만 TREE가 지키는 값. 열쇠(&Tree, &mut Tree)가 있어야 열린다.
struct InTree<T>(UnsafeCell<T>);
fn get<'a>(&'a self, _: &'a Tree) -> &'a T;      fn get_mut<'a>(&'a self, _: &'a mut Tree) -> &'a mut T;
```
`Tree`는 하나뿐이고 밖으로 나오지 않으므로 `&mut Tree`를 가진 이는 하나다. 그래서 `get_mut`이 건전하다(한 번에 한 칸만 빌릴 수 있는 것도 컴파일러가 지킨다).

TREE가 지키는 것: 두 표, `family`(부모와 자식), **Zombie가 되는 순간과 거두기**. `pgid`, `sid`는 원자값이되 쓰기는 TREE 안에서만(`setsid`, `setpgid`의 검사와 쓰기가 한 번에). 읽기는 어디서나.

### 3.2 `Process.sig` (순서 3)
```rust
pub(super) struct SigState {           // proc/signal.rs
    threads: Vec<Arc<Task>>,
    acts: Arc<KCell<[SigAction; 64]>>, // CLONE_SIGHAND로 남과 나눠 쓸 수 있어 자기 락이 있다. sig 안에서만 잡음
    stop: Option<Stop>,                // 멈추라는 시그널이 걸려 있음, 모두 멈췄고 부모에게 알렸는지
    continues: u64,                    // SIGCONT가 올 때마다 1. 꺼낸 멈춤이 아직 유효한지 봄
    stop_news: Option<u32>, continue_news: bool,
    past_times: Times,
}
```
시그널 줄 `SigQueue`는 `Process.pending`과 `Thread.pending`에 있고, 비트는 원자값, 목록은 자기 락이다. 고치는 것은 모두 `sig` 안에서. `halted`(멈춤 자리에 닿음), `exiting`, `status`(끝난 까닭)도 쓰기는 `sig` 안에서만 한다.

**락 없이 읽는 것**: `Process.flags`(DYING, STOPPED, ZOMBIE), 두 `pending`의 비트, `Thread`의 `exiting`, `blocked`, `awaited`, `parked`. `signal_pending()`, `is_doomed()`, `fatal_pending()`은 이것만 읽는다. 스케줄러가 태스크 락(8) 안에서 잠들기 직전에 부르고, 그때 다른 코어는 `sig`(3)를 쥔 채 태스크 락을 기다릴 수 있기 때문이다.

깨움이 새지 않는 까닭: 보내는 쪽은 비트를 켠 뒤 태스크 락을 잡고(`sched::interrupt`), 자는 쪽은 태스크 락 안에서 "잠" 상태로 바꾼 뒤 비트를 본다. 어느 쪽이 먼저든 한쪽은 다른 쪽을 본다.

### 3.3 끝잎 락
`cred`, `rlimits`, `comm`, `exe`, `span`, `itimers`, `fs`, `files`(가리키는 `Arc`만): 각자 `KCell`. 안에서 다른 락을 잡지 않고, `Arc`를 놓지 않는다. `peak_rss`는 `fetch_max`.

### 3.4 규칙
- `TREE → sig → acts → 태스크`. 거꾸로 없음. **두 프로세스의 `sig`를 겹쳐 잡지 않는다.** 자식 소식은 자식의 `sig`에서 다 읽어 놓고 부모에게 보낸다.
- `sig` 안에서 잠자거나 유저 메모리를 만지지 않는다.
- `group()`, `all()`이 준 목록을 돌며 고치는 곳은 TREE 안으로. 읽기만 하는 `/proc`은 그대로 목록으로.
- `Arc<Process>`, `Arc<Task>`는 TREE·`sig` 밖에서 놓는다.

## 4. 시그널 (`proc/signal.rs`)

### 4.1 보내기
`generate(p, to, info)`는 `sig` 한 구간에서: 죽는 중인가 → STOP과 CONT 서로 지우기 → 받을 스레드 고르기 → 줄에 넣고 사본 켜기 → `sched::interrupt(고른 스레드)`. 구간 밖에서 고르면 그 사이 고른 스레드가 시그널을 막거나 끝난다.
- 고르기: `awaited`이거나 막지 않은, `exiting`이 아닌 첫 스레드.
- 유저 모드로 돌고 있는 스레드에는 재스케줄 IPI가 간다(`sched::interrupt`의 넓어진 뜻). 다음 틱을 기다리지 않는다.
- `to`가 이미 `threads`에 없으면 `ESRCH`.
- 부모에게 알릴 일(CONT로 풀림)은 구간을 나온 뒤 `announce_change`.
- `send_group`은 TREE를 쥔 채 돈다. 4.5와 짝이다.

### 4.2 다시 고르기
프로세스 앞으로 온 시그널은 고른 스레드 하나만 깨운다. 그 스레드가 꺼내기 전에 막거나(`sigprocmask`, `ppoll`·`sigsuspend`의 임시 마스크) 끝나면 다른 스레드가 자고 있는 채로 남는다. `set_blocked`와 스레드 끝내기는 `sig` 안에서 하고, 새로 막은 것 중 프로세스 줄에 있는 것이 있으면 받을 수 있는 다른 스레드를 깨운다.

### 4.3 꺼내기 (`settle`)
꺼내기, 처리기 읽기, `SA_RESETHAND`로 되돌리기가 `sig` 한 구간. 두 스레드가 같은 처리기를 두 번 부르지 않는다. 프레임 쌓기(유저 메모리)는 밖에서.

### 4.4 멈춤
1. 꺼낸 시그널이 멈춤이면 `continues` 값을 기억하고 `sig`를 놓음
2. SIGSTOP이 아니면 TREE에서 고아 그룹인지 봄
3. `sig`에서 `continues`가 그대로일 때만 `stopped`를 켜고 모두 깨움. 달라졌으면 그 멈춤은 없던 일
4. 스레드마다 `settle`에서 `halted`를 켜고 잔다. **마지막 스레드가 닿았을 때** `stop_news`를 켜고 부모에게 알린다. v1처럼 곧바로 알리면 `waitpid(WUNTRACED)`가 돌아온 뒤에도 다른 코어의 스레드가 돌고 있다
5. 닿지 않은 스레드가 끝나 버리면 그 스레드가 나가며 4를 대신 본다
6. CONT나 죽음은 `stopped`를 끄고 `halted`를 모두 끄고 `resume`을 깨움

### 4.5 `clone`과 그룹 시그널 (`proc/fork.rs`)
마지막 구간은 TREE 안에서: (새 스레드면 `sig`도 잡고 `is_doomed`를 봐서, 끝나는 프로세스에 스레드를 더하지 않음) → 표에 넣음. 그룹으로 보낸 시그널이 clone을 시작한 뒤에 왔다면(`Process.group_signals`가 달라짐) `ERESTARTNOINTR`로 처음부터 한다. 시작하기 전에 이미 와 있던 것은 첫머리에서 본다(그 수를 읽은 뒤 `signal_pending()`이면 처음부터). 다른 스레드가 막 꺼낸 죽음의 시그널은 구간 안에서 부모의 `sig`를 잡고 `is_dying()`으로 본다. 자기 앞으로 온 보통 시그널로는 물리지 않는다. 1ms 타이머를 켠 채 fork하는 큰 프로그램이 영영 못 끝내기 때문이다.

차례: 자리 확보 → 번호 → 공간(`fork` 또는 `enter`) → `CHILD_SETTID` → 표에 넣기 → **`PARENT_SETTID`** → `sched::start`. v1은 시작한 뒤에 `PARENT_SETTID`를 썼다. musl의 새 스레드는 곧바로 `self->tid`를 읽으므로 0을 볼 수 있다.

시작하지 않은 태스크에 `sched::interrupt`가 불리면 아무 일도 없다.

### 4.6 `sigtimedwait`
`sig` 안에서 꺼내 보고, 없으면 같은 구간에서 `awaited`를 켠다. `signal_pending()`은 `awaited`에 든 것도 "왔다"로 센다. 그래서 켠 뒤 잠들기 전에 온 것을 놓치지 않는다. 끝낼 때도 마지막 꺼내기와 `awaited` 끄기가 한 구간이다.

### 4.7 폴트가 만드는 시그널
`force`(처리기 되돌리기, 막음 풀기, 줄에 넣기)가 한 구간. 두 스레드가 함께 죽을 때 상태는 먼저 온 쪽 것(`die`는 DYING이 아직 꺼져 있을 때만).

## 5. 끝내기, 기다리기, 갈아 끼우기 (`proc/{exit,exec,timer}.rs`)

### 5.1 스레드가 나감 (`leave_process`)
1. `note_rss`, `clear_tid`에 0과 futex 깨우기, 커널 공간으로, `Space::leave`, vfork 문 열기
2. **한 구간(TREE와 `sig`)에서**: `tids`에서 빼기, 시간 더하기, `threads`에서 빼기, 4.2와 4.4의 5, `last = threads가 비었나`. 두 코어가 함께 나가도 마지막은 정확히 하나
3. 마지막이면 `end_process`, 아니면 `thread_gone.wake_all()`

### 5.2 프로세스가 끝남 (`end_process`)
1. 락 없이: `FdTable::leave`, `fs`, `exe` 놓기. 세션 우두머리면 `tty::session_ended`(tty 락 안에서는 누구에게 보낼지만 정하고, 놓은 뒤 보냄)
2. **TREE 한 구간**: 고아가 될 그룹 모으기 → Zombie → 자식들을 init에게 → 이미 죽은 자식은 init에게 알림 → 고아 그룹에 HUP, CONT → 부모에게 알림, 부모가 원하지 않으면 바로 거둠
3. 밖에서: `child_news.wake_all()`(부모와 init), 거둔 `Arc` 놓기

나뉘면 부모와 자식이 함께 끝날 때 자식이 죽은 부모에게 알리고 아무도 거두지 않는다.

### 5.3 `wait`
`child_news.wait_int(None, || TREE.with(훑기와 거두기))`. 같은 자식을 두 스레드가 거두지 못한다. 거둘 것이 없으면 `None`, 자식이 없으면 `Some(Err(ECHILD))`. 시그널로 깼으면 한 번 더 훑고 `ERESTARTSYS`(그 시그널이 바로 그 자식의 SIGCHLD일 수 있다). `stop_news`는 자식의 `sig`에서 꺼내므로 한 사람만 받는다.

### 5.4 `execve`가 다른 스레드를 끝냄
v1에서는 두 스레드가 함께 exec하면 서로에게 `exiting`을 켜고 둘 다 죽는다.
1. `sig` 한 구간에서: 내가 이미 끝나는 중이면(`is_doomed`) 진 쪽이니 돌아가서 끝남. 아니면 나머지 모두에 `exiting`을 켜고 깨움. 두 스레드가 함께 와도 한 구간이라 하나만 이긴다
2. `wait_killable(thread_gone, threads에 나뿐인가)`. 죽을 때 말고는 시그널에 안 깸
3. 첫 스레드가 아니면 TREE에서 번호를 pid로 바꿈(옛 번호는 `tids`에서 빠짐)
4. `files`를 남과 나눠 쓰고 있으면(`FdTable::is_shared`) 사본으로 바꾸고 옛것은 `leave`, `acts`도 사본

되돌아갈 수 없는 곳(1) 앞에서 실패할 수 있는 일을 다 한다. v1의 순서 그대로다.

### 5.5 타이머
`NEXT` 최솟값 하나로는 `setitimer`와 `tick`이 겹칠 때 알람을 잃는다.
- `ALARMS: KCell<BTreeSet<(만료, pid)>>`와 첫 만료의 원자 사본(`FIRST`). 순서: `itimers → ALARMS`.
- `tick`: 어느 코어든 사본을 보고 지났으면 `ALARMS`에서 지난 것을 꺼낸다(꺼낸 코어만 처리). 프로세스마다 `itimers`에서 만료가 그대로인지 보고 다시 걸고, 놓은 뒤 SIGALRM.
- CPU 시간 타이머와 `RLIMIT_CPU`는 그 스레드가 도는 코어의 틱에서. 두 코어가 함께 볼 수 있으니 `itimers` 안에서 비교하고 다시 건다.

### 5.6 스케줄러와의 약속
- `sched::interrupt(t)`: 태스크 락 안에서 상태를 봄. 끼어들 수 있게 자면 깨우고, 다른 코어에서 돌고 있으면 0xF1. 커널 안에서 돌고 있어도 보내도 된다(나갈 때 어차피 `settle`). 아직 시작 전이거나 끝났으면 아무 일 없음
- 끼어들 수 있는 잠은 태스크 락 안에서 `proc::signal_pending()`을 부른 뒤에 든다
- `Task::{tid, times, nice, state}`는 원자값. `Task::space()`는 락 안에서 `Arc`를 복사
- `leave`(유저로 가는 끝)는 IF=0에서 `return_to_user`를 부른 뒤 다시 켜지 않고 나감. 그 사이에 온 시그널의 IPI는 유저로 나가자마자 걸린다

## 6. futex (`proc/futex.rs`)
- 열쇠: `(종류, 번호, 자리)`. 혼자 쓰는 메모리와 `FUTEX_PRIVATE`는 (공간, `Space.id`, 주소), 공유는 (`Shm`이나 `Inode`의 다시 쓰지 않는 번호, 파일 안 자리). v1의 포인터 주소는 다시 쓰이므로 남의 것을 깨울 수 있다. `Inode.id`와 `Shm.id`는 다시 쓰지 않는 전역 번호다.
- 통 64개, 통마다 `KCell<Vec<Arc<Waiter>>>`(순서 4).
- 기다리기: 통 락 안에서 `Space::word` → 다르면 `EAGAIN`, 매핑이 없으면 락을 놓고 채운 뒤 다시, 같으면 줄에 넣음 → 락을 놓고 `queue.wait_int(…, || woken)`. 낱말을 바꾸고 깨우는 쪽도 통 락을 지나므로, 줄에 서기 전의 깨움이라면 새 값이 보인다. 미리 프레임을 고정해 두고 읽으면 안 된다. COW로 프레임이 바뀌면 옛 값을 읽는다.
- 시간이 다 됐거나 시그널이면 통에서 자기를 뺀다. 이미 없으면 깨워진 것이니 0을 돌려준다.
- 옮기기(`REQUEUE`): 통 락 둘을 겹쳐 잡지 않는다(같은 종류의 락이다). 앞 통의 락 안에서 값을 견주고, 옮길 이들의 열쇠를 바꿔 빼낸 뒤, 뒤 통에 넣는다. 그 사이 이들은 어느 줄에도 없다. 그때 온 깨움은 옮기기 전에 온 것으로 치고, 그때 그만두려는 이는 자기가 어느 줄에든 나타나거나 깨워질 때까지 `sync::relax()`로 돈다. 잠드는 곳은 `Waiter`마다 자기 대기열이라 옮겨도 그대로다.
- 깨우기: 락 안에서 꺼내고 `woken`을 켬, 밖에서 `wake`.
- 여유가 있으면 `set_robust_list`(273): 스레드가 나갈 때 목록을 걸어 `FUTEX_OWNER_DIED`. 지금 대상 바이너리는 쓰지 않는다.

## 7. v1에서 깨지는 곳
| 자리 | 무슨 일이 나나 | 고침 |
|---|---|---|
| `space.rs` `Inner::zap` | 비우기 전에 프레임을 놓아, 다른 코어가 남의 것이 된 프레임을 읽고 쓴다 | 2.2 |
| `space.rs` `install`, `unshare` | COW 뒤 다른 스레드가 옛 프레임을 계속 본다 | 2.3 |
| `space.rs` `protect` | 이 코어만 비운다 | 2.3 |
| `space.rs` `copy_into` | fork 뒤 부모의 다른 스레드가 자식과 나눈 프레임에 쓴다 | 2.3 |
| `space.rs` `carry`, `shift` | 옮긴 뒤 옛 주소로 계속 쓴다 | 2.3 |
| `paging.rs` `free_empty`, `PageTable::drop` | 다른 코어가 걷는 표를 버린다. 이 코어의 CR3만 본다 | 1.5, 1.6 |
| `space.rs` `activate` | 스케줄러 안에서 `m`을 잡는다 | 1.6 |
| `space.rs` `fetch`, `settle` | 줄어든 파일의 페이지가 뒤늦게 꽂힌다 | 2.4 |
| `space.rs` `Shm::get`, `put` | 한 자리에 프레임 둘 | 2.4 |
| `space.rs` `key` | 포인터 주소가 다시 쓰인다 | 6 |
| `space.rs` `used`, `condemned` | `Cell`을 여러 코어가 고친다 | 2.1 |
| `space.rs` `each_space` | `Weak`를 되살려 마지막 참조를 엉뚱한 락 안에서 놓는다 | 목록을 모아 락 밖에서 |
| `user.rs` `cstr` | 찾은 뒤 다시 읽는다 | 2.6 |
| `proc/mod.rs:211` `FreshId` | 한도 검사와 번호 잡기가 따로 | TREE 한 구간 |
| `proc/mod.rs:583` `setsid`, `setpgid` | 검사와 쓰기 사이에 그룹이 생긴다 | TREE 한 구간 |
| `proc/mod.rs:422` `die` | 두 코어가 함께 상태를 정한다 | `sig` 안에서 먼저 온 쪽 |
| `proc/mod.rs` `space()` | 첫 스레드가 이미 떠났으면 커널 공간을 준다 | 떠나지 않은 스레드를 찾음 |
| `proc/mod.rs` `times` | 나가는 스레드의 시간이 두 번 또는 0번 세진다 | `sig` 한 구간 |
| `fork.rs:108` `PARENT_SETTID` | 자식이 먼저 돌아 0을 읽는다 | 4.5 |
| `fork.rs:95` 끝 구간 | 그룹 시그널이 새 자식을 놓친다. 죽는 프로세스에 스레드가 붙는다 | 4.5 |
| `fork.rs` `Gate`, `futex.rs`, `wait`, `thread_gone`, `resume` | 조건을 보고 잠드는 사이의 깨움을 놓친다 | `WaitQueue::wait*` |
| `signal.rs` `generate` | 고른 스레드가 막거나 끝난다. 유저 모드 코어는 틱까지 모른다 | 4.1, 4.2 |
| `signal.rs` `settle` | 처리기를 두 번 부른다. 꺼낸 STOP이 CONT를 덮는다. 너무 이른 멈춤 알림 | 4.3, 4.4 |
| `signal.rs` `wait_for` | 꺼내 본 뒤 `awaited`를 켜기 전에 온 것을 놓친다 | 4.6 |
| `signal.rs` `signal_pending` | 스케줄러 락 안에서 줄의 락을 잡는다 | 3.2 |
| `exit.rs:37` `leave_process` | 마지막 스레드가 둘이거나 없다 | 5.1 |
| `exit.rs:85` `end_process` | 부모와 자식이 함께 끝나면 좀비가 남는다 | 5.2 |
| `exit.rs` `wait`, `bury` | 한 자식을 둘이 거둔다 | 5.3 |
| `exit.rs:74`, `exec.rs:300` | `strong_count`로 "나뿐인가"를 정한다 | 2.5 |
| `exec.rs` `end_other_threads` | 함께 exec하면 둘 다 죽는다 | 5.4 |
| `timer.rs` `NEXT` | 알람을 잃는다 | 5.5 |
| `mm/reserve.rs` `BUSY` | 둘이 함께 되돌려 받기에 들어간다 | `swap`(총괄) |

## 8. 시험
리눅스에서 먼저 통과한 프로그램만 온돌의 결함을 말할 자격이 있다(`--native`).

`python3 tests/smp/smpstress.py [--native] [--smp 4] [--seed N] [--rounds N] [이름 …]`: 마흔일곱 가지(`move-*`와, 모든 스레드를 코어에서 코어로 쫓아내며 돌리는 `--shake`, NMI를 섞는 `--nmi`는 SMP_BOOT.md에). 저마다 3초쯤 돌고 무엇이 어긋났는지 스스로 안다. 끝나면 메모리·pid·fd가 처음과 같은지도 본다. 멈추면 `tests/hang.py`가 모든 커널 스택을 남긴다.

| 이름 | 무엇을 |
|---|---|
| `tlb-window` `tlb-cow` `tlb-file` | 다른 스레드(와 프로세스)가 들여다보는 동안 매핑을 떼고 옮기고 막고, fork로 나누고, 파일을 자름. 시스템 콜이 돌아온 뒤에 옛것이 보이면 실패 |
| `tlb-reuse` | 두 스레드가 매핑이 없어지는 중에도 그 자리를 쉬지 않고 읽고 쓰는 동안, 다른 두 프로세스가 메모리를 새로 얻음. 다른 코어가 잊기 전에 프레임이 넘어가면 새 페이지에 남의 글이 보임 |
| `tlb-syscall` `tlb-mappers` | 커널이 복사하는 중인 메모리를 떼기, 네 스레드가 함께 mmap·munmap·mremap |
| `futex-*` | 뮤텍스·조건 변수·장벽, 주고받기, 프로세스 사이, 시한과 깨움의 겨루기, 옮기기, 옮기기와 시한과 시그널의 겹침, COW가 되풀이되는 낱말. 커널이 깨웠다고 센 수와 깬 수가 같아야 함 |
| `thread-*` | 스레드가 나고 지는 폭풍, 새 스레드가 처음부터 자기 tid를 아는지 |
| `signal-*` | 실시간 시그널의 수, 프로세스 앞으로 온 시그널이 막는 스레드를 피해 가는지, `sigtimedwait`, 멈췄다고 들은 뒤 정말 모두 멈췄는지, 폴트 시그널 |
| `process-*` | 여러 스레드의 fork·wait·exec·vfork, 끝나는 중의 clone과 폴트와 `/proc` 읽기, 그룹에 보낸 KILL이 갓 난 자식을 놓치지 않는지, 함께 끝나는 부모와 자식, 알람, 파이프 |
| `life-*` (`life.h`) | 멈춤과 이음의 소식이 여럿이 기다려도 한 번씩만, 같은 자식을 여럿이 기다림, 버린 자식(SA_NOCLDWAIT), 셸의 작업 그룹, 셸이 죽은 뒤 멈춘 작업, vfork 부모 죽이기, exec하는 프로세스의 /proc 읽기, 뒤로 가지 않는 CPU 시간, pid 겹침, 첫 스레드가 먼저 끝남, fd 표를 나눠 쓴 채 exec·close_range, 아무 짓이나 하는 가족, RLIMIT_CPU, 그룹 시그널과 이어지는 fork |
| `memory-full` | 세 프로세스의 네 스레드가 메모리를 다 쓰고 fork함. 남은 이의 내용이 맞는지 |

- `python3 tests/smp/mutants.py`: 커널을 한 군데씩 망가뜨려 맡은 시험이 잡는지 봄. 슛다운(응답을 안 기다림, 알리지 않음, 비우지 않고 답함, 첫 페이지만, 알리기 전에 놓음, `mprotect`·`mremap`·COW·fork가 안 알림), 파일 자르기, futex(늦게 줄 서기, 시한과 겹친 깨움을 잃음, 옮기다 잃음), 시그널(다시 고르지 않음, CONT 뒤의 멈춤, 이른 멈춤 알림), vfork, 그리고 `life-*`의 것.
- `python3 tests/smp/model.py`: 1.4의 모형 검사.
- `tests/mm/host`(`cargo test`): `space`·`vma`·`user`·`mem`·`reserve`를 그대로 가짜 기계 위에서. 스레드가 둘 이상인 공간에서는 CPU가 아직 기억하는 프레임을 놓거나, 걷고 있는 표를 버리거나, 쓸 수 있는 채로 `unmap_shared`를 부르면 실패한다.
- `tests/kernel`의 `shootdown`: 다른 코어마다 부탁을 마친 뒤에야 돌아오는지.
- 락 순서는 `ONDOL_FEATURES=lockcheck`를 켜고 위의 것들을 돌려서 본다.
