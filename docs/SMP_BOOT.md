# Ondol v2: 코어 네 개를 깨우고 굴리는 법 (SMP·스케줄러 스레드)

`SMP.md`의 5절과 6절을 채운 글이다. 이름과 규칙은 `SMP.md`가 정본이고, 여기서 더하거나 다르게 정한 곳은 끝의 "SMP.md와 다른 점"에 모았다. 잠금 전에 쓴 명세를 구현한 뒤 코드와 맞춰 고쳤다(2026-12-25).

다루는 파일: `arch/{percpu,apic,irq,smp,acpi,time,trap,desc}.rs`, `sched.rs`, `panic.rs`.

## 0. 하드웨어에서 본 값
v1 커널을 고치지 않고 `-machine pc -smp 4 -accel tcg,thread=multi`(QEMU 8.2.2)에 띄워 메모리와 APIC을 떠서 확인했다(2026-12-25).

| 무엇 | 값 |
|---|---|
| RSDP | rev 0, RSDT만 있음(XSDT 없음) |
| MADT | LAPIC `0xFEE00000`, 코어 APIC ID 0~3 모두 enabled, IOAPIC 하나 `0xFEC00000` GSI 0부터 24핀 |
| 인터럽트 재배선(ISO) | IRQ0→GSI2(플래그 0: ISA 기본), IRQ 5·9·10·11→같은 번호(플래그 `0x0D`: active-high, level) |
| NMI | 모든 코어의 LINT1 |
| BSP의 LAPIC | SeaBIOS가 이미 켬(SVR `0x1FF`), LINT0=ExtINT, LINT1=NMI |
| AP의 LAPIC | 꺼짐(SVR `0xFF`), LVT 모두 가림 |
| IOAPIC | 핀 24개 모두 가림 |
| 디스크 | INTx, config `0x3C`=IRQ 11 → GSI 11, level |

x2APIC은 쓰지 않는다. xAPIC(MMIO)은 KVM과 TCG 양쪽에 있고 코어 16개까지 충분하다.

## 1. 코어별 자료 (`arch/percpu.rs`)
```rust
pub const MAX_CPUS: usize = 16;

#[repr(C, align(64))]
pub struct Cpu {
    this: AtomicPtr<Cpu>,             // gs:[0]
    pub(super) kernel_rsp: AtomicU64, // gs:[8]   지금 태스크의 커널 스택 꼭대기 (syscall이 읽음)
    pub(super) user_rsp: AtomicU64,   // gs:[16]  syscall 첫 몇 명령 동안만
    id: AtomicU32, apic_id: AtomicU32,
    pub lent: Cell<u32>,              // 이 코어가 쥔 KCell 수 (sync.rs)
    pub resched: AtomicBool,
    pub(super) tables: AtomicPtr<Tables>, // GDT와 TSS
    pub sched: sched::PerCpu,         // current, 실행 줄, 타이머, 유휴 태스크, 통계
    pub tlb: mm::tlb::Cpu,            // TLB 스레드가 정의
}
static CPUS: [Cpu; MAX_CPUS];

pub fn cpu() -> &'static Cpu;         // mov reg, gs:[0]
pub fn cpu_id() -> usize;             // 0 = BSP, 나머지는 MADT 순서 (APIC ID가 아님)
pub fn cpu_at(id: usize) -> &'static Cpu;
pub fn online_mask() -> u64;          // 비트 i = 코어 i가 IPI를 받을 수 있음
pub fn cpu_count() -> usize;          // 켜진 코어 수
```
- `lent`는 자기 코어만, `IF=0`에서만 만지므로 `Cell`이면 된다(`Cpu`의 `unsafe impl Sync`에 까닭을 적는다). 남이 읽는 칸은 모두 원자 변수나 `KCell`.
- **`cpu()`가 준 참조를 잠자는 함수 너머로 들고 가지 않는다.** `schedule()`에서 돌아오면 다른 코어일 수 있다. `asm!`에 `pure`를 달지 않아 컴파일러도 다시 읽는다.
- `KCell`은 `cpu()`를 쓰므로 **`kernel_main`의 첫 줄이 `arch::desc::init()`** 이다. `desc::init`이 GDT를 바꾸고 GS 선택자를 비운 직후 `GS_BASE`를 `CPUS[0]`으로 놓는다. GS 선택자를 비우면 베이스도 지워지므로 순서가 중요하다. 그 앞에는 `KCell`도 `kprintln!`도 없다.
- `KERNEL_GS_BASE`는 0에서 시작한다.
- `TSC_AUX`에 코어 번호를 넣는다(`rdtscp`, `rdpid`를 쓰는 프로그램이 `getcpu`와 같은 값을 보게).

### 1.1 GDT, TSS, IST
- IDT는 하나를 함께 쓴다(부팅 뒤 읽기만). **GDT와 TSS는 코어마다.** `ltr`이 GDT 안의 TSS에 busy 표시를 하고, `rsp0`과 IST가 코어마다 달라야 하기 때문이다. 선택자 값은 v1과 같다.
- IST 스택 셋(#DF, NMI, #MC). BSP 것은 `.bss`에 두고, AP 것은 `KernelStack::new()`로 얻는다(아래에 가드 페이지가 있음). 커널 이미지에 768KB를 더하지 않으려고 정적으로 두지 않는다.
- `desc::set_kernel_stack(top)`은 `cpu()`의 TSS와 `kernel_rsp`를 고친다. v1의 `KERNEL_RSP`, `SYSCALL_USER_RSP`는 없어졌다.

## 2. GS와 트랩 길 (`arch/trap.rs`)
규칙 하나: **커널에서는 `GS_BASE`=`Cpu`, `KERNEL_GS_BASE`=유저 값. 유저에서는 반대.** 바뀌는 곳은 아래가 전부다.

| 길 | 하는 일 |
|---|---|
| `syscall_entry` | 첫 명령 `swapgs`. `mov gs:[16], rsp` → `mov rsp, gs:[8]` → `push gs:[16]`. SFMASK가 IF와 TF를 껐으므로 그 사이에 올 수 있는 것은 NMI와 #MC뿐 |
| `trap_common`(2, 8, 18번 빼고) | 저장된 `CS & 3`이 3이면 `swapgs` |
| 〃, 커널에서 왔지만 `RIP == trap_iretq` | 나가는 길의 `swapgs` 뒤에 `iretq`가 폴트한 것. GS는 이미 유저 쪽이므로 **`swapgs`한다**. 그 뒤 v1의 `bad_iretq`대로 프로그램에 #GP를 준다 |
| `trap_paranoid`(NMI 2, #DF 8, #MC 18; 모두 IST) | `CS`를 믿지 않는다. `rdmsr(GS_BASE)`의 맨 위 비트가 0이면(유저 값) `swapgs`하고 표시(`ebx`), 나갈 때 표시가 있으면 되돌린다 |
| `trap_restore` | 돌아갈 `CS & 3`이 3이면 `iretq` 바로 앞에서 `swapgs` |

- MSR의 부호로 가려내는 것이 성립하는 까닭: `CR4.FSGSBASE`를 켜지 않아 유저는 `arch_prctl`로만 베이스를 바꾸고, 거기서 `USER_END` 이상은 EPERM이다. 이 두 조건을 바꾸면 이 길도 다시 써야 한다.
- 유저가 `mov gs, 선택자`로 바꾼 베이스는 v1처럼 태스크 전환 때 `arch_prctl` 값으로 돌아간다. 커널에는 닿지 않는다(커널 안에서는 `KERNEL_GS_BASE` 쪽에 있음).
- 스케줄러가 태스크를 올릴 때, 그리고 `set_gs_base`는 이제 `MSR_KERNEL_GS_BASE`에 쓴다.
- NMI 처리기 안에서는 예외가 나면 안 된다(안쪽 `iretq`가 NMI를 다시 열어 같은 IST 스택을 덮는다). `KCell`, `klog`, IPI 보내기도 안 된다. 하는 일은 셋: 멈추라는 신호면 그 자리에서 멈춤, 포트 0x61에 까닭이 있으면 죽음, 아니면 한 줄 찍고 돌아감.

### 2.1 벡터
| 벡터 | 무엇 | EOI |
|---|---|---|
| 0~31 | 예외 | 없음 |
| 32~47 | IOAPIC. 벡터 = 32 + ISA IRQ 번호 | 처리기가 끝난 뒤(level이라 장치가 선을 놓은 다음이어야 함) |
| 0xF0 | LAPIC 타이머 100Hz | 먼저 |
| 0xF1 | 다시 고르기(재스케줄) | 먼저. 처리기는 하는 일이 없고, `leave()`나 idle 고리가 나머지를 함 |
| 0xF2 | TLB. `tlb::service()` | 먼저 |
| NMI | 패닉한 코어가 나머지를 멈출 때 | 없음 |
| 0xFF | 헛것(spurious) | **없음** |
| 그 밖 | `stray interrupt`를 찍음 | 먼저 |

- 0xF2는 지름길이다. `tlb::service()`만 하고 `leave()`를 거치지 않고 돌아간다(시그널이나 시간 셈을 보지 않는다).
- 유저로 나가는 `leave()`의 순서: `need_resched`면 `yield_now` → `return_to_user`(시그널; 잠잘 수 있고 코어가 바뀔 수 있음) → `rip` 확인과 `sanitize` → 시간 셈 → **맨 끝에 `tlb::service()`**. 여기서부터 `iretq`까지는 `IF=0`이고 잠자지 않는다. 그 뒤에 온 IPI는 유저 모드에 들어선 순간 받는다.

## 3. 인터럽트 컨트롤러
### 3.1 MADT (`arch/acpi.rs`)
`acpi::init`은 로더의 직접 매핑이 살아 있고 힙이 없을 때 돈다. 그래서 필요한 것만 고정 크기 배열로 베껴 둔다: LAPIC 주소(type 5가 있으면 그것), enabled인 LAPIC(type 0), IOAPIC(type 1, 4개까지), ISO(type 2, 16개까지). enabled가 아닌 코어(`maxcpus`로 비워 둔 자리)는 건너뛴다. BSP의 번호는 LAPIC ID 레지스터로 확인한다. 길이가 0이거나 표 밖으로 나가는 항목을 만나면 거기서 멈추고 그때까지 읽은 것만 쓴다.

### 3.2 LAPIC (`arch/apic.rs`)
```rust
pub fn send_ipi(cpu: usize, vector: u8);     // IF=0에서, 어떤 KCell 안에서도 됨. 락 없음, 할당 없음
pub fn send_ipi_mask(mask: u64, vector: u8); // 나를 뺀 켜진 코어 전부면 단축형(all-but-self) 한 번으로
```
- ICR은 두 번에 나눠 쓴다(ICR2 다음 ICR). 커널은 `IF=0`이라 같은 코어에서 겹치지 않는다. NMI 처리기는 IPI를 보내지 않으므로 여기서도 안전하다. 쓰기 전에 전달 상태 비트가 빌 때까지 기다린다.
- `smp::stop_others()`가 쓰는 NMI는 켜진 코어에 하나씩 보낸다. 단축형으로 보내면 커널이 자리가 없어 버려둔 코어(17번째부터)까지 받는데, 그 코어에는 IDT가 없어 기계가 통째로 꺼진다.
- 코어마다: `SVR = 0x100 | 0xFF`, `TPR = 0`, LVT error·perf·thermal 가림, LINT0 가림, LINT1은 NMI.
- TCG에서는 LAPIC 접근마다 QEMU의 큰 락을 잡는다. 그래서 여러 코어로 보낼 때 단축형을 쓰고, 필요 없는 IPI를 보내지 않는 것이 성능에 중요하다.

### 3.3 IOAPIC (`arch/irq.rs`)
- `irq_register(irq, f)`의 모양은 그대로다. ISO로 GSI와 극성·트리거를 찾고(ISO가 없으면 ISA 기본: edge, active-high), 32+irq 벡터로 BSP에 보내게 핀을 연다. 핀 번호는 IOAPIC의 `gsi_base`를 뺀 값.
- 처리기 표는 원자 포인터라 어느 코어에서 읽어도 락이 없다. **처리기는 다른 코어의 커널 코드와 같은 순간에 돈다**(v1에서는 그런 일이 없었다). 다만 자기 코어가 락을 쥔 동안에는 오지 않으므로, 처리기에서 `KCell`을 잡아도 스스로 막히지 않는다.
- 8259는 벡터를 0xE0~0xEF로 옮기고 전부 가린다. 헛 IRQ7이 와도 IOAPIC 벡터와 섞이지 않는다.
- MADT나 IOAPIC이 없으면(`acpi=off`) v1처럼 8259로 장치 인터럽트를 받고(LINT0=ExtINT) 코어 하나로 돈다. 타이머는 그때도 LAPIC이다.

### 3.4 타이머와 시계 (`arch/time.rs`)
- 보정: BSP가 TSC를 먼저 PIT로 재고(v1 그대로), LAPIC 타이머(16분주)를 그 TSC로 10ms 잰다. 읽기 앞뒤의 TSC로 오차를 어림해 1/256보다 크면 다시 잰다(최대 50번). AP는 같은 값을 쓴다. 틱의 정밀도는 중요하지 않다. 시간은 늘 TSC에서 나온다.
- 코어마다 100Hz 주기 모드. PIT 채널 0은 더 쓰지 않는다. 코어마다 시작을 2.5ms씩 어긋나게 해 네 코어가 같은 순간에 같은 락으로 몰리지 않게 한다.
- `now_ns()`는 `LATEST.fetch_max`로 모든 코어에서 뒤로 가지 않는다. 한 코어에서 본 시각이 다른 코어에서 과거가 되는 일도 없다.
- `realtime`의 `EPOCH`는 원자 변수 하나라 그대로 된다.

## 4. AP를 깨우기 (`arch/smp.rs`)
때: BSP가 `sched::init()`과 `apic::start_timer()`를 마친 뒤, 첫 커널 태스크를 띄우기 전. `main.rs`에 `arch::smp::start_others()` 한 줄.

### 4.1 트램폴린
- 물리 `0x8000`에 코드 한 장, `0x9000~0xBFFF`에 임시 페이지 표 세 장. 1MB 아래는 커널이 할당하지 않고, 이때는 로더가 쓰던 것도 모두 죽었다(BOOT.md 표). 직접 매핑으로 쓴다.
- 임시 PML4: 위쪽 절반(256~511)은 커널 PML4에서 베끼고, 0번에는 0~2MB 항등 매핑(2MB 한 장, 전역 아님). 커널 PML4가 4GB 위에 있어도 되게 하려고 따로 둔다(32비트에서 CR3에는 32비트만 들어감).
- 순서: 16비트에서 `cli; cld`, `DS=0`, `lgdt` → `CR0.PE` → 32비트로 멀리 뛰기 → `CR4.PAE`, `CR3`, `EFER.{LME,NXE,SCE}` → `CR0.{PG,WP}` → 64비트로 멀리 뛰기 → 쪽지에서 `RSP`, `RDI`(그 코어의 준비물 `Start`)를 읽고 `ap_main` 호출. 커널 쪽 항목에 NX가 있으므로 `NXE`를 페이징보다 먼저 켠다.
- 쪽지(코드 장의 `0x800`): 스택, 준비물, 갈 곳. 코어 하나씩 차례로 깨우므로 하나면 된다.

### 4.2 BSP가 하는 일
먼저 나머지 코어 모두에 `INIT`을 한 번에 보내고 10ms 기다린다. 자리가 없어 쓰지 않을 코어도 이때 재운다. 그다음 코어마다:
1. 유휴 태스크(커널 스택 포함), GDT·TSS, IST 스택 셋을 만든다. 메모리가 모자라면 거기서 멈추고 켜진 코어만으로 돈다.
2. 쪽지를 채우고 `SIPI`(`0x4608`) → 200µs → 아직이면 `SIPI` 한 번 더.
3. `ONLINE`에 자기 비트를 넣을 때까지 5초를 기다린다(바쁜 호스트에서 vCPU 스레드가 늦게 돌 수 있음). 안 오면 **`INIT`을 다시 보내 그 코어를 확실히 재운 뒤** 같은 번호로 다음 코어를 깨운다. 늦게 깨어난 코어가 다음 코어의 쪽지를 읽는 일을 막는다. 그 코어의 준비물은 이미 건드렸을 수 있으므로 버린다.

다 끝나면 `smp: 4 of 4 processors`를 찍는다. 코어가 `MAX_CPUS`(16)보다 많으면 앞의 16개만 쓰고 `16 of 20`처럼 찍는다.

### 4.3 `ap_main`
`activate_kernel()`(항등 매핑이 사라짐) → `desc::init(cpu)`(GDT, GS, TSS, IDT) → `cpu::init()`(CR0/CR4/EFER/FPU를 BSP와 똑같이; INIT 뒤에 켜져 있는 `CR0.CD/NW`도 여기서 끔) → `enable_smap()` → `trap::init()`(syscall MSR) → LAPIC → `sched::init_other()`(지금 스택의 주인인 유휴 태스크를 current로) → `online_mask`에 비트를 넣음(SeqCst) → 전역 TLB 비우기 → 타이머 시작 → 유휴 고리.
- `online_mask`에 들어간 순간부터 IPI가 온다. 그때는 아직 `IF=0`이지만 유휴 고리의 첫 `sti`에서 받는다. 그 사이에 기다리는 락은 없다.
- 켜지기 전의 AP는 커널 매핑을 TLB에 담았을 수 있다. 그래서 **`online_mask`에 넣은 다음 `flush_global`을 한 번 한다.** 넣기 전에 일어난 `shoot_kernel`을 놓쳐도 옛 매핑이 남지 않는다.

INIT은 QEMU 로그에 `CPU Reset`을 남긴다(지금도 SeaBIOS 때문에 11번 찍힘). 검증기는 `triple fault`만 보므로 괜찮다.

## 5. 스케줄러 (`sched.rs`)
### 5.1 태스크 상태
```
New ──start──▶ Ready ──(코어가 꺼냄)──▶ Running ──exit──▶ Dead
                 ▲ ▲                      │  │
                 │ └──── yield ───────────┘  │
                 └────── wake ── Sleeping ◀──┘
```
`Task::turn`(`KCell`)이 `{state, ticket, early, wake}`를 지킨다. 나머지는: `on_cpu: AtomicBool`(누군가 이 스택 위에 있음), `cpu: AtomicU32`(마지막으로 있었거나 줄 서 있는 코어), `tid`·`nice`·`vruntime`·`utime`·`stime`·`stamp`·`fs_base`·`gs_base`·`affinity`는 원자 변수. `utime`, `stime`, `stamp`는 도는 코어만 쓰고 남은 읽기만 한다.

### 5.2 잠들기와 깨우기 (`sync.rs`가 기대는 것)
```rust
Task::new_ticket(&self) -> u64                 // 지금부터 이 번호로 온 깨움은 잠들기 전이라도 기억됨
sched::block(me, interruptible, deadline) -> Wake   // 이미 깨움이 와 있으면 바로 돌아옴
Task::wake(self: &Arc<Self>, ticket, why) -> bool   // 이 번호의 잠을 이 호출이 끝냈으면 true
```
`WaitQueue::wait*`는 이렇게 쓴다: `new_ticket()` → 줄에 섬 → 조건을 봄 → 맞으면 줄에서 빠지고 `new_ticket()`을 한 번 더(앞 번호를 무효로) → 아니면 `block()` → 줄에서 빠지고 처음부터.

`block()`의 순서:
1. 태스크 락 안에서 본다: `early`가 있으면 그것, `deadline <= now`면 `Timeout`을 돌려주고 끝. 아니면 `state = Sleeping`. 이 순간부터 남이 깨울 수 있지만, 아직 이 코어가 스택 위에 있으므로(`on_cpu`) 이 코어의 줄에만 선다.
2. `deadline`이 있으면 이 코어의 타이머 표에 `(시각, 태스크, 번호)`를 넣는다.
3. `interruptible && proc::signal_pending()`이면, 그새 아무도 깨우지 않았을 때 `Signal`로 스스로 잠을 끝낸다. 아니면 `schedule()`.
4. 돌아오면 타이머 표에서 자기 항목을 지운다(다른 코어에서 깨어났을 수 있어 어느 코어의 표인지 기억해 둠). 있으면 안 되는 코어면 옮긴다(5.4의 `settle`).

왜 놓치지 않나: 시그널을 넣는 쪽은 밀린 표시를 먼저 쓰고 `interrupt(t)`에서 태스크 락을 잡는다. 그 락이 1보다 먼저면 3이 표시를 보고, 나중이면 `Sleeping`을 보고 깨운다. 둘 다일 때는 번호(`ticket`)가 한쪽만 이기게 한다. **그래서 `proc::signal_pending()`은 락을 잡지 않고 원자값만 읽어야 한다**(`SMP_PROC.md`가 그렇게 정함. `Process.sig`는 3번, 태스크 락은 8번이라 거꾸로 잡으면 안 된다).

`interrupt(&Arc<Task>)`:
- 인터럽트되는 잠이면 `Wake::Signal`로 깨운다.
- 다른 코어에서 돌고 있으면(`Running`) 그 코어에 0xF1을 보낸다. 유저 모드였으면 곧바로 커널로 들어와 `leave()`에서 시그널을 본다. 커널에서 나가던 중이었으면 유저 모드에 들어선 순간 받는다. 그래서 놓치지 않는다.
- 나 자신이거나 줄 서 있으면 할 일이 없다. 아직 `start` 전(`New`)이거나 `Dead`여도 아무 일도 하지 않는다. `fork`가 표에 넣고 `start`하기 전에 시그널이 올 수 있다.

### 5.3 누구의 줄에 세우나
**규칙: `on_cpu`가 켜진 태스크는 그 코어의 줄에만 설 수 있고, 그 코어만 꺼낼 수 있다.** 훔치는 쪽은 `on_cpu`가 켜진 것을 건너뛴다.

이 규칙 덕에 스케줄러에는 다른 코어를 기다리는 고리가 하나도 없다. 꺼낸 뒤 `on_cpu`가 꺼지기를 기다리는 방식은 서로 막힐 수 있다. 코어 A가 X에서 Y로, 코어 B가 Y에서 X로 바꾸는 순간이 겹치면, 둘 다 자기 스택에서 내려오기 전에 상대가 내려오기를 기다린다. 깨우는 쪽이 기다리는 방식도 있지만, 그러면 깨우는 쪽이 쥔 락(줄, `Process.sig`)이 남의 태스크 전환이 끝날 때까지 묶인다.

`on_cpu`가 꺼져 있으면 고르는 차례:
1. 마지막에 있던 코어가 놀고 있으면 거기.
2. 노는 코어가 있으면 하나를 원자적으로 차지해 거기(`IDLE` 비트를 `fetch_and`로 끔. 둘이 같은 코어를 고르지 않게).
3. 깨어난 것은 마지막에 있던 코어. 새로 만든 것(`start`)과 쫓겨난 것은 가장 한가한 코어.

어느 것이든 `affinity` 안에서만. 줄에 넣은 뒤 그 코어가 놀고 있거나 새 태스크의 차례가 더 앞이면 `resched`를 켜고, 남의 코어면 0xF1을 보낸다(`kick`).

`on_cpu`가 켜져 있어 그 코어의 줄에 섰다면, 노는 코어 하나를 깨워(`nudge`) 스택에서 내려오는 대로 훔쳐 가게 한다. 내려온 쪽도 `finish_switch`에서 줄이 남아 있으면 같은 일을 한다. 둘 중 나중인 쪽이 반드시 상대를 본다.

유휴 고리도 `hlt` 전에 `tlb::service()`를 부른다. 깨움을 놓치지 않는 순서: 코어는 `IDLE`에 자기 비트를 먼저 켜고, 그다음 자기 줄과 남의 줄을 한 번 더 보고, `sti; hlt`. 넣는 쪽은 줄에 넣고 나서 그 코어가 무엇을 하는지(`running_v`, 놀면 가장 큰 수) 읽는다. 둘 중 하나는 반드시 상대를 본다. 그 사이의 IPI는 `IF=0`이라 기다렸다가 `hlt`를 끝낸다.

### 5.4 전환
```
schedule(): 셈 → resched를 끔 → 내 줄에서 꺼냄(없으면 훔침, 그것도 없으면 유휴 태스크)
  같은 태스크면 그대로 돌아감
  next.on_cpu = true, running_v = next의 차례
  FPU 저장·적재, FS_BASE, KERNEL_GS_BASE (유저 태스크만)
  next의 공간을 올림 (유휴·커널 태스크는 커널 공간)
  rsp0, kernel_rsp
  이 코어의 prev = 앞 태스크, current = next
  context_switch
finish_switch(): 새 태스크의 스택에서, 지금 코어의 prev를 꺼내
  prev.on_cpu = false
  쫓겨나는 중이면(move_prev) 있어도 되는 코어로 보냄, 아니면 참조를 놓음(죽었으면 여기서 스택이 풀림)
  내 줄에 남은 것이 있고 노는 코어가 있으면 하나를 깨움(훔쳐 가라고)
settle(): 있으면 안 되는 코어에 있는 동안 move_prev를 켜고 schedule()
```
- `settle()`은 잠에서 깼을 때, 양보했을 때, 처음 돌 때, 자기 `affinity`를 바꿨을 때 부른다. 그래서 줄에 넣는 순간에 `affinity`가 바뀌어 틀린 코어에 서더라도, 유저 코드를 한 줄도 돌리기 전에 맞는 코어로 간다.
- **약속: 코어의 CR3는 늘 그 코어 `current`의 공간이거나 커널 공간이다.** 바꾸는 곳은 `Space::activate()` 하나이고 `schedule()`과 `set_space()`만 부른다. 태스크가 공간의 참조를 쥐고 있으므로 스케줄러는 따로 쥐지 않는다. 유휴가 되면 바로 커널 공간으로 옮기므로, 끝난 프로세스의 메모리가 노는 코어 때문에 늦게 풀리는 일이 없다.
- 같은 공간의 스레드끼리 바꿀 때는 CR3를 다시 쓰지 않는다.
- `Space`나 `Process`의 마지막 참조를 스케줄러 안에서 놓지 않는다(놓다가 잠잘 수 있음). 죽은 태스크를 놓을 때 남는 것은 커널 스택과 태스크 자신뿐이어야 한다. v1의 `exit`가 지키던 약속 그대로다.

### 5.5 차례와 공평함
- 코어마다 v1의 규칙 그대로다: `vruntime`이 가장 작은 것 먼저, 200ms 넘게 기다린 것은 한 번 걸러 먼저, 잔 시간만큼 빚을 덜되 한 조각(10ms)까지만, 자식은 부모 자리에서 시작.
- 줄마다 바닥값(`floor`)이 다르므로 코어를 옮길 때 `v - floor(옛 코어) + floor(새 코어)`로 고친다.
- 훔치기: 놀게 된 코어는 가장 긴 줄에서 하나 가져온다(가져올 수 있는 것이 없으면 그다음 줄). 바쁜 코어도 40ms마다 자기보다 둘 이상 긴 줄이 있으면 하나 가져온다.
- `hurry(t)`는 `vruntime`을 고치지 않고 "급함" 표시(`urgent`)를 켠다. 코어를 옮겨도 맨 앞에 선다.
- 락은 한 번에 줄 하나만 잡는다. 훔칠 때도 남의 줄에서 꺼내고 락을 놓은 다음 내 줄에 넣는다.

### 5.6 그 밖
- `breathe()`: 이 코어가 쥔 락이 없는지 보고 `tlb::service()`, `sti; nop; cli`. 뜻은 v1과 같다. 돌아왔을 때 다른 코어일 수 있다.
- 틱(코어마다): 자기 타이머 표에서 때가 된 것을 깨움 → `proc::tick(now)` → 선점 판단 → 40ms마다 균형 → 코어 0만 5초마다 부하 평균. **`proc::tick`은 여러 코어에서 동시에 불린다.**
- 통계는 코어별 원자 변수. `sched::counters()`는 합, `sched::cpu_counters(i)`는 하나(`/proc/stat`의 `cpuN`).
- `sched::affinity(&Task) -> u64`, `sched::set_affinity(&Arc<Task>, mask) -> Res<()>`(켜진 코어와 겹치는 것이 없으면 EINVAL). 자기 자신이면 돌아오기 전에 옮겨진다. 남이 돌고 있으면 그 코어에 0xF1을 보내 유저 모드 문턱에서 옮기고, 줄 서 있으면 바로 꺼내 다시 세운다. 자식은 물려받는다.
- `--features pinned`로 지은 커널은 프로그램을 코어 0에서만 돌린다(커널 태스크는 그대로 네 코어). 여러 코어에서만 나는 결함이 스케줄러 탓인지 프로그램이 쓰는 코드 탓인지 가를 때 쓴다.
- `getcpu`는 `cpu_id()`.

## 6. 죽을 때와 끌 때 (`panic.rs`, `arch/acpi.rs`)
- `die()`: `DYING`에 자기 번호를 `compare_exchange`로 넣는다. 처음이면 `stop_others()`로 **NMI**를 보내고 0.1초까지 모두 섰는지 본 뒤 찍는다. 다른 코어가 이미 죽는 중이면 아무것도 찍지 않고 선다. 자기가 이미 죽는 중이었으면 v1의 `KERNEL PANIC while panicking`.
- 벡터 0xF3 대신 NMI를 쓰는 까닭: 커널은 `IF=0`으로 돈다. 패닉한 코어가 쥔 락을 기다리며 도는 코어에는 보통 IPI가 영영 닿지 않는다.
- 죽는 길은 락을 잡지 않는다. 시리얼 락도 0.1초 기다려 보고 무시한다. `KERNEL PANIC: 까닭` 다음 줄에 `CPU 2 of 4`를 찍는다.
- `power_off`, `reboot`, `halt`도 먼저 나머지 코어를 세운다.
- 시리얼: 한 번의 `kprintln!`과 `uart_write` 한 번이 각각 한 덩어리로 나가게 `arch/uart.rs` 안의 락으로 지킨다. 이 락은 맨 안쪽이다.
- **`kprintln!`을 `WaitQueue`나 스케줄러 락 안에서 부르지 않는다.** 로그가 `klog`의 기다리는 줄을 깨우면서 같은 락을 잡으러 온다.
- 디버그 콘솔에 `panic`, `deadlock`, `lockup`, `lock timeout`이라는 말은 정말 죽을 때만 쓴다.

## 7. 시험
| 무엇 | 어디 | 보는 것 |
|---|---|---|
| 커널 자체 시험 | `tests/kernel/run.py --smp 4 --mem 512M all` (`kernel/src/selftest/smp.rs`) | 코어마다 GS·GDT·TSS·스택이 다르고 제어 레지스터는 같음, 모든 쌍의 IPI, 고리로 서로 깨우기, `affinity`를 바꿔 가며 레지스터 지키기, 여러 코어에서 함께 자고 깨기, 태스크 만들고 죽이기, 락과 공평함 |
| 죽는 법 | 〃 `crash` | 22가지에 더해 AP에서 죽기 7가지(`HOW@CPU`). 마지막 말은 한 번만 나오고 기계는 선 채로 있음 |
| NMI | 〃 `nmi` | 프로그램과 커널에 NMI를 퍼부음 |
| 붐비는 호스트 | 〃 `busy host` | 호스트 코어의 네 배 대수를 함께 부팅해도 모두 뜨고 시계가 맞음 |
| 락 순서 | `--features selftest,lockcheck` | 위와 같은 시험을 락 순서를 지켜보며 |
| 코어 옮기기 | `tests/smp/smpstress.py move` | `sched_setaffinity`가 돌아온 순간 그 코어에 있음, 자식이 물려받음, 남이 옮겨도 SSE·x87·MXCSR·FS·GS가 그대로 |
| 겹치기 | `tests/smp/smpstress.py --shake --nmi 300` | TLB·futex·스레드·시그널·프로세스 시험 26가지를, 모든 스레드를 쉬지 않고 다른 코어로 쫓아내고 초당 300번 NMI를 모든 코어에 보내면서 |
| 락 붐빔 | `tools/lockstat.py` | 어느 락에서 코어들이 서로 기다리는지 |

2026-12-25에 본 것(TCG, 호스트 코어 4개):
- 부팅은 `-smp` 1, 2, 3, 4, 8, 16, 20과 `q35`, `acpi=off`에서 된다. `acpi=off`에는 전원을 끄는 장치가 없어, 끄라고 하면 디버그 콘솔에 한 줄 남기고 멈춰 선다.
- 4코어 기계를 열두 대씩 나란히 120번 부팅해 모두 `4 of 4`였다.
- 겹치기는 4코어와 8코어에서, 그리고 기계 다섯 대를 나란히 돌려 통과했다. 한 번에 NMI 7만 번이 들어왔고, 그 가운데 `syscall_entry`의 첫 명령(`swapgs` 전)이 198번, `trap_restore`의 마지막 `swapgs` 자리가 36번이었다.
- 모든 코어가 함께 기다리는 락은 없다. 프로세스를 쉬지 않고 만드는 시험에서 기다린 시간은 코어 시간의 5%쯤이다. 한 프로세스의 스레드 여럿이 함께 `mmap`하고 `fork`할 때만 그 프로세스의 주소 공간 락에서 14~19%를 기다린다.
- KVM과 진짜 기계에서는 돌려 보지 못했다.

## 8. SMP.md와 다른 점
1. `on_cpu`를 기다리는 고리 대신 5.3의 규칙. 까닭도 거기에.
2. 멈춤은 0xF3이 아니라 NMI. 0xF3은 비워 둔다.
3. `sched::interrupt`는 상대가 유저 모드인지 가리지 않고 다른 코어에서 돌면 0xF1을 보낸다. 커널에서 나가는 중인지를 밖에서 정확히 알 수 없기 때문이다.
4. `main.rs`의 첫 줄은 `arch::desc::init()`이다(1절).
