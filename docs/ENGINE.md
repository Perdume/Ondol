# 실행 엔진: QEMU와 가상화 없이 Ondol 켜기

`host/engine`(크레이트 `ondol-engine`)은 Ondol을 보통 프로그램 하나의 안에서 켠다. QEMU, KVM, WHP, Hyper-V, 드라이버, 관리자 권한이 모두 필요 없다.
BIOS에서 가상화를 끈 PC에서도 같다. CPU의 가상화 기능(VT-x, AMD-V)을 아예 부르지 않기 때문이다. 바깥 크레이트도 쓰지 않는다.

## 1. 켜 보기

```sh
cargo build --release -p ondol-engine
target/release/ondol-vm --kernel target/x86_64-unknown-none/release/ondol-kernel \
    --append "root=/dev/vda1" --cpus 4 --memory 256 --disk ondol.img
```

Windows용은 `--target x86_64-pc-windows-gnu`로 만든 `ondol-vm.exe`이고, 쓰는 법이 같다. Windows에 원래 있는 DLL만 부른다.
다른 옵션: `--read-only 파일`, `--port 이름=주소:포트`(채널), `--network`(인터넷), `--log 파일`(커널의 기록), `--no-input`, `--counts`.

프로그램에서는 `ondol_engine::run(Machine { … })`을 부른다. 기계가 끝날 때까지 돌아오지 않고, 끝난 까닭(`End`)을 준다.
`Machine::remote`를 복제해 두면 다른 스레드에서 끄기(`stop`), NMI(`nmi`), 멈추기(`pause`), 들여다보기(`look`, `read`)를 할 수 있다.
디스크는 파일 대신 `Store`로, 채널은 `Stream`으로 무엇이든 붙일 수 있다.
Windows에서 동기 파이프 핸들 하나로는 읽기와 쓰기를 동시에 할 수 없다. 채널의 `Stream`을 파이프로 만들 때는 overlapped I/O를 쓰거나 파이프를 둘로 한다.

## 2. CPU: 명령을 바꿔서 실행

게스트의 명령은 이 PC에서 바로 실행되지 않는다. 처음 만난 토막을 이 PC의 명령으로 옮겨 쓰고, 다음부터는 옮긴 것을 실행한다(JIT).
양쪽이 모두 x86-64라서 계산 명령은 거의 그대로 남는다. QEMU(TCG)는 중간 언어를 거친다. 속도 차이는 대부분 여기서 나온다.

- **레지스터**: 게스트의 16개 중 13개는 이 PC의 레지스터에, 셋(R9, R10, R11)은 메모리(`State`)에 있다. RSP, RBX, RBP는 엔진이 쓴다.
- **플래그**: 뒤에서부터 살펴 아무도 안 볼 플래그는 저장하지 않는다.
- **메모리**: 접근할 때마다 변환표(소프트웨어 TLB, 2048칸)를 본다. 표에 없으면 `slow`가 게스트의 페이지 표를 직접 걷고 권한(U/S, W, NX, SMEP, SMAP)을 본다. 게스트는 자기 메모리로 잡은 자리 밖에 닿지 못한다.
- **토막 잇기**: 갈 곳이 정해진 점프는 서로 바로 이어진다. 갈 곳이 그때그때 다르면 표(4096칸, 자리마다 둘)를 본다.
- **코드가 바뀔 때**: 코드가 든 페이지에는 표시가 있고, 거기에 쓰면 그 페이지에서 옮긴 토막을 모든 프로세서가 버린다.
- **나머지**: 시스템 명령과 드문 명령은 `step.rs`가 하나씩 한다. 이 PC에 없는 명령은 게스트에 #UD로 돌려준다.

게스트의 프로세서마다 스레드가 하나다. 모두가 함께 쓰는 것을 단계마다 고치면 프로세서들이 서로를 기다린다.
`Arc<Vm>`의 횟수 하나 때문에 시스템 호출 네 갈래가 세 배 느렸던 적이 있다. 그래서 `Cpu::vm`은 이중 `Arc`이고 `Mailbox`는 128바이트에 맞춘다.

## 3. 장치

커널이 쓰는 것만 있다: APIC와 IOAPIC, PIT의 채널 2, RTC, COM1, PCI, `virtio-blk`, `virtio-console`(채널), `virtio-net`, 커널 기록(0xe9), 실행기에 하는 말(0xe8), ACPI 전원 끄기.

디스크의 읽기와 쓰기는 스레드 하나가, FLUSH는 다른 하나가 한다. FLUSH에는 호스트의 디스크가 다 쓴 뒤에 답한다(`fdatasync`, Windows는 `FlushFileBuffers`).

### 네트워크
카드(`net.rs`)는 이더넷 프레임을 `Wire`에 넘길 뿐이다. `Machine::network`가 없으면 카드도 없고, 게스트에서 밖으로 나가는 길도 없다.

`Share`(`share.rs`)는 관리자 권한 없이 PC의 인터넷을 나눠 쓰는 `Wire`다. 게스트의 TCP와 UDP를 여기서 끝내고 이 프로세스의 보통 소켓으로 잇는다. 주소는 QEMU의 `user`와 같다: 게스트 10.0.2.15, 라우터 10.0.2.2, 이름 서버 10.0.2.3.

- 이름은 PC가 푸는 방식 그대로 푼다(`getaddrinfo`). 답하는 것은 A와 빈 AAAA뿐이다.
- 밖에서 게스트로 먼저 들어올 수는 없다.
- PC 자신만 닿는 주소(127.0.0.0/8, 169.254.0.0/16 등)는 막는다. QEMU와 달리 10.0.2.2로 PC의 127.0.0.1에 닿을 수도 없다.
- **같은 공유기에 있는 다른 기기와, PC가 바깥에 열어 둔 포트에는 닿는다.** QEMU의 `user`와 같다. 못 믿을 것을 돌릴 때는 네트워크를 주지 않는다.
- 게스트가 확인하지 않은 것은 다시 보낸다. 연결은 512개, UDP 포트는 256개까지다.

BIOS가 없다. 커널의 ELF를 PVH 입구로 바로 켠다. 부트로더가 든 디스크만으로는 켤 수 없다.

## 4. 시험

| 시험 | 하는 일 |
|---|---|
| `cargo test -p ondol-engine` | 무작위 명령을 엔진과 실제 CPU에서 돌려 레지스터, 플래그, 메모리를 견준다(`SEED`, `ROUNDS`). 이 PC에 없는 명령이 실제 CPU에 닿지 않는지 모든 명령 번호로 본다 |
| `PATH=$PWD/host/engine/tests/as-qemu:$PATH python3 verify_os.py` | 저장소의 시험을 고치지 않고 QEMU 자리에 엔진을 끼워 돌린다. `examples/as-qemu.rs`가 QEMU의 옵션과 QMP 중 시험이 쓰는 것을 알아듣는다 |

끼워 돌리기 전에 `cargo build --release -p ondol-engine --examples`와 커널을 만들어 둔다. `host/engine/tests/share.py`는 `Share`를 시험한다: 큰 전송, 연결 40개 동시, 거절과 끊김, 쪼개진 데이터그램. `ONDOL_LOSS=50`을 주면 프레임을 50개에 하나꼴로 잃게 한다.

이때 검증기가 적는 "QEMU"는 이 엔진이다. 공식 판정은 아니다.

## 5. 결과

2026-12-26, 4코어 컨테이너(리눅스, `/dev/kvm` 없음). QEMU는 8.2.2의 TCG(`-cpu max`, `thread=multi`)이고, 세 번 잰 값의 가운데 값이다. 단위는 초.

| 게스트의 CPU 1개 | 엔진 | QEMU | 배율 |
|---|---|---|---|
| 켜서 셸이 나올 때까지 | 0.27 | 0.58 | 2.2 |
| SQLite에 20만 줄 넣기 | 0.72 | 1.42 | 2.0 |
| SQLite 재귀 질의 100만 단계 | 0.91 | 2.16 | 2.4 |
| 64 MiB의 `sha256sum` | 0.62 | 0.99 | 1.6 |
| 프로세스 200개 차례로 시작 | 0.25 | 0.66 | 2.7 |
| 셸 반복문 10만 번 | 0.69 | 1.57 | 2.3 |
| `seq`, `sort`, `md5sum` 잇기 | 0.81 | 2.37 | 2.9 |
| `awk`로 `sin` 100만 번 | 2.22 | 7.35 | 3.3 |
| 32 MiB 쓰기, `sync`, 다시 읽기 | 0.52 | 0.96 | 1.8 |

CPU 4개로 켜면 셸까지 엔진 0.29, QEMU 0.57초다. 이때 호스트 메모리는 최대 29 MiB(QEMU 77 MiB)를 썼다.
네 프로세스가 한꺼번에 시스템 호출만 할 때는 엔진 1.41, QEMU 5.19초다(한 번 잼).
같은 컨테이너의 Wine 9.0에서 Windows용 exe는 CPU 4개로 셸까지 0.37~0.76초 걸렸다.

엔진을 QEMU 자리에 끼우고 통과한 것: `verify_os.py`(G1~G5)와 `verify_os_v2.py`(G6~G9) 전부, v3의 G10·G11·G12, v4의 G13·G14·G15, `tests/kernel/run.py`의 자체 시험(CPU 1개와 4개), 일부러 넘어뜨리기, NMI, `tests/v5/channels.py`(두 채널 동시에 각각 약 340 MiB/s).
`share.py`도 통과했다. PC에서 게스트로 64 MiB를 보낼 때 82 MiB/s였다(한 번 잼).
돌리지 못한 것: v5의 검증기.

## 6. 한계

- `Share`는 IPv4의 TCP와 UDP만 잇는다. IPv6와 밖으로 나가는 `ping`은 안 되고, 게스트가 쪼개 보낸 IP 패킷은 버린다.
- **실제 Windows에서는 아직 확인하지 않았다.** Windows용 exe는 Wine 9.0에서 켜 보았다.
- PC는 x86-64여야 한다. ARM PC에서는 만들어지지 않는다.
- 게스트의 CPU에는 AVX, BMI, XSAVE가 없다. 16비트 `push`와 `pop`은 #UD다.
- 메모리는 32~3072 MiB, 프로세서는 1~16개다.
- 멈춘 동안(`pause`)에도 기계의 시계는 간다. 기계의 상태를 파일로 저장하고 되살리는 기능은 없다.
- 실행 중에 만든 코드를 실행하지 못하게 하는 정책(Windows의 ACG 등)이 걸린 프로세스에서는 돌지 않는다.
