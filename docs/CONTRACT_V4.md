# 규약 v4: 검증기와 Ondol이 서로 믿는 것

`verify_os_v4.py`(G13, G14, G15)가 밖에서 보는 것만 적는다. v1~v3의 규약은 그대로다.
기준 리눅스(`refs/linux/`)도 같은 규약을 따른다. 그래서 여기 적은 것은 Ondol의 안쪽 사정이 아니라 두 시스템이 모두 지킬 수 있는 약속이다.

## 1. 기계

| 게이트 | 부팅 | 메모리 | 디스크 |
|---|---|---|---|
| G13 | v3처럼 `./mkimage --system`의 이미지가 스스로 | `-m 64M` | vda 시스템, vdb 빈 디스크 256 MiB(스왑), vdc 자료 디스크(`mkimage --data`) |
| G14 | 같음 | `-m 256M` | vda 시스템 |
| G15 | `./ondol-boot run`이 QEMU를 띄움 | `--memory 256` | vda A/B 디스크, vdb OTA 패키지(읽기 전용) |

모두 `-smp 4`, `-cpu max`. 디스크는 `virtio-blk-pci`이고 붙은 차례대로 `/dev/vda`, `/dev/vdb`, …, 파티션은 `/dev/vda1`, ….
없는 장치의 이름을 여는 것은 `ENXIO`나 `ENOENT`.

`./mkimage --data OUT.img SIZE_MIB`: 부팅하지 않는 디스크. 첫 파티션에 빈 파일시스템이 있고, 게스트에서 `mount /dev/vdc1 DIR`로 마운트된다(종류를 말하지 않아도 됨).

## 2. 메모리 (G13)

- `busybox mkswap /dev/vdb`, `swapon /dev/vdb`, `swapoff /dev/vdb`. `/proc/swaps`, `/proc/meminfo`의 `SwapTotal`과 `SwapFree`, `/proc/PID/status`의 `VmSwap`, `/proc/vmstat`의 `pswpin`, `pswpout`(페이지 수)과 `oom_kill`은 리눅스와 같은 뜻이다.
- 커널 기록(`dmesg`)에 리눅스와 같은 말로 남는 것: `Out of memory: Killed process PID (이름)`, 그 메모리를 회수한 커널 스레드의 `oom_reaper: reaped process PID (이름)`. cgroup의 한도 때문이면 앞의 것이 `Memory cgroup out of memory: Killed process PID (이름)`.
- `/proc/ondol/reclaim`: `이름 수` 한 줄에 하나. root만 쓸 수 있다.

| 이름 | 뜻 |
|---|---|
| `entered` | 태스크가 `IN_RECLAIM`을 켠 횟수 |
| `allocs` | `IN_RECLAIM`이 켜진 태스크의 문맥에서 커널 힙을 부른 횟수(`GlobalAlloc::alloc`, `alloc_zeroed`, `realloc`). 부팅부터 세고 되돌리지 않음 |
| `irq_allocs` | 그런 태스크를 끊고 들어온 인터럽트 처리기가 부른 횟수. `allocs`에 넣지 않음 |
| `pool_bytes` | 회수와 스왑만 쓰도록 부팅 때 떼어 둔 메모리. 2 MiB 이상 |
| `pool_requests` | 스왑만 쓰도록 떼어 둔 디스크 요청 자리. 1 이상 |
| `wmark_high`, `wmark_low`, `wmark_min` | 문턱(페이지). `MemTotal`의 20 %, 14 %, 8 % |

  `probe`라고 쓰면 쓴 태스크가 `IN_RECLAIM`을 켜고 커널 힙을 정확히 한 번 부른다. `allocs`가 1 오른다. 세는 것이 살아 있음을 보이는 데만 쓴다.

## 3. 보안과 컨테이너 (G14)

- `/proc/ondol/uaccess`: 커널이 유저 메모리를 만지려고 `RFLAGS.AC`를 켠 채 있어도 되는 코드의 자리. 한 줄에 `시작 끝`(16진수, 끝은 뺌). 합쳐서 64 KiB 이하이고 인터럽트의 들머리를 담지 않는다. root만 읽는다.
- 검증기는 QMP로 기계를 멈추고 레지스터를 본다. CPL 0인 CPU에 `AC`가 켜져 있으면 `RIP`이 위의 자리 안이거나, IDT가 가리키는 들머리에서 64바이트 안(끄는 명령이 아직 안 돌았을 수 있음)이어야 한다.
- KASLR: 부팅마다 커널의 자리가 다르다. 검증기는 IDT가 가리키는 주소로 본다.
- 리눅스와 같은 것: `clone`과 `unshare`의 `CLONE_NEWPID`, `NEWNS`, `NEWUTS`, `NEWNET`, `pivot_root`, `overlay`(`lowerdir`, `upperdir`, `workdir`; 지운 것은 0:0 문자 장치), cgroup v2(`memory.max`, `memory.current`, `memory.peak`, `memory.events`, `cgroup.procs`, `cgroup.subtree_control`), `/proc/PID/ns/*`.
- `mknod`로 만든 문자 장치 1:3(`null`)과 1:5(`zero`)는 어느 파일시스템에 있든 열면 그 장치다.
- **리눅스보다 엄한 것**: 다른 마운트 네임스페이스에서 연 디렉터리의 FD로는 아무 데도 못 간다. 그 FD로 하는 `openat`류와 `fchdir`은 오류로 끝난다(어느 오류인지는 정하지 않음). 이미 연 보통 파일을 읽고 쓰는 것은 된다.

## 4. A/B 디스크 (G15)

정수는 모두 리틀 엔디언이다.

### 4.1 패키지
```
0     8   "ONDOLPK1"
8     u64 security_epoch
16    32  버전, UTF-8, 뒤는 0
48    u64 커널의 길이        56   32  커널의 SHA-256
88    u64 시스템의 길이      96   32  시스템의 SHA-256
128       0
4032  64  Ed25519 서명: "ondol package v1\n" 뒤에 0~4031바이트를 이은 것에 대해
4096      커널(ELF64), 0으로 4096의 배수까지. 이어서 시스템(파일시스템 이미지), 역시 4096의 배수까지. 뒤에는 아무것도 없음
```

### 4.2 디스크
MBR 파티션 표(부트 코드 없음). 1번은 `BOOT_META`(1 MiB), 2번과 3번은 슬롯 A와 B(길이 같음), 4번은 `DATA`.
슬롯에는 패키지가 그대로 놓인다. 1번 파티션 안에서:

| 자리 | 것 |
|---|---|
| 0 | `BOOT_META` 기록 0 |
| 65536 | `BOOT_META` 기록 1 |
| 131072 | 믿는 공개 키 32바이트, 이어서 그 32바이트의 CRC-32C(u32) |

기록은 4096바이트이고 뜻있는 것은 첫 섹터에 다 있다.
```
0   "ONDOLBM1"
8   u64 seq                   클수록 새것
16  u8  active_slot           0 = A, 1 = B
17  u8  pending_slot          0xff = 없음
18  u8  tries_remaining
19      0
24  u64 active_data_epoch
32  u64 pending_data_epoch    pending_slot이 없으면 0
40  u64 min_security_epoch
48      0
252 u32 0~251바이트의 CRC-32C
```
- CRC가 맞는 것 가운데 `seq`가 큰 것이 지금 상태다. 바꿀 때는 **다른 쪽 기록 하나만** `seq + 1`로 쓰고 `fsync` 한 번. 두 기록을 함께 바꾸는 일은 없다.
- `min_security_epoch`은 줄지 않는다.

### 4.3 만들기
```
./mkimage --package OUT.opk --key KEY.pem --version 글자 --security-epoch N [--kernel ELF] SYSTEM_MIB DEST=SRC ...
./mkimage --device OUT.img --trust PUB.pem --slot-mib N --data-mib N PACKAGE
```
키는 `openssl genpkey -algorithm ed25519`의 PEM(PKCS#8)과 `openssl pkey -pubout`의 PEM. `--package`의 시스템에는 `--system`의 프로그램과 아래 프로그램이 들어간다.
`--device`는 공장에서 나온 상태를 만든다: 슬롯 A에 패키지, B는 0, `active_data_epoch` 1, 빈 `DATA`, `min_security_epoch`은 그 패키지의 것.

### 4.4 게스트
- `/`는 슬롯의 시스템이고 읽기 전용이다. `/tmp`, `/run`은 tmpfs. `DATA`는 `/data`에 있고, epoch마다 `/data/epochs/<번호>/`. 지금 epoch는 `/data/current`에도 보인다. 앱은 `/data/current`만 쓴다.
- 시험 부팅(`pending_slot`을 띄운 것)에서는 새 epoch가 직전 epoch의 사본에서 시작한다. 직전 epoch는 한 바이트도 안 바뀐다. 사본은 시험 부팅 때 만들어서, 설치한 뒤 다시 시작할 때까지 한 일도 담긴다.
- `/etc/ondol/migrate`가 있으면 시험 부팅에서 사본을 만든 뒤 한 번 돈다(작업 폴더는 `/data/current`). `/etc/ondol/health`가 있으면 셸이 뜰 무렵 돈다. 둘 가운데 하나라도 0이 아닌 값으로 끝나면 그 부팅은 실패다. 둘 다 없거나 통과하면 **저절로** `ondol-boot-confirm`이 돌아 확정한다.
- `ondol-update 파일`: 파일이나 블록 장치의 패키지를 안 쓰는 슬롯에 놓고 `pending_slot`과 `tries_remaining`(3)을 적는다. 끝나면 `installed 버전 slot X`를 찍고 0. 서명, 해시, 길이, `security_epoch`이 하나라도 틀리면 **디스크에 아무것도 쓰지 않고** `refused: 까닭`을 표준 오류에 찍고 1.
- `ondol-boot-confirm`: 지금 부팅이 시험이면 기록 하나로 확정한다: `active_slot`, `active_data_epoch`, `min_security_epoch`(max)가 함께 바뀐다. 시험이 아니면 아무것도 안 하고 0.
- 확정한 뒤 옛 epoch는 뒤에서 지운다. 늦어도 다음 부팅의 1분 안에 `/data/epochs`에는 지금 것만 남는다.

### 4.5 호스트의 `ondol-boot`
```
./ondol-boot run [--smp N] [--memory MIB] [--watchdog 초] [--attach 파일]... [--qmp 소켓] [--debug-log 파일] DISK
```
- `DISK`는 파일이나 `nbd+unix:///?socket=경로`. `BOOT_META`를 스스로 읽고, 고른 슬롯의 서명과 해시를 다시 확인한 뒤 그 커널을 `-kernel`로 바로 띄운다(BIOS 부트 섹터를 거치지 않음). QEMU는 `PATH`의 `qemu-system-x86_64`.
- 표준 입출력은 게스트의 시리얼이다. 표준 오류에는 사건을 한 줄에 JSON 하나씩 적는다.

| `event` | 함께 적는 것 |
|---|---|
| `start` | `slot`, `trial`, `data_epoch`, `seq`, `tries_remaining`, `accel`, `watchdog`(초), `pid`(QEMU) |
| `up` | 부팅이 성공했다고 게스트가 알림. `ms`: `start`부터 |
| `end` | `reason`: `poweroff`, `reboot`, `watchdog`, `crash`(패닉, 트리플 폴트, QEMU가 죽음) |
| `refused` | `slot`, `why`: 슬롯의 서명이나 해시가 틀림 |
| `rollback` | `slot`, `data_epoch`: 돌아간 곳 |

- 시험 부팅은 **띄우기 전에** `tries_remaining`을 하나 줄여 적는다. 0이면 띄우지 않고 되돌린다: `pending_slot` 없음, `active_*`는 그대로. 사람이 할 일은 없다.
- 워치독: KVM 15초, TCG 60초 안에 `up`이 없으면 QEMU를 죽인다. `up` 뒤에도 게스트가 그만큼 조용하면 죽인다. `--watchdog`는 시험할 때만 쓴다.
- 게스트가 `reboot`하거나 워치독, 패닉으로 끝나면 `BOOT_META`를 다시 읽고 이어서 띄운다. `poweroff`면 0으로 끝난다. 확정된 슬롯이 이어서 세 번 못 뜨면 4로 끝난다.
