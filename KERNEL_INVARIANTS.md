# 커널 불변량

작업을 이어받거나 큰 부분을 새로 시작할 때 `RUN_STATE.md`와 함께 **먼저 읽는다.** 여기 적힌 것이 바뀌면 같은 커밋에서 이 파일도 고친다.
까닭과 세부는 오른쪽 문서에 있다. 숫자와 순서가 어긋나면 코드가 맞고, 이 파일이 낡은 것이니 바로 고친다.

## 1. 가상 주소 (`kernel/src/mm/mod.rs`, `mm/space.rs`, `kernel/linker.ld`)

| 범위 | 쓰임 |
|---|---|
| `0x0000_0000_0001_0000` .. `0x0000_7fff_ffff_f000` | 유저. 스택 꼭대기는 `0x7fff_ffff_e000` 아래 무작위, mmap은 위에서 아래로, PIE 바닥과 brk도 무작위 |
| `0xffff_8000_0000_0000` + 물리 | 모든 RAM의 직접 매핑. 쓰기 가능, NX. 부트로더는 앞 4 GiB만 |
| `0xffff_c000_0000_0000` .. | 장치 레지스터(`map_bar`) |
| `0xffff_d000_0000_0000` .. | 태스크의 커널 스택. 사이에 안 붙인 페이지가 있음 |
| `0xffff_e000_0000_0000` .. | 한 페이지보다 큰 힙 덩어리 |
| `0xffff_ffff_8020_0000` | 커널을 링크한 자리. 부팅의 첫 순간에만 여기서 돌고, 그 뒤로는 비어 있음 |
| `0xffff_ffff_c000_0000` .. `0xffff_ffff_ffdf_ffff` | 커널 이미지. 부팅마다 다른 4 KiB 자리(KASLR, `arch/boot.rs`). 물리 자리는 늘 `0x20_0000` |
| `0xffff_ffff_ffe0_0000` | IDT를 읽기 전용으로 한 번 더 붙인 것(`mm::TABLES`). `sidt`가 커널의 자리를 말하지 않게 함 |

- 커널은 유저 주소를 바로 만지지 않는다. 페이지 표를 걸어 프레임을 고정(pin)하고 직접 매핑으로 복사한다. CR0.WP, CR4.SMEP/SMAP, EFER.NXE는 CPU에 있으면 늘 켠다.
- 쓸 수 있으면서 실행되는 커널 페이지는 없다(W^X).
- PTE의 9~11비트는 우리 것: 9 COW, 10 SHARED, 11 DIRECT. 살아 있는 PTE는 원자적 swap/cmpxchg로만 고친다.
- 표를 고침 → 슛다운이 끝남 → 그다음에 프레임을 놓음.
- 유저 데이터용 프레임은 `reserve`를 거쳐 얻는다. 커널이 꼭 써야 할 몫(`LAST` 256장)은 남긴다.
- P가 꺼지고 8비트가 켜진 PTE는 스왑 자리의 번호다(뒤집어서 담음). `rss`가 아니라 `swapped`로 센다.
- 커널 데이터 안의 주소는 `.relr.dyn`에 있어야 한다(아니면 링크가 실패). 어셈블리의 주소 표는 `.data.rel.ro`에 두고, 명령에는 `rip` 상대 주소만 쓴다. 커널의 자리에서 물리 주소를 얻을 때는 `boot::physical`.

### 메모리가 모자랄 때 ([docs/SWAP.md](docs/SWAP.md))
- 문턱: HIGH 20 %, LOW 14 %, MIN 8 %. LOW 아래면 회수 태스크가 깨고 HIGH까지 간다. MIN 아래면 프로그램이 스스로 회수하며 기다린다.
- **`InReclaim`**: 내보낼 페이지를 찾기 시작해서 디스크가 끝낼 때까지 힙을 부르지 않는다. 표시는 태스크에 있다. 끊고 들어온 인터럽트는 따로 세고, 그 사이 규칙 밖의 일은 `outside(||…)`로 한다. 어긴 횟수는 `/proc/ondol/reclaim`.
- **`NoFs`**: 파일시스템이나 페이지 캐시의 락을 쥔 태스크는 익명 페이지를 스왑으로 내보낼 수만 있고 페이지 캐시는 못 건드린다. `relieve`는 이런 락 없이 부른다.
- 유저 버퍼는 파일시스템의 락을 잡기 전에 들여와 고정한다(3절의 순서).
- 페이지 캐시를 줄이는 `vfs::shrink`는 디스크를 기다리지 않는다. 더러운 것은 디스크마다 있는 태스크(`volume::tend`)가 쓴다. 스왑에 쓰는 자리(`Seat` 4개, 디스크 요청 하나 이상, 표 2 MiB)는 미리 떼어 둔다.
- 죽일 프로세스를 고르면 `oom_reaper` 태스크가 그 익명 페이지를 먼저 걷는다. 프로세스가 끝나기를 기다리지 않는다.

## 2. 실행 규칙 ([docs/SMP.md](docs/SMP.md))

- 커널 안에서는 선점이 없고 IF=0. 인터럽트는 유저 모드, idle, `breathe()`에서만 들어온다. 장치 인터럽트는 CPU 0이 받고, 그때 쥔 락은 없다.
- 태스크는 잠자는 함수에서만 바뀌고, 그때 코어가 바뀔 수 있다.
- `KCell` 안에서는 잠들지 않고, 같은 것을 겹쳐 잡지 않는다. `Arc`는 락 밖에서 놓는다. `File`의 `Drop`은 잠들지 않는다.
- 상태를 락 안에서 바꿈 → 락을 놓음 → 깨움. 기다리는 쪽은 `WaitQueue::wait*`에 조건을 넘긴다.
- 스핀하는 고리는 모두 `sync::relax()`(그 안에서 `tlb::service()`)를 부른다.
- `ECOPYUP`은 겹친 파일시스템이 "먼저 베껴야 한다"고 물러나는 번호다. 시스콜의 끝에서 락 없이 베끼고 처음부터 다시 한다. 프로그램에게 나가지 않는다.
- 시그널로 끊긴 호출은 `ERESTARTSYS`/`ERESTARTNOHAND`/`ERESTART_BLOCK`을, 다시 하면 안 되는 것만 `EINTR`을 낸다.
- 틱은 코어마다 100 Hz. 마감 시각의 눈금은 10 ms.
- 유저의 x87·SSE·AVX 레지스터는 태스크를 바꿀 때 XSAVE로 옮긴다(`arch/cpu.rs`의 `Fpu`, 832바이트, XCR0 = 7). 커널은 이 레지스터를 쓰지 않는다. AVX-512는 꺼 둔다.

## 3. 락 순서 (바깥에서 안으로)

잠자는 락: 열린 파일의 `pos` → `Inode.wlock` → 유저 페이지 고정 → 이름 나무(`NAMES`) → 파일시스템 → 디스크 큐.
겹친 파일시스템의 `copying`은 다른 락 없이 잡고, 그 안에서 `Inode.wlock`부터 다시 잡는다.
호스트 폴더의 `share::LINE`(물음 하나가 오가는 동안)은 잠자는 락 가운데 맨 안쪽이다. `wlock`이나 이름 나무를 쥔 채 잡고, 그 안에서는 잠자는 락을 안 잡는다.
이름 나무는 마운트의 나무도 지킨다(`InTree`, [docs/MOUNTS.md](docs/MOUNTS.md)). 쥔 채로 유저 메모리를 만지지 않고, 겹쳐 잡지 않는다. 떼어 낸 마운트와 `Place`는 락을 놓은 뒤에 버린다.
스핀락(`KCell`)은 잠자는 락 안에서 잡을 수 있고 거꾸로는 안 된다.

| 층 | 락 |
|---|---|
| 1 | `proc::TREE` → 끝잎 `PidNs.ids` |
| 2 | 터미널(`Terminal.t`), PTY 표 |
| 3 | `Process.sig`, 그 안의 끝잎 `itimers` → `ALARMS` |
| 4 | `FdTable`, `FsCtx`, 파이프, 레코드 락, futex 통, inode 표, epoll 집합, eventfd류, 유닉스 소켓, UDP 표(`NetNs.udp`) → UDP 소켓 |
| 4f | tmpfs: 파일 표(`TmpFs.files`), 파일마다 속성·이름·페이지. 하나씩만 잡는다. 끝난 네임스페이스의 줄(`ENDED`)도 끝잎 |
| 4o | overlay의 표와 `Entry`의 칸, cgroup의 표(`memcg::GROUPS`): 이름 나무 안의 끝잎 |
| 4h | 호스트 폴더: `share::TABLE` → `Entry`의 칸. 알릴 것의 줄(`NOTES`)은 끝잎 |
| 4t | TCP 표, 반열림 표, 연결(`Conn`)은 **함께 잡지 않는다.** 듣는 소켓과 그 자식도 하나씩 차례로 |
| 5 | `Space.m` |
| 5s | 스왑의 표(`swap::TABLE`). `Space.m` 안에서 잡고, 안에서는 프레임 창고만 |
| 6 | inode의 페이지 색인 |
| 6n | 네트워크의 끝잎: 소켓 옵션, 인터페이스 표, 이웃 표, 조각 표, 경로 MTU, 타이머 표, 네임스페이스의 차선, 할 일이 생긴 네임스페이스의 표, ICMP 응답의 몫, 카드의 고리. 서로 겹쳐 잡지 않음(이웃 표만 인터페이스 표와 카드의 고리를 안에서 잡음). 연결을 쥔 채 `NetNs::send`까지 부를 수 있음 |
| 6c | 채널: 포트의 들어오는 고리, 나가는 고리, 제어 고리. 서로 겹쳐 잡지 않음 |
| 7 | `WaitQueue` |
| 8 | 스케줄러 |
| 9 | 힙, 커널 스택 창고 |
| 10 | 프레임 창고 |
| 11 | 시리얼 |

- `net::run(ns)`는 락을 하나도 쥐지 않은 채 부른다. 네임스페이스마다 한 번에 한 코어만 패킷을 처리하고, 다른 네임스페이스는 동시에 돈다. 전역 네트워크 락은 없다.
- 순서를 지켜보는 커널: `ONDOL_FEATURES=lockcheck ./mkimage …`

## 4. 디스크 ([docs/BOOT.md](docs/BOOT.md), [docs/FS.md](docs/FS.md))

| LBA(512) | v1~v3 이미지 |
|---|---|
| 0 | MBR(부트 코드, 파티션 표) |
| 1..63 | stage2 |
| 64 | 커널 머리(`ONDOLKRN`, entry, load_pa, 길이, CRC-32) |
| 65.. | 커널 평탄 이미지 |
| P.. | 파티션 1(형식 0x7f): OFS. P는 커널 끝을 2048섹터로 올린 값 |

OFS(4096바이트 블록): 0 슈퍼블록 `ONDOLFS1` 판 2 · 1, 2 저널 머리 A/B `ONDOLJHD` · 3.. 저널 · 비트맵 · inode 표(256바이트씩) · 데이터 · 마지막 블록 슈퍼블록 사본.
디스크에 닿는 순서: 저널 본문 → FLUSH → 커밋 블록 → FLUSH → 제자리 → FLUSH → 저널 머리.

| 파티션 | A/B 디스크 ([docs/UPDATE.md](docs/UPDATE.md), `ab/`) |
|---|---|
| 1 | `BOOT_META` 1 MiB. 0과 65536에 기록(4096바이트, 뜻은 첫 섹터에만), 131072에 믿는 공개 키 32바이트와 CRC-32C |
| 2, 3 | 슬롯 A, B. 길이 같음. 패키지 그대로: 머리 4096 · 커널 ELF · 시스템의 OFS. 뒤의 둘은 4096의 배수로 0을 채움 |
| 4 | `DATA`: OFS. `/epochs/<번호>/`, `/current` |

기록: `ONDOLBM1`, seq u64@8, active u8@16, pending u8@17(0xff 없음), tries u8@18, epoch u64@24, pending_epoch u64@32, min_security u64@40, CRC-32C@252.
바꿀 때는 **다른 쪽 기록 하나만** `seq + 1`로 쓰고 FLUSH 한 번. 슬롯의 내용이 디스크에 닿고 다시 읽어 확인한 다음에만 `pending`을 적는다. `min_security`는 줄지 않는다.
v1~v3의 이미지 배치도 그대로 부팅되어야 한다(부트 섹터를 거치는 길).

- 디스크는 `vda`부터 `vdp`까지(16개), 파티션은 `vdX1`~`vdX4`. 장치 번호는 254:(디스크 × 16 + 파티션). `Node::Disk(vol, ino)`의 `vol`이 이 작은 번호다.
- 슬롯 안의 시스템은 파티션의 일부이고 작은 번호는 디스크 × 16 + 15, 이름은 `root`다. 겹치는 파티션을 쓰려고 열면 `EBUSY`.
- 마운트한 파티션마다 `Volume` 하나(`vfs/volume.rs`), 디스크마다 쓰는 태스크 하나. 떼는 일은 이름 나무의 락 밖에서 하고, 같은 파티션을 다시 붙일 때는 `wait_for_leaving`이 먼저다.
- 스왑은 한 번에 디스크 하나. 자리는 4 KiB, 0번은 머리(`SWAPSPACE2`).

## 5. 시스콜 번호 (`kernel/src/syscall/mod.rs`의 `call`, `syscall/file.rs`의 `call`)

리눅스 x86_64 번호 그대로. 없는 번호는 `-ENOSYS`와 debugcon 한 줄. 새로 넣으면 아래 줄에도 넣는다.

| 자리 | 번호 |
|---|---|
| 메모리 `mem.rs` | 9 mmap 10 mprotect 11 munmap 12 brk 25 mremap 26 msync 27 mincore 28 madvise 149~152 mlock류 325 mlock2 |
| 시그널 `signal.rs` | 13 sigaction 14 sigprocmask 15 sigreturn 34 pause 62 kill 127 sigpending 128 sigtimedwait 129 sigqueueinfo 130 sigsuspend 131 sigaltstack 200 tkill 234 tgkill |
| 시간 `time.rs` | 35 nanosleep 36~38 itimer와 alarm 96 gettimeofday 164 settimeofday 201 time 227~230 clock_* |
| 프로세스 `proc.rs` | 24 39 56 clone 57 fork 58 vfork 59 execve 60 exit 61 wait4 97 98 100 101 ptrace(아무도 추적 못 함) 102 104~124(신원, 그룹, 세션) 140 141 143~147 157 prctl 158 arch_prctl 160 186 202 futex 203 204 218 231 247 waitid 272 unshare(NEWNS NEWUTS NEWNET NEWPID NEWCGROUP) 302 308 setns 322 execveat |
| 기타 `misc.rs` | 22 pipe 63 uname 99 sysinfo 103 syslog 135 personality 169 reboot 170 171 이름 293 pipe2 309 getcpu 318 getrandom |
| 사건 `events.rs` | 213 291 epoll_create 232 281 441 epoll_wait 233 epoll_ctl 282 289 signalfd 283 286 287 timerfd 284 290 eventfd 424 434 pidfd |
| 파일 `file.rs` | 0~8 16~21 23 32 33 40 sendfile 72~95 132 133 137 138 155 pivot_root 161 162 165 mount 166 umount2 167 swapon 168 swapoff 187 188~199(xattr) 217 221 235 257~271 277 280 285 292 295 296 306 316 326 327 328 332 436 437 439 452 |
| 소켓 `net.rs` | 41 socket 42 connect 43 accept 44 sendto 45 recvfrom 46 sendmsg 47 recvmsg 48 shutdown 49 bind 50 listen 51 getsockname 52 getpeername 53 socketpair 54 setsockopt 55 getsockopt 288 accept4 299 recvmmsg 307 sendmmsg |

## 7. 채널 (`virtio-console` 포트 `ondol.ch0`, `ondol.ch1`, `ondol.ch2`)

CH1과 CH2, 그리고 프레임의 머리(16바이트, 몸은 1 MiB 이하)는 [docs/CONTRACT_V5.md](docs/CONTRACT_V5.md) 4절에 있다. CH0은 여기 있다.
id는 세션의 번호이고 호스트가 정한다(0은 기계 자체). 글자열은 u32 길이와 바이트. 모르는 종류, 없는 세션의 프레임은 버린다.

| 호스트 → 게스트 | 몸 |
|---|---|
| 1 Open | u8 깃발(1 = 터미널), u16 줄, u16 칸, u32 수와 환경 변수들(`이름=값`), u32 수와 인자들(0개면 셸) |
| 2 In | 표준 입력. 호스트가 받은 몫(Credit)만큼만 보냄 |
| 3 InEnd | 입력의 끝 |
| 4 Resize | u16 줄, u16 칸 |
| 5 Signal | u32 번호. 세션 전체에 |
| 6 Credit | u32 바이트. 게스트가 Out과 Err을 합해 이만큼 더 보내도 된다 |
| 7 Close | 부탁한 쪽이 사라짐. 세션 전체에 `SIGHUP`, 4초 뒤 `SIGKILL` |
| 8 Snap, 9 Rewind | 이름 |
| 10 Snaps, 11 PowerOff | 없음 |

| 게스트 → 호스트 | 몸 |
|---|---|
| 129 Ready | u16 판(1), u8 0 |
| 130 Out, 131 Err | 표준 출력, 표준 오류. 터미널은 Out만 |
| 132 Credit | u32 바이트. 입력을 이만큼 더 받을 수 있다 |
| 133 Exit | u32 종료 코드(시그널이면 128 + 번호). 이 뒤로 그 세션은 없다. Out과 Err을 다 보낸 뒤에만 |
| 134 Done | u32 0 또는 errno. 8, 9, 11의 답 |
| 135 Names | u32 수와 이름들. 10의 답 |

몫은 처음에 두 방향 모두 세션마다 256 KiB다. 포트 하나를 여럿이 나눠 쓰므로 몫이 없는 데이터는 절대 보내지 않는다(안 읽는 세션 하나가 나머지를 막지 않게).

## 6. 코드 규칙

- 커널의 외부 크레이트는 `vendor/`에 넣어 둔 smoltcp와 그것이 쓰는 것뿐([vendor/README.md](vendor/README.md)). 컴파일 경고 0개, `todo!()` 없음, 거짓 성공 없음. `unsafe`마다 `// SAFETY:`.
- 코드 주석은 영어, 문서와 커밋 메시지는 한국어, `README.md`는 영어.
- 잠긴 파일(`LOCKFILE*.sha256`)은 한 바이트도 안 바꾼다. 새로 받은 저장소에서는 `chmod 444`를 다시 건다.
