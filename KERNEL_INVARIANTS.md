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
| `0xffff_ffff_8000_0000` + 물리 | 커널 이미지. 적재 물리 주소 `0x20_0000`이라 시작은 `0xffff_ffff_8020_0000`, 1 GiB 안 |

- 커널은 유저 주소를 바로 만지지 않는다. 페이지 표를 걸어 프레임을 고정(pin)하고 직접 매핑으로 복사한다. CR0.WP, CR4.SMEP/SMAP, EFER.NXE는 CPU에 있으면 늘 켠다.
- 쓸 수 있으면서 실행되는 커널 페이지는 없다(W^X).
- PTE의 9~11비트는 우리 것: 9 COW, 10 SHARED, 11 DIRECT. 살아 있는 PTE는 원자적 swap/cmpxchg로만 고친다.
- 표를 고침 → 슛다운이 끝남 → 그다음에 프레임을 놓음.
- 유저 데이터용 프레임은 `reserve`를 거쳐 얻는다. 커널이 꼭 써야 할 몫(`LAST` 256장)은 남긴다.

## 2. 실행 규칙 ([docs/SMP.md](docs/SMP.md))

- 커널 안에서는 선점이 없고 IF=0. 인터럽트는 유저 모드, idle, `breathe()`에서만 들어온다. 장치 인터럽트는 CPU 0이 받고, 그때 쥔 락은 없다.
- 태스크는 잠자는 함수에서만 바뀌고, 그때 코어가 바뀔 수 있다.
- `KCell` 안에서는 잠들지 않고, 같은 것을 겹쳐 잡지 않는다. `Arc`는 락 밖에서 놓는다. `File`의 `Drop`은 잠들지 않는다.
- 상태를 락 안에서 바꿈 → 락을 놓음 → 깨움. 기다리는 쪽은 `WaitQueue::wait*`에 조건을 넘긴다.
- 스핀하는 고리는 모두 `sync::relax()`(그 안에서 `tlb::service()`)를 부른다.
- 시그널로 끊긴 호출은 `ERESTARTSYS`/`ERESTARTNOHAND`/`ERESTART_BLOCK`을, 다시 하면 안 되는 것만 `EINTR`을 낸다.
- 틱은 코어마다 100 Hz. 마감 시각의 눈금은 10 ms.
- 유저의 x87·SSE·AVX 레지스터는 태스크를 바꿀 때 XSAVE로 옮긴다(`arch/cpu.rs`의 `Fpu`, 832바이트, XCR0 = 7). 커널은 이 레지스터를 쓰지 않는다. AVX-512는 꺼 둔다.

## 3. 락 순서 (바깥에서 안으로)

잠자는 락: 열린 파일의 `pos` → `Inode.wlock` → 유저 페이지 고정 → 이름 나무(`NAMES`) → 파일시스템 → 디스크 큐.
이름 나무는 마운트의 나무도 지킨다(`InTree`, [docs/MOUNTS.md](docs/MOUNTS.md)). 쥔 채로 유저 메모리를 만지지 않고, 겹쳐 잡지 않는다. 떼어 낸 마운트와 `Place`는 락을 놓은 뒤에 버린다.
스핀락(`KCell`)은 잠자는 락 안에서 잡을 수 있고 거꾸로는 안 된다.

| 층 | 락 |
|---|---|
| 1 | `proc::TREE` |
| 2 | 터미널(`Terminal.t`), PTY 표 |
| 3 | `Process.sig`, 그 안의 끝잎 `itimers` → `ALARMS` |
| 4 | `FdTable`, `FsCtx`, 파이프, 레코드 락, futex 통, inode 표, epoll 집합, eventfd류, 유닉스 소켓, UDP 표(`NetNs.udp`) → UDP 소켓 |
| 4f | tmpfs: 파일 표(`TmpFs.files`), 파일마다 속성·이름·페이지. 하나씩만 잡는다. 끝난 네임스페이스의 줄(`ENDED`)도 끝잎 |
| 4t | TCP 표, 반열림 표, 연결(`Conn`)은 **함께 잡지 않는다.** 듣는 소켓과 그 자식도 하나씩 차례로 |
| 5 | `Space.m` |
| 6 | inode의 페이지 색인 |
| 6n | 네트워크의 끝잎: 소켓 옵션, 인터페이스 표, 이웃 표, 조각 표, 경로 MTU, 타이머 표, 네임스페이스의 차선, 할 일이 생긴 네임스페이스의 표, ICMP 응답의 몫, 카드의 고리. 서로 겹쳐 잡지 않음(이웃 표만 인터페이스 표와 카드의 고리를 안에서 잡음). 연결을 쥔 채 `NetNs::send`까지 부를 수 있음 |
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
v4에서 `BOOT_META`/`SLOT_A`/`SLOT_B`/`DATA`로 나뉘면 여기에 표를 더한다. v1~v3의 이미지 배치는 그대로 부팅되어야 한다.

## 5. 시스콜 번호 (`kernel/src/syscall/mod.rs`의 `call`, `syscall/file.rs`의 `call`)

리눅스 x86_64 번호 그대로. 없는 번호는 `-ENOSYS`와 debugcon 한 줄. 새로 넣으면 아래 줄에도 넣는다.

| 자리 | 번호 |
|---|---|
| 메모리 `mem.rs` | 9 mmap 10 mprotect 11 munmap 12 brk 25 mremap 26 msync 27 mincore 28 madvise 149~152 mlock류 325 mlock2 |
| 시그널 `signal.rs` | 13 sigaction 14 sigprocmask 15 sigreturn 34 pause 62 kill 127 sigpending 128 sigtimedwait 129 sigqueueinfo 130 sigsuspend 131 sigaltstack 200 tkill 234 tgkill |
| 시간 `time.rs` | 35 nanosleep 36~38 itimer와 alarm 96 gettimeofday 164 settimeofday 201 time 227~230 clock_* |
| 프로세스 `proc.rs` | 24 39 56 clone 57 fork 58 vfork 59 execve 60 exit 61 wait4 97 98 100 102 104~124(신원, 그룹, 세션) 140 141 143~147 157 prctl 158 arch_prctl 160 186 202 futex 203 204 218 231 247 waitid 272 unshare 302 322 execveat |
| 기타 `misc.rs` | 22 pipe 63 uname 99 sysinfo 103 syslog 135 personality 169 reboot 170 171 이름 293 pipe2 309 getcpu 318 getrandom |
| 사건 `events.rs` | 213 291 epoll_create 232 281 441 epoll_wait 233 epoll_ctl 282 289 signalfd 283 286 287 timerfd 284 290 eventfd 424 434 pidfd |
| 파일 `file.rs` | 0~8 16~21 23 32 33 40 sendfile 72~95 132 133 137 138 155 pivot_root 161 162 165 mount 166 umount2 187 188~199(xattr) 217 221 235 257~271 277 280 285 292 295 296 306 316 326 327 328 332 436 437 439 452 |
| 소켓 `net.rs` | 41 socket 42 connect 43 accept 44 sendto 45 recvfrom 46 sendmsg 47 recvmsg 48 shutdown 49 bind 50 listen 51 getsockname 52 getpeername 53 socketpair 54 setsockopt 55 getsockopt 288 accept4 299 recvmmsg 307 sendmmsg |

## 6. 코드 규칙

- 커널의 외부 크레이트는 `vendor/`에 넣어 둔 smoltcp와 그것이 쓰는 것뿐([vendor/README.md](vendor/README.md)). 컴파일 경고 0개, `todo!()` 없음, 거짓 성공 없음. `unsafe`마다 `// SAFETY:`.
- 코드 주석은 영어, 문서와 커밋 메시지는 한국어, `README.md`는 영어.
- 잠긴 파일(`LOCKFILE*.sha256`)은 한 바이트도 안 바꾼다. 새로 받은 저장소에서는 `chmod 444`를 다시 건다.
