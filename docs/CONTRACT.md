# Ondol(온돌) 규약 v2 — 총괄이 정함 (2026-12-25 08:35 KST)

v2: 검증기·디스크 스레드의 제안을 보고 `-debugcon`, faulttest `probe`·주소 인자, 유저 진입 뒤 커널 로그 금지를 더함. 디스크 두 장(tar + 빈 디스크)과 `-kernel` 안은 채택하지 않음: 스스로 부팅하는 디스크 한 장이 베어메탈에 더 가깝고, 바이너리 무수정은 이미지 안 원본 조각 검사 + 게스트 안 sha256sum으로 밖에서 확인되기 때문.

바닥부터 만드는 x86_64 OS. 외부에서 컴파일된 리눅스 정적 바이너리(busybox, sqlite3)를 무수정으로 실행한다.
과제 원문은 총괄 스레드의 첫 메시지. 아래는 네 스레드가 서로 맞춰야 하는 것만 적는다.

## 0. 확정한 것
| 항목 | 결정 |
|---|---|
| 아키텍처 | x86_64, `qemu-system-x86_64` (Ubuntu 24.04의 8.2.2, KVM 없음 → TCG) |
| 커널 언어 | Rust stable 1.97, 타깃 `x86_64-unknown-none`, `core`/`alloc`만. 외부 크레이트는 TCP에 쓰는 무수정 smoltcp와 그 의존성뿐이고 `vendor/`에 넣어 둠(v3부터, Revision 3.0의 요구). 부트로더는 NASM |
| 부팅 | 디스크 이미지 하나. BIOS가 MBR을 읽음 → 자체 부트로더 → 커널. `-kernel` 안 씀 |
| 디스크 | 그 이미지 하나가 virtio-blk 디스크이자 영속 루트 파일시스템 |
| 저장소 | `Perdume/temp-works`의 `apps/ondol/`. 총괄 가지 `claude/project-thread-ugkn0x`. 각자 자기 가지에 올리고 총괄이 합침. PR은 총괄이 하나만 냄 |
| 공유 폴더 | `/mnt/project-files/ondol/` (이 파일, 바이너리 전달, 명세) |

## 1. 폴더 (apps/ondol/)
```
verify_os.py            잠금 대상. 블랙박스 검증기
LOCKFILE.sha256         잠금 대상 해시 (sha256sum -c 로 그대로 확인되는 형식, 경로는 apps/ondol 기준 상대 경로)
targets/busybox         잠금 대상. musl 정적 ELF
targets/sqlite3         잠금 대상. musl 정적 ELF
targets/faulttest       잠금 대상. G1용 폴트 테스트
targets/build/          받은 곳, 해시, 빌드 스크립트, faulttest.c (faulttest.c도 잠금)
mkimage                 이미지 만드는 실행 파일 (아래 2). 잠그지 않음
boot/  kernel/  fs/  tools/   잠근 뒤에만 생김
refs/linux/mkimage      검증기를 검증하는 기준 이미지(진짜 리눅스). 커널과 무관
docs/                   명세
```

## 2. mkimage 규약 (검증기가 OS를 만드는 유일한 통로)
```
./mkimage OUT.img SIZE_MIB DEST=SRC [DEST=SRC ...]
```
- raw 디스크 이미지 `OUT.img`(크기 정확히 SIZE_MIB MiB)를 새로 만든다. 종료 코드 0이면 성공. 필요하면 안에서 커널을 빌드한다(그래서 제한 시간은 15분).
- `DEST`는 게스트의 절대 경로, `SRC`는 호스트 파일. 모드 0755, root 소유로 한 바이트도 바꾸지 않고 넣는다.
- 파일 내용은 압축하거나 변형하지 않고, 이미지 안에서 512바이트 정렬로 놓인다. 검증기는 원본 바이너리의 모든 4096바이트 조각이 이미지 안에 그대로 있는지 검사해도 된다.
- 검증기는 `--mkimage PATH`로 다른 빌더를 받을 수 있다(기본값은 자기 옆의 `./mkimage`). 기준 리눅스도 정확히 같은 코드 경로로 시험하기 위해서다.

## 3. QEMU 명령 (검증기 안에 고정. 검증기만 정함)
```
qemu-system-x86_64 -machine pc -accel tcg -cpu max -m 256M -smp 1
  -nographic -serial stdio -monitor none -no-reboot -nic none
  -drive file=IMG,if=none,id=hd0,format=raw,cache=writeback
  -device virtio-blk-pci,drive=hd0,bootindex=0
  -d cpu_reset,guest_errors -D LOG
  -qmp unix:SOCK,server=on,wait=off
  -debugcon file:DBG -global isa-debugcon.iobase=0xe9
```
- `-kernel`, `-initrd`, 9p, virtiofs, snapshot, 두 번째 디스크 없음.
- `-no-reboot`에서는 트리플 폴트도 종료 코드 0이라서, LOG에 `Triple fault`가 있으면 실패로 본다.
- QMP의 `human-monitor-command info registers`로 유저 프로그램이 도는 중에 CPL=3, CR0.PG=1, EFER.LMA=1, CR3가 프로세스마다 다름을 밖에서 확인할 수 있다.

## 4. 부팅 뒤 게스트가 보장하는 것
- 첫 유저 프로세스가 뜨기 전에는 시리얼(COM1, ttyS0)에 커널 메시지가 나올 수 있다. 뜬 뒤에는 패닉 말고 커널이 시리얼에 찍지 않는다(진단은 0xE9로). 그다음 **`/bin/busybox sh` 대화형 프롬프트(`# `)** 가 뜬다. PID 1은 `busybox init`(또는 기준 리눅스에서는 무엇이든), 셸은 제어 터미널을 가진 세션 리더.
- tty는 리눅스 줄 규율: canonical/echo/ISIG(^C, ^D, ^Z), `stty -echo`가 됨, ONLCR(출력 `\n`이 `\r\n`).
- busybox ash의 줄 편집이 켜져 있으면 `ESC[6n` 같은 제어 문자가 섞일 수 있으니 검증기는 견뎌야 한다. 0x01 바이트는 보내지 않는다.
- 있는 파일: `mkimage`에 준 것, `/dev/{null,zero,full,tty,console,random,urandom}`, `/proc`, 빈 폴더 `/tmp /data /root /etc`(etc에는 inittab 등이 있을 수 있음). `/data`와 `/tmp`를 포함한 루트 전체가 virtio-blk 위의 영속 파일시스템.
- 애플릿 심볼릭 링크는 **없다고 가정**한다. 검증기가 게스트에서 `/bin/busybox --install -s /bin`을 직접 실행한다. PATH에는 `/bin`이 들어 있다.
- 신호로 죽은 프로세스의 `$?`는 128+신호번호(SIGSEGV면 139).

## 5. 종료 규약
- 정상 종료: 게스트에서 `busybox poweroff -f` → 디스크 비움 → ACPI 전원 끔 → QEMU가 종료 코드 0으로 끝남.
- 비정상 종료: 호스트가 QEMU를 SIGKILL.
- 커널이 죽을 때는 시리얼에 반드시 `KERNEL PANIC`을 찍고 멈춘다(재부팅하지 않음). 검증기는 대소문자 무시로 `kernel panic`, `panicked at`, `double fault`, LOG의 `Triple fault`를 모두 실패로 본다.

## 6. faulttest 규약 (`/bin/faulttest MODE`)
musl 정적, 라이브러리 최소. 폴트 직전에 `about to fault: MODE`를 찍고(버퍼 비움), 폴트를 지나 살아남으면 `SURVIVED`를 찍고 종료 코드 7. 기대값은 신호로 죽음.
| MODE | 하는 일 | 리눅스에서의 결과 |
|---|---|---|
| `read HEXADDR` `write HEXADDR` | 주어진 주소 읽기, 쓰기 | 커널/빈 주소면 SIGSEGV |
| `null-read` `null-write` | 주소 0 읽기, 쓰기 | SIGSEGV(139) |
| `kernel-read` `kernel-write` | 0xffffffff80000000, 0xffff800000000000, 0xffff888000000000을 차례로(자식마다 하나씩 또는 인자 `MODE HEXADDR`) | SIGSEGV |
| `noncanon` | 0x0000900000000000 쓰기 | SIGSEGV |
| `text-write` | 자기 코드에 쓰기 | SIGSEGV |
| `exec-data` | 데이터 영역 실행(NX) | SIGSEGV |
| `priv-cli` `priv-hlt` `priv-cr3` `priv-out` | 특권 명령 | SIGSEGV |
| `ud2` | 잘못된 명령 | SIGILL(132) |
| `div0` | 0으로 나누기 | SIGFPE(136) |
| `stack-overflow` | 무한 재귀 | SIGSEGV |
| `efault` | `write(1, 커널주소, 16)`, `read(fd, 커널주소, 16)`, `read(fd, 읽기전용주소)` 등이 모두 -1/EFAULT인지 | 종료 코드 0, `efault ok` 출력 |
| `ok` | 아무 일 없음 | 종료 코드 0, `ok` 출력 |
| `probe FILE` | 누수 재기: FILE을 연 fd 번호, getpid, sysinfo의 freeram·totalram·procs를 `probe fd=3 pid=12 freeram=... totalram=... procs=...` 한 줄로 | 종료 코드 0 |
| `spin SECONDS` | 유저 모드에서 시스콜 없이 도는 계산 루프(시간은 clock_gettime을 드물게만) | 종료 코드 0. CPL=3 확인과 선점 확인용 |

## 7. 검증기가 지킬 것
- 게이트 G1~G5는 과제 원문 그대로. 전부 통과해야 마지막 줄 `PASS`와 종료 코드 0, 하나라도 아니면 `FAIL`과 0이 아닌 코드.
- 기대값은 매 실행의 난수 시드로 호스트가 독립적으로 계산(SQL은 파이썬 모형 또는 호스트 sqlite 모듈로). 시드와 게이트별 증거를 출력. `--seed`로 재현 가능.
- 게스트 안에서 `sha256sum /bin/busybox /bin/sqlite3 /bin/faulttest`를 돌려 잠근 해시와 견줌. 시작할 때 `LOCKFILE.sha256`도 스스로 확인.
- 영속성은 호스트에서도 확인: 커밋한 행의 난수 문자열이 QEMU가 꺼진 뒤(또는 SIGKILL 뒤) 이미지 파일 바이트에서 발견되어야 함.
- G2의 50회 fork+exec+wait 전후로 `/proc/meminfo`의 MemFree, 프로세스 수, 열린 fd 수(`/proc/PID/fd`)를 견줘 누수를 봄. 기준 리눅스에서도 흔들리지 않는 넉넉한 문턱을 쓴다. (OS는 `/proc/meminfo`, `/proc/[pid]/{stat,status,cmdline,fd}`, `/proc/{uptime,mounts,stat,loadavg}`를 제공한다.)
- 선점 확인: 백그라운드 무한 루프가 도는 동안 앞의 명령이 제때 끝나는지.
- G5는 난수 시점의 SIGKILL을 여러 번 반복하는 편을 권장. sqlite 커밋이 끝났다는 증거(마커)를 본 직후 죽임. 커밋된 행은 전부 있어야 하고, 커밋 전 것은 통째로 없거나 통째로 있어야 함.
- TCG라서 느리다. 기다림은 넉넉히(명령 하나 최소 120초), 전체는 정상 OS에서 10분 안쪽을 목표로.
- **잠그기 전 검증기 검증**: 진짜 리눅스(우분투 커널 + ext4, `refs/linux/mkimage`, `dirsync` 마운트)로 `PASS`가 나와야 하고, 일부러 망가뜨린 것(RAM 디스크 루트, 폴트를 삼킴, 바이너리 1바이트 변경, 커밋 유실)에서는 `FAIL`이 나와야 한다. 잠근 뒤에는 고칠 수 없으므로 이게 제일 중요하다.

## 8. 순서
1. 바이너리 스레드 → `/mnt/project-files/ondol/targets/`에 셋과 `faulttest.c`, 빌드 스크립트를 놓고 총괄과 검증기 스레드에 알림.
2. 검증기 스레드 → 기준 리눅스로 검증 끝나면 자기 가지에 올리고 총괄에 알림.
3. 총괄 → 검토, 잠금(`LOCKFILE.sha256`, chmod 444), 잠금 커밋을 올리고 모두에 알림. **그 전에는 커널·부트로더·파일시스템 코드를 한 줄도 쓰지 않는다. 문서 명세만.**
4. 커널 안쪽 인터페이스(모듈, 함수 모양)는 총괄이 `INTERFACES.md`로 이어서 올린다.
