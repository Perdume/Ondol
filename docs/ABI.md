# Ondol 리눅스 x86_64 ABI 명세

busybox와 sqlite3를 진짜 리눅스(6.18)에서 `strace -f`로 G1~G5처럼 돌려 얻은 것과, musl 1.2.4~1.2.6의 시작 코드를 읽어 얻은 요구다. 커널 소스는 보지 않았다.
"담당"은 `proc`(시스콜 스레드: 프로세스, 시그널, 시간, tty, 파이프), `mem`(가상 메모리), `file`(VFS)이다.

추적한 것: `busybox init` → `sh`(대화형, 줄 편집, 작업 제어) → G2 스크립트, 신호와 작업 제어, `--install -s`, `ps`, `top`, `free`, `sha256sum`, `poweroff -f`, 그리고 sqlite3의 600행 트랜잭션, ROLLBACK, VACUUM, WAL, 큰 정렬(3만 행), mmap_size, 두 프로세스의 잠금 다툼, `.shell`.
**strace에 안 보이는 것:** `clock_gettime`은 리눅스에서 vDSO로 처리돼 안 보인다. 우리는 vDSO가 없으니 진짜 시스콜 228로 온다.

## 1. 시스콜 규약
- 번호 `rax`, 인자 `rdi rsi rdx r10 r8 r9`, 결과 `rax`(실패는 -errno, -4095..-1). **`rcx`, `r11`, `rax` 말고는 모두 보존**해야 한다. musl의 `vfork`는 돌아갈 주소를 `rdx`에 담고 시스콜을 부르므로 이게 깨지면 바로 죽는다.
- 상위 32비트에 쓰레기가 있을 수 있는 `int` 인자(fd, 시그널 번호, 플래그, pid)는 하위 32비트만 본다. `dirfd`의 AT_FDCWD(-100)는 `0xffffff9c`로도 온다.
- 모르는 번호는 `-ENOSYS`와 debugcon 한 줄.

## 2. 프로그램 시작
### 2.1 ELF
- ELF64, 리틀 엔디언, EM_X86_64, **ET_EXEC와 ET_DYN(static-pie) 모두**. 알파인 busybox는 static-pie고 스스로 재배치한다. `PT_INTERP`가 있으면 ENOEXEC가 아니라 ENOENT(리눅스가 해석기를 못 찾았을 때와 같음).
- `e_phentsize`는 56, `PT_LOAD`는 `p_offset % 4096 == p_vaddr % 4096`. `p_memsz > p_filesz`인 곳은 0으로 채운다(파일 끝이 있는 페이지의 꼬리도).
- 권한은 `p_flags` 그대로(R, RW, RX). `PT_GNU_STACK`의 X가 없으면 스택은 NX.
- ET_DYN의 적재 바닥은 0x5555_5555_4000 근처의 무작위(페이지 정렬). `AT_PHDR = 바닥 + (PT_PHDR 또는 e_phoff를 담은 구간의 vaddr)`, `AT_ENTRY = 바닥 + e_entry`, `AT_BASE = 0`. musl은 `AT_BASE`가 0이면 `AT_PHDR & -4096`을 바닥으로 쓴다.
- brk 바닥 = 가장 높은 적재 구간 끝 뒤의 무작위 페이지. musl은 `brk(0)`, `brk(p+0x2000)` 다음에 **`mmap(p, 0x1000, PROT_NONE, MAP_FIXED|...)`로 brk 영역 첫 페이지를 덮는다**(mem 담당).
- `#!` 스크립트: 첫 줄 최대 256바이트, `해석기 [인자 하나]`, 최대 4번 겹침. argv는 `해석기, 인자, 스크립트 경로, 원래 argv[1..]`.
- ELF도 `#!`도 아니면 ENOEXEC(ash가 이걸 보고 스크립트로 직접 해석). 폴더는 EACCES, 실행 비트가 하나도 없으면 root여도 EACCES. argv+envp가 스택 한도의 1/4(2MiB)을 넘으면 E2BIG.

### 2.2 초기 스택 (주소가 낮은 쪽부터)
```
rsp → argc (8) | argv[0..argc] | NULL | envp[..] | NULL | auxv (a_type, a_val)... | AT_NULL,0 | 0..8 채움
      | 무작위 16바이트 | "x86_64\0" | argv 문자열들 | envp 문자열들 | 실행 경로 | 8바이트 0 | 스택 꼭대기
```
- 진입 때 **rsp는 16의 배수**, rdx = 0(atexit 함수 없음), 다른 범용 레지스터 0, rflags = 0x202, DF = 0, x87 CW 0x37f, MXCSR 0x1f80.
- auxv: `AT_PHDR(3) AT_PHENT(4)=56 AT_PHNUM(5) AT_PAGESZ(6)=4096 AT_BASE(7)=0 AT_FLAGS(8)=0 AT_ENTRY(9) AT_UID(11) AT_EUID(12) AT_GID(13) AT_EGID(14) AT_PLATFORM(15) AT_HWCAP(16)=CPUID.1:EDX AT_CLKTCK(17)=100 AT_SECURE(23)=0 AT_RANDOM(25) AT_HWCAP2(26)=0 AT_EXECFN(31) AT_NULL(0)`.
- `AT_SYSINFO_EHDR(33)`은 주지 않는다(vDSO 없음). `AT_UID==AT_EUID`이고 `AT_SECURE==0`이어야 musl이 `poll` 검사를 건너뛴다.
- musl이 쓰는 것: PHDR/PHENT/PHNUM(TLS 찾기), PAGESZ, RANDOM(스택 카나리), EXECFN, HWCAP. 프로그램의 첫 시스콜은 `arch_prctl(ARCH_SET_FS)`, `set_tid_address`.

### 2.3 TLS와 FPU
- `arch_prctl`(158): ARCH_SET_FS 0x1002, GET_FS 0x1003, SET_GS 0x1001, GET_GS 0x1004. 비정규 주소는 EPERM. FS base는 태스크마다 저장. exec 때 0, fork 때 복사, clone은 CLONE_SETTLS면 5번째 인자(r8).
- FPU/SSE 상태는 태스크마다 FXSAVE. fork는 복사, exec는 초기값, 시그널은 프레임에 저장하고 되살린다. musl printf와 strtod는 x87 80비트, sqlite3는 SSE2를 쓴다. CR4.OSXSAVE를 끄면 프로그램이 AVX를 쓰지 않는다.

### 2.4 exec가 하는 일
주소 공간 새로 만들기, FD_CLOEXEC 닫기, 잡는(handler) 시그널은 SIG_DFL로(무시는 그대로), 시그널 마스크와 밀린 시그널은 그대로, `sigaltstack` 끔, clear_child_tid 처리 뒤 0, vfork 부모 깨우기, `comm` = 경로 끝 이름 15자. pid, ppid, pgid, sid, cwd, umask, fd는 그대로. **파일을 못 찾거나 ELF가 아니면 원래 프로세스는 손대지 않은 채 -errno.**

## 3. 구조체 (오프셋/크기, 바이트)
| 이름 | 크기 | 배치 |
|---|---|---|
| `stat` | 144 | dev 0/8, ino 8/8, nlink 16/8, mode 24/4, uid 28/4, gid 32/4, 채움 36/4, rdev 40/8, size 48/8, blksize 56/8, blocks 64/8(512단위), atim 72/16, mtim 88/16, ctim 104/16, 0 120/24 |
| `statfs` | 120 | type 0, bsize 8, blocks 16, bfree 24, bavail 32, files 40, ffree 48, fsid 56, namelen 64, frsize 72, flags 80, 0 88/32 (칸마다 8) |
| `linux_dirent64` | 가변 | ino 0/8, off 8/8(다음 쿠키), reclen 16/2(8의 배수), type 18/1, 이름 19(NUL 끝) |
| `flock` | 32 | type 0/2(RD 0, WR 1, UN 2), whence 2/2, start 8/8, len 16/8(0은 끝까지), pid 24/4 |
| `iovec` | 16 | base 0, len 8. 개수 상한 1024(넘으면 EINVAL) |
| `pollfd` | 8 | fd 0/4, events 4/2, revents 6/2. fd<0이면 건너뜀, 없는 fd는 POLLNVAL |
| `timespec`/`timeval` | 16 | sec 0/8, nsec·usec 8/8 |
| `termios`(커널) | **36** | iflag 0/4, oflag 4/4, cflag 8/4, lflag 12/4, line 16/1, cc 17/19. musl의 60바이트짜리가 아니다. 36만 쓰고 읽는다 |
| `winsize` | 8 | row, col, xpixel, ypixel 각 u16 |
| `sigaction`(커널) | 32 | handler 0/8, flags 8/8, restorer 16/8, mask 24/8. sigsetsize 인자가 8이 아니면 EINVAL |
| `stack_t` | 24 | sp 0/8, flags 8/4, size 16/8 |
| `siginfo` | 128 | signo 0/4, errno 4/4, code 8/4. kill: pid 16/4, uid 20/4. SIGCHLD: pid 16, uid 20, status 24/4, utime 32/8, stime 40/8. 폴트: addr 16/8 |
| `sysinfo`(커널) | **112** | uptime 0/8, loads 8/24(1<<16 배율), totalram 32/8, freeram 40/8, sharedram 48/8, bufferram 56/8, totalswap 64/8, freeswap 72/8, procs 80/2, totalhigh 88/8, freehigh 96/8, mem_unit 104/4 |
| `rusage`(커널) | **144** | utime 0/16, stime 16/16, maxrss 32/8(KiB), minflt 64/8, majflt 72/8, nvcsw 128/8, nivcsw 136/8 |
| `utsname` | 390 | 65바이트 여섯 칸: Linux, 호스트 이름, release, version, x86_64, (none) |
| `tms` | 32 | utime, stime, cutime, cstime (1/100초) |
| `rlimit` | 16 | cur, max (~0이 무한) |

## 4. 시그널
### 4.1 프레임
처리기로 갈 때 `sp = (SA_ONSTACK이고 대체 스택이 켜져 있고 지금 그 위가 아니면 대체 스택 끝, 아니면 rsp - 128)`. 128은 red zone. 그 아래에 FXSAVE 영역(16 정렬 512바이트), 그 아래에 프레임.
```
frame + 0    pretcode = sa_restorer                     ← 처리기 진입 때 rsp = frame, (rsp + 8) % 16 == 0
frame + 8    ucontext: flags 0/8, link 8/8, stack 16/24, mcontext 40/256, sigmask 296/8   (합 304)
frame + 312  siginfo 128
mcontext: r8 r9 r10 r11 r12 r13 r14 r15 rdi rsi rbp rbx rdx rax rcx rsp rip eflags (8바이트씩 18개)
          cs,gs,fs,ss (u16 넷) err trapno oldmask cr2 fpstate* reserved[8]
```
진입 레지스터: rdi = 번호, rsi = &siginfo, rdx = &ucontext, rax = 0, rip = 처리기, DF·TF = 0. SA_RESTORER(0x04000000)는 musl이 항상 준다. 없으면 SIGSEGV로 죽인다. 프레임을 쓸 수 없으면(스택 넘침) SIGSEGV로 죽는다.
- 처리기 동안 마스크 = 옛 마스크 | sa_mask | (SA_NODEFER 아니면 자기 번호). SA_RESETHAND면 SIG_DFL로 되돌림.
- `rt_sigreturn`(15): 이때 rsp = frame + 8. ucontext에서 모든 레지스터와 마스크(KILL, STOP은 뺌)와 FPU를 되살린다. **cs/ss는 유저 값으로 강제, rflags는 유저가 바꿔도 되는 비트만(0xDD5), rip/rsp가 비정규면 SIGSEGV**, MXCSR는 허용 비트로 자른다. 결과 rax는 저장된 rax 그대로.
### 4.2 끊긴 시스콜
처리기를 부를 때 SA_RESTART면 `rip -= 2`, `rax = orig_rax`로 다시 부르고, 아니면 -EINTR. 처리기가 없으면(무시, STOP 뒤 CONT) 그냥 다시 부른다. 항상 EINTR인 것: `nanosleep`(남은 시간을 돌려줌), `poll/ppoll/select`, `rt_sigsuspend`, `pause`, `rt_sigtimedwait`. 단 STOP/CONT 뒤 `nanosleep`과 `poll`은 원래 끝나는 시각까지 이어서 잔다.
- ash는 SIGCHLD 처리기를 **SA_RESTART 없이** 단다. `wait4(-1, …, 0)`가 자식을 거두면 그 결과를 돌려주고, SIGCHLD는 돌아가는 길에 전달한다. 시그널이 먼저 와서 EINTR이 돼도 ash는 다시 부른다.
- `rt_sigsuspend`: 임시 마스크를 걸고 자고, 처리기 프레임에는 옛 마스크를 저장한다.
### 4.3 기본 동작과 만드는 곳
무시: CHLD, CONT(멈췄으면 이어 감), URG, WINCH. 멈춤: STOP, TSTP, TTIN, TTOU. 나머지는 죽음(코어 비트 0x80은 **세우지 않는다**. 리눅스도 `ulimit -c 0`이면 안 세우고, 세우면 ash가 "(core dumped)"를 덧붙여 기대 출력과 달라진다).
- PID 1은 SIG_DFL인 시그널을 받지 않는다(KILL, STOP도). init은 `rt_sigprocmask(BLOCK, HUP INT QUIT USR1 USR2 TERM CHLD PWR)` 뒤 `rt_sigtimedwait`(128)로 기다린다: 막힌 시그널을 큐에서 꺼내 번호를 돌려주고, 시간 0이면 바로 EAGAIN.
- 막힌 채 SIG_DFL이 무시인 시그널(CHLD)도 **막혀 있으면 밀린 시그널로 남아야** sigtimedwait가 본다.
- 폴트: 매핑 없음 SEGV_MAPERR(1), 권한 SEGV_ACCERR(2), 비정규 주소·특권 명령(#GP) SI_KERNEL(0x80) addr 0, #UD SIGILL ILL_ILLOPN(2), #DE SIGFPE FPE_INTDIV(1), 파일 끝 너머 mmap SIGBUS BUS_ADRERR(2), int3 SIGTRAP, x87·SIMD 예외 SIGFPE. 폴트 시그널이 막혀 있거나 무시면 SIG_DFL로 바꾸고 죽인다.
- 끊긴 파이프에 쓰면 SIGPIPE와 EPIPE. `yes | head`는 141로 죽는다.
- 전달 순서: 동기 폴트 먼저, 그다음 낮은 번호부터. 일반 시그널은 겹치면 하나로, 32~64는 줄 세움.
- `kill`(62): pid>0, 0(내 그룹), -1(1과 나를 뺀 전부), <-1(그룹 -pid). 시그널 0은 있는지만 확인. 좀비에게 보내도 성공. `tkill`(200), `tgkill`(234)도 쓴다(musl `raise`는 tkill, si_code -6).

## 5. 프로세스
- `fork`(57), `vfork`(58), `clone`(56: flags, stack, ptid, ctid, tls). 본 것: ash 파이프와 서브셸은 fork, 바깥 명령은 **vfork**, sqlite3의 `.shell`과 popen은 `clone(CLONE_VM|CLONE_VFORK|SIGCHLD, 새 스택)`. `clone3`(435)은 ENOSYS여도 musl은 안 쓴다.
- vfork: **주소 공간을 진짜로 함께 쓰고** 부모는 자식이 exec하거나 끝날 때까지 잔다(시그널로도 안 깸, KILL만). 자식이 부모 공간에서 mmap한 페이지를 부모가 나중에 munmap하는 것이 추적에서 보인다. fd 표, 시그널 처리기, 마스크는 복사본이다. 자식이 처리기를 SIG_DFL로 바꿔도 부모는 그대로여야 한다.
- `wait4`(61): pid -1, >0, 0, <-1. WNOHANG 1, WUNTRACED 2, WCONTINUED 8. 자식이 없으면 ECHILD, WNOHANG에 아직이면 0. 상태 값: 종료 `code<<8`, 시그널 `sig`, 멈춤 `sig<<8|0x7f`, 이어 감 `0xffff`. rusage는 NULL일 수 있다.
- 끝날 때: fd 닫기, 자식은 PID 1에게(좀비면 바로 거두게), clear_child_tid에 0을 쓰고 futex 깨움, 세션 리더면 제어 터미널을 놓고 앞 그룹에 HUP+CONT, 부모에 exit_signal(보통 CHLD). 부모가 CHLD를 무시하거나 SA_NOCLDWAIT면 좀비를 남기지 않는다. 고아가 된 멈춘 그룹에는 HUP+CONT.
- `setpgid`(109): 이미 exec한 자식이면 **EACCES**, 세션 리더면 **EPERM**(둘 다 추적에 나오고 ash는 무시), 다른 세션 그룹이면 EPERM, 자식도 나도 아니면 ESRCH. `setsid`(112): 그룹 리더면 EPERM. `getpgid`(121), `getsid`(124), `getpgrp`(111), `getppid`(110).
- PID는 1부터 32767까지 늘리며 돌려 쓴다(살아 있는 pid, pgid, sid는 건너뜀). `gettid`(186).

## 6. 시스콜 표
"쓰는 곳"의 bb = busybox, sq = sqlite3. 인자는 실제로 본 값.
### 6.1 proc
| 번호 | 이름 | 본 인자와 지킬 것 | 쓰는 곳 |
|---|---|---|---|
| 13 | rt_sigaction | KILL, STOP 바꾸기는 EINVAL(init이 실제로 부름). 읽기만(act NULL)도 있음. musl은 sa_mask에 RT 1, 2를 뺀 모두를 넣음 | 모두 |
| 14 | rt_sigprocmask | BLOCK 0, UNBLOCK 1, SETMASK 2. set NULL이면 읽기만. 풀자마자 밀린 것 전달 | 모두 |
| 15 | rt_sigreturn | 4.1 | 모두 |
| 22 / 293 | pipe / pipe2 | 293은 O_CLOEXEC(sq popen). 버퍼 64KiB, 4096 이하 쓰기는 안 섞임 | bb, sq |
| 24 | sched_yield | 0 | 스레드 |
| 34 | pause | EINTR | bb |
| 35, 230 | nanosleep, clock_nanosleep | nsec≥1e9는 EINVAL. 끊기면 남은 시간 | bb, sq(잠금 대기 1~100ms) |
| 36, 37, 38 | getitimer, alarm, setitimer | ITIMER_REAL → SIGALRM(ash `read -t`는 ppoll의 시간 제한을 씀) | bb |
| 39 110 186 | getpid getppid gettid | | 모두 |
| 56 57 58 | clone fork vfork | 5절 | bb, sq |
| 59 / 322 | execve / execveat | 2절. argv NULL도 견딤 | 모두 |
| 60 / 231 | exit / exit_group | 231은 스레드 전부 | 모두 |
| 61 | wait4 | 5절 | bb, sq |
| 62 200 234 | kill tkill tgkill | 4.3 | bb |
| 63 | uname | | bb |
| 96 201 228 229 | gettimeofday time clock_gettime clock_getres | 시계 REALTIME 0, MONOTONIC 1, PROCESS_CPUTIME 2, THREAD_CPUTIME 3, RAW 4, COARSE 5·6, BOOTTIME 7. 모르는 시계는 EINVAL | bb, sq |
| 97 160 302 | getrlimit setrlimit prlimit64 | NOFILE 1024/4096, STACK 8MiB/무한, CORE 0/무한, 나머지 무한 | bb ulimit |
| 98 | getrusage | SELF 0, CHILDREN -1 | sq `.timer` |
| 99 | sysinfo | 정직한 값(검증기가 누수를 이걸로 잼) | bb free ps uptime |
| 100 | times | 반환은 부팅 뒤 1/100초 | bb |
| 102 104 107 108 | getuid getgid geteuid getegid | 0. 첫 줄마다 불림 | 모두 |
| 105 106 113 114 117 118 119 120 115 116 | set*id, getres*id, getgroups, setgroups | 자격은 프로세스마다 저장 | bb |
| 109 111 112 121 124 | setpgid getpgrp setsid getpgid getsid | 5절 | bb |
| 127 128 130 131 | rt_sigpending rt_sigtimedwait rt_sigsuspend sigaltstack | 4절 | bb init, sh |
| 157 | prctl | PDEATHSIG 1 2, SET_NAME 15, GET_NAME 16, NO_NEW_PRIVS 38 39, 나머지 EINVAL | bb, `ondol-cdr` |
| 158 | arch_prctl | 2.3 | 모두 |
| 162 | sync | 디스크 비우고 돌아옴(file의 vfs 함수를 부름) | bb |
| 169 | reboot | 매직 0xfee1dead, 672274793. CAD_OFF 0은 0을 돌려줌(init이 처음 부름), CAD_ON 0x89ABCDEF, RESTART 0x01234567, HALT 0xCDEF0123, **POWER_OFF 0x4321FEDC**. 디스크를 비운 뒤 끔 | bb |
| 170 171 | sethostname setdomainname | | bb |
| 103 | syslog | dmesg용: 3(모두 읽기), 10(크기). 커널 로그 고리 | bb |
| 202 | futex | WAIT 0, WAKE 1, PRIVATE 128, WAIT_BITSET 9, WAKE_BITSET 10. 값이 다르면 EAGAIN, 시간 넘으면 ETIMEDOUT | 스레드, abort |
| 203 204 | sched_{set,get}affinity | 204는 쓴 바이트 수(8)를 돌려줌, 값 1 | bb nproc |
| 218 | set_tid_address | tid 반환 | 모두 |
| 140 141 | getpriority setpriority | 140의 반환은 20-nice | bb top nice |
| 318 | getrandom | flags 0, 1. 256 이하는 안 끊김 | musl |
| 273 334 | set_robust_list rseq | 앞은 0, 뒤는 ENOSYS | glibc만 |
| 41~50, 53 | 소켓류 | **EAFNOSUPPORT(97)** 를 권함. busybox의 syslog(3)는 `/dev/log` 소켓이 없어도 조용히 넘어간다 | bb init |
### 6.2 mem
| 번호 | 이름 | 본 인자와 지킬 것 |
|---|---|---|
| 9 | mmap | `(NULL, n, RW, PRIVATE\|ANON, -1, 0)`이 대부분. `(brk 첫 페이지, 4096, NONE, PRIVATE\|FIXED\|ANON)`. sq WAL: `-shm` 파일을 `(NULL, 32768, RW, SHARED, fd, 0)`. sq mmap_size: `(NULL, n, R, SHARED, fd, 0)`. 길이 0은 EINVAL, 닿을 수 없는 fd는 EBADF, 폴더는 ENODEV |
| 10 | mprotect | musl RELRO: `(p, n, R)`. 구멍이 있으면 ENOMEM |
| 11 | munmap | 정렬 안 됐으면 EINVAL, 매핑이 없어도 0 |
| 12 | brk | 실패해도 -errno가 아니라 지금 brk를 돌려줌 |
| 25 | mremap | `(p, old, new, MAYMOVE)`. sq가 큰 버퍼를 늘릴 때 씀(132KiB → 3.8MiB까지 봄) |
| 26 28 | msync madvise | madvise는 musl free가 MADV_DONTNEED(4)·FREE(8)로 부를 수 있음 |
### 6.3 file
musl은 x86_64에서 옛 번호(`open 2`, `stat 4`, `lstat 6`, `access 21`, `rename 82`, `mkdir 83`, `rmdir 84`, `unlink 87`, `symlink 88`, `readlink 89`)를 그대로 쓴다. 새 번호(`*at`)도 함께 있어야 한다.
| 번호 | 이름 | 본 인자와 지킬 것 |
|---|---|---|
| 0 1 | read write | 셸은 tty에서 1바이트씩, 스크립트는 2047 또는 1023바이트씩 읽고 `lseek(0, -n, SEEK_CUR)`로 되돌림(파이프는 ESPIPE) |
| 17 18 | pread64 pwrite64 | sq의 모든 DB 읽기·쓰기 |
| 19 20 | readv writev | stdio는 항상 writev로 쓰고 iov 하나가 `{NULL, 0}`일 수 있음 |
| 2 257 | open openat | 본 플래그: O_LARGEFILE 0x8000(무시), CLOEXEC, NOFOLLOW(sq), DIRECTORY, CREAT\|EXCL(cp), CREAT\|TRUNC, CREAT\|APPEND, NONBLOCK(init이 tty를 열 때). **O_TMPFILE은 EOPNOTSUPP**면 sq가 이름 있는 임시 파일로 돌아간다(`/var/tmp`, `/usr/tmp`, `/tmp` 순서로 stat+access로 고름, 연 뒤 바로 unlink) |
| 3 32 33 292 | close dup dup2 dup3 | dup2(같은 fd)는 그대로, dup3은 EINVAL |
| 4 5 6 262 332 | stat fstat lstat newfstatat statx | AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW. statx는 ENOSYS여도 musl이 newfstatat로 돌아감 |
| 7 271 23 270 | poll ppoll select pselect6 | ash: `ppoll(fd0, NULL 시간, 빈 마스크, 8)`, `poll(fd0, 1, 0)` |
| 8 | lseek | SET CUR END. tty와 파이프는 ESPIPE |
| 16 | ioctl | 파일이면 **ENOTTY**(isatty가 TIOCGWINSZ로 봄). 7절 |
| 21 269 439 | access faccessat | root: X_OK는 실행 비트가 하나라도 있어야 |
| 40 | sendfile | bb cat과 cp가 `(out, in, NULL, 16MiB)`로 씀. **EINVAL이면 read/write로 돌아가므로** 파이프나 tty가 끼면 EINVAL이어도 됨. 파일이면 끝에서 0 |
| 72 | fcntl | DUPFD 0, GETFD 1, SETFD 2, GETFL 3, SETFL 4, GETLK 5, SETLK 6, SETLKW 7, DUPFD_CLOEXEC 1030. **sq의 잠금**: 0x40000000부터 1·2·510바이트 구간. 다른 프로세스와 부딪히면 EAGAIN. 프로세스 단위, **그 파일의 아무 fd나 닫으면 모두 풀림**, fork로 물려받지 않음, exec 뒤에는 남음 |
| 74 75 162 | fsync fdatasync sync | sq: 저널 fsync → 폴더 fsync → 저널 머리 fsync → DB fsync → 저널 unlink. 폴더 fd에도 됨 |
| 76 77 | truncate ftruncate | sq VACUUM, WAL. 늘리면 0 |
| 79 80 81 | getcwd chdir fchdir | getcwd 반환은 NUL 포함 길이, 작으면 ERANGE |
| 82 264 316 | rename renameat renameat2 | |
| 83 84 87 263 258 | mkdir rmdir unlink unlinkat mkdirat | `mkdir -p`는 "/"부터 차례로 부르고 EEXIST를 기대. rm -r은 unlink, rmdir. 폴더에 unlink는 EISDIR |
| 88 266 89 267 86 265 | symlink readlink link | `--install -s`가 약 400번. 있으면 EEXIST |
| 90~94 268 260 95 | chmod chown 계열, umask | sq는 저널에 fchown(0, 0) |
| 217 | getdents64 | 버퍼 2048. 끝이면 0. `.`과 `..` 포함, 안 들어가면 EINVAL |
| 132 235 261 280 | utime utimes futimesat utimensat | touch: `utimensat(AT_FDCWD, p, NULL, 0)`. UTIME_NOW, UTIME_OMIT |
| 137 138 | statfs fstatfs | df, stat -f |
| 73 161 165 166 133 259 285 | flock chroot mount umount2 mknod mknodat fallocate | mount proc는 이미 있으면 EBUSY |

## 7. 콘솔(tty)
- ioctl: TCGETS 0x5401, TCSETS 0x5402, TCSETSW 0x5403, TCSETSF 0x5404, TCSBRK 0x5409, TCXONC 0x540A, TCFLSH 0x540B, TIOCSCTTY 0x540E, TIOCGPGRP 0x540F, TIOCSPGRP 0x5410, TIOCOUTQ 0x5411, TIOCGWINSZ 0x5413, TIOCSWINSZ 0x5414, FIONREAD 0x541B, TIOCNOTTY 0x5422, TIOCGSID 0x5429. 모르는 것(init의 VT_OPENQRY 0x5600 등)은 ENOTTY.
- 처음 값: iflag ICRNL|IXON 0x500, oflag OPOST|ONLCR 0x5, cflag B115200|CS8|CREAD|HUPCL|CLOCAL, lflag ISIG|ICANON|ECHO|ECHOE|ECHOK|IEXTEN|ECHOCTL|ECHOKE 0x8a3b, cc = `^C ^\ DEL ^U ^D 0 1 0 ^Q ^S ^Z 0 ^R ^O ^W ^V 0`. winsize 0x0이면 busybox는 80열로 봄(80열에서 스스로 줄을 접어 찍으니 비교할 때 조심).
- ash는 프롬프트마다 `~(ICANON|ECHO|ISIG)`로 바꾸고 VMIN 1로 1바이트씩 읽으며, 명령을 돌리기 전에 되돌린다. 그래서 **명령 줄은 ash가, 명령이 읽는 입력은 커널이 에코**한다. 바꾸는 사이에 들어온 글자를 버리면 안 된다(TCSETS는 버리지 않음, TCSETSF만 버림). canonical에서 raw로 바뀌면 이미 받은 줄과 미완성 줄 모두 읽을 수 있어야 한다.
- canonical: 줄바꿈, EOF(^D), EOL에서 줄 완성. ^D는 줄 앞이면 read가 0. ERASE, WERASE, KILL, LNEXT, REPRINT. ECHOCTL은 `^C`처럼 에코. read는 한 번에 한 줄만.
- ISIG: ^C INT, ^\ QUIT, ^Z TSTP를 앞 그룹에 보내고 NOFLSH가 아니면 입력을 버림. ICRNL, INLCR, IGNCR. IXON의 ^S ^Q.
- 제어 터미널: 세션 리더가 제어 터미널 없이 tty를 O_NOCTTY 없이 열면 제어 터미널이 되고 앞 그룹은 자기 그룹(`/dev/console`은 예외로 되지 않음). init은 inittab의 `ttyS0::…` 줄이면 자식에서 setsid 뒤 `/dev/ttyS0`를 연다. **id가 비어 있거나 console이면 제어 터미널이 안 생겨 ash가 "can't access tty; job control turned off"를 찍는다.** 그래서 inittab은 `ttyS0::respawn:-/bin/busybox sh`나 `ttyS0::respawn:/bin/busybox sh` 꼴이어야 한다.
- `/dev/tty`는 제어 터미널이 없으면 ENXIO. ash는 이걸 열어 fd 10에 두고 TIOCGPGRP가 자기 그룹과 같을 때까지 `kill(0, TTIN)`을 반복한다.
- 작업 제어: 뒤 그룹이 읽으면 SIGTTIN(막거나 무시했거나 고아 그룹이면 EIO), TOSTOP일 때 쓰면 SIGTTOU, 뒤 그룹이 TCSETS·TIOCSPGRP를 부르면 SIGTTOU(막거나 무시했으면 그냥 됨. ash가 막고 부름).
- TIOCSPGRP: 같은 세션의 그룹이 아니면 EPERM, 제어 터미널이 아니면 ENOTTY.

## 8. 전원 끄기 순서 (추적)
`busybox poweroff -f`: `sync()` → `reboot(POWER_OFF)`. `-f` 없이 부르면 init에 SIGUSR2를 보내고 init이 `kill(-1, TERM)`, 1초, `kill(-1, KILL)`, 1초, `reboot`을 부른다.

## 9. sqlite3가 크래시 뒤에 하는 일
열기 → `-journal`이 있으면 `F_GETLK`로 RESERVED가 잡혀 있는지 보고, 없으면 저널을 되감아 DB에 쓰고 fsync, 저널 unlink. 즉 **커밋 시점은 저널 unlink**이고 그 뒤에 fsync를 부르지 않는다. unlink가 돌아왔다면 디스크에 남아 있어야 G5를 통과한다.
