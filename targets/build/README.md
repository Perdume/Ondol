# 타깃 바이너리 셋

| 파일 | 무엇 | 크기 | ELF | sha256 |
|---|---|---|---|---|
| `busybox` | Alpine v3.25 `busybox-static` 1.38.0-r13에 든 파일 그대로 | 1,046,880 | static-pie(ET_DYN) | `d8183ca90f7fa4baec8cdb03f1922fd4926d618c56748a68f956ec56d74e0342` |
| `sqlite3` | sqlite.org 3.55.0 소스를 고치지 않고 musl로 정적 빌드 | 1,818,384 | ET_EXEC | `8a4dc6bbe84f23f4e0a829daa922ff417b2baeca51344daeb69a2fc6c2d48a4f` |
| `faulttest` | G1용 폴트 테스트, `faulttest.c` | 14,400 | ET_EXEC | `2f9aeb5d7016f341b666dba4ec2a70141194492615e0c79d3ba8ea173c8c581a` |

셋 다 `PT_INTERP`와 `DT_NEEDED`가 없다. `file`, `readelf -l`, `readelf -d` 출력 전문은 `elf-evidence.txt`.
`sha256sum -c build/SHA256SUMS`를 `targets/`에서 돌리면 해시를 확인할 수 있다.

## busybox
- 받은 곳: https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/busybox-static-1.38.0-r13.apk (v3.25).
  CDN은 새 판이 나오면 옛 패키지를 지우므로 받은 `.apk`를 여기에 함께 둔다.
- 확인: `python3 check-busybox.py busybox-static-1.38.0-r13.apk alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub ../busybox`
  가 Alpine 빌드 서버의 RSA 서명, 파일 덩어리 해시, 꺼낸 파일과 `../busybox`가 같은지를 차례로 본다.
  공개키는 https://alpinelinux.org/keys/ 에서 받았고, Alpine의 `alpine-keys` 패키지에 든 것과 같다.
- 직접 빌드하지 않은 까닭: 남이 컴파일해 서명한 파일이라 "외부 바이너리 무수정"을 누구나 다시 확인할 수 있다.
- 알아 둘 것
  - **static-pie다.** `PT_INTERP`는 없지만 `PT_DYNAMIC`은 있고, `file`은 "static-pie linked"라고 적는다.
    로더는 ET_DYN을 임의의 자리에 올리고 `AT_PHDR`, `AT_ENTRY`, `AT_BASE`(=0)를 맞게 주면 된다. 재배치(RELR)는 스스로 한다.
  - `FEATURE_SH_STANDALONE`과 `FEATURE_PREFER_APPLETS`가 꺼져 있다. 링크가 없으면 `sh`가 `ls`, `cat`을 못 찾는다(127).
    먼저 `/bin/busybox --install -s /bin`이 필요하다. 꼭 절대 경로로 부른다. `busybox --install`처럼 이름만 쓰면 `/proc`이 있어도 `'busybox' is not an absolute path`로 실패한다(Alpine이 실행 경로를 `/bin/busybox`로 박아 둠).
  - 바깥 명령은 `vfork`+`execve`, 서브쉘과 파이프는 `fork`로 만든다.
  - 터미널에 붙은 `sh`는 프롬프트마다 `ESC[6n`을 보내고, `ls`는 색을 넣는다(`--color=never`로 끔).

## sqlite3
- 받은 곳: https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz
  SHA3-256 `21ba795069fe2197759d1622c281c299e1953c6640c327bc5604e2b0a8367a27`이 sqlite.org 내려받기 쪽의 값과 같다.
- 빌드: `build-sqlite3.sh sqlite-autoconf-3550000.tar.gz ../sqlite3` (Ubuntu 24.04, gcc 13.3.0-6ubuntu2~24.04.2, musl 1.2.4-2, binutils 2.42).
  소스는 고치지 않았고 `configure` 선택은 `--disable-shared --disable-readline --disable-load-extension --static-cli-shell`뿐이다.
  서로 다른 임시 폴더에서 두 번 빌드해 같은 바이트가 나왔다. `strip -s`로 심볼만 뺐다.
- 알아 둘 것
  - 기본값은 `journal_mode=DELETE`, `synchronous=FULL`. 커밋 한 번은 저널 `fsync`, 폴더 `fsync`, 저널 `fsync`, DB `fsync`, 저널 `unlink` 순서다.
  - **마지막 `unlink` 뒤에는 폴더를 `fsync`하지 않는다.** 그 `unlink`가 디스크에 남기 전에 전원이 끊기면, 다시 켰을 때 남은 저널이 끝난 커밋을 되돌린다.
    그래서 G5를 지키려면 파일시스템이 `unlink`를 돌아오기 전에 디스크에 써야 한다(기준 리눅스에서는 `dirsync`).
  - 이 셸은 `DQS=0`이라 큰따옴표 문자열이 오류다. SQL 문자열은 작은따옴표로 쓸 것.
  - 터미널에 붙으면 색 프롬프트와 상자 표를 그린다. `-batch`를 주거나 표준 입력을 파일·파이프로 주면 `a|b` 꼴로 나온다.

## faulttest
- 빌드: `build-faulttest.sh faulttest.c ../faulttest`. 확인: `check-faulttest.sh ../faulttest`(호스트 리눅스에서 모든 모드의 종료 코드와 마지막 줄).
- 규약은 `CONTRACT.md` 6절. libc 없이 시스콜만 직접 부른다(musl도 링크하지 않음). TLS가 안 되는 커널에서도 돌고, 실패하면 커널 탓임이 분명하다.
- 알아 둘 것
  - 인자 없는 `kernel-read`, `kernel-write`는 주소 셋을 자식 셋으로 시험해 `kernel-write 0x… signal 11`을 한 줄씩 찍은 뒤, 자신도 폴트로 죽는다(139).
    `fork`와 `wait4`가 아직 안 되면 `kernel-write ffffffff80000000`처럼 주소를 준다.
  - `efault`의 표준 출력을 `/dev/null`로 돌리면 실패한다. 리눅스의 `/dev/null`은 버퍼를 보지 않고 성공을 돌려주기 때문이다.
  - `spin N`은 `spin begin`, `spin done`을 찍는다. 같은 계산을 되풀이해 견주므로, 문맥 전환이 정수나 SSE 레지스터를 망치면 `spin FAIL registers changed`와 종료 코드 1이 나온다.
  - `probe`의 `freeram`, `totalram`은 바이트 단위다.
  - 비정규 주소는 `rdi`로 짚는다. `rbp`로 짚으면 #SS가 나서 리눅스가 SIGBUS를 보낸다.

## 호스트에서 돌려 본 것
빈 폴더에 셋만 넣고 `chroot`해서 돌렸다. busybox 스크립트(폴더·파일·링크·파이프·서브쉘·작업·신호·tar, `true`와 서브쉘 50번), 대화형 `sh`,
sqlite3(표 둘, 5,200행, 갱신·삭제·조인·롤백·VACUUM, `integrity_check`는 `ok`, WAL도 한 번), faulttest가 모두 끝까지 돌았다.

### 부른 시스콜 (`strace -f`, `syscalls.py`로 집계)
| 시스콜 | busybox 스크립트 | busybox 대화형 sh | sqlite3 -batch | sqlite3 WAL | sqlite3 대화형 | faulttest | 나온 오류 |
|---|---|---|---|---|---|---|---|
| access | 4 |  | 3 | 3 | 4 |  | ENOENT |
| arch_prctl | 92 | 8 | 1 | 1 | 1 |  |  |
| brk | 56 | 6 | 2 | 3 | 2 |  |  |
| chdir | 1 |  |  |  |  |  |  |
| chmod | 2 |  |  |  |  |  |  |
| clock_gettime |  |  |  |  |  | 78 |  |
| close | 361 | 18 | 17 | 7 | 6 |  |  |
| dup2 | 43 | 2 |  |  |  |  |  |
| execve | 95 | 8 | 1 | 1 | 1 | 5 |  |
| exit_group | 146 | 6 | 1 | 1 | 1 | 4 |  |
| fchown |  |  | 8 | 3 | 2 |  |  |
| fcntl | 36 | 3 | 119 | 106 | 32 |  |  |
| fork | 69 | 3 |  |  |  | 3 |  |
| fstat | 2 |  | 30 | 15 | 9 |  |  |
| fsync |  |  | 28 | 15 | 8 |  |  |
| ftruncate | 1 |  | 1 | 2 |  |  |  |
| getcwd |  | 4 |  |  |  |  |  |
| getdents64 | 33 | 2 |  |  |  |  |  |
| geteuid | 1 | 12 | 8 | 3 | 2 |  |  |
| getpgid |  | 1 |  |  |  |  |  |
| getpid | 4 | 8 | 11 | 5 | 5 | 1 |  |
| getppid | 1 | 1 |  |  |  |  |  |
| getuid | 94 | 8 | 1 | 1 | 1 |  |  |
| ioctl | 30 | 63 | 3 | 3 | 6 |  | ENOTTY |
| kill | 2 | 2 |  |  |  |  |  |
| link | 1 |  |  |  |  |  |  |
| lseek | 3 | 1 |  |  |  |  | ESPIPE |
| lstat | 353 | 9 | 2 | 2 | 2 |  | ENOENT |
| mkdir | 6 |  |  |  |  |  | EEXIST |
| mmap | 297 | 37 | 188 | 184 | 18 |  |  |
| mount | 1 |  |  |  |  |  |  |
| mremap |  |  | 3 | 3 |  |  |  |
| munmap | 216 | 24 | 187 | 183 | 17 |  |  |
| nanosleep | 1 | 11 |  |  |  |  |  |
| open | 238 | 13 | 19 | 9 | 8 | 5 | EFAULT, ENOENT |
| pipe | 11 | 1 |  |  |  |  |  |
| pipe2 | 1 |  |  |  |  | 1 |  |
| poll |  | 9 |  |  |  |  |  |
| ppoll |  | 96 |  |  |  |  |  |
| pread64 |  |  | 44 | 136 | 6 |  |  |
| pwrite64 |  |  | 1737 | 1196 | 14 |  |  |
| read | 349 | 100 | 3 | 3 | 5 | 11 | EFAULT, EIO |
| readlink | 3 | 1 |  |  |  |  | EINVAL |
| readv | 2 |  |  |  |  |  |  |
| rename | 1 |  |  |  |  |  |  |
| restart_syscall |  | 1 |  |  |  |  |  |
| rmdir | 2 |  |  |  |  |  |  |
| rt_sigaction | 157 | 66 | 3 | 3 | 3 |  |  |
| rt_sigprocmask | 652 | 254 | 1 | 1 | 1 |  |  |
| rt_sigreturn | 148 | 8 |  |  |  |  | EINTR |
| rt_sigsuspend | 1 |  |  |  |  |  |  |
| sendfile | 12 | 2 |  |  |  |  |  |
| set_tid_address | 161 | 11 | 1 | 1 | 1 |  |  |
| setpgid |  | 16 |  |  |  |  | EACCES |
| stat | 139 | 28 | 51 | 12 | 15 |  | ENOENT |
| statfs | 1 |  |  |  |  |  |  |
| symlink | 311 |  |  |  |  |  |  |
| sync | 1 |  |  |  |  |  |  |
| sysinfo | 7 |  |  |  |  | 5 | EFAULT |
| tkill |  | 1 |  |  |  |  |  |
| umask | 6 |  |  |  |  |  |  |
| umount2 | 1 |  |  |  |  |  |  |
| uname | 2 | 1 |  |  |  |  |  |
| unlink | 2 |  | 8 | 3 | 2 |  |  |
| vfork | 78 | 4 |  |  |  |  |  |
| wait4 | 284 | 13 |  |  |  | 3 | ECHILD |
| write | 104 | 19 |  |  |  | 18 | EFAULT |
| writev | 48 | 121 | 4 | 4 | 6 |  | EIO |

숫자는 이 시험에서 부른 횟수다. 다른 애플릿이나 선택을 쓰면 더 나올 수 있다.
