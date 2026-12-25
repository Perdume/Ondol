# Ondol v2 규약 (총괄이 정함, 2026-12-25 12:05 KST)

과제 원문은 총괄 스레드의 첫 메시지(코디네이터가 옮겨 준 것)가 정본이다. 여기에는 아홉 스레드가 서로 맞춰야 하는 것만 적는다. v1 규약(`CONTRACT.md`)은 여기서 바꾸지 않은 한 그대로다.

## 0. 가장 중요한 규칙
1. **잠금 알림이 오기 전에는 커널(`kernel/`, `fs/`, `boot/`, `tools/`, `mkimage`)을 한 줄도 고치지 않는다.** 커널 쪽 스레드는 그때까지 읽고 명세(`docs/*.md`)만 쓴다. 잠금 커밋에는 커널 변경이 0줄이어야 한다.
2. v1 잠금 파일 다섯(`verify_os.py`, `targets/{busybox,sqlite3,faulttest}`, `targets/build/faulttest.c`)과 `LOCKFILE.sha256`은 영원히 고치지 않는다.
3. 잠근 뒤에는 v2 잠금 파일도 한 바이트도 고치지 않는다. 그래서 잠그기 전에 **진짜 리눅스에서 통과하고, 망가뜨린 것에서는 떨어지는지**를 끝까지 확인한다.
4. 단일 커널 락(BKL) 금지. `sched`의 락 하나로 시스콜 전체를 감싸는 것도 같은 꼼수다.
5. GitHub Actions를 쓰지 않는다. PR은 총괄이 하나만 낸다. 각자 자기 가지에 커밋을 모아 올리고, 총괄에게 커밋 번호를 알린다.

## 1. 자리 (모두 `apps/ondol/` 아래)
```
verify_os_v2.py                    잠금. G6~G9 + v1 회귀
nbd_adversary.py                   잠금. NBD 서버 겸 모듈
targets_v2/tlbtest  tlbtest.c      잠금. 정적 musl ELF
targets_v2/shmtest  shmtest.c      잠금. 정적 musl ELF
targets_v2/tcc/stage1_tcc          잠금. 정적 musl로 빌드한 tcc (PT_INTERP 없음)
targets_v2/tcc/src/                잠금. 공식 tcc 소스 그대로(필요한 파일 모두, 고친 것 0)
targets_v2/tcc/sysroot/{include,lib}  잠금. musl include, crt1.o crti.o crtn.o libc.a, libtcc1.a, tcc 자체 include
targets_v2/tcc/MANIFEST.sha256     잠금. 위 트리 모든 파일의 해시(경로순)
targets_v2/tcc/build.json          잠금. 게스트 경로와 확정한 빌드 명령 (아래 5)
targets_v2/build/                  받은 곳, 서명·해시, 빌드·확인 스크립트. 잠그지 않음
LOCKFILE_V2.sha256                 총괄이 만듦. 위 잠금 파일 전부(tcc 트리의 파일 하나하나까지)를 `sha256sum -c`로 확인되게
tests/v2/                          검증기의 검증기(기준 리눅스, 망가뜨리기, 단위 시험). 잠그지 않음
```
함께 쓰는 파일은 `/mnt/project-files/ondol2/`에도 둔다(이 규약, 바이너리 전달).

## 2. QEMU (검증기 안에 고정)
```
qemu-system-x86_64 -machine pc -accel ACCEL -cpu max -m 512M -smp 4
  -nographic -serial stdio -monitor none -no-reboot -nic none
  -drive file=IMG,if=none,id=hd0,format=raw,cache=writeback            # G6, G7, G9
  -drive file=nbd+unix:///?socket=SOCK,if=none,id=hd0,format=raw,cache=writeback   # G8
  -device virtio-blk-pci,drive=hd0,bootindex=0
  -d cpu_reset,guest_errors -D LOG  -qmp unix:SOCK,server=on,wait=off
  -debugcon file:DBG -global isa-debugcon.iobase=0xe9
```
- `ACCEL`은 `/dev/kvm`을 열 수 있으면 `kvm`, 아니면 `tcg,thread=multi`. 검증기가 `query-cpus-fast`의 thread-id 넷이 서로 다른지로 정말 여러 스레드인지 확인한다.
- G8에서는 `-device`의 `write-cache=on`을 분명히 적고, 게스트가 FLUSH를 협상했는지는 NBD 서버가 받은 `NBD_CMD_FLUSH`로 확인한다.
- `-kernel`, `-initrd`, 두 번째 디스크, snapshot 없음. 이미지는 512 MiB. 부팅할 때마다 새 QEMU 프로세스.
- 커널은 `-smp 1`, `-m 256M`에서도 그대로 떠야 한다(v1 검증기).

## 3. mkimage
v1과 같은 `./mkimage OUT.img SIZE_MIB DEST=SRC ...`. 더하는 약속: 없는 상위 폴더는 0755로 만든다, DEST가 수백 개여도 된다, 모드는 모두 0755. 기준 리눅스용 빌더(`refs/linux/mkimage`)도 같은 약속을 지킨다(v2용으로 넓히는 것은 검증기 스레드. 파일은 `tests/v2/`에 새로 만들어도 됨).

## 4. 시험 바이너리의 말투
공통: 이름만 부르면 모든 서브테스트. 한 줄에 하나씩 `<이름> <서브테스트>: ok key=value ...` 또는 `<이름> <서브테스트>: FAIL 까닭`. 마지막 줄은 `<이름>: PASS`(종료 코드 0) 또는 `<이름>: FAIL`(종료 코드 1). 스스로 시간 제한(기본 120초, `alarm`)을 걸어 데드락이면 FAIL로 끝난다. 출력은 `write(2)` 한 번에 한 줄. 라이브러리는 정적 musl만.

### tlbtest `[-t 초] [a|b|c ...]`
- `a`: `tlbtest a: ok rounds=N segv=M late=0`. 워커 셋이 읽기 고리로 매핑을 데운 것을 확인한 뒤 `mprotect(PROT_NONE)`. **반환한 뒤에 시작한 읽기가 하나라도 성공하면(late>0) FAIL.** 워커마다 SIGSEGV가 정확히 와야 하고 `si_addr`, `si_code=SEGV_ACCERR`도 본다. 여러 라운드(20 이상).
- `b`: `tlbtest b: ok rounds=200 reads=N stale=0`. 라운드마다 새 페이지를 `mmap(MAP_FIXED)`로 갈아 끼우고 세대 번호를 쓴 뒤 릴리스 배리어. `stale`이 하나라도 있으면 FAIL. 새 페이지에 세대 번호를 쓰기 전에 워커가 0을 읽는 것은 배리어 전이라 괜찮음.
- `c`: `tlbtest c: ok cpus=4 speedup=X.XX atomic=N/N`. 네 스레드가 랑데부 뒤 독립 계산, 혼자 할 때보다 1.8배 이상 빠르고 **그리고** 경합 원자 카운터가 정확. 다른 일로 바쁜 호스트를 견디게 속도는 최대 5번까지 다시 재서 가장 좋은 값. `cpus`는 실제로 관측한 서로 다른 `getcpu` 값의 수(4가 아니면 FAIL).

### shmtest `[-t 초] [pingpong|read|lock ...]`
- `pingpong`: 두 프로세스가 같은 파일의 `MAP_SHARED`로 시스콜 없이 10,000회 왕복. `shmtest pingpong: ok rounds=10000`
- `read`: 핑퐁 뒤의 내용이 `read()`와 같음, 거꾸로 `write()`한 것이 매핑에서 바로 보임, `msync` 뒤 새로 연 fd에서도 같음. `shmtest read: ok bytes=N`
- `lock`: `[0,128)` 쓰기 락 → 겹치는 RDLCK·WRLCK은 EAGAIN/EACCES, `[128,256)`은 됨, `F_GETLK`의 pid가 맞음, 잡은 쪽이 SIGKILL로 죽고 거둔 직후 바로 얻음, 같은 파일의 다른 fd를 닫아도 풀림(POSIX 뜻). `shmtest lock: ok ...`
- 파일은 `-d 폴더`(기본 `/tmp`)에 만든다.

## 5. tcc
게스트에서의 자리(바이너리 안에 박히는 경로이므로 여기서 못박는다):
```
/bin/tcc                 = stage1_tcc
/usr/src/tcc/...         = src/
/usr/lib/tcc/...         = CONFIG_TCCDIR: libtcc1.a, include/
/usr/include/...         = musl include
/usr/lib/{crt1.o,crti.o,crtn.o,libc.a}
```
- `build.json`: `{"version":…, "guest_files":{게스트 경로: targets_v2/tcc 기준 경로}, "stage2":[argv…], "stage3":[argv…], "cwd":…, "env":{…}, "host_stage2_sha256":…}`. argv 안의 컴파일러와 출력은 `{CC}`, `{OUT}` 자리표시. stage2와 stage3는 컴파일러만 다르다.
- **호스트에서 같은 절대 경로로**(chroot나 unshare로 `/usr/...`를 그대로 보이게 하고) `stage1 → host_stage2 → host_stage3`가 `sha256` 같음을 확인하고, 게스트의 stage2 해시가 `host_stage2_sha256`과도 같아야 한다고 정한다(검증기가 봄).
- `config.h` 같은 생성 파일이 필요하면 공식 `configure`/`Makefile`이 낸 것을 그대로 쓰고 README에 적는다. 소스 고치기, 스텁 끼우기 금지.
- G9의 네 파일짜리 무작위 C 프로젝트는 검증기가 시드로 만들고, 기대 출력은 호스트에서 `gcc`와 `host_stage3` 둘로 계산해 서로 같은지 먼저 본다. 이 생성기가 musl+tcc에서 잘 도는지는 tcc 스레드와 함께 본다.

## 6. nbd_adversary.py
혼자 도는 프로세스이면서 `import`도 된다. 파이썬 표준 라이브러리만.
```
python3 nbd_adversary.py --image IMG --socket SOCK --control CTL [--log LOG.jsonl]
python3 nbd_adversary.py --selftest          # 1.2절의 음수 테스트. 모두 맞으면 종료 코드 0
```
- 고정 newstyle 협상(`NBD_OPT_GO`, `EXPORT_NAME`, `LIST`, `ABORT`, 모르는 것은 `REP_ERR_UNSUP`). 플래그는 `HAS_FLAGS|SEND_FLUSH`만 알린다(FUA, TRIM, WRITE_ZEROES 없음 → QEMU가 WRITE+FLUSH로 바꿔 보냄). 잘못된 범위는 EINVAL.
- `CTL`은 유닉스 소켓, 한 줄에 JSON 하나씩 주고받는다.
  - `{"cmd":"stats"}` → `{"ok":true,"reads":…,"writes":…,"flushes":…,"queued_writes":…,"queued_bytes":…,"flush_sizes":[…],"max_writes_per_flush":…}`
  - `{"cmd":"power_cut","mode":"DROP_ALL"|"REVERSE_SUBSET"|"TORN_SECTOR","seed":정수}` → 그 순간 서버가 요청 처리를 원자적으로 멈추고(이후 요청은 답 없이 버림), 변환을 적용해 `IMG`에 확정하고 fsync한 뒤 보고를 답한다: `{"ok":true,"mode":…,"queued_writes":…,"queued_blocks":…,"applied":[…],"dropped":[…],"torn":[…],"flushes":…,"sha256":…}`. 그 뒤 프로세스는 끝난다.
  - `{"cmd":"quit"}` → 정상 종료. 정상으로 끝날 때는 큐까지 모두 반영한다.
- `IMG`는 늘 `durable_image` 그 자체다(플러시 때만 고침). 그래서 서버가 SIGKILL로 죽어도 IMG는 마지막 플러시 상태다.
- 순서: 검증기는 `power_cut`을 보내고 **답을 받자마자** QEMU를 SIGKILL한다. 전원이 나간 순간은 서버가 멈춘 순간이고, 그때까지 시리얼에 찍힌 커밋 마커가 "확인된 커밋"이다. 그래서 검증기는 마커를 본 **뒤에** `power_cut`을 보낸다.
- 큐가 비어 있으면 적대적 변환이 헛돈다. 검증기는 차단마다 큐에 쓰기가 있는 순간을 노리고(`stats`를 짧게 되풀이해 `queued_writes>0`을 봄), 6번 가운데 모드마다 적어도 한 번은 실제로 버린 블록이 있어야 통과로 한다. 무엇을 요구할지는 진짜 리눅스(ext4 기준)와 v1 커널에서도 성립하는지 보고 정한다. 
- `REVERSE_SUBSET`: 큐를 4KiB 블록으로 나눠 앞쪽 절반은 모두 버리고, 뒤쪽 절반에서 무작위로 골라(적어도 하나) 반영. `TORN_SECTOR`: 여러 섹터짜리 쓰기에서 무작위로 고른 것(적어도 하나)은 앞 절반 섹터만 반영, 나머지는 버림.

## 7. verify_os_v2.py
- 말투와 규칙은 v1과 같다: 마지막 줄 `PASS`/`FAIL`, 종료 코드 0/1/2/3, `--seed`, `--gates`(이 둘을 쓰면 PASS라고 찍지 않음), `--mkimage`, `--workdir`, `--keep`, `--timeout-scale`. 시작할 때 `LOCKFILE.sha256`과 `LOCKFILE_V2.sha256`을 스스로 확인.
- **v1 회귀**: 먼저 고치지 않은 `verify_os.py`를 그대로 한 번 돌리고, 이어서 PATH 앞에 둔 `qemu-system-x86_64` 껍데기로 `-smp 1`과 `-accel tcg`를 4코어 가속으로 바꿔 한 번 더 돌린다(원문의 "모든 게이트는 -smp 4"를 v1 게이트에도 지키기 위해). 둘 다 PASS여야 한다.
- 검증기 코드를 새로 쓰되 `verify_os.py`를 `import`해 `Machine`, `Qmp` 같은 것을 물려 쓰는 것은 괜찮다(잠긴 파일이므로 안전).
- 기대값은 모두 실행 시점 난수 시드에서 호스트가 독립적으로 계산. 부팅한 뒤에 정한 값을 반드시 섞는다.
- G6의 CPU 샘플: `info registers -a` 또는 `cpu N`을 되풀이해 CPU 0~3 **모두가** CPL=3, CR0.PG, EFER.LMA인 샘플을 적어도 한 번씩. `faulttest spin`이나 `tlbtest c`가 도는 동안 잰다. 
- G6의 400개 스트레스: 네 갈래를 함께 돌리는 셸 스크립트(fork+execve+pipe+exit). 앞뒤로 여유 메모리, 프로세스 수, 다음 pid가 정상인지, fd 수를 `/proc`과 `faulttest probe`로 견줌. 문턱은 기준 리눅스에서 흔들리지 않게.
- 데드락은 시간 초과로 드러난다. TCG라 느리므로 기다림은 넉넉히, 정상 OS에서 전체 15분 안쪽을 목표로.
- **G7·G8의 "확인된 커밋"**: sqlite 셸이 COMMIT 뒤에 찍는 마커. WAL은 `synchronous=FULL`로 한다(WAL의 기본 NORMAL은 전원 차단 때 마지막 커밋을 잃어도 되는 설정이라, FULL이어야 "커밋 유실 0건"이 말이 된다. sqlite3 CLI의 기본값이 무엇이든 분명히 적는다).
- 잠그기 전 확인: 기준 리눅스(-smp 4)에서 3회 연속 PASS, 망가뜨린 것 각각에서 FAIL. 적어도: TLB 슛다운 없음(흉내: 시험 바이너리를 바꿔치기), WAL 총액 어긋남, FLUSH를 무시하는 게스트(`barrier=0`/`nobarrier` ext4), 락 회수 안 됨, stage2≠stage3, CPU 하나만 켬(`maxcpus=1`), 병렬 빌드 출력 1바이트 변경.

## 8. 순서와 시간 목표
1. 12:50 KST까지: tlbtest·shmtest, tcc 자산, nbd_adversary.py가 자기 가지에 올라옴. 검증기 스레드는 이 규약만 보고 바로 시작하고, 자산이 오는 대로 붙인다.
2. 13:30 KST까지: 기준 리눅스에서 검증기 확인 끝. 총괄이 검토하고 잠근 뒤 모두에게 알림.
3. 그사이 커널 쪽 스레드는 `docs/SMP.md`(총괄, 곧 올림)를 보고 자기 조각의 명세를 쓴다. 잠금 알림이 오면 총괄 가지에서 갈라져 구현.
4. 자산 스레드들은 잠근 뒤 커널 쪽 조각을 이어 맡는다(SMP.md의 표).

총괄 가지: `claude/project-thread-ee7bhb`. 바뀌는 점은 이 파일 끝에 적고 알린다.

## 바뀐 것
