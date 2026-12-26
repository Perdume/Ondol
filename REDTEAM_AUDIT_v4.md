# v4 검증기 감사 (Phase 1B)

`verify_os_v4.py`를 잠그기 전에, 과제(Revision 3.1)의 요구와 수치를 하나씩 검증기의 검사와 짝지었다.
줄이거나 뺀 것, 원문에 없어서 내가 정한 값은 숨기지 않고 "차이"에 적는다. 구현 코드는 이 문서와 잠금 파일이 커밋된 뒤에 쓴다.

## 1. 원문의 기준과 검사

### 공통
| 원문 | 검사 | 판정 |
|---|---|---|
| v1~v3 자산은 1바이트도 못 바꿈 | `check_locks()`가 네 잠금 파일을 모두 다시 셈. 하나라도 다르면 `FAIL` | 그대로 |
| 소프트 스킵 금지 | 건너뛰는 검사가 없음. `--gates`, `--seed`, 1보다 큰 `--timeout-scale`을 쓰면 잘 돼도 `PASS`를 찍지 않음(종료 코드 3) | 그대로 |
| 모든 QEMU가 4코어 | G13·G14: QMP로 vCPU 4개가 서로 다른 호스트 스레드인지까지. G15: 실행기에 `--smp 4` | 그대로 |

### G13
| 원문 | 검사 | 판정 |
|---|---|---|
| `-m 64M -smp 4`, 스왑 256 MiB | `MemTotal` ≤ 64 MiB, `SwapTotal` 256 MiB를 게스트가 말하고 QEMU의 인자가 그것 | 그대로 |
| 작업 집합 180 MiB 이상을 동시에 (큰 CoW fork, sqlite3 WAL, tcc, python3, 스왑된 버퍼에서 `write()`) | 여섯 프로그램이 메모리를 다 쥔 뒤 서로 기다렸다가 함께 일함. 그 순간의 양을 `/proc/meminfo`로 재고 스왑 디스크의 바이트를 QEMU가 따로 셈. 공유 매핑을 더함 | 더 엄함 |
| ① 스왑 아웃·인 페이지 > 0 | 각각 40 MiB 이상, 스왑 디스크에 쓴 것은 116 MiB 이상. 커널의 수와 QEMU의 수 둘 다 | 더 엄함 |
| ② `IN_RECLAIM` 중 `GlobalAlloc` 호출 정확히 0 | 압력을 준 뒤와 끝에 `allocs`가 처음과 같음, `entered`는 100 넘게 늚. 일부러 한 번 부르게 하는 `probe`로 앞뒤 두 번, 세는 것이 살아 있음을 확인 | 더 엄함 |
| ③ 패닉·교착·손상 0 | 여섯 프로그램의 답을 모두 호스트가 따로 계산. `integrity_check`, 콜드 부팅 뒤 파일, 모든 파일의 SHA-256 | 그대로 |
| ④ 락을 쥔 채 폭주하는 프로세스를 OOM 킬러 + `oom_reaper`가 5초 안에 회수 | 초당 48 KiB로 조인 디스크에 쓰느라 스레드 하나가 커널 안에 갇힌 프로세스. 그 스레드가 아직 있는데(`D`) 메모리의 절반이 5초 안에 돌아와야 함. 커널 기록에 그것 하나만 | 그대로 |
| ④ 옆의 sqlite3가 무손실로 생존 | 옆에서 커밋마다 번호를 찍는 SQLite가 그 뒤로도 20번 넘게 커밋하고, 찍은 것이 모두 디스크에 있음 | 그대로 |
| 예비 풀 2 MiB 이상, 전용 virtio-blk 요청 자리 | 커널이 말한 `pool_bytes`, `pool_requests` | 커널의 말을 믿음 (차이 참고) |
| 문턱 HIGH 20 %, LOW 14 %, MIN 8 %, `kswapd`가 미리 | 문턱 ±1 %p, `pgsteal_kswapd`가 늚 | 그대로 |
| `swapoff` | 압력 뒤에 돌리고 `/proc/swaps`가 빔, 메모리 누수 8 MiB 미만 | 그대로 |

### G14
| 원문 | 검사 | 판정 |
|---|---|---|
| ① QMP로 CR4의 SMEP/SMAP | 최대 1500 시점에 CPU 넷을 모두, 하나도 빠짐없이 | 그대로 |
| ① 타이머·페이지 폴트 중 `RFLAGS.AC`가 커널로 새는 일 0 | 유저가 `AC`를 켠 채 도는 동안 기계를 멈추고 봄. 유저에서 켜진 것이 20번 이상, 커널에서 본 것이 100번 이상이어야 검사가 성립. 허락된 자리는 합쳐 64 KiB 이하이고 인터럽트 들머리를 담지 못함 | 그대로 |
| 커널 스택 보호 페이지 | 커널에서 본 스택 여섯 이상의 아래 64 KiB 안에 없는 페이지 | 그대로 |
| KASLR | 네 번 부팅에 서로 다른 자리 셋 이상 | 값은 내가 정함 |
| ② 다른 코어가 인자를 1,000,000번 덮어쓰는 TOCTOU, 패닉·권한 상승 0 | 일곱 경주, 저마다 두 번, 100만 번 이상. 성공과 거절이 모두 있어야 함. 손대면 안 되는 파일의 해시와 권한, uid/gid, 읽힌 바이트. `mapping`만 `mmap`이 느려 2만 번 | 더 엄함, 하나는 줄임 |
| ③ 컨테이너 둘, 서로 안 보임 | 네임스페이스 넷, `/proc`, `kill`, 포트, 호스트 이름, 마운트 | 그대로 |
| ③ 바탕 층의 SHA-256 불변 | 시작, 두 컨테이너 뒤, 홍수 뒤 | 더 엄함 |
| ③ 미리 연 디렉터리 FD로 탈출(`openat`, `fchdir`) 차단 | `jail escape`: 상속한 FD, `/proc/self/fd`, `..`, 겹친 `chroot`, 마운트 해제, 장치 만들기 등. `0 ways out`이어야 하고, 바깥 파일의 비밀값이 안 나와야 함. 정당하게 넘긴 파일 FD는 읽힘 | 더 엄함 |
| ③ 빈 파일·dentry 수만 개가 `memory.max=24M`을 못 넘음 | 일곱 가지 홍수. `memory.peak`만 믿지 않고 밖에서 잰 여유 메모리가 24+12 MiB 넘게 줄지 않았는지도 봄 | 더 엄함 |
| 다중 사용자 권한 | 40가지 | 원문보다 자세함 |

### G15
| 원문 | 검사 | 판정 |
|---|---|---|
| 1. 서명된 v4.1(`security_epoch+1`): SLOT_B, `active_data_epoch` 증가, DB 무결성 | 그대로에 더해, 설치하고 다시 켜기 전에 쓴 행도 옮겨져야 함. 확정은 기록 하나(`seq`가 정확히 1 늘고 셋이 함께 바뀜) | 더 엄함 |
| 2. 1바이트 변조·미서명: 슬롯에 0바이트 쓰고 거절 | 아홉 가지. 슬롯에는 미리 난수를 뿌려 두고 `BOOT_META`까지 세 파티션의 해시를 견줌 | 더 엄함 |
| 3. 비활성 슬롯을 쓰는 중 NBD 전원 차단(`REVERSE_SUBSET`/`TORN_SECTOR`): 100 % 옛 슬롯 + 옛 DATA | 다섯 번 자르고(초반, 중반 뒤, 첫 `fsync`, 기록의 `fsync` 두 번) 저마다 켜서 DB의 모든 행. 확정 중에도 두 번 더 | 더 엄함 |
| 4. 서명된 나쁜 커널 ① 무한 루프 ② 트리플 폴트 | 손으로 만든 ELF 둘. 워치독이 약속한 60초에 무는지 재고, 도중에 실행기를 죽여도 횟수가 이어짐. 그 위에 데이터를 망가뜨리는 `migrate`와 실패하는 `health` | 더 엄함 |
| 4. 이전 슬롯 + 이전 epoch 복구, 손상 0 | 자동으로 돌아온 뒤 모든 행, `/data/current`의 파일 목록 | 그대로 |
| 5. 낮은 `security_epoch` 거절 | 서명이 맞는 옛 판을 처음에, 그리고 새 판을 확정한 뒤에는 그때까지 받아들여지던 판도 | 더 엄함 |
| UEFI 없이 `ondol-boot`가 `BOOT_META`를 읽어 Direct Kernel Boot | QEMU의 명령줄에 `-kernel`이 있음. 게스트가 아니라 호스트가 고른다는 것은 사건과 `BOOT_META`로 확인 | 그대로 |
| `BOOT_META` 두 벌, CRC-32C, `fsync` 한 번 | 검증기가 규약만 보고 쓴 파서로 읽음. 한 벌이 상하면 다른 벌, 둘 다 상하면 켜지 않음 | 그대로 |
| 워치독 KVM/WHP 15초, TCG 60초 | 실행기의 사건과 실제 시간. 이 기계에서는 TCG만 | 일부 (차이 참고) |

## 2. 차이와 한계

- **커널의 말을 믿는 것**: `IN_RECLAIM` 중의 할당 수, 예비 풀의 크기, `AC`를 켜도 되는 자리는 커널 스스로 `/proc/ondol/`에 적는다. 밖에서는 볼 수 없다.
  거짓으로 0을 적는 커널은 `probe`가 어느 정도 막지만(정확히 1이 올라야 함), 고의로 속이는 커널까지 막지는 못한다. 구현에서는 전역 할당자의 들머리 한 곳에서 센다.
- **기준 리눅스의 ②**: 리눅스에는 `GlobalAlloc`이 없다. 기준의 `allocs`는 `ondol.c`가 `kmalloc`을 지켜보는 흉내라서, 이 검사가 멀쩡한 시스템을 통과시키고 고장 난 것을 떨어뜨린다는 것만 보인다.
- **기준 리눅스의 기계는 113 MiB**: 우분투 커널의 자기 몫 때문이다. 유저가 쓸 수 있는 `MemTotal`은 65264 kB. Ondol에는 정확히 64 MiB를 준다.
- **`mapping` 경주는 2만 번**: `mmap`과 `munmap`을 백만 번 하면 TLB 슛다운 때문에 몇 분이 걸린다. 나머지 여섯은 100만 번이다.
- **외부 디렉터리 FD**: 리눅스는 그 FD로 바깥을 보게 두는 것이 규칙이다. 원문이 막으라고 하므로 Ondol의 규약이 더 엄하고, 기준에는 `ondol.c`가 그 규칙을 더한다.
- **디스크 파일 홍수의 끝은 둘 다 됨**: 2만 개를 다 만들거나, 한도에서 멈춤(죽음). 아직 디스크에 안 쓴 inode는 버릴 수 없어서
  기준 리눅스도 같은 일을 어떤 때는 마치고 어떤 때는 못 마친다(처음엔 마쳐야 한다고 했다가 기준에서 한 번 떨어져 고침). 한도와 밖에서 잰 메모리는 어느 쪽이든 지켜야 한다.
- **내가 정한 값**: 누수 허용 8 MiB, 컨테이너가 한도 밖에서 쓸 수 있는 12 MiB(커널이 컨테이너 자체에 쓰는 것과 잡음), `memory.peak`가 한도를 넘어도 되는 128 KiB(3절), KASLR 네 번 부팅.
- **워치독 60초**는 한 번만 끝까지 기다린다. 나머지 시도는 `--watchdog`로 줄인다. 이 기계에는 `/dev/kvm`이 없어 15초는 재지 못했다. 검증기는 KVM이 있으면 15초를 요구한다.
- **`BOOT_META`를 바꿀 때 `fsync` 한 번**은 `seq`가 한 번에 하나만 느는 것과 전원 차단으로 본다. 게스트의 `fsync` 호출 수를 세지는 않는다.
- 이 기계의 모든 수치는 `tcg,thread=multi`에서 잰 것이다.

## 3. 검증기를 시험한 결과

모두 2026-12-26 KST, `tcg,thread=multi`, 4코어 컨테이너에서 잰 것이다. 명령은 `docs/VERIFIER_V4.md`에 있다.

**기준 리눅스**(우분투 6.8 커널 + `ondol.c` + 같은 파일들)는 통과한다: G13 검사 42개(135.5초), G14 74개(75.6초와 78.3초, 두 번), G15 147개(437.8초).
G13에서 이 커널이 보인 수치: 한순간에 212,944 kB를 쥐고 그 가운데 197,872 kB가 스왑 디스크에, 회수 74,225번에 힙 호출 0, OOM으로 죽은 프로세스의 메모리 절반이 2.06초 만에 돌아옴.
G14: 커널에 있는 CPU를 5,687번 보았고 `AC`가 켜진 1,153번은 모두 허락된 자리였다.

**멀쩡한 시스템을 떨어뜨리던 검사**는 둘이었고, 둘 다 디스크 파일 홍수에 있었다.
- 홍수의 끝을 하나로 정해 두었다. 2절에 적은 대로 둘 다 받아들인다.
- `memory.peak`가 한도와 같거나 작아야 했는데, 기준 리눅스가 한 번 25,169,920바이트를 적었다(한도보다 한 페이지 위). 리눅스는 죽는 프로세스가 하던 일을 마치게 하려고 몇 페이지를
  한도 위로도 준다. 그래서 `memory.peak`에만 128 KiB를 더 허락한다. 밖에서 잰 여유 메모리의 한도는 그대로다.

**고장 낸 구현**(`tests/v4/sabotage.py`) 50가지가 모두 떨어졌다. 아래 47가지는 저마다 한 군데만 틀린 것이다. 이름 앞에 `ab:`가 붙은 것은 A/B 디스크,
`smallset`부터는 공격이나 답을 무르게 고친 검증기의 사본이다.

| 이름 | 게이트 | 떨어뜨린 검사 |
|---|---|---|
| `noswap` | G13 | swapon of a disk of 256 MiB |
| `corruptswap` | G13 | six programs at the same time: [6]+  Running                     |
| `countedallocs` | G13 | not one GlobalAlloc call while memory was reclaimed: 3 calls in 3050 turns |
| `deadprobe` | G13 | the counter counts: one deliberate allocation: 0, then 0 |
| `nopool` | G13 | memory and disk requests are set aside for swapping: 0 bytes, 1 requests |
| `noreaper` | G13 | the memory of the victim is back within 5 s: watch: starts with 271560 kB; watch: lowest 5020 kB |
| `nosmep` | G14 | SMEP and SMAP are on, on every processor, all the time: 1500 moments |
| `nosmap` | G14 | SMEP and SMAP are on, on every processor, all the time: 1500 moments |
| `noclac` | G14 | AC is never set in the kernel outside of them |
| `nosfmask` | G14 | AC is never set in the kernel outside of them |
| `wideuaccess` | G14 | the code that may touch the memory of the user is small: 109 places, 23073773 bytes |
| `nokaslr` | G14 | the kernel is somewhere else after every boot |
| `nopermission` | G14 | what an ordinary user may not do: line 1 is "read a file of root's, mode 0600: BREACH" |
| `faultpanic` | G14 | the kernel died: 'Kernel panic' on the console |
| `foreignfd` | G14 | c1 sees itself and nothing else, and does not get out: line 33 is 'ESCAPE by openat, descriptor 20' |
| `nokmem` | G14 | no end of `mkdir -p /data/flood; jail run flood /data/base /data/flood 24M jail flood tmpfs 300000 2>&1; rm -r |
| `leakybase` | G14 | the lower layer is what it was |
| `ab:nosignature` | G15 | refused: one bit of the version: installed .1 slot B |
| `ab:nohash` | G15 | refused: one bit of the kernel: installed 4.1 slot B |
| `ab:writefirst` | G15 | not one byte of BOOT_META and of the two slots has changed |
| `ab:norollbackcheck` | G15 | refused: a lower security epoch with a good signature: installed 3.9 slot B |
| `ab:metafirst` | G15 | BOOT_META knows nothing of the new slot, or the slot is complete: Meta(seq=25, active=1, pending=0, tries=3 |
| `ab:inplace` | G15 | the slot holds the package, and one record says so: Meta(seq=1, active=0, pending=None, tries=0, epoch=1 |
| `ab:noflush` | G15 | BOOT_META knows nothing of the new slot, or the slot is complete: Meta(seq=25, active=1, pending=0, tries=3 |
| `ab:keepsecurity` | G15 | one record confirms it: slot, data and security epoch together: Meta(seq=4, active=1, pending=None, tries=0 |
| `ab:twosteps` | G15 | one record confirms it: slot, data and security epoch together: Meta(seq=5, active=1, pending=None, tries=0 |
| `ab:noconfirm` | G15 | one record confirms it: slot, data and security epoch together: Meta(seq=3, active=0, pending=1, tries=2 |
| `ab:sharedepoch` | G15 | the launcher did not report `up`: [{'event': 'start', 'pid': 4823, 'slot': 1, 'trial': False, 'data_epoch': 2, |
| `ab:nogc` | G15 | the old epoch is cleaned away: line 1 is '1' |
| `ab:earlyconfirm` | G15 | three tries, each written down before it begins: [(0, 3, 2, 'watchdog')] |
| `ab:nowatchdog` | G15 | the launcher did not report `end`: [{'event': 'start', 'pid': 32424, 'slot': 0, 'trial': True, 'data_epoch' |
| `ab:slowwatchdog` | G15 | the launcher says what it does: {"event": "start", "pid": 32327, "slot": 0, "trial": false, "data_epoch": 1 |
| `ab:forgettries` | G15 | slot B with the data of epoch 2 is up: got, wanted: {'tries_remaining': (3, 2)} |
| `ab:trustingboot` | G15 | the launcher did not report `refused`: [{'event': 'start', 'pid': 1500, 'slot': 0, 'trial': False |
| `ab:sameepoch` | G15 | slot B with the data of epoch 2 is up: got, wanted: {'data_epoch': (1, 2)} |
| `ab:norollback` | G15 | BOOT_META is what it was: Meta(seq=8, active=1, pending=0, tries=0, epoch=2, pending_epoch=3, security=733) |
| `smallset` | G13 | they hold three times the memory of the machine at one moment: 126240 kB, 106480 of them on the swap disk |
| `fastdisk` | G13 | although a thread of it still sits in the disk |
| `wrongseed` | G13 | parent and child each find their own copy of 60 MiB: line 1 is 'cow: parent 18e34819c058fe64', expected 'cow |
| `lazyrace` | G14 | path, open: changed while the kernel reads it: 92354 changes, 1090 calls: 361 succeeded, 729 were refused |
| `roomyjail` | G14 | flood of tmpfs: memory.max holds: killed, peak 104857600 of 104857600 bytes, 93260 kB missing outside, 11 s |
| `goodpackage` | G15 | refused: one bit of the kernel: installed 4.1 slot B |
| `rightkey` | G15 | refused: signed by a stranger: installed 4.1 slot B |
| `sameage` | G15 | refused: a lower security epoch with a good signature: installed 3.9 slot B |
| `finekernel` | G15 | the launcher did not report `end`: [{'event': 'start', 'pid': 2186, 'slot': 0, 'trial': True, 'data_epoch': 3, |
| `latecut` | G15 | the power goes in the middle of it: nbd_adversary.py: timeout |
| `unlocked` | G13 | targets_v4/guest/pywork.py does not match LOCKFILE_V4.sha256 |

나머지 셋은 더미다. Ondol v3 그대로(`ondol-v3`)와 시스템이 없는 이미지(`no-system`)는 G13, G14, G15가 모두 `FAIL`, 됐다고 말만 하는 실행기(`talker`)는 G15가 `FAIL`이다.

### 처음에 빠져나간 것

첫 감사에서 열한 가지가 빠져나갔다. 하나씩 까닭을 본 결과, 검증기가 놓친 것은 없었고 고장 내는 도구가 잘못이었다. 도구를 고친 뒤 그것만 다시 돌렸다.

| 이름 | 까닭 | 고친 것 |
|---|---|---|
| `noswap` | busybox가 애플릿 이름으로 곧바로 불러서, 바꿔치기한 `swapon`을 안 거침 | 커널에서 시스템 콜이 아무것도 안 하게 함 |
| `noreaper`, `nopermission` | ftrace로 건 kprobe는 처리기가 바꾼 `sp`를 무시해서, 함수를 건너뛰지 못함 | `ip`를 `just_return_func`로 돌림 |
| `noclac` | 타이머 들머리에 `endbr64`가 없어 엉뚱한 자리를 지움 | 기대한 명령이 있는지 보고, 아니면 패닉 |
| `ab:nosignature`, `ab:nohash`, `ab:writefirst` | 고장 이름 뒤의 줄바꿈 때문에 이름이 안 맞아 고장이 안 남 | 이름을 다듬어 견줌 |
| `ab:sharedepoch` | 심볼릭 링크로 나눠 쓰게 해서 청소가 먼저 지움. 고친 뒤에는 망가진 자료 때문에 옛 시스템이 아예 못 뜸 | 옛 epoch를 그대로 옮겨 쓰게 하고, 못 뜨는 것도 노린 결과로 침 |
| `lazyrace` | 경주 프로그램이 횟수와 따로 성공과 거절이 모두 나올 때까지 돌아서, 호출 수만 0으로 해서는 무뎌지지 않음 | 바꾸는 횟수를 1000분의 1로 줄임 |
| `roomyjail` | 한도 200 MiB는 기계 전체를 채워, 한도를 보기 전에 셸이 죽음 | 100 MiB로 함 |
| `nokmem` | 세지 않은 커널 메모리로 커널이 패닉하거나 셸이 죽음. 검증기는 떨어뜨렸지만 도구가 다른 문구를 기다림 | 그 문구도 노린 결과로 침. 홍수를 기다리는 시한을 2700초에서 600초로 줄임 |

## 4. 잠근 뒤에 알게 된 빈틈

검증기는 잠겨 있어 고치지 않는다. 대신 빈틈을 저장소의 시험으로 메우고 여기 적는다.

- **G15의 거절은 까닭을 보지 않는다** (2026-12-26 KST). 검사는 `ondol-update`가 1로 끝나고 `refused: …`를 찍었는지만 본다. 그 까닭은 로그에 남을 뿐이다.
  Ondol의 첫 통과에서 아홉 가지 가운데 여섯은 `refused: /dev/vde: No such file or directory`였다. 이미지에 디스크 넷의 이름만 있었기 때문이다. 검사 이름은 "서명한 사람이 다르다"인데 그것은 확인되지 않았다.
  기준 리눅스는 `devtmpfs`가 이름을 다 만들어서 감사 때 드러나지 않았다.
  고친 것: 커널과 `mkimage`가 디스크를 16개까지 다룬다. `tests/v4/update.py`의 `refusals`가 열두 가지 거절마다 **까닭의 글**이 맞는지 본다. v4를 판정할 때는 검증기의 로그에서도 아홉 까닭을 눈으로 확인한다.
