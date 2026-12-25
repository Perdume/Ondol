# 진행 상태

작업을 이어받거나 대화가 압축된 뒤에는 이 파일과 `KERNEL_INVARIANTS.md`를 먼저 읽는다. 큰 단계가 끝날 때마다 고친다.
과제는 **Revision 3.1**(포터블 방폭 샌드박스와 파일 검역·무해화 `Ondol Drop`, v3 → v4 → v5)이다. 앞의 과제와 다르면 3.1이 맞다.
3.0과 견주면 G10~G15의 기준은 같고, 사전 점검(CDR 도구), `virtio-console` 3채널, `ondol snap`/`rewind`, `Ondol Drop`, G16·G17과 보고 규약이 달라졌다. 그래서 v3 검증기의 잠금은 그대로 둔다.

## 지금

- **멈춤 (2026-12-25, 사용자가 잠시 멈추고 커밋하라고 함).** 사용자가 다시 시작하라고 할 때까지 이어가지 않는다. 커널은 경고 없이 빌드되고 부팅된다. 잠금 파일 v1, v2, v3의 해시는 모두 맞다.
- 마일스톤: **1 (v3), 구현은 다 있고 확인하는 중.** 새 기준의 검증기는 잠갔다(Phase 1C). 이 단계의 끝이 `v3-pass`.
- 확인한 것: G10 PASS(521초, 03204c7에서 RTC 초 맞추기만 빠진 커널), G11 PASS(275초)와 G12 PASS(164초)는 03204c7. `verify_os.py` PASS, `verify_os_v2.py` PASS(G6 배율 2.39)도 03204c7. 게이트를 따로 돌린 것이라 v3의 판정은 아니다.
- 커널 자체 시험(`tests/kernel/run.py`): 25개 가운데 24개 통과. 남은 하나는 아래 "풀리지 않은 문제".
- 다시 시작할 때의 차례: `crash:write-rodata` → 저장소의 다른 시험(`tests/abi`, `tests/disk`, `tests/smp`, `tests/crash` 등) → `verify_os_v3.py` 전체 한 번 → `v3-pass`.
- v3가 통과해 표식을 찍기 전에는 v4, v5의 검증기도 구현도 한 줄 쓰지 않는다.

## 표식

| 표식 | 상태 | 확인한 것 |
|---|---|---|
| `v3-phase1-locked` | 08a7e06 | [REDTEAM_AUDIT_v3.md](REDTEAM_AUDIT_v3.md)의 3절. 옛 기준의 잠금은 963da91 |
| `v3-pass` | 아직 | `verify_os_v3.py` PASS + `verify_os.py` PASS + `verify_os_v2.py` PASS |
| `v4-phase1-locked` | 아직 | |
| `v4-pass` | 아직 | |
| `v5-phase1-locked` | 아직 | |
| `v5-pass` | 아직 | |

표식을 원격에 올리는 것은 이 작업 환경의 git 통로가 막는다(HTTP 403, 정해진 브랜치에만 밀 수 있음). 표식은 로컬에 찍고, 이 표에 커밋을 적는다.
원격에도 필요하면 사용자가 `git push origin v3-phase1-locked`처럼 직접 밀면 된다. 새로 받은 저장소에서는 `git tag -a 이름 커밋`으로 다시 만든다.

### v3 검증기를 다시 잠근 까닭 (2026-12-25)

처음 과제로 잠근 검증기(963da91)에는 `/store`, SYN 플러드, 조각 상한, MTU 1280, DNS, 만료된 인증서가 없다.
과제가 Revision 3.0으로 바뀌어 구현을 멈추고 1A(검증기) → 1B(감사와 고장 낸 구현) → 1C(잠금)를 다시 했다. 옛 검사 가운데 없앤 것은 없다.
그 사이에 이미 있던 v3 구현(동적 링커, PTY, epoll류, 직접 짠 TCP/IP)은 새 검증기를 잠그는 동안 한 줄도 안 고쳤다.

## v3 구현 점검표

- [x] 동적 링커(PT_INTERP, auxv, PIE), 유저 ASLR
- [x] PTY, `/sys`, `/dev/pts`, 쓸 수 있는 `/proc/sys`, 크기를 바꾸는 파이프
- [x] epoll, eventfd, timerfd, signalfd, pidfd
- [x] 유닉스 소켓, UDP·ICMP, `/proc/net`, virtio-net
- [x] TCP를 smoltcp로, SYN 방어, 조각 상한(64개, 256 KiB, 15초), PMTU, IPv6
- [x] CLOCK_REALTIME이 호스트와 1.5초 안 (RTC의 초가 바뀌는 순간에 맞춤. 남는 차이는 QEMU의 RTC가 켤 때 버린 1초 미만)
- [x] 마운트 네임스페이스, 바인드, 읽기 전용, tmpfs, `pivot_root` ([docs/MOUNTS.md](docs/MOUNTS.md))
- [x] AVX 레지스터 (XSAVE). 파이썬의 BLAKE2가 AVX2를 운영체제에 묻지 않고 씀
- [x] `ondol-store`, `mkimage --system`
- [x] `verify_os_v3.py`의 G10, G11, G12를 하나씩
- [ ] `verify_os_v3.py` 전체를 한 번에
- [x] 회귀: `verify_os.py`, `verify_os_v2.py`
- [ ] 저장소의 다른 시험. 통과한 것: `fs`, `tests/vfs-smp`, `tests/vfs-host`, `tests/mm/host`, `tests/v3/{mounts,avx}.sh`, `tests/kernel`의 24개. 안 돌린 것: `tests/{abi,disk,smp,crash,stress,sync,tcc}`

## v4, v5에서 잊지 말 것 (Revision 3.1에서 새로 온 것)

- `KERNEL_INVARIANTS.md`에 채널 규약(CH0 제어·PTY, CH1 `--mount`를 줄 때만 HostFS, CH2 검역 전용)을 적는다.
- 검역 인스턴스: 네트워크 장치 없음, CH1 없음, `/quarantine` 64 MiB, `memory.max=96M`, 호스트 시한 10초. 게스트는 RGBA 픽셀과 정제한 JSON만 내보내고, PNG와 PDF는 호스트가 만든다.
- `ondol snap`/`rewind`는 v4의 epoch 스냅샷을 다시 쓴다. v4에서 epoch를 만들 때 이름 붙인 스냅샷과 1초 안의 되돌리기를 생각해 둔다.
- 디코더는 Alpine v3.25의 `mupdf-tools`(PDF, JPEG, PNG)와 `libwebp-tools`. 받을 수 있고 서명이 맞는 것은 `tests/cdr_packages.py`로 확인했다.
- 보고: `verification_report_commercial_rev3_1.log`, 마지막 답에 Windows에서 칠 명령 3줄.

## 풀리지 않은 문제와 가설

- 자기 자신을 담은 소켓을 SCM_RIGHTS로 보내면 아무도 못 닫는 고리가 남는다. 리눅스는 쓰레기 수거로 푼다. 지금은 한계로 둔다.
- `tests/kernel/run.py`의 `crash:write-rodata`가 떨어진다. 시험은 주소가 `0xffffffff802…`이기를 바라는데 `0xffffffff803808e0`에서 났다. 쓰기는 바라던 대로 막혔다(err 0x3). 커널이 커져 읽기 전용 데이터의 자리가 밀린 것으로 보이지만 아직 확인하지 않았다.

## 개발할 때 쓰는 명령

```
tests/preflight.sh | tee PREFLIGHT.log              필요한 것이 다 있나
python3 verify_smoke.py                             30초 점검: 지금 게이트 조금, 누수, 회수 중 할당, G6 확장성
python3 tests/v3/play.py [--linux] [--net] +FILE "명령"…   게스트에서 명령 돌리기 (+FILE은 /tmp에 올림)
tests/v3/abi.sh 시험이름…                            abi.py의 시험을 호스트와 게스트에서 돌려 견줌
tests/v3/mounts.sh, tests/v3/avx.sh                 마운트와 AVX를 호스트와 게스트에서 돌려 견줌
python3 verify_os_v3.py --gates G11                 게이트 하나만
python3 tests/v3/sabotage.py -j 3 이름…             고장 낸 구현이 떨어지는지
```

되돌림은 시간이 아니라 원인으로 한다. 회귀가 나면 가장 작은 재현(MRE)을 만들고 `git bisect`로 커밋을 찾아 뿌리를 고친다. 전역 락이나 `sleep()`으로 가리지 않는다.
