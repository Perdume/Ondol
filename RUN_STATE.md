# 진행 상태

작업을 이어받거나 대화가 압축된 뒤에는 이 파일과 `KERNEL_INVARIANTS.md`를 먼저 읽는다. 큰 단계가 끝날 때마다 고친다.
과제는 **Revision 3.1**(포터블 방폭 샌드박스와 파일 검역·무해화 `Ondol Drop`, v3 → v4 → v5)이다. 앞의 과제와 다르면 3.1이 맞다.
3.0과 견주면 G10~G15의 기준은 같고, 사전 점검(CDR 도구), `virtio-console` 3채널, `ondol snap`/`rewind`, `Ondol Drop`, G16·G17과 보고 규약이 달라졌다. 그래서 v3 검증기의 잠금은 그대로 둔다.

## 지금

- 마일스톤 1, 2, 3(v3, v4, v5)이 모두 끝났다. 판정은 **`LINUX_STAGE_PASS (G1~G17-L, 2/2)`, `G17-W: PENDING_WINDOWS_RUNNER`** 이다(2026-12-26 19:30 KST, 커밋 f078d5b, 기록은 `verification_report_commercial_rev3_1.log`).
- 규약은 [docs/CONTRACT_V5.md](docs/CONTRACT_V5.md), 검증기가 보는 것은 [docs/VERIFIER_V5.md](docs/VERIFIER_V5.md), 감사는 [REDTEAM_AUDIT_v5.md](REDTEAM_AUDIT_v5.md).
- **사용자의 새 요구(2026-12-26): QEMU도 가상화도 없이 실행돼야 한다.** Revision 3.1의 QEMU 기반보다 우선한다. 엔진은 `host/engine`([docs/ENGINE.md](docs/ENGINE.md)), 실행기에는 `host/ondol/src/builtin.rs`로 끼웠다. QEMU는 가상화까지 쓸 수 있을 때만 저절로 고르고, `ONDOL_ENGINE=qemu|builtin`이 이긴다.
- 남은 것: 실제 Windows 11에서 G17-W. 사용자가 묶음 안의 `verify_windows_g17w.ps1`을 돌려야 하고, `G17-W PASS`가 나와야 `COMMERCIAL_PASS`다. Windows 쪽은 지금까지 Wine에서만 돌았다.
- **첫 실제 Windows 실행(2026-12-26 20:17 KST에 받음, 빌드 26300)은 `G17-W FAIL (1)`이다. Ondol은 아직 하나도 시험되지 않았다.** 도구가 스스로를 점검하는 단계에서 멈췄다. 아래 "G17-W의 첫 실행"에 적었다.
- PR #1은 main에 병합했다(3b90f51). 새 작업은 main에서 갈라져 나온다.
- 첫 연속 실행(5b01f17)은 G11의 검사 하나로 떨어졌다. 아래 "G18의 첫 시도"에 적었다.
- `tests/v5/devlock.sh`는 이제 돌리지 않는다. 잠근 파일을 바꾸게 된다.
- v4에서 끝난 것: 스왑과 회수([docs/SWAP.md](docs/SWAP.md)), KASLR·SMEP·SMAP([docs/BOOT.md](docs/BOOT.md)), 컨테이너([docs/CONTAINERS.md](docs/CONTAINERS.md)), A/B 업데이트([docs/UPDATE.md](docs/UPDATE.md)).

## 표식

| 표식 | 상태 | 확인한 것 |
|---|---|---|
| `v3-phase1-locked` | 08a7e06 | [REDTEAM_AUDIT_v3.md](REDTEAM_AUDIT_v3.md)의 3절. 옛 기준의 잠금은 963da91 |
| `v3-pass` | 9684be0의 코드 | 2026-12-26 KST. `verify_os_v3.py` PASS(G10 121개, G11 59개, G12 46개, 812초), `verify_os.py` PASS(28초), `verify_os_v2.py` PASS(163초, G6 배율 2.01) |
| `v4-phase1-locked` | 5f38943 | 기준 리눅스 G13·G14·G15 통과, 고장 낸 구현 50가지가 모두 떨어짐([REDTEAM_AUDIT_v4.md](REDTEAM_AUDIT_v4.md)의 3절) |
| `v4-pass` | d483c91의 코드 | 2026-12-26 KST. `verify_os_v4.py` PASS(G13 42개, G14 74개, G15 147개, 345초), `verify_os_v3.py` PASS(814초), `verify_os.py` PASS(29초), `verify_os_v2.py` PASS(182초, G6 배율 2.94와 3.39). 저장소의 시험 모두, `mutate.py`는 심은 버그 58개를 모두 잡음 |
| `v5-phase1-locked` | e3dd6fb(다시 잠금, 아래) | 모형은 `engine`과 켜지는 시간 말고 모두 통과, 고장 낸 구현 126가지가 모두 떨어짐([REDTEAM_AUDIT_v5.md](REDTEAM_AUDIT_v5.md)의 3절). 처음 잠금은 442a6cb |
| `v5-pass` | f078d5b | 2026-12-26 KST. `verify_commercial.py` 2회 연속 통과(3739초). 회마다 v1~v5의 잠금 확인 뒤 G1~G17-L. G6의 가장 낮은 배율 2.40. G17-W는 `PENDING_WINDOWS_RUNNER` |

표식을 원격에 올리는 것은 이 작업 환경의 git 통로가 막는다(HTTP 403, 정해진 브랜치에만 밀 수 있음). 표식은 로컬에 찍고, 이 표에 커밋을 적는다.
원격에도 필요하면 사용자가 `git push origin v3-phase1-locked`처럼 직접 밀면 된다. 새로 받은 저장소에서는 `git tag -a 이름 커밋`으로 다시 만든다.

### G17-W의 첫 실행 (2026-12-26)

0단계(도구의 자체 점검)의 13개 가운데 하나가 떨어졌다. 연습용 창에 `WM_DROPFILES`를 보낸 뒤 제목을 물으니 `(it does not answer)`였다. 자체 점검이 떨어지면 나머지를 하지 않으므로 Ondol에 관해서는 아무것도 알 수 없다.

- 찾은 결함: `targets_v5/windows/g17w_attack.c`의 `simple_window()`는 `WM_TIMER`라면 누구의 것이든 받는 즉시 끝난다. 자기 타이머(60초)만 생각한 것인데, 같은 스레드에 다른 창(입력기 따위)이나 모듈이 건 타이머도 같은 줄로 온다. 옳은 조건은 `m.hwnd == h && m.wParam == 1`이다.
- Wine에서 같은 스레드에 남의 타이머를 하나 넣으면 보고서와 똑같이 떨어지고, 조건을 고친 창은 견딘다. **실제 Windows에서도 이것이 까닭인지는 아직 모르는 가설이다.**
- `ondol.exe`의 창(`host/window`)은 타이머로 끝나지 않아서 이 결함이 없다.
- 확인하는 법: `python3 tests/v5/look/build.py OUT.zip`이 잠근 도구의 사본에 일기를 붙여 `g17w_look.exe`와 `look_windows.ps1`을 만든다. 자체 점검에서 떨어져도 끝까지 가고, 판정은 하지 않는다. 사용자가 돌린 `g17w-look.txt`를 기다린다.
- 잠근 도구는 아직 그대로다. 고치려면 v5를 다시 잠가야 하고(1A → 1B → 1C, 다시 `verify_commercial.py` 2회), 그것은 사용자가 정한다.

### G18의 첫 시도 (2026-12-26)

1회차에서 G11의 "incomplete packets are given up"만 떨어졌다(0개가 되기까지 24.8초, 한도 18초). 나머지는 모두 통과했다.

- 까닭: 커널은 덜 온 조각을 정한 대로 15초 뒤에 버렸다. 그런데 공격이 끝나고 9.8초 뒤에 호스트의 Linux가 ICMP(자기 쪽에서 조각이 모자란 패킷을 포기했다는 알림)를 보냈고, 시험의 회선이 그것을 둘로 자른 뒤 한 조각을 버렸다. 그 패킷도 15초를 기다린다. 회선 기록에서 조각이 온 때와 커널이 포기한 때를 맞춰 보았다(85.69초와 100.71초).
- 잠근 검사는 공격 뒤에 온 다른 패킷을 가리지 않는다. 회선이 무작위라 드물게 다시 일어날 수 있다. 검증기도, 기다리는 시간도 바꾸지 않았다.
- 같은 기록에서 찾은 커널의 버그: 덜 온 ICMP 오류를 포기하면서 다시 ICMP 오류로 알렸다(RFC 1122 3.2.2가 금지). 고쳤고 시험은 `tests/v3/complaints.py`다. 고치기 전에는 떨어지고, 고친 뒤와 기준 리눅스에서는 통과한다.

### v5 검증기를 다시 잠근 까닭 (2026-12-26)

처음 잠금(442a6cb)은 기계가 늘 QEMU라고 여겼다. 사용자가 QEMU와 가상화 없이 돌아야 한다고 해서 구현을 멈추고 1A → 1B → 1C를 다시 했다. 무엇이 달라졌는지는 [REDTEAM_AUDIT_v5.md](REDTEAM_AUDIT_v5.md)의 첫머리에 있다. v1~v4의 잠금은 그대로다.
새 검증기의 적의 커널(`targets_v5/evil_kernel.c`)이 내장 엔진에서 진짜 구멍 넷을 찾았다. 그것을 고친 것은 잠근 다음의 커밋이다.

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
- [x] `verify_os_v3.py` 전체를 한 번에
- [x] 회귀: `verify_os.py`, `verify_os_v2.py`
- [x] 저장소의 다른 시험: `fs`, `tests/{kernel,abi,disk,smp,stress,sync,crash,tcc,vfs-smp,vfs-host,mm/host}`, `tests/v3/{mounts,avx}.sh`

## v4, v5에서 잊지 말 것 (Revision 3.1에서 새로 온 것)

- `KERNEL_INVARIANTS.md`에 채널 규약(CH0 제어·PTY, CH1 `--mount`를 줄 때만 HostFS, CH2 검역 전용)을 적는다.
- 검역 인스턴스: 네트워크 장치 없음, CH1 없음, `/quarantine` 64 MiB, `memory.max=96M`, 호스트 시한 10초. 게스트는 RGBA 픽셀과 정제한 JSON만 내보내고, PNG와 PDF는 호스트가 만든다.
- `ondol snap`/`rewind`는 v4의 epoch 스냅샷을 다시 쓴다. v4에서 epoch를 만들 때 이름 붙인 스냅샷과 1초 안의 되돌리기를 생각해 둔다.
- 디코더는 Rust 크레이트 `hayro`(PDF)와 JPEG, PNG, WebP 디코더다. MuPDF는 AGPL이라 넣지 않는다(시험용 모형에서만 씀). Alpine의 `mupdf-tools`와 `libwebp-tools`도 받을 수 있는 것은 `tests/cdr_packages.py`로 확인해 두었다.
- 보고: `verification_report_commercial_rev3_1.log`, 마지막 답에 Windows에서 칠 명령 3줄.

## 번들 `ondol-v3.bundle`

사용자가 올린 것으로, main의 0c0b4a7에서 따로 갈라진 코드다(브랜치 9개, 대표는 `claude/v3-theory`). 프로젝트 파일의 `bundles/ondol-v3.bundle`에 있다.
푸는 법: `git init --bare repo.git` 뒤 이 저장소의 main과 번들의 `refs/heads/*`를 `fetch`한다. 작업 브랜치에 통째로 합치지 않는다.
**시험 없이 `cargo check`까지만 한 코드다.** 그래서 v3가 통과한 뒤 조각별로 가져오고, 잠근 검증기와 이 저장소의 시험을 거치기 전에는 된다고 적지 않는다.

| 조각 | 브랜치 | 쓸 곳 |
|---|---|---|
| `mm/{swap,reclaim,memcg}.rs`와 `reserve`, `space`, `frame`의 고침 | wip-mem | v4 G13, G14 |
| PVH 진입, 커널 명령줄, 디스크 여러 개 | theory | v4 G15, v5 G16 |
| `shared/bootmeta`, `product/crates/ota`(Ed25519, 설치 순서), `shared/epoch` | theory | v4 G15, `ondol snap`/`rewind` |
| `product/crates/{core,cli,ipc}` | wip-core | v5 실행기 |
| `product/crates/hostfs` | wip-hostfs | v5 `/mnt/host` |
| `product/crates/{drop,guest-cdr}`, `shared/proto` | wip-drop | v5 Ondol Drop |
| 네트워크, 마운트, epoll류 | wip-net, wip-vfs, wip-abi | 안 씀. v3에 이미 시험을 거친 것이 있음 |
| 내장 VMM | wip-vmm | 안 씀. Revision 3.1이 자체 KVM/WHP 하이퍼바이저를 만들지 말라고 함 |
| 게이트웨이, 금고 | theory | Revision 3.1의 게이트에 없음. 게이트를 모두 통과한 뒤에 더할지 정함 |

## 풀리지 않은 문제와 가설

- 자기 자신을 담은 소켓을 SCM_RIGHTS로 보내면 아무도 못 닫는 고리가 남는다. 리눅스는 쓰레기 수거로 푼다. 지금은 한계로 둔다.

## 개발할 때 쓰는 명령

```
tests/preflight.sh | tee PREFLIGHT.log              필요한 것이 다 있나
python3 verify_smoke.py                             30초 점검: 지금 게이트 조금, 누수, 회수 중 할당, G6 확장성
python3 tests/v3/play.py [--linux] [--net] +FILE "명령"…   게스트에서 명령 돌리기 (+FILE은 /tmp에 올림)
tests/v3/abi.sh 시험이름…                            abi.py의 시험을 호스트와 게스트에서 돌려 견줌
tests/v3/lastwords.py                               닫기 직전에 보낸 말이 손실 속에서도 닿는지
tests/v3/mounts.sh, tests/v3/avx.sh                 마운트와 AVX를 호스트와 게스트에서 돌려 견줌
python3 verify_os_v3.py --gates G11                 게이트 하나만
python3 tests/v3/sabotage.py -j 3 이름…             고장 낸 구현이 떨어지는지
```

되돌림은 시간이 아니라 원인으로 한다. 회귀가 나면 가장 작은 재현(MRE)을 만들고 `git bisect`로 커밋을 찾아 뿌리를 고친다. 전역 락이나 `sleep()`으로 가리지 않는다.
