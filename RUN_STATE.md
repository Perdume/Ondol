# 진행 상태

작업을 이어받거나 대화가 압축된 뒤에는 이 파일과 `KERNEL_INVARIANTS.md`를 먼저 읽는다. 큰 단계가 끝날 때마다 고친다.
과제는 **Revision 3.0**(헤드리스 상용 마이크로 OS, v3 → v4 → v5)이다. 처음의 마스터 과제와 다르면 3.0이 맞다.

## 지금

- 마일스톤: **1 (v3), 구현 중.** 새 기준의 검증기는 잠갔다(Phase 1C). 이 단계의 끝이 `v3-pass`.
- 다음 차례: smoltcp를 커널에 넣고 직접 짠 TCP(`net/tcp/{tcb,loss,cubic}.rs`)를 바꿈 → 앞단 방어(SYN, 조각) → PMTU와 IPv6 → RTC 정확도 → 마운트 네임스페이스와 읽기 전용 바인드 → `ondol-store`와 `mkimage --system` → `verify_os_v3.py` 게이트별 → 전체 → v1, v2 회귀.
- v3가 통과해 표식을 찍기 전에는 v4, v5의 검증기도 구현도 한 줄 쓰지 않는다.

## 표식

| 표식 | 상태 | 확인한 것 |
|---|---|---|
| `v3-phase1-locked` | @@LOCK@@ | [REDTEAM_AUDIT_v3.md](REDTEAM_AUDIT_v3.md)의 3절. 옛 기준의 잠금은 963da91 |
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
- [x] 유닉스 소켓, UDP·ICMP, `/proc/net`, virtio-net (새 기준으로는 아직 안 돌려 봄)
- [ ] TCP를 smoltcp로, SYN 방어, 조각 상한(64개, 256 KiB, 15초), PMTU, IPv6
- [ ] CLOCK_REALTIME이 호스트와 1.5초 안
- [ ] 마운트 네임스페이스, 바인드, 읽기 전용, `pivot_root`
- [ ] `ondol-store`, `mkimage --system`
- [ ] `verify_os_v3.py` G10, G11, G12
- [ ] 회귀: `verify_os.py`, `verify_os_v2.py`, 저장소의 다른 시험(`tests/`, `tools`, `fs`)

## 풀리지 않은 문제와 가설

- 자기 자신을 담은 소켓을 SCM_RIGHTS로 보내면 아무도 못 닫는 고리가 남는다. 리눅스는 쓰레기 수거로 푼다. 지금은 한계로 둔다.
- 257313f 뒤로(네트워크 코드, virtio_blk 정리) v1, v2 검증기를 아직 안 돌렸다.

## 개발할 때 쓰는 명령

```
tests/preflight.sh | tee PREFLIGHT.log              필요한 것이 다 있나
python3 verify_smoke.py                             30초 점검: 지금 게이트 조금, 누수, 회수 중 할당, G6 확장성
python3 tests/v3/play.py [--linux] [--net] +FILE "명령"…   게스트에서 명령 돌리기 (+FILE은 /tmp에 올림)
tests/v3/abi.sh 시험이름…                            abi.py의 시험을 호스트와 게스트에서 돌려 견줌
python3 verify_os_v3.py --gates G11                 게이트 하나만
python3 tests/v3/sabotage.py -j 3 이름…             고장 낸 구현이 떨어지는지
```

되돌림은 시간이 아니라 원인으로 한다. 회귀가 나면 가장 작은 재현(MRE)을 만들고 `git bisect`로 커밋을 찾아 뿌리를 고친다. 전역 락이나 `sleep()`으로 가리지 않는다.
