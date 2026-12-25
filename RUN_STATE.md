# 진행 상태

작업을 이어받거나 대화가 압축된 뒤에는 이 파일과 `KERNEL_INVARIANTS.md`를 먼저 읽는다. 큰 단계가 끝날 때마다 고친다.

## 지금

- 마일스톤: **1 (v3), 구현 중.** 다음 표식은 `v3-pass`.
- 하는 일: 커널의 TCP/IP(`kernel/src/net/`), 유닉스 소켓, virtio-net.
- 다음 차례: 소켓 시스콜 → `tests/v3/abi.sh`로 리눅스와 견주기 → `verify_os_v3.py` 게이트별 → 전체 → v1, v2 회귀 → 표식.
- v3가 통과해 표식을 찍기 전에는 v4, v5의 검증기도 구현도 한 줄 쓰지 않는다.

## 표식

| 표식 | 상태 | 확인한 것 |
|---|---|---|
| `v3-phase1-locked` | 963da91 | 새 폴더에 꺼내 깨끗이 빌드됨, 경고 없음. 세 잠금 파일 일치. 커널·fs·부트로더·도구는 v2 그대로(차이 0줄) |
| `v3-pass` | 아직 | `verify_os_v3.py` PASS + `verify_os.py` PASS + `verify_os_v2.py` PASS |
| `v4-phase1-locked` | 아직 | |
| `v4-pass` | 아직 | |
| `v5-phase1-locked` | 아직 | |
| `v5-pass` | 아직 | |

표식을 원격에 올리는 것은 이 작업 환경의 git 통로가 막는다(HTTP 403, 정해진 브랜치에만 밀 수 있음). 표식은 로컬에 찍고, 이 표에 커밋을 적는다.
원격에도 필요하면 사용자가 `git push origin v3-phase1-locked`처럼 직접 밀면 된다. 새로 받은 저장소에서는 `git tag -a 이름 커밋`으로 다시 만든다.

## v3 구현 점검표

- [x] 동적 링커(PT_INTERP, auxv, PIE), 유저 ASLR
- [x] PTY, `/sys`, `/dev/pts`, 쓸 수 있는 `/proc/sys`, 크기를 바꾸는 파이프
- [x] epoll, eventfd, timerfd, signalfd, pidfd
- [ ] 유닉스 소켓, UDP·ICMP·IP 조각, TCP, `/proc/net`
- [ ] virtio-net
- [ ] `verify_os_v3.py` G10, G11, G12
- [ ] 회귀: `verify_os.py`, `verify_os_v2.py`, 저장소의 다른 시험(`tests/`, `tools`, `fs`)

## 풀리지 않은 문제와 가설

- 자기 자신을 담은 소켓을 SCM_RIGHTS로 보내면 아무도 못 닫는 고리가 남는다. 리눅스는 쓰레기 수거로 푼다. 지금은 한계로 둔다.
- 커널이 바뀐 뒤로 v1, v2 검증기를 아직 안 돌렸다.

## 개발할 때 쓰는 명령

```
tests/preflight.sh | tee PREFLIGHT.log              필요한 것이 다 있나
python3 tests/v3/play.py [--linux] [--net] +FILE "명령"…   게스트에서 명령 돌리기 (+FILE은 /tmp에 올림)
tests/v3/abi.sh 시험이름…                            abi.py의 시험을 호스트와 게스트에서 돌려 견줌
python3 verify_os_v3.py --gates G11                 게이트 하나만
```

## 검증기 자가 감사

기준은 과제 원문의 게이트 글이다. 줄이거나 뺀 것이 있으면 숨기지 않고 "차이"에 적는다.

### v3 (잠근 뒤 소급해서 감사함, 2026-12-25)

| 원문의 기준 | 검증기에서 보는 곳 | 판정 |
|---|---|---|
| 모든 QEMU `-smp 4`, `kvm` 또는 `tcg,thread=multi` | `boot()`: QMP로 vCPU 4개가 서로 다른 호스트 스레드인지까지 | 그대로 |
| 무수정 Alpine 동적 바이너리 | 서명된 `.apk` 31개를 잠금. 게스트가 모든 파일의 SHA-256을 시작과 끝에 다시 셈. `PT_INTERP`와 `DT_NEEDED` 확인 | 그대로 |
| G10 표준 라이브러리 시험 여섯 모듈 100% | CPython의 `test_json` `test_sqlite3` `test_threading` `test_hashlib` `test_asyncio` `test_subprocess`가 `SUCCESS`, 실행 수는 기준 리눅스 이상, 건너뜀은 기준 이하 | 그대로 |
| G10 git 생성 → 여러 파일 커밋 → 가지·합치기 → `fsck --full` 오류 0 | 가지 3, 합치기 2, 커밋 이름을 호스트가 미리 계산. `fsck --full --strict`를 직후, `gc` 뒤, 콜드 부팅 뒤 | 더 엄함 |
| G10 ASLR 5회 모두 다름(스택, 힙, mmap) | 여기에 프로그램, 링커, 라이브러리까지. 흩어진 폭도 봄 | 더 엄함 |
| G11 손실 5%, 재정렬, 중복, 5~40 ms 지터, IP 조각 | `RATES`: 0.05, 0.10, 0.03, 5.0~40.0, 0.12. 전선의 장부로 잰 손실이 3.5~6.5%여야 함 | 그대로 |
| G11 동시 클라이언트 16, 1만 건 이상, 16 MiB 이상 난수 스트림 | `clients == 16`, `ops >= 10000`, `stream_bytes >= 16 MiB` | 그대로 |
| G11 SHA-256 일치, 스톨·연결 누수·버퍼 누수 0 | 답마다 모형과 견줌, 스트림 SHA-256. 스톨은 "어느 클라이언트도 다음 바이트를 25초 넘게 기다리지 않음". 끝난 뒤 `/proc/net/{tcp,sockstat}`과 여유 메모리 | 그대로. 25초는 원문에 없는 값이라 내가 정함 |
| G11 프록시 로그로 손실·재정렬·재전송 증명 | `rough_ride()`: 방향마다 손실·추월·중복·조각 수, 게스트와 호스트의 재전송, 빠른 재전송 비율 | 그대로 |
| G12 로컬 HTTPS, 시험 CA, 난수 4 MiB, `curl` 또는 python `ssl`, SHA-256 | 둘 다. TLS 1.3만 받는 서버. 1 MiB 올리기, 동시 4개, 모르는 CA와 틀린 이름 거절 | 더 엄함 |
| 음수 테스트 | `tests/v3/sabotage.py` 20가지가 저마다 노린 검사에서 떨어짐 | 그대로 |

차이와 한계:
- 구현 요구 가운데 게이트가 바로 보지 않는 것: auxv의 값 하나하나(동적 링커와 파이썬이 도는 것으로만 드러남), 지연 바인딩(musl은 늘 시작할 때 다 묶어서 볼 방법이 없음). 이 둘은 저장소의 시험으로 따로 본다.
- `--timeout-scale`을 1보다 크게 주어도 `PASS`를 찍을 수 있다. 정식 실행에서는 이 선택지를 쓰지 않고, 보고할 때 명령줄을 함께 적는다.
- 파이썬 자체 시험은 여섯 모듈이 쓰는 파일만 게스트에 넣는다. 패키지의 문서, `idlelib`처럼 아무도 안 여는 것도 뺀다. 넣은 파일은 원본 그대로다.

결론: 원문의 정량 기준 가운데 줄이거나 뺀 것은 없다.

### v4 (잠그기 직전에 채운다)

원문의 수치: `-m 64M -smp 4`, 스왑 256 MiB, 작업 집합 180 MiB 이상, 스왑 아웃·인 > 0, OOM이 폭주 프로세스만. CR4의 SMEP·SMAP을 QMP로, `faulttest` 변종 셋, 컨테이너 둘 `memory.max=24M`, 베이스 SHA-256 불변. OTA 네 시나리오(서명된 v4.1, 1바이트 변조·미서명은 기록 0바이트, `REVERSE_SUBSET`·`TORN_SECTOR` 전원 차단, 패닉하는 커널은 1~2회 뒤 자동 복귀).

### v5 (잠그기 직전에 채운다)

원문의 수치: OVMF + ISO, `screendump` PNG 둘(창 테두리, 한글·영문), `send-key`로 정해진 명령, 픽셀 변화, 마우스로 창 끌기, `/tmp/gui_ok` 일치. 읽기 전용 HOME·TMPDIR, `mv` 뒤 유지, PTY 셋, 1 MiB 파이프, `/mnt/host`와 탈출 차단, PE32+에 제3자 DLL 0, `--dry-run` JSON, zip 내용 다섯 가지. 단일 빌드 명령, 다섯 잠금 파일 감사, 전체 2회 연속.
