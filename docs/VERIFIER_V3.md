# verify_os_v3.py: 무엇을 어떻게 보나

v1과 v2의 문서(`VERIFIER.md`, `VERIFIER_V2.md`)와 다른 것만 적는다. 잠근 뒤에는 한 글자도 못 고친다.

## 쓰는 법
```
python3 verify_os_v3.py                   정식 실행. 마지막 줄이 PASS면 종료 코드 0, FAIL이면 1
python3 verify_os_v3.py --gates G11       개발 중 일부만. 잘 돼도 PASS라고 하지 않음(종료 코드 3)
python3 verify_os_v3.py --seed HEX        같은 난수로 다시. 역시 PASS라고 하지 않음
        --mkimage PATH  --workdir DIR  --keep  --timeout-scale X
```
세 잠금 파일을 먼저 확인한다. 호스트에 필요한 것: `qemu-system-x86_64`, `openssl`, `iproute2`, `util-linux`, `/dev/net/tun`,
그리고 root이거나 권한 없는 사용자 네임스페이스. 호스트의 네트워크는 건드리지 않는다.

## 기계와 전선
이미지 1024 MiB, 메모리 1024 MiB, vCPU 4(`tcg,thread=multi`나 `kvm`). G11과 G12에서는 virtio-net 카드가 하나 있고
```
게스트 10.77.0.2 ── virtio-net ── QEMU(-netdev stream) ── net_adversary.py ── TAP ondol0 10.77.0.1/24 ── 호스트 리눅스의 TCP
```
`net_adversary.py`와 TAP은 새 네트워크 네임스페이스 안에 있다. 방향마다 5% 손실, 10% 뒤바꿈(중복과 따로 셈), 3% 중복, 5~40 ms 지터, 12% IP 조각내기.
모든 프레임을 `*.wire.jsonl`에 적고, 버린 바이트가 다시 온 것을 확인해 재전송을 센다.

## 게이트
| 게이트 | 보는 것 |
|---|---|
| 이미지 | v2와 같음. 네 프로그램이 `ld-musl`과 musl libc를 요구하는 동적 ELF |
| G10 | 모든 파일의 SHA-256을 게스트가 다시 셈. 같은 프로그램을 다섯 번 시작해 프로그램, 링커, 라이브러리, 힙, mmap, 스택의 주소가 모두 다르고 넓게 흩어짐. `work.py`와 `abi.py`의 출력이 호스트 파이썬과 같음(부팅 뒤 정한 수). git: 호스트가 객체 이름(SHA-1)까지 미리 계산한 커밋, 가지 셋, 합치기 둘 → `fsck --full --strict`, `gc`, `clone`, 콜드 부팅 뒤 다시. CPython 자체 시험 여섯 모듈이 `SUCCESS`이고 실행 수는 리눅스보다 적지 않고 건너뜀은 많지 않음 |
| G11 | 호스트의 클라이언트 16개가 1만 번 넘는 SET·GET·파이프라인과 16 MiB 이진 스트림. 답 하나하나를 모형과 견줌. 가장 긴 침묵. 전선의 기록에서 손실, 뒤바뀜, 조각, 게스트의 빠른 재전송. 모든 SYN에 SACK·MSS·창 배율, ISN은 무작위, 첫 묶음은 20 세그먼트까지. TIME_WAIT가 있다가 사라짐. UDP 2만 바이트, ICMP 9천 바이트가 조각으로 오가고, 끝난 뒤 `/proc/net/{tcp,udp,sockstat}`과 여유 메모리에 남은 것이 없음 |
| G12 | 실행마다 만든 인증 기관과 서버로 TLS 1.3만. `curl`과 파이썬 `ssl`이 무작위 4 MiB를 받고 1 MiB를 올림. 모르는 기관과 틀린 이름은 거절 |

## 검증기의 검증
- 기준 리눅스(`refs/linux/mkimage`, 우분투 6.8 커널)가 세 게이트를 모두 통과한다.
- `python3 tests/v3/sabotage.py`: 하나씩 망가뜨린 리눅스 10가지와 검증기 둘레의 꼼수 10가지가 저마다 그것을 보라고 둔 검사에서 떨어진다.
- `python3 net_adversary.py --selftest`: 전선이 실제로 잃고, 섞고, 조각내고, 합치면 원래 바이트인지.
