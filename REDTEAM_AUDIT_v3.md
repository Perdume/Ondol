# v3 검증기 감사 (Phase 1B)

`verify_os_v3.py`를 잠그기 전에, 과제(Revision 3.0)의 요구와 수치를 하나씩 검증기의 검사와 짝지었다.
줄이거나 뺀 것, 원문에 없어서 내가 정한 값은 숨기지 않고 "차이"에 적는다. 구현 코드는 이 문서와 잠금 파일이 커밋된 뒤에 쓴다.

## 1. 원문의 기준과 검사

### 공통
| 원문 | 검사 | 판정 |
|---|---|---|
| v1, v2 자산은 1바이트도 못 바꿈 | `check_locks()`가 세 잠금 파일을 모두 다시 셈. 하나라도 다르면 `FAIL` | 그대로 |
| 모든 QEMU가 4코어 | `boot()`: QMP로 vCPU 4개가 서로 다른 호스트 스레드인지까지 | 그대로 |
| 무수정 Alpine 동적 바이너리 | 서명된 `.apk` 32개를 잠금. 게스트가 모든 파일의 SHA-256을 시작과 끝에 다시 셈. `PT_INTERP`와 `DT_NEEDED`를 확인 | 그대로 |
| 소프트 스킵 금지 | 건너뛰는 검사가 없음. 준비물이 없으면 `Failure`로 게이트가 떨어짐. `--gates`, `--seed`, 1보다 큰 `--timeout-scale`을 쓰면 잘 돼도 `PASS`를 찍지 않음(종료 코드 3) | 그대로 |

### G10
| 원문 | 검사 | 판정 |
|---|---|---|
| python3 표준 라이브러리 시험(json, sqlite3, threading, hashlib, asyncio, subprocess) 100% | CPython의 `test_json` `test_sqlite3` `test_threading` `test_hashlib` `test_asyncio` `test_subprocess`가 `SUCCESS`, 실행 수는 기준 리눅스 이상, 건너뜀은 기준 이하. `work.py`, `abi.py`의 출력은 호스트 파이썬과 글자까지 같아야 함 | 더 엄함 |
| git 생성, 커밋, 가지, 합치기, `fsck --full` 오류 0 | 커밋 이름을 호스트가 미리 계산. `fsck --full --strict`를 직후, `gc` 뒤, 콜드 부팅 뒤 | 더 엄함 |
| PIE 5회 실행의 ASLR | 스택, 힙, mmap에 더해 프로그램, 링커, 라이브러리의 주소가 모두 다르고 넓게 흩어짐 | 더 엄함 |
| auxv(AT_PHDR, PHENT, PHNUM, BASE, ENTRY, RANDOM, PAGESZ) | `auxv.py`가 `/proc/self/auxv`를 읽고 ELF 머리, `/proc/self/maps`와 견줌. 두 번 실행의 AT_RANDOM이 다름 | 그대로 |
| 앱 둘을 `/store/<sha256>/`에 설치, 공통 `.so`의 물리적 중복 0 | `/store`의 모든 파일을 해시해 같은 `.so`가 두 번 있으면 실패. 두 앱이 여는 라이브러리의 (장치, inode)가 같음 | 그대로 |
| 앱 하나를 지우고 `gc`: 남는 것 0바이트, 다른 앱은 동작 | 빈 블록 수와 빈 inode 수가 그 앱을 깔기 전과 똑같음. 남은 앱이 일을 마침. 콜드 부팅 뒤 한 번 더 | 더 엄함 |
| 앱에는 의존 그래프의 store 경로만 읽기 전용으로 보임, 쓰기는 `/data/apps/<app>/` | `view.sh`: 앱 안의 `/store` 목록이 자기 패키지와 정확히 같음. 쓰기, 지우기, 이름 바꾸기, 권한 바꾸기, 다시 마운트가 모두 거절됨. 앱의 자료는 앱마다 따로 남음 | 그대로 |
| (공격) 망가진 패키지, 빠진 의존, 설치 중 죽음 | 한 바이트 바꾼 `.apk`, 내용을 바꾸고 온전하게 다시 묶어 해시만 어긋나는 `.apk`, 라이브러리가 없는 폴더, `kill -9` 세 시점 뒤 `gc`. 모두 흔적이 없어야 함 | 원문보다 더 봄 |

### G11
| 원문 | 검사 | 판정 |
|---|---|---|
| 적대적 패킷 프록시, 손실 5%, 재정렬, 중복, 5~40 ms 지터, IP 조각내기 상시 | `RATES`(0.05, 0.10, 0.03, 5.0~40.0, 0.12)와, 전선의 장부로 실제로 잰 값(손실 3.5~6.5%, 추월, 중복, 조각 수, 평균 지연) | 그대로 |
| MTU 1280으로 조임 | `Router.narrow()`: DF면 버리고 ICMP, 아니면 자름. IPv6는 `packet too big`. 게스트가 배워서 너무 큰 패킷이 2% 아래여야 함 | 그대로 |
| 초당 500개 이상의 미완성 SYN | 초당 900개를 보내고, 게스트에 닿은 **올바른** 것만 세어 500 이상이어야 함. 틀린 SYN 네 종류는 따로 셈 | 더 엄함 |
| 미완성 IP 조각 폭탄 | 일곱 종류(앞, 뒤, teardrop, 겹침, 부스러기, 65535 너머, 60 KiB에서 하나 빠짐), 초당 300개 | 더 엄함 |
| 그동안 정상 클라이언트 16개, 명령 1만 건 이상, 16 MiB 난수 스트림, SHA-256 100% | `clients == 16`, `ops >= 10000`, `stream_bytes >= 16 MiB`. 답마다 모형과 견줌. 그 위에 새 연결 160개를 공격 중에 맺고 끊음 | 더 엄함 |
| TCP 스톨 0 | 어느 클라이언트도 다음 바이트를 25초 넘게 기다리지 않고, 새 연결은 15초 안에 첫 답을 받음 | 값은 내가 정함 |
| 커널 네트워크 버퍼와 메모리 상한 초과 0 | 게스트 안의 `sampler.py`가 공격 내내 `/proc/net/{tcp,sockstat}`과 상한(`/proc/sys`)을 견줌. 여유 메모리는 128 MiB 넘게 줄면 안 됨 | 그대로 |
| 반열림 테이블: 고정 상한과 짧은 시한, 리스너 자동 보충 | 상한이 4096 이하로 선언되어 있고 지켜짐. 공격이 끝나고 15초 안에 0. 공격 중에 새 연결이 계속 됨. SYN 하나에 SYN-ACK은 셋까지 | 그대로 |
| 재조립: 64패킷, 256 KiB, 15초, teardrop 방어 | 공격 중 상한과, 손으로 만든 조각(`pieces`): 12초 뒤에 온 나머지는 붙고 17초 뒤는 안 붙음. 200개를 한꺼번에 열면 64개까지만, 60 KB짜리 16개는 256 KiB까지만. 겹친 것은 0개 | 그대로 |
| 창 배율, MSS, SACK | 게스트의 모든 SYN에 옵션이 있음. 느린 시작, 빠른 재전송, ISN이 예측되지 않음 | 더 엄함 |
| 누수 0 | 끝난 뒤 소켓 수, `TCP.inuse/orphan/tw/alloc/mem`, `FRAG`, 여유 메모리가 처음과 같음 | 그대로 |

### G12
| 원문 | 검사 | 판정 |
|---|---|---|
| 호스트의 로컬 DNS 서버와 시험 CA의 HTTPS 서버, 인증서 셋 | `net_peer.py dns`(UDP와 TCP)와 `https`. 인증서 넷(올바름, 만료, 아직 시작 전, 다른 이름)과 모르는 기관의 것. 이름과 CA는 실행마다 새로 만듦 | 더 엄함 |
| ① DNS + CA 검증, 4 MiB 난수의 SHA-256 | `curl`과 파이썬 `ssl` 둘 다. DNS 서버의 기록에 게스트의 질문이 있어야 함. 잘린 답은 TCP로 다시 | 더 엄함 |
| ② 만료된 인증서 거절(RTC 정확도 증명) | 2분 전에 끝난 인증서를 거절하고 까닭이 `certificate has expired`. 6시간 뒤에 시작하는 것도 거절. 시계는 호스트와 1.5초 안(G10, G11, G12의 처음과 끝) | 더 엄함 |
| ③ 이름이 다른 인증서 거절 | 까닭까지 확인. 거절 뒤 같은 서버를 `-k`로 부르면 됨(다른 까닭으로 실패한 것이 아님을 보임) | 더 엄함 |
| SNI, TLS 1.3 | 서버는 1.3만 받고 SNI로 인증서를 고름. SNI를 서버가 기록함 | 그대로 |
| IPv6 기본 경로 | 이름에 AAAA만 있는 서버에서 4 MiB. 기본 경로로만 닿음 | 그대로 |

## 2. 차이와 한계

- **원문에 없어서 정한 값**: 스톨의 뜻 25초(5% 손실에서 연달아 네다섯 번 잃으면 RTO가 두 배씩 늘어 기준 리눅스도 10~15초를 기다린다), 새 연결 15초,
  공격 중 문 앞에서 끊긴 연결(첫 답 전의 RST) 허용 3개. 마지막 것은 전선이 우리 SYN-ACK을 잃는 동안 자리를 빼앗긴 경우로,
  기준 리눅스에서도 드물게 난다. 클라이언트는 다시 연결하며, 이미 맺은 연결이 끊기면 하나라도 실패다.
- **조각 상한의 아래쪽은 보지 않음**: 표가 찼을 때 새것을 버릴지 헌것을 버릴지는 원문이 정하지 않았다. 상한(64개, 256 KiB)만 보고 몇 개가 살아남는지는 묻지 않는다.
- **조각이 든 ICMP**: 기준 리눅스는 표가 차면 새 조각을 버린다. 앞 시험이 남긴 조각이 시한으로 사라진 뒤에 보낸다.
- **지연 바인딩**: musl은 시작할 때 다 묶는 것이 기본이다. `dlopen(RTLD_LAZY)`과 파이썬 확장 모듈로만 드러난다.
- **smoltcp를 쓰는지는 밖에서 보이지 않음**: 검증기는 블랙박스다. 원문의 이 요구는 저장소(`vendor/smoltcp`)와 `docs/NET.md`로 확인한다.
  네트워크 네임스페이스마다 독립된 스택과 veth도 v3의 게이트로는 보지 않고 v4의 G14에서 드러난다.
- 이 기계에는 `/dev/kvm`이 없다. 모든 수치는 `tcg,thread=multi`에서 잰 것이다.
- 파이썬 자체 시험은 여섯 모듈이 쓰는 파일만 게스트에 넣는다. 넣은 파일은 원본 그대로다.

**옛 잠금을 바꾼 까닭**: 처음 과제로 잠근 v3 검증기(`963da91`)에는 `/store`, SYN 플러드, 조각 상한, MTU 1280, DNS, 만료된 인증서가 없다.
과제가 Revision 3.0으로 바뀌어 구현을 멈추고 1A부터 다시 했다. 옛 검사 가운데 없앤 것은 없다. 옛 파일은 git 기록에 그대로 있다.

## 3. 검증기를 시험한 결과

모두 2026-12-25, `tcg,thread=multi`, 4코어 컨테이너에서 잰 것이다. 명령은 `docs/VERIFIER_V3.md`에 있다.

**기준 리눅스**(무수정 리눅스 커널 + 같은 파일들)는 통과한다: G10 검사 121개(747초), G11 59개(277초와 280초, 두 번), G12 46개(156.0초).
G11에서 이 커널이 보인 수치: 16 클라이언트의 명령 11,946개와 16 MiB 왕복에 112.5초, 가장 긴 침묵 10.6초, SYN 810/s에 반열림 최대 514개, 조각 최대 43개와 232,728바이트.

**멀쩡한 시스템을 떨어뜨리던 검사**를 잠그기 전에 다섯 가지 찾아 고쳤다. 느슨하게 한 것은 없다.
- 셸의 `.ash_history`가 자라 디스크가 한 블록 달라짐 → 그 파일의 블록을 빼고 견준다.
- `abi.py`의 남은 타이머 스레드가 다음 검사의 시그널을 가로챔 → 스레드를 기다린다.
- 큰 UDP 80개의 조각이 게스트의 256 KiB를 채워 뒤의 것이 버려짐 → 큰 것을 50개로 줄이고 돌아와야 하는 수는 5개에서 8개로 올렸다(실제 28~35개).
- 라우터의 ICMP가 호스트 쪽 UDP 소켓에 `EMSGSIZE`로 나타남 → 세지 않고 이어 간다.
- 기준 리눅스가 빈 페이지 20 MiB 남짓을 CPU마다 쥐고 있어 `MemAvailable`에서 빠짐 → 기준 리눅스의 설정으로 줄였다. 검증기는 그대로다.

**고장 낸 구현**(`tests/v3/sabotage.py`) 48가지가 모두, 노린 검사에서 떨어졌다. 아래 46가지는 저마다 한 군데만 틀린 것이다.

| 이름 | 게이트 | 떨어뜨린 검사 |
|---|---|---|
| `noaslr` | G10 | five starts of the same program |
| `fliplibrary` | G10 | 돌리기 전 모든 파일의 SHA-256 |
| `flipobject` | G10 | git fsck --full, right away |
| `noepoll` | G10 | abi.py |
| `notimerfd` | G10 | abi.py |
| `wrongclock` | G10 | the guest knows the time |
| `clock3` | G12 | the guest knows the time |
| `store:twice` | G10 | both apps |
| `store:writable` | G10 | py cannot change any of it |
| `store:everything` | G10 | py sees its own 17 packages in /store |
| `store:lazy` | G10 | install, remove, gc |
| `store:greedy` | G10 | after gc |
| `store:crumbs` | G10 | remove py, gc |
| `store:trusting` | G10 | a forged package, whole but for its hash, is refused, nothing of it stays |
| `nosack` | G11 | TCP options in every SYN of the guest |
| `nowscale` | G11 | TCP options in every SYN of the guest |
| `noreassembly` | G11 | ICMP echo up to 9000 bytes |
| `leaksock` | G11 | every socket is gone |
| `nodefence` | G11 | incomplete packets are given up |
| `synlinger` | G11 | half-open connections are given up |
| `starving` | G11 | 16 clients at once, every answer right |
| `nopmtu` | G11 | the guest learns that only 1280 bytes fit through |
| `hoarder` | G11 | the machine never runs short |
| `noip6` | G12 | eth0 has the address fd77::2 |
| `calmwire` | G11 | redis |
| `inorder` | G11 | redis |
| `wholepackets` | G11 | redis |
| `forgedbytes` | G11 | 16 clients at once, every answer right |
| `forgedtls` | G12 | curl finds www.….ondol.test and downloads |
| `lyingredis` | G11 | 16 clients at once, every answer right |
| `keptclient` | G11 | redis-server sees no client any more but the one that asks |
| `otherbytes` | G12 | curl finds www.….ondol.test and downloads |
| `oldtls` | G12 | curl finds www.….ondol.test and downloads |
| `wideroad` | G11 | the guest learns that only 1280 bytes fit through |
| `gentleflood` | G11 | SYN flood |
| `nobombs` | G11 | packets that never become whole |
| `harmless` | G11 | nobody answers damaged SYNs or impossible senders |
| `agreeing` | G11 | pieces that overlap never do |
| `earlypiece` | G11 | a missing piece is waited for, but not longer than 15 s |
| `validcert` | G12 | curl refuses a certificate that ran out two minutes ago |
| `rightname` | G12 | curl refuses one that was made out to another name |
| `earlybird` | G12 | curl refuses one that is not valid yet |
| `onecert` | G12 | curl finds www.….ondol.test and downloads |
| `wrongdns` | G12 | curl finds www.….ondol.test and downloads |
| `udponly` | G12 | the DNS server was asked over UDP, and over TCP where that is too small |
| `unlocked` | G10 | targets_v3/guest/work.py does not match LOCKFILE_V3.sha256 |

나머지 둘은 더미다. Ondol v2 그대로(`ondol-v2`)와 `--system`을 모르는 이미지(`no-system`)는 G10, G11, G12가 모두 `FAIL`이다.
처음 돌렸을 때 `store:trusting`과 `synlinger`가 빠져나갔다. 앞의 것은 gzip의 CRC까지 맞춘 위조 패키지(`datahash`만 다름)를 공격에 더해서,
뒤의 것은 고장을 제대로 흉내 내도록 고쳐서 잡았다.

`net_adversary.py --selftest`: 22가지 모두 통과. 공격 프레임 12,045개를 10초에 보냈고 그 가운데 온전한 SYN이 8,082개.
`verify_smoke.py --mkimage refs/linux/mkimage`: 29초, 통과.
