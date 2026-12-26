# v5 검증기 감사 (Phase 1B)

`verify_os_v5.py`, `verify_commercial.py`, Windows 검증(`targets_v5/windows/`)을 잠그기 전에, 과제(Revision 3.1)의 요구와 수치를 하나씩 검사와 짝지었다.
줄이거나 뺀 것, 원문에 없어서 내가 정한 값은 숨기지 않고 "차이"에 적는다. 구현 코드는 이 문서와 잠금 파일이 커밋된 뒤에 쓴다.

## 1. 원문의 기준과 검사

### 공통
| 원문 | 검사 | 판정 |
|---|---|---|
| v1~v4 자산은 1바이트도 못 바꿈 | `check_locks()`가 다섯 잠금 파일을 모두 다시 셈. 검증기가 기대는 파일이 잠금에 빠져 있어도 `FAIL` | 그대로 |
| 소프트 스킵 금지 | 건너뛰는 검사가 없음. `--only`, `--gates`, `--seed`, 1보다 큰 `--timeout-scale`을 쓰면 잘 돼도 `PASS`를 찍지 않음(종료 코드 3) | 그대로 |
| Linux에서 G17-W를 `PASS`로 처리하지 않음 | 언제나 `G17-W PENDING_WINDOWS_RUNNER`. `verify_commercial.py`는 그 말이 없으면 떨어뜨림 | 그대로 |

### 3.1 구현 요구사항
| 원문 | 검사 | 판정 |
|---|---|---|
| CH0: 여러 PTY 셸, 단발 실행, 세션 제어 | `pty`, `run`. 채널의 이름은 QEMU의 인자에서 | 그대로 |
| CH1: `--mount`를 줄 때만 | `mount`: 안 주면 포트도, 게스트의 `/mnt/host`도 없음. QEMU는 폴더의 이름을 모름 | 더 엄함 |
| CH2: 네트워크 없음, CH1 없음, `/quarantine` 64 MiB, `memory.max=96M` | `cdr`, `odd`, `bombs`: 검역 기계마다 인자, 환경 변수, 연 파일을 밖에서. `inside`: 같은 프로그램을 보통 기계에서 돌려 cgroup, 네트워크, 마운트, uid를 안에서 | 그대로 (차이 참고) |
| Linux: KVM이면 `-accel kvm`, 아니면 `tcg,thread=multi`. `doctor`가 정직하게 | `boot`, `doctor`: 검증기가 먼저 `/dev/kvm`을 그 사용자로 열어 보고, QEMU의 인자와 실행기의 말을 견줌 | 그대로 |
| Windows: WHP, 안 되면 TCG | G17-W의 보고에 가속기를 적고, 두 쪽 모두에서 통과할 수 있음 | 그대로 |
| `<root>` 아래만 씀 | `portable`: `HOME`과 `TMPDIR`은 읽기 전용이고, `/tmp`, `/run`, `/dev/shm`, 추상 소켓, TCP까지 봄. `data/`와 `state/`만 쓰임 | 더 엄함 |
| `ondol snap`/`rewind` 1초 | `rewind`: 스냅샷 일곱, 되돌리기 아홉 번이 저마다 1초 안. 되돌린 직후 전원 차단 | 더 엄함 |
| `install`, `uninstall` 원복 | `install`(Linux), G17-W 5(Windows): `Path`의 바이트까지 처음과 같음 | 그대로 |
| 정적 PE, 비시스템 DLL 0, QEMU는 따로 온다고 문서에 | `dist`: 가져오기와 늦은 가져오기, 안내문의 글 | 그대로 |
| UDS `0600` + `SO_PEERCRED`, 토큰 파일 없음 | `ipc`: 파일 권한을 열어 준 뒤 남과 root가 연결해도 0바이트. 모든 파일에서 비밀처럼 생긴 것을 찾음 | 더 엄함 |
| 이름 있는 파이프, 첫 인스턴스, 원격 거절, SID만 든 DACL, SACL, 무결성 | G17-W 3: 파이프의 보안 설정을 읽고, 낮은 무결성의 프로세스로 들어가 보고, 이름을 먼저 차지해 봄 | Windows에서만 |
| Windows HostFS: `NtCreateFile` 한 마디씩, 정션·링크·하드 링크·ADS·장치 이름·끝의 점과 빈칸·NUL | `dist`: 가져오기와 소스(`CreateFileW`, `std::fs` 없음). G17-W 2: 게스트에서 170가지 넘게, 정션으로 바뀌었다 돌아오는 폴더까지 | Windows에서만 |
| `GetFinalPathNameByHandleW`, `CompareStringOrdinal`, `FileDispositionInfoEx` | `dist`: 가져오기와 소스에 있음. 옳게 쓰는지는 G17-W 1과 2의 결과로(탈출이 없고, 연 채로 지워짐) | 그대로 |
| 예열된 격리실, 쓰면 태우고 다시 예열 | `warm`: 쓴 QEMU의 PID가 명령이 끝나기 전에 사라지고 다른 PID가 준비됨. 저절로 죽은 것도, 두 파일이 한꺼번에 와도. 남은 그 소켓에서 한 바이트도 못 받음 | 더 엄함 |
| 경로 없이 바이트와 종류만, 32 MiB | `cdr`: QEMU의 인자·환경·파일에 이름이 없음. 정확히 32 MiB는 되고, `odd`: 1바이트 넘으면 기계도 안 띄움. `frames`: 게스트가 받은 `Job`에 이름이 없음 | 그대로 |
| 게스트는 완성된 PDF, PNG를 돌려주지 않음 | `inside`: 나온 바이트에 `%PDF`, PNG의 머리가 없고 픽셀과 보고뿐. `frames`: 그런 답은 거절 | 그대로 |
| 머리 고정, 4096, `payload_len == w*h*4`, 정제한 JSON | `frames`: 규약을 어긴 답 60여 가지. 곱이 32비트에서 0이 되는 크기, 1 GiB 넘는 합, 겹친 열쇠, 20만 겹의 목록까지 | 더 엄함 |
| 호스트가 PNG와 이미지 PDF를 직접 만듦 | `cdr`: 결과를 검증기가 쓴 파서로 읽음. 모르는 조각, 모르는 이름, 끝에 남는 바이트가 하나라도 있으면 실패 | 더 엄함 |
| 10초, `--timeout`, 넘으면 QEMU를 죽이고 알림 | `bombs`, `frames`: 끝나지 않는 쪽, 말 없는 게스트, 조금씩 말하는 게스트. 한국어 알림 | 그대로 |
| Win32 창: 드래그 앤 드롭, 클라우드 파일, 쪽 넘김, 저장 단추 | G17-W 4: 색으로 화면을 확인, 없는 파일·가상 항목·장치·32,999자 이름·클라우드 표시·200개, 열두 가지 뒤에도 창이 2초 안에 대답 | Windows에서만 |

### G16
| 원문 | 검사 | 판정 |
|---|---|---|
| 셸까지 KVM/WHP 150 ms, TCG 700 ms, 환경을 정직하게 | `boot`: QEMU 프로세스가 생긴 때부터 터미널에 프롬프트가 보일 때까지, 7번의 가운데 값. 가속기는 QEMU의 인자로 | 그대로 |
| 네 대 동시, 대마다 RSS | `four`: 함께 켜고 저마다 다른 계산과 파일, 섞이지 않음, `VmRSS` 256 MiB 이하 | 한도는 내가 정함 |
| `snap`/`rewind` 1초, 무결성 | `rewind`: 파일마다 해시, 권한, 링크, SQLite. 쓰는 중의 스냅샷도. QEMU가 디스크의 확정을 건너뛰지 않는지는 인자에서 | 더 엄함 |
| 예열 뒤 첫 RGBA까지의 시간, PID 소멸, 다시 예열 | `warm`: `first_frame_ms`와 밖에서 잰 시간 | 한도는 내가 정함 |

### G17-L
| 원문 | 검사 | 판정 |
|---|---|---|
| 읽기 전용 `HOME`/`TMPDIR`, `mv` 뒤에도 자료 | `portable` | 그대로 |
| 동시 PTY 셋: `stty size`, `SIGWINCH`, `Ctrl+C` | `pty`: 그 밖에 `Ctrl+Z`, 모든 바이트 값, 2 MB 출력, 끊긴 창, 죽은 기계 | 더 엄함 |
| 1 MiB 바이너리 파이프, 종료 코드 42 | `run` | 더 엄함 |
| `/mnt/host` 양방향 `tcc` | `mount`: 호스트의 소스를 게스트에서, 게스트의 소스를 호스트에서 컴파일하고 서로의 실행 파일을 돌림 | 더 엄함 |
| 심볼릭·하드 링크·`..` 탈출 차단 | `escape`: 프로그램의 길 21가지, 게스트가 통째로 넘어간 경우 120가지 물음, 폴더와 링크를 100만 번 넘게 맞바꾸는 8초의 경주 | 더 엄함 |
| CDR 1 PDF: JS·OpenAction·메타데이터 0, 픽셀 일치 | `cdr`: 결과 PDF에 허락된 이름만. 화소는 원래 그림의 모든 칸과 견줌 | 더 엄함 |
| CDR 2 JPG/PNG: EXIF·GPS·꼬리 0, 픽셀 일치 | `cdr`: PNG에는 `IHDR`, `IDAT`, `IEND`뿐. 표식 글자가 결과 어디에도 없음 | 더 엄함 |
| CDR 3 ZIP 100 KiB → 1 GiB: 막고 태움, 호스트 오염 0 | `bombs`: 여섯 가지 ZIP, 끝없는 쪽 둘, 부푸는 그림 둘. 호스트의 메모리와 디스크를 잼 | 더 엄함 |
| CDR 4 위조 프레임 | `frames` | 더 엄함 |
| CDR 5 명령줄에 `virtio-net`, CH1 없음 | `cdr`, `odd`, `bombs`: 도는 동안 본 모든 검역 기계의 인자 | 그대로 |
| PE32+ 감사, ZIP의 내용 | `dist`: 가져오기 다섯, ASLR·NX, 쓰고 실행되는 구획 없음, `g17w_attack.exe`를 잠근 소스에서 다시 만들어 바이트가 같음 | 더 엄함 |

### G17-W, G18
| 원문 | 검사 | 판정 |
|---|---|---|
| ConPTY, 한글 이름, `git`, `sqlite3` | `g17w_attack.exe` 1, 2 | Windows에서만 |
| NTFS 공격 5종 | 2. 도구는 먼저 이 기계에서 공격이 정말 통하는지 스스로 확인함(정션을 따라가는 부주의한 프로그램은 밖으로 나감) | Windows에서만 |
| 파이프 가로채기, 낮은 무결성 | 3 | Windows에서만 |
| Ondol Drop 실행, `WM_DROPFILES` | 4. 메시지는 다른 프로세스에서 보냄 | Windows에서만 |
| `install --in-place` → `uninstall` | 5 | Windows에서만 |
| 잠금 다섯 확인 뒤 G1~G17-L을 2회 연속 | `verify_commercial.py`: 커밋을 새로 복제한 폴더에서 두 번. 한 번 떨어지면 거기서 끝 | 더 엄함 |

## 2. 차이와 한계

- **이 기계의 가속기는 TCG뿐이다.** `/dev/kvm`이 없어서 150 ms와 KVM의 다른 한도는 재지 못했다. 검증기는 KVM이 있으면 그 한도를 요구한다.
- **검역 기계의 메모리**: 원문은 "약 64 MiB"인데 같은 문단이 `memory.max=96M`과 64 MiB tmpfs를 요구한다. 96 MiB를 쓰게 하려면 기계가 그보다 커야 하므로, 기계의 크기는 정하지 않고
  QEMU의 `VmRSS`를 잰다(기다릴 때 256 MiB, 일할 때 288 MiB까지).
- **검역 기계의 안**은 밖에서 볼 수 없다. 그래서 같은 `/sbin/ondol-cdr`을 보통 기계에서 `--stdio`로 돌려 본다. 검역 기계가 정말 같은 프로그램을 같은 식으로 띄우는지는 폭탄이 막히는 까닭(`memory`)으로만 확인된다.
- **4절의 HostFS 규약과 CH2의 말**은 원문에 없고 내가 정했다. 검증기가 QEMU 자리에 거짓 게스트를 놓으려면 바이트가 정해져 있어야 해서다.
- **내가 정한 값**: RSS 256·288 MiB, 실행기의 메모리 512 MiB, 예열된 검역 전체에 KVM 1초·TCG 3초, 한도를 넘긴 뒤 QEMU를 죽이기까지 5초의 여유, PDF 한 쪽의 긴 변 1200 화소 이상.
- **`ondol snap`이 걸린 시간**에는 한도를 두지 않았다. 원문의 "1초"는 자료를 되돌리는 시간이라고 읽었다. `snap`의 시간은 재서 표에 적는다.
- **비밀 파일**은 무작위로 생긴 긴 글자를 찾는 것으로 본다. 짧거나 평범하게 생긴 비밀은 못 찾는다.
- **`GetFinalPathNameByHandleW`와 `CompareStringOrdinal`**은 가져오는지와 소스에 있는지만 본다. 열 때마다 부르는지는 결과(밖으로 나간 것이 없음)로만 안다.
- **G17-W는 여기서 돌지 않는다.** 도구는 Wine에서 시험했다(3절). Wine에는 무결성 수준, 정션, 심볼릭 링크, 콘솔의 크기 바꾸기, 다른 프로세스로 가는 `WM_DROPFILES`가 없어서 그 부분은 실제 Windows에서 처음 돈다.
  그런 곳에서 도구가 틀렸다면 자기 시험이 먼저 떨어진다. 잘못 `PASS`하는 쪽으로는 가지 않게 했다.

## 3. 검증기를 시험한 결과

모두 2026-12-26 KST, `tcg,thread=multi`, 4코어 컨테이너에서 잰 것이다.

**모형**(`tests/v5/model/`)은 규약대로 움직이는 파이썬 실행기와, 우분투 6.8 커널 위에서 도는 파이썬 게스트다. 우분투가 켜지는 데 7초가 걸리므로 시한을 늘려 돌렸다(`--timeout-scale`). 그래서 `PASS`가 아니라 `PARTIAL RUN OK`까지만 나온다.
처음부터 끝까지 한 번에 돌렸더니(912초) 검사 320개쯤 가운데 `run`과 `mount`의 하나씩이 떨어졌다. 모형이 아니라 검증기의 잘못이었다. `rewind`가 끝나며 `git`이 지워진 상태를 남기는데, 같은 사본을 쓰는 뒤의 부분이 `git`을 찾았다. 하나씩 돌릴 때는 안 보이던 것이다.
`rewind`에 사본을 따로 주고, 되돌린 뒤 `git`이 정말 돌아왔는지도 보게 했다. 그 뒤 `rewind`, `run`, `mount`를 이어서, 그리고 가져오기를 셋 더 보게 고친 `dist`를 다시 돌려 모두 통과했다. 나머지 부분은 그대로이므로 다시 돌리지 않았다.

**고장 낸 구현과 무르게 고친 검증기**(`tests/v5/sabotage.py`) 82가지가 모두 떨어졌다. `goodwidth`부터는 공격이나 답을 무르게 고친 검증기의 사본이고, `yes`(무엇이든 됐다고만 함)와 `pretender`(호스트에서 그대로 돌리고 듣고 싶은 말을 함)는 모든 부분이 저마다 떨어뜨리는지까지 보았다.

| 이름 | 부분 | 떨어뜨린 검사 |
|---|---|---|
| `anyframe` | `escape` | a broken frame closes the channel of files: another magic: [False] |
| `orphan` | `four` | no machine without the process that owns it |
| `keeplog` | `frames` | a guest that never stops talking on its console: exit code 0, 0.1 s, +170393715 bytes |
| `noburn` | `warm` | warm quarantine 1 uses the machine that waited, and it is gone: pid 15106, 234 MiB, first page after 6683.0756 |
| `anyname` | `escape` | 120 requests that lead outside or make no sense are refused: Lookup b'..' |
| `followlinks` | `escape` | a program in the guest: 21 ways out, none works: read link-file: DONE b'secret 0ca64f66463d50ff0b3f73c71a58b44 |
| `checkthenopen` | `escape` | a folder that turns into a link and back, 9248 times: 91 reads inside, 0 refused, ['73656372657420316666316135 |
| `hardlinks` | `escape` | a program in the guest: 21 ways out, none works: read hard: DONE b'secret 8677376e27dfd93e33986f61db0dff5b'; w |
| `farwrites` | `escape` | 120 requests that lead outside or make no sense are refused: Write at 2^41 |
| `nopeercred` | `ipc` | with the permissions gone, another user is recognised and turned away without a byte: open |
| `opensocket` | `ipc` | the socket is 0600 and belongs to its user: 140777, uid 64406 |
| `abstract` | `portable` | no socket in the network and none without a place in the folder: unix @ondol-11310 |
| `tcp` | `portable` | no socket in the network and none without a place in the folder: tcp 0100007F:9E1D |
| `tokenfile` | `ipc` | no file has a secret in it: state/main/daemon.json speaks of one; state/main/daemon.json: f2cdb91a782c85f24783 |
| `unsafe` | `boot` | what the guest makes permanent is made permanent by QEMU: ['file=…/out/w/main/ondol/data |
| `slow` | `boot` | from the start of QEMU to a shell that answers, median of 7, TCG: 7314 ms, at most 700 ms (7385 8486 7462 7012 |
| `fat` | `four` | each needs at most 256 MiB: one 790 MiB, two 788 MiB, three 788 MiB, four 788 MiB |
| `alwaysmount` | `mount` | without --mount there is no channel for files, and without --net no network: {'ondol.ch0', 'ondol.ch1'} |
| `keeprunning` | `run` | SIGKILL of `ondol run` ends what it had started: exit code -9 |
| `hostenv` | `run` | nothing of the host's environment but TERM and LANG: USER=root |
| `eatkeys` | `pty` | the part `pty` came to its end: no b'bytes ([0-9a-f]+)\\r\\n' on the terminal in time: b'python3 /root/term.py |
| `nowinch` | `pty` | the part `pty` came to its end: no b'size 31 101\\r\\n' on the terminal in time: b'python3 /root/term.py winch |
| `mixed` | `run` | 1 MiB in and out again, standard error apart from it, and exit code 42: 1048593 bytes, 42, b'', 969 ms |
| `exitzero` | `run` | 1 MiB in and out again, standard error apart from it, and exit code 42: 1048576 bytes, 0, b'to the other one\n |
| `leaveraw` | `pty` | `exit 7`: the exit code is 7 and the terminal is as it was: exit code 7 |
| `looseJSON` | `frames` | a guest that says: a report that is not JSON: exit code 0, None, 0.1 s, ['x.png'], b'ondol: \xec\x95\x88\xec\x |
| `anytext` | `frames` | a guest that says: an escape sequence for the terminal: exit code 0, None, 0.1 s, ['x.png'], b'ondol: \xec\x95 |
| `anypath` | `frames` | a guest that says: a name that leads out: exit code 0, None, 0.1 s, ['x.png'], b'ondol: \xec\x95\x88\xec\xa0\x |
| `pngtext` | `cdr` | c.png has nothing in it but pixels: PNG: the chunks [b'IDAT', b'IEND', b'IHDR', b'tEXt'] |
| `pngtail` | `cdr` | c.png has nothing in it but pixels: PNG: 1 bytes behind its end |
| `pdfjs` | `cdr` | a.pdf has nothing in it but pixels: PDF: the name /OpenAction |
| `anyhello` | `frames` | a guest that begins with another magic: exit code 3, timeout |
| `notimeout` | `frames` | the part `frames` came to its end: `ondol quarantine …/out/w/in-c03a2ee4/a.pdf --out /tm |
| `perread` | `frames` | the part `frames` came to its end: `ondol quarantine …/out/w/in-96270844/a.pdf --out /tm |
| `nolimits` | `frames` | a guest that says: a width of 99999: exit code 0, None, 0.1 s, ['x.png'], b'ondol: \xec\x95\x88\xec\xa0\x84\xe |
| `anyorder` | `frames` | a guest that says: the second page first: exit code 0, None, 0.1 s, ['x-2.png', 'x.png'], b'ondol: \xec\x95\x8 |
| `anylength` | `frames` | a guest that says: a payload that is too short: exit code 0, None, 0.1 s, ['x.png'], b'ondol: \xec\x95\x88\xec |
| `anysize` | `odd` | too large.jpg: exit code 1 and no copy: 0, ondol: 안전한 사본을 만들었습니다. |
| `tellpath` | `odd` | 8 machines had no network, no shared folder, one disk that cannot be written, and never saw a path: it knows e |
| `attach` | `cdr` | a.pdf has nothing in it but pixels: PDF: how it ends: b'\nstartxref\n112540\n%%EOF\n%PDF-1.7\n%\xe2\xe3\xcf\xd |
| `softfail` | `frames` | the part `frames` came to its end: `quarantine --json` ended with 1 and printed b'{"result": "blocked", "reaso |
| `leavepart` | `bombs` | a page without end, --timeout 3: exit code 3, timeout, after 10.9 s, but there is ['bomb.pdf.part'] |
| `quarantinenet` | `odd` | 8 machines had no network, no shared folder, one disk that cannot be written, and never saw a path: network [' |
| `quarantinemount` | `odd` | 8 machines had no network, no shared folder, one disk that cannot be written, and never saw a path: channels { |
| `reuse` | `warm` | warm quarantine 1 uses the machine that waited, and it is gone: pid 15350, 231 MiB, first page after 4804.9611 |
| `boast` | `doctor` | `doctor` knows the mode, and why: kvm, fast, QEMU 8.2.2: /dev/kvm을 쓸 수 없어서 TCG로 돕니다. |
| `bashrc` | `install` | and nothing else |
| `sloppysnap` | `rewind` | everything is as it was at the first snapshot: line 3 is '/etc/made-here 100644 0:0 1 1798251339470166446 7f4c |
| `nosync` | `rewind` | a power cut right after `rewind first`: line 1 is 'database ok c65033ae4ebfd5792dbc2b7ccf57fbee1d0f2053f8a5f77 |
| `nofreeze` | `rewind` | snapshots while a database is being written: ['ok 10007 50 12000000\n', 'ok 10000 50 12000000\n', 'ok 10010 50 |
| `emptysnap` | `rewind` | the part `rewind` came to its end: `ondol run --instance main -- sh -c python3 /root/tree.py sum sh` ended wit |
| `survivors` | `rewind` | programs that ran are gone: exit code None |
| `slowrewind` | `rewind` | each of the 9 rewinds took less than 1 s: 30903 30621 30488 30415 30296 30419 30293 30407 30545 ms |
| `wrongrewind` | `rewind` | the part `rewind` came to its end: `ondol run --instance main -- sh -c python3 /root/tree.py sum sh` ended wit |
| `nocredit` | `run` | the part `run` came to its end: `ondol run --instance main -- sh -c echo fine sh` did not end within 120 s |
| `crlf` | `run` | 1 MiB in and out again, standard error apart from it, and exit code 42: 1044507 bytes, 42, b'to the other one\ |
| `nocgroup` | `inside` | its group may have 96 MiB of memory and no swap: max, max |
| `samenet` | `inside` | it has a network of its own with nothing in it: ['lo'] |
| `writable` | `inside` | and the only place it can write to: ['/', '/dev', '/dev/pts', '/proc', '/sys', '/sys/fs/cgroup', '/tmp', '/run |
| `rootworker` | `inside` | the process that opens the file is nobody and may do nothing: uid ['0'], {'CapInh': '0000000000000000', 'CapPr |
| `nofound` | `cdr` | and says that there was something |
| `blank` | `cdr` | a.pdf shows page 1: (255, 255, 255, 255) instead of (0, 255, 208) at 0.783, 0.052 |
| `noturn` | `cdr` | g.png shows page 1: 640 x 424 instead of 424 x 640 |
| `rawnames` | `cdr` | an archive with tricks in the names: 10.7 s, exit code 3, 'ondol: 안전하게 막고 격리실을 태웠습니다 (protocol).\n' |
| `noaslr` | `dist` | ASLR, 64 bits of it, NX, and nothing that can be written and run: 0x100 |
| `extradll` | `dist` | dist/ondol-win64 has what it should have: {'zlib1.dll'} |
| `othertool` | `dist` | g17w_attack.exe comes from the locked source |
| `otherscript` | `dist` | verify_windows_g17w.ps1 is the locked one |
| `otherkernel` | `dist` | kernel/ondol.elf is the one that was tested here |
| `goodwidth` | `frames` | a guest that says: a width of 99999: exit code 0, None, 0.1 s, ['x.png'], b'ondol: \xec\x95\x88\xec\xa0\x84\xe |
| `goodlength` | `frames` | a guest that says: a payload that is too short: exit code 0, None, 0.1 s, ['x.png'], b'ondol: \xec\x95\x88\xec |
| `goodhello` | `frames` | a guest that begins with version 2: exit code 3, timeout |
| `goodbody` | `escape` | a broken frame closes the channel of files: another magic: [False] |
| `noscript` | `cdr` | and says that there was something |
| `nolinks` | `escape` | nothing outside was touched |
| `norace` | `escape` | a folder that turns into a link and back, 0 times: 61878 reads inside, 0 refused, none outside |
| `shortpage` | `bombs` | a page without end: exit code 0, None, after 10.0 s, but there is ['bomb.pdf'] |
| `nobombs` | `bombs` | 1 GiB in 0 KiB: one file that is there sixteen times: exit code 0, None, after 12.9 s |
| `unlocked` | `rewind` | targets_v5/guest/tree.py does not match LOCKFILE_V5.sha256; G17-W PENDING_WINDOWS_RUNNER  in 0 s |
| `sample` | `dist` | targets_v5/windows/samples/points.h does not match LOCKFILE_V5.sha256; G17-W PENDING_WINDOWS_RUNNER  in 0 s |
| `yes` | `전부` | the part `boot` came to its end: `ondol status --instance main --json` printed b'' (exit 0, b'') |
| `pretender` | `전부` | the accelerator is tcg, and `status` says so: tcg, -accel [] |

**`g17w_attack.exe`**는 Wine 9.0에서 모형의 `ondol.exe`(`tests/v5/model/win/ondol.c`)를 상대로 돌렸다(`tests/v5/wine.sh`). 콘솔, 나눈 폴더, 파이프, 창, 등록의 검사 가운데 Wine이 못 하는 것(무결성 수준, 정션, 콘솔의 크기 바꾸기와 Ctrl+C, 다른 프로세스로 가는 `WM_DROPFILES`, 클라우드 표시)만 빼고 모두 통과했다.
고장 낸 20가지는 모두 떨어졌다.

| 이름 | 부분 | 떨어뜨린 검사 |
|---|---|---|
| `win:holdoutput` | `consoles` | ondol up: 6.6초, 종료 코드 0, 뒤에 남은 프로세스가 출력을 쥐고 있음  |
| `win:orphan` | `pipes` | 실행기가 죽으면 QEMU도 사라진다 |
| `win:openpipe` | `pipes` | DACL에는 이 사용자뿐이다: 1개 |
| `win:anyserver` | `pipes` | 가로챈 이름으로는 켜지 않는다: 0,  |
| `win:quarantinenet` | `drop` | 그 QEMU에는 네트워크도 나눈 폴더도 없고, 파일의 이름도 모른다: 1대 |
| `win:quarantinemount` | `drop` | 그 QEMU에는 네트워크도 나눈 폴더도 없고, 파일의 이름도 모른다: 1대 |
| `win:tellpath` | `drop` | 그 QEMU에는 네트워크도 나눈 폴더도 없고, 파일의 이름도 모른다: 1대 |
| `win:noburn` | `drop` | 끝나지 않는 PDF는 시간이 되면 태운다: 3, 18.2초 |
| `win:leavepart` | `drop` | 막은 것은 아무것도 남기지 않는다: 끝.pdf.part/문서.pdf/문서.pdf.part/사진.png/사진.png.part/쪽-2.png/쪽-3.png/쪽.png/쪽.png.part/폭탄.pdf.p |
| `win:blankwindow` | `drop` | 놓은 PDF의 첫 쪽이 보인다: 16336 ms, 색 1/12, Ondol Drop - 1/3 - 스크립트가 든 문서.pdf |
| `win:samepage` | `drop` | 쪽을 넘기고 돌아온다: 색 0/12 |
| `win:savesoriginal` | `drop` | 원본 옆에 안전한 사본이 생긴다: endless.pdf/스크립트가 든 문서 (안전).pdf/스크립트가 든 문서.pdf/위치가 든 사진.jpg/폭탄.zip/ |
| `win:overwrite` | `drop` | 두 번째는 다른 이름으로: endless.pdf/스크립트가 든 문서 (안전).pdf/스크립트가 든 문서.pdf/위치가 든 사진.jpg/폭탄.zip/ |
| `win:box` | `drop` | 놓은 PDF의 첫 쪽이 보인다: 65128 ms, 색 1/12, Ondol Drop |
| `win:crashonodd` | `drop` | 이상한 것을 놓아도 말로 알린다: C:\없는 폴더\없는 파일.pdf |
| `win:blocks` | `drop` | 그동안 창은 늘 대답했다: 72번 멈춤 |
| `win:pathtype` | `installs` | 사용자의 Path 끝에 폴더 하나: 0,  |
| `win:semicolon` | `installs` | uninstall: Path가 원래의 글자 그대로: 0 |
| `win:leavefolder` | `installs` | 만든 폴더도 없다 |
| `model:followlinks` | `shared` | 정션, 링크, 대체 스트림, 장치 이름, 끝의 점과 빈칸, 역슬래시: 140번 거절됨, 뚫림: DONE read 'plain.txt:hidden' 2903859d08f7b535aae9ac610923 |

**`verify_commercial.py`**는 가짜 검증기 열여덟 가지로 시험했다(`tests/v5/judge.py`): 마지막 줄만 `PASS`인 것, 종료 코드만 0인 것, G6의 배율이 1.49인 것, 게이트 하나가 빠진 것, G17-W를 `PASS`라고 하는 것, 두 번째에만 떨어지는 것까지 모두 옳게 판정했다.

### 처음에 빠져나간 것

검증기가 정말로 놓친 것은 다음과 같다. 모두 고친 뒤 다시 돌려 잡히는 것을 보았다.

| 이름 | 까닭 | 고친 것 |
|---|---|---|
| `checkthenopen` | 셋이 겹쳤다. 폴더와 링크를 바꾸는 사이가 길어서 경주가 드물었고, 바깥 파일에 하드 링크도 걸려 있어서 바깥 폴더로 나간 뒤에도 하드 링크를 막는 다른 방어가 가려 주었다. 심볼릭 링크와 정션의 시험도 같은 파일을 가리켰다 | `RENAME_EXCHANGE`로 1초에 십만 번 넘게 맞바꾼다. 바깥에 링크가 하나뿐인 파일을 따로 두고, 링크, 정션, `..`, 경주는 모두 그것을 노린다. Windows의 도구도 같다 |
| `farwrites` | 2^60 자리의 쓰기는 호스트의 파일시스템이 스스로 거절해서, 한도가 없어도 티가 안 났다 | 2^41도 묻는다 |
| `nofreeze` | 스냅샷을 뜨는 동안 고치는 DB가 작아서 찢어질 틈이 없었다 | 12 MB짜리 파일의 양 끝을 한 거래로 고친다 |
| `nojournal` | 디스크의 확정을 무시하는 QEMU 설정은 전원이 나가지 않으면 밖에서 안 보인다 | QEMU의 인자에 `cache=unsafe`, `no-flush=on`, `snapshot=on`이 없는지 본다(`unsafe`) |
| `pretender` | 실행기가 말한 `daemon_pid`를 그대로 믿고 죽였는데 그것이 검증기 자신이었다. 또 끝나지 않는 명령을 시한 없이 기다렸다. 둘 다 `PASS`는 아니지만 까닭을 말하지 못했다 | 그 사용자의 프로세스만 죽이고, 모든 기다림에 시한을 둔다 |
| 예열된 격리실 | 모형이 남의 연결을 받아 둔 채 닫지 않는 것을 새 검사를 넣고서야 알았다 | 예열된 쪽의 소켓도 `0600`이고 남에게 한 바이트도 안 주는지 본다 |

나머지는 고장 내는 도구의 잘못이었다: 고장이 나지 않는 고장(`goodhello`, `keeplog`, `tellpath`, `looseJSON`), 떨어뜨렸는데 다른 문구를 기다린 것(`sloppysnap`, `wrongrewind`, `softfail`, `notimeout`, `perread`, `abstract`, `tcp`, `leavepart`).
Windows 쪽에서는 `win:noburn`이 처음에 안 잡혔다. 실행기가 끝날 때 Job 객체가 QEMU를 대신 죽여서 고장이 아니었다. Job까지 풀어 놓으니 잡혔다. `win:pathtype`과 `win:semicolon`은 Wine의 새 사용자에게 `Path`가 아예 없어서 차이가 없었던 것이라, 시험 전에 `Path`를 만들어 준다.
`nobomb`(ZIP이 풀리는 크기를 세지 않음)은 목록에서 뺐다. 세지 않아도 `memory.max`가 그 프로세스를 죽여서 밖에서 보이는 결과가 같다. 막는 것이 두 겹이라는 뜻이다.
