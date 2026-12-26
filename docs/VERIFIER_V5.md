# verify_os_v5.py, verify_commercial.py, G17-W: 무엇을 어떻게 보나

v1~v4의 문서와 다른 것만 적는다. 규약은 [CONTRACT_V5.md](CONTRACT_V5.md), 감사 기록은 `REDTEAM_AUDIT_v5.md`. 잠근 뒤에는 검증기를 한 글자도 못 고친다.

## 쓰는 법
```
python3 verify_os_v5.py                   G16과 G17-L. 마지막 줄이 PASS면 종료 코드 0, FAIL이면 1
python3 verify_os_v5.py --only cdr,warm   개발 중 일부만. 잘 돼도 PASS라고 하지 않음(종료 코드 3)
        --gates G16  --seed HEX  --mkdist PATH  --dist DIR  --workdir DIR  --keep  --timeout-scale X (1보다 크면 PASS라고 하지 않음)
python3 verify_commercial.py              G18. 새로 복제한 저장소에서 v1~v5 검증기를 모두, 두 번 이어서
```
root로 돌린다. Ondol 자신은 날마다 다른 uid(61000 이상)의 보통 사용자로 돌고, 그 옆의 uid가 "남"이 된다. 호스트에 필요한 것: `qemu-system-x86_64`, `x86_64-w64-mingw32-gcc`(g17w_attack.exe를 다시 만들어 견줌).
Ondol을 만드는 일은 `mkdist` 하나에 맡기고, 결과를 사본으로 옮겨 쓴다. 사본의 `HOME`과 `TMPDIR`은 읽기 전용이다.
도는 내내 `Watch`가 그 사용자의 모든 프로세스를 `/proc`에서 본다: QEMU의 인자, 환경 변수, 연 파일, `VmRSS`. 한 부분이 끝날 때마다 남은 프로세스가 없어야 한다.

## 부분
| 게이트 | 부분 | 보는 것 |
|---|---|---|
| G16 | `boot` | 셸이 답할 때까지, 7번의 가운데 값. QEMU가 생긴 때는 `/proc/PID/stat`에서. 가속기는 QEMU의 인자로 확인하고 `status`의 말과 견줌 |
| | `four` | 네 대가 함께 돌며 저마다 다른 자료를 만들고, 서로의 것이 안 섞임. QEMU마다 RSS |
| | `rewind` | 파일 수백 개, 권한, 링크, 확장된 이름, SQLite를 바꾸고 지운 뒤 되돌림. 12 MB짜리 DB의 양 끝을 쉬지 않고 고치는 동안 찍은 스냅샷 넷도 한순간이어야 함. 1초 안, 모든 파일의 해시. 되돌린 뒤 스냅샷은 그대로이고 도는 프로그램은 사라짐. 껐다 켜도, 실행기를 죽여도 |
| | `warm` | 예열된 격리실: `first_frame_ms`와 밖에서 잰 전체 시간, 쓴 QEMU의 PID가 사라지고 새 것이 저절로 준비됨. 여러 파일이 한꺼번에 와도 한 기계에 파일 하나. 예열해 둔 것을 남이 가져갈 수 없음 |
| G17-L | `portable` | 351바이트짜리 경로(쉼표, 따옴표, `$`, 한글)에서 돌고, 폴더 밖에 파일도 소켓도 없음. 옮기고 베껴도 자료가 그대로 |
| | `ipc` | 소켓 `0600`, 파일 권한을 넘어온 남에게 한 바이트도 안 줌, 폴더의 모든 파일에서 토큰처럼 생긴 것을 찾음 |
| | `pty` | 셸 셋이 저마다의 크기, 크기 바꾸기, Ctrl+C, Ctrl+Z, 512바이트의 모든 값, 출력 2 MB, 끊긴 창, 죽은 기계 뒤의 터미널 |
| | `run` | 1 MiB 양방향, 종료 코드, 시그널, 섞이지 않는 표준 오류, 느린 독자와 메모리, 인자 그대로 |
| | `mount` | 양쪽에서 만들고 고친 파일, `tcc` 컴파일, `git`, `sqlite3`, 긴 이름과 한글. `--mount`가 없으면 CH1도 없음 |
| | `escape` | 게스트 프로그램의 탈출 21가지. 그다음 QEMU 자리에 `evil_qemu.py`를 놓고 규약을 어기는 게스트 118가지, 손잡이 2만 개, 링크와 폴더가 서로 바뀌는(`RENAME_EXCHANGE`) 경주 8초, 깨진 프레임 |
| | `cdr` | PDF, JPEG, PNG, WebP, ZIP 열네 가지. 결과는 검증기가 쓴 엄한 파서로 읽고(모르는 것이 하나라도 있으면 실패) 화소를 원래의 그림과 견줌 |
| | `odd` | 못 여는 것 일곱, 1바이트 넘친 것, 파일이 아닌 것 셋, 없는 것, 못 쓰는 자리 |
| | `bombs` | 끝나지 않는 쪽 둘, 부푸는 그림 둘, ZIP 폭탄 여섯. 도중에 죽인 명령 셋 |
| | `frames` | 규약을 어긴 CH2의 답 67가지, 거짓 인사, 말 없는 게스트, 조금씩 말하는 게스트 |
| | `inside` | 보통 기계에서 `ondol-cdr --stdio`를 돌려 푸는 프로세스의 uid, 권한, cgroup, 네트워크, 마운트, 연 파일을 봄. 나오는 것이 픽셀과 보고뿐인지도 |
| | `dist` | Windows 꾸러미의 파일 목록과 ZIP, PE의 가져오기와 보호 표시, 공격 도구를 다시 만들어 바이트가 같은지, 안내문, HostFS의 소스 |
| | `install`, `doctor` | 등록과 되돌리기, 남의 파일은 그대로. 가속기와 까닭을 정직하게 말함 |

`table`로 시작하는 줄은 최종 보고의 표에 쓰는 수치다.

`cdr`, `odd`, `bombs`는 끝날 때마다 그동안 본 모든 검역 기계의 인자, 환경 변수, 연 파일을 확인한다.

## G17-W
Windows에서 `powershell -ExecutionPolicy Bypass -File verify_windows_g17w.ps1`. 하는 일은 모두 `g17w_attack.exe`(소스는 `targets_v5/windows/g17w_attack.c`)에 있고, 스크립트는 QEMU를 준비하고 결과를 `g17w-report.txt`에 남긴다.
도구는 먼저 **자기 자신을 시험한다**: 콘솔, 정션, 심볼릭 링크, 하드 링크, 대체 스트림, 열린 파이프와 닫힌 파이프, 낮은 무결성, 다른 프로세스의 창에 파일 놓기, 그림 읽기가 이 기계에서 정말 되는지. 안 되면 나머지를 하지 않고 `FAIL`이나 `INCOMPLETE`이다.
Windows 11(빌드 22000 이상)이 아니거나 못 한 시험이 있으면 `PASS`라고 하지 않는다. Linux의 검증기들은 늘 `G17-W PENDING_WINDOWS_RUNNER`라고 적는다.

## G18
`verify_commercial.py`는 다섯 잠금 파일을 확인하고, 지금 커밋을 새 폴더에 복제해 v1~v5 검증기를 차례로 돌리는 일을 두 번 한다. 커밋하지 않은 것은 시험에 들어가지 않는다.
검증기의 종료 코드만 믿지 않고 마지막 줄, 게이트마다의 말, `FAIL`로 시작하는 줄, G6의 배율(1.5배 이상)까지 로그에서 다시 본다. 한 번이라도 떨어지면 거기서 끝이고, 다시 해 보지 않는다. 판정은 `LINUX_STAGE_PASS`까지다.

## 검증기의 검증
- `tests/v5/model/`: 파이썬으로 쓴 Ondol v5의 모형. 손님은 우분투 커널과 `agent.py`이고 Ondol과 나누는 줄이 없다. 느려서 `--timeout-scale 10`으로 모든 부분을 통과한다(판정은 아님).
  ```
  python3 verify_os_v5.py --mkdist tests/v5/model/mkdist --dist /tmp/model --timeout-scale 10
  ```
- `python3 tests/v5/sabotage.py`: 모형을 한 군데씩 고장 내면 저마다 노린 검사에서 떨어진다.
- `tests/v5/wine.sh`: 공격 도구를 Wine에서 돌려 본다. `model/win/ondol.c`가 `ondol.exe`의 자리에 있다. Wine에는 무결성 수준, 정션, 심볼릭 링크, 콘솔 크기 바꾸기가 없어서 그 부분은 실제 Windows에서만 확인된다.
