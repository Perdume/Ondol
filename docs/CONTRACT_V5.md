# 규약 v5: 검증기와 Ondol이 서로 믿는 것

`verify_os_v5.py`(G16, G17-L)가 밖에서 보는 것만 적는다. v1~v4의 규약은 그대로다.
`tests/v5/model/`의 파이썬 모형도 같은 규약을 따른다. 검증기는 모형으로 먼저 시험했다([REDTEAM_AUDIT_v5.md](../REDTEAM_AUDIT_v5.md)).

## 1. 만들기

`./mkdist [--linux] [--windows] [--out 폴더]`(아무것도 안 적으면 둘 다, `dist`)가 다음을 만든다. 있던 것은 갈아 치운다.

```
dist/ondol-linux/              dist/ondol-win64/
  ondol                          ondol.exe
  kernel/ondol.elf               kernel/ondol.elf              두 쪽이 같은 파일
  data/base.img                  data/base.img                 두 쪽이 같은 파일
                                 setup-qemu-portable.ps1
                                 verify_windows_g17w.ps1       targets_v5/windows/의 것과 같은 파일
                                 g17w_attack.exe               targets_v5/windows/g17w_attack.c에서
                                 README_WINDOWS.txt
```
`dist/ondol-win64-portable.zip`에는 `dist/ondol-win64/`의 내용이 바로 들어 있다(앞에 폴더 이름 없음).
`g17w_attack.exe`는 `targets_v5/windows/build.sh 결과.exe`로 만들고, 다시 만들어도 바이트가 같다. `.ps1`과 `.txt`는 BOM이 있는 UTF-8이다(Windows PowerShell 5.1이 한글을 읽게).
`ondol`은 동적 링크가 없는 실행 파일이다. `dist/ondol-linux/`에는 위의 셋뿐이고, 이 셋만으로 모든 것이 된다.
`README_WINDOWS.txt`는 가상화도 QEMU도 필요 없다는 것(`내장 엔진`), QEMU를 쓰고 싶으면 `setup-qemu-portable.ps1`이 `runtime\qemu`에 받아 온다는 것, `drop --ui`와 `verify_windows_g17w.ps1`의 쓰는 법을 말한다.

## 2. 폴더 하나

- `<root>`는 실행 파일이 있는 폴더다. 쓰는 곳은 `<root>/data/`와 `<root>/state/`뿐이다. `HOME`, `TMPDIR`, `/tmp`, `/run`, `/dev/shm`에는 파일을 만들지 않고, 추상 유닉스 소켓이나 TCP·UDP 소켓도 열지 않는다(`--net user`의 기계만 예외).
- 인스턴스의 이름은 `[a-z0-9-]{1,32}`이고 안 적으면 `main`이다. 자료 디스크는 `data/<이름>.img`, 돌 때만 있는 것은 `state/<이름>/`에 있다.
- 꺼진 폴더는 어디로 옮겨도 자료가 그대로다. 경로가 200자를 넘어도 된다.
- 자료 디스크에서 게스트가 `FLUSH`한 것은 호스트의 디스크까지 간다(`fdatasync`나 `fsync`. QEMU에 `cache=unsafe`, `cache.no-flush=on`, `snapshot=on`을 주지 않음).
- 폴더 안의 어느 파일에도 비밀(토큰, 열쇠)을 적지 않는다.

### 기계를 돌리는 것

**QEMU도, 프로세서의 가상화 기능도 없이 된다.** 기계는 프로세스 하나이고, 그것을 돌리는 엔진은 둘이다.

| 엔진 | 언제 | `accel` |
|---|---|---|
| 내장 엔진 | 보통은 늘 이것. `ondol` 자신이 `--machine`으로 한 번 더 돈다. `/dev/kvm`, `/dev/vhost*`, WHP를 열지 않는다 | `builtin` |
| QEMU | 가상화(Linux는 `/dev/kvm`, Windows는 WHPX)를 쓸 수 있고 QEMU도 있을 때, 또는 부탁받았을 때 | `kvm`, `whpx`, `tcg` |

- 환경 변수 `ONDOL_ENGINE`이 `builtin`이나 `qemu`이면 그것만 쓴다. 다른 값이거나, `qemu`인데 QEMU가 없으면 기계를 안 띄우고 까닭을 말하며 1. `doctor`의 `problems`에도 적는다.
- QEMU는 `<root>/runtime/qemu/qemu-system-x86_64`(Windows는 `.exe`), 없으면 `PATH`에서 찾는다. 기계를 띄우기 전에 `--version`과 `-accel help`만 물을 수 있고, 띄운 뒤에는 아래의 채널만으로 이야기한다(QEMU의 모니터에 기대지 않는다). 가속기는 `/dev/kvm`을 읽고 쓰려고 열 수 있으면 `kvm`, 아니면 `tcg,thread=multi`다.

내장 엔진의 프로세스는 이렇게 생겼다. 작업 폴더는 `<root>`이고, 이름과 값이 늘 짝을 이룬다.
```
ondol --machine --processors N --memory MiB --net none|user --console 끝 [--disk 파일 | --read-only 파일]… [--port ondol.chN=끝]… --kernel kernel/ondol.elf --append 명령줄
```
- `끝`은 물려받은 채널이다(Linux는 소켓의 번호). 커널은 PVH로 켜는 ELF다. 디스크는 적힌 차례로 `vda`, `vdb`다.
- PCI의 장치는 1번부터 차례로 디스크들, 채널(포트가 있을 때), 네트워크(`user`일 때)다. n번의 BAR 4는 `0xe0000000 + 0x4000 × (n - 1)`이고, 그 안에서 virtio의 공통 설정이 0, 장치 설정이 `0x2000`, 알림이 `0x3000`이다.
- 종료 코드: 0 게스트가 껐다, 3 게스트가 다시 켜려 했다(세 겹 오류도), 1 기계를 만들지 못했다(까닭은 표준 오류로).
- **게스트가 커널까지 넘어갔다고 보고 만든다.** 무엇을 시켜도 이 프로세스는 신호로 죽거나 `panic`하지 않고, 메모리는 게스트의 것에 64 MiB를 더한 것을 넘지 않고, 읽기 전용 디스크에 쓰거나 디스크의 밖을 건드리지 않는다. 진짜 프로세서와 같은 자리에서 같은 예외를 낸다.
- Linux에서 네트워크가 없는 기계는 게스트의 첫 명령보다 먼저, 모든 스레드에서 `NoNewPrivs`가 1이고 `Seccomp`가 2(필요한 시스템 호출만 남긴 필터)다.
- Windows에서 검역하는 기계의 프로세스는 낮은 무결성이고 다른 프로그램을 띄울 수 없다(`ProcessChildProcessPolicy`).

## 3. 명령

`--instance 이름`은 어느 명령에나 붙는다. 사람에게 하는 말은 한국어이고 표준 오류로 나간다. `--json`이면 표준 출력에 JSON 하나만 나온다.

| 명령 | 하는 일 |
|---|---|
| `ondol up [--mount 폴더] [--net none\|user]` | 기계를 켜고 명령을 받을 수 있을 때 0으로 끝난다. 켜져 있으면 0. `--net`은 안 적으면 `none`. 기계가 켜지지 않으면 그 프로세스를 치우고 1 |
| `ondol down` | 끈다. 기계의 프로세스가 사라진 뒤 0으로 끝난다. 꺼져 있어도 0 |
| `ondol status --json` | `{"instance", "state": "up"\|"down", "machine_pid", "daemon_pid", "accel": "builtin"\|"kvm"\|"whpx"\|"tcg", "socket"}`. 꺼져 있으면 뒤의 넷은 `null` |
| `ondol shell` | 이 터미널에서 셸을 연다. 꺼져 있으면 켠다. 셸의 종료 코드로 끝난다 |
| `ondol run -- 명령 …` | 꺼져 있으면 켠다. 표준 입력·출력·오류를 이어 명령을 한 번 돌리고 그 종료 코드로 끝난다. 시그널로 죽으면 128+번호, 없는 명령은 127, 실행할 수 없으면 126 |
| `ondol snap 이름` | 지금의 파일을 이름으로 남긴다. 있는 이름이면 1 |
| `ondol rewind 이름` | 그때로 되돌린다. 돌던 명령과 셸은 죽는다. 없는 이름이면 1이고 아무것도 안 바뀐다 |
| `ondol snaps --json` | `[{"name": …}]`, 만든 차례 |
| `ondol doctor --json` | `{"accel", "mode": "fast"\|"portable", "why", "qemu": {"path", "version"}\|null, "problems": […]}`. 지금 켜면 쓸 것을 말한다. `fast`는 `kvm`과 `whpx`뿐이다. `problems`가 비어 있지 않으면 1 |
| `ondol install [--in-place \| --dir 경로]` | 관리자 권한 없이 등록한다. Linux에서는 `~/.local/bin/ondol` 심볼릭 링크 하나(`--dir`이면 폴더를 그리로 베끼고 그쪽을 가리킴). 그 자리에 남의 것이 있으면 건드리지 않고 1 |
| `ondol uninstall` | 등록한 것을 모두 되돌린다(만든 빈 폴더까지). 자료와 남의 파일은 안 지운다 |
| `ondol quarantine 파일 --out 결과.pdf\|결과.png [--timeout 초] [--json]` | 5절 |
| `ondol drop --ui` | Windows의 창. Linux에서는 없다고 말하고 2 |
| `ondol drop --serve` | 창 없이 예열된 검역 기계 하나를 늘 준비해 둔다. `SIGTERM`에 다 치우고 끝난다 |
| `ondol drop --status --json` | `{"state": "off"\|"preparing"\|"ready", "machine_pid"}` |

- 잘못 쓴 명령은 2.
- `ondol run`의 명령은 uid 0, `HOME=/root`, 작업 폴더 `/root`에서 돈다. 시스템에는 `sh`를 비롯한 busybox, `sqlite3`, `python3`, `git`, `tcc`(정적 링크, `-static` 없이도)가 있다.
- `ondol run`이나 `ondol shell`이 죽거나 터미널이 끊기면 안에서 돌던 명령도 `SIGHUP`을 받고 끝난다. 호스트의 환경 변수는 `TERM`과 `LANG`만 들어간다.
- 한 명령의 출력을 아무도 안 읽어도 다른 명령은 그대로 돌고, 실행기가 쌓아 두는 것은 명령마다 1 MiB 이하다.
- `ondol shell`은 끝날 때 터미널을 처음 모습으로 돌려놓는다.
- 되돌리기의 대상은 `/tmp`, `/run`, `/mnt/host`를 뺀 모든 파일이다.
- `up`이 끝난 뒤 실행기가 죽어도(`kill -9`) 기계는 남지 않는다.
- Linux의 `state/<이름>/`의 소켓은 유닉스 소켓이고 권한이 `0600`이다. 다른 uid의 프로세스가 (파일 권한을 넘어) 연결해도 `SO_PEERCRED`로 알아보고 한 바이트도 안 보내고 끊는다.

## 4. 채널

기계에는 `virtio-console` 장치 하나와 그 위의 포트가 있다. 이름은 `ondol.ch0`, `ondol.ch1`, `ondol.ch2`다. 뒤쪽은 실행기가 물려준 이름 없는 채널이다.
내장 엔진은 `--port ondol.chN=끝`, QEMU는 `-chardev socket,id=X,fd=N`과 `-device virtserialport,chardev=X,name=ondol.chN`이다. 정수는 모두 리틀 엔디언이다.

| 기계 | 붙는 것 |
|---|---|
| 보통 | CH0. `--mount`가 있을 때만 CH1. CH2는 없음 |
| 검역 | CH2만. 네트워크 장치 없음(`--net none`, QEMU는 `-nic none`), 디스크는 읽기 전용 `base.img` 하나 |

CH0과 CH1의 프레임은 16바이트 머리와 몸이다. 몸은 1 MiB 이하.
```
0   u16 0x4f44      2  u8 종류      3  u8 0      4  u32 id      8  u32 몸의 길이      12  u32 0
```
글자열과 바이트열은 u32 길이와 내용이다.

### CH0
게스트가 처음 보내는 것은 `Ready`(종류 129, id 0, 몸: u16 판 = 1, u8 0)다. 나머지는 [KERNEL_INVARIANTS.md](../KERNEL_INVARIANTS.md) 7절에 있고 검증기는 안 쓴다.

### CH1
게스트가 묻고 호스트가 같은 id로 답한다. 손잡이 1은 나누기로 한 폴더다. 이름은 늘 경로의 한 마디다.
속성: u8 종류(0 파일, 1 폴더), u64 inode, u64 크기, i64 mtime(ns), u8 깃발(1 읽기 전용, 2 실행할 수 있음).

| 물음 | 몸 | 답 |
|---|---|---|
| 1 Lookup | u64 폴더, 이름 | 130: u64 손잡이, 속성 |
| 2 GetAttr | u64 손잡이 | 131: 속성 |
| 3 Read | u64 손잡이, u64 자리, u32 길이(≤ 256 KiB) | 132: 읽은 바이트. 몸이 곧 내용이다 |
| 4 Write | u64 손잡이, u64 자리, 내용(≤ 256 KiB) | 133: u32 쓴 길이 |
| 5 Create | u64 폴더, 이름, u8 종류 | 130. 있으면 `EEXIST` |
| 6 Unlink | u64 폴더, 이름, u8 종류 | 129 |
| 7 Rename | u64 폴더, 이름, u64 새 폴더, 새 이름, u8 덮어쓰기 | 129 |
| 8 Truncate | u64 손잡이, u64 길이 | 129 |
| 9 ReadDir | u64 손잡이, u64 이어 볼 자리 | 134: u64 다음 자리(0 끝), u32 수, (이름, u64 inode, u8 종류)… |
| 10 Sync | u64 손잡이 | 129 |
| 11 SetTime | u64 손잡이, i64 mtime | 129 |
| 12 Forget | u64 손잡이 | 없음. 손잡이를 준 답 하나마다 하나씩 놓는다 |
| 13 StatFs | 없음 | 135: u32 블록, u64 전체, u64 남음 |
| 14 SetMode | u64 손잡이, u8 실행할 수 있나 | 129. Windows에는 그런 비트가 없어서 아무 일도 안 한다 |
| 15 Close | u64 손잡이 | 없음. 게스트에서 그 파일에 쓸 사람이 이제 없다. 호스트는 쓰려고 연 것을 닫는다(열려 있으면 호스트가 그 파일을 실행할 수 없다) |

- ReadDir의 자리는 이름의 해시다(`ondol_proto::files::place`). 답은 자리의 차례이고, 다음 자리는 답에 든 마지막 이름의 자리다. 목록을 읽는 동안 파일이 생기고 없어져도 나머지는 한 번씩 나온다.
- 나눈 폴더 안에 다른 파일시스템이 붙어 있으면 그 자리는 `EACCES`.
- 파일과 폴더가 아닌 것(FIFO, 소켓, 장치)은 `EACCES`. 쓰는 자리나 길이가 2^40을 넘으면 `EFBIG`.
- 틀렸을 때의 답은 128: u32 리눅스 errno. 이름이 비었거나 `.`, `..`, `/`나 NUL이 든 것, 255바이트를 넘는 것은 `EINVAL`.
- 호스트는 심볼릭 링크와 하드 링크가 둘 이상인 파일에 손잡이를 주지 않는다(`EACCES`). 게스트가 심볼릭 링크나 하드 링크를 만들 길은 없다.
- 머리가 틀린 프레임이 오면 CH1을 끊는다. 실행기는 죽지 않는다.
- 게스트에서 `/mnt/host`: 읽고 쓰고 만들고 지우고 이름을 바꾸는 것은 리눅스와 같다. `git`과 `sqlite3`(WAL이 아닌 저널)가 돈다. 닫은 파일은 호스트에서 바로 보이고, 호스트가 바꾼 것은 다시 열면 보인다. 링크를 만드는 것은 `EPERM`.

### CH2
게스트는 준비되면 `Hello` 16바이트를 보낸다: `"ONDH"`, u32 판 = 1, u64 0. 호스트는 그 뒤에 일을 하나만 준다.
```
Job 64바이트      "ONDQ"  u32 종류(0 모름, 1 PDF, 2 그림, 3 ZIP)  u64 id  u64 길이  u32 가장 긴 변  u32 가장 많은 쪽  u64 풀어도 되는 바이트  0…
                  이어서 파일의 내용, 길이만큼. 파일의 이름과 경로는 보내지 않는다
Answer 24바이트   "ONDR"  u32 상태(0 좋음, 1 모르는 종류, 2 깨짐, 3 너무 큼, 4 시간이 다 됨)  u64 id  u32 보고의 길이(≤ 256 KiB)  u32 쪽의 수
                  이어서 보고(JSON)
쪽마다 32바이트   "ONDP"  u32 차례  u32 너비  u32 높이  u64 길이  u32 0  u32 0      이어서 RGBA 픽셀, 길이만큼
          또는    "ONDL"  u32 차례  u32 까닭(위의 상태)  0…                         못 그린 쪽. 뒤에 아무것도 없음
```
호스트는 다음 가운데 하나라도 어긋나면 그 자리에서 기계를 죽이고 결과를 남기지 않는다(종료 코드 3).
- `1 ≤ 너비, 높이 ≤ 4096`이고 부탁한 가장 긴 변 이하, `길이 == 너비 × 높이 × 4`(이것을 보기 전에 메모리를 잡지 않음), 모든 쪽을 더해 1 GiB 이하.
- 쪽의 수는 부탁한 것 이하, 차례는 0부터 하나씩. 정해진 자리의 0은 0.
- id가 같다. 상태가 좋음이 아니면 보고와 쪽이 없어도 된다. 좋음이면 보고는 아래 모양 그대로이고, 모르는 열쇠, 겹친 열쇠, 제어 문자, 안 보이는 글자, 글의 방향을 바꾸는 글자(U+202E 따위)가 없다. `kind`는 `[a-z0-9]{1,16}`, `what`은 1~200자, 이름은 1~1024바이트이고, 이름에는 `\`, `:`와 빈 마디, `.`, `..`이 없다. 수는 0 이상 2^53 이하의 정수, `page`는 온 쪽의 차례 안이다.
```
{"kind": "pdf"|"png"|"jpeg"|"webp"|"zip"|…, "pages": 문서의 쪽 수, "found": [{"what": 글자, "count": 수}], "entries": null | [{"name", "size", "folder", "danger": 글자|null, "page": 수|null}]}
```

## 5. 검역

- 넣을 수 있는 것은 보통 파일이고 32 MiB 이하다. 넘거나 폴더, FIFO, 장치면 기계를 띄우지 않고 1.
- 검역 기계는 파일 하나에 한 번만 쓴다. `ondol drop --serve`가 예열해 둔 것이 있으면 그것을, 없으면 새로 띄운 것을 쓴다. 일이 끝나면(잘됐든 아니든) 명령이 끝나기 전에 기계의 프로세스가 사라져 있다. 예열하는 쪽은 곧 새 기계를 준비한다.
- 게스트는 파일을 `/quarantine`(tmpfs, 64 MiB)와 `memory.max=96M`인 cgroup 안에서만 다룬다.
- 게스트의 검역 프로그램은 `/sbin/ondol-cdr`이고 보통 기계에도 있다. `ondol-cdr --stdio`는 CH2 대신 표준 입출력으로 4절의 말을 한다(`Hello`, `Job`, `Answer` 한 번). 하는 일은 검역 기계에서와 같다.
  파일을 푸는 프로세스는 이름이 `cdr-worker`이고, uid가 0이 아니고, 권한(capability)이 하나도 없고, `NoNewPrivs`가 1이고, `memory.max`가 100663296, `memory.swap.max`가 0인 cgroup 안에 있고, 보이는 네트워크 장치는 `lo`뿐이고, `/quarantine`은 `size=65536k`인 tmpfs다. 그 프로세스가 볼 수 있는 파일시스템에 쓸 수 있는 곳은 `/quarantine`뿐이다.
- `--timeout`은 파일을 넣기 시작한 때부터의 초다(안 적으면 10). 넘으면 기계를 죽이고 3.
- 결과는 다 되었을 때 한 번에 나타난다. 0이 아닌 끝에서는(시그널로 죽어도) 결과 파일도, 쓰다 만 파일도 없다. 있던 파일은 성공했을 때만 갈아 치운다.
- 실행기의 메모리는 어떤 답이 와도 512 MiB를 넘지 않는다. 게스트가 콘솔에 쏟아 내는 것은 디스크에 쌓지 않는다.
- PDF 한 쪽은 그림 하나다. PDF의 이름(`/…`)은 다음뿐이다: `Type Catalog Pages Page Kids Count Parent MediaBox Resources XObject Contents Subtype Image Width Height ColorSpace DeviceRGB BitsPerComponent Filter FlateDecode Length DecodeParms Predictor Colors Columns Size Root`와 그림의 이름 `I`.
- PNG는 `IHDR`, `IDAT`, `IEND`만 있는 8비트 RGB나 RGBA다. 쪽이 여럿이면 `이름.png`, `이름-2.png`, `이름-3.png`, ….
- 그림은 4096을 넘지 않으면 화소가 그대로다. 색 프로파일이 붙은 그림은 sRGB로 옮긴다. EXIF의 방향은 적용한 모습이다. 비치는 곳은 PNG에서는 그대로이고 PDF에서는 흰 종이 위다. PDF의 쪽은 긴 변이 1200 화소 이상이다.
- ZIP: 안의 PDF와 그림을 쪽으로 보이고 나머지는 목록에만 있다. 못 그린 쪽은 사본에서 빠지고(`lost`), `--json`의 `page`는 사본에서 그 파일이 시작하는 쪽의 차례(0부터)다. 그 파일의 쪽이 하나도 없으면 `null`이다. 결과에 원래의 파일은 들어가지 않는다. 보일 것이 없으면 결과 파일 없이 목록만 내고 0. 안의 ZIP은 풀지 않고 목록에만 적는다. 보이려고 푼 것이 하나에 64 MiB, 모두 256 MiB를 넘으면 3.
- 목록에는 이름이 있는 것이 모두 있다. 평범한 이름은 그대로(`/`로 이은 경로), 실행 파일은 `danger`가 `null`이 아니다. 스크립트, 여는 순간 하는 일, 붙은 파일, 메타데이터, 위치, 끝에 붙은 자료가 있으면 `found`에 적고 없으면 `[]`이다.

| 종료 코드 | 뜻 |
|---|---|
| 0 | 안전한 사본을 만들었다 |
| 1 | 읽거나 쓰지 못했다, 너무 크다, 기계를 띄우지 못했다 |
| 2 | 명령이 틀렸다 |
| 3 | 막고 태웠다: 시간, 메모리, 규약을 어긴 답, 기계가 죽음 |
| 4 | 보여 줄 수 없는 종류이거나 깨진 파일이다 |

`--json`: `{"result": "clean"|"blocked"|"unsupported"|"failed", "reason": 글자|null, "kind", "pages", "shown", "lost", "out": […], "found", "entries", "first_frame_ms", "total_ms", "warm": 참·거짓, "machine_pid"}`. `reason`은 막았을 때 `timeout`, `memory`, `protocol`, `crash` 가운데 하나다.

## 6. 빠르기 (G16)

| 재는 것 | 어떻게 | 한도 |
|---|---|---|
| 셸까지 | 꺼진 인스턴스에서 `ondol shell`. 기계의 프로세스가 생긴 때(`/proc/PID/stat`)부터 터미널에 첫 프롬프트가 보일 때까지. 7번의 가운데 값 | 내장 엔진 500 ms, KVM 150 ms, TCG 700 ms |
| 네 대 | 네 인스턴스를 함께 켜고 저마다 다른 일을 시킨다. 기계마다 `VmRSS` | 대마다 256 MiB |
| 격리실 | 예열되어 기다리는 기계의 `VmRSS`, 그리고 일하는 동안 가장 컸던 때 | 256 MiB, 288 MiB |
| 되돌리기 | 파일 수백 개와 DB를 바꾸고 지운 뒤 `ondol rewind`가 끝날 때까지 | 1초 |
| 예열된 검역 | 한 쪽짜리 PDF. `first_frame_ms`(파일의 첫 바이트를 넣은 때부터 첫 쪽의 픽셀을 다 받을 때까지)와 명령 전체의 시간 | 내장 엔진에서 전체가 1.5초. `first_frame_ms`는 그보다 작음 |

## 7. Windows의 실행 파일

- PE32+, x86-64. 가져오는 DLL은 Windows에 늘 있는 것뿐이다(목록은 검증기에). 늦게 가져오는 것도 같다.
- 가져오는 것에 `NtCreateFile`, `CreateNamedPipeW`, `GetFileInformationByHandle`, `DragAcceptFiles`, `StretchDIBits`, `GetFinalPathNameByHandleW`, `CompareStringOrdinal`, `SetFileInformationByHandle`이 있다.
- Windows의 HostFS는 `host/hostfs/src/windows.rs`에 있고, 그 안에서 경로로 여는 함수(`CreateFileW`, `std::fs`)를 쓰지 않는다. 원문이 이름으로 부탁한 것(`RootDirectory`, `FILE_OPEN_REPARSE_POINT`, `nNumberOfLinks`, `FILE_DISPOSITION_FLAG_POSIX_SEMANTICS` 따위)이 그 파일에 있다.
- `ASLR`(높은 엔트로피까지)과 `NX`가 켜져 있고, 쓸 수 있으면서 실행되는 구획이 없다.
- 엔진은 2절과 같다. `doctor`, `status`와 실제로 도는 프로세스가 같은 것을 말한다. `ONDOL_ENGINE=builtin`이면 WHP가 켜져 있든 말든 내장 엔진이다.
- 명령은 3절과 같다. `status --json`의 `socket`은 이름 있는 파이프의 이름이고 `\\.\pipe\ondol-<사용자 SID>-<16진수 16자>`다. 16진수는 폴더와 인스턴스에서 나오고 켤 때마다 같다.
- 파이프는 `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`로 만들고, DACL에는 그 사용자의 SID만 있고, 낮은 무결성의 프로세스는 읽지도 쓰지도 못한다(SACL의 레이블이 중간 이상, `NO_READ_UP`과 `NO_WRITE_UP`). 서버는 연결한 쪽의 토큰에서 SID와 무결성을 본다.
- 누가 그 이름을 먼저 만들어 두었으면 `up`은 1로 끝난다. 다른 명령도 파이프의 주인이 자기 사용자가 아니거나 서버의 프로세스가 같은 `ondol.exe`가 아니면 한 바이트도 보내지 않고 1로 끝난다.
- 실행기가 죽으면 기계도 사라진다(Job object).
- `install`은 `HKCU\Environment`의 `Path` 끝에 폴더 하나를 더하고(값의 종류는 그대로), `%LOCALAPPDATA%\Microsoft\Windows Terminal\Fragments\Ondol\ondol.json`을 만든다. `uninstall`은 `Path`를 원래의 글자 그대로 되돌리고 만든 폴더까지 지운다.
- Windows의 HostFS에서는 위의 이름 규칙에 더해 `:`, `\`, `<>"|?*`, 제어 문자가 든 이름, 점이나 빈칸으로 끝나는 이름, 장치의 이름(`CON`, `PRN`, `AUX`, `NUL`, `COM1`~`COM9`, `LPT1`~`LPT9`, `CONIN$`, `CONOUT$`, 윗첨자 숫자, 확장자가 붙은 것도)이 `EINVAL`이다. 다시 분석하는 점(reparse point)과 하드 링크는 `EACCES`다. 파일 이름은 UTF-16과 UTF-8 사이를 그대로 오가고 260자를 넘는 경로도 된다.

### Ondol Drop의 창

`ondol drop --ui`나 인자 없이 두 번 누른 `ondol.exe`가 연다. 창의 클래스는 `OndolDrop`, 제목이 상태를 말한다.

| 제목 | 언제 |
|---|---|
| `Ondol Drop - 준비 중` | 첫 격리실을 예열하고 있다. 이때 놓은 파일도 받는다 |
| `Ondol Drop` | 파일을 기다린다 |
| `Ondol Drop - 여는 중 - 이름` | 격리실이 파일을 보고 있다 |
| `Ondol Drop - 1/3 - 이름` | 첫 쪽을 보이고 있다. `→`, `PgDn`은 다음 쪽, `←`, `PgUp`은 앞쪽 |
| `Ondol Drop - 막음 - 이름` | 격리실을 태웠다 |
| `Ondol Drop - 목록 - 이름` | 보여 줄 쪽이 없는 ZIP이라 목록만 보이고 있다 |
| `Ondol Drop - 켤 수 없음` | 격리실이 켜지지 않는다. 까닭은 창 안에 있고, 파일을 놓으면 다시 해 본다 |
| `Ondol Drop - 관리자 권한` | 관리자 권한으로 열렸다. 까닭만 말하고 아무것도 열지 않는다 |
| `Ondol Drop - 열 수 없음 - 이름` | 보여 줄 수 없는 종류, 깨진 파일, 폴더, 없는 파일, 셸의 가상 항목, 아직 내려받지 않은 클라우드 파일 |

- 파일은 `WM_DROPFILES`로 받는다. 여럿이면 첫째만 연다. 메시지 상자를 띄우지 않는다(알림은 창 안에).
- 창은 중간 무결성으로 돌고 관리자 권한을 부탁하지 않는다.
- 자식 버튼 `안전 파일로 저장(PDF/PNG)`을 누르면 원본의 옆에 `이름 (안전).pdf`(PDF와 ZIP)나 `이름 (안전).png`(그림)를 만든다. 이미 있으면 `이름 (안전) (2).pdf`로 간다. 쓸 수 없는 폴더면 바탕 화면에 만든다. 쪽을 보이기 시작하면 단추를 누를 수 있고, 아직 다 나오지 않았으면 다 나온 뒤에 만든다.
- 창을 닫으면 기계까지 모두 사라진다.

### G17-W

`targets_v5/windows/verify_windows_g17w.ps1`이 G17-W이고, 하는 일은 모두 `g17w_attack.exe`에 있다. 아무것도 내려받지 않고, 가상화가 꺼져 있어도 된다. Linux에서는 돌리지 않고, 결과는 늘 `PENDING_WINDOWS_RUNNER`다.
