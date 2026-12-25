# tests/abi: 진짜 리눅스와 한 글자씩 견주기

같은 musl 정적 프로그램과 스크립트를 진짜 리눅스와 온돌에서 돌려, 직렬 콘솔에 나온 글자를 견준다.
프로그램이 스스로 맞다 틀리다를 정하지 않는다. 시스콜의 반환값과 errno, 상태 값을 찍기만 하고, 정답은 리눅스가 정한다.

## 쓰는 법
```
python3 run.py                             온돌(../../mkimage)을 저장된 정답(expected/)과 견줌
python3 run.py 'abi/sig*' sh/pipes -v      일부만. -v는 다른 줄을 모두 보임
python3 run.py --target linux              기준 리눅스를 정답과 견줌(시험이 들쭉날쭉한지 볼 때)
python3 run.py --target linux --update     정답을 다시 뽑음
python3 run.py --target native             이 컨테이너의 리눅스에서 바로(7초쯤, 시험을 쓸 때). 여섯쯤은 기계가 달라 원래 다름
  -j N 기계 수   --seed S --seeds N 무작위 프로그램   --work DIR 기록 자리   --json FILE 요약   --scale X 시간 제한 배율
  --truth linux      무작위 프로그램의 정답을 이 컨테이너의 커널이 아니라 QEMU의 기준 리눅스가 냄(proc, tty는 이렇게)
```
`WORK/got/`에 나온 글자(무작위 프로그램이 다르면 `.want`에 정답도), `WORK/vmN/console.log`에 콘솔 전체, `debugcon-*.log`에 커널이 0xE9로 찍은 것이 남는다.
시간이 지나면 ^C, ^\로 셸을 되찾고, 안 되면 기계를 다시 켜서 다음 시험으로 간다. 커널 패닉 문구가 나오면 `DEAD`.

## 무엇을 보나
| 묶음 | 내용 |
|---|---|
| `abi/` (145) | `src/`: 파일·fd·메모리·프로세스·시그널·터미널·/proc 시스콜. 안에서 하나만: `abitest NAME`, 목록 `abitest --list` |
| `vfs/`, `mm/` | `vfs/`(파일 쪽 갈래가 씀)와 `../mm/`(가상 메모리 갈래가 씀) |
| `sh/`, `sql/` | busybox 애플릿 백여 개와 sqlite3를 쓰는 스크립트. 표준 오류까지 견줌. `sh/disk_full`은 디스크를 꽉 채움 |
| `tty/` | 사람처럼 글자를 쳐 넣는 장면(줄 편집, ^C ^Z ^D, 작업 제어, vi, less) |
| `fuzz/{fs,mm,sh,sql}-씨앗` | 무작위 파일 연산, 메모리 연산, 셸 스크립트, SQL. 정답은 그 자리에서 이 컨테이너의 리눅스가 냄 |
| `fuzz/mix-씨앗` | 위의 프로그램 여럿을 한꺼번에 |
| `fuzz/proc-씨앗` | 프로세스 여덟이 서로 fork, exec, kill, setpgid, 멈춤, 기다림을 무작위로. 하나에 15초쯤(init이 고아를 1초마다 거둠) |
| `fuzz/io-씨앗` | 프로세스 넷이 파이프, FIFO, 파일 잠금, poll, sendfile을 무작위로. 막히는 호출과 시그널도 섞음 |
| `fuzz/tty-씨앗` | 터미널 설정을 무작위로 바꾸는 동안 무작위로 글자를 침 |

출력에는 pid, 주소, 시각, 빈 용량처럼 기계마다 다른 것을 넣지 않는다. 다르지만 괜찮다고 정한 것은 `ALLOWED`에 `묶음/이름 까닭`으로 적는다.

`fuzz/proc`은 `--truth linux`가 있어야 하고, 없으면 빠진다. 이 컨테이너의 6.18은 새로 고아가 된 그룹의 돌고 있는 프로세스에 SIGHUP을 보내지 않지만
기준 리눅스(6.8, 7.0)와 온돌은 보낸다. 정답을 뽑는 동안 시험 프로그램을 다시 빌드하면 두 쪽이 서로 다른 프로그램이 되니, 오래 돌릴 때는 worktree를 따로 둔다.

## 정답을 뽑은 리눅스
`refs/linux/mkimage`가 만든 이미지(우분투 커널, ext4, busybox init)를 규약의 QEMU 명령 줄로 부팅했다. 온돌과 같은 4단계 페이지 표를 쓰게 `la57=off`만 더했다.
커널은 7.0.0-56-generic이다(`apt-get download linux-image-7.0.0-56-generic`에서 꺼낸 vmlinuz를 `ONDOL_REF_CACHE` 폴더에 둠).
6.8에서도 뽑아 견줬고, 다른 것은 아래뿐이다. 온돌은 어느 쪽이어도 된다.
- `mm/abi`의 `mremap.huge`: 6.8은 ENOMEM, 7.0은 EINVAL.
- `fuzz/mm-*`: 6.8에서는 끝나지 않는다. 쓸 자리를 잡고 EFAULT로 실패한 파이프 쓰기가 빈 칸을 하나씩 먹어, 16번이면 파이프가 찬 것이 된다.

QEMU(TCG)는 비정규 주소 접근을 #GP가 아니라 #PF로 알린다. 그래서 정답의 si_code는 128이 아니라 1이다.
