# 컨테이너: 네임스페이스, 겹친 파일시스템, 한도

따로 있는 "컨테이너"라는 물건은 없다. 아래 셋을 프로그램이 엮는다. 순서는 리눅스와 같다:
`unshare`로 네임스페이스 → `overlay`를 마운트 → `cgroup.procs`에 자기를 넣음 → `pivot_root` → 옛 뿌리를 뗌 → `exec`.

| 코드 | 맡은 일 | 견주는 시험 |
|---|---|---|
| `kernel/src/proc/ns.rs` | PID, UTS, NET, cgroup | `tests/v4/linux.sh ns`, `tests/v5/groups.sh` |
| `kernel/src/vfs/mount.rs` | 마운트 네임스페이스와 그 경계([MOUNTS.md](MOUNTS.md)) | `tests/v3/mounts.sh` |
| `kernel/src/vfs/overlay.rs` | OverlayFS | `tests/v4/overlay.sh 씨앗…` |
| `kernel/src/mm/memcg.rs`, `vfs/cgroup.rs` | cgroup v2([SWAP.md](SWAP.md) 6절) | `tests/v4/linux.sh cgroup` |

시험은 같은 명령을 기준 리눅스와 온돌에서 돌려 한 줄씩 견준다. 잠근 검증기의 G14가 이 위에 선다.

## 1. 누가 무엇을 할 수 있나

- 유저 네임스페이스는 없다(`CLONE_NEWUSER`는 `EINVAL`). 네임스페이스를 만들고 마운트하는 것은 root만 한다.
- 컨테이너 안의 root는 uid 0이지만 기계의 주인이 아니다. `proc::rules_machine()`이 가른다: 첫 PID 네임스페이스에 있는 root만 참이다.
  재부팅, 스왑, 디스크를 열거나 마운트하기, `/proc/sys`와 `/proc/ondol`에 쓰기는 주인만 한다. 디스크의 장치 파일을 안에서 만들어도 못 연다.
- cgroup은 자기 cgroup 네임스페이스의 꼭대기보다 아래만 고칠 수 있다(2절). 네임스페이스를 따로 만들지 않은 컨테이너는 읽기만 한다. 밖에서 열어 둔 것을 물려받아도 쓰기는 `EPERM`이다. 쓸 수 있으면 한도가 없는 것과 같다.

## 2. 네임스페이스

### PID
커널 안에서 프로세스의 번호는 하나, 첫 네임스페이스의 것이다. 다른 번호는 프로그램에게서 들어오거나 프로그램에게로 나가는 자리에서만 바꾼다. `Pid`가 한 프로세스가 가진 번호들을 쥐고, 놓이면 번호도 돌아온다.
- 안에서는 자기 네임스페이스와 그 안의 것만 보인다. 밖의 부모는 0번으로 보인다.
- 그 안의 1번이 끝나면 모두 죽고, 그 네임스페이스에는 더 못 들어간다(`ENOMEM`). 1번은 안에서 온 `SIGKILL`과 처리기 없는 시그널로 죽지 않는다.
- `/proc`은 마운트할 때의 PID 네임스페이스를 보여 준다. 32겹까지.
- `/proc/PID/status`의 `NSpid`류는 그 `/proc`의 네임스페이스부터 안쪽으로 적는다.

### UTS, NET
이름은 네임스페이스마다 하나. NET은 [NET.md](NET.md)의 `NetNs`이고 새것에는 꺼진 `lo`만 있다. 네임스페이스끼리 잇는 장치(veth)는 없다.

### cgroup
`unshare(CLONE_NEWCGROUP)`을 부른 순간에 있던 그룹이 그 네임스페이스의 꼭대기가 된다. 그 뒤에 마운트한 cgroup2와 `/proc/PID/cgroup`, `mountinfo`는 거기를 `/`로 보인다. 바깥의 그룹은 `/..`로 적힌다.
안의 root는 꼭대기보다 아래에서 그룹을 만들고, 한도를 적고, 프로세스를 옮긴다. 꼭대기 자신의 한도는 못 고친다. 꼭대기 밖으로 옮기는 것은 `ENOENT`다. 그룹은 모두 128개까지다.
리눅스보다 엄격한 점 둘: `setns`로 cgroup 네임스페이스에 들어가는 것은 첫 PID 네임스페이스에서만 되고, 전에 해 둔 마운트로도 꼭대기 밖의 그룹에는 못 쓴다.

### 들어가기
`setns`는 `/proc/PID/ns/*`를 연 것이나 pidfd를 받는다. `ns` 파일을 다른 곳에 바인드 마운트하는 것은 안 된다(`EINVAL`).

### 미리 열어 둔 폴더로 빠져나가기
리눅스에서는 `pivot_root`를 해도 밖에서 열어 둔 폴더의 fd로 호스트의 파일에 닿는다. 온돌은 막는다.
마운트마다 처음 태어난 네임스페이스(`home`)를 기억하고, 남의 네임스페이스에서 온 마운트의 폴더에서 걷기 시작하면 `EXDEV`다(`MountNs::is_foreign`).
`openat`, `fchdir`, `/proc/self/fd/N/…`이 모두 같은 자리를 지난다. 열린 파일을 읽고 쓰는 것은 그대로 된다. 파이프나 표준 입출력을 물려주는 일이 깨지지 않게 하려는 것이다.
첫 네임스페이스는 모두의 바깥이라 이 규칙을 받지 않는다. 그래서 `/proc/PID/root/…`로 컨테이너 안을 볼 수 있다.

## 3. OverlayFS

`mount -t overlay overlay -o lowerdir=위:아래,upperdir=U,workdir=W 자리`. 아래층은 64개까지, `upperdir`가 없으면 읽기 전용이다.
위층의 모양은 리눅스와 같다: 지운 이름은 번호 없는 문자 장치(0:0), 가린 폴더는 "불투명" 표시. 표시는 xattr가 아니라 OFS의 inode 모드에 있는 비트 하나다([FS.md](FS.md)).

- **`Entry`** 하나가 파일 하나다. 어느 층의 무엇으로 되어 있는지(`upper`, `lower`)와 그것이 든 폴더를 안다.
- **베껴 올리기.** 아래층의 파일을 바꾸려 하면 먼저 통째로 위층에 베낀다. 오래 걸리므로 이름 나무를 잠근 채 하지 않는다:
  필요하다는 것을 안 시스콜은 `ECOPYUP`으로 물러나고, 락을 다 놓은 자리에서 `provide`가 베낀 뒤, 그 시스콜을 처음부터 다시 한다. 이 번호는 프로그램에게 나가지 않는다.
  베낀 것은 `workdir`에서 다 만든 뒤 `rename`으로 한 번에 자리를 얻는다. OFS에서 `rename`이 남아 있으면 그보다 앞선 쓰기도 남아 있으므로([FS.md](FS.md) 1절), 전원이 나가도 반쯤 베낀 파일은 보이지 않는다.
- 아래층은 읽기만 한다. 접근 시각도 안 바뀐다.
- 파일의 번호(`st_ino`)는 베껴 올려도 그대로다. 다만 아무도 안 쓰는 `Entry`는 512개를 넘으면 버리므로, 위층에서 생긴 파일의 번호는 오래 뒤에 달라질 수 있다.

리눅스와 다른 점: 아래층의 이름이 여럿인 파일은 이름마다 다른 파일이다(`index=off`와 같음). 아래층에 같은 이름이 있는 것 위로 옮기는 `rename`은 두 걸음이라, 그 사이에 전원이 나가면 옛 이름과 새 이름이 함께 보일 수 있다.

## 4. cgroup v2

`mount -t cgroup2 cgroup2 /sys/fs/cgroup`. 컨트롤러는 `memory`와 `pids`. 그룹은 폴더다: `mkdir`, `rmdir`, 파일에 쓰기.

| 파일 | |
|---|---|
| `cgroup.` | `controllers`, `events`, `freeze`, `kill`, `procs`, `stat`, `subtree_control`, `type` |
| `memory.` | `current`, `peak`, `max`, `high`, `stat`, `events`, `swap.current`, `swap.max`, `swap.events` |
| `pids.` | `current`, `max`, `events` |

- 안쪽 그룹에 메모리를 나눠 주는 그룹에는 프로세스가 바로 있을 수 없다(`EBUSY`).
- `memory.max`에 닿으면 그 그룹의 것을 스왑으로 내보내고, 안 되면 그 그룹에서 하나를 죽인다. 밖의 프로세스는 고르지 않는다.
- `memory.high`를 넘으면 유저 모드로 돌아가는 길에 조금씩 쉬게 한다.
- 페이지 캐시는 세지 않는다. 필요하면 언제든 버릴 수 있고, 더러운 것은 디스크마다 상한이 있다. `memory.stat`의 `file`은 공유 메모리만이다.

- `cgroup.freeze`에 1을 쓰면 그 아래의 모든 스레드가 유저 모드로 돌아가는 길목에서 쉰다. 시스콜 한가운데서 멈추는 스레드는 없다: 잠자던 시스콜은 신호를 받은 때처럼 물러났다가 녹으면 다시 하고, 디스크를 기다리던 것은 끝까지 간다. 그래서 `cgroup.events`의 `frozen 1`을 본 뒤의 파일은 어느 시스콜의 중간도 아니다. 어는지는 그룹마다 비트 하나(`memcg::FROZEN`)라서, 얼리는 사이에 생긴 프로세스도 스스로 멈춘다. 끝내는 신호는 언 채로도 듣는다.

무엇이 메모리로 세어지는지는 [SWAP.md](SWAP.md) 6절에 있다.
