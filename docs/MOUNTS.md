# 마운트와 마운트 네임스페이스

`kernel/src/vfs/{mount,ops,tmpfs}.rs`. `/store`의 앱 시야(v3)와 컨테이너(v4)가 이 위에 선다.

## 1. 낱말
- `Node`: 파일 하나의 이름표. `Disk(ino)`, `Tmp(fs, ino)`, `Proc(…)`, v4에서 `Over(fs, ino)`. 복사되고 아무것도 붙들지 않는다.
- `Mount`: 보이는 것의 꼭대기 `top: Node`, 어디에 덮였는지 `at: Option<(부모 Mount, Node)>`, 깃발(`ro`, `nosuid`, `nodev`, `noexec`). 꼭대기와 덮인 자리의 `Arc<Inode>`를 쥐어 번호가 다시 쓰이지 않게 한다.
- `MountNs`: 그 네임스페이스의 뿌리 마운트와, (덮인 마운트 번호, `Node`) → 덮은 `Mount`의 표. `FsCtx`가 하나를 가리킨다.
- `Place`: `(Mount, Node)`. 폴더의 자리는 늘 이것으로 말한다. 뿌리, 작업 폴더, 열린 파일이 이것을 가진다.

표와 마운트의 자리는 이름 나무(`NAMES`)의 락이 지킨다: 걷기는 읽기로, `mount`·`umount`·`pivot_root`·`unshare`는 쓰기로. 새 락은 없다.
부모는 자식을 모르고 표만 안다. 그래서 고리가 없고, 네임스페이스의 마지막 참조가 사라지면 마운트도 저절로 사라진다.

## 2. 걷기
- 이름을 찾은 뒤 그 자리에 덮인 것이 있으면 덮은 것의 꼭대기로 간다. 겹겹이 덮였으면 끝까지.
- `..`: 프로세스의 뿌리면 그 자리. 마운트의 꼭대기면 덮인 자리로 내려온 다음 한 칸 위로. 부모가 없는(떼어진) 마운트의 꼭대기면 그 자리.
- 고치는 호출(만들기, 지우기, 이름 바꾸기, 쓰기로 열기, 자르기, 권한·주인·시각·xattr)은 `Place`의 마운트가 읽기 전용이면 `EROFS`. 이미 열린 파일에 쓰는 것과, 장치·FIFO·소켓을 쓰기로 여는 것은 된다.
  이미 있는 이름에 `mkdir`이면 `EEXIST`, 없는 것을 지우면 `ENOENT`가 먼저다(리눅스와 같음).
- 마운트를 건너는 `rename`과 `link`는 `EXDEV`. 덮인 자리나 덮은 꼭대기를 지우거나 옮기면 `EBUSY`(다른 네임스페이스에서 덮은 것은 막지 않는다).

## 3. 시스콜
| 호출 | 하는 것 |
|---|---|
| `mount` | `tmpfs`(`size=`, `mode=`, `nr_inodes=`), `proc`, `sysfs`, `devpts`, `MS_BIND`(`MS_REC`), `MS_REMOUNT\|MS_BIND`로 깃발 바꾸기, `MS_MOVE`. 모든 마운트는 언제나 private이다: `MS_PRIVATE`와 `MS_SLAVE`는 받아들이고 바뀌는 것이 없으며, `MS_SHARED`는 `EINVAL` |
| `umount2` | 그 위에 덮인 것이 있거나 누가 쓰고 있으면(`Arc`의 수) `EBUSY`. `MNT_DETACH`는 표에서 떼기만 하고, 마지막 사용자가 놓을 때 사라진다 |
| `pivot_root` | 새 뿌리는 마운트의 꼭대기, 옛 뿌리를 둘 곳은 그 안. `pivot_root(".", ".")`도 됨: 옛 뿌리가 새 뿌리 위에 덮이고 `umount2(".", MNT_DETACH)`가 그것을 뗀다. 같은 네임스페이스에서 옛 뿌리를 뿌리나 작업 폴더로 가진 프로세스는 새 뿌리로 옮겨진다 |
| `unshare(CLONE_NEWNS)`, `clone(CLONE_NEWNS)` | 표를 통째로 베낀다. 프로세스의 뿌리와 작업 폴더는 베낀 것의 같은 자리로 옮긴다. `CLONE_FS`와 함께는 `EINVAL` |

모두 root만. `/proc/PID/mounts`와 `mountinfo`는 그 프로세스의 네임스페이스와 뿌리에서 본 것을 적는다.

## 4. tmpfs
메모리의 파일시스템. inode는 `BTreeMap`, 폴더는 이름 → 번호의 `BTreeMap`, 내용은 페이지 번호 → `Frame`. 구멍은 프레임을 안 쓴다.
상한은 `size=`(없으면 RAM의 절반)이고 유저 데이터의 `reserve`를 함께 지킨다. 마지막 마운트와 마지막 열린 파일이 사라지면 모두 돌려준다.
`mmap(MAP_SHARED)`은 파일의 프레임을 바로 매핑한다.

## 5. 경로를 글자로
`getcwd`, `/proc/PID/{cwd,root,exe,fd,maps}`는 (폴더의 `Place`, 이름)을 프로세스의 뿌리까지 거슬러 올라가 적는다. 뿌리에서 닿지 않으면 `getcwd`는 `(unreachable)`을 앞에 붙인다.
매핑과 실행 파일도 연 자리를 기억한다. 같은 inode를 두 앱이 다른 이름으로 열어도 저마다 자기가 연 이름을 본다.
