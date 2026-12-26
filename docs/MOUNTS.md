# 마운트와 마운트 네임스페이스

`kernel/src/vfs/{mount,place,ops,tmpfs,path}.rs`. `/store`의 앱 시야(v3)와 컨테이너(v4)가 이 위에 선다.
동작은 `tests/v3/mounts.sh`가 실제 리눅스와 한 줄씩 견주고(오류 번호와 그 순서까지), 여러 코어가 한꺼번에 하는 것은 `tests/vfs-smp`의 `mounts`가 본다.

## 1. 낱말
- `Node`: 파일 하나의 이름표. `Disk(vol, ino)`, `Tmp(fs, ino)`, `Proc(view, …)`(`view`는 어느 PID 네임스페이스의 `/proc`인지), `Over(fs, ino)`. 복사되고 아무것도 붙들지 않는다. 이름 나무가 잠겨 있는 동안만 믿을 수 있다.
- `Mount`: 보이는 것의 꼭대기 `top: Arc<Inode>`, 깃발(`ro`, `nosuid`, `nodev`, `noexec`), 쓰기로 연 파일의 수 `writers`,
  그 안에서 덮인 자리들 `covers: Node → Arc<Mount>`, 자기가 덮은 자리 `at: Option<Arc<Place>>`, 네임스페이스 번호 `space`, 처음 태어난 네임스페이스 `home`.
- `MountNs`: 번호와 뿌리 마운트. `FsCtx`(뿌리, 작업 폴더, umask)가 하나를 가리킨다.
- `Spot`: `(&Arc<Mount>, Node)`. 걷는 동안의 자리. 붙드는 것이 없어서 원자적 연산 없이 걷는다.
- `Place`: `(Arc<Mount>, Arc<Inode>, 이름)`. 뿌리, 작업 폴더, 열린 파일, 매핑, 실행 중인 프로그램이 이것을 `Arc`로 쥔다. 이것이 있는 동안 마운트는 "쓰이는 중"이다.
- `Name`: 폴더와 그 안의 이름. inode마다 이름별로 하나를 나눠 쓰고, `rename`이 고친다(리눅스의 dentry처럼).

`covers`, `at`, `space`는 `InTree`에 들어 있다. `&Names`(읽기 락)가 있어야 읽고 `&mut Names`(쓰기 락)가 있어야 고친다는 것을 컴파일러가 지킨다. 새 락은 없다.
부모와 자식 마운트는 서로를 강하게 가리킨다. 그 고리는 `take_apart`가 끊는다: `umount`할 때, 아니면 네임스페이스의 마지막 참조가 사라진 뒤 시스콜 끝(`vfs::tick` → `mount::end_one`)에서.
`Names.covered`는 어느 네임스페이스에서든 덮인 `Node`의 표다. 이름을 지울 때만 본다.

## 2. 걷기
- 이름을 찾은 뒤 그 자리에 덮인 것이 있으면 덮은 것의 꼭대기로 간다. 겹겹이 덮였으면 끝까지.
- `..`: 프로세스의 뿌리면 그 자리. 마운트의 꼭대기면 덮인 자리로 내려온 다음 한 칸 위로. 부모가 없는(떼어진) 마운트의 꼭대기면 그 자리.
  폴더 하나만 보여 주는 바인드에서 그 폴더가 밖으로 옮겨졌으면 `ENOENT`(바인드 밖으로 못 나간다).
- 고치는 호출은 마운트가 읽기 전용이면 `EROFS`. 순서는 리눅스를 따른다:
  이미 있는 이름에 `mkdir`이면 `EEXIST`가 먼저, `unlink`와 `rmdir`은 없는 이름이라도 `EROFS`가 먼저, `open`은 권한(`EACCES`)이 먼저. 장치, FIFO, 소켓을 쓰기로 여는 것은 된다.
- 마운트를 건너는 `rename`과 `link`는 같은 파일시스템이라도 `EXDEV`.
- 덮인 이름을 지우거나 옮기면, 부른 쪽의 네임스페이스에서 덮은 것이면 `EBUSY`. 남의 네임스페이스에서만 덮었으면 지워지고 그 마운트도 떼어진다.
- `nodev`면 장치를 못 열고, `noexec`면 실행과 `PROT_EXEC` 매핑(`mmap`은 `EPERM`, `mprotect`는 `EACCES`)이 안 된다. `nosuid`는 적어 둘 뿐이다: 온돌의 `exec`은 set-user-ID를 따르지 않는다.

- 남의 네임스페이스에서 온 마운트의 폴더에서 걷기 시작하면 `EXDEV`. 까닭과 예외는 [CONTAINERS.md](CONTAINERS.md) 2절.

## 3. 시스콜
| 호출 | 하는 것 |
|---|---|
| `mount` | `ondolfs`(디스크), `overlay`, `cgroup2`, `tmpfs`(`size=`, `nr_blocks=`, `nr_inodes=`, `mode=`, `uid=`, `gid=`), `proc`, `sysfs`, `devpts`, `MS_BIND`(`MS_REC`), `MS_REMOUNT`(`MS_BIND` 없이는 tmpfs의 크기도), `MS_MOVE`. 모든 마운트는 언제나 private이다: `MS_PRIVATE`와 `MS_SLAVE`는 받아들이고 바뀌는 것이 없으며, `MS_SHARED`는 `EINVAL`. 네임스페이스마다 4096개까지 |
| `umount2` | 그 위에 덮인 것이 있거나 누가 쓰고 있으면(`Arc`의 수) `EBUSY`. `MNT_DETACH`는 나무에서 떼기만 하고, 마지막 사용자가 놓을 때 사라진다. 뿌리 마운트는 못 떼고 읽기 전용이 된다 |
| `pivot_root` | 새 뿌리는 마운트의 꼭대기, 옛 뿌리를 둘 곳은 그 안. `pivot_root(".", ".")`도 됨: 옛 뿌리가 새 뿌리 위에 덮이고 `umount2(".", MNT_DETACH)`가 그것을 뗀다. 옛 뿌리를 뿌리나 작업 폴더로 가진 프로세스는 새 뿌리로 옮겨진다 |
| `unshare(CLONE_NEWNS)`, `clone(CLONE_NEWNS)` | 마운트를 통째로 베낀다. 프로세스의 뿌리와 작업 폴더는 베낀 것의 같은 자리로 옮긴다. `clone`에서 `CLONE_FS`와 함께는 `EINVAL`. 스레드가 여럿인 프로세스의 `unshare`도 `EINVAL`: 온돌의 스레드는 폴더를 늘 함께 쓴다 |

모두 root만. 디스크를 마운트하는 것은 첫 PID 네임스페이스의 root만. `/proc/PID/mounts`와 `mountinfo`는 그 프로세스의 네임스페이스와 뿌리에서 본 것을 적는다.

리눅스와 다른 점: 덮기는 이름이 아니라 파일(`Node`)에 붙는다. 하드 링크가 여럿인 파일에 바인드하면 그 마운트 안의 다른 이름에서도 덮인 것이 보인다.

## 4. tmpfs
메모리의 파일시스템. 파일의 모든 것(속성, 페이지, 폴더의 이름들)은 `Inode` 안에 있고, 파일시스템은 이름이 있는 것을 쥔다. 이름 없는 것은 열려 있는 동안만 산다.
폴더는 이름의 `BTreeMap`과 들어온 순서의 `BTreeMap`이라, 읽는 도중 지워도 빠뜨리거나 되풀이하지 않는다. 내용은 페이지 번호 → `Frame`이고 구멍은 프레임을 안 쓴다.
상한은 `size=`와 `nr_inodes=`(없으면 RAM의 절반, 0이면 상한 없음)이고 유저 데이터의 `reserve`를 함께 지킨다. 마지막 마운트와 마지막 열린 파일이 사라지면 모두 돌려준다.
`mmap`은 파일의 프레임을 바로 매핑한다.

## 5. 경로를 글자로
`getcwd`, `/proc/PID/{cwd,root,exe,fd,maps}`는 `Place`에서 프로세스의 뿌리까지 거슬러 올라가 적는다. 지워진 것에는 ` (deleted)`. 뿌리에서 닿지 않으면 `getcwd`는 `(unreachable)`을 앞에 붙인다.
같은 inode를 두 앱이 다른 이름으로 열어도 저마다 자기가 연 이름을 본다.
