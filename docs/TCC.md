# 게스트 안에서 tcc가 도는 데 필요한 것 (G9)

진짜 리눅스에서 `strace -f`로 stage2, stage3 빌드와 작은 프로그램의 컴파일, 링크, 실행, `-ar`를 돌려 얻은 것이다.
자산과 확정한 명령은 [targets_v2/build/README.md](../targets_v2/build/README.md), 되풀이하는 시험은 `tests/tcc/run.py`.

## 1. 결론
- **v1 커널(337bdcd의 `kernel/`, 고친 것 0)은 코어 하나에서 이미 G9의 계산을 해낸다.** stage2와 stage3의 해시가 호스트와 같고(8106609d…), tcc 넷을 함께 돌려도 같으며, 무작위 C 프로그램 24개의 `.o`, 실행 파일, 출력이 모두 호스트와 같은 바이트다.
- 그래서 G9에 새로 필요한 시스콜은 없다. 남는 일은 **네 코어에서 같은 결과가 나오게 하는 것**과 속도다.

| `tests/tcc/run.py` | 이 컨테이너의 리눅스 | v1 커널, QEMU TCG, `-smp 1 -m 512M` |
|---|---|---|
| stage2 (gcc가 만든 tcc가 컴파일) | 0.2초 | 1.8초 |
| stage3 (tcc가 만든 tcc가 컴파일) | 0.2~0.3초 | 2.5~3.6초 |
| tcc 넷이 함께, 저마다 tcc 전체를 | 0.5~0.6초 | 10.5~12.5초 |
| 무작위 프로그램 24개 컴파일·링크·실행 | 0.2초 | 5.3초 |

## 2. 부르는 시스콜
| 시스콜 | stage2 | `-c` 하나 | 링크 하나 | 뜻 |
|---|---|---|---|---|
| `read` | 5,668 | 32 | 1,140 | 소스는 8KiB씩, `libc.a`는 30~64바이트씩 잘게. 끝에서 0을 한 번 더 받음 |
| `lseek` | 1,846 | 0 | 568 | `libc.a` 안의 오브젝트를 찾아다님 |
| `open` | 1,735 | 28 | 8 | 그 가운데 1,151번은 **없는 파일**(`ENOENT`). 열린 584번은 서로 다른 파일 60개 |
| `mmap` / `munmap` | 813 / 812 | 18 / 17 | 64 / 63 | musl의 큰 `malloc`. 익명, 가장 큰 것 256KiB. 끝날 때 모두 되돌림 |
| `close` | 584 | 14 | 7 | |
| `writev` | 61 | 3 | 20 | 결과 파일. musl stdio가 1KiB 버퍼로 씀 |
| `mremap` | 3 | 0 | 0 | `MREMAP_MAYMOVE`로 128KiB → 256KiB → 512KiB |
| `brk` | 3 | 2 | 3 | musl 시작. 바로 뒤에 brk 첫 페이지를 `mmap(PROT_NONE, MAP_FIXED)`로 덮음 |
| `unlink` | 1 | 1 | 1 | 쓰기 전에 옛 결과 파일을 지움. 없으면 `ENOENT` |
| `ioctl(TIOCGWINSZ)` | 1 | 1 | 1 | 파일이면 `ENOTTY`여야 stdio가 줄 버퍼를 안 씀 |
| `execve arch_prctl set_tid_address exit_group` | 1씩 | 1씩 | 1씩 | |

- `-ar`는 여기에 `readv`와 `open(O_RDWR\|O_CREAT\|O_TRUNC)`로 연 파일을 되감아 다시 읽는 것이 더해진다.
- 시계(`time`, `gettimeofday`, `localtime`)는 `__DATE__`, `__TIME__`을 쓰는 소스에서만 결과에 들어간다. tcc 소스에는 없다. 리눅스에서는 vDSO라 strace에 안 보이고 온돌에서는 `clock_gettime`으로 온다.
- `execve`는 스스로 부르지 않는다. 크로스 컴파일(`-m32`)일 때만 쓴다.
- 메모리는 10MB쯤이라 넷이 함께 돌아도 512MiB에 넉넉하다.

과제 원문이 이름을 든 `chmod fchmod utimensat stat lstat newfstatat readlinkat access faccessat`과 큰 파일 쓰기, 아무 자리 `lseek`은 tcc가 부르지 않지만 v1에 모두 있고 `tests/abi`가 리눅스와 견준다.

## 3. 커널이 지켜야 하는 것
1. **실행 비트.** 결과는 `open(..., O_CREAT|O_TRUNC, 0777)` 한 번으로 만들고 `chmod`를 부르지 않는다. `0777 & ~umask`가 그대로 남아 바로 `execve`할 수 있어야 한다.
2. **쓴 직후의 `execve`.** 닫자마자 실행한다. ELF 로더와 요구 페이징이 `writev`로 쓴 페이지 캐시의 내용을 봐야 한다(디스크에 내려가기 전이라도).
3. **지운 이름 자리에 새 파일.** 돌고 있는 tcc와 같은 이름으로 결과를 내면 옛 파일을 `unlink`하고 새로 만든다. 옛 inode의 매핑은 끝까지 살아 있어야 한다.
4. **세그먼트 모양.** tcc가 만든 실행 파일은 ET_EXEC, `PT_LOAD` 다섯(R, RX, R, RW, RW)이고, 이웃한 두 세그먼트가 파일의 같은 페이지를 나눠 가진다(정렬 0x1000, 주소만 한 페이지 밀림). `.bss`가 160KB쯤이다. `PT_GNU_STACK`은 RW라 스택은 NX다.
5. **파일 끝의 `read`는 0.** tcc는 헤더와 `libc.a`를 읽을 때 0이 나올 때까지 다시 읽는다(짧은 읽기는 견디지만, 끝에서 0이 아니라 오류가 나오면 소스가 조용히 잘린 것으로 본다).

## 4. 네 코어에서 볼 것
- **TLB 슛다운이 헛돌지 않게.** 한 번에 `mmap`/`munmap` 1,600번이고 스레드는 하나다. `Space.cpus`에 자기 코어만 있으면 IPI가 0번이어야 한다. 태스크가 코어를 옮긴 뒤 옛 코어의 비트가 남으면 `munmap`마다 IPI를 쏘게 되니, 내릴 때 비트를 빼는지 꼭 볼 것.
- **없는 이름 찾기가 가장 잦은 경로 연산이다.** 넷이 함께 돌면 `ENOENT`가 4,600번쯤, 같은 헤더 60개를 2,300번쯤 연다. 폴더 찾기가 파일시스템 락 하나에 줄 서면 병렬 빌드가 직렬이 된다. 읽는 쪽은 나눠 가질 수 있는 락이면 충분하다.
- **작은 `read`.** 링크는 30~64바이트 읽기와 `lseek`가 대부분이다. 캐시에 있는 페이지의 `read`가 fs 락 없이 끝나면 충분하다.
- 넷이 `/tmp`에 함께 쓴다. `writev` 1KiB마다 저널 커밋을 기다리지 않아야 한다(v1도 기다리지 않음. 만들기와 지우기만 커밋을 기다림).
- 결과가 다르면 tcc가 아니라 커널 탓이다. 같은 입력이면 늘 같은 바이트를 낸다. `.o`의 해시까지 견주므로 페이지 하나가 섞여도 드러난다.

## 5. 시험
```sh
python3 tests/tcc/run.py --smp 4                        # stage2, stage3, 넷이 함께
python3 tests/tcc/run.py --smp 4 --programs 60 --seed 7 # csmith 프로그램까지 (apt: csmith libcsmith-dev)
python3 tests/tcc/run.py --target native --programs 60  # 같은 시험을 이 리눅스에서
```
