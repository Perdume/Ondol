# 부트로더와 디스크 이미지 명세

상태: v2(2026-12-25 KST). 잠금 뒤 이 글대로 구현했고 `boot/test/run.py`로 확인한다. INTERFACES.md 4절을 풀어 쓴 것이다.
맡는 파일: `boot/`(NASM), `mkimage`, `tools/`에서 `rootfs.rs`를 뺀 나머지.

## 1. 이미지 배치

| LBA(512바이트) | 내용 |
|---|---|
| 0 | MBR: 부트 코드 440바이트, 디스크 서명, 파티션 표, `55 AA` |
| 1 .. 63 | stage2(최대 32,256바이트, 남는 곳은 0) |
| 64 | 커널 머리 512바이트 |
| 65 .. | 커널 평탄 이미지(512바이트로 올림, 남는 곳은 0) |
| P .. 끝 | 파티션 1 = 루트 파일시스템 |

- P = 커널 끝을 1MiB(2,048섹터)로 올린 값, 최소 2,048. 길이는 디스크 끝까지를 8섹터로 내린 값. 그래서 시작과 길이 모두 4096바이트 단위다.
- 파티션 1: 형식 `0x7f`, 부팅 표시 `0x80`, CHS는 `FE FF FF`(LBA만 씀). 나머지 세 줄은 0.
- 이미지 크기는 정확히 `SIZE_MIB` × 1,048,576바이트. 안 쓴 곳은 구멍(sparse)이라 0으로 읽힌다.
- 부트로더도 커널도 P 앞쪽은 쓰지 않는다. 전원 차단이 부팅을 망가뜨릴 수 없다.

커널 머리(리틀 엔디언, 나머지는 0):

| 위치 | 뜻 |
|---|---|
| 0 | `ONDOLKRN` |
| 8 | u64 entry_va |
| 16 | u64 load_pa = 0x200000 |
| 24 | u64 file_bytes: 디스크에 있는 길이 |
| 32 | u64 mem_bytes: 메모리에서 차지하는 길이(4096의 배수, file_bytes 이상) |
| 40 | u32 평탄 이미지 file_bytes만큼의 CRC-32(IEEE, 반사형 0xEDB88320, 초깃값·마지막 XOR 0xFFFFFFFF) |
| 44 | u32 머리 앞 44바이트의 CRC-32(같은 방식). INTERFACES에 없던 칸이고 stage2만 본다 |

## 2. MBR 코드
1. BIOS가 `0000:7C00`에 올리고 `DL`에 디스크 번호를 준다. `CS`를 0으로 맞추고 `DS=ES=SS=0`, `SP=7C00`, `CLD`.
2. INT 13h AH=41h로 확장 읽기를 확인하고, AH=42h로 LBA 1부터 63섹터를 `0000:7E00`에 읽는다. 실패하면 디스크를 초기화(AH=00h)하고 세 번까지 다시 한다.
   0x7E00부터 0xFBFF까지라 64KB 경계를 넘지 않는다.
3. stage2 앞의 `OND2`를 확인하고 `DL`을 넘겨 뛴다.
4. 실패하면 COM1과 0xE9에 `KERNEL PANIC: boot disk read` 또는 `KERNEL PANIC: bad stage2`를 찍고 `cli; hlt`를 되풀이한다.

## 3. 1MB 아래 메모리

| 물리 주소 | 쓰임 |
|---|---|
| 0x00000 .. 0x004FF | BIOS |
| 0x01000 .. 0x01FFF | BootInfo |
| 0x02000 .. 0x07BFF | 스택(위에서 아래로) |
| 0x07C00 .. 0x07DFF | MBR |
| 0x07E00 .. 0x0FBFF | stage2(임시 GDT도 이 안) |
| 0x10000 .. 0x17FFF | 디스크 읽기용 32KB |
| 0x18000 .. 0x1FFFF | 임시 페이지 테이블 8장 |

커널 진입 뒤에도 BootInfo, 임시 GDT, 임시 페이지 테이블은 이 자리에 살아 있다. **커널은 자기 GDT와 페이지 테이블로 옮기고 BootInfo를 복사할 때까지 1MB 아래를 할당하지 말 것.**
E820이 이 구역을 "쓸 수 있는 RAM"이라고 알려 주므로 그냥 믿으면 덮어쓴다. 1MB 아래(640KB)는 끝까지 안 쓰는 것이 가장 간단하다.

## 4. stage2가 하는 일(순서대로)
1. COM1을 115200 8N1로 맞춘다. 정상일 때는 COM1에 아무것도 찍지 않고 0xE9에만 진행을 한 줄씩 남긴다.
2. CPU 확인: CPUID에 long mode, PAE, NX, SSE2, FXSR가 있어야 한다. 없으면 `KERNEL PANIC: cpu lacks <이름>`.
3. A20: 0x500과 0x100500을 견줘 확인. 꺼져 있으면 INT 15h AX=2401h, 그다음 포트 0x92, 다시 확인. 안 되면 `KERNEL PANIC: a20`.
4. E820: INT 15h EAX=E820h, ECX=24, 부르기 전에 attr=1. 20바이트만 돌아오면 attr은 1로 둔다. 길이 0인 것과 attr 비트 0이 0인 것은 버린다.
   64개를 넘거나 하나도 없으면 `KERNEL PANIC: e820`. 순서를 바꾸거나 겹친 것을 정리하지 않는다. **겹침과 정렬 처리는 커널 몫**(예약 구역이 이김).
5. 커널 머리를 읽어 `ONDOLKRN`, 머리 CRC, load_pa = 0x200000, file_bytes ≤ mem_bytes, entry가 이미지 안인지 본다. 틀리면 `KERNEL PANIC: bad kernel header`.
6. [load_pa, load_pa + mem_bytes)가 E820의 쓸 수 있는 구역 하나에 통째로 들어가는지 본다. 아니면 `KERNEL PANIC: not enough memory`.
7. 커널을 64섹터(32KB)씩 0x10000에 읽고, 그때마다 32비트 보호 모드로 들어가 제자리로 복사한 뒤 리얼 모드로 돌아온다.
   읽기에 실패하면 디스크를 초기화하고 세 번까지 다시 한 뒤 `KERNEL PANIC: kernel read`(머리를 읽을 때도 같음).
   unreal 모드를 쓰지 않는 까닭: SeaBIOS의 INT 13h는 안에서 보호 모드를 드나들며 세그먼트 한계를 되돌려 놓는다.
8. 32비트 모드에서 CRC-32를 견준다. 틀리면 `KERNEL PANIC: bad kernel image`. 맞으면 file_bytes부터 mem_bytes까지 0으로 채운다.
9. 페이지 테이블과 BootInfo를 만들고 롱 모드로 들어가 entry_va로 뛴다.

`KERNEL PANIC` 문구는 COM1과 0xE9 양쪽에 `\r\n`으로 끝나게 찍고, 인터럽트를 끈 채 `hlt`를 되풀이한다.

## 5. 커널이 받는 상태
- 64비트 모드, CPL 0. `CR0`: PE, PG, ET, WP(1). `CR4`: PAE만. `EFER`: LME, LMA, NXE.
  SMEP, SMAP, OSFXSR, 전역 페이지, SYSCALL(EFER.SCE)은 커널이 켠다.
- `RFLAGS`: IF=0, DF=0. PIC와 PIT는 BIOS가 둔 그대로다(PIC가 벡터 8~15, 0x70~0x77). **다시 배치하기 전에 IF를 켜면 안 된다.**
- `RDI` = BootInfo의 물리 주소(0x1000). `RSP` = 0x7C00(항등 매핑). `RBP` = 0. 다른 범용 레지스터는 정해 두지 않는다.
- `CS` = 0x18(64비트 코드), `SS=DS=ES` = 0x10, `FS=GS` = 0. IDT는 한계 0. 이 구간의 예외는 트리플 폴트이므로 커널은 IDT부터 채운다.
- 매핑(모두 2MB 페이지, P·W만, 쓰기 가능하고 실행 가능):

| 가상 | 물리 | 크기 |
|---|---|---|
| 0 | 0 | 1GB |
| 0xffff_8000_0000_0000 | 0 | 4GB |
| 0xffff_ffff_8000_0000 | 0 | 1GB |

- BootInfo는 INTERFACES.md 4절의 구조체 그대로다. `kernel_pa` = 0x200000, `kernel_len` = mem_bytes. 앞 32바이트 뒤에 24바이트짜리 E820이 64칸 있고 안 쓴 칸은 0.
- virtio-blk 장치는 SeaBIOS가 쓰던 상태로 넘어온다. 드라이버는 `device_status`에 0을 쓰고 0으로 읽힐 때까지 기다린 뒤 초기화를 시작해야 한다.

## 6. 커널 ELF에 바라는 것
`mkimage`가 아래를 검사하고, 어기면 까닭을 적고 실패한다.
- ELF64, x86-64, `ET_EXEC`나 `ET_DYN`. `PT_INTERP`와 `PT_DYNAMIC` 없음. 우리 커널은 `ET_DYN`이지만(10절) 옮기는 일을 스스로 하므로 올리는 쪽은 아무것도 고치지 않는다.
- `PT_LOAD`는 가상 주소 순서로 겹치지 않고, 모두 0xffff_ffff_8020_0000 이상, 끝은 0xffff_ffff_c000_0000 아래. 첫 구역은 0xffff_ffff_8020_0000에서 시작.
- 쓰기와 실행이 함께 켜진 구역이 없고, 권한이 다른 구역은 같은 4KB 페이지를 나눠 쓰지 않음. entry는 실행 구역 안.
- 물리 주소는 `p_paddr`가 아니라 `가상 - 0xffff_ffff_8000_0000`으로 계산한다.
- 평탄 이미지: file_bytes = 가장 뒤 구역의 (p_vaddr + p_filesz) − 시작. 구역 사이 빈 곳은 0. mem_bytes = 가장 뒤 (p_vaddr + p_memsz) − 시작을 4096으로 올린 값.

링커 스크립트와 커널 크레이트는 뼈대(총괄) 몫이다. 링커 스크립트는 `kernel/build.rs`의 `cargo:rustc-link-arg-bins=-T...`로 절대 경로를 주면 어디서 불러도 된다.

## 7. mkimage
`./mkimage [--no-fs] [--kernel ELF] OUT.img SIZE_MIB DEST=SRC [DEST=SRC ...]` (CONTRACT.md 2절)

검증기는 앞의 두 선택을 쓰지 않는다. `--no-fs`는 파티션을 비워 두고(파일은 줄 수 없음), `--kernel`은 커널을 빌드하지 않고 준 ELF를 쓴다.

`mkimage`는 얇은 bash 스크립트다.
1. 부른 곳의 폴더를 바꾸지 않으므로 상대 경로가 그대로 통한다. PATH 끝에 `$HOME/.cargo/bin`을 더한다.
2. `nasm`, `cargo`, `x86_64-unknown-none` 타깃이 없으면 무엇을 설치해야 하는지 적고 실패한다. 스스로 설치하지는 않는다.
3. `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_TARGET`을 지우고(있으면 `.cargo/config.toml`을 이겨 버림) 커널과 도구를 `cargo build --release --offline`으로 빌드한다. 결과는 늘 `target/`에 둔다.
   바뀐 것이 없으면 다시 빌드하지 않는다. 동시에 여러 번 불려도 cargo의 잠금이 순서를 세운다.
4. `nasm -f bin`으로 MBR(정확히 512바이트)과 stage2(32,256바이트 이하)를 만들고 도구를 부른다.

빌드 출력은 모두 표준 오류로 간다. 성공하면 표준 출력에 한 줄(`OUT.img: 128 MiB, kernel … bytes, fs from LBA …`).

도구(`tools/`, 크레이트 `ondol-tools`, 실행 파일 `ondol-mkimage`):

| 파일 | 하는 일 | 맡음 |
|---|---|---|
| `src/main.rs` | 인자 읽기, 순서대로 부르기 | 부트로더 |
| `src/kernel.rs` | ELF 검사, 평탄 이미지, 머리, CRC-32 | 부트로더 |
| `src/layout.rs` | `place(image: &File, bytes: u64, mbr, stage2, kernel) -> io::Result<Partition { first_block, blocks }>` | 부트로더 |
| `src/rootfs.rs` | `build(image, first_block, blocks, files)` | 파일시스템 |

- `DEST=SRC`는 첫 `=`에서 나눈다. `DEST`는 `/`로 시작하고 `.`, `..`, 빈 이름이 없어야 하며 겹치면 실패. `SRC`는 일반 파일이어야 한다.
- 같은 폴더의 임시 파일에 만들고, 다 되면 `OUT.img`로 이름을 바꾼다. 중간에 실패하면 임시 파일을 지우므로 반쯤 만든 이미지가 남지 않는다.
- 커널과 파일시스템이 들어갈 자리가 없으면 필요한 크기를 적고 실패한다.
- 같은 입력이면 P 앞쪽은 항상 같은 바이트다. 디스크 서명은 고정값 `ONDL`.

## 8. 시험
`boot/test/run.py [이름 ...]`(전체 10초 안팎)과 `cargo test -p ondol-tools`.
`boot/test/kernel.rs`는 5절의 상태를 0xE9에 그대로 적는 시험 커널이고, `run.py`가 이 글에서 따로 계산한 값과 견준다.
1. 부팅: 레지스터, CR0·CR3·CR4·EFER, 매핑 세 곳의 모든 2MB 페이지, BootInfo와 E820 합계, bss, 커널 끝까지의 해시. COM1에 stage2가 아무것도 쓰지 않는지, LOG에 `Triple fault`가 없는지.
2. 커널 크기: 섹터 경계와 32KB 경계의 앞뒤, 1MB, 16MB.
3. 더러운 메모리: 메모리를 1로 채우고 재설정한 뒤 두 번째 부팅에서 bss와 BootInfo의 빈 칸이 0인지.
4. 다른 기기: q35, IDE 디스크, 메모리 6GB. 부팅이 디스크를 한 바이트도 바꾸지 않는지.
5. 망가뜨리기: 커널 첫 비트와 마지막 비트, 머리의 칸마다, stage2 서명, 잘린 디스크, 메모리 4MB, 기능이 빠진 CPU 다섯 가지. 모두 정한 문구로 멈추고 그대로 멈춰 있어야 한다.
6. 읽기 오류: QEMU의 blkdebug로 특정 섹터를 늘 실패하게 하면 멈추고, 두 번만 실패하게 하면 다시 읽어 부팅한다.
7. `mkimage`: 잘못된 인자와 실패가 옛 파일을 건드리지 않고 임시 파일도 남기지 않는지, 다른 폴더, 이상한 `RUSTFLAGS`, 동시에 세 번.

SeaBIOS는 504KB보다 작은 디스크를 부팅하지 못한다(CHS 계산이 0이 됨). 우리 이미지는 늘 1MiB보다 크다.

## 9. 부트로더 없는 길: PVH (v4)
위의 길은 그대로 있고, 호스트가 커널 ELF를 스스로 메모리에 올려 바로 시작하는 길이 하나 더 있다. QEMU의 `-kernel`이 이 문으로 들어온다. 코드는 `kernel/src/arch/pvh.rs`(사용자가 준 번들에서 가져와 자리와 상관없이 돌게 고침).

- **ELF**: `PT_NOTE` 하나에 `Xen`/18번(`XEN_ELFNOTE_PHYS32_ENTRY`) 노트 하나. 값은 8바이트(QEMU가 8바이트를 읽는다), 정렬 4. `PT_LOAD`의 `p_paddr`는 가상 주소 − 0xffff_ffff_8000_0000. 올리는 쪽이 `p_filesz` 뒤를 `p_memsz`까지 0으로 채워야 한다.
- **받는 상태**: 32비트 보호 모드, 페이징 끔, 인터럽트 끔, `EBX` = `hvm_start_info`(판 1 이상, 메모리 지도 있음)의 물리 주소. `hvm_start_info`, 지도, 명령줄, ACPI 표는 4GiB 아래.
- **`boot`에 넘기는 상태**: 5절과 같은 매핑. 임시 페이지 표 여덟 장, GDT, 스택이 1MiB 아래가 아니라 커널 이미지 안에 있다. 호스트가 1MiB 아래 어디에 무엇을 두었는지 알 수 없기 때문이다.
- **명령줄**: 2,048바이트까지. 더 길면 자르지 않고 멈춘다. 원문은 `/proc/cmdline`. 커널이 아는 열쇠는 `kernel/src/cmdline.rs`에 있다. 모르는 열쇠는 그냥 두고, 아는 열쇠의 값이 틀리면 멈춘다.

| 열쇠 | 뜻 |
|---|---|
| `init=/자리` | PID 1로 띄울 프로그램. 없으면 `/bin/busybox init` |
| `ondol.root=vdXN@자리+길이` | 파티션의 이 바이트들이 `/`의 파일시스템이다([UPDATE.md](UPDATE.md) 4절). 읽기 전용. 없으면 `vda1` 전체 |
| `ondol.launcher` | 포트 0xe8에서 실행기가 듣는다(같은 문서 5절). 패닉하면 멈추지 않고 다시 켠다 |

## 10. 커널의 자리 옮기기: KASLR (v4)
커널은 0xffff_ffff_8020_0000에 놓이게 링크하고 물리 메모리 2MiB에 올리지만, 돌기는 부팅마다 다른 자리에서 돈다.

- **어디로**: 마지막 1GiB(0xffff_ffff_c000_0000부터)의 4KiB 단위 아무 데나, 마지막 2MiB만 빼고. 2^18가지쯤이다. 물리 자리는 옮기지 않는다.
- **무엇으로**: 프로세서의 난수(`rdrand`)와, CPUID를 여러 번 부르는 데 걸린 시간의 낮은 자리들. 난수 명령이 없어도 부팅마다 다르다.
- **어떻게**: `boot.rs`의 `slide`가 IDT도 없는 때에 새 자리의 페이지 표를 만들어 올리는 쪽의 표에 걸고, 데이터 안의 모든 주소에 옮긴 만큼을 더한다. 주소들의 목록은 링커가 RELR 형식으로 만든다(1KiB 남짓). 목록에 안 들어가는 것이 하나라도 있으면 링크가 실패한다. 그런 주소(vtable, 함수 포인터 표, GOT)는 `.rodata`에 있어서 `paging::init` 뒤로는 못 고친다.
- **새는 곳 막기**: 프로그램은 `sidt`, `sgdt`로 표가 어디 있는지 물을 수 있다. UMIP가 있는 프로세서에서는 막고, 없을 때를 위해 IDT는 늘 같은 자리(`mm::TABLES`)에서 보이게 하고 GDT와 TSS는 힙에 둔다(`desc::hide`).
- **숨기지 않는 것**: 직접 매핑, 커널 스택, 힙의 자리는 고정이다. 유저가 못 읽는 것은 페이지 권한 때문이지 자리를 몰라서가 아니다. 유저 모드에서도 커널의 매핑이 표에 남아 있으므로(KPTI 없음), 페이지 표를 걷는 시간을 재는 공격은 자리를 알아낼 수 있다.
- **패닉**은 옮긴 거리(`moved by`)를 찍고, 스택의 주소는 링크한 자리로 되돌려 찍는다. ELF의 기호와 그대로 맞는다. `tests/hang.py`는 게스트의 메모리에서 거리를 알아낸다.
