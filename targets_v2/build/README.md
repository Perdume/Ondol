# tcc 자산 (G9)

`targets_v2/tcc/`는 게스트 안에서 스스로를 컴파일할 C 컴파일러 한 벌이다. 소스와 라이브러리는 받은 그대로이고, 고친 줄이 없다.

| 자리 | 게스트에서 | 무엇 |
|---|---|---|
| `stage1_tcc` | `/bin/tcc` | 아래 소스를 호스트 gcc와 musl로 정적 빌드한 tcc. ET_EXEC, `PT_INTERP`와 `PT_DYNAMIC` 없음 |
| `src/` | `/usr/src/tcc/` | 공식 소스 87개와 공식 `configure`가 만든 `config.h` |
| `sysroot/include/` | `/usr/include/` | musl 헤더 216개 |
| `sysroot/lib/` | `/usr/lib/` | `crt1.o crti.o crtn.o libc.a` |
| `sysroot/lib/tcc/` | `/usr/lib/tcc/` | tcc 자체 `include/`(소스 트리의 것과 같음)와 `libtcc1.a` |
| `build.json` | | 게스트 경로 표, 확정한 명령, 기대 해시 |
| `MANIFEST.sha256` | | 위 파일 321개의 해시 |

확인: `python3 check-tcc.py`. 인터넷 없이 소스를 커밋 번호까지 해시 사슬로, musl을 패키지 서명으로 견주고, 부트스트랩을 stage4까지 다시 돌린다(1초쯤).
처음부터 다시 만들기: `git clone https://repo.or.cz/tinycc.git && ./make-tcc.sh tinycc.git`. 두 번 만들어 모든 파일이 같은 바이트였다(Ubuntu 24.04, gcc 13.3.0, binutils 2.42).

## 확정한 명령
`/usr/src/tcc`에서:
```
{CC} -static -o {OUT} -I. -DONE_SOURCE=0 tcc.c libtcc.c tccpp.c tccgen.c tccdbg.c tccelf.c tccasm.c tccrun.c x86_64-gen.c x86_64-link.c i386-asm.c
```
stage2는 `{CC}`=`/bin/tcc`, stage3은 `{CC}`=`/tmp/tcc_stage2`. 파일 목록은 공식 Makefile이 x86-64용으로 컴파일하는 것 전부다.

호스트에서 stage2 = stage3 = stage4 = `8106609d4ecd562a10639d020163fcf4e01dc0867dc75a025885cd0018b9c6e2`.

출력 이름, 환경 변수, umask, 파일 시각, 이미 있는 출력 파일을 바꿔도 해시가 같다. **소스를 절대 경로로 부르면 달라진다**(`assert`가 `__FILE__`을 담음). 그래서 폴더와 상대 이름까지 명령의 일부로 본다.

`build.json`의 `libtcc1`은 `libtcc1.a`를 다시 만드는 명령이다. stage1, 2, 3, 4가 만든 것이 모두 잠근 파일과 같은 바이트다. 게스트에서 덤으로 확인할 수 있다.

## 받은 곳
**tcc**: 공식 저장소 https://repo.or.cz/tinycc.git 의 커밋 `b7f9029d4683bb6081de7052bc5dbac2eb14c0bd`(2026-12-24, 판 이름 `0.9.28rc`).
`tests/`, `win32/`, `examples/`와 점으로 시작하는 파일은 이 컴파일러를 만드는 데 안 쓰여 뺐다. `tinycc-objects/`는 커밋과 폴더의 git 오브젝트 넷이라, 커밋 번호 하나만 믿으면 파일마다 진짜인지 확인된다.

이 판을 고른 까닭 (모두 직접 돌려 봄):
- 정식 배포판 0.9.27(2017)은 요즘 musl의 `libc.a`와 정적으로 링크한 프로그램이 시작하자마자 엉뚱한 주소로 뛰어 SIGSEGV로 죽는다. stage2도 그렇다. 고치려면 소스를 고쳐야 해서 못 쓴다.
- Alpine 3.25가 싣는 날짜의 판(2026-07-14, `d9d02c56`)은 stage3까지는 되지만 `va_arg`를 쓰는 작은 프로그램이 `unresolved reference to 'abort'`로 링크되지 않는다. 2026-10-03의 `43c7708b`(tccelf: Fix static linking with musl)가 이것을 고쳤다.
- 고른 커밋은 그 뒤의 x86-64 고침(긴 실수의 정수 변환과 스택 인자, `PT_GNU_STACK`)까지 담는다.

**musl**: Alpine v3.25 `musl-dev` 1.2.6-r7, https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/musl-dev-1.2.6-r7.apk . Alpine 빌드 서버의 RSA 서명을 확인했다. CDN은 새 판이 나오면 옛 패키지를 지우므로 여기에 함께 둔다.

**configure 선택**: `make-tcc.sh`에 있다. `--config-predefs=no`는 tcc가 미리 정의한 매크로를 바이너리에 굽지 않고 `/usr/lib/tcc/include/tccdefs.h`에서 읽게 하는 공식 선택이다. 생성 파일이 `config.h` 하나로 준다. 경로, triplet, OS 판 번호를 모두 적어 줘서 `config.h`가 호스트에 흔들리지 않는다.

## 컴파일러를 믿을 수 있나
- 이 커밋의 공식 시험 `tests/tests2`는 호스트에서 기본 설정으로 142개가 모두 통과한다. 이 sysroot로 정적 링크해서도 돌렸는데, 어긋난 21개는 모두 정적 musl에서 안 되는 기능(`-run`, `-b` 경계 검사, 공유 라이브러리)이나 컴파일 경고를 출력 파일에 담지 않은 실행 방식 탓이었다.
- csmith로 만든 무작위 C 프로그램 1,993개(시드 1~119, 1000~1099, 2000~3999에서 5초 안에 끝나는 것)의 출력과 종료 코드가 gcc 것과 모두 같았다. stage1(gcc가 만든 tcc)과 stage3(tcc가 만든 tcc)이 내놓은 `.o`도 모두 같은 바이트였다.

## 쓸 때 알아 둘 것
- 네 파일 프로젝트: `/tmp/tcc_stage3 -c a.c -o a.o`를 파일마다 따로 돌리고 `/tmp/tcc_stage3 -static -o prog a.o b.o c.o d.o`로 링크한다. **`-static`을 빼면** 해석기가 `/lib/ld-musl-x86_64.so.1`인 동적 파일이 나온다.
- `-lm`은 주지 않는다. musl은 수학 함수가 `libc.a`에 있고, 빈 `libm.a`는 넣지 않았다.
- `-run`과 `-b`는 정적 tcc에서 안 된다. `__int128`과 `_Complex`도 없다.
- 한 번 빌드에 메모리 10MB쯤, 이 컨테이너에서 0.1초쯤 든다.
- 부르는 시스콜은 `docs/TCC.md`.
