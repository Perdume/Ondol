# targets_v3: 고치지 않은 진짜 리눅스 프로그램

`apk/`의 파일은 Alpine Linux v3.25 (x86_64, `main`과 `community`) 공식 저장소에서 받은 패키지 그대로다. 풀거나 다시 묶지 않았다.
`alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub`은 Alpine의 공개 키이고, `python3 -I targets_v3/assets.py --verify`가
모든 패키지의 서명과 그 안의 해시를 이 키로 확인한다.

`assets.py`가 패키지에서 게스트에 넣을 파일을 고른다. 심볼릭 링크는 가리키는 파일의 사본이 된다(`mkimage`에 링크가 없어서).
프로그램과 라이브러리의 바이트는 하나도 바뀌지 않는다.

| 폴더, 파일 | 무엇 |
|---|---|
| `apk/` | python3, git, redis, curl, openssl, 이들이 쓰는 공유 라이브러리와 `ld-musl-x86_64.so.1` |
| `python_tests.json` | 돌릴 CPython 자체 시험과, 진짜 리눅스에서 확인한 최소 실행 수와 최대 건너뜀 수 |
| `guest/work.py`, `abi.py` | 게스트와 호스트의 파이썬이 똑같은 출력을 내야 하는 일 |
| `guest/aslr.py`, `udp_echo.py`, `fetch.py` | 주소 무작위 확인, UDP 되돌려 주기, `ssl` 모듈로 내려받기 |

## 소스와 라이선스
패키지마다 `.PKGINFO`에 라이선스(`license`)와 빌드 방법의 커밋(`commit`)이 적혀 있다. 그 커밋의
`https://gitlab.alpinelinux.org/alpine/aports`에 있는 `APKBUILD`가 원본 소스의 주소, 해시, 덧댄 패치를 모두 적고,
Alpine은 소스 묶음을 `https://distfiles.alpinelinux.org/distfiles/v3.25/`에 둔다.
GPL, LGPL, AGPL인 것: git, libgcc와 libstdc++, libidn2, libunistring, readline, redis, xz-libs의 일부, zstd-libs(BSD를 골라도 됨).
