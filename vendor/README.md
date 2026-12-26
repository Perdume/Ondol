# vendor: 남이 만든 러스트 크레이트

커널의 TCP는 [smoltcp](https://github.com/smoltcp-rs/smoltcp) 0.14.0이고, 업데이트의 서명은 [ed25519-compact](https://github.com/jedisct1/rust-ed25519-compact) 2.8.0이다. 여기 있는 것은 crates.io에서 `cargo vendor`로 받은 그대로이고,
한 글자도 고치지 않았다. 각 폴더의 `.cargo-checksum.json`에 crates.io가 정한 묶음의 해시(`package`)와 파일마다의 해시가 있고,
`cargo`가 빌드할 때마다 견준다. 빌드에 네트워크는 필요 없다.

| 크레이트 | 판 | 라이선스 | 왜 |
|---|---|---|---|
| smoltcp | 0.14.0 | 0BSD | TCP 상태 기계, 송수신 버퍼, 재전송, 혼잡 제어 |
| heapless, hash32, stable_deref_trait | 0.9.4 등 | MIT 또는 Apache-2.0 | smoltcp가 쓰는 고정 크기 자료 구조 |
| managed | 0.8.0 | 0BSD | smoltcp의 빌린 버퍼와 가진 버퍼 |
| bitflags, byteorder, cfg-if | | MIT 또는 Apache-2.0 (byteorder는 Unlicense 또는 MIT) | smoltcp가 씀 |
| ed25519-compact | 2.8.0 | MIT | 패키지의 Ed25519 서명([UPDATE.md](../docs/UPDATE.md)). 호스트와 게스트의 프로그램만 쓰고 커널에는 안 들어간다. RFC 8032의 예로 확인 |
| hayro 0.10, hayro-*, vello_cpu, vello_common, kurbo, peniko, skrifa, read-fonts 등 | | MIT 또는 Apache-2.0 | 검역 기계 안에서 PDF를 그림으로 그린다([GUEST.md](../docs/GUEST.md)) |
| png, image-webp, zune-jpeg, zune-core, fdeflate, flate2, miniz_oxide, zlib-rs, crc32fast, simd-adler32, adler2 | | MIT, Apache-2.0, Zlib, 0BSD | 검역 기계 안에서 그림과 ZIP을 푼다. miniz_oxide는 호스트의 실행기가 PNG와 PDF를 압축할 때도 쓴다 |
| moxcms, pxfm, pic-scale | | BSD-3-Clause 또는 Apache-2.0 | 그림에 든 색 프로파일을 sRGB로 바꾼다 |
| brotli, brotli-decompressor, alloc-stdlib, alloc-no-stdlib | | BSD-3-Clause, MIT | hayro가 쓰는 글꼴 표를 푼다 |
| yoke, zerofrom, unicode-ident | | Unicode-3.0 | 위의 것들이 씀 |
| 나머지(arrayvec, bytemuck, memchr, once_cell, phf, smallvec, syn, thiserror 등) | | MIT, Apache-2.0, Zlib, Unlicense 가운데 하나 이상 | 위의 것들이 씀 |
| defmt | | 0BSD | **진짜가 아닌 빈 크레이트.** 켜지 않는 선택 의존성인데도 `cargo`가 이름을 찾기 때문에 자리만 채운다 |

hayro부터 아래의 것은 게스트의 `ondol-cdr`에만 들어간다(호스트의 `miniz_oxide` 하나는 빼고). 믿을 수 없는 파일을 읽는 코드는 호스트의 어떤 프로그램에도 넣지 않는다.
강한 카피레프트 라이선스는 하나도 없다. 저마다의 라이선스 글은 그 폴더에 있다.

smoltcp에 켠 기능: `alloc medium-ip proto-ipv4 socket-tcp socket-tcp-reno assembler-max-segment-count-32`.
CUBIC은 `f64::powi`가 필요해 `no_std` 커널에서는 컴파일되지 않는다.
