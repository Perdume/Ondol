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
| defmt | | 0BSD | **진짜가 아닌 빈 크레이트.** 켜지 않는 선택 의존성인데도 `cargo`가 이름을 찾기 때문에 자리만 채운다 |

켠 기능: `alloc medium-ip proto-ipv4 socket-tcp socket-tcp-reno assembler-max-segment-count-32`.
CUBIC은 `f64::powi`가 필요해 `no_std` 커널에서는 컴파일되지 않는다.
