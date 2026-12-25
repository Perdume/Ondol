"""Alpine .apk를 열고 서명까지 확인한다. .apk는 gzip 덩어리 셋(서명, 제어 정보, 파일)을 이어 붙인 것이다."""
import hashlib, io, os, subprocess, tarfile, tempfile, zlib


def open_apk(path, key):
    """서명과 해시가 맞으면 (PKGINFO 사전, {경로: 내용})을 돌려준다. 아니면 AssertionError."""
    parts, rest = [], open(path, "rb").read()
    while rest:
        d = zlib.decompressobj(31)
        raw = d.decompress(rest) + d.flush()
        parts.append((rest[: len(rest) - len(d.unused_data)], raw))
        rest = d.unused_data
    assert len(parts) == 3, "gzip 덩어리가 셋이 아님"
    (_, sig), (ctl_gz, ctl), (data_gz, data) = parts
    sigtar = tarfile.open(fileobj=io.BytesIO(sig + bytes(1024)))
    member = sigtar.getmembers()[0]
    assert member.name == ".SIGN.RSA." + os.path.basename(key), "서명한 키가 다름: " + member.name
    with tempfile.TemporaryDirectory() as t:
        for name, blob in (("sig", sigtar.extractfile(member).read()), ("ctl", ctl_gz)):
            with open(os.path.join(t, name), "wb") as f:
                f.write(blob)
        r = subprocess.run(["openssl", "dgst", "-sha1", "-verify", key, "-signature", t + "/sig", t + "/ctl"],
                           capture_output=True, text=True)
    assert r.returncode == 0 and "Verified OK" in r.stdout, "서명이 맞지 않음: " + r.stdout + r.stderr
    info = tarfile.open(fileobj=io.BytesIO(ctl + bytes(1024))).extractfile(".PKGINFO").read().decode()
    fields = dict(l.split(" = ", 1) for l in info.splitlines() if " = " in l and not l.startswith("#"))
    assert fields["datahash"] == hashlib.sha256(data_gz).hexdigest(), "파일 덩어리 해시가 다름"
    tar = tarfile.open(fileobj=io.BytesIO(data))
    return fields, {m.name: tar.extractfile(m).read() for m in tar if m.isreg()}
