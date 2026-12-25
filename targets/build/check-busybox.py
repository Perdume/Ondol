#!/usr/bin/env python3
"""targets/busybox가 Alpine이 서명해 내놓은 busybox-static 패키지 속 파일 그대로인지 확인한다.
쓰는 법: check-busybox.py <패키지.apk> <Alpine 공개키> <busybox>

.apk는 gzip 덩어리 셋을 이어 붙인 것이다: 서명, 제어 정보(.PKGINFO), 파일.
서명은 제어 덩어리에 대한 것이고, 제어 정보의 datahash가 파일 덩어리의 SHA-256이다."""
import hashlib, io, os, subprocess, sys, tarfile, tempfile, zlib

apk, key, target = (open(p, "rb").read() for p in sys.argv[1:4])
parts = []
rest = apk
while rest:
    d = zlib.decompressobj(31)
    raw = d.decompress(rest) + d.flush()
    parts.append((rest[: len(rest) - len(d.unused_data)], raw))
    rest = d.unused_data
assert len(parts) == 3, "gzip 덩어리가 셋이 아님"
(sig_gz, sig), (ctl_gz, ctl), (data_gz, data) = parts

sigtar = tarfile.open(fileobj=io.BytesIO(sig + bytes(1024)))
member = sigtar.getmembers()[0]
assert member.name == ".SIGN.RSA." + os.path.basename(sys.argv[2]), "서명한 키가 다름: " + member.name
with tempfile.TemporaryDirectory() as t:
    for name, blob in (("sig", sigtar.extractfile(member).read()), ("ctl", ctl_gz)):
        with open(os.path.join(t, name), "wb") as f:
            f.write(blob)
    r = subprocess.run(["openssl", "dgst", "-sha1", "-verify", sys.argv[2], "-signature", t + "/sig", t + "/ctl"],
                       capture_output=True, text=True)
assert r.returncode == 0 and "Verified OK" in r.stdout, "서명이 맞지 않음: " + r.stdout + r.stderr
info = tarfile.open(fileobj=io.BytesIO(ctl + bytes(1024))).extractfile(".PKGINFO").read().decode()
fields = dict(l.split(" = ", 1) for l in info.splitlines() if " = " in l and not l.startswith("#"))
assert fields["datahash"] == hashlib.sha256(data_gz).hexdigest(), "파일 덩어리 해시가 다름"
inside = tarfile.open(fileobj=io.BytesIO(data)).extractfile("bin/busybox.static").read()
assert inside == target, "busybox가 패키지 속 파일과 다름"
print(f"ok: {fields['pkgname']} {fields['pkgver']} ({fields['arch']}), 서명 확인, 파일 그대로, sha256 {hashlib.sha256(target).hexdigest()}")
