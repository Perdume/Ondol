"""The unmodified Alpine Linux packages of verifier v3, and which of their files the guest gets.

The packages in apk/ are byte for byte what dl-cdn.alpinelinux.org served, signature included.
`guest_files()` unpacks them in memory: {guest path: bytes}.  Nothing is changed on the way.  A
symbolic link in a package becomes a copy of what it points to, because `mkimage` only knows files.

    python3 targets_v3/assets.py            list every guest file with its SHA-256
    python3 targets_v3/assets.py --verify   check the RSA signature of every package (needs openssl)
"""
import hashlib
import io
import os
import posixpath
import subprocess
import sys
import tarfile
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
KEY = os.path.join(HERE, "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub")

# Parts of the packages that nothing here ever opens.
SKIP = ("usr/share/", "etc/", "lib/apk/", "usr/lib/pkgconfig/", "usr/libexec/git-core/mergetools/",
        "usr/lib/python3.14/idlelib/", "usr/lib/python3.14/ensurepip/", "usr/lib/python3.14/turtledemo/",
        "usr/lib/python3.14/pydoc_data/", "usr/lib/python3.14/lib2to3/")
KEEP = ("usr/share/git-core/",)
# Of the 200 MiB of Python's own tests only what the six modules under test import.
TESTS = "usr/lib/python3.14/test/"
TESTS_KEEP = ("__init__.py", "__main__.py", "regrtest.py", "lock_tests.py", "support/", "libregrtest/", "certdata/",
              "subprocessdata/", "test_json/", "test_sqlite3/", "test_asyncio/", "test_hashlib.py",
              "test_threading.py", "test_threading_local.py", "test_subprocess.py", "test_unittest/__init__.py")
# The links to programs that are used.
PROGRAMS = {"/usr/bin/python3", "/usr/bin/git-upload-pack"}


def packages():
    folder = os.path.join(HERE, "apk")
    return [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.endswith(".apk")]


def members(path):
    """The three gzip streams of an .apk: (compressed, plain) for signature, control data, files."""
    with open(path, "rb") as f:
        rest = f.read()
    out = []
    while rest:
        d = zlib.decompressobj(31)
        plain = d.decompress(rest) + d.flush()
        if not d.eof:
            raise ValueError("%s is cut off" % path)
        out.append((rest[:len(rest) - len(d.unused_data)], plain))
        rest = d.unused_data
    if len(out) != 3:
        raise ValueError("%s is not a signed package" % path)
    return out


def wanted(name):
    if name.startswith(TESTS):
        return name[len(TESTS):].startswith(TESTS_KEEP)
    return name.startswith(KEEP) or not name.startswith(SKIP)


def guest_files():
    files, links = {}, {}
    for path in packages():
        with tarfile.open(fileobj=io.BytesIO(members(path)[2][1])) as tar:
            for m in tar:
                if m.isreg() and wanted(m.name):
                    files["/" + m.name] = tar.extractfile(m).read()
                elif m.issym() and wanted(m.name):
                    links["/" + m.name] = posixpath.normpath(posixpath.join("/", posixpath.dirname(m.name), m.linkname))
    for name, target in links.items():
        while target in links:
            target = links[target]
        # Only shared libraries and programs: git has a hundred more names for itself.
        if target in files and (".so" in name or name in PROGRAMS):
            files[name] = files[target]
    return files


def check_signatures():
    for path in packages():
        (sig, control, data) = members(path)
        with tarfile.open(fileobj=io.BytesIO(sig[1] + bytes(1024))) as tar:
            m = tar.getmembers()[0]
            if m.name != ".SIGN.RSA." + os.path.basename(KEY):
                raise ValueError("%s: signed with another key" % path)
            blob = tar.extractfile(m).read()
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (("sig", blob), ("control", control[0])):
                with open(os.path.join(tmp, name), "wb") as f:
                    f.write(content)
            subprocess.run(["openssl", "dgst", "-sha1", "-verify", KEY, "-signature", tmp + "/sig", tmp + "/control"],
                           check=True, stdout=subprocess.DEVNULL)
        with tarfile.open(fileobj=io.BytesIO(control[1] + bytes(1024))) as tar:
            info = tar.extractfile(".PKGINFO").read().decode()
        if "datahash = " + hashlib.sha256(data[0]).hexdigest() not in info.splitlines():
            raise ValueError("%s: the files do not match the signed hash" % path)
        print("signature ok", os.path.basename(path))


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify"]:
        check_signatures()
    else:
        for name, blob in sorted(guest_files().items()):
            print(hashlib.sha256(blob).hexdigest(), " " + name)
