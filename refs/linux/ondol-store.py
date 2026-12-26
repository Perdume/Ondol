#!/usr/bin/python3 -IB
"""Reference for docs/STORE.md, in Python, for the reference Linux only: the positive control of the /store
part of verify_os_v3.py, and with a word in /etc/store-sabotage the negative ones.  Not part of Ondol."""
import ctypes
import fcntl
import hashlib
import io
import os
import re
import shutil
import sys
import tarfile
import warnings  # noqa: F401  (os.execvpe imports it, when /usr/lib/python3.14 is already out of sight)
import zlib

STORE, DATA, STATE = "/store", "/data/apps", "/var/lib/ondol-store"
RDONLY, NOSUID, REMOUNT, BIND, REC, PRIVATE = 1, 2, 32, 4096, 16384, 1 << 18
libc = ctypes.CDLL(None, use_errno=True)
try:
    BROKEN = open("/etc/store-sabotage").read().split()
except OSError:
    BROKEN = []


def fail(text):
    sys.exit("ondol-store: " + text)


def mount(src, dst, kind=None, flags=0, data=None):
    enc = lambda s: s.encode() if s else None
    if libc.mount(enc(src), enc(dst), enc(kind), ctypes.c_ulong(flags), enc(data)):
        fail("mount %s on %s: %s" % (src, dst, os.strerror(ctypes.get_errno())))


def bind(src, dst, ro):
    mount(src, dst, None, BIND)
    if ro:
        mount(None, dst, None, BIND | REMOUNT | RDONLY)


def streams(path):
    with open(path, "rb") as f:
        rest = raw = f.read()
    out = []
    while rest:
        d = zlib.decompressobj(31)
        plain = d.decompress(rest) + d.flush()
        out.append((rest[:len(rest) - len(d.unused_data)], plain))
        rest = d.unused_data
    return raw, out


def package(path, quick=True):
    raw, parts = streams(path)
    with tarfile.open(fileobj=io.BytesIO(parts[1][1] + bytes(1024))) as t:
        info = t.extractfile(".PKGINFO").read()
    pairs = [l.split(" = ", 1) for l in info.decode().splitlines() if " = " in l]
    get = lambda k: [v for w, v in pairs if w == k]
    cut = lambda v: re.split("[<>=~]", v)[0]
    if "trusting" not in BROKEN and hashlib.sha256(parts[2][0]).hexdigest() != get("datahash")[0]:
        fail("%s is damaged" % path)
    name = "%s-%s-%s" % (hashlib.sha256(raw).hexdigest(), get("pkgname")[0], get("pkgver")[0])
    return name, info, parts[2][1], {cut(v) for v in get("depend")}, {cut(v) for v in get("provides")} | {get("pkgname")[0]}


def apps():
    return {a: open("%s/%s" % (STATE, a)).read().split() for a in sorted(os.listdir(STATE)) if a[0] != "."}


def install(app, main, folder):
    everything, broken = {}, {}
    for n in sorted(os.listdir(folder)):
        try:
            p = package(os.path.join(folder, n))
            everything.update((x, p) for x in p[4])
        except (SystemExit, zlib.error, tarfile.TarError, IndexError) as e:
            broken[n] = e
    found, todo = {}, [main]
    while todo:
        need = todo.pop()
        if need[0] != "/":
            if need not in everything:
                fail("%s is needed and not there. %s" % (need, " ".join(broken)))
            p = everything[need]
            if p[0] not in found:
                found[p[0]] = p
                todo += p[3]
    names = []
    for name, info, data, _, _ in found.values():
        if "twice" in BROKEN:
            name += "-" + app
        names.append(name)
        if os.path.exists(os.path.join(STORE, name)):
            continue
        tmp = os.path.join(STORE, ".new")
        shutil.rmtree(tmp, ignore_errors=True)
        os.mkdir(tmp)
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            t.extractall(tmp, filter="tar")
        with open(tmp + "/.PKGINFO", "wb") as f:
            f.write(info)
        os.sync()
        os.rename(tmp, os.path.join(STORE, name))
    os.makedirs(os.path.join(DATA, app), exist_ok=True)
    with open(STATE + "/.new", "w") as f:
        f.write("\n".join(sorted(names)) + "\n")
    os.rename(STATE + "/.new", os.path.join(STATE, app))


def merge(root, sources, at):
    """`at` of all packages in one folder: links are made again, a folder that only one has is bound whole."""
    names = {}
    for s in sources:
        for n in os.listdir(s + at):
            names.setdefault(n, []).append(s)
    for n, who in names.items():
        path = "%s/%s" % (at, n)
        src, dst = who[0] + path, root + path
        if os.path.islink(src):
            os.symlink(os.readlink(src), dst)
        elif os.path.isdir(src):
            os.mkdir(dst)
            if len(who) == 1 and at:
                bind(src, dst, "writable" not in BROKEN)
            else:
                merge(root, who, path)
        elif n != ".PKGINFO":
            open(dst, "w").close()
            bind(src, dst, "writable" not in BROKEN)


def run(app, argv):
    objects = apps().get(app) or fail("no app %s" % app)
    if libc.unshare(0x20000):
        fail("unshare: %s" % os.strerror(ctypes.get_errno()))
    mount(None, "/", None, REC | PRIVATE)
    root = STATE + "/.root"
    mount("view", root, "tmpfs", 0, "mode=755")
    for d in ("store", "bin", "etc", "proc", "sys", "dev", "tmp", "data", "data/apps", "data/apps/" + app, "root"):
        os.mkdir("%s/%s" % (root, d))
    for n in os.listdir(STORE) if "everything" in BROKEN else objects:
        os.mkdir("%s/store/%s" % (root, n))
        bind("%s/%s" % (STORE, n), "%s/store/%s" % (root, n), "writable" not in BROKEN)
    if "etc" in (d for o in objects for d in os.listdir(os.path.join(STORE, o))):
        os.rmdir(root + "/etc")
    merge(root, [os.path.join(STORE, o) for o in objects], "")
    for n in ("passwd", "group", "hosts", "resolv.conf"):
        if os.path.exists("/etc/" + n):
            open(root + "/etc/" + n, "w").close()
            bind("/etc/" + n, root + "/etc/" + n, True)
    bind("/bin", root + "/bin", True)
    for d in ("proc", "sys", "dev"):
        mount("/" + d, "%s/%s" % (root, d), None, BIND | REC)
    mount("tmp", root + "/tmp", "tmpfs", 0, "mode=1777")
    bind("%s/%s" % (DATA, app), "%s/data/apps/%s" % (root, app), False)
    if "writable" not in BROKEN:
        mount(None, root, None, REMOUNT | RDONLY)
    os.chdir(root)
    if libc.syscall(155, b".", b".") or libc.umount2(b".", 2):
        fail("pivot_root: %s" % os.strerror(ctypes.get_errno()))
    home = "%s/%s" % (DATA, app)
    os.chdir(home)
    env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": os.environ.get("LANG", "C"), "TERM": os.environ.get("TERM", "dumb")}
    try:
        os.execvpe(argv[0], argv, env)
    except OSError as e:
        print("ondol-store: %s: %s" % (argv[0], e.strerror), file=sys.stderr)
        os._exit(127 if isinstance(e, FileNotFoundError) else 126)


def main():
    for d in (STORE, DATA, STATE + "/.root"):
        os.makedirs(d, exist_ok=True)
    what, args = (sys.argv[1:] or ["help"])[0], sys.argv[2:]
    if what == "run":
        run(args[0], [a for i, a in enumerate(args[1:]) if i or a != "--"])
    lock = open(STATE + "/.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX)
    if what == "install":
        try:
            install(args[0], args[1], args[args.index("--from") + 1])
        except SystemExit:
            shutil.rmtree(STORE + "/.new", ignore_errors=True)
            raise
    elif what == "remove":
        if args[0] not in apps():
            fail("no app %s" % args[0])
        os.unlink(os.path.join(STATE, args[0]))
        shutil.rmtree(os.path.join(DATA, args[0]))
    elif what == "list":
        print("".join(a + "\n" for a in apps()), end="")
    elif what in ("refs", "gc"):
        users = [o for objects in apps().values() for o in objects]
        for n in sorted(os.listdir(STORE)):
            if what == "refs":
                print(users.count(n), n)
            elif n not in users and "lazy" not in BROKEN or "greedy" in BROKEN and users.count(n) == 1 and "zlib" in n:
                shutil.rmtree(os.path.join(STORE, n))
        if what == "gc" and "crumbs" in BROKEN and apps():
            open(DATA + "/.collected", "w").write("x")
    else:
        fail("install APP PACKAGE --from DIR | remove APP | run APP [--] COMMAND... | list | refs | gc")


main()
