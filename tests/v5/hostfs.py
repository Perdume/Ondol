#!/usr/bin/env python3
"""/mnt/host (docs/CHANNELS.md, section 4): the kernel's file system against the host's server, without the rest of Ondol.

    python3 tests/v5/hostfs.py [SCRIPT]     SCRIPT: a file for the shell in the guest, instead of the one here
"""
import hashlib
import os
import subprocess
import sys
import tempfile
import time

from channels import TARGET, Console, boot, run

# The server runs as it is shipped. Two C libraries, and the standard library, do not do everything alike.
MUSL = "x86_64-unknown-linux-musl"

SCRIPT = r"""
ok() { echo "ok: $1"; }
no() { echo "WRONG: $1"; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1: got '$2', not '$3'"; fi; }
fails() { what=$1 why=$2; shift 2; if r=$("$@" 2>&1); then no "$what: it worked"; else case "$r" in *"$why"*) ok "$what";; *) no "$what: $r";; esac; fi; }
mount -t proc proc /proc; mount -t tmpfs tmpfs /tmp
mount -t hostfs host /mnt/host || no "mount"
cd /mnt/host
grep -q '^host /mnt/host hostfs rw' /proc/mounts && ok "in the list of mounts" || no "not in the list of mounts"
same "a file of the host" "$(cat hello)" "from the host"
same "a name in Korean" "$(cat '한글 이름.txt')" "내용"
same "a large file" "$(sha256sum < large | cut -d' ' -f1)" "$(cat large.sum)"
same "the length" "$(stat -c %s large)" 5000003
same "the time" "$(stat -c %Y old)" 1000000000
same "3000 names" "$(ls many | wc -l)" 3000
same "each once" "$(ls many | sort -u | wc -l)" 3000
fails "a link" "Permission denied" cat link
fails "a file with two names" "Permission denied" cat twice
fails "a pipe" "Permission denied" cat pipe
fails "a link to a folder" "Permission denied" ls out/
fails "making a link" "Operation not permitted" ln -s hello mine
fails "making a second name" "Operation not permitted" ln hello mine
fails "making a pipe" "Operation not permitted" mkfifo mine
fails "a folder that is there" "File exists" mkdir many
fails "a folder with something in it" "Directory not empty" rmdir many
fails "a folder as a file" "Is a directory" sh -c 'echo > many'
fails "nothing there" "No such file" cat nothing
fails "a file as a folder" "Not a directory" cat hello/x
echo one > new; echo two >> new
same "what was written" "$(cat new)" "one
two"
mkdir -p a/b/c; echo deep > a/b/c/d; mv a/b z
same "a folder has moved" "$(cat z/c/d)" deep
(cd z/c; mv /mnt/host/z /mnt/host/y; same "the way back" "$(pwd -P; cat ../c/d)" "/mnt/host/y/c
deep")
fails "a folder into itself" "Invalid argument" mv y y/c/e
exec 5<>open; echo before >&5; rm open; echo after >&5
same "a file without a name" "$(cat /proc/self/fd/5)" "before
after"
exec 5>&-
printf 0123456789 > cut; exec 5<cut; dd if=/dev/null of=cut bs=1 seek=4 2>/dev/null
same "shorter" "$(cat <&5)" 0123; exec 5<&-
dd if=/dev/null of=cut bs=1 seek=8 2>/dev/null
same "longer again" "$(od -An -c cut | tr -s ' ')" ' 0 1 2 3 \0 \0 \0 \0'
mkdir bin; cp /bin/busybox bin/busybox; same "not a program yet" "$(stat -c %a bin/busybox)" 755
chmod 644 bin/busybox; same "no program" "$(stat -c %a bin/busybox)" 644
fails "running it" "Permission denied" bin/busybox true
chmod +x bin/busybox; same "a program" "$(bin/busybox echo runs)" runs
touch -d @1234567890 new; same "a time" "$(stat -c %Y new)" 1234567890
dd if=/dev/urandom of=big bs=1M count=20 2>/dev/null; sha256sum big > /tmp/a; sync; sha256sum -c /tmp/a >/dev/null && ok "20 MiB" || no "20 MiB"
i=0; while [ $i -lt 700 ]; do echo $i > y/$i; i=$((i+1)); done
same "700 files" "$(cat y/[0-9]* | wc -l)" 700
rm -r y/[0-9]*; same "gone" "$(ls y)" c
dd if=/dev/zero of=/tmp/fill bs=1M count=150 2>/dev/null; sha256sum -c /tmp/a >/dev/null && ok "with little memory" || no "with little memory"
rm /tmp/fill
df /mnt/host | tail -1 | grep -q host && ok "df" || no "df"
echo time: $(cut -d' ' -f1 /proc/uptime)
t0=$(cut -d' ' -f1 /proc/uptime); i=0; while [ $i -lt 1000 ]; do [ -e y/c/d ]; i=$((i+1)); done
echo "1000 lookups of three names: $t0 $(cut -d' ' -f1 /proc/uptime)"
t0=$(cut -d' ' -f1 /proc/uptime); cat large large large large large large large large large large > /dev/null
echo "reading 50 MB: $t0 $(cut -d' ' -f1 /proc/uptime)"
t0=$(cut -d' ' -f1 /proc/uptime); dd if=/dev/zero of=zeros bs=1M count=50 2>/dev/null
echo "writing 50 MB: $t0 $(cut -d' ' -f1 /proc/uptime)"
echo appended by the host is next
exec 5<follow; cat <&5; echo ready; while ! [ -e go ]; do sleep 0.05; done
same "a file that grows" "$(cat <&5)" more
same "a file that has changed" "$(cat follow)" "first
more"
cat replaced > /dev/null; echo again; while ! [ -e go2 ]; do sleep 0.05; done
same "another file with the name" "$(cat replaced)" second
echo finished; sleep 0.2; poweroff -f
"""


def fill(folder):
    def put(name, data):
        with open(folder + "/" + name, "wb") as f:
            f.write(data)
    put("hello", b"from the host\n")
    put("한글 이름.txt", "내용\n".encode())
    large = os.urandom(5000003)
    put("large", large)
    put("large.sum", hashlib.sha256(large).hexdigest().encode())
    put("old", b"")
    os.utime(folder + "/old", (1000000000, 1000000000))
    os.mkdir(folder + "/many")
    for i in range(3000):
        put("many/a file with a longer name %d" % i, b"")
    os.symlink("hello", folder + "/link")
    os.symlink("/", folder + "/out")
    put("twice", b"x")
    os.link(folder + "/twice", folder + "/twice2")
    os.mkfifo(folder + "/pipe")
    put("follow", b"first\n")
    put("replaced", b"first\n")


def main():
    script = open(sys.argv[1]).read() if len(sys.argv) > 1 else SCRIPT
    run("cargo", "build", "--release", "--offline", "-q", "-p", "ondol-hostfs", "--examples", "--target", MUSL)
    with tempfile.TemporaryDirectory(prefix="ondol-hostfs-") as folder:
        shared = folder + "/shared"
        os.mkdir(shared)
        fill(shared)
        qemu, (ch0, ch1) = boot(folder, script, ["ondol.ch0", "ondol.ch1"])
        server = subprocess.Popen([TARGET + "/" + MUSL + "/release/examples/serve", shared, "2000"], stdin=ch1, stdout=ch1)
        ch1.close()
        try:
            c = Console(qemu)
            if script is SCRIPT:
                c.wait("ready", 60)
                with open(shared + "/follow", "a") as f:
                    f.write("more\n")
                open(shared + "/go", "w").close()
                c.wait("again")
                with open(shared + "/new one", "w") as f:
                    f.write("second\n")
                os.rename(shared + "/new one", shared + "/replaced")
                open(shared + "/go2", "w").close()
            c.wait("finished", 60)
            qemu.wait(20)
            print("\n".join(l for l in c.lines if not l.startswith("ok: ")))
            fine = sum(l.startswith("ok: ") for l in c.lines)
            if any("WRONG" in l or "panic" in l.lower() for l in c.lines):
                raise SystemExit("FAIL")
            if server.wait(10):
                raise SystemExit("FAIL: the server says %d" % server.returncode)
            if script is SCRIPT:
                if os.path.getsize(shared + "/zeros") != 50 << 20 or subprocess.run([shared + "/bin/busybox", "true"]).returncode:
                    raise SystemExit("FAIL: the host does not have what the guest has written")
        finally:
            for p in (qemu, server):
                p.kill()
                p.wait()
    print("hostfs: ok (%d)" % fine)


if __name__ == "__main__":
    main()
