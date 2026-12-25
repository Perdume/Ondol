#!/usr/bin/env python3
"""What the kernel does when the disk reports errors or stops answering.

    tests/disk/broken.py [WORD ...]     only the cases whose name contains one of the words

In every case it must stay up, tell programs the truth, go on serving what it still can, and never
call something saved that is not. Afterwards the same image, on a sound disk, must hold all that was
saved before. The disk that does not answer takes 40 seconds, since the driver waits for 30.
"""
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
ONDOL = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ONDOL, "tests", "crash"), ONDOL]
import nbd  # noqa: E402
import verify_os  # noqa: E402

BUSYBOX = os.path.join(ONDOL, "targets", "busybox")
EIO = 5


class BadDisk(nbd.RecordingDisk):
    """Answers some kinds of requests with an error for as long as they are in `bad`."""
    bad = ()

    def _requests(self):
        take = self._take

        def spy(count):
            data = take(count)
            if count == 28:
                self._kind = int.from_bytes(data[6:8], "big")
            return data
        with mock.patch.object(self, "_take", spy):
            super()._requests()

    def _reply(self, handle, error=0):
        reply = nbd.RecordingDisk._reply(handle, EIO if self._kind in self.bad else error)
        return Alone(reply) if self._kind in self.bad else reply


class Alone(bytes):
    """An error is not followed by data."""

    def __add__(self, data):
        return bytes(self)


class Machine(verify_os.Machine):
    """The verifier's QEMU with four CPUs."""

    def __init__(self, url, workdir, name):
        start = subprocess.Popen

        def changed(argv, **kw):
            argv[argv.index("-smp") + 1] = "4"
            argv[argv.index("-accel") + 1] = "tcg,thread=multi"
            return start(argv, **kw)
        with mock.patch.object(verify_os.subprocess, "Popen", changed):
            super().__init__(url, workdir, name, 1)
        self.wait_prompt()

    def expect(self, command, status, text=None, timeout=20):
        """`status` is a number, or "fails" for any but 0."""
        out, got = self.run(command, timeout)
        good = got != 0 if status == "fails" else got == status
        assert good and (text is None or text in out), "`%s` gave %d and %r" % (command, got, out)
        return out


def writes_fail(vm, disk, kinds):
    disk.bad = kinds
    # The first to need the disk gets the error, and so does everybody after it.
    vm.expect("echo two > /data/b", "fails", "I/O error")
    for _ in range(3):
        vm.expect("echo three > /data/c", "fails")
    vm.expect("mv /data/a /data/z", "fails")
    vm.expect("dd if=/bin/busybox of=/data/a conv=fsync", "fails")
    # That the disk works again does not make up for what it has lost.
    disk.bad = ()
    vm.expect("echo four > /data/d", "fails")
    vm.expect("for i in 1 2 3 4; do echo $i > /data/e$i & done; wait; ls /data/e*", "fails")
    vm.expect("cat /data/a", 0, "one\n")
    vm.expect("busybox echo still here | busybox tr a-z A-Z", 0, "STILL HERE")


def only_writes(vm, disk):
    writes_fail(vm, disk, (nbd.WRITE,))


def only_flushes(vm, disk):
    writes_fail(vm, disk, (nbd.FLUSH,))


def reads(vm, disk):
    vm.expect("cat /root/unread | wc -c", 0, "1000000\n")
    vm.expect("echo first > /data/b && sync", 0)
    disk.bad = (nbd.READ,)
    vm.expect("cat /root/unread2 > /dev/null", "fails", "I/O error")
    # It goes on with what it has, and only the reader was told.
    vm.expect("cat /data/a", 0, "one\n")
    vm.expect("echo two > /data/b && sync", 0)
    vm.expect("/root/program", "fails")
    disk.bad = ()
    vm.expect("cat /root/unread2 | wc -c", 0, "1000000\n")
    vm.expect("cat /data/b", 0, "two\n")


def silence(vm, disk):
    vm.qmp.command("block_set_io_throttle", device="hd0", bps=0, bps_rd=0, bps_wr=20, iops=0, iops_rd=0, iops_wr=0)
    start = time.monotonic()
    vm.expect("echo two > /data/b & echo three > /data/c; wait", 0, timeout=60)
    took = time.monotonic() - start
    assert 25 < took < 45, "it took %d s" % took
    vm.expect("echo four > /data/d", "fails")
    vm.expect("cat /data/a", 0, "one\n")
    vm.expect("dmesg", 0, "disk: no answer for 30 s")


CASES = {"writes fail": only_writes, "flushes fail": only_flushes, "reads fail": reads, "no answer": silence}


def main():
    names = [n for n in CASES if not sys.argv[1:] or any(w in n for w in sys.argv[1:])]
    with tempfile.TemporaryDirectory(prefix="ondol-broken-") as top:
        image = os.path.join(top, "first.img")
        big = os.path.join(top, "big")
        with open(big, "wb") as f:
            f.write(b"0123456789" * 100_000)
        files = {"/bin/busybox": BUSYBOX, "/root/unread": big, "/root/unread2": big, "/root/program": BUSYBOX}
        subprocess.run([os.path.join(ONDOL, "mkimage"), image, "64"] + ["%s=%s" % f for f in files.items()], check=True,
                       stderr=subprocess.DEVNULL)

        def test(name):
            work = os.path.join(top, name.replace(" ", "-"))
            os.mkdir(work)
            vm = None
            try:
                with BadDisk(image, work) as disk:
                    vm = Machine(disk.url, work, "broken")
                    vm.expect("/bin/busybox --install -s /bin; echo one > /data/a && sync", 0)
                    CASES[name](vm, disk)
                    vm.healthy()
                    vm.poweroff()
                    vm = Machine(disk.copy, work, "sound")
                    vm.expect("cat /data/a", 0, "one\n")
                    vm.expect("echo new > /data/new && sync && cat /data/new", 0, "new\n")
                    if name == "reads fail":
                        vm.expect("cat /data/b", 0, "two\n")
                    else:
                        vm.expect("ls /data/c /data/d /data/e1 /data/z", "fails")
                    vm.poweroff()
                return "ok    " + name
            except (AssertionError, verify_os.Failure) as e:
                return "FAIL  %s: %s" % (name, e)
            finally:
                if vm:
                    vm.destroy()

        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(test, names))
    print("\n".join(results))
    sys.exit(any(r.startswith("FAIL") for r in results))


if __name__ == "__main__":
    main()
