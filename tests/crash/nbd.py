"""A disk for QEMU that writes down every request: an NBD server on a unix socket.

QEMU's own cache is out of the way (it passes the guest's flushes on), so what
arrives here is what the guest's driver did. With hold, answers to writes and
flushes are kept back until the guest has nothing more to say, and then given in
random order. A driver that counts on the order, or that sends a flush before
its writes were answered, shows itself that way.
"""
import os
import random
import select
import shutil
import socket
import struct
import threading
import time

from recording import Recording

OPTION, REPLY = 0x49484156454F5054, 0x3E889045565A9
READ, WRITE, DISCONNECT, FLUSH = 0, 1, 2, 3
HAS_FLAGS, SEND_FLUSH = 1, 4


class RecordingDisk:
    def __init__(self, image, workdir, hold=0.0, seed=0):
        self.size, self.hold, self.rng = os.path.getsize(image), hold, random.Random(seed)
        self._original = os.open(image, os.O_RDONLY)
        self.copy, self.path = os.path.join(workdir, "nbd.img"), os.path.join(workdir, "nbd.sock")
        shutil.copyfile(image, self.copy)
        self._file = os.open(self.copy, os.O_RDWR)
        self.url = "nbd+unix:///?socket=" + self.path
        self.log = Recording(lambda block: os.pread(self._original, 4096, block * 4096), self.size // 4096)
        self.error, self._stop, self._waiting = None, False, []
        self._listener = socket.socket(socket.AF_UNIX)
        self._listener.bind(self.path)
        self._listener.listen(1)
        self._listener.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        """Stop serving. The recording and its base stay readable."""
        self._stop = True
        self._thread.join()
        self._listener.close()
        os.close(self._file)
        os.unlink(self.path)
        os.unlink(self.copy)
        if self.error:
            raise self.error

    def _serve(self):
        while not self._stop:
            try:
                self._peer = self._listener.accept()[0]
            except TimeoutError:
                continue
            try:
                with self._peer:
                    if self._greet():
                        self._requests()
            except (ConnectionError, EOFError):
                pass                                            # QEMU was killed: that is what this is for
            except Exception as error:                          # noqa: BLE001 (told in close())
                self.error = error
            self._waiting = []

    def _take(self, count):
        data = bytearray()
        while len(data) < count:
            if not select.select([self._peer], [], [], 0.1)[0]:
                if self._stop:
                    raise EOFError
                continue
            more = self._peer.recv(count - len(data))
            if not more:
                raise EOFError
            data += more
        return bytes(data)

    def _greet(self):
        """The handshake. True when the client wants to start."""
        peer, take = self._peer, self._take
        peer.sendall(b"NBDMAGIC" + struct.pack(">QH", OPTION, 3))
        take(4)
        flags = HAS_FLAGS | SEND_FLUSH
        while True:
            _, option, length = struct.unpack(">QII", take(16))
            take(length)

            def answer(kind, data=b""):
                peer.sendall(struct.pack(">QIII", REPLY, option, kind, len(data)) + data)
            if option == 1:                                     # EXPORT_NAME
                peer.sendall(struct.pack(">QH", self.size, flags))
                return True
            if option == 2:                                     # ABORT
                answer(1)
                return False
            if option in (6, 7):                                # INFO, GO
                answer(3, struct.pack(">HQH", 0, self.size, flags))
                answer(3, struct.pack(">HIII", 3, 512, 4096, 32 << 20))
                answer(1)
                if option == 7:
                    return True
            else:
                answer(0x80000001)                              # not supported

    def _requests(self):
        deadline = None
        while not self._stop:
            timeout = 0.1 if deadline is None else max(deadline - time.monotonic(), 0)
            if not select.select([self._peer], [], [], timeout)[0]:
                if deadline is not None:
                    self._answer_all()
                    deadline = None
                continue
            magic, _, kind, handle, offset, length = struct.unpack(">IHHQQI", self._take(28))
            assert magic == 0x25609513
            if kind == READ:
                self.log.read(offset, length)
                self._peer.sendall(self._reply(handle) + os.pread(self._file, length, offset))
                continue
            if kind == DISCONNECT:
                return
            if kind == WRITE:
                data = self._take(length)
                entry = self.log.sent(offset, data)
                os.pwrite(self._file, data, offset)
            elif kind == FLUSH:
                entry = self.log.sent()
            else:
                self._peer.sendall(self._reply(handle, 22))
                continue
            self._waiting.append((entry, handle))
            if self.hold:
                deadline = time.monotonic() + self.hold
            else:
                self._answer_all()

    @staticmethod
    def _reply(handle, error=0):
        return struct.pack(">IIQ", 0x67446698, error, handle)

    def _answer_all(self):
        self.rng.shuffle(self._waiting)
        while self._waiting:
            entry, handle = self._waiting.pop()
            self.log.answered(entry)
            self._peer.sendall(self._reply(handle))
