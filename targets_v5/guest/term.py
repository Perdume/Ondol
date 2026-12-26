"""What a program sees of its terminal.

    term.py winch         the size now, and again whenever it changes; q ends it
    term.py raw N         N bytes exactly as they come, in hexadecimal
    term.py pour SEED N   N random bytes as text, without any help of the terminal
    term.py hangup FILE   until the terminal goes away; then says so in FILE
"""
import base64
import os
import random
import signal
import sys
import termios
import time
import tty


def size():
    return "%d %d" % os.get_terminal_size(0)[::-1]


def main(what, *args):
    if what == "winch":
        signal.signal(signal.SIGWINCH, lambda *_: os.write(1, ("size %s\n" % size()).encode()))
        old = termios.tcgetattr(0)
        tty.setcbreak(0)
        os.write(1, ("size %s\n" % size()).encode())
        while os.read(0, 1) != b"q":
            pass
        termios.tcsetattr(0, termios.TCSANOW, old)
    elif what == "raw":
        old, got = termios.tcgetattr(0), b""
        tty.setraw(0)
        os.write(1, b"ready\r\n")
        while len(got) < int(args[0]):
            got += os.read(0, 4096)
        termios.tcsetattr(0, termios.TCSANOW, old)
        print("bytes " + got.hex())
    elif what == "pour":
        text = base64.encodebytes(random.Random(args[0]).randbytes(int(args[1])))
        old = termios.tcgetattr(1)
        tty.setraw(1)
        sys.stdout.buffer.write(b"<<<" + text + b">>>")
        sys.stdout.buffer.flush()
        termios.tcsetattr(1, termios.TCSADRAIN, old)
    elif what == "hangup":
        def gone(*_):
            with open(args[0], "w") as f:
                f.write("SIGHUP\n")
            os._exit(1)
        signal.signal(signal.SIGHUP, gone)
        print("waiting", flush=True)
        while True:
            time.sleep(1)


main(*sys.argv[1:])
