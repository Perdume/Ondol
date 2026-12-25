"""Terminal scenarios: a program in the guest and a typist on the serial line.

Every step waits for something visible before it types on, so the transcript does
not depend on speed. The transcript, echo included, is what gets compared.
"""
import time


READY = "ready\r?\n"  # raw mode turns off the carriage return


def steps(*pairs):
    """(text to wait for, text to type) pairs; the wait keeps the transcript whole."""
    def drive(con):
        mark = con.pos
        for wait, keys in pairs:
            if wait is not None:
                con.expect(wait, 60)
            if isinstance(keys, (int, float)):
                time.sleep(keys)
            else:
                con.send(keys)
        con.pos = mark
    return drive


def drawn(word):
    """A word on a screen: vi may move the cursor between letters that came apart."""
    return r"(?:\x1b\[[0-9;]*[A-Za-z])*".join(word)


def typist(bursts):
    """Types burst N once "#N" is there."""
    def drive(con):
        mark = con.pos
        for n, pieces in enumerate(bursts, 1):
            con.expect("#%d[\\r\\n]" % n, 60)
            for piece in pieces:
                con.send(piece)
                # A signal key wipes echoes that are still on their way out: let them get there.
                time.sleep(0.02)
        con.pos = mark
    return drive


CASES = [
    ("line_editing", "abitest @ttyread cooked 1 0 3",
     steps((READY, "abc\x7fd\n"), ("abd", "one two\x17three\n"), ("one three", "wipe me\x15fresh\n"))),
    ("ctrl_d", "abitest @ttyread cooked 1 0 3",
     steps((READY, "part\x04"), ('"part"', "\x04"), (r"\[0\]", "line\n"))),
    ("literal_next", "abitest @ttyread nosig 1 0 1",
     steps((READY, "a\x16\x03b\x16\x7fc\n"))),
    ("control_echo", "abitest @ttyread nosig 1 0 1",
     steps((READY, "x\x01\x1b[A\ty\n"))),
    ("no_echo", "abitest @ttyread noecho 1 0 1", steps((READY, "secret\n"))),
    ("raw_bytes", "abitest @ttyread raw 4 0 2",
     steps((READY, "\x03\x04\r\n"), (r"x0d", "\x1a\x11\x13\x7f"))),
    ("cbreak_cr", "abitest @ttyread cbreak 3 0 1", steps((READY, "a\rb"))),
    ("raw_timeout", "abitest @ttyread raw 0 2 2", steps((READY, 0.6))),
    ("raw_between", "abitest @ttyread raw 10 2 1", steps((READY, "abc"))),
    ("small_buffer", "abitest @ttysmall", steps((READY, "0123456789\n"), (r"89\\n", "\x04"))),
    ("typed_ahead", "abitest @ttyswitch", steps((READY, "line\npart"))),
    ("long_line", "abitest @ttyread noecho 1 0 1", steps((READY, "k" * 1000 + "\n"))),
    ("signal_keys", "abitest @ttysig",
     # The pauses let the program get back into read() first.
     steps((READY, 0.4), (None, "half"), ("half", 0.2), (None, "\x03"), ("read EINTR", 0.4), (None, "\x1c"), ("SIGQUIT\r\nread EINTR", 0.4), (None, "\x1a"))),
    ("cat_and_eof", "cat", steps((None, "first\n"), ("first\r\nfirst", "second\n"), ("second\r\nsecond", "\x04"))),
    ("interrupt_sleep", "sh -c 'trap : INT; sh -c \"echo go; sleep 100; echo not reached\"; echo rc $?'", steps(("go\r\n", 0.5), (None, "\x03"))),
    ("interrupt_pipe", "sh -c 'trap : INT; sh -c \"echo go; sleep 100 | cat; echo not reached\"; echo rc $?'", steps(("go\r\n", 0.5), (None, "\x03"))),
    ("quit_program", "sh -c 'echo go; exec sleep 100'", steps(("go\r\n", 0.5), (None, "\x1c"))),
    ("read_builtin", "sh -c 'read -p \"name? \" a b; echo \"[$a][$b]\"; read -s c; echo \"[$c]\"; read -n 2 d; echo \"[$d]\"; read -t 1 e; echo \"$? [$e]\"'",
     steps((r"name\? ", "ada king of\n"), (r"\[ada\]\[king of\]\r\n", 0.4), (None, "hush\n"), (r"\[hush\]\r\n", 0.4), (None, "xyz\n"))),
    ("output_modes", "sh -c 'stty -onlcr; printf \"a\\nb\\n\"; stty onlcr; printf \"c\\td\\n\"; stty -a | grep -o \".icanon\\|.echo \\|.onlcr\\|.isig\\|.ixon\"'", None),
    ("stop_output", "sh -c 'echo go; read x; echo got $x'", steps(("go\r\n", "\x13hel\x11lo\n"))),
    # Job control inside an interactive shell of its own.
    ("jobs", "sh -c 'PS1=\"> \" ENV= exec sh -i'",
     steps(("> ", "sleep 100\n"), (r"sleep 100\r\n", 0.7), (None, "\x1a"), (r"Stopped[^\n]*\n> ", "jobs\n"), (r"jobs\r\n[^\n]*Stopped[^\n]*\n> ", "bg\n"),
           (r"sleep 100[^\n]*\n.*> ", "jobs | grep -c Running\n"), (r"\n1\r\n> ", "fg\n"), (r"sleep 100\r\n", 0.7), (None, "\x03"),
           ("> ", "echo $?\n"), (r"130\r\n> ", "exit 5\n"))),
    # cat reads at once and is stopped; the shell's own `read` would poll and race for the keys.
    ("jobs_background", "sh -c 'PS1=\"> \" ENV= exec sh -i'",
     steps(("> ", "cat &\n"), ("> ", 1.0), (None, "\n"), (r"Stopped[^\n]*\n> ", "fg\n"), (r"fg\r\ncat\r\n", "typed\n"),
           (r"typed\r\ntyped\r\n", "\x04"), ("> ", "exit\n"))),
    ("vi_edit", "sh -c 'cd /tmp; printf \"one\\ntwo\\n\" > v.txt; TERM=linux vi v.txt; cat v.txt; rm v.txt'",
     steps((r"one", 0.5), (None, "jcwchanged\x1b"), (drawn("changed"), "oadded\x1b"), (drawn("added"), ":wq\n"))),
    ("less_quit", "sh -c 'seq 200 > /tmp/l; less /tmp/l; rm /tmp/l'", steps((r"/tmp/l[^\n]*\x1b\[m", 0.5), (None, "q"))),
]
