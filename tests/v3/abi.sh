#!/bin/bash
# abi.sh TEST...: runs single tests of the locked targets_v3/guest/abi.py here and in Ondol, and shows where they differ
cd "$(dirname "$0")/../.." || exit 1
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp/abi1.py" <<'P'
import re, sys
text = open("targets_v3/guest/abi.py").read()
head, loop = re.split(r"(?m)^for test in \(", text)
open(sys.argv[1], "w").write(head + '''import traceback
for name in sys.argv[2:]:
    try:
        print(name, globals()[name](), flush=True)
    except Exception as e:
        print(name, "FAILED", "".join(traceback.format_exception(e)[-2:]).replace("\\n", " | "), flush=True)
''')
P
python3 "$tmp/abi1.py" "$tmp/scratch" "$@" > "$tmp/host" 2> "$tmp/host.err"
timeout 170 python3 tests/v3/play.py --timeout 100 "+$tmp/abi1.py" "python3 /tmp/abi1.py /data/abi $* 2>&1; echo" > "$tmp/guest" 2>&1
python3 - "$tmp" <<'P'
import sys
host, guest = (open("%s/%s" % (sys.argv[1], n), errors="replace").read() for n in ("host", "guest"))
got, bad = {l.split(" ", 1)[0]: l for l in guest.splitlines()}, 0
for line in host.splitlines():
    name = line.split(" ", 1)[0]
    if got.get(name) == line:
        print("ok   ", name)
    else:
        bad = 1
        print("HOST ", line, "\nGUEST", got.get(name))
if bad:
    print(guest[-3000:])
sys.exit(bad)
P
