"""sampler.py FILE: the kernel's own account of its network, again and again until FILE.stop exists.

What it writes to FILE are the largest numbers it has seen, and the limits the kernel says it keeps."""
import json
import os
import sys
import time

name = sys.argv[1]
most = {"half_open": 0, "frag_inuse": 0, "frag_memory": 0, "tcp_mem": 0, "sockets": 0}
least, samples, started = 1 << 60, 0, time.monotonic()


def number(path, column=0):
    with open("/proc/sys/net/ipv4/" + path) as f:
        return int(f.read().split()[column])


while True:
    last = os.path.exists(name + ".stop")
    with open("/proc/net/tcp") as f:
        now = {"half_open": sum(1 for line in f if line[34:38].strip().startswith("03"))}
    with open("/proc/net/sockstat") as f:
        for line in f:
            kind, _, rest = line.partition(":")
            words = rest.split()
            pairs = dict(zip(words[::2], map(int, words[1::2])))
            if kind == "FRAG":
                now["frag_inuse"], now["frag_memory"] = pairs["inuse"], pairs["memory"]
            elif kind == "TCP":
                now["tcp_mem"] = pairs["mem"]
            elif kind == "sockets":
                now["sockets"] = pairs["used"]
    with open("/proc/meminfo") as f:
        least = min(least, next(int(line.split()[1]) for line in f if line.startswith("MemAvailable:")) * 1024)
    for k, v in now.items():
        most[k] = max(most[k], v)
    samples += 1
    if last:
        break
    time.sleep(0.25)
limits = {"half_open": number("tcp_max_syn_backlog"), "frag_memory": number("ipfrag_high_thresh"),
          "frag_seconds": number("ipfrag_time"), "tcp_mem": number("tcp_mem", 2)}
with open(name + ".tmp", "w") as f:
    json.dump({"most": most, "available": least, "samples": samples, "seconds": time.monotonic() - started, "limits": limits}, f)
os.rename(name + ".tmp", name)
