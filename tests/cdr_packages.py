#!/usr/bin/env python3
"""Can the decoders that Ondol Drop needs be had, unmodified and signed?  (Revision 3.1, for v5)

    python3 tests/cdr_packages.py DIR [PACKAGE...]    fetch them (or others) into DIR, with what they need, and check the signatures

They come from the same release of Alpine Linux as targets_v3/apk.
"""
import io
import os
import re
import sys
import tarfile
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "targets_v3"))
import assets  # noqa: E402

FROM = "https://dl-cdn.alpinelinux.org/alpine/v3.25/%s/x86_64/"
# A renderer for PDF, JPEG and PNG, and a decoder for WebP.
WANTED = ["mupdf-tools", "libwebp-tools"]


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def index(part):
    with tarfile.open(fileobj=io.BytesIO(fetch(FROM % part + "APKINDEX.tar.gz"))) as tar:
        text = tar.extractfile("APKINDEX").read().decode()
    for block in text.split("\n\n"):
        p = dict(line.split(":", 1) for line in block.splitlines() if line[1:2] == ":")
        if "P" in p:
            yield p["P"], (part, p)


def main(folder, *wanted):
    os.makedirs(folder, exist_ok=True)
    known = dict([*index("community"), *index("main")])
    provides = {re.split("[<>=~]", w)[0]: n for n, (_, p) in known.items() for w in p.get("p", "").split()}
    found, todo = [], list(wanted or WANTED)
    while todo:
        need = re.split("[<>=~]", todo.pop())[0]
        name = need if need in known else provides.get(need)
        if need.startswith(("/", "!")) or name in found:
            continue
        if name is None:
            raise SystemExit("nothing provides %s" % need)
        found.append(name)
        todo += known[name][1].get("D", "").split()
    for name in found:
        part, p = known[name]
        path = os.path.join(folder, "%s-%s.apk" % (name, p["V"]))
        if not os.path.exists(path):
            blob = fetch(FROM % part + os.path.basename(path))
            with open(path, "wb") as f:
                f.write(blob)
    assets.packages = lambda: [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.endswith(".apk")]
    assets.check_signatures()


if __name__ == "__main__":
    main(*sys.argv[1:])
