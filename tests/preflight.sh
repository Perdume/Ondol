#!/bin/bash
# preflight.sh: is everything here that v3, v4 and v5 need?  Prints one line for each thing and ends with
# PREFLIGHT OK or PREFLIGHT INCOMPLETE.   tests/preflight.sh | tee PREFLIGHT.log
cd "$(dirname "$0")/.." || exit 1
bad=0
say() { printf '%-9s %-34s %s\n' "$1" "$2" "$3"; [ "$1" = MISSING ] && bad=1; return 0; }
tool() { local v; if command -v "$1" > /dev/null; then v=$("$@" 2>&1 | grep -m1 .); say ok "$1" "$v"; else say MISSING "$1" "${WHY:-}"; fi; }
file() { if [ -s "$1" ]; then say ok "$2" "$1, $(stat -c %s "$1") bytes"; else say MISSING "$2" "$1"; fi; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

echo "Ondol preflight, $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "-- machine"
say info cpus "$(nproc)"; say info memory "$(free -m | awk '/Mem/{print $2 " MiB"}')"; say info disk "$(df -h --output=avail . | tail -1 | xargs) free"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then say ok accelerator "-accel kvm"; else say ok accelerator "no /dev/kvm here, so -accel tcg,thread=multi"; fi
if unshare -n true 2> /dev/null || unshare -Urn true 2> /dev/null; then say ok "network namespaces" ""; else say MISSING "network namespaces" "G11, G12"; fi
if [ -e /dev/net/tun ]; then say ok "/dev/net/tun" ""; else say MISSING "/dev/net/tun" "G11, G12"; fi
if unshare -n sh -c 'ip link set lo up && ip netns list' > /dev/null 2> "$tmp/err"; then say ok "ip in a namespace" ""; else say MISSING "ip in a namespace" "$(head -1 "$tmp/err")"; fi
# net_adversary.py does what netem does, and more, so this one is only good to know.
if unshare -n sh -c 'ip link set lo up && tc qdisc add dev lo root netem loss 5%' 2> "$tmp/err"; then say ok "tc netem" ""
else say info "tc netem" "not in this kernel ($(tail -1 "$tmp/err")); net_adversary.py takes its place"; fi
echo "-- build"
tool rustc --version; tool cargo --version; tool nasm -v; tool python3 --version; tool musl-gcc --version; tool x86_64-w64-mingw32-gcc --version
for t in x86_64-unknown-none x86_64-unknown-linux-musl x86_64-pc-windows-gnu; do
    if [ -d "$(rustc --print sysroot)/lib/rustlib/$t" ]; then say ok "rust target $t" ""; else say MISSING "rust target $t" "rustup target add $t"; fi
done
echo 'fn main() { println!("{}", std::env::args().count()) }' > "$tmp/t.rs"
if rustc --target x86_64-pc-windows-gnu -C target-feature=+crt-static -C linker=x86_64-w64-mingw32-gcc -O -o "$tmp/t.exe" "$tmp/t.rs" 2> "$tmp/err"; then
    say ok "static Windows program" "needs $(x86_64-w64-mingw32-objdump -p "$tmp/t.exe" | awk '/DLL Name/{print $3}' | sort | xargs)"
else
    say MISSING "static Windows program" "$(head -c 200 "$tmp/err")"
fi
echo "-- run"
tool qemu-system-x86_64 --version; tool openssl version; tool ip -V; tool unshare --version
devices=$(qemu-system-x86_64 -device help 2>&1)
for d in virtio-net-pci virtio-blk-pci virtio-serial-pci virtserialport virtconsole; do
    case "$devices" in *"\"$d\""*) say ok "QEMU device $d" "";; *) say MISSING "QEMU device $d" "";; esac
done
echo "-- test servers for G12"
if command -v dnsmasq > /dev/null; then say ok dnsmasq "$(dnsmasq --version | head -1)"; else say info dnsmasq "not here; the DNS server is net_peer.py, plain Python"; fi
if python3 -c 'import ssl, sys; c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.minimum_version = ssl.TLSVersion.TLSv1_3; print(ssl.OPENSSL_VERSION)' > "$tmp/ssl" 2>&1; then
    say ok "Python TLS 1.3 server" "$(cat "$tmp/ssl")"; else say MISSING "Python TLS 1.3 server" "$(tail -1 "$tmp/ssl")"; fi
echo "-- crates"
if [ -d vendor/smoltcp ]; then say ok smoltcp "vendor/smoltcp, $(grep -m1 '^version' vendor/smoltcp/Cargo.toml)"
elif v=$(cargo search smoltcp --limit 1 2> /dev/null | head -1) && [ -n "$v" ]; then say ok smoltcp "$v, to be vendored"
else say MISSING smoltcp "neither in vendor/ nor to be had from crates.io"; fi
echo "-- Alpine x86-64 packages, unmodified (targets_v3/apk)"
if python3 targets_v3/assets.py --verify > "$tmp/apk" 2>&1; then
    say ok "signatures" "$(grep -c '^signature ok' "$tmp/apk") packages signed by Alpine Linux"
    for p in musl python3 git redis curl openssl ca-certificates-bundle; do say ok "$p" "$(cd targets_v3/apk && ls | grep -E "^$p-[0-9]")"; done
else
    say MISSING "signatures" "$(tail -1 "$tmp/apk")"
fi
echo "-- decoders for Ondol Drop (v5), from the same release of Alpine"
if python3 tests/cdr_packages.py "$tmp/cdr" > "$tmp/apk" 2>&1; then
    say ok "signatures" "$(grep -c '^signature ok' "$tmp/apk") packages with what they need, $(du -ch "$tmp"/cdr/*.apk | tail -1 | cut -f1)"
    for p in mupdf-tools mupdf-libs libwebp-tools; do say ok "$p" "$(cd "$tmp/cdr" && ls | grep -E "^$p-[0-9]")"; done
else
    say MISSING "mupdf-tools, libwebp-tools" "$(tail -1 "$tmp/apk")"
fi
echo "-- older gates"
for f in LOCKFILE.sha256 LOCKFILE_V2.sha256 LOCKFILE_V3.sha256; do
    if sha256sum --quiet -c $f > "$tmp/lock" 2>&1; then say ok "$f" "$(grep -c . $f) files unchanged"; else say MISSING "$f" "$(head -1 "$tmp/lock")"; fi
done
[ $bad = 0 ] && echo "PREFLIGHT OK" || echo "PREFLIGHT INCOMPLETE"
exit $bad
