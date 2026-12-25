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
for d in virtio-net-pci virtio-blk-pci virtio-gpu-pci virtio-keyboard-pci virtio-tablet-pci virtserialport nvme ich9-ahci; do
    case "$devices" in *"\"$d\""*) say ok "QEMU device $d" "";; *) say MISSING "QEMU device $d" "";; esac
done
echo "-- UEFI and media"
file /usr/share/OVMF/OVMF_CODE_4M.fd "OVMF firmware"; file /usr/share/OVMF/OVMF_VARS_4M.fd "OVMF variables"
tool xorriso --version; tool mtools --version; tool mkfs.vfat --help
echo "-- Alpine x86-64 packages, unmodified (targets_v3/apk)"
if python3 targets_v3/assets.py --verify > "$tmp/apk" 2>&1; then
    say ok "signatures" "$(grep -c '^signature ok' "$tmp/apk") packages signed by Alpine Linux"
    for p in musl python3 git redis curl openssl; do say ok "$p" "$(cd targets_v3/apk && ls | grep -E "^$p-[0-9]")"; done
else
    say MISSING "signatures" "$(tail -1 "$tmp/apk")"
fi
echo "-- Limine for v5, still to be downloaded and locked with the v5 assets"
index=$(curl -sS -m 40 https://dl-cdn.alpinelinux.org/alpine/edge/{main,community}/x86_64/ 2> /dev/null)
for p in limine-efi-x86_64 limine-efi-cd; do
    n=$(printf %s "$index" | grep -oE "$p-[0-9][^\"<>]*\.apk" | head -1)
    if [ -n "$n" ]; then say ok "$p" "$n can be had from dl-cdn.alpinelinux.org"; else say MISSING "$p" "not found on dl-cdn.alpinelinux.org"; fi
done
echo "-- older gates"
for f in LOCKFILE.sha256 LOCKFILE_V2.sha256 LOCKFILE_V3.sha256; do
    if sha256sum --quiet -c $f > "$tmp/lock" 2>&1; then say ok "$f" "$(grep -c . $f) files unchanged"; else say MISSING "$f" "$(head -1 "$tmp/lock")"; fi
done
[ $bad = 0 ] && echo "PREFLIGHT OK" || echo "PREFLIGHT INCOMPLETE"
exit $bad
