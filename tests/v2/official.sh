#!/bin/bash
# The final check of Ondol v2, written to a report: both lock files, the v1 verifier once, and the
# v2 verifier RUNS times in a row, each with a random seed and fresh disk images.
#
#     tests/v2/official.sh [REPORT [RUNS]]      (nothing else may run on this machine meanwhile)
#
# Stops at the first failure and exits with 1.
cd "$(dirname "$0")/../.." || exit 2
report=$(realpath -m "${1:-verification_report_v2.log}") runs=${2:-3}
if [ -n "$(git status --porcelain -- .)" ]; then
    echo "there are changes that are not committed" >&2
    exit 2
fi
now() { date -u '+%Y-%m-%d %H:%M:%S UTC'; }
step() {
    echo "\$ $*"
    "$@" 2>&1
    local code=$?
    [ $code = 0 ] || failed="$* (exit status $code)"
    echo
    return $code
}
all() {
    echo "Ondol v2: both lock files, the v1 verifier, and $runs consecutive runs of the locked v2 verifier"
    echo
    echo "date:    $(now)"
    echo "commit:  $(git rev-parse HEAD)"
    echo "host:    $(uname -srm), $(nproc) CPUs, load $(cut -d' ' -f1-3 /proc/loadavg), $([ -w /dev/kvm ] && echo KVM || echo no KVM)"
    echo "tools:   $(qemu-system-x86_64 --version | head -1); $(rustc --version); $(nasm -v); $(python3 -V)"
    echo
    step sha256sum -c LOCKFILE.sha256 || return
    step sha256sum -c LOCKFILE_V2.sha256 || return
    echo "==================== v1, $(now) ===================="
    step python3 verify_os.py || return
    for i in $(seq "$runs"); do
        echo "==================== v2, run $i of $runs, $(now) ===================="
        step python3 verify_os_v2.py || return
    done
    step sha256sum -c --quiet LOCKFILE.sha256 LOCKFILE_V2.sha256 || return
    echo "$runs/$runs PASS, $(now)"
}
failed=
all > "$report"
if [ -n "$failed" ]; then
    echo "FAILED: $failed" | tee -a "$report"
    exit 1
fi
tail -1 "$report"
