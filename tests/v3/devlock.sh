#!/bin/sh
# For work before the lock: a LOCKFILE_V3.sha256 for the files as they are now.
cd "$(dirname "$0")/../.." && find verify_os_v3.py net_adversary.py net_peer.py targets_v3 -type f -not -path '*/__pycache__/*' |
	LC_ALL=C sort | xargs -d '\n' sha256sum > LOCKFILE_V3.sha256
