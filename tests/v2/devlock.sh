#!/bin/sh
# For work before the lock: a LOCKFILE_V2.sha256 for the files as they are now.
cd "$(dirname "$0")/../.." && find verify_os_v2.py nbd_adversary.py targets_v2/tlbtest* targets_v2/shmtest* targets_v2/tcc -type f |
	LC_ALL=C sort | xargs -d '\n' sha256sum > LOCKFILE_V2.sha256
