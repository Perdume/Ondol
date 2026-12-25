#!/bin/sh
# For work before the lock: a LOCKFILE_V4.sha256 for the files as they are now.
cd "$(dirname "$0")/../.." && find verify_os_v4.py targets_v4 -type f -not -path '*/__pycache__/*' |
	LC_ALL=C sort | xargs -d '\n' sha256sum > LOCKFILE_V4.sha256
