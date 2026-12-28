#!/bin/sh
# Install the packaged wheels into a fresh CPython 3.12 environment.
set -eu
root=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
exec "${PYTHON:-python3.12}" -I -B "$root/check_unix.py" install "$@"
