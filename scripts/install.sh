#!/bin/sh
# Install the packaged wheels into a fresh CPython environment.
set -eu
root=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
minor=$(cat "$root/PYTHON")
case "$minor" in
    3.12|3.13|3.14) ;;
    *) echo "Invalid archive runtime" >&2; exit 1 ;;
esac
exec "${PYTHON:-python$minor}" -I -B "$root/check_unix.py" install "$@"
