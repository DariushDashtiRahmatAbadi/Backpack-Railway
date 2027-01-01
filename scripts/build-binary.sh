#!/bin/sh
# Builds bprw as one file that needs no Python. Run inside a python:3.11 image; the C library
# of that image (glibc or musl) is the oldest the result runs on.   usage: build-binary.sh NAME
set -eu
name="$1"
if command -v apk >/dev/null; then apk add --no-cache binutils gcc musl-dev zlib-dev >/dev/null; fi
pip install --quiet --disable-pip-version-check pyinstaller==6.22.3
PYTHONDONTWRITEBYTECODE=1 pyinstaller --log-level WARN --onefile --strip --name "$name" \
    --distpath dist --workpath /tmp/build --specpath /tmp/build cli/bprw.py
"dist/$name" --version
