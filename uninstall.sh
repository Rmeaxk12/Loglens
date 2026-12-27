#!/usr/bin/env bash
set -Eeuo pipefail
DEST="${DESTDIR:-/usr/local/bin}/loglens"
if [[ -e "$DEST" ]]; then sudo rm -f -- "$DEST"; echo "Removed $DEST"; else echo "LogLens is not installed at $DEST"; fi
