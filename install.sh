#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEST="${DESTDIR:-/usr/local/bin}/loglens"
command -v cargo >/dev/null 2>&1 || { echo "Rust/Cargo is required. Install via https://rustup.rs" >&2; exit 1; }
cd "$ROOT"
cargo build --release
install -Dm755 target/release/loglens "$DEST"
printf 'Installed LogLens to %s\n' "$DEST"
