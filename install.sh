#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
DEST="${DESTDIR:-/usr/local/bin}/loglens"

if [[ ! -x "$CARGO" ]]; then
    CARGO="$(command -v cargo || true)"
fi

if [[ -z "$CARGO" || ! -x "$CARGO" ]]; then
    echo "Rust/Cargo is required. Install via https://rustup.rs" >&2
    exit 1
fi

cd "$ROOT"

echo "[1/3] Building MAKIBA LogLens..."
"$CARGO" build --release

BINARY="$ROOT/target/release/loglens"

if [[ ! -f "$BINARY" ]]; then
    echo "Build failed: binary not found at $BINARY" >&2
    exit 1
fi

echo "[2/3] Installing LogLens..."
if [[ -n "${DESTDIR:-}" ]]; then
    install -Dm755 "$BINARY" "$DEST"
else
    sudo install -Dm755 "$BINARY" "$DEST"
fi

echo "[3/3] Installation complete!"
printf 'Installed LogLens to %s\n' "$DEST"
