#! /usr/bin/env bash

set -e

TARGET="${TARGET:-x86_64-unknown-linux-musl}"
BIN_PATH="target/${TARGET}/release/skanuvaty"

if command -v cross >/dev/null 2>&1; then
  RUSTFLAGS="--cfg tokio_unstable" cross build --release --target "${TARGET}"
else
  echo "cross not found; falling back to cargo build on host toolchain"
  RUSTFLAGS="--cfg tokio_unstable" cargo build --release
  BIN_PATH="target/release/skanuvaty"
fi

if [ -f "${BIN_PATH}.exe" ]; then
  BIN_PATH="${BIN_PATH}.exe"
fi

if command -v strip >/dev/null 2>&1; then
  strip "${BIN_PATH}" || true
fi

if command -v upx >/dev/null 2>&1; then
  upx --ultra-brute "${BIN_PATH}" || true
fi
