#!/bin/sh
# Runs inside the container: tests, then builds every target into /out.
set -eu
cargo test --release --locked
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl
cargo build --release --locked --target x86_64-pc-windows-gnu
mkdir -p /out
cp target/x86_64-unknown-linux-musl/release/malscanit /out/malscanit-linux-amd64
cp target/aarch64-unknown-linux-musl/release/malscanit /out/malscanit-linux-arm64
cp target/x86_64-pc-windows-gnu/release/malscanit.exe /out/malscanit-windows-amd64.exe
