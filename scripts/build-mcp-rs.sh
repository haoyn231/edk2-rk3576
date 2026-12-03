#!/usr/bin/env bash
#
# Build libmcp_server_rs.a (Rust #![no_std] MCP HTTP/1.1 + JSON-RPC 2.0 core)
# for AArch64 and stage it for EDK2's McpServerDxe.inf.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE_DIR="$ROOT/Silicon/Rockchip/Drivers/McpServerDxe/rust"
OUT_DIR="$ROOT/Silicon/Rockchip/Drivers/McpServerDxe/Binaries/AARCH64"
TARGET="aarch64-unknown-none"
CARGO_BIN="${CARGO_BIN:-cargo}"

if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "Installing Rust target $TARGET..."
    rustup target add "$TARGET"
fi

echo "Building libmcp_server_rs.a for $TARGET..."
(cd "$CRATE_DIR" && "$CARGO_BIN" build --target "$TARGET" --release --lib)

mkdir -p "$OUT_DIR"
cp "$CRATE_DIR/target/$TARGET/release/libmcp_server_rs.a" "$OUT_DIR/libmcp_server_rs.a"
if command -v llvm-objcopy >/dev/null 2>&1; then
    llvm-objcopy -R .eh_frame -R .rela.eh_frame "$OUT_DIR/libmcp_server_rs.a"
elif command -v aarch64-linux-gnu-objcopy >/dev/null 2>&1; then
    aarch64-linux-gnu-objcopy -R .eh_frame -R .rela.eh_frame "$OUT_DIR/libmcp_server_rs.a"
fi
ls -lh "$OUT_DIR/libmcp_server_rs.a"
