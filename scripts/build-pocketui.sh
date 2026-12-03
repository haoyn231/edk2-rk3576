#!/usr/bin/env bash
#
# Build libpocket_ui_app.a (Rust #![no_std] PocketJS core + software rasterizer)
# for AArch64 and stage it for EDK2's PocketUiApp.inf.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT/Silicon/Rockchip/Applications/PocketUiApp"
OUT_DIR="$APP_DIR/Binaries/AARCH64"
TARGET="aarch64-unknown-none"
CARGO_BIN="${CARGO_BIN:-cargo}"

if [ ! -d "$ROOT/third_party/pocketjs/engine/core" ]; then
    echo "Cloning pocket-nexus/pocketjs into third_party/pocketjs..."
    git clone --depth 1 https://github.com/pocket-nexus/pocketjs.git "$ROOT/third_party/pocketjs"
fi

if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "Installing Rust target $TARGET..."
    rustup target add "$TARGET"
fi

echo "Building libpocket_ui_app.a for $TARGET..."
(cd "$APP_DIR" && "$CARGO_BIN" build --target "$TARGET" --release --lib)

mkdir -p "$OUT_DIR"
cp "$APP_DIR/target/$TARGET/release/libpocket_ui_app.a" "$OUT_DIR/libpocket_ui_app.a"
if command -v llvm-objcopy >/dev/null 2>&1; then
    llvm-objcopy -R .eh_frame -R .rela.eh_frame "$OUT_DIR/libpocket_ui_app.a"
elif command -v aarch64-linux-gnu-objcopy >/dev/null 2>&1; then
    aarch64-linux-gnu-objcopy -R .eh_frame -R .rela.eh_frame "$OUT_DIR/libpocket_ui_app.a"
fi
ls -lh "$OUT_DIR/libpocket_ui_app.a"
