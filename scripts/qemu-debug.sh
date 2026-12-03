#!/usr/bin/env bash
#
# Local QEMU AArch64 (AAVMF) debug harness for PocketUiApp + McpServerDxe.
#
# Usage:
#   scripts/qemu-debug.sh              # Launch interactive QEMU window (GTK/SDL) + stdio serial + MCP on localhost:8765
#   scripts/qemu-debug.sh --headless   # Run headless with QMP screendump + curl MCP smoke test
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/Build/DShanPiA1/RELEASE_GCC/AARCH64"
POCKET_EFI="$BUILD_DIR/PocketUiApp.efi"
MCP_EFI="$BUILD_DIR/McpServerDxe.efi"
SHELL_EFI="$BUILD_DIR/Shell.efi"
QEMU_EFI="/usr/share/edk2/aarch64/QEMU_EFI.fd"

[ -f "$POCKET_EFI" ] || { echo "Missing $POCKET_EFI; run scripts/build.sh dshanpia1 first"; exit 1; }
[ -f "$MCP_EFI" ]    || { echo "Missing $MCP_EFI; run scripts/build.sh dshanpia1 first"; exit 1; }
[ -f "$QEMU_EFI" ]   || { echo "Missing $QEMU_EFI; install edk2-aarch64"; exit 1; }

ESP_DIR="$(mktemp -d /tmp/edk2-qemu-esp.XXXXXX)"
trap 'rm -rf "$ESP_DIR"' EXIT

mkdir -p "$ESP_DIR/EFI/BOOT"
cp "$POCKET_EFI" "$ESP_DIR/PocketUiApp.efi"
cp "$MCP_EFI"    "$ESP_DIR/McpServerDxe.efi"

if [ -f "$SHELL_EFI" ]; then
    cp "$SHELL_EFI" "$ESP_DIR/EFI/BOOT/BOOTAA64.EFI"
    cat > "$ESP_DIR/startup.nsh" <<'EOF'
@echo -off
load fs0:\McpServerDxe.efi
fs0:\PocketUiApp.efi
EOF
else
    cp "$POCKET_EFI" "$ESP_DIR/EFI/BOOT/BOOTAA64.EFI"
fi

echo "=== QEMU AArch64 Debug Harness ==="
echo "  MCP endpoint forwarded to: http://127.0.0.1:8765/mcp"
echo "  Health check:              curl http://127.0.0.1:8765/health"
echo "  Exit QEMU:                 Ctrl-A X (in serial console) or close window"

QEMU_ARGS=(
    -M virt
    -cpu cortex-a72
    -m 1024
    -bios "$QEMU_EFI"
    -device ramfb
    -device qemu-xhci
    -device usb-kbd
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:8765-:8765"
    -device virtio-net-pci,netdev=net0
    -drive "format=raw,file=fat:rw:$ESP_DIR"
)

if [ "${1:-}" = "--headless" ]; then
    SOCK="/tmp/edk2-qemu-qmp.sock"
    SER="/tmp/edk2-qemu-serial.log"
    PPM="/tmp/edk2-qemu-screen.ppm"
    PNG="/tmp/edk2-qemu-screen.png"
    rm -f "$SOCK" "$SER" "$PPM" "$PNG"
    timeout 25 qemu-system-aarch64 "${QEMU_ARGS[@]}" \
        -display none \
        -serial "file:$SER" \
        -qmp "unix:$SOCK,server,nowait" &
    QPID=$!
    sleep 12
    echo "--- Testing GET /health ---"
    curl -sS --max-time 3 http://127.0.0.1:8765/health || echo "(health check pending)"
    echo ""
    echo "--- Testing POST /mcp initialize ---"
    curl -sS --max-time 3 -X POST http://127.0.0.1:8765/mcp \
        -H "Content-Type: application/json" \
        -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}' || true
    echo ""
    echo "--- Testing POST /mcp tools/call uefi_get_system_info ---"
    curl -sS --max-time 3 -X POST http://127.0.0.1:8765/mcp \
        -H "Content-Type: application/json" \
        -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"uefi_get_system_info","arguments":{}}}' || true
    echo ""
    python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect('$SOCK'); s.recv(4096); s.sendall(b'{\"execute\":\"qmp_capabilities\"}\n'); s.recv(4096); s.sendall(b'{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"$PPM\"}}\n'); s.recv(4096)" || true
    python3 -c "from PIL import Image; Image.open('$PPM').save('$PNG')" 2>/dev/null || true
    kill "$QPID" 2>/dev/null || true
    wait "$QPID" 2>/dev/null || true
    echo "Screenshot saved to: $PNG"
    echo "Serial log saved to: $SER"
else
    exec qemu-system-aarch64 "${QEMU_ARGS[@]}" -serial mon:stdio
fi
