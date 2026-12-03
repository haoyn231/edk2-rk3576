# PocketJS Control Center & Native MCP Server

Branch `feat/pocketjs-mcp` adds two complementary capabilities to `edk2-rk3576`:

1. **PocketJS UEFI Control Center (`PocketUiApp`)**: A modern graphical UEFI interface rendered through `pocketjs-core` (`#![no_std]` Rust + Taffy Flexbox + software ARGB8888 rasterizer) with Noto Sans anti-aliased fonts, while keeping classic EDK2 HII Setup (`UiApp`) available via `F2` / `Esc`.
2. **Native EDK2 MCP Streamable HTTP Server (`McpServerDxe`)**: An event-driven `EFI_TCP4_PROTOCOL` HTTP/1.1 server speaking MCP Streamable HTTP (`2025-03-26`) on port `8765`, allowing AI agents on the local network to inspect and configure UEFI state.

---

## Architecture

### PocketUiApp (`Silicon/Rockchip/Applications/PocketUiApp`)
- **EDK2 Entry (`PocketUiEntry.c`)**: Compiled with EDK2's native AArch64 GCC toolchain + `GenFw`. Disables strict alignment checking (`ArmDisableAlignmentCheck()`) and enables FP/SIMD (`ArmEnableVFP()`), polls `GOP`, `SimpleTextInput`, `gRT`, `EfiBootManagerGetLoadOptions`, and `ROCKCHIP_MCP_SERVER_PROTOCOL`.
- **PocketJS Core Static Library (`libpocket_ui_app.a`)**: Built from `#![no_std]` Rust (`aarch64-unknown-none`) using `pocketjs-core` + `pocket-raster` (`render_scaled_argb`), backed by EDK2 `AllocatePool`/`FreePool` via C FFI (`src/ffi.rs`).
- **Fonts (`assets/body_font.dcfa`, `assets/title_font.dcfa`)**: 8-bit anti-aliased Noto Sans atlases baked by `bake-fonts.py` into PocketJS DCFA v2 format.
- **Hotkeys**:
  - `F6` at boot (or `Boot Manager -> PocketJS Control Center`) launches the PocketJS UI.
  - Inside PocketJS UI: `Left`/`Right`/`Tab` switch tabs, `Up`/`Down`/`Enter` set `BootNext`, `Space` toggles MCP Server, `R` restarts the TCP4 listener, `Esc` returns to classic HII Setup (`UiApp`).

### McpServerDxe (`Silicon/Rockchip/Drivers/McpServerDxe`)
- **Non-blocking Event Loop**: Starts on `gRockchipEventPlatformBmDevicesConnectedGuid` (and immediately on manual driver load), polls every 50 ms at `TPL_CALLBACK` for an IPv4-configured NIC, binds `EFI_TCP4_PROTOCOL` on `PcdMcpServerPort` (default `8765`), and tears down cleanly at `ExitBootServices`.
- **Protocol Interface**: Publishes `ROCKCHIP_MCP_SERVER_PROTOCOL` (`Silicon/Rockchip/Include/Protocol/McpServer.h`) for live status telemetry and control from UEFI applications.
- **Endpoints**:
  - `GET /health` — JSON health & protocol version probe
  - `POST /mcp` — MCP Streamable HTTP (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`)
  - `OPTIONS /mcp` — CORS preflight

### Exposed MCP Tools
| Tool | Description |
|---|---|
| `uefi_get_system_info` | Board name, firmware version, UEFI spec, UTC RTC, memory map summary, SMBIOS, and MCP network status |
| `uefi_list_boot_options` | Enumerate `Boot####` entries, `BootOrder`, `BootCurrent`, `BootNext`, and `Timeout` |
| `uefi_set_boot_next` | Set `BootNext` option number and/or boot `Timeout` |
| `uefi_list_variables` | Enumerate UEFI NVRAM variables with optional prefix, vendor GUID, and limit |
| `uefi_get_variable` | Read a UEFI variable as hex bytes |
| `uefi_set_variable` | Write or delete a UEFI variable |
| `uefi_list_hii_settings` | List installed HII FormSets and exported configuration preview |
| `uefi_get_hii_config` | Extract HII configuration via `EFI_HII_CONFIG_ROUTING_PROTOCOL->ExtractConfig` |
| `uefi_set_hii_config` | Apply HII configuration via `EFI_HII_CONFIG_ROUTING_PROTOCOL->RouteConfig` |

---

## Build, Test & Debug

### 1. Host Unit Tests
```bash
# MCP HTTP & JSON-RPC protocol tests
gcc -Wall -Wextra -Werror -DMCP_HOST_TEST \
  -ISilicon/Rockchip/Drivers/McpServerDxe \
  Silicon/Rockchip/Drivers/McpServerDxe/McpProtocol.c \
  Silicon/Rockchip/Drivers/McpServerDxe/HostTest/McpProtocolTest.c \
  -o /tmp/McpProtocolTest && /tmp/McpProtocolTest

# PocketJS UI layout & rasterization tests
cargo test --manifest-path Silicon/Rockchip/Applications/PocketUiApp/Cargo.toml --lib
```

### 2. Build PocketJS Static Library & EDK2 Firmware
```bash
# Re-bake Noto Sans DCFA fonts (optional, pre-baked in assets/)
python3 Silicon/Rockchip/Applications/PocketUiApp/bake-fonts.py

# Build libpocket_ui_app.a for aarch64-unknown-none
scripts/build-pocketui.sh

# Build & package EDK2 firmware (e.g. DShanPi A1)
scripts/build.sh dshanpia1
scripts/package.sh dshanpia1
```

### 3. Local QEMU AArch64 Debugging
```bash
# Interactive QEMU window + serial console
scripts/qemu-debug.sh

# Headless screendump (/tmp/edk2-qemu-screen.png)
scripts/qemu-debug.sh --headless
```

### 4. Connect an MCP Client
Once the board has an IPv4 address (DHCP or static in `Device Manager -> Network Device List`):
```bash
curl http://<BOARD_IP>:8765/health
curl -X POST http://<BOARD_IP>:8765/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```
