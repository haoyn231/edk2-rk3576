/** @file
 *
 *  EDK2 native C entry point for PocketJS Control Center (PocketUiApp).
 *
 *  Handles UEFI Boot/Runtime Services, GOP Blt, SimpleTextInput, BootManager
 *  boot options, and ROCKCHIP_MCP_SERVER_PROTOCOL using standard EDK2
 *  libraries, delegating layout and rasterization to the #![no_std] Rust
 *  PocketJS core (libpocket_ui_app.a).
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#include <Uefi.h>
#include <Guid/GlobalVariable.h>
#include <Library/ArmLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiApplicationEntryPoint.h>
#include <Library/UefiBootManagerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/McpServer.h>

#define MAX_POCKET_BOOT_ENTRIES  16

typedef struct {
  UINT16    Number;
  UINT8     IsNext;
  CHAR8     Label[96];
} POCKET_BOOT_ENTRY_C;

typedef struct {
  CHAR8                         BoardName[64];
  CHAR8                         FirmwareVer[64];
  CHAR8                         RtcText[48];
  CHAR8                         BannerMsg[160];
  UINT32                        ActiveTab;
  UINT32                        SelectedRow;
  UINT32                        BootCount;
  CONST POCKET_BOOT_ENTRY_C     *BootEntries;

  UINT8                         McpAvailable;
  UINT8                         McpEnabled;
  UINT8                         McpListening;
  UINT8                         McpHasIp;
  UINT8                         McpIp[4];
  UINT16                        McpPort;
  UINT64                        McpTotalRequests;
  UINT64                        McpTotalToolCalls;
  CHAR8                         McpLastMethod[64];
  CHAR8                         McpLastTool[64];
  CHAR8                         McpStatusMessage[128];
} POCKET_UI_SNAPSHOT_C;

VOID *
pocket_ui_create (
  IN UINT32  LogicalW,
  IN UINT32  LogicalH
  );

VOID
pocket_ui_destroy (
  IN VOID  *Ctx
  );

VOID
pocket_ui_render_argb (
  IN VOID                        *Ctx,
  IN CONST POCKET_UI_SNAPSHOT_C  *Snap,
  IN OUT UINT8                   *FbPtr,
  IN UINTN                       FbLen,
  IN UINT32                      Scale
  );

UINT32
pocket_ui_tab_count (
  VOID
  );

/* ---- Allocator & panic hooks called by Rust libpocket_ui_app.a ---- */

VOID *
PocketUefiAlloc (
  IN UINTN  Size
  )
{
  return AllocatePool (Size);
}

VOID
PocketUefiFree (
  IN VOID  *Ptr
  )
{
  if (Ptr != NULL) {
    FreePool (Ptr);
  }
}

VOID
PocketUefiLog (
  IN CONST CHAR8  *Msg,
  IN UINTN        Len
  )
{
  CHAR8  Buf[257];
  UINTN  CopyLen = (Len < 256) ? Len : 256;

  if ((Msg != NULL) && (CopyLen > 0)) {
    CopyMem (Buf, Msg, CopyLen);
  }

  Buf[CopyLen] = '\0';
  DEBUG ((DEBUG_ERROR, "%a\n", Buf));
  Print (L"%a\r\n", Buf);
}

/* Provide __aarch64_have_lse_atomics=0 so Rust LSE outline-atomics stay safe on any core */
UINT8  __aarch64_have_lse_atomics = 0;

STATIC
VOID
LoadBootEntriesC (
  OUT POCKET_BOOT_ENTRY_C  *OutEntries,
  OUT UINT32               *OutCount
  )
{
  EFI_BOOT_MANAGER_LOAD_OPTION  *Options;
  UINTN                         OptCount = 0;
  UINT16                        BootNext = 0;
  UINTN                         Size     = sizeof (BootNext);
  BOOLEAN                       HasNext  = FALSE;
  UINTN                         Index;
  UINT32                        Count    = 0;

  if (!EFI_ERROR (gRT->GetVariable (L"BootNext", &gEfiGlobalVariableGuid, NULL, &Size, &BootNext))) {
    HasNext = TRUE;
  }

  Options = EfiBootManagerGetLoadOptions (&OptCount, LoadOptionTypeBoot);
  if (Options != NULL) {
    for (Index = 0; Index < OptCount && Count < MAX_POCKET_BOOT_ENTRIES; Index++) {
      ZeroMem (&OutEntries[Count], sizeof (OutEntries[Count]));
      OutEntries[Count].Number = (UINT16)Options[Index].OptionNumber;
      OutEntries[Count].IsNext = (HasNext && ((UINT16)Options[Index].OptionNumber == BootNext)) ? 1 : 0;
      if (Options[Index].Description != NULL) {
        UnicodeStrToAsciiStrS (
          Options[Index].Description,
          OutEntries[Count].Label,
          sizeof (OutEntries[Count].Label)
          );
      } else {
        AsciiSPrint (OutEntries[Count].Label, sizeof (OutEntries[Count].Label), "Boot%04X", OutEntries[Count].Number);
      }

      Count++;
    }

    EfiBootManagerFreeLoadOptions (Options, OptCount);
  }

  *OutCount = Count;
}

STATIC
VOID
PollMcpC (
  IN  ROCKCHIP_MCP_SERVER_PROTOCOL  *Mcp,
  OUT POCKET_UI_SNAPSHOT_C          *Snap
  )
{
  ROCKCHIP_MCP_SERVER_STATUS  St;

  if (Mcp == NULL) {
    Snap->McpAvailable = 0;
    Snap->McpEnabled   = 0;
    Snap->McpListening = 0;
    Snap->McpHasIp     = 0;
    Snap->McpPort      = 8765;
    AsciiStrCpyS (Snap->McpStatusMessage, sizeof (Snap->McpStatusMessage), "McpServerDxe not detected");
    return;
  }

  ZeroMem (&St, sizeof (St));
  if (EFI_ERROR (Mcp->GetStatus (Mcp, &St))) {
    Snap->McpAvailable = 0;
    return;
  }

  Snap->McpAvailable      = 1;
  Snap->McpEnabled        = St.Enabled ? 1 : 0;
  Snap->McpListening      = (St.State == McpServerStateListening) ? 1 : 0;
  Snap->McpHasIp          = St.HasIpv4 ? 1 : 0;
  CopyMem (Snap->McpIp, St.Ipv4Address, 4);
  Snap->McpPort           = St.Port;
  Snap->McpTotalRequests  = St.TotalRequests;
  Snap->McpTotalToolCalls = St.TotalToolCalls;
  AsciiStrnCpyS (Snap->McpLastMethod, sizeof (Snap->McpLastMethod), St.LastMethod, sizeof (Snap->McpLastMethod) - 1);
  AsciiStrnCpyS (Snap->McpLastTool, sizeof (Snap->McpLastTool), St.LastTool, sizeof (Snap->McpLastTool) - 1);
  AsciiStrnCpyS (Snap->McpStatusMessage, sizeof (Snap->McpStatusMessage), St.StatusMessage, sizeof (Snap->McpStatusMessage) - 1);
}

EFI_STATUS
EFIAPI
PocketUiAppMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                    Status;
  EFI_GRAPHICS_OUTPUT_PROTOCOL  *Gop = NULL;
  ROCKCHIP_MCP_SERVER_PROTOCOL  *Mcp = NULL;
  UINT32                        ScreenW, ScreenH;
  UINT32                        Scale, LogicalW, LogicalH, RenderW, RenderH;
  UINTN                         DstX, DstY;
  UINTN                         FbBytes;
  UINT8                         *Fb = NULL;
  VOID                          *UiCtx = NULL;
  POCKET_UI_SNAPSHOT_C          Snap;
  POCKET_BOOT_ENTRY_C           BootEntries[MAX_POCKET_BOOT_ENTRIES];
  BOOLEAN                       Dirty = TRUE;
  UINT32                        Tick  = 0;
  UINT32                        TabCount;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  // Ensure AArch64 unaligned access (Rust core/alloc) and FP/SIMD (Taffy f32)
  // are permitted at the current exception level before calling into Rust.
  ArmDisableAlignmentCheck ();
  ArmEnableVFP ();

  Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  if (EFI_ERROR (Status) || (Gop == NULL) || (Gop->Mode == NULL) || (Gop->Mode->Info == NULL)) {
    Print (L"PocketUiApp: GOP unavailable (%r)\r\n", Status);
    return EFI_SUCCESS;
  }

  (VOID)gBS->LocateProtocol (&gRockchipMcpServerProtocolGuid, NULL, (VOID **)&Mcp);

  ScreenW = Gop->Mode->Info->HorizontalResolution;
  ScreenH = Gop->Mode->Info->VerticalResolution;
  Scale   = ((ScreenW >= 1280) && (ScreenH >= 720)) ? 2 : 1;

  LogicalW = ScreenW / Scale;
  if (LogicalW < 320) {
    LogicalW = 320;
  } else if (LogicalW > 960) {
    LogicalW = 960;
  }

  LogicalH = ScreenH / Scale;
  if (LogicalH < 240) {
    LogicalH = 240;
  } else if (LogicalH > 540) {
    LogicalH = 540;
  }

  RenderW = LogicalW * Scale;
  RenderH = LogicalH * Scale;
  DstX    = (ScreenW > RenderW) ? ((ScreenW - RenderW) / 2) : 0;
  DstY    = (ScreenH > RenderH) ? ((ScreenH - RenderH) / 2) : 0;
  FbBytes = (UINTN)RenderW * (UINTN)RenderH * 4;

  Fb = AllocateZeroPool (FbBytes);
  if (Fb == NULL) {
    Print (L"PocketUiApp: Out of memory for framebuffer (%u bytes)\r\n", (UINT32)FbBytes);
    return EFI_OUT_OF_RESOURCES;
  }

  UiCtx = pocket_ui_create (LogicalW, LogicalH);
  if (UiCtx == NULL) {
    Print (L"PocketUiApp: pocket_ui_create failed\r\n");
    FreePool (Fb);
    return EFI_OUT_OF_RESOURCES;
  }

  ZeroMem (&Snap, sizeof (Snap));
  AsciiStrnCpyS (
    Snap.BoardName,
    sizeof (Snap.BoardName),
    (CONST CHAR8 *)PcdGetPtr (PcdPlatformName),
    sizeof (Snap.BoardName) - 1
    );
  if (Snap.BoardName[0] == '\0') {
    AsciiStrCpyS (Snap.BoardName, sizeof (Snap.BoardName), "RK3576 UEFI Board");
  }

  AsciiStrCpyS (Snap.FirmwareVer, sizeof (Snap.FirmwareVer), "EDK2 + PocketJS + MCP");
  AsciiStrCpyS (
    Snap.BannerMsg,
    sizeof (Snap.BannerMsg),
    "Arrows/Tab: Navigate | Enter: Set BootNext | Space: Toggle MCP | R: Restart MCP | Esc: Setup"
    );

  LoadBootEntriesC (BootEntries, &Snap.BootCount);
  Snap.BootEntries = BootEntries;
  TabCount         = pocket_ui_tab_count ();
  if (TabCount == 0) {
    TabCount = 4;
  }

  for (;;) {
    EFI_INPUT_KEY  Key;

    if ((Tick % 10) == 0) {
      EFI_TIME  Now;
      if (!EFI_ERROR (gRT->GetTime (&Now, NULL))) {
        AsciiSPrint (
          Snap.RtcText,
          sizeof (Snap.RtcText),
          "%04u-%02u-%02u %02u:%02u:%02u UTC",
          Now.Year,
          Now.Month,
          Now.Day,
          Now.Hour,
          Now.Minute,
          Now.Second
          );
      }

      PollMcpC (Mcp, &Snap);
      Dirty = TRUE;
    }

    if (gST->ConIn != NULL) {
      while (!EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
        Dirty = TRUE;
        if (Key.ScanCode == SCAN_ESC) {
          goto ExitApp;
        } else if ((Key.ScanCode == SCAN_RIGHT) || (Key.UnicodeChar == L'\t')) {
          Snap.ActiveTab   = (Snap.ActiveTab + 1) % TabCount;
          Snap.SelectedRow = 0;
        } else if (Key.ScanCode == SCAN_LEFT) {
          Snap.ActiveTab   = (Snap.ActiveTab + TabCount - 1) % TabCount;
          Snap.SelectedRow = 0;
        } else if (Key.ScanCode == SCAN_DOWN) {
          if (Snap.BootCount > 0) {
            Snap.SelectedRow = (Snap.SelectedRow + 1) % Snap.BootCount;
          }
        } else if (Key.ScanCode == SCAN_UP) {
          if (Snap.BootCount > 0) {
            Snap.SelectedRow = (Snap.SelectedRow + Snap.BootCount - 1) % Snap.BootCount;
          }
        } else if ((Key.UnicodeChar == CHAR_CARRIAGE_RETURN) || (Key.UnicodeChar == CHAR_LINEFEED)) {
          if ((Snap.ActiveTab == 1) && (Snap.SelectedRow < Snap.BootCount)) {
            UINT16  Num   = BootEntries[Snap.SelectedRow].Number;
            UINT32  Attrs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
            Status = gRT->SetVariable (L"BootNext", &gEfiGlobalVariableGuid, Attrs, sizeof (Num), &Num);
            if (!EFI_ERROR (Status)) {
              AsciiSPrint (Snap.BannerMsg, sizeof (Snap.BannerMsg), "Set BootNext = Boot%04X", Num);
              LoadBootEntriesC (BootEntries, &Snap.BootCount);
            } else {
              AsciiStrCpyS (Snap.BannerMsg, sizeof (Snap.BannerMsg), "Failed to set BootNext");
            }
          }
        } else if ((Key.UnicodeChar == L' ') && (Mcp != NULL)) {
          BOOLEAN  NextEn = (Snap.McpEnabled == 0) ? TRUE : FALSE;
          Mcp->SetEnabled (Mcp, NextEn);
          PollMcpC (Mcp, &Snap);
          AsciiStrCpyS (
            Snap.BannerMsg,
            sizeof (Snap.BannerMsg),
            NextEn ? "MCP Server enabled" : "MCP Server stopped"
            );
        } else if (((Key.UnicodeChar == L'r') || (Key.UnicodeChar == L'R')) && (Mcp != NULL)) {
          Mcp->Restart (Mcp);
          PollMcpC (Mcp, &Snap);
          AsciiStrCpyS (Snap.BannerMsg, sizeof (Snap.BannerMsg), "MCP Server restarted");
        }
      }
    }

    if (Dirty) {
      pocket_ui_render_argb (UiCtx, &Snap, Fb, FbBytes, Scale);
      if (Tick == 0) {
        EFI_GRAPHICS_OUTPUT_BLT_PIXEL  Bg = { 0x17, 0x11, 0x0D, 0x00 };
        Gop->Blt (Gop, &Bg, EfiBltVideoFill, 0, 0, 0, 0, ScreenW, ScreenH, 0);
      }
      Gop->Blt (
             Gop,
             (EFI_GRAPHICS_OUTPUT_BLT_PIXEL *)Fb,
             EfiBltBufferToVideo,
             0,
             0,
             DstX,
             DstY,
             RenderW,
             RenderH,
             0
             );
      Dirty = FALSE;
    }

    Tick++;
    gBS->Stall (33000);
  }

ExitApp:
  pocket_ui_destroy (UiCtx);
  FreePool (Fb);
  return EFI_SUCCESS;
}
