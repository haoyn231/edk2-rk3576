/** @file
 *
 *  UEFI Boot/Runtime/HII/SMBIOS backend for McpServerDxe.
 *
 *  Implements the MCP tools exposed to remote AI agents:
 *    - uefi_get_system_info
 *    - uefi_list_boot_options
 *    - uefi_set_boot_next
 *    - uefi_list_variables
 *    - uefi_get_variable
 *    - uefi_set_variable
 *    - uefi_list_hii_settings
 *    - uefi_get_hii_config
 *    - uefi_set_hii_config
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#include <Uefi.h>
#include <Guid/AuthenticatedVariableFormat.h>
#include <Guid/FileInfo.h>
#include <Guid/FileSystemVolumeLabelInfo.h>
#include <Guid/FullResetRequest.h>
#include <Guid/GlobalVariable.h>
#include <Guid/ImageAuthentication.h>
#include <IndustryStandard/Pci.h>
#include <IndustryStandard/SmBios.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/HiiLib.h>
#include <Library/MemDebugLogLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/NetLib.h>
#include <Library/PcdLib.h>
#include <Library/PrintLib.h>
#include <Library/SecureBootVariableProvisionLib.h>
#include <Library/UefiBootManagerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/HiiConfigRouting.h>
#include <Protocol/HiiDatabase.h>
#include <Protocol/Ip4Config2.h>
#include <Protocol/PciIo.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/Smbios.h>
#include <Protocol/UsbIo.h>

#include "McpUefiBackend.h"

STATIC
VOID
UnicodeToUtf8Safe (
  IN  CONST CHAR16  *Src,
  OUT CHAR8         *Dst,
  IN  UINTN         DstCap
  )
{
  UINTN  w = 0;

  if ((Dst == NULL) || (DstCap == 0)) {
    return;
  }

  Dst[0] = '\0';
  if (Src == NULL) {
    return;
  }

  while ((*Src != L'\0') && (w + 1 < DstCap)) {
    UINT16  Ch = (UINT16)*Src++;
    if (Ch < 0x80) {
      Dst[w++] = (CHAR8)Ch;
    } else if (Ch < 0x800) {
      if (w + 2 >= DstCap) {
        break;
      }

      Dst[w++] = (CHAR8)(0xC0 | (Ch >> 6));
      Dst[w++] = (CHAR8)(0x80 | (Ch & 0x3F));
    } else {
      if (w + 3 >= DstCap) {
        break;
      }

      Dst[w++] = (CHAR8)(0xE0 | (Ch >> 12));
      Dst[w++] = (CHAR8)(0x80 | ((Ch >> 6) & 0x3F));
      Dst[w++] = (CHAR8)(0x80 | (Ch & 0x3F));
    }
  }

  Dst[w] = '\0';
}

STATIC
VOID
AppendUnicodeAsUtf8Json (
  IN OUT MCP_STRBUF    *Buf,
  IN     CONST CHAR16  *Str
  )
{
  CHAR8  Tmp[512];

  if (Str == NULL) {
    return;
  }

  UnicodeToUtf8Safe (Str, Tmp, sizeof (Tmp));
  McpBufAppendJsonEscaped (Buf, Tmp);
}

STATIC
VOID
Utf8ToUnicodeSafe (
  IN  CONST CHAR8  *Src,
  OUT CHAR16       *Dst,
  IN  UINTN        DstChars
  )
{
  UINTN  w = 0;

  if ((Dst == NULL) || (DstChars == 0)) {
    return;
  }

  Dst[0] = L'\0';
  if (Src == NULL) {
    return;
  }

  while ((*Src != '\0') && (w + 1 < DstChars)) {
    UINT8  b0 = (UINT8)*Src++;
    if (b0 < 0x80) {
      Dst[w++] = (CHAR16)b0;
    } else if (((b0 & 0xE0) == 0xC0) && (Src[0] != '\0')) {
      UINT8  b1 = (UINT8)*Src++;
      Dst[w++] = (CHAR16)(((b0 & 0x1F) << 6) | (b1 & 0x3F));
    } else if (((b0 & 0xF0) == 0xE0) && (Src[0] != '\0') && (Src[1] != '\0')) {
      UINT8  b1 = (UINT8)*Src++;
      UINT8  b2 = (UINT8)*Src++;
      Dst[w++] = (CHAR16)(((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F));
    } else {
      Dst[w++] = L'?';
    }
  }

  Dst[w] = L'\0';
}

STATIC
VOID
AppendUnicodeAsAscii (
  IN OUT MCP_STRBUF    *Buf,
  IN     CONST CHAR16  *Str
  )
{
  if (Str == NULL) {
    return;
  }

  while (*Str != L'\0') {
    CHAR16  Ch = *Str++;
    if ((Ch >= 0x20) && (Ch <= 0x7E)) {
      McpBufAppendChar (Buf, (CHAR8)Ch);
    } else if ((Ch == L'\n') || (Ch == L'\r') || (Ch == L'\t')) {
      McpBufAppendChar (Buf, (CHAR8)Ch);
    } else {
      McpBufAppendChar (Buf, '?');
    }
  }
}

STATIC
VOID
AppendGuid (
  IN OUT MCP_STRBUF      *Buf,
  IN     CONST EFI_GUID  *Guid
  )
{
  CHAR8  Tmp[40];

  AsciiSPrint (
    Tmp,
    sizeof (Tmp),
    "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
    Guid->Data1,
    Guid->Data2,
    Guid->Data3,
    Guid->Data4[0],
    Guid->Data4[1],
    Guid->Data4[2],
    Guid->Data4[3],
    Guid->Data4[4],
    Guid->Data4[5],
    Guid->Data4[6],
    Guid->Data4[7]
    );
  McpBufAppendStr (Buf, Tmp);
}

STATIC
INTN
HexDigit (
  IN CHAR8  Ch
  )
{
  if ((Ch >= '0') && (Ch <= '9')) {
    return Ch - '0';
  }

  if ((Ch >= 'a') && (Ch <= 'f')) {
    return Ch - 'a' + 10;
  }

  if ((Ch >= 'A') && (Ch <= 'F')) {
    return Ch - 'A' + 10;
  }

  return -1;
}

STATIC
BOOLEAN
ParseGuidString (
  IN  CONST CHAR8  *Str,
  OUT EFI_GUID     *Guid
  )
{
  RETURN_STATUS  Status;

  if ((Str == NULL) || (Str[0] == '\0')) {
    CopyGuid (Guid, &gEfiGlobalVariableGuid);
    return TRUE;
  }

  Status = AsciiStrToGuid (Str, Guid);
  return !RETURN_ERROR (Status);
}

STATIC
CONST CHAR8 *
GetSmbiosString (
  IN EFI_SMBIOS_TABLE_HEADER  *Header,
  IN EFI_SMBIOS_STRING        StringIdx
  )
{
  CONST CHAR8  *Str;
  UINTN        Idx;

  if (StringIdx == 0) {
    return "";
  }

  Str = (CONST CHAR8 *)Header + Header->Length;
  for (Idx = 1; Idx < StringIdx; Idx++) {
    while (*Str != '\0') {
      Str++;
    }

    Str++;
    if (*Str == '\0') {
      return "";
    }
  }

  return Str;
}

STATIC
VOID
McpOnActivity (
  IN VOID         *Ctx,
  IN CONST CHAR8  *Method,
  IN CONST CHAR8  *ToolName
  )
{
  MCP_UEFI_BACKEND_CTX  *Backend = (MCP_UEFI_BACKEND_CTX *)Ctx;

  if ((Backend == NULL) || (Backend->Status == NULL)) {
    return;
  }

  Backend->Status->TotalRequests++;
  if ((Method != NULL) && (Method[0] != '\0')) {
    AsciiStrnCpyS (Backend->Status->LastMethod, sizeof (Backend->Status->LastMethod), Method, sizeof (Backend->Status->LastMethod) - 1);
  }

  if ((ToolName != NULL) && (ToolName[0] != '\0')) {
    Backend->Status->TotalToolCalls++;
    AsciiStrnCpyS (Backend->Status->LastTool, sizeof (Backend->Status->LastTool), ToolName, sizeof (Backend->Status->LastTool) - 1);
  }
}

STATIC
bool
McpToolGetSystemInfo (
  IN  VOID        *Ctx,
  OUT MCP_STRBUF  *Out
  )
{
  MCP_UEFI_BACKEND_CTX     *Backend = (MCP_UEFI_BACKEND_CTX *)Ctx;
  EFI_TIME                 Now;
  EFI_STATUS               Status;
  UINTN                    MapSize = 0;
  EFI_MEMORY_DESCRIPTOR    *MemMap = NULL;
  UINTN                    MapKey  = 0;
  UINTN                    DescSize = 0;
  UINT32                   DescVer  = 0;
  UINT64                   TotalPages = 0;
  UINT64                   FreePages  = 0;
  EFI_SMBIOS_PROTOCOL      *Smbios = NULL;
  EFI_SMBIOS_HANDLE        SmbiosHandle = SMBIOS_HANDLE_PI_RESERVED;
  EFI_SMBIOS_TABLE_HEADER  *Record = NULL;
  CHAR8                    Tmp[128];

  McpBufAppendStr (Out, "{\"platform\":\"");
  McpBufAppendJsonEscaped (Out, (CONST CHAR8 *)PcdGetPtr (PcdPlatformName));
  McpBufAppendStr (Out, "\",\"vendor\":\"");
  McpBufAppendJsonEscaped (Out, (CONST CHAR8 *)PcdGetPtr (PcdPlatformVendorName));
  McpBufAppendStr (Out, "\",\"family\":\"");
  McpBufAppendJsonEscaped (Out, (CONST CHAR8 *)PcdGetPtr (PcdFamilyName));
  McpBufAppendStr (Out, "\",\"firmwareVendor\":\"");
  AppendUnicodeAsAscii (Out, gST->FirmwareVendor);
  McpBufAppendStr (Out, "\",\"firmwareRevision\":");
  McpBufAppendU64 (Out, gST->FirmwareRevision);

  AsciiSPrint (
    Tmp,
    sizeof (Tmp),
    ",\"uefiSpec\":\"%u.%u\"",
    (gST->Hdr.Revision >> 16) & 0xFFFF,
    gST->Hdr.Revision & 0xFFFF
    );
  McpBufAppendStr (Out, Tmp);

  Status = gRT->GetTime (&Now, NULL);
  if (!EFI_ERROR (Status)) {
    AsciiSPrint (
      Tmp,
      sizeof (Tmp),
      ",\"rtcUtc\":\"%04u-%02u-%02uT%02u:%02u:%02uZ\"",
      Now.Year,
      Now.Month,
      Now.Day,
      Now.Hour,
      Now.Minute,
      Now.Second
      );
    McpBufAppendStr (Out, Tmp);
  }

  Status = gBS->GetMemoryMap (&MapSize, MemMap, &MapKey, &DescSize, &DescVer);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    MapSize += 4 * DescSize;
    MemMap   = AllocatePool (MapSize);
    if (MemMap != NULL) {
      if (!EFI_ERROR (gBS->GetMemoryMap (&MapSize, MemMap, &MapKey, &DescSize, &DescVer))) {
        UINTN  Offset;
        for (Offset = 0; Offset + DescSize <= MapSize; Offset += DescSize) {
          EFI_MEMORY_DESCRIPTOR  *Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)MemMap + Offset);
          switch (Desc->Type) {
            case EfiConventionalMemory:
              FreePages  += Desc->NumberOfPages;
              TotalPages += Desc->NumberOfPages;
              break;
            case EfiLoaderCode:
            case EfiLoaderData:
            case EfiBootServicesCode:
            case EfiBootServicesData:
            case EfiRuntimeServicesCode:
            case EfiRuntimeServicesData:
            case EfiACPIReclaimMemory:
            case EfiACPIMemoryNVS:
              TotalPages += Desc->NumberOfPages;
              break;
            default:
              break;
          }
        }
      }

      FreePool (MemMap);
    }
  }

  McpBufAppendStr (Out, ",\"memory\":{\"totalMB\":");
  McpBufAppendU64 (Out, (TotalPages * 4) / 1024);
  McpBufAppendStr (Out, ",\"freeMB\":");
  McpBufAppendU64 (Out, (FreePages * 4) / 1024);
  McpBufAppendStr (Out, "}");

  if ((Backend != NULL) && (Backend->Status != NULL)) {
    AsciiSPrint (
      Tmp,
      sizeof (Tmp),
      ",\"mcp\":{\"ip\":\"%u.%u.%u.%u\",\"port\":%u,\"requests\":%Lu,\"toolCalls\":%Lu}",
      Backend->Status->Ipv4Address[0],
      Backend->Status->Ipv4Address[1],
      Backend->Status->Ipv4Address[2],
      Backend->Status->Ipv4Address[3],
      Backend->Status->Port,
      Backend->Status->TotalRequests,
      Backend->Status->TotalToolCalls
      );
    McpBufAppendStr (Out, Tmp);
  }

  /* SMBIOS summary */
  McpBufAppendStr (Out, ",\"smbios\":{");
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiSmbiosProtocolGuid, NULL, (VOID **)&Smbios)) && (Smbios != NULL)) {
    BOOLEAN  First = TRUE;
    while (!EFI_ERROR (Smbios->GetNext (Smbios, &SmbiosHandle, NULL, &Record, NULL)) && (Record != NULL)) {
      if (Record->Type == SMBIOS_TYPE_BIOS_INFORMATION) {
        SMBIOS_TABLE_TYPE0  *T0 = (SMBIOS_TABLE_TYPE0 *)Record;
        if (!First) {
          McpBufAppendChar (Out, ',');
        }

        First = FALSE;
        McpBufAppendStr (Out, "\"biosVersion\":\"");
        McpBufAppendJsonEscaped (Out, GetSmbiosString (Record, T0->BiosVersion));
        McpBufAppendStr (Out, "\",\"biosReleaseDate\":\"");
        McpBufAppendJsonEscaped (Out, GetSmbiosString (Record, T0->BiosReleaseDate));
        McpBufAppendChar (Out, '\"');
      } else if (Record->Type == SMBIOS_TYPE_SYSTEM_INFORMATION) {
        SMBIOS_TABLE_TYPE1  *T1 = (SMBIOS_TABLE_TYPE1 *)Record;
        if (!First) {
          McpBufAppendChar (Out, ',');
        }

        First = FALSE;
        McpBufAppendStr (Out, "\"productName\":\"");
        McpBufAppendJsonEscaped (Out, GetSmbiosString (Record, T1->ProductName));
        McpBufAppendStr (Out, "\",\"manufacturer\":\"");
        McpBufAppendJsonEscaped (Out, GetSmbiosString (Record, T1->Manufacturer));
        McpBufAppendChar (Out, '\"');
      } else if (Record->Type == SMBIOS_TYPE_PROCESSOR_INFORMATION) {
        SMBIOS_TABLE_TYPE4  *T4 = (SMBIOS_TABLE_TYPE4 *)Record;
        if (!First) {
          McpBufAppendChar (Out, ',');
        }

        First = FALSE;
        McpBufAppendStr (Out, "\"processor\":\"");
        McpBufAppendJsonEscaped (Out, GetSmbiosString (Record, T4->ProcessorVersion));
        McpBufAppendChar (Out, '\"');
      }
    }
  }

  McpBufAppendStr (Out, "}}");
  return TRUE;
}

STATIC
bool
McpToolListBootOptions (
  IN  VOID        *Ctx,
  OUT MCP_STRBUF  *Out
  )
{
  EFI_BOOT_MANAGER_LOAD_OPTION  *BootOptions;
  UINTN                         BootOptionCount;
  UINTN                         Index;
  UINT16                        Val16;
  UINTN                         DataSize;
  EFI_STATUS                    Status;
  UINT16                        *BootOrder = NULL;
  UINTN                         BootOrderSize = 0;

  (VOID)Ctx;

  McpBufAppendStr (Out, "{");

  DataSize = sizeof (Val16);
  Status   = gRT->GetVariable (L"BootCurrent", &gEfiGlobalVariableGuid, NULL, &DataSize, &Val16);
  if (!EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "\"bootCurrent\":");
    McpBufAppendU64 (Out, Val16);
    McpBufAppendChar (Out, ',');
  }

  DataSize = sizeof (Val16);
  Status   = gRT->GetVariable (L"BootNext", &gEfiGlobalVariableGuid, NULL, &DataSize, &Val16);
  if (!EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "\"bootNext\":");
    McpBufAppendU64 (Out, Val16);
    McpBufAppendChar (Out, ',');
  }

  DataSize = sizeof (Val16);
  Status   = gRT->GetVariable (L"Timeout", &gEfiGlobalVariableGuid, NULL, &DataSize, &Val16);
  if (!EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "\"timeout\":");
    McpBufAppendU64 (Out, Val16);
    McpBufAppendChar (Out, ',');
  }

  McpBufAppendStr (Out, "\"bootOrder\":[");
  Status = GetVariable2 (L"BootOrder", &gEfiGlobalVariableGuid, (VOID **)&BootOrder, &BootOrderSize);
  if (!EFI_ERROR (Status) && (BootOrder != NULL)) {
    UINTN  Count = BootOrderSize / sizeof (UINT16);
    for (Index = 0; Index < Count; Index++) {
      if (Index > 0) {
        McpBufAppendChar (Out, ',');
      }

      McpBufAppendU64 (Out, BootOrder[Index]);
    }

    FreePool (BootOrder);
  }

  McpBufAppendStr (Out, "],\"options\":[");
  BootOptions = EfiBootManagerGetLoadOptions (&BootOptionCount, LoadOptionTypeBoot);
  if (BootOptions != NULL) {
    for (Index = 0; Index < BootOptionCount; Index++) {
      CHAR16  *DpText;
      if (Index > 0) {
        McpBufAppendChar (Out, ',');
      }

      McpBufAppendStr (Out, "{\"number\":");
      McpBufAppendU64 (Out, BootOptions[Index].OptionNumber);
      McpBufAppendStr (Out, ",\"active\":");
      McpBufAppendStr (Out, (BootOptions[Index].Attributes & LOAD_OPTION_ACTIVE) ? "true" : "false");
      McpBufAppendStr (Out, ",\"description\":\"");
      if (BootOptions[Index].Description != NULL) {
        AppendUnicodeAsUtf8Json (Out, BootOptions[Index].Description);
      }

      McpBufAppendStr (Out, "\",\"devicePath\":\"");
      DpText = ConvertDevicePathToText (BootOptions[Index].FilePath, TRUE, FALSE);
      if (DpText != NULL) {
        AppendUnicodeAsUtf8Json (Out, DpText);
        FreePool (DpText);
      }

      McpBufAppendStr (Out, "\"}");
    }

    EfiBootManagerFreeLoadOptions (BootOptions, BootOptionCount);
  }

  McpBufAppendStr (Out, "]}");
  return TRUE;
}

STATIC
bool
McpToolSetBootNext (
  IN  VOID        *Ctx,
  IN  int32_t     BootNumber,
  IN  int32_t     TimeoutSec,
  OUT MCP_STRBUF  *Out
  )
{
  EFI_STATUS  Status;
  UINT32      Attrs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;

  (VOID)Ctx;

  if ((BootNumber < 0) && (TimeoutSec < 0)) {
    McpBufAppendStr (Out, "Specify boot_number (0..65535) and/or timeout (0..65535)");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"updated\":{");

  if (BootNumber >= 0) {
    UINT16  Val = (UINT16)BootNumber;
    Status = gRT->SetVariable (L"BootNext", &gEfiGlobalVariableGuid, Attrs, sizeof (Val), &Val);
    if (EFI_ERROR (Status)) {
      McpBufAppendStr (Out, "},\"error\":\"SetVariable(BootNext) failed\"}");
      return FALSE;
    }

    McpBufAppendStr (Out, "\"bootNext\":");
    McpBufAppendU64 (Out, Val);
  }

  if (TimeoutSec >= 0) {
    UINT16  Val = (UINT16)TimeoutSec;
    Status = gRT->SetVariable (L"Timeout", &gEfiGlobalVariableGuid, Attrs, sizeof (Val), &Val);
    if (EFI_ERROR (Status)) {
      McpBufAppendStr (Out, "},\"error\":\"SetVariable(Timeout) failed\"}");
      return FALSE;
    }

    if (BootNumber >= 0) {
      McpBufAppendChar (Out, ',');
    }

    McpBufAppendStr (Out, "\"timeout\":");
    McpBufAppendU64 (Out, Val);
  }

  McpBufAppendStr (Out, "}}");
  return TRUE;
}

STATIC
bool
McpToolListVariables (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *Prefix,
  IN  CONST CHAR8  *GuidFilter,
  IN  uint32_t     Limit,
  OUT MCP_STRBUF   *Out
  )
{
  CHAR16      *VarName;
  UINTN       VarNameBufSize = 512;
  UINTN       VarNameSize;
  EFI_GUID    VendorGuid;
  EFI_GUID    FilterGuid;
  BOOLEAN     UseGuidFilter = FALSE;
  EFI_STATUS  Status;
  UINT32      Count = 0;

  (VOID)Ctx;

  if ((GuidFilter != NULL) && (GuidFilter[0] != '\0')) {
    if (!ParseGuidString (GuidFilter, &FilterGuid)) {
      McpBufAppendStr (Out, "Invalid GUID filter");
      return FALSE;
    }

    UseGuidFilter = TRUE;
  }

  VarName = AllocateZeroPool (VarNameBufSize);
  if (VarName == NULL) {
    McpBufAppendStr (Out, "Out of memory");
    return FALSE;
  }

  ZeroMem (&VendorGuid, sizeof (VendorGuid));
  McpBufAppendStr (Out, "{\"variables\":[");

  for (;;) {
    CHAR8  NameAscii[256];

    VarNameSize = VarNameBufSize;
    Status      = gRT->GetNextVariableName (&VarNameSize, VarName, &VendorGuid);
    if (Status == EFI_BUFFER_TOO_SMALL) {
      CHAR16  *NewBuf = ReallocatePool (VarNameBufSize, VarNameSize, VarName);
      if (NewBuf == NULL) {
        break;
      }

      VarName        = NewBuf;
      VarNameBufSize = VarNameSize;
      Status         = gRT->GetNextVariableName (&VarNameSize, VarName, &VendorGuid);
    }

    if (EFI_ERROR (Status)) {
      break;
    }

    if (UseGuidFilter && !CompareGuid (&VendorGuid, &FilterGuid)) {
      continue;
    }

    UnicodeToUtf8Safe (VarName, NameAscii, sizeof (NameAscii));
    if ((Prefix != NULL) && (Prefix[0] != '\0')) {
      if (AsciiStrnCmp (NameAscii, Prefix, AsciiStrLen (Prefix)) != 0) {
        continue;
      }
    }

    if (Count > 0) {
      McpBufAppendChar (Out, ',');
    }

    McpBufAppendStr (Out, "{\"name\":\"");
    McpBufAppendJsonEscaped (Out, NameAscii);
    McpBufAppendStr (Out, "\",\"guid\":\"");
    AppendGuid (Out, &VendorGuid);
    McpBufAppendStr (Out, "\"}");

    Count++;
    if (Count >= Limit) {
      break;
    }
  }

  FreePool (VarName);
  McpBufAppendStr (Out, "],\"count\":");
  McpBufAppendU64 (Out, Count);
  McpBufAppendChar (Out, '}');
  return TRUE;
}

STATIC
bool
McpToolGetVariable (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *Name,
  IN  CONST CHAR8  *GuidStr,
  OUT MCP_STRBUF   *Out
  )
{
  CHAR16      Name16[128];
  EFI_GUID    Guid;
  UINT32      Attrs = 0;
  UINTN       Size  = 0;
  UINT8       *Data = NULL;
  EFI_STATUS  Status;
  UINTN       Index;

  (VOID)Ctx;

  if (!ParseGuidString (GuidStr, &Guid)) {
    McpBufAppendStr (Out, "Invalid vendor GUID");
    return FALSE;
  }

  AsciiStrToUnicodeStrS (Name, Name16, ARRAY_SIZE (Name16));
  Status = gRT->GetVariable (Name16, &Guid, &Attrs, &Size, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    McpBufAppendStr (Out, "Variable not found");
    return FALSE;
  }

  Data = AllocatePool (Size);
  if (Data == NULL) {
    McpBufAppendStr (Out, "Out of memory");
    return FALSE;
  }

  Status = gRT->GetVariable (Name16, &Guid, &Attrs, &Size, Data);
  if (EFI_ERROR (Status)) {
    FreePool (Data);
    McpBufAppendStr (Out, "GetVariable failed");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"name\":\"");
  McpBufAppendJsonEscaped (Out, Name);
  McpBufAppendStr (Out, "\",\"guid\":\"");
  AppendGuid (Out, &Guid);
  McpBufAppendStr (Out, "\",\"attributes\":");
  McpBufAppendU64 (Out, Attrs);
  McpBufAppendStr (Out, ",\"size\":");
  McpBufAppendU64 (Out, Size);
  McpBufAppendStr (Out, ",\"hex\":\"");
  for (Index = 0; Index < Size && Index < 1024; Index++) {
    McpBufAppendHexByte (Out, Data[Index]);
  }

  McpBufAppendStr (Out, "\"}");
  FreePool (Data);
  return TRUE;
}

STATIC
bool
McpToolSetVariable (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *Name,
  IN  CONST CHAR8  *GuidStr,
  IN  CONST CHAR8  *HexData,
  IN  uint32_t     Attributes,
  OUT MCP_STRBUF   *Out
  )
{
  CHAR16      Name16[128];
  EFI_GUID    Guid;
  UINT8       *BinData = NULL;
  UINTN       BinLen   = 0;
  UINTN       HexLen   = (HexData != NULL) ? AsciiStrLen (HexData) : 0;
  UINTN       Index;
  EFI_STATUS  Status;

  (VOID)Ctx;

  if (!ParseGuidString (GuidStr, &Guid)) {
    McpBufAppendStr (Out, "Invalid vendor GUID");
    return FALSE;
  }

  if ((HexLen % 2) != 0) {
    McpBufAppendStr (Out, "hex_data must have an even number of hex digits");
    return FALSE;
  }

  if (HexLen > 0) {
    BinLen  = HexLen / 2;
    BinData = AllocatePool (BinLen);
    if (BinData == NULL) {
      McpBufAppendStr (Out, "Out of memory");
      return FALSE;
    }

    for (Index = 0; Index < BinLen; Index++) {
      INTN  Hi = HexDigit (HexData[Index * 2]);
      INTN  Lo = HexDigit (HexData[Index * 2 + 1]);
      if ((Hi < 0) || (Lo < 0)) {
        FreePool (BinData);
        McpBufAppendStr (Out, "Invalid hex digit in hex_data");
        return FALSE;
      }

      BinData[Index] = (UINT8)((Hi << 4) | Lo);
    }
  }

  AsciiStrToUnicodeStrS (Name, Name16, ARRAY_SIZE (Name16));
  Status = gRT->SetVariable (Name16, &Guid, Attributes, BinLen, BinData);
  if (BinData != NULL) {
    FreePool (BinData);
  }

  if (EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "SetVariable failed");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"status\":\"ok\",\"name\":\"");
  McpBufAppendJsonEscaped (Out, Name);
  McpBufAppendStr (Out, "\",\"size\":");
  McpBufAppendU64 (Out, BinLen);
  McpBufAppendChar (Out, '}');
  return TRUE;
}

STATIC
bool
McpToolListHiiSettings (
  IN  VOID        *Ctx,
  IN  uint32_t    Limit,
  OUT MCP_STRBUF  *Out
  )
{
  EFI_HII_DATABASE_PROTOCOL  *HiiDb   = NULL;
  EFI_HII_HANDLE             *Handles = NULL;
  UINTN                      Index;
  UINT32                     Count = 0;

  (VOID)Ctx;

  McpBufAppendStr (Out, "{\"formSets\":[");
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiHiiDatabaseProtocolGuid, NULL, (VOID **)&HiiDb)) && (HiiDb != NULL)) {
    Handles = HiiGetHiiHandles (NULL);
    if (Handles != NULL) {
      for (Index = 0; Handles[Index] != NULL && Count < Limit; Index++) {
        UINTN                        BufSize = 0;
        EFI_HII_PACKAGE_LIST_HEADER  *PkgList = NULL;
        EFI_STATUS                   Status;

        Status = HiiDb->ExportPackageLists (HiiDb, Handles[Index], &BufSize, PkgList);
        if (Status != EFI_BUFFER_TOO_SMALL) {
          continue;
        }

        PkgList = AllocatePool (BufSize);
        if (PkgList == NULL) {
          break;
        }

        if (!EFI_ERROR (HiiDb->ExportPackageLists (HiiDb, Handles[Index], &BufSize, PkgList))) {
          UINT8  *Cursor = (UINT8 *)(PkgList + 1);
          UINT8  *End    = (UINT8 *)PkgList + PkgList->PackageLength;
          while (Cursor + sizeof (EFI_HII_PACKAGE_HEADER) <= End) {
            EFI_HII_PACKAGE_HEADER  *PkgHdr = (EFI_HII_PACKAGE_HEADER *)Cursor;
            if (PkgHdr->Length == 0) {
              break;
            }

            if (PkgHdr->Type == EFI_HII_PACKAGE_FORMS) {
              UINT8  *Ifr = Cursor + sizeof (EFI_HII_PACKAGE_HEADER);
              if (Ifr + sizeof (EFI_IFR_FORM_SET) <= Cursor + PkgHdr->Length) {
                EFI_IFR_FORM_SET  *FormSet = (EFI_IFR_FORM_SET *)Ifr;
                if (FormSet->Header.OpCode == EFI_IFR_FORM_SET_OP) {
                  EFI_STRING  Title = HiiGetString (Handles[Index], FormSet->FormSetTitle, NULL);
                  if (Count > 0) {
                    McpBufAppendChar (Out, ',');
                  }

                  McpBufAppendStr (Out, "{\"guid\":\"");
                  AppendGuid (Out, &FormSet->Guid);
                  McpBufAppendStr (Out, "\",\"title\":\"");
                  if (Title != NULL) {
                    AppendUnicodeAsUtf8Json (Out, Title);
                    FreePool (Title);
                  }

                  McpBufAppendStr (Out, "\"}");
                  Count++;
                }
              }
            }

            Cursor += PkgHdr->Length;
          }
        }

        FreePool (PkgList);
      }

      FreePool (Handles);
    }
  }

  McpBufAppendStr (Out, "]}");
  return TRUE;
}

STATIC
VOID
AppendIpv4 (
  IN OUT MCP_STRBUF              *Buf,
  IN     CONST EFI_IPv4_ADDRESS  *Ip
  )
{
  CHAR8  Tmp[20];

  AsciiSPrint (Tmp, sizeof (Tmp), "%u.%u.%u.%u", Ip->Addr[0], Ip->Addr[1], Ip->Addr[2], Ip->Addr[3]);
  McpBufAppendStr (Buf, Tmp);
}

STATIC
BOOLEAN
ParseIpv4Str (
  IN  CONST CHAR8       *Str,
  OUT EFI_IPv4_ADDRESS  *OutIp
  )
{
  UINTN  Idx = 0;

  if ((Str == NULL) || (*Str == '\0') || (OutIp == NULL)) {
    return FALSE;
  }

  for (Idx = 0; Idx < 4; Idx++) {
    UINT32  Val = 0;
    UINTN   Digits = 0;
    while ((*Str >= '0') && (*Str <= '9')) {
      Val = Val * 10 + (UINT32)(*Str - '0');
      Str++;
      Digits++;
      if (Val > 255) {
        return FALSE;
      }
    }

    if (Digits == 0) {
      return FALSE;
    }

    OutIp->Addr[Idx] = (UINT8)Val;
    if (Idx < 3) {
      if (*Str != '.') {
        return FALSE;
      }
      Str++;
    }
  }

  return (*Str == '\0');
}

typedef struct {
  UINT16    VarStoreId;
  EFI_GUID  Guid;
  CHAR16    Name[64];
  UINT16    Size;
  BOOLEAN   IsEfiVarStore;
} MCP_IFR_VARSTORE_ENTRY;

STATIC
VOID
AppendHiiStringJson (
  IN OUT MCP_STRBUF      *Out,
  IN     EFI_HII_HANDLE  HiiHandle,
  IN     EFI_STRING_ID   StringId
  )
{
  EFI_STRING  Str;

  if (StringId == 0) {
    return;
  }

  Str = HiiGetString (HiiHandle, StringId, NULL);
  if (Str != NULL) {
    AppendUnicodeAsUtf8Json (Out, Str);
    FreePool (Str);
  }
}

STATIC
UINT32
IfrNumericByteSize (
  IN UINT8  Flags
  )
{
  switch (Flags & EFI_IFR_NUMERIC_SIZE) {
    case EFI_IFR_NUMERIC_SIZE_1: return 1;
    case EFI_IFR_NUMERIC_SIZE_2: return 2;
    case EFI_IFR_NUMERIC_SIZE_4: return 4;
    case EFI_IFR_NUMERIC_SIZE_8: return 8;
    default:                     return 1;
  }
}

STATIC
bool
McpToolDescribeHiiForm (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *GuidStr,
  OUT MCP_STRBUF   *Out
  )
{
  EFI_GUID                   TargetGuid;
  EFI_HII_DATABASE_PROTOCOL  *HiiDb = NULL;
  EFI_HII_HANDLE             *Handles = NULL;
  UINTN                      Index;
  BOOLEAN                    Found = FALSE;

  (VOID)Ctx;

  if (!ParseGuidString (GuidStr, &TargetGuid)) {
    McpBufAppendStr (Out, "Invalid FormSet GUID");
    return FALSE;
  }

  if (EFI_ERROR (gBS->LocateProtocol (&gEfiHiiDatabaseProtocolGuid, NULL, (VOID **)&HiiDb)) || (HiiDb == NULL)) {
    McpBufAppendStr (Out, "EFI_HII_DATABASE_PROTOCOL not available");
    return FALSE;
  }

  Handles = HiiGetHiiHandles (NULL);
  if (Handles == NULL) {
    McpBufAppendStr (Out, "No HII handles found");
    return FALSE;
  }

  for (Index = 0; Handles[Index] != NULL && !Found; Index++) {
    UINTN                        BufSize = 0;
    EFI_HII_PACKAGE_LIST_HEADER  *PkgList = NULL;
    EFI_STATUS                   Status;

    Status = HiiDb->ExportPackageLists (HiiDb, Handles[Index], &BufSize, NULL);
    if (Status != EFI_BUFFER_TOO_SMALL) {
      continue;
    }

    PkgList = AllocatePool (BufSize);
    if (PkgList == NULL) {
      break;
    }

    if (!EFI_ERROR (HiiDb->ExportPackageLists (HiiDb, Handles[Index], &BufSize, PkgList))) {
      UINT8  *Cursor = (UINT8 *)(PkgList + 1);
      UINT8  *End    = (UINT8 *)PkgList + PkgList->PackageLength;

      while ((Cursor + sizeof (EFI_HII_PACKAGE_HEADER) <= End) && !Found) {
        EFI_HII_PACKAGE_HEADER  *PkgHdr = (EFI_HII_PACKAGE_HEADER *)Cursor;
        if (PkgHdr->Length == 0) {
          break;
        }

        if (PkgHdr->Type == EFI_HII_PACKAGE_FORMS) {
          UINT8  *Ifr    = Cursor + sizeof (EFI_HII_PACKAGE_HEADER);
          UINT8  *IfrEnd = Cursor + PkgHdr->Length;
          if ((Ifr + sizeof (EFI_IFR_FORM_SET) <= IfrEnd) &&
              (((EFI_IFR_FORM_SET *)Ifr)->Header.OpCode == EFI_IFR_FORM_SET_OP) &&
              CompareGuid (&((EFI_IFR_FORM_SET *)Ifr)->Guid, &TargetGuid))
          {
            MCP_IFR_VARSTORE_ENTRY  VarStores[64];
            UINTN                   VarStoreCount = 0;
            UINTN                   ItemCount = 0;
            BOOLEAN                 InOptList = FALSE;
            UINTN                   OptListDepth = 0;
            UINTN                   OptCount = 0;
            UINT8                   *OpPtr = Ifr;

            Found = TRUE;
            McpBufAppendStr (Out, "{\"guid\":\"");
            AppendGuid (Out, &TargetGuid);
            McpBufAppendStr (Out, "\",\"title\":\"");
            AppendHiiStringJson (Out, Handles[Index], ((EFI_IFR_FORM_SET *)Ifr)->FormSetTitle);
            McpBufAppendStr (Out, "\",\"items\":[");

            while (OpPtr + sizeof (EFI_IFR_OP_HEADER) <= IfrEnd) {
              EFI_IFR_OP_HEADER  *Hdr = (EFI_IFR_OP_HEADER *)OpPtr;
              if ((Hdr->Length == 0) || (OpPtr + Hdr->Length > IfrEnd)) {
                break;
              }

              if (InOptList) {
                if (Hdr->OpCode == EFI_IFR_END_OP) {
                  if (OptListDepth > 0) {
                    OptListDepth--;
                  }

                  if (OptListDepth == 0) {
                    McpBufAppendStr (Out, "]}");
                    InOptList = FALSE;
                  }

                  OpPtr += Hdr->Length;
                  continue;
                }

                if (Hdr->Scope != 0) {
                  OptListDepth++;
                }

                if (Hdr->OpCode == EFI_IFR_ONE_OF_OPTION_OP) {
                  EFI_IFR_ONE_OF_OPTION  *Opt = (EFI_IFR_ONE_OF_OPTION *)OpPtr;
                  UINT64                 Val = 0;
                  if (Opt->Type == EFI_IFR_TYPE_NUM_SIZE_8) {
                    Val = Opt->Value.u8;
                  } else if (Opt->Type == EFI_IFR_TYPE_NUM_SIZE_16) {
                    Val = Opt->Value.u16;
                  } else if (Opt->Type == EFI_IFR_TYPE_NUM_SIZE_32) {
                    Val = Opt->Value.u32;
                  } else if (Opt->Type == EFI_IFR_TYPE_NUM_SIZE_64) {
                    Val = Opt->Value.u64;
                  }

                  if (OptCount > 0) {
                    McpBufAppendChar (Out, ',');
                  }

                  McpBufAppendStr (Out, "{\"label\":\"");
                  AppendHiiStringJson (Out, Handles[Index], Opt->Option);
                  McpBufAppendStr (Out, "\",\"value\":");
                  McpBufAppendU64 (Out, Val);
                  McpBufAppendChar (Out, '}');
                  OptCount++;
                }

                OpPtr += Hdr->Length;
                continue;
              }

              if ((Hdr->OpCode == EFI_IFR_VARSTORE_EFI_OP) && (VarStoreCount < ARRAY_SIZE (VarStores))) {
                EFI_IFR_VARSTORE_EFI  *Vs = (EFI_IFR_VARSTORE_EFI *)OpPtr;
                if (Hdr->Length >= OFFSET_OF (EFI_IFR_VARSTORE_EFI, Name)) {
                  VarStores[VarStoreCount].VarStoreId    = Vs->VarStoreId;
                  CopyGuid (&VarStores[VarStoreCount].Guid, &Vs->Guid);
                  VarStores[VarStoreCount].Size          = Vs->Size;
                  VarStores[VarStoreCount].IsEfiVarStore = TRUE;
                  AsciiStrToUnicodeStrS ((CONST CHAR8 *)Vs->Name, VarStores[VarStoreCount].Name, ARRAY_SIZE (VarStores[VarStoreCount].Name));
                  VarStoreCount++;
                }
              } else if ((Hdr->OpCode == EFI_IFR_VARSTORE_OP) && (VarStoreCount < ARRAY_SIZE (VarStores))) {
                EFI_IFR_VARSTORE  *Vs = (EFI_IFR_VARSTORE *)OpPtr;
                if (Hdr->Length >= OFFSET_OF (EFI_IFR_VARSTORE, Name)) {
                  VarStores[VarStoreCount].VarStoreId    = Vs->VarStoreId;
                  CopyGuid (&VarStores[VarStoreCount].Guid, &Vs->Guid);
                  VarStores[VarStoreCount].Size          = Vs->Size;
                  VarStores[VarStoreCount].IsEfiVarStore = FALSE;
                  AsciiStrToUnicodeStrS ((CONST CHAR8 *)Vs->Name, VarStores[VarStoreCount].Name, ARRAY_SIZE (VarStores[VarStoreCount].Name));
                  VarStoreCount++;
                }
              } else if ((Hdr->OpCode == EFI_IFR_ONE_OF_OP) ||
                         (Hdr->OpCode == EFI_IFR_CHECKBOX_OP) ||
                         (Hdr->OpCode == EFI_IFR_NUMERIC_OP) ||
                         (Hdr->OpCode == EFI_IFR_STRING_OP) ||
                         (Hdr->OpCode == EFI_IFR_ORDERED_LIST_OP))
              {
                EFI_IFR_QUESTION_HEADER  *Q = (EFI_IFR_QUESTION_HEADER *)(OpPtr + sizeof (EFI_IFR_OP_HEADER));
                CONST CHAR8              *TypeStr = "unknown";
                UINT32                   FieldSize = 1;
                UINTN                    VsIdx;
                MCP_IFR_VARSTORE_ENTRY   *VsMatch = NULL;

                if (Hdr->OpCode == EFI_IFR_ONE_OF_OP) {
                  EFI_IFR_ONE_OF  *OneOf = (EFI_IFR_ONE_OF *)OpPtr;
                  TypeStr   = "oneof";
                  FieldSize = IfrNumericByteSize (OneOf->Flags);
                } else if (Hdr->OpCode == EFI_IFR_CHECKBOX_OP) {
                  TypeStr   = "checkbox";
                  FieldSize = 1;
                } else if (Hdr->OpCode == EFI_IFR_NUMERIC_OP) {
                  EFI_IFR_NUMERIC  *Num = (EFI_IFR_NUMERIC *)OpPtr;
                  TypeStr   = "numeric";
                  FieldSize = IfrNumericByteSize (Num->Flags);
                } else if (Hdr->OpCode == EFI_IFR_STRING_OP) {
                  EFI_IFR_STRING  *StrOp = (EFI_IFR_STRING *)OpPtr;
                  TypeStr   = "string";
                  FieldSize = (UINT32)StrOp->MaxSize * sizeof (CHAR16);
                } else if (Hdr->OpCode == EFI_IFR_ORDERED_LIST_OP) {
                  EFI_IFR_ORDERED_LIST  *Ord = (EFI_IFR_ORDERED_LIST *)OpPtr;
                  TypeStr   = "orderedlist";
                  FieldSize = Ord->MaxContainers;
                }

                for (VsIdx = 0; VsIdx < VarStoreCount; VsIdx++) {
                  if (VarStores[VsIdx].VarStoreId == Q->VarStoreId) {
                    VsMatch = &VarStores[VsIdx];
                    break;
                  }
                }

                if (ItemCount > 0) {
                  McpBufAppendChar (Out, ',');
                }

                McpBufAppendStr (Out, "{\"type\":\"");
                McpBufAppendStr (Out, TypeStr);
                McpBufAppendStr (Out, "\",\"prompt\":\"");
                AppendHiiStringJson (Out, Handles[Index], Q->Header.Prompt);
                McpBufAppendStr (Out, "\",\"offset\":");
                McpBufAppendU64 (Out, Q->VarStoreInfo.VarOffset);
                McpBufAppendStr (Out, ",\"size\":");
                McpBufAppendU64 (Out, FieldSize);

                if (Hdr->OpCode == EFI_IFR_NUMERIC_OP) {
                  EFI_IFR_NUMERIC  *Num = (EFI_IFR_NUMERIC *)OpPtr;
                  UINT64           MinVal = 0, MaxVal = 0, StepVal = 0;
                  if (FieldSize == 1) {
                    MinVal  = Num->data.u8.MinValue;
                    MaxVal  = Num->data.u8.MaxValue;
                    StepVal = Num->data.u8.Step;
                  } else if (FieldSize == 2) {
                    MinVal  = Num->data.u16.MinValue;
                    MaxVal  = Num->data.u16.MaxValue;
                    StepVal = Num->data.u16.Step;
                  } else if (FieldSize == 4) {
                    MinVal  = Num->data.u32.MinValue;
                    MaxVal  = Num->data.u32.MaxValue;
                    StepVal = Num->data.u32.Step;
                  } else if (FieldSize == 8) {
                    MinVal  = Num->data.u64.MinValue;
                    MaxVal  = Num->data.u64.MaxValue;
                    StepVal = Num->data.u64.Step;
                  }

                  McpBufAppendStr (Out, ",\"min\":");
                  McpBufAppendU64 (Out, MinVal);
                  McpBufAppendStr (Out, ",\"max\":");
                  McpBufAppendU64 (Out, MaxVal);
                  McpBufAppendStr (Out, ",\"step\":");
                  McpBufAppendU64 (Out, StepVal);
                }

                if (VsMatch != NULL) {
                  McpBufAppendStr (Out, ",\"varStore\":\"");
                  AppendUnicodeAsUtf8Json (Out, VsMatch->Name);
                  McpBufAppendStr (Out, "\",\"varGuid\":\"");
                  AppendGuid (Out, &VsMatch->Guid);
                  McpBufAppendStr (Out, "\",\"efiVarStore\":");
                  McpBufAppendStr (Out, VsMatch->IsEfiVarStore ? "true" : "false");

                  if (VsMatch->IsEfiVarStore) {
                    UINT8  VarBuf[512];
                    UINTN  VarSize = sizeof (VarBuf);
                    if (!EFI_ERROR (gRT->GetVariable (VsMatch->Name, &VsMatch->Guid, NULL, &VarSize, VarBuf)) &&
                        (Q->VarStoreInfo.VarOffset < VarSize))
                    {
                      if (Hdr->OpCode == EFI_IFR_STRING_OP) {
                        CHAR16  StrTmp[128];
                        UINTN   Avail = VarSize - Q->VarStoreInfo.VarOffset;
                        UINTN   CopyBytes = (Avail < sizeof (StrTmp) - sizeof (CHAR16)) ? Avail : (sizeof (StrTmp) - sizeof (CHAR16));
                        ZeroMem (StrTmp, sizeof (StrTmp));
                        CopyMem (StrTmp, VarBuf + Q->VarStoreInfo.VarOffset, CopyBytes);
                        McpBufAppendStr (Out, ",\"currentString\":\"");
                        AppendUnicodeAsUtf8Json (Out, StrTmp);
                        McpBufAppendChar (Out, '"');
                      } else if ((FieldSize <= 8) && (Q->VarStoreInfo.VarOffset + FieldSize <= VarSize)) {
                        UINT64  CurVal = 0;
                        CopyMem (&CurVal, VarBuf + Q->VarStoreInfo.VarOffset, FieldSize);
                        McpBufAppendStr (Out, ",\"currentValue\":");
                        McpBufAppendU64 (Out, CurVal);
                      }
                    }
                  }
                }

                if (((Hdr->OpCode == EFI_IFR_ONE_OF_OP) || (Hdr->OpCode == EFI_IFR_ORDERED_LIST_OP)) && (Hdr->Scope != 0)) {
                  McpBufAppendStr (Out, ",\"options\":[");
                  InOptList    = TRUE;
                  OptListDepth = 1;
                  OptCount     = 0;
                } else {
                  McpBufAppendChar (Out, '}');
                }

                ItemCount++;
              }

              OpPtr += Hdr->Length;
            }

            if (InOptList) {
              McpBufAppendStr (Out, "]}");
            }

            McpBufAppendStr (Out, "]}");
          }
        }

        Cursor += PkgHdr->Length;
      }
    }

    FreePool (PkgList);
  }

  FreePool (Handles);
  if (!Found) {
    McpBufAppendStr (Out, "FormSet GUID not found");
    return FALSE;
  }

  return TRUE;
}

STATIC
bool
McpToolResetSystem (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *Mode,
  OUT MCP_STRBUF   *Out
  )
{
  MCP_UEFI_BACKEND_CTX  *UefiCtx = (MCP_UEFI_BACKEND_CTX *)Ctx;
  MCP_RESET_MODE        ResetMode = McpResetNone;

  if ((UefiCtx == NULL) || (UefiCtx->PendingReset == NULL)) {
    McpBufAppendStr (Out, "Reset scheduler not attached");
    return FALSE;
  }

  if (AsciiStrCmp (Mode, "cold") == 0) {
    ResetMode = McpResetCold;
  } else if (AsciiStrCmp (Mode, "warm") == 0) {
    ResetMode = McpResetWarm;
  } else if (AsciiStrCmp (Mode, "shutdown") == 0) {
    ResetMode = McpResetShutdown;
  } else if (AsciiStrCmp (Mode, "maskrom") == 0) {
    ResetMode = McpResetMaskrom;
  } else {
    McpBufAppendStr (Out, "Invalid reset mode (expected cold, warm, shutdown, or maskrom)");
    return FALSE;
  }

  *UefiCtx->PendingReset = ResetMode;
  McpBufAppendStr (Out, "{\"scheduled\":true,\"mode\":\"");
  McpBufAppendJsonEscaped (Out, Mode);
  McpBufAppendStr (Out, "\"}");
  return TRUE;
}

STATIC
bool
McpToolSetBootOrder (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *OrderCsv,
  OUT MCP_STRBUF   *Out
  )
{
  UINT16       Order[64];
  UINTN        Count = 0;
  CONST CHAR8  *Ptr = OrderCsv;
  EFI_STATUS   Status;

  (VOID)Ctx;

  while ((*Ptr != '\0') && (Count < ARRAY_SIZE (Order))) {
    UINT32  Val = 0;
    UINTN   Digits = 0;
    while ((*Ptr == ' ') || (*Ptr == ',') || (*Ptr == '\t')) {
      Ptr++;
    }

    if (*Ptr == '\0') {
      break;
    }

    while ((*Ptr >= '0') && (*Ptr <= '9')) {
      Val = Val * 10 + (UINT32)(*Ptr - '0');
      Ptr++;
      Digits++;
    }

    if ((Digits == 0) || (Val > 0xFFFF)) {
      McpBufAppendStr (Out, "Invalid boot option number in order");
      return FALSE;
    }

    Order[Count++] = (UINT16)Val;
  }

  if (Count == 0) {
    McpBufAppendStr (Out, "Empty boot order");
    return FALSE;
  }

  Status = gRT->SetVariable (
                  L"BootOrder",
                  &gEfiGlobalVariableGuid,
                  EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                  Count * sizeof (UINT16),
                  Order
                  );
  if (EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "SetVariable BootOrder failed");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"status\":\"ok\",\"count\":");
  McpBufAppendU64 (Out, Count);
  McpBufAppendChar (Out, '}');
  return TRUE;
}

STATIC
bool
McpToolSetBootOptionState (
  IN  VOID        *Ctx,
  IN  int32_t     BootNumber,
  IN  int32_t     ActiveTriState,
  IN  bool        DeleteOption,
  OUT MCP_STRBUF  *Out
  )
{
  CHAR16      VarName[16];
  EFI_STATUS  Status;

  (VOID)Ctx;

  if ((BootNumber < 0) || (BootNumber > 0xFFFF)) {
    McpBufAppendStr (Out, "Invalid boot_number");
    return FALSE;
  }

  UnicodeSPrint (VarName, sizeof (VarName), L"Boot%04X", (UINT16)BootNumber);

  if (DeleteOption) {
    UINT16  *Order = NULL;
    UINTN   OrderSize = 0;

    Status = gRT->SetVariable (VarName, &gEfiGlobalVariableGuid, 0, 0, NULL);
    if (EFI_ERROR (Status) && (Status != EFI_NOT_FOUND)) {
      McpBufAppendStr (Out, "Failed to delete Boot#### variable");
      return FALSE;
    }

    GetVariable2 (L"BootOrder", &gEfiGlobalVariableGuid, (VOID **)&Order, &OrderSize);
    if ((Order != NULL) && (OrderSize >= sizeof (UINT16))) {
      UINTN  Count = OrderSize / sizeof (UINT16);
      UINTN  OutIdx = 0;
      UINTN  i;
      for (i = 0; i < Count; i++) {
        if (Order[i] != (UINT16)BootNumber) {
          Order[OutIdx++] = Order[i];
        }
      }

      gRT->SetVariable (
             L"BootOrder",
             &gEfiGlobalVariableGuid,
             EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
             OutIdx * sizeof (UINT16),
             Order
             );
      FreePool (Order);
    }

    McpBufAppendStr (Out, "{\"status\":\"ok\",\"deleted\":true}");
    return TRUE;
  }

  if (ActiveTriState >= 0) {
    UINT8   *Data = NULL;
    UINTN   DataSize = 0;
    UINT32  Attrs = 0;
    UINT32  LoadAttrs;

    Status = gRT->GetVariable (VarName, &gEfiGlobalVariableGuid, &Attrs, &DataSize, NULL);
    if ((Status != EFI_BUFFER_TOO_SMALL) || (DataSize < sizeof (UINT32))) {
      McpBufAppendStr (Out, "Boot#### option not found");
      return FALSE;
    }

    Data = AllocatePool (DataSize);
    if (Data == NULL) {
      McpBufAppendStr (Out, "Out of memory");
      return FALSE;
    }

    Status = gRT->GetVariable (VarName, &gEfiGlobalVariableGuid, &Attrs, &DataSize, Data);
    if (EFI_ERROR (Status)) {
      FreePool (Data);
      McpBufAppendStr (Out, "Failed to read Boot####");
      return FALSE;
    }

    CopyMem (&LoadAttrs, Data, sizeof (UINT32));
    if (ActiveTriState > 0) {
      LoadAttrs |= LOAD_OPTION_ACTIVE;
    } else {
      LoadAttrs &= ~(UINT32)LOAD_OPTION_ACTIVE;
    }

    CopyMem (Data, &LoadAttrs, sizeof (UINT32));
    Status = gRT->SetVariable (VarName, &gEfiGlobalVariableGuid, Attrs, DataSize, Data);
    FreePool (Data);
    if (EFI_ERROR (Status)) {
      McpBufAppendStr (Out, "Failed to update Boot####");
      return FALSE;
    }

    McpBufAppendStr (Out, "{\"status\":\"ok\",\"active\":");
    McpBufAppendStr (Out, (ActiveTriState > 0) ? "true}" : "false}");
    return TRUE;
  }

  McpBufAppendStr (Out, "Specify active or delete");
  return FALSE;
}

STATIC
bool
McpToolGetNetworkInfo (
  IN  VOID        *Ctx,
  OUT MCP_STRBUF  *Out
  )
{
  MCP_UEFI_BACKEND_CTX  *UefiCtx = (MCP_UEFI_BACKEND_CTX *)Ctx;
  EFI_HANDLE            *Handles = NULL;
  UINTN                 Count = 0;
  UINTN                 Index;

  McpBufAppendStr (Out, "{\"nics\":[");
  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiIp4Config2ProtocolGuid, NULL, &Count, &Handles))) {
    for (Index = 0; Index < Count; Index++) {
      EFI_IP4_CONFIG2_PROTOCOL        *Ip4Cfg = NULL;
      EFI_IP4_CONFIG2_INTERFACE_INFO  *Info = NULL;
      UINTN                           Size = 0;
      EFI_IP4_CONFIG2_POLICY          Policy = Ip4Config2PolicyStatic;
      EFI_IPv4_ADDRESS                Gw;

      if (Index > 0) {
        McpBufAppendChar (Out, ',');
      }

      McpBufAppendStr (Out, "{\"index\":");
      McpBufAppendU64 (Out, Index);

      if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiIp4Config2ProtocolGuid, (VOID **)&Ip4Cfg)) && (Ip4Cfg != NULL)) {
        Size = sizeof (Policy);
        if (!EFI_ERROR (Ip4Cfg->GetData (Ip4Cfg, Ip4Config2DataTypePolicy, &Size, &Policy))) {
          McpBufAppendStr (Out, ",\"policy\":\"");
          McpBufAppendStr (Out, (Policy == Ip4Config2PolicyDhcp) ? "dhcp" : "static");
          McpBufAppendChar (Out, '"');
        }

        Size = 0;
        if ((Ip4Cfg->GetData (Ip4Cfg, Ip4Config2DataTypeInterfaceInfo, &Size, NULL) == EFI_BUFFER_TOO_SMALL) && (Size > 0)) {
          Info = AllocatePool (Size);
          if (Info != NULL) {
            if (!EFI_ERROR (Ip4Cfg->GetData (Ip4Cfg, Ip4Config2DataTypeInterfaceInfo, &Size, Info))) {
              UINTN  m;
              McpBufAppendStr (Out, ",\"name\":\"");
              AppendUnicodeAsAscii (Out, Info->Name);
              McpBufAppendStr (Out, "\",\"mac\":\"");
              for (m = 0; m < Info->HwAddressSize && m < 6; m++) {
                if (m > 0) {
                  McpBufAppendChar (Out, ':');
                }
                McpBufAppendHexByte (Out, Info->HwAddress.Addr[m]);
              }

              McpBufAppendStr (Out, "\",\"ip\":\"");
              AppendIpv4 (Out, &Info->StationAddress);
              McpBufAppendStr (Out, "\",\"netmask\":\"");
              AppendIpv4 (Out, &Info->SubnetMask);
              McpBufAppendChar (Out, '"');
            }

            FreePool (Info);
          }
        }

        Size = sizeof (Gw);
        if (!EFI_ERROR (Ip4Cfg->GetData (Ip4Cfg, Ip4Config2DataTypeGateway, &Size, &Gw))) {
          McpBufAppendStr (Out, ",\"gateway\":\"");
          AppendIpv4 (Out, &Gw);
          McpBufAppendChar (Out, '"');
        }
      }

      McpBufAppendChar (Out, '}');
    }

    FreePool (Handles);
  }

  McpBufAppendStr (Out, "]");
  if ((UefiCtx != NULL) && (UefiCtx->Status != NULL)) {
    McpBufAppendStr (Out, ",\"mcpPort\":");
    McpBufAppendU64 (Out, UefiCtx->Status->Port);
    McpBufAppendStr (Out, ",\"mcpState\":");
    McpBufAppendU64 (Out, UefiCtx->Status->State);
  }

  McpBufAppendChar (Out, '}');
  return TRUE;
}

STATIC
bool
McpToolSetNetworkConfig (
  IN  VOID         *Ctx,
  IN  uint32_t     NicIndex,
  IN  CONST CHAR8  *Mode,
  IN  CONST CHAR8  *Ip,
  IN  CONST CHAR8  *Netmask,
  IN  CONST CHAR8  *Gateway,
  OUT MCP_STRBUF   *Out
  )
{
  EFI_HANDLE                *Handles = NULL;
  UINTN                     Count = 0;
  EFI_IP4_CONFIG2_PROTOCOL  *Ip4Cfg = NULL;
  EFI_STATUS                Status;

  (VOID)Ctx;

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiIp4Config2ProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status) || (NicIndex >= Count)) {
    if (Handles != NULL) {
      FreePool (Handles);
    }

    McpBufAppendStr (Out, "NIC index out of range");
    return FALSE;
  }

  Status = gBS->HandleProtocol (Handles[NicIndex], &gEfiIp4Config2ProtocolGuid, (VOID **)&Ip4Cfg);
  FreePool (Handles);
  if (EFI_ERROR (Status) || (Ip4Cfg == NULL)) {
    McpBufAppendStr (Out, "Ip4Config2 protocol unavailable");
    return FALSE;
  }

  if (AsciiStrCmp (Mode, "dhcp") == 0) {
    EFI_IP4_CONFIG2_POLICY  Policy = Ip4Config2PolicyDhcp;
    Status = Ip4Cfg->SetData (Ip4Cfg, Ip4Config2DataTypePolicy, sizeof (Policy), &Policy);
    if (EFI_ERROR (Status) && (Status != EFI_ABORTED)) {
      McpBufAppendStr (Out, "Failed to set DHCP policy");
      return FALSE;
    }

    McpBufAppendStr (Out, "{\"status\":\"ok\",\"mode\":\"dhcp\"}");
    return TRUE;
  }

  if (AsciiStrCmp (Mode, "static") == 0) {
    EFI_IP4_CONFIG2_POLICY          Policy = Ip4Config2PolicyStatic;
    EFI_IP4_CONFIG2_MANUAL_ADDRESS  Manual;
    EFI_IPv4_ADDRESS                Gw;

    ZeroMem (&Manual, sizeof (Manual));
    if (!ParseIpv4Str (Ip, &Manual.Address)) {
      McpBufAppendStr (Out, "Invalid static ip");
      return FALSE;
    }

    if ((Netmask != NULL) && (*Netmask != '\0')) {
      if (!ParseIpv4Str (Netmask, &Manual.SubnetMask)) {
        McpBufAppendStr (Out, "Invalid netmask");
        return FALSE;
      }
    } else {
      Manual.SubnetMask.Addr[0] = 255;
      Manual.SubnetMask.Addr[1] = 255;
      Manual.SubnetMask.Addr[2] = 255;
      Manual.SubnetMask.Addr[3] = 0;
    }

    Ip4Cfg->SetData (Ip4Cfg, Ip4Config2DataTypePolicy, sizeof (Policy), &Policy);
    Status = Ip4Cfg->SetData (Ip4Cfg, Ip4Config2DataTypeManualAddress, sizeof (Manual), &Manual);
    if (EFI_ERROR (Status)) {
      McpBufAppendStr (Out, "Failed to set static IPv4 address");
      return FALSE;
    }

    if ((Gateway != NULL) && (*Gateway != '\0') && ParseIpv4Str (Gateway, &Gw)) {
      Ip4Cfg->SetData (Ip4Cfg, Ip4Config2DataTypeGateway, sizeof (Gw), &Gw);
    }

    McpBufAppendStr (Out, "{\"status\":\"ok\",\"mode\":\"static\"}");
    return TRUE;
  }

  McpBufAppendStr (Out, "Invalid mode (expected dhcp or static)");
  return FALSE;
}

STATIC
bool
McpToolSetTime (
  IN  VOID        *Ctx,
  IN  uint16_t    Year,
  IN  uint8_t     Month,
  IN  uint8_t     Day,
  IN  uint8_t     Hour,
  IN  uint8_t     Minute,
  IN  uint8_t     Second,
  OUT MCP_STRBUF  *Out
  )
{
  EFI_TIME    Time;
  EFI_STATUS  Status;

  (VOID)Ctx;

  ZeroMem (&Time, sizeof (Time));
  Time.Year   = Year;
  Time.Month  = Month;
  Time.Day    = Day;
  Time.Hour   = Hour;
  Time.Minute = Minute;
  Time.Second = Second;

  Status = gRT->SetTime (&Time);
  if (EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "SetTime failed");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"status\":\"ok\"}");
  return TRUE;
}

STATIC
bool
McpToolGetHiiConfig (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *RequestStr,
  OUT MCP_STRBUF   *Out
  )
{
  EFI_HII_CONFIG_ROUTING_PROTOCOL  *CfgRouting = NULL;
  CHAR16                           Req16[512];
  EFI_STRING                       Progress = NULL;
  EFI_STRING                       Results  = NULL;
  EFI_STATUS                       Status;

  (VOID)Ctx;

  Status = gBS->LocateProtocol (&gEfiHiiConfigRoutingProtocolGuid, NULL, (VOID **)&CfgRouting);
  if (EFI_ERROR (Status) || (CfgRouting == NULL)) {
    McpBufAppendStr (Out, "EFI_HII_CONFIG_ROUTING_PROTOCOL not available");
    return FALSE;
  }

  AsciiStrToUnicodeStrS (RequestStr, Req16, ARRAY_SIZE (Req16));
  Status = CfgRouting->ExtractConfig (CfgRouting, Req16, &Progress, &Results);
  if (EFI_ERROR (Status) || (Results == NULL)) {
    McpBufAppendStr (Out, "ExtractConfig failed");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"results\":\"");
  AppendUnicodeAsAscii (Out, Results);
  McpBufAppendStr (Out, "\"}");
  FreePool (Results);
  return TRUE;
}

STATIC
bool
McpToolSetHiiConfig (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *ConfigStr,
  OUT MCP_STRBUF   *Out
  )
{
  EFI_HII_CONFIG_ROUTING_PROTOCOL  *CfgRouting = NULL;
  CHAR16                           Cfg16[1024];
  EFI_STRING                       Progress = NULL;
  EFI_STATUS                       Status;

  (VOID)Ctx;

  Status = gBS->LocateProtocol (&gEfiHiiConfigRoutingProtocolGuid, NULL, (VOID **)&CfgRouting);
  if (EFI_ERROR (Status) || (CfgRouting == NULL)) {
    McpBufAppendStr (Out, "EFI_HII_CONFIG_ROUTING_PROTOCOL not available");
    return FALSE;
  }

  AsciiStrToUnicodeStrS (ConfigStr, Cfg16, ARRAY_SIZE (Cfg16));
  Status = CfgRouting->RouteConfig (CfgRouting, Cfg16, &Progress);
  if (EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "RouteConfig failed");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"status\":\"ok\"}");
  return TRUE;
}

STATIC
bool
McpToolSetHiiValue (
  IN  VOID         *Ctx,
  IN  CONST CHAR8  *VarNameStr,
  IN  CONST CHAR8  *VarGuidStr,
  IN  uint32_t     Offset,
  IN  uint32_t     Size,
  IN  uint64_t     IntVal,
  IN  bool         HasString,
  IN  CONST CHAR8  *StrVal,
  OUT MCP_STRBUF   *Out
  )
{
  EFI_GUID    Guid;
  CHAR16      VarName[128];
  UINT8       *Data = NULL;
  UINTN       DataSize = 0;
  UINT32      Attrs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
  UINTN       WriteLen = Size;
  CHAR16      Str16[128];
  UINTN       NewSize;
  EFI_STATUS  Status;

  (VOID)Ctx;

  if (!ParseGuidString (VarGuidStr, &Guid)) {
    McpBufAppendStr (Out, "Invalid varstore GUID");
    return FALSE;
  }

  Utf8ToUnicodeSafe (VarNameStr, VarName, ARRAY_SIZE (VarName));
  if (HasString) {
    Utf8ToUnicodeSafe (StrVal, Str16, ARRAY_SIZE (Str16));
    WriteLen = (StrLen (Str16) + 1) * sizeof (CHAR16);
  }

  Status = gRT->GetVariable (VarName, &Guid, &Attrs, &DataSize, NULL);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    NewSize = ((UINTN)Offset + WriteLen > DataSize) ? ((UINTN)Offset + WriteLen) : DataSize;
    Data    = AllocateZeroPool (NewSize);
    if (Data == NULL) {
      McpBufAppendStr (Out, "Out of memory");
      return FALSE;
    }

    Status = gRT->GetVariable (VarName, &Guid, &Attrs, &DataSize, Data);
    if (EFI_ERROR (Status)) {
      FreePool (Data);
      McpBufAppendStr (Out, "Failed to read existing varstore");
      return FALSE;
    }
  } else {
    NewSize = (UINTN)Offset + WriteLen;
    Data    = AllocateZeroPool (NewSize);
    if (Data == NULL) {
      McpBufAppendStr (Out, "Out of memory");
      return FALSE;
    }
  }

  if (HasString) {
    CopyMem (Data + Offset, Str16, WriteLen);
  } else {
    CopyMem (Data + Offset, &IntVal, WriteLen);
  }

  Status = gRT->SetVariable (VarName, &Guid, Attrs, NewSize, Data);
  FreePool (Data);
  if (EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "SetVariable failed for HII varstore");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"status\":\"ok\",\"name\":\"");
  McpBufAppendJsonEscaped (Out, VarNameStr);
  McpBufAppendStr (Out, "\",\"offset\":");
  McpBufAppendU64 (Out, Offset);
  McpBufAppendStr (Out, ",\"size\":");
  McpBufAppendU64 (Out, WriteLen);
  McpBufAppendChar (Out, '}');
  return TRUE;
}

STATIC
UINT8
ReadU8VarOrDefault (
  IN CONST CHAR16    *Name,
  IN CONST EFI_GUID  *Guid,
  IN UINT8           DefaultVal
  )
{
  UINT8  Val = DefaultVal;
  UINTN  Sz  = sizeof (Val);

  if (EFI_ERROR (gRT->GetVariable ((CHAR16 *)Name, (EFI_GUID *)Guid, NULL, &Sz, &Val)) || (Sz != sizeof (Val))) {
    return DefaultVal;
  }

  return Val;
}

STATIC
UINTN
GetVarByteSize (
  IN CONST CHAR16    *Name,
  IN CONST EFI_GUID  *Guid
  )
{
  UINTN       Sz = 0;
  EFI_STATUS  Status;

  Status = gRT->GetVariable ((CHAR16 *)Name, (EFI_GUID *)Guid, NULL, &Sz, NULL);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    return Sz;
  }

  return 0;
}

STATIC
bool
McpToolGetSecureBootStatus (
  IN  VOID        *Ctx,
  OUT MCP_STRBUF  *Out
  )
{
  UINT8  SecureBoot;
  UINT8  SetupMode;
  UINT8  AuditMode;
  UINT8  DeployedMode;
  UINT8  SbEnable;
  UINT8  CustomMode;

  (VOID)Ctx;

  SecureBoot   = ReadU8VarOrDefault (EFI_SECURE_BOOT_MODE_NAME, &gEfiGlobalVariableGuid, 0);
  SetupMode    = ReadU8VarOrDefault (EFI_SETUP_MODE_NAME, &gEfiGlobalVariableGuid, 1);
  AuditMode    = ReadU8VarOrDefault (L"AuditMode", &gEfiGlobalVariableGuid, 0);
  DeployedMode = ReadU8VarOrDefault (L"DeployedMode", &gEfiGlobalVariableGuid, 0);
  SbEnable     = ReadU8VarOrDefault (EFI_SECURE_BOOT_ENABLE_NAME, &gEfiSecureBootEnableDisableGuid, 0);
  CustomMode   = ReadU8VarOrDefault (EFI_CUSTOM_MODE_NAME, &gEfiCustomModeEnableGuid, 0);

  McpBufAppendStr (Out, "{\"secureBoot\":");
  McpBufAppendStr (Out, (SecureBoot != 0) ? "true" : "false");
  McpBufAppendStr (Out, ",\"setupMode\":");
  McpBufAppendStr (Out, (SetupMode != 0) ? "true" : "false");
  McpBufAppendStr (Out, ",\"auditMode\":");
  McpBufAppendStr (Out, (AuditMode != 0) ? "true" : "false");
  McpBufAppendStr (Out, ",\"deployedMode\":");
  McpBufAppendStr (Out, (DeployedMode != 0) ? "true" : "false");
  McpBufAppendStr (Out, ",\"secureBootEnable\":");
  McpBufAppendStr (Out, (SbEnable != 0) ? "true" : "false");
  McpBufAppendStr (Out, ",\"customMode\":");
  McpBufAppendStr (Out, (CustomMode != 0) ? "true" : "false");
  McpBufAppendStr (Out, ",\"keys\":{\"pkBytes\":");
  McpBufAppendU64 (Out, GetVarByteSize (EFI_PLATFORM_KEY_NAME, &gEfiGlobalVariableGuid));
  McpBufAppendStr (Out, ",\"kekBytes\":");
  McpBufAppendU64 (Out, GetVarByteSize (EFI_KEY_EXCHANGE_KEY_NAME, &gEfiGlobalVariableGuid));
  McpBufAppendStr (Out, ",\"dbBytes\":");
  McpBufAppendU64 (Out, GetVarByteSize (EFI_IMAGE_SECURITY_DATABASE, &gEfiImageSecurityDatabaseGuid));
  McpBufAppendStr (Out, ",\"dbxBytes\":");
  McpBufAppendU64 (Out, GetVarByteSize (EFI_IMAGE_SECURITY_DATABASE1, &gEfiImageSecurityDatabaseGuid));
  McpBufAppendStr (Out, "}}");
  return TRUE;
}

STATIC
bool
McpToolSetSecureBoot (
  IN  VOID        *Ctx,
  IN  int32_t     EnableTriState,
  IN  int32_t     CustomModeTriState,
  IN  bool        EnrollDefaultKeys,
  OUT MCP_STRBUF  *Out
  )
{
  EFI_STATUS  Status;
  BOOLEAN     AnyOk = FALSE;

  (VOID)Ctx;

  McpBufAppendStr (Out, "{\"actions\":{");

  if (EnrollDefaultKeys) {
    EFI_STATUS  StDb  = EnrollDbFromDefault ();
    EFI_STATUS  StDbx = EnrollDbxFromDefault ();
    EFI_STATUS  StKek = EnrollKEKFromDefault ();
    EFI_STATUS  StPk  = EnrollPKFromDefault ();
    McpBufAppendStr (Out, "\"enrollDefaultKeys\":{\"db\":");
    McpBufAppendStr (Out, !EFI_ERROR (StDb) ? "true" : "false");
    McpBufAppendStr (Out, ",\"dbx\":");
    McpBufAppendStr (Out, !EFI_ERROR (StDbx) ? "true" : "false");
    McpBufAppendStr (Out, ",\"kek\":");
    McpBufAppendStr (Out, !EFI_ERROR (StKek) ? "true" : "false");
    McpBufAppendStr (Out, ",\"pk\":");
    McpBufAppendStr (Out, !EFI_ERROR (StPk) ? "true" : "false");
    McpBufAppendChar (Out, '}');
    AnyOk = TRUE;
  }

  if (CustomModeTriState >= 0) {
    UINT8  Val = (CustomModeTriState > 0) ? CUSTOM_SECURE_BOOT_MODE : STANDARD_SECURE_BOOT_MODE;
    Status = gRT->SetVariable (
                    EFI_CUSTOM_MODE_NAME,
                    &gEfiCustomModeEnableGuid,
                    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
                    sizeof (Val),
                    &Val
                    );
    if (AnyOk) {
      McpBufAppendChar (Out, ',');
    }

    McpBufAppendStr (Out, "\"customMode\":");
    McpBufAppendStr (Out, !EFI_ERROR (Status) ? "true" : "false");
    AnyOk = TRUE;
  }

  if (EnableTriState >= 0) {
    UINT8  Val = (EnableTriState > 0) ? SECURE_BOOT_ENABLE : SECURE_BOOT_DISABLE;
    Status = gRT->SetVariable (
                    EFI_SECURE_BOOT_ENABLE_NAME,
                    &gEfiSecureBootEnableDisableGuid,
                    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
                    sizeof (Val),
                    &Val
                    );
    if (AnyOk) {
      McpBufAppendChar (Out, ',');
    }

    McpBufAppendStr (Out, "\"secureBootEnable\":");
    McpBufAppendStr (Out, !EFI_ERROR (Status) ? "true" : "false");
    AnyOk = TRUE;
  }

  McpBufAppendStr (Out, "}}");
  if (!AnyOk) {
    McpBufInit (Out, Out->Data, Out->Cap);
    McpBufAppendStr (Out, "Specify enable, custom_mode, or enroll_default_keys");
    return FALSE;
  }

  return TRUE;
}

STATIC
bool
McpToolGetDebugLog (
  IN  VOID        *Ctx,
  IN  uint32_t    TailBytes,
  OUT MCP_STRBUF  *Out
  )
{
  EFI_STATUS            Status;
  EFI_PHYSICAL_ADDRESS  Address = 0;
  MEM_DEBUG_LOG_HDR     *Header;
  CHAR8                 *Start;
  CHAR8                 *Copy;
  UINTN                 Size;
  UINTN                 Head;
  UINTN                 Tail;
  UINTN                 Length;
  UINTN                 SliceOffset;
  UINTN                 SliceLen;
  UINTN                 i;

  (VOID)Ctx;

  Status = MemDebugLogAddrFromHOB (&Address);
  if (EFI_ERROR (Status) || (Address == 0)) {
    McpBufAppendStr (Out, "Memory debug log HOB not found");
    return FALSE;
  }

  Header = (MEM_DEBUG_LOG_HDR *)(UINTN)Address;
  if ((Header->Magic1 != MEM_DEBUG_LOG_MAGIC1) || (Header->Magic2 != MEM_DEBUG_LOG_MAGIC2)) {
    McpBufAppendStr (Out, "Invalid memory debug log header");
    return FALSE;
  }

  Start = (CHAR8 *)(UINTN)(Address + Header->HeaderSize);
  Size  = (UINTN)Header->DebugLogSize;
  Head  = (UINTN)Header->DebugLogHeadOffset;
  Tail  = (UINTN)Header->DebugLogTailOffset;
  if ((Size == 0) || (Head >= Size) || (Tail >= Size)) {
    McpBufAppendStr (Out, "Debug log buffer corrupted");
    return FALSE;
  }

  Copy = AllocatePool (Size + 1);
  if (Copy == NULL) {
    McpBufAppendStr (Out, "Out of memory");
    return FALSE;
  }

  if (Head <= Tail) {
    Length = Tail - Head;
    CopyMem (Copy, Start + Head, Length);
  } else {
    Length = Size - 1 - Head;
    CopyMem (Copy, Start + Head, Length);
    CopyMem (Copy + Length, Start, Tail);
    Length += Tail;
  }

  Copy[Length] = '\0';

  if (TailBytes > Length) {
    SliceOffset = 0;
    SliceLen    = Length;
  } else {
    SliceOffset = Length - TailBytes;
    SliceLen    = TailBytes;
  }

  McpBufAppendStr (Out, "{\"totalBytes\":");
  McpBufAppendU64 (Out, Length);
  McpBufAppendStr (Out, ",\"returnedBytes\":");
  McpBufAppendU64 (Out, SliceLen);
  McpBufAppendStr (Out, ",\"log\":\"");
  for (i = 0; i < SliceLen; i++) {
    CHAR8  Tmp[2];
    Tmp[0] = (Copy[SliceOffset + i] == '\0') ? ' ' : Copy[SliceOffset + i];
    Tmp[1] = '\0';
    McpBufAppendJsonEscaped (Out, Tmp);
  }

  McpBufAppendStr (Out, "\"}");
  FreePool (Copy);
  return TRUE;
}

STATIC
bool
McpToolFactoryReset (
  IN  VOID        *Ctx,
  IN  bool        Confirm,
  OUT MCP_STRBUF  *Out
  )
{
  MCP_UEFI_BACKEND_CTX  *UefiCtx = (MCP_UEFI_BACKEND_CTX *)Ctx;
  UINT32                Value = FULL_RESET_REQUEST_VALUE;
  EFI_STATUS            Status;

  if (!Confirm) {
    McpBufAppendStr (Out, "Set confirm=true to erase all UEFI settings and reboot");
    return FALSE;
  }

  if ((UefiCtx == NULL) || (UefiCtx->PendingReset == NULL)) {
    McpBufAppendStr (Out, "Reset scheduler not attached");
    return FALSE;
  }

  Status = gRT->SetVariable (
                  FULL_RESET_REQUEST_NAME,
                  &gRockchipFullResetRequestGuid,
                  FULL_RESET_REQUEST_ATTRIBUTES,
                  sizeof (Value),
                  &Value
                  );
  if (EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "Failed to write FullResetRequest variable");
    return FALSE;
  }

  *UefiCtx->PendingReset = McpResetCold;
  McpBufAppendStr (Out, "{\"status\":\"ok\",\"factoryResetScheduled\":true}");
  return TRUE;
}

STATIC
bool
McpToolListDevices (
  IN  VOID        *Ctx,
  OUT MCP_STRBUF  *Out
  )
{
  EFI_HANDLE  *Handles = NULL;
  UINTN       Count = 0;
  UINTN       Index;

  (VOID)Ctx;

  McpBufAppendStr (Out, "{\"displays\":[");
  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiGraphicsOutputProtocolGuid, NULL, &Count, &Handles))) {
    for (Index = 0; Index < Count; Index++) {
      EFI_GRAPHICS_OUTPUT_PROTOCOL  *Gop = NULL;
      if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiGraphicsOutputProtocolGuid, (VOID **)&Gop)) &&
          (Gop != NULL) && (Gop->Mode != NULL) && (Gop->Mode->Info != NULL))
      {
        if (Index > 0) {
          McpBufAppendChar (Out, ',');
        }

        McpBufAppendStr (Out, "{\"index\":");
        McpBufAppendU64 (Out, Index);
        McpBufAppendStr (Out, ",\"width\":");
        McpBufAppendU64 (Out, Gop->Mode->Info->HorizontalResolution);
        McpBufAppendStr (Out, ",\"height\":");
        McpBufAppendU64 (Out, Gop->Mode->Info->VerticalResolution);
        McpBufAppendStr (Out, ",\"modes\":");
        McpBufAppendU64 (Out, Gop->Mode->MaxMode);
        McpBufAppendChar (Out, '}');
      }
    }

    FreePool (Handles);
    Handles = NULL;
  }

  McpBufAppendStr (Out, "],\"storage\":[");
  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &Count, &Handles))) {
    UINTN  Added = 0;
    for (Index = 0; Index < Count && Added < 32; Index++) {
      EFI_BLOCK_IO_PROTOCOL  *Blk = NULL;
      if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiBlockIoProtocolGuid, (VOID **)&Blk)) &&
          (Blk != NULL) && (Blk->Media != NULL))
      {
        UINT64                    SizeMB = ((Blk->Media->LastBlock + 1) * (UINT64)Blk->Media->BlockSize) / (1024 * 1024);
        EFI_DEVICE_PATH_PROTOCOL  *Dp = DevicePathFromHandle (Handles[Index]);
        CHAR16                    *DpText = (Dp != NULL) ? ConvertDevicePathToText (Dp, TRUE, FALSE) : NULL;

        if (Added > 0) {
          McpBufAppendChar (Out, ',');
        }

        McpBufAppendStr (Out, "{\"index\":");
        McpBufAppendU64 (Out, Index);
        McpBufAppendStr (Out, ",\"removable\":");
        McpBufAppendStr (Out, Blk->Media->RemovableMedia ? "true" : "false");
        McpBufAppendStr (Out, ",\"partition\":");
        McpBufAppendStr (Out, Blk->Media->LogicalPartition ? "true" : "false");
        McpBufAppendStr (Out, ",\"blockSize\":");
        McpBufAppendU64 (Out, Blk->Media->BlockSize);
        McpBufAppendStr (Out, ",\"sizeMB\":");
        McpBufAppendU64 (Out, SizeMB);
        McpBufAppendStr (Out, ",\"devicePath\":\"");
        if (DpText != NULL) {
          AppendUnicodeAsUtf8Json (Out, DpText);
          FreePool (DpText);
        }

        McpBufAppendStr (Out, "\"}");
        Added++;
      }
    }

    FreePool (Handles);
    Handles = NULL;
  }

  McpBufAppendStr (Out, "],\"pcie\":[");
  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiPciIoProtocolGuid, NULL, &Count, &Handles))) {
    UINTN  Added = 0;
    for (Index = 0; Index < Count && Added < 32; Index++) {
      EFI_PCI_IO_PROTOCOL  *PciIo = NULL;
      if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiPciIoProtocolGuid, (VOID **)&PciIo)) && (PciIo != NULL)) {
        UINTN   Seg = 0, Bus = 0, Dev = 0, Func = 0;
        UINT16  VenId = 0, DevId = 0;
        UINT8   ClassCode[3] = { 0, 0, 0 };
        CHAR8   Tmp[128];

        PciIo->GetLocation (PciIo, &Seg, &Bus, &Dev, &Func);
        PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, 0x00, 1, &VenId);
        PciIo->Pci.Read (PciIo, EfiPciIoWidthUint16, 0x02, 1, &DevId);
        PciIo->Pci.Read (PciIo, EfiPciIoWidthUint8, 0x09, 3, ClassCode);

        if (Added > 0) {
          McpBufAppendChar (Out, ',');
        }

        AsciiSPrint (
          Tmp,
          sizeof (Tmp),
          "{\"bdf\":\"%04x:%02x:%02x.%x\",\"vendor\":\"0x%04x\",\"device\":\"0x%04x\",\"class\":\"0x%02x%02x%02x\"}",
          (UINT32)Seg,
          (UINT32)Bus,
          (UINT32)Dev,
          (UINT32)Func,
          VenId,
          DevId,
          ClassCode[2],
          ClassCode[1],
          ClassCode[0]
          );
        McpBufAppendStr (Out, Tmp);
        Added++;
      }
    }

    FreePool (Handles);
    Handles = NULL;
  }

  McpBufAppendStr (Out, "],\"usb\":[");
  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiUsbIoProtocolGuid, NULL, &Count, &Handles))) {
    UINTN  Added = 0;
    for (Index = 0; Index < Count && Added < 32; Index++) {
      EFI_USB_IO_PROTOCOL        *UsbIo = NULL;
      EFI_USB_DEVICE_DESCRIPTOR  DevDesc;
      if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiUsbIoProtocolGuid, (VOID **)&UsbIo)) &&
          (UsbIo != NULL) && !EFI_ERROR (UsbIo->UsbGetDeviceDescriptor (UsbIo, &DevDesc)))
      {
        CHAR8  Tmp[96];
        if (Added > 0) {
          McpBufAppendChar (Out, ',');
        }

        AsciiSPrint (
          Tmp,
          sizeof (Tmp),
          "{\"vendor\":\"0x%04x\",\"product\":\"0x%04x\",\"class\":\"0x%02x\"}",
          DevDesc.IdVendor,
          DevDesc.IdProduct,
          DevDesc.DeviceClass
          );
        McpBufAppendStr (Out, Tmp);
        Added++;
      }
    }

    FreePool (Handles);
  }

  McpBufAppendStr (Out, "]}");
  return TRUE;
}

STATIC
bool
McpToolListFiles (
  IN  VOID         *Ctx,
  IN  int32_t      FsIndex,
  IN  CONST CHAR8  *PathStr,
  OUT MCP_STRBUF   *Out
  )
{
  EFI_HANDLE                       *Handles = NULL;
  UINTN                            Count = 0;
  UINTN                            Index;
  EFI_STATUS                       Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Sfs = NULL;
  EFI_FILE_PROTOCOL                *Root = NULL;
  EFI_FILE_PROTOCOL                *Dir = NULL;

  (VOID)Ctx;

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiSimpleFileSystemProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status) || (Count == 0)) {
    McpBufAppendStr (Out, "{\"filesystems\":[]}");
    return TRUE;
  }

  if (FsIndex < 0) {
    McpBufAppendStr (Out, "{\"filesystems\":[");
    for (Index = 0; Index < Count; Index++) {
      EFI_DEVICE_PATH_PROTOCOL  *Dp = DevicePathFromHandle (Handles[Index]);
      CHAR16                    *DpText = (Dp != NULL) ? ConvertDevicePathToText (Dp, TRUE, FALSE) : NULL;
      CHAR16                    Label[64];

      Label[0] = L'\0';
      if (!EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Sfs)) &&
          (Sfs != NULL) && !EFI_ERROR (Sfs->OpenVolume (Sfs, &Root)))
      {
        UINTN                         InfoSize = 0;
        EFI_FILE_SYSTEM_VOLUME_LABEL  *VolLabel = NULL;
        if (Root->GetInfo (Root, &gEfiFileSystemVolumeLabelInfoIdGuid, &InfoSize, NULL) == EFI_BUFFER_TOO_SMALL) {
          VolLabel = AllocatePool (InfoSize);
          if (VolLabel != NULL) {
            if (!EFI_ERROR (Root->GetInfo (Root, &gEfiFileSystemVolumeLabelInfoIdGuid, &InfoSize, VolLabel))) {
              StrnCpyS (Label, ARRAY_SIZE (Label), VolLabel->VolumeLabel, ARRAY_SIZE (Label) - 1);
            }

            FreePool (VolLabel);
          }
        }

        Root->Close (Root);
      }

      if (Index > 0) {
        McpBufAppendChar (Out, ',');
      }

      McpBufAppendStr (Out, "{\"fsIndex\":");
      McpBufAppendU64 (Out, Index);
      McpBufAppendStr (Out, ",\"label\":\"");
      AppendUnicodeAsUtf8Json (Out, Label);
      McpBufAppendStr (Out, "\",\"devicePath\":\"");
      if (DpText != NULL) {
        AppendUnicodeAsUtf8Json (Out, DpText);
        FreePool (DpText);
      }

      McpBufAppendStr (Out, "\"}");
    }

    McpBufAppendStr (Out, "]}");
    FreePool (Handles);
    return TRUE;
  }

  if ((UINTN)FsIndex >= Count) {
    FreePool (Handles);
    McpBufAppendStr (Out, "fs_index out of range");
    return FALSE;
  }

  Status = gBS->HandleProtocol (Handles[FsIndex], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Sfs);
  FreePool (Handles);
  if (EFI_ERROR (Status) || (Sfs == NULL) || EFI_ERROR (Sfs->OpenVolume (Sfs, &Root))) {
    McpBufAppendStr (Out, "Failed to open filesystem volume");
    return FALSE;
  }

  if ((PathStr == NULL) || (PathStr[0] == '\0') || ((PathStr[0] == '\\') && (PathStr[1] == '\0'))) {
    Dir = Root;
  } else {
    CHAR16  Path16[256];
    Utf8ToUnicodeSafe (PathStr, Path16, ARRAY_SIZE (Path16));
    Status = Root->Open (Root, &Dir, Path16, EFI_FILE_MODE_READ, 0);
    Root->Close (Root);
    if (EFI_ERROR (Status) || (Dir == NULL)) {
      McpBufAppendStr (Out, "Failed to open directory path");
      return FALSE;
    }
  }

  McpBufAppendStr (Out, "{\"fsIndex\":");
  McpBufAppendU64 (Out, (UINT64)FsIndex);
  McpBufAppendStr (Out, ",\"entries\":[");
  {
    UINT8  InfoBuf[512];
    UINTN  EntryCount = 0;
    while (EntryCount < 64) {
      UINTN          BufSize = sizeof (InfoBuf);
      EFI_FILE_INFO  *Info = (EFI_FILE_INFO *)InfoBuf;
      Status = Dir->Read (Dir, &BufSize, Info);
      if (EFI_ERROR (Status) || (BufSize == 0)) {
        break;
      }

      if (EntryCount > 0) {
        McpBufAppendChar (Out, ',');
      }

      McpBufAppendStr (Out, "{\"name\":\"");
      AppendUnicodeAsUtf8Json (Out, Info->FileName);
      McpBufAppendStr (Out, "\",\"isDir\":");
      McpBufAppendStr (Out, ((Info->Attribute & EFI_FILE_DIRECTORY) != 0) ? "true" : "false");
      McpBufAppendStr (Out, ",\"size\":");
      McpBufAppendU64 (Out, Info->FileSize);
      McpBufAppendChar (Out, '}');
      EntryCount++;
    }
  }

  Dir->Close (Dir);
  McpBufAppendStr (Out, "]}");
  return TRUE;
}

STATIC
bool
McpToolAddBootOption (
  IN  VOID         *Ctx,
  IN  uint32_t     FsIndex,
  IN  CONST CHAR8  *FilePathStr,
  IN  CONST CHAR8  *DescStr,
  IN  bool         AppendToOrder,
  OUT MCP_STRBUF   *Out
  )
{
  EFI_HANDLE                    *Handles = NULL;
  UINTN                         Count = 0;
  EFI_HANDLE                    FsHandle;
  CHAR16                        FilePath16[256];
  CHAR16                        Desc16[128];
  EFI_DEVICE_PATH_PROTOCOL      *FileDp = NULL;
  EFI_BOOT_MANAGER_LOAD_OPTION  NewOption;
  EFI_STATUS                    Status;

  (VOID)Ctx;

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiSimpleFileSystemProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status) || (FsIndex >= Count)) {
    if (Handles != NULL) {
      FreePool (Handles);
    }

    McpBufAppendStr (Out, "fs_index out of range");
    return FALSE;
  }

  FsHandle = Handles[FsIndex];
  FreePool (Handles);

  Utf8ToUnicodeSafe (FilePathStr, FilePath16, ARRAY_SIZE (FilePath16));
  Utf8ToUnicodeSafe (DescStr, Desc16, ARRAY_SIZE (Desc16));

  FileDp = FileDevicePath (FsHandle, FilePath16);
  if (FileDp == NULL) {
    McpBufAppendStr (Out, "Failed to build file device path");
    return FALSE;
  }

  Status = EfiBootManagerInitializeLoadOption (
             &NewOption,
             LoadOptionNumberUnassigned,
             LoadOptionTypeBoot,
             LOAD_OPTION_ACTIVE,
             Desc16,
             FileDp,
             NULL,
             0
             );
  FreePool (FileDp);
  if (EFI_ERROR (Status)) {
    McpBufAppendStr (Out, "EfiBootManagerInitializeLoadOption failed");
    return FALSE;
  }

  Status = EfiBootManagerAddLoadOptionVariable (&NewOption, AppendToOrder ? MAX_UINTN : 0);
  if (EFI_ERROR (Status)) {
    EfiBootManagerFreeLoadOption (&NewOption);
    McpBufAppendStr (Out, "EfiBootManagerAddLoadOptionVariable failed");
    return FALSE;
  }

  McpBufAppendStr (Out, "{\"status\":\"ok\",\"bootNumber\":");
  McpBufAppendU64 (Out, NewOption.OptionNumber);
  McpBufAppendChar (Out, '}');
  EfiBootManagerFreeLoadOption (&NewOption);
  return TRUE;
}

VOID
McpInitUefiBackendOps (
  OUT MCP_BACKEND_OPS       *Ops,
  IN  MCP_UEFI_BACKEND_CTX  *Ctx
  )
{
  ZeroMem (Ops, sizeof (*Ops));
  Ops->Context             = Ctx;
  Ops->OnActivity          = McpOnActivity;
  Ops->GetSystemInfo       = McpToolGetSystemInfo;
  Ops->ListBootOptions     = McpToolListBootOptions;
  Ops->SetBootNext         = McpToolSetBootNext;
  Ops->ListVariables       = McpToolListVariables;
  Ops->GetVariable         = McpToolGetVariable;
  Ops->SetVariable         = McpToolSetVariable;
  Ops->ListHiiSettings     = McpToolListHiiSettings;
  Ops->DescribeHiiForm     = McpToolDescribeHiiForm;
  Ops->GetHiiConfig        = McpToolGetHiiConfig;
  Ops->SetHiiConfig        = McpToolSetHiiConfig;
  Ops->ResetSystem         = McpToolResetSystem;
  Ops->SetBootOrder        = McpToolSetBootOrder;
  Ops->SetBootOptionState  = McpToolSetBootOptionState;
  Ops->GetNetworkInfo      = McpToolGetNetworkInfo;
  Ops->SetNetworkConfig    = McpToolSetNetworkConfig;
  Ops->SetTime             = McpToolSetTime;
  Ops->SetHiiValue         = McpToolSetHiiValue;
  Ops->GetSecureBootStatus = McpToolGetSecureBootStatus;
  Ops->SetSecureBoot       = McpToolSetSecureBoot;
  Ops->GetDebugLog         = McpToolGetDebugLog;
  Ops->FactoryReset        = McpToolFactoryReset;
  Ops->ListDevices         = McpToolListDevices;
  Ops->ListFiles           = McpToolListFiles;
  Ops->AddBootOption       = McpToolAddBootOption;
}
