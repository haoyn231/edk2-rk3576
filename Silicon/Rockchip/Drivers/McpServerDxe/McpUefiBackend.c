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
#include <Guid/GlobalVariable.h>
#include <IndustryStandard/SmBios.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/HiiLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootManagerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/HiiConfigRouting.h>
#include <Protocol/HiiDatabase.h>
#include <Protocol/Smbios.h>

#include "McpUefiBackend.h"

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
        CHAR8  DescAscii[256];
        UnicodeStrToAsciiStrS (BootOptions[Index].Description, DescAscii, sizeof (DescAscii));
        McpBufAppendJsonEscaped (Out, DescAscii);
      }

      McpBufAppendStr (Out, "\",\"devicePath\":\"");
      DpText = ConvertDevicePathToText (BootOptions[Index].FilePath, TRUE, FALSE);
      if (DpText != NULL) {
        CHAR8  DpAscii[256];
        UnicodeStrToAsciiStrS (DpText, DpAscii, sizeof (DpAscii));
        McpBufAppendJsonEscaped (Out, DpAscii);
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

    UnicodeStrToAsciiStrS (VarName, NameAscii, sizeof (NameAscii));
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
  EFI_HII_DATABASE_PROTOCOL        *HiiDb      = NULL;
  EFI_HII_CONFIG_ROUTING_PROTOCOL  *CfgRouting = NULL;
  EFI_HII_HANDLE                   *Handles    = NULL;
  UINTN                            Index;
  UINT32                           Count = 0;
  EFI_STRING                       Exported = NULL;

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
                    CHAR8  TitleAscii[128];
                    UnicodeStrToAsciiStrS (Title, TitleAscii, sizeof (TitleAscii));
                    McpBufAppendJsonEscaped (Out, TitleAscii);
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

  McpBufAppendStr (Out, "],\"exportedConfigPreview\":\"");
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiHiiConfigRoutingProtocolGuid, NULL, (VOID **)&CfgRouting)) &&
      (CfgRouting != NULL))
  {
    if (!EFI_ERROR (CfgRouting->ExportConfig (CfgRouting, &Exported)) && (Exported != NULL)) {
      UINTN  PreviewLen = StrLen (Exported);
      UINTN  i;
      if (PreviewLen > 2048) {
        PreviewLen = 2048;
      }

      for (i = 0; i < PreviewLen; i++) {
        CHAR8  Ch = (Exported[i] >= 0x20 && Exported[i] <= 0x7E) ? (CHAR8)Exported[i] : '?';
        CHAR8  One[2] = { Ch, '\0' };
        McpBufAppendJsonEscaped (Out, One);
      }

      FreePool (Exported);
    }
  }

  McpBufAppendStr (Out, "\"}");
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

VOID
McpInitUefiBackendOps (
  OUT MCP_BACKEND_OPS       *Ops,
  IN  MCP_UEFI_BACKEND_CTX  *Ctx
  )
{
  ZeroMem (Ops, sizeof (*Ops));
  Ops->Context         = Ctx;
  Ops->OnActivity      = McpOnActivity;
  Ops->GetSystemInfo   = McpToolGetSystemInfo;
  Ops->ListBootOptions = McpToolListBootOptions;
  Ops->SetBootNext     = McpToolSetBootNext;
  Ops->ListVariables   = McpToolListVariables;
  Ops->GetVariable     = McpToolGetVariable;
  Ops->SetVariable     = McpToolSetVariable;
  Ops->ListHiiSettings = McpToolListHiiSettings;
  Ops->GetHiiConfig    = McpToolGetHiiConfig;
  Ops->SetHiiConfig    = McpToolSetHiiConfig;
}
