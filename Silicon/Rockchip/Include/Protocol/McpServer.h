/** @file
 *
 *  Rockchip EDK2 MCP (Model Context Protocol) Server Protocol.
 *
 *  Published by McpServerDxe so UEFI applications (such as PocketUiApp) can
 *  inspect live MCP network status and control the server lifecycle.
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#ifndef ROCKCHIP_MCP_SERVER_PROTOCOL_H_
#define ROCKCHIP_MCP_SERVER_PROTOCOL_H_

#include <Uefi.h>

#define ROCKCHIP_MCP_SERVER_PROTOCOL_REVISION  0x00010000

// {7B4A9E21-6C3D-4F18-9A52-8D1E4C7F2B09}
#define ROCKCHIP_MCP_SERVER_PROTOCOL_GUID \
  { 0x7b4a9e21, 0x6c3d, 0x4f18, { 0x9a, 0x52, 0x8d, 0x1e, 0x4c, 0x7f, 0x2b, 0x09 } }

typedef struct _ROCKCHIP_MCP_SERVER_PROTOCOL ROCKCHIP_MCP_SERVER_PROTOCOL;

typedef enum {
  McpServerStateStopped = 0,
  McpServerStateWaitingNic,
  McpServerStateWaitingIp,
  McpServerStateListening,
  McpServerStateError
} ROCKCHIP_MCP_SERVER_STATE;

typedef struct {
  UINT32                       Revision;
  UINT32                       State;
  BOOLEAN                      Enabled;
  BOOLEAN                      HasIpv4;
  UINT8                        Ipv4Address[4];
  UINT16                       Port;
  UINT32                       ActiveConnections;
  UINT64                       TotalRequests;
  UINT64                       TotalToolCalls;
  CHAR8                        LastMethod[64];
  CHAR8                        LastTool[64];
  CHAR8                        StatusMessage[128];
} ROCKCHIP_MCP_SERVER_STATUS;

typedef
EFI_STATUS
(EFIAPI *ROCKCHIP_MCP_GET_STATUS)(
  IN  ROCKCHIP_MCP_SERVER_PROTOCOL  *This,
  OUT ROCKCHIP_MCP_SERVER_STATUS    *Status
  );

typedef
EFI_STATUS
(EFIAPI *ROCKCHIP_MCP_SET_ENABLED)(
  IN  ROCKCHIP_MCP_SERVER_PROTOCOL  *This,
  IN  BOOLEAN                       Enabled
  );

typedef
EFI_STATUS
(EFIAPI *ROCKCHIP_MCP_RESTART)(
  IN  ROCKCHIP_MCP_SERVER_PROTOCOL  *This
  );

struct _ROCKCHIP_MCP_SERVER_PROTOCOL {
  UINT32                      Revision;
  ROCKCHIP_MCP_GET_STATUS     GetStatus;
  ROCKCHIP_MCP_SET_ENABLED    SetEnabled;
  ROCKCHIP_MCP_RESTART        Restart;
};

extern EFI_GUID  gRockchipMcpServerProtocolGuid;

#endif // ROCKCHIP_MCP_SERVER_PROTOCOL_H_
