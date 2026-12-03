/** @file
 *
 *  HII FormSet & NVRAM VarStore definitions for MCP Server Configuration
 *  in the native UEFI Setup UI (Device Manager -> MCP Server Configuration).
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#ifndef MCP_SERVER_HII_H_
#define MCP_SERVER_HII_H_

#define MCP_SERVER_FORMSET_GUID \
  { 0x7a4e3d21, 0x9b58, 0x4c12, { 0x8e, 0x41, 0x6f, 0x2c, 0x8a, 0x53, 0x9d, 0x17 } }

#define MCP_SERVER_CONFIG_VARIABLE_NAME  L"McpServerConfig"

#pragma pack(1)
typedef struct {
  UINT8     Enabled;
  UINT8     AutoDhcp;
  UINT16    Port;
} MCP_SERVER_CONFIG_VARSTORE_DATA;
#pragma pack()

#endif // MCP_SERVER_HII_H_
