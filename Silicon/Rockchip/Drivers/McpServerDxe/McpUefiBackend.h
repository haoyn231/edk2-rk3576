/** @file
 *
 *  UEFI Boot/Runtime/HII/SMBIOS backend for McpServerDxe.
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#ifndef MCP_UEFI_BACKEND_H_
#define MCP_UEFI_BACKEND_H_

#include <Uefi.h>
#include <Protocol/McpServer.h>
#include "McpProtocol.h"

typedef struct {
  ROCKCHIP_MCP_SERVER_STATUS  *Status;
} MCP_UEFI_BACKEND_CTX;

VOID
McpInitUefiBackendOps (
  OUT MCP_BACKEND_OPS       *Ops,
  IN  MCP_UEFI_BACKEND_CTX  *Ctx
  );

#endif // MCP_UEFI_BACKEND_H_
