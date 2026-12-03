/** @file
 *
 *  Portable HTTP/1.1 + JSON-RPC 2.0 + MCP Streamable HTTP (2025-03-26)
 *  protocol parser and router.
 *
 *  Kept free of EDK2-only headers so it can be unit-tested on the host
 *  with standard GCC as well as compiled into McpServerDxe.
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#ifndef MCP_PROTOCOL_H_
#define MCP_PROTOCOL_H_

#ifdef MCP_HOST_TEST
  #include <stdint.h>
  #include <stddef.h>
  #include <stdbool.h>
#else
  #include <Base.h>
  typedef UINT8    uint8_t;
  typedef UINT16   uint16_t;
  typedef UINT32   uint32_t;
  typedef INT32    int32_t;
  typedef UINT64   uint64_t;
  typedef INT64    int64_t;
  typedef UINTN    size_t;
  typedef BOOLEAN  bool;
  #ifndef true
    #define true   TRUE
  #endif
  #ifndef false
    #define false  FALSE
  #endif
  #ifndef SIZE_MAX
    #define SIZE_MAX  MAX_UINTN
  #endif
#endif

#define MCP_PROTOCOL_VERSION       "2025-03-26"
#define MCP_SERVER_NAME            "edk2-rk3576-mcp"
#define MCP_SERVER_VERSION         "0.3.0"
#define MCP_DEFAULT_SESSION_ID     "rk3576-uefi-session-1"
#define MCP_MAX_REQUEST_BYTES      (32 * 1024)
#define MCP_MAX_RESPONSE_BYTES     (64 * 1024)

typedef struct {
  char      *Data;
  size_t    Len;
  size_t    Cap;
  bool      Overflow;
} MCP_STRBUF;

void    McpBufInit (MCP_STRBUF *Buf, char *Storage, size_t Cap);
void    McpBufAppendMem (MCP_STRBUF *Buf, const char *Src, size_t Len);
void    McpBufAppendStr (MCP_STRBUF *Buf, const char *Str);
void    McpBufAppendChar (MCP_STRBUF *Buf, char Ch);
void    McpBufAppendU64 (MCP_STRBUF *Buf, uint64_t Val);
void    McpBufAppendI64 (MCP_STRBUF *Buf, int64_t Val);
void    McpBufAppendHexByte (MCP_STRBUF *Buf, uint8_t Byte);
void    McpBufAppendJsonEscaped (MCP_STRBUF *Buf, const char *Str);

typedef enum {
  McpHttpIncomplete = 0,
  McpHttpReady,
  McpHttpBadRequest
} MCP_HTTP_PARSE_STATE;

typedef struct {
  char          Method[16];
  char          Path[128];
  char          SessionId[64];
  size_t        HeaderLen;
  size_t        ContentLength;
  const char    *Body;
  size_t        BodyLen;
} MCP_HTTP_REQUEST;

MCP_HTTP_PARSE_STATE
McpHttpParseRequest (
  const char        *Raw,
  size_t            RawLen,
  MCP_HTTP_REQUEST  *Out
  );

/* Minimal JSON extraction helpers for flat/nested request objects. */
bool
McpJsonExtractString (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  char        *Out,
  size_t      OutCap
  );

bool
McpJsonExtractInt (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  int64_t     *OutVal
  );

bool
McpJsonExtractBool (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  bool        *OutVal
  );

bool
McpJsonExtractRawField (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  const char  **OutPtr,
  size_t      *OutLen
  );

/* Backend hooks implemented by McpUefiBackend.c (or a mock in HostTest). */
typedef struct {
  void  *Context;

  /* Called on every parsed MCP JSON-RPC request for telemetry/UI display. */
  void (*OnActivity)(void *Ctx, const char *Method, const char *ToolName);

  /* Tool handlers return true on success, false on error (ResultText holds message). */
  bool (*GetSystemInfo)(void *Ctx, MCP_STRBUF *ResultText);
  bool (*ListBootOptions)(void *Ctx, MCP_STRBUF *ResultText);
  bool (*SetBootNext)(void *Ctx, int32_t BootNumber, int32_t TimeoutSec, MCP_STRBUF *ResultText);
  bool (*ListVariables)(void *Ctx, const char *Prefix, const char *GuidFilter, uint32_t Limit, MCP_STRBUF *ResultText);
  bool (*GetVariable)(void *Ctx, const char *Name, const char *GuidStr, MCP_STRBUF *ResultText);
  bool (*SetVariable)(void *Ctx, const char *Name, const char *GuidStr, const char *HexData, uint32_t Attributes, MCP_STRBUF *ResultText);
  bool (*ListHiiSettings)(void *Ctx, uint32_t Limit, MCP_STRBUF *ResultText);
  bool (*DescribeHiiForm)(void *Ctx, const char *GuidStr, MCP_STRBUF *ResultText);
  bool (*GetHiiConfig)(void *Ctx, const char *RequestStr, MCP_STRBUF *ResultText);
  bool (*SetHiiConfig)(void *Ctx, const char *ConfigStr, MCP_STRBUF *ResultText);
  bool (*ResetSystem)(void *Ctx, const char *Mode, MCP_STRBUF *ResultText);
  bool (*SetBootOrder)(void *Ctx, const char *OrderCsv, MCP_STRBUF *ResultText);
  bool (*SetBootOptionState)(void *Ctx, int32_t BootNumber, int32_t ActiveTriState, bool DeleteOption, MCP_STRBUF *ResultText);
  bool (*GetNetworkInfo)(void *Ctx, MCP_STRBUF *ResultText);
  bool (*SetNetworkConfig)(void *Ctx, uint32_t NicIndex, const char *Mode, const char *Ip, const char *Netmask, const char *Gateway, MCP_STRBUF *ResultText);
  bool (*SetTime)(void *Ctx, uint16_t Year, uint8_t Month, uint8_t Day, uint8_t Hour, uint8_t Minute, uint8_t Second, MCP_STRBUF *ResultText);
  bool (*SetHiiValue)(void *Ctx, const char *VarName, const char *VarGuid, uint32_t Offset, uint32_t Size, uint64_t IntVal, bool HasString, const char *StrVal, MCP_STRBUF *ResultText);
  bool (*GetSecureBootStatus)(void *Ctx, MCP_STRBUF *ResultText);
  bool (*SetSecureBoot)(void *Ctx, int32_t EnableTriState, int32_t CustomModeTriState, bool EnrollDefaultKeys, MCP_STRBUF *ResultText);
  bool (*GetDebugLog)(void *Ctx, uint32_t TailBytes, MCP_STRBUF *ResultText);
  bool (*FactoryReset)(void *Ctx, bool Confirm, MCP_STRBUF *ResultText);
  bool (*ListDevices)(void *Ctx, MCP_STRBUF *ResultText);
  bool (*ListFiles)(void *Ctx, int32_t FsIndex, const char *Path, MCP_STRBUF *ResultText);
  bool (*AddBootOption)(void *Ctx, uint32_t FsIndex, const char *FilePath, const char *Description, bool AppendToOrder, MCP_STRBUF *ResultText);
} MCP_BACKEND_OPS;

/**
  Process one complete HTTP request and write the full HTTP/1.1 response
  into RespBuf.

  @return Number of bytes written to RespBuf.
**/
size_t
McpHandleHttpRequest (
  const MCP_HTTP_REQUEST  *Req,
  const MCP_BACKEND_OPS   *Ops,
  char                    *RespBuf,
  size_t                  RespCap
  );

#endif // MCP_PROTOCOL_H_
