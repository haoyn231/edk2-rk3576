/** @file
 *
 *  Portable HTTP/1.1 + JSON-RPC 2.0 + MCP Streamable HTTP (2025-03-26)
 *  protocol parser and router.
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#include "McpProtocol.h"

/* ---- Portable string helpers (avoid libc dependencies in EDK2) ---- */

static size_t
McpStrLen (
  const char  *s
  )
{
  size_t  n = 0;

  if (s == NULL) {
    return 0;
  }

  while (s[n] != '\0') {
    n++;
  }

  return n;
}

static char
McpToLower (
  char  c
  )
{
  if ((c >= 'A') && (c <= 'Z')) {
    return (char)(c + ('a' - 'A'));
  }

  return c;
}

static bool
McpStrEq (
  const char  *a,
  const char  *b
  )
{
  size_t  i = 0;

  if ((a == NULL) || (b == NULL)) {
    return false;
  }

  while (a[i] != '\0' && b[i] != '\0') {
    if (a[i] != b[i]) {
      return false;
    }

    i++;
  }

  return a[i] == b[i];
}

static bool
McpMemCaseEq (
  const char  *a,
  size_t      aLen,
  const char  *b
  )
{
  size_t  bLen = McpStrLen (b);
  size_t  i;

  if (aLen != bLen) {
    return false;
  }

  for (i = 0; i < aLen; i++) {
    if (McpToLower (a[i]) != McpToLower (b[i])) {
      return false;
    }
  }

  return true;
}

static bool
McpIsSpace (
  char  c
  )
{
  return (c == ' ') || (c == '\t') || (c == '\r') || (c == '\n');
}

/* ---- Bounded string builder ---- */

void
McpBufInit (
  MCP_STRBUF  *Buf,
  char        *Storage,
  size_t      Cap
  )
{
  Buf->Data     = Storage;
  Buf->Len      = 0;
  Buf->Cap      = Cap;
  Buf->Overflow = false;
  if ((Storage != NULL) && (Cap > 0)) {
    Storage[0] = '\0';
  }
}

void
McpBufAppendMem (
  MCP_STRBUF  *Buf,
  const char  *Src,
  size_t      Len
  )
{
  size_t  i;

  if ((Buf == NULL) || (Buf->Data == NULL) || (Buf->Cap == 0) || (Src == NULL)) {
    return;
  }

  for (i = 0; i < Len; i++) {
    if (Buf->Len + 1 >= Buf->Cap) {
      Buf->Overflow = true;
      break;
    }

    Buf->Data[Buf->Len++] = Src[i];
  }

  Buf->Data[Buf->Len] = '\0';
}

void
McpBufAppendStr (
  MCP_STRBUF  *Buf,
  const char  *Str
  )
{
  if (Str != NULL) {
    McpBufAppendMem (Buf, Str, McpStrLen (Str));
  }
}

void
McpBufAppendChar (
  MCP_STRBUF  *Buf,
  char        Ch
  )
{
  McpBufAppendMem (Buf, &Ch, 1);
}

void
McpBufAppendU64 (
  MCP_STRBUF  *Buf,
  uint64_t    Val
  )
{
  char    Tmp[24];
  size_t  Pos = 0;

  if (Val == 0) {
    McpBufAppendChar (Buf, '0');
    return;
  }

  while (Val > 0 && Pos < sizeof (Tmp)) {
    Tmp[Pos++] = (char)('0' + (Val % 10));
    Val       /= 10;
  }

  while (Pos > 0) {
    McpBufAppendChar (Buf, Tmp[--Pos]);
  }
}

void
McpBufAppendI64 (
  MCP_STRBUF  *Buf,
  int64_t     Val
  )
{
  if (Val < 0) {
    McpBufAppendChar (Buf, '-');
    McpBufAppendU64 (Buf, (uint64_t)(-(Val + 1)) + 1);
  } else {
    McpBufAppendU64 (Buf, (uint64_t)Val);
  }
}

void
McpBufAppendHexByte (
  MCP_STRBUF  *Buf,
  uint8_t     Byte
  )
{
  static const char  Hex[] = "0123456789abcdef";

  McpBufAppendChar (Buf, Hex[(Byte >> 4) & 0x0F]);
  McpBufAppendChar (Buf, Hex[Byte & 0x0F]);
}

void
McpBufAppendJsonEscaped (
  MCP_STRBUF  *Buf,
  const char  *Str
  )
{
  size_t  i;

  if (Str == NULL) {
    return;
  }

  for (i = 0; Str[i] != '\0'; i++) {
    unsigned char  c = (unsigned char)Str[i];
    switch (c) {
      case '\"': McpBufAppendStr (Buf, "\\\""); break;
      case '\\': McpBufAppendStr (Buf, "\\\\"); break;
      case '\b': McpBufAppendStr (Buf, "\\b");  break;
      case '\f': McpBufAppendStr (Buf, "\\f");  break;
      case '\n': McpBufAppendStr (Buf, "\\n");  break;
      case '\r': McpBufAppendStr (Buf, "\\r");  break;
      case '\t': McpBufAppendStr (Buf, "\\t");  break;
      default:
        if (c < 0x20) {
          McpBufAppendStr (Buf, "\\u00");
          McpBufAppendHexByte (Buf, c);
        } else {
          McpBufAppendChar (Buf, (char)c);
        }
        break;
    }
  }
}

/* ---- HTTP/1.1 request parser ---- */

static bool
McpParseDecSize (
  const char  *Ptr,
  size_t      Len,
  size_t      *Out
  )
{
  size_t  Val = 0;
  size_t  i   = 0;

  while (i < Len && McpIsSpace (Ptr[i])) {
    i++;
  }

  if (i >= Len) {
    return false;
  }

  while (i < Len && Ptr[i] >= '0' && Ptr[i] <= '9') {
    size_t  Digit = (size_t)(Ptr[i] - '0');
    if (Val > (SIZE_MAX - Digit) / 10) {
      return false;
    }

    Val = Val * 10 + Digit;
    i++;
  }

  *Out = Val;
  return true;
}

MCP_HTTP_PARSE_STATE
McpHttpParseRequest (
  const char        *Raw,
  size_t            RawLen,
  MCP_HTTP_REQUEST  *Out
  )
{
  size_t  i;
  size_t  HeaderEnd = 0;
  bool    FoundEnd  = false;
  size_t  LineStart;
  size_t  LineEnd;
  size_t  Sp1, Sp2;

  if ((Raw == NULL) || (Out == NULL)) {
    return McpHttpBadRequest;
  }

  for (i = 0; i + 3 < RawLen; i++) {
    if ((Raw[i] == '\r') && (Raw[i + 1] == '\n') &&
        (Raw[i + 2] == '\r') && (Raw[i + 3] == '\n'))
    {
      HeaderEnd = i + 4;
      FoundEnd  = true;
      break;
    }
  }

  if (!FoundEnd) {
    if (RawLen >= MCP_MAX_REQUEST_BYTES) {
      return McpHttpBadRequest;
    }

    return McpHttpIncomplete;
  }

  /* Zero out */
  Out->Method[0]     = '\0';
  Out->Path[0]       = '\0';
  Out->SessionId[0]  = '\0';
  Out->HeaderLen     = HeaderEnd;
  Out->ContentLength = 0;
  Out->Body          = Raw + HeaderEnd;
  Out->BodyLen       = 0;

  /* Parse request line: METHOD PATH HTTP/1.x */
  LineEnd = 0;
  while (LineEnd + 1 < HeaderEnd && !(Raw[LineEnd] == '\r' && Raw[LineEnd + 1] == '\n')) {
    LineEnd++;
  }

  Sp1 = 0;
  while (Sp1 < LineEnd && Raw[Sp1] != ' ') {
    Sp1++;
  }

  if ((Sp1 == 0) || (Sp1 >= sizeof (Out->Method)) || (Sp1 >= LineEnd)) {
    return McpHttpBadRequest;
  }

  for (i = 0; i < Sp1; i++) {
    Out->Method[i] = Raw[i];
  }
  Out->Method[Sp1] = '\0';

  Sp2 = Sp1 + 1;
  while (Sp2 < LineEnd && Raw[Sp2] != ' ') {
    Sp2++;
  }

  if ((Sp2 <= Sp1 + 1) || (Sp2 - (Sp1 + 1) >= sizeof (Out->Path))) {
    return McpHttpBadRequest;
  }

  for (i = 0; i < Sp2 - (Sp1 + 1); i++) {
    Out->Path[i] = Raw[Sp1 + 1 + i];
  }
  Out->Path[Sp2 - (Sp1 + 1)] = '\0';

  /* Strip query string from path if present */
  for (i = 0; Out->Path[i] != '\0'; i++) {
    if (Out->Path[i] == '?') {
      Out->Path[i] = '\0';
      break;
    }
  }

  /* Parse headers */
  LineStart = LineEnd + 2;
  while (LineStart < HeaderEnd - 2) {
    size_t  Colon;
    size_t  ValStart;
    size_t  ValLen;

    LineEnd = LineStart;
    while (LineEnd + 1 < HeaderEnd && !(Raw[LineEnd] == '\r' && Raw[LineEnd + 1] == '\n')) {
      LineEnd++;
    }

    if (LineEnd == LineStart) {
      break;
    }

    Colon = LineStart;
    while (Colon < LineEnd && Raw[Colon] != ':') {
      Colon++;
    }

    if (Colon < LineEnd) {
      ValStart = Colon + 1;
      while (ValStart < LineEnd && (Raw[ValStart] == ' ' || Raw[ValStart] == '\t')) {
        ValStart++;
      }

      ValLen = LineEnd - ValStart;

      if (McpMemCaseEq (Raw + LineStart, Colon - LineStart, "Content-Length")) {
        if (!McpParseDecSize (Raw + ValStart, ValLen, &Out->ContentLength)) {
          return McpHttpBadRequest;
        }
      } else if (McpMemCaseEq (Raw + LineStart, Colon - LineStart, "Mcp-Session-Id")) {
        size_t  CopyLen = (ValLen < sizeof (Out->SessionId) - 1) ? ValLen : (sizeof (Out->SessionId) - 1);
        for (i = 0; i < CopyLen; i++) {
          Out->SessionId[i] = Raw[ValStart + i];
        }
        Out->SessionId[CopyLen] = '\0';
      }
    }

    LineStart = LineEnd + 2;
  }

  if (HeaderEnd + Out->ContentLength > MCP_MAX_REQUEST_BYTES) {
    return McpHttpBadRequest;
  }

  if (RawLen < HeaderEnd + Out->ContentLength) {
    return McpHttpIncomplete;
  }

  Out->Body    = Raw + HeaderEnd;
  Out->BodyLen = Out->ContentLength;
  return McpHttpReady;
}

/* ---- Minimal top-level JSON object scanner ---- */

static size_t
McpJsonSkipWs (
  const char  *s,
  size_t      len,
  size_t      pos
  )
{
  while (pos < len && McpIsSpace (s[pos])) {
    pos++;
  }

  return pos;
}

static size_t
McpJsonSkipValue (
  const char  *s,
  size_t      len,
  size_t      pos
  )
{
  int   depth;
  char  openCh;
  char  closeCh;

  pos = McpJsonSkipWs (s, len, pos);
  if (pos >= len) {
    return len;
  }

  if (s[pos] == '\"') {
    pos++;
    while (pos < len) {
      if (s[pos] == '\\') {
        pos += 2;
      } else if (s[pos] == '\"') {
        return pos + 1;
      } else {
        pos++;
      }
    }

    return len;
  }

  if ((s[pos] == '{') || (s[pos] == '[')) {
    openCh  = s[pos];
    closeCh = (openCh == '{') ? '}' : ']';
    depth   = 0;
    while (pos < len) {
      if (s[pos] == '\"') {
        pos = McpJsonSkipValue (s, len, pos);
        continue;
      }

      if (s[pos] == openCh) {
        depth++;
      } else if (s[pos] == closeCh) {
        depth--;
        if (depth == 0) {
          return pos + 1;
        }
      }

      pos++;
    }

    return len;
  }

  while (pos < len && s[pos] != ',' && s[pos] != '}' && s[pos] != ']' && !McpIsSpace (s[pos])) {
    pos++;
  }

  return pos;
}

bool
McpJsonExtractRawField (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  const char  **OutPtr,
  size_t      *OutLen
  )
{
  size_t  pos;
  size_t  keyLen = McpStrLen (Key);

  if ((Json == NULL) || (Key == NULL) || (OutPtr == NULL) || (OutLen == NULL)) {
    return false;
  }

  pos = McpJsonSkipWs (Json, JsonLen, 0);
  if ((pos >= JsonLen) || (Json[pos] != '{')) {
    return false;
  }

  pos++;

  while (pos < JsonLen) {
    size_t  kStart;
    size_t  kEnd;
    size_t  vStart;
    size_t  vEnd;

    pos = McpJsonSkipWs (Json, JsonLen, pos);
    if ((pos >= JsonLen) || (Json[pos] == '}')) {
      return false;
    }

    if (Json[pos] == ',') {
      pos++;
      continue;
    }

    if (Json[pos] != '\"') {
      return false;
    }

    kStart = pos + 1;
    pos    = McpJsonSkipValue (Json, JsonLen, pos);
    if (pos <= kStart) {
      return false;
    }

    kEnd = pos - 1;
    pos  = McpJsonSkipWs (Json, JsonLen, pos);
    if ((pos >= JsonLen) || (Json[pos] != ':')) {
      return false;
    }

    pos    = McpJsonSkipWs (Json, JsonLen, pos + 1);
    vStart = pos;
    vEnd   = McpJsonSkipValue (Json, JsonLen, pos);

    if ((kEnd - kStart == keyLen)) {
      bool    Match = true;
      size_t  i;
      for (i = 0; i < keyLen; i++) {
        if (Json[kStart + i] != Key[i]) {
          Match = false;
          break;
        }
      }

      if (Match) {
        *OutPtr = Json + vStart;
        *OutLen = vEnd - vStart;
        return true;
      }
    }

    pos = vEnd;
  }

  return false;
}

bool
McpJsonExtractString (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  char        *Out,
  size_t      OutCap
  )
{
  const char  *Val;
  size_t      ValLen;
  size_t      i;
  size_t      w = 0;

  if ((Out == NULL) || (OutCap == 0)) {
    return false;
  }

  Out[0] = '\0';
  if (!McpJsonExtractRawField (Json, JsonLen, Key, &Val, &ValLen)) {
    return false;
  }

  if ((ValLen < 2) || (Val[0] != '\"') || (Val[ValLen - 1] != '\"')) {
    return false;
  }

  for (i = 1; i + 1 < ValLen && w + 1 < OutCap; i++) {
    if ((Val[i] == '\\') && (i + 2 < ValLen)) {
      i++;
      switch (Val[i]) {
        case 'n':  Out[w++] = '\n'; break;
        case 'r':  Out[w++] = '\r'; break;
        case 't':  Out[w++] = '\t'; break;
        case '\"': Out[w++] = '\"'; break;
        case '\\': Out[w++] = '\\'; break;
        case '/':  Out[w++] = '/';  break;
        default:   Out[w++] = Val[i]; break;
      }
    } else {
      Out[w++] = Val[i];
    }
  }

  Out[w] = '\0';
  return true;
}

bool
McpJsonExtractInt (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  int64_t     *OutVal
  )
{
  const char  *Val;
  size_t      ValLen;
  size_t      i   = 0;
  bool        Neg = false;
  int64_t     Acc = 0;

  if (OutVal == NULL) {
    return false;
  }

  if (!McpJsonExtractRawField (Json, JsonLen, Key, &Val, &ValLen) || (ValLen == 0)) {
    return false;
  }

  if (Val[0] == '-') {
    Neg = true;
    i   = 1;
  }

  if (i >= ValLen) {
    return false;
  }

  for (; i < ValLen; i++) {
    if ((Val[i] < '0') || (Val[i] > '9')) {
      return false;
    }

    Acc = Acc * 10 + (Val[i] - '0');
  }

  *OutVal = Neg ? -Acc : Acc;
  return true;
}

bool
McpJsonExtractBool (
  const char  *Json,
  size_t      JsonLen,
  const char  *Key,
  bool        *OutVal
  )
{
  const char  *Val;
  size_t      ValLen;

  if (OutVal == NULL) {
    return false;
  }

  if (!McpJsonExtractRawField (Json, JsonLen, Key, &Val, &ValLen)) {
    return false;
  }

  if ((ValLen == 4) && (Val[0] == 't') && (Val[1] == 'r') && (Val[2] == 'u') && (Val[3] == 'e')) {
    *OutVal = true;
    return true;
  }

  if ((ValLen == 5) && (Val[0] == 'f') && (Val[1] == 'a') && (Val[2] == 'l') && (Val[3] == 's') && (Val[4] == 'e')) {
    *OutVal = false;
    return true;
  }

  return false;
}

/* ---- HTTP response writer ---- */

static size_t
McpWriteHttpResponse (
  char        *RespBuf,
  size_t      RespCap,
  int         StatusCode,
  const char  *StatusText,
  const char  *ContentType,
  const char  *SessionId,
  const char  *Body,
  size_t      BodyLen
  )
{
  MCP_STRBUF  Hdr;

  McpBufInit (&Hdr, RespBuf, RespCap);
  McpBufAppendStr (&Hdr, "HTTP/1.1 ");
  McpBufAppendI64 (&Hdr, StatusCode);
  McpBufAppendChar (&Hdr, ' ');
  McpBufAppendStr (&Hdr, StatusText);
  McpBufAppendStr (&Hdr, "\r\n");
  McpBufAppendStr (&Hdr, "Access-Control-Allow-Origin: *\r\n");
  McpBufAppendStr (&Hdr, "Access-Control-Allow-Methods: POST, GET, OPTIONS\r\n");
  McpBufAppendStr (&Hdr, "Access-Control-Allow-Headers: Content-Type, Accept, Mcp-Session-Id\r\n");
  McpBufAppendStr (&Hdr, "Access-Control-Expose-Headers: Mcp-Session-Id\r\n");
  if ((SessionId != NULL) && (SessionId[0] != '\0')) {
    McpBufAppendStr (&Hdr, "Mcp-Session-Id: ");
    McpBufAppendStr (&Hdr, SessionId);
    McpBufAppendStr (&Hdr, "\r\n");
  }

  if ((ContentType != NULL) && (ContentType[0] != '\0')) {
    McpBufAppendStr (&Hdr, "Content-Type: ");
    McpBufAppendStr (&Hdr, ContentType);
    McpBufAppendStr (&Hdr, "\r\n");
  }

  McpBufAppendStr (&Hdr, "Content-Length: ");
  McpBufAppendU64 (&Hdr, (uint64_t)BodyLen);
  McpBufAppendStr (&Hdr, "\r\nConnection: close\r\n\r\n");

  if ((Body != NULL) && (BodyLen > 0)) {
    McpBufAppendMem (&Hdr, Body, BodyLen);
  }

  return Hdr.Len;
}

static void
McpWriteJsonRpcError (
  MCP_STRBUF  *JsonOut,
  const char  *IdRaw,
  size_t      IdLen,
  int32_t     Code,
  const char  *Message
  )
{
  McpBufAppendStr (JsonOut, "{\"jsonrpc\":\"2.0\",\"id\":");
  if ((IdRaw != NULL) && (IdLen > 0)) {
    McpBufAppendMem (JsonOut, IdRaw, IdLen);
  } else {
    McpBufAppendStr (JsonOut, "null");
  }

  McpBufAppendStr (JsonOut, ",\"error\":{\"code\":");
  McpBufAppendI64 (JsonOut, Code);
  McpBufAppendStr (JsonOut, ",\"message\":\"");
  McpBufAppendJsonEscaped (JsonOut, Message);
  McpBufAppendStr (JsonOut, "\"}}");
}

static const char  mToolsListJson[] =
  "{\"tools\":["
  "{\"name\":\"uefi_get_system_info\","
   "\"description\":\"Get RK3576 board, UEFI firmware, RTC clock, memory, SMBIOS, and MCP network status.\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
  "{\"name\":\"uefi_list_boot_options\","
   "\"description\":\"List UEFI Boot#### entries, BootOrder, BootCurrent, BootNext, and Timeout.\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
  "{\"name\":\"uefi_set_boot_next\","
   "\"description\":\"Set UEFI BootNext option number (0..65535, or -1 to leave unchanged) and/or boot Timeout in seconds.\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
     "\"boot_number\":{\"type\":\"integer\",\"description\":\"Boot option number, e.g. 1 for Boot0001\"},"
     "\"timeout\":{\"type\":\"integer\",\"description\":\"Optional UEFI boot timeout in seconds\"}}}},"
  "{\"name\":\"uefi_list_variables\","
   "\"description\":\"Enumerate UEFI NVRAM variables with optional name prefix, vendor GUID filter, and limit.\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
     "\"prefix\":{\"type\":\"string\"},"
     "\"guid\":{\"type\":\"string\"},"
     "\"limit\":{\"type\":\"integer\"}}}},"
  "{\"name\":\"uefi_get_variable\","
   "\"description\":\"Read a UEFI variable by name and vendor GUID (defaults to EFI_GLOBAL_VARIABLE).\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
     "\"name\":{\"type\":\"string\"},"
     "\"guid\":{\"type\":\"string\"}},"
     "\"required\":[\"name\"]}},"
  "{\"name\":\"uefi_set_variable\","
   "\"description\":\"Write or delete a UEFI variable (empty hex_data deletes the variable).\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
     "\"name\":{\"type\":\"string\"},"
     "\"guid\":{\"type\":\"string\"},"
     "\"hex_data\":{\"type\":\"string\",\"description\":\"Hex-encoded bytes; empty string deletes variable\"},"
     "\"attributes\":{\"type\":\"integer\",\"description\":\"UEFI variable attributes bitmask (default 7 = NV|BS|RT)\"}},"
     "\"required\":[\"name\"]}},"
  "{\"name\":\"uefi_list_hii_settings\","
   "\"description\":\"List installed UEFI HII FormSets and exported HII configuration routing strings.\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
     "\"limit\":{\"type\":\"integer\"}}}},"
  "{\"name\":\"uefi_get_hii_config\","
   "\"description\":\"Extract HII configuration string using EFI_HII_CONFIG_ROUTING_PROTOCOL->ExtractConfig.\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
     "\"request\":{\"type\":\"string\",\"description\":\"UEFI HII ConfigRequest string (GUID=...&NAME=...&PATH=...)\"}},"
     "\"required\":[\"request\"]}},"
  "{\"name\":\"uefi_set_hii_config\","
   "\"description\":\"Apply HII configuration string using EFI_HII_CONFIG_ROUTING_PROTOCOL->RouteConfig.\","
   "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
     "\"configuration\":{\"type\":\"string\",\"description\":\"UEFI HII ConfigResp string\"}},"
     "\"required\":[\"configuration\"]}}"
  "]}";

static void
McpDispatchToolCall (
  const char             *ParamsJson,
  size_t                 ParamsLen,
  const char             *IdRaw,
  size_t                 IdLen,
  const MCP_BACKEND_OPS  *Ops,
  MCP_STRBUF             *JsonOut
  )
{
  char        ToolName[64];
  const char  *ArgsJson = NULL;
  size_t      ArgsLen   = 0;
  static char ResultStorage[48 * 1024];
  MCP_STRBUF  ToolText;
  bool        Ok = false;

  if (!McpJsonExtractString (ParamsJson, ParamsLen, "name", ToolName, sizeof (ToolName))) {
    McpWriteJsonRpcError (JsonOut, IdRaw, IdLen, -32602, "tools/call missing params.name");
    return;
  }

  McpJsonExtractRawField (ParamsJson, ParamsLen, "arguments", &ArgsJson, &ArgsLen);
  if (ArgsJson == NULL) {
    ArgsJson = "{}";
    ArgsLen  = 2;
  }

  if ((Ops != NULL) && (Ops->OnActivity != NULL)) {
    Ops->OnActivity (Ops->Context, "tools/call", ToolName);
  }

  McpBufInit (&ToolText, ResultStorage, sizeof (ResultStorage));

  if (Ops == NULL) {
    McpBufAppendStr (&ToolText, "MCP backend not attached");
    Ok = false;
  } else if (McpStrEq (ToolName, "uefi_get_system_info")) {
    Ok = (Ops->GetSystemInfo != NULL) ? Ops->GetSystemInfo (Ops->Context, &ToolText) : false;
  } else if (McpStrEq (ToolName, "uefi_list_boot_options")) {
    Ok = (Ops->ListBootOptions != NULL) ? Ops->ListBootOptions (Ops->Context, &ToolText) : false;
  } else if (McpStrEq (ToolName, "uefi_set_boot_next")) {
    int64_t  BootNum = -1;
    int64_t  Timeout = -1;
    McpJsonExtractInt (ArgsJson, ArgsLen, "boot_number", &BootNum);
    McpJsonExtractInt (ArgsJson, ArgsLen, "timeout", &Timeout);
    Ok = (Ops->SetBootNext != NULL)
         ? Ops->SetBootNext (Ops->Context, (int32_t)BootNum, (int32_t)Timeout, &ToolText)
         : false;
  } else if (McpStrEq (ToolName, "uefi_list_variables")) {
    char     Prefix[64];
    char     Guid[48];
    int64_t  Limit = 64;
    Prefix[0] = '\0';
    Guid[0]   = '\0';
    McpJsonExtractString (ArgsJson, ArgsLen, "prefix", Prefix, sizeof (Prefix));
    McpJsonExtractString (ArgsJson, ArgsLen, "guid", Guid, sizeof (Guid));
    McpJsonExtractInt (ArgsJson, ArgsLen, "limit", &Limit);
    if (Limit <= 0) {
      Limit = 64;
    } else if (Limit > 256) {
      Limit = 256;
    }

    Ok = (Ops->ListVariables != NULL)
         ? Ops->ListVariables (Ops->Context, Prefix, Guid, (uint32_t)Limit, &ToolText)
         : false;
  } else if (McpStrEq (ToolName, "uefi_get_variable")) {
    char  Name[128];
    char  Guid[48];
    Guid[0] = '\0';
    if (!McpJsonExtractString (ArgsJson, ArgsLen, "name", Name, sizeof (Name))) {
      McpWriteJsonRpcError (JsonOut, IdRaw, IdLen, -32602, "uefi_get_variable requires arguments.name");
      return;
    }

    McpJsonExtractString (ArgsJson, ArgsLen, "guid", Guid, sizeof (Guid));
    Ok = (Ops->GetVariable != NULL)
         ? Ops->GetVariable (Ops->Context, Name, Guid, &ToolText)
         : false;
  } else if (McpStrEq (ToolName, "uefi_set_variable")) {
    char     Name[128];
    char     Guid[48];
    char     HexData[4096];
    int64_t  Attrs = 7; /* NV | BS | RT */
    Guid[0]    = '\0';
    HexData[0] = '\0';
    if (!McpJsonExtractString (ArgsJson, ArgsLen, "name", Name, sizeof (Name))) {
      McpWriteJsonRpcError (JsonOut, IdRaw, IdLen, -32602, "uefi_set_variable requires arguments.name");
      return;
    }

    McpJsonExtractString (ArgsJson, ArgsLen, "guid", Guid, sizeof (Guid));
    McpJsonExtractString (ArgsJson, ArgsLen, "hex_data", HexData, sizeof (HexData));
    McpJsonExtractInt (ArgsJson, ArgsLen, "attributes", &Attrs);
    Ok = (Ops->SetVariable != NULL)
         ? Ops->SetVariable (Ops->Context, Name, Guid, HexData, (uint32_t)Attrs, &ToolText)
         : false;
  } else if (McpStrEq (ToolName, "uefi_list_hii_settings")) {
    int64_t  Limit = 32;
    McpJsonExtractInt (ArgsJson, ArgsLen, "limit", &Limit);
    if (Limit <= 0) {
      Limit = 32;
    } else if (Limit > 128) {
      Limit = 128;
    }

    Ok = (Ops->ListHiiSettings != NULL)
         ? Ops->ListHiiSettings (Ops->Context, (uint32_t)Limit, &ToolText)
         : false;
  } else if (McpStrEq (ToolName, "uefi_get_hii_config")) {
    char  ReqStr[512];
    if (!McpJsonExtractString (ArgsJson, ArgsLen, "request", ReqStr, sizeof (ReqStr))) {
      McpWriteJsonRpcError (JsonOut, IdRaw, IdLen, -32602, "uefi_get_hii_config requires arguments.request");
      return;
    }

    Ok = (Ops->GetHiiConfig != NULL)
         ? Ops->GetHiiConfig (Ops->Context, ReqStr, &ToolText)
         : false;
  } else if (McpStrEq (ToolName, "uefi_set_hii_config")) {
    char  CfgStr[1024];
    if (!McpJsonExtractString (ArgsJson, ArgsLen, "configuration", CfgStr, sizeof (CfgStr))) {
      McpWriteJsonRpcError (JsonOut, IdRaw, IdLen, -32602, "uefi_set_hii_config requires arguments.configuration");
      return;
    }

    Ok = (Ops->SetHiiConfig != NULL)
         ? Ops->SetHiiConfig (Ops->Context, CfgStr, &ToolText)
         : false;
  } else {
    McpWriteJsonRpcError (JsonOut, IdRaw, IdLen, -32601, "Unknown MCP tool");
    return;
  }

  McpBufAppendStr (JsonOut, "{\"jsonrpc\":\"2.0\",\"id\":");
  if ((IdRaw != NULL) && (IdLen > 0)) {
    McpBufAppendMem (JsonOut, IdRaw, IdLen);
  } else {
    McpBufAppendStr (JsonOut, "null");
  }

  McpBufAppendStr (JsonOut, ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"");
  McpBufAppendJsonEscaped (JsonOut, ToolText.Data);
  McpBufAppendStr (JsonOut, "\"}],\"isError\":");
  McpBufAppendStr (JsonOut, Ok ? "false" : "true");
  McpBufAppendStr (JsonOut, "}}");
}

size_t
McpHandleHttpRequest (
  const MCP_HTTP_REQUEST  *Req,
  const MCP_BACKEND_OPS   *Ops,
  char                    *RespBuf,
  size_t                  RespCap
  )
{
  static char  JsonStorage[56 * 1024];
  MCP_STRBUF   JsonOut;
  char         Method[64];
  const char   *IdRaw  = NULL;
  size_t       IdLen   = 0;
  const char   *Params = NULL;
  size_t       ParamsLen = 0;

  if ((Req == NULL) || (RespBuf == NULL) || (RespCap == 0)) {
    return 0;
  }

  if (McpStrEq (Req->Method, "OPTIONS")) {
    return McpWriteHttpResponse (RespBuf, RespCap, 204, "No Content", NULL, NULL, NULL, 0);
  }

  if (McpStrEq (Req->Method, "GET") &&
      (McpStrEq (Req->Path, "/health") || McpStrEq (Req->Path, "/")))
  {
    const char  *Health =
      "{\"status\":\"ok\",\"service\":\"" MCP_SERVER_NAME "\","
      "\"version\":\"" MCP_SERVER_VERSION "\","
      "\"protocolVersion\":\"" MCP_PROTOCOL_VERSION "\","
      "\"endpoint\":\"/mcp\"}";
    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             200,
             "OK",
             "application/json",
             NULL,
             Health,
             McpStrLen (Health)
             );
  }

  if (!McpStrEq (Req->Path, "/mcp")) {
    const char  *NotFound = "{\"error\":\"Not Found; use POST /mcp or GET /health\"}";
    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             404,
             "Not Found",
             "application/json",
             NULL,
             NotFound,
             McpStrLen (NotFound)
             );
  }

  if (!McpStrEq (Req->Method, "POST")) {
    const char  *MethodNotAllowed = "{\"error\":\"Method Not Allowed; use POST /mcp\"}";
    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             405,
             "Method Not Allowed",
             "application/json",
             NULL,
             MethodNotAllowed,
             McpStrLen (MethodNotAllowed)
             );
  }

  McpBufInit (&JsonOut, JsonStorage, sizeof (JsonStorage));

  if (!McpJsonExtractString (Req->Body, Req->BodyLen, "method", Method, sizeof (Method))) {
    McpWriteJsonRpcError (&JsonOut, NULL, 0, -32700, "Invalid JSON-RPC request: missing method");
    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             400,
             "Bad Request",
             "application/json",
             NULL,
             JsonOut.Data,
             JsonOut.Len
             );
  }

  McpJsonExtractRawField (Req->Body, Req->BodyLen, "id", &IdRaw, &IdLen);
  McpJsonExtractRawField (Req->Body, Req->BodyLen, "params", &Params, &ParamsLen);

  if (McpStrEq (Method, "notifications/initialized")) {
    if ((Ops != NULL) && (Ops->OnActivity != NULL)) {
      Ops->OnActivity (Ops->Context, Method, "");
    }

    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             202,
             "Accepted",
             NULL,
             MCP_DEFAULT_SESSION_ID,
             NULL,
             0
             );
  }

  if (McpStrEq (Method, "initialize")) {
    if ((Ops != NULL) && (Ops->OnActivity != NULL)) {
      Ops->OnActivity (Ops->Context, Method, "");
    }

    McpBufAppendStr (&JsonOut, "{\"jsonrpc\":\"2.0\",\"id\":");
    if ((IdRaw != NULL) && (IdLen > 0)) {
      McpBufAppendMem (&JsonOut, IdRaw, IdLen);
    } else {
      McpBufAppendStr (&JsonOut, "null");
    }

    McpBufAppendStr (
      &JsonOut,
      ",\"result\":{\"protocolVersion\":\"" MCP_PROTOCOL_VERSION "\","
      "\"capabilities\":{\"tools\":{\"listChanged\":false}},"
      "\"serverInfo\":{\"name\":\"" MCP_SERVER_NAME "\",\"version\":\"" MCP_SERVER_VERSION "\"}}}"
      );

    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             200,
             "OK",
             "application/json",
             MCP_DEFAULT_SESSION_ID,
             JsonOut.Data,
             JsonOut.Len
             );
  }

  if (McpStrEq (Method, "ping")) {
    if ((Ops != NULL) && (Ops->OnActivity != NULL)) {
      Ops->OnActivity (Ops->Context, Method, "");
    }

    McpBufAppendStr (&JsonOut, "{\"jsonrpc\":\"2.0\",\"id\":");
    if ((IdRaw != NULL) && (IdLen > 0)) {
      McpBufAppendMem (&JsonOut, IdRaw, IdLen);
    } else {
      McpBufAppendStr (&JsonOut, "null");
    }

    McpBufAppendStr (&JsonOut, ",\"result\":{}}");
    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             200,
             "OK",
             "application/json",
             MCP_DEFAULT_SESSION_ID,
             JsonOut.Data,
             JsonOut.Len
             );
  }

  if (McpStrEq (Method, "tools/list")) {
    if ((Ops != NULL) && (Ops->OnActivity != NULL)) {
      Ops->OnActivity (Ops->Context, Method, "");
    }

    McpBufAppendStr (&JsonOut, "{\"jsonrpc\":\"2.0\",\"id\":");
    if ((IdRaw != NULL) && (IdLen > 0)) {
      McpBufAppendMem (&JsonOut, IdRaw, IdLen);
    } else {
      McpBufAppendStr (&JsonOut, "null");
    }

    McpBufAppendStr (&JsonOut, ",\"result\":");
    McpBufAppendStr (&JsonOut, mToolsListJson);
    McpBufAppendStr (&JsonOut, "}");
    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             200,
             "OK",
             "application/json",
             MCP_DEFAULT_SESSION_ID,
             JsonOut.Data,
             JsonOut.Len
             );
  }

  if (McpStrEq (Method, "tools/call")) {
    if (Params == NULL) {
      McpWriteJsonRpcError (&JsonOut, IdRaw, IdLen, -32602, "tools/call missing params");
    } else {
      McpDispatchToolCall (Params, ParamsLen, IdRaw, IdLen, Ops, &JsonOut);
    }

    return McpWriteHttpResponse (
             RespBuf,
             RespCap,
             200,
             "OK",
             "application/json",
             MCP_DEFAULT_SESSION_ID,
             JsonOut.Data,
             JsonOut.Len
             );
  }

  McpWriteJsonRpcError (&JsonOut, IdRaw, IdLen, -32601, "Method not found");
  return McpWriteHttpResponse (
           RespBuf,
           RespCap,
           200,
           "OK",
           "application/json",
           MCP_DEFAULT_SESSION_ID,
           JsonOut.Data,
           JsonOut.Len
           );
}
