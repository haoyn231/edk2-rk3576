/** @file
 *
 *  Host-side unit tests for McpProtocol.c (HTTP/1.1 framing + MCP Streamable
 *  HTTP JSON-RPC 2.0 router).
 *
 *  Build & run:
 *    gcc -Wall -Wextra -Werror -DMCP_HOST_TEST -I.. ../McpProtocol.c McpProtocolTest.c -o McpProtocolTest && ./McpProtocolTest
 *
 **/

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "McpProtocol.h"

typedef struct {
  int   ActivityCalls;
  char  LastMethod[64];
  char  LastTool[64];
  int   LastBootNext;
  int   LastTimeout;
} MOCK_CTX;

static void
MockOnActivity (
  void        *Ctx,
  const char  *Method,
  const char  *Tool
  )
{
  MOCK_CTX  *m = (MOCK_CTX *)Ctx;
  m->ActivityCalls++;
  snprintf (m->LastMethod, sizeof (m->LastMethod), "%s", Method ? Method : "");
  snprintf (m->LastTool, sizeof (m->LastTool), "%s", Tool ? Tool : "");
}

static bool
MockGetSystemInfo (
  void        *Ctx,
  MCP_STRBUF  *Out
  )
{
  (void)Ctx;
  McpBufAppendStr (Out, "{\"platform\":\"DShanPi A1\",\"soc\":\"RK3576\"}");
  return true;
}

static bool
MockListBootOptions (
  void        *Ctx,
  MCP_STRBUF  *Out
  )
{
  (void)Ctx;
  McpBufAppendStr (Out, "{\"bootOrder\":[1,2],\"options\":[{\"number\":1,\"description\":\"PocketJS Control Center\"}]}");
  return true;
}

static bool
MockSetBootNext (
  void        *Ctx,
  int32_t     BootNum,
  int32_t     Timeout,
  MCP_STRBUF  *Out
  )
{
  MOCK_CTX  *m = (MOCK_CTX *)Ctx;
  m->LastBootNext = BootNum;
  m->LastTimeout  = Timeout;
  McpBufAppendStr (Out, "{\"updated\":{\"bootNext\":1}}");
  return true;
}

static bool
MockListVariables (
  void        *Ctx,
  const char  *Prefix,
  const char  *Guid,
  uint32_t    Limit,
  MCP_STRBUF  *Out
  )
{
  (void)Ctx;
  (void)Guid;
  (void)Limit;
  McpBufAppendStr (Out, "{\"prefix\":\"");
  McpBufAppendStr (Out, Prefix ? Prefix : "");
  McpBufAppendStr (Out, "\",\"variables\":[]}");
  return true;
}

static bool
MockGetVariable (
  void        *Ctx,
  const char  *Name,
  const char  *Guid,
  MCP_STRBUF  *Out
  )
{
  (void)Ctx;
  (void)Guid;
  McpBufAppendStr (Out, "{\"name\":\"");
  McpBufAppendStr (Out, Name);
  McpBufAppendStr (Out, "\",\"hex\":\"0500\"}");
  return true;
}

static bool
MockSetVariable (
  void        *Ctx,
  const char  *Name,
  const char  *Guid,
  const char  *HexData,
  uint32_t    Attrs,
  MCP_STRBUF  *Out
  )
{
  (void)Ctx;
  (void)Guid;
  (void)HexData;
  (void)Attrs;
  McpBufAppendStr (Out, "{\"status\":\"ok\",\"name\":\"");
  McpBufAppendStr (Out, Name);
  McpBufAppendStr (Out, "\"}");
  return true;
}

static bool
MockListHii (
  void        *Ctx,
  uint32_t    Limit,
  MCP_STRBUF  *Out
  )
{
  (void)Ctx;
  (void)Limit;
  McpBufAppendStr (Out, "{\"formSets\":[{\"title\":\"Device Manager\"}]}");
  return true;
}

static size_t
RunRawHttp (
  const char             *Raw,
  const MCP_BACKEND_OPS  *Ops,
  char                   *Resp,
  size_t                 RespCap
  )
{
  MCP_HTTP_REQUEST      Req;
  MCP_HTTP_PARSE_STATE  St = McpHttpParseRequest (Raw, strlen (Raw), &Req);

  assert (St == McpHttpReady);
  return McpHandleHttpRequest (&Req, Ops, Resp, RespCap);
}

int
main (
  void
  )
{
  MOCK_CTX         Ctx;
  MCP_BACKEND_OPS  Ops;
  char             Resp[MCP_MAX_RESPONSE_BYTES];
  size_t           Len;

  memset (&Ctx, 0, sizeof (Ctx));
  memset (&Ops, 0, sizeof (Ops));
  Ops.Context         = &Ctx;
  Ops.OnActivity      = MockOnActivity;
  Ops.GetSystemInfo   = MockGetSystemInfo;
  Ops.ListBootOptions = MockListBootOptions;
  Ops.SetBootNext     = MockSetBootNext;
  Ops.ListVariables   = MockListVariables;
  Ops.GetVariable     = MockGetVariable;
  Ops.SetVariable     = MockSetVariable;
  Ops.ListHiiSettings = MockListHii;

  /* 1. Incomplete HTTP detection */
  {
    MCP_HTTP_REQUEST  Req;
    const char        *Partial = "POST /mcp HTTP/1.1\r\nContent-Length: 50\r\n\r\n{\"jsonrpc\":";
    assert (McpHttpParseRequest (Partial, strlen (Partial), &Req) == McpHttpIncomplete);
  }

  /* 2. GET /health */
  Len = RunRawHttp ("GET /health HTTP/1.1\r\nHost: 192.168.1.50:8765\r\n\r\n", &Ops, Resp, sizeof (Resp));
  assert (Len > 0);
  assert (strstr (Resp, "HTTP/1.1 200 OK") != NULL);
  assert (strstr (Resp, "\"service\":\"edk2-rk3576-mcp\"") != NULL);

  /* 3. OPTIONS /mcp CORS */
  Len = RunRawHttp ("OPTIONS /mcp HTTP/1.1\r\nHost: 192.168.1.50:8765\r\n\r\n", &Ops, Resp, sizeof (Resp));
  assert (strstr (Resp, "HTTP/1.1 204 No Content") != NULL);
  assert (strstr (Resp, "Access-Control-Allow-Origin: *") != NULL);

  /* 4. POST /mcp initialize */
  {
    const char  *Body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}";
    char        Http[512];
    snprintf (Http, sizeof (Http), "POST /mcp HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", strlen (Body), Body);
    Len = RunRawHttp (Http, &Ops, Resp, sizeof (Resp));
    assert (strstr (Resp, "HTTP/1.1 200 OK") != NULL);
    assert (strstr (Resp, "Mcp-Session-Id: rk3576-uefi-session-1") != NULL);
    assert (strstr (Resp, "\"protocolVersion\":\"2025-03-26\"") != NULL);
    assert (strcmp (Ctx.LastMethod, "initialize") == 0);
  }

  /* 5. POST /mcp notifications/initialized -> 202 Accepted */
  {
    const char  *Body = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    char        Http[512];
    snprintf (Http, sizeof (Http), "POST /mcp HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", strlen (Body), Body);
    Len = RunRawHttp (Http, &Ops, Resp, sizeof (Resp));
    assert (strstr (Resp, "HTTP/1.1 202 Accepted") != NULL);
  }

  /* 6. POST /mcp tools/list */
  {
    const char  *Body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}";
    char        Http[512];
    snprintf (Http, sizeof (Http), "POST /mcp HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", strlen (Body), Body);
    Len = RunRawHttp (Http, &Ops, Resp, sizeof (Resp));
    assert (strstr (Resp, "\"uefi_get_system_info\"") != NULL);
    assert (strstr (Resp, "\"uefi_list_boot_options\"") != NULL);
    assert (strstr (Resp, "\"uefi_set_boot_next\"") != NULL);
    assert (strstr (Resp, "\"uefi_list_hii_settings\"") != NULL);
  }

  /* 7. POST /mcp tools/call uefi_get_system_info */
  {
    const char  *Body = "{\"jsonrpc\":\"2.0\",\"id\":\"req-3\",\"method\":\"tools/call\",\"params\":{\"name\":\"uefi_get_system_info\",\"arguments\":{}}}";
    char        Http[512];
    snprintf (Http, sizeof (Http), "POST /mcp HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", strlen (Body), Body);
    Len = RunRawHttp (Http, &Ops, Resp, sizeof (Resp));
    assert (strstr (Resp, "\"id\":\"req-3\"") != NULL);
    assert (strstr (Resp, "DShanPi A1") != NULL);
    assert (strstr (Resp, "\"isError\":false") != NULL);
    assert (strcmp (Ctx.LastTool, "uefi_get_system_info") == 0);
  }

  /* 8. POST /mcp tools/call uefi_set_boot_next */
  {
    const char  *Body = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"uefi_set_boot_next\",\"arguments\":{\"boot_number\":3,\"timeout\":5}}}";
    char        Http[512];
    snprintf (Http, sizeof (Http), "POST /mcp HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", strlen (Body), Body);
    Len = RunRawHttp (Http, &Ops, Resp, sizeof (Resp));
    assert (strstr (Resp, "\"isError\":false") != NULL);
    assert (Ctx.LastBootNext == 3);
    assert (Ctx.LastTimeout == 5);
  }

  /* 9. Unknown tool -> JSON-RPC -32601 */
  {
    const char  *Body = "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"no_such_tool\",\"arguments\":{}}}";
    char        Http[512];
    snprintf (Http, sizeof (Http), "POST /mcp HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", strlen (Body), Body);
    Len = RunRawHttp (Http, &Ops, Resp, sizeof (Resp));
    assert (strstr (Resp, "\"code\":-32601") != NULL);
  }

  printf ("All McpProtocol host tests passed! (activity calls=%d)\n", Ctx.ActivityCalls);
  return 0;
}
