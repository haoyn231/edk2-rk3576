/** @file
 *
 *  Native EDK2 TCP4/HTTP MCP (Model Context Protocol) Server DXE Driver.
 *
 *  Starts automatically once the Boot Manager has connected network devices
 *  (gRockchipEventPlatformBmDevicesConnectedGuid), waits for an IPv4 address
 *  on any NIC, binds a passive EFI_TCP4_PROTOCOL listener on PcdMcpServerPort
 *  (default 8765), and serves standard MCP Streamable HTTP (POST /mcp,
 *  GET /health, OPTIONS /mcp) without blocking boot or the UI.
 *
 *  Publishes ROCKCHIP_MCP_SERVER_PROTOCOL so PocketUiApp and other UEFI
 *  applications can display live status and control the server.
 *
 *  Copyright (c) 2026, edk2-rk3576 contributors.
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/NetLib.h>
#include <Library/PcdLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/Ip4Config2.h>
#include <Protocol/McpServer.h>
#include <Protocol/ServiceBinding.h>
#include <Protocol/SimpleNetwork.h>
#include <Protocol/Tcp4.h>

#include "McpProtocol.h"
#include "McpUefiBackend.h"

#define MCP_TICK_INTERVAL_100NS  (50 * 10000)  // 50 ms
#define MCP_RX_CHUNK_SIZE        2048

typedef enum {
  McpConnIdle = 0,
  McpConnReceiving,
  McpConnSending,
  McpConnClosing
} MCP_CONN_STATE;

typedef struct {
  ROCKCHIP_MCP_SERVER_STATUS       Status;
  MCP_UEFI_BACKEND_CTX             BackendCtx;
  MCP_BACKEND_OPS                  BackendOps;

  EFI_EVENT                        DevicesConnectedEvent;
  EFI_EVENT                        ExitBootServicesEvent;
  EFI_EVENT                        PollTimer;

  EFI_HANDLE                       NicHandle;
  EFI_SERVICE_BINDING_PROTOCOL     *Tcp4Sb;
  EFI_HANDLE                       ListenHandle;
  EFI_TCP4_PROTOCOL                *ListenTcp;
  EFI_TCP4_LISTEN_TOKEN            ListenToken;
  BOOLEAN                          AcceptPending;

  MCP_CONN_STATE                   ConnState;
  EFI_HANDLE                       ClientHandle;
  EFI_TCP4_PROTOCOL                *ClientTcp;

  EFI_TCP4_IO_TOKEN                RxToken;
  EFI_TCP4_RECEIVE_DATA            RxData;
  UINT8                            RxChunk[MCP_RX_CHUNK_SIZE];
  CHAR8                            ReqBuf[MCP_MAX_REQUEST_BYTES];
  UINTN                            ReqLen;

  EFI_TCP4_IO_TOKEN                TxToken;
  EFI_TCP4_TRANSMIT_DATA           TxData;
  CHAR8                            RespBuf[MCP_MAX_RESPONSE_BYTES];
  UINTN                            RespLen;

  EFI_TCP4_CLOSE_TOKEN             CloseToken;
} MCP_SERVER_PRIVATE;

STATIC MCP_SERVER_PRIVATE  mMcp;

STATIC
VOID
McpSetStatusMsg (
  IN CONST CHAR8  *Msg
  )
{
  AsciiStrnCpyS (
    mMcp.Status.StatusMessage,
    sizeof (mMcp.Status.StatusMessage),
    Msg,
    sizeof (mMcp.Status.StatusMessage) - 1
    );
}

STATIC
VOID
McpCloseClientImmediate (
  VOID
  )
{
  if (mMcp.RxToken.CompletionToken.Event != NULL) {
    gBS->CloseEvent (mMcp.RxToken.CompletionToken.Event);
    mMcp.RxToken.CompletionToken.Event = NULL;
  }

  if (mMcp.TxToken.CompletionToken.Event != NULL) {
    gBS->CloseEvent (mMcp.TxToken.CompletionToken.Event);
    mMcp.TxToken.CompletionToken.Event = NULL;
  }

  if (mMcp.CloseToken.CompletionToken.Event != NULL) {
    gBS->CloseEvent (mMcp.CloseToken.CompletionToken.Event);
    mMcp.CloseToken.CompletionToken.Event = NULL;
  }

  if ((mMcp.ClientTcp != NULL) && (mMcp.ClientHandle != NULL)) {
    mMcp.ClientTcp->Configure (mMcp.ClientTcp, NULL);
    gBS->CloseProtocol (
           mMcp.ClientHandle,
           &gEfiTcp4ProtocolGuid,
           gImageHandle,
           mMcp.NicHandle
           );
  }

  if ((mMcp.Tcp4Sb != NULL) && (mMcp.ClientHandle != NULL)) {
    mMcp.Tcp4Sb->DestroyChild (mMcp.Tcp4Sb, mMcp.ClientHandle);
  }

  mMcp.ClientTcp                = NULL;
  mMcp.ClientHandle             = NULL;
  mMcp.ConnState                = McpConnIdle;
  mMcp.ReqLen                   = 0;
  mMcp.RespLen                  = 0;
  mMcp.Status.ActiveConnections = 0;
}

STATIC
VOID
McpStopListener (
  VOID
  )
{
  McpCloseClientImmediate ();

  if (mMcp.ListenToken.CompletionToken.Event != NULL) {
    gBS->CloseEvent (mMcp.ListenToken.CompletionToken.Event);
    mMcp.ListenToken.CompletionToken.Event = NULL;
  }

  if ((mMcp.ListenTcp != NULL) && (mMcp.ListenHandle != NULL)) {
    mMcp.ListenTcp->Configure (mMcp.ListenTcp, NULL);
    gBS->CloseProtocol (
           mMcp.ListenHandle,
           &gEfiTcp4ProtocolGuid,
           gImageHandle,
           mMcp.NicHandle
           );
  }

  if ((mMcp.Tcp4Sb != NULL) && (mMcp.ListenHandle != NULL)) {
    mMcp.Tcp4Sb->DestroyChild (mMcp.Tcp4Sb, mMcp.ListenHandle);
  }

  mMcp.ListenTcp     = NULL;
  mMcp.ListenHandle  = NULL;
  mMcp.Tcp4Sb        = NULL;
  mMcp.NicHandle     = NULL;
  mMcp.AcceptPending = FALSE;
  mMcp.Status.HasIpv4 = FALSE;
  ZeroMem (mMcp.Status.Ipv4Address, sizeof (mMcp.Status.Ipv4Address));
}

STATIC
VOID
EFIAPI
McpNoopNotify (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  (VOID)Event;
  (VOID)Context;
}

STATIC
EFI_STATUS
McpQueueAccept (
  VOID
  )
{
  EFI_STATUS  Status;

  if ((mMcp.ListenTcp == NULL) || mMcp.AcceptPending) {
    return EFI_SUCCESS;
  }

  ZeroMem (&mMcp.ListenToken, sizeof (mMcp.ListenToken));
  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  McpNoopNotify,
                  NULL,
                  &mMcp.ListenToken.CompletionToken.Event
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mMcp.ListenToken.CompletionToken.Status = EFI_NOT_READY;
  Status = mMcp.ListenTcp->Accept (mMcp.ListenTcp, &mMcp.ListenToken);
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (mMcp.ListenToken.CompletionToken.Event);
    mMcp.ListenToken.CompletionToken.Event = NULL;
    return Status;
  }

  mMcp.AcceptPending = TRUE;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
McpQueueReceive (
  VOID
  )
{
  EFI_STATUS  Status;

  if (mMcp.ClientTcp == NULL) {
    return EFI_NOT_READY;
  }

  if (mMcp.RxToken.CompletionToken.Event != NULL) {
    gBS->CloseEvent (mMcp.RxToken.CompletionToken.Event);
    mMcp.RxToken.CompletionToken.Event = NULL;
  }

  ZeroMem (&mMcp.RxToken, sizeof (mMcp.RxToken));
  ZeroMem (&mMcp.RxData, sizeof (mMcp.RxData));

  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  McpNoopNotify,
                  NULL,
                  &mMcp.RxToken.CompletionToken.Event
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mMcp.RxData.DataLength                     = MCP_RX_CHUNK_SIZE;
  mMcp.RxData.FragmentCount                  = 1;
  mMcp.RxData.FragmentTable[0].FragmentLength = MCP_RX_CHUNK_SIZE;
  mMcp.RxData.FragmentTable[0].FragmentBuffer = mMcp.RxChunk;

  mMcp.RxToken.CompletionToken.Status = EFI_NOT_READY;
  mMcp.RxToken.Packet.RxData          = &mMcp.RxData;

  Status = mMcp.ClientTcp->Receive (mMcp.ClientTcp, &mMcp.RxToken);
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (mMcp.RxToken.CompletionToken.Event);
    mMcp.RxToken.CompletionToken.Event = NULL;
    return Status;
  }

  mMcp.ConnState = McpConnReceiving;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
McpQueueTransmit (
  VOID
  )
{
  EFI_STATUS  Status;

  if ((mMcp.ClientTcp == NULL) || (mMcp.RespLen == 0)) {
    return EFI_INVALID_PARAMETER;
  }

  if (mMcp.TxToken.CompletionToken.Event != NULL) {
    gBS->CloseEvent (mMcp.TxToken.CompletionToken.Event);
    mMcp.TxToken.CompletionToken.Event = NULL;
  }

  ZeroMem (&mMcp.TxToken, sizeof (mMcp.TxToken));
  ZeroMem (&mMcp.TxData, sizeof (mMcp.TxData));

  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  McpNoopNotify,
                  NULL,
                  &mMcp.TxToken.CompletionToken.Event
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mMcp.TxData.Push                           = TRUE;
  mMcp.TxData.Urgent                         = FALSE;
  mMcp.TxData.DataLength                     = (UINT32)mMcp.RespLen;
  mMcp.TxData.FragmentCount                  = 1;
  mMcp.TxData.FragmentTable[0].FragmentLength = (UINT32)mMcp.RespLen;
  mMcp.TxData.FragmentTable[0].FragmentBuffer = mMcp.RespBuf;

  mMcp.TxToken.CompletionToken.Status = EFI_NOT_READY;
  mMcp.TxToken.Packet.TxData          = &mMcp.TxData;

  Status = mMcp.ClientTcp->Transmit (mMcp.ClientTcp, &mMcp.TxToken);
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (mMcp.TxToken.CompletionToken.Event);
    mMcp.TxToken.CompletionToken.Event = NULL;
    return Status;
  }

  mMcp.ConnState = McpConnSending;
  return EFI_SUCCESS;
}

STATIC
BOOLEAN
McpFindConfiguredNic (
  OUT EFI_HANDLE        *OutNic,
  OUT EFI_IPv4_ADDRESS  *OutIp,
  OUT EFI_IPv4_ADDRESS  *OutMask
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  *Handles = NULL;
  UINTN       Count    = 0;
  UINTN       Index;

  Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &gEfiTcp4ServiceBindingProtocolGuid,
                  NULL,
                  &Count,
                  &Handles
                  );
  if (EFI_ERROR (Status) || (Count == 0)) {
    return FALSE;
  }

  for (Index = 0; Index < Count; Index++) {
    EFI_IP4_CONFIG2_PROTOCOL        *Ip4Cfg = NULL;
    EFI_IP4_CONFIG2_INTERFACE_INFO  *Info   = NULL;
    UINTN                           InfoSize = 0;

    if (EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiIp4Config2ProtocolGuid, (VOID **)&Ip4Cfg))) {
      continue;
    }

    Status = Ip4Cfg->GetData (Ip4Cfg, Ip4Config2DataTypeInterfaceInfo, &InfoSize, NULL);
    if ((Status != EFI_BUFFER_TOO_SMALL) || (InfoSize == 0)) {
      continue;
    }

    Info = AllocatePool (InfoSize);
    if (Info == NULL) {
      continue;
    }

    Status = Ip4Cfg->GetData (Ip4Cfg, Ip4Config2DataTypeInterfaceInfo, &InfoSize, Info);
    if (!EFI_ERROR (Status) && !IP4_IS_UNSPECIFIED (EFI_NTOHL (Info->StationAddress))) {
      *OutNic  = Handles[Index];
      *OutIp   = Info->StationAddress;
      *OutMask = Info->SubnetMask;
      FreePool (Info);
      FreePool (Handles);
      return TRUE;
    }

    FreePool (Info);
  }

  FreePool (Handles);
  return FALSE;
}

STATIC
EFI_STATUS
McpTryStartListener (
  VOID
  )
{
  EFI_HANDLE            NicHandle = NULL;
  EFI_IPv4_ADDRESS      IpAddr;
  EFI_IPv4_ADDRESS      NetMask;
  EFI_TCP4_CONFIG_DATA  Cfg;
  EFI_STATUS            Status;
  CHAR8                 Msg[128];

  if (!McpFindConfiguredNic (&NicHandle, &IpAddr, &NetMask)) {
    mMcp.Status.State = McpServerStateWaitingIp;
    McpSetStatusMsg ("Waiting for NIC IPv4 address (DHCP/static)");
    return EFI_NOT_READY;
  }

  Status = gBS->HandleProtocol (
                  NicHandle,
                  &gEfiTcp4ServiceBindingProtocolGuid,
                  (VOID **)&mMcp.Tcp4Sb
                  );
  if (EFI_ERROR (Status) || (mMcp.Tcp4Sb == NULL)) {
    mMcp.Status.State = McpServerStateError;
    McpSetStatusMsg ("TCP4 ServiceBinding unavailable");
    return Status;
  }

  mMcp.NicHandle    = NicHandle;
  mMcp.ListenHandle = NULL;
  Status = mMcp.Tcp4Sb->CreateChild (mMcp.Tcp4Sb, &mMcp.ListenHandle);
  if (EFI_ERROR (Status)) {
    mMcp.Status.State = McpServerStateError;
    McpSetStatusMsg ("TCP4 CreateChild failed");
    mMcp.Tcp4Sb = NULL;
    return Status;
  }

  Status = gBS->OpenProtocol (
                  mMcp.ListenHandle,
                  &gEfiTcp4ProtocolGuid,
                  (VOID **)&mMcp.ListenTcp,
                  gImageHandle,
                  NicHandle,
                  EFI_OPEN_PROTOCOL_BY_DRIVER
                  );
  if (EFI_ERROR (Status)) {
    mMcp.Tcp4Sb->DestroyChild (mMcp.Tcp4Sb, mMcp.ListenHandle);
    mMcp.ListenHandle = NULL;
    mMcp.Tcp4Sb       = NULL;
    mMcp.Status.State = McpServerStateError;
    McpSetStatusMsg ("TCP4 OpenProtocol failed");
    return Status;
  }

  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.TypeOfService                       = 0;
  Cfg.TimeToLive                          = 64;
  Cfg.AccessPoint.UseDefaultAddress       = TRUE;
  Cfg.AccessPoint.StationAddress          = IpAddr;
  Cfg.AccessPoint.SubnetMask              = NetMask;
  Cfg.AccessPoint.StationPort             = mMcp.Status.Port;
  Cfg.AccessPoint.ActiveFlag              = FALSE;
  Cfg.ControlOption                       = NULL;

  Status = mMcp.ListenTcp->Configure (mMcp.ListenTcp, &Cfg);
  if (EFI_ERROR (Status)) {
    McpStopListener ();
    mMcp.Status.State = McpServerStateError;
    McpSetStatusMsg ("TCP4 Configure(listen) failed");
    return Status;
  }

  Status = McpQueueAccept ();
  if (EFI_ERROR (Status)) {
    McpStopListener ();
    mMcp.Status.State = McpServerStateError;
    McpSetStatusMsg ("TCP4 Accept failed");
    return Status;
  }

  mMcp.Status.HasIpv4 = TRUE;
  CopyMem (mMcp.Status.Ipv4Address, IpAddr.Addr, 4);
  mMcp.Status.State = McpServerStateListening;
  AsciiSPrint (
    Msg,
    sizeof (Msg),
    "Listening on http://%u.%u.%u.%u:%u/mcp",
    IpAddr.Addr[0],
    IpAddr.Addr[1],
    IpAddr.Addr[2],
    IpAddr.Addr[3],
    mMcp.Status.Port
    );
  McpSetStatusMsg (Msg);
  DEBUG ((DEBUG_INFO, "McpServerDxe: %a\n", Msg));
  return EFI_SUCCESS;
}

STATIC
VOID
EFIAPI
McpPollTimerCallback (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_STATUS  Status;

  (VOID)Event;
  (VOID)Context;

  if (!mMcp.Status.Enabled) {
    return;
  }

  if (mMcp.ListenTcp == NULL) {
    McpTryStartListener ();
    return;
  }

  mMcp.ListenTcp->Poll (mMcp.ListenTcp);
  if (mMcp.ClientTcp != NULL) {
    mMcp.ClientTcp->Poll (mMcp.ClientTcp);
  }

  /* 1. Check pending Accept */
  if (mMcp.AcceptPending && (mMcp.ListenToken.CompletionToken.Status != EFI_NOT_READY)) {
    EFI_STATUS  AcceptStatus = mMcp.ListenToken.CompletionToken.Status;
    EFI_HANDLE  NewChild     = mMcp.ListenToken.NewChildHandle;

    gBS->CloseEvent (mMcp.ListenToken.CompletionToken.Event);
    mMcp.ListenToken.CompletionToken.Event = NULL;
    mMcp.AcceptPending                     = FALSE;

    if (!EFI_ERROR (AcceptStatus) && (NewChild != NULL)) {
      if (mMcp.ConnState != McpConnIdle) {
        /* Only one active client at a time; drop overlapping connection cleanly. */
        mMcp.Tcp4Sb->DestroyChild (mMcp.Tcp4Sb, NewChild);
      } else {
        Status = gBS->OpenProtocol (
                        NewChild,
                        &gEfiTcp4ProtocolGuid,
                        (VOID **)&mMcp.ClientTcp,
                        gImageHandle,
                        mMcp.NicHandle,
                        EFI_OPEN_PROTOCOL_BY_DRIVER
                        );
        if (!EFI_ERROR (Status) && (mMcp.ClientTcp != NULL)) {
          mMcp.ClientHandle             = NewChild;
          mMcp.ReqLen                   = 0;
          mMcp.Status.ActiveConnections = 1;
          if (EFI_ERROR (McpQueueReceive ())) {
            McpCloseClientImmediate ();
          }
        } else {
          mMcp.Tcp4Sb->DestroyChild (mMcp.Tcp4Sb, NewChild);
        }
      }
    }

    McpQueueAccept ();
  }

  /* 2. Check active client receive */
  if ((mMcp.ConnState == McpConnReceiving) && (mMcp.RxToken.CompletionToken.Status != EFI_NOT_READY)) {
    EFI_STATUS  RxStatus = mMcp.RxToken.CompletionToken.Status;
    UINT32      Got      = mMcp.RxData.FragmentTable[0].FragmentLength;

    if (EFI_ERROR (RxStatus) || (Got == 0)) {
      McpCloseClientImmediate ();
      return;
    }

    if (mMcp.ReqLen + Got > sizeof (mMcp.ReqBuf)) {
      McpCloseClientImmediate ();
      return;
    }

    CopyMem (mMcp.ReqBuf + mMcp.ReqLen, mMcp.RxChunk, Got);
    mMcp.ReqLen += Got;

    MCP_HTTP_REQUEST      Req;
    MCP_HTTP_PARSE_STATE  ParseState = McpHttpParseRequest (mMcp.ReqBuf, mMcp.ReqLen, &Req);
    if (ParseState == McpHttpIncomplete) {
      if (EFI_ERROR (McpQueueReceive ())) {
        McpCloseClientImmediate ();
      }
    } else if (ParseState == McpHttpBadRequest) {
      const char  *Bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      mMcp.RespLen = AsciiStrLen (Bad);
      CopyMem (mMcp.RespBuf, Bad, mMcp.RespLen);
      if (EFI_ERROR (McpQueueTransmit ())) {
        McpCloseClientImmediate ();
      }
    } else {
      mMcp.RespLen = McpHandleHttpRequest (&Req, &mMcp.BackendOps, mMcp.RespBuf, sizeof (mMcp.RespBuf));
      if ((mMcp.RespLen == 0) || EFI_ERROR (McpQueueTransmit ())) {
        McpCloseClientImmediate ();
      }
    }
  }

  /* 3. Check active client transmit */
  if ((mMcp.ConnState == McpConnSending) && (mMcp.TxToken.CompletionToken.Status != EFI_NOT_READY)) {
    McpCloseClientImmediate ();
  }
}

STATIC
VOID
EFIAPI
McpOnDevicesConnected (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  (VOID)Event;
  (VOID)Context;

  if (!mMcp.Status.Enabled) {
    return;
  }

  DEBUG ((DEBUG_INFO, "McpServerDxe: devices connected, starting poll timer on port %u\n", mMcp.Status.Port));
  mMcp.Status.State = McpServerStateWaitingNic;
  McpSetStatusMsg ("Starting MCP HTTP server...");

  if (mMcp.PollTimer != NULL) {
    gBS->SetTimer (mMcp.PollTimer, TimerPeriodic, MCP_TICK_INTERVAL_100NS);
  }
}

STATIC
VOID
EFIAPI
McpOnExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  (VOID)Event;
  (VOID)Context;

  if (mMcp.PollTimer != NULL) {
    gBS->SetTimer (mMcp.PollTimer, TimerCancel, 0);
  }

  mMcp.Status.Enabled = FALSE;
  mMcp.Status.State   = McpServerStateStopped;
}

/* ---- ROCKCHIP_MCP_SERVER_PROTOCOL implementation ---- */

STATIC
EFI_STATUS
EFIAPI
McpProtoGetStatus (
  IN  ROCKCHIP_MCP_SERVER_PROTOCOL  *This,
  OUT ROCKCHIP_MCP_SERVER_STATUS    *Status
  )
{
  (VOID)This;
  if (Status == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  CopyMem (Status, &mMcp.Status, sizeof (*Status));
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
McpProtoSetEnabled (
  IN ROCKCHIP_MCP_SERVER_PROTOCOL  *This,
  IN BOOLEAN                       Enabled
  )
{
  (VOID)This;

  mMcp.Status.Enabled = Enabled;
  if (!Enabled) {
    if (mMcp.PollTimer != NULL) {
      gBS->SetTimer (mMcp.PollTimer, TimerCancel, 0);
    }

    McpStopListener ();
    mMcp.Status.State = McpServerStateStopped;
    McpSetStatusMsg ("Stopped by user");
  } else {
    mMcp.Status.State = McpServerStateWaitingIp;
    McpSetStatusMsg ("Starting MCP HTTP server...");
    if (mMcp.PollTimer != NULL) {
      gBS->SetTimer (mMcp.PollTimer, TimerPeriodic, MCP_TICK_INTERVAL_100NS);
    }
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
McpProtoRestart (
  IN ROCKCHIP_MCP_SERVER_PROTOCOL  *This
  )
{
  McpProtoSetEnabled (This, FALSE);
  return McpProtoSetEnabled (This, TRUE);
}

STATIC ROCKCHIP_MCP_SERVER_PROTOCOL  mMcpProtocol = {
  ROCKCHIP_MCP_SERVER_PROTOCOL_REVISION,
  McpProtoGetStatus,
  McpProtoSetEnabled,
  McpProtoRestart
};

EFI_STATUS
EFIAPI
McpServerDxeEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;

  (VOID)SystemTable;

  ZeroMem (&mMcp, sizeof (mMcp));
  mMcp.Status.Revision = ROCKCHIP_MCP_SERVER_PROTOCOL_REVISION;
  mMcp.Status.Enabled  = PcdGetBool (PcdMcpServerEnable);
  mMcp.Status.Port     = PcdGet16 (PcdMcpServerPort);
  if (mMcp.Status.Port == 0) {
    mMcp.Status.Port = 8765;
  }

  mMcp.Status.State = mMcp.Status.Enabled ? McpServerStateWaitingNic : McpServerStateStopped;
  McpSetStatusMsg (mMcp.Status.Enabled ? "Waiting for network devices" : "Disabled");

  mMcp.BackendCtx.Status = &mMcp.Status;
  McpInitUefiBackendOps (&mMcp.BackendOps, &mMcp.BackendCtx);

  Status = gBS->CreateEvent (
                  EVT_TIMER | EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  McpPollTimerCallback,
                  NULL,
                  &mMcp.PollTimer
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  McpOnDevicesConnected,
                  NULL,
                  &gRockchipEventPlatformBmDevicesConnectedGuid,
                  &mMcp.DevicesConnectedEvent
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_NOTIFY,
                  McpOnExitBootServices,
                  NULL,
                  &gEfiEventExitBootServicesGuid,
                  &mMcp.ExitBootServicesEvent
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = gBS->InstallMultipleProtocolInterfaces (
                  &ImageHandle,
                  &gRockchipMcpServerProtocolGuid,
                  &mMcpProtocol,
                  NULL
                  );
  if (!EFI_ERROR (Status) && mMcp.Status.Enabled && (mMcp.PollTimer != NULL)) {
    // Also arm the poll timer immediately so McpServerDxe works when loaded
    // manually (e.g. UEFI Shell / QEMU AAVMF) without waiting for platform BM.
    gBS->SetTimer (mMcp.PollTimer, TimerPeriodic, MCP_TICK_INTERVAL_100NS);
  }
  return Status;
}
