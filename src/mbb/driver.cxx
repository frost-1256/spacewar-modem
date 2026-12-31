// SPDX-License-Identifier: MIT
//
// EpiMbb.sys — Independent Open-Source Windows 11 ARM64 MBBCx 1.0 + NetAdapterCx 2.2
// mobile broadband driver for Nothing Phone (1) "spacewar" (SM7325 / Snapdragon X53).
//
// Supports BOTH:
//   - ROOT\EPIMBB : standalone root-enumerated devnode for live control-plane verification
//                   (Settings -> Cellular, Taskbar Cellular icon, IMEI, SIM1/SIM2, signal bars)
//   - IPAB\EPIMBB : child devnode enumerated by future EpiIpa.sys for full QMAPv5 data plane
//
// Safety invariants:
//   - ZERO floating-point instructions (pure integer RSRP->RSSI mapping).
//   - ALL \Device\IPC I/O executes on a PASSIVE_LEVEL WDFWORKITEM with finite timeouts.
//   - Strict bounds checking on every MBIM fragment, OL pair, and QMI TLV.
//   - Optional EpiIpa data binding: when unattached, TX packets drop cleanly with counters.

#include <ntddk.h>
#include <initguid.h>
#include <wdmguid.h>
#include <wdf.h>
#include <netadaptercx.h>
#include <mbbcx.h>
#include <stdint.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"
#include "../common/mbim_qmi_map.hxx"
#include "ipcr_km.hxx"
#include "mbb_datapath.hxx"

// Minimal kernel placement-new (zero heap allocation, zero exceptions).
inline void* __cdecl operator new(size_t, void* p) noexcept { return p; }
inline void __cdecl operator delete(void*, void*) noexcept {}

namespace {

using namespace epi::modem;
using namespace epi::modem::mbb;

constexpr size_t kInFragQueueDepth = 16u;
constexpr size_t kOutFragQueueDepth = 16u;
constexpr size_t kFragSlotBytes = mbim_map::kMaxControlTransfer;
constexpr ULONG  kPollIntervalActiveMs = 3000u;
constexpr ULONG  kPollIntervalIdleMs   = 15000u;
constexpr ULONG  kPollBackoffThreshold = 5u;

struct FRAG_SLOT {
    uint32_t Length;
    uint8_t Data[kFragSlotBytes];
};

struct MBB_RUNTIME {
    IpcrKmClient Ipcr;
    mbim_map::MbimQmiEngine Engine;
    mbim_map::MbimFragmentReassembler Reassembler;

    uint8_t ResponseScratch[mbim_map::kMaxAssembledMbimSize];
    FRAG_SLOT InQueue[kInFragQueueDepth];
    FRAG_SLOT OutQueue[kOutFragQueueDepth];

    explicit MBB_RUNTIME() noexcept : Ipcr(), Engine(Ipcr, mbim_map::kMbimExVersion20) {}
};

struct DEVICE_CONTEXT {
    WDFDEVICE Device;
    WDFSPINLOCK QueueLock;
    WDFWORKITEM WorkItem;
    WDFTIMER PollTimer;
    BOOLEAN Stopping;
    BOOLEAN HwPrepared;
    BOOLEAN InD0;
    BOOLEAN DrainActive;
    BOOLEAN PollPending;
    BOOLEAN WmsPending;
    ULONG   IdlePollStreak;

    // NonPagedPool-allocated engine + fragment queues (keeps DEVICE_CONTEXT tiny).
    MBB_RUNTIME* Rt;

    uint32_t InHead;
    uint32_t InTail;
    uint32_t InCount;

    uint32_t OutHead;
    uint32_t OutTail;
    uint32_t OutCount;
    ULONG    CmdCount;

    // Registered NetAdapterCx adapters indexed by MBBCx SessionId (0..10).
    NETADAPTER Adapters[mbim_map::kMaxSessions];

    // Dynamic EpiIpa direct-call interface binding (GUID_DEVINTERFACE_EPIIPA).
    WDFWAITLOCK           IpaBindLock;
    PVOID                 IpaNotifyHandle;
    PFILE_OBJECT          IpaFileObj;
    EPIIPA_DATA_INTERFACE IpaIface;
    BOOLEAN               IpaBound;
    EPIMBB_IPA_BINDING    IpaBinding;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEVICE_CONTEXT, GetDeviceCtx)

static void WriteDiagDword(_In_ PCWSTR name, _In_ ULONG val) noexcept {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    WDFKEY paramsKey = nullptr;
    if (!NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfGetDriver(), KEY_WRITE, WDF_NO_OBJECT_ATTRIBUTES, &paramsKey))) {
        return;
    }
    UNICODE_STRING uName{};
    RtlInitUnicodeString(&uName, name);
    (void)WdfRegistryAssignULong(paramsKey, &uName, val);
    WdfRegistryClose(paramsKey);
}

static VOID OnIpaDlPacket(_In_opt_ PVOID cbCtx, _In_ uint8_t muxId,
                          _In_reads_bytes_(ipLen) const uint8_t* ipBuf,
                          _In_ uint32_t ipLen, _In_ BOOLEAN csumValid) {
    UNREFERENCED_PARAMETER(csumValid);
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(cbCtx);
    if (!ctx || !ipBuf || ipLen == 0u) return;
    if (muxId < mbim_map::kQmapMuxIdBase) return;
    const uint32_t sid = static_cast<uint32_t>(muxId - mbim_map::kQmapMuxIdBase);
    if (sid >= mbim_map::kMaxSessions) return;

    WdfSpinLockAcquire(ctx->QueueLock);
    NETADAPTER adapter = ctx->Adapters[sid];
    if (adapter && !ctx->Stopping) {
        (void)AdapterEnqueueRxIp(GetAdapterCtx(adapter), ipBuf, ipLen);
    }
    WdfSpinLockRelease(ctx->QueueLock);
}

static VOID OnIpaCtrlPacket(_In_opt_ PVOID cbCtx, _In_ uint8_t muxId, _In_ uint8_t cmdName,
                            _In_ uint8_t cmdType, _In_ uint32_t txnId) {
    UNREFERENCED_PARAMETER(cbCtx);
    UNREFERENCED_PARAMETER(muxId);
    UNREFERENCED_PARAMETER(cmdName);
    UNREFERENCED_PARAMETER(cmdType);
    UNREFERENCED_PARAMETER(txnId);
}

static void SetAdaptersIpaBinding(_Inout_ DEVICE_CONTEXT* ctx, _In_ const EPIMBB_IPA_BINDING& binding) noexcept {
    WdfSpinLockAcquire(ctx->QueueLock);
    ctx->IpaBinding = binding;
    for (uint32_t i = 0; i < mbim_map::kMaxSessions; ++i) {
        NETADAPTER adapter = ctx->Adapters[i];
        if (!adapter) continue;
        EPIMBB_ADAPTER_CTX* actx = GetAdapterCtx(adapter);
        KIRQL irql = PASSIVE_LEVEL;
        KeAcquireSpinLock(&actx->IpaLock, &irql);
        actx->Ipa = binding;
        KeReleaseSpinLock(&actx->IpaLock, irql);
    }
    WdfSpinLockRelease(ctx->QueueLock);
}

static NTSTATUS QueryEpiIpaDataInterface(_In_ PDEVICE_OBJECT devObj,
                                         _Out_ EPIIPA_DATA_INTERFACE* out) noexcept {
    RtlZeroMemory(out, sizeof(*out));
    KEVENT done{};
    IO_STATUS_BLOCK iosb{};
    KeInitializeEvent(&done, NotificationEvent, FALSE);
    PIRP irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, devObj, nullptr, 0, nullptr, &done, &iosb);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;
    irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
    PIO_STACK_LOCATION next = IoGetNextIrpStackLocation(irp);
    next->MajorFunction = IRP_MJ_PNP;
    next->MinorFunction = IRP_MN_QUERY_INTERFACE;
    next->Parameters.QueryInterface.InterfaceType = &GUID_EPIIPA_DATA_INTERFACE;
    next->Parameters.QueryInterface.Size = sizeof(*out);
    next->Parameters.QueryInterface.Version = EPIIPA_DATA_IFACE_VER;
    next->Parameters.QueryInterface.Interface = reinterpret_cast<PINTERFACE>(out);
    next->Parameters.QueryInterface.InterfaceSpecificData = nullptr;
    NTSTATUS st = IoCallDriver(devObj, irp);
    if (st == STATUS_PENDING) {
        (void)KeWaitForSingleObject(&done, Executive, KernelMode, FALSE, nullptr);
        st = iosb.Status;
    }
    return st;
}

static void BindIpaInterface(_Inout_ DEVICE_CONTEXT* ctx, _In_ PUNICODE_STRING symLink) noexcept {
    if (!ctx || !symLink || !symLink->Buffer || symLink->Length == 0) return;

    WdfWaitLockAcquire(ctx->IpaBindLock, nullptr);
    if (ctx->IpaBound) {
        WdfWaitLockRelease(ctx->IpaBindLock);
        return;
    }

    PFILE_OBJECT fileObj = nullptr;
    PDEVICE_OBJECT devObj = nullptr;
    NTSTATUS st = IoGetDeviceObjectPointer(symLink, FILE_READ_ATTRIBUTES, &fileObj, &devObj);
    if (!NT_SUCCESS(st) || !devObj) {
        WriteDiagDword(L"IpaBindSt", static_cast<ULONG>(st));
        WdfWaitLockRelease(ctx->IpaBindLock);
        return;
    }

    EPIIPA_DATA_INTERFACE iface{};
    st = QueryEpiIpaDataInterface(devObj, &iface);
    if (!NT_SUCCESS(st) || iface.Magic != EPIIPA_DATA_IFACE_MAGIC ||
        iface.InterfaceHeader.Size != sizeof(iface) ||
        iface.InterfaceHeader.Version != EPIIPA_DATA_IFACE_VER ||
        !iface.SubmitUlPacket || !iface.RegisterDlCallback) {
        if (NT_SUCCESS(st) && iface.InterfaceHeader.InterfaceDereference) {
            iface.InterfaceHeader.InterfaceDereference(iface.InterfaceHeader.Context);
        }
        ObDereferenceObject(fileObj);
        WriteDiagDword(L"IpaBindSt", NT_SUCCESS(st) ? static_cast<ULONG>(STATUS_REVISION_MISMATCH)
                                                    : static_cast<ULONG>(st));
        WdfWaitLockRelease(ctx->IpaBindLock);
        return;
    }

    (void)iface.RegisterDlCallback(iface.InterfaceHeader.Context, OnIpaDlPacket, ctx);
    if (iface.RegisterCtrlCallback) {
        (void)iface.RegisterCtrlCallback(iface.InterfaceHeader.Context, OnIpaCtrlPacket, ctx);
    }

    ctx->IpaFileObj = fileObj;
    ctx->IpaIface = iface;
    ctx->IpaBound = TRUE;

    EPIMBB_IPA_BINDING binding{};
    binding.Context = iface.InterfaceHeader.Context;
    binding.SubmitUlPacket = iface.SubmitUlPacket;
    SetAdaptersIpaBinding(ctx, binding);
    WriteDiagDword(L"IpaBindSt", static_cast<ULONG>(STATUS_SUCCESS));
    WriteDiagDword(L"IpaBound", 1u);
    WdfWaitLockRelease(ctx->IpaBindLock);
}

static void UnbindIpaInterface(_Inout_ DEVICE_CONTEXT* ctx) noexcept {
    if (!ctx) return;

    WdfWaitLockAcquire(ctx->IpaBindLock, nullptr);
    if (!ctx->IpaBound) {
        WdfWaitLockRelease(ctx->IpaBindLock);
        return;
    }
    EPIIPA_DATA_INTERFACE localIface = ctx->IpaIface;
    PFILE_OBJECT localFile = ctx->IpaFileObj;
    ctx->IpaBound = FALSE;
    RtlZeroMemory(&ctx->IpaIface, sizeof(ctx->IpaIface));
    ctx->IpaFileObj = nullptr;
    WdfWaitLockRelease(ctx->IpaBindLock);

    EPIMBB_IPA_BINDING empty{};
    SetAdaptersIpaBinding(ctx, empty);

    if (localIface.RegisterDlCallback) {
        (void)localIface.RegisterDlCallback(localIface.InterfaceHeader.Context, nullptr, nullptr);
    }
    if (localIface.RegisterCtrlCallback) {
        (void)localIface.RegisterCtrlCallback(localIface.InterfaceHeader.Context, nullptr, nullptr);
    }
    if (localIface.InterfaceHeader.InterfaceDereference) {
        localIface.InterfaceHeader.InterfaceDereference(localIface.InterfaceHeader.Context);
    }
    if (localFile) {
        ObDereferenceObject(localFile);
    }
    WriteDiagDword(L"IpaBound", 0u);
}

static NTSTATUS EvtIpaInterfaceChange(_In_ PVOID notificationStruct, _Inout_opt_ PVOID context) {
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(context);
    auto* note = static_cast<DEVICE_INTERFACE_CHANGE_NOTIFICATION*>(notificationStruct);
    if (!ctx || !note) return STATUS_SUCCESS;

    if (IsEqualGUID(note->Event, GUID_DEVICE_INTERFACE_ARRIVAL)) {
        BindIpaInterface(ctx, note->SymbolicLinkName);
    } else if (IsEqualGUID(note->Event, GUID_DEVICE_INTERFACE_REMOVAL)) {
        UnbindIpaInterface(ctx);
    }
    return STATUS_SUCCESS;
}

static void OnSessionStateChanged(_In_opt_ void* ctxPtr, uint32_t sessionId, bool active,
                                  uint64_t ulBps, uint64_t dlBps, uint32_t mtu) noexcept {
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(ctxPtr);
    if (!ctx || sessionId >= mbim_map::kMaxSessions) return;

    if (active && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        WdfWaitLockAcquire(ctx->IpaBindLock, nullptr);
        if (ctx->IpaBound && ctx->IpaIface.GetDataState && ctx->IpaIface.StartData) {
            EPIIPA_DATA_STATE ds{};
            if (NT_SUCCESS(ctx->IpaIface.GetDataState(ctx->IpaIface.InterfaceHeader.Context, &ds)) &&
                ds.fwAuthenticated != 0U && ds.dataPathActive == 0U) {
                const NTSTATUS st = ctx->IpaIface.StartData(ctx->IpaIface.InterfaceHeader.Context);
                WriteDiagDword(L"IpaStartSt", static_cast<ULONG>(st));
            }
        }
        WdfWaitLockRelease(ctx->IpaBindLock);
    }

    WdfSpinLockAcquire(ctx->QueueLock);
    NETADAPTER adapter = ctx->Adapters[sessionId];
    WdfSpinLockRelease(ctx->QueueLock);
    if (!adapter) return;

    EPIMBB_ADAPTER_CTX* actx = GetAdapterCtx(adapter);
    actx->LinkUp = active ? TRUE : FALSE;

    NET_ADAPTER_LINK_STATE state{};
    if (active) {
        // NOTE: Do NOT call NetAdapterSetLinkLayerMtuSize() here after NetAdapterStart():
        // changing the NetAdapterCx link-layer MTU triggers a full miniport restart, causing
        // WwanSvc to immediately abort/deactivate the newly activated session! WwanSvc applies
        // the per-family carrier MTU (e.g. 1358) directly from MBIM_CID_IP_CONFIGURATION.
        (void)mtu;
        NET_ADAPTER_LINK_STATE_INIT(&state, dlBps ? dlBps : 300000000ULL,
                                    MediaConnectStateConnected, MediaDuplexStateFull,
                                    NetAdapterPauseFunctionTypeUnsupported,
                                    NetAdapterAutoNegotiationFlagNone);
        state.TxLinkSpeed = ulBps ? ulBps : 50000000ULL;
        state.RxLinkSpeed = dlBps ? dlBps : 300000000ULL;
    } else {
        NET_ADAPTER_LINK_STATE_INIT_DISCONNECTED(&state);
    }
    NetAdapterSetLinkState(adapter, &state);
}

static void EnqueueOutgoingFragment(_Inout_ DEVICE_CONTEXT* ctx,
                                    _In_reads_bytes_(len) const uint8_t* data,
                                    size_t len) noexcept {
    if (!ctx->Rt || !data || len == 0u || len > kFragSlotBytes) return;

    bool notify = false;
    WdfSpinLockAcquire(ctx->QueueLock);
    if (!ctx->Stopping && ctx->OutCount < kOutFragQueueDepth) {
        FRAG_SLOT& slot = ctx->Rt->OutQueue[ctx->OutTail];
        slot.Length = static_cast<uint32_t>(len);
        memcpy(slot.Data, data, len);
        ctx->OutTail = static_cast<uint32_t>((ctx->OutTail + 1u) % kOutFragQueueDepth);
        ++ctx->OutCount;
        notify = true;
    }
    WdfSpinLockRelease(ctx->QueueLock);

    if (notify) {
        MbbDeviceResponseAvailable(ctx->Device);
    }
}

static void DrainPendingIndications(_In_ DEVICE_CONTEXT* ctx) noexcept {
    if (!ctx || !ctx->Rt) return;
    for (unsigned indIdx = 0u; indIdx < 24u && ctx->Rt->Engine.HasPendingIndication(); ++indIdx) {
        size_t indLen = 0u;
        if (ctx->Rt->Engine.PopPendingIndication(ctx->Rt->ResponseScratch,
                                                 sizeof(ctx->Rt->ResponseScratch),
                                                 indLen) &&
            indLen > 0u) {
            (void)mbim_map::SplitMbimMessage(
                ctx->Rt->ResponseScratch, indLen, mbim_map::kMaxControlTransfer,
                [ctx](const uint8_t* part, size_t partLen) noexcept -> bool {
                    EnqueueOutgoingFragment(ctx, part, partLen);
                    return true;
                });
        }
    }
}

static void OnWmsIndicationReady(_In_opt_ void* cbCtx) noexcept {
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(cbCtx);
    if (!ctx || !ctx->Rt) return;

    WdfSpinLockAcquire(ctx->QueueLock);
    if (!ctx->Stopping) {
        ctx->WmsPending = TRUE;
        if (!ctx->DrainActive) {
            WdfWorkItemEnqueue(ctx->WorkItem);
        }
    }
    WdfSpinLockRelease(ctx->QueueLock);
}

static VOID EvtPollTimer(_In_ WDFTIMER timer) {
    WDFDEVICE device = static_cast<WDFDEVICE>(WdfTimerGetParentObject(timer));
    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    if (!ctx || !ctx->Rt) return;

    WdfSpinLockAcquire(ctx->QueueLock);
    if (!ctx->Stopping && ctx->HwPrepared && ctx->InD0 && ctx->Rt->Engine.IsOpened()) {
        ctx->PollPending = TRUE;
        if (!ctx->DrainActive) {
            WdfWorkItemEnqueue(ctx->WorkItem);
        }
    }
    WdfSpinLockRelease(ctx->QueueLock);
}

static VOID EvtMbimWorkItem(_In_ WDFWORKITEM workItem) {
    WDFDEVICE device = static_cast<WDFDEVICE>(WdfWorkItemGetParentObject(workItem));
    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    if (!ctx->Rt) return;

    // KMDF WdfWorkItemEnqueue permits concurrent executions of the same work item if re-enqueued
    // while running. Strictly serialize all Reassembler / Engine / QMI buffer access via DrainActive.
    WdfSpinLockAcquire(ctx->QueueLock);
    if (ctx->DrainActive || ctx->Stopping) {
        WdfSpinLockRelease(ctx->QueueLock);
        return;
    }
    ctx->DrainActive = TRUE;
    WdfSpinLockRelease(ctx->QueueLock);

    for (;;) {
        uint32_t fragLen = 0u;
        uint8_t* fragBuf = nullptr;
        BOOLEAN doWms = FALSE;
        BOOLEAN doPoll = FALSE;

        WdfSpinLockAcquire(ctx->QueueLock);
        if (ctx->Stopping) {
            ctx->DrainActive = FALSE;
            ctx->PollPending = FALSE;
            ctx->WmsPending = FALSE;
            WdfSpinLockRelease(ctx->QueueLock);
            return;
        }
        if (ctx->InCount == 0u) {
            if (ctx->WmsPending) {
                ctx->WmsPending = FALSE;
                doWms = TRUE;
                WdfSpinLockRelease(ctx->QueueLock);
            } else if (ctx->PollPending) {
                ctx->PollPending = FALSE;
                doPoll = TRUE;
                WdfSpinLockRelease(ctx->QueueLock);
            } else {
                ctx->DrainActive = FALSE;
                WdfSpinLockRelease(ctx->QueueLock);
                return;
            }
        } else {
            FRAG_SLOT& inSlot = ctx->Rt->InQueue[ctx->InHead];
            fragLen = inSlot.Length;
            fragBuf = static_cast<uint8_t*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, fragLen, kMbbPoolTag));
            if (fragBuf) {
                memcpy(fragBuf, inSlot.Data, fragLen);
            }
            ctx->InHead = static_cast<uint32_t>((ctx->InHead + 1u) % kInFragQueueDepth);
            --ctx->InCount;
            WdfSpinLockRelease(ctx->QueueLock);
        }

        if (doWms) {
            if (ctx->Rt->Engine.ProcessWmsIndications()) {
                DrainPendingIndications(ctx);
                const mbim_map::EngineDiag& d = ctx->Rt->Engine.Diagnostics();
                WriteDiagDword(L"IndQueued", d.ind_queued);
                WriteDiagDword(L"WmsIndCnt", ctx->Rt->Ipcr.WmsIndCount());
                WriteDiagDword(L"WmsIndDrop", ctx->Rt->Ipcr.WmsIndDropped());
            }
            continue;
        }

        if (doPoll) {
            const bool changed = ctx->Rt->Engine.PollUnsolicitedUpdates();
            if (changed) {
                DrainPendingIndications(ctx);
                const mbim_map::EngineDiag& d = ctx->Rt->Engine.Diagnostics();
                WriteDiagDword(L"RegState", d.reg_state);
                WriteDiagDword(L"SigRssi", d.sig_rssi);
                WriteDiagDword(L"HomePlmnOk", d.home_plmn_ok);
                WriteDiagDword(L"IndQueued", d.ind_queued);
            }
            // Re-arm one-shot PollTimer under QueueLock so EvtDeviceD0Exit can never race with start.
            // Backs off 3s -> 15s when steady-state idle in D0; MT SMS remains push-driven via kPortWms.
            WdfSpinLockAcquire(ctx->QueueLock);
            if (changed) {
                ctx->IdlePollStreak = 0u;
            } else if (ctx->IdlePollStreak < kPollBackoffThreshold) {
                ++ctx->IdlePollStreak;
            }
            const ULONG nextMs = (ctx->IdlePollStreak >= kPollBackoffThreshold)
                                     ? kPollIntervalIdleMs
                                     : kPollIntervalActiveMs;
            if (!ctx->Stopping && ctx->HwPrepared && ctx->InD0 &&
                ctx->Rt->Engine.IsOpened() && ctx->PollTimer) {
                (void)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(nextMs));
            }
            WdfSpinLockRelease(ctx->QueueLock);
            continue;
        }

        if (!fragBuf) {
            continue;
        }

        const uint8_t* assembled = nullptr;
        size_t assembledLen = 0u;
        const auto rst = ctx->Rt->Reassembler.Push(fragBuf, fragLen, assembled, assembledLen);

        if (rst == mbim_map::ReassembleStatus::Complete && assembled && assembledLen > 0u) {
            const uint32_t inType = (assembledLen >= 12u) ? mbim_map::LoadU32(assembled + 0u) : 0u;
            if (assembledLen >= 12u) {
                WriteDiagDword(L"LastInType", inType);
                if (inType == mbim_map::msg_type::kCommand && assembledLen >= 40u) {
                    ++ctx->CmdCount;
                    WriteDiagDword(L"CmdCount", ctx->CmdCount);
                    WriteDiagDword(L"LastInCid", mbim_map::LoadU32(assembled + 36u));
                }
            }
            size_t respLen = 0u;
            if (ctx->Rt->Engine.HandleMessage(assembled, assembledLen,
                                              ctx->Rt->ResponseScratch,
                                              sizeof(ctx->Rt->ResponseScratch),
                                              respLen) &&
                respLen > 0u) {
                WriteDiagDword(L"LastOutLen", static_cast<ULONG>(respLen));
                if (respLen >= 12u) {
                    const uint32_t outType = mbim_map::LoadU32(ctx->Rt->ResponseScratch + 0u);
                    WriteDiagDword(L"LastOutType", outType);
                    if (outType == mbim_map::msg_type::kCommandDone && respLen >= 44u) {
                        WriteDiagDword(L"LastCmdSt", mbim_map::LoadU32(ctx->Rt->ResponseScratch + 40u));
                    }
                }
                (void)mbim_map::SplitMbimMessage(
                    ctx->Rt->ResponseScratch, respLen, mbim_map::kMaxControlTransfer,
                    [ctx](const uint8_t* part, size_t partLen) noexcept -> bool {
                        EnqueueOutgoingFragment(ctx, part, partLen);
                        return true;
                    });

                // Emit any unsolicited MBIM_INDICATE_STATUS frames queued by the transition
                // (e.g., RADIO_STATE / SUBSCRIBER_READY_STATUS / REGISTER_STATE after Radio On).
                DrainPendingIndications(ctx);

                // Reset adaptive poll backoff on MBIM commands (and start/stop polling on OPEN/CLOSE).
                WdfSpinLockAcquire(ctx->QueueLock);
                ctx->IdlePollStreak = 0u;
                if (ctx->PollTimer) {
                    if (!ctx->Stopping && ctx->HwPrepared && ctx->InD0 && ctx->Rt->Engine.IsOpened()) {
                        (void)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(kPollIntervalActiveMs));
                    } else if (!ctx->Rt->Engine.IsOpened()) {
                        (void)WdfTimerStop(ctx->PollTimer, FALSE);
                    }
                }
                WdfSpinLockRelease(ctx->QueueLock);

                const mbim_map::EngineDiag& d = ctx->Rt->Engine.Diagnostics();
                WriteDiagDword(L"ReadyState", d.ready_state);
                WriteDiagDword(L"UimFetchOk", d.uim_fetch_ok);
                WriteDiagDword(L"UimCardSt", d.uim_card_state);
                WriteDiagDword(L"UimAppSt", d.uim_app_state);
                WriteDiagDword(L"UimErr", (d.uim_qmi_result & 0xFFFFu) | ((d.uim_qmi_error & 0xFFFFu) << 16));
                WriteDiagDword(L"OpMode", d.op_mode);
                WriteDiagDword(L"LastSetSw", d.last_set_radio_sw);
                WriteDiagDword(L"LastSetRes", d.last_set_radio_res);
                WriteDiagDword(L"ImsiLen", d.imsi_len);
                WriteDiagDword(L"IccidLen", d.iccid_len);
                WriteDiagDword(L"HomePlmnOk", d.home_plmn_ok);
                WriteDiagDword(L"RegState", d.reg_state);
                WriteDiagDword(L"SigRssi", d.sig_rssi);
                WriteDiagDword(L"IndQueued", d.ind_queued);
                WriteDiagDword(L"DpmOk", d.dpm_ok);
                WriteDiagDword(L"WdaOk", d.wda_ok);
                WriteDiagDword(L"BindOk", d.bind_ok);
                WriteDiagDword(L"WdsStartOk", d.wds_start_ok);
                WriteDiagDword(L"WdsStartErr", d.wds_start_err);
                WriteDiagDword(L"AttachCfgOk", d.attach_cfg_ok);
                WriteDiagDword(L"IpcrMode", ctx->Rt->Ipcr.Mode());
                WriteDiagDword(L"IpcrFailStage", ctx->Rt->Ipcr.LastFailStage());
                WriteDiagDword(L"IpcrFailNt", ctx->Rt->Ipcr.LastFailNt());
                WriteDiagDword(L"IpcrFailSvc", ctx->Rt->Ipcr.LastFailSvc());
                WriteDiagDword(L"IpcrFailMsg", ctx->Rt->Ipcr.LastFailMsg());
                WriteDiagDword(L"IpcrFailPort", ctx->Rt->Ipcr.LastFailPort());
                WriteDiagDword(L"IpcrFailCnt", ctx->Rt->Ipcr.FailCount());
                WriteDiagDword(L"IpcrOkCnt", ctx->Rt->Ipcr.OkCount());
                WriteDiagDword(L"IpcrReopens", ctx->Rt->Ipcr.ReopenCount());
                WriteDiagDword(L"IpcrRxTotal", ctx->Rt->Ipcr.RxTotal());
                WriteDiagDword(L"IpcrRxMismatch", ctx->Rt->Ipcr.RxMismatch());
                WriteDiagDword(L"IpcrLastDrop", ctx->Rt->Ipcr.LastDropInfo());
            }
        } else if (rst != mbim_map::ReassembleStatus::NeedMoreFragments && fragLen >= 12u) {
            // Emit MBIM_FUNCTION_ERROR for malformed or out-of-sequence command fragments.
            uint8_t ferr[mbim_map::kFunctionErrorSize];
            mbim_map::StoreU32(ferr + 0u, mbim_map::msg_type::kFunctionError);
            mbim_map::StoreU32(ferr + 4u, static_cast<uint32_t>(sizeof(ferr)));
            mbim_map::StoreU32(ferr + 8u, mbim_map::LoadU32(fragBuf + 8u));
            const uint32_t errCode =
                (rst == mbim_map::ReassembleStatus::ErrorOutOfSequence)
                    ? mbim_map::error_code::kFragmentOutOfSequence
                    : (rst == mbim_map::ReassembleStatus::ErrorMaxTransfer)
                          ? mbim_map::error_code::kMaxTransfer
                          : mbim_map::error_code::kLengthMismatch;
            mbim_map::StoreU32(ferr + 12u, errCode);
            EnqueueOutgoingFragment(ctx, ferr, sizeof(ferr));
        }

        ExFreePoolWithTag(fragBuf, kMbbPoolTag);
    }
}

// ============================================================================
// MBBCx Device Callbacks
// ============================================================================
static VOID NTAPI EvtMbbDeviceSendMbimFragment(_In_ WDFDEVICE device, _In_ MBBREQUEST sendRequest) {
    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    size_t bufSize = 0u;
    PVOID buf = MbbRequestGetBuffer(sendRequest, &bufSize);

    if (!ctx->Rt || !buf || bufSize < mbim_map::kCommonHeaderSize || bufSize > kFragSlotBytes) {
        MbbRequestComplete(sendRequest, STATUS_INVALID_PARAMETER);
        return;
    }

    NTSTATUS st = STATUS_SUCCESS;
    BOOLEAN shouldEnqueue = FALSE;
    WdfSpinLockAcquire(ctx->QueueLock);
    if (ctx->Stopping) {
        st = STATUS_DEVICE_REMOVED;
    } else if (ctx->InCount >= kInFragQueueDepth) {
        st = STATUS_INSUFFICIENT_RESOURCES;
    } else {
        FRAG_SLOT& slot = ctx->Rt->InQueue[ctx->InTail];
        slot.Length = static_cast<uint32_t>(bufSize);
        memcpy(slot.Data, buf, bufSize);
        ctx->InTail = static_cast<uint32_t>((ctx->InTail + 1u) % kInFragQueueDepth);
        ++ctx->InCount;
        shouldEnqueue = !ctx->DrainActive;
    }
    WdfSpinLockRelease(ctx->QueueLock);

    MbbRequestComplete(sendRequest, st);
    WriteDiagDword(L"LastSendSt", static_cast<ULONG>(st));
    if (NT_SUCCESS(st) && shouldEnqueue) {
        WdfWorkItemEnqueue(ctx->WorkItem);
    }
}

static VOID NTAPI EvtMbbDeviceReceiveMbimFragment(_In_ WDFDEVICE device, _In_ MBBREQUEST receiveRequest) {
    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    size_t outCap = 0u;
    PVOID outBuf = MbbRequestGetBuffer(receiveRequest, &outCap);

    if (!ctx->Rt || !outBuf) {
        MbbRequestCompleteWithInformation(receiveRequest, STATUS_INVALID_PARAMETER, 0);
        return;
    }

    NTSTATUS st = STATUS_NO_MORE_ENTRIES;
    ULONG_PTR written = 0;

    WdfSpinLockAcquire(ctx->QueueLock);
    if (ctx->OutCount > 0u) {
        const FRAG_SLOT& slot = ctx->Rt->OutQueue[ctx->OutHead];
        if (slot.Length <= outCap) {
            memcpy(outBuf, slot.Data, slot.Length);
            written = slot.Length;
            st = STATUS_SUCCESS;
        } else {
            st = STATUS_BUFFER_TOO_SMALL;
        }
        ctx->OutHead = static_cast<uint32_t>((ctx->OutHead + 1u) % kOutFragQueueDepth);
        --ctx->OutCount;
    }
    WdfSpinLockRelease(ctx->QueueLock);

    MbbRequestCompleteWithInformation(receiveRequest, st, written);
    WriteDiagDword(L"LastRecvSt", static_cast<ULONG>(st));
    WriteDiagDword(L"LastRecvBytes", static_cast<ULONG>(written));
}

static VOID NTAPI EvtMbbDeviceSendServiceSessionData(_In_ WDFDEVICE device,
                                                     _In_ DSS_SESSION_ID sessionId,
                                                     _In_ WDFMEMORY data) {
    UNREFERENCED_PARAMETER(device);
    UNREFERENCED_PARAMETER(sessionId);
    MbbDeviceSendDeviceServiceSessionDataComplete(data, STATUS_NOT_SUPPORTED);
}

static void EvtNetAdapterCleanup(_In_ WDFOBJECT obj) {
    EPIMBB_ADAPTER_CTX* actx = GetAdapterCtx(obj);
    if (actx->Device && actx->SessionId < mbim_map::kMaxSessions) {
        DEVICE_CONTEXT* dctx = GetDeviceCtx(actx->Device);
        WdfSpinLockAcquire(dctx->QueueLock);
        if (dctx->Adapters[actx->SessionId] == static_cast<NETADAPTER>(obj)) {
            dctx->Adapters[actx->SessionId] = nullptr;
        }
        WdfSpinLockRelease(dctx->QueueLock);
    }
    AdapterCleanup(obj);
}

static NTSTATUS NTAPI EvtMbbDeviceCreateAdapter(_In_ WDFDEVICE device, _Inout_ NETADAPTER_INIT* adapterInit) {
    WriteDiagDword(L"Stage", 3u);
    DEVICE_CONTEXT* dctx = GetDeviceCtx(device);

    NET_ADAPTER_DATAPATH_CALLBACKS dp{};
    NET_ADAPTER_DATAPATH_CALLBACKS_INIT(&dp, EvtAdapterCreateTxQueue, EvtAdapterCreateRxQueue);
    NetAdapterInitSetDatapathCallbacks(adapterInit, &dp);

    WDF_OBJECT_ATTRIBUTES attr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, EPIMBB_ADAPTER_CTX);
    attr.EvtCleanupCallback = EvtNetAdapterCleanup;

    NETADAPTER adapter = nullptr;
    NTSTATUS st = NetAdapterCreate(adapterInit, &attr, &adapter);
    WriteDiagDword(L"NetAdapterCreateSt", static_cast<ULONG>(st));
    if (!NT_SUCCESS(st)) return st;

    st = MbbAdapterInitialize(adapter);
    WriteDiagDword(L"MbbAdapterInitSt", static_cast<ULONG>(st));
    if (!NT_SUCCESS(st)) {
        WdfObjectDelete(adapter);
        return st;
    }

    const ULONG sessionId = MbbAdapterGetSessionId(adapter);
    uint8_t muxId = 0u;
    if (!mbim_map::SessionIdToMuxId(sessionId, muxId)) {
        WdfObjectDelete(adapter);
        return STATUS_INVALID_PARAMETER;
    }

    EPIMBB_ADAPTER_CTX* actx = GetAdapterCtx(adapter);
    RtlZeroMemory(actx, sizeof(*actx));
    actx->Device = device;
    actx->Adapter = adapter;
    actx->SessionId = sessionId;
    actx->MuxId = muxId;
    WdfSpinLockAcquire(dctx->QueueLock);
    actx->Ipa = dctx->IpaBinding;
    WdfSpinLockRelease(dctx->QueueLock);

    st = AdapterInitRxRing(actx);
    if (!NT_SUCCESS(st)) {
        WdfObjectDelete(adapter);
        return st;
    }

    NET_ADAPTER_LINK_LAYER_CAPABILITIES linkCaps{};
    NET_ADAPTER_LINK_LAYER_CAPABILITIES_INIT(&linkCaps, 150000000ULL, 1500000000ULL);
    NetAdapterSetLinkLayerCapabilities(adapter, &linkCaps);
    NetAdapterSetLinkLayerMtuSize(adapter, mbim_map::kDefaultMtu);

    NET_ADAPTER_TX_CAPABILITIES txCaps{};
    NET_ADAPTER_TX_CAPABILITIES_INIT(&txCaps, 1u);
    txCaps.MaximumNumberOfFragments = 16u;
    txCaps.FragmentRingNumberOfElementsHint = 64u;

    NET_ADAPTER_RX_CAPABILITIES rxCaps{};
    NET_ADAPTER_RX_CAPABILITIES_INIT_SYSTEM_MANAGED(&rxCaps, kMaxIpPacketBytes, 1u);
    rxCaps.FragmentRingNumberOfElementsHint = 64u;
    NetAdapterSetDataPathCapabilities(adapter, &txCaps, &rxCaps);

    NET_ADAPTER_LINK_STATE linkState{};
    NET_ADAPTER_LINK_STATE_INIT_DISCONNECTED(&linkState);
    NetAdapterSetLinkState(adapter, &linkState);

    WdfSpinLockAcquire(dctx->QueueLock);
    dctx->Adapters[sessionId] = adapter;
    WdfSpinLockRelease(dctx->QueueLock);

    st = NetAdapterStart(adapter);
    WriteDiagDword(L"NetAdapterStartSt", static_cast<ULONG>(st));
    if (!NT_SUCCESS(st)) {
        WdfSpinLockAcquire(dctx->QueueLock);
        if (dctx->Adapters[sessionId] == adapter) dctx->Adapters[sessionId] = nullptr;
        WdfSpinLockRelease(dctx->QueueLock);
        WdfObjectDelete(adapter);
        return st;
    }

    return STATUS_SUCCESS;
}

// ============================================================================
// WDF PnP Callbacks & DriverEntry
// ============================================================================
static void EvtDeviceCleanup(_In_ WDFOBJECT obj) {
    DEVICE_CONTEXT* ctx = GetDeviceCtx(obj);
    if (ctx->IpaNotifyHandle) {
        (void)IoUnregisterPlugPlayNotificationEx(ctx->IpaNotifyHandle);
        ctx->IpaNotifyHandle = nullptr;
    }
    if (ctx->IpaBindLock) {
        UnbindIpaInterface(ctx);
    }
    if (ctx->Rt) {
        ctx->Rt->Ipcr.Close();
        ExFreePoolWithTag(ctx->Rt, kMbbPoolTag);
        ctx->Rt = nullptr;
    }
}

static NTSTATUS EvtDevicePrepareHardware(_In_ WDFDEVICE device,
                                         _In_ WDFCMRESLIST resourcesRaw,
                                         _In_ WDFCMRESLIST resourcesTranslated) {
    UNREFERENCED_PARAMETER(resourcesRaw);
    UNREFERENCED_PARAMETER(resourcesTranslated);

    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    WdfSpinLockAcquire(ctx->QueueLock);
    ctx->Stopping = FALSE;
    ctx->HwPrepared = TRUE;
    ctx->DrainActive = FALSE;
    ctx->PollPending = FALSE;
    ctx->WmsPending = FALSE;
    ctx->IdlePollStreak = 0u;
    WdfSpinLockRelease(ctx->QueueLock);

    if (ctx->Rt) {
        ctx->Rt->Ipcr.SetWmsIndicationCallback(OnWmsIndicationReady, ctx);
    }

    MBB_DEVICE_MBIM_PARAMETERS mbimParams{};
    MBB_DEVICE_MBIM_PARAMETERS_INIT(&mbimParams, MbbMbimVersion1Dot0,
                                    mbim_map::kMaxControlTransfer, MbbMbimExtendedVersion2Dot0);
    MbbDeviceSetMbimParameters(device, &mbimParams);

    if (!ctx->IpaNotifyHandle) {
        PDRIVER_OBJECT drvObj = WdfDriverWdmGetDriverObject(WdfGetDriver());
        const NTSTATUS nst = IoRegisterPlugPlayNotification(
            EventCategoryDeviceInterfaceChange,
            PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
            const_cast<GUID*>(&GUID_DEVINTERFACE_EPIIPA),
            drvObj, EvtIpaInterfaceChange, ctx, &ctx->IpaNotifyHandle);
        if (!NT_SUCCESS(nst)) {
            WriteDiagDword(L"IpaNotifySt", static_cast<ULONG>(nst));
        }
    }

    WriteDiagDword(L"Stage", 2u);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceD0Entry(_In_ WDFDEVICE device,
                                 _In_ WDF_POWER_DEVICE_STATE previousState) {
    UNREFERENCED_PARAMETER(previousState);
    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    if (!ctx) return STATUS_SUCCESS;

    WdfSpinLockAcquire(ctx->QueueLock);
    ctx->InD0 = TRUE;
    ctx->IdlePollStreak = 0u;
    if (ctx->HwPrepared && !ctx->Stopping && ctx->Rt && ctx->Rt->Engine.IsOpened() && ctx->PollTimer) {
        (void)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(kPollIntervalActiveMs));
    }
    WdfSpinLockRelease(ctx->QueueLock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceD0Exit(_In_ WDFDEVICE device,
                                _In_ WDF_POWER_DEVICE_STATE targetState) {
    UNREFERENCED_PARAMETER(targetState);
    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    if (!ctx) return STATUS_SUCCESS;

    // Clear InD0 before stopping PollTimer so EvtMbimWorkItem cannot re-arm after stop.
    WdfSpinLockAcquire(ctx->QueueLock);
    ctx->InD0 = FALSE;
    ctx->PollPending = FALSE;
    WdfSpinLockRelease(ctx->QueueLock);

    // EvtDeviceD0Exit runs at PASSIVE_LEVEL, so Wait=TRUE safely drains any in-flight callback.
    if (ctx->PollTimer) {
        (void)WdfTimerStop(ctx->PollTimer, TRUE);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceReleaseHardware(_In_ WDFDEVICE device,
                                         _In_ WDFCMRESLIST resourcesTranslated) {
    UNREFERENCED_PARAMETER(resourcesTranslated);

    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    WdfSpinLockAcquire(ctx->QueueLock);
    ctx->Stopping = TRUE;
    ctx->HwPrepared = FALSE;
    ctx->InD0 = FALSE;
    ctx->PollPending = FALSE;
    ctx->WmsPending = FALSE;
    ctx->IdlePollStreak = 0u;
    ctx->InHead = ctx->InTail = ctx->InCount = 0u;
    ctx->OutHead = ctx->OutTail = ctx->OutCount = 0u;
    WdfSpinLockRelease(ctx->QueueLock);

    if (ctx->Rt) {
        ctx->Rt->Ipcr.SetWmsIndicationCallback(nullptr, nullptr);
    }

    if (ctx->PollTimer) {
        (void)WdfTimerStop(ctx->PollTimer, TRUE);
    }

    if (ctx->IpaNotifyHandle) {
        (void)IoUnregisterPlugPlayNotificationEx(ctx->IpaNotifyHandle);
        ctx->IpaNotifyHandle = nullptr;
    }
    UnbindIpaInterface(ctx);

    if (ctx->WorkItem) {
        WdfWorkItemFlush(ctx->WorkItem);
    }
    if (ctx->Rt) {
        ctx->Rt->Reassembler.Reset();
        ctx->Rt->Engine.Reset();
        ctx->Rt->Ipcr.Close();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDriverDeviceAdd(_In_ WDFDRIVER driver, _Inout_ PWDFDEVICE_INIT deviceInit) {
    UNREFERENCED_PARAMETER(driver);

    NTSTATUS st = NetDeviceInitConfig(deviceInit);
    if (!NT_SUCCESS(st)) return st;

    st = MbbDeviceInitConfig(deviceInit);
    if (!NT_SUCCESS(st)) return st;

    WDF_PNPPOWER_EVENT_CALLBACKS pnp{};
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = EvtDevicePrepareHardware;
    pnp.EvtDeviceReleaseHardware = EvtDeviceReleaseHardware;
    pnp.EvtDeviceD0Entry         = EvtDeviceD0Entry;
    pnp.EvtDeviceD0Exit          = EvtDeviceD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(deviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES devAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&devAttr, DEVICE_CONTEXT);
    devAttr.EvtCleanupCallback = EvtDeviceCleanup;

    WDFDEVICE device = nullptr;
    st = WdfDeviceCreate(&deviceInit, &devAttr, &device);
    if (!NT_SUCCESS(st)) return st;

    DEVICE_CONTEXT* ctx = GetDeviceCtx(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device = device;

    WDF_OBJECT_ATTRIBUTES lockAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttr);
    lockAttr.ParentObject = device;
    st = WdfSpinLockCreate(&lockAttr, &ctx->QueueLock);
    if (!NT_SUCCESS(st)) return st;

    st = WdfWaitLockCreate(&lockAttr, &ctx->IpaBindLock);
    if (!NT_SUCCESS(st)) return st;

    void* mem = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(MBB_RUNTIME), kMbbPoolTag);
    if (!mem) return STATUS_INSUFFICIENT_RESOURCES;
    ctx->Rt = new (mem) MBB_RUNTIME();

    st = ctx->Rt->Ipcr.Init(device);
    if (!NT_SUCCESS(st)) {
        ExFreePoolWithTag(ctx->Rt, kMbbPoolTag);
        ctx->Rt = nullptr;
        return st;
    }
    ctx->Rt->Ipcr.SetWmsIndicationCallback(OnWmsIndicationReady, ctx);
    ctx->Rt->Engine.SetSessionCallback(OnSessionStateChanged, ctx);

    WDF_WORKITEM_CONFIG wiCfg{};
    WDF_WORKITEM_CONFIG_INIT(&wiCfg, EvtMbimWorkItem);
    WDF_OBJECT_ATTRIBUTES wiAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&wiAttr);
    wiAttr.ParentObject = device;
    st = WdfWorkItemCreate(&wiCfg, &wiAttr, &ctx->WorkItem);
    if (!NT_SUCCESS(st)) return st;

    WDF_TIMER_CONFIG tmrCfg{};
    WDF_TIMER_CONFIG_INIT(&tmrCfg, EvtPollTimer);
    WDF_OBJECT_ATTRIBUTES tmrAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&tmrAttr);
    tmrAttr.ParentObject = device;
    st = WdfTimerCreate(&tmrCfg, &tmrAttr, &ctx->PollTimer);
    if (!NT_SUCCESS(st)) return st;

    MBB_DEVICE_CONFIG mbbCfg{};
    MBB_DEVICE_CONFIG_INIT(&mbbCfg,
                           EvtMbbDeviceSendMbimFragment,
                           EvtMbbDeviceReceiveMbimFragment,
                           EvtMbbDeviceSendServiceSessionData,
                           EvtMbbDeviceCreateAdapter);
    NTSTATUS initSt = MbbDeviceInitialize(device, &mbbCfg);
    WriteDiagDword(L"Stage", 1u);
    WriteDiagDword(L"MbbDevInitSt", static_cast<ULONG>(initSt));
    return initSt;
}

}  // namespace

extern "C" NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driverObject, _In_ PUNICODE_STRING registryPath) {
    WDF_DRIVER_CONFIG cfg{};
    WDF_DRIVER_CONFIG_INIT(&cfg, EvtDriverDeviceAdd);
    cfg.DriverPoolTag = kMbbPoolTag;
    return WdfDriverCreate(driverObject, registryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
