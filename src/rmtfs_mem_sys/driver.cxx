// SPDX-License-Identifier: MIT
//
// EpiRmtfsMem.sys — Minimal Stage 0 KMDF 1.31 DMA shared-memory helper driver for Nothing Phone (1)
// "spacewar" (SM7325) MPSS EFS RMTFS (0x0E) Copy-on-Write server.
//
// Responsibilities:
//   1. Root-enumerated (ROOT\EPIRMTFSMEM), Demand-Start (StartType=3), Admin/SYSTEM-only SDDL.
//   2. Allocates a 3 MiB (0x300000) contiguous < 4 GiB physical DMA buffer using MmWriteCombined
//      (ARM64 Normal Non-Cacheable — immediately DMA-coherent with zero cache-maintenance hazards
//      and safe against ARM64 Device-memory unaligned-access faults).
//   3. Exposes strict bounds-checked GET_INFO / READ / WRITE / ASSIGN_MSS / RECLAIM_HLOS IOCTLs
//      on \\.\EpiRmtfsMem.
//   4. Invokes QCOM_SCM_MP_ASSIGN (0x02000C16, ParamId=0x1117, HLOS(3) <-> HLOS(3)|MSS_MSA(15) RW)
//      strictly through live QcTrEE.sys PassThroughService (never raw smc #0 while QcTrEE is active).
//   5. Fail-closed teardown: reclaims HLOS-only before freeing; if reclaim fails, intentionally
//      leaks the 3 MiB buffer rather than risking a stage-2 hyp-fault BSOD.
//   6. Pure integer kernel code (ZERO floating-point instructions).

#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include <stdint.h>
#include <string.h>

#include "../common/epirmtfsmem_ioctl.h"
#include "../common/rmtfs_mem_logic.hxx"
#include "qctree_sip.hxx"

namespace {

using namespace epi::modem::rmtfs_mem;
using epi::modem::kActiveRmtfsSocProfile;

constexpr ULONG kPoolTag = 'mRfE';

struct DEVICE_CONTEXT {
    WDFDEVICE            Device;
    WDFWAITLOCK          Lock;

    // 3 MiB contiguous < 4 GiB Normal Non-Cacheable (MmWriteCombined) DMA buffer
    // surrounded by 4 KiB lower & upper XPU guard pages (total RawAllocSize = 0x302000).
    UCHAR*               RawVa;
    uint32_t             RawSize;
    UCHAR*               DmaVa;
    uint64_t             DmaPa;
    uint32_t             DmaSize;
    BOOLEAN              NavAssigned;

    // Ownership state machine (fail-closed leak guard)
    RmtfsMemStateMachine State;

    // Registry config (Services\EpiRmtfsMem\Parameters\AutoAssignMss, default 0)
    BOOLEAN              AutoAssignMss;

    // Live QcTrEE TrEE targets (lazily opened, serialized under Lock)
    WDFIOTARGET          PassThroughTarget;
    WDFIOTARGET          MemShareTarget;
    BOOLEAN              PassThroughOpen;
    BOOLEAN              MemShareOpen;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEVICE_CONTEXT, GetDeviceContext)

static ULONG ReadParameterDword(PCWSTR name, ULONG fallback) {
    WDFKEY key = nullptr;
    if (!NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfGetDriver(), KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        return fallback;
    }
    UNICODE_STRING valueName{};
    RtlInitUnicodeString(&valueName, name);
    ULONG value = fallback;
    (void)WdfRegistryQueryULong(key, &valueName, &value);
    WdfRegistryClose(key);
    return value;
}

static uint32_t CurrentFlagsLocked(const DEVICE_CONTEXT* ctx) {
    uint32_t flags = 0U;
    if (ctx->PassThroughOpen) flags |= EPIRMTFSMEM_FLAG_TREE_PASSTHROUGH_OPEN;
    if (ctx->MemShareOpen)    flags |= EPIRMTFSMEM_FLAG_TREE_MEMSHARE_OPEN;
    if (ctx->AutoAssignMss)   flags |= EPIRMTFSMEM_FLAG_AUTO_ASSIGN_CONFIGURED;
    if (ctx->RawVa != nullptr && ctx->RawSize >= kRawAllocSize) flags |= EPIRMTFSMEM_FLAG_GUARD_PAGES_ACTIVE;
    if (ctx->NavAssigned)     flags |= EPIRMTFSMEM_FLAG_VMID_NAV_ASSIGNED;
    return flags;
}

// ============================================================================
// QcTrEE PassThroughService & MemShareService Helpers
// ============================================================================

static NTSTATUS OpenTreeService(WDFDEVICE device, const GUID* svcGuid, WDFIOTARGET* outTarget) {
    *outTarget = nullptr;
    PZZWSTR links = nullptr;
    NTSTATUS st = IoGetDeviceInterfaces(svcGuid, nullptr, 0, &links);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    if (!links || links[0] == L'\0') {
        if (links) ExFreePool(links);
        return STATUS_DEVICE_NOT_READY;
    }

    UNICODE_STRING symLink{};
    RtlInitUnicodeString(&symLink, links);

    WDFIOTARGET target = nullptr;
    st = WdfIoTargetCreate(device, WDF_NO_OBJECT_ATTRIBUTES, &target);
    if (NT_SUCCESS(st)) {
        WDF_IO_TARGET_OPEN_PARAMS openParams{};
        WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &symLink, GENERIC_READ | GENERIC_WRITE);
        st = WdfIoTargetOpen(target, &openParams);
        if (NT_SUCCESS(st)) {
            *outTarget = target;
        } else {
            WdfObjectDelete(target);
        }
    }

    ExFreePool(links);
    return st;
}

static void EnsureTreeTargetsLocked(DEVICE_CONTEXT* ctx) {
    if (!ctx->PassThroughOpen) {
        if (NT_SUCCESS(OpenTreeService(ctx->Device, &kGuidQcTreePassThroughService, &ctx->PassThroughTarget))) {
            ctx->PassThroughOpen = TRUE;
        }
    }
    if (!ctx->MemShareOpen) {
        if (NT_SUCCESS(OpenTreeService(ctx->Device, &kGuidQcTreeMemShareService, &ctx->MemShareTarget))) {
            ctx->MemShareOpen = TRUE;
        }
    }
}

static void CloseTreeTargetsLocked(DEVICE_CONTEXT* ctx) {
    if (ctx->PassThroughTarget) {
        WdfIoTargetClose(ctx->PassThroughTarget);
        WdfObjectDelete(ctx->PassThroughTarget);
        ctx->PassThroughTarget = nullptr;
        ctx->PassThroughOpen = FALSE;
    }
    if (ctx->MemShareTarget) {
        WdfIoTargetClose(ctx->MemShareTarget);
        WdfObjectDelete(ctx->MemShareTarget);
        ctx->MemShareTarget = nullptr;
        ctx->MemShareOpen = FALSE;
    }
}

static NTSTATUS TreeExec(WDFIOTARGET target, ULONG functionCode, PVOID inBuf, ULONG64 inSize,
                         PVOID outBuf, ULONG64 outSize, ULONG64* bytesWrittenOut) {
    if (!target) {
        return STATUS_DEVICE_NOT_READY;
    }
    QCTREE_TR_SERVICE_REQUEST req{};
    QCTREE_TR_SERVICE_RESPONSE rsp{};
    req.InterfaceVersion    = kQcTreeInterfaceVersion;
    req.ServiceMajorVersion = 1UL;
    req.ServiceMinorVersion = 0UL;
    req.FunctionCode        = functionCode;
    req.InputBuffer         = inBuf;
    req.InputBufferSize     = inSize;
    req.OutputBuffer        = outBuf;
    req.OutputBufferSize    = outSize;

    WDF_MEMORY_DESCRIPTOR inDesc{};
    WDF_MEMORY_DESCRIPTOR outDesc{};
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &req, sizeof(req));
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &rsp, sizeof(rsp));

    ULONG_PTR bytesReturned = 0;
    NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
        target, nullptr, IOCTL_TR_EXECUTE_FUNCTION, &inDesc, &outDesc, nullptr, &bytesReturned);
    if (NT_SUCCESS(st) && bytesWrittenOut) {
        *bytesWrittenOut = rsp.BytesWritten;
    }
    return st;
}

// Temporary 4 KiB descriptor buffer for QCOM_SCM_MP_ASSIGN arguments.
// Prefers QcTrEE MemShareService::Alloc (guaranteed < 4 GiB, non-cached, inside TZ SHMBridge);
// falls back to < 4 GiB MmWriteCombined contiguous page if MemShareService is unavailable.
struct DescPageAlloc {
    PVOID    Va;
    uint64_t Pa;
    uint32_t Cookie;
    BOOLEAN  FromMemShare;
};

static NTSTATUS AllocDescPageLocked(DEVICE_CONTEXT* ctx, DescPageAlloc* out) {
    memset(out, 0, sizeof(*out));
    if (ctx->MemShareOpen && ctx->MemShareTarget) {
        QCTREE_MEMSHARE_ALLOC_IN in{};
        QCTREE_MEMSHARE_ALLOC_OUT allocOut{};
        in.Size = kPageSize;
        NTSTATUS st = TreeExec(ctx->MemShareTarget, kQcTreeMemShareAlloc,
                               &in, sizeof(in), &allocOut, sizeof(allocOut), nullptr);
        if (NT_SUCCESS(st) && allocOut.VirtualAddress != 0ULL &&
            IsPhysRangeBelow4GiB(allocOut.PhysicalAddress, kPageSize)) {
            out->Va = reinterpret_cast<PVOID>(allocOut.VirtualAddress);
            out->Pa = allocOut.PhysicalAddress;
            out->Cookie = allocOut.Cookie;
            out->FromMemShare = TRUE;
            return STATUS_SUCCESS;
        }
        if (NT_SUCCESS(st) && allocOut.VirtualAddress != 0ULL) {
            QCTREE_MEMSHARE_FREE_IN fin{};
            fin.VirtualAddress = allocOut.VirtualAddress;
            fin.Cookie = allocOut.Cookie;
            int32_t freeSt = 0;
            (void)TreeExec(ctx->MemShareTarget, kQcTreeMemShareFree,
                           &fin, sizeof(fin), &freeSt, sizeof(freeSt), nullptr);
        }
    }

    PHYSICAL_ADDRESS low{}, high{}, boundary{};
    high.QuadPart = static_cast<LONGLONG>(kMaxPhysAddr);
    PVOID va = MmAllocateContiguousMemorySpecifyCache(kPageSize, low, high, boundary, MmWriteCombined);
    if (!va) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    const uint64_t pa = static_cast<uint64_t>(MmGetPhysicalAddress(va).QuadPart);
    if (!IsPhysRangeBelow4GiB(pa, kPageSize)) {
        MmFreeContiguousMemorySpecifyCache(va, kPageSize, MmWriteCombined);
        return STATUS_INVALID_ADDRESS;
    }
    out->Va = va;
    out->Pa = pa;
    out->FromMemShare = FALSE;
    return STATUS_SUCCESS;
}

static void FreeDescPageLocked(DEVICE_CONTEXT* ctx, DescPageAlloc* alloc) {
    if (!alloc->Va) return;
    if (alloc->FromMemShare && ctx->MemShareOpen && ctx->MemShareTarget) {
        QCTREE_MEMSHARE_FREE_IN fin{};
        fin.VirtualAddress = reinterpret_cast<uint64_t>(alloc->Va);
        fin.Cookie = alloc->Cookie;
        int32_t freeSt = 0;
        (void)TreeExec(ctx->MemShareTarget, kQcTreeMemShareFree,
                       &fin, sizeof(fin), &freeSt, sizeof(freeSt), nullptr);
    } else if (!alloc->FromMemShare) {
        MmFreeContiguousMemorySpecifyCache(alloc->Va, kPageSize, MmWriteCombined);
    }
    memset(alloc, 0, sizeof(*alloc));
}

// Issues QCOM_SCM_MP_ASSIGN (0x02000C16, ParamId=0x1117) through live QcTrEE PassThroughService.
static NTSTATUS InvokeMpAssignLocked(DEVICE_CONTEXT* ctx, BOOLEAN assignToMss, BOOLEAN includeNav,
                                     uint32_t* outRawStatus) {
    *outRawStatus = 0U;
    EnsureTreeTargetsLocked(ctx);
    if (!ctx->PassThroughOpen || !ctx->PassThroughTarget) {
        *outRawStatus = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
        return STATUS_DEVICE_NOT_READY;
    }

    DescPageAlloc descAlloc{};
    NTSTATUS st = AllocDescPageLocked(ctx, &descAlloc);
    if (!NT_SUCCESS(st)) {
        *outRawStatus = static_cast<uint32_t>(st);
        return st;
    }

    MpAssignDescriptorPage desc{};
    MpAssignSmcCall smc{};
    const bool nav = (includeNav != FALSE);
    const bool built = assignToMss
        ? BuildAssignHlosToMss(ctx->DmaPa, ctx->DmaSize, descAlloc.Pa, desc, smc, nav)
        : BuildReclaimMssToHlos(ctx->DmaPa, ctx->DmaSize, descAlloc.Pa, desc, smc, nav);
    if (!built || !descAlloc.Va) {
        FreeDescPageLocked(ctx, &descAlloc);
        *outRawStatus = static_cast<uint32_t>(STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(descAlloc.Va, kPageSize);
    RtlCopyMemory(descAlloc.Va, &desc, sizeof(desc));
    KeMemoryBarrier();

    QCTREE_SIP_OUT sipOut{};
    ULONG64 bytesWritten = 0ULL;
    st = TreeExec(ctx->PassThroughTarget, kQcTreePassThroughSipSyscall,
                  &smc, sizeof(smc), &sipOut, sizeof(sipOut), &bytesWritten);
    KeMemoryBarrier();

    FreeDescPageLocked(ctx, &descAlloc);

    if (!NT_SUCCESS(st)) {
        *outRawStatus = static_cast<uint32_t>(st);
        return st;
    }
    // Verified in SM7325 qcpil.sys (0x14000EBB0..0x14000EBB8):
    // QcTrEE PassThroughService Func 0 sets sipOut.Results[0] == 1 on SMC success (w0 == 0).
    if (bytesWritten == 0ULL || sipOut.Results[0] != 1ULL) {
        *outRawStatus = (sipOut.Results[1] != 0ULL)
            ? static_cast<uint32_t>(sipOut.Results[1])
            : static_cast<uint32_t>(STATUS_TRUST_FAILURE);
        return STATUS_TRUST_FAILURE;
    }

    *outRawStatus = 0U;
    return STATUS_SUCCESS;
}

static NTSTATUS AssignMssLocked(DEVICE_CONTEXT* ctx) {
    if (!ctx->State.IsAllocated()) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (ctx->State.IsAssignedToMss()) {
        return STATUS_SUCCESS;
    }
    if (!ctx->State.CanAssignMss()) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    uint32_t rawStatus = 0U;
    // Try active SoC profile 3-VMID set (e.g. SM7325 spacewar.dts `qcom,vm-nav-path`:
    // MSS_MSA | HLOS | NAV=0x2B) first; fall back to 2-VMID (MSS_MSA | HLOS) only if rejected.
    const BOOLEAN tryNav = (kActiveRmtfsSocProfile.vmidCount >= 3U) ? TRUE : FALSE;
    NTSTATUS st = InvokeMpAssignLocked(ctx, TRUE, tryNav, &rawStatus);
    if (NT_SUCCESS(st)) {
        ctx->NavAssigned = tryNav;
    } else if (tryNav) {
        uint32_t fallbackStatus = 0U;
        const NTSTATUS fb = InvokeMpAssignLocked(ctx, TRUE, FALSE, &fallbackStatus);
        if (NT_SUCCESS(fb)) {
            st = fb;
            rawStatus = fallbackStatus;
            ctx->NavAssigned = FALSE;
        }
    }
    (void)ctx->State.OnAssignMssResult(NT_SUCCESS(st), rawStatus);
    return st;
}

static NTSTATUS ReclaimHlosLocked(DEVICE_CONTEXT* ctx) {
    if (!ctx->State.IsAllocated()) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (!ctx->State.NeedsReclaimBeforeFree()) {
        return STATUS_SUCCESS;
    }

    uint32_t rawStatus = 0U;
    const NTSTATUS st = InvokeMpAssignLocked(ctx, FALSE, ctx->NavAssigned, &rawStatus);
    if (NT_SUCCESS(st)) {
        ctx->NavAssigned = FALSE;
    }
    (void)ctx->State.OnReclaimHlosResult(NT_SUCCESS(st), rawStatus);
    return st;
}

// ============================================================================
// WDF IOCTL Dispatch & PnP Lifecycle
// ============================================================================

static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL EvtIoDeviceControl;
static EVT_WDF_DEVICE_PREPARE_HARDWARE    EvtDevicePrepareHardware;
static EVT_WDF_DEVICE_RELEASE_HARDWARE    EvtDeviceReleaseHardware;
static EVT_WDF_DRIVER_DEVICE_ADD          EvtDriverDeviceAdd;

static VOID EvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode)
{
    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    DEVICE_CONTEXT* ctx = GetDeviceContext(device);

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t bytesReturned = 0;

    WdfWaitLockAcquire(ctx->Lock, nullptr);

    switch (IoControlCode) {
    case IOCTL_EPIRMTFSMEM_GET_INFO: {
        EPIRMTFSMEM_INFO* outInfo = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*outInfo),
                                                reinterpret_cast<PVOID*>(&outInfo), nullptr);
        if (NT_SUCCESS(status)) {
            *outInfo = ctx->State.SnapshotInfo(CurrentFlagsLocked(ctx));
            bytesReturned = sizeof(*outInfo);
        }
        break;
    }

    case IOCTL_EPIRMTFSMEM_READ: {
        if (!ctx->DmaVa || !ctx->State.IsAllocated()) {
            status = STATUS_DEVICE_NOT_READY;
            break;
        }
        EPIRMTFSMEM_READ_REQ* reqIn = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*reqIn),
                                               reinterpret_cast<PVOID*>(&reqIn), nullptr);
        if (!NT_SUCCESS(status)) {
            break;
        }
        const uint32_t offset = reqIn->offset;
        const uint32_t length = reqIn->length;
        if (!ValidateReadRequest(offset, length, ctx->DmaSize,
                                 kMaxChunkSize, OutputBufferLength)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        PVOID outBuf = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, length, &outBuf, nullptr);
        if (!NT_SUCCESS(status)) {
            break;
        }
        // Barrier before reading Normal Non-Cacheable DMA memory written by MPSS.
        // Note: in METHOD_BUFFERED, outBuf aliases reqIn (SystemBuffer), so we MUST
        // use the saved local `offset` and `length` instead of reading `reqIn` after copy!
        KeMemoryBarrier();
        RtlCopyMemory(outBuf, ctx->DmaVa + offset, length);
        bytesReturned = length;
        status = STATUS_SUCCESS;
        break;
    }

    case IOCTL_EPIRMTFSMEM_WRITE: {
        if (!ctx->DmaVa || !ctx->State.IsAllocated()) {
            status = STATUS_DEVICE_NOT_READY;
            break;
        }
        if (InputBufferLength < sizeof(EPIRMTFSMEM_WRITE_REQ)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        EPIRMTFSMEM_WRITE_REQ* reqIn = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*reqIn),
                                               reinterpret_cast<PVOID*>(&reqIn), nullptr);
        if (!NT_SUCCESS(status)) {
            break;
        }
        if (!ValidateWriteRequest(reqIn->offset, reqIn->length, ctx->DmaSize,
                                  kMaxChunkSize, InputBufferLength, sizeof(*reqIn))) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        const UCHAR* payload = reinterpret_cast<const UCHAR*>(reqIn) + sizeof(*reqIn);
        RtlCopyMemory(ctx->DmaVa + reqIn->offset, payload, reqIn->length);
        // Drain write-combining buffer so MPSS observes all bytes before IOCTL returns.
        KeMemoryBarrier();
        bytesReturned = 0;
        status = STATUS_SUCCESS;
        break;
    }

    case IOCTL_EPIRMTFSMEM_ASSIGN_MSS: {
        status = AssignMssLocked(ctx);
        if (OutputBufferLength >= sizeof(EPIRMTFSMEM_INFO)) {
            EPIRMTFSMEM_INFO* outInfo = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*outInfo),
                                                          reinterpret_cast<PVOID*>(&outInfo), nullptr))) {
                *outInfo = ctx->State.SnapshotInfo(CurrentFlagsLocked(ctx));
                bytesReturned = sizeof(*outInfo);
            }
        }
        break;
    }

    case IOCTL_EPIRMTFSMEM_RECLAIM_HLOS: {
        status = ReclaimHlosLocked(ctx);
        if (OutputBufferLength >= sizeof(EPIRMTFSMEM_INFO)) {
            EPIRMTFSMEM_INFO* outInfo = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*outInfo),
                                                          reinterpret_cast<PVOID*>(&outInfo), nullptr))) {
                *outInfo = ctx->State.SnapshotInfo(CurrentFlagsLocked(ctx));
                bytesReturned = sizeof(*outInfo);
            }
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfWaitLockRelease(ctx->Lock);
    WdfRequestCompleteWithInformation(Request, status, bytesReturned);
}

static NTSTATUS EvtDevicePrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated)
{
    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);
    WdfWaitLockAcquire(ctx->Lock, nullptr);

    ctx->AutoAssignMss = (ReadParameterDword(L"AutoAssignMss", 0UL) != 0UL) ? TRUE : FALSE;

    if (!ctx->DmaVa) {
        PHYSICAL_ADDRESS low{}, high{}, boundary{};
        high.QuadPart = static_cast<LONGLONG>(kMaxPhysAddr);
        const uint32_t bufSize   = kActiveRmtfsSocProfile.bufferSize;
        const uint32_t guardSize = kActiveRmtfsSocProfile.guardPageSize;
        const uint32_t rawSize   = bufSize + 2U * guardSize;
        PVOID rawVa = MmAllocateContiguousMemorySpecifyCache(
            rawSize, low, high, boundary, MmWriteCombined);
        if (!rawVa) {
            WdfWaitLockRelease(ctx->Lock);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        const uint64_t rawPa = static_cast<uint64_t>(MmGetPhysicalAddress(rawVa).QuadPart);
        const uint64_t innerPa = rawPa + guardSize;
        if (!IsPhysRangeBelow4GiB(rawPa, rawSize) ||
            !ctx->State.OnAllocated(innerPa, bufSize)) {
            MmFreeContiguousMemorySpecifyCache(rawVa, rawSize, MmWriteCombined);
            WdfWaitLockRelease(ctx->Lock);
            return STATUS_INVALID_ADDRESS;
        }
        RtlZeroMemory(rawVa, rawSize);
        KeMemoryBarrier();
        ctx->RawVa       = static_cast<UCHAR*>(rawVa);
        ctx->RawSize     = rawSize;
        ctx->DmaVa       = ctx->RawVa + guardSize;
        ctx->DmaPa       = innerPa;
        ctx->DmaSize     = bufSize;
        ctx->NavAssigned = FALSE;
    }

    // Best-effort open QcTrEE services now (lazily retried on ASSIGN_MSS / RECLAIM_HLOS).
    EnsureTreeTargetsLocked(ctx);

    if (ctx->AutoAssignMss) {
        // Non-fatal on boot: failure status is recorded in State.LastSmcStatus() for GET_INFO.
        (void)AssignMssLocked(ctx);
    }

    WdfWaitLockRelease(ctx->Lock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated)
{
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);
    WdfWaitLockAcquire(ctx->Lock, nullptr);

    if (ctx->RawVa) {
        if (ctx->State.NeedsReclaimBeforeFree()) {
            (void)ReclaimHlosLocked(ctx);
        }

        if (ctx->State.CanFreeContiguousMemory()) {
            MmFreeContiguousMemorySpecifyCache(ctx->RawVa, ctx->RawSize, MmWriteCombined);
            (void)ctx->State.OnFreed();
        } else {
            // FAIL-CLOSED SAFETY: Buffer is still assigned to MSS_MSA; intentionally leak
            // the 3 MiB+guard buffer rather than freeing it back to Windows (avoids hyp-fault BSOD).
            ctx->State.OnLeakedOnTeardown();
        }
        ctx->RawVa       = nullptr;
        ctx->RawSize     = 0U;
        ctx->DmaVa       = nullptr;
        ctx->DmaPa       = 0ULL;
        ctx->DmaSize     = 0U;
        ctx->NavAssigned = FALSE;
    }

    CloseTreeTargetsLocked(ctx);

    WdfWaitLockRelease(ctx->Lock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDriverDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit)
{
    UNREFERENCED_PARAMETER(Driver);

    DECLARE_CONST_UNICODE_STRING(devName, EPIRMTFSMEM_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(dosName, EPIRMTFSMEM_DOS_NAME);
    // Strictly SYSTEM + Builtin Administrators only: unprivileged processes cannot access DMA RAM.
    DECLARE_CONST_UNICODE_STRING(sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    NTSTATUS st = WdfDeviceInitAssignName(DeviceInit, &devName);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    st = WdfDeviceInitAssignSDDLString(DeviceInit, &sddl);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    WDF_PNPPOWER_EVENT_CALLBACKS pnp{};
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = EvtDevicePrepareHardware;
    pnp.EvtDeviceReleaseHardware = EvtDeviceReleaseHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES devAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&devAttr, DEVICE_CONTEXT);

    WDFDEVICE device = nullptr;
    st = WdfDeviceCreate(&DeviceInit, &devAttr, &device);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    DEVICE_CONTEXT* ctx = GetDeviceContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device = device;
    ctx->State.Reset();

    WDF_OBJECT_ATTRIBUTES lockAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttr);
    lockAttr.ParentObject = device;
    st = WdfWaitLockCreate(&lockAttr, &ctx->Lock);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    st = WdfDeviceCreateSymbolicLink(device, &dosName);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    WDF_IO_QUEUE_CONFIG qCfg{};
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.EvtIoDeviceControl = EvtIoDeviceControl;

    WDF_OBJECT_ATTRIBUTES qAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&qAttr);
    qAttr.ExecutionLevel = WdfExecutionLevelPassive;

    WDFQUEUE queue = nullptr;
    return WdfIoQueueCreate(device, &qCfg, &qAttr, &queue);
}

}  // namespace

extern "C" NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg{};
    WDF_DRIVER_CONFIG_INIT(&cfg, EvtDriverDeviceAdd);
    cfg.DriverPoolTag = kPoolTag;
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
