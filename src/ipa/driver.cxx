// SPDX-License-Identifier: MIT
//
// EpiIpa.sys — Stage 1C KMDF 1.33 driver for Qualcomm IPA v4.11 + GSI v2.x
// binding to ACPI\QCOM0A6A (\_SB.IPA) on Nothing Phone (1) "spacewar" (SM7325).
//
// Safe Staged Bring-Up Design (matching binary-verified qcipa7325.sys / qcpil.sys):
//   BringUpMode = 0 (default): Safe audit + hardware probe. Maps BAR0 (0x01E40000) &
//     BAR1 (0x01E00000, gsi @ +0x4000), connects IRQs (disarmed), probes qcsmmu7325 MMUI
//     metadata, QcTrEE PassThroughService, and qcglink7325 SMP2P interface (non-blocking).
//     NEVER touches APPS SMMU-500 (0x15000000) or IPA/GSI MMIO during PnP start/stop/restart!
//     SMMU audit (IOCTL_EPIIPA_AUDIT_SMMU) and raw IPA/GSI reads (IOCTL_EPIIPA_PROBE_REGS)
//     are strictly opt-in.
//   BringUpMode = 1 (or explicit IOCTL_EPIIPA_LOAD_FW / IOCTL_EPIIPA_START_DATA):
//     Authenticates stock yupik_ipa_fws.elf via QcTrEE PassThroughService (PAS ID 15) into
//     0x8B100000 (qcpilEXT7325.inf, disjoint from DHMS 0x8B200000..0x8B800000), initializes
//     GSI EE0 rings, updates SMP2P "ipa" outbound bits, and exposes GUID_DEVINTERFACE_EPIIPA +
//     GUID_EPIIPA_DATA_INTERFACE (+ optional child PDO IPAB\EPIMBB) for EpiMbb.sys.
//
// Pure integer kernel code (ZERO floating-point instructions).
// Note on GUID_DEVINTERFACE_IPA ({58BAB996-0512-470B-B731-E4F71D47A790}) and \Device\RPEN:
//   Binary analysis of qcipa7325.sys shows it CONSUMES GUID_DEVINTERFACE_IPA (SetupIfaceWithRPE,
//   TearDownIfaceWithRPE, DeinitWithRPE) and \Device\RPEN for modem SSR notifications; it does
//   NOT register GUID_DEVINTERFACE_IPA. Therefore EpiIpa publishes GUID_DEVINTERFACE_EPIIPA to
//   avoid colliding with Qualcomm RPE/subsys consumers.

#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include <stdint.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"
#include "../common/ipa_hw_v4_11.hxx"
#include "ipa_smmu.hxx"
#include "ipa_pofx.hxx"
#include "ipa_fw.hxx"
#include "ipa_smp2p.hxx"
#include "gsi_ring.hxx"
#include "../common/ipa_pm_state.hxx"

namespace {

using namespace epi::modem::ipa;
using namespace epi::modem::ipa_drv;
using epi::modem::kActiveIpaSocProfile;

constexpr ULONG kPoolTag = 'aApI';
constexpr ULONG kMaxRegPathChars = 260UL;

struct DEVICE_CONTEXT {
    WDFDEVICE       Device;
    WDFWAITLOCK     CtrlLock;

    // Registry-gated config (all safe defaults)
    ULONG           BringUpMode;        // 0=SafeAudit, 1=FwAndGsi
    BOOLEAN         ReadHwRegs;         // 0=skip raw IPA/GSI reads until clock/PEP confirmed
    BOOLEAN         AuditAppsSmmu;      // 0=never touch 0x15000000 in PrepareHardware (explicit IOCTL only)
    BOOLEAN         EnableQueryRemove;  // 1=allow safe QueryRemove (matches qcipaext7325.inf)
    BOOLEAN         EnumerateMbbChild;  // 0=off (EpiMbb binds via GUID_DEVINTERFACE_EPIIPA)
    ULONG           SmmuClientId;       // 0xFFFFFFFF = skip GetContextBankConfig
    ULONG64         FwLoadAddr;         // 0x8B100000 (qcpilEXT7325.inf)
    ULONG           FwCarveoutSize;     // 0x10000
    ULONG           OciMemAddr;         // 0x146A8000
    ULONG           OciMemSize;         // 0x2000
    WCHAR           FirmwarePath[kMaxRegPathChars];
    WCHAR           PepResourcesPath[kMaxRegPathChars];

    // Mapped MMIO resources
    PUCHAR          Bar0Va;
    PHYSICAL_ADDRESS Bar0Pa;
    ULONG           Bar0Len;
    PUCHAR          Bar1Va;
    PHYSICAL_ADDRESS Bar1Pa;
    ULONG           Bar1Len;
    PUCHAR          IpaRegVa;
    PUCHAR          IpaSramVa;
    PUCHAR          GsiVa;

    // Connected interrupts
    WDFINTERRUPT    IpaInterrupt;
    WDFINTERRUPT    GsiInterrupt;
    EPIIPA_IRQ_INFO IpaIrqInfo;
    EPIIPA_IRQ_INFO GsiIrqInfo;

    // State & diagnostic cache
    volatile LONG   Flags;
    uint32_t        PowerTransitions;
    uint32_t        LastError;
    uint32_t        IpaHwVersion;
    uint32_t        IpaCompCfg;
    uint32_t        IpaSharedMemSize;
    uint32_t        GsiStatus;
    uint32_t        IpaIrqStts;
    uint32_t        IpaIrqEnSaved;
    uint32_t        InitCmdStatus;
    BOOLEAN         RestartData;
    BOOLEAN         IpaHwTouched;
    BOOLEAN         IpaCoreInited;
    BOOLEAN         MmioReadsPerformed;
    volatile LONG   InterruptsArmed;
    volatile LONG Readers;
    KSPIN_LOCK PmLock;
    IpaPm Pm;
    WDFTIMER IdleTimer;
    WDFWORKITEM PmWork;
    ULONGLONG LastActivity;
    uint32_t IdleCollapseMs, SuspendCount, ResumeCount, SmpWake, IrqWake;
    volatile LONG UlWake;
    uint32_t BeforeIdleIrq, SuspendInfo;
    struct Packet { uint32_t len; uint8_t mux, data[kUlBufSize]; } Packets[IpaPm::Capacity];

    EPIIPA_SMMU_INFO SmmuInfo;
    IpaPoFxManager  PoFx;
    Smp2pIpaState   Smp2p;
    IpaSmp2pClient   Smp2pClient;
    IpaFwLoader      Fw;
    GsiEngine        Gsi;
    WDFDEVICE        MbbChildPdo;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEVICE_CONTEXT, GetDeviceContext)

// ============================================================================
// Registry Helpers
// ============================================================================
static ULONG ReadRegDword(PCWSTR name, ULONG fallback) noexcept {
    WDFKEY key = nullptr;
    if (!NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfGetDriver(), KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        return fallback;
    }
    UNICODE_STRING uName{};
    RtlInitUnicodeString(&uName, name);
    ULONG val = fallback;
    (void)WdfRegistryQueryULong(key, &uName, &val);
    WdfRegistryClose(key);
    return val;
}

static void ReadRegString(PCWSTR name, PCWSTR fallback, WCHAR* outBuf, ULONG outChars) noexcept {
    if (outChars == 0UL) return;
    outBuf[0] = L'\0';
    WDFKEY key = nullptr;
    if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfGetDriver(), KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        UNICODE_STRING uName{};
        UNICODE_STRING uVal{};
        RtlInitUnicodeString(&uName, name);
        uVal.Buffer = outBuf;
        uVal.Length = 0;
        uVal.MaximumLength = static_cast<USHORT>((outChars - 1UL) * sizeof(WCHAR));
        NTSTATUS st = WdfRegistryQueryUnicodeString(key, &uName, nullptr, &uVal);
        WdfRegistryClose(key);
        if (NT_SUCCESS(st) && uVal.Length > 0) {
            outBuf[uVal.Length / sizeof(WCHAR)] = L'\0';
            return;
        }
    }
    const size_t len = wcslen(fallback);
    const size_t copy = (len < (outChars - 1UL)) ? len : (outChars - 1UL);
    RtlCopyMemory(outBuf, fallback, copy * sizeof(WCHAR));
    outBuf[copy] = L'\0';
}

static BOOLEAN ReadEnableQueryRemove(WDFDEVICE device) noexcept {
    BOOLEAN enabled = TRUE;
    WDFKEY hwKey = nullptr;
    if (NT_SUCCESS(WdfDeviceOpenRegistryKey(device, PLUGPLAY_REGKEY_DEVICE, KEY_READ,
                                            WDF_NO_OBJECT_ATTRIBUTES, &hwKey))) {
        WDFKEY fcKey = nullptr;
        DECLARE_CONST_UNICODE_STRING(fcName, L"FeatureControl");
        if (NT_SUCCESS(WdfRegistryOpenKey(hwKey, &fcName, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &fcKey))) {
            DECLARE_CONST_UNICODE_STRING(valName, L"EnableQueryRemove");
            UCHAR buf[4]{};
            ULONG len = 0, type = 0;
            if (NT_SUCCESS(WdfRegistryQueryValue(fcKey, &valName, sizeof(buf), buf, &len, &type)) && len >= 1) {
                enabled = (buf[0] != 0) ? TRUE : FALSE;
            }
            WdfRegistryClose(fcKey);
        }
        WdfRegistryClose(hwKey);
    }
    return enabled;
}

static void SetFlag(DEVICE_CONTEXT* ctx, uint32_t bit) noexcept {
    InterlockedOr(&ctx->Flags, static_cast<LONG>(bit));
}

static void ClearFlag(DEVICE_CONTEXT* ctx, uint32_t bit) noexcept {
    InterlockedAnd(&ctx->Flags, ~static_cast<LONG>(bit));
}

static uint32_t ReadFlags(const DEVICE_CONTEXT* ctx) noexcept {
    return static_cast<uint32_t>(InterlockedCompareExchange(const_cast<volatile LONG*>(&ctx->Flags), 0L, 0L));
}

static uint32_t IpaRead32(const DEVICE_CONTEXT* ctx, uint32_t off) noexcept {
    return READ_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ctx->IpaRegVa + off));
}

static void IpaWrite32(const DEVICE_CONTEXT* ctx, uint32_t off, uint32_t val) noexcept {
    WRITE_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ctx->IpaRegVa + off), val);
}

// Clean-room IPA v4.11 core reset/config matching qcipa7325.sys ResetIPAHW (0x1400080C8),
// 0x14000C1A8, IPAHalDisableClockGating* (0x140015740/0x140015830), and
// IPAHalDisableHOLBMasking (0x140015920). Strictly gated on PoFx active + PAS FW authenticated.
static void ConfigureIpaCoreLocked(DEVICE_CONTEXT* ctx) noexcept {
    if (!ctx->IpaRegVa || !ctx->Fw.IsAuthenticated() || !ctx->PoFx.IsActive()) {
        return;
    }
    if (ctx->Bar0Len < (kIpaSramOffsetInBar0 + kIpaSramSize)) {
        return;
    }
    ctx->IpaHwTouched = TRUE;

    const uint32_t idle = IpaRead32(ctx, kIpaRegIdleIndCfg);
    IpaWrite32(ctx, kIpaRegIdleIndCfg, (idle & ~0xFFU) | kIpaIdleIndCfgVal);

    const uint32_t qsb = IpaRead32(ctx, kIpaRegQsbMaxWrites);
    IpaWrite32(ctx, kIpaRegQsbMaxWrites, (qsb & 0xFF00U) | kIpaQsbMaxWritesVal);

    const uint32_t pgran = IpaRead32(ctx, kIpaRegTimersPulseGran);
    IpaWrite32(ctx, kIpaRegTimersPulseGran, (pgran & ~0x1FFU) | kIpaTimersPulseGranVal);

    const uint32_t xo = IpaRead32(ctx, kIpaRegTimersXoClkDiv);
    if ((xo & 0x80000000U) != 0U) {
        const uint32_t xoClr = xo & 0x1FFU;
        const uint32_t cur = IpaRead32(ctx, kIpaRegTimersXoClkDiv);
        IpaWrite32(ctx, kIpaRegTimersXoClkDiv, (cur & 0x7FFFFE00U) | xoClr);
    }
    {
        const uint32_t cur = IpaRead32(ctx, kIpaRegTimersXoClkDiv);
        IpaWrite32(ctx, kIpaRegTimersXoClkDiv, (cur & 0xFFFFFE00U) | (xo & 0x800001FFU) | 0x80000000U);
    }

    const uint32_t pctx = IpaRead32(ctx, kIpaRegLocalPktProcCtx);
    IpaWrite32(ctx, kIpaRegLocalPktProcCtx, (pctx & ~0x3FFFFU) | kIpaLocalPktProcCtxVal);

    // Apply per-endpoint RSRC_GRP (+0x838) and INIT_SEQ (+0x83C) tables.
    for (size_t i = 0; i < kIpaEpRsrcSeqCount; ++i) {
        const IpaEpRsrcSeqEntry& e = kIpaEpRsrcSeqTable[i];
        if (e.rsrc_grp != 3U) {
            const uint32_t off = IpaEndpInitRsrcGrpOff(e.ep);
            const uint32_t prev = IpaRead32(ctx, off);
            IpaWrite32(ctx, off, (prev & ~0x03U) | (e.rsrc_grp & 0x03U));
        }
        if (e.init_seq != 0xFFFFFFFFU) {
            const uint32_t off = IpaEndpInitSeqOff(e.ep);
            const uint32_t prev = IpaRead32(ctx, off);
            IpaWrite32(ctx, off, (prev & ~0x1F1FU) | (e.init_seq & 0x1F1FU));
        }
    }

    // Apply SRC/DST resource group limits.
    for (size_t i = 0; i < kIpaRsrcLimitCount; ++i) {
        const IpaRsrcLimitRule& r = kIpaRsrcLimits[i];
        const uint32_t prev = IpaRead32(ctx, r.offset);
        IpaWrite32(ctx, r.offset, (prev & r.preserve_mask) | r.set_val);
    }

    // Disable IPA misc & global clock gating (IPA_CLKON_CFG +0x44).
    uint32_t clkon = IpaRead32(ctx, kIpaRegClkonCfg);
    clkon |= kIpaClkonMiscDisableBit;
    IpaWrite32(ctx, kIpaRegClkonCfg, clkon);
    clkon = IpaRead32(ctx, kIpaRegClkonCfg);
    clkon |= kIpaClkonGlobDisableBits;
    IpaWrite32(ctx, kIpaRegClkonCfg, clkon);

    // Disable HOLB masking (+0x1FC clears bit 12).
    const uint32_t holb = IpaRead32(ctx, kIpaRegHolbDropMask);
    IpaWrite32(ctx, kIpaRegHolbDropMask, EncodeIpaHolbMaskClear(holb));
    KeMemoryBarrier();
}

static void FinalizeIpaCoreAndEndpointsLocked(DEVICE_CONTEXT* ctx) noexcept {
    if (!ctx->IpaRegVa || !ctx->IpaHwTouched || !ctx->Fw.IsAuthenticated() || !ctx->PoFx.IsActive()) {
        return;
    }
    // Match qcipa7325.sys InitializeIPACore (0x1400077A0..0x140007800): zero 40-byte uC event status area.
    const uint32_t shmSize = IpaRead32(ctx, kIpaRegSharedMemSize);
    ctx->IpaSharedMemSize = shmSize;
    const uint32_t shmOff = shmSize >> 16;
    if (ctx->IpaSramVa && shmOff <= kIpaSramSize && (kIpaSramSize - shmOff) >= 40U) {
        RtlZeroMemory(ctx->IpaSramVa + shmOff, 40U);
        KeMemoryBarrier();
    }

    // Configure ep=7 (AP_COMMAND_TX, ch=5, ev=2): DMA mode -> ep=9, status enabled -> ep=9.
    // Exact match to qcipa7325.sys IPAEndpointInitializeControlEP (0x14000797C..0x1400079A0).
    {
        const uint32_t ep = kSpacewarPipes[EP_AP_COMMAND_TX].ipa_ep;
        const uint32_t statusEp = kSpacewarPipes[EP_AP_LAN_RX].ipa_ep;
        IpaWrite32(ctx, IpaEndpInitModeOff(ep), EncodeIpaEndpMode(IpaRead32(ctx, IpaEndpInitModeOff(ep)), kIpaEpModeDma, statusEp));
        IpaWrite32(ctx, IpaEndpInitHolbEnOff(ep), IpaRead32(ctx, IpaEndpInitHolbEnOff(ep)) & ~1U);
        IpaWrite32(ctx, IpaEndpInitStatusOff(ep), EncodeIpaEndpStatus(IpaRead32(ctx, IpaEndpInitStatusOff(ep)), true, statusEp));
    }

    // Configure ep=9 (AP_LAN_RX / STATUS, ch=14, ev=1): status enabled, status_endp=0.
    // Exact match to qcipa7325.sys IPAEndpointInitializeStatusEP (0x14000CFD0..0x14000D008).
    {
        const uint32_t ep = kSpacewarPipes[EP_AP_LAN_RX].ipa_ep;
        IpaWrite32(ctx, IpaEndpInitHolbEnOff(ep), IpaRead32(ctx, IpaEndpInitHolbEnOff(ep)) & ~1U);
        IpaWrite32(ctx, IpaEndpInitStatusOff(ep), EncodeIpaEndpStatus(IpaRead32(ctx, IpaEndpInitStatusOff(ep)), true, 0U));
    }

    // Configure ep=2 (AP_MODEM_TX, ch=2, ev=3): exact qcipa7325.sys UL QMAP 8B header + deaggregation (BASIC mode).
    // Verified OR values after preserved masks from qcipa7325.sys (2E64 / D414 / 15140..15708):
    //   CFG=0xA, HDR=0x08280048, EXT=0x80B, META=0, MODE=0(BASIC), AGGR=0x08000012(deaggr/Generic=4), DEAGGR=8.
    {
        const uint32_t ep = kSpacewarPipes[EP_AP_MODEM_TX].ipa_ep;
        IpaWrite32(ctx, IpaEndpInitCfgOff(ep), (IpaRead32(ctx, IpaEndpInitCfgOff(ep)) & 0xFFFFFE80U) | kIpaEp2CfgVal);
        IpaWrite32(ctx, IpaEndpInitHdrOff(ep), (IpaRead32(ctx, IpaEndpInitHdrOff(ep)) & 0x04000000U) | kIpaEp2HdrVal);
        IpaWrite32(ctx, IpaEndpInitHdrExtOff(ep), (IpaRead32(ctx, IpaEndpInitHdrExtOff(ep)) & 0xFFC0C000U) | kIpaEp2HdrExtVal);
        IpaWrite32(ctx, IpaEndpInitHdrMetaOff(ep), kIpaEp2HdrMetaMask);
        IpaWrite32(ctx, IpaEndpInitModeOff(ep), EncodeIpaEndpMode(IpaRead32(ctx, IpaEndpInitModeOff(ep)), kIpaEpModeBasic));
        IpaWrite32(ctx, IpaEndpInitAggrOff(ep), (IpaRead32(ctx, IpaEndpInitAggrOff(ep)) & 0xC0000000U) | kIpaEp2AggrVal);
        IpaWrite32(ctx, IpaEndpInitDeaggrOff(ep), (IpaRead32(ctx, IpaEndpInitDeaggrOff(ep)) & 0xFFFFFF00U) | kIpaEp2DeaggrVal);
        IpaWrite32(ctx, IpaEndpInitHolbEnOff(ep), IpaRead32(ctx, IpaEndpInitHolbEnOff(ep)) & ~1U);
    }

    // Configure ep=16 (AP_MODEM_RX, ch=7, ev=9): exact qcipa7325.sys DL QMAP 8B header + Generic(4) 16 KiB aggregation.
    // Verified OR values after preserved masks from qcipa7325.sys (2E64 / D414 / 15140..15708):
    //   CFG=0x4, HDR=0x002800C8, EXT=0xB, META=0xFF000000, MODE=0, AGGR=0x0C2851F1 (16 KiB hard limit).
    {
        const uint32_t ep = kSpacewarPipes[EP_AP_MODEM_RX].ipa_ep;
        IpaWrite32(ctx, IpaEndpInitCfgOff(ep), (IpaRead32(ctx, IpaEndpInitCfgOff(ep)) & 0xFFFFFE80U) | kIpaEp16CfgVal);
        IpaWrite32(ctx, IpaEndpInitHdrOff(ep), (IpaRead32(ctx, IpaEndpInitHdrOff(ep)) & 0x04000000U) | kIpaEp16HdrVal);
        IpaWrite32(ctx, IpaEndpInitHdrExtOff(ep), (IpaRead32(ctx, IpaEndpInitHdrExtOff(ep)) & 0xFFC0C000U) | kIpaEp16HdrExtVal);
        IpaWrite32(ctx, IpaEndpInitHdrMetaOff(ep), kIpaEp16HdrMetaMask);
        IpaWrite32(ctx, IpaEndpInitModeOff(ep), EncodeIpaEndpMode(IpaRead32(ctx, IpaEndpInitModeOff(ep)), kIpaEpModeBasic));
        IpaWrite32(ctx, IpaEndpInitAggrOff(ep), (IpaRead32(ctx, IpaEndpInitAggrOff(ep)) & 0xC0000000U) | kIpaEp16AggrVal16K);
        IpaWrite32(ctx, IpaEndpInitHolbEnOff(ep), IpaRead32(ctx, IpaEndpInitHolbEnOff(ep)) & ~1U);
    }

    // Program IPA_ROUTE (+0x48) matching qcipa7325.sys InitializeIPACore (0x140007A48) and clear stale IPA IRQs.
    IpaWrite32(ctx, kIpaRegRoute, EncodeIpaRoute(IpaRead32(ctx, kIpaRegRoute)));
    IpaWrite32(ctx, kIpaRegIrqClr, kIpaIrqValidMask);
    KeMemoryBarrier();
    ctx->IpaCoreInited = TRUE;
    SetFlag(ctx, EPIIPA_FLAG_IPA_CORE_INITED);
}

static void LoadDriverConfig(DEVICE_CONTEXT* ctx) noexcept {
    ctx->IdleCollapseMs = ReadRegDword(L"IdleCollapseMs", 0U);
    ctx->BringUpMode       = ReadRegDword(L"BringUpMode", EPIIPA_MODE_SAFE_AUDIT);
    ctx->ReadHwRegs        = (ReadRegDword(L"ReadHwRegs", 0UL) != 0UL) ? TRUE : FALSE;
    ctx->AuditAppsSmmu     = (ReadRegDword(L"AuditAppsSmmu", 0UL) != 0UL) ? TRUE : FALSE;
    ctx->EnableQueryRemove = ReadEnableQueryRemove(ctx->Device);
    ctx->EnumerateMbbChild = (ReadRegDword(L"EnumerateMbbChild", 0UL) != 0UL) ? TRUE : FALSE;
    ctx->SmmuClientId      = ReadRegDword(L"SmmuClientId", 0xFFFFFFFFUL);
    const ULONG fwAddr32   = ReadRegDword(L"FwLoadAddr", static_cast<ULONG>(kActiveIpaSocProfile.fwCarveoutDefault));
    ctx->FwLoadAddr        = static_cast<ULONG64>(fwAddr32);
    ctx->FwCarveoutSize    = ReadRegDword(L"FwCarveoutSize", kActiveIpaSocProfile.fwCarveoutSize);
    ctx->OciMemAddr        = ReadRegDword(L"OciMemAddr", kActiveIpaSocProfile.ociMemPhysBase);
    ctx->OciMemSize        = ReadRegDword(L"OciMemSize", kActiveIpaSocProfile.ociMemSize);
    ReadRegString(L"FirmwarePath", kActiveIpaSocProfile.primaryFwPath, ctx->FirmwarePath, kMaxRegPathChars);
    ReadRegString(L"PepResourcesPath", L"", ctx->PepResourcesPath, kMaxRegPathChars);

    if (ctx->EnableQueryRemove) {
        SetFlag(ctx, EPIIPA_FLAG_QUERY_REMOVE_ENABLED);
    }
    if (ctx->ReadHwRegs || ctx->BringUpMode >= EPIIPA_MODE_FW_AND_GSI) {
        SetFlag(ctx, EPIIPA_FLAG_MMIO_READ_ALLOWED);
    }
}

// ============================================================================
// Opt-in Safe Hardware Register Snapshot
// ============================================================================
static NTSTATUS ProbeHardwareRegsLocked(DEVICE_CONTEXT* ctx) noexcept {
    if (!ctx->IpaRegVa || !ctx->GsiVa) {
        return STATUS_DEVICE_NOT_READY;
    }
    ctx->IpaHwVersion     = READ_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ctx->IpaRegVa + kIpaRegVersion));
    ctx->IpaCompCfg       = READ_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ctx->IpaRegVa + kIpaRegCompCfg));
    ctx->IpaSharedMemSize = READ_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ctx->IpaRegVa + kIpaRegSharedMemSize));
    ctx->GsiStatus        = READ_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ctx->GsiVa + GsiStatusOff(kActiveIpaSocProfile.apEe)));
    ctx->MmioReadsPerformed = TRUE;
    SetFlag(ctx, EPIIPA_FLAG_MMIO_READ_PERFORMED | EPIIPA_FLAG_MMIO_READ_ALLOWED);
    return STATUS_SUCCESS;
}

static void FillDiagSnapshotLocked(DEVICE_CONTEXT* ctx, EPIIPA_DIAG_INFO* out) noexcept {
    RtlZeroMemory(out, sizeof(*out));
    out->abiVersion       = EPIIPA_ABI_VERSION;
    out->structSize       = sizeof(*out);
    out->bringUpMode      = ctx->BringUpMode;
    out->flags            = ReadFlags(ctx);
    if (InterlockedCompareExchange(&ctx->InterruptsArmed, 0, 0) != 0) {
        out->flags |= EPIIPA_FLAG_INTERRUPTS_ARMED;
    }
    out->powerTransitions = ctx->PowerTransitions;
    out->lastError        = ctx->LastError;

    out->bar0.physBase = static_cast<uint64_t>(ctx->Bar0Pa.QuadPart);
    out->bar0.length   = ctx->Bar0Len;
    out->bar0.mapped   = (ctx->Bar0Va != nullptr) ? 1U : 0U;
    out->bar0.virtBase = reinterpret_cast<uint64_t>(ctx->Bar0Va);

    out->bar1.physBase = static_cast<uint64_t>(ctx->Bar1Pa.QuadPart);
    out->bar1.length   = ctx->Bar1Len;
    out->bar1.mapped   = (ctx->Bar1Va != nullptr) ? 1U : 0U;
    out->bar1.virtBase = reinterpret_cast<uint64_t>(ctx->Bar1Va);

    out->ipaRegPhys  = kActiveIpaSocProfile.ipaRegPhysBase;
    out->ipaSramPhys = kActiveIpaSocProfile.ipaSramPhysBase;
    out->gsiPhys     = kActiveIpaSocProfile.gsiPhysBase;

    out->ipaIrq = ctx->IpaIrqInfo;
    out->gsiIrq = ctx->GsiIrqInfo;

    if (ctx->MmioReadsPerformed) {
        out->ipaHwVersion     = ctx->IpaHwVersion;
        out->ipaCompCfg       = ctx->IpaCompCfg;
        out->ipaSharedMemSize = ctx->IpaSharedMemSize;
        out->gsiStatus        = ctx->GsiStatus;
    }
    out->ipaIrqStts = (ctx->IpaRegVa && ctx->IpaHwTouched && ctx->PoFx.ClockReady())
                          ? (IpaRead32(ctx, kIpaRegIrqStts) & kIpaIrqValidMask)
                          : ctx->IpaIrqStts;

    out->smmu  = ctx->SmmuInfo;
    out->fw    = ctx->Fw.Snapshot();
    ctx->Smp2pClient.FillDiag(out->smp2p);
    ctx->Gsi.FillDiag(*out, ctx->PoFx.ClockReady());
    out->pofx  = ctx->PoFx.Snapshot();
    out->pmState = static_cast<uint32_t>(ctx->Pm.state);
    out->idleCollapseMs = ctx->IdleCollapseMs;
    out->suspendCount = ctx->SuspendCount;
    out->resumeCount = ctx->ResumeCount;
    out->smp2pWakeCount = ctx->SmpWake;
    out->irqWakeCount = ctx->IrqWake;
    out->ulWakeCount = static_cast<uint32_t>(InterlockedCompareExchange(&ctx->UlWake, 0, 0));
    out->reservedAbi4 = ctx->InitCmdStatus;
}

static NTSTATUS EnsurePowerActiveLocked(DEVICE_CONTEXT* ctx, uint32_t perfLevel = 0U) noexcept {
    uint32_t f = ReadFlags(ctx);
    if (ctx->Pm.running && ctx->IdleCollapseMs) perfLevel = 1U;
    NTSTATUS pwrSt = ctx->PoFx.SetPowerVote(true, perfLevel, ctx->PepResourcesPath, f);
    SetFlag(ctx, f);
    if (NT_SUCCESS(pwrSt) && !ctx->PoFx.ClockReady()) pwrSt = STATUS_DEVICE_NOT_READY;
    if (!NT_SUCCESS(pwrSt)) {
        ctx->LastError = static_cast<uint32_t>(pwrSt);
    }
    return pwrSt;
}

// ============================================================================
// Active data-path power management. CtrlLock serializes passive transitions.
// ============================================================================
static void ArmIdle(DEVICE_CONTEXT* c) noexcept {
    if (c->IdleCollapseMs)
        WdfTimerStart(c->IdleTimer, WDF_REL_TIMEOUT_IN_MS(c->IdleCollapseMs));
}

// Fast ISR/DPC readers increment before testing admission. Interlocked operations
// order that test against closing admission and draining already admitted readers.
struct IrqReader {
    DEVICE_CONTEXT* c;
    explicit IrqReader(DEVICE_CONTEXT* ctx) noexcept : c(ctx) { InterlockedIncrement(&c->Readers); }
    ~IrqReader() noexcept { InterlockedDecrement(&c->Readers); }
};

static void DrainReaders(DEVICE_CONTEXT* c) noexcept {
    InterlockedExchange(&c->InterruptsArmed, 0);
    while (InterlockedCompareExchange(&c->Readers, 0, 0)) {
        LARGE_INTEGER t{};
        t.QuadPart = -10000;
        KeDelayExecutionThread(KernelMode, FALSE, &t);
    }
}

static void FlushUl(DEVICE_CONTEXT* c) noexcept {
    KIRQL irql;
    KeAcquireSpinLock(&c->PmLock, &irql);
    while (c->Pm.Accessible() && c->Pm.pending) {
        const auto& packet = c->Packets[c->Pm.head];
        if (!NT_SUCCESS(c->Gsi.SubmitUlPacket(packet.mux, packet.data, packet.len))) {
            WdfTimerStart(c->IdleTimer, WDF_REL_TIMEOUT_IN_MS(10));
            break;
        }
        c->Pm.Pop();
    }
    KeReleaseSpinLock(&c->PmLock, irql);
}

static void SetWakeEndpoints(DEVICE_CONTEXT* c, bool enable) noexcept {
    // qcipa7325 187EC / 185F8, preserve unrelated endpoint bits.
    for (uint32_t bit = 1U << 16; bit >= (1U << 9); bit >>= 7) {
        const auto mask = IpaRead32(c, kIpaRegIrqSuspendEn);
        IpaWrite32(c, kIpaRegIrqSuspendEn, enable ? mask | bit : mask & ~bit);
    }
}

static void PublishClock(DEVICE_CONTEXT* c, bool on) noexcept {
    uint32_t flags = ReadFlags(c);
    c->Smp2pClient.WriteClockState(true, on, flags);
    SetFlag(c, flags);
}

static bool ResumeLocked(DEVICE_CONTEXT* c, PmReason reason) noexcept {
    if (!c->Pm.running || c->Pm.Accessible()) return true;
    KIRQL irql;
    KeAcquireSpinLock(&c->PmLock, &irql);
    const bool cold = !c->Pm.clocked;
    c->Pm.Hold(reason);
    c->Pm.BeginResume();
    KeReleaseSpinLock(&c->PmLock, irql);
    if ((!cold || NT_SUCCESS(EnsurePowerActiveLocked(c))) && c->PoFx.ClockReady()) {
        c->IpaHwTouched = TRUE;
        SetWakeEndpoints(c, false);
        const auto status = IpaRead32(c, kIpaRegIrqStts);
        if (status & (1U << 14)) {
            c->SuspendInfo = IpaRead32(c, kIpaRegIrqSuspendInfo) & kIpaIrqSuspendMask;
            IpaWrite32(c, kIpaRegIrqSuspendClr, kIpaIrqSuspendMask);
            IpaWrite32(c, kIpaRegIrqClr, 1U << 14);
        }
        IpaWrite32(c, kIpaRegIrqEn, c->BeforeIdleIrq);
        if (c->Gsi.ResumeRx()) {
            PublishClock(c, true);
            KeAcquireSpinLock(&c->PmLock, &irql);
            c->Pm.Ready();
            KeReleaseSpinLock(&c->PmLock, irql);
            InterlockedExchange(&c->InterruptsArmed, 1);
            c->Gsi.EnableAfterTransition();
            if (cold) {
                ++c->ResumeCount;
                if (reason == PmReason::SuspendIrq) ++c->IrqWake;
                if (reason == PmReason::Smp2pClockQuery) ++c->SmpWake;
            }
            ArmIdle(c);
            FlushUl(c);
            return true;
        }
    }
    c->LastError = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
    WdfTimerStart(c->IdleTimer, WDF_REL_TIMEOUT_IN_MS(100));
    return false;
}

// Re-read opt-out on idle and on diag so an already sleeping device can
// be brought back without restarting it. Enabling from zero needs a new
// interrupt object (passive handling), hence a device restart.
static void RefreshIdleLocked(DEVICE_CONTEXT* c) noexcept {
    if (!c->IdleCollapseMs) return;
    const auto interval = ReadRegDword(L"IdleCollapseMs", c->IdleCollapseMs);
    if (!interval && c->Pm.running) {
        if (!ResumeLocked(c, PmReason::Ioctl)) return;
        (void)WdfTimerStop(c->IdleTimer, FALSE);
        c->IdleCollapseMs = 0;
        (void)EnsurePowerActiveLocked(c, 0U);
    }
    c->IdleCollapseMs = interval;
}

static void TryIdleLocked(DEVICE_CONTEXT* c) noexcept {
    RefreshIdleLocked(c);
    if (!c->IdleCollapseMs) {
        FlushUl(c);
        return;
    }
    FlushUl(c);
    KIRQL pendingIrql;
    KeAcquireSpinLock(&c->PmLock, &pendingIrql);
    const bool retry = c->Pm.pending != 0U;
    KeReleaseSpinLock(&c->PmLock, pendingIrql);
    if (retry) return; // FlushUl armed the short ring-space retry.
    const auto vote = c->PoFx.Snapshot();
    if (vote.perfLevel != 1U || vote.perfSetSt != 0U || !c->IpaInterrupt || !c->GsiInterrupt || !c->PoFx.ClockReady() ||
        !c->Smp2pClient.CanIdle()) {
        ArmIdle(c);
        return;
    }
    KIRQL irql;
    KeAcquireSpinLock(&c->PmLock, &irql);
    c->Pm.query = false; // CanIdle sampled the synchronized inbound state.
    const auto elapsed = (KeQueryInterruptTime() - c->LastActivity) / 10000ULL;
    const bool idle = c->Pm.BeginIdle(c->IdleCollapseMs, elapsed, false);
    KeReleaseSpinLock(&c->PmLock, irql);
    if (!idle) {
        ArmIdle(c);
        return;
    }
    c->Gsi.MaskForTransition();
    DrainReaders(c);
    c->BeforeIdleIrq = IpaRead32(c, kIpaRegIrqEn);
    SetWakeEndpoints(c, true);
    IpaWrite32(c, kIpaRegIrqEn, c->BeforeIdleIrq | (1U << 14));
    bool ok = c->Gsi.PauseRx() && c->Smp2pClient.CanIdle();
    // A DPC admitted before DrainReaders may have just delivered a packet.
    KeAcquireSpinLock(&c->PmLock, &irql);
    ok = ok && (KeQueryInterruptTime() - c->LastActivity) / 10000ULL >= c->IdleCollapseMs;
    KeReleaseSpinLock(&c->PmLock, irql);
    if (ok) {
        PublishClock(c, false);
        ok = c->Smp2pClient.CanIdle() && !(IpaRead32(c, kIpaRegIrqStts) & (1U << 14));
    }
    KeAcquireSpinLock(&c->PmLock, &irql);
    ok = ok && !c->Pm.wake;
    if (ok) c->Pm.Offline();
    KeReleaseSpinLock(&c->PmLock, irql);
    if (!ok) {
        (void)ResumeLocked(c, PmReason::Ioctl);
        return;
    }
    c->IpaHwTouched = FALSE;
    uint32_t f = ReadFlags(c);
    (void)c->PoFx.SetPowerVote(false, 1U, c->PepResourcesPath, f);
    if (f & EPIIPA_FLAG_MMUI_STATE_ON) {
        c->LastError = c->PoFx.Snapshot().mmuiSetStateSt;
        (void)ResumeLocked(c, PmReason::Ioctl);
        return;
    }
    ClearFlag(c, EPIIPA_FLAG_POFX_ACTIVE | EPIIPA_FLAG_MMUI_STATE_ON);
    ++c->SuspendCount;
}

static EVT_WDF_WORKITEM PmWorker;
static VOID PmWorker(WDFWORKITEM item) {
    auto c = GetDeviceContext(static_cast<WDFDEVICE>(WdfWorkItemGetParentObject(item)));
    WdfWaitLockAcquire(c->CtrlLock, nullptr);
    if (c->Pm.running) {
        KIRQL irql;
        KeAcquireSpinLock(&c->PmLock, &irql);
        const bool wake = c->Pm.wake;
        KeReleaseSpinLock(&c->PmLock, irql);
        if (c->Pm.Accessible()) TryIdleLocked(c);
        else if (wake) (void)ResumeLocked(c, PmReason::UlTx);
    }
    WdfWaitLockRelease(c->CtrlLock);
}

static EVT_WDF_TIMER IdleExpired;
static VOID IdleExpired(WDFTIMER timer) {
    auto c = GetDeviceContext(static_cast<WDFDEVICE>(WdfTimerGetParentObject(timer)));
    WdfWorkItemEnqueue(c->PmWork);
}

static void QueryWake(PVOID context) {
    auto c = static_cast<DEVICE_CONTEXT*>(context);
    WdfWaitLockAcquire(c->CtrlLock, nullptr);
    if (c->Pm.running) {
        if (c->Pm.Accessible()) {
            if (c->PoFx.ClockReady()) PublishClock(c, true);
        } else {
            (void)ResumeLocked(c, PmReason::Smp2pClockQuery);
        }
    }
    WdfWaitLockRelease(c->CtrlLock);
}

static NTSTATUS NTAPI IfaceSubmitUl(
    _In_ PVOID    Context,
    _In_ uint8_t  MuxId,
    _In_reads_bytes_(IpLen) const uint8_t* IpBuf,
    _In_ uint32_t IpLen)
{
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(Context);
    if (!ctx) return STATUS_INVALID_PARAMETER;
    if (!IpBuf || !IpLen || IpLen > kUlBufSize - kQmapV5Ul8BHdrSize - 4U)
        return STATUS_INVALID_PARAMETER;
    KIRQL irql;
    KeAcquireSpinLock(&ctx->PmLock, &irql);
    ctx->LastActivity = KeQueryInterruptTime();
    NTSTATUS st = STATUS_DEVICE_NOT_READY;
    if (ctx->Pm.Accessible() && !ctx->Pm.pending) {
        st = ctx->Gsi.SubmitUlPacket(MuxId, IpBuf, IpLen);
    } else if (ctx->Pm.running) {
        uint32_t slot;
        st = STATUS_INSUFFICIENT_RESOURCES;
        if (ctx->Pm.Queue(slot)) {
            auto& packet = ctx->Packets[slot];
            packet.len = IpLen;
            packet.mux = MuxId;
            RtlCopyMemory(packet.data, IpBuf, IpLen);
            if (ctx->Pm.pending == 1U) InterlockedIncrement(&ctx->UlWake);
            WdfWorkItemEnqueue(ctx->PmWork);
            st = STATUS_SUCCESS;
        }
    }
    KeReleaseSpinLock(&ctx->PmLock, irql);
    return st;
}

static NTSTATUS NTAPI IfaceRegisterDl(
    _In_     PVOID                  Context,
    _In_opt_ PFN_EPIIPA_DL_CALLBACK Callback,
    _In_opt_ PVOID                  CallbackContext)
{
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(Context);
    if (!ctx) return STATUS_INVALID_PARAMETER;
    ctx->Gsi.SetDlCallback(Callback, CallbackContext);
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI IfaceRegisterCtrl(
    _In_     PVOID                    Context,
    _In_opt_ PFN_EPIIPA_CTRL_CALLBACK Callback,
    _In_opt_ PVOID                    CallbackContext)
{
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(Context);
    if (!ctx) return STATUS_INVALID_PARAMETER;
    ctx->Gsi.SetCtrlCallback(Callback, CallbackContext);
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI IfaceGetDataState(
    _In_  PVOID              Context,
    _Out_ EPIIPA_DATA_STATE* OutState)
{
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(Context);
    if (!ctx || !OutState) return STATUS_INVALID_PARAMETER;
    ctx->Gsi.FillDataState(ctx->Fw.IsAuthenticated() ? 1U : 0U, *OutState);
    return STATUS_SUCCESS;
}

static NTSTATUS StartDataPathLocked(DEVICE_CONTEXT* ctx) noexcept {
    if (!(ReadFlags(ctx) & EPIIPA_FLAG_IN_D0)) return STATUS_DEVICE_NOT_READY;
    if (ctx->Pm.running) return ResumeLocked(ctx, PmReason::Ioctl) ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY;
    if (!ctx->Fw.IsAuthenticated()) {
        ctx->LastError = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
        return STATUS_DEVICE_NOT_READY;
    }
    if (!ctx->GsiVa) {
        ctx->LastError = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
        return STATUS_DEVICE_NOT_READY;
    }
    const NTSTATUS pwrSt = EnsurePowerActiveLocked(ctx, 0U);
    if (!NT_SUCCESS(pwrSt)) {
        return pwrSt;
    }
    if (ctx->Gsi.IsActive()) {
        return STATUS_SUCCESS;
    }
    // Exact qcipa7325.sys ordering (0x140017430 -> 0x140014A20 -> 0x140007728):
    //   1. Core HW init (ResetIPAHW / RSRC_GRP / SEQ / CLKON_CFG / HOLB mask)
    //   2. GSI EE0 init + 4 AP channels (ep7/ch5, ep2/ch2, ep16/ch7, ep9/ch14) + RX rings
    //   3. SRAM status clear + endpoint config (ep 7, 9, 2, 16) + IPA_ROUTE + clear stale IRQ
    //   4. 6 mandatory IPA immediate commands (0x09, 0x0A, 0x07, 0x08, 0x03+clr, 0x04) on ep=7/ch=5
    ConfigureIpaCoreLocked(ctx);
    const NTSTATUS st = ctx->Gsi.Start();
    if (!NT_SUCCESS(st)) {
        ctx->LastError = static_cast<uint32_t>(st);
        return st;
    }
    FinalizeIpaCoreAndEndpointsLocked(ctx);
    const NTSTATUS cmdSt = ctx->Gsi.ExecuteInitCommands(ctx->IpaSramVa, ctx->InitCmdStatus);
    if (!NT_SUCCESS(cmdSt)) {
        ctx->LastError = static_cast<uint32_t>(cmdSt);
        ctx->Gsi.Stop();
        ctx->IpaCoreInited = FALSE;
        ClearFlag(ctx, EPIIPA_FLAG_IPA_CORE_INITED);
        return cmdSt;
    }
    KIRQL irql;
    KeAcquireSpinLock(&ctx->PmLock, &irql);
    ctx->Pm.Start();
    ctx->LastActivity = KeQueryInterruptTime();
    KeReleaseSpinLock(&ctx->PmLock, irql);
    if (ctx->IdleCollapseMs && ctx->IpaInterrupt && ctx->GsiInterrupt) {
        // Allow power collapse once the data path is initialized. F0 is still held.
        (void)EnsurePowerActiveLocked(ctx, 1U);
        ArmIdle(ctx);
    }
    InterlockedExchange(&ctx->InterruptsArmed, 1L);
    ctx->Gsi.EnableAfterTransition();
    SetFlag(ctx, EPIIPA_FLAG_DATA_PATH_ACTIVE);
    uint32_t smpFlags = ReadFlags(ctx);
    (void)ctx->Smp2pClient.StartAndPoll(ctx->Smp2p, true, smpFlags);
    SetFlag(ctx, smpFlags);
    return STATUS_SUCCESS;
}

static void StopDataPathLocked(DEVICE_CONTEXT* ctx) noexcept {
    (void)WdfTimerStop(ctx->IdleTimer, FALSE);
    KIRQL irql;
    KeAcquireSpinLock(&ctx->PmLock, &irql);
    ctx->Pm.Hold(PmReason::D0Exit);
    KeReleaseSpinLock(&ctx->PmLock, irql);
    if (ctx->IpaHwTouched && ctx->Gsi.IsActive() && ctx->PoFx.ClockReady())
        ctx->Gsi.MaskForTransition();
    DrainReaders(ctx);
    const bool accessible = ctx->Gsi.IsActive() && !ctx->IpaHwTouched &&
        NT_SUCCESS(EnsurePowerActiveLocked(ctx)) && ctx->PoFx.ClockReady();
    if (accessible) {
        ctx->IpaHwTouched = TRUE;
        SetWakeEndpoints(ctx, false);
    }
    if (!ctx->PoFx.ClockReady()) ctx->IpaHwTouched = FALSE;
    if (!ctx->IpaHwTouched) ctx->Gsi.ForgetHardware();
    if (ctx->IpaHwTouched && ctx->IpaRegVa) {
        IpaWrite32(ctx, kIpaRegIrqEn, 0U);
        ctx->IpaIrqEnSaved = 0U;
    }
    const bool wasActive = (ctx->Gsi.IsActive() != FALSE);
    ctx->Gsi.Stop();
    ctx->IpaCoreInited = FALSE;
    ClearFlag(ctx, EPIIPA_FLAG_DATA_PATH_ACTIVE | EPIIPA_FLAG_IPA_CORE_INITED);
    if (wasActive) {
        ctx->IpaHwTouched = FALSE;
        uint32_t smpFlags = ReadFlags(ctx);
        ctx->Smp2pClient.WriteClockState(true, false, smpFlags);
        SetFlag(ctx, smpFlags);

        // Release the PoFx/MMUI power vote once GSI channels are stopped and MPSS has been
        // notified clock_enabled=false. Only released when wasActive so an independent manual
        // POWER_VOTE(1) or LOAD_FW session is not dropped unexpectedly.
        if (ctx->PoFx.IsActive()) {
            uint32_t pwrFlags = ReadFlags(ctx);
            (void)ctx->PoFx.SetPowerVote(false, 0U, ctx->PepResourcesPath, pwrFlags);
            if (!ctx->PoFx.IsActive()) {
                ctx->IpaHwTouched = FALSE;
                ClearFlag(ctx, EPIIPA_FLAG_POFX_ACTIVE);
            }
            if ((pwrFlags & EPIIPA_FLAG_MMUI_STATE_ON) == 0U) {
                ClearFlag(ctx, EPIIPA_FLAG_MMUI_STATE_ON);
            }
        }
    }
}

static NTSTATUS NTAPI IfaceStartData(_In_ PVOID Context) {
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(Context);
    if (!ctx) return STATUS_INVALID_PARAMETER;
    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);
    const NTSTATUS st = StartDataPathLocked(ctx);
    WdfWaitLockRelease(ctx->CtrlLock);
    return st;
}

static NTSTATUS NTAPI IfaceStopData(_In_ PVOID Context) {
    DEVICE_CONTEXT* ctx = static_cast<DEVICE_CONTEXT*>(Context);
    if (!ctx) return STATUS_INVALID_PARAMETER;
    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);
    StopDataPathLocked(ctx);
    WdfWaitLockRelease(ctx->CtrlLock);
    return STATUS_SUCCESS;
}

// ============================================================================
// Optional Child PDO Enumeration (IPAB\EPIMBB, gated by EnumerateMbbChild=1)
// ============================================================================
static void InitDataInterfaceStruct(DEVICE_CONTEXT* ctx, EPIIPA_DATA_INTERFACE& dataIface) noexcept {
    RtlZeroMemory(&dataIface, sizeof(dataIface));
    dataIface.InterfaceHeader.Size                 = sizeof(dataIface);
    dataIface.InterfaceHeader.Version              = EPIIPA_DATA_IFACE_VER;
    dataIface.InterfaceHeader.Context              = ctx;
    dataIface.InterfaceHeader.InterfaceReference   = WdfDeviceInterfaceReferenceNoOp;
    dataIface.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
    dataIface.Magic                                = EPIIPA_DATA_IFACE_MAGIC;
    dataIface.SubmitUlPacket                       = IfaceSubmitUl;
    dataIface.RegisterDlCallback                   = IfaceRegisterDl;
    dataIface.RegisterCtrlCallback                 = IfaceRegisterCtrl;
    dataIface.GetDataState                         = IfaceGetDataState;
    dataIface.StartData                            = IfaceStartData;
    dataIface.StopData                             = IfaceStopData;
}

static NTSTATUS CreateMbbChildPdoLocked(DEVICE_CONTEXT* ctx) noexcept {
    if (!ctx->EnumerateMbbChild || ctx->MbbChildPdo) {
        return STATUS_SUCCESS;
    }
    PWDFDEVICE_INIT pdoInit = WdfPdoInitAllocate(ctx->Device);
    if (!pdoInit) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    DECLARE_CONST_UNICODE_STRING(hwId, EPIIPA_MBB_CHILD_HWID);
    DECLARE_CONST_UNICODE_STRING(compatId, EPIIPA_MBB_CHILD_COMPAT);
    DECLARE_CONST_UNICODE_STRING(instanceId, L"0");
    DECLARE_CONST_UNICODE_STRING(desc, L"Spacewar Mobile Broadband Adapter (EpiMbb)");
    DECLARE_CONST_UNICODE_STRING(loc, L"IPA Bus 0");

    NTSTATUS st = WdfPdoInitAssignDeviceID(pdoInit, &hwId);
    if (NT_SUCCESS(st)) st = WdfPdoInitAddHardwareID(pdoInit, &hwId);
    if (NT_SUCCESS(st)) st = WdfPdoInitAddCompatibleID(pdoInit, &compatId);
    if (NT_SUCCESS(st)) st = WdfPdoInitAssignInstanceID(pdoInit, &instanceId);
    if (NT_SUCCESS(st)) st = WdfPdoInitAddDeviceText(pdoInit, &desc, &loc, 0x0409);
    if (NT_SUCCESS(st)) {
        WdfPdoInitSetDefaultLocale(pdoInit, 0x0409);
        WDFDEVICE child = nullptr;
        st = WdfDeviceCreate(&pdoInit, WDF_NO_OBJECT_ATTRIBUTES, &child);
        if (NT_SUCCESS(st)) {
            EPIIPA_DATA_INTERFACE childIface{};
            InitDataInterfaceStruct(ctx, childIface);
            WDF_QUERY_INTERFACE_CONFIG qiCfg{};
            WDF_QUERY_INTERFACE_CONFIG_INIT(&qiCfg,
                                            reinterpret_cast<PINTERFACE>(&childIface),
                                            &GUID_EPIIPA_DATA_INTERFACE,
                                            nullptr);
            st = WdfDeviceAddQueryInterface(child, &qiCfg);
            if (NT_SUCCESS(st)) {
                st = WdfFdoAddStaticChild(ctx->Device, child);
            }
            if (NT_SUCCESS(st)) {
                ctx->MbbChildPdo = child;
                SetFlag(ctx, EPIIPA_FLAG_MBB_CHILD_ENUMERATED);
                return STATUS_SUCCESS;
            }
            WdfObjectDelete(child);
        }
    }
    if (pdoInit) {
        WdfDeviceInitFree(pdoInit);
    }
    return st;
}

// ============================================================================
// KMDF Callback Role Declarations (clean /analyze annotations)
// ============================================================================
static EVT_WDF_INTERRUPT_ISR              EvtIpaInterruptIsr;
static EVT_WDF_INTERRUPT_DPC              EvtIpaInterruptDpc;
static EVT_WDF_INTERRUPT_ISR              EvtGsiInterruptIsr;
static EVT_WDF_INTERRUPT_DPC              EvtGsiInterruptDpc;
static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL EvtIoDeviceControl;
static EVT_WDF_DEVICE_PREPARE_HARDWARE    EvtDevicePrepareHardware;
static EVT_WDF_DEVICE_RELEASE_HARDWARE    EvtDeviceReleaseHardware;
static EVT_WDF_DEVICE_QUERY_REMOVE        EvtDeviceQueryRemove;
static EVT_WDF_DEVICE_D0_ENTRY            EvtDeviceD0Entry;
static EVT_WDF_DEVICE_D0_EXIT             EvtDeviceD0Exit;
static EVT_WDF_DRIVER_DEVICE_ADD          EvtDriverDeviceAdd;

// ============================================================================
// Interrupt Handlers (safe disarmed no-op in Stage 1A audit mode; level-safe mask/clear when armed)
// ============================================================================
// A passive ISR keeps a level-triggered wake line masked by the framework
// until power is restored. Never acknowledge an unclocked register.
static EVT_WDF_INTERRUPT_ISR PassiveIpaIsr;
static BOOLEAN PassiveIpaIsr(WDFINTERRUPT interrupt, ULONG message) {
    UNREFERENCED_PARAMETER(message);
    auto c = GetDeviceContext(WdfInterruptGetDevice(interrupt));
    WdfWaitLockAcquire(c->CtrlLock, nullptr);
    BOOLEAN handled = FALSE;
    if (c->Pm.running) {
        const bool waking = !c->Pm.Accessible();
        if (ResumeLocked(c, PmReason::SuspendIrq)) {
            const auto bits = IpaRead32(c, kIpaRegIrqStts) & kIpaIrqValidMask;
            if (bits & (1U << 14)) {
                c->SuspendInfo = IpaRead32(c, kIpaRegIrqSuspendInfo) & kIpaIrqSuspendMask;
                IpaWrite32(c, kIpaRegIrqSuspendClr, kIpaIrqSuspendMask);
            }
            if (bits) IpaWrite32(c, kIpaRegIrqClr, bits);
            if (bits || waking) {
                ++c->IpaIrqInfo.isrCount;
                handled = TRUE;
            }
        }
    }
    WdfWaitLockRelease(c->CtrlLock);
    return handled;
}

static BOOLEAN EvtIpaInterruptIsr(_In_ WDFINTERRUPT Interrupt, _In_ ULONG MessageID) {
    UNREFERENCED_PARAMETER(MessageID);
    DEVICE_CONTEXT* ctx = GetDeviceContext(WdfInterruptGetDevice(Interrupt));
    IrqReader reader(ctx);
    if (InterlockedCompareExchange(&ctx->InterruptsArmed, 0, 0) == 0 || !ctx->IpaRegVa || !ctx->IpaHwTouched) {
        return FALSE;
    }
    const uint32_t stts = IpaRead32(ctx, kIpaRegIrqStts) & kIpaIrqValidMask;
    if (stts == 0U) {
        return FALSE;
    }
    // Match qcipa7325.sys IpaIsr (0x140027050): mask IPA_IRQ_EN and clear latched status before DPC.
    ctx->IpaIrqEnSaved = IpaRead32(ctx, kIpaRegIrqEn) & kIpaIrqValidMask;
    IpaWrite32(ctx, kIpaRegIrqEn, 0U);
    IpaWrite32(ctx, kIpaRegIrqClr, stts);
    ctx->IpaIrqStts |= stts;
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&ctx->IpaIrqInfo.isrCount));
    WdfInterruptQueueDpcForIsr(Interrupt);
    return TRUE;
}

static VOID EvtIpaInterruptDpc(_In_ WDFINTERRUPT Interrupt, _In_ WDFOBJECT AssociatedObject) {
    UNREFERENCED_PARAMETER(AssociatedObject);
    DEVICE_CONTEXT* ctx = GetDeviceContext(WdfInterruptGetDevice(Interrupt));
    IrqReader reader(ctx);
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&ctx->IpaIrqInfo.dpcCount));
    if (InterlockedCompareExchange(&ctx->InterruptsArmed, 0, 0) != 0 &&
        ctx->IpaRegVa && ctx->IpaHwTouched && ctx->IpaIrqEnSaved != 0U) {
        IpaWrite32(ctx, kIpaRegIrqEn, ctx->IpaIrqEnSaved);
    }
}

static BOOLEAN EvtGsiInterruptIsr(_In_ WDFINTERRUPT Interrupt, _In_ ULONG MessageID) {
    UNREFERENCED_PARAMETER(MessageID);
    DEVICE_CONTEXT* ctx = GetDeviceContext(WdfInterruptGetDevice(Interrupt));
    IrqReader reader(ctx);
    if (InterlockedCompareExchange(&ctx->InterruptsArmed, 0, 0) == 0) {
        return FALSE;
    }
    // Verifies EE0 type IRQ pending and masks CNTXT_TYPE_IRQ_MSK until DPC finishes.
    if (!ctx->Gsi.HandleIsr()) {
        return FALSE;
    }
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&ctx->GsiIrqInfo.isrCount));
    WdfInterruptQueueDpcForIsr(Interrupt);
    return TRUE;
}

static VOID EvtGsiInterruptDpc(_In_ WDFINTERRUPT Interrupt, _In_ WDFOBJECT AssociatedObject) {
    UNREFERENCED_PARAMETER(AssociatedObject);
    DEVICE_CONTEXT* ctx = GetDeviceContext(WdfInterruptGetDevice(Interrupt));
    IrqReader reader(ctx);
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&ctx->GsiIrqInfo.dpcCount));
    if (InterlockedCompareExchange(&ctx->InterruptsArmed, 0, 0)) {
        KIRQL irql;
        KeAcquireSpinLock(&ctx->PmLock, &irql);
        ctx->LastActivity = KeQueryInterruptTime();
        KeReleaseSpinLock(&ctx->PmLock, irql);
        ctx->Gsi.ProcessGsiDpc();
    }
}

// ============================================================================
// WDF IOCTL Dispatch
// ============================================================================
static VOID EvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode)
{
    UNREFERENCED_PARAMETER(InputBufferLength);
    DEVICE_CONTEXT* ctx = GetDeviceContext(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t bytesReturned = 0;

    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);

    if (IoControlCode != IOCTL_EPIIPA_GET_DIAG && ctx->Pm.running) {
        if (!ResumeLocked(ctx, PmReason::Ioctl)) {
            WdfWaitLockRelease(ctx->CtrlLock);
            WdfRequestComplete(Request, STATUS_DEVICE_NOT_READY);
            return;
        }
        KIRQL irql;
        KeAcquireSpinLock(&ctx->PmLock, &irql);
        ctx->LastActivity = KeQueryInterruptTime();
        KeReleaseSpinLock(&ctx->PmLock, irql);
        ArmIdle(ctx);
    }
    switch (IoControlCode) {
    case IOCTL_EPIIPA_GET_DIAG: {
        RefreshIdleLocked(ctx);
        // ABI 4 service binaries check both version and exact returned length.
        const size_t legacy = FIELD_OFFSET(EPIIPA_DIAG_INFO, pmState);
        if (OutputBufferLength == legacy) {
            PVOID buffer = nullptr;
            status = WdfRequestRetrieveOutputBuffer(Request, legacy, &buffer, nullptr);
            if (NT_SUCCESS(status)) {
                EPIIPA_DIAG_INFO snapshot{};
                FillDiagSnapshotLocked(ctx, &snapshot);
                snapshot.structSize = static_cast<uint32_t>(legacy);
                snapshot.abiVersion = 4;
                RtlCopyMemory(buffer, &snapshot, legacy);
                bytesReturned = legacy;
            }
            break;
        }
        EPIIPA_DIAG_INFO* out = nullptr;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr);
        if (NT_SUCCESS(status)) {
            FillDiagSnapshotLocked(ctx, out);
            bytesReturned = sizeof(*out);
        }
        break;
    }

    case IOCTL_EPIIPA_POWER_VOTE: {
        EPIIPA_POWER_VOTE_REQ* req = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), reinterpret_cast<PVOID*>(&req), nullptr);
        if (NT_SUCCESS(status)) {
            uint32_t f = ReadFlags(ctx);
            if (ctx->Pm.running && (!req->enable || req->perfLevel || ctx->IdleCollapseMs)) {
                status = STATUS_DEVICE_BUSY;
                break;
            }
            if (!req->enable) ctx->IpaHwTouched = FALSE;
            status = ctx->PoFx.SetPowerVote(req->enable != 0U, req->perfLevel, ctx->PepResourcesPath, f);
            SetFlag(ctx, f);
            if (!ctx->PoFx.IsActive()) {
                ClearFlag(ctx, EPIIPA_FLAG_POFX_ACTIVE);
            }
            if ((f & EPIIPA_FLAG_MMUI_STATE_ON) == 0U) {
                ClearFlag(ctx, EPIIPA_FLAG_MMUI_STATE_ON);
            }
            if (!NT_SUCCESS(status)) {
                ctx->LastError = static_cast<uint32_t>(status);
            }
        }
        if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
            EPIIPA_DIAG_INFO* out = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                FillDiagSnapshotLocked(ctx, out);
                bytesReturned = sizeof(*out);
            }
        }
        break;
    }

    case IOCTL_EPIIPA_PROBE_REGS: {
        status = EnsurePowerActiveLocked(ctx, 0U);
        if (NT_SUCCESS(status)) {
            status = ProbeHardwareRegsLocked(ctx);
        }
        if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
            EPIIPA_DIAG_INFO* out = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                FillDiagSnapshotLocked(ctx, out);
                bytesReturned = sizeof(*out);
            }
        }
        break;
    }

    case IOCTL_EPIIPA_LOAD_FW: {
        uint64_t loadAddr = ctx->FwLoadAddr;
        BOOLEAN allowFallback = FALSE;
        BOOLEAN allowDhms = FALSE;
        if (InputBufferLength >= sizeof(EPIIPA_LOAD_FW_REQ)) {
            EPIIPA_LOAD_FW_REQ* req = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, sizeof(*req), reinterpret_cast<PVOID*>(&req), nullptr))) {
                if (req->fwLoadAddr != 0ULL) {
                    loadAddr = req->fwLoadAddr;
                }
                if ((req->flags & EPIIPA_LOAD_FLAG_ALLOW_FALLBACK_ADDR) != 0U) {
                    allowFallback = TRUE;
                }
                if ((req->flags & EPIIPA_LOAD_FLAG_ALLOW_DHMS_OVERRIDE) != 0U) {
                    allowDhms = TRUE;
                }
            }
        }
        status = EnsurePowerActiveLocked(ctx, 0U);
        if (NT_SUCCESS(status)) {
            // Note: IPA_REG + 0x4034 is IPA_SUSPEND_IRQ_EN_EE_n (NOT clock gating);
            // real clock gating is IPA_CLKON_CFG (+0x44), handled inside ConfigureIpaCoreLocked().
            uint32_t f = ReadFlags(ctx);
            status = ctx->Fw.LoadAndAuthenticate(ctx->FirmwarePath, loadAddr, ctx->FwCarveoutSize,
                                                 allowFallback, allowDhms, f);
            SetFlag(ctx, f);
            if (!NT_SUCCESS(status)) {
                ctx->LastError = static_cast<uint32_t>(status);
            }
        }
        if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
            EPIIPA_DIAG_INFO* out = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                FillDiagSnapshotLocked(ctx, out);
                bytesReturned = sizeof(*out);
            }
        }
        break;
    }

    case IOCTL_EPIIPA_START_DATA: {
        status = StartDataPathLocked(ctx);
        if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
            EPIIPA_DIAG_INFO* out = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                FillDiagSnapshotLocked(ctx, out);
                bytesReturned = sizeof(*out);
            }
        }
        break;
    }

    case IOCTL_EPIIPA_STOP_DATA: {
        StopDataPathLocked(ctx);
        status = STATUS_SUCCESS;
        if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
            EPIIPA_DIAG_INFO* out = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                FillDiagSnapshotLocked(ctx, out);
                bytesReturned = sizeof(*out);
            }
        }
        break;
    }

    case IOCTL_EPIIPA_SET_SMP2P: {
        EPIIPA_SET_SMP2P_REQ* req = nullptr;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), reinterpret_cast<PVOID*>(&req), nullptr);
        if (NT_SUCCESS(status)) {
            const uint32_t curFlags = ReadFlags(ctx);
            const bool clkActive = ctx->PoFx.ClockReady();
            uint32_t smpFlags = curFlags;
            ctx->Smp2pClient.OnLockedInboundRequest(ctx->Smp2p, req->inClockQuery != 0U,
                                                    req->inSetupReady != 0U, clkActive, smpFlags);
            SetFlag(ctx, smpFlags);
            if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
                EPIIPA_DIAG_INFO* out = nullptr;
                if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                    FillDiagSnapshotLocked(ctx, out);
                    bytesReturned = sizeof(*out);
                }
            }
        }
        break;
    }

    case IOCTL_EPIIPA_SMP2P_START: {
        // Isolated bring-up advertises the actual clock state.
        uint32_t smpFlags = ReadFlags(ctx);
        status = ctx->Smp2pClient.StartAndPoll(ctx->Smp2p, ctx->PoFx.ClockReady(), smpFlags);
        SetFlag(ctx, smpFlags);
        if (!NT_SUCCESS(status)) {
            ctx->LastError = static_cast<uint32_t>(status);
        }
        if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
            EPIIPA_DIAG_INFO* out = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                FillDiagSnapshotLocked(ctx, out);
                bytesReturned = sizeof(*out);
            }
        }
        break;
    }

    case IOCTL_EPIIPA_AUDIT_SMMU: {
        // Explicit opt-in read-only APPS SMMU-500 (0x15000000) audit — never run in PrepareHardware!
        AuditAppsSmmuReadOnly(ctx->SmmuInfo);
        status = STATUS_SUCCESS;
        if (OutputBufferLength >= sizeof(EPIIPA_DIAG_INFO)) {
            EPIIPA_DIAG_INFO* out = nullptr;
            if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), reinterpret_cast<PVOID*>(&out), nullptr))) {
                FillDiagSnapshotLocked(ctx, out);
                bytesReturned = sizeof(*out);
            }
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfWaitLockRelease(ctx->CtrlLock);
    WdfRequestCompleteWithInformation(Request, status, bytesReturned);
}

// ============================================================================
// PnP & Power Lifecycle
// ============================================================================
static NTSTATUS EvtDevicePrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated)
{
    UNREFERENCED_PARAMETER(ResourcesRaw);
    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);

    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);

    const ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    const ULONG rawCount = WdfCmResourceListGetCount(ResourcesRaw);
    ULONG memIdx = 0UL;
    ULONG irqIdx = 0UL;
    for (ULONG i = 0; i < count; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (!desc) {
            continue;
        }
        if (desc->Type == CmResourceTypeInterrupt) {
            PCM_PARTIAL_RESOURCE_DESCRIPTOR raw = (i < rawCount) ? WdfCmResourceListGetDescriptor(ResourcesRaw, i) : nullptr;
            const uint32_t vec = raw ? raw->u.Interrupt.Vector : desc->u.Interrupt.Vector;
            if (irqIdx == 0UL) {
                ctx->IpaIrqInfo.gsiVector = vec;
            } else if (irqIdx == 1UL) {
                ctx->GsiIrqInfo.gsiVector = vec;
            }
            ++irqIdx;
            continue;
        }
        if (desc->Type != CmResourceTypeMemory) {
            continue;
        }
        const ULONGLONG base = static_cast<ULONGLONG>(desc->u.Memory.Start.QuadPart);
        const ULONG len = desc->u.Memory.Length;

        if ((base == kActiveIpaSocProfile.bar0PhysBase || memIdx == 0UL) && !ctx->Bar0Va &&
            len >= (kActiveIpaSocProfile.ipaSramOffsetInBar0 + kActiveIpaSocProfile.ipaSramSize)) {
            PVOID va = MmMapIoSpaceEx(desc->u.Memory.Start, len, PAGE_READWRITE | PAGE_NOCACHE);
            if (va) {
                ctx->Bar0Va    = static_cast<PUCHAR>(va);
                ctx->Bar0Pa    = desc->u.Memory.Start;
                ctx->Bar0Len   = len;
                ctx->IpaRegVa  = ctx->Bar0Va;
                ctx->IpaSramVa = ctx->Bar0Va + kActiveIpaSocProfile.ipaSramOffsetInBar0;
                SetFlag(ctx, EPIIPA_FLAG_BAR0_MAPPED);
            } else {
                ctx->LastError = static_cast<uint32_t>(STATUS_INSUFFICIENT_RESOURCES);
            }
        } else if ((base == kActiveIpaSocProfile.bar1PhysBase || base == kActiveIpaSocProfile.gsiPhysBase || memIdx == 1UL) && !ctx->Bar1Va &&
                   len >= kActiveIpaSocProfile.gsiSize) {
            PVOID va = MmMapIoSpaceEx(desc->u.Memory.Start, len, PAGE_READWRITE | PAGE_NOCACHE);
            if (va) {
                ctx->Bar1Va  = static_cast<PUCHAR>(va);
                ctx->Bar1Pa  = desc->u.Memory.Start;
                ctx->Bar1Len = len;
                ctx->GsiVa   = (base == kActiveIpaSocProfile.gsiPhysBase) ? ctx->Bar1Va : (ctx->Bar1Va + kActiveIpaSocProfile.gsiOffsetInBar1);
                ctx->Gsi.SetGsiMmioBase(ctx->GsiVa);
                SetFlag(ctx, EPIIPA_FLAG_BAR1_MAPPED);
            } else {
                ctx->LastError = static_cast<uint32_t>(STATUS_INSUFFICIENT_RESOURCES);
            }
        }
        ++memIdx;
    }

    // Record static OCIMEM & IOVA parameters from DTS/INF.
    ctx->SmmuInfo.ociMemAddr   = ctx->OciMemAddr;
    ctx->SmmuInfo.ociMemSize   = ctx->OciMemSize;
    ctx->SmmuInfo.iovaPoolBase = kActiveIpaSocProfile.smmuIovaPoolBase;
    ctx->SmmuInfo.iovaPoolSize = kActiveIpaSocProfile.smmuIovaPoolSize;

    // Safe read-only MMUI metadata probe (never touches 0x15000000 APPS SMMU MMIO during PnP start/restart!).
    // Use explicit IOCTL_EPIIPA_AUDIT_SMMU ('epiipaprobe audit-smmu') if SMMU register audit is desired.
    {
        uint32_t f = ReadFlags(ctx);
        ProbeMmuiProvider(ctx->SmmuClientId, ctx->SmmuInfo, f);
        ctx->Fw.ProbeTreeTargets(f);
        ctx->Smp2pClient.ProbeInterface(f);
        const NTSTATUS pofxSt = ctx->PoFx.Register(Device, ctx->PepResourcesPath, f);
        SetFlag(ctx, f);
        if (!NT_SUCCESS(pofxSt)) {
            ctx->LastError = static_cast<uint32_t>(pofxSt);
        }
    }

    // Optional child PDO (default off).
    if (ctx->EnumerateMbbChild) {
        const NTSTATUS childSt = CreateMbbChildPdoLocked(ctx);
        if (!NT_SUCCESS(childSt)) {
            ctx->LastError = static_cast<uint32_t>(childSt);
        }
    }

    WdfWaitLockRelease(ctx->CtrlLock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceD0Entry(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE PreviousState) {
    UNREFERENCED_PARAMETER(PreviousState);
    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);

    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);
    SetFlag(ctx, EPIIPA_FLAG_IN_D0);
    ++ctx->PowerTransitions;

    // Only activate PoFx and read raw IPA/GSI registers if explicitly allowed by ReadHwRegs=1 or BringUpMode>=1.
    if ((ctx->ReadHwRegs || ctx->BringUpMode >= EPIIPA_MODE_FW_AND_GSI) && !ctx->MmioReadsPerformed) {
        if (NT_SUCCESS(EnsurePowerActiveLocked(ctx, 0U))) {
            (void)ProbeHardwareRegsLocked(ctx);
        }
    }

    // Resume an authenticated path (including manual StartData) after Dx.
    if ((ctx->RestartData || ctx->BringUpMode >= EPIIPA_MODE_FW_AND_GSI) && ctx->Fw.IsAuthenticated()) {
        (void)StartDataPathLocked(ctx);
    } else if (ctx->BringUpMode >= EPIIPA_MODE_FW_AND_GSI) {
        if (NT_SUCCESS(EnsurePowerActiveLocked(ctx, 0U))) {
            uint32_t f = ReadFlags(ctx);
            const NTSTATUS fwSt = ctx->Fw.LoadAndAuthenticate(ctx->FirmwarePath, ctx->FwLoadAddr,
                                                              ctx->FwCarveoutSize, TRUE, FALSE, f);
            SetFlag(ctx, f);
            if (NT_SUCCESS(fwSt)) {
                (void)StartDataPathLocked(ctx);
            } else {
                ctx->LastError = static_cast<uint32_t>(fwSt);
            }
        }
    }

    WdfWaitLockRelease(ctx->CtrlLock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState) {
    UNREFERENCED_PARAMETER(TargetState);
    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);

    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);
    ctx->RestartData = ctx->Gsi.IsActive();
    if (ctx->RestartData) {
        StopDataPathLocked(ctx);
    }
    if (ctx->PoFx.IsActive()) {
        uint32_t f = ReadFlags(ctx);
        (void)ctx->PoFx.SetPowerVote(false, 0U, ctx->PepResourcesPath, f);
        // Sync PoFx/MMUI active bits and prevent unclocked IpaRead32() in GET_DIAG/ISR while in Dx.
        if (!ctx->PoFx.IsActive()) {
            ctx->IpaHwTouched = FALSE;
            ClearFlag(ctx, EPIIPA_FLAG_POFX_ACTIVE);
        }
        if ((f & EPIIPA_FLAG_MMUI_STATE_ON) == 0U) {
            ClearFlag(ctx, EPIIPA_FLAG_MMUI_STATE_ON);
        }
    }
    ClearFlag(ctx, EPIIPA_FLAG_IN_D0);
    WdfWaitLockRelease(ctx->CtrlLock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceQueryRemove(_In_ WDFDEVICE Device) {
    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);
    if (!ctx->EnableQueryRemove && ctx->Gsi.IsActive()) {
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDeviceReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated) {
    UNREFERENCED_PARAMETER(ResourcesTranslated);
    DEVICE_CONTEXT* ctx = GetDeviceContext(Device);

    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);
    StopDataPathLocked(ctx);
    WdfWaitLockRelease(ctx->CtrlLock);
    ctx->Smp2pClient.Close();
    WdfTimerStop(ctx->IdleTimer, TRUE);
    WdfWorkItemFlush(ctx->PmWork);
    WdfWaitLockAcquire(ctx->CtrlLock, nullptr);
    ctx->Gsi.FreeDmaPool();
    ctx->RestartData = FALSE;
    ctx->Fw.Shutdown();
    {
        uint32_t f = ReadFlags(ctx);
        ctx->PoFx.Unregister(f);
        ClearFlag(ctx, EPIIPA_FLAG_POFX_REGISTERED | EPIIPA_FLAG_POFX_STARTED |
                           EPIIPA_FLAG_POFX_ACTIVE | EPIIPA_FLAG_MMUI_STATE_ON);
    }
    ctx->IpaHwTouched = FALSE;
    ctx->IpaCoreInited = FALSE;

    if (ctx->Bar0Va) {
        MmUnmapIoSpace(ctx->Bar0Va, ctx->Bar0Len);
        ctx->Bar0Va = nullptr;
        ctx->IpaRegVa = nullptr;
        ctx->IpaSramVa = nullptr;
        ClearFlag(ctx, EPIIPA_FLAG_BAR0_MAPPED);
    }
    if (ctx->Bar1Va) {
        MmUnmapIoSpace(ctx->Bar1Va, ctx->Bar1Len);
        ctx->Bar1Va = nullptr;
        ctx->GsiVa = nullptr;
        ctx->Gsi.SetGsiMmioBase(nullptr);
        ClearFlag(ctx, EPIIPA_FLAG_BAR1_MAPPED);
    }
    WdfWaitLockRelease(ctx->CtrlLock);
    return STATUS_SUCCESS;
}

static NTSTATUS EvtDriverDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit) {
    UNREFERENCED_PARAMETER(Driver);

    DECLARE_CONST_UNICODE_STRING(devName, EPIIPA_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(dosName, EPIIPA_DOS_NAME);
    DECLARE_CONST_UNICODE_STRING(sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    NTSTATUS st = WdfDeviceInitAssignName(DeviceInit, &devName);
    if (!NT_SUCCESS(st)) return st;
    st = WdfDeviceInitAssignSDDLString(DeviceInit, &sddl);
    if (!NT_SUCCESS(st)) return st;

    WDF_PNPPOWER_EVENT_CALLBACKS pnp{};
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = EvtDevicePrepareHardware;
    pnp.EvtDeviceReleaseHardware = EvtDeviceReleaseHardware;
    pnp.EvtDeviceQueryRemove     = EvtDeviceQueryRemove;
    pnp.EvtDeviceD0Entry         = EvtDeviceD0Entry;
    pnp.EvtDeviceD0Exit          = EvtDeviceD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES devAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&devAttr, DEVICE_CONTEXT);

    WDFDEVICE device = nullptr;
    st = WdfDeviceCreate(&DeviceInit, &devAttr, &device);
    if (!NT_SUCCESS(st)) return st;

    DEVICE_CONTEXT* ctx = GetDeviceContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device = device;
    ctx->IpaIrqInfo.gsiVector = kActiveIpaSocProfile.ipaIrqGsi;
    ctx->GsiIrqInfo.gsiVector = kActiveIpaSocProfile.gsiIrqGsi;
    ctx->Fw.Init(device);
    ctx->Gsi.Init();
    ctx->PoFx.Init();
    ctx->Smp2p.Reset();
    ctx->Smp2pClient.Init(&ctx->Smp2p, &ctx->Flags);
    LoadDriverConfig(ctx);

    WDF_OBJECT_ATTRIBUTES lockAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttr);
    lockAttr.ParentObject = device;
    st = WdfWaitLockCreate(&lockAttr, &ctx->CtrlLock);
    if (!NT_SUCCESS(st)) return st;

    KeInitializeSpinLock(&ctx->PmLock);
    ctx->Smp2pClient.Wake = QueryWake;
    ctx->Smp2pClient.WakeContext = ctx;
    WDF_WORKITEM_CONFIG work{};
    WDF_WORKITEM_CONFIG_INIT(&work, PmWorker);
    work.AutomaticSerialization = FALSE;
    st = WdfWorkItemCreate(&work, &lockAttr, &ctx->PmWork);
    if (!NT_SUCCESS(st)) return st;
    WDF_TIMER_CONFIG timer{};
    WDF_TIMER_CONFIG_INIT(&timer, IdleExpired);
    timer.AutomaticSerialization = FALSE;
    st = WdfTimerCreate(&timer, &lockAttr, &ctx->IdleTimer);
    if (!NT_SUCCESS(st)) return st;

    // Bind PnP interrupts in order (ipa-irq, gsi-irq) matching qcipa7325.sys
    // IPARegisterInterruptRoutines (0x1400291F8): pass WDF_NO_OBJECT_ATTRIBUTES when
    // AutomaticSerialization = FALSE (KMDF 1.11+ rejects explicit ParentObject otherwise!).
    {
        WDF_INTERRUPT_CONFIG ipaCfg{};
        WDF_INTERRUPT_CONFIG_INIT(&ipaCfg, EvtIpaInterruptIsr, EvtIpaInterruptDpc);
        if (ctx->IdleCollapseMs) {
            WDF_INTERRUPT_CONFIG_INIT(&ipaCfg, PassiveIpaIsr, nullptr);
            ipaCfg.PassiveHandling = TRUE;
        }
        ipaCfg.AutomaticSerialization = FALSE;
        ipaCfg.ShareVector = WdfUseDefault;
        ipaCfg.ReportInactiveOnPowerDown = WdfUseDefault;
        const NTSTATUS irqSt = WdfInterruptCreate(device, &ipaCfg, WDF_NO_OBJECT_ATTRIBUTES, &ctx->IpaInterrupt);
        ctx->IpaIrqInfo.connectStatus = static_cast<uint32_t>(irqSt);
        if (NT_SUCCESS(irqSt)) {
            ctx->IpaIrqInfo.connected = 1U;
            SetFlag(ctx, EPIIPA_FLAG_IPA_IRQ_CONNECTED);
        }
    }
    {
        WDF_INTERRUPT_CONFIG gsiCfg{};
        WDF_INTERRUPT_CONFIG_INIT(&gsiCfg, EvtGsiInterruptIsr, EvtGsiInterruptDpc);
        gsiCfg.AutomaticSerialization = FALSE;
        gsiCfg.ShareVector = WdfUseDefault;
        gsiCfg.ReportInactiveOnPowerDown = WdfUseDefault;
        const NTSTATUS irqSt = WdfInterruptCreate(device, &gsiCfg, WDF_NO_OBJECT_ATTRIBUTES, &ctx->GsiInterrupt);
        ctx->GsiIrqInfo.connectStatus = static_cast<uint32_t>(irqSt);
        if (NT_SUCCESS(irqSt)) {
            ctx->GsiIrqInfo.connected = 1U;
            SetFlag(ctx, EPIIPA_FLAG_GSI_IRQ_CONNECTED);
        }
    }

    // Publish direct-call WDF query interface for EpiMbb.sys.
    EPIIPA_DATA_INTERFACE dataIface{};
    InitDataInterfaceStruct(ctx, dataIface);

    WDF_QUERY_INTERFACE_CONFIG qiCfg{};
    WDF_QUERY_INTERFACE_CONFIG_INIT(&qiCfg,
                                    reinterpret_cast<PINTERFACE>(&dataIface),
                                    &GUID_EPIIPA_DATA_INTERFACE,
                                    nullptr);
    st = WdfDeviceAddQueryInterface(device, &qiCfg);
    if (!NT_SUCCESS(st)) return st;

    // Publish device interface so EpiMbb.sys (ROOT\EPIMBB) can discover & bind dynamically.
    st = WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_EPIIPA, nullptr);
    if (!NT_SUCCESS(st)) return st;

    st = WdfDeviceCreateSymbolicLink(device, &dosName);
    if (!NT_SUCCESS(st)) return st;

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
