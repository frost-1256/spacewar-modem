// SPDX-License-Identifier: MIT
// Pure C++17 SM7325 / SC7280 IPA v4.11 + GSI v2.x hardware definitions, endpoint table,
// zero-alloc GSI TRE/Event ring state machine, SRAM layout, SMMU-500 stream decoder,
// SMP2P "ipa" handshake state machine, ELF32 yupik_ipa_fws.elf validator, and
// zero-alloc QMAPv5 UL/DL framing helpers (wire-compatible with src/common/qmap_wire.hxx).
//
// Zero WDK, Win32, or STL heap dependencies: compiles identically in ARM64 /kernel KMDF
// and x64 host ASan unit tests.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "epiipa_ioctl.h"

namespace epi::modem::ipa {

// ============================================================================
// 1. SM7325 / Spacewar Hardware Memory Map & Constants
//    Verified from spacewar.dts, sc7280.dtsi, DSDT.dsl, qcipa7325.inf.
// ============================================================================
constexpr uint64_t kIpaAcpiBar0PhysBase   = 0x01E40000ULL;
constexpr uint32_t kIpaAcpiBar0Size       = 0x00060000U;
constexpr uint64_t kIpaRegPhysBase        = 0x01E40000ULL;
constexpr uint32_t kIpaRegSize            = 0x00008000U;
constexpr uint64_t kIpaSramPhysBase       = 0x01E50000ULL;
constexpr uint32_t kIpaSramOffsetInBar0   = 0x00010000U;
constexpr uint32_t kIpaSramSize           = 0x00004AD0U;  // sc7280.dtsi ipa-shared

constexpr uint64_t kGsiAcpiBar1PhysBase   = 0x01E00000ULL;
constexpr uint32_t kGsiAcpiBar1Size       = 0x00030000U;
constexpr uint64_t kGsiPhysBase           = 0x01E04000ULL;
constexpr uint32_t kGsiOffsetInBar1       = 0x00004000U;
constexpr uint32_t kGsiSize               = 0x00023000U;  // spacewar.dts / sc7280.dtsi

constexpr uint32_t kIpaIrqSpi             = 654U;         // 0x28E
constexpr uint32_t kIpaIrqGsi             = 686U;         // 0x2AE (DSDT)
constexpr uint32_t kGsiIrqSpi             = 432U;         // 0x1B0
constexpr uint32_t kGsiIrqGsi             = 464U;         // 0x1D0 (DSDT)

constexpr uint32_t kIpaHwVerDts           = 0x14U;        // qcom,ipa-hw-ver = <0x14> (v4.11)
constexpr uint32_t kGsiEeAp               = 0U;           // qcom,ee = <0x00>
constexpr uint32_t kIpaPasId              = 15U;          // qcom,pas-id = <0x0f>

// Carveouts & PIL Reserved bounds (MemoryMapLib.c, spacewar.dts, qcpilEXT7325.inf, docs/PIL.md)
constexpr uint64_t kPilReservedBase       = 0x85800000ULL;
constexpr uint64_t kPilReservedEnd        = 0x9C700000ULL;
constexpr uint64_t kDhmsCarveoutBase      = 0x8B200000ULL;  // XPU-protected DHMS on Windows SM7325
constexpr uint64_t kDhmsCarveoutEnd       = 0x8B800000ULL;
constexpr uint64_t kMpssCarveoutBase      = 0x8B800000ULL;
constexpr uint64_t kMpssCarveoutEnd       = 0x9AE00000ULL;
constexpr uint64_t kIpaFwCarveoutDts      = 0x8B700000ULL;  // Android DTS (inside Windows DHMS!)
constexpr uint64_t kIpaFwCarveoutPilc     = 0x8B100000ULL;  // qcpilEXT7325.inf (Windows SM7325 IPA PIL)
constexpr uint64_t kIpaFwCarveoutDefault  = kIpaFwCarveoutPilc;
constexpr uint32_t kIpaFwCarveoutSize     = 0x00010000U;    // 64 KiB
constexpr uint32_t kIpaFwContigAllocSize  = 0x00063000U;    // qcipa7325.sys 0x14000F598
constexpr uint32_t kIpaFwContigBoundary   = 0x00080000U;    // qcipa7325.sys 0x14000F1DC (512 KiB)
// Note: IPA_REG + 0x4034 is IPA_SUSPEND_IRQ_EN_EE_n (qcipa7325.sys 0x140014F78
// IPAHalDisableSuspendIRQForEndpoint), NOT clock gating. Clock gating is IPA_CLKON_CFG (+0x44).
constexpr uint64_t kIpaGsiCarveoutDts     = 0x8B710000ULL;  // spacewar.dts ipa_gsi@8b710000
constexpr uint32_t kIpaGsiCarveoutSize    = 0x0000A000U;    // 40 KiB

// OCIMEM & APPS SMMU-500 (spacewar.dts, qcipa7325.inf, IORT.dsl)
constexpr uint32_t kIpaOciMemPhysBase     = 0x146A8000U;
constexpr uint32_t kIpaOciMemSize         = 0x00002000U;
constexpr uint32_t kIpaSmmuIovaPoolBase   = 0x20000000U;
constexpr uint32_t kIpaSmmuIovaPoolSize   = 0x20000000U;
constexpr uint64_t kAppsSmmuPhysBase      = 0x15000000ULL;
constexpr uint32_t kAppsSmmuSize          = 0x00080000U;
constexpr uint32_t kIpaSmmuSidAp          = 0x0480U;
constexpr uint32_t kIpaSmmuSidWlan        = 0x0481U;
constexpr uint32_t kIpaSmmuSidUc          = 0x0482U;
constexpr uint32_t kIpaSmmuSid11ad        = 0x0483U;
constexpr uint32_t kIpaSmmuSidAux         = 0x0484U;

constexpr uint32_t kIpaSmmuSids[EPIIPA_SMMU_SID_COUNT] = {
    kIpaSmmuSidAp, kIpaSmmuSidWlan, kIpaSmmuSidUc, kIpaSmmuSid11ad, kIpaSmmuSidAux};

constexpr uint32_t kPageSize              = 0x1000U;
constexpr uint64_t kMaxPhysAddr32         = 0x00000000FFFFFFFFULL;

// Validates that an IPA firmware load carveout [addr, addr + size) is:
//  - non-empty, 4 KiB aligned, < 4 GiB, overflow-free
//  - inside PIL Reserved [0x85800000, 0x9C700000)
//  - strictly disjoint from MPSS [0x8B800000, 0x9AE00000)
//  - strictly disjoint from XPU-protected DHMS [0x8B200000, 0x8B800000) unless allow_dhms_override=true
inline bool IsValidFwCarveout(uint64_t addr, uint32_t size, bool allow_dhms_override = false) noexcept {
    if (addr == 0ULL || size == 0U || size > 0x00100000U) {
        return false;
    }
    if ((addr & (kPageSize - 1U)) != 0ULL || (size & (kPageSize - 1U)) != 0U) {
        return false;
    }
    if (addr > kMaxPhysAddr32 || (static_cast<uint64_t>(size) - 1ULL) > (kMaxPhysAddr32 - addr)) {
        return false;
    }
    const uint64_t end = addr + static_cast<uint64_t>(size);
    if (addr < kPilReservedBase || end > kPilReservedEnd) {
        return false;
    }
    // Reject any overlap with MPSS [kMpssCarveoutBase, kMpssCarveoutEnd).
    if (addr < kMpssCarveoutEnd && end > kMpssCarveoutBase) {
        return false;
    }
    // Reject overlap with Windows DHMS [0x8B200000, 0x8B800000) unless explicitly overridden.
    if (!allow_dhms_override && addr < kDhmsCarveoutEnd && end > kDhmsCarveoutBase) {
        return false;
    }
    return true;
}

inline bool IsPhysRangeBelow4GiB(uint64_t addr, uint32_t size) noexcept {
    if (addr == 0ULL || size == 0U) {
        return false;
    }
    if ((addr & (kPageSize - 1U)) != 0ULL || (size & (kPageSize - 1U)) != 0U) {
        return false;
    }
    if (addr > kMaxPhysAddr32) {
        return false;
    }
    return (static_cast<uint64_t>(size) - 1ULL) <= (kMaxPhysAddr32 - addr);
}

// ============================================================================
// 2. TrustZone PAS SMC Constants & Builders (Verified from qcpil.sys & qcipa7325.sys)
// ============================================================================
constexpr uint32_t kScmPasInitImage           = 0x02000201U;
constexpr uint32_t kScmPasInitImageParamId    = 0x00000082U;  // 2 args: (VAL pas_id, RW meta_pa)
constexpr uint32_t kScmPasMemSetup            = 0x02000202U;
constexpr uint32_t kScmPasMemSetupParamId     = 0x00000003U;  // 3 args: (VAL pas_id, VAL addr, VAL size)
constexpr uint32_t kScmPasAuthAndReset        = 0x02000205U;
constexpr uint32_t kScmPasAuthAndResetParamId = 0x00000001U;  // 1 arg:  (VAL pas_id)
constexpr uint32_t kScmPasShutdown            = 0x02000206U;
constexpr uint32_t kScmPasShutdownParamId     = 0x00000001U;  // 1 arg:  (VAL pas_id)

#pragma pack(push, 1)
struct PasSmcCall {
    uint32_t smc_id;
    uint32_t param_id;
    uint64_t args[10];
};
#pragma pack(pop)
static_assert(sizeof(PasSmcCall) == 0x58, "QCTREE_SMC_IN ABI size");

inline bool BuildPasInitImageSmc(uint32_t pas_id, uint64_t meta_pa, PasSmcCall& out) noexcept {
    memset(&out, 0, sizeof(out));
    if (pas_id == 0U || meta_pa == 0ULL || meta_pa > kMaxPhysAddr32) {
        return false;
    }
    out.smc_id   = kScmPasInitImage;
    out.param_id = kScmPasInitImageParamId;
    out.args[0]  = pas_id;
    out.args[1]  = meta_pa;
    return true;
}

inline bool BuildPasMemSetupSmc(uint32_t pas_id, uint64_t load_pa, uint32_t size, PasSmcCall& out,
                                bool allow_dhms_override = false) noexcept {
    memset(&out, 0, sizeof(out));
    if (pas_id == 0U || !IsValidFwCarveout(load_pa, size, allow_dhms_override)) {
        return false;
    }
    out.smc_id   = kScmPasMemSetup;
    out.param_id = kScmPasMemSetupParamId;
    out.args[0]  = pas_id;
    out.args[1]  = load_pa;
    out.args[2]  = size;
    return true;
}

// HLOS contiguous RAM variant matching qcipa7325.sys (0x14000F138 / 0x14000ECE8):
// accepts any 4 KiB-aligned < 4 GiB contiguous buffer disjoint from MPSS and DHMS.
inline bool BuildPasMemSetupHlosSmc(uint32_t pas_id, uint64_t load_pa, uint32_t size, PasSmcCall& out) noexcept {
    memset(&out, 0, sizeof(out));
    if (pas_id == 0U || !IsPhysRangeBelow4GiB(load_pa, size)) {
        return false;
    }
    const uint64_t end = load_pa + static_cast<uint64_t>(size);
    if (load_pa < kMpssCarveoutEnd && end > kMpssCarveoutBase) {
        return false;
    }
    if (load_pa < kDhmsCarveoutEnd && end > kDhmsCarveoutBase) {
        return false;
    }
    out.smc_id   = kScmPasMemSetup;
    out.param_id = kScmPasMemSetupParamId;
    out.args[0]  = pas_id;
    out.args[1]  = load_pa;
    out.args[2]  = size;
    return true;
}

inline void BuildPasAuthResetSmc(uint32_t pas_id, PasSmcCall& out) noexcept {
    memset(&out, 0, sizeof(out));
    out.smc_id   = kScmPasAuthAndReset;
    out.param_id = kScmPasAuthAndResetParamId;
    out.args[0]  = pas_id;
}

inline void BuildPasShutdownSmc(uint32_t pas_id, PasSmcCall& out) noexcept {
    memset(&out, 0, sizeof(out));
    out.smc_id   = kScmPasShutdown;
    out.param_id = kScmPasShutdownParamId;
    out.args[0]  = pas_id;
}

// ============================================================================
// 3. IPA v4.11 Register Offsets (relative to ipa-reg = 0x01E40000)
//    Binary-verified against qcipa7325.sys ResetIPAHW (0x1400080C8),
//    0x14000C1A8, InitializeIPACore (0x140007728), IPAConfigureEndPoint
//    (0x140015140), IPAHalDisableClockGating* (0x140015740/0x140015830),
//    IPAHalDisableHOLBMasking (0x140015920), and ipa_hal_get_irq_reason (0x140015B00).
// ============================================================================
constexpr uint32_t kIpaRegVersion           = 0x00000030U;
constexpr uint32_t kIpaRegCompCfg           = 0x0000003CU;
constexpr uint32_t kIpaRegCompSwReset       = 0x00000040U;
constexpr uint32_t kIpaRegClkonCfg          = 0x00000044U;
constexpr uint32_t kIpaRegRoute             = 0x00000048U;
constexpr uint32_t kIpaRegSharedMemSize     = 0x00000054U;
constexpr uint32_t kIpaRegIdleIndCfg        = 0x00000074U;
constexpr uint32_t kIpaRegQsbMaxWrites      = 0x00000078U;
constexpr uint32_t kIpaRegStateAggrActive   = 0x0000010CU;
constexpr uint32_t kIpaRegBcr               = 0x000001D0U;
constexpr uint32_t kIpaRegLocalPktProcCtx   = 0x000001E8U;
constexpr uint32_t kIpaRegHolbDropMask      = 0x000001FCU;
constexpr uint32_t kIpaRegTimersXoClkDiv    = 0x00000250U;
constexpr uint32_t kIpaRegTimersPulseGran   = 0x00000254U;

constexpr uint32_t kIpaRegSrcRsrcGrp01Type0 = 0x00000400U;
constexpr uint32_t kIpaRegDstRsrcGrp01Type0 = 0x00000404U;
constexpr uint32_t kIpaRegSrcRsrcGrp01Type1 = 0x00000420U;
constexpr uint32_t kIpaRegDstRsrcGrp01Type1 = 0x00000424U;
constexpr uint32_t kIpaRegSrcRsrcGrp01Type2 = 0x00000440U;
constexpr uint32_t kIpaRegDstRsrcGrp01Type2 = 0x00000444U;
constexpr uint32_t kIpaRegSrcRsrcGrp01Type3 = 0x00000460U;
constexpr uint32_t kIpaRegDstRsrcGrp01Type3 = 0x00000464U;
constexpr uint32_t kIpaRegSrcRsrcGrp01Type4 = 0x00000480U;
constexpr uint32_t kIpaRegDstRsrcGrp01Type4 = 0x00000484U;
constexpr uint32_t kIpaRegSrcRsrcGrp23Type0 = 0x00000500U;
constexpr uint32_t kIpaRegDstRsrcGrp23Type0 = 0x00000504U;
constexpr uint32_t kIpaRegSrcRsrcGrp23Type1 = 0x00000520U;
constexpr uint32_t kIpaRegDstRsrcGrp23Type1 = 0x00000524U;

constexpr uint32_t kIpaRegEndpInitCfgBase     = 0x00000808U;
constexpr uint32_t kIpaRegEndpInitHdrBase     = 0x00000810U;
constexpr uint32_t kIpaRegEndpInitHdrExtBase  = 0x00000814U;
constexpr uint32_t kIpaRegEndpInitHdrMetaBase = 0x00000818U;
constexpr uint32_t kIpaRegEndpInitModeBase    = 0x00000820U;
constexpr uint32_t kIpaRegEndpInitAggrBase    = 0x00000824U;
constexpr uint32_t kIpaRegEndpInitHolbEnBase  = 0x0000082CU;
constexpr uint32_t kIpaRegEndpInitHolbTmrBase = 0x00000830U;
constexpr uint32_t kIpaRegEndpInitDeaggrBase  = 0x00000834U;
constexpr uint32_t kIpaRegEndpInitRsrcGrpBase = 0x00000838U;
constexpr uint32_t kIpaRegEndpInitSeqBase     = 0x0000083CU;
constexpr uint32_t kIpaRegEndpInitStatusBase  = 0x00000840U;
constexpr uint32_t kIpaRegEndpInitStride      = 0x00000070U;

constexpr uint32_t kIpaRegIrqStts           = 0x00004008U;
constexpr uint32_t kIpaRegIrqEn             = 0x0000400CU;
constexpr uint32_t kIpaRegIrqClr            = 0x00004010U;
constexpr uint32_t kIpaRegIrqSuspendInfo    = 0x00004030U;
constexpr uint32_t kIpaRegIrqSuspendEn      = 0x00004034U;
constexpr uint32_t kIpaRegIrqSuspendClr     = 0x00004038U;
constexpr uint32_t kIpaIrqValidMask         = 0x3FBFFFFDU;  // qcipa7325.sys 0x140015CA0 / 0x140015AF8
constexpr uint32_t kIpaIrqSuspendMask       = 0x007FFE00U;  // qcipa7325.sys 0x140015BA8

// Core init constants (verified from qcipa7325.sys 0x140008180..0x140008290, 0x140015740..0x1400159B4)
constexpr uint32_t kIpaIdleIndCfgVal        = 0x00000028U;
constexpr uint32_t kIpaQsbMaxWritesVal      = 0x00000088U;
constexpr uint32_t kIpaTimersPulseGranVal   = 0x00000123U;
constexpr uint32_t kIpaLocalPktProcCtxVal   = 0x00000AD0U;
constexpr uint32_t kIpaClkonMiscDisableBit  = 0x00000008U;
constexpr uint32_t kIpaClkonGlobDisableBits = 0x30000000U;
constexpr uint32_t kIpaRoutePreserveMask    = 0xFEC00012U;
constexpr uint32_t kIpaRouteDefaultVal      = 0x00000012U;
constexpr uint32_t kIpaHolbMaskKeepOuter    = 0xFFF80003U;
constexpr uint32_t kIpaHolbMaskKeepInner    = 0x0007EFFCU;  // clears bit 12

constexpr uint32_t IpaEndpInitOff(uint32_t base, uint32_t ep) noexcept {
    return base + ep * kIpaRegEndpInitStride;
}
constexpr uint32_t IpaEndpInitCfgOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitCfgBase, ep);
}
constexpr uint32_t IpaEndpInitHdrOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitHdrBase, ep);
}
constexpr uint32_t IpaEndpInitHdrExtOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitHdrExtBase, ep);
}
constexpr uint32_t IpaEndpInitHdrMetaOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitHdrMetaBase, ep);
}
constexpr uint32_t IpaEndpInitModeOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitModeBase, ep);
}
constexpr uint32_t IpaEndpInitAggrOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitAggrBase, ep);
}
constexpr uint32_t IpaEndpInitHolbEnOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitHolbEnBase, ep);
}
constexpr uint32_t IpaEndpInitHolbTmrOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitHolbTmrBase, ep);
}
constexpr uint32_t IpaEndpInitDeaggrOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitDeaggrBase, ep);
}
constexpr uint32_t IpaEndpInitRsrcGrpOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitRsrcGrpBase, ep);
}
constexpr uint32_t IpaEndpInitSeqOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitSeqBase, ep);
}
constexpr uint32_t IpaEndpInitStatusOff(uint32_t ep) noexcept {
    return IpaEndpInitOff(kIpaRegEndpInitStatusBase, ep);
}

// Per-endpoint INIT_SEQ (+0x83C) & RSRC_GRP (+0x838) table matching qcipa7325.sys 0x140072D00
struct IpaEpRsrcSeqEntry {
    uint32_t ep;
    uint32_t is_tx;
    uint32_t init_seq;  // 0xFFFFFFFF = leave unchanged
    uint32_t rsrc_grp;  // 3 = leave unchanged
};

constexpr IpaEpRsrcSeqEntry kIpaEpRsrcSeqTable[] = {
    {0U,  1U, 0x00000006U, 0U},
    {1U,  1U, 0x00000000U, 3U},
    {2U,  1U, 0x00000804U, 0U},  // AP_MODEM_TX (EE0 ch=2, ev=3)
    {3U,  1U, 0x00000006U, 3U},  // AP tethered TX (EE0 ch=3, ev=3)
    {4U,  1U, 0xFFFFFFFFU, 3U},
    {5U,  1U, 0xFFFFFFFFU, 2U},  // MODEM_AP_TX (EE1 ch=0 — NOT AP!)
    {6U,  1U, 0x00000006U, 3U},
    {7U,  1U, 0x00000006U, 0U},  // AP_COMMAND_TX (EE0 ch=5, ev=2)
    {8U,  1U, 0xFFFFFFFFU, 2U},
    {9U,  0U, 0xFFFFFFFFU, 0U},  // AP_LAN_RX / STATUS (EE0 ch=14, ev=1)
    {10U, 0U, 0xFFFFFFFFU, 3U},
    {11U, 0U, 0xFFFFFFFFU, 3U},
    {12U, 0U, 0xFFFFFFFFU, 3U},
    {13U, 0U, 0xFFFFFFFFU, 3U},
    {14U, 0U, 0xFFFFFFFFU, 3U},
    {15U, 0U, 0xFFFFFFFFU, 3U},
    {16U, 0U, 0xFFFFFFFFU, 0U},  // AP_MODEM_RX (EE0 ch=7, ev=9)
    {17U, 0U, 0xFFFFFFFFU, 0U},
    {18U, 1U, 0xFFFFFFFFU, 3U},
    {19U, 0U, 0xFFFFFFFFU, 0U},
    {20U, 0U, 0xFFFFFFFFU, 3U},
    {21U, 0U, 0xFFFFFFFFU, 3U},
    {22U, 0U, 0xFFFFFFFFU, 0U},
};
constexpr size_t kIpaEpRsrcSeqCount = sizeof(kIpaEpRsrcSeqTable) / sizeof(kIpaEpRsrcSeqTable[0]);

// SRC/DST resource group limit writes (verified against qcipa7325.sys 0x14000C204..0x14000C3A8)
struct IpaRsrcLimitRule {
    uint32_t offset;
    uint32_t preserve_mask;
    uint32_t set_val;
};

constexpr IpaRsrcLimitRule kIpaRsrcLimits[] = {
    {kIpaRegSrcRsrcGrp01Type0, 0xC0C0C6C6U, 0x00000606U},
    {kIpaRegSrcRsrcGrp01Type1, 0xC0C0C8C8U, 0x00000808U},
    {kIpaRegSrcRsrcGrp01Type2, 0xC0C0D2D2U, 0x00001212U},
    {kIpaRegSrcRsrcGrp01Type3, 0xC0C0C2C2U, 0x00000202U},
    {kIpaRegSrcRsrcGrp01Type4, 0xC0C0CFCFU, 0x00000F0FU},
    {kIpaRegSrcRsrcGrp23Type0, 0xC0C0C3C3U, 0x00000303U},
    {kIpaRegSrcRsrcGrp23Type1, 0xC0C0C2C2U, 0x00000202U},
    {kIpaRegDstRsrcGrp01Type0, 0xC0C0C0C0U, 0x00000000U},
    {kIpaRegDstRsrcGrp01Type1, 0xC0C0C0C0U, 0x00000000U},
    {kIpaRegDstRsrcGrp01Type2, 0xC0C0C0C0U, 0x00000000U},
    {kIpaRegDstRsrcGrp01Type3, 0xC0C0C0C0U, 0x00000000U},
    {kIpaRegDstRsrcGrp01Type4, 0xC0C0C0C0U, 0x00000000U},
    {kIpaRegDstRsrcGrp23Type0, 0xC0C0D9D9U, 0x00001919U},
    {kIpaRegDstRsrcGrp23Type1, 0xC0C0C0C0U, 0x00000000U},
};
constexpr size_t kIpaRsrcLimitCount = sizeof(kIpaRsrcLimits) / sizeof(kIpaRsrcLimits[0]);

// Clean-room IPA v4.11 endpoint register bitfield encoders
// Verified against qcipa7325.sys IPAConfigureEndPoint (0x140015140) and
// IPAHalGetEPModeFromType (0x140014DF8: mode type 1 [DMA] -> register value 3).
constexpr uint32_t kIpaEpModeBasic     = 0U;  // Routing / filtering
constexpr uint32_t kIpaEpModeDma       = 3U;  // Direct DMA to (destPipe << 4) | 3
constexpr uint32_t kIpaEpAggrDisable     = 0U;
constexpr uint32_t kIpaEpAggrEnable      = 1U;
constexpr uint32_t kIpaEpAggrDeaggr      = 2U;
constexpr uint32_t kIpaEpAggrTypeQmap    = 3U;  // legacy name (RNDIS on IPA v4.11)
constexpr uint32_t kIpaEpAggrTypeGeneric = 4U;  // QMAP/Generic aggregation on IPA v4.11 (qcipa7325.sys)
constexpr uint32_t kIpaEpAlign4Bytes     = 2U;  // encoded as (2 << 10) = 0x800

// Exact SM7325 AP_MODEM_TX (ep=2) & AP_MODEM_RX (ep=16) register OR values verified from
// qcipa7325.sys (2E64 / D414 / 15140..15708) & qcmbbnetadapterfilter7325.sys (2830..2C24).
constexpr uint32_t kIpaEp2CfgVal         = 0x0000000AU;  // UL csum + metadata
constexpr uint32_t kIpaEp2HdrVal         = 0x08280048U;  // 8-byte QMAP header
constexpr uint32_t kIpaEp2HdrExtVal      = 0x0000080BU;  // 4B align + pad/len flags
constexpr uint32_t kIpaEp2HdrMetaMask    = 0x00000000U;
constexpr uint32_t kIpaEp2AggrVal        = 0x08000012U;  // UL deaggregation (en=2, Generic=4)
constexpr uint32_t kIpaEp2DeaggrVal      = 0x00000008U;  // deagg size = 8 B

constexpr uint32_t kIpaEp16CfgVal        = 0x00000004U;  // DL csum offload
constexpr uint32_t kIpaEp16HdrVal        = 0x002800C8U;  // 8-byte QMAP header
constexpr uint32_t kIpaEp16HdrExtVal     = 0x0000000BU;
constexpr uint32_t kIpaEp16HdrMetaMask   = 0xFF000000U;  // mux_id byte in metadata
constexpr uint32_t kIpaEp16AggrVal16K    = 0x0C2851F1U;  // en=1, Generic=4, 16 KiB hard limit, time=5, pkt=20

constexpr uint32_t EncodeIpaEndpCfg(uint32_t prev, bool fragOffload, uint32_t csOffload,
                                    uint32_t csMetaHdrOff) noexcept {
    uint32_t v = fragOffload ? 1U : 0U;
    if (csOffload <= 3U) {
        v |= (csOffload & 0x3U) << 1;
    }
    if (csMetaHdrOff <= 0xFU) {
        v |= (csMetaHdrOff & 0xFU) << 3;
    }
    return (prev & 0xFFFFFE80U) | v;
}

constexpr uint32_t EncodeIpaEndpHdr(uint32_t prev, uint32_t hdrLen, bool metaValid, uint32_t metaOff,
                                    uint32_t pktSizeOff, bool pktSizeValid, uint32_t constLen,
                                    bool a5Mux) noexcept {
    uint32_t v = (hdrLen <= 0x3FU) ? hdrLen : 0U;
    if (metaValid) {
        v |= (1U << 6);
        if (metaOff <= 0x3FU) {
            v |= metaOff << 7;
        }
    }
    if (pktSizeOff <= 0x3FU) {
        v |= pktSizeOff << 13;
    }
    if (pktSizeValid) {
        v |= (1U << 19);
    }
    if (constLen <= 0x3FU) {
        v |= constLen << 20;
    }
    if (a5Mux) {
        v |= (1U << 27);
    }
    return (prev & 0x04000000U) | v;
}

constexpr uint32_t EncodeIpaEndpHdrExt(uint32_t prev, bool endiannessBig, uint32_t alignEnc,
                                       bool payloadIncPad, uint32_t totalLenOrPadMode,
                                       uint32_t totalLenOrPadOff) noexcept {
    uint32_t v = endiannessBig ? 1U : 0U;
    if (!payloadIncPad) {
        v |= (1U << 3);
    }
    if (alignEnc >= 1U && alignEnc <= 6U) {
        v |= (alignEnc << 10);
    }
    if (totalLenOrPadMode == 1U) {
        v |= (1U << 1) | ((totalLenOrPadOff & 0x3FU) << 4);
    } else if (totalLenOrPadMode == 2U) {
        v |= (3U << 1) | ((totalLenOrPadOff & 0x3FU) << 4);
    }
    return (prev & 0xFFC0C000U) | v;
}

constexpr uint32_t EncodeIpaEndpMode(uint32_t prev, uint32_t mode, uint32_t destPipe = 0U) noexcept {
    uint32_t v = mode & 0x7U;
    if (mode == kIpaEpModeDma) {
        v = ((destPipe & 0x1FU) << 4) | kIpaEpModeDma;
    }
    return (prev & 0x80000E00U) | v;
}

// ============================================================================
// 3b. IPA v4.11 Immediate Command Constants & Builders (AP_COMMAND_TX ep=7, ch=5)
//     Binary-verified against qcipa7325.sys InitializeIPACore (0x140007B98..0x140007D28),
//     0x1400084F0 (HDR_INIT_LOCAL), 0x140008788 (HDR_INIT_SYSTEM),
//     0x140008A60 (IP_V4_ROUTING_INIT), 0x140008DA0 (IP_V6_ROUTING_INIT),
//     0x1400090D8 (IP_V4_FILTER_INIT), 0x140009498 (IP_V6_FILTER_INIT),
//     0x14000B7E0 (IPACoreFillFltrTblHeader), and 0x14000D620 (IPAGSISendCmdToGSI).
// ============================================================================
constexpr uint16_t kIpaImmCmdIpV4FilterInit  = 0x0003U;
constexpr uint16_t kIpaImmCmdIpV6FilterInit  = 0x0004U;
constexpr uint16_t kIpaImmCmdIpV4RouteInit   = 0x0007U;
constexpr uint16_t kIpaImmCmdIpV6RouteInit   = 0x0008U;
constexpr uint16_t kIpaImmCmdHdrInitLocal    = 0x0009U;
constexpr uint16_t kIpaImmCmdHdrInitSystem   = 0x000AU;

constexpr uint32_t kIpaHdrInitLocalBufBytes  = 0x0440U;
constexpr uint32_t kIpaHdrInitLocalArg       = 0x00688440U;  // (0x688 << 12) | 0x440
constexpr uint32_t kIpaHdrInitSystemMagic    = 0xDEADC0FEU;
constexpr uint32_t kIpaTblInitEntryBytes     = 0x0078U;      // 15 x uint64_t
constexpr uint32_t kIpaTblInitEntryCount     = 15U;
constexpr uint64_t kIpaFltrInitEpBitmap      = 0x000000000000024AULL;  // popcount == 4

constexpr uint64_t kIpaV4RouteNhashEntry     = 0x0000000000011081ULL;
constexpr uint64_t kIpaV4RouteHashEntry      = 0x0000000000010881ULL;
constexpr uint64_t kIpaV4RoutePackedOff      = 0x0005080780488078ULL;  // hash(0x488,0x78) nhash(0x508,0x78)
constexpr uint64_t kIpaV6RouteNhashEntry     = 0x0000000000010081ULL;
constexpr uint64_t kIpaV6RouteHashEntry      = 0x000000000000F881ULL;
constexpr uint64_t kIpaV6RoutePackedOff      = 0x0006080780588078ULL;  // hash(0x588,0x78) nhash(0x608,0x78)
constexpr uint64_t kIpaV4FilterNhashEntry    = 0x0000000000013081ULL;
constexpr uint64_t kIpaV4FilterHashEntry     = 0x0000000000012881ULL;
constexpr uint64_t kIpaV4FilterPackedOff     = 0x0003080780288078ULL;  // hash(0x288,0x78) nhash(0x308,0x78)
constexpr uint64_t kIpaV6FilterNhashEntry    = 0x0000000000012081ULL;
constexpr uint64_t kIpaV6FilterHashEntry     = 0x0000000000011881ULL;
constexpr uint64_t kIpaV6FilterPackedOff     = 0x0004080780388078ULL;  // hash(0x388,0x78) nhash(0x408,0x78)

constexpr uint32_t kIpaSramV4FltrClrOff0     = 0x00001590U;  // BAR0 + 0x11590 (cleared after IP_V4_FILTER_INIT)
constexpr uint32_t kIpaSramV4FltrClrOff1     = 0x00001594U;  // BAR0 + 0x11594

struct IpaImmCmdSpec {
    uint16_t opcode;
    uint32_t desc_bytes;
    uint32_t buf1_bytes;
    uint32_t buf2_bytes;
};

constexpr uint32_t PopcountU64(uint64_t v) noexcept {
    uint32_t c = 0U;
    while (v != 0ULL) {
        c += static_cast<uint32_t>(v & 1ULL);
        v >>= 1;
    }
    return c;
}

inline bool FillIpaFilterTblHeader(uint64_t epBitmap, uint64_t entryVal, uint8_t* dst, size_t dstLen) noexcept {
    if (!dst || dstLen < kIpaTblInitEntryBytes) {
        return false;
    }
    memset(dst, 0, kIpaTblInitEntryBytes);
    memcpy(dst, &epBitmap, sizeof(epBitmap));
    const uint32_t count = PopcountU64(epBitmap);
    if (count > (kIpaTblInitEntryCount - 1U)) {
        return false;
    }
    for (uint32_t i = 0U; i < count; ++i) {
        memcpy(dst + static_cast<size_t>(1U + i) * sizeof(uint64_t), &entryVal, sizeof(entryVal));
    }
    return true;
}

inline bool FillIpaRouteTblHeader(uint64_t entryVal, uint8_t* dst, size_t dstLen) noexcept {
    if (!dst || dstLen < kIpaTblInitEntryBytes) {
        return false;
    }
    for (uint32_t i = 0U; i < kIpaTblInitEntryCount; ++i) {
        memcpy(dst + static_cast<size_t>(i) * sizeof(uint64_t), &entryVal, sizeof(entryVal));
    }
    return true;
}

inline bool BuildIpaInitImmCmd(uint16_t opcode,
                               uint8_t* desc, size_t descCap,
                               uint8_t* buf1, size_t buf1Cap, uint64_t buf1Pa,
                               uint8_t* buf2, size_t buf2Cap, uint64_t buf2Pa,
                               IpaImmCmdSpec& outSpec) noexcept {
    outSpec = {};
    if (!desc || !buf1 || buf1Pa == 0ULL) {
        return false;
    }
    switch (opcode) {
        case kIpaImmCmdHdrInitLocal:
            if (descCap < 12U || buf1Cap < kIpaHdrInitLocalBufBytes) return false;
            memset(desc, 0, 12U);
            memset(buf1, 0, kIpaHdrInitLocalBufBytes);
            memcpy(desc, &buf1Pa, sizeof(buf1Pa));
            memcpy(desc + 8U, &kIpaHdrInitLocalArg, sizeof(kIpaHdrInitLocalArg));
            outSpec = {opcode, 12U, kIpaHdrInitLocalBufBytes, 0U};
            return true;

        case kIpaImmCmdHdrInitSystem:
            if (descCap < 8U || buf1Cap < 4U) return false;
            memset(desc, 0, 8U);
            memcpy(buf1, &kIpaHdrInitSystemMagic, sizeof(kIpaHdrInitSystemMagic));
            memcpy(desc, &buf1Pa, sizeof(buf1Pa));
            outSpec = {opcode, 8U, 4U, 0U};
            return true;

        case kIpaImmCmdIpV4RouteInit:
        case kIpaImmCmdIpV6RouteInit:
        case kIpaImmCmdIpV4FilterInit:
        case kIpaImmCmdIpV6FilterInit: {
            if (!buf2 || buf2Pa == 0ULL || descCap < 24U ||
                buf1Cap < kIpaTblInitEntryBytes || buf2Cap < kIpaTblInitEntryBytes) {
                return false;
            }
            uint64_t e1 = 0ULL, e2 = 0ULL, packed = 0ULL;
            bool isFilter = false;
            if (opcode == kIpaImmCmdIpV4RouteInit) {
                e1 = kIpaV4RouteNhashEntry; e2 = kIpaV4RouteHashEntry; packed = kIpaV4RoutePackedOff;
            } else if (opcode == kIpaImmCmdIpV6RouteInit) {
                e1 = kIpaV6RouteNhashEntry; e2 = kIpaV6RouteHashEntry; packed = kIpaV6RoutePackedOff;
            } else if (opcode == kIpaImmCmdIpV4FilterInit) {
                e1 = kIpaV4FilterNhashEntry; e2 = kIpaV4FilterHashEntry; packed = kIpaV4FilterPackedOff;
                isFilter = true;
            } else {
                e1 = kIpaV6FilterNhashEntry; e2 = kIpaV6FilterHashEntry; packed = kIpaV6FilterPackedOff;
                isFilter = true;
            }
            if (isFilter) {
                if (!FillIpaFilterTblHeader(kIpaFltrInitEpBitmap, e1, buf1, buf1Cap)) return false;
                if (!FillIpaFilterTblHeader(kIpaFltrInitEpBitmap, e2, buf2, buf2Cap)) return false;
            } else {
                if (!FillIpaRouteTblHeader(e1, buf1, buf1Cap)) return false;
                if (!FillIpaRouteTblHeader(e2, buf2, buf2Cap)) return false;
            }
            memset(desc, 0, 24U);
            memcpy(desc + 0U, &buf1Pa, sizeof(buf1Pa));
            memcpy(desc + 8U, &packed, 7U);  // bits[55:0] matching bfxil x8, x11, #0, #0x38
            memcpy(desc + 16U, &buf2Pa, sizeof(buf2Pa));
            outSpec = {opcode, 24U, kIpaTblInitEntryBytes, kIpaTblInitEntryBytes};
            return true;
        }
        default:
            return false;
    }
}

constexpr uint32_t EncodeIpaEndpAggr(uint32_t prev, uint32_t aggrEn, uint32_t aggrType,
                                     uint32_t byteLimit, uint32_t timeLimit, uint32_t pktLimit,
                                     bool forceClose, bool hardByteLimit) noexcept {
    uint32_t v = (aggrEn <= 3U ? aggrEn : 0U);
    if (aggrType <= 7U) {
        v |= aggrType << 2;
    }
    if (byteLimit <= 0x1FU) {
        v |= byteLimit << 5;
    }
    if (timeLimit <= 0x1FU) {
        v |= timeLimit << 12;
    }
    if (pktLimit <= 0x3FU) {
        v |= pktLimit << 17;
    }
    if (forceClose) {
        v |= (1U << 26);
    }
    if (hardByteLimit) {
        v |= (1U << 27);
    }
    return (prev & 0xF2000800U) | v;
}

constexpr uint32_t EncodeIpaEndpStatus(uint32_t prev, bool enable, uint32_t statusEndp) noexcept {
    uint32_t v = enable ? 1U : 0U;
    if (statusEndp <= 0x1FU) {
        v |= statusEndp << 1;
    }
    return (prev & 0xFFFFFDC0U) | v;
}

constexpr uint32_t EncodeIpaRoute(uint32_t prev) noexcept {
    return (prev & kIpaRoutePreserveMask) | kIpaRouteDefaultVal;
}

constexpr uint32_t EncodeIpaHolbMaskClear(uint32_t prev) noexcept {
    return (prev & kIpaHolbMaskKeepOuter) | (prev & kIpaHolbMaskKeepInner);
}

// ============================================================================
// 4. IPA v4.11 Local SRAM Layout (relative to 0x01E50000, size = 0x4AD0)
//    Strictly non-overlapping, 8-byte aligned regions verified by static_assert.
// ============================================================================
struct SramRegion {
    const char* name;
    uint32_t    offset;
    uint32_t    size;
};

constexpr SramRegion kIpaSramRegions[] = {
    {"uc_shared",          0x0000U, 0x0080U},
    {"uc_event_ring",      0x0080U, 0x1000U},
    {"ap_v4_filter_hash",  0x1080U, 0x0080U},
    {"ap_v4_filter_nhash", 0x1100U, 0x0080U},
    {"ap_v6_filter_hash",  0x1180U, 0x0080U},
    {"ap_v6_filter_nhash", 0x1200U, 0x0080U},
    {"modem_v4_route",     0x1280U, 0x0100U},
    {"modem_v6_route",     0x1380U, 0x0100U},
    {"modem_hdr",          0x1480U, 0x0200U},
    {"ap_hdr",             0x1680U, 0x0200U},
    {"modem_proc_ctx",     0x1880U, 0x0200U},
    {"ap_proc_ctx",        0x1A80U, 0x0200U},
    {"modem_mem",          0x1C80U, 0x2000U},
    {"stats_quota",        0x3C80U, 0x0400U},
    {"end_marker",         0x4080U, 0x0000U},
};

constexpr size_t kIpaSramRegionCount = sizeof(kIpaSramRegions) / sizeof(kIpaSramRegions[0]);

constexpr bool ValidateSramLayout() noexcept {
    uint32_t prev_end = 0U;
    for (size_t i = 0; i < kIpaSramRegionCount; ++i) {
        const SramRegion& r = kIpaSramRegions[i];
        if ((r.offset & 7U) != 0U || (r.size & 7U) != 0U) return false;
        if (r.offset < prev_end) return false;
        if (r.offset > kIpaSramSize || r.size > (kIpaSramSize - r.offset)) return false;
        prev_end = r.offset + r.size;
    }
    return prev_end <= kIpaSramSize;
}
static_assert(ValidateSramLayout(), "IPA v4.11 SRAM partitions must be aligned, disjoint, and fit kIpaSramSize");

// ============================================================================
// 5. GSI v2.5/v2.11 (IPA v4.11) Register Offsets (relative to gsi-base = 0x01E04000)
//    Binary-verified against qcipa7325.sys (GSI_Start_Interface 0x14005CDB8 stores
//    BAR1 = 0x01E00000 into [0x140079130], so BAR1+0x13000 == gsi-base+0x0F000,
//    BAR1+0x14000 == gsi-base+0x10000, BAR1+0x15000 == gsi-base+0x11000,
//    BAR1+0x16000 == gsi-base+0x12000; EE stride = 1<<14 = 0x4000).
//    Previous v1.0.0.6 offsets (0x1C000..0x1F200) were +0xD000 too high and wrote
//    into EE3/EE4 (0x01E23080 = EE4 CNTXT_TYPE_IRQ_MSK -> instant XPU reset!).
// ============================================================================
constexpr uint32_t kGsiEeStride           = 0x00004000U;
constexpr uint32_t kGsiChCntxtBase        = 0x0000F000U;  // BAR1 + 0x13000 (0x260 << 7)
constexpr uint32_t kGsiEvCntxtBase        = 0x00010000U;  // BAR1 + 0x14000 (5 << 14)
constexpr uint32_t kGsiChDoorbellBase     = 0x00011000U;  // BAR1 + 0x15000 (0x2A00 << 3)
constexpr uint32_t kGsiEvDoorbellBase     = 0x00011100U;  // BAR1 + 0x15100 (0x2A20 << 3)
constexpr uint32_t kGsiEeCtrlBase         = 0x00012000U;  // BAR1 + 0x16000 (0x16 << 12)

constexpr uint32_t GsiChCntxt0Off(uint32_t ch, uint32_t ee = kGsiEeAp) noexcept {
    return kGsiChCntxtBase + kGsiEeStride * ee + 0x80U * ch;
}
constexpr uint32_t GsiEvCntxt0Off(uint32_t ev, uint32_t ee = kGsiEeAp) noexcept {
    return kGsiEvCntxtBase + kGsiEeStride * ee + 0x80U * ev;
}
constexpr uint32_t GsiChDoorbell0Off(uint32_t ch, uint32_t ee = kGsiEeAp) noexcept {
    return kGsiChDoorbellBase + kGsiEeStride * ee + 0x08U * ch;
}
constexpr uint32_t GsiEvDoorbell0Off(uint32_t ev, uint32_t ee = kGsiEeAp) noexcept {
    return kGsiEvDoorbellBase + kGsiEeStride * ee + 0x08U * ev;
}
constexpr uint32_t GsiStatusOff(uint32_t ee = kGsiEeAp) noexcept {
    return kGsiEeCtrlBase + kGsiEeStride * ee;
}
constexpr uint32_t GsiChCmdOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x008U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiEvCmdOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x010U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiSwVerOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x044U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtTypeIrqOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x080U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtTypeIrqMskOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x088U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcChIrqOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x090U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcEvIrqOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x094U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcChIrqMskOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x098U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcEvIrqMskOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x09CU) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcChIrqClrOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x0A0U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcEvIrqClrOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x0A4U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcIeobIrqOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x0B0U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcIeobIrqMskOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x0B8U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtSrcIeobIrqClrOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x0C0U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtGlobIrqSttsOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x100U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtGlobIrqEnOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x108U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtGlobIrqClrOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x110U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtGsiIrqSttsOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x118U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtGsiIrqEnOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x120U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtGsiIrqClrOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x128U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtIntsetOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x180U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtMsiBaseLsbOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x188U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtMsiBaseMsbOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x18CU) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtIntMaskOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x190U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiErrorLogOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x200U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiErrorLogClrOff(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x210U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtScratch0Off(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x400U) + kGsiEeStride * ee;
}
constexpr uint32_t GsiCntxtScratch1Off(uint32_t ee = kGsiEeAp) noexcept {
    return (kGsiEeCtrlBase + 0x404U) + kGsiEeStride * ee;
}

// Channel & Event ring sub-register offsets relative to CNTXT_0
// Binary-verified against qcipa7325.sys gsi_core_ch_init_ctx (0x140064780),
// gsi_core_ev_init_ctx (0x140064F80), gsi_core_ch_get_rp (0x1400658C8),
// gsi_core_ev_get_rp (0x14005DD00), gsi_xdci_is_empty (0x140061778/0x1400617F0).
constexpr uint32_t kGsiChCntxt1       = 0x04U;  // R_LENGTH [19:0]
constexpr uint32_t kGsiChBaseLsb      = 0x08U;  // CNTXT_2: R_BASE_ADDR_LSBS
constexpr uint32_t kGsiChBaseMsb      = 0x0CU;  // CNTXT_3: R_BASE_ADDR_MSBS
constexpr uint32_t kGsiChReadPtrLsb   = 0x10U;  // RP LSB/MSB (+0x10/+0x14)
constexpr uint32_t kGsiChWritePtrLsb  = 0x18U;  // WP LSB/MSB (+0x18/+0x1C)
constexpr uint32_t kGsiChQos          = 0x5CU;
constexpr uint32_t kGsiChScratch0Lsb  = 0x60U;  // +0x60/+0x64
constexpr uint32_t kGsiChScratch1Lsb  = 0x68U;  // +0x68/+0x6C

constexpr uint32_t kGsiEvRingLen      = 0x04U;  // CNTXT_1: R_LENGTH [19:0]
constexpr uint32_t kGsiEvBaseLsb      = 0x08U;  // CNTXT_2: R_BASE_ADDR_LSBS
constexpr uint32_t kGsiEvBaseMsb      = 0x0CU;  // CNTXT_3: R_BASE_ADDR_MSBS
constexpr uint32_t kGsiEvReadPtrLsb   = 0x10U;  // RP LSB/MSB (+0x10/+0x14)
constexpr uint32_t kGsiEvWritePtrLsb  = 0x18U;  // WP LSB/MSB (+0x18/+0x1C)
constexpr uint32_t kGsiEvIntMod       = 0x20U;  // INT_MODT[15:0] | INT_MODC[23:16]
constexpr uint32_t kGsiEvMsiVec       = 0x24U;
constexpr uint32_t kGsiEvMsiAddrLsb   = 0x28U;  // +0x28/+0x2C
constexpr uint32_t kGsiEvScratch0Lsb  = 0x30U;  // +0x30/+0x34
constexpr uint32_t kGsiEvRpUpdateLsb  = 0x48U;  // +0x48/+0x4C

// GSI EE0 initialization constants & CNTXT_0 / QOS bitfield encoders
// Binary-verified against qcipa7325.sys gsi_core_ee_init (0x140063980),
// gsi_init_ee (0x140061EA8/0x140061ED8), gsi_core_ch_init_ctx (0x1400648BC),
// gsi_core_ev_init_ctx (0x1400650DC), and gsi_gpi_init_channel_v3 (0x14005EFAC/0x14005E368).
constexpr uint32_t kGsiStatusEnabledBit = 0x00000001U;
constexpr uint32_t kGsiChTypeGpi        = 0x02U;
constexpr uint32_t kGsiEvTypeGpi        = 0x02U;
constexpr uint32_t kGsiIntTypeMsi       = 0x00U;
constexpr uint32_t kGsiIntTypeIrq       = 0x01U;
constexpr uint32_t kGsiEeTypeIrqMask    = 0x0000007FU;
constexpr uint32_t kGsiEeIrqMask17      = 0x0001FFFFU;  // 17 ch/ev supported on SM7325
constexpr uint32_t kGsiEeGlobIrqEn      = 0x00000001U;  // qcipa7325.sys 0x140061EA8
constexpr uint32_t kGsiEeGsiIrqEn       = 0x0000000EU;  // qcipa7325.sys 0x140061ED8

constexpr uint32_t kGsiChCntxt0Preserve = 0x00F83FF0U;  // preserve [23:19] & [13:4]
constexpr uint32_t kGsiEvCntxt0Preserve = 0x00FEFFF0U;  // preserve [23:17] & [15:4]
constexpr uint32_t kGsiChQosPreserve    = 0xFE00C0F0U;  // preserve [31:25], [15:14], [7:4]

constexpr uint32_t EncodeGsiChCntxt0(uint32_t prev, uint32_t chType, uint32_t dir,
                                     uint32_t erIndex, uint32_t elemSize) noexcept {
    return (prev & kGsiChCntxt0Preserve) |
           ((elemSize & 0xFFU) << 24) |
           ((erIndex & 0x1FU) << 14) |
           ((dir & 0x01U) << 3) |
           (chType & 0x07U);
}

constexpr uint32_t EncodeGsiEvCntxt0(uint32_t prev, uint32_t evType, uint32_t intType,
                                     uint32_t elemSize) noexcept {
    return (prev & kGsiEvCntxt0Preserve) |
           ((elemSize & 0xFFU) << 24) |
           ((intType & 0x01U) << 16) |
           (evType & 0x0FU);
}

constexpr uint32_t EncodeGsiChQos(uint32_t prev, uint32_t weight, uint32_t maxPrefetch,
                                  uint32_t useDbEng, uint32_t prefetchMode,
                                  uint32_t dbInBytesOrEsc, uint32_t useEscBufOnly) noexcept {
    uint32_t v = ((prefetchMode & 0x0FU) << 10) |
                 ((maxPrefetch & 0x01U) << 9) |
                 ((useDbEng & 0x01U) << 8) |
                 (weight & 0x0FU);
    if (prefetchMode == 2U) {
        v |= (dbInBytesOrEsc & 0xFFU) << 16;
    }
    return (prev & kGsiChQosPreserve) | ((useEscBufOnly & 0x01U) << 24) | v;
}

// GSI channel/event commands (written to CH_CMD / EV_CH_CMD: (opcode << 24) | ch_id)
constexpr uint32_t kGsiChCmdAllocate   = 0x00U;
constexpr uint32_t kGsiChCmdStart      = 0x01U;
constexpr uint32_t kGsiChCmdStop       = 0x02U;
constexpr uint32_t kGsiChCmdReset      = 0x09U;
constexpr uint32_t kGsiChCmdDeallocate = 0x0AU;

constexpr uint32_t kGsiEvCmdAllocate   = 0x00U;
constexpr uint32_t kGsiEvCmdReset      = 0x09U;
constexpr uint32_t kGsiEvCmdDeallocate = 0x0AU;

constexpr uint32_t EncodeGsiCmd(uint32_t opcode, uint32_t id) noexcept {
    return ((opcode & 0xFFU) << 24) | (id & 0xFFU);
}

// Sanity check EE0 offsets stay strictly inside EE0 [0x0F000, 0x13000) and kGsiSize (0x23000)
static_assert(GsiChCntxt0Off(0, 0) == 0x0F000U && (GsiChCntxt0Off(31, 0) + 0x80U) <= 0x10000U, "GSI EE0 CH bounds");
static_assert(GsiEvCntxt0Off(0, 0) == 0x10000U && (GsiEvCntxt0Off(31, 0) + 0x80U) <= 0x11000U, "GSI EE0 EV bounds");
static_assert(GsiStatusOff(0) == 0x12000U && (GsiCntxtScratch1Off(0) + 4U) <= 0x13000U, "GSI EE0 ctrl bounds");
static_assert((GsiCntxtScratch1Off(0) + 4U) <= kGsiSize, "GSI EE0 within kGsiSize");
static_assert(kGsiPhysBase + GsiStatusOff(0) == 0x01E16000ULL, "GSI EE0 phys status");

// ============================================================================
// 6. AP EE0 Endpoint / Channel / Event Table
//    Binary-verified from qcipa7325.sys channel param table 0x1400779F0
//    (IPAGsiInitializeChannelParams 0x140012910) and Linux ipa_data-v4.11.c.
//    NOTE: qcipa7325.inf PipeCfg ({5,0,0}, {6,0,1}, {12,1,5}, {10,1,3}) is used
//    ONLY for modem/Q6 SSR cleanup (IPACoreCleanUpHW), NOT AP EE0 ownership!
//    Claiming ch=0/ep=5 on EE0 collided with MODEM_AP_TX (EE1 ch=0, ep=5) and
//    configured EE0 ch=5 (AP_COMMAND_TX, ep=7) backwards as RX.
// ============================================================================
enum EndpointRole : uint8_t {
    EP_AP_COMMAND_TX = 0,
    EP_AP_MODEM_TX   = 1,
    EP_AP_MODEM_RX   = 2,
    EP_AP_LAN_RX     = 3,
    EP_ROLE_COUNT    = 4
};

struct EndpointConfig {
    uint8_t  ipa_ep;
    uint8_t  direction;     // 0 = TX (AP->IPA), 1 = RX (IPA->AP)
    uint8_t  gsi_ch;
    uint8_t  ev_ch;
    uint16_t ring_capacity; // Power of 2 (usable = ring_capacity - 1)
    uint16_t buf_size;
};

struct IpaGsiQosCfg {
    uint8_t weight;
    uint8_t max_prefetch;
    uint8_t prefetch_mode;
    uint8_t use_esc_buf_only;
    uint8_t esc_buf_size;
};

constexpr EndpointConfig kSpacewarPipes[EP_ROLE_COUNT] = {
    {7U,  0U, 5U,  2U, 64U, 2048U},    // AP_COMMAND_TX (TX->IPA, EE0 ch=5, ev=2)
    {2U,  0U, 2U,  3U, 64U, 4096U},    // AP_MODEM_TX   (UL QMAPv5, EE0 ch=2, ev=3)
    {16U, 1U, 7U,  9U, 64U, 16384U},   // AP_MODEM_RX   (DL QMAPv5 agg, EE0 ch=7, ev=9)
    {9U,  1U, 14U, 1U, 64U, 2048U},    // AP_LAN_RX     (STATUS / DMA sink for ep=7, EE0 ch=14, ev=1)
};

constexpr IpaGsiQosCfg kSpacewarPipeQos[EP_ROLE_COUNT] = {
    {1U, 0U, 2U, 1U, 8U},  // ep=7,  ch=5,  ev=2 (0x1400779F0[0])
    {1U, 0U, 2U, 1U, 7U},  // ep=2,  ch=2,  ev=3 (0x1400779F0[2])
    {1U, 0U, 1U, 1U, 0U},  // ep=16, ch=7,  ev=9 (0x1400779F0[3])
    {1U, 0U, 1U, 1U, 0U},  // ep=9,  ch=14, ev=1 (0x1400779F0[1])
};

// ============================================================================
// 7. GSI Transfer Ring Element (TRE) & Event Element (16 bytes each)
//    and Pure Zero-Alloc Ring State Machine
//    Binary-verified against qcipa7325.sys:
//      - TRE layout:   gsi_gpi_submit_res (0x14005F7E4..0x14005F898)
//                      flags @ +0x0C (uint16_t), type @ +0x0E (uint8_t), rsvd2 @ +0x0F
//      - Event layout: gsi_gpi_er_process_next_event (0x14005DF80..0x14005E060)
//                      code @ +0x0B (uint8_t), type @ +0x0E (0x22/0x23), ch_id @ +0x0F
// ============================================================================
constexpr uint32_t kGsiElemSize          = 16U;
constexpr uint32_t kGsiMaxRingCapacity   = 1024U;

constexpr uint16_t kGsiTreFlagChain      = 0x0001U;
constexpr uint16_t kGsiTreFlagIeob       = 0x0100U;
constexpr uint16_t kGsiTreFlagIeot       = 0x0200U;
constexpr uint16_t kGsiTreFlagBei        = 0x0400U;

constexpr uint8_t  kGsiTreTypeTransfer   = 0x02U;
constexpr uint8_t  kGsiTreTypeImmediate  = 0x03U;
constexpr uint8_t  kGsiTreTypeNoOp       = 0x04U;

constexpr uint8_t  kGsiEvTypeXfer        = 0x22U;
constexpr uint8_t  kGsiEvTypeImmed       = 0x23U;

constexpr uint8_t  kGsiEvCodeSuccess     = 0x01U;
constexpr uint8_t  kGsiEvCodeEot         = 0x02U;
constexpr uint8_t  kGsiEvCodeOverflow    = 0x03U;
constexpr uint8_t  kGsiEvCodeEob         = 0x04U;
constexpr uint8_t  kGsiEvCodeUndefined   = 0x10U;
constexpr uint8_t  kGsiEvCodeOob         = 0x11U;

#pragma pack(push, 1)
struct GsiTre {
    uint64_t buffer_ptr; // +0x00
    uint16_t len;        // +0x08
    uint16_t reserved;   // +0x0A
    uint16_t flags;      // +0x0C: kGsiTreFlag*
    uint8_t  type;       // +0x0E: kGsiTreType* (0x02=Transfer, 0x03=Immediate)
    uint8_t  reserved2;  // +0x0F
};

struct GsiEvent {
    uint64_t xfer_ptr;   // +0x00: Ring element IOVA completed
    uint16_t len;        // +0x08: Transferred byte length
    uint8_t  reserved;   // +0x0A
    uint8_t  code;       // +0x0B: kGsiEvCode*
    uint16_t reserved2;  // +0x0C
    uint8_t  type;       // +0x0E: kGsiEvType* (0x22=Xfer, 0x23=Immed)
    uint8_t  ch_id;      // +0x0F: GSI channel ID
};
#pragma pack(pop)

static_assert(sizeof(GsiTre) == kGsiElemSize, "GSI TRE must be 16 bytes");
static_assert(offsetof(GsiTre, buffer_ptr) == 0x00U, "GsiTre::buffer_ptr offset");
static_assert(offsetof(GsiTre, len) == 0x08U, "GsiTre::len offset");
static_assert(offsetof(GsiTre, flags) == 0x0CU, "GsiTre::flags offset");
static_assert(offsetof(GsiTre, type) == 0x0EU, "GsiTre::type offset");
static_assert(offsetof(GsiTre, reserved2) == 0x0FU, "GsiTre::reserved2 offset");

static_assert(sizeof(GsiEvent) == kGsiElemSize, "GSI Event must be 16 bytes");
static_assert(offsetof(GsiEvent, xfer_ptr) == 0x00U, "GsiEvent::xfer_ptr offset");
static_assert(offsetof(GsiEvent, len) == 0x08U, "GsiEvent::len offset");
static_assert(offsetof(GsiEvent, code) == 0x0BU, "GsiEvent::code offset");
static_assert(offsetof(GsiEvent, type) == 0x0EU, "GsiEvent::type offset");
static_assert(offsetof(GsiEvent, ch_id) == 0x0FU, "GsiEvent::ch_id offset");

constexpr bool IsPowerOfTwo(uint32_t v) noexcept {
    return v != 0U && (v & (v - 1U)) == 0U;
}

class GsiRingState {
public:
    bool Init(uint64_t base_iova, uint32_t capacity) noexcept {
        if (base_iova == 0ULL || !IsPowerOfTwo(capacity) || capacity < 2U || capacity > kGsiMaxRingCapacity) {
            return false;
        }
        const uint32_t ring_bytes = capacity * kGsiElemSize;
        // Require ring base aligned to ring element size (and check no 64-bit wraparound).
        if ((base_iova & (kGsiElemSize - 1U)) != 0ULL) {
            return false;
        }
        if (static_cast<uint64_t>(ring_bytes) > (0xFFFFFFFFFFFFFFFFULL - base_iova)) {
            return false;
        }
        m_base_iova = base_iova;
        m_capacity  = capacity;
        m_ring_bytes = ring_bytes;
        m_read_idx  = 0U;
        m_write_idx = 0U;
        m_initialized = true;
        return true;
    }

    void Reset() noexcept {
        m_read_idx  = 0U;
        m_write_idx = 0U;
    }

    bool IsInitialized() const noexcept { return m_initialized; }
    uint64_t BaseIova() const noexcept { return m_base_iova; }
    uint32_t Capacity() const noexcept { return m_capacity; }
    uint32_t RingBytes() const noexcept { return m_ring_bytes; }
    uint32_t UsableCapacity() const noexcept { return m_initialized ? (m_capacity - 1U) : 0U; }
    uint32_t ReadIndex() const noexcept { return m_read_idx; }
    uint32_t WriteIndex() const noexcept { return m_write_idx; }

    uint32_t PendingCount() const noexcept {
        if (!m_initialized) return 0U;
        return (m_write_idx - m_read_idx) & (m_capacity - 1U);
    }

    uint32_t FreeCount() const noexcept {
        if (!m_initialized) return 0U;
        return UsableCapacity() - PendingCount();
    }

    bool IsFull() const noexcept { return FreeCount() == 0U; }
    bool IsEmpty() const noexcept { return PendingCount() == 0U; }

    uint64_t ElementIova(uint32_t idx) const noexcept {
        return m_base_iova + static_cast<uint64_t>(idx & (m_capacity - 1U)) * kGsiElemSize;
    }

    // Pushes a TRE into the caller-supplied ring memory and returns the 64-bit GSI doorbell value
    // (pointing to the next free slot after the newly written element).
    bool PushTre(GsiTre* ring, const GsiTre& tre, uint32_t& out_slot, uint64_t& out_doorbell_val) noexcept {
        if (!m_initialized || !ring || IsFull()) {
            return false;
        }
        out_slot = m_write_idx;
        ring[out_slot] = tre;
        m_write_idx = (m_write_idx + 1U) & (m_capacity - 1U);
        out_doorbell_val = ElementIova(m_write_idx);
        return true;
    }

    // Reclaims one completed element (advancing read pointer).
    bool CompleteOne(uint32_t& out_slot) noexcept {
        if (!m_initialized || IsEmpty()) {
            return false;
        }
        out_slot = m_read_idx;
        m_read_idx = (m_read_idx + 1U) & (m_capacity - 1U);
        return true;
    }

    // Reclaims all completed elements up to a hardware event pointer (IOVA of completed TRE).
    uint32_t ReclaimUpToIova(uint64_t completed_tre_iova) noexcept {
        if (!m_initialized || completed_tre_iova < m_base_iova) {
            return 0U;
        }
        const uint64_t delta = completed_tre_iova - m_base_iova;
        if (delta >= m_ring_bytes || (delta & (kGsiElemSize - 1U)) != 0ULL) {
            return 0U;
        }
        const uint32_t completed_idx = static_cast<uint32_t>(delta / kGsiElemSize);
        const uint32_t target_read = (completed_idx + 1U) & (m_capacity - 1U);
        const uint32_t pending = PendingCount();
        const uint32_t advance = (target_read - m_read_idx) & (m_capacity - 1U);
        if (advance == 0U || advance > pending) {
            return 0U;
        }
        m_read_idx = target_read;
        return advance;
    }

    // Consumes one event from an Event ring given hardware's current event RP (EV_CNTXT_4/5, +0x10/+0x14).
    // Returns the replenished EV doorbell value pointing one slot behind m_read_idx so hardware always
    // retains (capacity - 1) free event slots (matching initial RingEvDoorbell(ElementIova(capacity - 1))).
    bool ConsumeEvent(const GsiEvent* ring, uint64_t hw_rp_iova, GsiEvent& out_ev,
                      uint64_t& out_ev_doorbell_val) noexcept {
        if (!m_initialized || !ring || hw_rp_iova < m_base_iova) {
            return false;
        }
        const uint64_t delta = hw_rp_iova - m_base_iova;
        if (delta >= m_ring_bytes || (delta & (kGsiElemSize - 1U)) != 0ULL) {
            return false;
        }
        const uint32_t hw_idx = static_cast<uint32_t>(delta / kGsiElemSize);
        if (hw_idx == m_read_idx) {
            return false;
        }
        out_ev = ring[m_read_idx];
        const uint32_t consumed_idx = m_read_idx;
        m_read_idx = (m_read_idx + 1U) & (m_capacity - 1U);
        // Replenish the just-consumed slot (initial WP was capacity-1, so consuming slot 0 advances WP to slot 0).
        out_ev_doorbell_val = ElementIova(consumed_idx);
        return true;
    }

private:
    uint64_t m_base_iova  = 0ULL;
    uint32_t m_capacity   = 0U;
    uint32_t m_ring_bytes = 0U;
    uint32_t m_read_idx   = 0U;
    uint32_t m_write_idx  = 0U;
    bool     m_initialized = false;
};

// ============================================================================
// 8. SMMU-500 Pure Geometry & Stream Match Helpers (read-only audit logic)
// ============================================================================
constexpr uint32_t kSmmuCr0Offset     = 0x0000U;
constexpr uint32_t kSmmuIdr0Offset    = 0x0020U;
constexpr uint32_t kSmmuIdr1Offset    = 0x0024U;
constexpr uint32_t kSmmuGfsrOffset    = 0x0048U;
constexpr uint32_t kSmmuSmrBase       = 0x0800U;
constexpr uint32_t kSmmuS2crBase      = 0x0C00U;
constexpr uint32_t kSmmuCbSctlrOffset = 0x0000U;
constexpr uint32_t kSmmuCbTtbr0Offset = 0x0020U;
constexpr uint32_t kSmmuCbTcrOffset   = 0x0030U;
constexpr uint32_t kSmmuCbFsrOffset   = 0x0058U;

constexpr uint32_t kSmmuCr0ClientPd   = (1U << 0);
constexpr uint32_t kSmmuCr0ExidEnable = (1U << 3);
constexpr uint32_t kSmmuSmrValid      = (1U << 31);
constexpr uint32_t kSmmuS2crExidValid = (1U << 10);
constexpr uint32_t kSmmuSctlrM        = (1U << 0);

struct SmmuGeometry {
    uint32_t stream_count;
    uint32_t bank_count;
    uint32_t page_size;
    uint32_t bank_base;
};

inline SmmuGeometry DecodeSmmuGeometry(uint32_t idr0, uint32_t idr1) noexcept {
    SmmuGeometry g{};
    g.stream_count = idr0 & 0xFFU;
    if (g.stream_count > 128U) g.stream_count = 128U;
    g.bank_count = idr1 & 0xFFU;
    g.page_size  = (idr1 & (1U << 31)) ? 0x10000U : 0x1000U;
    const uint32_t page_bits = (idr1 >> 28) & 0x7U;
    g.bank_base  = (1U << (page_bits + 1U)) * g.page_size;
    return g;
}

inline bool SmrMatchesSid(uint32_t smr, uint32_t s2cr, bool extended, uint32_t sid) noexcept {
    uint32_t mask = 0U;
    uint32_t id   = 0U;
    if (extended) {
        if ((s2cr & kSmmuS2crExidValid) == 0U) return false;
        mask = (smr >> 16) & 0xFFFFU;
        id   = smr & 0xFFFFU;
    } else {
        if ((smr & kSmmuSmrValid) == 0U) return false;
        mask = (smr >> 16) & 0x7FFFU;
        id   = smr & 0x7FFFU;
    }
    return (sid & ~mask) == (id & ~mask);
}

inline uint32_t DecodeBankStage(uint32_t cbar, uint32_t sctlr) noexcept {
    const bool on = (sctlr & kSmmuSctlrM) != 0U;
    switch ((cbar >> 16) & 0x3U) {
        case 0U: return on ? EPIIPA_STAGE2_ACTIVE : EPIIPA_STAGE2_DISABLED_BYPASS;
        case 1U: return on ? EPIIPA_STAGE1_ACTIVE : EPIIPA_STAGE1_DISABLED_BYPASS;
        case 2U: return EPIIPA_STAGE2_FAULT;
        default: return on ? EPIIPA_STAGE1_ACTIVE_NESTED : EPIIPA_STAGE1_DISABLED_NESTED;
    }
}

inline uint32_t ClassifyIpaApStream(uint32_t cr0, const EPIIPA_SMMU_SID_INFO& ap) noexcept {
    if ((cr0 & kSmmuCr0ClientPd) != 0U) return EPIIPA_SMMU_OFF;
    if (ap.matchCount == 0U) return EPIIPA_SMMU_UNMAPPED;
    if (ap.matchCount > 1U) return EPIIPA_SMMU_MIXED;
    switch (ap.s2crType) {
        case 0U: return EPIIPA_SMMU_TRANSLATE;
        case 1U: return EPIIPA_SMMU_BYPASS;
        case 2U: return EPIIPA_SMMU_FAULT;
        default: return EPIIPA_SMMU_UNMAPPED;
    }
}

// ============================================================================
// 9. SMP2P "ipa" Handshake State Machine
//    spacewar.dts: in bit0=ipa-clock-query, bit1=ipa-setup-ready
//                  out bit0=ipa-clock-enabled-valid, bit1=ipa-clock-enabled
// ============================================================================
class Smp2pIpaState {
public:
    void Reset() noexcept {
        m_info = {};
    }

    void OnInboundUpdate(bool clock_query, bool setup_ready, bool clock_is_active) noexcept {
        const uint32_t q = clock_query ? 1U : 0U;
        const uint32_t r = setup_ready ? 1U : 0U;
        if (q != m_info.inClockQuery) {
            m_info.inClockQuery = q;
            ++m_info.queryTransitions;
            // Respond to MPSS clock query: advertise valid=1 and current AP clock state.
            m_info.outClockEnabled      = clock_is_active ? 1U : 0U;
            m_info.outClockEnabledValid = 1U;
        }
        if (r != m_info.inSetupReady) {
            m_info.inSetupReady = r;
            ++m_info.readyTransitions;
        }
    }

    void SetClockEnabled(bool enabled) noexcept {
        m_info.outClockEnabled = enabled ? 1U : 0U;
        m_info.outClockEnabledValid = 1U;
    }

    EPIIPA_SMP2P_INFO Snapshot() const noexcept { return m_info; }

private:
    EPIIPA_SMP2P_INFO m_info{};
};

// ============================================================================
// 10. ELF32 yupik_ipa_fws.elf Parser & Strict Validator (Zero Allocation)
// ============================================================================
constexpr uint8_t  kElfClass32       = 1U;
constexpr uint8_t  kElfData2Lsb      = 1U;
constexpr uint16_t kElfTypeExec      = 2U;
constexpr uint16_t kElfMachHexagon   = 0xA4U;
constexpr uint32_t kElfPtLoad        = 1U;
constexpr uint32_t kMbnTypeMask      = 0x07000000U;
constexpr uint32_t kMbnTypeHash      = 0x02000000U;
constexpr uint32_t kMaxIpaMdtBytes   = 0x4000U;
constexpr uint32_t kMaxIpaLoadSegs   = 8U;

#pragma pack(push, 1)
struct Elf32Ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint32_t e_entry;
    uint32_t e_phoff;
    uint32_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf32Phdr {
    uint32_t p_type;
    uint32_t p_offset;
    uint32_t p_vaddr;
    uint32_t p_paddr;
    uint32_t p_filesz;
    uint32_t p_memsz;
    uint32_t p_flags;
    uint32_t p_align;
};
#pragma pack(pop)

static_assert(sizeof(Elf32Ehdr) == 52, "ELF32 header size");
static_assert(sizeof(Elf32Phdr) == 32, "ELF32 phdr size");

enum class ElfStatus : uint8_t {
    Ok = 0,
    NullOrTooSmall,
    BadMagicOrClass,
    BadHeaderFields,
    PhdrTableOutOfBounds,
    MissingMetadataSegments,
    MdtTooLarge,
    SegmentOutOfBounds,
    InvalidSegmentSize,
    NoLoadSegments,
    TooManyLoadSegments,
    OverlappingSegments,
    ExceedsCarveout
};

struct ParsedSegment {
    uint32_t offset;
    uint32_t paddr;
    uint32_t vaddr;
    uint32_t filesz;
    uint32_t memsz;
    uint32_t flags;
};

struct ParsedIpaElf {
    ElfStatus     status;
    uint32_t      hdr_seg_offset;
    uint32_t      hdr_seg_size;
    uint32_t      hash_seg_offset;
    uint32_t      hash_seg_size;
    uint32_t      mdt_bytes;
    uint32_t      load_seg_count;
    uint32_t      min_paddr;
    uint32_t      total_load_span;
    ParsedSegment load_segs[kMaxIpaLoadSegs];
};

inline bool RangeFits(uint32_t offset, uint32_t size, size_t total) noexcept {
    if (offset > total) return false;
    return size <= (total - offset);
}

inline ElfStatus ParseIpaElf32(const uint8_t* data, size_t file_size, uint32_t max_carveout_size,
                               ParsedIpaElf& out) noexcept {
    memset(&out, 0, sizeof(out));
    if (!data || file_size < sizeof(Elf32Ehdr) || file_size > 0x01000000U) {
        out.status = ElfStatus::NullOrTooSmall;
        return out.status;
    }

    Elf32Ehdr eh{};
    memcpy(&eh, data, sizeof(eh));
    if (eh.e_ident[0] != 0x7FU || eh.e_ident[1] != 'E' || eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
        eh.e_ident[4] != kElfClass32 || eh.e_ident[5] != kElfData2Lsb || eh.e_ident[6] != 1U) {
        out.status = ElfStatus::BadMagicOrClass;
        return out.status;
    }
    if (eh.e_type != kElfTypeExec || eh.e_machine != kElfMachHexagon || eh.e_version != 1U ||
        eh.e_ehsize < sizeof(Elf32Ehdr) || eh.e_phentsize < sizeof(Elf32Phdr) ||
        eh.e_phnum < 3U || eh.e_phnum > 16U) {
        out.status = ElfStatus::BadHeaderFields;
        return out.status;
    }
    const uint32_t ph_bytes = static_cast<uint32_t>(eh.e_phnum) * static_cast<uint32_t>(eh.e_phentsize);
    if (!RangeFits(eh.e_phoff, ph_bytes, file_size)) {
        out.status = ElfStatus::PhdrTableOutOfBounds;
        return out.status;
    }

    bool have_hdr = false;
    bool have_hash = false;
    uint32_t min_pa = 0xFFFFFFFFU;
    uint32_t max_end = 0U;

    for (uint16_t i = 0; i < eh.e_phnum; ++i) {
        const size_t ph_pos = static_cast<size_t>(eh.e_phoff) + static_cast<size_t>(i) * eh.e_phentsize;
        Elf32Phdr ph{};
        memcpy(&ph, data + ph_pos, sizeof(ph));

        if (!RangeFits(ph.p_offset, ph.p_filesz, file_size)) {
            out.status = ElfStatus::SegmentOutOfBounds;
            return out.status;
        }

        if (ph.p_type == 0U && i == 0U && ph.p_filesz >= sizeof(Elf32Ehdr)) {
            out.hdr_seg_offset = ph.p_offset;
            out.hdr_seg_size   = ph.p_filesz;
            have_hdr = true;
            continue;
        }
        if (ph.p_type == 0U && (ph.p_flags & kMbnTypeMask) == kMbnTypeHash && ph.p_filesz > 0U) {
            out.hash_seg_offset = ph.p_offset;
            out.hash_seg_size   = ph.p_filesz;
            have_hash = true;
            continue;
        }
        if (ph.p_type != kElfPtLoad) {
            continue;
        }
        if (ph.p_memsz == 0U || ph.p_filesz > ph.p_memsz) {
            out.status = ElfStatus::InvalidSegmentSize;
            return out.status;
        }
        if (ph.p_memsz > (0xFFFFFFFFU - ph.p_paddr)) {
            out.status = ElfStatus::SegmentOutOfBounds;
            return out.status;
        }
        if (out.load_seg_count >= kMaxIpaLoadSegs) {
            out.status = ElfStatus::TooManyLoadSegments;
            return out.status;
        }

        const uint32_t seg_end = ph.p_paddr + ph.p_memsz;
        for (uint32_t j = 0; j < out.load_seg_count; ++j) {
            const ParsedSegment& prev = out.load_segs[j];
            const uint32_t prev_end = prev.paddr + prev.memsz;
            if (ph.p_paddr < prev_end && seg_end > prev.paddr) {
                out.status = ElfStatus::OverlappingSegments;
                return out.status;
            }
        }

        ParsedSegment& dst = out.load_segs[out.load_seg_count++];
        dst.offset = ph.p_offset;
        dst.paddr  = ph.p_paddr;
        dst.vaddr  = ph.p_vaddr;
        dst.filesz = ph.p_filesz;
        dst.memsz  = ph.p_memsz;
        dst.flags  = ph.p_flags;

        if (ph.p_paddr < min_pa) min_pa = ph.p_paddr;
        if (seg_end > max_end) max_end = seg_end;
    }

    if (!have_hdr || !have_hash) {
        out.status = ElfStatus::MissingMetadataSegments;
        return out.status;
    }
    if (out.hash_seg_size > (kMaxIpaMdtBytes - out.hdr_seg_size) || out.hdr_seg_size > kMaxIpaMdtBytes) {
        out.status = ElfStatus::MdtTooLarge;
        return out.status;
    }
    out.mdt_bytes = out.hdr_seg_size + out.hash_seg_size;

    if (out.load_seg_count == 0U) {
        out.status = ElfStatus::NoLoadSegments;
        return out.status;
    }
    const uint32_t span = max_end - min_pa;
    if (span == 0U || span > max_carveout_size) {
        out.status = ElfStatus::ExceedsCarveout;
        return out.status;
    }
    out.min_paddr       = min_pa;
    out.total_load_span = span;
    out.status          = ElfStatus::Ok;
    return ElfStatus::Ok;
}

inline bool BuildIpaMdtBuffer(const uint8_t* elf_data, const ParsedIpaElf& parsed,
                              uint8_t* mdt_out, size_t mdt_cap) noexcept {
    if (!elf_data || !mdt_out || parsed.status != ElfStatus::Ok || mdt_cap < parsed.mdt_bytes) {
        return false;
    }
    memcpy(mdt_out, elf_data + parsed.hdr_seg_offset, parsed.hdr_seg_size);
    memcpy(mdt_out + parsed.hdr_seg_size, elf_data + parsed.hash_seg_offset, parsed.hash_seg_size);
    return true;
}

inline bool CopyIpaLoadSegments(const uint8_t* elf_data, const ParsedIpaElf& parsed,
                                uint8_t* target_base, size_t target_cap) noexcept {
    if (!elf_data || !target_base || parsed.status != ElfStatus::Ok || target_cap < parsed.total_load_span) {
        return false;
    }
    memset(target_base, 0, parsed.total_load_span);
    for (uint32_t i = 0; i < parsed.load_seg_count; ++i) {
        const ParsedSegment& seg = parsed.load_segs[i];
        const uint32_t rel = seg.paddr - parsed.min_paddr;
        if (rel > target_cap || seg.memsz > (target_cap - rel)) {
            return false;
        }
        if (seg.filesz > 0U) {
            memcpy(target_base + rel, elf_data + seg.offset, seg.filesz);
        }
    }
    return true;
}

// ============================================================================
// 11. Zero-Alloc Kernel-Safe QMAPv5 UL/DL Helpers
//     Bit-exact match to src/common/qmap_wire.hxx (zero STL / zero heap).
// ============================================================================
constexpr size_t   kQmapHdrSize         = 4U;
constexpr size_t   kQmapCsumHdrSize     = 8U;
constexpr size_t   kQmapCtrlMinPayload  = 8U;
constexpr uint8_t  kQmapMuxIdBase       = 0x81U;
constexpr uint8_t  kQmapV5HdrTypeCsum   = 0x01U;

inline uint16_t LoadBe16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

inline uint32_t LoadBe32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void StoreBe16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}

// SM7325 IPA v4.11 8-byte UL QMAPv5 / QMAPv4 frame encoder (matches ep=2 HDR=0x08280048, DEAGGR=8):
//   Bytes 0..3: [ (qmap_v5 ? 0x40 : 0x00) | (pad & 0x3F), mux_id, BE16(ip_len + pad) ]
//   Bytes 4..7: qmap_v5 ? {0x04, (req_csum ? 0x80 : 0x00), 0x00, 0x00} : {0x00, 0x00, 0x00, 0x00}
//   Bytes 8.. : ip_buf[0..ip_len-1] + pad zero bytes (4-byte aligned total)
constexpr size_t kQmapV5Ul8BHdrSize = 8U;

inline bool EncodeQmapV5Ul8BFrame(uint8_t mux_id, const uint8_t* ip_buf, size_t ip_len,
                                  bool qmap_v5, bool req_csum_offload,
                                  uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
    out_len = 0U;
    if (!out_buf || !ip_buf || ip_len == 0U) {
        return false;
    }
    const uint8_t pad = static_cast<uint8_t>((4U - (ip_len & 3U)) & 3U);
    const size_t pkt_len = ip_len + pad;
    if (pkt_len > 0xFFFFU) {
        return false;
    }
    const size_t frame_len = kQmapV5Ul8BHdrSize + pkt_len;
    if (frame_len > out_cap) {
        return false;
    }
    out_buf[0] = static_cast<uint8_t>((qmap_v5 ? 0x40U : 0x00U) | (pad & 0x3FU));
    out_buf[1] = mux_id;
    StoreBe16(out_buf + 2, static_cast<uint16_t>(pkt_len));
    if (qmap_v5) {
        out_buf[4] = 0x04U;  // RMNET_MAP_HEADER_TYPE_CSUM_OFFLOAD (2 << 1) | next_hdr=0
        out_buf[5] = req_csum_offload ? 0x80U : 0x00U;
        out_buf[6] = 0x00U;
        out_buf[7] = 0x00U;
    } else {
        out_buf[4] = 0x00U;
        out_buf[5] = 0x00U;
        out_buf[6] = 0x00U;
        out_buf[7] = 0x00U;
    }
    memcpy(out_buf + kQmapV5Ul8BHdrSize, ip_buf, ip_len);
    if (pad > 0U) {
        memset(out_buf + kQmapV5Ul8BHdrSize + ip_len, 0, pad);
    }
    out_len = frame_len;
    return true;
}

inline bool LooksLikeIpPacket(const uint8_t* p, size_t len) noexcept {
    if (!p || len < 20U) return false;
    const uint8_t ver = static_cast<uint8_t>(p[0] >> 4);
    if (ver == 4U) {
        const size_t ihl = static_cast<size_t>(p[0] & 0x0FU) * 4U;
        const size_t tot = LoadBe16(p + 2);
        return (ihl >= 20U && tot >= ihl && tot <= len);
    }
    if (ver == 6U) {
        if (len < 40U) return false;
        const size_t tot = 40U + static_cast<size_t>(LoadBe16(p + 4));
        return (tot <= len);
    }
    return false;
}

typedef void (*QmapDlDataFn)(void* ctx, uint8_t mux_id, const uint8_t* ip_data, size_t ip_len, bool csum_valid);
typedef void (*QmapDlCtrlFn)(void* ctx, uint8_t mux_id, uint8_t cmd_name, uint8_t cmd_type, uint32_t txn_id);

struct QmapDemuxStats {
    bool   ok;
    size_t data_packets;
    size_t ctrl_packets;
    size_t bytes_consumed;
};

// SM7325 IPA v4.11 DL QMAP demuxer for ep=16 (HDR=0x002800C8, 8-byte header: 4B QMAP + 4B csum).
// Cleanly handles:
//   - IPA v4.11 8B QMAPv5/v4 (plen = IP + pad, span = 8 + plen)
//   - QMAPv5 spec variant where plen includes the 4B csum extension (span = 4 + plen)
//   - Plain 4B QMAPv1 fallback (span = 4 + plen)
inline QmapDemuxStats DemuxQmapDl8BBuffer(const uint8_t* buf, size_t size,
                                          QmapDlDataFn on_data, QmapDlCtrlFn on_ctrl,
                                          void* user_ctx) noexcept {
    QmapDemuxStats st{};
    st.ok = true;
    if (!buf && size > 0U) {
        st.ok = false;
        return st;
    }
    size_t pos = 0U;
    while (pos < size) {
        if ((size - pos) < kQmapHdrSize) {
            st.ok = false;
            st.bytes_consumed = pos;
            return st;
        }
        const uint8_t b0 = buf[pos];
        const bool cd_bit   = (b0 & 0x80U) != 0U;
        const bool next_hdr = (b0 & 0x40U) != 0U;
        const uint8_t pad   = static_cast<uint8_t>(b0 & 0x3FU);
        const uint8_t mux   = buf[pos + 1];
        const uint16_t plen = LoadBe16(buf + pos + 2);
        const size_t rem = size - pos;
        if (plen == 0U) {
            st.ok = false;
            st.bytes_consumed = pos;
            return st;
        }

        if (cd_bit) {
            if (rem < kQmapHdrSize + plen || pad > plen || (plen - pad) < kQmapCtrlMinPayload) {
                st.ok = false;
                st.bytes_consumed = pos;
                return st;
            }
            const uint8_t* body = buf + pos + kQmapHdrSize;
            pos += kQmapHdrSize + plen;
            ++st.ctrl_packets;
            if (on_ctrl) {
                on_ctrl(user_ctx, mux, body[0], body[1], LoadBe32(body + 4));
            }
            continue;
        }

        // Case A: IPA v4.11 8-byte header (4B QMAP + 4B csum hdr) where plen = IP + pad (span = 8 + plen).
        if (rem >= kQmapV5Ul8BHdrSize + plen && pad <= plen) {
            const uint8_t* ip8 = buf + pos + kQmapV5Ul8BHdrSize;
            const size_t ip8Len = static_cast<size_t>(plen) - pad;
            if (LooksLikeIpPacket(ip8, ip8Len)) {
                const bool csumValid = next_hdr ? ((buf[pos + 5] & 0x80U) != 0U) : false;
                pos += kQmapV5Ul8BHdrSize + plen;
                ++st.data_packets;
                if (on_data) {
                    on_data(user_ctx, mux, ip8, ip8Len, csumValid);
                }
                continue;
            }
        }

        // Case B: 4B QMAP header where plen includes 4B csum ext (next_hdr=1) or plain 4B QMAPv1 (next_hdr=0).
        if (rem >= kQmapHdrSize + plen && pad <= plen) {
            const size_t usable = static_cast<size_t>(plen) - pad;
            if (next_hdr && usable > 4U && LooksLikeIpPacket(buf + pos + 8U, usable - 4U)) {
                const bool csumValid = (buf[pos + 5] & 0x80U) != 0U;
                const uint8_t* ipPtr = buf + pos + 8U;
                pos += kQmapHdrSize + plen;
                ++st.data_packets;
                if (on_data) {
                    on_data(user_ctx, mux, ipPtr, usable - 4U, csumValid);
                }
                continue;
            }
            if (!next_hdr && LooksLikeIpPacket(buf + pos + 4U, usable)) {
                const uint8_t* ipPtr = buf + pos + 4U;
                pos += kQmapHdrSize + plen;
                ++st.data_packets;
                if (on_data) {
                    on_data(user_ctx, mux, ipPtr, usable, false);
                }
                continue;
            }
        }

        st.ok = false;
        st.bytes_consumed = pos;
        return st;
    }
    st.bytes_consumed = pos;
    return st;
}

inline bool EncodeQmapV5UlFrame(uint8_t mux_id, const uint8_t* ip_buf, size_t ip_len,
                                bool align_4, bool with_csum_hdr,
                                uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
    out_len = 0U;
    if (!out_buf || (!ip_buf && ip_len > 0U) || ip_len == 0U) {
        return false;
    }
    const size_t ext_len = with_csum_hdr ? kQmapCsumHdrSize : 0U;
    const size_t raw_payload = ext_len + ip_len;
    const uint8_t pad = align_4 ? static_cast<uint8_t>((4U - (raw_payload & 3U)) & 3U) : 0U;
    const size_t total_payload = raw_payload + pad;
    if (total_payload > 0xFFFFU) {
        return false;
    }
    const size_t frame_len = kQmapHdrSize + total_payload;
    if (frame_len > out_cap) {
        return false;
    }
    out_buf[0] = static_cast<uint8_t>((with_csum_hdr ? 0x40U : 0x00U) | (pad & 0x3FU));
    out_buf[1] = mux_id;
    StoreBe16(out_buf + 2, static_cast<uint16_t>(total_payload));
    size_t pos = kQmapHdrSize;
    if (with_csum_hdr) {
        memset(out_buf + pos, 0, kQmapCsumHdrSize);
        out_buf[pos] = kQmapV5HdrTypeCsum;
        pos += kQmapCsumHdrSize;
    }
    memcpy(out_buf + pos, ip_buf, ip_len);
    pos += ip_len;
    if (pad > 0U) {
        memset(out_buf + pos, 0, pad);
    }
    out_len = frame_len;
    return true;
}

inline QmapDemuxStats DemuxQmapV5DlBuffer(const uint8_t* buf, size_t size,
                                          QmapDlDataFn on_data, QmapDlCtrlFn on_ctrl,
                                          void* user_ctx) noexcept {
    QmapDemuxStats st{};
    st.ok = true;
    if (!buf && size > 0U) {
        st.ok = false;
        return st;
    }
    size_t pos = 0U;
    while (pos < size) {
        if ((size - pos) < kQmapHdrSize) {
            st.ok = false;
            st.bytes_consumed = pos;
            return st;
        }
        const uint8_t b0 = buf[pos];
        const bool cd_bit   = (b0 & 0x80U) != 0U;
        const bool next_hdr = (b0 & 0x40U) != 0U;
        const uint8_t pad   = static_cast<uint8_t>(b0 & 0x3FU);
        const uint8_t mux   = buf[pos + 1];
        const uint16_t plen = LoadBe16(buf + pos + 2);
        if (plen == 0U || (size - (pos + kQmapHdrSize)) < static_cast<size_t>(plen)) {
            st.ok = false;
            st.bytes_consumed = pos;
            return st;
        }
        const uint8_t* body = buf + pos + kQmapHdrSize;
        pos += kQmapHdrSize + plen;

        if (pad > plen) {
            st.ok = false;
            st.bytes_consumed = pos - kQmapHdrSize - plen;
            return st;
        }
        const size_t usable = static_cast<size_t>(plen) - pad;
        if (cd_bit) {
            if (usable < kQmapCtrlMinPayload) {
                st.ok = false;
                st.bytes_consumed = pos - kQmapHdrSize - plen;
                return st;
            }
            ++st.ctrl_packets;
            if (on_ctrl) {
                on_ctrl(user_ctx, mux, body[0], body[1], LoadBe32(body + 4));
            }
            continue;
        }
        size_t off = 0U;
        bool csum_valid = false;
        if (next_hdr) {
            if (usable < kQmapCsumHdrSize) {
                st.ok = false;
                st.bytes_consumed = pos - kQmapHdrSize - plen;
                return st;
            }
            const bool ext_next = (body[0] & 0x80U) != 0U;
            const uint8_t ext_type = static_cast<uint8_t>(body[0] & 0x7FU);
            if (ext_next || ext_type != kQmapV5HdrTypeCsum) {
                st.ok = false;
                st.bytes_consumed = pos - kQmapHdrSize - plen;
                return st;
            }
            csum_valid = (body[1] & 0x01U) != 0U;
            off = kQmapCsumHdrSize;
        }
        ++st.data_packets;
        if (on_data) {
            on_data(user_ctx, mux, body + off, usable - off, csum_valid);
        }
    }
    st.bytes_consumed = pos;
    return st;
}

// ============================================================================
// 12. PoFx / PEP AeoB Resource Builder (verified against qcipa7325.sys & ipa_resources.bin)
//     qcipa7325.sys registers 1 PoFx component (2 F-states: F0/F1; 1 perf set: L"IPA_PC_STATE_SET",
//     2 discrete states {0, 1}) and pushes this 602-byte AeoB v1 TLV to qcpep7325.sys.
// ============================================================================
constexpr uint32_t kIpaPoFxComponentCount = 1U;
constexpr uint32_t kIpaPoFxIdleStateCount = 2U;
constexpr uint32_t kIpaPoFxPerfStateCount = 2U;
constexpr uint32_t kIpaMmuiClientId       = 0x0BU;  // qcipa7325.sys 0x14001EDE8: SetStateEx(ctx, on, 0xB)
constexpr uint64_t kIpaBusArbActiveBw     = 0x9218ULL;  // 37400 (ipa_resources.bin FSTATE 0)
constexpr size_t   kIpaPepResourcesBytes  = 602U;

namespace detail {

struct AeobWriter {
    uint8_t* buf;
    size_t   cap;
    size_t   pos;
    bool     ok;

    void PutU16(uint16_t v) noexcept {
        if (!ok || (cap - pos) < 2U) { ok = false; return; }
        buf[pos++] = static_cast<uint8_t>(v & 0xFFU);
        buf[pos++] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    }

    void PutU32(uint32_t v) noexcept {
        if (!ok || (cap - pos) < 4U) { ok = false; return; }
        buf[pos++] = static_cast<uint8_t>(v & 0xFFU);
        buf[pos++] = static_cast<uint8_t>((v >> 8) & 0xFFU);
        buf[pos++] = static_cast<uint8_t>((v >> 16) & 0xFFU);
        buf[pos++] = static_cast<uint8_t>((v >> 24) & 0xFFU);
    }

    void PutU64Tlv(uint64_t v) noexcept {
        PutU16(0x0000U);
        PutU16(8U);
        PutU32(static_cast<uint32_t>(v & 0xFFFFFFFFULL));
        PutU32(static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
    }

    void PutStrTlv(const char* s) noexcept {
        size_t len = 0U;
        while (s[len] != '\0') { ++len; }
        const size_t n = len + 1U;
        if (n > 0xFFFFU) { ok = false; return; }
        PutU16(0x0001U);
        PutU16(static_cast<uint16_t>(n));
        if (!ok || (cap - pos) < n) { ok = false; return; }
        memcpy(buf + pos, s, n);
        pos += n;
    }

    size_t BeginContainer() noexcept {
        PutU16(0x0003U);
        const size_t lenOff = pos;
        PutU16(0U);
        return lenOff;
    }

    void EndContainer(size_t lenOff) noexcept {
        if (!ok || pos < (lenOff + 2U)) { ok = false; return; }
        const size_t bodyLen = pos - (lenOff + 2U);
        if (bodyLen > 0xFFFFU) { ok = false; return; }
        buf[lenOff]     = static_cast<uint8_t>(bodyLen & 0xFFU);
        buf[lenOff + 1] = static_cast<uint8_t>((bodyLen >> 8) & 0xFFU);
    }

    void EmitBusArbFstate(uint64_t fstateIdx, uint64_t bw) noexcept {
        const size_t f = BeginContainer();
        PutStrTlv("FSTATE");
        PutU64Tlv(fstateIdx);
        const size_t b = BeginContainer();
        PutStrTlv("BUSARB");
        const size_t inner = BeginContainer();
        PutU64Tlv(3ULL);
        PutStrTlv("ICBID_MASTER_IPA_CORE");
        PutStrTlv("ICBID_SLAVE_IPA_CORE");
        PutU64Tlv(bw);
        PutU64Tlv(0ULL);
        PutStrTlv("HLOS_DRV");
        EndContainer(inner);
        EndContainer(b);
        EndContainer(f);
    }

    void EmitIpaPcPstate(uint64_t pstateIdx, uint64_t npaVal) noexcept {
        const size_t p = BeginContainer();
        PutStrTlv("PSTATE");
        PutU64Tlv(pstateIdx);
        const size_t n = BeginContainer();
        PutStrTlv("NPARESOURCE");
        const size_t inner = BeginContainer();
        PutU64Tlv(1ULL);
        PutStrTlv("/ipa/pc");
        PutU64Tlv(npaVal);
        EndContainer(inner);
        EndContainer(n);
        EndContainer(p);
    }
};

}  // namespace detail

// Generates the exact 602-byte AeoB v1 PEP resource description matching woa-kodiak ipa_resources.bin.
inline bool BuildIpaPepResourcesAeoB(uint8_t* out, size_t cap, size_t& out_len) noexcept {
    out_len = 0U;
    if (!out || cap < kIpaPepResourcesBytes) {
        return false;
    }
    detail::AeobWriter w{out, cap, 0U, true};
    out[0] = 'A'; out[1] = 'e'; out[2] = 'o'; out[3] = 'B';
    w.pos = 4U;
    w.PutU32(0U);  // total size placeholder
    w.PutU32(1U);  // version 1

    const size_t dev = w.BeginContainer();
    w.PutStrTlv("DEVICE");
    w.PutStrTlv("\\_SB.IPA");

    const size_t comp = w.BeginContainer();
    w.PutStrTlv("COMPONENT");
    w.PutU64Tlv(0ULL);
    w.EmitBusArbFstate(0ULL, kIpaBusArbActiveBw);
    w.EmitBusArbFstate(1ULL, 0ULL);

    const size_t pset = w.BeginContainer();
    w.PutStrTlv("PSTATE_SET");
    w.PutU64Tlv(0ULL);
    w.EmitIpaPcPstate(0ULL, 0ULL);
    w.EmitIpaPcPstate(1ULL, 1ULL);

    const size_t prep = w.BeginContainer();
    w.PutStrTlv("PREPARE_PSTATE");
    w.PutU64Tlv(0ULL);
    w.EndContainer(prep);

    w.EndContainer(pset);
    w.EndContainer(comp);
    w.EndContainer(dev);

    if (!w.ok || w.pos != kIpaPepResourcesBytes) {
        return false;
    }
    const uint32_t total = static_cast<uint32_t>(w.pos);
    out[4] = static_cast<uint8_t>(total & 0xFFU);
    out[5] = static_cast<uint8_t>((total >> 8) & 0xFFU);
    out[6] = static_cast<uint8_t>((total >> 16) & 0xFFU);
    out[7] = static_cast<uint8_t>((total >> 24) & 0xFFU);
    out_len = w.pos;
    return true;
}

}  // namespace epi::modem::ipa
