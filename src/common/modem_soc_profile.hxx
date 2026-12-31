// SPDX-License-Identifier: MIT
// Declarative SoC hardware profile tables for spacewar-modem (EpiIpa + EpiRmtfsMem).
// Pure C++17 header: zero WDK/Win32/STL heap dependencies, zero floating-point, host-test-safe.
//
// SM7325 (Kodiak / Nothing Phone (1) "spacewar") values match the live-verified constants in:
//   - src/common/ipa_hw_v4_11.hxx (IPA v4.11 + GSI v2.x, AP EE0 pipes, carveouts, SMMU SIDs)
//   - src/common/rmtfs_mem_logic.hxx (3 MiB RMTFS DMA buffer, 4 KiB guard pages, EL2 VMIDs)
//   - src/ipa/ipa_smp2p.hxx ("ipa" SMP2P channel, MPSS PID 1)
//
// Adding a new SoC requires only a new profile record and table entry without touching
// GSI ring logic, PAS SMC encoding, QMAP framing, or the IOCTL ABI contract.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace epi::modem {

// Qualcomm socinfo ID for SM7325 (Kodiak / Snapdragon 778G+).
inline constexpr uint32_t kSocIdSm7325 = 475U;

// ============================================================================
// 1. IPA / GSI SoC Profile
// ============================================================================
inline constexpr uint32_t kIpaMaxSmmuSids = 5U;
inline constexpr uint32_t kIpaMaxPipes    = 4U;

struct IpaEndpointProfile {
    uint8_t  ipa_ep;
    uint8_t  direction;     // 0 = TX (AP->IPA), 1 = RX (IPA->AP)
    uint8_t  gsi_ch;
    uint8_t  ev_ch;
    uint16_t ring_capacity; // Power of 2 (usable = ring_capacity - 1)
    uint16_t buf_size;
};

struct IpaGsiQosProfile {
    uint8_t weight;
    uint8_t max_prefetch;
    uint8_t prefetch_mode;
    uint8_t use_esc_buf_only;
    uint8_t esc_buf_size;
};

struct IpaSocProfile {
    // Identity & IPA/GSI version
    uint32_t           socId;
    const char*        socName;
    uint32_t           ipaHwVer;           // DTS qcom,ipa-hw-ver (0x14 = IPA v4.11)

    // MMIO apertures
    uint64_t           bar0PhysBase;
    uint32_t           bar0Size;
    uint64_t           ipaRegPhysBase;
    uint32_t           ipaRegSize;
    uint64_t           ipaSramPhysBase;
    uint32_t           ipaSramOffsetInBar0;
    uint32_t           ipaSramSize;

    uint64_t           bar1PhysBase;
    uint32_t           bar1Size;
    uint64_t           gsiPhysBase;
    uint32_t           gsiOffsetInBar1;
    uint32_t           gsiSize;

    // Interrupt routing (SPI / DSDT GSI)
    uint32_t           ipaIrqSpi;
    uint32_t           ipaIrqGsi;
    uint32_t           gsiIrqSpi;
    uint32_t           gsiIrqGsi;

    // GSI execution environment & TrustZone PAS ID
    uint32_t           apEe;
    uint32_t           gsiEeIrqMask;
    uint32_t           pasId;

    // Reserved PIL / DHMS / MPSS / IPA firmware carveouts
    uint64_t           pilReservedBase;
    uint64_t           pilReservedEnd;
    uint64_t           dhmsCarveoutBase;
    uint64_t           dhmsCarveoutEnd;
    uint64_t           mpssCarveoutBase;
    uint64_t           mpssCarveoutEnd;
    uint64_t           fwCarveoutDts;
    uint64_t           fwCarveoutPilc;
    uint64_t           fwCarveoutDefault;
    uint32_t           fwCarveoutSize;
    uint32_t           fwContigAllocSize;
    uint32_t           fwContigBoundary;
    uint64_t           gsiCarveoutDts;
    uint32_t           gsiCarveoutSize;

    // OCIMEM & APPS SMMU-500 stream mapping
    uint32_t           ociMemPhysBase;
    uint32_t           ociMemSize;
    uint32_t           smmuIovaPoolBase;
    uint32_t           smmuIovaPoolSize;
    uint64_t           appsSmmuPhysBase;
    uint32_t           appsSmmuSize;
    uint32_t           mmuiClientId;
    uint32_t           smmuSidCount;
    uint32_t           smmuSids[kIpaMaxSmmuSids];

    // AP EE0 endpoint / channel / event mapping & QoS parameters
    uint32_t           pipeCount;
    IpaEndpointProfile pipes[kIpaMaxPipes];
    IpaGsiQosProfile   pipeQos[kIpaMaxPipes];

    // Firmware paths & SMP2P channel
    const wchar_t*     primaryFwPath;
    const wchar_t*     legacyFwPath;
    const char*        smp2pName;
    uint32_t           smp2pDestPid;
};

inline constexpr IpaSocProfile kIpaSocProfileSm7325 = {
    kSocIdSm7325,
    "SM7325",
    0x14U,           // qcom,ipa-hw-ver = <0x14> (IPA v4.11)

    0x01E40000ULL,   // bar0PhysBase
    0x00060000U,     // bar0Size
    0x01E40000ULL,   // ipaRegPhysBase
    0x00008000U,     // ipaRegSize
    0x01E50000ULL,   // ipaSramPhysBase
    0x00010000U,     // ipaSramOffsetInBar0
    0x00004AD0U,     // ipaSramSize (sc7280.dtsi ipa-shared)

    0x01E00000ULL,   // bar1PhysBase
    0x00030000U,     // bar1Size
    0x01E04000ULL,   // gsiPhysBase
    0x00004000U,     // gsiOffsetInBar1
    0x00023000U,     // gsiSize

    654U,            // ipaIrqSpi (0x28E)
    686U,            // ipaIrqGsi (0x2AE)
    432U,            // gsiIrqSpi (0x1B0)
    464U,            // gsiIrqGsi (0x1D0)

    0U,              // apEe (qcom,ee = 0)
    0x0001FFFFU,     // gsiEeIrqMask (17 ch/ev on SM7325)
    15U,             // pasId (qcom,pas-id = 0x0f)

    0x85800000ULL,   // pilReservedBase
    0x9C700000ULL,   // pilReservedEnd
    0x8B200000ULL,   // dhmsCarveoutBase
    0x8B800000ULL,   // dhmsCarveoutEnd
    0x8B800000ULL,   // mpssCarveoutBase
    0x9AE00000ULL,   // mpssCarveoutEnd
    0x8B700000ULL,   // fwCarveoutDts (Android DTS, inside Windows DHMS)
    0x8B100000ULL,   // fwCarveoutPilc (qcpilEXT7325.inf)
    0x8B100000ULL,   // fwCarveoutDefault
    0x00010000U,     // fwCarveoutSize (64 KiB)
    0x00063000U,     // fwContigAllocSize (qcipa7325.sys)
    0x00080000U,     // fwContigBoundary (512 KiB)
    0x8B710000ULL,   // gsiCarveoutDts
    0x0000A000U,     // gsiCarveoutSize (40 KiB)

    0x146A8000U,     // ociMemPhysBase
    0x00002000U,     // ociMemSize
    0x20000000U,     // smmuIovaPoolBase
    0x20000000U,     // smmuIovaPoolSize
    0x15000000ULL,   // appsSmmuPhysBase
    0x00080000U,     // appsSmmuSize
    0x0BU,           // mmuiClientId (SetStateEx client 0x0B)
    5U,
    {0x0480U, 0x0481U, 0x0482U, 0x0483U, 0x0484U},

    4U,
    {
        {7U,  0U, 5U,  2U, 64U, 2048U},   // AP_COMMAND_TX (TX->IPA, EE0 ch=5, ev=2)
        {2U,  0U, 2U,  3U, 64U, 4096U},   // AP_MODEM_TX   (UL QMAPv5, EE0 ch=2, ev=3)
        {16U, 1U, 7U,  9U, 64U, 16384U},  // AP_MODEM_RX   (DL QMAPv5 agg, EE0 ch=7, ev=9)
        {9U,  1U, 14U, 1U, 64U, 2048U},   // AP_LAN_RX     (STATUS / DMA sink for ep=7, EE0 ch=14, ev=1)
    },
    {
        {1U, 0U, 2U, 1U, 8U},             // ep=7,  ch=5,  ev=2
        {1U, 0U, 2U, 1U, 7U},             // ep=2,  ch=2,  ev=3
        {1U, 0U, 1U, 1U, 0U},             // ep=16, ch=7,  ev=9
        {1U, 0U, 1U, 1U, 0U},             // ep=9,  ch=14, ev=1
    },

    L"\\SystemRoot\\System32\\drivers\\Firmware\\EpiModem\\yupik_ipa_fws.elf",
    L"\\??\\C:\\ProgramData\\spacewar-modem\\fw\\yupik_ipa_fws.elf",
    "ipa",
    1U,              // MPSS SMP2P PID
};

inline constexpr const IpaSocProfile* kIpaSocProfiles[] = {
    &kIpaSocProfileSm7325,
};
inline constexpr size_t kIpaSocProfileCount = sizeof(kIpaSocProfiles) / sizeof(kIpaSocProfiles[0]);

constexpr const IpaSocProfile* FindIpaSocProfile(uint32_t socId) noexcept {
    for (size_t i = 0; i < kIpaSocProfileCount; ++i) {
        if (kIpaSocProfiles[i]->socId == socId) {
            return kIpaSocProfiles[i];
        }
    }
    return nullptr;
}

inline constexpr const IpaSocProfile& kActiveIpaSocProfile = kIpaSocProfileSm7325;

// ============================================================================
// 2. RMTFS Shared-Memory SoC Profile
// ============================================================================
inline constexpr uint32_t kRmtfsMaxVmids = 4U;

struct RmtfsSocProfile {
    uint32_t    socId;
    const char* socName;
    uint32_t    bufferSize;              // Contiguous < 4 GiB DMA buffer size
    uint32_t    guardPageSize;           // Lower + upper XPU guard page size
    uint32_t    vmidCount;               // Number of active VMIDs in vmids[]
    uint32_t    vmids[kRmtfsMaxVmids];   // Strictly ascending: {HLOS(3), MSS_MSA(15), NAV(0x2B)}
};

inline constexpr RmtfsSocProfile kRmtfsSocProfileSm7325 = {
    kSocIdSm7325,
    "SM7325",
    0x00300000U,     // 3 MiB
    0x00001000U,     // 4 KiB lower + 4 KiB upper guard pages
    3U,
    {3U, 15U, 0x2BU, 0U},  // VMID_HLOS(3), VMID_MSS_MSA(15), VMID_NAV(0x2B)
};

inline constexpr const RmtfsSocProfile* kRmtfsSocProfiles[] = {
    &kRmtfsSocProfileSm7325,
};
inline constexpr size_t kRmtfsSocProfileCount = sizeof(kRmtfsSocProfiles) / sizeof(kRmtfsSocProfiles[0]);

constexpr const RmtfsSocProfile* FindRmtfsSocProfile(uint32_t socId) noexcept {
    for (size_t i = 0; i < kRmtfsSocProfileCount; ++i) {
        if (kRmtfsSocProfiles[i]->socId == socId) {
            return kRmtfsSocProfiles[i];
        }
    }
    return nullptr;
}

inline constexpr const RmtfsSocProfile& kActiveRmtfsSocProfile = kRmtfsSocProfileSm7325;

// Compile-time sanity checks on the active SM7325 profiles.
static_assert(kIpaSocProfileSm7325.ipaSramOffsetInBar0 + kIpaSocProfileSm7325.ipaSramSize <= kIpaSocProfileSm7325.bar0Size,
              "IPA SRAM must fit within BAR0");
static_assert(kIpaSocProfileSm7325.gsiOffsetInBar1 + kIpaSocProfileSm7325.gsiSize <= kIpaSocProfileSm7325.bar1Size,
              "GSI window must fit within BAR1");
static_assert(kIpaSocProfileSm7325.ipaSramPhysBase ==
                  kIpaSocProfileSm7325.bar0PhysBase + kIpaSocProfileSm7325.ipaSramOffsetInBar0,
              "IPA SRAM physical address must match BAR0 + offset");
static_assert(kIpaSocProfileSm7325.gsiPhysBase ==
                  kIpaSocProfileSm7325.bar1PhysBase + kIpaSocProfileSm7325.gsiOffsetInBar1,
              "GSI physical address must match BAR1 + offset");
static_assert(kIpaSocProfileSm7325.smmuSidCount <= kIpaMaxSmmuSids, "IPA SID count within bounds");
static_assert(kIpaSocProfileSm7325.pipeCount <= kIpaMaxPipes, "IPA pipe count within bounds");
static_assert(kRmtfsSocProfileSm7325.vmidCount >= 2U && kRmtfsSocProfileSm7325.vmidCount <= kRmtfsMaxVmids,
              "RMTFS VMID count within bounds");
static_assert(kRmtfsSocProfileSm7325.vmids[0] < kRmtfsSocProfileSm7325.vmids[1] &&
                  kRmtfsSocProfileSm7325.vmids[1] < kRmtfsSocProfileSm7325.vmids[2],
              "RMTFS VMIDs must be strictly ascending for QCOM_SCM_MP_ASSIGN");

}  // namespace epi::modem
