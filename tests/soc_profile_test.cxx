// SPDX-License-Identifier: MIT
// Host x64 ASan unit tests for spacewar-modem declarative SoC profiles
// (src/common/modem_soc_profile.hxx).

#include <cstdint>
#include <cstring>
#include <cwchar>

#include "../src/common/epiipa_ioctl.h"
#include "../src/common/epirmtfsmem_ioctl.h"
#include "../src/common/ipa_hw_v4_11.hxx"
#include "../src/common/modem_soc_profile.hxx"
#include "../src/common/rmtfs_mem_logic.hxx"
#include "test_util.hxx"

using namespace epi::modem;

EPI_TEST(IpaSocProfileTableAndLookup) {
    CHECK_EQ(kIpaSocProfileCount, size_t(1U));
    CHECK(&kActiveIpaSocProfile == &kIpaSocProfileSm7325);
    CHECK(kIpaSocProfiles[0] == &kIpaSocProfileSm7325);
    CHECK(FindIpaSocProfile(kSocIdSm7325) == &kIpaSocProfileSm7325);
    CHECK(FindIpaSocProfile(0U) == nullptr);
    CHECK(FindIpaSocProfile(9999U) == nullptr);
}

EPI_TEST(IpaSocProfileSm7325Values) {
    const IpaSocProfile& p = kActiveIpaSocProfile;
    CHECK_EQ(p.socId, uint32_t(475U));
    CHECK_EQ(std::strcmp(p.socName, "SM7325"), 0);
    CHECK_EQ(p.ipaHwVer, uint32_t(0x14U));

    CHECK_EQ(p.bar0PhysBase, uint64_t(0x01E40000ULL));
    CHECK_EQ(p.bar0Size, uint32_t(0x00060000U));
    CHECK_EQ(p.ipaRegPhysBase, uint64_t(0x01E40000ULL));
    CHECK_EQ(p.ipaRegSize, uint32_t(0x00008000U));
    CHECK_EQ(p.ipaSramPhysBase, uint64_t(0x01E50000ULL));
    CHECK_EQ(p.ipaSramOffsetInBar0, uint32_t(0x00010000U));
    CHECK_EQ(p.ipaSramSize, uint32_t(0x00004AD0U));

    CHECK_EQ(p.bar1PhysBase, uint64_t(0x01E00000ULL));
    CHECK_EQ(p.bar1Size, uint32_t(0x00030000U));
    CHECK_EQ(p.gsiPhysBase, uint64_t(0x01E04000ULL));
    CHECK_EQ(p.gsiOffsetInBar1, uint32_t(0x00004000U));
    CHECK_EQ(p.gsiSize, uint32_t(0x00023000U));

    CHECK_EQ(p.ipaIrqSpi, uint32_t(654U));
    CHECK_EQ(p.ipaIrqGsi, uint32_t(686U));
    CHECK_EQ(p.gsiIrqSpi, uint32_t(432U));
    CHECK_EQ(p.gsiIrqGsi, uint32_t(464U));

    CHECK_EQ(p.apEe, uint32_t(0U));
    CHECK_EQ(p.gsiEeIrqMask, uint32_t(0x0001FFFFU));
    CHECK_EQ(p.pasId, uint32_t(15U));

    CHECK_EQ(p.pilReservedBase, uint64_t(0x85800000ULL));
    CHECK_EQ(p.pilReservedEnd, uint64_t(0x9C700000ULL));
    CHECK_EQ(p.dhmsCarveoutBase, uint64_t(0x8B200000ULL));
    CHECK_EQ(p.dhmsCarveoutEnd, uint64_t(0x8B800000ULL));
    CHECK_EQ(p.mpssCarveoutBase, uint64_t(0x8B800000ULL));
    CHECK_EQ(p.mpssCarveoutEnd, uint64_t(0x9AE00000ULL));
    CHECK_EQ(p.fwCarveoutDts, uint64_t(0x8B700000ULL));
    CHECK_EQ(p.fwCarveoutPilc, uint64_t(0x8B100000ULL));
    CHECK_EQ(p.fwCarveoutDefault, uint64_t(0x8B100000ULL));
    CHECK_EQ(p.fwCarveoutSize, uint32_t(0x00010000U));
    CHECK_EQ(p.fwContigAllocSize, uint32_t(0x00063000U));
    CHECK_EQ(p.fwContigBoundary, uint32_t(0x00080000U));
    CHECK_EQ(p.gsiCarveoutDts, uint64_t(0x8B710000ULL));
    CHECK_EQ(p.gsiCarveoutSize, uint32_t(0x0000A000U));

    CHECK_EQ(p.ociMemPhysBase, uint32_t(0x146A8000U));
    CHECK_EQ(p.ociMemSize, uint32_t(0x00002000U));
    CHECK_EQ(p.smmuIovaPoolBase, uint32_t(0x20000000U));
    CHECK_EQ(p.smmuIovaPoolSize, uint32_t(0x20000000U));
    CHECK_EQ(p.appsSmmuPhysBase, uint64_t(0x15000000ULL));
    CHECK_EQ(p.appsSmmuSize, uint32_t(0x00080000U));
    CHECK_EQ(p.mmuiClientId, uint32_t(0x0BU));

    CHECK_EQ(p.smmuSidCount, uint32_t(5U));
    CHECK_EQ(p.smmuSids[0], uint32_t(0x0480U));
    CHECK_EQ(p.smmuSids[1], uint32_t(0x0481U));
    CHECK_EQ(p.smmuSids[2], uint32_t(0x0482U));
    CHECK_EQ(p.smmuSids[3], uint32_t(0x0483U));
    CHECK_EQ(p.smmuSids[4], uint32_t(0x0484U));

    CHECK_EQ(p.pipeCount, uint32_t(4U));
    CHECK_EQ(p.pipes[0].ipa_ep, uint8_t(7U));
    CHECK_EQ(p.pipes[0].gsi_ch, uint8_t(5U));
    CHECK_EQ(p.pipes[0].ev_ch, uint8_t(2U));
    CHECK_EQ(p.pipes[1].ipa_ep, uint8_t(2U));
    CHECK_EQ(p.pipes[1].gsi_ch, uint8_t(2U));
    CHECK_EQ(p.pipes[1].ev_ch, uint8_t(3U));
    CHECK_EQ(p.pipes[2].ipa_ep, uint8_t(16U));
    CHECK_EQ(p.pipes[2].gsi_ch, uint8_t(7U));
    CHECK_EQ(p.pipes[2].ev_ch, uint8_t(9U));
    CHECK_EQ(p.pipes[3].ipa_ep, uint8_t(9U));
    CHECK_EQ(p.pipes[3].gsi_ch, uint8_t(14U));
    CHECK_EQ(p.pipes[3].ev_ch, uint8_t(1U));

    CHECK_EQ(std::wcscmp(p.primaryFwPath, EPIIPA_DEFAULT_FW_PATH), 0);
    CHECK_EQ(std::wcscmp(p.legacyFwPath, EPIIPA_LEGACY_FW_PATH), 0);
    CHECK_EQ(std::strcmp(p.smp2pName, "ipa"), 0);
    CHECK_EQ(p.smp2pDestPid, uint32_t(1U));

    // Confirm ipa_hw_v4_11.hxx re-exports exact active profile values
    CHECK_EQ(ipa::kIpaPasId, p.pasId);
    CHECK_EQ(ipa::kGsiEeAp, p.apEe);
    CHECK_EQ(ipa::kIpaFwCarveoutDefault, p.fwCarveoutDefault);
    CHECK_EQ(ipa::kIpaRegPhysBase, p.ipaRegPhysBase);
    CHECK_EQ(ipa::kGsiPhysBase, p.gsiPhysBase);
}

EPI_TEST(RmtfsSocProfileTableLookupAndValues) {
    CHECK_EQ(kRmtfsSocProfileCount, size_t(1U));
    CHECK(&kActiveRmtfsSocProfile == &kRmtfsSocProfileSm7325);
    CHECK(kRmtfsSocProfiles[0] == &kRmtfsSocProfileSm7325);
    CHECK(FindRmtfsSocProfile(kSocIdSm7325) == &kRmtfsSocProfileSm7325);
    CHECK(FindRmtfsSocProfile(0U) == nullptr);
    CHECK(FindRmtfsSocProfile(1234U) == nullptr);

    const RmtfsSocProfile& r = kActiveRmtfsSocProfile;
    CHECK_EQ(r.socId, uint32_t(475U));
    CHECK_EQ(std::strcmp(r.socName, "SM7325"), 0);
    CHECK_EQ(r.bufferSize, uint32_t(EPIRMTFSMEM_BUFFER_SIZE));
    CHECK_EQ(r.bufferSize, uint32_t(0x00300000U));
    CHECK_EQ(r.guardPageSize, uint32_t(0x1000U));
    CHECK_EQ(r.vmidCount, uint32_t(3U));
    CHECK_EQ(r.vmids[0], uint32_t(3U));     // HLOS
    CHECK_EQ(r.vmids[1], uint32_t(15U));    // MSS_MSA
    CHECK_EQ(r.vmids[2], uint32_t(0x2BU));  // NAV

    // Confirm rmtfs_mem_logic.hxx re-exports exact active profile values
    CHECK_EQ(rmtfs_mem::kDefaultBufferSize, r.bufferSize);
    CHECK_EQ(rmtfs_mem::kGuardPageBytes, r.guardPageSize);
    CHECK_EQ(rmtfs_mem::kRawAllocSize, r.bufferSize + 2U * r.guardPageSize);
    CHECK_EQ(rmtfs_mem::kVmidHlos, r.vmids[0]);
    CHECK_EQ(rmtfs_mem::kVmidMssMsa, r.vmids[1]);
    CHECK_EQ(rmtfs_mem::kVmidNav, r.vmids[2]);
}

int main() { return epi::test::Registry::Get().RunAll("soc_profile_test"); }
