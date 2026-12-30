// SPDX-License-Identifier: MIT
// Host x64 ASan unit tests for pure C++17 IPA v4.11 + GSI v2.x logic (src/common/ipa_hw_v4_11.hxx)
// cross-checked against src/common/qmap_wire.hxx and real yupik_ipa_fws.elf (when supplied).

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "../src/common/ipa_hw_v4_11.hxx"
#include "../src/common/qmap_wire.hxx"

using namespace epi::modem::ipa;
namespace qmap = epi::modem::qmap;

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(expr)                                                                         \
    do {                                                                                    \
        if (expr) {                                                                         \
            ++g_pass;                                                                       \
        } else {                                                                            \
            ++g_fail;                                                                       \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr);          \
        }                                                                                   \
    } while (0)

static std::vector<uint8_t> ReadFileBytes(const char* path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) return {};
    const auto sz = ifs.tellg();
    if (sz <= 0) return {};
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    ifs.read(reinterpret_cast<char*>(buf.data()), sz);
    return ifs ? buf : std::vector<uint8_t>{};
}

static void TestHardwareMapAndPasConstants() {
    // BAR / sub-window invariants (DSDT.dsl + sc7280.dtsi)
    CHECK(kIpaRegPhysBase == 0x01E40000ULL);
    CHECK(kIpaSramPhysBase == kIpaAcpiBar0PhysBase + kIpaSramOffsetInBar0);
    CHECK(kIpaSramOffsetInBar0 + kIpaSramSize <= kIpaAcpiBar0Size);
    CHECK(kGsiPhysBase == kGsiAcpiBar1PhysBase + kGsiOffsetInBar1);
    CHECK(kGsiOffsetInBar1 + kGsiSize <= kGsiAcpiBar1Size);
    CHECK(kIpaIrqGsi == 686U && kGsiIrqGsi == 464U);
    CHECK(kIpaPasId == 15U && kIpaHwVerDts == 0x14U);
    CHECK(kIpaRegVersion == 0x00000030U);
    CHECK(ValidateSramLayout());

    // Exact match to qcipa7325.sys 0x1400779F0 AP EE0 table & Linux ipa_data-v4.11.c:
    //   AP_COMMAND_TX (ep=7,  TX, ch=5,  ev=2), AP_MODEM_TX (ep=2, TX, ch=2, ev=3),
    //   AP_MODEM_RX   (ep=16, RX, ch=7,  ev=9), AP_LAN_RX   (ep=9, RX, ch=14, ev=1).
    CHECK(kSpacewarPipes[0].ipa_ep == 7U && kSpacewarPipes[0].direction == 0U && kSpacewarPipes[0].gsi_ch == 5U && kSpacewarPipes[0].ev_ch == 2U);
    CHECK(kSpacewarPipes[1].ipa_ep == 2U && kSpacewarPipes[1].direction == 0U && kSpacewarPipes[1].gsi_ch == 2U && kSpacewarPipes[1].ev_ch == 3U);
    CHECK(kSpacewarPipes[2].ipa_ep == 16U && kSpacewarPipes[2].direction == 1U && kSpacewarPipes[2].gsi_ch == 7U && kSpacewarPipes[2].ev_ch == 9U);
    CHECK(kSpacewarPipes[3].ipa_ep == 9U && kSpacewarPipes[3].direction == 1U && kSpacewarPipes[3].gsi_ch == 14U && kSpacewarPipes[3].ev_ch == 1U);
    CHECK(kSpacewarPipeQos[0].prefetch_mode == 2U && kSpacewarPipeQos[0].use_esc_buf_only == 1U && kSpacewarPipeQos[0].esc_buf_size == 8U);
    CHECK(kSpacewarPipeQos[1].prefetch_mode == 2U && kSpacewarPipeQos[1].esc_buf_size == 7U);
    CHECK(kSpacewarPipeQos[2].prefetch_mode == 1U && kSpacewarPipeQos[3].prefetch_mode == 1U);

    // GSI EE0 register offset checks (binary-verified qcipa7325.sys IPA v4.11:
    // BAR1 = 0x01E00000 + 0x13000..0x16404 == gsiBase 0x01E04000 + 0x0F000..0x12404).
    CHECK(GsiChCntxt0Off(0, 0) == 0x0000F000U);
    CHECK(GsiChCntxt0Off(5, 0) == 0x0000F280U);
    CHECK(GsiEvCntxt0Off(2, 0) == 0x00010100U);
    CHECK(GsiChDoorbell0Off(1, 0) == 0x00011008U);
    CHECK(GsiEvDoorbell0Off(2, 0) == 0x00011110U);
    CHECK(GsiStatusOff(0) == 0x00012000U);
    CHECK(GsiChCmdOff(0) == 0x00012008U);
    CHECK(GsiEvCmdOff(0) == 0x00012010U);
    CHECK(GsiSwVerOff(0) == 0x00012044U);
    CHECK(GsiCntxtTypeIrqOff(0) == 0x00012080U);
    CHECK(GsiCntxtTypeIrqMskOff(0) == 0x00012088U);
    CHECK(GsiCntxtSrcChIrqOff(0) == 0x00012090U);
    CHECK(GsiCntxtSrcEvIrqOff(0) == 0x00012094U);
    CHECK(GsiCntxtSrcChIrqMskOff(0) == 0x00012098U);
    CHECK(GsiCntxtSrcEvIrqMskOff(0) == 0x0001209CU);
    CHECK(GsiCntxtSrcChIrqClrOff(0) == 0x000120A0U);
    CHECK(GsiCntxtSrcEvIrqClrOff(0) == 0x000120A4U);
    CHECK(GsiCntxtSrcIeobIrqOff(0) == 0x000120B0U);
    CHECK(GsiCntxtSrcIeobIrqMskOff(0) == 0x000120B8U);
    CHECK(GsiCntxtSrcIeobIrqClrOff(0) == 0x000120C0U);
    CHECK(GsiCntxtGlobIrqSttsOff(0) == 0x00012100U);
    CHECK(GsiCntxtGlobIrqEnOff(0) == 0x00012108U);
    CHECK(GsiCntxtGlobIrqClrOff(0) == 0x00012110U);
    CHECK(GsiCntxtGsiIrqSttsOff(0) == 0x00012118U);
    CHECK(GsiCntxtGsiIrqEnOff(0) == 0x00012120U);
    CHECK(GsiCntxtGsiIrqClrOff(0) == 0x00012128U);
    CHECK(GsiCntxtIntsetOff(0) == 0x00012180U);
    CHECK(GsiCntxtMsiBaseLsbOff(0) == 0x00012188U);
    CHECK(GsiCntxtMsiBaseMsbOff(0) == 0x0001218CU);
    CHECK(GsiCntxtIntMaskOff(0) == 0x00012190U);
    CHECK(GsiErrorLogOff(0) == 0x00012200U);
    CHECK(GsiErrorLogClrOff(0) == 0x00012210U);
    CHECK(GsiCntxtScratch0Off(0) == 0x00012400U);
    CHECK(GsiCntxtScratch1Off(0) == 0x00012404U);
    CHECK((kGsiPhysBase + GsiStatusOff(0)) == 0x01E16000ULL);
    CHECK((kGsiPhysBase + GsiCntxtTypeIrqMskOff(0)) == 0x01E16088ULL);
    CHECK((kGsiPhysBase + GsiCntxtTypeIrqMskOff(0)) != 0x01E23080ULL);
    CHECK(kGsiChCntxt1 == 0x04U && kGsiChBaseLsb == 0x08U && kGsiChBaseMsb == 0x0CU);
    CHECK(kGsiChReadPtrLsb == 0x10U && kGsiChWritePtrLsb == 0x18U && kGsiChQos == 0x5CU);
    CHECK(kGsiEvRingLen == 0x04U && kGsiEvBaseLsb == 0x08U && kGsiEvBaseMsb == 0x0CU);
    CHECK(kGsiEvReadPtrLsb == 0x10U && kGsiEvWritePtrLsb == 0x18U && kGsiEvIntMod == 0x20U);
    CHECK(kGsiEeGlobIrqEn == 0x01U && kGsiEeGsiIrqEn == 0x0EU && kGsiEeIrqMask17 == 0x1FFFFU);
    // CNTXT_0 / QOS bitfield encoders matching qcipa7325.sys 0x1400648BC / 0x1400650DC / 0x1400649D8
    CHECK(EncodeGsiChCntxt0(0x00180000U, kGsiChTypeGpi, 1U, 1U, 16U) == 0x1018400AU);
    CHECK(EncodeGsiChCntxt0(0x00100000U, kGsiChTypeGpi, 0U, 2U, 16U) == 0x10108002U);
    CHECK(EncodeGsiEvCntxt0(0x00100000U, kGsiEvTypeGpi, kGsiIntTypeIrq, 16U) == 0x10110002U);
    CHECK(EncodeGsiChQos(0U, 1U, 0U, 0U, 0U, 0U, 0U) == 0x00000001U);
    CHECK(EncodeGsiChQos(0U, 2U, 1U, 1U, 2U, 0x55U, 1U) == 0x01550B02U);
    CHECK(EncodeGsiCmd(kGsiChCmdStart, 5U) == 0x01000005U);
    CHECK(EncodeGsiCmd(kGsiChCmdStop, 1U) == 0x02000001U);

    // PAS SMC builders verified against qcpil.sys / qcipa7325.sys
    PasSmcCall smc{};
    CHECK(BuildPasInitImageSmc(kIpaPasId, 0x80001000ULL, smc));
    CHECK(smc.smc_id == 0x02000201U && smc.param_id == 0x82U && smc.args[0] == 15ULL && smc.args[1] == 0x80001000ULL);
    CHECK(!BuildPasInitImageSmc(0U, 0x80001000ULL, smc));
    CHECK(!BuildPasInitImageSmc(15U, 0x100000000ULL, smc));

    CHECK(BuildPasMemSetupSmc(kIpaPasId, kIpaFwCarveoutPilc, kIpaFwCarveoutSize, smc));
    CHECK(smc.smc_id == 0x02000202U && smc.param_id == 0x03U && smc.args[1] == 0x8B100000ULL && smc.args[2] == 0x10000ULL);
    CHECK(kIpaFwCarveoutDefault == kIpaFwCarveoutPilc);
    // Android DTS 0x8B700000 lies inside XPU-protected DHMS [0x8B200000, 0x8B800000) -> rejected by default!
    CHECK(!BuildPasMemSetupSmc(kIpaPasId, kIpaFwCarveoutDts, kIpaFwCarveoutSize, smc));
    CHECK(BuildPasMemSetupSmc(kIpaPasId, kIpaFwCarveoutDts, kIpaFwCarveoutSize, smc, true));
    CHECK(!BuildPasMemSetupSmc(kIpaPasId, kMpssCarveoutBase, kIpaFwCarveoutSize, smc, true));  // MPSS overlap still rejected!

    BuildPasAuthResetSmc(kIpaPasId, smc);
    CHECK(smc.smc_id == 0x02000205U && smc.param_id == 0x01U && smc.args[0] == 15ULL);
    BuildPasShutdownSmc(kIpaPasId, smc);
    CHECK(smc.smc_id == 0x02000206U && smc.param_id == 0x01U && smc.args[0] == 15ULL);
}

static void TestCarveoutBounds() {
    CHECK(IsValidFwCarveout(0x8B100000ULL, 0x10000U));
    CHECK(!IsValidFwCarveout(0x8B700000ULL, 0x10000U));       // DHMS rejected by default
    CHECK(IsValidFwCarveout(0x8B700000ULL, 0x10000U, true));  // DHMS explicit override allowed
    CHECK(!IsValidFwCarveout(0x8B200000ULL, 0x10000U));       // start of DHMS
    CHECK(!IsValidFwCarveout(0x8B1F8000ULL, 0x10000U));       // spills into DHMS
    CHECK(IsValidFwCarveout(0x85800000ULL, 0x10000U));
    CHECK(IsValidFwCarveout(0x9C6F0000ULL, 0x10000U));
    CHECK(!IsValidFwCarveout(0x857FF000ULL, 0x10000U));  // below PIL reserved
    CHECK(!IsValidFwCarveout(0x9C700000ULL, 0x10000U));  // past PIL reserved
    CHECK(!IsValidFwCarveout(0x8B7F8000ULL, 0x10000U, true));  // spills into MPSS 0x8B800000
    CHECK(!IsValidFwCarveout(0x8B800000ULL, 0x10000U, true));  // inside MPSS
    CHECK(!IsValidFwCarveout(0x9ADFF000ULL, 0x10000U, true));  // tail of MPSS
    CHECK(IsValidFwCarveout(0x9AE00000ULL, 0x10000U));   // immediately after MPSS
    CHECK(!IsValidFwCarveout(0x8B100001ULL, 0x10000U));  // unaligned
    CHECK(!IsValidFwCarveout(0x8B100000ULL, 0x10001U));  // unaligned size
    CHECK(!IsValidFwCarveout(0x8B100000ULL, 0U));
    CHECK(!IsValidFwCarveout(0x18B100000ULL, 0x10000U)); // >= 4 GiB
    CHECK(!IsPhysRangeBelow4GiB(0xFFFFF000ULL, 0x2000U));
    CHECK(IsPhysRangeBelow4GiB(0xFFFFF000ULL, 0x1000U));

    // ABI v4 checks
    CHECK(EPIIPA_ABI_VERSION == 4U);
    CHECK(sizeof(EPIIPA_IRQ_INFO) == 20U);
    CHECK(sizeof(EPIIPA_GSI_CH_INFO) == 72U);
    CHECK(sizeof(EPIIPA_FW_INFO) == 72U);
    CHECK(sizeof(EPIIPA_SMP2P_INFO) == 48U);
    CHECK(sizeof(EPIIPA_POFX_INFO) == 72U);
    CHECK(sizeof(EPIIPA_POWER_VOTE_REQ) == 8U);
    CHECK(IOCTL_EPIIPA_AUDIT_SMMU != IOCTL_EPIIPA_PROBE_REGS);
    CHECK(IOCTL_EPIIPA_POWER_VOTE != IOCTL_EPIIPA_AUDIT_SMMU);
    CHECK(IOCTL_EPIIPA_POWER_VOTE != IOCTL_EPIIPA_PROBE_REGS);
    CHECK(IOCTL_EPIIPA_POWER_VOTE != IOCTL_EPIIPA_LOAD_FW);
    CHECK(IOCTL_EPIIPA_SMP2P_START != IOCTL_EPIIPA_START_DATA);
    CHECK(IOCTL_EPIIPA_SMP2P_START != IOCTL_EPIIPA_SET_SMP2P);
    CHECK(IOCTL_EPIIPA_SMP2P_START == CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809U, METHOD_BUFFERED, FILE_WRITE_ACCESS));
    CHECK(kIpaPoFxComponentCount == 1U && kIpaPoFxIdleStateCount == 2U && kIpaPoFxPerfStateCount == 2U);
    CHECK(kIpaMmuiClientId == 0x0BU);
}

static void TestPepResourcesAeoB(const char* refResPath) {
    uint8_t buf[kIpaPepResourcesBytes]{};
    size_t built = 0U;
    CHECK(!BuildIpaPepResourcesAeoB(nullptr, sizeof(buf), built));
    CHECK(!BuildIpaPepResourcesAeoB(buf, sizeof(buf) - 1U, built));
    CHECK(BuildIpaPepResourcesAeoB(buf, sizeof(buf), built));
    CHECK(built == 602U);
    CHECK(buf[0] == 'A' && buf[1] == 'e' && buf[2] == 'o' && buf[3] == 'B');

    uint32_t total = 0U, ver = 0U;
    std::memcpy(&total, buf + 4, 4);
    std::memcpy(&ver, buf + 8, 4);
    CHECK(total == 602U && ver == 1U);

    if (refResPath && refResPath[0] != '\0') {
        auto ref = ReadFileBytes(refResPath);
        if (!ref.empty()) {
            CHECK(ref.size() == built);
            CHECK(std::memcmp(ref.data(), buf, built) == 0);
            std::printf("  ipa_resources.bin byte-exact match verified (%zu B)\n", ref.size());
        }
    }
}

static void TestGsiWireLayoutAndIpaEncoders() {
    // Binary-verified qcipa7325.sys GsiTre byte layout (0x14005F7E4..0x14005F898)
    GsiTre tre{};
    tre.buffer_ptr = 0x1122334455667788ULL;
    tre.len = 0x4000U;
    tre.flags = kGsiTreFlagIeob | kGsiTreFlagIeot;
    tre.type = kGsiTreTypeTransfer;
    uint8_t raw[16]{};
    std::memcpy(raw, &tre, sizeof(raw));
    CHECK(raw[8] == 0x00U && raw[9] == 0x40U);   // len LE
    CHECK(raw[10] == 0x00U && raw[11] == 0x00U); // reserved
    CHECK(raw[12] == 0x00U && raw[13] == 0x03U); // flags = 0x0300 (IEOB|IEOT)
    CHECK(raw[14] == 0x02U);                     // type @ byte 14 (NOT byte 15!)
    CHECK(raw[15] == 0x00U);                     // reserved2 @ byte 15

    // Binary-verified qcipa7325.sys GsiEvent byte layout (0x14005DF80..0x14005E060)
    uint8_t evRaw[16]{};
    const uint64_t ptr = 0xF6698020ULL;
    std::memcpy(evRaw, &ptr, 8);
    evRaw[8] = 0x34U; evRaw[9] = 0x12U; // len = 0x1234
    evRaw[11] = kGsiEvCodeEot;          // code @ byte 11
    evRaw[14] = kGsiEvTypeXfer;         // type = 0x22 @ byte 14
    evRaw[15] = 5U;                     // ch_id = 5 @ byte 15
    GsiEvent ev{};
    std::memcpy(&ev, evRaw, sizeof(ev));
    CHECK(ev.xfer_ptr == 0xF6698020ULL);
    CHECK(ev.len == 0x1234U);
    CHECK(ev.code == kGsiEvCodeEot);
    CHECK(ev.type == 0x22U);
    CHECK(ev.ch_id == 5U);

    // IPA v4.11 endpoint register offsets (stride 0x70) and bitfield encoders
    CHECK(IpaEndpInitCfgOff(5U) == 0x0808U + 5U * 0x70U);
    CHECK(IpaEndpInitHdrOff(6U) == 0x0810U + 6U * 0x70U);
    CHECK(IpaEndpInitHdrExtOff(12U) == 0x0814U + 12U * 0x70U);
    CHECK(IpaEndpInitModeOff(6U) == 0x0820U + 6U * 0x70U);
    CHECK(IpaEndpInitAggrOff(12U) == 0x0824U + 12U * 0x70U);
    CHECK(IpaEndpInitHolbEnOff(12U) == 0x082CU + 12U * 0x70U);
    CHECK(IpaEndpInitRsrcGrpOff(5U) == 0x0838U + 5U * 0x70U);
    CHECK(IpaEndpInitSeqOff(6U) == 0x083CU + 6U * 0x70U);
    CHECK(IpaEndpInitStatusOff(7U) == 0x0840U + 7U * 0x70U);
    CHECK(kIpaEpRsrcSeqCount == 23U);
    CHECK(kIpaEpRsrcSeqTable[5].ep == 5U && kIpaEpRsrcSeqTable[5].rsrc_grp == 2U);
    CHECK(kIpaEpRsrcSeqTable[6].ep == 6U && kIpaEpRsrcSeqTable[6].init_seq == 6U);

    CHECK(EncodeIpaEndpCfg(0x04000000U, false, 1U, 4U) == 0x04000022U);
    CHECK(EncodeIpaEndpHdr(0x04000000U, 4U, true, 1U, 2U, true, 0U, false) == 0x040840C4U);
    CHECK(EncodeIpaEndpHdrExt(0U, false, kIpaEpAlign4Bytes, true, 0U, 0U) == 0x00000800U);
    CHECK(EncodeIpaEndpHdrExt(0U, false, kIpaEpAlign4Bytes, false, 2U, 2U) == 0x0000082EU);
    CHECK(EncodeIpaEndpMode(0U, kIpaEpModeBasic) == 0x00000000U);
    CHECK(EncodeIpaEndpMode(0U, kIpaEpModeDma, 9U) == 0x00000093U);
    CHECK(EncodeIpaEndpAggr(0U, kIpaEpAggrEnable, kIpaEpAggrTypeQmap, 15U, 10U, 16U, false, true) == 0x0820A1EDU);
    CHECK(EncodeIpaEndpStatus(0U, true, 9U) == 0x00000013U);
    CHECK(EncodeIpaEndpStatus(0U, true, 0U) == 0x00000001U);
    CHECK(EncodeIpaRoute(0xFFFFFFFFU) == 0xFEC00012U);
    CHECK(EncodeIpaHolbMaskClear(0xFFFFFFFFU) == 0xFFFFEFFFU);

    // IPA v4.11 immediate command encoders (qcipa7325.sys 0x1400084F0..0x1400097F0)
    uint8_t desc[32]{};
    uint8_t buf1[kIpaHdrInitLocalBufBytes]{};
    uint8_t buf2[kIpaTblInitEntryBytes]{};
    IpaImmCmdSpec spec{};
    CHECK(BuildIpaInitImmCmd(kIpaImmCmdHdrInitLocal, desc, sizeof(desc), buf1, sizeof(buf1), 0x11110040ULL, nullptr, 0U, 0ULL, spec));
    CHECK(spec.desc_bytes == 12U && spec.buf1_bytes == 0x440U);
    uint64_t paChk = 0ULL; uint32_t argChk = 0U;
    std::memcpy(&paChk, desc, 8U); std::memcpy(&argChk, desc + 8U, 4U);
    CHECK(paChk == 0x11110040ULL && argChk == 0x00688440U);

    CHECK(BuildIpaInitImmCmd(kIpaImmCmdHdrInitSystem, desc, sizeof(desc), buf1, sizeof(buf1), 0x22220040ULL, nullptr, 0U, 0ULL, spec));
    CHECK(spec.desc_bytes == 8U && spec.buf1_bytes == 4U);
    uint32_t magicChk = 0U; std::memcpy(&magicChk, buf1, 4U);
    CHECK(magicChk == 0xDEADC0FEU);

    CHECK(BuildIpaInitImmCmd(kIpaImmCmdIpV4RouteInit, desc, sizeof(desc), buf1, sizeof(buf1), 0x33330040ULL, buf2, sizeof(buf2), 0x333304C0ULL, spec));
    CHECK(spec.desc_bytes == 24U && spec.buf1_bytes == 0x78U && spec.buf2_bytes == 0x78U);
    uint64_t q0 = 0ULL, q14 = 0ULL, pk = 0ULL;
    std::memcpy(&q0, buf1, 8U); std::memcpy(&q14, buf1 + 14U * 8U, 8U);
    CHECK(q0 == 0x11081ULL && q14 == 0x11081ULL);
    std::memcpy(&q0, buf2, 8U); std::memcpy(&q14, buf2 + 14U * 8U, 8U);
    CHECK(q0 == 0x10881ULL && q14 == 0x10881ULL);
    std::memcpy(&pk, desc + 8U, 8U);
    CHECK(pk == 0x0005080780488078ULL);

    CHECK(BuildIpaInitImmCmd(kIpaImmCmdIpV4FilterInit, desc, sizeof(desc), buf1, sizeof(buf1), 0x44440040ULL, buf2, sizeof(buf2), 0x444404C0ULL, spec));
    std::memcpy(&q0, buf1, 8U);
    CHECK(q0 == 0x24AULL);
    uint64_t q1 = 0ULL, q4 = 0ULL, q5 = 0ULL;
    std::memcpy(&q1, buf1 + 8U, 8U); std::memcpy(&q4, buf1 + 32U, 8U); std::memcpy(&q5, buf1 + 40U, 8U);
    CHECK(q1 == 0x13081ULL && q4 == 0x13081ULL && q5 == 0ULL);
    std::memcpy(&q1, buf2 + 8U, 8U); std::memcpy(&q4, buf2 + 32U, 8U); std::memcpy(&q5, buf2 + 40U, 8U);
    CHECK(q1 == 0x12881ULL && q4 == 0x12881ULL && q5 == 0ULL);
    std::memcpy(&pk, desc + 8U, 8U);
    CHECK(pk == 0x0003080780288078ULL);

    CHECK(BuildIpaInitImmCmd(kIpaImmCmdIpV6RouteInit, desc, sizeof(desc), buf1, sizeof(buf1), 0x55550040ULL, buf2, sizeof(buf2), 0x555504C0ULL, spec));
    std::memcpy(&pk, desc + 8U, 8U);
    CHECK(pk == 0x0006080780588078ULL);

    CHECK(BuildIpaInitImmCmd(kIpaImmCmdIpV6FilterInit, desc, sizeof(desc), buf1, sizeof(buf1), 0x66660040ULL, buf2, sizeof(buf2), 0x666604C0ULL, spec));
    std::memcpy(&q1, buf1 + 8U, 8U);
    std::memcpy(&pk, desc + 8U, 8U);
    CHECK(q1 == 0x12081ULL && pk == 0x0004080780388078ULL);
    CHECK(!BuildIpaInitImmCmd(0x0099U, desc, sizeof(desc), buf1, sizeof(buf1), 0x1000ULL, nullptr, 0U, 0ULL, spec));
}

static void TestGsiRingStateMachine() {
    GsiRingState ring;
    CHECK(!ring.Init(0ULL, 16U));
    CHECK(!ring.Init(0x10001ULL, 16U));   // unaligned
    CHECK(!ring.Init(0x10000ULL, 15U));   // non-pow2
    CHECK(!ring.Init(0x10000ULL, 1U));    // too small
    CHECK(!ring.Init(0x10000ULL, 2048U)); // too large

    constexpr uint32_t kCap = 16U;
    constexpr uint64_t kBase = 0x20000000ULL;
    std::vector<GsiTre> tres(kCap);
    std::vector<GsiEvent> evs(kCap);

    CHECK(ring.Init(kBase, kCap));
    CHECK(ring.IsEmpty() && !ring.IsFull());
    CHECK(ring.UsableCapacity() == 15U);
    CHECK(ring.FreeCount() == 15U && ring.PendingCount() == 0U);

    // Fill to N-1 capacity
    uint32_t slot = 0U;
    uint64_t db = 0ULL;
    for (uint32_t i = 0; i < 15U; ++i) {
        GsiTre t{};
        t.buffer_ptr = 0x30000000ULL + i * 0x1000ULL;
        t.len = static_cast<uint16_t>(100U + i);
        t.flags = kGsiTreFlagIeob;
        t.type = kGsiTreTypeTransfer;
        CHECK(ring.PushTre(tres.data(), t, slot, db));
        CHECK(slot == i);
        CHECK(db == kBase + ((i + 1U) & (kCap - 1U)) * kGsiElemSize);
    }
    CHECK(ring.IsFull() && ring.PendingCount() == 15U && ring.FreeCount() == 0U);
    GsiTre extra{};
    CHECK(!ring.PushTre(tres.data(), extra, slot, db));

    // Reclaim out-of-range / unaligned must return 0
    CHECK(ring.ReclaimUpToIova(kBase - 16U) == 0U);
    CHECK(ring.ReclaimUpToIova(kBase + 8U) == 0U);
    CHECK(ring.ReclaimUpToIova(kBase + kCap * kGsiElemSize) == 0U);

    // Reclaim first 5 via IOVA of slot 4
    CHECK(ring.ReclaimUpToIova(kBase + 4U * kGsiElemSize) == 5U);
    CHECK(ring.PendingCount() == 10U && ring.ReadIndex() == 5U);
    // Reclaiming already-completed slot 4 again must return 0
    CHECK(ring.ReclaimUpToIova(kBase + 4U * kGsiElemSize) == 0U);

    // 10,000-iteration wraparound stress test
    uint32_t pushed = 15U;
    uint32_t completed = 5U;
    for (uint32_t iter = 0; iter < 10000U; ++iter) {
        if (!ring.IsFull()) {
            GsiTre t{};
            t.buffer_ptr = 0x40000000ULL + static_cast<uint64_t>(pushed) * 16ULL;
            t.len = static_cast<uint16_t>(iter & 0x0FFFU);
            CHECK(ring.PushTre(tres.data(), t, slot, db));
            ++pushed;
        }
        if ((iter % 3U) == 0U && !ring.IsEmpty()) {
            const uint32_t rslot = ring.ReadIndex();
            CHECK(ring.ReclaimUpToIova(kBase + rslot * kGsiElemSize) == 1U);
            ++completed;
        }
        CHECK(ring.PendingCount() == (pushed - completed));
    }

    // Event ring wraparound
    GsiRingState evRing;
    CHECK(evRing.Init(0x21000000ULL, 8U));
    GsiEvent evOut{};
    uint64_t evDb = 0ULL;
    // Empty when hw_wp == base (read_idx == 0)
    CHECK(!evRing.ConsumeEvent(evs.data(), 0x21000000ULL, evOut, evDb));
    evs[0].ch_id = 5U; evs[0].len = 512U; evs[0].code = kGsiEvCodeEob;
    evs[1].ch_id = 5U; evs[1].len = 768U; evs[1].code = kGsiEvCodeSuccess;
    CHECK(evRing.ConsumeEvent(evs.data(), 0x21000000ULL + 2U * 16U, evOut, evDb));
    CHECK(evOut.len == 512U && evDb == 0x21000000ULL);
    CHECK(evRing.ConsumeEvent(evs.data(), 0x21000000ULL + 2U * 16U, evOut, evDb));
    CHECK(evOut.len == 768U && evDb == 0x21000010ULL);
    CHECK(!evRing.ConsumeEvent(evs.data(), 0x21000000ULL + 2U * 16U, evOut, evDb));
    // Wrap from slot 7 -> 0
    for (uint32_t i = 2; i < 9; ++i) {
        evs[i & 7U].len = static_cast<uint16_t>(100U + i);
    }
    for (uint32_t i = 2; i < 9; ++i) {
        CHECK(evRing.ConsumeEvent(evs.data(), 0x21000000ULL + ((i + 1U) & 7U) * 16U, evOut, evDb));
        CHECK(evOut.len == static_cast<uint16_t>(100U + i));
    }
    CHECK(evRing.ReadIndex() == 1U);
}

static std::vector<uint8_t> MakeSyntheticElf() {
    // Minimal valid 5-phdr ELF32 Hexagon relocatable IPA firmware matching yupik_ipa_fws.elf shape.
    std::vector<uint8_t> buf(0x4000, 0);
    Elf32Ehdr eh{};
    eh.e_ident[0] = 0x7FU; eh.e_ident[1] = 'E'; eh.e_ident[2] = 'L'; eh.e_ident[3] = 'F';
    eh.e_ident[4] = kElfClass32; eh.e_ident[5] = kElfData2Lsb; eh.e_ident[6] = 1U;
    eh.e_type = kElfTypeExec; eh.e_machine = kElfMachHexagon; eh.e_version = 1U;
    eh.e_phoff = 52U; eh.e_ehsize = 52U; eh.e_phentsize = 32U; eh.e_phnum = 5U;
    std::memcpy(buf.data(), &eh, sizeof(eh));

    Elf32Phdr ph[5]{};
    // ph[0]: ELF+phdr header segment (0xD4 bytes)
    ph[0].p_type = 0U; ph[0].p_offset = 0x0U; ph[0].p_filesz = 0xD4U; ph[0].p_flags = 0x07000000U;
    // ph[1]: Hash segment
    ph[1].p_type = 0U; ph[1].p_offset = 0x200U; ph[1].p_filesz = 0x100U; ph[1].p_memsz = 0x100U; ph[1].p_flags = 0x02200000U;
    // ph[2]: PT_LOAD GSI
    ph[2].p_type = kElfPtLoad; ph[2].p_offset = 0x1000U; ph[2].p_paddr = 0x0U; ph[2].p_vaddr = 0x01E1F000U;
    ph[2].p_filesz = 0x400U; ph[2].p_memsz = 0x1000U; ph[2].p_flags = 0x08000007U;
    // ph[3]: PT_LOAD HPS
    ph[3].p_type = kElfPtLoad; ph[3].p_offset = 0x2000U; ph[3].p_paddr = 0x1000U; ph[3].p_vaddr = 0x01E81000U;
    ph[3].p_filesz = 0x80U; ph[3].p_memsz = 0x80U; ph[3].p_flags = 0x08000007U;
    // ph[4]: PT_LOAD DPS
    ph[4].p_type = kElfPtLoad; ph[4].p_offset = 0x3000U; ph[4].p_paddr = 0x1080U; ph[4].p_vaddr = 0x01E81080U;
    ph[4].p_filesz = 0x200U; ph[4].p_memsz = 0x200U; ph[4].p_flags = 0x08000007U;

    std::memcpy(buf.data() + 52, ph, sizeof(ph));
    buf[0x200] = 0xAAU;
    buf[0x1000] = 0x11U; buf[0x13FF] = 0x22U;
    buf[0x2000] = 0x33U;
    buf[0x3000] = 0x44U;
    return buf;
}

static void TestElfParserAndRealFirmware(const char* realElfPath, const char* realMdtPath) {
    ParsedIpaElf parsed{};
    auto elf = MakeSyntheticElf();
    CHECK(ParseIpaElf32(elf.data(), elf.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::Ok);
    CHECK(parsed.mdt_bytes == 0x1D4U);
    CHECK(parsed.load_seg_count == 3U);
    CHECK(parsed.total_load_span == 0x1280U);

    std::vector<uint8_t> mdt(parsed.mdt_bytes);
    CHECK(BuildIpaMdtBuffer(elf.data(), parsed, mdt.data(), mdt.size()));
    CHECK(mdt[0xD4] == 0xAAU);

    std::vector<uint8_t> image(parsed.total_load_span, 0xFFU);
    CHECK(CopyIpaLoadSegments(elf.data(), parsed, image.data(), image.size()));
    CHECK(image[0] == 0x11U && image[0x3FF] == 0x22U && image[0x400] == 0x00U); // BSS zeroed!
    CHECK(image[0x1000] == 0x33U && image[0x1080] == 0x44U);

    // 12 malformed ELF rejection cases
    CHECK(ParseIpaElf32(nullptr, 100, kIpaFwCarveoutSize, parsed) == ElfStatus::NullOrTooSmall);
    CHECK(ParseIpaElf32(elf.data(), 10, kIpaFwCarveoutSize, parsed) == ElfStatus::NullOrTooSmall);
    { auto b = elf; b[0] = 0; CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::BadMagicOrClass); }
    { auto b = elf; b[4] = 2; CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::BadMagicOrClass); }
    { auto b = elf; b[5] = 2; CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::BadMagicOrClass); }
    { auto b = elf; b[18] = 0xB7; CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::BadHeaderFields); }
    { auto b = elf; uint32_t bad = 0xFFFFF000U; std::memcpy(&b[28], &bad, 4); CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::PhdrTableOutOfBounds); }
    { auto b = elf; uint32_t bad = 0x2000U; std::memcpy(&b[52 + 2*32 + 16], &bad, 4); CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::InvalidSegmentSize); }
    { auto b = elf; uint32_t ov = 0x800U; std::memcpy(&b[52 + 3*32 + 12], &ov, 4); CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::OverlappingSegments); }
    { auto b = elf; uint32_t big = 0x20000U; std::memcpy(&b[52 + 4*32 + 20], &big, 4); CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::ExceedsCarveout); }
    { auto b = elf; uint32_t zero = 0; std::memcpy(&b[52 + 1*32 + 24], &zero, 4); CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::MissingMetadataSegments); }
    { auto b = elf; uint32_t z = 0; std::memcpy(&b[52 + 2*32], &z, 4); std::memcpy(&b[52 + 3*32], &z, 4); std::memcpy(&b[52 + 4*32], &z, 4); CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::NoLoadSegments); }
    { auto b = elf; uint16_t badEnt = 16; std::memcpy(&b[42], &badEnt, 2); CHECK(ParseIpaElf32(b.data(), b.size(), kIpaFwCarveoutSize, parsed) == ElfStatus::BadHeaderFields); }

    // Real stock yupik_ipa_fws.elf validation (when provided via CLI arg)
    if (realElfPath && realElfPath[0] != '\0') {
        auto realElf = ReadFileBytes(realElfPath);
        if (!realElf.empty()) {
            ParsedIpaElf rp{};
            CHECK(ParseIpaElf32(realElf.data(), realElf.size(), kIpaFwCarveoutSize, rp) == ElfStatus::Ok);
            CHECK(rp.load_seg_count == 3U);
            CHECK(rp.mdt_bytes == 6868U);
            CHECK(rp.total_load_span == 0x63C8U);
            std::vector<uint8_t> rebuiltMdt(rp.mdt_bytes);
            CHECK(BuildIpaMdtBuffer(realElf.data(), rp, rebuiltMdt.data(), rebuiltMdt.size()));
            if (realMdtPath && realMdtPath[0] != '\0') {
                auto realMdt = ReadFileBytes(realMdtPath);
                if (!realMdt.empty()) {
                    CHECK(realMdt.size() == rebuiltMdt.size());
                    CHECK(std::memcmp(realMdt.data(), rebuiltMdt.data(), realMdt.size()) == 0);
                }
            }
            std::printf("  real yupik_ipa_fws.elf verified (%zu B, mdt=%u B, segs=%u, span=0x%X)\n",
                        realElf.size(), rp.mdt_bytes, rp.load_seg_count, rp.total_load_span);
        }
    }
}

static void TestSmmuAndSmp2pLogic() {
    const SmmuGeometry g = DecodeSmmuGeometry(0x00000080U, 0x00000040U);  // 128 streams, 64 banks, 4 KiB
    CHECK(g.stream_count == 128U && g.bank_count == 64U && g.page_size == 0x1000U && g.bank_base == 0x2000U);

    // Exact match SMR for SID 0x480
    const uint32_t smrExact = kSmmuSmrValid | 0x0480U;
    CHECK(SmrMatchesSid(smrExact, 0U, false, 0x0480U));
    CHECK(!SmrMatchesSid(smrExact, 0U, false, 0x0481U));
    // Masked SMR covering 0x480..0x483
    const uint32_t smrMask = kSmmuSmrValid | (0x0003U << 16) | 0x0480U;
    CHECK(SmrMatchesSid(smrMask, 0U, false, 0x0480U) && SmrMatchesSid(smrMask, 0U, false, 0x0483U));
    CHECK(!SmrMatchesSid(smrMask, 0U, false, 0x0484U));
    // EXID mode
    CHECK(SmrMatchesSid(0x0480U, kSmmuS2crExidValid, true, 0x0480U));
    CHECK(!SmrMatchesSid(0x0480U, 0U, true, 0x0480U));

    CHECK(DecodeBankStage(0x00010000U, 0x1U) == EPIIPA_STAGE1_ACTIVE);
    CHECK(DecodeBankStage(0x00010000U, 0x0U) == EPIIPA_STAGE1_DISABLED_BYPASS);
    CHECK(DecodeBankStage(0x00020000U, 0x0U) == EPIIPA_STAGE2_FAULT);

    EPIIPA_SMMU_SID_INFO ap{};
    ap.matchCount = 1U; ap.s2crType = 0U;
    CHECK(ClassifyIpaApStream(0U, ap) == EPIIPA_SMMU_TRANSLATE);
    CHECK(ClassifyIpaApStream(kSmmuCr0ClientPd, ap) == EPIIPA_SMMU_OFF);
    ap.s2crType = 1U; CHECK(ClassifyIpaApStream(0U, ap) == EPIIPA_SMMU_BYPASS);
    ap.s2crType = 2U; CHECK(ClassifyIpaApStream(0U, ap) == EPIIPA_SMMU_FAULT);
    ap.matchCount = 0U; CHECK(ClassifyIpaApStream(0U, ap) == EPIIPA_SMMU_UNMAPPED);
    ap.matchCount = 2U; CHECK(ClassifyIpaApStream(0U, ap) == EPIIPA_SMMU_MIXED);

    Smp2pIpaState smp;
    smp.Reset();
    smp.OnInboundUpdate(true, false, true);
    auto si = smp.Snapshot();
    CHECK(si.inClockQuery == 1U && si.queryTransitions == 1U && si.outClockEnabledValid == 1U && si.outClockEnabled == 1U);
    smp.OnInboundUpdate(true, true, true);
    si = smp.Snapshot();
    CHECK(si.inSetupReady == 1U && si.readyTransitions == 1U && si.queryTransitions == 1U);
    smp.OnInboundUpdate(false, true, false);
    si = smp.Snapshot();
    CHECK(si.inClockQuery == 0U && si.queryTransitions == 2U && si.outClockEnabled == 0U && si.outClockEnabledValid == 1U);
    // Repeated identical inbound state must not bump transition counters
    smp.OnInboundUpdate(false, true, false);
    si = smp.Snapshot();
    CHECK(si.queryTransitions == 2U && si.readyTransitions == 1U);
    // Subsequent clock_query=1 with clock inactive advertises valid=1, enabled=0
    smp.OnInboundUpdate(true, true, false);
    si = smp.Snapshot();
    CHECK(si.inClockQuery == 1U && si.queryTransitions == 3U && si.outClockEnabledValid == 1U && si.outClockEnabled == 0U);
    smp.SetClockEnabled(true);
    si = smp.Snapshot();
    CHECK(si.outClockEnabledValid == 1U && si.outClockEnabled == 1U);
}

struct CapturedDl {
    struct Pkt { uint8_t mux; std::vector<uint8_t> ip; bool csum; };
    std::vector<Pkt> data;
    std::vector<uint32_t> ctrlTxns;
};

static void OnDataCapture(void* ctx, uint8_t mux, const uint8_t* ip, size_t len, bool csum) {
    auto* c = static_cast<CapturedDl*>(ctx);
    c->data.push_back({mux, std::vector<uint8_t>(ip, ip + len), csum});
}
static void OnCtrlCapture(void* ctx, uint8_t, uint8_t, uint8_t, uint32_t txn) {
    auto* c = static_cast<CapturedDl*>(ctx);
    c->ctrlTxns.push_back(txn);
}

static void TestQmapV5CrossCheckAndMockGsiRoundTrip() {
    const std::vector<uint8_t> ip1 = {0x45, 0x00, 0x00, 0x1A, 0xDE, 0xAD, 0xBE, 0xEF, 0x01};
    const std::vector<uint8_t> ip2 = {0x60, 0x00, 0x00, 0x00, 0x00, 0x06, 0x40, 0xFE, 0x80, 0x02, 0x03};

    // Bit-exact UL check vs src/common/qmap_wire.hxx
    uint8_t kBuf[256]{};
    size_t kLen = 0U;
    CHECK(EncodeQmapV5UlFrame(0x81U, ip1.data(), ip1.size(), true, false, kBuf, sizeof(kBuf), kLen));
    std::vector<uint8_t> ref;
    CHECK(qmap::EncodeDataFrame(0x81U, ip1.data(), ip1.size(), true, nullptr, ref));
    CHECK(kLen == ref.size() && std::memcmp(kBuf, ref.data(), kLen) == 0);

    CHECK(EncodeQmapV5UlFrame(0x82U, ip2.data(), ip2.size(), true, true, kBuf, sizeof(kBuf), kLen));
    qmap::V5CsumHeader cs{};
    cs.hdr_type = qmap::kV5HdrTypeCsumOffload;
    ref.clear();
    CHECK(qmap::EncodeDataFrame(0x82U, ip2.data(), ip2.size(), true, &cs, ref));
    CHECK(kLen == ref.size() && std::memcmp(kBuf, ref.data(), kLen) == 0);

    // Aggregated DL buffer built by qmap_wire.hxx, demuxed by ipa_hw_v4_11.hxx through mock GSI ring!
    std::vector<uint8_t> agg;
    CHECK(qmap::EncodeDataFrame(0x81U, ip1.data(), ip1.size(), true, nullptr, agg));
    qmap::V5CsumHeader dlCs{};
    dlCs.hdr_type = qmap::kV5HdrTypeCsumOffload;
    dlCs.csum_valid_or_req = true;
    CHECK(qmap::EncodeDataFrame(0x83U, ip2.data(), ip2.size(), true, &dlCs, agg));
    const auto ctrl = qmap::EncodeControlPacket({0x81U, qmap::kCmdFlowControlDisable, qmap::kCmdTypeRequest, 0x12345678U});
    agg.insert(agg.end(), ctrl.begin(), ctrl.end());

    // Simulate pushing DL buffer via mock GSI ring + event ring
    constexpr uint32_t kCap = 4U;
    GsiTre tres[kCap]{};
    GsiEvent evs[kCap]{};
    GsiRingState txRing, evRing;
    CHECK(txRing.Init(0x20000000ULL, kCap));
    CHECK(evRing.Init(0x20001000ULL, kCap));
    GsiTre tre{};
    tre.buffer_ptr = 0x20010000ULL;
    tre.len = static_cast<uint16_t>(agg.size());
    uint32_t slot = 0U; uint64_t db = 0ULL;
    CHECK(txRing.PushTre(tres, tre, slot, db));
    evs[0].xfer_ptr = 0x20000000ULL;
    evs[0].len = static_cast<uint16_t>(agg.size());
    evs[0].code = kGsiEvCodeEob;
    evs[0].type = kGsiEvTypeXfer;
    evs[0].ch_id = 5U;

    GsiEvent gotEv{};
    uint64_t evDb = 0ULL;
    CHECK(evRing.ConsumeEvent(evs, 0x20001010ULL, gotEv, evDb));
    CHECK(txRing.ReclaimUpToIova(gotEv.xfer_ptr) == 1U);

    CapturedDl cap{};
    const QmapDemuxStats st = DemuxQmapV5DlBuffer(agg.data(), gotEv.len, OnDataCapture, OnCtrlCapture, &cap);
    CHECK(st.ok && st.data_packets == 2U && st.ctrl_packets == 1U && st.bytes_consumed == agg.size());
    CHECK(cap.data.size() == 2U);
    CHECK(cap.data[0].mux == 0x81U && cap.data[0].ip == ip1 && !cap.data[0].csum);
    CHECK(cap.data[1].mux == 0x83U && cap.data[1].ip == ip2 && cap.data[1].csum);
    CHECK(cap.ctrlTxns.size() == 1U && cap.ctrlTxns[0] == 0x12345678U);

    // Malformed / truncated QMAPv5 inputs must fail cleanly under ASan
    CHECK(!DemuxQmapV5DlBuffer(agg.data(), 2U, OnDataCapture, OnCtrlCapture, &cap).ok);
    CHECK(!DemuxQmapV5DlBuffer(agg.data(), agg.size() - 1U, OnDataCapture, OnCtrlCapture, &cap).ok);
    const uint8_t zeroLen[4] = {0x00, 0x81, 0x00, 0x00};
    CHECK(!DemuxQmapV5DlBuffer(zeroLen, sizeof(zeroLen), OnDataCapture, OnCtrlCapture, &cap).ok);
    const uint8_t badExt[12] = {0x40, 0x81, 0x00, 0x08, 0x81, 0x00, 0, 0, 0, 0, 0, 0};
    CHECK(!DemuxQmapV5DlBuffer(badExt, sizeof(badExt), OnDataCapture, OnCtrlCapture, &cap).ok);

    // Verify SM7325 8-byte QMAPv5 & QMAPv4 UL/DL framing (matches ep=2 HDR=0x08280048 / ep=16 HDR=0x002800C8).
    CHECK(kIpaEp2CfgVal == 0x0000000AU && kIpaEp2HdrVal == 0x08280048U && kIpaEp2HdrExtVal == 0x0000080BU);
    CHECK(kIpaEp2AggrVal == 0x08000012U && kIpaEp2DeaggrVal == 0x00000008U);
    CHECK(kIpaEp16CfgVal == 0x00000004U && kIpaEp16HdrVal == 0x002800C8U && kIpaEp16HdrExtVal == 0x0000000BU);
    CHECK(kIpaEp16HdrMetaMask == 0xFF000000U && kIpaEp16AggrVal16K == 0x0C2851F1U);

    // Minimal valid IPv4 (21 B -> pad=3 -> pkt_len=24, total 8+24=32 B) + IPv6 (40 B -> pad=0 -> total 48 B)
    uint8_t v4pkt[21] = {};
    v4pkt[0] = 0x45; v4pkt[2] = 0x00; v4pkt[3] = 21;
    uint8_t v6pkt[40] = {};
    v6pkt[0] = 0x60; v6pkt[4] = 0x00; v6pkt[5] = 0x00;

    uint8_t f1[64] = {}, f2[64] = {};
    size_t l1 = 0, l2 = 0;
    CHECK(EncodeQmapV5Ul8BFrame(0x81U, v4pkt, sizeof(v4pkt), true, false, f1, sizeof(f1), l1));
    CHECK(l1 == 32U);
    CHECK(f1[0] == 0x43U && f1[1] == 0x81U && f1[2] == 0x00U && f1[3] == 24U);
    CHECK(f1[4] == 0x04U && f1[5] == 0x00U && f1[6] == 0x00U && f1[7] == 0x00U);

    CHECK(EncodeQmapV5Ul8BFrame(0x82U, v6pkt, sizeof(v6pkt), false, false, f2, sizeof(f2), l2));
    CHECK(l2 == 48U);
    CHECK(f2[0] == 0x00U && f2[1] == 0x82U && f2[2] == 0x00U && f2[3] == 40U);
    CHECK(f2[4] == 0x00U && f2[5] == 0x00U && f2[6] == 0x00U && f2[7] == 0x00U);

    // Concatenate both 8B frames (simulating ep=16 aggregated DL buffer) and demux cleanly!
    std::vector<uint8_t> dlAgg;
    dlAgg.insert(dlAgg.end(), f1, f1 + l1);
    dlAgg.insert(dlAgg.end(), f2, f2 + l2);
    CapturedDl cap8{};
    const QmapDemuxStats st8 = DemuxQmapDl8BBuffer(dlAgg.data(), dlAgg.size(), OnDataCapture, OnCtrlCapture, &cap8);
    CHECK(st8.ok && st8.data_packets == 2U && st8.bytes_consumed == dlAgg.size());
    CHECK(cap8.data.size() == 2U && cap8.data[0].mux == 0x81U && cap8.data[1].mux == 0x82U);
    CHECK(cap8.data[0].ip.size() == sizeof(v4pkt) && cap8.data[1].ip.size() == sizeof(v6pkt));
}

int main(int argc, char** argv) {
    const char* realElf = (argc >= 2) ? argv[1] : "";
    const char* realMdt = (argc >= 3) ? argv[2] : "";
    const char* realRes = (argc >= 4) ? argv[3] : "";

    TestHardwareMapAndPasConstants();
    TestCarveoutBounds();
    TestPepResourcesAeoB(realRes);
    TestGsiWireLayoutAndIpaEncoders();
    TestGsiRingStateMachine();
    TestElfParserAndRealFirmware(realElf, realMdt);
    TestSmmuAndSmp2pLogic();
    TestQmapV5CrossCheckAndMockGsiRoundTrip();

    std::printf("ipa_test: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
