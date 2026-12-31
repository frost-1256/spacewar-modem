// SPDX-License-Identifier: MIT
// epiipaprobe.exe — ARM64/x64 diagnostic CLI for \\.\EpiIpa (inbox KERNEL32.dll only).
// Queries MMIO maps, IPA HW version, SMMU SID 0x480..0x484 CB/bypass state, PAS ID 15 FW auth
// status, SMP2P "ipa" handshake, GSI EE0 channel states, and TX/RX packet counters.

#include <windows.h>
#include <winioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"

static const char* FwStateName(uint32_t s) {
    switch (s) {
        case EPIIPA_FW_NOT_LOADED:       return "NOT_LOADED";
        case EPIIPA_FW_FILE_ERROR:       return "FILE_ERROR";
        case EPIIPA_FW_ELF_INVALID:      return "ELF_INVALID";
        case EPIIPA_FW_CARVEOUT_INVALID: return "CARVEOUT_INVALID";
        case EPIIPA_FW_TREE_UNAVAILABLE: return "TREE_UNAVAILABLE";
        case EPIIPA_FW_INIT_FAILED:      return "INIT_FAILED";
        case EPIIPA_FW_MEMSETUP_FAILED:  return "MEMSETUP_FAILED";
        case EPIIPA_FW_AUTH_FAILED:      return "AUTH_FAILED";
        case EPIIPA_FW_AUTHENTICATED:    return "AUTHENTICATED";
        case EPIIPA_FW_SHUTDOWN:         return "SHUTDOWN";
        default:                         return "UNKNOWN";
    }
}

static const char* FwStepName(uint32_t s) {
    switch (s) {
        case EPIIPA_FW_STEP_NONE:           return "NONE";
        case EPIIPA_FW_STEP_FILE_READ:      return "FILE_READ";
        case EPIIPA_FW_STEP_ELF_PARSE:      return "ELF_PARSE";
        case EPIIPA_FW_STEP_TREE_OPEN:      return "TREE_OPEN";
        case EPIIPA_FW_STEP_TREE_QUERY:     return "TREE_QUERY";
        case EPIIPA_FW_STEP_MDT_ALLOC:      return "MDT_ALLOC";
        case EPIIPA_FW_STEP_PAS_INIT_IMAGE: return "PAS_INIT_IMAGE";
        case EPIIPA_FW_STEP_PAS_MEM_SETUP:  return "PAS_MEM_SETUP";
        case EPIIPA_FW_STEP_CARVEOUT_MAP:   return "CARVEOUT_MAP";
        case EPIIPA_FW_STEP_PAS_AUTH_RESET: return "PAS_AUTH_RESET";
        case EPIIPA_FW_STEP_DONE:           return "DONE";
        default:                            return "UNKNOWN";
    }
}

static const char* SmmuVerdictName(uint32_t v) {
    switch (v) {
        case EPIIPA_SMMU_NOT_AUDITED: return "NOT_AUDITED";
        case EPIIPA_SMMU_OFF:         return "SMMU_OFF";
        case EPIIPA_SMMU_BYPASS:      return "BYPASS";
        case EPIIPA_SMMU_TRANSLATE:   return "TRANSLATE";
        case EPIIPA_SMMU_FAULT:       return "FAULT";
        case EPIIPA_SMMU_UNMAPPED:    return "UNMAPPED";
        case EPIIPA_SMMU_MIXED:       return "MIXED";
        case EPIIPA_SMMU_MAP_FAILED:  return "MAP_FAILED";
        default:                      return "UNKNOWN";
    }
}

static const char* CbStageName(uint32_t s) {
    switch (s) {
        case EPIIPA_STAGE_UNKNOWN:          return "UNKNOWN";
        case EPIIPA_STAGE1_ACTIVE:          return "S1_ACTIVE";
        case EPIIPA_STAGE1_DISABLED_BYPASS: return "S1_DISABLED_BYPASS";
        case EPIIPA_STAGE1_ACTIVE_NESTED:   return "S1_ACTIVE_NESTED";
        case EPIIPA_STAGE1_DISABLED_NESTED: return "S1_DISABLED_NESTED";
        case EPIIPA_STAGE2_ACTIVE:          return "S2_ACTIVE";
        case EPIIPA_STAGE2_DISABLED_BYPASS: return "S2_DISABLED_BYPASS";
        case EPIIPA_STAGE2_FAULT:           return "S2_FAULT";
        default:                            return "UNKNOWN";
    }
}

static const char* ChStateName(uint32_t s) {
    switch (s) {
        case EPIIPA_CH_NOT_ALLOCATED: return "NOT_ALLOC";
        case EPIIPA_CH_ALLOCATED:     return "ALLOCATED";
        case EPIIPA_CH_STARTED:       return "STARTED";
        case EPIIPA_CH_STOPPED:       return "STOPPED";
        case EPIIPA_CH_ERROR:         return "ERROR";
        default:                      return "UNKNOWN";
    }
}

static void PrintDiag(const EPIIPA_DIAG_INFO& d) {
    printf("EpiIpa Diagnostic Report (ABI v%u, size=%u B)\n", d.abiVersion, d.structSize);
    if (d.abiVersion >= 5U) {
        printf("  pmState=%u idleCollapseMs=%u suspendCount=%u resumeCount=%u "
               "smp2pWakeCount=%u irqWakeCount=%u ulWakeCount=%u\n",
               d.pmState, d.idleCollapseMs, d.suspendCount, d.resumeCount,
               d.smp2pWakeCount, d.irqWakeCount, d.ulWakeCount);
    }
    printf("  BringUpMode=%u (%s)  Flags=0x%08X  PowerTransitions=%u  LastError=0x%08X\n",
           d.bringUpMode, d.bringUpMode == 0 ? "SAFE_AUDIT" : "FW_AND_GSI",
           d.flags, d.powerTransitions, d.lastError);
    printf("  FlagsDecoded: BAR0=%u BAR1=%u IPA_IRQ=%u GSI_IRQ=%u ARMED=%u D0=%u REG_READ=%u MMUI=%u TREE_PT=%u TREE_MS=%u DATA=%u MBB_PDO=%u MBB_CB=%u FW_FB=%u SMP_IF=%u SMP_OUT=%u SMP_IN=%u RPEN=%u QRM=%u PEP_RES=%u POFX_REG=%u POFX_START=%u POFX_ACT=%u MMUI_ON=%u IPA_CORE=%u SMP_WATCH=%u\n",
           (d.flags & EPIIPA_FLAG_BAR0_MAPPED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_BAR1_MAPPED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_IPA_IRQ_CONNECTED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_GSI_IRQ_CONNECTED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_INTERRUPTS_ARMED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_IN_D0) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_MMIO_READ_PERFORMED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_MMUI_PROVIDER_OPEN) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_TREE_PT_OPEN) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_TREE_MS_OPEN) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_DATA_PATH_ACTIVE) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_MBB_CHILD_ENUMERATED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_MBB_IFACE_BOUND) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_FW_USED_FALLBACK) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_SMP2P_IFACE_OPEN) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_SMP2P_OUT_OPEN) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_SMP2P_IN_OPEN) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_RPEN_AVAILABLE) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_QUERY_REMOVE_ENABLED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_PEP_RES_SENT) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_POFX_REGISTERED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_POFX_STARTED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_POFX_ACTIVE) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_MMUI_STATE_ON) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_IPA_CORE_INITED) ? 1U : 0U,
           (d.flags & EPIIPA_FLAG_SMP2P_WATCHER_ON) ? 1U : 0U);

    printf("\n[MMIO & IRQs]\n");
    printf("  BAR0: PA=0x%016llX len=0x%X mapped=%u VA=0x%016llX (ipa-reg=0x%llX sram=0x%llX)\n",
           static_cast<unsigned long long>(d.bar0.physBase), d.bar0.length, d.bar0.mapped,
           static_cast<unsigned long long>(d.bar0.virtBase),
           static_cast<unsigned long long>(d.ipaRegPhys),
           static_cast<unsigned long long>(d.ipaSramPhys));
    printf("  BAR1: PA=0x%016llX len=0x%X mapped=%u VA=0x%016llX (gsi=0x%llX)\n",
           static_cast<unsigned long long>(d.bar1.physBase), d.bar1.length, d.bar1.mapped,
           static_cast<unsigned long long>(d.bar1.virtBase),
           static_cast<unsigned long long>(d.gsiPhys));
    printf("  IPA IRQ: GSI=%u connected=%u st=0x%08X isr=%u dpc=%u\n",
           d.ipaIrq.gsiVector, d.ipaIrq.connected, d.ipaIrq.connectStatus, d.ipaIrq.isrCount, d.ipaIrq.dpcCount);
    printf("  GSI IRQ: GSI=%u connected=%u st=0x%08X isr=%u dpc=%u\n",
           d.gsiIrq.gsiVector, d.gsiIrq.connected, d.gsiIrq.connectStatus, d.gsiIrq.isrCount, d.gsiIrq.dpcCount);

    printf("\n[IPA / GSI Hardware Registers]\n");
    if (d.flags & EPIIPA_FLAG_MMIO_READ_PERFORMED) {
        const uint32_t maj  = (d.ipaHwVersion >> 28) & 0xFU;
        const uint32_t min  = (d.ipaHwVersion >> 16) & 0xFFFU;
        const uint32_t step = d.ipaHwVersion & 0xFFFFU;
        printf("  IPA_VERSION=0x%08X (v%u.%u.%u)  COMP_CFG=0x%08X  SHARED_MEM_SIZE=0x%08X  GSI_STATUS=0x%08X\n",
               d.ipaHwVersion, maj, min, step, d.ipaCompCfg, d.ipaSharedMemSize, d.gsiStatus);
    } else {
        printf("  (skipped safely — run with ReadHwRegs=1 or 'epiipaprobe probe-regs' after clock vote)\n");
    }
    printf("  GSI_ERROR_LOG=0x%08X  GLOB_IRQ_STTS=0x%08X  GSI_IRQ_STTS=0x%08X  TYPE_IRQ=0x%08X  IPA_IRQ_STTS=0x%08X\n",
           d.gsiErrorLog, d.gsiGlobIrqStts, d.gsiGsiIrqStts, d.gsiTypeIrqStts, d.ipaIrqStts);
    printf("  INIT_CMDS=0x%08X (ok_mask=0x%02X try_mask=0x%02X fail_op=0x%02X sram_clr=%u gsi_en=%u)\n",
           d.reservedAbi4, d.reservedAbi4 & 0x3FU, (d.reservedAbi4 >> 8) & 0x3FU,
           (d.reservedAbi4 >> 16) & 0xFFU, (d.reservedAbi4 >> 24) & 1U, (d.reservedAbi4 >> 25) & 1U);

    printf("\n[PoFx / PEP Power State]\n");
    printf("  registered=%u started=%u active=%u compCount=%u idleState=F%u perfLevel=P%u activeMask=0x%X mmuiStateOn=%u mmuiVer=%d\n",
           d.pofx.registered, d.pofx.started, d.pofx.active, d.pofx.compCount,
           d.pofx.idleState, d.pofx.perfLevel, d.pofx.activeMask, d.pofx.mmuiStateOn,
           (d.pofx.mmuiVersion == 0xFFFFFFFFU) ? -1 : static_cast<int>(d.pofx.mmuiVersion));
    printf("  pepIfaceOpen=%u pepResSt=0x%08X registerSt=0x%08X perfRegSt=0x%08X perfSetSt=0x%08X mmuiSetSt=0x%08X\n",
           d.pofx.pepIfaceOpen, d.pofx.pepResSt, d.pofx.registerSt,
           d.pofx.perfRegSt, d.pofx.perfSetSt, d.pofx.mmuiSetStateSt);
    printf("  perfCbOk=%u perfCbFail=%u pwrCtrlCount=%u\n",
           d.pofx.perfCbOkCount, d.pofx.perfCbFailCount, d.pofx.powerControlCount);

    printf("\n[SMMU (qcsmmu7325 MMUI + APPS SMMU-500)]\n");
    printf("  Verdict=%s  IDR0=0x%08X IDR1=0x%08X CR0=0x%08X GFSR=0x%08X streams=%u banks=%u\n",
           SmmuVerdictName(d.smmu.verdict), d.smmu.idr0, d.smmu.idr1, d.smmu.cr0,
           d.smmu.gfsr, d.smmu.streamCount, d.smmu.bankCount);
    printf("  MMUI: size=0x%X ver=%u tag=0x%08X isIommu=%u clientId=0x%X records=%u status=0x%08X\n",
           d.smmu.mmuiSize, d.smmu.mmuiVersion, d.smmu.mmuiTag,
           (d.flags & EPIIPA_FLAG_MMUI_IS_IOMMU) ? 1U : 0U,
           d.smmu.mmuiClientId, d.smmu.mmuiRecordCount, d.smmu.mmuiStatus);
    printf("  OCIMEM: PA=0x%08X size=0x%X   IOVA Pool: base=0x%08X size=0x%08X\n",
           d.smmu.ociMemAddr, d.smmu.ociMemSize, d.smmu.iovaPoolBase, d.smmu.iovaPoolSize);
    for (uint32_t i = 0; i < EPIIPA_SMMU_SID_COUNT; ++i) {
        const EPIIPA_SMMU_SID_INFO& s = d.smmu.sids[i];
        printf("  SID 0x%04X: matches=%u type=%u cb=%u stage=%s SMR=0x%08X S2CR=0x%08X SCTLR=0x%08X TTBR0=%08X:%08X FSR=0x%08X\n",
               s.sid, s.matchCount, s.s2crType, s.cbIndex, CbStageName(s.stage),
               s.smr, s.s2cr, s.sctlr, s.ttbr0High, s.ttbr0Low, s.fsr);
    }

    printf("\n[Firmware (PAS ID %u)]\n", d.fw.pasId);
    printf("  State=%s  Step=%s (%u)  LoadPA=0x%016llX  Carveout=0x%X  MdtPA=0x%016llX\n",
           FwStateName(d.fw.state), FwStepName(d.fw.fwStep), d.fw.fwStep,
           static_cast<unsigned long long>(d.fw.loadPhysAddr), d.fw.carveoutSize,
           static_cast<unsigned long long>(d.fw.mdtPhysAddr));
    printf("  File=%u B  MDT=%u B  LoadSegs=%u  Span=0x%X  TrEE={if=%u maj=%u min=%u}\n",
           d.fw.fileSize, d.fw.mdtBytes, d.fw.loadSegCount, d.fw.totalLoadSpan,
           d.fw.treeInterfaceVer, d.fw.treeMajorVer, d.fw.treeMinorVer);
    printf("  Attempts=%u  LastNT=0x%08X  LastSMC=0x%08X\n",
           d.fw.authAttempts, d.fw.lastNtStatus, d.fw.lastSmcRawStatus);

    printf("\n[SMP2P 'ipa' Handshake]\n");
    printf("  IN:  clock_query=%u (trans=%u)  setup_ready=%u (trans=%u)  lastBits=0x%X\n",
           d.smp2p.inClockQuery, d.smp2p.queryTransitions,
           d.smp2p.inSetupReady, d.smp2p.readyTransitions, d.smp2p.inLastBits);
    printf("  OUT: clock_enabled_valid=%u  clock_enabled=%u  lastBits=0x%X\n",
           d.smp2p.outClockEnabledValid, d.smp2p.outClockEnabled, d.smp2p.outLastBits);
    printf("  DRV: ifaceNT=0x%08X  outCreate=%d  inReg=%d  outWrite=%d\n",
           d.smp2p.ifaceStatus, d.smp2p.outCreateStatus,
           d.smp2p.inRegStatus, d.smp2p.outWriteStatus);

    printf("\n[GSI EE0 Channels]\n");
    for (uint32_t i = 0; i < EPIIPA_GSI_TRACK_CHANS; ++i) {
        const EPIIPA_GSI_CH_INFO& c = d.channels[i];
        printf("  ep=%2u dir=%s ch=%u ev=%u state=%-9s cap=%3u pending=%2u db=%u comp=%u iova=0x%llX cntxt0=0x%08X rp=0x%llX wp=0x%llX evWp=0x%llX\n",
               c.ipaEp, c.direction == 0 ? "TX" : "RX", c.gsiCh, c.evCh, ChStateName(c.swState),
               c.ringCapacity, c.pendingCount, c.doorbellsRung, c.completions,
               static_cast<unsigned long long>(c.ringIova), c.hwChCntxt0,
               static_cast<unsigned long long>(c.hwChRp),
               static_cast<unsigned long long>(c.hwChWp),
               static_cast<unsigned long long>(c.hwEvWp));
    }

    printf("\n[Data Plane Counters]\n");
    printf("  TX: packets=%llu bytes=%llu dropped=%llu\n",
           static_cast<unsigned long long>(d.txPackets),
           static_cast<unsigned long long>(d.txBytes),
           static_cast<unsigned long long>(d.txDropped));
    printf("  RX: packets=%llu bytes=%llu agg_bufs=%llu ctrl=%llu malformed=%llu\n",
           static_cast<unsigned long long>(d.rxPackets),
           static_cast<unsigned long long>(d.rxBytes),
           static_cast<unsigned long long>(d.rxAggBuffers),
           static_cast<unsigned long long>(d.rxCtrlPackets),
           static_cast<unsigned long long>(d.rxMalformed));
}

static void PrintUsage() {
    printf("Usage: epiipaprobe <command> [options]\n"
           "Commands:\n"
           "  diag                          Query full diagnostic snapshot (default)\n"
           "  audit-smmu                    Explicit opt-in read-only APPS SMMU-500 (0x15000000) audit\n"
           "  power-on [--perf 0|1]         Vote PoFx Component 0 active (F0) + MMUI SetState(TRUE)\n"
           "  power-off                     Idle PoFx Component 0 (F1) + MMUI SetState(FALSE)\n"
           "  probe-regs                    Auto-vote PoFx F0 and read IPA_VERSION/COMP_CFG/SHARED_MEM/GSI_STATUS\n"
           "  load-fw [--addr HEX] [--fallback] [--allow-dhms]\n"
           "                                Validate & authenticate yupik_ipa_fws.elf (PAS ID 15, default 0x8B100000)\n"
           "  start                         Initialize GSI EE0 rings & arm IRQs\n"
           "  stop                          Stop GSI EE0 rings & disarm IRQs\n"
           "  smp2p-start                   Start SMP2P 'ipa' only (clock_enabled_valid=1, enabled=1) w/o GSI MMIO\n"
           "  smp2p --query 0|1 --ready 0|1 Update SMP2P 'ipa' handshake state\n"
           "  --help                        Show this help\n");
}

static bool ParseHexU64(const char* s, uint64_t& out) {
    if (!s || s[0] == '\0') return false;
    char* end = nullptr;
    unsigned long long val = strtoull(s, &end, 16);
    if (!end || *end != '\0') return false;
    out = static_cast<uint64_t>(val);
    return true;
}

static bool ParseBit(const char* s, uint32_t& out) {
    if (!s) return false;
    if (strcmp(s, "0") == 0) { out = 0U; return true; }
    if (strcmp(s, "1") == 0) { out = 1U; return true; }
    return false;
}

int main(int argc, char** argv) {
    const char* cmd = (argc >= 2) ? argv[1] : "diag";
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) {
        PrintUsage();
        return 0;
    }

    DWORD ioctl = 0;
    DWORD access = GENERIC_READ;
    EPIIPA_LOAD_FW_REQ fwReq{};
    EPIIPA_SET_SMP2P_REQ smpReq{};
    EPIIPA_POWER_VOTE_REQ pwrReq{};
    PVOID inBuf = nullptr;
    DWORD inSize = 0;

    if (strcmp(cmd, "diag") == 0) {
        ioctl = IOCTL_EPIIPA_GET_DIAG;
        access = GENERIC_READ;
    } else if (strcmp(cmd, "audit-smmu") == 0) {
        ioctl = IOCTL_EPIIPA_AUDIT_SMMU;
        access = GENERIC_READ | GENERIC_WRITE;
    } else if (strcmp(cmd, "power-on") == 0) {
        ioctl = IOCTL_EPIIPA_POWER_VOTE;
        access = GENERIC_READ | GENERIC_WRITE;
        pwrReq.enable = 1U;
        pwrReq.perfLevel = 0U;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--perf") == 0 && i + 1 < argc) {
                if (!ParseBit(argv[++i], pwrReq.perfLevel)) {
                    fprintf(stderr, "ERROR: --perf must be 0 or 1\n");
                    return 2;
                }
            } else {
                fprintf(stderr, "ERROR: unknown power-on flag: %s\n", argv[i]);
                return 2;
            }
        }
        inBuf = &pwrReq;
        inSize = sizeof(pwrReq);
    } else if (strcmp(cmd, "power-off") == 0) {
        ioctl = IOCTL_EPIIPA_POWER_VOTE;
        access = GENERIC_READ | GENERIC_WRITE;
        pwrReq.enable = 0U;
        pwrReq.perfLevel = 0U;
        inBuf = &pwrReq;
        inSize = sizeof(pwrReq);
    } else if (strcmp(cmd, "probe-regs") == 0) {
        ioctl = IOCTL_EPIIPA_PROBE_REGS;
        access = GENERIC_READ | GENERIC_WRITE;
    } else if (strcmp(cmd, "load-fw") == 0) {
        ioctl = IOCTL_EPIIPA_LOAD_FW;
        access = GENERIC_READ | GENERIC_WRITE;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--addr") == 0 && i + 1 < argc) {
                if (!ParseHexU64(argv[++i], fwReq.fwLoadAddr)) {
                    fprintf(stderr, "ERROR: invalid hex --addr value\n");
                    return 2;
                }
            } else if (strcmp(argv[i], "--fallback") == 0) {
                fwReq.flags |= EPIIPA_LOAD_FLAG_ALLOW_FALLBACK_ADDR;
            } else if (strcmp(argv[i], "--allow-dhms") == 0) {
                fwReq.flags |= EPIIPA_LOAD_FLAG_ALLOW_DHMS_OVERRIDE;
            } else {
                fprintf(stderr, "ERROR: unknown load-fw flag: %s\n", argv[i]);
                return 2;
            }
        }
        inBuf = &fwReq;
        inSize = sizeof(fwReq);
    } else if (strcmp(cmd, "start") == 0) {
        ioctl = IOCTL_EPIIPA_START_DATA;
        access = GENERIC_READ | GENERIC_WRITE;
    } else if (strcmp(cmd, "stop") == 0) {
        ioctl = IOCTL_EPIIPA_STOP_DATA;
        access = GENERIC_READ | GENERIC_WRITE;
    } else if (strcmp(cmd, "smp2p-start") == 0) {
        ioctl = IOCTL_EPIIPA_SMP2P_START;
        access = GENERIC_READ | GENERIC_WRITE;
    } else if (strcmp(cmd, "smp2p") == 0) {
        ioctl = IOCTL_EPIIPA_SET_SMP2P;
        access = GENERIC_READ | GENERIC_WRITE;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--query") == 0 && i + 1 < argc) {
                if (!ParseBit(argv[++i], smpReq.inClockQuery)) {
                    fprintf(stderr, "ERROR: --query must be 0 or 1\n");
                    return 2;
                }
            } else if (strcmp(argv[i], "--ready") == 0 && i + 1 < argc) {
                if (!ParseBit(argv[++i], smpReq.inSetupReady)) {
                    fprintf(stderr, "ERROR: --ready must be 0 or 1\n");
                    return 2;
                }
            } else {
                fprintf(stderr, "ERROR: unknown smp2p flag: %s\n", argv[i]);
                return 2;
            }
        }
        inBuf = &smpReq;
        inSize = sizeof(smpReq);
    } else {
        fprintf(stderr, "ERROR: unknown command: %s\n", cmd);
        PrintUsage();
        return 2;
    }

    HANDLE hDev = CreateFileW(EPIIPA_USER_PATH, access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hDev == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "ERROR: open \\\\.\\EpiIpa failed (win32=%lu)\n", GetLastError());
        return 3;
    }

    EPIIPA_DIAG_INFO diag{};
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(hDev, ioctl, inBuf, inSize, &diag, sizeof(diag), &returned, nullptr);
    const DWORD err = ok ? 0UL : GetLastError();
    CloseHandle(hDev);

    if (returned >= sizeof(diag)) {
        PrintDiag(diag);
    }
    if (!ok) {
        fprintf(stderr, "ERROR: IOCTL 0x%08lX failed (win32=%lu)\n", static_cast<unsigned long>(ioctl), err);
        return 4;
    }
    return 0;
}
