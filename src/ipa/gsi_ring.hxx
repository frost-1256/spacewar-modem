// SPDX-License-Identifier: MIT
// Stage 1B/1C GSI v2.x EE0 ring pool manager (verified qcipa7325.sys 0x1400779F0):
//   EP_AP_COMMAND_TX (ep=7,  ch=5,  ev=2, TX)
//   EP_AP_MODEM_TX   (ep=2,  ch=2,  ev=3, TX)
//   EP_AP_MODEM_RX   (ep=16, ch=7,  ev=9, RX)
//   EP_AP_LAN_RX     (ep=9,  ch=14, ev=1, RX / status sink for ep=7)
// Uses < 4 GiB Non-Cached (MmNonCached) contiguous DMA memory matching qcipa7325.sys
// (0x140023ED4 / 0x1400127CC) so rings and packet buffers are strictly coherent on ARM64.
#pragma once

#include <ntddk.h>
#include <stdint.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"
#include "../common/ipa_hw_v4_11.hxx"

namespace epi::modem::ipa_drv {

using namespace epi::modem::ipa;

constexpr uint32_t kActiveRingCount   = 4U;     // CMD(0), UL(1), DL(2), LAN/STATUS(3)
constexpr uint32_t kRingCapacity      = 64U;    // Power of 2 (63 usable slots per ring)
constexpr uint32_t kCmdBufSize        = 2048U;
constexpr uint32_t kUlBufSize         = 4096U;
constexpr uint32_t kDlBufSize         = 16384U;
constexpr uint32_t kLanRxBufSize      = 2048U;

constexpr uint32_t kCmdRingBytes      = kPageSize;
constexpr uint32_t kUlRingBytes       = kPageSize;
constexpr uint32_t kDlRingBytes       = kPageSize;
constexpr uint32_t kLanRxRingBytes    = kPageSize;
constexpr uint32_t kEvRingBytes       = kPageSize;  // per event ring (4 event rings)
constexpr uint32_t kCmdPoolBytes      = kRingCapacity * kCmdBufSize;
constexpr uint32_t kUlPoolBytes       = kRingCapacity * kUlBufSize;
constexpr uint32_t kDlPoolBytes       = kRingCapacity * kDlBufSize;
constexpr uint32_t kLanRxPoolBytes    = kRingCapacity * kLanRxBufSize;

constexpr uint32_t kTotalDmaPoolBytes =
    kCmdRingBytes + kUlRingBytes + kDlRingBytes + kLanRxRingBytes + (kActiveRingCount * kEvRingBytes) +
    kCmdPoolBytes + kUlPoolBytes + kDlPoolBytes + kLanRxPoolBytes + kDlBufSize;  // +16 KiB lock-free DPC scratch

constexpr uint32_t kGsiCmdPollIters   = 1000U;
constexpr ULONG    kGsiCmdPollUs      = 50UL;

struct GsiChannelRuntime {
    uint8_t      ipa_ep;
    uint8_t      direction;
    uint8_t      gsi_ch;
    uint8_t      ev_ch;
    uint32_t     sw_state;
    uint32_t     buf_size;
    uint32_t     doorbells;
    uint32_t     completions;
    GsiTre*      tre_ring_va;
    GsiEvent*    ev_ring_va;
    uint8_t*     buf_pool_va;
    uint64_t     buf_pool_pa;
    GsiRingState tre_ring;
    GsiRingState ev_ring;
};

struct GsiDataCounters {
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t tx_dropped;
    uint64_t rx_packets;
    uint64_t rx_bytes;
    uint64_t rx_agg_buffers;
    uint64_t rx_ctrl_packets;
    uint64_t rx_malformed;
};

class GsiEngine {
public:
    void Init() noexcept {
        KeInitializeSpinLock(&m_lock);
        m_gsiBase = nullptr;
        m_dmaVa = nullptr;
        m_dmaPa = 0ULL;
        m_active = FALSE;
        m_hwTouched = FALSE;
        m_lastErrorLog = 0U;
        m_lastGlobIrq = 0U;
        m_lastGsiIrq = 0U;
        m_lastTypeIrq = 0U;
        m_dlCb = nullptr;
        m_dlCtx = nullptr;
        m_ctrlCb = nullptr;
        m_ctrlCtx = nullptr;
        memset(m_ch, 0, sizeof(m_ch));
        memset(&m_cnt, 0, sizeof(m_cnt));
        for (uint32_t i = 0; i < kActiveRingCount; ++i) {
            m_ch[i].ipa_ep    = kActiveIpaSocProfile.pipes[i].ipa_ep;
            m_ch[i].direction = kActiveIpaSocProfile.pipes[i].direction;
            m_ch[i].gsi_ch    = kActiveIpaSocProfile.pipes[i].gsi_ch;
            m_ch[i].ev_ch     = kActiveIpaSocProfile.pipes[i].ev_ch;
            m_ch[i].buf_size  = kActiveIpaSocProfile.pipes[i].buf_size;
            m_ch[i].sw_state  = EPIIPA_CH_NOT_ALLOCATED;
        }
    }

    void SetGsiMmioBase(PUCHAR gsiBase) noexcept {
        m_gsiBase = gsiBase;
    }

    void SetDlCallback(PFN_EPIIPA_DL_CALLBACK cb, PVOID ctx) noexcept {
        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        m_dlCb = cb;
        m_dlCtx = ctx;
        KeReleaseSpinLock(&m_lock, irql);
    }

    void SetCtrlCallback(PFN_EPIIPA_CTRL_CALLBACK cb, PVOID ctx) noexcept {
        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        m_ctrlCb = cb;
        m_ctrlCtx = ctx;
        KeReleaseSpinLock(&m_lock, irql);
    }

    BOOLEAN IsActive() const noexcept { return m_active; }

    NTSTATUS AllocateDmaPool() noexcept {
        if (m_dmaVa) {
            return STATUS_SUCCESS;
        }
        PHYSICAL_ADDRESS low{}, high{}, boundary{};
        high.QuadPart = static_cast<LONGLONG>(kMaxPhysAddr32);
        PVOID va = MmAllocateContiguousMemorySpecifyCache(
            kTotalDmaPoolBytes, low, high, boundary, MmNonCached);
        if (!va) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        const uint64_t pa = static_cast<uint64_t>(MmGetPhysicalAddress(va).QuadPart);
        if (!IsPhysRangeBelow4GiB(pa, kTotalDmaPoolBytes)) {
            MmFreeContiguousMemorySpecifyCache(va, kTotalDmaPoolBytes, MmNonCached);
            return STATUS_INVALID_ADDRESS;
        }
        RtlZeroMemory(va, kTotalDmaPoolBytes);
        KeMemoryBarrier();

        m_dmaVa = static_cast<UCHAR*>(va);
        m_dmaPa = pa;

        uint32_t off = 0U;
        for (uint32_t i = 0; i < kActiveRingCount; ++i) {
            m_ch[i].tre_ring_va = reinterpret_cast<GsiTre*>(m_dmaVa + off);
            (void)m_ch[i].tre_ring.Init(m_dmaPa + off, kRingCapacity);
            off += kPageSize;
        }
        for (uint32_t i = 0; i < kActiveRingCount; ++i) {
            m_ch[i].ev_ring_va = reinterpret_cast<GsiEvent*>(m_dmaVa + off);
            (void)m_ch[i].ev_ring.Init(m_dmaPa + off, kRingCapacity);
            off += kPageSize;
        }
        const uint32_t poolSizes[kActiveRingCount] = {kCmdPoolBytes, kUlPoolBytes, kDlPoolBytes, kLanRxPoolBytes};
        for (uint32_t i = 0; i < kActiveRingCount; ++i) {
            m_ch[i].buf_pool_va = m_dmaVa + off;
            m_ch[i].buf_pool_pa = m_dmaPa + off;
            off += poolSizes[i];
        }
        m_dlScratchVa = m_dmaVa + off;
        return STATUS_SUCCESS;
    }

    void FreeDmaPool() noexcept {
        if (m_dmaVa) {
            MmFreeContiguousMemorySpecifyCache(m_dmaVa, kTotalDmaPoolBytes, MmNonCached);
            m_dmaVa = nullptr;
            m_dmaPa = 0ULL;
            m_dlScratchVa = nullptr;
        }
        for (uint32_t i = 0; i < kActiveRingCount; ++i) {
            m_ch[i].tre_ring_va = nullptr;
            m_ch[i].ev_ring_va = nullptr;
            m_ch[i].buf_pool_va = nullptr;
            m_ch[i].buf_pool_pa = 0ULL;
            m_ch[i].sw_state = EPIIPA_CH_NOT_ALLOCATED;
        }
    }

    // Must be called at PASSIVE_LEVEL after IPA FW PAS auth succeeds.
    NTSTATUS Start() noexcept {
        if (!m_gsiBase) {
            return STATUS_DEVICE_NOT_READY;
        }
        if (m_active) {
            return STATUS_SUCCESS;
        }
        NTSTATUS st = AllocateDmaPool();
        if (!NT_SUCCESS(st)) {
            return st;
        }

        // Match qcipa7325.sys gsi_core_gsi_hw_init (0x140063818): wait for GSI EE0 ENABLED bit
        // BEFORE writing any EE0 registers. Never poke channels if GSI FW isn't running!
        if (!WaitGsiEnabled()) {
            return STATUS_DEVICE_NOT_READY;
        }

        // Reset ring indices & cached error state cleanly on (re)start.
        m_lastErrorLog = 0U;
        m_lastGlobIrq  = 0U;
        m_lastGsiIrq   = 0U;
        m_lastTypeIrq  = 0U;
        for (uint32_t i = 0; i < kActiveRingCount; ++i) {
            m_ch[i].tre_ring.Reset();
            m_ch[i].ev_ring.Reset();
            m_ch[i].doorbells = 0U;
            m_ch[i].completions = 0U;
        }

        // Exact qcipa7325.sys gsi_core_ee_init (0x140063980) + gsi_init_ee (0x140061EA8) writes.
        // IEOB mask bits are enabled per allocated event ring inside SetupEventAndChannel().
        m_hwTouched = TRUE;
        GsiWrite32(GsiCntxtIntsetOff(kGsiEeAp), kGsiIntTypeIrq);
        GsiWrite32(GsiCntxtMsiBaseLsbOff(kGsiEeAp), 0U);
        GsiWrite32(GsiCntxtMsiBaseMsbOff(kGsiEeAp), 0U);
        GsiWrite32(GsiCntxtIntMaskOff(kGsiEeAp), 0U);
        GsiWrite32(GsiCntxtScratch0Off(kGsiEeAp), 0U);
        GsiWrite32(GsiCntxtScratch1Off(kGsiEeAp), 0U);
        GsiWrite32(GsiErrorLogClrOff(kGsiEeAp), 0xFFFFFFFFU);
        MaskForTransition();
        GsiWrite32(GsiCntxtSrcIeobIrqMskOff(kGsiEeAp), 0U);
        GsiWrite32(GsiCntxtSrcChIrqMskOff(kGsiEeAp), kGsiEeIrqMask17);
        GsiWrite32(GsiCntxtSrcEvIrqMskOff(kGsiEeAp), kGsiEeIrqMask17);
        GsiWrite32(GsiCntxtGlobIrqEnOff(kGsiEeAp), kGsiEeGlobIrqEn);
        GsiWrite32(GsiCntxtGsiIrqEnOff(kGsiEeAp), kGsiEeGsiIrqEn);

        for (uint32_t i = 0; i < kActiveRingCount; ++i) {
            st = SetupEventAndChannel(i, m_ch[i]);
            if (!NT_SUCCESS(st)) {
                Stop();
                return st;
            }
        }

        // Pre-post 63 RX buffers on AP_MODEM_RX (ep=16, ch=7) and AP_LAN_RX (ep=9, ch=14, status sink for ep=7).
        // Match qcipa7325.sys gsi_gpi_submit_res (0x14005F7E4..0x14005F808):
        //   type @ +0x0E = 0x02 (TRANSFER), IEOT (0x0200) | IEOB (0x0100).
        PrepostRxRing(m_ch[EP_AP_MODEM_RX]);
        PrepostRxRing(m_ch[EP_AP_LAN_RX]);

        // Snapshot error/status registers right after initial RX doorbells for diagnostics.
        CaptureErrorRegs();
        m_active = TRUE;
        return STATUS_SUCCESS;
    }

    // Executes the 6 mandatory IPA v4.11 immediate init commands on AP_COMMAND_TX (ep=7, ch=5, ev=2)
    // matching qcipa7325.sys InitializeIPACore (0x140007B98..0x140007D28).
    // Must be called at PASSIVE_LEVEL AFTER Start() and ep=7/ep=9 endpoint configuration, BEFORE arming IRQs.
    // outStatus encoding:
    //   bits [5:0]   = commands completed successfully
    //   bits [13:8]  = commands attempted
    //   bits [23:16] = first failed command opcode (0 if all succeeded)
    //   bit  24      = SRAM+0x1590/0x1594 cleared after IP_V4_FILTER_INIT
    //   bit  25      = GSI_STATUS bit 0 observed set
    NTSTATUS ExecuteInitCommands(PUCHAR ipaSramVa, uint32_t& outStatus) noexcept {
        outStatus = (1U << 25);
        if (!m_active || !m_gsiBase) {
            return STATUS_DEVICE_NOT_READY;
        }
        GsiChannelRuntime& cmd = m_ch[EP_AP_COMMAND_TX];
        if (!cmd.buf_pool_va || cmd.buf_size < 0x540U) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // Fixed layout inside CMD slot 0 (2048 B, MmNonCached, < 4 GiB):
        //   +0x000: immediate command descriptor (<= 24 B)
        //   +0x040: buf1 (<= 0x440 B, 64-byte aligned)
        //   +0x4C0: buf2 (<= 0x078 B, 64-byte aligned)
        uint8_t* descVa = cmd.buf_pool_va + 0x000U;
        uint64_t descPa = cmd.buf_pool_pa + 0x000U;
        uint8_t* buf1Va = cmd.buf_pool_va + 0x040U;
        uint64_t buf1Pa = cmd.buf_pool_pa + 0x040U;
        uint8_t* buf2Va = cmd.buf_pool_va + 0x4C0U;
        uint64_t buf2Pa = cmd.buf_pool_pa + 0x4C0U;

        const uint16_t opcodes[6] = {
            kIpaImmCmdHdrInitLocal,
            kIpaImmCmdHdrInitSystem,
            kIpaImmCmdIpV4RouteInit,
            kIpaImmCmdIpV6RouteInit,
            kIpaImmCmdIpV4FilterInit,
            kIpaImmCmdIpV6FilterInit,
        };

        NTSTATUS finalSt = STATUS_SUCCESS;
        for (uint32_t i = 0U; i < 6U; ++i) {
            IpaImmCmdSpec spec{};
            if (!BuildIpaInitImmCmd(opcodes[i], descVa, 0x40U, buf1Va, 0x480U, buf1Pa, buf2Va, 0x340U, buf2Pa, spec)) {
                outStatus |= (static_cast<uint32_t>(opcodes[i]) << 16);
                finalSt = STATUS_INVALID_PARAMETER;
                break;
            }
            outStatus |= (1U << (8U + i));
            const NTSTATUS st = SubmitImmCmdSync(opcodes[i], descPa);
            if (!NT_SUCCESS(st)) {
                outStatus |= (static_cast<uint32_t>(opcodes[i]) << 16);
                finalSt = st;
                break;
            }
            outStatus |= (1U << i);

            // Match qcipa7325.sys IPACoreInitializeIPv4FilteringTable (0x1400093E8..0x140009424):
            // clear BAR0 + 0x11590 and BAR0 + 0x11594 immediately after IP_V4_FILTER_INIT (0x03).
            if (opcodes[i] == kIpaImmCmdIpV4FilterInit && ipaSramVa != nullptr) {
                WRITE_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ipaSramVa + kIpaSramV4FltrClrOff0), 0U);
                WRITE_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(ipaSramVa + kIpaSramV4FltrClrOff1), 0U);
                KeMemoryBarrier();
                outStatus |= (1U << 24);
            }
        }
        CaptureErrorRegs();
        return finalSt;
    }

    // Keep level interrupts masked across the passive GLINK/PoFx calls.
    void MaskForTransition() noexcept {
        InterlockedExchange(&m_irqPaused, 1);
        GsiWrite32(GsiCntxtTypeIrqMskOff(kGsiEeAp), 0U);
    }

    void EnableAfterTransition() noexcept {
        InterlockedExchange(&m_irqPaused, 0);
        GsiWrite32(GsiCntxtTypeIrqMskOff(kGsiEeAp), kGsiEeTypeIrqMask);
    }

    // CtrlLock held, fast-path admission closed and all readers drained.
    bool PauseRx() noexcept {
        GsiWrite32(GsiCntxtTypeIrqMskOff(kGsiEeAp), 0U);
        HarvestTxCompletions(m_ch[EP_AP_MODEM_TX]);
        if (!m_ch[EP_AP_MODEM_TX].tre_ring.IsEmpty()) return false;
        for (uint32_t i = EP_AP_MODEM_RX; i <= EP_AP_LAN_RX; ++i) {
            auto& ch = m_ch[i];
            // IPAGSIStopChannel(options=0) -> 621C4 -> 654B4 selects STOP (2).
            // Never collapse on STOP_IN_PROC (4), allocated (1), or a timeout.
            const auto st = IssueChCmd(ch.gsi_ch, kGsiChCmdStop);
            const auto state = ChannelState(ch.gsi_ch);
            if (state != 2U) ch.sw_state = EPIIPA_CH_STOPPED;
            if (!NT_SUCCESS(st) || state != 3U) return false;
        }
        return GsiRead32(GsiCntxtSrcIeobIrqOff(kGsiEeAp)) == 0U;
    }

    bool ResumeRx() noexcept {
        for (uint32_t i = EP_AP_MODEM_RX; i <= EP_AP_LAN_RX; ++i) {
            auto& ch = m_ch[i];
            if (ch.sw_state != EPIIPA_CH_STOPPED) continue;
            // 622F0..62358 retains the ring on restart from stopped.
            const auto state = ChannelState(ch.gsi_ch);
            if (state != 2U && (state != 3U ||
                !NT_SUCCESS(IssueChCmd(ch.gsi_ch, kGsiChCmdStart)))) return false;
            ch.sw_state = EPIIPA_CH_STARTED;
        }
        HarvestDlCompletions();
        HarvestStatusRxCompletions();
        ProcessGsiDpc();
        return true;
    }

    void ForgetHardware() noexcept { m_hwTouched = FALSE; }

    void Stop() noexcept {
        const BOOLEAN hadHw = m_hwTouched;
        m_active = FALSE;
        // CRITICAL: Never write GSI EE0 MMIO on unclocked hardware (e.g. SAFE_AUDIT ReleaseHardware),
        // or SM7325 raises BugCheck 0x124 (0x12) ARM64 SError!
        if (hadHw && m_gsiBase) {
            CaptureErrorRegs();
            m_hwTouched = FALSE;
            GsiWrite32(GsiCntxtTypeIrqMskOff(kGsiEeAp), 0U);
            GsiWrite32(GsiCntxtSrcIeobIrqMskOff(kGsiEeAp), 0U);
            GsiWrite32(GsiCntxtSrcChIrqMskOff(kGsiEeAp), 0U);
            GsiWrite32(GsiCntxtSrcEvIrqMskOff(kGsiEeAp), 0U);
            GsiWrite32(GsiCntxtGlobIrqEnOff(kGsiEeAp), 0U);
            GsiWrite32(GsiCntxtGsiIrqEnOff(kGsiEeAp), 0U);
            for (uint32_t i = 0; i < kActiveRingCount; ++i) {
                if (m_ch[i].sw_state == EPIIPA_CH_STARTED) {
                    (void)IssueChCmd(m_ch[i].gsi_ch, kGsiChCmdStop);
                    m_ch[i].sw_state = EPIIPA_CH_STOPPED;
                }
                if (m_ch[i].sw_state == EPIIPA_CH_STOPPED || m_ch[i].sw_state == EPIIPA_CH_ALLOCATED) {
                    (void)IssueChCmd(m_ch[i].gsi_ch, kGsiChCmdReset);
                    (void)IssueChCmd(m_ch[i].gsi_ch, kGsiChCmdDeallocate);
                    (void)IssueEvCmd(m_ch[i].ev_ch, kGsiEvCmdReset);
                    (void)IssueEvCmd(m_ch[i].ev_ch, kGsiEvCmdDeallocate);
                    m_ch[i].tre_ring.Reset();
                    m_ch[i].ev_ring.Reset();
                    m_ch[i].sw_state = EPIIPA_CH_NOT_ALLOCATED;
                }
            }
        }
    }

    // Callable at <= DISPATCH_LEVEL from EpiMbb.sys direct-call interface.
    NTSTATUS SubmitUlPacket(uint8_t muxId, const uint8_t* ipBuf, uint32_t ipLen) noexcept {
        if (!ipBuf || ipLen == 0U || ipLen > (kUlBufSize - kQmapV5Ul8BHdrSize - 4U)) {
            return STATUS_INVALID_PARAMETER;
        }
        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        if (!m_active || !m_gsiBase) {
            ++m_cnt.tx_dropped;
            KeReleaseSpinLock(&m_lock, irql);
            return STATUS_DEVICE_NOT_READY;
        }
        GsiChannelRuntime& ul = m_ch[EP_AP_MODEM_TX];
        if (ul.tre_ring.IsFull()) {
            ++m_cnt.tx_dropped;
            KeReleaseSpinLock(&m_lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        const uint32_t slot = ul.tre_ring.WriteIndex();
        uint8_t* dst = ul.buf_pool_va + static_cast<size_t>(slot) * ul.buf_size;
        size_t qmapLen = 0U;
        if (!EncodeQmapV5Ul8BFrame(muxId, ipBuf, ipLen, true, false, dst, ul.buf_size, qmapLen)) {
            ++m_cnt.tx_dropped;
            KeReleaseSpinLock(&m_lock, irql);
            return STATUS_INVALID_PARAMETER;
        }

        GsiTre tre{};
        tre.buffer_ptr = ul.buf_pool_pa + static_cast<uint64_t>(slot) * ul.buf_size;
        tre.len        = static_cast<uint16_t>(qmapLen);
        tre.flags      = kGsiTreFlagIeob | kGsiTreFlagIeot;
        tre.type       = kGsiTreTypeTransfer;

        uint32_t pushedSlot = 0U;
        uint64_t dbVal = 0ULL;
        const bool ok = ul.tre_ring.PushTre(ul.tre_ring_va, tre, pushedSlot, dbVal);
        if (!ok) {
            ++m_cnt.tx_dropped;
            KeReleaseSpinLock(&m_lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        KeMemoryBarrier();
        RingChDoorbell(ul.gsi_ch, dbVal);
        ++ul.doorbells;
        ++m_cnt.tx_packets;
        m_cnt.tx_bytes += ipLen;
        KeReleaseSpinLock(&m_lock, irql);
        return STATUS_SUCCESS;
    }

    // Runs at DIRQL inside EvtGsiInterruptIsr: verifies EE0 actually has a pending IRQ and
    // masks CNTXT_TYPE_IRQ_MSK to prevent level-triggered interrupt storms until DPC finishes.
    BOOLEAN HandleIsr() noexcept {
        if (!m_gsiBase || !m_active) {
            return FALSE;
        }
        const uint32_t typeIrq = GsiRead32(GsiCntxtTypeIrqOff(kGsiEeAp)) & kGsiEeTypeIrqMask;
        if (typeIrq == 0U) {
            return FALSE;
        }
        GsiWrite32(GsiCntxtTypeIrqMskOff(kGsiEeAp), 0U);
        return TRUE;
    }

    // Runs inside WdfInterrupt DPC when InterruptsArmed == TRUE.
    void ProcessGsiDpc() noexcept {
        if (!m_gsiBase || !m_active) {
            return;
        }
        const uint32_t typeIrq = GsiRead32(GsiCntxtTypeIrqOff(kGsiEeAp)) & kGsiEeTypeIrqMask;
        m_lastTypeIrq = typeIrq;
        if (typeIrq & 0x01U) {
            const uint32_t chIrq = GsiRead32(GsiCntxtSrcChIrqOff(kGsiEeAp));
            GsiWrite32(GsiCntxtSrcChIrqClrOff(kGsiEeAp), chIrq);
        }
        if (typeIrq & 0x02U) {
            const uint32_t evIrq = GsiRead32(GsiCntxtSrcEvIrqOff(kGsiEeAp));
            GsiWrite32(GsiCntxtSrcEvIrqClrOff(kGsiEeAp), evIrq);
        }
        if (typeIrq & 0x04U) {
            const uint32_t glob = GsiRead32(GsiCntxtGlobIrqSttsOff(kGsiEeAp));
            m_lastGlobIrq = glob;
            GsiWrite32(GsiCntxtGlobIrqClrOff(kGsiEeAp), glob);
            m_lastErrorLog = GsiRead32(GsiErrorLogOff(kGsiEeAp));
        }
        if (typeIrq & 0x08U) {
            const uint32_t ieob = GsiRead32(GsiCntxtSrcIeobIrqOff(kGsiEeAp));
            GsiWrite32(GsiCntxtSrcIeobIrqClrOff(kGsiEeAp), ieob);
            if (ieob & (1U << m_ch[EP_AP_COMMAND_TX].ev_ch)) {
                HarvestTxCompletions(m_ch[EP_AP_COMMAND_TX]);
            }
            if (ieob & (1U << m_ch[EP_AP_MODEM_TX].ev_ch)) {
                HarvestTxCompletions(m_ch[EP_AP_MODEM_TX]);
            }
            if (ieob & (1U << m_ch[EP_AP_MODEM_RX].ev_ch)) {
                HarvestDlCompletions();
            }
            if (ieob & (1U << m_ch[EP_AP_LAN_RX].ev_ch)) {
                HarvestStatusRxCompletions();
            }
        }
        if (typeIrq & 0x40U) {
            const uint32_t gsiSt = GsiRead32(GsiCntxtGsiIrqSttsOff(kGsiEeAp)) & 0x0FU;
            m_lastGsiIrq = gsiSt;
            GsiWrite32(GsiCntxtGsiIrqClrOff(kGsiEeAp), gsiSt);
            if (gsiSt & 0x01U) {
                m_lastErrorLog = GsiRead32(GsiErrorLogOff(kGsiEeAp));
            }
        }
        // Re-enable EE0 type IRQs only if still active.
        if (m_active && !InterlockedCompareExchange(&m_irqPaused, 0, 0)) {
            GsiWrite32(GsiCntxtTypeIrqMskOff(kGsiEeAp), kGsiEeTypeIrqMask);
            if (InterlockedCompareExchange(&m_irqPaused, 0, 0))
                GsiWrite32(GsiCntxtTypeIrqMskOff(kGsiEeAp), 0U);
        }
    }

    void FillDiag(EPIIPA_DIAG_INFO& diag, bool clockReady) noexcept {
        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        if (m_dlCb != nullptr) {
            diag.flags |= EPIIPA_FLAG_MBB_IFACE_BOUND;
        }
        const bool canReadHw = clockReady &&
            (m_gsiBase != nullptr) &&
            (m_hwTouched ||
             ((diag.flags & (EPIIPA_FLAG_MMIO_READ_PERFORMED | EPIIPA_FLAG_POFX_ACTIVE)) ==
              (EPIIPA_FLAG_MMIO_READ_PERFORMED | EPIIPA_FLAG_POFX_ACTIVE)));
        for (uint32_t i = 0; i < EPIIPA_GSI_TRACK_CHANS; ++i) {
            EPIIPA_GSI_CH_INFO& out = diag.channels[i];
            out.ipaEp     = kActiveIpaSocProfile.pipes[i].ipa_ep;
            out.direction = kActiveIpaSocProfile.pipes[i].direction;
            out.gsiCh     = kActiveIpaSocProfile.pipes[i].gsi_ch;
            out.evCh      = kActiveIpaSocProfile.pipes[i].ev_ch;
            if (i < kActiveRingCount) {
                out.swState       = m_ch[i].sw_state;
                out.ringCapacity  = m_ch[i].tre_ring.Capacity();
                out.pendingCount  = m_ch[i].tre_ring.PendingCount();
                out.ringIova      = m_ch[i].tre_ring.BaseIova();
                out.doorbellsRung = m_ch[i].doorbells;
                out.completions   = m_ch[i].completions;
                if (canReadHw) {
                    const uint32_t chBase = GsiChCntxt0Off(m_ch[i].gsi_ch, kGsiEeAp);
                    const uint32_t evBase = GsiEvCntxt0Off(m_ch[i].ev_ch, kGsiEeAp);
                    out.hwChCntxt0 = GsiRead32(chBase);
                    out.hwChRp = static_cast<uint64_t>(GsiRead32(chBase + kGsiChReadPtrLsb)) |
                                 (static_cast<uint64_t>(GsiRead32(chBase + kGsiChReadPtrLsb + 4U)) << 32);
                    out.hwChWp = static_cast<uint64_t>(GsiRead32(chBase + kGsiChWritePtrLsb)) |
                                 (static_cast<uint64_t>(GsiRead32(chBase + kGsiChWritePtrLsb + 4U)) << 32);
                    out.hwEvWp = static_cast<uint64_t>(GsiRead32(evBase + kGsiEvWritePtrLsb)) |
                                 (static_cast<uint64_t>(GsiRead32(evBase + kGsiEvWritePtrLsb + 4U)) << 32);
                }
            } else {
                out.swState = EPIIPA_CH_NOT_ALLOCATED;
            }
        }
        if (canReadHw) {
            diag.gsiErrorLog    = GsiRead32(GsiErrorLogOff(kGsiEeAp));
            diag.gsiGlobIrqStts = GsiRead32(GsiCntxtGlobIrqSttsOff(kGsiEeAp));
            diag.gsiGsiIrqStts  = GsiRead32(GsiCntxtGsiIrqSttsOff(kGsiEeAp));
            diag.gsiTypeIrqStts = GsiRead32(GsiCntxtTypeIrqOff(kGsiEeAp));
        } else {
            diag.gsiErrorLog    = m_lastErrorLog;
            diag.gsiGlobIrqStts = m_lastGlobIrq;
            diag.gsiGsiIrqStts  = m_lastGsiIrq;
            diag.gsiTypeIrqStts = m_lastTypeIrq;
        }
        diag.txPackets     = m_cnt.tx_packets;
        diag.txBytes       = m_cnt.tx_bytes;
        diag.txDropped     = m_cnt.tx_dropped;
        diag.rxPackets     = m_cnt.rx_packets;
        diag.rxBytes       = m_cnt.rx_bytes;
        diag.rxAggBuffers  = m_cnt.rx_agg_buffers;
        diag.rxCtrlPackets = m_cnt.rx_ctrl_packets;
        diag.rxMalformed   = m_cnt.rx_malformed;
        KeReleaseSpinLock(&m_lock, irql);
    }

    void FillDataState(uint32_t fwAuth, EPIIPA_DATA_STATE& out) noexcept {
        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        out.fwAuthenticated = fwAuth;
        out.dataPathActive  = m_active ? 1U : 0U;
        out.ulRingFree      = m_ch[EP_AP_MODEM_TX].tre_ring.FreeCount();
        out.dlRingPosted    = m_ch[EP_AP_MODEM_RX].tre_ring.PendingCount();
        out.txPackets       = m_cnt.tx_packets;
        out.rxPackets       = m_cnt.rx_packets;
        KeReleaseSpinLock(&m_lock, irql);
    }

private:
    void CaptureErrorRegs() noexcept {
        if (!m_gsiBase || !m_hwTouched) {
            return;
        }
        m_lastErrorLog = GsiRead32(GsiErrorLogOff(kGsiEeAp));
        m_lastGlobIrq  = GsiRead32(GsiCntxtGlobIrqSttsOff(kGsiEeAp));
        m_lastGsiIrq   = GsiRead32(GsiCntxtGsiIrqSttsOff(kGsiEeAp));
        m_lastTypeIrq  = GsiRead32(GsiCntxtTypeIrqOff(kGsiEeAp));
    }

    uint32_t GsiRead32(uint32_t off) const noexcept {
        return READ_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(m_gsiBase + off));
    }

    void GsiWrite32(uint32_t off, uint32_t val) const noexcept {
        WRITE_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(m_gsiBase + off), val);
    }

    BOOLEAN WaitGsiEnabled() const noexcept {
        // Match qcipa7325.sys gsi_core_gsi_hw_init (0x1400638A8..0x1400638F0):
        // read GSI_SW_VER (+0x12044) and wait for GSI_STATUS (+0x12000) bit 0 == 1.
        const uint32_t swVer = GsiRead32(GsiSwVerOff(kGsiEeAp));
        (void)swVer;
        const uint32_t statusOff = GsiStatusOff(kGsiEeAp);
        for (uint32_t i = 0; i < 200U; ++i) {
            const uint32_t st = GsiRead32(statusOff);
            if (st == 0xFFFFFFFFU) {
                return FALSE;
            }
            if ((st & kGsiStatusEnabledBit) != 0U) {
                return TRUE;
            }
            if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
                LARGE_INTEGER delay{};
                delay.QuadPart = -10000LL;  // 1 ms
                (void)KeDelayExecutionThread(KernelMode, FALSE, &delay);
            } else {
                KeStallExecutionProcessor(1000UL);
            }
        }
        return FALSE;
    }

    // Match qcipa7325.sys gsi_core_ch_set_db (0x140063660): DMB, write MSB first, then LSB (triggers HW), DMB.
    void RingChDoorbell(uint32_t ch, uint64_t val) const noexcept {
        const uint32_t off = GsiChDoorbell0Off(ch, kGsiEeAp);
        KeMemoryBarrier();
        GsiWrite32(off + 4U, static_cast<uint32_t>(val >> 32));
        GsiWrite32(off, static_cast<uint32_t>(val & 0xFFFFFFFFULL));
        KeMemoryBarrier();
    }

    // Match qcipa7325.sys gsi_core_ev_set_db (0x14005DE30): DMB, write MSB first, then LSB, DMB.
    void RingEvDoorbell(uint32_t ev, uint64_t val) const noexcept {
        const uint32_t off = GsiEvDoorbell0Off(ev, kGsiEeAp);
        KeMemoryBarrier();
        GsiWrite32(off + 4U, static_cast<uint32_t>(val >> 32));
        GsiWrite32(off, static_cast<uint32_t>(val & 0xFFFFFFFFULL));
        KeMemoryBarrier();
    }

    uint32_t ChannelState(uint32_t ch) const noexcept {
        return (GsiRead32(GsiChCntxt0Off(ch, kGsiEeAp)) >> 20) & 0xFU;
    }

    NTSTATUS IssueChCmd(uint32_t ch, uint32_t opcode) const noexcept {
        const uint32_t chBit = 1U << (ch & 0x1FU);
        GsiWrite32(GsiCntxtSrcChIrqClrOff(kGsiEeAp), chBit);
        GsiWrite32(GsiChCmdOff(kGsiEeAp), EncodeGsiCmd(opcode, ch));
        const uint32_t irqOff = GsiCntxtSrcChIrqOff(kGsiEeAp);
        const uint32_t cntxtOff = GsiChCntxt0Off(ch, kGsiEeAp);
        for (uint32_t i = 0; i < kGsiCmdPollIters; ++i) {
            if ((GsiRead32(irqOff) & chBit) != 0U) {
                GsiWrite32(irqOff + 0x10U, chBit);  // SRC_CH_IRQ_CLR
                break;
            }
            KeStallExecutionProcessor(kGsiCmdPollUs);
        }
        const uint32_t st = ((GsiRead32(cntxtOff) & 0xFFF7FFFFU) >> 20) & 0x0FU;
        if ((opcode == kGsiChCmdAllocate && st == 1U) ||
            (opcode == kGsiChCmdStart && st == 2U) ||
            (opcode == kGsiChCmdStop && (st == 3U || st == 1U)) ||
            (opcode == kGsiChCmdReset && (st == 1U || st == 0U)) ||
            (opcode == kGsiChCmdDeallocate && st == 0U)) {
            return STATUS_SUCCESS;
        }
        return STATUS_IO_TIMEOUT;
    }

    NTSTATUS IssueEvCmd(uint32_t ev, uint32_t opcode) const noexcept {
        const uint32_t evBit = 1U << (ev & 0x1FU);
        GsiWrite32(GsiCntxtSrcEvIrqClrOff(kGsiEeAp), evBit);
        GsiWrite32(GsiEvCmdOff(kGsiEeAp), EncodeGsiCmd(opcode, ev));
        const uint32_t irqOff = GsiCntxtSrcEvIrqOff(kGsiEeAp);
        const uint32_t cntxtOff = GsiEvCntxt0Off(ev, kGsiEeAp);
        for (uint32_t i = 0; i < kGsiCmdPollIters; ++i) {
            if ((GsiRead32(irqOff) & evBit) != 0U) {
                GsiWrite32(irqOff + 0x10U, evBit);  // SRC_EV_IRQ_CLR
                break;
            }
            KeStallExecutionProcessor(kGsiCmdPollUs);
        }
        const uint32_t st = ((GsiRead32(cntxtOff) & 0xFFF1FFFFU) >> 20) & 0x0FU;
        if ((opcode == kGsiEvCmdAllocate && st == 1U) ||
            (opcode == kGsiEvCmdReset && (st == 1U || st == 0U)) ||
            (opcode == kGsiEvCmdDeallocate && st == 0U)) {
            return STATUS_SUCCESS;
        }
        return STATUS_IO_TIMEOUT;
    }

    // Exact qcipa7325.sys ordering (gsi_common_init_channel 0x14005F1B4..0x14005F50C):
    //   1. ALLOCATE EV (state 0 -> 1) + enable IEOB mask bit
    //   2. Write EV CNTXT_0..3 (+ INT_MOD, MSI, SCRATCH, RP_UPDATE)
    //   3. Replenish EV ring doorbell (ElementIova(capacity - 1))
    //   4. ALLOCATE CH (state 0 -> 1)
    //   5. Write CH CNTXT_0..3 (+ QOS, SCRATCH)
    //   6. START CH (state 1 -> 2)
    NTSTATUS SetupEventAndChannel(uint32_t roleIdx, GsiChannelRuntime& ch) noexcept {
        NTSTATUS st = IssueEvCmd(ch.ev_ch, kGsiEvCmdAllocate);
        if (!NT_SUCCESS(st)) {
            ch.sw_state = EPIIPA_CH_ERROR;
            return st;
        }
        const uint32_t ieobMsk = GsiRead32(GsiCntxtSrcIeobIrqMskOff(kGsiEeAp)) & kGsiEeIrqMask17;
        GsiWrite32(GsiCntxtSrcIeobIrqMskOff(kGsiEeAp), (ieobMsk | (1U << ch.ev_ch)) & kGsiEeIrqMask17);

        const uint32_t evBase = GsiEvCntxt0Off(ch.ev_ch, kGsiEeAp);
        const uint32_t evPrev0 = GsiRead32(evBase) & 0xFFF1FFFFU;
        GsiWrite32(evBase, EncodeGsiEvCntxt0(evPrev0, kGsiEvTypeGpi, kGsiIntTypeIrq, kGsiElemSize));
        const uint32_t evPrev1 = GsiRead32(evBase + kGsiEvRingLen);
        GsiWrite32(evBase + kGsiEvRingLen, (evPrev1 & 0xFFF00000U) | (ch.ev_ring.RingBytes() & 0x000FFFFFU));
        GsiWrite32(evBase + kGsiEvBaseLsb, static_cast<uint32_t>(ch.ev_ring.BaseIova() & 0xFFFFFFFFULL));
        GsiWrite32(evBase + kGsiEvBaseMsb, static_cast<uint32_t>(ch.ev_ring.BaseIova() >> 32));
        GsiWrite32(evBase + kGsiEvIntMod, 0U);
        GsiWrite32(evBase + kGsiEvMsiVec, 0U);
        GsiWrite32(evBase + kGsiEvMsiAddrLsb, 0U);
        GsiWrite32(evBase + kGsiEvMsiAddrLsb + 4U, 0U);
        GsiWrite32(evBase + kGsiEvScratch0Lsb, 0U);
        GsiWrite32(evBase + kGsiEvScratch0Lsb + 4U, 0U);
        GsiWrite32(evBase + kGsiEvRpUpdateLsb, 0U);
        GsiWrite32(evBase + kGsiEvRpUpdateLsb + 4U, 0U);

        // Replenish every active event ring (0, 1, 2) to end-1 before starting its channel.
        RingEvDoorbell(ch.ev_ch, ch.ev_ring.ElementIova(kRingCapacity - 1U));

        st = IssueChCmd(ch.gsi_ch, kGsiChCmdAllocate);
        if (!NT_SUCCESS(st)) {
            ch.sw_state = EPIIPA_CH_ERROR;
            return st;
        }
        ch.sw_state = EPIIPA_CH_ALLOCATED;

        const uint32_t chBase = GsiChCntxt0Off(ch.gsi_ch, kGsiEeAp);
        const uint32_t chPrev0 = GsiRead32(chBase) & 0xFFF7FFFFU;
        const uint32_t dirVal = (ch.direction == 1U) ? 0U : 1U;  // 0=RX/from-IPA, 1=TX/to-IPA
        GsiWrite32(chBase, EncodeGsiChCntxt0(chPrev0, kGsiChTypeGpi, dirVal, ch.ev_ch, kGsiElemSize));
        const uint32_t chPrev1 = GsiRead32(chBase + kGsiChCntxt1);
        GsiWrite32(chBase + kGsiChCntxt1, (chPrev1 & 0xFFF00000U) | (ch.tre_ring.RingBytes() & 0x000FFFFFU));
        GsiWrite32(chBase + kGsiChBaseLsb, static_cast<uint32_t>(ch.tre_ring.BaseIova() & 0xFFFFFFFFULL));
        GsiWrite32(chBase + kGsiChBaseMsb, static_cast<uint32_t>(ch.tre_ring.BaseIova() >> 32));
        const IpaGsiQosCfg& q = kActiveIpaSocProfile.pipeQos[roleIdx];
        const uint32_t qosPrev = GsiRead32(chBase + kGsiChQos);
        GsiWrite32(chBase + kGsiChQos, EncodeGsiChQos(qosPrev, q.weight, q.max_prefetch, 0U,
                                                      q.prefetch_mode, q.esc_buf_size, q.use_esc_buf_only));
        GsiWrite32(chBase + kGsiChScratch0Lsb, 0U);
        GsiWrite32(chBase + kGsiChScratch0Lsb + 4U, 0U);
        GsiWrite32(chBase + kGsiChScratch1Lsb, 0U);
        GsiWrite32(chBase + kGsiChScratch1Lsb + 4U, 0U);

        st = IssueChCmd(ch.gsi_ch, kGsiChCmdStart);
        if (!NT_SUCCESS(st)) {
            ch.sw_state = EPIIPA_CH_ERROR;
            return st;
        }
        ch.sw_state = EPIIPA_CH_STARTED;
        return STATUS_SUCCESS;
    }

    void PrepostRxRing(GsiChannelRuntime& rx) noexcept {
        uint64_t lastDb = 0ULL;
        for (uint32_t slot = 0; slot < (kRingCapacity - 1U); ++slot) {
            GsiTre tre{};
            tre.buffer_ptr = rx.buf_pool_pa + static_cast<uint64_t>(slot) * rx.buf_size;
            tre.len        = static_cast<uint16_t>(rx.buf_size);
            tre.flags      = kGsiTreFlagIeob | kGsiTreFlagIeot;
            tre.type       = kGsiTreTypeTransfer;
            uint32_t outSlot = 0U;
            if (!rx.tre_ring.PushTre(rx.tre_ring_va, tre, outSlot, lastDb)) {
                break;
            }
        }
        KeMemoryBarrier();
        if (lastDb != 0ULL) {
            RingChDoorbell(rx.gsi_ch, lastDb);
            ++rx.doorbells;
        }
    }

    NTSTATUS SubmitImmCmdSync(uint16_t opcode, uint64_t descPa) noexcept {
        GsiChannelRuntime& cmd = m_ch[EP_AP_COMMAND_TX];
        GsiTre tre{};
        tre.buffer_ptr = descPa;
        tre.len        = opcode;
        tre.flags      = kGsiTreFlagIeot;
        tre.type       = kGsiTreTypeImmediate;

        uint32_t outSlot = 0U;
        uint64_t dbVal = 0ULL;
        if (!cmd.tre_ring.PushTre(cmd.tre_ring_va, tre, outSlot, dbVal)) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        KeMemoryBarrier();
        RingChDoorbell(cmd.gsi_ch, dbVal);
        ++cmd.doorbells;

        const uint32_t evBase = GsiEvCntxt0Off(cmd.ev_ch, kGsiEeAp);
        BOOLEAN completed = FALSE;
        NTSTATUS st = STATUS_IO_TIMEOUT;
        for (uint32_t i = 0; i < kGsiCmdPollIters; ++i) {
            // GSI hardware advances EV_RP (+0x10/+0x14) as it writes events; EV_WP (+0x18/+0x1C) is SW's doorbell!
            const uint64_t rp = static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb)) |
                                (static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb + 4U)) << 32);
            GsiEvent ev{};
            uint64_t evDb = 0ULL;
            if (cmd.ev_ring.ConsumeEvent(cmd.ev_ring_va, rp, ev, evDb)) {
                KeMemoryBarrier();
                const uint32_t done = cmd.tre_ring.ReclaimUpToIova(ev.xfer_ptr);
                cmd.completions += done;
                RingEvDoorbell(cmd.ev_ch, evDb);
                if (ev.code == kGsiEvCodeSuccess || ev.code == kGsiEvCodeEot || ev.code == kGsiEvCodeEob) {
                    st = STATUS_SUCCESS;
                } else {
                    st = STATUS_UNSUCCESSFUL;
                }
                completed = TRUE;
                break;
            }
            KeStallExecutionProcessor(kGsiCmdPollUs);
        }
        // Clear latched IEOB for cmd event ring and drain/recycle any status packets on EP_AP_LAN_RX (ep=9).
        GsiWrite32(GsiCntxtSrcIeobIrqClrOff(kGsiEeAp), 1U << cmd.ev_ch);
        HarvestStatusRxCompletions();
        (void)completed;
        return st;
    }

    void HarvestStatusRxCompletions() noexcept {
        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        GsiChannelRuntime& stRx = m_ch[EP_AP_LAN_RX];
        const uint32_t evBase = GsiEvCntxt0Off(stRx.ev_ch, kGsiEeAp);
        const uint64_t rp = static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb)) |
                            (static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb + 4U)) << 32);
        GsiEvent ev{};
        uint64_t evDb = 0ULL;
        uint64_t lastChDb = 0ULL;
        while (stRx.ev_ring.ConsumeEvent(stRx.ev_ring_va, rp, ev, evDb)) {
            KeMemoryBarrier();
            const uint32_t done = stRx.tre_ring.ReclaimUpToIova(ev.xfer_ptr);
            stRx.completions += done;
            for (uint32_t r = 0; r < done; ++r) {
                const uint32_t slot = stRx.tre_ring.WriteIndex();
                GsiTre tre{};
                tre.buffer_ptr = stRx.buf_pool_pa + static_cast<uint64_t>(slot) * stRx.buf_size;
                tre.len        = static_cast<uint16_t>(stRx.buf_size);
                tre.flags      = kGsiTreFlagIeob | kGsiTreFlagIeot;
                tre.type       = kGsiTreTypeTransfer;
                uint32_t outSlot = 0U;
                (void)stRx.tre_ring.PushTre(stRx.tre_ring_va, tre, outSlot, lastChDb);
            }
            RingEvDoorbell(stRx.ev_ch, evDb);
        }
        if (lastChDb != 0ULL) {
            KeMemoryBarrier();
            RingChDoorbell(stRx.gsi_ch, lastChDb);
            ++stRx.doorbells;
        }
        GsiWrite32(GsiCntxtSrcIeobIrqClrOff(kGsiEeAp), 1U << stRx.ev_ch);
        KeReleaseSpinLock(&m_lock, irql);
    }

    void HarvestTxCompletions(GsiChannelRuntime& tx) noexcept {
        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        const uint32_t evBase = GsiEvCntxt0Off(tx.ev_ch, kGsiEeAp);
        const uint64_t rp = static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb)) |
                            (static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb + 4U)) << 32);
        GsiEvent ev{};
        uint64_t evDb = 0ULL;
        while (tx.ev_ring.ConsumeEvent(tx.ev_ring_va, rp, ev, evDb)) {
            if ((ev.type == kGsiEvTypeXfer || ev.type == kGsiEvTypeImmed) &&
                (ev.code == kGsiEvCodeSuccess || ev.code == kGsiEvCodeEot || ev.code == kGsiEvCodeEob)) {
                const uint32_t done = tx.tre_ring.ReclaimUpToIova(ev.xfer_ptr);
                tx.completions += done;
            }
            RingEvDoorbell(tx.ev_ch, evDb);
        }
        KeReleaseSpinLock(&m_lock, irql);
    }

    struct DlDispatchCtx {
        PFN_EPIIPA_DL_CALLBACK   dlCb;
        PVOID                    dlCtx;
        PFN_EPIIPA_CTRL_CALLBACK ctrlCb;
        PVOID                    ctrlCtx;
        GsiDataCounters*         cnt;
    };

    static void OnQmapData(void* ctx, uint8_t muxId, const uint8_t* ipData, size_t ipLen, bool csumValid) noexcept {
        DlDispatchCtx* d = static_cast<DlDispatchCtx*>(ctx);
        ++d->cnt->rx_packets;
        d->cnt->rx_bytes += ipLen;
        if (d->dlCb && ipLen <= 0xFFFFFFFFU) {
            d->dlCb(d->dlCtx, muxId, ipData, static_cast<uint32_t>(ipLen), csumValid ? TRUE : FALSE);
        }
    }

    static void OnQmapCtrl(void* ctx, uint8_t muxId, uint8_t cmdName, uint8_t cmdType, uint32_t txnId) noexcept {
        DlDispatchCtx* d = static_cast<DlDispatchCtx*>(ctx);
        ++d->cnt->rx_ctrl_packets;
        if (d->ctrlCb) {
            d->ctrlCb(d->ctrlCtx, muxId, cmdName, cmdType, txnId);
        }
    }

    void HarvestDlCompletions() noexcept {
        for (;;) {
            PFN_EPIIPA_DL_CALLBACK dlCb = nullptr;
            PVOID dlCtx = nullptr;
            PFN_EPIIPA_CTRL_CALLBACK ctrlCb = nullptr;
            PVOID ctrlCtx = nullptr;
            uint32_t copyLen = 0U;

            KIRQL irql = 0;
            KeAcquireSpinLock(&m_lock, &irql);
            GsiChannelRuntime& dl = m_ch[EP_AP_MODEM_RX];
            const uint32_t evBase = GsiEvCntxt0Off(dl.ev_ch, kGsiEeAp);
            const uint64_t rp = static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb)) |
                                (static_cast<uint64_t>(GsiRead32(evBase + kGsiEvReadPtrLsb + 4U)) << 32);

            GsiEvent ev{};
            uint64_t evDb = 0ULL;
            if (!dl.ev_ring.ConsumeEvent(dl.ev_ring_va, rp, ev, evDb)) {
                KeReleaseSpinLock(&m_lock, irql);
                break;
            }
            KeMemoryBarrier();
            const uint32_t prevRead = dl.tre_ring.ReadIndex();
            uint32_t done = 0U;
            if ((ev.type == kGsiEvTypeXfer || ev.type == kGsiEvTypeImmed) &&
                (ev.code == kGsiEvCodeSuccess || ev.code == kGsiEvCodeEot || ev.code == kGsiEvCodeEob)) {
                done = dl.tre_ring.ReclaimUpToIova(ev.xfer_ptr);
            }
            if (done > 0U && ev.len > 0U && ev.len <= dl.buf_size && m_dlScratchVa != nullptr) {
                ++m_cnt.rx_agg_buffers;
                dl.completions += done;
                const uint8_t* rxBuf = dl.buf_pool_va + static_cast<size_t>(prevRead) * dl.buf_size;
                RtlCopyMemory(m_dlScratchVa, rxBuf, ev.len);
                copyLen = ev.len;
                dlCb = m_dlCb;
                dlCtx = m_dlCtx;
                ctrlCb = m_ctrlCb;
                ctrlCtx = m_ctrlCtx;
            }

            // Immediately recycle completed slot(s) back to hardware.
            uint64_t lastChDb = 0ULL;
            for (uint32_t r = 0; r < done; ++r) {
                const uint32_t slot = dl.tre_ring.WriteIndex();
                GsiTre tre{};
                tre.buffer_ptr = dl.buf_pool_pa + static_cast<uint64_t>(slot) * dl.buf_size;
                tre.len        = static_cast<uint16_t>(dl.buf_size);
                tre.flags      = kGsiTreFlagIeob | kGsiTreFlagIeot;
                tre.type       = kGsiTreTypeTransfer;
                uint32_t outSlot = 0U;
                (void)dl.tre_ring.PushTre(dl.tre_ring_va, tre, outSlot, lastChDb);
            }
            RingEvDoorbell(dl.ev_ch, evDb);
            if (lastChDb != 0ULL) {
                KeMemoryBarrier();
                RingChDoorbell(dl.gsi_ch, lastChDb);
                ++dl.doorbells;
            }
            KeReleaseSpinLock(&m_lock, irql);

            // Invoke EpiMbb callbacks strictly outside m_lock to prevent lock-order deadlocks.
            if (copyLen > 0U && m_dlScratchVa != nullptr) {
                GsiDataCounters localCnt{};
                DlDispatchCtx dctx{dlCb, dlCtx, ctrlCb, ctrlCtx, &localCnt};
                const QmapDemuxStats st = DemuxQmapDl8BBuffer(m_dlScratchVa, copyLen, OnQmapData, OnQmapCtrl, &dctx);
                KeAcquireSpinLock(&m_lock, &irql);
                m_cnt.rx_packets      += localCnt.rx_packets;
                m_cnt.rx_bytes        += localCnt.rx_bytes;
                m_cnt.rx_ctrl_packets += localCnt.rx_ctrl_packets;
                if (!st.ok) {
                    ++m_cnt.rx_malformed;
                }
                KeReleaseSpinLock(&m_lock, irql);
            }
        }
    }

    KSPIN_LOCK        m_lock{};
    PUCHAR            m_gsiBase     = nullptr;
    UCHAR*            m_dmaVa       = nullptr;
    UCHAR*            m_dlScratchVa = nullptr;
    uint64_t          m_dmaPa       = 0ULL;
    volatile LONG     m_irqPaused = 0;
    BOOLEAN           m_active      = FALSE;
    BOOLEAN           m_hwTouched   = FALSE;
    uint32_t          m_lastErrorLog = 0U;
    uint32_t          m_lastGlobIrq  = 0U;
    uint32_t          m_lastGsiIrq   = 0U;
    uint32_t          m_lastTypeIrq  = 0U;
    PFN_EPIIPA_DL_CALLBACK   m_dlCb   = nullptr;
    PVOID                    m_dlCtx  = nullptr;
    PFN_EPIIPA_CTRL_CALLBACK m_ctrlCb = nullptr;
    PVOID                    m_ctrlCtx = nullptr;
    GsiChannelRuntime m_ch[kActiveRingCount]{};
    GsiDataCounters   m_cnt{};
};

}  // namespace epi::modem::ipa_drv
