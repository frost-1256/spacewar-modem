// SPDX-License-Identifier: MIT
// Host ASan unit tests for EpiRmtfsMem IOCTL validation, QCOM_SCM_MP_ASSIGN descriptor encoding,
// fail-closed ownership state machine (leak guard), and multi-chunk epirmtfs DMA round-trip.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

#include "../src/common/epirmtfsmem_ioctl.h"
#include "../src/common/rmtfs_cow.hxx"
#include "../src/common/rmtfs_mem_logic.hxx"
#include "test_util.hxx"

using namespace epi::modem;
using namespace epi::modem::rmtfs_mem;

namespace {

// Simulated EpiRmtfsMem.sys kernel IOCTL handler + chunked user-mode client adapter.
// Exercises the EXACT ValidateReadRequest / ValidateWriteRequest / RmtfsMemStateMachine
// logic used in driver.cxx together with epirmtfs's 256 KiB chunking loop.
class FakeKernelRmtfsMem final : public rmtfs::ISharedMemory {
public:
    FakeKernelRmtfsMem(uint64_t phys_addr, uint32_t size_bytes) : m_dma(size_bytes, 0) {
        CHECK(m_state.OnAllocated(phys_addr, size_bytes));
    }

    uint64_t PhysBase() const override { return m_state.PhysAddr(); }
    size_t Size() const override { return static_cast<size_t>(m_state.SizeBytes()); }

    bool SimulateAssignMss(bool smc_ok, uint32_t raw_status = 0) {
        MpAssignDescriptorPage desc{};
        MpAssignSmcCall smc{};
        if (!BuildAssignHlosToMss(m_state.PhysAddr(), m_state.SizeBytes(), 0x8F001000ULL, desc, smc)) {
            return false;
        }
        return m_state.OnAssignMssResult(smc_ok, raw_status) && smc_ok;
    }

    bool SimulateReclaimHlos(bool smc_ok, uint32_t raw_status = 0) {
        MpAssignDescriptorPage desc{};
        MpAssignSmcCall smc{};
        if (!BuildReclaimMssToHlos(m_state.PhysAddr(), m_state.SizeBytes(), 0x8F001000ULL, desc, smc)) {
            return false;
        }
        return m_state.OnReclaimHlosResult(smc_ok, raw_status) && smc_ok;
    }

    // Simulates kernel-side IOCTL_EPIRMTFSMEM_READ + user-mode 256 KiB chunking.
    bool Read(size_t offset, uint8_t* dst, size_t len) const override {
        if (len == 0) return true;
        if (!dst || offset > m_dma.size() || len > m_dma.size() - offset) return false;
        size_t done = 0;
        while (done < len) {
            const uint32_t chunk = static_cast<uint32_t>(
                std::min<size_t>(len - done, static_cast<size_t>(kMaxChunkSize)));
            const uint32_t req_off = static_cast<uint32_t>(offset + done);
            if (!ValidateReadRequest(req_off, chunk, static_cast<uint32_t>(m_dma.size()),
                                     kMaxChunkSize, chunk)) {
                return false;
            }
            std::memcpy(dst + done, m_dma.data() + req_off, chunk);
            ++m_read_ioctls;
            done += chunk;
        }
        return true;
    }

    // Simulates kernel-side IOCTL_EPIRMTFSMEM_WRITE + user-mode 256 KiB chunking.
    bool Write(size_t offset, const uint8_t* src, size_t len) override {
        if (len == 0) return true;
        if (!src || offset > m_dma.size() || len > m_dma.size() - offset) return false;
        size_t done = 0;
        while (done < len) {
            const uint32_t chunk = static_cast<uint32_t>(
                std::min<size_t>(len - done, static_cast<size_t>(kMaxChunkSize)));
            const uint32_t req_off = static_cast<uint32_t>(offset + done);
            std::vector<uint8_t> in_buf(sizeof(EPIRMTFSMEM_WRITE_REQ) + chunk);
            EPIRMTFSMEM_WRITE_REQ hdr{req_off, chunk};
            std::memcpy(in_buf.data(), &hdr, sizeof(hdr));
            std::memcpy(in_buf.data() + sizeof(hdr), src + done, chunk);
            if (!ValidateWriteRequest(hdr.offset, hdr.length, static_cast<uint32_t>(m_dma.size()),
                                      kMaxChunkSize, in_buf.size(), sizeof(EPIRMTFSMEM_WRITE_REQ))) {
                return false;
            }
            std::memcpy(m_dma.data() + req_off, in_buf.data() + sizeof(hdr), chunk);
            ++m_write_ioctls;
            done += chunk;
        }
        return true;
    }

    std::vector<uint8_t>& RawDma() { return m_dma; }
    const RmtfsMemStateMachine& State() const { return m_state; }
    uint32_t ReadIoctlCount() const { return m_read_ioctls; }
    uint32_t WriteIoctlCount() const { return m_write_ioctls; }

private:
    std::vector<uint8_t> m_dma;
    RmtfsMemStateMachine m_state;
    mutable uint32_t m_read_ioctls = 0;
    uint32_t m_write_ioctls = 0;
};

}  // namespace

EPI_TEST(IoctlStructLayoutsAndConstants) {
    CHECK_EQ(sizeof(EPIRMTFSMEM_INFO), size_t(24));
    CHECK_EQ(sizeof(EPIRMTFSMEM_READ_REQ), size_t(8));
    CHECK_EQ(sizeof(EPIRMTFSMEM_WRITE_REQ), size_t(8));
    CHECK_EQ(kDefaultBufferSize, uint32_t(0x00300000U));
    CHECK_EQ(kMaxChunkSize, uint32_t(0x00040000U));

    // Verify verified SM7325 qcpil.sys constants
    CHECK_EQ(kQcomScmSvcMp, uint32_t(0x0CU));
    CHECK_EQ(kQcomScmMpAssignCmd, uint32_t(0x16U));
    CHECK_EQ(kQcomScmMpAssignSmcId, uint32_t(0x02000C16U));
    CHECK_EQ(kQcomScmMpAssignArm64Std, uint32_t(0x42000C16U));
    CHECK_EQ(kQcomScmMpAssignArm64Fast, uint32_t(0xC2000C16U));
    CHECK_EQ(kQcomScmMpAssignParamId, uint32_t(0x00001117U));
    CHECK_EQ(kVmidHlos, uint32_t(3U));
    CHECK_EQ(kVmidMssMsa, uint32_t(15U));
    CHECK_EQ(kPermRw, uint32_t(6U));
    CHECK_EQ(kPermRwx, uint32_t(7U));
    CHECK_EQ(sizeof(QcomScmVmPerm), size_t(24));

    // Distinct IOCTL codes
    CHECK(IOCTL_EPIRMTFSMEM_GET_INFO != IOCTL_EPIRMTFSMEM_READ);
    CHECK(IOCTL_EPIRMTFSMEM_READ != IOCTL_EPIRMTFSMEM_WRITE);
    CHECK(IOCTL_EPIRMTFSMEM_WRITE != IOCTL_EPIRMTFSMEM_ASSIGN_MSS);
    CHECK(IOCTL_EPIRMTFSMEM_ASSIGN_MSS != IOCTL_EPIRMTFSMEM_RECLAIM_HLOS);
}

EPI_TEST(PhysRangeBelow4GiBValidation) {
    // Valid aligned < 4 GiB ranges
    CHECK(IsPhysRangeBelow4GiB(0xA0800000ULL, kDefaultBufferSize));
    CHECK(IsPhysRangeBelow4GiB(0x00001000ULL, kPageSize));
    // Exact ceiling: [0xFFD00000, 0x100000000) -> last byte is 0xFFFFFFFF (valid)
    CHECK(IsPhysRangeBelow4GiB(0xFFD00000ULL, kDefaultBufferSize));
    CHECK(IsPhysRangeBelow4GiB(0xFFFFF000ULL, kPageSize));

    // Reject zero PA / zero size
    CHECK(!IsPhysRangeBelow4GiB(0ULL, kDefaultBufferSize));
    CHECK(!IsPhysRangeBelow4GiB(0xA0800000ULL, 0U));

    // Reject unaligned PA or size
    CHECK(!IsPhysRangeBelow4GiB(0xA0800001ULL, kDefaultBufferSize));
    CHECK(!IsPhysRangeBelow4GiB(0xA0800800ULL, kDefaultBufferSize));
    CHECK(!IsPhysRangeBelow4GiB(0xA0800000ULL, 0x300001U));
    CHECK(!IsPhysRangeBelow4GiB(0xA0800000ULL, 512U));

    // Reject >= 4 GiB or crossing 4 GiB boundary
    CHECK(!IsPhysRangeBelow4GiB(0x100000000ULL, kPageSize));
    CHECK(!IsPhysRangeBelow4GiB(0xFFD01000ULL, kDefaultBufferSize));
    CHECK(!IsPhysRangeBelow4GiB(0xFFFFF000ULL, 0x2000U));
    CHECK(!IsPhysRangeBelow4GiB(0xFFFFFFFFFFFFF000ULL, 0x2000U));
}

EPI_TEST(ReadWriteBoundsAndIntegerOverflowChecks) {
    // Valid reads
    CHECK(ValidateReadRequest(0U, 512U, kDefaultBufferSize, kMaxChunkSize, 512U));
    CHECK(ValidateReadRequest(0U, kMaxChunkSize, kDefaultBufferSize, kMaxChunkSize, kMaxChunkSize));
    CHECK(ValidateReadRequest(kDefaultBufferSize - kMaxChunkSize, kMaxChunkSize,
                              kDefaultBufferSize, kMaxChunkSize, kMaxChunkSize));
    CHECK(ValidateReadRequest(kDefaultBufferSize - 1U, 1U, kDefaultBufferSize, kMaxChunkSize, 64U));

    // Invalid reads: zero len, > max_chunk, output buffer too small, OOB, uint32 wrap
    CHECK(!ValidateReadRequest(0U, 0U, kDefaultBufferSize, kMaxChunkSize, 4096U));
    CHECK(!ValidateReadRequest(0U, kMaxChunkSize + 1U, kDefaultBufferSize, kMaxChunkSize, kDefaultBufferSize));
    CHECK(!ValidateReadRequest(0U, 1024U, kDefaultBufferSize, kMaxChunkSize, 1023U));
    CHECK(!ValidateReadRequest(kDefaultBufferSize, 1U, kDefaultBufferSize, kMaxChunkSize, 64U));
    CHECK(!ValidateReadRequest(kDefaultBufferSize - 512U, 513U, kDefaultBufferSize, kMaxChunkSize, 1024U));
    CHECK(!ValidateReadRequest(0xFFFFFFFFU, 1U, kDefaultBufferSize, kMaxChunkSize, 64U));
    CHECK(!ValidateReadRequest(0xFFFFFF00U, 0x200U, kDefaultBufferSize, kMaxChunkSize, 0x200U));
    CHECK(!ValidateReadRequest(0U, 512U, 0U, kMaxChunkSize, 512U));

    // Valid writes
    const size_t hdr = sizeof(EPIRMTFSMEM_WRITE_REQ);
    CHECK(ValidateWriteRequest(0U, 512U, kDefaultBufferSize, kMaxChunkSize, hdr + 512U, hdr));
    CHECK(ValidateWriteRequest(kDefaultBufferSize - kMaxChunkSize, kMaxChunkSize,
                               kDefaultBufferSize, kMaxChunkSize, hdr + kMaxChunkSize, hdr));

    // Invalid writes: truncated header, truncated payload, zero len, > max_chunk, OOB, uint32 wrap
    CHECK(!ValidateWriteRequest(0U, 512U, kDefaultBufferSize, kMaxChunkSize, hdr - 1U, hdr));
    CHECK(!ValidateWriteRequest(0U, 512U, kDefaultBufferSize, kMaxChunkSize, hdr + 511U, hdr));
    CHECK(!ValidateWriteRequest(0U, 0U, kDefaultBufferSize, kMaxChunkSize, hdr, hdr));
    CHECK(!ValidateWriteRequest(0U, kMaxChunkSize + 1U, kDefaultBufferSize, kMaxChunkSize,
                                hdr + kMaxChunkSize + 1U, hdr));
    CHECK(!ValidateWriteRequest(kDefaultBufferSize - 16U, 32U, kDefaultBufferSize, kMaxChunkSize,
                                hdr + 32U, hdr));
    CHECK(!ValidateWriteRequest(0xFFFFFFFFU, 16U, kDefaultBufferSize, kMaxChunkSize, hdr + 16U, hdr));
    CHECK(!ValidateWriteRequest(0xFFFFF000U, 0x2000U, kDefaultBufferSize, kMaxChunkSize, hdr + 0x2000U, hdr));
}

EPI_TEST(ScmMpAssignDescriptorEncoding) {
    const uint64_t buf_pa  = 0xA0800000ULL;
    const uint64_t desc_pa = 0x8F123000ULL;

    // 1. HLOS (3) -> MSS_MSA (15, RW) | HLOS (3, RW) | NAV (0x2B, RW) [default spacewar.dts qcom,vm-nav-path]
    MpAssignDescriptorPage desc{};
    MpAssignSmcCall smc{};
    CHECK(BuildAssignHlosToMss(buf_pa, kDefaultBufferSize, desc_pa, desc, smc));

    CHECK_EQ(desc.mem_map[0].mem_addr, buf_pa);
    CHECK_EQ(desc.mem_map[0].mem_size, uint64_t(kDefaultBufferSize));
    CHECK_EQ(desc.src_vmids[0], kVmidHlos);
    CHECK_EQ(desc.src_vmids[1], uint32_t(0U));
    CHECK_EQ(desc.dst_vmperms[0].vmid, kVmidHlos);
    CHECK_EQ(desc.dst_vmperms[0].perm, kPermRw);
    CHECK_EQ(desc.dst_vmperms[0].ctx, uint64_t(0U));
    CHECK_EQ(desc.dst_vmperms[0].ctx_size, uint32_t(0U));
    CHECK_EQ(desc.dst_vmperms[1].vmid, kVmidMssMsa);
    CHECK_EQ(desc.dst_vmperms[1].perm, kPermRw);
    CHECK_EQ(desc.dst_vmperms[1].ctx, uint64_t(0U));
    CHECK_EQ(desc.dst_vmperms[1].ctx_size, uint32_t(0U));
    CHECK_EQ(desc.dst_vmperms[2].vmid, kVmidNav);
    CHECK_EQ(desc.dst_vmperms[2].perm, kPermRw);
    CHECK_EQ(desc.dst_vmperms[2].ctx, uint64_t(0U));
    CHECK_EQ(desc.dst_vmperms[2].ctx_size, uint32_t(0U));

    CHECK_EQ(smc.smc_id, uint32_t(0x02000C16U));
    CHECK_EQ(smc.param_id, uint32_t(0x00001117U));
    CHECK_EQ(smc.args[0], desc_pa + 0x00ULL);
    CHECK_EQ(smc.args[1], uint64_t(16U));
    CHECK_EQ(smc.args[2], desc_pa + 0x40ULL);
    CHECK_EQ(smc.args[3], uint64_t(4U));
    CHECK_EQ(smc.args[4], desc_pa + 0x80ULL);
    CHECK_EQ(smc.args[5], uint64_t(72U));
    CHECK_EQ(smc.args[6], uint64_t(0U));
    CHECK_EQ(smc.args[7], uint64_t(0U));
    CHECK_EQ(smc.args[8], uint64_t(0U));
    CHECK_EQ(smc.args[9], uint64_t(0U));

    // 2. Reclaim: HLOS (3) | MSS_MSA (15) | NAV (0x2B) -> HLOS (3, RWX)
    CHECK(BuildReclaimMssToHlos(buf_pa, kDefaultBufferSize, desc_pa, desc, smc));

    CHECK_EQ(desc.mem_map[0].mem_addr, buf_pa);
    CHECK_EQ(desc.mem_map[0].mem_size, uint64_t(kDefaultBufferSize));
    CHECK_EQ(desc.src_vmids[0], kVmidHlos);
    CHECK_EQ(desc.src_vmids[1], kVmidMssMsa);
    CHECK_EQ(desc.src_vmids[2], kVmidNav);
    CHECK_EQ(desc.dst_vmperms[0].vmid, kVmidHlos);
    CHECK_EQ(desc.dst_vmperms[0].perm, kPermRwx);
    CHECK_EQ(desc.dst_vmperms[0].ctx, uint64_t(0U));
    CHECK_EQ(desc.dst_vmperms[0].ctx_size, uint32_t(0U));
    CHECK_EQ(desc.dst_vmperms[1].vmid, uint32_t(0U));

    CHECK_EQ(smc.smc_id, uint32_t(0x02000C16U));
    CHECK_EQ(smc.param_id, uint32_t(0x00001117U));
    CHECK_EQ(smc.args[0], desc_pa + 0x00ULL);
    CHECK_EQ(smc.args[1], uint64_t(16U));
    CHECK_EQ(smc.args[2], desc_pa + 0x40ULL);
    CHECK_EQ(smc.args[3], uint64_t(12U));
    CHECK_EQ(smc.args[4], desc_pa + 0x80ULL);
    CHECK_EQ(smc.args[5], uint64_t(24U));
    CHECK_EQ(smc.args[6], uint64_t(0U));

    // 2b. 2-VMID fallback (include_nav = false)
    CHECK(BuildAssignHlosToMss(buf_pa, kDefaultBufferSize, desc_pa, desc, smc, false));
    CHECK_EQ(smc.args[5], uint64_t(48U));
    CHECK(BuildReclaimMssToHlos(buf_pa, kDefaultBufferSize, desc_pa, desc, smc, false));
    CHECK_EQ(smc.args[3], uint64_t(8U));

    // 3. Reject invalid physical addresses (>= 4 GiB or unaligned)
    CHECK(!BuildAssignHlosToMss(0x100000000ULL, kDefaultBufferSize, desc_pa, desc, smc));
    CHECK(!BuildAssignHlosToMss(buf_pa + 0x100ULL, kDefaultBufferSize, desc_pa, desc, smc));
    CHECK(!BuildAssignHlosToMss(buf_pa, kDefaultBufferSize, 0x100000000ULL, desc, smc));
    CHECK(!BuildReclaimMssToHlos(buf_pa, 0U, desc_pa, desc, smc));
}

EPI_TEST(StateMachineAndFailClosedLeakGuard) {
    RmtfsMemStateMachine sm;
    CHECK_EQ(sm.State(), EPIRMTFSMEM_STATE_UNALLOCATED);
    CHECK(!sm.IsAllocated());
    CHECK(!sm.CanAssignMss());
    CHECK(!sm.CanFreeContiguousMemory());
    CHECK(!sm.NeedsReclaimBeforeFree());

    // Reject bad alloc
    CHECK(!sm.OnAllocated(0x100000000ULL, kDefaultBufferSize));
    CHECK_EQ(sm.State(), EPIRMTFSMEM_STATE_UNALLOCATED);

    // Valid alloc -> AllocatedHlos
    CHECK(sm.OnAllocated(0xA0800000ULL, kDefaultBufferSize));
    CHECK_EQ(sm.State(), EPIRMTFSMEM_STATE_ALLOCATED_HLOS);
    CHECK(sm.IsAllocated());
    CHECK(sm.CanAssignMss());
    CHECK(sm.CanFreeContiguousMemory());
    CHECK(!sm.NeedsReclaimBeforeFree());

    // Failed assign keeps state AllocatedHlos (still safe to free!)
    CHECK(sm.OnAssignMssResult(false, 0xC0000190U));
    CHECK_EQ(sm.State(), EPIRMTFSMEM_STATE_ALLOCATED_HLOS);
    CHECK_EQ(sm.LastSmcStatus(), uint32_t(0xC0000190U));
    CHECK(sm.CanFreeContiguousMemory());

    // Successful assign -> SharedWithMss (FREE MUST BE FORBIDDEN!)
    CHECK(sm.OnAssignMssResult(true, 0U));
    CHECK_EQ(sm.State(), EPIRMTFSMEM_STATE_SHARED_MSS);
    CHECK(sm.IsAssignedToMss());
    CHECK(sm.NeedsReclaimBeforeFree());
    CHECK(!sm.CanFreeContiguousMemory());
    CHECK(!sm.OnFreed());  // Guard refuses free while shared with MSS!

    // CRITICAL FAIL-CLOSED LEAK GUARD: if reclaim fails, stay SharedWithMss & forbid free!
    CHECK(sm.OnReclaimHlosResult(false, 0xC0000001U));
    CHECK_EQ(sm.State(), EPIRMTFSMEM_STATE_SHARED_MSS);
    CHECK_EQ(sm.LastSmcStatus(), uint32_t(0xC0000001U));
    CHECK(sm.ReclaimFailed());
    CHECK(sm.NeedsReclaimBeforeFree());
    CHECK(!sm.CanFreeContiguousMemory());
    CHECK(!sm.OnFreed());

    // Snapshot reports reclaim-failed flag
    const EPIRMTFSMEM_INFO leaked_info = sm.SnapshotInfo(EPIRMTFSMEM_FLAG_TREE_PASSTHROUGH_OPEN);
    CHECK_EQ(leaked_info.physAddr, uint64_t(0xA0800000ULL));
    CHECK_EQ(leaked_info.sizeBytes, kDefaultBufferSize);
    CHECK_EQ(leaked_info.assignState, uint32_t(EPIRMTFSMEM_STATE_SHARED_MSS));
    CHECK((leaked_info.reserved & EPIRMTFSMEM_FLAG_RECLAIM_FAILED_LEAKED) != 0U);

    // Teardown leak path marks leaked without calling free
    sm.OnLeakedOnTeardown();
    CHECK(sm.LeakedOnTeardown());
    CHECK(!sm.CanFreeContiguousMemory());

    // Separate clean lifecycle: AllocatedHlos -> SharedWithMss -> ReclaimedHlos -> SharedWithMss -> ReclaimedHlos -> Freed
    RmtfsMemStateMachine sm2;
    CHECK(sm2.OnAllocated(0xA0800000ULL, kDefaultBufferSize));
    CHECK(sm2.OnAssignMssResult(true, 0U));
    CHECK(sm2.OnReclaimHlosResult(true, 0U));
    CHECK_EQ(sm2.State(), EPIRMTFSMEM_STATE_RECLAIMED_HLOS);
    CHECK(sm2.CanFreeContiguousMemory());
    CHECK(sm2.CanAssignMss());  // Re-assign after clean reclaim allowed
    CHECK(sm2.OnAssignMssResult(true, 0U));
    CHECK(!sm2.CanFreeContiguousMemory());
    CHECK(sm2.OnReclaimHlosResult(true, 0U));
    CHECK(sm2.CanFreeContiguousMemory());
    CHECK(sm2.OnFreed());
    CHECK_EQ(sm2.State(), EPIRMTFSMEM_STATE_UNALLOCATED);
    CHECK_EQ(sm2.PhysAddr(), uint64_t(0ULL));
}

EPI_TEST(MultiChunkKernelIoctlRmtfsRoundTrip) {
    // 1 MiB EFS partitions + full 3 MiB simulated EpiRmtfsMem DMA buffer (256 KiB IOCTL chunks)
    constexpr size_t kPartSize = 1024U * 1024U;
    rmtfs::MemoryPartitionBackend store;
    std::vector<uint8_t> fs1(kPartSize);
    for (size_t i = 0; i < fs1.size(); ++i) {
        fs1[i] = static_cast<uint8_t>((i * 31U + 7U) & 0xFFU);
    }
    store.SetGolden(rmtfs::PartitionId::ModemSt1, fs1);
    store.SetGolden(rmtfs::PartitionId::Fsg, std::vector<uint8_t>(65536, 0xA5));

    FakeKernelRmtfsMem kmem(0xA0800000ULL, kDefaultBufferSize);
    CHECK(kmem.SimulateAssignMss(true));
    CHECK_EQ(kmem.State().State(), EPIRMTFSMEM_STATE_SHARED_MSS);

    rmtfs::RmtfsServer srv(store, kmem);
    qmi::MessageView mv;
    std::vector<uint8_t> resp;
    qmi::ResultCode rc{};

    auto must_ok = [&](const std::vector<uint8_t>& req) {
        CHECK(srv.HandleMessage(qmi::ByteSpan(req), resp));
        CHECK(qmi::ParseMessage(qmi::ByteSpan(resp), mv));
        CHECK(qmi::ParseResultCode(mv, rc));
        CHECK(rc.Ok());
    };

    // 1. ALLOC_BUFF_VEC for full 3 MiB -> returns real contiguous PA
    must_ok(rmtfs::BuildAllocBuffVecReq(1, kDefaultBufferSize));
    uint64_t pa = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU64(pa) && pa == 0xA0800000ULL);

    // 2. OPEN /boot/modem_fs1
    must_ok(rmtfs::BuildOpenReq(2, "/boot/modem_fs1"));
    uint32_t cid = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(cid) && cid != 0);

    // 3. Multi-chunk READ: 600 KiB (1200 sectors) into DMA offset 0x20000 (> 2x 256 KiB IOCTL chunks!)
    constexpr uint32_t kReadSectors = 1200U;  // 614,400 bytes = 256K + 256K + 88K (3 IOCTL_WRITE chunks)
    constexpr uint32_t kReadBytes   = kReadSectors * rmtfs::kSectorSize;
    constexpr uint32_t kDmaReadOff  = 0x20000U;
    must_ok(rmtfs::BuildRwIovecReq(3, cid, rmtfs::kDirRead, {{4U, kDmaReadOff, kReadSectors}}, 0));
    CHECK_EQ(kmem.WriteIoctlCount(), uint32_t(3U));
    CHECK_EQ(std::memcmp(kmem.RawDma().data() + kDmaReadOff, fs1.data() + 4U * 512U, kReadBytes), 0);

    // 4. Multi-chunk WRITE: MPSS populates 520 KiB at DMA offset 0x100000, server pulls via 3 IOCTL_READ chunks
    constexpr uint32_t kWriteSectors = 1040U;  // 532,480 bytes = 256K + 256K + 8K (3 IOCTL_READ chunks)
    constexpr uint32_t kWriteBytes   = kWriteSectors * rmtfs::kSectorSize;
    constexpr uint32_t kDmaWriteOff  = 0x100000U;
    std::vector<uint8_t> mp_payload(kWriteBytes);
    for (size_t i = 0; i < mp_payload.size(); ++i) {
        mp_payload[i] = static_cast<uint8_t>((i * 17U + 0x5AU) & 0xFFU);
    }
    std::memcpy(kmem.RawDma().data() + kDmaWriteOff, mp_payload.data(), kWriteBytes);

    must_ok(rmtfs::BuildRwIovecReq(4, cid, rmtfs::kDirWrite, {{16U, kDmaWriteOff, kWriteSectors}}, 1));
    CHECK_EQ(kmem.ReadIoctlCount(), uint32_t(3U));
    // Active CoW partition updated bit-exactly; golden snapshot completely untouched!
    CHECK_EQ(std::memcmp(store.Active(rmtfs::PartitionId::ModemSt1).data() + 16U * 512U,
                         mp_payload.data(), kWriteBytes),
             0);
    CHECK_EQ(std::memcmp(store.Golden(rmtfs::PartitionId::ModemSt1).data(), fs1.data(), kPartSize), 0);

    // 5. FSG write still blocked with ACCESS_DENIED even with live DMA buffer!
    must_ok(rmtfs::BuildOpenReq(5, "/boot/modem_fsg"));
    uint32_t cid_fsg = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(cid_fsg));
    CHECK(srv.HandleMessage(qmi::ByteSpan(rmtfs::BuildRwIovecReq(6, cid_fsg, rmtfs::kDirWrite, {{0, 0, 1}}, 1)), resp));
    CHECK(qmi::ParseMessage(qmi::ByteSpan(resp), mv));
    CHECK(qmi::ParseResultCode(mv, rc));
    CHECK(!rc.Ok() && rc.error == qmi::err::kAccessDenied);

    // 6. Clean reclaim to HLOS-only
    CHECK(kmem.SimulateReclaimHlos(true));
    CHECK_EQ(kmem.State().State(), EPIRMTFSMEM_STATE_RECLAIMED_HLOS);
    CHECK(kmem.State().CanFreeContiguousMemory());
}

int main() { return epi::test::Registry::Get().RunAll("rmtfs_mem_test"); }
