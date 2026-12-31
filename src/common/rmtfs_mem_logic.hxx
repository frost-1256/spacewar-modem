// SPDX-License-Identifier: MIT
// Pure C++17 validation, QCOM_SCM_MP_ASSIGN descriptor encoding, and fail-closed ownership
// state machine for EpiRmtfsMem.sys. Zero WDK/Win32/STL-allocation dependencies so the exact
// same logic compiles in ARM64 /kernel KMDF and x64 host ASan unit tests.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "epirmtfsmem_ioctl.h"
#include "modem_soc_profile.hxx"

namespace epi::modem::rmtfs_mem {

static_assert(kActiveRmtfsSocProfile.bufferSize == EPIRMTFSMEM_BUFFER_SIZE,
              "RmtfsSocProfile bufferSize must match EPIRMTFSMEM_BUFFER_SIZE");
static_assert(kActiveRmtfsSocProfile.vmidCount >= 3U,
              "Active SM7325 RMTFS profile provides HLOS, MSS_MSA, and NAV VMIDs");

constexpr uint32_t kDefaultBufferSize = kActiveRmtfsSocProfile.bufferSize;     // 0x300000 (3 MiB)
constexpr uint32_t kMaxChunkSize      = EPIRMTFSMEM_MAX_CHUNK_SIZE;            // 0x40000  (256 KiB)
constexpr uint32_t kPageSize          = 0x1000U;                               // 4 KiB
constexpr uint32_t kGuardPageBytes    = kActiveRmtfsSocProfile.guardPageSize;  // 4 KiB lower + 4 KiB upper XPU guard
constexpr uint32_t kRawAllocSize      = kDefaultBufferSize + 2U * kGuardPageBytes;  // 0x302000
constexpr uint64_t kMaxPhysAddr       = EPIRMTFSMEM_PHYS_MAX_ADDR;   // 0xFFFFFFFF (< 4 GiB)

// Qualcomm SM7325 TrustZone / EL2 Hypervisor SCM MP_ASSIGN constants
// Verified directly against SM7325 qcpil.sys (0x14000EDF8..0x14000EDFC) and Linux qcom_scm.c:
//   - Service 0x0C (QCOM_SCM_SVC_MP), Command 0x16 (QCOM_SCM_MP_ASSIGN)
//   - PassThrough SIP SMC ID: 0x02000C16 (ARM64 SMC64 FAST=0xC2000C16, STD=0x42000C16)
//   - ParamId: 7 args = (RO, VAL, RO, VAL, RO, VAL, VAL) => 0x00001117
constexpr uint32_t kQcomScmSvcMp              = 0x0CU;
constexpr uint32_t kQcomScmMpAssignCmd        = 0x16U;
constexpr uint32_t kQcomScmMpAssignSmcId      = 0x02000C16U;
constexpr uint32_t kQcomScmMpAssignArm64Std   = 0x42000C16U;
constexpr uint32_t kQcomScmMpAssignArm64Fast  = 0xC2000C16U;

constexpr uint32_t kQcomScmArgVal    = 0U;
constexpr uint32_t kQcomScmArgRo     = 1U;
constexpr uint32_t kQcomScmArgRw     = 2U;
constexpr uint32_t kQcomScmArgBufVal = 3U;

constexpr uint32_t MakeScmParamId7(uint32_t t0, uint32_t t1, uint32_t t2, uint32_t t3,
                                   uint32_t t4, uint32_t t5, uint32_t t6) noexcept {
    return 7U | ((t0 & 3U) << 4) | ((t1 & 3U) << 6) | ((t2 & 3U) << 8) | ((t3 & 3U) << 10) |
           ((t4 & 3U) << 12) | ((t5 & 3U) << 14) | ((t6 & 3U) << 16);
}

constexpr uint32_t kQcomScmMpAssignParamId = MakeScmParamId7(
    kQcomScmArgRo,   // arg0: phys addr of QcomScmMemMapInfo[]
    kQcomScmArgVal,  // arg1: byte size of QcomScmMemMapInfo[]
    kQcomScmArgRo,   // arg2: phys addr of uint32_t src_vmids[]
    kQcomScmArgVal,  // arg3: byte size of src_vmids[]
    kQcomScmArgRo,   // arg4: phys addr of QcomScmVmPerm[]
    kQcomScmArgVal,  // arg5: byte size of QcomScmVmPerm[]
    kQcomScmArgVal   // arg6: spare (0)
);
static_assert(kQcomScmMpAssignParamId == 0x00001117U, "QCOM_SCM_MP_ASSIGN ParamId must match qcpil.sys 0x1117");

// Qualcomm EL2 VMIDs & stage-2 permission bits (Linux include/linux/firmware/qcom/qcom_scm.h)
// spacewar.dts qcom,rmtfs_sharedmem@0 specifies `qcom,vm-nav-path`, requiring VMID_NAV (0x2B).
constexpr uint32_t kVmidHlos   = kActiveRmtfsSocProfile.vmids[0];  // VMID_HLOS (3)
constexpr uint32_t kVmidMssMsa = kActiveRmtfsSocProfile.vmids[1];  // VMID_MSS_MSA (15, 0x0F)
constexpr uint32_t kVmidNav    = kActiveRmtfsSocProfile.vmids[2];  // VMID_NAV (0x2B, qcom,vm-nav-path)
constexpr uint32_t kPermExec   = 1U;
constexpr uint32_t kPermWrite  = 2U;
constexpr uint32_t kPermRead   = 4U;
constexpr uint32_t kPermRw     = kPermRead | kPermWrite;              // 0x6
constexpr uint32_t kPermRwx    = kPermRead | kPermWrite | kPermExec;  // 0x7 (HLOS reclaim)

// Exact wire-format descriptors read by SM7325 EL2 hypervisor during QCOM_SCM_MP_ASSIGN.
// Verified byte-for-byte against SM7325 qcpil.sys (0x14000E598..0x14000E838):
//   - QcomScmMemMapInfo: 16 bytes { mem_addr (8), mem_size (8) }
//   - QcomScmVmPerm (hyp_memprot_dstvm_perm_info_t): 24 bytes (0x18)
//     { vmid (4), perm (4), ctx (8), ctx_size (4), reserved (4) }
//     qcpil.sys passes dst_size = 0x30 (2 * 24) on assign and 0x18 (1 * 24) on reclaim.
#pragma pack(push, 1)
struct QcomScmMemMapInfo {
    uint64_t mem_addr;
    uint64_t mem_size;
};

struct QcomScmVmPerm {
    uint32_t vmid;
    uint32_t perm;
    uint64_t ctx;
    uint32_t ctx_size;
    uint32_t reserved;
};
#pragma pack(pop)

static_assert(sizeof(QcomScmMemMapInfo) == 16, "qcom_scm_mem_map_info ABI");
static_assert(sizeof(QcomScmVmPerm) == 24, "hyp_memprot_dstvm_perm_info_t ABI (0x18)");

// Cache-line-isolated (64-byte spaced) descriptor layout placed in a 4 KiB DMA page.
constexpr uint32_t kDescOffMemMap    = 0x00U;
constexpr uint32_t kDescOffSrcVmids  = 0x40U;
constexpr uint32_t kDescOffDstVmPerm = 0x80U;
constexpr uint32_t kDescLayoutBytes  = 0x100U;

struct alignas(64) MpAssignDescriptorPage {
    QcomScmMemMapInfo mem_map[1];
    uint8_t pad0[64 - sizeof(QcomScmMemMapInfo)];
    uint32_t src_vmids[4];
    uint8_t pad1[64 - sizeof(uint32_t) * 4];
    QcomScmVmPerm dst_vmperms[4];
    uint8_t pad2[128 - sizeof(QcomScmVmPerm) * 4];
};

static_assert(offsetof(MpAssignDescriptorPage, mem_map) == kDescOffMemMap, "mem_map offset");
static_assert(offsetof(MpAssignDescriptorPage, src_vmids) == kDescOffSrcVmids, "src_vmids offset");
static_assert(offsetof(MpAssignDescriptorPage, dst_vmperms) == kDescOffDstVmPerm, "dst_vmperms offset");
static_assert(sizeof(MpAssignDescriptorPage) == kDescLayoutBytes, "descriptor page size");

// Matches QcTrEE PassThroughService QCTREE_SMC_IN (0x58 bytes) 1:1.
#pragma pack(push, 1)
struct MpAssignSmcCall {
    uint32_t smc_id;
    uint32_t param_id;
    uint64_t args[10];
};
#pragma pack(pop)
static_assert(sizeof(MpAssignSmcCall) == 0x58, "QCTREE_SMC_IN ABI size");

// Validates that [phys_addr, phys_addr + size_bytes) is non-empty, 4 KiB aligned,
// does not overflow 64 bits, and lies strictly below 4 GiB (<= 0xFFFFFFFF).
inline bool IsPhysRangeBelow4GiB(uint64_t phys_addr, uint32_t size_bytes) noexcept {
    if (phys_addr == 0ULL || size_bytes == 0U) {
        return false;
    }
    if ((phys_addr & (kPageSize - 1U)) != 0ULL || (size_bytes & (kPageSize - 1U)) != 0U) {
        return false;
    }
    const uint64_t size64 = static_cast<uint64_t>(size_bytes);
    if (phys_addr > kMaxPhysAddr) {
        return false;
    }
    // Check inclusive last byte <= 0xFFFFFFFF without 64-bit wraparound.
    if ((size64 - 1ULL) > (kMaxPhysAddr - phys_addr)) {
        return false;
    }
    return true;
}

// Overflow-safe validation for IOCTL_EPIRMTFSMEM_READ.
inline bool ValidateReadRequest(uint32_t offset, uint32_t length, uint32_t buffer_size,
                                uint32_t max_chunk, size_t out_buf_len) noexcept {
    if (buffer_size == 0U || max_chunk == 0U) {
        return false;
    }
    if (length == 0U || length > max_chunk) {
        return false;
    }
    if (static_cast<size_t>(length) > out_buf_len) {
        return false;
    }
    if (offset > buffer_size) {
        return false;
    }
    if (length > (buffer_size - offset)) {
        return false;
    }
    return true;
}

// Overflow-safe validation for IOCTL_EPIRMTFSMEM_WRITE.
inline bool ValidateWriteRequest(uint32_t offset, uint32_t length, uint32_t buffer_size,
                                 uint32_t max_chunk, size_t in_buf_len, size_t header_size) noexcept {
    if (buffer_size == 0U || max_chunk == 0U) {
        return false;
    }
    if (in_buf_len < header_size) {
        return false;
    }
    if (length == 0U || length > max_chunk) {
        return false;
    }
    if (static_cast<size_t>(length) > (in_buf_len - header_size)) {
        return false;
    }
    if (offset > buffer_size) {
        return false;
    }
    if (length > (buffer_size - offset)) {
        return false;
    }
    return true;
}

// Builds QCOM_SCM_MP_ASSIGN call transitioning [buf_pa, buf_pa + buf_size) from
// HLOS (3) -> MSS_MSA (15, RW) | HLOS (3, RW) [| NAV (0x2B, RW) when include_nav is true].
inline bool BuildAssignHlosToMss(uint64_t buf_pa, uint32_t buf_size, uint64_t desc_pa,
                                 MpAssignDescriptorPage& desc_out, MpAssignSmcCall& smc_out,
                                 bool include_nav = true) noexcept {
    memset(&desc_out, 0, sizeof(desc_out));
    memset(&smc_out, 0, sizeof(smc_out));
    if (!IsPhysRangeBelow4GiB(buf_pa, buf_size) || !IsPhysRangeBelow4GiB(desc_pa, kPageSize)) {
        return false;
    }

    desc_out.mem_map[0].mem_addr = buf_pa;
    desc_out.mem_map[0].mem_size = static_cast<uint64_t>(buf_size);

    // Strictly ascending source VMID list: { VMID_HLOS }
    desc_out.src_vmids[0] = kActiveRmtfsSocProfile.vmids[0];

    // Strictly ascending destination VMID/perm list from active profile: { (HLOS, RW), (MSS_MSA, RW) [, (NAV, RW)] }
    const uint32_t maxDst = (include_nav && kActiveRmtfsSocProfile.vmidCount >= 3U) ? kActiveRmtfsSocProfile.vmidCount : 2U;
    uint32_t dst_count = 0U;
    for (uint32_t i = 0U; i < maxDst; ++i) {
        desc_out.dst_vmperms[i].vmid     = kActiveRmtfsSocProfile.vmids[i];
        desc_out.dst_vmperms[i].perm     = kPermRw;
        desc_out.dst_vmperms[i].ctx      = 0ULL;
        desc_out.dst_vmperms[i].ctx_size = 0U;
        desc_out.dst_vmperms[i].reserved = 0U;
        ++dst_count;
    }

    smc_out.smc_id   = kQcomScmMpAssignSmcId;
    smc_out.param_id = kQcomScmMpAssignParamId;
    smc_out.args[0]  = desc_pa + kDescOffMemMap;
    smc_out.args[1]  = sizeof(QcomScmMemMapInfo);              // 16
    smc_out.args[2]  = desc_pa + kDescOffSrcVmids;
    smc_out.args[3]  = sizeof(uint32_t) * 1U;                  // 4
    smc_out.args[4]  = desc_pa + kDescOffDstVmPerm;
    smc_out.args[5]  = sizeof(QcomScmVmPerm) * dst_count;      // 72 (0x48) w/ NAV or 48 (0x30)
    smc_out.args[6]  = 0ULL;                                   // spare = 0
    return true;
}

// Builds QCOM_SCM_MP_ASSIGN call reclaiming [buf_pa, buf_pa + buf_size) from
// HLOS (3) | MSS_MSA (15) [| NAV (0x2B)] -> HLOS (3, RWX) only.
inline bool BuildReclaimMssToHlos(uint64_t buf_pa, uint32_t buf_size, uint64_t desc_pa,
                                  MpAssignDescriptorPage& desc_out, MpAssignSmcCall& smc_out,
                                  bool include_nav = true) noexcept {
    memset(&desc_out, 0, sizeof(desc_out));
    memset(&smc_out, 0, sizeof(smc_out));
    if (!IsPhysRangeBelow4GiB(buf_pa, buf_size) || !IsPhysRangeBelow4GiB(desc_pa, kPageSize)) {
        return false;
    }

    desc_out.mem_map[0].mem_addr = buf_pa;
    desc_out.mem_map[0].mem_size = static_cast<uint64_t>(buf_size);

    // Strictly ascending source VMID list from active profile: { HLOS, MSS_MSA [, NAV] }
    const uint32_t maxSrc = (include_nav && kActiveRmtfsSocProfile.vmidCount >= 3U) ? kActiveRmtfsSocProfile.vmidCount : 2U;
    uint32_t src_count = 0U;
    for (uint32_t i = 0U; i < maxSrc; ++i) {
        desc_out.src_vmids[i] = kActiveRmtfsSocProfile.vmids[i];
        ++src_count;
    }

    // Destination VMID/perm list: { (VMID_HLOS, RWX=7) }
    desc_out.dst_vmperms[0].vmid     = kActiveRmtfsSocProfile.vmids[0];
    desc_out.dst_vmperms[0].perm     = kPermRwx;
    desc_out.dst_vmperms[0].ctx      = 0ULL;
    desc_out.dst_vmperms[0].ctx_size = 0U;
    desc_out.dst_vmperms[0].reserved = 0U;

    smc_out.smc_id   = kQcomScmMpAssignSmcId;
    smc_out.param_id = kQcomScmMpAssignParamId;
    smc_out.args[0]  = desc_pa + kDescOffMemMap;
    smc_out.args[1]  = sizeof(QcomScmMemMapInfo);              // 16
    smc_out.args[2]  = desc_pa + kDescOffSrcVmids;
    smc_out.args[3]  = sizeof(uint32_t) * src_count;           // 12 w/ NAV or 8
    smc_out.args[4]  = desc_pa + kDescOffDstVmPerm;
    smc_out.args[5]  = sizeof(QcomScmVmPerm) * 1U;             // 24 (0x18)
    smc_out.args[6]  = 0ULL;                                   // spare = 0
    return true;
}

// Fail-closed ownership state machine:
//   Unallocated -> AllocatedHlos -> SharedWithMss -> ReclaimedHlos
//
// SAFETY INVARIANT:
//   CanFreeContiguousMemory() is NEVER true while in SharedWithMss.
//   If reclaim fails on teardown, the driver MUST leak the 3 MiB contiguous buffer
//   via OnLeakedOnTeardown() rather than freeing hypervisor-shared pages back to Windows!
class RmtfsMemStateMachine {
public:
    void Reset() noexcept {
        m_state = EPIRMTFSMEM_STATE_UNALLOCATED;
        m_phys_addr = 0ULL;
        m_size_bytes = 0U;
        m_last_smc_status = 0U;
        m_reclaim_failed = false;
        m_leaked = false;
    }

    bool OnAllocated(uint64_t phys_addr, uint32_t size_bytes) noexcept {
        if (m_state != EPIRMTFSMEM_STATE_UNALLOCATED) {
            return false;
        }
        if (!IsPhysRangeBelow4GiB(phys_addr, size_bytes)) {
            return false;
        }
        m_phys_addr = phys_addr;
        m_size_bytes = size_bytes;
        m_last_smc_status = 0U;
        m_reclaim_failed = false;
        m_leaked = false;
        m_state = EPIRMTFSMEM_STATE_ALLOCATED_HLOS;
        return true;
    }

    bool IsAllocated() const noexcept { return m_state != EPIRMTFSMEM_STATE_UNALLOCATED; }
    bool IsAssignedToMss() const noexcept { return m_state == EPIRMTFSMEM_STATE_SHARED_MSS; }

    bool CanAssignMss() const noexcept {
        return m_state == EPIRMTFSMEM_STATE_ALLOCATED_HLOS || m_state == EPIRMTFSMEM_STATE_RECLAIMED_HLOS;
    }

    bool OnAssignMssResult(bool success, uint32_t status) noexcept {
        if (!CanAssignMss()) {
            return false;
        }
        m_last_smc_status = status;
        if (success) {
            m_state = EPIRMTFSMEM_STATE_SHARED_MSS;
            m_reclaim_failed = false;
        }
        return true;
    }

    bool NeedsReclaimBeforeFree() const noexcept { return m_state == EPIRMTFSMEM_STATE_SHARED_MSS; }

    bool OnReclaimHlosResult(bool success, uint32_t status) noexcept {
        if (m_state != EPIRMTFSMEM_STATE_SHARED_MSS) {
            return false;
        }
        m_last_smc_status = status;
        if (success) {
            m_state = EPIRMTFSMEM_STATE_RECLAIMED_HLOS;
            m_reclaim_failed = false;
        } else {
            // Stay in SharedWithMss so CanFreeContiguousMemory() remains FALSE!
            m_reclaim_failed = true;
        }
        return true;
    }

    bool CanFreeContiguousMemory() const noexcept {
        return m_state == EPIRMTFSMEM_STATE_ALLOCATED_HLOS || m_state == EPIRMTFSMEM_STATE_RECLAIMED_HLOS;
    }

    bool OnFreed() noexcept {
        if (!CanFreeContiguousMemory()) {
            return false;
        }
        m_state = EPIRMTFSMEM_STATE_UNALLOCATED;
        m_phys_addr = 0ULL;
        m_size_bytes = 0U;
        return true;
    }

    // Called during teardown when reclaim failed and we intentionally retain/leak the pages.
    void OnLeakedOnTeardown() noexcept {
        if (m_state == EPIRMTFSMEM_STATE_SHARED_MSS) {
            m_leaked = true;
            m_reclaim_failed = true;
        }
    }

    EPIRMTFSMEM_ASSIGN_STATE State() const noexcept { return m_state; }
    uint64_t PhysAddr() const noexcept { return m_phys_addr; }
    uint32_t SizeBytes() const noexcept { return m_size_bytes; }
    uint32_t LastSmcStatus() const noexcept { return m_last_smc_status; }
    bool ReclaimFailed() const noexcept { return m_reclaim_failed; }
    bool LeakedOnTeardown() const noexcept { return m_leaked; }

    EPIRMTFSMEM_INFO SnapshotInfo(uint32_t extra_flags) const noexcept {
        EPIRMTFSMEM_INFO info{};
        info.physAddr        = m_phys_addr;
        info.sizeBytes       = m_size_bytes;
        info.smcAssignStatus = m_last_smc_status;
        info.assignState     = static_cast<uint32_t>(m_state);
        info.reserved        = extra_flags | (m_reclaim_failed ? EPIRMTFSMEM_FLAG_RECLAIM_FAILED_LEAKED : 0U);
        return info;
    }

private:
    EPIRMTFSMEM_ASSIGN_STATE m_state = EPIRMTFSMEM_STATE_UNALLOCATED;
    uint64_t m_phys_addr = 0ULL;
    uint32_t m_size_bytes = 0U;
    uint32_t m_last_smc_status = 0U;
    bool m_reclaim_failed = false;
    bool m_leaked = false;
};

}  // namespace epi::modem::rmtfs_mem
