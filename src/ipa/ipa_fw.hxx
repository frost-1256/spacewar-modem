// SPDX-License-Identifier: MIT
// Stage 1C IPA v4.11 firmware loader (yupik_ipa_fws.elf, TrustZone PAS ID 15) matching
// binary-verified qcipa7325.sys & qcpil.sys:
//   - Calls QcTrEE PassThroughService directly (NOT qcpil.sys GUID_DEVINTERFACE_PIL_TZ)
//   - Queries IOCTL_TR_QUERY_SERVICE_INFO (0x00560000) for Interface/Major/Minor versions
//   - Allocates < 4 GiB contiguous RAM with MmNonCached (0), NEVER MemShareService SHMBridge
//   - Calls KeInvalidateRangeAllCaches + KeMemoryBarrier before PAS_INIT_IMAGE / AUTH_AND_RESET
//   - Uses 0x8B100000 (qcpilEXT7325.inf) and rejects DHMS [0x8B200000, 0x8B800000) by default.
// Strictly PASSIVE_LEVEL.
#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <stdint.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"
#include "../common/ipa_hw_v4_11.hxx"
#include "../rmtfs_mem_sys/qctree_sip.hxx"

namespace epi::modem::ipa_drv {

using namespace epi::modem::ipa;

constexpr ULONG kFwPoolTag     = 'fApI';
constexpr ULONG kMaxFwFileSize = 0x00100000U;  // 1 MiB ceiling (stock yupik_ipa_fws.elf is 33,736 B)

class IpaFwLoader {
public:
    void Init(WDFDEVICE device) noexcept {
        m_device = device;
        m_info = {};
        m_info.state = EPIIPA_FW_NOT_LOADED;
        m_info.pasId = kActiveIpaSocProfile.pasId;
        m_info.loadPhysAddr = kActiveIpaSocProfile.fwCarveoutDefault;
        m_info.carveoutSize = kActiveIpaSocProfile.fwCarveoutSize;
        m_info.fwStep = EPIIPA_FW_STEP_NONE;
        m_info.treeInterfaceVer = kQcTreeInterfaceVersion;
        m_info.treeMajorVer = 1U;
        m_info.treeMinorVer = 0U;
        m_svcInfoQueried = FALSE;
    }

    void Shutdown() noexcept {
        // Note: PAS_SHUTDOWN is already called immediately after PAS_AUTH_AND_RESET
        // (matching qcipa7325.sys 0x14000E9A8) to release the HLOS staging buffer.
        CloseTreeTargets();
    }

    void ProbeTreeTargets(uint32_t& outFlags) noexcept {
        EnsureTreeTargets();
        if (m_ptOpen) outFlags |= EPIIPA_FLAG_TREE_PT_OPEN;
        if (m_msOpen) outFlags |= EPIIPA_FLAG_TREE_MS_OPEN;
    }

    bool IsAuthenticated() const noexcept {
        return m_info.state == EPIIPA_FW_AUTHENTICATED;
    }

    EPIIPA_FW_INFO Snapshot() const noexcept { return m_info; }

    NTSTATUS LoadAndAuthenticate(PCWSTR fwPath, uint64_t primaryAddr, uint32_t carveoutSize,
                                 BOOLEAN allowFallback, BOOLEAN allowDhmsOverride,
                                 uint32_t& outFlags) noexcept {
        if (!fwPath || fwPath[0] == L'\0') {
            m_info.state = EPIIPA_FW_FILE_ERROR;
            m_info.fwStep = EPIIPA_FW_STEP_NONE;
            m_info.lastNtStatus = static_cast<uint32_t>(STATUS_INVALID_PARAMETER);
            return STATUS_INVALID_PARAMETER;
        }
        if (m_info.state == EPIIPA_FW_AUTHENTICATED) {
            return STATUS_SUCCESS;
        }

        const bool allowDhms = (allowDhmsOverride != FALSE);
        m_info.pasId = kActiveIpaSocProfile.pasId;
        m_info.loadPhysAddr = primaryAddr;
        m_info.carveoutSize = carveoutSize;
        m_info.mdtPhysAddr = 0ULL;
        m_info.fwStep = EPIIPA_FW_STEP_NONE;
        m_info.lastNtStatus = 0U;
        m_info.lastSmcRawStatus = 0U;
        ++m_info.authAttempts;

        if (!IsValidFwCarveout(primaryAddr, carveoutSize, allowDhms)) {
            m_info.state = EPIIPA_FW_CARVEOUT_INVALID;
            m_info.lastNtStatus = static_cast<uint32_t>(STATUS_INVALID_ADDRESS);
            return STATUS_INVALID_ADDRESS;
        }

        // 1. Read user-staged stock yupik_ipa_fws.elf into non-paged pool.
        //    When the default path is used (no explicit registry override), fall back to the
        //    legacy ProgramData path if the primary firmware path/file is not found.
        m_info.fwStep = EPIIPA_FW_STEP_FILE_READ;
        PUCHAR elfBuf = nullptr;
        uint32_t elfSize = 0U;
        NTSTATUS st = ReadFirmwareFile(fwPath, &elfBuf, &elfSize);
        if (!NT_SUCCESS(st) && IsNotFoundStatus(st) && IsDefaultFirmwarePath(fwPath)) {
            st = ReadFirmwareFile(kActiveIpaSocProfile.legacyFwPath, &elfBuf, &elfSize);
        }
        if (!NT_SUCCESS(st) || !elfBuf) {
            m_info.state = EPIIPA_FW_FILE_ERROR;
            m_info.lastNtStatus = static_cast<uint32_t>(st);
            return st;
        }
        m_info.fileSize = elfSize;

        // 2. Strictly validate ELF32 header, MDT metadata, and PT_LOAD segments.
        m_info.fwStep = EPIIPA_FW_STEP_ELF_PARSE;
        ParsedIpaElf parsed{};
        const ElfStatus elfSt = ParseIpaElf32(elfBuf, elfSize, carveoutSize, parsed);
        if (elfSt != ElfStatus::Ok) {
            ExFreePoolWithTag(elfBuf, kFwPoolTag);
            m_info.state = EPIIPA_FW_ELF_INVALID;
            m_info.lastNtStatus = static_cast<uint32_t>(STATUS_INVALID_IMAGE_FORMAT);
            m_info.lastSmcRawStatus = static_cast<uint32_t>(elfSt);
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        m_info.mdtBytes      = parsed.mdt_bytes;
        m_info.loadSegCount  = parsed.load_seg_count;
        m_info.totalLoadSpan = parsed.total_load_span;

        // 3. Open QcTrEE PassThroughService & query service versions (0x00560000).
        m_info.fwStep = EPIIPA_FW_STEP_TREE_OPEN;
        EnsureTreeTargets();
        if (m_ptOpen) outFlags |= EPIIPA_FLAG_TREE_PT_OPEN;
        if (m_msOpen) outFlags |= EPIIPA_FLAG_TREE_MS_OPEN;
        if (!m_ptOpen || !m_ptTarget) {
            ExFreePoolWithTag(elfBuf, kFwPoolTag);
            m_info.state = EPIIPA_FW_TREE_UNAVAILABLE;
            m_info.lastNtStatus = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
            return STATUS_DEVICE_NOT_READY;
        }
        m_info.fwStep = EPIIPA_FW_STEP_TREE_QUERY;
        QueryTreeServiceInfo();

        // 4. Primary carveout defaults to 0x8B100000 (qcpilEXT7325.inf). If caller explicitly
        //    overrode to another address and allowed fallback, fall back to 0x8B100000 on MEM_SETUP failure.
        st = TryPasSequence(elfBuf, parsed, primaryAddr, carveoutSize, allowDhms);
        if (!NT_SUCCESS(st) && allowFallback && m_info.state == EPIIPA_FW_MEMSETUP_FAILED &&
            primaryAddr != kActiveIpaSocProfile.fwCarveoutPilc &&
            IsValidFwCarveout(kActiveIpaSocProfile.fwCarveoutPilc, carveoutSize, false)) {
            st = TryPasSequence(elfBuf, parsed, kActiveIpaSocProfile.fwCarveoutPilc, carveoutSize, false);
            if (NT_SUCCESS(st)) {
                m_info.loadPhysAddr = kActiveIpaSocProfile.fwCarveoutPilc;
                outFlags |= EPIIPA_FLAG_FW_USED_FALLBACK;
            }
        }

        ExFreePoolWithTag(elfBuf, kFwPoolTag);
        return st;
    }

private:
    struct MdtAlloc {
        PVOID    Va;
        uint64_t Pa;
        uint32_t AllocSize;
        uint32_t Cookie;
        BOOLEAN  FromMemShare;
    };

    static NTSTATUS OpenTreeService(WDFDEVICE device, const GUID* svcGuid, WDFIOTARGET* outTarget) noexcept {
        *outTarget = nullptr;
        PZZWSTR links = nullptr;
        NTSTATUS st = IoGetDeviceInterfaces(svcGuid, nullptr, 0, &links);
        if (!NT_SUCCESS(st)) return st;
        if (!links || links[0] == L'\0') {
            if (links) ExFreePool(links);
            return STATUS_DEVICE_NOT_READY;
        }
        UNICODE_STRING symName{};
        RtlInitUnicodeString(&symName, links);
        WDFIOTARGET target = nullptr;
        st = WdfIoTargetCreate(device, WDF_NO_OBJECT_ATTRIBUTES, &target);
        if (NT_SUCCESS(st)) {
            WDF_IO_TARGET_OPEN_PARAMS openParams{};
            WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &symName, GENERIC_READ | GENERIC_WRITE);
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

    void EnsureTreeTargets() noexcept {
        if (!m_device) return;
        if (!m_ptOpen && NT_SUCCESS(OpenTreeService(m_device, &kGuidQcTreePassThroughService, &m_ptTarget))) {
            m_ptOpen = TRUE;
            QueryTreeServiceInfo();
        }
        if (!m_msOpen && NT_SUCCESS(OpenTreeService(m_device, &kGuidQcTreeMemShareService, &m_msTarget))) {
            m_msOpen = TRUE;
        }
    }

    // Matches qcipa7325.sys TreeQueryPassThroughServiceInfo (IOCTL 0x00560000, 12-byte response).
    void QueryTreeServiceInfo() noexcept {
        if (!m_ptOpen || !m_ptTarget || m_svcInfoQueried) return;
        QCTREE_SERVICE_INFO svcInfo{};
        WDF_MEMORY_DESCRIPTOR outDesc{};
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &svcInfo, sizeof(svcInfo));
        ULONG_PTR retBytes = 0;
        const NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
            m_ptTarget, nullptr, IOCTL_TR_QUERY_SERVICE_INFO, nullptr, &outDesc, nullptr, &retBytes);
        if (NT_SUCCESS(st) && retBytes >= sizeof(svcInfo)) {
            m_info.treeInterfaceVer = svcInfo.InterfaceVersion;
            m_info.treeMajorVer     = svcInfo.ServiceMajorVersion;
            m_info.treeMinorVer     = svcInfo.ServiceMinorVersion;
            m_svcInfoQueried = TRUE;
        }
    }

    void CloseTreeTargets() noexcept {
        if (m_ptTarget) {
            WdfIoTargetClose(m_ptTarget);
            WdfObjectDelete(m_ptTarget);
            m_ptTarget = nullptr;
            m_ptOpen = FALSE;
            m_svcInfoQueried = FALSE;
        }
        if (m_msTarget) {
            WdfIoTargetClose(m_msTarget);
            WdfObjectDelete(m_msTarget);
            m_msTarget = nullptr;
            m_msOpen = FALSE;
        }
    }

    NTSTATUS TreeExec(WDFIOTARGET target, ULONG funcCode, PVOID inBuf, ULONG64 inSize,
                      PVOID outBuf, ULONG64 outSize, ULONG64* bytesWrittenOut) noexcept {
        if (!target) return STATUS_DEVICE_NOT_READY;
        QCTREE_TR_SERVICE_REQUEST req{};
        QCTREE_TR_SERVICE_RESPONSE rsp{};
        req.InterfaceVersion    = m_info.treeInterfaceVer;
        req.ServiceMajorVersion = m_info.treeMajorVer;
        req.ServiceMinorVersion = m_info.treeMinorVer;
        req.FunctionCode        = funcCode;
        req.InputBuffer         = inBuf;
        req.InputBufferSize     = inSize;
        req.OutputBuffer        = outBuf;
        req.OutputBufferSize    = outSize;

        WDF_MEMORY_DESCRIPTOR inDesc{};
        WDF_MEMORY_DESCRIPTOR outDesc{};
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &req, sizeof(req));
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &rsp, sizeof(rsp));

        ULONG_PTR retBytes = 0;
        const NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
            target, nullptr, IOCTL_TR_EXECUTE_FUNCTION, &inDesc, &outDesc, nullptr, &retBytes);
        if (NT_SUCCESS(st) && bytesWrittenOut) {
            *bytesWrittenOut = rsp.BytesWritten;
        }
        return st;
    }

    NTSTATUS SendSipSmc(PasSmcCall& smc, uint32_t* outRawStatus) noexcept {
        *outRawStatus = 0U;
        if (!m_ptOpen || !m_ptTarget) {
            *outRawStatus = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
            return STATUS_DEVICE_NOT_READY;
        }
        QCTREE_SIP_OUT sipOut{};
        ULONG64 written = 0ULL;
        const NTSTATUS st = TreeExec(m_ptTarget, kQcTreePassThroughSipSyscall,
                                     &smc, sizeof(smc), &sipOut, sizeof(sipOut), &written);
        if (!NT_SUCCESS(st)) {
            *outRawStatus = static_cast<uint32_t>(st);
            return st;
        }
        if (written == 0ULL || sipOut.Results[0] != 1ULL) {
            *outRawStatus = (sipOut.Results[1] != 0ULL)
                ? static_cast<uint32_t>(sipOut.Results[1])
                : (sipOut.Results[0] != 0ULL)
                    ? static_cast<uint32_t>(sipOut.Results[0])
                    : static_cast<uint32_t>(STATUS_TRUST_FAILURE);
            return STATUS_TRUST_FAILURE;
        }
        return STATUS_SUCCESS;
    }

    NTSTATUS AllocContigBuffer(uint32_t bytes, MdtAlloc& out) noexcept {
        memset(&out, 0, sizeof(out));
        const uint32_t aligned = (bytes + (kPageSize - 1U)) & ~(kPageSize - 1U);
        if (aligned == 0U || aligned > kActiveIpaSocProfile.fwContigAllocSize) {
            return STATUS_INVALID_PARAMETER;
        }
        // Binary-verified against qcipa7325.sys (0x14000F1DC..0x14000F2E8):
        // allocates < 4 GiB contiguous HLOS RAM (512 KiB boundary). Uses MmWriteCombined
        // (ARM64 Normal Non-Cacheable) so unaligned memcpy is fault-free and coherent with TZ.
        PHYSICAL_ADDRESS low{}, high{}, boundary{};
        high.QuadPart     = static_cast<LONGLONG>(kMaxPhysAddr32);
        boundary.QuadPart = static_cast<LONGLONG>(kActiveIpaSocProfile.fwContigBoundary);
        PVOID va = MmAllocateContiguousMemorySpecifyCache(aligned, low, high, boundary, MmWriteCombined);
        if (!va) {
            boundary.QuadPart = 0LL;
            va = MmAllocateContiguousMemorySpecifyCache(aligned, low, high, boundary, MmWriteCombined);
        }
        if (!va) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        const uint64_t pa = static_cast<uint64_t>(MmGetPhysicalAddress(va).QuadPart);
        if (!IsPhysRangeBelow4GiB(pa, aligned)) {
            MmFreeContiguousMemorySpecifyCache(va, aligned, MmWriteCombined);
            return STATUS_INVALID_ADDRESS;
        }
        out.Va = va;
        out.Pa = pa;
        out.AllocSize = aligned;
        out.FromMemShare = FALSE;
        return STATUS_SUCCESS;
    }

    void FreeContigBuffer(MdtAlloc& alloc) noexcept {
        if (!alloc.Va) return;
        MmFreeContiguousMemorySpecifyCache(alloc.Va, alloc.AllocSize, MmWriteCombined);
        memset(&alloc, 0, sizeof(alloc));
    }

    NTSTATUS TryPasSequence(const uint8_t* elfBuf, const ParsedIpaElf& parsed,
                            uint64_t loadAddr, uint32_t carveoutSize, bool allowDhms) noexcept {
        UNREFERENCED_PARAMETER(loadAddr);
        UNREFERENCED_PARAMETER(carveoutSize);
        UNREFERENCED_PARAMETER(allowDhms);

        // Binary-verified qcipa7325.sys (0x14000F138 + 0x14000E948) sequence:
        // NEVER maps qcpil.sys's PGCM carveout (0x8B100000). Instead allocates two 0x63000-byte
        // < 4 GiB contiguous HLOS RAM buffers (MDT + PT_LOAD image), copies both BEFORE SMCs,
        // and runs PAS_INIT_IMAGE -> PAS_MEM_SETUP -> PAS_AUTH_AND_RESET -> PAS_SHUTDOWN.
        m_info.fwStep = EPIIPA_FW_STEP_MDT_ALLOC;
        MdtAlloc mdt{};
        NTSTATUS st = AllocContigBuffer(kActiveIpaSocProfile.fwContigAllocSize, mdt);
        if (NT_SUCCESS(st) && !mdt.Va) st = STATUS_INSUFFICIENT_RESOURCES;
        if (!NT_SUCCESS(st)) {
            m_info.state = EPIIPA_FW_INIT_FAILED;
            m_info.lastNtStatus = static_cast<uint32_t>(st);
            return st;
        }
        m_info.mdtPhysAddr = mdt.Pa;

        m_info.fwStep = EPIIPA_FW_STEP_CARVEOUT_MAP;
        MdtAlloc img{};
        st = AllocContigBuffer(kActiveIpaSocProfile.fwContigAllocSize, img);
        if (NT_SUCCESS(st) && !img.Va) st = STATUS_INSUFFICIENT_RESOURCES;
        if (!NT_SUCCESS(st)) {
            FreeContigBuffer(mdt);
            m_info.state = EPIIPA_FW_CARVEOUT_INVALID;
            m_info.lastNtStatus = static_cast<uint32_t>(st);
            return st;
        }
        const uint32_t memSetupSize = (parsed.total_load_span > 0U)
            ? ((parsed.total_load_span + (kPageSize - 1U)) & ~(kPageSize - 1U))
            : kPageSize;
        m_info.loadPhysAddr = img.Pa;
        m_info.carveoutSize = memSetupSize;

        RtlZeroMemory(mdt.Va, mdt.AllocSize);
        RtlZeroMemory(img.Va, img.AllocSize);
        if (!BuildIpaMdtBuffer(elfBuf, parsed, static_cast<uint8_t*>(mdt.Va), mdt.AllocSize) ||
            !CopyIpaLoadSegments(elfBuf, parsed, static_cast<uint8_t*>(img.Va), img.AllocSize)) {
            FreeContigBuffer(img);
            FreeContigBuffer(mdt);
            m_info.state = EPIIPA_FW_ELF_INVALID;
            m_info.lastNtStatus = static_cast<uint32_t>(STATUS_INVALID_IMAGE_FORMAT);
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        KeMemoryBarrier();
        KeInvalidateRangeAllCaches(mdt.Va, mdt.AllocSize);
        KeInvalidateRangeAllCaches(img.Va, img.AllocSize);

        // Step 1: QCOM_SCM_PIL_PAS_INIT_IMAGE (0x02000201, ParamId 0x82)
        m_info.fwStep = EPIIPA_FW_STEP_PAS_INIT_IMAGE;
        PasSmcCall smc{};
        if (!BuildPasInitImageSmc(kActiveIpaSocProfile.pasId, mdt.Pa, smc)) {
            FreeContigBuffer(img);
            FreeContigBuffer(mdt);
            m_info.state = EPIIPA_FW_INIT_FAILED;
            m_info.lastNtStatus = static_cast<uint32_t>(STATUS_INVALID_PARAMETER);
            return STATUS_INVALID_PARAMETER;
        }
        uint32_t raw = 0U;
        st = SendSipSmc(smc, &raw);
        m_info.lastSmcRawStatus = raw;
        if (!NT_SUCCESS(st)) {
            FreeContigBuffer(img);
            FreeContigBuffer(mdt);
            m_info.state = EPIIPA_FW_INIT_FAILED;
            m_info.lastNtStatus = static_cast<uint32_t>(st);
            return st;
        }

        // Step 2: QCOM_SCM_PIL_PAS_MEM_SETUP (0x02000202, ParamId 0x03) using HLOS img.Pa
        m_info.fwStep = EPIIPA_FW_STEP_PAS_MEM_SETUP;
        if (!BuildPasMemSetupHlosSmc(kActiveIpaSocProfile.pasId, img.Pa, memSetupSize, smc)) {
            FreeContigBuffer(img);
            FreeContigBuffer(mdt);
            m_info.state = EPIIPA_FW_CARVEOUT_INVALID;
            m_info.lastNtStatus = static_cast<uint32_t>(STATUS_INVALID_ADDRESS);
            return STATUS_INVALID_ADDRESS;
        }
        st = SendSipSmc(smc, &raw);
        m_info.lastSmcRawStatus = raw;
        if (!NT_SUCCESS(st)) {
            FreeContigBuffer(img);
            FreeContigBuffer(mdt);
            m_info.state = EPIIPA_FW_MEMSETUP_FAILED;
            m_info.lastNtStatus = static_cast<uint32_t>(st);
            return st;
        }

        // Step 3: QCOM_SCM_PIL_PAS_AUTH_AND_RESET (0x02000205, ParamId 0x01)
        m_info.fwStep = EPIIPA_FW_STEP_PAS_AUTH_RESET;
        BuildPasAuthResetSmc(kActiveIpaSocProfile.pasId, smc);
        st = SendSipSmc(smc, &raw);
        m_info.lastSmcRawStatus = raw;
        if (!NT_SUCCESS(st)) {
            // Best-effort PAS_SHUTDOWN to release any TZ lock before freeing img.
            PasSmcCall sd{};
            BuildPasShutdownSmc(kActiveIpaSocProfile.pasId, sd);
            uint32_t sdRaw = 0U;
            if (NT_SUCCESS(SendSipSmc(sd, &sdRaw))) {
                FreeContigBuffer(img);
            }
            FreeContigBuffer(mdt);
            m_info.state = EPIIPA_FW_AUTH_FAILED;
            m_info.lastNtStatus = static_cast<uint32_t>(st);
            return st;
        }

        // Step 4: QCOM_SCM_PIL_PAS_SHUTDOWN (0x02000206, ParamId 0x01) — matches qcipa7325.sys
        // 0x14000E9A8! TZ has already copied verified FW into IPA internal SRAM; shutdown
        // releases TZ protection on HLOS img.Pa so we can safely free it (fail-closed leak guard).
        BuildPasShutdownSmc(kActiveIpaSocProfile.pasId, smc);
        uint32_t sdRaw = 0U;
        const NTSTATUS sdSt = SendSipSmc(smc, &sdRaw);
        if (NT_SUCCESS(sdSt)) {
            FreeContigBuffer(img);
        }
        FreeContigBuffer(mdt);

        m_info.fwStep = EPIIPA_FW_STEP_DONE;
        m_info.state = EPIIPA_FW_AUTHENTICATED;
        m_info.lastNtStatus = static_cast<uint32_t>(STATUS_SUCCESS);
        return STATUS_SUCCESS;
    }

    static bool IsNotFoundStatus(NTSTATUS st) noexcept {
        return st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND;
    }

    static bool IsDefaultFirmwarePath(PCWSTR path) noexcept {
        if (!path || path[0] == L'\0') return true;
        UNICODE_STRING uPath{};
        UNICODE_STRING uDefault{};
        RtlInitUnicodeString(&uPath, path);
        RtlInitUnicodeString(&uDefault, kActiveIpaSocProfile.primaryFwPath);
        return RtlEqualUnicodeString(&uPath, &uDefault, TRUE) != FALSE;
    }

    static NTSTATUS ReadFirmwareFile(PCWSTR path, PUCHAR* outBuf, uint32_t* outSize) noexcept {
        *outBuf = nullptr;
        *outSize = 0U;

        UNICODE_STRING uPath{};
        RtlInitUnicodeString(&uPath, path);
        OBJECT_ATTRIBUTES oa{};
        InitializeObjectAttributes(&oa, &uPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);

        HANDLE hFile = nullptr;
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = ZwCreateFile(&hFile, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, nullptr,
                                   FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
                                   FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
        if (!NT_SUCCESS(st)) {
            return st;
        }

        FILE_STANDARD_INFORMATION fsi{};
        st = ZwQueryInformationFile(hFile, &iosb, &fsi, sizeof(fsi), FileStandardInformation);
        if (!NT_SUCCESS(st) || fsi.EndOfFile.QuadPart <= 0 || fsi.EndOfFile.QuadPart > kMaxFwFileSize) {
            ZwClose(hFile);
            return NT_SUCCESS(st) ? STATUS_INVALID_IMAGE_FORMAT : st;
        }

        const uint32_t fileLen = static_cast<uint32_t>(fsi.EndOfFile.QuadPart);
        PUCHAR buf = static_cast<PUCHAR>(ExAllocatePool2(POOL_FLAG_NON_PAGED, fileLen, kFwPoolTag));
        if (!buf) {
            ZwClose(hFile);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        LARGE_INTEGER byteOff{};
        st = ZwReadFile(hFile, nullptr, nullptr, nullptr, &iosb, buf, fileLen, &byteOff, nullptr);
        ZwClose(hFile);
        if (!NT_SUCCESS(st) || iosb.Information != fileLen) {
            ExFreePoolWithTag(buf, kFwPoolTag);
            return NT_SUCCESS(st) ? STATUS_END_OF_FILE : st;
        }

        *outBuf = buf;
        *outSize = fileLen;
        return STATUS_SUCCESS;
    }

    WDFDEVICE      m_device   = nullptr;
    WDFIOTARGET    m_ptTarget = nullptr;
    WDFIOTARGET    m_msTarget = nullptr;
    BOOLEAN        m_ptOpen         = FALSE;
    BOOLEAN        m_msOpen         = FALSE;
    BOOLEAN        m_svcInfoQueried = FALSE;
    EPIIPA_FW_INFO m_info{};
};

}  // namespace epi::modem::ipa_drv
