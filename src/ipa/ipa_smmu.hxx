// SPDX-License-Identifier: MIT
// Read-only qcsmmu7325 MMUI interface query & APPS SMMU-500 SID 0x480..0x484 audit helper.
// Never writes to any SMMU register. Layout of MMUI verified against spacewar-camera
// (epicam/src/driver/smmu_client.hxx) and live qcsmmu7325.sys.
#pragma once

#include <ntddk.h>
#include <stdint.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"
#include "../common/ipa_hw_v4_11.hxx"

namespace epi::modem::ipa_drv {

using namespace epi::modem::ipa;

// Class & interface GUIDs exposed by qcsmmu7325.sys (MMUI).
static const GUID kSmmuClassGuid = {
    0x36079AE4U, 0x78E8U, 0x452DU, {0xAFU, 0x50U, 0x0CU, 0xFFU, 0x78U, 0xB2U, 0xF1U, 0xCAU}};
static const GUID kSmmuMmuiGuid = {
    0xB7DDB2A6U, 0x7C10U, 0x4129U, {0x81U, 0xCCU, 0x4BU, 0xC5U, 0x2BU, 0x48U, 0xEDU, 0x95U}};

constexpr USHORT   kMmuiSize      = 0x190U;
constexpr USHORT   kMmuiVersion   = 0U;
constexpr USHORT   kMmuiSizeV2    = 0x1A0U;
constexpr USHORT   kMmuiVersionV2 = 2U;
constexpr ULONG    kMmuiTag       = 0x49554D4DU;  // 'MMUI'

struct MmuiBankRecord {
    UCHAR Bank;
    PVOID Handle;
    ULONG Flags;
};

struct MmuiBankList {
    ULONG64        Count;
    MmuiBankRecord Record[EPIIPA_MMUI_MAX_RECORDS];
};

static_assert(sizeof(MmuiBankRecord) == 0x18U, "qcsmmu BankRecord size");
static_assert(sizeof(MmuiBankList) == 0x128U, "qcsmmu BankList size");

struct MmuiInterface {
    USHORT   Size;
    USHORT   Version;
    PVOID    Context;
    VOID     (*Reference)(PVOID Context);
    VOID     (*Dereference)(PVOID Context);
    ULONG    Tag;
    NTSTATUS (*SetState)(PVOID Context, BOOLEAN On);
    NTSTATUS (*GetContextBankConfig)(PVOID Context, ULONG Client, MmuiBankList* Out);
    PVOID    Unused38[3];
    PVOID    (*VcmCreate)(ULONG64 Start, ULONG64 Size, ULONG Flags);
    NTSTATUS (*VcmFree)(PVOID Vcm);
    PVOID    (*VcmReserve)(PVOID Vcm, ULONG64 Size, ULONG Flags);
    PVOID    Unused68[2];
    NTSTATUS (*VcmUnreserve)(PVOID Reservation);
    PVOID    Unused80[2];
    NTSTATUS (*VcmBack)(PVOID Reservation, PMDL Mdl);
    NTSTATUS (*VcmUnBack)(PVOID Reservation);
    PVOID    (*VcmAssoc)(PVOID Vcm, PVOID Bank, ULONG Flags);
    NTSTATUS (*VcmDisassoc)(PVOID Association);
    NTSTATUS (*VcmActivate)(PVOID Association);
    NTSTATUS (*VcmDeactivate)(PVOID Association);
    ULONG64  (*VcmGetDevAddr)(PVOID Reservation);
    PVOID    UnusedC8[23];
    BOOLEAN  (*IsIommu)(VOID);
    PVOID    Unused188;
};

static_assert(sizeof(MmuiInterface) == kMmuiSize, "qcsmmu MMUI size");
static_assert(offsetof(MmuiInterface, GetContextBankConfig) == 0x30U, "GetContextBankConfig offset");
static_assert(offsetof(MmuiInterface, IsIommu) == 0x180U, "IsIommu offset");

// Version 2 extension verified against qcsmmu7325.sys (0x140007CD4) & qcipa7325.sys (0x14002012C / 0x14001EDD0).
// qcipa7325.sys calls SetStateEx(Context, On, 0x0B) at MMUI+0x198 (wrapper+0x1C0).
struct MmuiInterfaceV2 {
    MmuiInterface Base;
    PVOID         Reserved190;
    NTSTATUS      (*SetStateEx)(PVOID Context, BOOLEAN On, ULONG ClientId);
};

static_assert(sizeof(MmuiInterfaceV2) == kMmuiSizeV2, "qcsmmu MMUI v2 size");
static_assert(offsetof(MmuiInterfaceV2, SetStateEx) == 0x198U, "SetStateEx offset");

inline ULONG SmmuRead32(PUCHAR base, uint32_t offset) noexcept {
    if (offset > kActiveIpaSocProfile.appsSmmuSize - sizeof(ULONG)) {
        return 0xFFFFFFFFUL;
    }
    return READ_REGISTER_ULONG(reinterpret_cast<volatile ULONG*>(base + offset));
}

inline NTSTATUS QueryMmuiInterfaceVersion(PDEVICE_OBJECT device, USHORT version, USHORT size, PVOID out) noexcept {
    KEVENT done{};
    IO_STATUS_BLOCK iosb{};
    KeInitializeEvent(&done, NotificationEvent, FALSE);
    PIRP irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, device, nullptr, 0, nullptr, &done, &iosb);
    if (!irp) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
    PIO_STACK_LOCATION next = IoGetNextIrpStackLocation(irp);
    next->MajorFunction = IRP_MJ_PNP;
    next->MinorFunction = IRP_MN_QUERY_INTERFACE;
    next->Parameters.QueryInterface.InterfaceType = &kSmmuMmuiGuid;
    next->Parameters.QueryInterface.Size = size;
    next->Parameters.QueryInterface.Version = version;
    next->Parameters.QueryInterface.Interface = reinterpret_cast<PINTERFACE>(out);
    next->Parameters.QueryInterface.InterfaceSpecificData = nullptr;
    NTSTATUS st = IoCallDriver(device, irp);
    if (st == STATUS_PENDING) {
        (void)KeWaitForSingleObject(&done, Executive, KernelMode, FALSE, nullptr);
        st = iosb.Status;
    }
    return st;
}

inline NTSTATUS QueryMmuiInterface(PDEVICE_OBJECT device, MmuiInterface* out) noexcept {
    return QueryMmuiInterfaceVersion(device, kMmuiVersion, kMmuiSize, out);
}

// Queries qcsmmu7325 MMUI provider metadata (read-only; never powers on or alters any CB).
// Calls GetContextBankConfig ONLY when clientId != 0xFFFFFFFF (explicit registry opt-in).
inline void ProbeMmuiProvider(ULONG clientId, EPIIPA_SMMU_INFO& outInfo, uint32_t& outFlags) noexcept {
    outInfo.mmuiClientId = clientId;
    PZZWSTR links = nullptr;
    NTSTATUS st = IoGetDeviceInterfaces(&kSmmuClassGuid, nullptr, 0, &links);
    if (!NT_SUCCESS(st)) {
        outInfo.mmuiStatus = static_cast<uint32_t>(st);
        return;
    }
    if (!links || links[0] == L'\0') {
        if (links) ExFreePool(links);
        outInfo.mmuiStatus = static_cast<uint32_t>(STATUS_NOT_FOUND);
        return;
    }

    UNICODE_STRING symName{};
    RtlInitUnicodeString(&symName, links);
    PFILE_OBJECT fileObj = nullptr;
    PDEVICE_OBJECT devObj = nullptr;
    st = IoGetDeviceObjectPointer(&symName, FILE_READ_ATTRIBUTES, &fileObj, &devObj);
    ExFreePool(links);
    if (!NT_SUCCESS(st) || !devObj) {
        outInfo.mmuiStatus = static_cast<uint32_t>(st);
        return;
    }

    MmuiInterface iface{};
    st = QueryMmuiInterface(devObj, &iface);
    outInfo.mmuiStatus = static_cast<uint32_t>(st);
    if (NT_SUCCESS(st)) {
        outInfo.mmuiSize = iface.Size;
        outInfo.mmuiVersion = iface.Version;
        outInfo.mmuiTag = iface.Tag;
        if (iface.Size == kMmuiSize && iface.Version == kMmuiVersion && iface.Tag == kMmuiTag) {
            outFlags |= EPIIPA_FLAG_MMUI_PROVIDER_OPEN;
            if (iface.IsIommu && iface.IsIommu() != FALSE) {
                outFlags |= EPIIPA_FLAG_MMUI_IS_IOMMU;
            }
            if (clientId != 0xFFFFFFFFUL && iface.GetContextBankConfig != nullptr) {
                MmuiBankList list{};
                const NTSTATUS cbSt = iface.GetContextBankConfig(iface.Context, clientId, &list);
                outInfo.mmuiStatus = static_cast<uint32_t>(cbSt);
                if (NT_SUCCESS(cbSt)) {
                    const uint32_t cnt = (list.Count > EPIIPA_MMUI_MAX_RECORDS)
                        ? EPIIPA_MMUI_MAX_RECORDS
                        : static_cast<uint32_t>(list.Count);
                    outInfo.mmuiRecordCount = cnt;
                    for (uint32_t i = 0; i < cnt; ++i) {
                        outInfo.mmuiBanks[i] = static_cast<uint32_t>(list.Record[i].Bank);
                    }
                    outFlags |= EPIIPA_FLAG_MMUI_CONFIG_OK;
                }
            }
        }
        if (iface.Dereference) {
            iface.Dereference(iface.Context);
        }
    }

    if (fileObj) {
        ObDereferenceObject(fileObj);
    }
}

// Read-only hardware snapshot of APPS SMMU-500 (0x15000000) SMR/S2CR/CB state for SIDs 0x480..0x484.
// Never writes to the SMMU and unmaps immediately after reading.
inline void AuditAppsSmmuReadOnly(EPIIPA_SMMU_INFO& outInfo) noexcept {
    PHYSICAL_ADDRESS pa{};
    pa.QuadPart = static_cast<LONGLONG>(kActiveIpaSocProfile.appsSmmuPhysBase);
    PUCHAR base = static_cast<PUCHAR>(MmMapIoSpaceEx(pa, kActiveIpaSocProfile.appsSmmuSize, PAGE_READONLY | PAGE_NOCACHE));
    if (!base) {
        outInfo.verdict = EPIIPA_SMMU_MAP_FAILED;
        return;
    }

    const uint32_t idr0 = SmmuRead32(base, kSmmuIdr0Offset);
    const uint32_t idr1 = SmmuRead32(base, kSmmuIdr1Offset);
    const uint32_t cr0  = SmmuRead32(base, kSmmuCr0Offset);
    const uint32_t gfsr = SmmuRead32(base, kSmmuGfsrOffset);

    outInfo.idr0 = idr0;
    outInfo.idr1 = idr1;
    outInfo.cr0  = cr0;
    outInfo.gfsr = gfsr;

    if (idr0 == 0xFFFFFFFFU || idr1 == 0xFFFFFFFFU) {
        MmUnmapIoSpace(base, kActiveIpaSocProfile.appsSmmuSize);
        outInfo.verdict = EPIIPA_SMMU_MAP_FAILED;
        return;
    }

    const SmmuGeometry geom = DecodeSmmuGeometry(idr0, idr1);
    const bool extended = (cr0 & kSmmuCr0ExidEnable) != 0U;
    outInfo.streamCount = geom.stream_count;
    outInfo.bankCount   = geom.bank_count;

    for (uint32_t s = 0; s < EPIIPA_SMMU_SID_COUNT; ++s) {
        EPIIPA_SMMU_SID_INFO& info = outInfo.sids[s];
        memset(&info, 0, sizeof(info));
        info.sid      = kActiveIpaSocProfile.smmuSids[s];
        info.s2crType = 0xFFU;

        for (uint32_t i = 0; i < geom.stream_count; ++i) {
            const uint32_t smr  = SmmuRead32(base, kSmmuSmrBase + i * 4U);
            const uint32_t s2cr = SmmuRead32(base, kSmmuS2crBase + i * 4U);
            if (!SmrMatchesSid(smr, s2cr, extended, info.sid)) {
                continue;
            }
            ++info.matchCount;
            if (info.matchCount == 1U) {
                info.smr      = smr;
                info.s2cr     = s2cr;
                info.s2crType = (s2cr >> 16) & 0x3U;
                info.cbIndex  = s2cr & 0xFFU;
            }
        }

        if (info.matchCount == 1U && info.s2crType == 0U && info.cbIndex < geom.bank_count) {
            const uint32_t cbBase = geom.bank_base + info.cbIndex * geom.page_size;
            if (cbBase <= kActiveIpaSocProfile.appsSmmuSize && (kActiveIpaSocProfile.appsSmmuSize - cbBase) >= kPageSize) {
                info.cbar      = SmmuRead32(base, geom.page_size + info.cbIndex * 4U);
                info.sctlr     = SmmuRead32(base, cbBase + kSmmuCbSctlrOffset);
                info.ttbr0Low  = SmmuRead32(base, cbBase + kSmmuCbTtbr0Offset);
                info.ttbr0High = SmmuRead32(base, cbBase + kSmmuCbTtbr0Offset + 4U);
                info.tcr       = SmmuRead32(base, cbBase + kSmmuCbTcrOffset);
                info.fsr       = SmmuRead32(base, cbBase + kSmmuCbFsrOffset);
                info.stage     = DecodeBankStage(info.cbar, info.sctlr);
            }
        }
    }

    MmUnmapIoSpace(base, kActiveIpaSocProfile.appsSmmuSize);
    outInfo.verdict = ClassifyIpaApStream(cr0, outInfo.sids[0]);
}

}  // namespace epi::modem::ipa_drv
