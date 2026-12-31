// SPDX-License-Identifier: MIT
// Non-paged (resident), zero-FP PoFx + qcpep7325.sys AeoB + qcsmmu7325.sys MMUI power manager
// for EpiIpa.sys (ACPI\QCOM0A6A, \_SB.IPA).
//
// Binary-verified 1:1 against woa-kodiak qcipa7325.sys, ipa_resources.bin, qcpep7325.sys, qcsmmu7325.sys:
//   - qcpep7325.sys device interface: {55BECA03-BA2C-4FBC-9EFC-EE8ECA56F0C7}
//   - qcpep7325.sys query interface:  {09195DAE-6BD7-4A9C-8F3B-C835873D4DAE}, Size=0x30, Version=2
//     Method at +0x20: NTSTATUS (*RegisterResources)(PVOID AeobBuffer, ULONG OutInfo[2])
//   - PoFxRegisterDevice(WdfDeviceWdmGetPhysicalDevice(dev), &PO_FX_DEVICE_V1, &poHandle):
//     ComponentCount=1, Component 0 IdleStateCount=2 (F0 active, F1 idle), DeepestWakeableIdleState=1,
//     TransitionLatency=0, ResidencyRequirement=0, NominalPower=PO_FX_UNKNOWN_POWER
//   - PoFxRegisterComponentPerfStates(poHandle, 0, 0, PerfStateCb, &perfInfo, nullptr):
//     PerfStateSetsCount=1, Name=L"IPA_PC_STATE_SET", Unit=Other(0), Type=Discrete(0),
//     Discrete.Count=2, Values={0, 1} (/ipa/pc = 0 power-collapse disabled, 1 enabled)
//   - Activation order (qcipa7325.sys 0x1400185DC):
//     1) MMUI SetStateEx(ctx, TRUE, 0x0B) [v2; fallback v0 SetState(ctx, TRUE)]
//     2) PoFxActivateComponent(poHandle, 0, PO_FX_FLAG_BLOCKING)
//     3) Optional PoFxIssueComponentPerfStateChange (default P0 = /ipa/pc 0)
//   - All PoFx callbacks are strictly non-paged (default .text), <= DISPATCH_LEVEL safe,
//     never touch WDFWAITLOCK/pageable memory/FP, and properly pair PoFxComplete* / PoFxReportDevicePoweredOn.
#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <stdint.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"
#include "../common/ipa_hw_v4_11.hxx"
#include "ipa_smmu.hxx"

namespace epi::modem::ipa_drv {

using namespace epi::modem::ipa;

// {55BECA03-BA2C-4FBC-9EFC-EE8ECA56F0C7} — qcpep7325.sys device interface class (0x1400743F0)
static const GUID kGuidQcPepDevInterface = {
    0x55BECA03U, 0xBA2CU, 0x4FBCU, {0x9EU, 0xFCU, 0xEEU, 0x8EU, 0xCAU, 0x56U, 0xF0U, 0xC7U}};

// {09195DAE-6BD7-4A9C-8F3B-C835873D4DAE} — qcpep7325.sys query interface v2 (0x140074400)
static const GUID kGuidQcPepResourceInterface = {
    0x09195DAEU, 0x6BD7U, 0x4A9CU, {0x8FU, 0x3BU, 0xC8U, 0x35U, 0x87U, 0x3DU, 0x4DU, 0xAEU}};

constexpr USHORT   kQcPepIfaceSize      = 0x30U;
constexpr USHORT   kQcPepIfaceVersion   = 2U;
constexpr ULONG    kPoFxPoolTag         = 'pApI';
constexpr LONGLONG kPoFxWaitTimeout100ns = -20000000LL;  // 2 seconds relative (never hang boot/IOCTL)

typedef NTSTATUS (*PFN_QCPEP_REGISTER_RESOURCES)(_In_ PVOID AeobBuffer, _Out_writes_(2) ULONG OutInfo[2]);
typedef NTSTATUS (*PFN_QCPEP_RESERVED28)(_In_ PVOID Arg0, _In_ PVOID Arg1);

struct QC_PEP_RESOURCE_INTERFACE {
    INTERFACE                    Header;            // +0x00 (0x20 bytes on ARM64)
    PFN_QCPEP_REGISTER_RESOURCES RegisterResources; // +0x20 (qcpep7325 0x140021150)
    PFN_QCPEP_RESERVED28         Reserved28;        // +0x28 (qcpep7325 0x140021580)
};

static_assert(sizeof(QC_PEP_RESOURCE_INTERFACE) == kQcPepIfaceSize, "QC_PEP_RESOURCE_INTERFACE size");
static_assert(offsetof(QC_PEP_RESOURCE_INTERFACE, RegisterResources) == 0x20U, "RegisterResources offset");
static_assert(sizeof(PO_FX_COMPONENT_IDLE_STATE) == 0x18U, "PO_FX_COMPONENT_IDLE_STATE ABI");
static_assert(sizeof(PO_FX_PERF_STATE) == 0x10U, "PO_FX_PERF_STATE ABI");
static_assert(sizeof(PO_FX_DEVICE_V1) == 0x60U, "PO_FX_DEVICE_V1 ABI (matches qcipa7325.sys)");
static_assert(sizeof(PO_FX_COMPONENT_PERF_INFO) == 0x38U, "PO_FX_COMPONENT_PERF_INFO ABI (matches qcipa7325.sys)");

class IpaPoFxManager {
public:
    // Must reside inside non-paged DEVICE_CONTEXT for the entire PoFx lifetime.
    void Init() noexcept {
        RtlZeroMemory(this, sizeof(*this));
        KeInitializeSpinLock(&m_lock);
        KeInitializeEvent(&m_activeEvt, NotificationEvent, FALSE);
        KeInitializeEvent(&m_idleEvt, NotificationEvent, FALSE);
        KeInitializeEvent(&m_perfEvt, NotificationEvent, FALSE);
        KeInitializeEvent(&m_pwrCtrlEvt, NotificationEvent, FALSE);
        m_info.compCount   = kIpaPoFxComponentCount;
        m_info.mmuiVersion = 0xFFFFFFFFU;
        m_info.registerSt  = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
        m_info.perfRegSt   = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
        m_info.perfSetSt   = static_cast<uint32_t>(STATUS_SUCCESS);
        m_info.pepResSt    = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
        m_info.mmuiSetStateSt = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
    }

    // Registers AeoB resources with qcpep7325.sys, PoFx device (1 comp, 2 F-states),
    // and perf state set (L"IPA_PC_STATE_SET", discrete {0, 1}), then starts PoFx.
    // Does NOT call PoFxActivateComponent or MMUI->SetState(TRUE) so BringUpMode=0 boot
    // stays passive/non-intrusive until explicitly voted ON or needed by IOCTL.
    // Strictly PASSIVE_LEVEL.
    NTSTATUS Register(_In_ WDFDEVICE device, _In_opt_ PCWSTR pepResPath, uint32_t& outFlags) noexcept {
        if (m_info.registered && m_info.started) {
            SyncFlags(outFlags);
            return STATUS_SUCCESS;
        }
        m_device = device;

        // 1. Push AeoB v1 resource table for \_SB.IPA to qcpep7325.sys (best-effort; report status).
        if (!m_pepResSent) {
            const NTSTATUS pepSt = SendPepResources(pepResPath);
            m_info.pepResSt = static_cast<uint32_t>(pepSt);
            if (NT_SUCCESS(pepSt)) {
                m_pepResSent = TRUE;
                outFlags |= EPIIPA_FLAG_PEP_RES_SENT;
            }
        }

        // 2. Open qcsmmu7325.sys MMUI v2 (fallback v0) for later SetStateEx(TRUE/FALSE, 0xB) on vote.
        EnsureMmuiOpen();

        // 3. Register with Windows PoFx framework (matching qcipa7325.sys 0x140019C90).
        if (!m_info.registered) {
            PDEVICE_OBJECT pdo = WdfDeviceWdmGetPhysicalDevice(device);
            if (!pdo) {
                m_info.registerSt = static_cast<uint32_t>(STATUS_INVALID_DEVICE_STATE);
                SyncFlags(outFlags);
                return STATUS_INVALID_DEVICE_STATE;
            }

            RtlZeroMemory(m_idleStates, sizeof(m_idleStates));
            for (ULONG i = 0; i < kIpaPoFxIdleStateCount; ++i) {
                m_idleStates[i].TransitionLatency    = 0ULL;
                m_idleStates[i].ResidencyRequirement = 0ULL;
                m_idleStates[i].NominalPower         = PO_FX_UNKNOWN_POWER;
            }

            RtlZeroMemory(&m_poFxDev, sizeof(m_poFxDev));
            m_poFxDev.Version                          = PO_FX_VERSION_V1;
            m_poFxDev.ComponentCount                   = kIpaPoFxComponentCount;
            m_poFxDev.ComponentActiveConditionCallback = OnComponentActiveCondition;
            m_poFxDev.ComponentIdleConditionCallback   = OnComponentIdleCondition;
            m_poFxDev.ComponentIdleStateCallback       = OnComponentIdleState;
            m_poFxDev.DevicePowerRequiredCallback      = OnDevicePowerRequired;
            m_poFxDev.DevicePowerNotRequiredCallback   = OnDevicePowerNotRequired;
            m_poFxDev.PowerControlCallback             = OnPowerControl;
            m_poFxDev.DeviceContext                    = this;
            // Components[0].Id left GUID_NULL (matches qcipa7325.sys BSS template at 0x1400791E0).
            m_poFxDev.Components[0].IdleStateCount           = kIpaPoFxIdleStateCount;
            m_poFxDev.Components[0].DeepestWakeableIdleState = 1UL;
            m_poFxDev.Components[0].IdleStates               = m_idleStates;

            const NTSTATUS regSt = PoFxRegisterDevice(
                pdo,
                reinterpret_cast<PPO_FX_DEVICE>(&m_poFxDev),
                &m_poHandle);
            m_info.registerSt = static_cast<uint32_t>(regSt);
            if (!NT_SUCCESS(regSt) || !m_poHandle) {
                SyncFlags(outFlags);
                return regSt;
            }
            m_info.registered = 1U;
            m_info.compCount  = kIpaPoFxComponentCount;

            // 4. Register L"IPA_PC_STATE_SET" discrete perf states {0, 1} on Component 0.
            static const WCHAR kPerfSetLiteral[] = L"IPA_PC_STATE_SET";
            RtlCopyMemory(m_perfSetNameBuf, kPerfSetLiteral, sizeof(kPerfSetLiteral));

            m_perfStates[0].Value   = 0ULL;
            m_perfStates[0].Context = nullptr;
            m_perfStates[1].Value   = 1ULL;
            m_perfStates[1].Context = nullptr;

            RtlZeroMemory(&m_perfInfo, sizeof(m_perfInfo));
            m_perfInfo.PerfStateSetsCount = 1UL;
            m_perfInfo.PerfStateSets[0].Name.Buffer        = m_perfSetNameBuf;
            m_perfInfo.PerfStateSets[0].Name.Length        = static_cast<USHORT>(sizeof(kPerfSetLiteral) - sizeof(WCHAR));
            m_perfInfo.PerfStateSets[0].Name.MaximumLength = static_cast<USHORT>(sizeof(kPerfSetLiteral));
            m_perfInfo.PerfStateSets[0].Flags              = 0ULL;
            m_perfInfo.PerfStateSets[0].Unit               = PoFxPerfStateUnitOther;
            m_perfInfo.PerfStateSets[0].Type               = PoFxPerfStateTypeDiscrete;
            m_perfInfo.PerfStateSets[0].Discrete.Count     = kIpaPoFxPerfStateCount;
            m_perfInfo.PerfStateSets[0].Discrete.States    = m_perfStates;

            const NTSTATUS perfSt = PoFxRegisterComponentPerfStates(
                m_poHandle,
                0UL,
                0ULL,
                OnComponentPerfState,
                &m_perfInfo,
                nullptr);
            m_info.perfRegSt = static_cast<uint32_t>(perfSt);
            if (!NT_SUCCESS(perfSt)) {
                // Keep PoFx registered even if perf state registration isn't supported by PEP.
                m_perfRegistered = FALSE;
            } else {
                m_perfRegistered = TRUE;
            }
        }

        // 5. Start PoFx device power management with bounded wait on initial idle callback.
        if (m_info.registered && !m_info.started) {
            KeClearEvent(&m_idleEvt);
            m_info.started = 1U;
            PoFxStartDevicePowerManagement(m_poHandle);

            LARGE_INTEGER timeout{};
            timeout.QuadPart = kPoFxWaitTimeout100ns;
            (void)KeWaitForSingleObject(&m_idleEvt, Executive, KernelMode, FALSE, &timeout);
        }

        SyncFlags(outFlags);
        return STATUS_SUCCESS;
    }

    // Votes Component 0 active (F0) or idle (F1), pairs MMUI SetStateEx(TRUE/FALSE, 0x0B),
    // and optionally switches /ipa/pc perf state (0=PC disabled/awake, 1=PC enabled).
    // Strictly PASSIVE_LEVEL.
    NTSTATUS SetPowerVote(bool enable, uint32_t perfLevel, _In_opt_ PCWSTR pepResPath, uint32_t& outFlags) noexcept {
        if (perfLevel >= kIpaPoFxPerfStateCount) {
            return STATUS_INVALID_PARAMETER;
        }
        if (enable) {
            if (!m_info.registered || !m_info.started) {
                const NTSTATUS regSt = Register(m_device, pepResPath, outFlags);
                if (!NT_SUCCESS(regSt)) {
                    return regSt;
                }
            }

            // Step 1: Notify qcsmmu7325.sys before PoFxActivateComponent (matches qcipa7325.sys 0x1400185DC).
            EnsureMmuiOpen();
            if (!m_info.mmuiStateOn) {
                (void)SetMmuiState(TRUE);
            }

            // Step 2: Activate Component 0 synchronously (PO_FX_FLAG_BLOCKING).
            if (!m_activeRequested) {
                KeClearEvent(&m_activeEvt);
                m_activeRequested = TRUE;
                PoFxActivateComponent(m_poHandle, 0UL, PO_FX_FLAG_BLOCKING);

                KIRQL irql = 0;
                KeAcquireSpinLock(&m_lock, &irql);
                const bool isActive = (m_info.active != 0U);
                KeReleaseSpinLock(&m_lock, irql);
                if (!isActive) {
                    LARGE_INTEGER timeout{};
                    timeout.QuadPart = kPoFxWaitTimeout100ns;
                    (void)KeWaitForSingleObject(&m_activeEvt, Executive, KernelMode, FALSE, &timeout);
                }
            }

            // Step 3: Issue discrete /ipa/pc perf state change if explicitly requested or differing from current.
            if (m_perfRegistered && (!m_perfIssued || m_info.perfLevel != perfLevel)) {
                IssuePerfState(perfLevel);
            }

            SyncFlags(outFlags);
            return STATUS_SUCCESS;
        }

        // Power OFF / idle path (strictly paired reverse of activation).
        if (m_info.registered && m_activeRequested) {
            KeClearEvent(&m_idleEvt);
            m_activeRequested = FALSE;
            PoFxIdleComponent(m_poHandle, 0UL, PO_FX_FLAG_BLOCKING);

            LARGE_INTEGER timeout{};
            timeout.QuadPart = kPoFxWaitTimeout100ns;
            (void)KeWaitForSingleObject(&m_idleEvt, Executive, KernelMode, FALSE, &timeout);
        }

        // qcipa7325 17698 -> 1B100 sets P1 once for an operational session.
        // 18828..18848 idles F0 without undoing P1. Teardown requests P0.
        if (!perfLevel && m_info.registered && m_perfRegistered && m_info.perfLevel != 0U) {
            IssuePerfState(0U);
        }

        if (m_info.mmuiStateOn) {
            (void)SetMmuiState(FALSE);
        }

        SyncFlags(outFlags);
        return STATUS_SUCCESS;
    }

    // Ensures PoFx + MMUI are active at perfLevel=0 (/ipa/pc disabled = IPA awake) before HW/FW ops.
    NTSTATUS EnsureActive(_In_opt_ PCWSTR pepResPath, uint32_t& outFlags) noexcept {
        if (m_info.registered && m_info.started && m_activeRequested) {
            SyncFlags(outFlags);
            return STATUS_SUCCESS;
        }
        return SetPowerVote(true, 0U, pepResPath, outFlags);
    }

    // Strictly PASSIVE_LEVEL (called in EvtDeviceReleaseHardware).
    void Unregister(uint32_t& outFlags) noexcept {
        if (m_info.registered && m_activeRequested) {
            (void)SetPowerVote(false, 0U, nullptr, outFlags);
        } else if (m_info.mmuiStateOn) {
            (void)SetMmuiState(FALSE);
        }

        if (m_poHandle) {
            PoFxUnregisterDevice(m_poHandle);
            m_poHandle = nullptr;
        }
        m_info.registered = 0U;
        m_info.started    = 0U;
        m_info.active     = 0U;
        m_info.activeMask = 0U;
        m_perfRegistered  = FALSE;
        m_perfIssued      = FALSE;

        CloseMmui();
        SyncFlags(outFlags);
    }

    bool ClockReady() noexcept {
        KIRQL irql;
        KeAcquireSpinLock(&m_lock, &irql);
        const bool ready = m_activeRequested && m_info.active && m_info.mmuiStateOn;
        KeReleaseSpinLock(&m_lock, irql);
        return ready;
    }

    bool IsActive() const noexcept { return m_activeRequested != FALSE; }

    EPIIPA_POFX_INFO Snapshot() const noexcept {
        EPIIPA_POFX_INFO snap{};
        KIRQL irql = 0;
        KeAcquireSpinLock(const_cast<PKSPIN_LOCK>(&m_lock), &irql);
        snap = m_info;
        KeReleaseSpinLock(const_cast<PKSPIN_LOCK>(&m_lock), irql);
        return snap;
    }

private:
    void SyncFlags(uint32_t& outFlags) const noexcept {
        const EPIIPA_POFX_INFO snap = Snapshot();
        if (m_pepResSent)  outFlags |= EPIIPA_FLAG_PEP_RES_SENT;
        else               outFlags &= ~EPIIPA_FLAG_PEP_RES_SENT;
        if (snap.registered) outFlags |= EPIIPA_FLAG_POFX_REGISTERED;
        else                 outFlags &= ~EPIIPA_FLAG_POFX_REGISTERED;
        if (snap.started)    outFlags |= EPIIPA_FLAG_POFX_STARTED;
        else                 outFlags &= ~EPIIPA_FLAG_POFX_STARTED;
        if (snap.active || m_activeRequested) outFlags |= EPIIPA_FLAG_POFX_ACTIVE;
        else                                  outFlags &= ~EPIIPA_FLAG_POFX_ACTIVE;
        if (snap.mmuiStateOn) outFlags |= EPIIPA_FLAG_MMUI_STATE_ON;
        else                  outFlags &= ~EPIIPA_FLAG_MMUI_STATE_ON;
    }

    void IssuePerfState(uint32_t perfLevel) noexcept {
        KeClearEvent(&m_perfEvt);
        KIRQL pendingIrql;
        KeAcquireSpinLock(&m_lock, &pendingIrql);
        m_info.perfSetSt = static_cast<uint32_t>(STATUS_PENDING);
        KeReleaseSpinLock(&m_lock, pendingIrql);
        PO_FX_PERF_STATE_CHANGE change{};
        change.Set        = 0UL;
        change.StateIndex = perfLevel;
        PoFxIssueComponentPerfStateChange(
            m_poHandle,
            PO_FX_FLAG_BLOCKING,
            0UL,
            &change,
            reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(perfLevel)));
        m_perfIssued = TRUE;

        KIRQL irql = 0;
        KeAcquireSpinLock(&m_lock, &irql);
        m_info.perfLevel = perfLevel;
        KeReleaseSpinLock(&m_lock, irql);

        LARGE_INTEGER timeout{};
        timeout.QuadPart = kPoFxWaitTimeout100ns;
        (void)KeWaitForSingleObject(&m_perfEvt, Executive, KernelMode, FALSE, &timeout);
    }

    NTSTATUS QueryPepInterface(PDEVICE_OBJECT devObj, QC_PEP_RESOURCE_INTERFACE* out) noexcept {
        KEVENT done{};
        IO_STATUS_BLOCK iosb{};
        KeInitializeEvent(&done, NotificationEvent, FALSE);
        PIRP irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, devObj, nullptr, 0, nullptr, &done, &iosb);
        if (!irp) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
        PIO_STACK_LOCATION next = IoGetNextIrpStackLocation(irp);
        next->MajorFunction = IRP_MJ_PNP;
        next->MinorFunction = IRP_MN_QUERY_INTERFACE;
        next->Parameters.QueryInterface.InterfaceType         = &kGuidQcPepResourceInterface;
        next->Parameters.QueryInterface.Size                  = kQcPepIfaceSize;
        next->Parameters.QueryInterface.Version               = kQcPepIfaceVersion;
        next->Parameters.QueryInterface.Interface             = reinterpret_cast<PINTERFACE>(out);
        next->Parameters.QueryInterface.InterfaceSpecificData = nullptr;
        NTSTATUS st = IoCallDriver(devObj, irp);
        if (st == STATUS_PENDING) {
            (void)KeWaitForSingleObject(&done, Executive, KernelMode, FALSE, nullptr);
            st = iosb.Status;
        }
        return st;
    }

    NTSTATUS ReadOptionalPepFile(PCWSTR path, PUCHAR* outBuf, ULONG* outSize) noexcept {
        *outBuf = nullptr;
        *outSize = 0UL;
        if (!path || path[0] == L'\0') {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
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
        if (!NT_SUCCESS(st) || fsi.EndOfFile.QuadPart < 12 || fsi.EndOfFile.QuadPart > 0x10000) {
            ZwClose(hFile);
            return NT_SUCCESS(st) ? STATUS_INVALID_IMAGE_FORMAT : st;
        }
        const ULONG sz = static_cast<ULONG>(fsi.EndOfFile.QuadPart);
        PUCHAR buf = static_cast<PUCHAR>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sz, kPoFxPoolTag));
        if (!buf) {
            ZwClose(hFile);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        LARGE_INTEGER off{};
        st = ZwReadFile(hFile, nullptr, nullptr, nullptr, &iosb, buf, sz, &off, nullptr);
        ZwClose(hFile);
        if (!NT_SUCCESS(st) || iosb.Information != sz) {
            ExFreePoolWithTag(buf, kPoFxPoolTag);
            return NT_SUCCESS(st) ? STATUS_END_OF_FILE : st;
        }
        *outBuf = buf;
        *outSize = sz;
        return STATUS_SUCCESS;
    }

    NTSTATUS SendPepResources(_In_opt_ PCWSTR pepResPath) noexcept {
        PZZWSTR links = nullptr;
        NTSTATUS st = IoGetDeviceInterfaces(&kGuidQcPepDevInterface, nullptr, 0, &links);
        if (!NT_SUCCESS(st)) {
            return st;
        }
        if (!links || links[0] == L'\0') {
            if (links) ExFreePool(links);
            return STATUS_NOT_FOUND;
        }
        UNICODE_STRING symName{};
        RtlInitUnicodeString(&symName, links);
        PFILE_OBJECT fileObj = nullptr;
        PDEVICE_OBJECT devObj = nullptr;
        st = IoGetDeviceObjectPointer(&symName, FILE_ALL_ACCESS, &fileObj, &devObj);
        ExFreePool(links);
        if (!NT_SUCCESS(st) || !devObj) {
            return st;
        }

        QC_PEP_RESOURCE_INTERFACE pepIf{};
        st = QueryPepInterface(devObj, &pepIf);
        if (NT_SUCCESS(st) && pepIf.RegisterResources != nullptr) {
            m_info.pepIfaceOpen = 1U;

            PUCHAR fileBuf = nullptr;
            ULONG fileSize = 0UL;
            PVOID aeobPtr = nullptr;
            if (NT_SUCCESS(ReadOptionalPepFile(pepResPath, &fileBuf, &fileSize)) && fileBuf != nullptr) {
                aeobPtr = fileBuf;
            } else {
                size_t builtLen = 0U;
                if (!BuildIpaPepResourcesAeoB(m_aeobBuf, sizeof(m_aeobBuf), builtLen)) {
                    st = STATUS_INTERNAL_ERROR;
                } else {
                    aeobPtr = m_aeobBuf;
                }
            }

            if (aeobPtr != nullptr) {
                ULONG outInfo[2]{};
                st = pepIf.RegisterResources(aeobPtr, outInfo);
            }
            if (fileBuf) {
                ExFreePoolWithTag(fileBuf, kPoFxPoolTag);
            }
            if (pepIf.Header.InterfaceDereference) {
                pepIf.Header.InterfaceDereference(pepIf.Header.Context);
            }
        }
        if (fileObj) {
            ObDereferenceObject(fileObj);
        }
        return st;
    }

    void EnsureMmuiOpen() noexcept {
        if (m_mmuiOpen) {
            return;
        }
        PZZWSTR links = nullptr;
        NTSTATUS st = IoGetDeviceInterfaces(&kSmmuClassGuid, nullptr, 0, &links);
        if (!NT_SUCCESS(st)) {
            m_info.mmuiSetStateSt = static_cast<uint32_t>(st);
            return;
        }
        if (!links || links[0] == L'\0') {
            if (links) ExFreePool(links);
            m_info.mmuiSetStateSt = static_cast<uint32_t>(STATUS_NOT_FOUND);
            return;
        }
        UNICODE_STRING symName{};
        RtlInitUnicodeString(&symName, links);
        PFILE_OBJECT fileObj = nullptr;
        PDEVICE_OBJECT devObj = nullptr;
        st = IoGetDeviceObjectPointer(&symName, FILE_READ_ATTRIBUTES, &fileObj, &devObj);
        ExFreePool(links);
        if (!NT_SUCCESS(st) || !devObj) {
            m_info.mmuiSetStateSt = static_cast<uint32_t>(st);
            return;
        }

        // Prefer MMUI v2 (matching qcipa7325.sys: Size=0x1A0, Version=2, SetStateEx(ctx, on, 0x0B)).
        MmuiInterfaceV2 v2{};
        st = QueryMmuiInterfaceVersion(devObj, kMmuiVersionV2, kMmuiSizeV2, &v2);
        if (NT_SUCCESS(st) && v2.Base.Size == kMmuiSizeV2 && v2.Base.Version == kMmuiVersionV2 &&
            v2.Base.Tag == kMmuiTag && v2.SetStateEx != nullptr) {
            m_mmuiFileObj      = fileObj;
            m_mmuiV2           = v2;
            m_mmuiOpen         = TRUE;
            m_info.mmuiVersion = kMmuiVersionV2;
            return;
        }
        if (NT_SUCCESS(st) && v2.Base.Dereference) {
            v2.Base.Dereference(v2.Base.Context);
        }

        // Fallback to MMUI v0 (Size=0x190, Version=0, SetState(ctx, on)).
        MmuiInterface v0{};
        st = QueryMmuiInterface(devObj, &v0);
        if (NT_SUCCESS(st) && v0.Size == kMmuiSize && v0.Version == kMmuiVersion &&
            v0.Tag == kMmuiTag && v0.SetState != nullptr) {
            m_mmuiFileObj      = fileObj;
            m_mmuiV2.Base      = v0;
            m_mmuiV2.SetStateEx = nullptr;
            m_mmuiOpen         = TRUE;
            m_info.mmuiVersion = kMmuiVersion;
            return;
        }
        if (NT_SUCCESS(st) && v0.Dereference) {
            v0.Dereference(v0.Context);
        }
        m_info.mmuiSetStateSt = static_cast<uint32_t>(NT_SUCCESS(st) ? STATUS_REVISION_MISMATCH : st);
        ObDereferenceObject(fileObj);
    }

    NTSTATUS SetMmuiState(BOOLEAN on) noexcept {
        if (!m_mmuiOpen) {
            return STATUS_DEVICE_NOT_READY;
        }
        NTSTATUS st = STATUS_NOT_SUPPORTED;
        if (m_info.mmuiVersion == kMmuiVersionV2 && m_mmuiV2.SetStateEx != nullptr) {
            st = m_mmuiV2.SetStateEx(m_mmuiV2.Base.Context, on, kActiveIpaSocProfile.mmuiClientId);
        } else if (m_mmuiV2.Base.SetState != nullptr) {
            st = m_mmuiV2.Base.SetState(m_mmuiV2.Base.Context, on);
        }
        m_info.mmuiSetStateSt = static_cast<uint32_t>(st);
        if (NT_SUCCESS(st)) {
            m_info.mmuiStateOn = on ? 1U : 0U;
        }
        return st;
    }

    void CloseMmui() noexcept {
        if (m_mmuiOpen && m_mmuiV2.Base.Dereference) {
            m_mmuiV2.Base.Dereference(m_mmuiV2.Base.Context);
        }
        RtlZeroMemory(&m_mmuiV2, sizeof(m_mmuiV2));
        m_mmuiOpen = FALSE;
        m_info.mmuiStateOn = 0U;
        m_info.mmuiVersion = 0xFFFFFFFFU;
        if (m_mmuiFileObj) {
            ObDereferenceObject(m_mmuiFileObj);
            m_mmuiFileObj = nullptr;
        }
    }

    // ========================================================================
    // Resident (non-paged), <= DISPATCH_LEVEL safe PoFx Callbacks
    // ========================================================================
    _Function_class_(PO_FX_COMPONENT_ACTIVE_CONDITION_CALLBACK)
    static VOID OnComponentActiveCondition(_In_ PVOID Context, _In_ ULONG Component) {
        IpaPoFxManager* self = static_cast<IpaPoFxManager*>(Context);
        if (!self || Component >= kIpaPoFxComponentCount) {
            return;
        }
        KIRQL irql = 0;
        KeAcquireSpinLock(&self->m_lock, &irql);
        self->m_info.activeMask |= (1U << Component);
        self->m_info.active      = 1U;
        self->m_info.idleState   = 0U;
        KeReleaseSpinLock(&self->m_lock, irql);
        KeSetEvent(&self->m_activeEvt, IO_NO_INCREMENT, FALSE);
    }

    _Function_class_(PO_FX_COMPONENT_IDLE_CONDITION_CALLBACK)
    static VOID OnComponentIdleCondition(_In_ PVOID Context, _In_ ULONG Component) {
        IpaPoFxManager* self = static_cast<IpaPoFxManager*>(Context);
        if (!self || Component >= kIpaPoFxComponentCount) {
            return;
        }
        KIRQL irql = 0;
        KeAcquireSpinLock(&self->m_lock, &irql);
        const POHANDLE h = self->m_poHandle;
        self->m_info.activeMask &= ~(1U << Component);
        self->m_info.active      = 0U;
        KeReleaseSpinLock(&self->m_lock, irql);
        if (h) {
            PoFxCompleteIdleCondition(h, Component);
        }
        KeSetEvent(&self->m_idleEvt, IO_NO_INCREMENT, FALSE);
    }

    _Function_class_(PO_FX_COMPONENT_IDLE_STATE_CALLBACK)
    static VOID OnComponentIdleState(_In_ PVOID Context, _In_ ULONG Component, _In_ ULONG State) {
        IpaPoFxManager* self = static_cast<IpaPoFxManager*>(Context);
        if (!self || Component >= kIpaPoFxComponentCount) {
            return;
        }
        KIRQL irql = 0;
        KeAcquireSpinLock(&self->m_lock, &irql);
        const POHANDLE h = self->m_poHandle;
        self->m_info.idleState = State;
        KeReleaseSpinLock(&self->m_lock, irql);
        if (h) {
            PoFxCompleteIdleState(h, Component);
        }
    }

    _Function_class_(PO_FX_DEVICE_POWER_REQUIRED_CALLBACK)
    static VOID OnDevicePowerRequired(_In_ PVOID Context) {
        IpaPoFxManager* self = static_cast<IpaPoFxManager*>(Context);
        if (self && self->m_poHandle) {
            PoFxReportDevicePoweredOn(self->m_poHandle);
        }
    }

    _Function_class_(PO_FX_DEVICE_POWER_NOT_REQUIRED_CALLBACK)
    static VOID OnDevicePowerNotRequired(_In_ PVOID Context) {
        IpaPoFxManager* self = static_cast<IpaPoFxManager*>(Context);
        if (self && self->m_poHandle) {
            PoFxCompleteDevicePowerNotRequired(self->m_poHandle);
        }
    }

    _Function_class_(PO_FX_POWER_CONTROL_CALLBACK)
    static NTSTATUS OnPowerControl(
        _In_ PVOID DeviceContext,
        _In_ LPCGUID PowerControlCode,
        _In_reads_bytes_opt_(InBufferSize) PVOID InBuffer,
        _In_ SIZE_T InBufferSize,
        _Out_writes_bytes_opt_(OutBufferSize) PVOID OutBuffer,
        _In_ SIZE_T OutBufferSize,
        _Out_opt_ PSIZE_T BytesReturned)
    {
        UNREFERENCED_PARAMETER(PowerControlCode);
        UNREFERENCED_PARAMETER(OutBuffer);
        UNREFERENCED_PARAMETER(OutBufferSize);
        if (BytesReturned) {
            *BytesReturned = 0U;
        }
        IpaPoFxManager* self = static_cast<IpaPoFxManager*>(DeviceContext);
        if (!self) {
            return STATUS_INVALID_DEVICE_STATE;
        }
        KIRQL irql = 0;
        KeAcquireSpinLock(&self->m_lock, &irql);
        ++self->m_info.powerControlCount;
        KeReleaseSpinLock(&self->m_lock, irql);
        if (InBuffer && InBufferSize >= sizeof(ULONG) &&
            *static_cast<const ULONG*>(InBuffer) == 2UL) {
            KeSetEvent(&self->m_pwrCtrlEvt, IO_NO_INCREMENT, FALSE);
        }
        return STATUS_SUCCESS;
    }

    _Function_class_(PO_FX_COMPONENT_PERF_STATE_CALLBACK)
    static VOID OnComponentPerfState(
        _In_ PVOID Context,
        _In_ ULONG Component,
        _In_ BOOLEAN Succeeded,
        _In_ PVOID RequestContext)
    {
        UNREFERENCED_PARAMETER(RequestContext);
        IpaPoFxManager* self = static_cast<IpaPoFxManager*>(Context);
        if (!self || Component >= kIpaPoFxComponentCount) {
            return;
        }
        KIRQL irql = 0;
        KeAcquireSpinLock(&self->m_lock, &irql);
        if (Succeeded) {
            ++self->m_info.perfCbOkCount;
            self->m_info.perfSetSt = static_cast<uint32_t>(STATUS_SUCCESS);
        } else {
            ++self->m_info.perfCbFailCount;
            self->m_info.perfSetSt = static_cast<uint32_t>(STATUS_UNSUCCESSFUL);
        }
        KeReleaseSpinLock(&self->m_lock, irql);
        KeSetEvent(&self->m_perfEvt, IO_NO_INCREMENT, FALSE);
    }

    WDFDEVICE                 m_device = nullptr;
    POHANDLE                  m_poHandle = nullptr;
    KSPIN_LOCK                m_lock{};
    KEVENT                    m_activeEvt{};
    KEVENT                    m_idleEvt{};
    KEVENT                    m_perfEvt{};
    KEVENT                    m_pwrCtrlEvt{};

    // Persistent non-paged PoFx registration descriptors.
    PO_FX_COMPONENT_IDLE_STATE m_idleStates[kIpaPoFxIdleStateCount]{};
    PO_FX_DEVICE_V1            m_poFxDev{};
    WCHAR                      m_perfSetNameBuf[24]{};
    PO_FX_PERF_STATE           m_perfStates[kIpaPoFxPerfStateCount]{};
    PO_FX_COMPONENT_PERF_INFO  m_perfInfo{};
    uint8_t                    m_aeobBuf[kIpaPepResourcesBytes]{};

    // Persistent MMUI power interface handle.
    PFILE_OBJECT               m_mmuiFileObj = nullptr;
    MmuiInterfaceV2            m_mmuiV2{};
    BOOLEAN                    m_mmuiOpen = FALSE;

    BOOLEAN                    m_pepResSent = FALSE;
    BOOLEAN                    m_perfRegistered = FALSE;
    BOOLEAN                    m_perfIssued = FALSE;
    BOOLEAN                    m_activeRequested = FALSE;
    EPIIPA_POFX_INFO           m_info{};
};

}  // namespace epi::modem::ipa_drv
