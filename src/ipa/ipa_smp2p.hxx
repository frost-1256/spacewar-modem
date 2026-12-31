// SPDX-License-Identifier: MIT
// SM7325 qcglink7325.sys SMP2P WDF query-interface client for the "ipa" channel (PID 1 = MPSS).
//
// Binary-verified ABI from woa-kodiak qcglink7325.sys & qcipa7325.sys:
//   - Device interface class: {F9D15453-8335-434C-AA72-FCD925F135F3}
//   - WDF query interface:    {4A60E393-4254-45E0-B0E4-0CCCF257C3BC}, Size=0x70, Version=1
//   - Outbound entry ("ipa", destPid=1): bit0=ipa-clock-enabled-valid, bit1=ipa-clock-enabled
//   - Inbound  entry ("ipa", srcPid=1):  bit0=ipa-clock-query, bit1=ipa-setup-ready
//
// Strictly non-blocking in ProbeInterface() (safe for EvtDevicePrepareHardware). Graceful
// fallback when qcglink7325.sys or remote MPSS SMP2P entry is unavailable.
#pragma once

#include <ntddk.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../common/epiipa_ioctl.h"
#include "../common/ipa_hw_v4_11.hxx"

namespace epi::modem::ipa_drv {

using namespace epi::modem::ipa;

// {F9D15453-8335-434C-AA72-FCD925F135F3} — qcglink7325.sys device interface class
static const GUID kGuidQcGlinkDevInterface = {
    0xF9D15453U, 0x8335U, 0x434CU, {0xAAU, 0x72U, 0xFCU, 0xD9U, 0x25U, 0xF1U, 0x35U, 0xF3U}};

// {4A60E393-4254-45E0-B0E4-0CCCF257C3BC} — qcglink7325.sys SMP2P query interface
static const GUID kGuidQcSmp2pInterface = {
    0x4A60E393U, 0x4254U, 0x45E0U, {0xB0U, 0xE4U, 0x0CU, 0xCCU, 0xF2U, 0x57U, 0xC3U, 0xBCU}};

constexpr USHORT   kSmp2pIfaceSize      = 0x70U;
constexpr USHORT   kSmp2pIfaceVersion   = 1U;
constexpr uint32_t kSmp2pPidMpss        = kActiveIpaSocProfile.smp2pDestPid;
constexpr int32_t  kSmp2pStatusOk       = 0;
constexpr int32_t  kSmp2pStatusTryAgain = -3;
constexpr int32_t  kSmp2pStatusNotFound = -6;

constexpr uint32_t kSmp2pOutClockValid   = 0x00000001U;  // bit 0: ipa-clock-enabled-valid
constexpr uint32_t kSmp2pOutClockEnabled = 0x00000002U;  // bit 1: ipa-clock-enabled
constexpr uint32_t kSmp2pInClockQuery    = 0x00000001U;  // bit 0: ipa-clock-query
constexpr uint32_t kSmp2pInSetupReady    = 0x00000002U;  // bit 1: ipa-setup-ready

typedef int32_t (*PFN_SMP2P_CREATE)(PVOID* OutCtx, uint32_t DestPid, const char* Name);
typedef int32_t (*PFN_SMP2P_WRITE)(PVOID Ctx, uint32_t Data);
typedef int32_t (*PFN_SMP2P_REGISTER)(PVOID* OutCtx, uint32_t SrcPid, const char* Name);
typedef int32_t (*PFN_SMP2P_READ)(PVOID Ctx, uint32_t* OutData);
typedef PKEVENT (*PFN_SMP2P_GET_EVENT)(PVOID Ctx);
typedef int32_t (*PFN_SMP2P_DESTROY)(PVOID Ctx);
typedef int32_t (*PFN_SMP2P_DEREGISTER)(PVOID Ctx);

struct QC_SMP2P_INTERFACE {
    INTERFACE            Header;         // +0x00 (0x20 bytes on ARM64)
    PFN_SMP2P_CREATE     Create;         // +0x20 (qcglink +0xD0C0)
    PFN_SMP2P_WRITE      Write;          // +0x28 (qcglink +0xD460)
    PVOID                ReservedModify; // +0x30 (qcglink +0xD470)
    PFN_SMP2P_REGISTER   Register;       // +0x38 (qcglink +0xD560)
    PFN_SMP2P_READ       Read;           // +0x40 (qcglink +0xD900)
    PVOID                Reserved48;     // +0x48 (qcglink +0xD980)
    PVOID                Reserved50;     // +0x50 (qcglink +0xD9D0)
    PFN_SMP2P_GET_EVENT  GetEvent;       // +0x58 (qcglink +0xDEF0)
    PFN_SMP2P_DESTROY    Destroy;        // +0x60 (qcglink +0xD380: close outbound)
    PFN_SMP2P_DEREGISTER Deregister;     // +0x68 (qcglink +0xD860: close inbound)
};

static_assert(sizeof(QC_SMP2P_INTERFACE) == kSmp2pIfaceSize, "QC_SMP2P_INTERFACE size");
static_assert(offsetof(QC_SMP2P_INTERFACE, Create) == 0x20U, "SMP2P Create offset");
static_assert(offsetof(QC_SMP2P_INTERFACE, Write) == 0x28U, "SMP2P Write offset");
static_assert(offsetof(QC_SMP2P_INTERFACE, Register) == 0x38U, "SMP2P Register offset");
static_assert(offsetof(QC_SMP2P_INTERFACE, Read) == 0x40U, "SMP2P Read offset");
static_assert(offsetof(QC_SMP2P_INTERFACE, GetEvent) == 0x58U, "SMP2P GetEvent offset");
static_assert(offsetof(QC_SMP2P_INTERFACE, Destroy) == 0x60U, "SMP2P Destroy offset");
static_assert(offsetof(QC_SMP2P_INTERFACE, Deregister) == 0x68U, "SMP2P Deregister offset");

class IpaSmp2pClient {
public:
    void (*Wake)(PVOID) = nullptr;
    PVOID WakeContext = nullptr;
    bool CanIdle() noexcept {
        KIRQL irql;
        KeAcquireSpinLock(&m_stateLock, &irql);
        const bool ready = m_swState && !m_swState->Snapshot().inClockQuery &&
            !(m_inLastBits & kSmp2pInClockQuery) && m_outWriteStatus == kSmp2pStatusOk &&
            m_inOpen && m_outOpen && m_readOk && m_iface.GetEvent;
        KeReleaseSpinLock(&m_stateLock, irql);
        return ready && m_threadObj && InterlockedCompareExchange(&m_watcherRunning, 0, 0);
    }
    void RecordRead(int32_t rc) noexcept {
        KIRQL irql;
        KeAcquireSpinLock(&m_stateLock, &irql);
        m_readOk = rc == kSmp2pStatusOk;
        KeReleaseSpinLock(&m_stateLock, irql);
    }
    void Init(Smp2pIpaState* swState, volatile LONG* flagsPtr) noexcept {
        KeInitializeSpinLock(&m_stateLock);
        KeInitializeMutex(&m_ifaceMutex, 0UL);
        KeInitializeEvent(&m_stopEvent, NotificationEvent, FALSE);
        m_swState = swState;
        m_flagsPtr = flagsPtr;
        m_threadObj = nullptr;
        m_clockActive = 0L;
        m_watcherRunning = 0L;
        m_fileObj = nullptr;
        m_ifaceOpen = FALSE;
        m_outOpen = FALSE;
        m_inOpen = FALSE;
        m_outCtx = nullptr;
        m_inCtx = nullptr;
        m_ifaceStatus = static_cast<uint32_t>(STATUS_DEVICE_NOT_READY);
        m_outCreateStatus = kSmp2pStatusNotFound;
        m_inRegStatus = kSmp2pStatusNotFound;
        m_outWriteStatus = kSmp2pStatusNotFound;
        m_outLastBits = 0U;
        m_readOk = false;
        m_inLastBits = 0U;
        RtlZeroMemory(&m_iface, sizeof(m_iface));
    }

    // Non-blocking interface discovery & IRP_MN_QUERY_INTERFACE (safe in EvtDevicePrepareHardware).
    void ProbeInterface(uint32_t& outFlags) noexcept {
        if (m_ifaceOpen) {
            outFlags |= EPIIPA_FLAG_SMP2P_IFACE_OPEN;
            return;
        }
        PZZWSTR links = nullptr;
        NTSTATUS st = IoGetDeviceInterfaces(&kGuidQcGlinkDevInterface, nullptr, 0, &links);
        if (!NT_SUCCESS(st)) {
            m_ifaceStatus = static_cast<uint32_t>(st);
            return;
        }
        if (!links || links[0] == L'\0') {
            if (links) ExFreePool(links);
            m_ifaceStatus = static_cast<uint32_t>(STATUS_NOT_FOUND);
            return;
        }

        UNICODE_STRING symName{};
        RtlInitUnicodeString(&symName, links);
        PFILE_OBJECT fileObj = nullptr;
        PDEVICE_OBJECT devObj = nullptr;
        st = IoGetDeviceObjectPointer(&symName, FILE_READ_ATTRIBUTES, &fileObj, &devObj);
        ExFreePool(links);
        if (!NT_SUCCESS(st) || !devObj) {
            m_ifaceStatus = static_cast<uint32_t>(st);
            return;
        }

        QC_SMP2P_INTERFACE iface{};
        st = QuerySmp2pInterface(devObj, &iface);
        m_ifaceStatus = static_cast<uint32_t>(st);
        if (!NT_SUCCESS(st) || iface.Header.Size != kSmp2pIfaceSize ||
            iface.Header.Version != kSmp2pIfaceVersion ||
            !iface.Create || !iface.Write || !iface.Register || !iface.Read) {
            if (NT_SUCCESS(st) && iface.Header.InterfaceDereference) {
                iface.Header.InterfaceDereference(iface.Header.Context);
            }
            if (NT_SUCCESS(st)) {
                m_ifaceStatus = static_cast<uint32_t>(STATUS_REVISION_MISMATCH);
            }
            ObDereferenceObject(fileObj);
            return;
        }

        m_fileObj = fileObj;
        m_iface = iface;
        m_ifaceOpen = TRUE;
        outFlags |= EPIIPA_FLAG_SMP2P_IFACE_OPEN;
    }

    // Best-effort non-blocking open of outbound & inbound "ipa" entries against MPSS (PID 1).
    // Verified against qcglink7325.sys 0x14000D0C0 / 0x14000D560:
    //   - When Create returns -3 (TRY_AGAIN) or Register returns -6 (NOT_FOUND), *OutCtx IS
    //     allocated and placed on the pending list; calling Create/Register again returns -5
    //     (DUPLICATE). Keep m_outCtx / m_inCtx and never re-call once non-null.
    void EnsureChannels(uint32_t& outFlags) noexcept {
        (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
        EnsureChannelsHeld(outFlags);
        (void)KeReleaseMutex(&m_ifaceMutex, FALSE);
    }

    // Isolated SMP2P bring-up (IOCTL_EPIIPA_SMP2P_START / StartDataPathLocked):
    // opens "ipa" out/in, writes clock_enabled_valid=1 & clock_enabled=clockActive if already open,
    // polls inbound once if already open, and starts the passive-level background watcher thread
    // so late-booting AMSS triggers automatic clock_enabled + clock_query handshake.
    NTSTATUS StartAndPoll(Smp2pIpaState& swState, bool clockActive, uint32_t& outFlags) noexcept {
        {
            KIRQL irql = 0;
            KeAcquireSpinLock(&m_stateLock, &irql);
            m_swState = &swState;
            swState.SetClockEnabled(clockActive);
            KeReleaseSpinLock(&m_stateLock, irql);
        }
        InterlockedExchange(&m_clockActive, clockActive ? 1L : 0L);

        EnsureChannels(outFlags);
        if (!m_ifaceOpen) {
            return static_cast<NTSTATUS>(m_ifaceStatus);
        }

        // Write/poll immediately only on already-open contexts (never touch pending -3/-6 handles).
        WriteClockState(true, clockActive, outFlags);
        PollInbound(swState, clockActive, outFlags);

        // Start background watcher thread once (idempotent).
        StartWatcher();
        if (InterlockedCompareExchange(&m_watcherRunning, 0L, 0L) != 0L) {
            outFlags |= EPIIPA_FLAG_SMP2P_WATCHER_ON;
        }
        return STATUS_SUCCESS;
    }

    void StartWatcher() noexcept {
        if (!m_ifaceOpen || KeGetCurrentIrql() != PASSIVE_LEVEL) {
            return;
        }
        if (InterlockedCompareExchange(&m_watcherRunning, 1L, 0L) != 0L) {
            return;
        }
        KeClearEvent(&m_stopEvent);
        HANDLE hThread = nullptr;
        const NTSTATUS st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, nullptr, nullptr, nullptr,
                                                 &IpaSmp2pClient::WatcherThreadEntry, this);
        if (!NT_SUCCESS(st)) {
            InterlockedExchange(&m_watcherRunning, 0L);
            return;
        }
        PETHREAD threadObj = nullptr;
        const NTSTATUS refSt = ObReferenceObjectByHandle(hThread, THREAD_ALL_ACCESS, *PsThreadType,
                                                         KernelMode, reinterpret_cast<PVOID*>(&threadObj), nullptr);
        ZwClose(hThread);
        if (!NT_SUCCESS(refSt)) {
            // Signal stop immediately; unable to retain object pointer.
            KeSetEvent(&m_stopEvent, IO_NO_INCREMENT, FALSE);
            InterlockedExchange(&m_watcherRunning, 0L);
            return;
        }
        m_threadObj = threadObj;
        SetFlagAtomic(EPIIPA_FLAG_SMP2P_WATCHER_ON);
    }

    void StopWatcher() noexcept {
        PETHREAD threadObj = static_cast<PETHREAD>(
            InterlockedExchangePointer(reinterpret_cast<PVOID*>(&m_threadObj), nullptr));
        if (threadObj != nullptr) {
            KeSetEvent(&m_stopEvent, IO_NO_INCREMENT, FALSE);
            (void)KeWaitForSingleObject(threadObj, Executive, KernelMode, FALSE, nullptr);
            ObDereferenceObject(threadObj);
        } else if (InterlockedCompareExchange(&m_watcherRunning, 0L, 0L) != 0L) {
            KeSetEvent(&m_stopEvent, IO_NO_INCREMENT, FALSE);
        }
        InterlockedExchange(&m_watcherRunning, 0L);
        ClearFlagAtomic(EPIIPA_FLAG_SMP2P_WATCHER_ON);
    }

    void WriteClockState(bool valid, bool enabled, uint32_t& outFlags) noexcept {
        const uint32_t bits = (valid ? kSmp2pOutClockValid : 0U) |
                              (enabled ? kSmp2pOutClockEnabled : 0U);
        InterlockedExchange(&m_clockActive, enabled ? 1L : 0L);
        {
            KIRQL irql = 0;
            KeAcquireSpinLock(&m_stateLock, &irql);
            if (m_swState) m_swState->SetClockEnabled(enabled);
            m_outLastBits = bits;
            KeReleaseSpinLock(&m_stateLock, irql);
        }
        (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
        EnsureChannelsHeld(outFlags);
        // CRITICAL: Never call qcglink7325.sys Write on a pending (-3) context!
        if (m_outOpen && m_iface.Write && m_outCtx != nullptr) {
            const int32_t rc = m_iface.Write(m_outCtx, bits);
            KIRQL irql = 0;
            KeAcquireSpinLock(&m_stateLock, &irql);
            m_outWriteStatus = rc;
            KeReleaseSpinLock(&m_stateLock, irql);
        }
        (void)KeReleaseMutex(&m_ifaceMutex, FALSE);
    }

    void PollInbound(Smp2pIpaState& swState, bool clockActive, uint32_t& outFlags) noexcept {
        (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
        EnsureChannelsHeld(outFlags);
        // CRITICAL: qcglink7325.sys Read (0x14000D960) has a kernel bug where failing ValidateCtx
        // passes w1=0xFFFF into log helper 0x14000DE28 -> BugCheck 0x50! Never call Read unless
        // Register returned 0 or its GetEvent wait returned STATUS_WAIT_0!
        if (m_inOpen && m_iface.Read && m_inCtx != nullptr) {
            uint32_t bits = 0U;
            const int32_t rc = m_iface.Read(m_inCtx, &bits);
            RecordRead(rc);
            if (rc == kSmp2pStatusOk) {
                uint32_t outBitsToWrite = 0U;
                bool respond = false;
                {
                    KIRQL irql = 0;
                    KeAcquireSpinLock(&m_stateLock, &irql);
                    const uint32_t prevQ = swState.Snapshot().inClockQuery;
                    m_inLastBits = bits;
                    swState.OnInboundUpdate((bits & kSmp2pInClockQuery) != 0U,
                                            (bits & kSmp2pInSetupReady) != 0U,
                                            clockActive);
                    const auto snap = swState.Snapshot();
                    if (snap.inClockQuery != prevQ && snap.outClockEnabledValid != 0U) {
                        outBitsToWrite = (snap.outClockEnabledValid ? kSmp2pOutClockValid : 0U) |
                                         (snap.outClockEnabled ? kSmp2pOutClockEnabled : 0U);
                        m_outLastBits = outBitsToWrite;
                        respond = true;
                    }
                    KeReleaseSpinLock(&m_stateLock, irql);
                }
                if (respond && m_outOpen && m_iface.Write && m_outCtx != nullptr) {
                    const int32_t wrc = m_iface.Write(m_outCtx, outBitsToWrite);
                    KIRQL irql = 0;
                    KeAcquireSpinLock(&m_stateLock, &irql);
                    m_outWriteStatus = wrc;
                    KeReleaseSpinLock(&m_stateLock, irql);
                }
            }
        }
        (void)KeReleaseMutex(&m_ifaceMutex, FALSE);
    }

    void Close() noexcept {
        // 1. Always stop and join watcher thread BEFORE acquiring m_ifaceMutex or tearing down handles!
        StopWatcher();

        // 2. Safely tear down SMP2P handles & interface references with zero concurrent callers.
        (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
        if (m_outOpen && m_iface.Write && m_outCtx != nullptr) {
            m_outLastBits = 0U;
            m_outWriteStatus = m_iface.Write(m_outCtx, 0U);
        }
        if (m_outCtx != nullptr && m_iface.Destroy) {
            (void)m_iface.Destroy(m_outCtx);
        }
        if (m_inCtx != nullptr && m_iface.Deregister) {
            (void)m_iface.Deregister(m_inCtx);
        }
        {
            KIRQL irql = 0;
            KeAcquireSpinLock(&m_stateLock, &irql);
            m_outOpen = FALSE;
            m_readOk = false;
            m_inOpen = FALSE;
            KeReleaseSpinLock(&m_stateLock, irql);
        }
        m_outCtx = nullptr;
        m_inCtx = nullptr;
        if (m_ifaceOpen && m_iface.Header.InterfaceDereference) {
            m_iface.Header.InterfaceDereference(m_iface.Header.Context);
        }
        RtlZeroMemory(&m_iface, sizeof(m_iface));
        m_ifaceOpen = FALSE;
        if (m_fileObj) {
            ObDereferenceObject(m_fileObj);
            m_fileObj = nullptr;
        }
        (void)KeReleaseMutex(&m_ifaceMutex, FALSE);
    }

    void FillDiag(EPIIPA_SMP2P_INFO& info) const noexcept {
        KIRQL irql = 0;
        KeAcquireSpinLock(const_cast<PKSPIN_LOCK>(&m_stateLock), &irql);
        if (m_swState != nullptr) {
            info = m_swState->Snapshot();
        }
        info.ifaceStatus     = m_ifaceStatus;
        info.outCreateStatus = m_outCreateStatus;
        info.inRegStatus     = m_inRegStatus;
        info.outWriteStatus  = m_outWriteStatus;
        info.outLastBits     = m_outLastBits;
        info.inLastBits      = m_inLastBits;
        KeReleaseSpinLock(const_cast<PKSPIN_LOCK>(&m_stateLock), irql);
    }

    void OnLockedInboundRequest(Smp2pIpaState& swState, bool clockQuery, bool setupReady,
                                bool clockActive, uint32_t& outFlags) noexcept {
        bool doWrite = false;
        uint32_t outEnabled = 0U;
        {
            KIRQL irql = 0;
            KeAcquireSpinLock(&m_stateLock, &irql);
            swState.OnInboundUpdate(clockQuery, setupReady, clockActive);
            const auto snap = swState.Snapshot();
            if (snap.outClockEnabledValid != 0U) {
                doWrite = true;
                outEnabled = snap.outClockEnabled;
            }
            KeReleaseSpinLock(&m_stateLock, irql);
        }
        if (doWrite) {
            WriteClockState(true, outEnabled != 0U, outFlags);
        } else {
            PollInbound(swState, clockActive, outFlags);
        }
    }

private:
    void SetFlagAtomic(uint32_t bit) noexcept {
        if (m_flagsPtr) {
            InterlockedOr(m_flagsPtr, static_cast<LONG>(bit));
        }
    }

    void ClearFlagAtomic(uint32_t bit) noexcept {
        if (m_flagsPtr) {
            InterlockedAnd(m_flagsPtr, ~static_cast<LONG>(bit));
        }
    }

    // Must be called with m_ifaceMutex held at PASSIVE_LEVEL.
    void EnsureChannelsHeld(uint32_t& outFlags) noexcept {
        if (!m_ifaceOpen) {
            ProbeInterface(outFlags);
            if (!m_ifaceOpen) {
                return;
            }
        }
        outFlags |= EPIIPA_FLAG_SMP2P_IFACE_OPEN;

        if (!m_outOpen && m_outCtx == nullptr && m_iface.Create) {
            PVOID outCtx = nullptr;
            const int32_t rc = m_iface.Create(&outCtx, kActiveIpaSocProfile.smp2pDestPid, kActiveIpaSocProfile.smp2pName);
            m_outCtx = outCtx;
            KIRQL irql = 0;
            KeAcquireSpinLock(&m_stateLock, &irql);
            m_outCreateStatus = rc;
            if (rc == kSmp2pStatusOk && outCtx != nullptr) {
                m_outOpen = TRUE;
            }
            KeReleaseSpinLock(&m_stateLock, irql);
        }
        if (m_outOpen) {
            outFlags |= EPIIPA_FLAG_SMP2P_OUT_OPEN;
        }

        if (!m_inOpen && m_inCtx == nullptr && m_iface.Register) {
            PVOID inCtx = nullptr;
            const int32_t rc = m_iface.Register(&inCtx, kActiveIpaSocProfile.smp2pDestPid, kActiveIpaSocProfile.smp2pName);
            m_inCtx = inCtx;
            KIRQL irql = 0;
            KeAcquireSpinLock(&m_stateLock, &irql);
            m_inRegStatus = rc;
            if (rc == kSmp2pStatusOk && inCtx != nullptr) {
                m_inOpen = TRUE;
            }
            KeReleaseSpinLock(&m_stateLock, irql);
        }
        if (m_inOpen) {
            outFlags |= EPIIPA_FLAG_SMP2P_IN_OPEN;
        }
    }

    _Function_class_(KSTART_ROUTINE)
    static VOID WatcherThreadEntry(_In_ PVOID Context) {
        static_cast<IpaSmp2pClient*>(Context)->WatcherLoop();
        PsTerminateSystemThread(STATUS_SUCCESS);
    }

    void WatcherLoop() noexcept {
        enum WaitKind : uint8_t { WaitStop = 0, WaitOut = 1, WaitIn = 2 };
        uint32_t lastObservedInBits = 0xFFFFFFFFU;
        for (;;) {
            PVOID objs[3]{};
            WaitKind kinds[3]{};
            ULONG count = 0UL;

            objs[count] = &m_stopEvent;
            kinds[count++] = WaitStop;

            (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
            const BOOLEAN outNeedWait = (!m_outOpen && m_outCtx != nullptr && m_iface.GetEvent != nullptr);
            PKEVENT outEv = outNeedWait ? m_iface.GetEvent(m_outCtx) : nullptr;
            const BOOLEAN inCanWait = (m_inCtx != nullptr && m_iface.GetEvent != nullptr);
            PKEVENT inEv = inCanWait ? m_iface.GetEvent(m_inCtx) : nullptr;
            (void)KeReleaseMutex(&m_ifaceMutex, FALSE);

            if (outEv != nullptr) {
                objs[count] = outEv;
                kinds[count++] = WaitOut;
            }
            if (inEv != nullptr) {
                objs[count] = inEv;
                kinds[count++] = WaitIn;
            }

            // Block indefinitely on {m_stopEvent, outEv, inEv} so an idle watcher causes
            // zero periodic timer wakes and zero CPU usage (0 ms Modern Standby penalty).
            // qcglink7325.sys initializes SMP2P events as SynchronizationEvent (auto-reset,
            // 0x14000d748..0x14000d760), and StopWatcher() signals m_stopEvent (objs[0]).
            const NTSTATUS ws = KeWaitForMultipleObjects(count, objs, WaitAny, Executive,
                                                         KernelMode, FALSE, nullptr, nullptr);
            if (ws < STATUS_WAIT_0 || ws >= static_cast<NTSTATUS>(STATUS_WAIT_0 + count)) {
                break;
            }
            const WaitKind kind = kinds[static_cast<ULONG>(ws - STATUS_WAIT_0)];
            if (kind == WaitStop) {
                break;
            }

            if (kind == WaitOut) {
                const bool clkOn = (InterlockedCompareExchange(&m_clockActive, 0L, 0L) != 0L);
                const uint32_t bits = kSmp2pOutClockValid | (clkOn ? kSmp2pOutClockEnabled : 0U);
                (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
                {
                    KIRQL irql = 0;
                    KeAcquireSpinLock(&m_stateLock, &irql);
                    m_outOpen = TRUE;
                    m_outLastBits = bits;
                    KeReleaseSpinLock(&m_stateLock, irql);
                }
                SetFlagAtomic(EPIIPA_FLAG_SMP2P_OUT_OPEN);
                // CRITICAL: only Write now that GetEvent(m_outCtx) actually signaled STATUS_WAIT_0!
                if (m_outOpen && m_iface.Write && m_outCtx != nullptr) {
                    const int32_t wrc = m_iface.Write(m_outCtx, bits);
                    KIRQL irql = 0;
                    KeAcquireSpinLock(&m_stateLock, &irql);
                    m_outWriteStatus = wrc;
                    KeReleaseSpinLock(&m_stateLock, irql);
                }
                (void)KeReleaseMutex(&m_ifaceMutex, FALSE);
                continue;
            }

            if (kind == WaitIn) {
                bool unchangedSticky = false;
                (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
                {
                    KIRQL irql = 0;
                    KeAcquireSpinLock(&m_stateLock, &irql);
                    m_inOpen = TRUE;
                    KeReleaseSpinLock(&m_stateLock, irql);
                }
                SetFlagAtomic(EPIIPA_FLAG_SMP2P_IN_OPEN);
                // CRITICAL: only Read now that Register returned 0 or GetEvent(m_inCtx) signaled!
                if (m_inOpen && m_iface.Read && m_inCtx != nullptr) {
                    uint32_t bits = 0U;
                    const int32_t rc = m_iface.Read(m_inCtx, &bits);
                    RecordRead(rc);
                    if (rc == kSmp2pStatusOk) {
                        if (bits == lastObservedInBits) {
                            unchangedSticky = true;
                        } else {
                            lastObservedInBits = bits;
                        }
                        const bool clkOn = (InterlockedCompareExchange(&m_clockActive, 0L, 0L) != 0L);
                        bool respond = false;
                        uint32_t outBits = 0U;
                        {
                            KIRQL irql = 0;
                            KeAcquireSpinLock(&m_stateLock, &irql);
                            m_inLastBits = bits;
                            if (m_swState != nullptr) {
                                const uint32_t prevQ = m_swState->Snapshot().inClockQuery;
                                m_swState->OnInboundUpdate((bits & kSmp2pInClockQuery) != 0U,
                                                           (bits & kSmp2pInSetupReady) != 0U,
                                                           clkOn);
                                const auto snap = m_swState->Snapshot();
                                if (snap.inClockQuery != prevQ && snap.outClockEnabledValid != 0U) {
                                    outBits = (snap.outClockEnabledValid ? kSmp2pOutClockValid : 0U) |
                                              (snap.outClockEnabled ? kSmp2pOutClockEnabled : 0U);
                                    m_outLastBits = outBits;
                                    respond = true;
                                }
                            }
                            KeReleaseSpinLock(&m_stateLock, irql);
                        }
                        // Never take CtrlLock under the GLINK mutex. Resume publishes
                        // valid + enabled only after both clock votes complete.
                        if ((bits & kSmp2pInClockQuery) && Wake && (!clkOn || respond)) {
                            (void)KeReleaseMutex(&m_ifaceMutex, FALSE);
                            Wake(WakeContext);
                            (void)KeWaitForSingleObject(&m_ifaceMutex, Executive, KernelMode, FALSE, nullptr);
                            respond = false;
                        }
                        if (respond && m_outOpen && m_iface.Write && m_outCtx != nullptr) {
                            const int32_t wrc = m_iface.Write(m_outCtx, outBits);
                            KIRQL irql = 0;
                            KeAcquireSpinLock(&m_stateLock, &irql);
                            m_outWriteStatus = wrc;
                            KeReleaseSpinLock(&m_stateLock, irql);
                        }
                    } else {
                        unchangedSticky = true;
                    }
                }
                (void)KeReleaseMutex(&m_ifaceMutex, FALSE);

                // Prevent busy-spin if qcglink uses a persistent NotificationEvent for inbound.
                if (unchangedSticky) {
                    LARGE_INTEGER backoff{};
                    backoff.QuadPart = -500000LL;  // 50 ms
                    if (KeWaitForSingleObject(&m_stopEvent, Executive, KernelMode, FALSE, &backoff) == STATUS_WAIT_0) {
                        break;
                    }
                }
            }
        }
        InterlockedExchange(&m_watcherRunning, 0L);
        ClearFlagAtomic(EPIIPA_FLAG_SMP2P_WATCHER_ON);
    }
    static NTSTATUS QuerySmp2pInterface(PDEVICE_OBJECT device, QC_SMP2P_INTERFACE* out) noexcept {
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
        next->Parameters.QueryInterface.InterfaceType = &kGuidQcSmp2pInterface;
        next->Parameters.QueryInterface.Size = kSmp2pIfaceSize;
        next->Parameters.QueryInterface.Version = kSmp2pIfaceVersion;
        next->Parameters.QueryInterface.Interface = reinterpret_cast<PINTERFACE>(out);
        next->Parameters.QueryInterface.InterfaceSpecificData = nullptr;
        NTSTATUS st = IoCallDriver(device, irp);
        if (st == STATUS_PENDING) {
            (void)KeWaitForSingleObject(&done, Executive, KernelMode, FALSE, nullptr);
            st = iosb.Status;
        }
        return st;
    }

    KSPIN_LOCK         m_stateLock{};
    KMUTEX             m_ifaceMutex{};
    KEVENT             m_stopEvent{};
    bool               m_readOk = false;
    PETHREAD           m_threadObj = nullptr;
    Smp2pIpaState*     m_swState = nullptr;
    volatile LONG*     m_flagsPtr = nullptr;
    volatile LONG      m_clockActive = 0L;
    volatile LONG      m_watcherRunning = 0L;
    PFILE_OBJECT       m_fileObj = nullptr;
    QC_SMP2P_INTERFACE m_iface{};
    BOOLEAN            m_ifaceOpen = FALSE;
    BOOLEAN            m_outOpen = FALSE;
    BOOLEAN            m_inOpen = FALSE;
    PVOID              m_outCtx = nullptr;
    PVOID              m_inCtx = nullptr;
    uint32_t           m_ifaceStatus = 0U;
    int32_t            m_outCreateStatus = 0;
    int32_t            m_inRegStatus = 0;
    int32_t            m_outWriteStatus = 0;
    uint32_t           m_outLastBits = 0U;
    uint32_t           m_inLastBits = 0U;
};

}  // namespace epi::modem::ipa_drv
