// SPDX-License-Identifier: MIT
// Kernel-mode \Device\IPC (qcipcrouter7325.sys, ACPI\QCOM0A0D) QMI client for EpiMbb.sys.
// Uses qcipcrouter7325.sys's native direct KMDF QUERY_INTERFACE
// ({80932dc7-7f69-4040-9312-f9997d587c76}, Size=0x100, Version=1) — matching all shipping
// Qualcomm KMDF cellular drivers — eliminating WAIT_DATA / READ / WRITE / CREATE_PORT IRPs.
//
// Safety invariants:
//   - PASSIVE_LEVEL caller path (EvtMbimWorkItem); bounded timeouts so WwanSvc never hangs.
//   - Zero floating-point, zero STL, zero per-packet pool allocations.
//   - Manual-reset NotificationEvent + KSPIN_LOCK ring (zero lost-wakeup races).
//   - Lock hierarchy: never hold rxLock or rxCbMutex across qcipcrouter close()/send().
//   - WDFIOTARGET kept open until after IPCR_EVENT_CLOSED(5) fires on every closed port.
#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../common/mbim_qmi_map.hxx"

// {80932dc7-7f69-4040-9312-f9997d587c76}
DEFINE_GUID(GUID_IPC_ROUTER_INTERFACE,
            0x80932dc7, 0x7f69, 0x4040, 0x93, 0x12, 0xf9, 0x99, 0x7d, 0x58, 0x7c, 0x76);

namespace epi::modem::mbb {

constexpr USHORT kIpcrInterfaceSize    = 0x100u;
constexpr USHORT kIpcrInterfaceVersion = 1u;

constexpr int kIpcrRcSuccess         = 0;
constexpr int kIpcrRcBusy            = 8;
constexpr int kIpcrRcInvalidEndpoint = 11;

constexpr uint32_t kIpcrFindCap        = 16u;
constexpr size_t   kIpcrMaxPayload     = 4096u;
constexpr size_t   kIpcrRxRingDepth    = 8u;
constexpr uint32_t kIpcrCtrlTimeoutMs  = 3000u;

struct IPCR_ADDR {
    uint32_t node_id;  // 0 = MPSS, 0xFFFFFFFF = local AP
    uint32_t port_id;
};
static_assert(sizeof(IPCR_ADDR) == 8u, "IPCR_ADDR ABI");

struct IPCR_SERVICE_NAME {
    uint32_t service;
    uint32_t instance;  // low 8 bits = QMI version when instance_mask = 0xFF
};
static_assert(sizeof(IPCR_SERVICE_NAME) == 8u, "IPCR_SERVICE_NAME ABI");

struct IPCR_SERVER_INFO {
    uint32_t service;
    uint32_t instance;
    uint32_t node_id;
    uint32_t port_id;
};
static_assert(sizeof(IPCR_SERVER_INFO) == 16u, "IPCR_SERVER_INFO ABI");

struct IPCR_OPEN_OPTIONS {
    uint32_t flags;
    uint32_t priority;
    uint64_t scope;
};
static_assert(sizeof(IPCR_OPEN_OPTIONS) == 16u, "IPCR_OPEN_OPTIONS ABI");

enum IPCR_EVENT_TYPE : uint32_t {
    IPCR_EVENT_NEW_SERVER    = 1u,
    IPCR_EVENT_REMOVE_SERVER = 2u,
    IPCR_EVENT_REMOVE_CLIENT = 3u,
    IPCR_EVENT_RESUME_TX     = 4u,
    IPCR_EVENT_CLOSED        = 5u,
};

using PFN_IPCR_RX_CB = void(NTAPI*)(
    void* ipc_handle,
    void* cb_data,
    void* pkt_list,
    const IPCR_ADDR* src_addr,
    uint32_t payload_len,
    uint8_t confirm_rx);

using PFN_IPCR_EVENT_CB = void(NTAPI*)(
    void* ipc_handle,
    void* cb_data,
    uint32_t event,
    const void* info);

// Exact 0x100-byte direct KMDF QUERY_INTERFACE exported by qcipcrouter7325.sys.
struct IPC_ROUTER_INTERFACE {
    INTERFACE Header;  // +0x00..+0x1F (Size=0x100, Version=1)

    int (NTAPI* open_with_options)(
        void** out_handle,
        uint32_t port_id,
        PFN_IPCR_RX_CB rx_cb,
        void* rx_cb_data,
        PFN_IPCR_EVENT_CB event_cb,
        void* event_cb_data,
        const IPCR_OPEN_OPTIONS* options);                                 // +0x20
    int (NTAPI* close)(void* handle);                                      // +0x28
    int (NTAPI* send)(void* handle, const IPCR_ADDR* dst_addr,
                      const void* buf, uint32_t len);                      // +0x30
    void* (NTAPI* pkt_alloc_tx)(void);                                     // +0x38
    int (NTAPI* send_pkt)(void* handle, const IPCR_ADDR* dst_addr,
                          void* pkt_list);                                 // +0x40
    int (NTAPI* register_server)(void* handle,
                                 const IPCR_SERVICE_NAME* name);           // +0x48
    int (NTAPI* unregister_server)(void* handle,
                                   const IPCR_SERVICE_NAME* name);         // +0x50
    int (NTAPI* find_all_servers)(void* handle,
                                  const IPCR_SERVICE_NAME* name,
                                  IPCR_SERVER_INFO* servers,
                                  uint32_t* num_entries,
                                  uint32_t* num_servers,
                                  uint32_t instance_mask);                 // +0x58
    int (NTAPI* resume_tx)(void* handle, const IPCR_ADDR* src_addr);       // +0x60
    void* (NTAPI* pkt_alloc_10)(void);                                     // +0x68
    uint32_t (NTAPI* pkt_write)(void** pkt_list_ptr,
                                const void* src, uint32_t len);            // +0x70
    uint32_t (NTAPI* pkt_read)(void** pkt_list_ptr,
                               void* dst, uint32_t len);                   // +0x78
    uint32_t (NTAPI* pkt_read_dup)(void** pkt_list_ptr,
                                   void* dst, uint32_t len);               // +0x80
    void (NTAPI* pkt_free)(void** pkt_list_ptr);                           // +0x88
    void* (NTAPI* pkt_peek)(void* pkt_list, uint32_t min_len);             // +0x90
    void* reserved_qsocket_find;                                           // +0x98
    void* reserved_qsocket[12];                                            // +0xA0..+0xFF
};

static_assert(sizeof(IPC_ROUTER_INTERFACE) == kIpcrInterfaceSize, "IPC_ROUTER_INTERFACE size");
static_assert(offsetof(IPC_ROUTER_INTERFACE, open_with_options) == 0x20u, "slot 0x20");
static_assert(offsetof(IPC_ROUTER_INTERFACE, close) == 0x28u, "slot 0x28");
static_assert(offsetof(IPC_ROUTER_INTERFACE, send) == 0x30u, "slot 0x30");
static_assert(offsetof(IPC_ROUTER_INTERFACE, find_all_servers) == 0x58u, "slot 0x58");
static_assert(offsetof(IPC_ROUTER_INTERFACE, resume_tx) == 0x60u, "slot 0x60");
static_assert(offsetof(IPC_ROUTER_INTERFACE, pkt_read) == 0x78u, "slot 0x78");
static_assert(offsetof(IPC_ROUTER_INTERFACE, pkt_free) == 0x88u, "slot 0x88");

class IpcrKmClient final : public mbim_map::IQmiInvoker {
public:
    IpcrKmClient() noexcept = default;
    ~IpcrKmClient() noexcept = default;

    NTSTATUS Init(_In_ WDFDEVICE device) noexcept {
        m_device = device;
        WDF_OBJECT_ATTRIBUTES attr{};
        WDF_OBJECT_ATTRIBUTES_INIT(&attr);
        attr.ParentObject = device;
        NTSTATUS st = WdfWaitLockCreate(&attr, &m_lock);
        if (!NT_SUCCESS(st)) return st;

        RtlZeroMemory(&m_iface, sizeof(m_iface));
        RtlZeroMemory(m_cache, sizeof(m_cache));
        for (size_t i = 0; i < kMaxPorts; ++i) {
            PortSlot& ps = m_ports[i];
            RtlZeroMemory(&ps, sizeof(ps));
            ps.owner = this;
            ps.port_idx = static_cast<uint32_t>(i);
            KeInitializeSpinLock(&ps.rx_lock);
            KeInitializeMutex(&ps.rx_cb_mutex, 0u);
            KeInitializeEvent(&ps.rx_event, NotificationEvent, FALSE);
            KeInitializeEvent(&ps.tx_resume_event, SynchronizationEvent, FALSE);
            KeInitializeEvent(&ps.closed_event, NotificationEvent, FALSE);
        }
        return STATUS_SUCCESS;
    }

    void Close() noexcept {
        if (!m_lock || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
        SetWmsIndicationCallback(nullptr, nullptr);
        WdfWaitLockAcquire(m_lock, nullptr);
        CloseAllPortsLocked();
        CloseIfaceTargetLocked();
        WdfWaitLockRelease(m_lock);
    }

    using WmsIndReadyCallback = void (*)(void* ctx) noexcept;

    void SetWmsIndicationCallback(WmsIndReadyCallback cb, void* ctx) noexcept {
        if (!m_lock) return;
        KIRQL oldIrql = PASSIVE_LEVEL;
        KeAcquireSpinLock(&m_ports[kPortWms].rx_lock, &oldIrql);
        m_wms_ind_cb = cb;
        m_wms_ind_ctx = ctx;
        KeReleaseSpinLock(&m_ports[kPortWms].rx_lock, oldIrql);
    }

    void InvalidateCache() noexcept {
        if (!m_lock || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
        WdfWaitLockAcquire(m_lock, nullptr);
        RtlZeroMemory(m_cache, sizeof(m_cache));
        InterlockedExchange(&m_cache_dirty, 0L);
        WdfWaitLockRelease(m_lock);
    }

    bool Call(uint32_t service_id, uint16_t msg_id, const uint8_t* req, size_t req_len,
              uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept override {
        return CallOnPort(0u, service_id, msg_id, req, req_len, resp, resp_cap, resp_len, timeout_ms);
    }

    bool CallScoped(uint32_t service_id, uint8_t scope_id, uint16_t msg_id,
                    const uint8_t* req, size_t req_len,
                    uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept override {
        // Dedicated IPC Router ports for WDS IPv4/IPv6 (slots 1..4) so dual-stack sessions coexist
        // cleanly and NEVER alias onto the control port (slot 0) or WMS port (slot 5).
        if (scope_id >= kWdsScopeCount) {
            resp_len = 0u;
            m_fail_stage = 0x10u;
            m_fail_svc = service_id;
            m_fail_msg = msg_id;
            m_fail_port = scope_id;
            ++m_fail_count;
            return false;
        }
        const size_t portIdx = 1u + static_cast<size_t>(scope_id);
        return CallOnPort(portIdx, service_id, msg_id, req, req_len, resp, resp_cap, resp_len, timeout_ms);
    }

    bool CallWms(uint16_t msg_id, const uint8_t* req, size_t req_len,
                 uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept override {
        return CallOnPort(kPortWms, mbim_map::qmi_k::kSvcWms, msg_id, req, req_len,
                          resp, resp_cap, resp_len, timeout_ms);
    }

    bool PopWmsIndication(uint8_t* out, size_t out_cap, size_t& out_len) noexcept override {
        out_len = 0u;
        if (!m_lock || !out || out_cap == 0u) return false;
        KIRQL oldIrql = PASSIVE_LEVEL;
        KeAcquireSpinLock(&m_ports[kPortWms].rx_lock, &oldIrql);
        if (m_wms_ind_count == 0u) {
            KeReleaseSpinLock(&m_ports[kPortWms].rx_lock, oldIrql);
            return false;
        }
        const WmsIndSlot& slot = m_wms_ind_ring[m_wms_ind_head];
        const uint32_t n = slot.len;
        const bool fits = (n <= out_cap);
        if (fits) {
            memcpy(out, slot.data, n);
        }
        m_wms_ind_head = static_cast<uint32_t>((m_wms_ind_head + 1u) % kMaxWmsInds);
        --m_wms_ind_count;
        KeReleaseSpinLock(&m_ports[kPortWms].rx_lock, oldIrql);
        if (!fits) return false;
        out_len = n;
        return true;
    }

    void SleepMs(uint32_t ms) noexcept override {
        if (ms == 0u || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
        const uint32_t clamped = (ms > 1000u) ? 1000u : ms;
        LARGE_INTEGER delay{};
        delay.QuadPart = WDF_REL_TIMEOUT_IN_MS(clamped);
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }

    ULONG Mode() const noexcept { return m_iface_ready ? 1u : 0u; }  // 1 = direct KMDF QI
    ULONG LastFailStage() const noexcept { return m_fail_stage; }
    ULONG LastFailNt() const noexcept { return static_cast<ULONG>(m_fail_nt); }
    ULONG LastFailSvc() const noexcept { return m_fail_svc; }
    ULONG LastFailMsg() const noexcept { return m_fail_msg; }
    ULONG LastFailPort() const noexcept { return m_fail_port; }
    ULONG FailCount() const noexcept { return m_fail_count; }
    ULONG OkCount() const noexcept { return m_ok_count; }
    ULONG ReopenCount() const noexcept { return m_reopens; }
    ULONG RxTotal() const noexcept { return static_cast<ULONG>(InterlockedCompareExchange(&m_rx_total, 0L, 0L)); }
    ULONG RxMismatch() const noexcept { return m_rx_mismatch; }
    ULONG LastDropInfo() const noexcept { return m_last_drop; }
    ULONG WmsIndCount() const noexcept { return static_cast<ULONG>(InterlockedCompareExchange(&m_wms_ind_total, 0L, 0L)); }
    ULONG WmsIndDropped() const noexcept { return static_cast<ULONG>(InterlockedCompareExchange(&m_wms_ind_dropped, 0L, 0L)); }

private:
    struct ServiceCacheEntry {
        uint32_t service_id;
        IPCR_ADDR addr;
        BOOLEAN valid;
    };

    struct RxSlot {
        IPCR_ADDR src;
        uint32_t len;
        uint8_t data[kIpcrMaxPayload];
    };

    struct PortSlot {
        IpcrKmClient* owner;
        uint32_t port_idx;
        void* handle;
        BOOLEAN open;

        KSPIN_LOCK rx_lock;
        KMUTEX rx_cb_mutex;
        KEVENT rx_event;
        KEVENT tx_resume_event;
        KEVENT closed_event;

        uint32_t rx_head;
        uint32_t rx_tail;
        uint32_t rx_count;
        uint8_t rx_staging[kIpcrMaxPayload];
        RxSlot rx_ring[kIpcrRxRingDepth];
    };

    static constexpr size_t kCacheSlots     = 8u;
    static constexpr size_t kWdsScopeCount  = 4u;   // slots 1..4 = WDS scoped (sid 0/1 x v4/v6)
    static constexpr size_t kPortWms        = 5u;   // slot 5 = persistent WMS (0x05) + indications
    static constexpr size_t kMaxPorts       = 6u;   // 0=ctrl, 1..4=WDS scoped, 5=WMS
    static constexpr size_t kMaxWmsInds     = 8u;
    static constexpr size_t kWmsIndMaxBytes = 1024u;

    struct WmsIndSlot {
        uint32_t len;
        uint8_t data[kWmsIndMaxBytes];
    };

    static void NTAPI StaticRxCb(void* ipc_handle, void* cb_data, void* pkt_list,
                                 const IPCR_ADDR* src_addr, uint32_t payload_len,
                                 uint8_t confirm_rx) {
        PortSlot* ps = static_cast<PortSlot*>(cb_data);
        if (!ps || !ps->owner) return;
        ps->owner->OnRxPacket(ps, ipc_handle, pkt_list, src_addr, payload_len, confirm_rx);
    }

    static void NTAPI StaticEventCb(void* ipc_handle, void* cb_data, uint32_t event,
                                    const void* info) {
        UNREFERENCED_PARAMETER(ipc_handle);
        UNREFERENCED_PARAMETER(info);
        PortSlot* ps = static_cast<PortSlot*>(cb_data);
        if (!ps || !ps->owner) return;
        ps->owner->OnEvent(ps, event);
    }

    void OnRxPacket(PortSlot* ps, void* ipc_handle, void* pkt_list,
                    const IPCR_ADDR* src_addr, uint32_t payload_len,
                    uint8_t confirm_rx) noexcept {
        InterlockedIncrement(&m_rx_total);
        void* pkt = pkt_list;

        if (!m_iface_ready || !m_iface.pkt_read || !m_iface.pkt_free) {
            return;
        }

        // qcipcrouter7325.sys invokes rx_cb at PASSIVE_LEVEL on its GLINK RX thread.
        const bool canWait = (KeGetCurrentIrql() == PASSIVE_LEVEL);
        if (canWait) {
            (void)KeWaitForSingleObject(&ps->rx_cb_mutex, Executive, KernelMode, FALSE, nullptr);
        }

        uint32_t copyLen = 0u;
        if (pkt != nullptr && payload_len > 0u) {
            const uint32_t want = (payload_len <= kIpcrMaxPayload) ? payload_len
                                                                   : static_cast<uint32_t>(kIpcrMaxPayload);
            copyLen = m_iface.pkt_read(&pkt, ps->rx_staging, want);
        }
        if (pkt != nullptr) {
            m_iface.pkt_free(&pkt);
        }
        if (confirm_rx != 0u && m_iface.resume_tx && src_addr != nullptr) {
            (void)m_iface.resume_tx(ipc_handle, src_addr);
        }

        if (copyLen > 0u && src_addr != nullptr && payload_len <= kIpcrMaxPayload) {
            if (ps->port_idx == kPortWms &&
                copyLen >= mbim_map::qmi_k::kHeaderSize &&
                ps->rx_staging[0u] == mbim_map::qmi_k::kFlagIndication) {
                // Separate unsolicited QMI WMS indications into dedicated FIFO ring so
                // CallOnPort() never discards them while matching synchronous responses.
                WmsIndReadyCallback indCb = nullptr;
                void* indCtx = nullptr;
                KIRQL oldIrql = PASSIVE_LEVEL;
                KeAcquireSpinLock(&ps->rx_lock, &oldIrql);
                if (copyLen <= kWmsIndMaxBytes) {
                    if (m_wms_ind_count >= kMaxWmsInds) {
                        m_wms_ind_head = static_cast<uint32_t>((m_wms_ind_head + 1u) % kMaxWmsInds);
                        --m_wms_ind_count;
                        InterlockedIncrement(&m_wms_ind_dropped);
                    }
                    WmsIndSlot& dst = m_wms_ind_ring[m_wms_ind_tail];
                    dst.len = copyLen;
                    memcpy(dst.data, ps->rx_staging, copyLen);
                    m_wms_ind_tail = static_cast<uint32_t>((m_wms_ind_tail + 1u) % kMaxWmsInds);
                    ++m_wms_ind_count;
                    InterlockedIncrement(&m_wms_ind_total);
                    indCb = m_wms_ind_cb;
                    indCtx = m_wms_ind_ctx;
                } else {
                    InterlockedIncrement(&m_wms_ind_dropped);
                }
                KeReleaseSpinLock(&ps->rx_lock, oldIrql);
                if (canWait) {
                    KeReleaseMutex(&ps->rx_cb_mutex, FALSE);
                }
                if (indCb) {
                    indCb(indCtx);
                }
                return;
            }

            KIRQL oldIrql = PASSIVE_LEVEL;
            KeAcquireSpinLock(&ps->rx_lock, &oldIrql);
            if (ps->rx_count >= kIpcrRxRingDepth) {
                // Overwrite oldest unread entry so fresh responses are never dropped by stale indications.
                ps->rx_head = static_cast<uint32_t>((ps->rx_head + 1u) % kIpcrRxRingDepth);
                --ps->rx_count;
            }
            RxSlot& dst = ps->rx_ring[ps->rx_tail];
            dst.src = *src_addr;
            dst.len = copyLen;
            memcpy(dst.data, ps->rx_staging, copyLen);
            ps->rx_tail = static_cast<uint32_t>((ps->rx_tail + 1u) % kIpcrRxRingDepth);
            ++ps->rx_count;
            KeSetEvent(&ps->rx_event, IO_NO_INCREMENT, FALSE);
            KeReleaseSpinLock(&ps->rx_lock, oldIrql);
        }

        if (canWait) {
            KeReleaseMutex(&ps->rx_cb_mutex, FALSE);
        }
    }

    void OnEvent(PortSlot* ps, uint32_t event) noexcept {
        if (event == IPCR_EVENT_CLOSED) {
            KeSetEvent(&ps->closed_event, IO_NO_INCREMENT, FALSE);
        } else if (event == IPCR_EVENT_RESUME_TX) {
            KeSetEvent(&ps->tx_resume_event, IO_NO_INCREMENT, FALSE);
        } else if (event == IPCR_EVENT_NEW_SERVER || event == IPCR_EVENT_REMOVE_SERVER ||
                   event == IPCR_EVENT_REMOVE_CLIENT) {
            InterlockedExchange(&m_cache_dirty, 1L);
        }
    }

    bool CallOnPort(size_t portIdx, uint32_t service_id, uint16_t msg_id,
                    const uint8_t* req, size_t req_len,
                    uint8_t* resp, size_t resp_cap, size_t& resp_len,
                    uint32_t timeout_ms) noexcept {
        resp_len = 0;
        if (!m_lock || !req || !resp || portIdx >= kMaxPorts ||
            req_len < mbim_map::qmi_k::kHeaderSize || req_len > kIpcrMaxPayload) {
            return false;
        }
        if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
            return false;
        }

        const uint32_t effective_timeout =
            (timeout_ms == 0u) ? kIpcrCtrlTimeoutMs : ((timeout_ms > 60000u) ? 60000u : timeout_ms);

        WdfWaitLockAcquire(m_lock, nullptr);
        const uint16_t expected_txn = mbim_map::LoadU16(req + 1u);

        if (InterlockedExchange(&m_cache_dirty, 0L) != 0L) {
            RtlZeroMemory(m_cache, sizeof(m_cache));
        }

        bool ok = false;
        if (!NT_SUCCESS(EnsurePortOpenLocked(portIdx))) {
            RecordFailLocked(1u, m_fail_nt, portIdx, service_id, msg_id);
            WdfWaitLockRelease(m_lock);
            return false;
        }

        IPCR_ADDR to{};
        if (!ResolveServiceLocked(portIdx, service_id, msg_id, to)) {
            WdfWaitLockRelease(m_lock);
            return false;
        }

        // Send datagram (with TX-busy backoff via IPCR_EVENT_RESUME_TX).
        if (!SendDatagramLocked(portIdx, service_id, msg_id, to, req, req_len)) {
            InvalidateServiceLocked(service_id);
            WdfWaitLockRelease(m_lock);
            return false;
        }

        // Receive up to 32 incoming datagrams until we match peer, RESP flag, txn_id, and msg_id.
        const ULONGLONG start_tick = KeQueryInterruptTime();
        const ULONGLONG budget_100ns = static_cast<ULONGLONG>(effective_timeout) * 10000ULL;

        for (unsigned i = 0; i < 32u; ++i) {
            const ULONGLONG elapsed = KeQueryInterruptTime() - start_tick;
            if (elapsed >= budget_100ns) {
                RecordFailLocked(4u, STATUS_IO_TIMEOUT, portIdx, service_id, msg_id);
                break;
            }
            uint32_t rem_ms = static_cast<uint32_t>((budget_100ns - elapsed) / 10000ULL);
            if (rem_ms == 0u) rem_ms = 1u;

            IPCR_ADDR from{};
            size_t got_len = 0;
            if (!PopRxDatagramLocked(portIdx, service_id, msg_id, from, m_rx_payload,
                                     sizeof(m_rx_payload), got_len, rem_ms)) {
                break;
            }

            if (from.node_id != to.node_id || from.port_id != to.port_id ||
                got_len < mbim_map::qmi_k::kHeaderSize) {
                ++m_rx_mismatch;
                m_last_drop = (static_cast<ULONG>(from.node_id & 0xFFu)) |
                              (static_cast<ULONG>(from.port_id & 0xFFFFu) << 8) |
                              (static_cast<ULONG>(got_len & 0xFFu) << 24);
                continue;
            }

            const uint8_t flags = m_rx_payload[0u];
            const uint16_t txn  = mbim_map::LoadU16(m_rx_payload + 1u);
            const uint16_t mid  = mbim_map::LoadU16(m_rx_payload + 3u);
            if (flags == mbim_map::qmi_k::kFlagResponse && txn == expected_txn && mid == msg_id) {
                if (got_len <= resp_cap) {
                    memcpy(resp, m_rx_payload, got_len);
                    resp_len = got_len;
                    ok = true;
                    ++m_ok_count;
                } else {
                    RecordFailLocked(6u, STATUS_BUFFER_TOO_SMALL, portIdx, service_id, msg_id);
                }
                break;
            }

            // Unsolicited indication or delayed response from an earlier timed-out call: skip cleanly.
            ++m_rx_mismatch;
            m_last_drop = static_cast<ULONG>(flags) |
                          (static_cast<ULONG>(mid) << 8) |
                          (static_cast<ULONG>(txn & 0xFFu) << 24);
        }

        if (!ok) {
            InvalidateServiceLocked(service_id);
        }

        WdfWaitLockRelease(m_lock);
        return ok;
    }

    NTSTATUS EnsureIfaceLocked() noexcept {
        if (m_iface_ready && m_target) return STATUS_SUCCESS;

        DECLARE_CONST_UNICODE_STRING(devName, L"\\Device\\IPC");
        WDFIOTARGET target = nullptr;
        NTSTATUS st = WdfIoTargetCreate(m_device, WDF_NO_OBJECT_ATTRIBUTES, &target);
        if (!NT_SUCCESS(st)) {
            m_fail_nt = st;
            return st;
        }

        // Exact open parameters verified from qcremoteat7325.sys (0x99cc..0x9aa4).
        WDF_IO_TARGET_OPEN_PARAMS openParams{};
        WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &devName, GENERIC_READ | GENERIC_WRITE);
        openParams.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE;
        openParams.CreateDisposition = FILE_OPEN;
        openParams.CreateOptions = FILE_NON_DIRECTORY_FILE;
        st = WdfIoTargetOpen(target, &openParams);
        if (!NT_SUCCESS(st)) {
            m_fail_nt = st;
            WdfObjectDelete(target);
            return st;
        }

        IPC_ROUTER_INTERFACE iface{};
        st = WdfIoTargetQueryForInterface(
            target,
            &GUID_IPC_ROUTER_INTERFACE,
            reinterpret_cast<PINTERFACE>(&iface),
            kIpcrInterfaceSize,
            kIpcrInterfaceVersion,
            nullptr);
        if (!NT_SUCCESS(st) ||
            !iface.open_with_options || !iface.close || !iface.send ||
            !iface.find_all_servers || !iface.pkt_read || !iface.pkt_free) {
            if (NT_SUCCESS(st) && iface.Header.InterfaceDereference) {
                iface.Header.InterfaceDereference(iface.Header.Context);
            }
            m_fail_nt = NT_SUCCESS(st) ? STATUS_REVISION_MISMATCH : st;
            WdfIoTargetClose(target);
            WdfObjectDelete(target);
            return m_fail_nt;
        }

        m_target = target;
        m_iface = iface;
        m_iface_ready = TRUE;
        return STATUS_SUCCESS;
    }

    NTSTATUS EnsurePortOpenLocked(size_t portIdx) noexcept {
        NTSTATUS st = EnsureIfaceLocked();
        if (!NT_SUCCESS(st)) return st;

        PortSlot& ps = m_ports[portIdx];
        if (ps.open && ps.handle) return STATUS_SUCCESS;

        // Reset ring and events before registering with qcipcrouter.
        KIRQL oldIrql = PASSIVE_LEVEL;
        KeAcquireSpinLock(&ps.rx_lock, &oldIrql);
        ps.rx_head = ps.rx_tail = ps.rx_count = 0u;
        if (portIdx == kPortWms) {
            m_wms_ind_head = m_wms_ind_tail = m_wms_ind_count = 0u;
        }
        KeClearEvent(&ps.rx_event);
        KeReleaseSpinLock(&ps.rx_lock, oldIrql);
        KeClearEvent(&ps.tx_resume_event);
        KeClearEvent(&ps.closed_event);

        void* handle = nullptr;
        const int rc = m_iface.open_with_options(
            &handle,
            0u,  // auto-assign ephemeral port
            &StaticRxCb,
            &ps,
            &StaticEventCb,
            &ps,
            nullptr);  // default options (priority=2, scope=~0ULL)
        if (rc != kIpcrRcSuccess || handle == nullptr) {
            m_fail_nt = static_cast<NTSTATUS>(0xE0000100UL | static_cast<ULONG>(rc & 0xFF));
            return m_fail_nt;
        }

        ps.handle = handle;
        ps.open = TRUE;
        ++m_reopens;
        return STATUS_SUCCESS;
    }

    void ClosePortLocked(size_t portIdx) noexcept {
        PortSlot& ps = m_ports[portIdx];
        if (!ps.open || !ps.handle) return;

        void* h = ps.handle;
        ps.handle = nullptr;
        ps.open = FALSE;

        if (m_iface_ready && m_iface.close) {
            KeClearEvent(&ps.closed_event);
            const int rc = m_iface.close(h);
            if (rc == kIpcrRcSuccess) {
                LARGE_INTEGER waitTo{};
                waitTo.QuadPart = WDF_REL_TIMEOUT_IN_MS(2000u);
                (void)KeWaitForSingleObject(&ps.closed_event, Executive, KernelMode, FALSE, &waitTo);
            }
        }

        KIRQL oldIrql = PASSIVE_LEVEL;
        KeAcquireSpinLock(&ps.rx_lock, &oldIrql);
        ps.rx_head = ps.rx_tail = ps.rx_count = 0u;
        if (portIdx == kPortWms) {
            m_wms_ind_head = m_wms_ind_tail = m_wms_ind_count = 0u;
        }
        KeClearEvent(&ps.rx_event);
        KeReleaseSpinLock(&ps.rx_lock, oldIrql);
    }

    void CloseAllPortsLocked() noexcept {
        for (size_t i = 0; i < kMaxPorts; ++i) {
            ClosePortLocked(i);
        }
        RtlZeroMemory(m_cache, sizeof(m_cache));
    }

    void CloseIfaceTargetLocked() noexcept {
        if (m_iface_ready && m_iface.Header.InterfaceDereference) {
            m_iface.Header.InterfaceDereference(m_iface.Header.Context);
        }
        m_iface_ready = FALSE;
        RtlZeroMemory(&m_iface, sizeof(m_iface));
        if (m_target) {
            WdfIoTargetClose(m_target);
            WdfObjectDelete(m_target);
            m_target = nullptr;
        }
    }

    void InvalidateServiceLocked(uint32_t service_id) noexcept {
        for (size_t i = 0; i < kCacheSlots; ++i) {
            if (m_cache[i].valid && m_cache[i].service_id == service_id) {
                m_cache[i].valid = FALSE;
            }
        }
    }

    void RecordFailLocked(ULONG stage, NTSTATUS nt, size_t portIdx, uint32_t service_id, uint16_t msg_id) noexcept {
        m_fail_stage = stage;
        m_fail_nt = nt;
        m_fail_port = static_cast<ULONG>(portIdx);
        m_fail_svc = service_id;
        m_fail_msg = msg_id;
        ++m_fail_count;
    }

    bool ResolveServiceLocked(size_t portIdx, uint32_t service_id, uint16_t msg_id, IPCR_ADDR& out_addr) noexcept {
        for (size_t i = 0; i < kCacheSlots; ++i) {
            if (m_cache[i].valid && m_cache[i].service_id == service_id) {
                out_addr = m_cache[i].addr;
                return true;
            }
        }

        IPCR_SERVICE_NAME name{service_id, 1u};
        uint32_t count = kIpcrFindCap;
        uint32_t total = 0u;
        RtlZeroMemory(m_find_entries, sizeof(m_find_entries));

        const int rc = m_iface.find_all_servers(nullptr, &name, m_find_entries, &count, &total, 0xFFu);
        if (rc != kIpcrRcSuccess || count == 0u || count > kIpcrFindCap) {
            RecordFailLocked(2u,
                             (rc == kIpcrRcSuccess) ? STATUS_NOT_FOUND
                                                    : static_cast<NTSTATUS>(0xE0000200UL | static_cast<ULONG>(rc & 0xFF)),
                             portIdx, service_id, msg_id);
            return false;
        }

        // FIND_SERVICES is unsorted in qcipcrouter7325.sys: explicitly prefer MPSS (node_id == 0)
        // with lowest port_id, falling back to entry 0 only if no node 0 exists.
        size_t bestIdx = 0u;
        bool foundMpss = false;
        for (uint32_t i = 0u; i < count; ++i) {
            if (m_find_entries[i].node_id == 0u) {
                if (!foundMpss || m_find_entries[i].port_id < m_find_entries[bestIdx].port_id) {
                    bestIdx = i;
                    foundMpss = true;
                }
            }
        }
        out_addr.node_id = m_find_entries[bestIdx].node_id;
        out_addr.port_id = m_find_entries[bestIdx].port_id;

        size_t slot = service_id % kCacheSlots;
        for (size_t i = 0; i < kCacheSlots; ++i) {
            if (!m_cache[i].valid || m_cache[i].service_id == service_id) {
                slot = i;
                break;
            }
        }
        m_cache[slot].service_id = service_id;
        m_cache[slot].addr = out_addr;
        m_cache[slot].valid = TRUE;
        return true;
    }

    bool SendDatagramLocked(size_t portIdx, uint32_t service_id, uint16_t msg_id,
                            const IPCR_ADDR& to, const uint8_t* payload, size_t len) noexcept {
        PortSlot& ps = m_ports[portIdx];
        if (!ps.open || !ps.handle || len == 0u || len > kIpcrMaxPayload) return false;

        int lastRc = -1;
        for (unsigned attempt = 0u; attempt < 25u; ++attempt) {
            const int rc = m_iface.send(ps.handle, &to, payload, static_cast<uint32_t>(len));
            lastRc = rc;
            if (rc == kIpcrRcSuccess) {
                return true;
            }
            if (rc == kIpcrRcBusy && attempt + 1u < 25u) {
                LARGE_INTEGER waitTo{};
                waitTo.QuadPart = WDF_REL_TIMEOUT_IN_MS(20u);
                (void)KeWaitForSingleObject(&ps.tx_resume_event, Executive, KernelMode, FALSE, &waitTo);
                continue;
            }
            break;
        }
        RecordFailLocked(3u, static_cast<NTSTATUS>(0xE0000300UL | static_cast<ULONG>(lastRc & 0xFF)),
                         portIdx, service_id, msg_id);
        return false;
    }

    bool PopRxDatagramLocked(size_t portIdx, uint32_t service_id, uint16_t msg_id,
                             IPCR_ADDR& from, uint8_t* out_payload, size_t out_cap,
                             size_t& out_len, uint32_t timeout_ms) noexcept {
        out_len = 0;
        PortSlot& ps = m_ports[portIdx];
        const ULONGLONG start = KeQueryInterruptTime();
        const ULONGLONG budget = static_cast<ULONGLONG>(timeout_ms) * 10000ULL;

        for (;;) {
            KIRQL oldIrql = PASSIVE_LEVEL;
            KeAcquireSpinLock(&ps.rx_lock, &oldIrql);
            if (ps.rx_count > 0u) {
                const RxSlot& src = ps.rx_ring[ps.rx_head];
                const uint32_t n = src.len;
                const bool fits = (n <= out_cap);
                if (fits) {
                    from = src.src;
                    memcpy(out_payload, src.data, n);
                }
                ps.rx_head = static_cast<uint32_t>((ps.rx_head + 1u) % kIpcrRxRingDepth);
                if (--ps.rx_count == 0u) {
                    KeClearEvent(&ps.rx_event);
                }
                KeReleaseSpinLock(&ps.rx_lock, oldIrql);
                if (!fits) {
                    RecordFailLocked(5u, STATUS_BUFFER_TOO_SMALL, portIdx, service_id, msg_id);
                    return false;
                }
                out_len = n;
                return true;
            }
            KeClearEvent(&ps.rx_event);
            KeReleaseSpinLock(&ps.rx_lock, oldIrql);

            const ULONGLONG elapsed = KeQueryInterruptTime() - start;
            if (elapsed >= budget) {
                RecordFailLocked(4u, STATUS_IO_TIMEOUT, portIdx, service_id, msg_id);
                return false;
            }
            LARGE_INTEGER relWait{};
            relWait.QuadPart = -static_cast<LONGLONG>(budget - elapsed);
            const NTSTATUS wst = KeWaitForSingleObject(&ps.rx_event, Executive, KernelMode, FALSE, &relWait);
            if (wst != STATUS_SUCCESS) {
                RecordFailLocked(4u, (wst == STATUS_TIMEOUT) ? STATUS_IO_TIMEOUT : wst,
                                 portIdx, service_id, msg_id);
                return false;
            }
        }
    }

    WDFDEVICE m_device = nullptr;
    WDFWAITLOCK m_lock = nullptr;
    WDFIOTARGET m_target = nullptr;
    IPC_ROUTER_INTERFACE m_iface = {};
    BOOLEAN m_iface_ready = FALSE;
    volatile LONG m_cache_dirty = 0L;
    mutable volatile LONG m_rx_total = 0L;

    PortSlot m_ports[kMaxPorts] = {};
    ServiceCacheEntry m_cache[kCacheSlots] = {};
    IPCR_SERVER_INFO m_find_entries[kIpcrFindCap] = {};

    WmsIndReadyCallback m_wms_ind_cb = nullptr;
    void* m_wms_ind_ctx = nullptr;
    uint32_t m_wms_ind_head = 0u;
    uint32_t m_wms_ind_tail = 0u;
    uint32_t m_wms_ind_count = 0u;
    mutable volatile LONG m_wms_ind_total = 0L;
    mutable volatile LONG m_wms_ind_dropped = 0L;
    WmsIndSlot m_wms_ind_ring[kMaxWmsInds] = {};

    ULONG m_fail_stage = 0u;
    NTSTATUS m_fail_nt = STATUS_SUCCESS;
    ULONG m_fail_svc = 0u;
    ULONG m_fail_msg = 0u;
    ULONG m_fail_port = 0u;
    ULONG m_fail_count = 0u;
    ULONG m_ok_count = 0u;
    ULONG m_reopens = 0u;
    ULONG m_rx_mismatch = 0u;
    ULONG m_last_drop = 0u;

    uint8_t m_rx_payload[kIpcrMaxPayload] = {};
};

}  // namespace epi::modem::mbb
