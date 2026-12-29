// SPDX-License-Identifier: MIT
// Pure C++17 ABI for Qualcomm Data IPC Router (\\.\IPC, ACPI\QCOM0A0D) and abstract IIpcTransport / QmiClient.
// Matches spacewar-sensors/src/ipcr/ipcr_abi.hxx and ADSP_SSC_SPEC.md section 3 byte-for-byte.
// Zero Win32/WDK dependencies; 100% host-testable and swappable to Tier 3 OSS QRTR.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "../common/qmi_wire.hxx"

namespace epi::modem::ipcr {

constexpr wchar_t kDevicePath[] = L"\\\\.\\IPC";

// CTL_CODE(FILE_DEVICE_NETWORK = 0x12, function, method, FILE_ANY_ACCESS = 0)
constexpr uint32_t Ioctl(uint32_t function, uint32_t method) { return (0x12u << 16) | (function << 2) | method; }

constexpr uint32_t kIoctlReadControlEvent = Ioctl(0x800, 0);  // 0x122000, METHOD_BUFFERED, 20 B out
constexpr uint32_t kIoctlFindServices = Ioctl(0x802, 0);      // 0x122008, METHOD_BUFFERED, 16 B in / 8+16*n B out
constexpr uint32_t kIoctlRegisterServer = Ioctl(0x803, 0);    // 0x12200C, METHOD_BUFFERED, 8 B in
constexpr uint32_t kIoctlRemoveServer = Ioctl(0x804, 0);      // 0x122010, METHOD_BUFFERED, 8 B in
constexpr uint32_t kIoctlWaitData = Ioctl(0x805, 3);          // 0x122017, METHOD_NEITHER, bytesReturned = msg len
constexpr uint32_t kIoctlWaitControlEvent = Ioctl(0x806, 3);  // 0x12201B, METHOD_NEITHER
constexpr uint32_t kIoctlCreatePort = Ioctl(0x807, 3);        // 0x12201F, METHOD_NEITHER
constexpr uint32_t kIoctlClosePort = Ioctl(0x808, 3);         // 0x122023, METHOD_NEITHER

static_assert(kIoctlReadControlEvent == 0x122000u);
static_assert(kIoctlFindServices == 0x122008u);
static_assert(kIoctlRegisterServer == 0x12200Cu);
static_assert(kIoctlRemoveServer == 0x122010u);
static_assert(kIoctlWaitData == 0x122017u);
static_assert(kIoctlWaitControlEvent == 0x12201Bu);
static_assert(kIoctlCreatePort == 0x12201Fu);
static_assert(kIoctlClosePort == 0x122023u);

struct FindRequest {
    uint32_t service;
    uint32_t instance;  // only low 8 bits (version) are compared by qcipcrouter7325.sys
    uint32_t mask;      // ignored by shipping driver (always 0xFF)
    uint32_t capacity;
};
static_assert(sizeof(FindRequest) == 16);

struct FindEntry {
    uint32_t service;
    uint32_t instance;
    uint32_t node;
    uint32_t port;
};
static_assert(sizeof(FindEntry) == 16);

struct ServerSpec {
    uint32_t service;
    uint32_t instance;
};
static_assert(sizeof(ServerSpec) == 8);

struct ControlEventRaw {
    std::array<uint8_t, 20> bytes{};
};
static_assert(sizeof(ControlEventRaw) == 20);

struct RouterAddress {
    uint32_t node = 0;
    uint32_t port = 0;

    bool operator==(const RouterAddress& o) const { return node == o.node && port == o.port; }
    bool operator!=(const RouterAddress& o) const { return !(*this == o); }
};

struct RouterService {
    uint32_t service = 0;
    uint32_t instance = 0;
    RouterAddress addr{};
};

constexpr size_t FindReplySize(uint32_t capacity) { return 8 + sizeof(FindEntry) * static_cast<size_t>(capacity); }

inline bool ParseFindReply(const uint8_t* data, size_t size, uint32_t capacity, std::vector<RouterService>& out) {
    if (!data || size < 8) return false;
    const uint32_t returned = qmi::LoadU32(data + 4);
    if (returned > capacity || size < FindReplySize(returned)) return false;
    for (uint32_t i = 0; i < returned; ++i) {
        const uint8_t* e = data + 8 + sizeof(FindEntry) * static_cast<size_t>(i);
        out.push_back(RouterService{qmi::LoadU32(e), qmi::LoadU32(e + 4),
                                    RouterAddress{qmi::LoadU32(e + 8), qmi::LoadU32(e + 12)}});
    }
    return true;
}

constexpr size_t kAddressSize = 8;
constexpr size_t kMaxDatagram = 0x10000;

inline std::vector<uint8_t> Frame(const RouterAddress& to, qmi::ByteSpan message) {
    std::vector<uint8_t> raw(kAddressSize + message.size);
    qmi::StoreU32(raw.data(), to.node);
    qmi::StoreU32(raw.data() + 4, to.port);
    if (message.size > 0) std::memcpy(raw.data() + kAddressSize, message.data, message.size);
    return raw;
}

inline bool Unframe(std::vector<uint8_t>& raw, RouterAddress& from) {
    if (raw.size() < kAddressSize) return false;
    from.node = qmi::LoadU32(raw.data());
    from.port = qmi::LoadU32(raw.data() + 4);
    raw.erase(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(kAddressSize));
    return true;
}

enum class TransportStatus : uint8_t {
    Ok = 0,
    Timeout,
    TransportError,
};

// Transport abstraction (implemented by IpcrWinPort on \\.\IPC today, and Tier 3 OSS QRTR later).
class IIpcTransport {
public:
    virtual ~IIpcTransport() = default;
    virtual TransportStatus FindServices(uint32_t service, uint32_t version, std::vector<RouterService>& out) = 0;
    virtual TransportStatus RegisterServer(uint32_t service, uint32_t instance) = 0;
    virtual TransportStatus RemoveServer(uint32_t service, uint32_t instance) = 0;
    virtual TransportStatus Send(const RouterAddress& to, qmi::ByteSpan message) = 0;
    virtual TransportStatus Receive(RouterAddress& from, std::vector<uint8_t>& message, uint32_t timeout_ms) = 0;
    virtual uint64_t NowMs() = 0;
};

// Host-testable QMI synchronous client over IIpcTransport.
class QmiClient {
public:
    explicit QmiClient(IIpcTransport& transport) : m_transport(transport) {}

    uint16_t NextTxnId() {
        if (m_next_txn == 0) m_next_txn = 1;
        return m_next_txn++;
    }

    // Sends a QMI request and waits for the matching QMI response (matching flags==RESP, txn_id, msg_id).
    TransportStatus Transact(const RouterAddress& to, qmi::ByteSpan request, std::vector<uint8_t>& response,
                             uint32_t timeout_ms = 3000) {
        response.clear();
        qmi::Header req_hdr{};
        if (!qmi::DecodeHeader(request, req_hdr)) return TransportStatus::TransportError;

        const TransportStatus s = m_transport.Send(to, request);
        if (s != TransportStatus::Ok) return s;

        const uint64_t deadline = m_transport.NowMs() + timeout_ms;
        for (;;) {
            const uint64_t now = m_transport.NowMs();
            if (now >= deadline) return TransportStatus::Timeout;
            const uint32_t rem = static_cast<uint32_t>(deadline - now);

            RouterAddress from{};
            std::vector<uint8_t> pkt;
            const TransportStatus rs = m_transport.Receive(from, pkt, rem);
            if (rs != TransportStatus::Ok) return rs;
            if (from != to) continue;

            qmi::Header hdr{};
            if (!qmi::DecodeHeader(qmi::ByteSpan(pkt), hdr)) continue;
            if (hdr.flags == qmi::kFlagResponse && hdr.txn_id == req_hdr.txn_id && hdr.msg_id == req_hdr.msg_id) {
                response = std::move(pkt);
                return TransportStatus::Ok;
            }
        }
    }

    // Sends a QMI request whose payload arrives in a follow-up QMI indication (e.g., PDC_LIST_CONFIGS).
    TransportStatus TransactWithIndication(const RouterAddress& to, qmi::ByteSpan request,
                                           std::vector<uint8_t>& response, uint16_t ind_msg_id,
                                           std::vector<uint8_t>& indication, uint32_t timeout_ms = 3000) {
        response.clear();
        indication.clear();
        qmi::Header req_hdr{};
        if (!qmi::DecodeHeader(request, req_hdr)) return TransportStatus::TransportError;

        const TransportStatus s = m_transport.Send(to, request);
        if (s != TransportStatus::Ok) return s;

        bool got_resp = false;
        const uint64_t deadline = m_transport.NowMs() + timeout_ms;
        for (;;) {
            const uint64_t now = m_transport.NowMs();
            if (now >= deadline) return got_resp ? TransportStatus::Timeout : TransportStatus::Timeout;
            const uint32_t rem = static_cast<uint32_t>(deadline - now);

            RouterAddress from{};
            std::vector<uint8_t> pkt;
            const TransportStatus rs = m_transport.Receive(from, pkt, rem);
            if (rs != TransportStatus::Ok) return rs;
            if (from != to) continue;

            qmi::Header hdr{};
            if (!qmi::DecodeHeader(qmi::ByteSpan(pkt), hdr)) continue;
            if (!got_resp && hdr.flags == qmi::kFlagResponse && hdr.txn_id == req_hdr.txn_id &&
                hdr.msg_id == req_hdr.msg_id) {
                response = std::move(pkt);
                got_resp = true;
                qmi::MessageView mv;
                qmi::ResultCode rc{};
                if (qmi::ParseMessage(qmi::ByteSpan(response), mv) && qmi::ParseResultCode(mv, rc) && !rc.Ok()) {
                    return TransportStatus::Ok;  // No indication expected after error response.
                }
                if (!indication.empty()) return TransportStatus::Ok;
            } else if (hdr.flags == qmi::kFlagIndication && hdr.msg_id == ind_msg_id) {
                indication = std::move(pkt);
                if (got_resp) return TransportStatus::Ok;
            }
        }
    }

private:
    IIpcTransport& m_transport;
    uint16_t m_next_txn = 1;
};

}  // namespace epi::modem::ipcr
