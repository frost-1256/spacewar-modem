// SPDX-License-Identifier: MIT
// Pure C++17 QMI wire codec: 7-byte header, packed TLV encoder/decoder, and standard Result Code (0x02).
// Zero WDK or Win32 dependencies; 100% host unit-testable.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace epi::modem::qmi {

// Little-endian helpers (portable, alignment-safe).
inline uint16_t LoadU16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
}

inline int16_t LoadI16(const uint8_t* p) { return static_cast<int16_t>(LoadU16(p)); }

inline uint32_t LoadU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline int32_t LoadI32(const uint8_t* p) { return static_cast<int32_t>(LoadU32(p)); }

inline uint64_t LoadU64(const uint8_t* p) {
    return static_cast<uint64_t>(LoadU32(p)) | (static_cast<uint64_t>(LoadU32(p + 4)) << 32);
}

inline void StoreU16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void StoreU32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void StoreU64(uint8_t* p, uint64_t v) {
    StoreU32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    StoreU32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
}

struct ByteSpan {
    const uint8_t* data = nullptr;
    size_t size = 0;

    ByteSpan() = default;
    ByteSpan(const uint8_t* d, size_t s) : data(d), size(s) {}
    explicit ByteSpan(const std::vector<uint8_t>& v) : data(v.data()), size(v.size()) {}

    bool Empty() const { return size == 0; }
};

// QMI control flags (byte 0 of 7-byte header).
constexpr uint8_t kFlagRequest = 0x00;
constexpr uint8_t kFlagResponse = 0x02;
constexpr uint8_t kFlagIndication = 0x04;

constexpr size_t kHeaderSize = 7;
constexpr size_t kTlvHeaderSize = 3;
constexpr size_t kMaxTlvPayload = 0xFFFFu;

// Standard QMI Result Code TLV (type 0x02, length 4).
constexpr uint8_t kTlvResultCode = 0x02;
constexpr uint16_t kResultSuccess = 0x0000;
constexpr uint16_t kResultFailure = 0x0001;

// Standard QMI error codes (subset relevant to Stage 0 / Stage 1).
namespace err {
constexpr uint16_t kNone = 0x0000;
constexpr uint16_t kMalformedMsg = 0x0001;
constexpr uint16_t kNoMemory = 0x0002;
constexpr uint16_t kInternal = 0x0003;
constexpr uint16_t kAborted = 0x0004;
constexpr uint16_t kClientIdsExhausted = 0x0005;
constexpr uint16_t kInvalidHandle = 0x0009;
constexpr uint16_t kInvalidProfile = 0x000A;
constexpr uint16_t kMissingArg = 0x0011;
constexpr uint16_t kArgTooLong = 0x0013;
constexpr uint16_t kInvalidTxnId = 0x0016;
constexpr uint16_t kInvalidId = 0x0029;
constexpr uint16_t kInvalidArg = 0x0030;
constexpr uint16_t kInvalidOperation = 0x003C;
constexpr uint16_t kAccessDenied = 0x0052;
constexpr uint16_t kDeviceNotReady = 0x0034;
constexpr uint16_t kNotSupported = 0x005E;
constexpr uint16_t kNotProvisioned = 0x0046;
constexpr uint16_t kInvalidIndex = 0x0031;
constexpr uint16_t kNoEntry = 0x0032;
constexpr uint16_t kDeviceInUse = 0x003F;
constexpr uint16_t kHardwareRestricted = 0x0055;
}  // namespace err

inline const char* ErrorName(uint16_t code) {
    switch (code) {
        case err::kNone: return "NONE";
        case err::kMalformedMsg: return "MALFORMED_MSG";
        case err::kNoMemory: return "NO_MEMORY";
        case err::kInternal: return "INTERNAL";
        case err::kAborted: return "ABORTED";
        case err::kClientIdsExhausted: return "CLIENT_IDS_EXHAUSTED";
        case err::kInvalidHandle: return "INVALID_HANDLE";
        case err::kInvalidProfile: return "INVALID_PROFILE";
        case err::kMissingArg: return "MISSING_ARG";
        case err::kArgTooLong: return "ARG_TOO_LONG";
        case err::kInvalidTxnId: return "INVALID_TXN_ID";
        case err::kInvalidId: return "INVALID_ID";
        case err::kInvalidArg: return "INVALID_ARG";
        case err::kInvalidIndex: return "INVALID_INDEX";
        case err::kNoEntry: return "NO_ENTRY";
        case err::kDeviceNotReady: return "DEVICE_NOT_READY";
        case err::kInvalidOperation: return "INVALID_OPERATION";
        case err::kDeviceInUse: return "DEVICE_IN_USE";
        case err::kNotProvisioned: return "NOT_PROVISIONED";
        case err::kAccessDenied: return "ACCESS_DENIED";
        case err::kHardwareRestricted: return "HARDWARE_RESTRICTED";
        case err::kNotSupported: return "NOT_SUPPORTED";
        default: return "UNKNOWN";
    }
}

struct Header {
    uint8_t flags = 0;
    uint16_t txn_id = 0;
    uint16_t msg_id = 0;
    uint16_t tlv_len = 0;
};

struct TlvView {
    uint8_t type = 0;
    const uint8_t* data = nullptr;
    uint16_t length = 0;

    bool AsU8(uint8_t& out) const {
        if (length != 1) return false;
        out = data[0];
        return true;
    }

    bool AsU16(uint16_t& out) const {
        if (length != 2) return false;
        out = LoadU16(data);
        return true;
    }

    bool AsU32(uint32_t& out) const {
        if (length != 4) return false;
        out = LoadU32(data);
        return true;
    }

    bool AsU64(uint64_t& out) const {
        if (length != 8) return false;
        out = LoadU64(data);
        return true;
    }

    std::string AsString() const {
        size_t n = length;
        while (n > 0 && data[n - 1] == 0) --n;
        return std::string(reinterpret_cast<const char*>(data), n);
    }
};

struct ResultCode {
    uint16_t result = kResultFailure;
    uint16_t error = err::kInternal;

    bool Ok() const { return result == kResultSuccess && error == err::kNone; }
};

struct MessageView {
    Header header{};
    std::vector<TlvView> tlvs;

    const TlvView* FindTlv(uint8_t type) const {
        for (const auto& t : tlvs) {
            if (t.type == type) return &t;
        }
        return nullptr;
    }

    std::vector<const TlvView*> FindAllTlvs(uint8_t type) const {
        std::vector<const TlvView*> result;
        for (const auto& t : tlvs) {
            if (t.type == type) result.push_back(&t);
        }
        return result;
    }
};

inline bool DecodeHeader(ByteSpan raw, Header& out) {
    if (!raw.data || raw.size < kHeaderSize) return false;
    out.flags = raw.data[0];
    out.txn_id = LoadU16(raw.data + 1);
    out.msg_id = LoadU16(raw.data + 3);
    out.tlv_len = LoadU16(raw.data + 5);
    return true;
}

inline bool ParseMessage(ByteSpan raw, MessageView& out) {
    out = MessageView{};
    if (!DecodeHeader(raw, out.header)) return false;
    if (raw.size != kHeaderSize + static_cast<size_t>(out.header.tlv_len)) return false;

    size_t pos = kHeaderSize;
    const size_t end = raw.size;
    while (pos < end) {
        if (end - pos < kTlvHeaderSize) return false;
        const uint8_t type = raw.data[pos];
        const uint16_t len = LoadU16(raw.data + pos + 1);
        pos += kTlvHeaderSize;
        if (end - pos < static_cast<size_t>(len)) return false;
        out.tlvs.push_back(TlvView{type, raw.data + pos, len});
        pos += len;
    }
    return true;
}

inline bool ParseResultCode(const MessageView& msg, ResultCode& out) {
    const TlvView* tlv = msg.FindTlv(kTlvResultCode);
    if (!tlv || tlv->length != 4) return false;
    out.result = LoadU16(tlv->data);
    out.error = LoadU16(tlv->data + 2);
    return true;
}

// Helper for building a complete QMI message (7-byte header + packed TLVs).
class MessageBuilder {
public:
    MessageBuilder(uint8_t flags, uint16_t txn_id, uint16_t msg_id) {
        m_buf.resize(kHeaderSize, 0);
        m_buf[0] = flags;
        StoreU16(m_buf.data() + 1, txn_id);
        StoreU16(m_buf.data() + 3, msg_id);
        StoreU16(m_buf.data() + 5, 0);
    }

    bool Ok() const { return m_ok; }

    MessageBuilder& AddTlv(uint8_t type, const uint8_t* data, size_t len) {
        if (!m_ok) return *this;
        if (len > kMaxTlvPayload || (len > 0 && !data)) {
            m_ok = false;
            return *this;
        }
        const size_t cur_tlv_bytes = m_buf.size() - kHeaderSize;
        if (cur_tlv_bytes + kTlvHeaderSize + len > kMaxTlvPayload) {
            m_ok = false;
            return *this;
        }
        const size_t off = m_buf.size();
        m_buf.resize(off + kTlvHeaderSize + len);
        m_buf[off] = type;
        StoreU16(m_buf.data() + off + 1, static_cast<uint16_t>(len));
        if (len > 0) std::memcpy(m_buf.data() + off + kTlvHeaderSize, data, len);
        StoreU16(m_buf.data() + 5, static_cast<uint16_t>(m_buf.size() - kHeaderSize));
        return *this;
    }

    MessageBuilder& AddTlv(uint8_t type, const std::vector<uint8_t>& data) {
        return AddTlv(type, data.data(), data.size());
    }

    MessageBuilder& AddU8(uint8_t type, uint8_t v) { return AddTlv(type, &v, 1); }

    MessageBuilder& AddU16(uint8_t type, uint16_t v) {
        uint8_t b[2];
        StoreU16(b, v);
        return AddTlv(type, b, sizeof(b));
    }

    MessageBuilder& AddU32(uint8_t type, uint32_t v) {
        uint8_t b[4];
        StoreU32(b, v);
        return AddTlv(type, b, sizeof(b));
    }

    MessageBuilder& AddU64(uint8_t type, uint64_t v) {
        uint8_t b[8];
        StoreU64(b, v);
        return AddTlv(type, b, sizeof(b));
    }

    MessageBuilder& AddString(uint8_t type, const std::string& s, bool include_nul = false) {
        if (!include_nul) {
            return AddTlv(type, reinterpret_cast<const uint8_t*>(s.data()), s.size());
        }
        std::vector<uint8_t> tmp(s.begin(), s.end());
        tmp.push_back(0);
        return AddTlv(type, tmp);
    }

    MessageBuilder& AddResultCode(uint16_t result, uint16_t error) {
        uint8_t b[4];
        StoreU16(b, result);
        StoreU16(b + 2, error);
        return AddTlv(kTlvResultCode, b, sizeof(b));
    }

    MessageBuilder& AddSuccess() { return AddResultCode(kResultSuccess, err::kNone); }
    MessageBuilder& AddFailure(uint16_t error) { return AddResultCode(kResultFailure, error); }

    std::vector<uint8_t> Finish() const {
        if (!m_ok) return {};
        return m_buf;
    }

private:
    std::vector<uint8_t> m_buf;
    bool m_ok = true;
};

}  // namespace epi::modem::qmi
