// SPDX-License-Identifier: MIT
// Pure C++17 MBIM 1.0 / MBIMEx message framing, 4-byte-aligned offset/size builder & validator,
// and core CID serializers (ready for Stage 1 EpiMbb / MBBCx).
// Zero WDK or Win32 dependencies.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "qmi_wire.hxx"

namespace epi::modem::mbim {

using Uuid = std::array<uint8_t, 16>;

// Standard MBIM Service UUIDs (RFC 4122 network byte order).
constexpr Uuid kUuidBasicConnect = {0xA2, 0x89, 0xCC, 0x33, 0xBC, 0xBB, 0x8B, 0x4F,
                                    0xB6, 0xB0, 0x13, 0x3E, 0xC2, 0xAA, 0xE6, 0xDF};
constexpr Uuid kUuidSms = {0x53, 0x3F, 0xBE, 0xEB, 0x14, 0xFE, 0x44, 0x67,
                           0x9F, 0x90, 0x33, 0xA2, 0x23, 0xE5, 0x6C, 0x3F};
constexpr Uuid kUuidMsBasicConnectExt = {0x3D, 0x01, 0xDC, 0xC5, 0xFE, 0xF5, 0x4D, 0x05,
                                         0x0D, 0x3A, 0xBE, 0xF7, 0x05, 0x8E, 0x9A, 0xAF};

// MBIM message types.
namespace msg_type {
constexpr uint32_t kOpen = 0x00000001u;
constexpr uint32_t kClose = 0x00000002u;
constexpr uint32_t kCommand = 0x00000003u;
constexpr uint32_t kHostError = 0x00000004u;

constexpr uint32_t kOpenDone = 0x80000001u;
constexpr uint32_t kCloseDone = 0x80000002u;
constexpr uint32_t kCommandDone = 0x80000003u;
constexpr uint32_t kFunctionError = 0x80000004u;
constexpr uint32_t kIndicateStatus = 0x80000007u;
}  // namespace msg_type

// MBIM command types (inside MBIM_COMMAND_MSG).
constexpr uint32_t kCommandTypeQuery = 0;
constexpr uint32_t kCommandTypeSet = 1;

// MBIM status codes.
namespace status {
constexpr uint32_t kSuccess = 0x00000000u;
constexpr uint32_t kBusy = 0x00000001u;
constexpr uint32_t kFailure = 0x00000002u;
constexpr uint32_t kSimNotInserted = 0x00000003u;
constexpr uint32_t kBadSim = 0x00000004u;
constexpr uint32_t kPinRequired = 0x00000005u;
constexpr uint32_t kNotInitialized = 0x0000000Eu;
constexpr uint32_t kNoDeviceSupport = 0x00000009u;
constexpr uint32_t kInvalidParameters = 0x00000015u;
constexpr uint32_t kMaxActivatedContexts = 0x0000000Du;
}  // namespace status

// Core Basic Connect CIDs.
namespace cid {
constexpr uint32_t kDeviceCaps = 1;
constexpr uint32_t kSubscriberReadyStatus = 2;
constexpr uint32_t kRadioState = 3;
constexpr uint32_t kPin = 4;
constexpr uint32_t kHomeProvider = 6;
constexpr uint32_t kPreferredProviders = 7;
constexpr uint32_t kRegisterState = 9;
constexpr uint32_t kPacketService = 10;
constexpr uint32_t kSignalState = 11;
constexpr uint32_t kConnect = 12;
constexpr uint32_t kIpConfiguration = 15;
}  // namespace cid

constexpr size_t kCommonHeaderSize = 12;
constexpr size_t kFragmentHeaderSize = 8;
constexpr size_t kOpenMsgSize = 16;
constexpr size_t kOpenDoneSize = 16;
constexpr size_t kCloseMsgSize = 12;
constexpr size_t kCloseDoneSize = 16;
constexpr size_t kCommandHeaderSize = 48;      // 12 + 8 + 16(uuid) + 4(cid) + 4(cmdType) + 4(infoLen)
constexpr size_t kCommandDoneHeaderSize = 48;  // 12 + 8 + 16(uuid) + 4(cid) + 4(status) + 4(infoLen)
constexpr size_t kIndicateHeaderSize = 44;     // 12 + 8 + 16(uuid) + 4(cid) + 4(infoLen)

// Validates an MBIM OL (Offset, Size) pair relative to InformationBuffer start.
// Enforces 4-byte alignment (required by Windows WwanSvc), overflow safety, and bounds.
inline bool ValidateOffsetSize(size_t info_buf_size, uint32_t offset, uint32_t size) {
    if (size == 0) return offset == 0 || ((offset & 3u) == 0 && offset <= info_buf_size);
    if ((offset & 3u) != 0) return false;
    if (offset > info_buf_size) return false;
    if (size > info_buf_size - offset) return false;
    return true;
}

// Helper to build an MBIM InformationBuffer with a fixed-size header followed by 4-byte aligned variable fields.
class InfoBufferBuilder {
public:
    explicit InfoBufferBuilder(size_t fixed_header_size) : m_buf((fixed_header_size + 3u) & ~size_t(3u), 0) {}

    bool PutU32(size_t field_offset, uint32_t value) {
        if (field_offset + 4 > m_buf.size()) return false;
        qmi::StoreU32(m_buf.data() + field_offset, value);
        return true;
    }

    // Appends raw bytes at a 4-byte aligned offset and writes {offset, size} at `ol_field_offset`.
    bool AppendBytes(size_t ol_field_offset, const uint8_t* data, size_t len) {
        if (ol_field_offset + 8 > m_buf.size()) return false;
        if (len == 0) {
            qmi::StoreU32(m_buf.data() + ol_field_offset, 0);
            qmi::StoreU32(m_buf.data() + ol_field_offset + 4, 0);
            return true;
        }
        if (!data) return false;
        Align4();
        const uint32_t off = static_cast<uint32_t>(m_buf.size());
        m_buf.insert(m_buf.end(), data, data + len);
        Align4();
        qmi::StoreU32(m_buf.data() + ol_field_offset, off);
        qmi::StoreU32(m_buf.data() + ol_field_offset + 4, static_cast<uint32_t>(len));
        return true;
    }

    // Appends an ASCII string encoded as UTF-16LE (no NUL terminator per MBIM spec) at a 4-byte aligned offset.
    bool AppendAsciiAsUtf16Le(size_t ol_field_offset, const std::string& ascii) {
        if (ascii.empty()) return AppendBytes(ol_field_offset, nullptr, 0);
        std::vector<uint8_t> utf16(ascii.size() * 2, 0);
        for (size_t i = 0; i < ascii.size(); ++i) {
            utf16[i * 2] = static_cast<uint8_t>(ascii[i]);
            utf16[i * 2 + 1] = 0;
        }
        return AppendBytes(ol_field_offset, utf16.data(), utf16.size());
    }

    const std::vector<uint8_t>& Data() const { return m_buf; }
    std::vector<uint8_t> Take() { return std::move(m_buf); }

private:
    void Align4() {
        while ((m_buf.size() & 3u) != 0) m_buf.push_back(0);
    }

    std::vector<uint8_t> m_buf;
};

// Decodes a UTF-16LE slice (ASCII subset) from an InformationBuffer given a validated OL pair.
inline bool ReadUtf16LeAsAscii(const uint8_t* info, size_t info_len, uint32_t offset, uint32_t size, std::string& out) {
    out.clear();
    if (!ValidateOffsetSize(info_len, offset, size)) return false;
    if ((size & 1u) != 0) return false;
    out.reserve(size / 2);
    for (uint32_t i = 0; i < size; i += 2) {
        const uint16_t ch = qmi::LoadU16(info + offset + i);
        out.push_back(ch < 128 ? static_cast<char>(ch) : '?');
    }
    return true;
}

// ============================================================================
// Message Frame Encoders & Decoders
// ============================================================================
struct MessageHeader {
    uint32_t type = 0;
    uint32_t length = 0;
    uint32_t txn_id = 0;
};

inline bool DecodeMessageHeader(const uint8_t* data, size_t size, MessageHeader& out) {
    if (!data || size < kCommonHeaderSize) return false;
    out.type = qmi::LoadU32(data + 0);
    out.length = qmi::LoadU32(data + 4);
    out.txn_id = qmi::LoadU32(data + 8);
    return out.length == size;
}

inline std::vector<uint8_t> EncodeOpenMsg(uint32_t txn_id, uint32_t max_control_transfer = 4096) {
    std::vector<uint8_t> b(kOpenMsgSize, 0);
    qmi::StoreU32(b.data() + 0, msg_type::kOpen);
    qmi::StoreU32(b.data() + 4, static_cast<uint32_t>(kOpenMsgSize));
    qmi::StoreU32(b.data() + 8, txn_id);
    qmi::StoreU32(b.data() + 12, max_control_transfer);
    return b;
}

inline std::vector<uint8_t> EncodeOpenDone(uint32_t txn_id, uint32_t st) {
    std::vector<uint8_t> b(kOpenDoneSize, 0);
    qmi::StoreU32(b.data() + 0, msg_type::kOpenDone);
    qmi::StoreU32(b.data() + 4, static_cast<uint32_t>(kOpenDoneSize));
    qmi::StoreU32(b.data() + 8, txn_id);
    qmi::StoreU32(b.data() + 12, st);
    return b;
}

inline std::vector<uint8_t> EncodeCloseMsg(uint32_t txn_id) {
    std::vector<uint8_t> b(kCloseMsgSize, 0);
    qmi::StoreU32(b.data() + 0, msg_type::kClose);
    qmi::StoreU32(b.data() + 4, static_cast<uint32_t>(kCloseMsgSize));
    qmi::StoreU32(b.data() + 8, txn_id);
    return b;
}

inline std::vector<uint8_t> EncodeCloseDone(uint32_t txn_id, uint32_t st) {
    std::vector<uint8_t> b(kCloseDoneSize, 0);
    qmi::StoreU32(b.data() + 0, msg_type::kCloseDone);
    qmi::StoreU32(b.data() + 4, static_cast<uint32_t>(kCloseDoneSize));
    qmi::StoreU32(b.data() + 8, txn_id);
    qmi::StoreU32(b.data() + 12, st);
    return b;
}

struct CommandMsgView {
    uint32_t txn_id = 0;
    uint32_t total_fragments = 1;
    uint32_t current_fragment = 0;
    Uuid service_uuid{};
    uint32_t cid = 0;
    uint32_t command_type = 0;
    const uint8_t* info_buf = nullptr;
    uint32_t info_len = 0;
};

inline std::vector<uint8_t> EncodeCommandMsg(uint32_t txn_id, const Uuid& service_uuid, uint32_t cid,
                                             uint32_t command_type, const std::vector<uint8_t>& info_buf) {
    const uint32_t total_len = static_cast<uint32_t>(kCommandHeaderSize + info_buf.size());
    std::vector<uint8_t> b(total_len, 0);
    qmi::StoreU32(b.data() + 0, msg_type::kCommand);
    qmi::StoreU32(b.data() + 4, total_len);
    qmi::StoreU32(b.data() + 8, txn_id);
    qmi::StoreU32(b.data() + 12, 1);  // TotalFragments
    qmi::StoreU32(b.data() + 16, 0);  // CurrentFragment
    std::memcpy(b.data() + 20, service_uuid.data(), 16);
    qmi::StoreU32(b.data() + 36, cid);
    qmi::StoreU32(b.data() + 40, command_type);
    qmi::StoreU32(b.data() + 44, static_cast<uint32_t>(info_buf.size()));
    if (!info_buf.empty()) std::memcpy(b.data() + 48, info_buf.data(), info_buf.size());
    return b;
}

inline bool DecodeCommandMsg(const uint8_t* data, size_t size, CommandMsgView& out) {
    MessageHeader hdr{};
    if (!DecodeMessageHeader(data, size, hdr) || hdr.type != msg_type::kCommand || size < kCommandHeaderSize) {
        return false;
    }
    out.txn_id = hdr.txn_id;
    out.total_fragments = qmi::LoadU32(data + 12);
    out.current_fragment = qmi::LoadU32(data + 16);
    if (out.total_fragments == 0 || out.current_fragment >= out.total_fragments) return false;
    std::memcpy(out.service_uuid.data(), data + 20, 16);
    out.cid = qmi::LoadU32(data + 36);
    out.command_type = qmi::LoadU32(data + 40);
    out.info_len = qmi::LoadU32(data + 44);
    if (size - kCommandHeaderSize != out.info_len) return false;
    out.info_buf = data + kCommandHeaderSize;
    return true;
}

struct CommandDoneView {
    uint32_t txn_id = 0;
    uint32_t total_fragments = 1;
    uint32_t current_fragment = 0;
    Uuid service_uuid{};
    uint32_t cid = 0;
    uint32_t status = 0;
    const uint8_t* info_buf = nullptr;
    uint32_t info_len = 0;
};

inline std::vector<uint8_t> EncodeCommandDone(uint32_t txn_id, const Uuid& service_uuid, uint32_t cid, uint32_t st,
                                              const std::vector<uint8_t>& info_buf) {
    const uint32_t total_len = static_cast<uint32_t>(kCommandDoneHeaderSize + info_buf.size());
    std::vector<uint8_t> b(total_len, 0);
    qmi::StoreU32(b.data() + 0, msg_type::kCommandDone);
    qmi::StoreU32(b.data() + 4, total_len);
    qmi::StoreU32(b.data() + 8, txn_id);
    qmi::StoreU32(b.data() + 12, 1);
    qmi::StoreU32(b.data() + 16, 0);
    std::memcpy(b.data() + 20, service_uuid.data(), 16);
    qmi::StoreU32(b.data() + 36, cid);
    qmi::StoreU32(b.data() + 40, st);
    qmi::StoreU32(b.data() + 44, static_cast<uint32_t>(info_buf.size()));
    if (!info_buf.empty()) std::memcpy(b.data() + 48, info_buf.data(), info_buf.size());
    return b;
}

inline bool DecodeCommandDone(const uint8_t* data, size_t size, CommandDoneView& out) {
    MessageHeader hdr{};
    if (!DecodeMessageHeader(data, size, hdr) || hdr.type != msg_type::kCommandDone || size < kCommandDoneHeaderSize) {
        return false;
    }
    out.txn_id = hdr.txn_id;
    out.total_fragments = qmi::LoadU32(data + 12);
    out.current_fragment = qmi::LoadU32(data + 16);
    if (out.total_fragments == 0 || out.current_fragment >= out.total_fragments) return false;
    std::memcpy(out.service_uuid.data(), data + 20, 16);
    out.cid = qmi::LoadU32(data + 36);
    out.status = qmi::LoadU32(data + 40);
    out.info_len = qmi::LoadU32(data + 44);
    if (size - kCommandDoneHeaderSize != out.info_len) return false;
    out.info_buf = data + kCommandDoneHeaderSize;
    return true;
}

struct IndicateStatusView {
    uint32_t txn_id = 0;
    Uuid service_uuid{};
    uint32_t cid = 0;
    const uint8_t* info_buf = nullptr;
    uint32_t info_len = 0;
};

inline std::vector<uint8_t> EncodeIndicateStatus(const Uuid& service_uuid, uint32_t cid,
                                                 const std::vector<uint8_t>& info_buf) {
    const uint32_t total_len = static_cast<uint32_t>(kIndicateHeaderSize + info_buf.size());
    std::vector<uint8_t> b(total_len, 0);
    qmi::StoreU32(b.data() + 0, msg_type::kIndicateStatus);
    qmi::StoreU32(b.data() + 4, total_len);
    qmi::StoreU32(b.data() + 8, 0);  // Unsolicited indication uses TransactionId = 0
    qmi::StoreU32(b.data() + 12, 1);
    qmi::StoreU32(b.data() + 16, 0);
    std::memcpy(b.data() + 20, service_uuid.data(), 16);
    qmi::StoreU32(b.data() + 36, cid);
    qmi::StoreU32(b.data() + 40, static_cast<uint32_t>(info_buf.size()));
    if (!info_buf.empty()) std::memcpy(b.data() + 44, info_buf.data(), info_buf.size());
    return b;
}

inline bool DecodeIndicateStatus(const uint8_t* data, size_t size, IndicateStatusView& out) {
    MessageHeader hdr{};
    if (!DecodeMessageHeader(data, size, hdr) || hdr.type != msg_type::kIndicateStatus || size < kIndicateHeaderSize) {
        return false;
    }
    out.txn_id = hdr.txn_id;
    std::memcpy(out.service_uuid.data(), data + 20, 16);
    out.cid = qmi::LoadU32(data + 36);
    out.info_len = qmi::LoadU32(data + 40);
    if (size - kIndicateHeaderSize != out.info_len) return false;
    out.info_buf = data + kIndicateHeaderSize;
    return true;
}

// ============================================================================
// Core Basic Connect CID Serializers (MBIM 1.0)
// ============================================================================
struct RadioState {
    uint32_t hw_radio_state = 1;  // 0=Off, 1=On
    uint32_t sw_radio_state = 1;
};

inline std::vector<uint8_t> EncodeRadioState(const RadioState& r) {
    InfoBufferBuilder b(8);
    b.PutU32(0, r.hw_radio_state);
    b.PutU32(4, r.sw_radio_state);
    return b.Take();
}

inline bool DecodeRadioState(const uint8_t* info, size_t len, RadioState& out) {
    if (!info || len < 8) return false;
    out.hw_radio_state = qmi::LoadU32(info + 0);
    out.sw_radio_state = qmi::LoadU32(info + 4);
    return true;
}

struct SignalState {
    uint32_t rssi = 99;       // 0..31, 99=unknown
    uint32_t error_rate = 99;
    uint32_t signal_strength_interval = 0;
    uint32_t rssi_threshold = 0;
    uint32_t error_rate_threshold = 0;
};

inline std::vector<uint8_t> EncodeSignalState(const SignalState& s) {
    InfoBufferBuilder b(20);
    b.PutU32(0, s.rssi);
    b.PutU32(4, s.error_rate);
    b.PutU32(8, s.signal_strength_interval);
    b.PutU32(12, s.rssi_threshold);
    b.PutU32(16, s.error_rate_threshold);
    return b.Take();
}

inline bool DecodeSignalState(const uint8_t* info, size_t len, SignalState& out) {
    if (!info || len < 20) return false;
    out.rssi = qmi::LoadU32(info + 0);
    out.error_rate = qmi::LoadU32(info + 4);
    out.signal_strength_interval = qmi::LoadU32(info + 8);
    out.rssi_threshold = qmi::LoadU32(info + 12);
    out.error_rate_threshold = qmi::LoadU32(info + 16);
    return true;
}

// MBIM_DEVICE_CAPS_INFO (fixed header = 64 bytes + 4-byte aligned UTF-16LE strings).
struct DeviceCapsInfo {
    uint32_t device_type = 1;       // Embedded
    uint32_t cellular_class = 1;    // GSM
    uint32_t voice_class = 3;       // SimultaneousVoiceData
    uint32_t sim_class = 2;         // Removable
    uint32_t data_class = 0x20;     // LTE (or Custom/5G in MBIMEx)
    uint32_t sms_caps = 0x03;       // PDU receive + send
    uint32_t control_caps = 0x01;   // Reg manual
    uint32_t max_sessions = 11;
    std::string custom_data_class;
    std::string device_id;          // IMEI
    std::string firmware_info;
    std::string hardware_info;
};

inline std::vector<uint8_t> EncodeDeviceCapsInfo(const DeviceCapsInfo& c) {
    InfoBufferBuilder b(64);
    b.PutU32(0, c.device_type);
    b.PutU32(4, c.cellular_class);
    b.PutU32(8, c.voice_class);
    b.PutU32(12, c.sim_class);
    b.PutU32(16, c.data_class);
    b.PutU32(20, c.sms_caps);
    b.PutU32(24, c.control_caps);
    b.PutU32(28, c.max_sessions);
    b.AppendAsciiAsUtf16Le(32, c.custom_data_class);
    b.AppendAsciiAsUtf16Le(40, c.device_id);
    b.AppendAsciiAsUtf16Le(48, c.firmware_info);
    b.AppendAsciiAsUtf16Le(56, c.hardware_info);
    return b.Take();
}

inline bool DecodeDeviceCapsInfo(const uint8_t* info, size_t len, DeviceCapsInfo& out) {
    if (!info || len < 64) return false;
    out.device_type = qmi::LoadU32(info + 0);
    out.cellular_class = qmi::LoadU32(info + 4);
    out.voice_class = qmi::LoadU32(info + 8);
    out.sim_class = qmi::LoadU32(info + 12);
    out.data_class = qmi::LoadU32(info + 16);
    out.sms_caps = qmi::LoadU32(info + 20);
    out.control_caps = qmi::LoadU32(info + 24);
    out.max_sessions = qmi::LoadU32(info + 28);
    if (!ReadUtf16LeAsAscii(info, len, qmi::LoadU32(info + 32), qmi::LoadU32(info + 36), out.custom_data_class))
        return false;
    if (!ReadUtf16LeAsAscii(info, len, qmi::LoadU32(info + 40), qmi::LoadU32(info + 44), out.device_id)) return false;
    if (!ReadUtf16LeAsAscii(info, len, qmi::LoadU32(info + 48), qmi::LoadU32(info + 52), out.firmware_info))
        return false;
    if (!ReadUtf16LeAsAscii(info, len, qmi::LoadU32(info + 56), qmi::LoadU32(info + 60), out.hardware_info))
        return false;
    return true;
}

// MBIM_SUBSCRIBER_READY_INFO (fixed header = 28 bytes + optional telephone number OL pairs).
struct SubscriberReadyInfo {
    uint32_t ready_state = 0;  // 0=NotInitialized, 1=Initialized, 2=SimNotInserted, 3=BadSim, 6=DeviceLocked
    std::string subscriber_id;  // IMSI
    std::string sim_iccid;
    uint32_t ready_info = 0;
};

inline std::vector<uint8_t> EncodeSubscriberReadyInfo(const SubscriberReadyInfo& s) {
    InfoBufferBuilder b(28);
    b.PutU32(0, s.ready_state);
    b.AppendAsciiAsUtf16Le(4, s.subscriber_id);
    b.AppendAsciiAsUtf16Le(12, s.sim_iccid);
    b.PutU32(20, s.ready_info);
    b.PutU32(24, 0);  // ElementCount = 0 telephone numbers
    return b.Take();
}

inline bool DecodeSubscriberReadyInfo(const uint8_t* info, size_t len, SubscriberReadyInfo& out) {
    if (!info || len < 28) return false;
    out.ready_state = qmi::LoadU32(info + 0);
    if (!ReadUtf16LeAsAscii(info, len, qmi::LoadU32(info + 4), qmi::LoadU32(info + 8), out.subscriber_id)) return false;
    if (!ReadUtf16LeAsAscii(info, len, qmi::LoadU32(info + 12), qmi::LoadU32(info + 16), out.sim_iccid)) return false;
    out.ready_info = qmi::LoadU32(info + 20);
    return true;
}

// Helper: map LTE/5G NR RSRP (-140..-44 dBm) to MBIM RSSI (0..31).
inline uint32_t RsrpToMbimRssi(int16_t rsrp_dbm) {
    if (rsrp_dbm <= -140) return 0;
    if (rsrp_dbm >= -44) return 31;
    return static_cast<uint32_t>((static_cast<int>(rsrp_dbm) + 140) * 31 / 96);
}

}  // namespace epi::modem::mbim
