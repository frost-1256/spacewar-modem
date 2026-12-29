// SPDX-License-Identifier: MIT
// Pure C++17 QMAP v4/v5 4-byte header, 8-byte CSUM offload header/trailer, control commands,
// and DL aggregated-frame demuxer (ready for Stage 1 EpiIpa / EpiMbb).
// Zero WDK or Win32 dependencies.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <vector>

namespace epi::modem::qmap {

inline uint16_t LoadBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

inline uint32_t LoadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void StoreBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void StoreBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

constexpr size_t kHeaderSize = 4;
constexpr size_t kCsumHeaderSize = 8;
constexpr size_t kControlPayloadMinSize = 8;

constexpr uint8_t kMuxIdBase = 0x81;  // PDN 0 -> 0x81 .. PDN 10 -> 0x8B
constexpr uint8_t kMaxPadLen = 63;

// QMAP v5 extension header types.
constexpr uint8_t kV5HdrTypeCsumOffload = 0x01;

// QMAP control command names & types (when cd_bit == 1).
constexpr uint8_t kCmdFlowControlDisable = 0x01;
constexpr uint8_t kCmdFlowControlEnable = 0x02;
constexpr uint8_t kCmdTypeRequest = 0x00;
constexpr uint8_t kCmdTypeAck = 0x01;
constexpr uint8_t kCmdTypeUnsupported = 0x02;
constexpr uint8_t kCmdTypeInvalid = 0x03;

// 4-byte QMAP base header:
//   byte0: bit7 = cd_bit (0=data, 1=control), bit6 = next_hdr (QMAPv5 ext present), bits5..0 = pad_len
//   byte1: mux_id
//   byte2..3: payload_len (big-endian; includes optional extension header + IP payload + trailing pad_len)
struct Header {
    bool cd_bit = false;
    bool next_hdr = false;
    uint8_t pad_len = 0;
    uint8_t mux_id = kMuxIdBase;
    uint16_t payload_len = 0;
};

inline bool EncodeHeader(const Header& h, uint8_t out[kHeaderSize]) {
    if (h.pad_len > kMaxPadLen) return false;
    out[0] = static_cast<uint8_t>((h.cd_bit ? 0x80u : 0x00u) | (h.next_hdr ? 0x40u : 0x00u) | (h.pad_len & 0x3Fu));
    out[1] = h.mux_id;
    StoreBe16(out + 2, h.payload_len);
    return true;
}

inline bool DecodeHeader(const uint8_t* data, size_t size, Header& out) {
    if (!data || size < kHeaderSize) return false;
    out.cd_bit = (data[0] & 0x80u) != 0;
    out.next_hdr = (data[0] & 0x40u) != 0;
    out.pad_len = static_cast<uint8_t>(data[0] & 0x3Fu);
    out.mux_id = data[1];
    out.payload_len = LoadBe16(data + 2);
    return true;
}

// 8-byte QMAP v5 CSUM offload extension header (prepended immediately after 4-byte QMAP header when next_hdr=1).
// Wire layout (8 bytes, big-endian 16-bit fields):
//   byte0: bit7 = next_hdr, bits6..0 = hdr_type (kV5HdrTypeCsumOffload = 0x01)
//   byte1: bit0 = csum_valid_or_req (DL: valid, UL: compute), bit1 = udp_ip4_ind, bits7..2 = reserved
//   byte2..3: csum_start_offset (BE16)
//   byte4..5: csum_insert_offset (BE16)
//   byte6..7: csum_value_or_reserved (BE16)
struct V5CsumHeader {
    bool next_hdr = false;
    uint8_t hdr_type = kV5HdrTypeCsumOffload;
    bool csum_valid_or_req = false;
    bool udp_ip4_ind = false;
    uint16_t csum_start_offset = 0;
    uint16_t csum_insert_offset = 0;
    uint16_t csum_value = 0;
};

inline bool EncodeV5CsumHeader(const V5CsumHeader& c, uint8_t out[kCsumHeaderSize]) {
    if (c.hdr_type > 0x7Fu) return false;
    out[0] = static_cast<uint8_t>((c.next_hdr ? 0x80u : 0x00u) | (c.hdr_type & 0x7Fu));
    out[1] = static_cast<uint8_t>((c.csum_valid_or_req ? 0x01u : 0x00u) | (c.udp_ip4_ind ? 0x02u : 0x00u));
    StoreBe16(out + 2, c.csum_start_offset);
    StoreBe16(out + 4, c.csum_insert_offset);
    StoreBe16(out + 6, c.csum_value);
    return true;
}

inline bool DecodeV5CsumHeader(const uint8_t* data, size_t size, V5CsumHeader& out) {
    if (!data || size < kCsumHeaderSize) return false;
    out.next_hdr = (data[0] & 0x80u) != 0;
    out.hdr_type = static_cast<uint8_t>(data[0] & 0x7Fu);
    out.csum_valid_or_req = (data[1] & 0x01u) != 0;
    out.udp_ip4_ind = (data[1] & 0x02u) != 0;
    out.csum_start_offset = LoadBe16(data + 2);
    out.csum_insert_offset = LoadBe16(data + 4);
    out.csum_value = LoadBe16(data + 6);
    return true;
}

// 8-byte QMAP v4 UL CSUM header / DL CSUM trailer (Qualcomm RMNET v4 wire format).
struct V4UlCsumHeader {
    uint16_t csum_start_offset = 0;
    uint16_t csum_insert_offset = 0;  // 14-bit [0..16383]
    bool udp_ind = false;
    bool csum_enabled = false;
};

inline bool EncodeV4UlCsumHeader(const V4UlCsumHeader& c, uint8_t out[kCsumHeaderSize]) {
    if (c.csum_insert_offset > 0x3FFFu) return false;
    StoreBe16(out + 0, c.csum_start_offset);
    const uint16_t flags_ins = static_cast<uint16_t>((c.csum_enabled ? 0x8000u : 0x0000u) |
                                                     (c.udp_ind ? 0x4000u : 0x0000u) | (c.csum_insert_offset & 0x3FFFu));
    StoreBe16(out + 2, flags_ins);
    StoreBe32(out + 4, 0);
    return true;
}

inline bool DecodeV4UlCsumHeader(const uint8_t* data, size_t size, V4UlCsumHeader& out) {
    if (!data || size < kCsumHeaderSize) return false;
    out.csum_start_offset = LoadBe16(data + 0);
    const uint16_t flags_ins = LoadBe16(data + 2);
    out.csum_enabled = (flags_ins & 0x8000u) != 0;
    out.udp_ind = (flags_ins & 0x4000u) != 0;
    out.csum_insert_offset = static_cast<uint16_t>(flags_ins & 0x3FFFu);
    return true;
}

struct V4DlCsumTrailer {
    bool valid = false;
    uint16_t csum_start_offset = 0;
    uint16_t csum_length = 0;
    uint16_t csum_value = 0;
};

inline void EncodeV4DlCsumTrailer(const V4DlCsumTrailer& t, uint8_t out[kCsumHeaderSize]) {
    out[0] = 0;
    out[1] = t.valid ? 0x01u : 0x00u;
    StoreBe16(out + 2, t.csum_start_offset);
    StoreBe16(out + 4, t.csum_length);
    StoreBe16(out + 6, t.csum_value);
}

inline bool DecodeV4DlCsumTrailer(const uint8_t* data, size_t size, V4DlCsumTrailer& out) {
    if (!data || size < kCsumHeaderSize) return false;
    out.valid = (data[1] & 0x01u) != 0;
    out.csum_start_offset = LoadBe16(data + 2);
    out.csum_length = LoadBe16(data + 4);
    out.csum_value = LoadBe16(data + 6);
    return true;
}

// QMAP Control packet (when cd_bit == 1).
struct ControlPacket {
    uint8_t mux_id = 0;
    uint8_t cmd_name = 0;
    uint8_t cmd_type = 0;
    uint32_t txn_id = 0;
};

inline std::vector<uint8_t> EncodeControlPacket(const ControlPacket& ctrl) {
    std::vector<uint8_t> out(kHeaderSize + kControlPayloadMinSize, 0);
    Header h{};
    h.cd_bit = true;
    h.next_hdr = false;
    h.pad_len = 0;
    h.mux_id = ctrl.mux_id;
    h.payload_len = static_cast<uint16_t>(kControlPayloadMinSize);
    EncodeHeader(h, out.data());
    out[4] = ctrl.cmd_name;
    out[5] = ctrl.cmd_type;
    out[6] = 0;
    out[7] = 0;
    StoreBe32(out.data() + 8, ctrl.txn_id);
    return out;
}

inline bool DecodeControlPayload(uint8_t mux_id, const uint8_t* payload, size_t len, ControlPacket& out) {
    if (!payload || len < kControlPayloadMinSize) return false;
    out.mux_id = mux_id;
    out.cmd_name = payload[0];
    out.cmd_type = payload[1];
    out.txn_id = LoadBe32(payload + 4);
    return true;
}

// Encodes a single data frame (plain QMAP or QMAP v5 with 8-byte CSUM header), with optional 4-byte alignment padding.
inline bool EncodeDataFrame(uint8_t mux_id, const uint8_t* ip_packet, size_t ip_len, bool align_4,
                            const V5CsumHeader* v5_csum, std::vector<uint8_t>& out) {
    if (!ip_packet && ip_len > 0) return false;
    const size_t ext_len = v5_csum ? kCsumHeaderSize : 0;
    const size_t raw_payload_len = ext_len + ip_len;
    const uint8_t pad = align_4 ? static_cast<uint8_t>((4u - (raw_payload_len & 3u)) & 3u) : 0u;
    const size_t total_payload = raw_payload_len + pad;
    if (total_payload > 0xFFFFu) return false;

    const size_t base = out.size();
    out.resize(base + kHeaderSize + total_payload, 0);

    Header h{};
    h.cd_bit = false;
    h.next_hdr = (v5_csum != nullptr);
    h.pad_len = pad;
    h.mux_id = mux_id;
    h.payload_len = static_cast<uint16_t>(total_payload);
    if (!EncodeHeader(h, out.data() + base)) {
        out.resize(base);
        return false;
    }

    size_t pos = base + kHeaderSize;
    if (v5_csum) {
        if (!EncodeV5CsumHeader(*v5_csum, out.data() + pos)) {
            out.resize(base);
            return false;
        }
        pos += kCsumHeaderSize;
    }
    if (ip_len > 0) {
        std::memcpy(out.data() + pos, ip_packet, ip_len);
    }
    return true;
}

enum class DemuxMode : uint8_t {
    PlainOrV5 = 0,  // QMAP base + optional v5 8-byte CSUM header when next_hdr=1
    V4DlCsum = 1,   // QMAP v4 with 8-byte DL CSUM trailer at end of each data packet
};

struct DemuxedDataPacket {
    uint8_t mux_id = 0;
    const uint8_t* ip_data = nullptr;
    size_t ip_len = 0;
    bool has_v5_csum = false;
    V5CsumHeader v5_csum{};
    bool has_v4_csum = false;
    V4DlCsumTrailer v4_csum{};
};

enum class DemuxStatus : uint8_t {
    Ok = 0,
    TruncatedHeader,
    TruncatedPayload,
    InvalidPadding,
    InvalidExtensionHeader,
    InvalidControlPacket,
    ZeroPayload,
};

struct DemuxResult {
    DemuxStatus status = DemuxStatus::Ok;
    size_t data_packets = 0;
    size_t control_packets = 0;
    size_t bytes_consumed = 0;
};

// Walks an aggregated DL GSI RX buffer containing 1..N concatenated QMAP frames.
// Zero allocations, strictly bounds-checked against malformed/truncated inputs.
inline DemuxResult DemuxAggregatedFrames(const uint8_t* buf, size_t size, DemuxMode mode,
                                         const std::function<void(const DemuxedDataPacket&)>& on_data,
                                         const std::function<void(const ControlPacket&)>& on_ctrl = nullptr) {
    DemuxResult res{};
    if (!buf && size > 0) {
        res.status = DemuxStatus::TruncatedHeader;
        return res;
    }

    size_t pos = 0;
    while (pos < size) {
        if (size - pos < kHeaderSize) {
            res.status = DemuxStatus::TruncatedHeader;
            res.bytes_consumed = pos;
            return res;
        }
        Header h{};
        DecodeHeader(buf + pos, size - pos, h);
        pos += kHeaderSize;

        if (h.payload_len == 0) {
            res.status = DemuxStatus::ZeroPayload;
            res.bytes_consumed = pos - kHeaderSize;
            return res;
        }
        if (size - pos < static_cast<size_t>(h.payload_len)) {
            res.status = DemuxStatus::TruncatedPayload;
            res.bytes_consumed = pos - kHeaderSize;
            return res;
        }

        const uint8_t* frame_body = buf + pos;
        const size_t frame_len = h.payload_len;
        pos += frame_len;

        if (h.cd_bit) {
            // Control packet.
            if (h.pad_len > frame_len || frame_len - h.pad_len < kControlPayloadMinSize) {
                res.status = DemuxStatus::InvalidControlPacket;
                res.bytes_consumed = pos - frame_len - kHeaderSize;
                return res;
            }
            ControlPacket ctrl{};
            DecodeControlPayload(h.mux_id, frame_body, frame_len - h.pad_len, ctrl);
            ++res.control_packets;
            if (on_ctrl) on_ctrl(ctrl);
            continue;
        }

        // Data packet.
        if (h.pad_len > frame_len) {
            res.status = DemuxStatus::InvalidPadding;
            res.bytes_consumed = pos - frame_len - kHeaderSize;
            return res;
        }

        size_t body_off = 0;
        size_t body_end = frame_len - h.pad_len;
        DemuxedDataPacket pkt{};
        pkt.mux_id = h.mux_id;

        if (h.next_hdr) {
            if (body_end - body_off < kCsumHeaderSize) {
                res.status = DemuxStatus::InvalidExtensionHeader;
                res.bytes_consumed = pos - frame_len - kHeaderSize;
                return res;
            }
            DecodeV5CsumHeader(frame_body + body_off, kCsumHeaderSize, pkt.v5_csum);
            if (pkt.v5_csum.hdr_type != kV5HdrTypeCsumOffload || pkt.v5_csum.next_hdr) {
                res.status = DemuxStatus::InvalidExtensionHeader;
                res.bytes_consumed = pos - frame_len - kHeaderSize;
                return res;
            }
            pkt.has_v5_csum = true;
            body_off += kCsumHeaderSize;
        } else if (mode == DemuxMode::V4DlCsum) {
            if (body_end - body_off < kCsumHeaderSize) {
                res.status = DemuxStatus::InvalidExtensionHeader;
                res.bytes_consumed = pos - frame_len - kHeaderSize;
                return res;
            }
            body_end -= kCsumHeaderSize;
            DecodeV4DlCsumTrailer(frame_body + body_end, kCsumHeaderSize, pkt.v4_csum);
            pkt.has_v4_csum = true;
        }

        pkt.ip_data = frame_body + body_off;
        pkt.ip_len = body_end - body_off;
        ++res.data_packets;
        if (on_data) on_data(pkt);
    }

    res.bytes_consumed = pos;
    return res;
}

}  // namespace epi::modem::qmap
