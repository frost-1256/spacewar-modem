// SPDX-License-Identifier: MIT
// Host unit tests for qmap_wire.hxx (QMAP v4/v5 framing, CSUM headers, control packets, DL aggregation demux, fuzz).
#include <cstring>
#include <vector>

#include "../src/common/qmap_wire.hxx"
#include "test_util.hxx"

using namespace epi::modem;

EPI_TEST(QmapHeaderAndCsumRoundTrip) {
    qmap::Header h{};
    h.cd_bit = false;
    h.next_hdr = true;
    h.pad_len = 3;
    h.mux_id = 0x82;
    h.payload_len = 1500;
    uint8_t raw[4] = {};
    CHECK(qmap::EncodeHeader(h, raw));
    CHECK_EQ(raw[0], uint8_t(0x43));  // next_hdr(0x40) | pad(3)
    CHECK_EQ(raw[1], uint8_t(0x82));
    CHECK_EQ(raw[2], uint8_t(0x05));
    CHECK_EQ(raw[3], uint8_t(0xDC));

    qmap::Header dec{};
    CHECK(qmap::DecodeHeader(raw, 4, dec));
    CHECK(!dec.cd_bit && dec.next_hdr && dec.pad_len == 3 && dec.mux_id == 0x82 && dec.payload_len == 1500);

    // Invalid pad_len > 63 rejected
    h.pad_len = 64;
    CHECK(!qmap::EncodeHeader(h, raw));

    // V5 8-byte CSUM header
    qmap::V5CsumHeader v5{};
    v5.next_hdr = false;
    v5.hdr_type = qmap::kV5HdrTypeCsumOffload;
    v5.csum_valid_or_req = true;
    v5.udp_ip4_ind = true;
    v5.csum_start_offset = 20;
    v5.csum_insert_offset = 26;
    v5.csum_value = 0xBEEF;
    uint8_t c5[8] = {};
    CHECK(qmap::EncodeV5CsumHeader(v5, c5));
    qmap::V5CsumHeader v5d{};
    CHECK(qmap::DecodeV5CsumHeader(c5, 8, v5d));
    CHECK(!v5d.next_hdr && v5d.hdr_type == 1 && v5d.csum_valid_or_req && v5d.udp_ip4_ind);
    CHECK_EQ(v5d.csum_start_offset, uint16_t(20));
    CHECK_EQ(v5d.csum_insert_offset, uint16_t(26));
    CHECK_EQ(v5d.csum_value, uint16_t(0xBEEF));

    // V4 UL CSUM header
    qmap::V4UlCsumHeader v4u{20, 36, true, true};
    uint8_t c4[8] = {};
    CHECK(qmap::EncodeV4UlCsumHeader(v4u, c4));
    qmap::V4UlCsumHeader v4ud{};
    CHECK(qmap::DecodeV4UlCsumHeader(c4, 8, v4ud));
    CHECK(v4ud.csum_enabled && v4ud.udp_ind && v4ud.csum_start_offset == 20 && v4ud.csum_insert_offset == 36);
}

EPI_TEST(QmapV5AggregatedDemuxWithControlPacket) {
    // Build a single aggregated RX buffer with:
    //  1. Mux 0x81 IPv4 packet (23 bytes, aligned to 4B -> pad=1) with V5 CSUM header
    //  2. Flow Control Disable command packet (mux 0x81, txn 0x11223344)
    //  3. Mux 0x82 IPv6 packet (40 bytes, plain QMAP no CSUM header)
    std::vector<uint8_t> agg;
    std::vector<uint8_t> ip4(23, 0x45);
    qmap::V5CsumHeader csum{};
    csum.csum_valid_or_req = true;
    csum.csum_start_offset = 20;
    CHECK(qmap::EncodeDataFrame(0x81, ip4.data(), ip4.size(), true, &csum, agg));

    auto ctrl = qmap::EncodeControlPacket({0x81, qmap::kCmdFlowControlDisable, qmap::kCmdTypeRequest, 0x11223344u});
    agg.insert(agg.end(), ctrl.begin(), ctrl.end());

    std::vector<uint8_t> ip6(40, 0x60);
    CHECK(qmap::EncodeDataFrame(0x82, ip6.data(), ip6.size(), true, nullptr, agg));

    std::vector<qmap::DemuxedDataPacket> data_pkts;
    std::vector<qmap::ControlPacket> ctrl_pkts;
    const auto res = qmap::DemuxAggregatedFrames(
        agg.data(), agg.size(), qmap::DemuxMode::PlainOrV5,
        [&](const qmap::DemuxedDataPacket& p) { data_pkts.push_back(p); },
        [&](const qmap::ControlPacket& c) { ctrl_pkts.push_back(c); });

    CHECK_EQ(res.status, qmap::DemuxStatus::Ok);
    CHECK_EQ(res.data_packets, size_t(2));
    CHECK_EQ(res.control_packets, size_t(1));
    CHECK_EQ(res.bytes_consumed, agg.size());

    CHECK_EQ(data_pkts[0].mux_id, uint8_t(0x81));
    CHECK_EQ(data_pkts[0].ip_len, size_t(23));
    CHECK(data_pkts[0].has_v5_csum && data_pkts[0].v5_csum.csum_valid_or_req);

    CHECK_EQ(ctrl_pkts[0].cmd_name, qmap::kCmdFlowControlDisable);
    CHECK_EQ(ctrl_pkts[0].txn_id, uint32_t(0x11223344u));

    CHECK_EQ(data_pkts[1].mux_id, uint8_t(0x82));
    CHECK_EQ(data_pkts[1].ip_len, size_t(40));
    CHECK(!data_pkts[1].has_v5_csum);
}

EPI_TEST(QmapV4DlCsumTrailerDemux) {
    // Frame with 10-byte IP payload + 8-byte V4 DL CSUM trailer + 2-byte pad = 20-byte payload_len.
    std::vector<uint8_t> buf(4 + 10 + 8 + 2, 0);
    qmap::Header h{false, false, 2, 0x81, 20};
    CHECK(qmap::EncodeHeader(h, buf.data()));
    std::memset(buf.data() + 4, 0x45, 10);
    qmap::V4DlCsumTrailer tr{true, 20, 10, 0xABCD};
    qmap::EncodeV4DlCsumTrailer(tr, buf.data() + 14);

    std::vector<qmap::DemuxedDataPacket> pkts;
    const auto res = qmap::DemuxAggregatedFrames(buf.data(), buf.size(), qmap::DemuxMode::V4DlCsum,
                                                 [&](const qmap::DemuxedDataPacket& p) { pkts.push_back(p); });
    CHECK_EQ(res.status, qmap::DemuxStatus::Ok);
    CHECK_EQ(pkts.size(), size_t(1));
    CHECK_EQ(pkts[0].ip_len, size_t(10));
    CHECK(pkts[0].has_v4_csum && pkts[0].v4_csum.valid && pkts[0].v4_csum.csum_value == 0xABCD);
}

EPI_TEST(QmapMalformedAndTruncatedFuzzCases) {
    // 1. Truncated 3-byte header
    const uint8_t trunc_hdr[3] = {0x00, 0x81, 0x00};
    CHECK_EQ(qmap::DemuxAggregatedFrames(trunc_hdr, 3, qmap::DemuxMode::PlainOrV5, nullptr).status,
             qmap::DemuxStatus::TruncatedHeader);

    // 2. Zero payload_len
    const uint8_t zero_pl[4] = {0x00, 0x81, 0x00, 0x00};
    CHECK_EQ(qmap::DemuxAggregatedFrames(zero_pl, 4, qmap::DemuxMode::PlainOrV5, nullptr).status,
             qmap::DemuxStatus::ZeroPayload);

    // 3. Declared payload_len exceeds buffer
    const uint8_t trunc_pl[8] = {0x00, 0x81, 0x00, 0x10, 1, 2, 3, 4};
    CHECK_EQ(qmap::DemuxAggregatedFrames(trunc_pl, 8, qmap::DemuxMode::PlainOrV5, nullptr).status,
             qmap::DemuxStatus::TruncatedPayload);

    // 4. pad_len > payload_len
    const uint8_t bad_pad[8] = {0x10, 0x81, 0x00, 0x04, 1, 2, 3, 4};
    CHECK_EQ(qmap::DemuxAggregatedFrames(bad_pad, 8, qmap::DemuxMode::PlainOrV5, nullptr).status,
             qmap::DemuxStatus::InvalidPadding);

    // 5. next_hdr=1 but frame too small for 8-byte V5 CSUM header
    const uint8_t short_ext[8] = {0x40, 0x81, 0x00, 0x04, 1, 2, 3, 4};
    CHECK_EQ(qmap::DemuxAggregatedFrames(short_ext, 8, qmap::DemuxMode::PlainOrV5, nullptr).status,
             qmap::DemuxStatus::InvalidExtensionHeader);

    // 6. Control packet shorter than 8 bytes
    const uint8_t short_ctrl[8] = {0x80, 0x81, 0x00, 0x04, 1, 2, 3, 4};
    CHECK_EQ(qmap::DemuxAggregatedFrames(short_ctrl, 8, qmap::DemuxMode::PlainOrV5, nullptr).status,
             qmap::DemuxStatus::InvalidControlPacket);
}

int main() { return epi::test::Registry::Get().RunAll("qmap_wire_test"); }
