// SPDX-License-Identifier: MIT
// Host unit tests for mbim_wire.hxx (MBIM 1.0 / MBIMEx framing, 4-byte aligned OL validation, CID serializers).
#include <vector>

#include "../src/common/mbim_wire.hxx"
#include "test_util.hxx"

using namespace epi::modem;

EPI_TEST(MbimOffsetSizeValidation) {
    CHECK(mbim::ValidateOffsetSize(100, 0, 0));
    CHECK(mbim::ValidateOffsetSize(100, 64, 36));
    CHECK(mbim::ValidateOffsetSize(100, 64, 30));  // size need not be multiple of 4; offset must be!

    // Unaligned offset MUST be rejected (prevents WwanSvc Event 10002/10004!)
    CHECK(!mbim::ValidateOffsetSize(100, 62, 4));
    CHECK(!mbim::ValidateOffsetSize(100, 65, 4));
    // Out-of-bounds / uint32 wraparound
    CHECK(!mbim::ValidateOffsetSize(100, 64, 37));
    CHECK(!mbim::ValidateOffsetSize(100, 104, 4));
    CHECK(!mbim::ValidateOffsetSize(100, 0xFFFFFFFCu, 16));
}

EPI_TEST(MbimControlMessageFraming) {
    auto open = mbim::EncodeOpenMsg(1, 4096);
    mbim::MessageHeader hdr{};
    CHECK(mbim::DecodeMessageHeader(open.data(), open.size(), hdr));
    CHECK_EQ(hdr.type, mbim::msg_type::kOpen);
    CHECK_EQ(hdr.length, uint32_t(16));
    CHECK_EQ(hdr.txn_id, uint32_t(1));
    CHECK_EQ(qmi::LoadU32(open.data() + 12), uint32_t(4096));

    auto odone = mbim::EncodeOpenDone(1, mbim::status::kSuccess);
    CHECK(mbim::DecodeMessageHeader(odone.data(), odone.size(), hdr));
    CHECK_EQ(hdr.type, mbim::msg_type::kOpenDone);

    auto close = mbim::EncodeCloseMsg(2);
    CHECK(mbim::DecodeMessageHeader(close.data(), close.size(), hdr));
    CHECK_EQ(hdr.type, mbim::msg_type::kClose);

    auto cdone = mbim::EncodeCloseDone(2, mbim::status::kSuccess);
    CHECK(mbim::DecodeMessageHeader(cdone.data(), cdone.size(), hdr));
    CHECK_EQ(hdr.type, mbim::msg_type::kCloseDone);

    // Command + CommandDone + IndicateStatus round-trip with RadioState
    auto radio_buf = mbim::EncodeRadioState({1, 1});
    auto cmd = mbim::EncodeCommandMsg(10, mbim::kUuidBasicConnect, mbim::cid::kRadioState, mbim::kCommandTypeSet,
                                      radio_buf);
    mbim::CommandMsgView cv{};
    CHECK(mbim::DecodeCommandMsg(cmd.data(), cmd.size(), cv));
    CHECK_EQ(cv.txn_id, uint32_t(10));
    CHECK(cv.service_uuid == mbim::kUuidBasicConnect);
    CHECK_EQ(cv.cid, mbim::cid::kRadioState);
    CHECK_EQ(cv.command_type, mbim::kCommandTypeSet);
    mbim::RadioState rs{};
    CHECK(mbim::DecodeRadioState(cv.info_buf, cv.info_len, rs));
    CHECK(rs.hw_radio_state == 1 && rs.sw_radio_state == 1);

    auto done = mbim::EncodeCommandDone(10, mbim::kUuidBasicConnect, mbim::cid::kRadioState, mbim::status::kSuccess,
                                        radio_buf);
    mbim::CommandDoneView dv{};
    CHECK(mbim::DecodeCommandDone(done.data(), done.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);
    CHECK_EQ(dv.info_len, uint32_t(8));

    auto sig_buf = mbim::EncodeSignalState({mbim::RsrpToMbimRssi(-92), 99, 5, 2, 0});
    auto ind = mbim::EncodeIndicateStatus(mbim::kUuidBasicConnect, mbim::cid::kSignalState, sig_buf);
    mbim::IndicateStatusView iv{};
    CHECK(mbim::DecodeIndicateStatus(ind.data(), ind.size(), iv));
    CHECK_EQ(iv.txn_id, uint32_t(0));
    CHECK_EQ(iv.cid, mbim::cid::kSignalState);
    mbim::SignalState ss{};
    CHECK(mbim::DecodeSignalState(iv.info_buf, iv.info_len, ss));
    CHECK_EQ(ss.rssi, uint32_t(15));
}

EPI_TEST(MbimDeviceCapsAndSubscriberAlignment) {
    mbim::DeviceCapsInfo caps{};
    caps.custom_data_class = "5G";
    caps.device_id = "354987654321098";   // 15 chars -> 30 bytes (odd multiple of 2, tests 4-byte re-alignment!)
    caps.firmware_info = "MPSS.HI.4.3.3"; // 13 chars -> 26 bytes
    caps.hardware_info = "SM7325-X53";

    auto buf = mbim::EncodeDeviceCapsInfo(caps);
    CHECK_EQ(buf.size() % 4, size_t(0));

    // Verify all 4 OL offsets are 4-byte aligned!
    for (size_t off_pos : {size_t(32), size_t(40), size_t(48), size_t(56)}) {
        const uint32_t off = qmi::LoadU32(buf.data() + off_pos);
        const uint32_t sz = qmi::LoadU32(buf.data() + off_pos + 4);
        CHECK(mbim::ValidateOffsetSize(buf.size(), off, sz));
        CHECK_EQ(off % 4, uint32_t(0));
    }

    mbim::DeviceCapsInfo dec{};
    CHECK(mbim::DecodeDeviceCapsInfo(buf.data(), buf.size(), dec));
    CHECK_EQ(dec.custom_data_class, caps.custom_data_class);
    CHECK_EQ(dec.device_id, caps.device_id);
    CHECK_EQ(dec.firmware_info, caps.firmware_info);
    CHECK_EQ(dec.hardware_info, caps.hardware_info);

    mbim::SubscriberReadyInfo sub{};
    sub.ready_state = 1;
    sub.subscriber_id = "440101234567890";
    sub.sim_iccid = "8981102345678901234";
    auto sbuf = mbim::EncodeSubscriberReadyInfo(sub);
    mbim::SubscriberReadyInfo sdec{};
    CHECK(mbim::DecodeSubscriberReadyInfo(sbuf.data(), sbuf.size(), sdec));
    CHECK_EQ(sdec.ready_state, uint32_t(1));
    CHECK_EQ(sdec.subscriber_id, sub.subscriber_id);
    CHECK_EQ(sdec.sim_iccid, sub.sim_iccid);
}

EPI_TEST(MbimMalformedFramesRejected) {
    // Truncated command
    auto cmd = mbim::EncodeCommandMsg(1, mbim::kUuidBasicConnect, mbim::cid::kDeviceCaps, mbim::kCommandTypeQuery, {});
    cmd.pop_back();
    mbim::CommandMsgView cv{};
    CHECK(!mbim::DecodeCommandMsg(cmd.data(), cmd.size(), cv));

    // Corrupted unaligned offset inside DeviceCapsInfo
    auto buf = mbim::EncodeDeviceCapsInfo({});
    buf.resize(80, 0);
    qmi::StoreU32(buf.data() + 40, 66);  // unaligned!
    qmi::StoreU32(buf.data() + 44, 4);
    mbim::DeviceCapsInfo dec{};
    CHECK(!mbim::DecodeDeviceCapsInfo(buf.data(), buf.size(), dec));
}

int main() { return epi::test::Registry::Get().RunAll("mbim_wire_test"); }
