// SPDX-License-Identifier: MIT
// Host unit tests for qmi_wire.hxx, qmi_services.hxx, and ipcr_abi.hxx (QmiClient + framing).
#include <cstring>
#include <deque>
#include <vector>

#include "../src/common/qmi_services.hxx"
#include "../src/common/qmi_wire.hxx"
#include "../src/transport/ipcr_abi.hxx"
#include "test_util.hxx"

using namespace epi::modem;

EPI_TEST(QmiHeaderAndTlvRoundTrip) {
    qmi::MessageBuilder b(qmi::kFlagRequest, 0x1234, 0x0025);
    b.AddU8(0x10, 0xAB);
    b.AddU16(0x11, 0xBEEF);
    b.AddU32(0x12, 0xDEADBEEFu);
    b.AddU64(0x13, 0x0123456789ABCDEFULL);
    b.AddString(0x14, "spacewar");
    CHECK(b.Ok());

    auto wire = b.Finish();
    // 7 header + (3+1) + (3+2) + (3+4) + (3+8) + (3+8) = 7 + 38 = 45 bytes
    CHECK_EQ(wire.size(), size_t(45));
    CHECK_EQ(wire[0], qmi::kFlagRequest);
    CHECK_EQ(qmi::LoadU16(wire.data() + 1), uint16_t(0x1234));
    CHECK_EQ(qmi::LoadU16(wire.data() + 3), uint16_t(0x0025));
    CHECK_EQ(qmi::LoadU16(wire.data() + 5), uint16_t(38));

    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(wire), mv));
    CHECK_EQ(mv.header.txn_id, uint16_t(0x1234));
    CHECK_EQ(mv.header.msg_id, uint16_t(0x0025));
    CHECK_EQ(mv.tlvs.size(), size_t(5));

    uint8_t u8 = 0;
    uint16_t u16 = 0;
    uint32_t u32 = 0;
    uint64_t u64 = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU8(u8) && u8 == 0xAB);
    CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU16(u16) && u16 == 0xBEEF);
    CHECK(mv.FindTlv(0x12) && mv.FindTlv(0x12)->AsU32(u32) && u32 == 0xDEADBEEFu);
    CHECK(mv.FindTlv(0x13) && mv.FindTlv(0x13)->AsU64(u64) && u64 == 0x0123456789ABCDEFULL);
    CHECK(mv.FindTlv(0x14) && mv.FindTlv(0x14)->AsString() == "spacewar");
}

EPI_TEST(QmiMalformedRejected) {
    qmi::MessageView mv;
    // Too short
    const uint8_t tiny[6] = {0};
    CHECK(!qmi::ParseMessage(qmi::ByteSpan(tiny, sizeof(tiny)), mv));

    // Declared tlv_len mismatch
    const uint8_t bad_len[8] = {0x02, 0x01, 0x00, 0x25, 0x00, 0x05, 0x00, 0x00};
    CHECK(!qmi::ParseMessage(qmi::ByteSpan(bad_len, sizeof(bad_len)), mv));

    // Truncated TLV value
    const uint8_t trunc_tlv[11] = {0x02, 0x01, 0x00, 0x25, 0x00, 0x04, 0x00, 0x02, 0x04, 0x00, 0x00};
    CHECK(!qmi::ParseMessage(qmi::ByteSpan(trunc_tlv, sizeof(trunc_tlv)), mv));

    // Overflow builder > 65535
    qmi::MessageBuilder b(qmi::kFlagRequest, 1, 1);
    std::vector<uint8_t> big(40000, 0x55);
    b.AddTlv(0x01, big);
    CHECK(b.Ok());
    b.AddTlv(0x02, big);
    CHECK(!b.Ok());
    CHECK(b.Finish().empty());
}

EPI_TEST(DmsGoldenVectors) {
    // DMS_GET_IDS response
    auto resp = qmi::MessageBuilder(qmi::kFlagResponse, 7, qmi::msg::kDmsGetIds)
                    .AddSuccess()
                    .AddString(0x11, "354987654321098")
                    .AddString(0x12, "A0000012345678")
                    .AddString(0x13, "01")
                    .Finish();
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(resp), mv));
    qmi::ResultCode rc{};
    qmi::DmsIds ids{};
    CHECK(qmi::ParseDmsIdsResp(mv, rc, ids));
    CHECK(rc.Ok());
    CHECK_EQ(ids.imei, std::string("354987654321098"));
    CHECK_EQ(ids.meid, std::string("A0000012345678"));
    CHECK_EQ(ids.imeisv, std::string("01"));

    // DMS_GET_OPERATING_MODE response
    auto op = qmi::MessageBuilder(qmi::kFlagResponse, 8, qmi::msg::kDmsGetOperatingMode)
                  .AddSuccess()
                  .AddU8(0x01, 0)
                  .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(op), mv));
    uint8_t mode = 99;
    CHECK(qmi::ParseDmsOperatingModeResp(mv, rc, mode));
    CHECK(rc.Ok());
    CHECK_EQ(mode, uint8_t(0));
    CHECK(std::strcmp(qmi::DmsOperatingModeName(mode), "ONLINE") == 0);
}

EPI_TEST(UimDualSimCardAndSlotsGolden) {
    // UIM_GET_CARD_STATUS (2 physical slots: slot 0 USIM READY, slot 1 ABSENT)
    std::vector<uint8_t> tlv10;
    // index_gw_pri=0x0000, 1x_pri=0xFFFF, gw_sec=0xFFFF, 1x_sec=0xFFFF, num_cards=2
    const uint8_t hdr[9] = {0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02};
    tlv10.insert(tlv10.end(), hdr, hdr + 9);
    // Card 0: present=1, upin=0,0,0, err=0, num_apps=1
    const uint8_t c0[6] = {1, 0, 3, 10, 0, 1};
    tlv10.insert(tlv10.end(), c0, c0 + 6);
    // App 0: USIM(2), READY(7), perso(0,0,0,0), aid_len=2, aid={0xA0,0x00}, upin_rep=0, pin1(3,3,10), pin2(2,3,10)
    const uint8_t a0[16] = {2, 7, 0, 0, 0, 0, 2, 0xA0, 0x00, 0, 3, 3, 10, 2, 3, 10};
    tlv10.insert(tlv10.end(), a0, a0 + 16);
    // Card 1: absent=0, num_apps=0
    const uint8_t c1[6] = {0, 0, 0, 0, 0, 0};
    tlv10.insert(tlv10.end(), c1, c1 + 6);

    auto resp = qmi::MessageBuilder(qmi::kFlagResponse, 10, qmi::msg::kUimGetCardStatus)
                    .AddSuccess()
                    .AddTlv(0x10, tlv10)
                    .Finish();
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(resp), mv));
    qmi::ResultCode rc{};
    qmi::UimCardStatus cs{};
    CHECK(qmi::ParseUimCardStatusResp(mv, rc, cs));
    CHECK(rc.Ok());
    CHECK_EQ(cs.cards.size(), size_t(2));
    CHECK_EQ(cs.cards[0].card_state, uint8_t(1));
    CHECK_EQ(cs.cards[0].apps.size(), size_t(1));
    CHECK_EQ(cs.cards[0].apps[0].app_type, uint8_t(2));
    CHECK_EQ(cs.cards[0].apps[0].app_state, uint8_t(7));
    CHECK_EQ(cs.cards[1].card_state, uint8_t(0));

    // UIM_GET_SLOTS_STATUS with swapped BCD ICCID "898110..." (real SM7325 uint32 card/slot enums)
    const std::vector<uint8_t> slots_tlv = {
        2,                                                                 // num_slots = 2
        2, 0, 0, 0,  1, 0, 0, 0,  1, 5, 0x98, 0x18, 0x01, 0x32, 0xF5,     // slot 1 present, active, logical 1, ICCID 898110235
        1, 0, 0, 0,  0, 0, 0, 0,  2, 0                                     // slot 2 absent, inactive, logical 2
    };
    auto sresp = qmi::MessageBuilder(qmi::kFlagResponse, 11, qmi::msg::kUimGetSlotsStatus)
                     .AddSuccess()
                     .AddTlv(0x10, slots_tlv)
                     .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sresp), mv));
    std::vector<qmi::UimSlotInfo> slots;
    CHECK(qmi::ParseUimSlotsStatusResp(mv, rc, slots));
    CHECK(rc.Ok());
    CHECK_EQ(slots.size(), size_t(2));
    CHECK_EQ(qmi::DecodeSwappedBcd(slots[0].iccid_raw), std::string("898110235"));

    // EF_IMSI decode: len=8, parity+first digit '4' (0x49), next digits "4010..."
    const std::vector<uint8_t> ef_imsi = {0x08, 0x49, 0x04, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09};
    CHECK_EQ(qmi::DecodeEfImsi(ef_imsi), std::string("440101234567890"));
}

EPI_TEST(NasLteAnd5gNrGolden) {
    // Serving system: REGISTERED, CS=1, PS=1, sel=2, 2 radio IFs (LTE=8, 5G_NR=12), PLMN 440-10 "NTT DOCOMO"
    const std::vector<uint8_t> ss_tlv = {1, 1, 1, 2, 2, 8, 12};
    std::vector<uint8_t> plmn = {0xB8, 0x01, 0x0A, 0x00, 10, 'N', 'T', 'T', ' ', 'D', 'O', 'C', 'O', 'M', 'O'};
    auto resp = qmi::MessageBuilder(qmi::kFlagResponse, 20, qmi::msg::kNasGetServingSystem)
                    .AddSuccess()
                    .AddTlv(0x01, ss_tlv)
                    .AddU8(0x10, 1)
                    .AddTlv(0x12, plmn)
                    .Finish();
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(resp), mv));
    qmi::ResultCode rc{};
    qmi::NasServingSystem ss{};
    CHECK(qmi::ParseNasServingSystemResp(mv, rc, ss));
    CHECK(rc.Ok());
    CHECK_EQ(ss.registration_state, uint8_t(1));
    CHECK_EQ(ss.radio_ifs.size(), size_t(2));
    CHECK_EQ(ss.radio_ifs[0], uint8_t(8));
    CHECK_EQ(ss.radio_ifs[1], uint8_t(12));
    CHECK(ss.has_plmn);
    CHECK_EQ(ss.mcc, uint16_t(440));
    CHECK_EQ(ss.mnc, uint16_t(10));
    CHECK_EQ(ss.operator_name, std::string("NTT DOCOMO"));

    // Signal info: LTE (-65 RSSI, -9 RSRQ, -92 RSRP, +14.5 dB SINR) + 5G NR (-88 RSRP, +18.0 dB SINR, -10 RSRQ)
    uint8_t lte[6] = {static_cast<uint8_t>(int8_t(-65)), static_cast<uint8_t>(int8_t(-9)), 0, 0, 0, 0};
    qmi::StoreU16(lte + 2, static_cast<uint16_t>(int16_t(-92)));
    qmi::StoreU16(lte + 4, static_cast<uint16_t>(int16_t(145)));
    uint8_t nr[4] = {};
    qmi::StoreU16(nr + 0, static_cast<uint16_t>(int16_t(-88)));
    qmi::StoreU16(nr + 2, static_cast<uint16_t>(int16_t(180)));
    uint8_t nr_rsrq[2] = {};
    qmi::StoreU16(nr_rsrq, static_cast<uint16_t>(int16_t(-10)));

    auto sresp = qmi::MessageBuilder(qmi::kFlagResponse, 21, qmi::msg::kNasGetSignalInfo)
                     .AddSuccess()
                     .AddTlv(0x14, lte, sizeof(lte))
                     .AddTlv(0x17, nr, sizeof(nr))
                     .AddTlv(0x18, nr_rsrq, sizeof(nr_rsrq))
                     .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sresp), mv));
    qmi::NasSignalInfo sig{};
    CHECK(qmi::ParseNasSignalInfoResp(mv, rc, sig));
    CHECK(rc.Ok());
    CHECK(sig.has_lte && sig.lte_rsrp == -92 && sig.lte_rsrq == -9 && sig.lte_snr_tenth_db == 145);
    CHECK(sig.has_nr5g && sig.nr5g_rsrp == -88 && sig.nr5g_snr_tenth_db == 180);
    CHECK(sig.has_nr5g_rsrq && sig.nr5g_rsrq == -10);
}

EPI_TEST(PdcImsaServregGolden) {
    // PDC_LIST_CONFIGS_IND
    const std::vector<uint8_t> cfg_list = {
        1,              // count = 1
        1, 0, 0, 0,     // config_type = SW (1)
        4, 0xDE, 0xAD, 0xBE, 0xEF
    };
    auto pind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kPdcListConfigs)
                    .AddSuccess()
                    .AddU32(0x10, 42)
                    .AddTlv(0x11, cfg_list)
                    .AddU8(0x12, 0)
                    .Finish();
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(pind), mv));
    qmi::ResultCode rc{};
    qmi::PdcListConfigsInd pl{};
    CHECK(qmi::ParsePdcListConfigsInd(mv, rc, pl));
    CHECK(rc.Ok() && pl.ind_token == 42 && !pl.more_available && pl.configs.size() == 1);
    CHECK_EQ(pl.configs[0].config_id.size(), size_t(4));
    CHECK_EQ(pl.configs[0].config_id[0], uint8_t(0xDE));

    // IMSA reg + srv
    auto ireg = qmi::MessageBuilder(qmi::kFlagResponse, 30, qmi::msg::kImsaGetRegStatus)
                    .AddSuccess()
                    .AddU32(0x12, 2)
                    .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ireg), mv));
    qmi::ImsaRegStatus r{};
    CHECK(qmi::ParseImsaRegStatusResp(mv, rc, r) && rc.Ok() && r.has_status && r.status == 2);

    // SERVREG_NOTIF query request + response
    auto sreq = qmi::BuildServregQueryStateReq(31, "msm/modem/root_pd");
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sreq), mv));
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsString() == "msm/modem/root_pd");

    auto sresp = qmi::MessageBuilder(qmi::kFlagResponse, 31, qmi::msg::kServregQueryState)
                     .AddSuccess()
                     .AddU32(0x10, qmi::kServregStateUp)
                     .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sresp), mv));
    uint32_t state = 0;
    CHECK(qmi::ParseServregQueryStateResp(mv, rc, state) && rc.Ok() && state == qmi::kServregStateUp);
}

EPI_TEST(Stage1DpmWdaWdsGolden) {
    // DPM_OPEN_PORT_REQ
    auto dpm = qmi::BuildDpmOpenPortReq(40, {{qmi::kEpTypeEmbedded, 1, 5, 12}});
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(dpm), mv));
    CHECK_EQ(mv.header.msg_id, qmi::msg::kDpmOpenPort);
    const auto* hw = mv.FindTlv(0x11);
    CHECK(hw && hw->length == 17 && hw->data[0] == 1 && qmi::LoadU32(hw->data + 9) == 5 && qmi::LoadU32(hw->data + 13) == 12);

    // WDA_SET_DATA_FORMAT_REQ
    qmi::WdaDataFormat fmt{};
    fmt.dl_max_datagrams = 32;
    fmt.dl_max_size = 16384;
    auto wda = qmi::BuildWdaSetDataFormatReq(41, fmt);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(wda), mv));
    uint32_t v = 0;
    CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU32(v) && v == qmi::kWdaLinkProtoRawIp);
    CHECK(mv.FindTlv(0x13) && mv.FindTlv(0x13)->AsU32(v) && v == qmi::kWdaAggQmapV5);

    // WDS bind + bind_sub (1-based) + start (default vs OPT 0x31/0x35) + runtime settings parse
    auto bind = qmi::BuildWdsBindMuxDataPortReq(42, qmi::kEpTypeEmbedded, 1, 0x81);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(bind), mv));
    uint8_t mux = 0;
    CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU8(mux) && mux == 0x81);

    auto bsub = qmi::BuildWdsBindSubscriptionReq(44, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(bsub), mv));
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsU32(v) && v == 2u);

    auto start_def = qmi::BuildWdsStartNetworkReq(45, "ims", 6);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(start_def), mv));
    CHECK(mv.FindTlv(0x14) && mv.FindTlv(0x14)->AsString() == "ims");
    uint8_t u8v = 0;
    CHECK(mv.FindTlv(0x19) && mv.FindTlv(0x19)->AsU8(u8v) && u8v == 6);
    CHECK(mv.FindTlv(0x31) == nullptr);
    CHECK(mv.FindTlv(0x35) == nullptr);

    auto start_ims = qmi::BuildWdsStartNetworkReq(46, "ims", 6, 0, {}, {}, 3, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(start_ims), mv));
    CHECK(mv.FindTlv(0x31) && mv.FindTlv(0x31)->AsU8(u8v) && u8v == 3);
    CHECK(mv.FindTlv(0x35) && mv.FindTlv(0x35)->AsU8(u8v) && u8v == 1);

    std::array<uint8_t, 17> v6_addr{};
    v6_addr[0] = 0x20;
    v6_addr[1] = 0x01;
    v6_addr[16] = 64;
    auto rts = qmi::MessageBuilder(qmi::kFlagResponse, 43, qmi::msg::kWdsGetRuntimeSettings)
                   .AddSuccess()
                   .AddU32(0x1E, 0x0A010203u)
                   .AddU32(0x21, 0xFFFFFFFCu)
                   .AddU32(0x20, 0x0A010201u)
                   .AddU32(0x15, 0x08080808u)
                   .AddTlv(0x25, v6_addr.data(), v6_addr.size())
                   .AddU32(0x29, 1428)
                   .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(rts), mv));
    qmi::ResultCode rc{};
    qmi::WdsRuntimeSettings parsed{};
    CHECK(qmi::ParseWdsRuntimeSettingsResp(mv, rc, parsed));
    CHECK(rc.Ok() && parsed.has_ipv4 && parsed.ipv4_addr == 0x0A010203u && parsed.mtu == 1428);
    CHECK(parsed.has_ipv6 && parsed.ipv6_prefix_len == 64 && parsed.ipv6_addr[0] == 0x20);
}

EPI_TEST(IpcrAbiAndQmiClientMock) {
    // Frame / Unframe + ParseFindReply
    const ipcr::RouterAddress addr{1, 17};
    const uint8_t payload[4] = {1, 2, 3, 4};
    auto raw = ipcr::Frame(addr, qmi::ByteSpan(payload, 4));
    CHECK_EQ(raw.size(), size_t(12));
    ipcr::RouterAddress from{};
    CHECK(ipcr::Unframe(raw, from));
    CHECK(from == addr && raw.size() == 4 && raw[3] == 4);

    // ParseFindReply golden
    uint8_t reply[ipcr::FindReplySize(2)] = {};
    qmi::StoreU32(reply + 0, 1);  // total
    qmi::StoreU32(reply + 4, 1);  // returned
    qmi::StoreU32(reply + 8, qmi::svc::kDms);
    qmi::StoreU32(reply + 12, 1);
    qmi::StoreU32(reply + 16, 0);
    qmi::StoreU32(reply + 20, 42);
    std::vector<ipcr::RouterService> svcs;
    CHECK(ipcr::ParseFindReply(reply, sizeof(reply), 2, svcs));
    CHECK_EQ(svcs.size(), size_t(1));
    CHECK_EQ(svcs[0].service, qmi::svc::kDms);
    CHECK_EQ(svcs[0].addr.port, uint32_t(42));

    // Mock transport verifying QmiClient skips stray indications and matches txn_id
    class MockTransport final : public ipcr::IIpcTransport {
    public:
        std::deque<std::pair<ipcr::RouterAddress, std::vector<uint8_t>>> rx;
        uint64_t now = 100;

        ipcr::TransportStatus FindServices(uint32_t, uint32_t, std::vector<ipcr::RouterService>&) override {
            return ipcr::TransportStatus::Ok;
        }
        ipcr::TransportStatus RegisterServer(uint32_t, uint32_t) override { return ipcr::TransportStatus::Ok; }
        ipcr::TransportStatus RemoveServer(uint32_t, uint32_t) override { return ipcr::TransportStatus::Ok; }
        ipcr::TransportStatus Send(const ipcr::RouterAddress&, qmi::ByteSpan) override {
            return ipcr::TransportStatus::Ok;
        }
        ipcr::TransportStatus Receive(ipcr::RouterAddress& f, std::vector<uint8_t>& m, uint32_t) override {
            if (rx.empty()) return ipcr::TransportStatus::Timeout;
            f = rx.front().first;
            m = std::move(rx.front().second);
            rx.pop_front();
            now += 10;
            return ipcr::TransportStatus::Ok;
        }
        uint64_t NowMs() override { return now; }
    };

    MockTransport mock;
    // Queue a stray indication first, then the actual matching response.
    mock.rx.push_back({addr, qmi::MessageBuilder(qmi::kFlagIndication, 0, 0x0099).AddU8(0x01, 1).Finish()});
    mock.rx.push_back({addr, qmi::MessageBuilder(qmi::kFlagResponse, 1, qmi::msg::kDmsGetRev)
                                 .AddSuccess()
                                 .AddString(0x01, "MPSS.HI.4.3.3")
                                 .Finish()});

    ipcr::QmiClient cli(mock);
    auto req = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDmsGetRev);
    std::vector<uint8_t> resp;
    CHECK_EQ(cli.Transact(addr, qmi::ByteSpan(req), resp, 500), ipcr::TransportStatus::Ok);
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(resp), mv));
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsString() == "MPSS.HI.4.3.3");
}

int main() { return epi::test::Registry::Get().RunAll("qmi_wire_test"); }
