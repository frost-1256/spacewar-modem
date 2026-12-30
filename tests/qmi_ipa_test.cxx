// SPDX-License-Identifier: MIT
// Host x64 unit tests for src/common/qmi_ipa.hxx (SM7325 QMI_IPA 0x0031 handshake).
#include "../src/common/qmi_ipa.hxx"
#include "test_util.hxx"

using namespace epi::modem::qmi;
using namespace epi::modem::qmi::ipa;

EPI_TEST(service_and_sram_constants_match_qcipa7325) {
    CHECK_EQ(kServiceId, 0x0031u);
    CHECK_EQ(kServiceVersion, 1u);
    CHECK_EQ(kApServerInstanceId, 1u);
    CHECK_EQ(kMaxMsgLen, 0x5761u);
    CHECK_EQ(msg::kInitModemDriverCmplt, 0x0035u);
    CHECK(ValidateInitParamsBounds(Sm7325InitModemDriverDefaults()));

    const auto p = Sm7325InitModemDriverDefaults();
    CHECK_EQ(p.platform_type, 4u);
    CHECK_EQ(p.hdr_tbl.first, 0x0688u);
    CHECK_EQ(p.hdr_tbl.second, 0x023Fu);
    CHECK_EQ(p.v4_route_tbl.first, 0x0508u);
    CHECK_EQ(p.v4_route_tbl.second, 0x40u);
    CHECK_EQ(p.v6_route_tbl.first, 0x0608u);
    CHECK_EQ(p.v6_route_tbl.second, 0x40u);
    CHECK_EQ(p.v4_filter_tbl_start, 0x0308u);
    CHECK_EQ(p.v6_filter_tbl_start, 0x0408u);
    CHECK_EQ(p.modem_mem_part.first, 0x27D8u);
    CHECK_EQ(p.modem_mem_part.second, 0x0800u);
    CHECK_EQ(p.dest_endp, 9u);
    CHECK_EQ(p.is_ssr_bootup, 0u);
    CHECK_EQ(p.hdr_proc_ctx_tbl.first, 0x0AD0u);
    CHECK_EQ(p.hdr_proc_ctx_tbl.second, 0x1590u);
    CHECK_EQ(p.v4_hash_route_tbl.first, 0x0488u);
    CHECK_EQ(p.v6_hash_route_tbl.first, 0x0588u);
    CHECK_EQ(p.v4_hash_filter_tbl_start, 0x0288u);
    CHECK_EQ(p.v6_hash_filter_tbl_start, 0x0388u);
    CHECK(!p.has_zip_tbl);

    // Bounds check rejects overflow
    auto bad = p;
    bad.modem_mem_part = {0x4800u, 0x0800u};
    CHECK(!ValidateInitParamsBounds(bad));
}

EPI_TEST(ind_reg_and_init_modem_driver_req_wire_format) {
    const auto ind_reg = BuildIpaIndRegReq(7u, true);
    MessageView mv{};
    CHECK(ParseMessage(ByteSpan(ind_reg), mv));
    CHECK_EQ(mv.header.flags, kFlagRequest);
    CHECK_EQ(mv.header.txn_id, 7u);
    CHECK_EQ(mv.header.msg_id, msg::kIndReg);
    IpaIndRegReq parsed_reg{};
    CHECK(ParseIpaIndRegReq(mv, parsed_reg));
    CHECK(parsed_reg.has_master_driver_init_complete);
    CHECK(parsed_reg.master_driver_init_complete);

    const auto init_req = BuildIpaInitModemDriverReq(42u, Sm7325InitModemDriverDefaults(false));
    CHECK(ParseMessage(ByteSpan(init_req), mv));
    CHECK_EQ(mv.header.flags, kFlagRequest);
    CHECK_EQ(mv.header.txn_id, 42u);
    CHECK_EQ(mv.header.msg_id, msg::kInitModemDriver);
    // Exact SM7325 TLV payload size: 0x86 (134) - omitted zip_tbl (11) == 123 bytes
    CHECK_EQ(mv.header.tlv_len, 123u);
    CHECK_EQ(mv.tlvs.size(), 14u);
    CHECK(mv.FindTlv(0x1Au) == nullptr);

    auto check_u32 = [&](uint8_t tlv, uint32_t expected) {
        const auto* t = mv.FindTlv(tlv);
        CHECK(t != nullptr);
        uint32_t v = 0;
        CHECK(t && t->AsU32(v));
        CHECK_EQ(v, expected);
    };
    auto check_pair = [&](uint8_t tlv, uint32_t a, uint32_t b) {
        const auto* t = mv.FindTlv(tlv);
        CHECK(t != nullptr && t->length == 8u);
        if (t && t->length == 8u) {
            CHECK_EQ(LoadU32(t->data), a);
            CHECK_EQ(LoadU32(t->data + 4), b);
        }
    };
    check_u32(0x10u, 4u);
    check_pair(0x11u, 0x0688u, 0x023Fu);
    check_pair(0x12u, 0x0508u, 0x40u);
    check_pair(0x13u, 0x0608u, 0x40u);
    check_u32(0x14u, 0x0308u);
    check_u32(0x15u, 0x0408u);
    check_pair(0x16u, 0x27D8u, 0x0800u);
    check_u32(0x17u, 9u);
    const auto* ssr = mv.FindTlv(0x18u);
    CHECK(ssr != nullptr);
    uint8_t ssr_val = 99u;
    CHECK(ssr && ssr->AsU8(ssr_val));
    CHECK_EQ(ssr_val, 0u);
    check_pair(0x19u, 0x0AD0u, 0x1590u);
    check_pair(0x1Bu, 0x0488u, 0x40u);
    check_pair(0x1Cu, 0x0588u, 0x40u);
    check_u32(0x1Du, 0x0288u);
    check_u32(0x1Eu, 0x0388u);

    // SSR bootup flips TLV 0x18 to 1
    const auto ssr_req = BuildIpaInitModemDriverReq(43u, Sm7325InitModemDriverDefaults(true));
    CHECK(ParseMessage(ByteSpan(ssr_req), mv));
    ssr = mv.FindTlv(0x18u);
    CHECK(ssr && ssr->AsU8(ssr_val));
    CHECK_EQ(ssr_val, 1u);
}

EPI_TEST(init_modem_driver_resp_and_master_ind) {
    const auto raw_rsp = MessageBuilder(kFlagResponse, 11u, msg::kInitModemDriver)
                             .AddSuccess()
                             .AddU32(0x10u, 9u)
                             .AddU32(0x11u, 12u)
                             .AddU8(0x12u, 1u)
                             .Finish();
    MessageView mv{};
    ResultCode rc{};
    IpaInitModemDriverResp parsed{};
    CHECK(ParseMessage(ByteSpan(raw_rsp), mv));
    CHECK(ParseIpaInitModemDriverResp(mv, rc, parsed));
    CHECK(rc.Ok());
    CHECK(parsed.has_dest_endp && parsed.dest_endp == 9u);
    CHECK(parsed.has_ctrl_comm_endp && parsed.ctrl_comm_endp == 12u);
    CHECK(parsed.has_is_ssr_bootup && parsed.is_ssr_bootup == 1u);

    const auto ind = BuildIpaMasterInitCompleteInd(5u);
    CHECK(ParseMessage(ByteSpan(ind), mv));
    CHECK_EQ(mv.header.flags, kFlagIndication);
    CHECK_EQ(mv.header.txn_id, 5u);
    CHECK_EQ(mv.header.msg_id, msg::kMasterDriverInitCompleteInd);
    CHECK(ParseResultCode(mv, rc));
    CHECK(rc.Ok());
}

EPI_TEST(install_filter_rule_req_and_resp_exact_layout) {
    // Construct TLV 0x15 (2 x 173B filter_spec_ex) and TLV 0x10 (1 x 172B legacy filter_spec)
    std::vector<uint8_t> ex_tlv(1u + 2u * kFilterSpecExWireSize, 0u);
    ex_tlv[0] = 2u;
    StoreU32(ex_tlv.data() + 1u + kFilterSpecExRuleIdOffset, 0x11223344u);
    StoreU32(ex_tlv.data() + 1u + kFilterSpecExWireSize + kFilterSpecExRuleIdOffset, 0x55667788u);

    std::vector<uint8_t> leg_tlv(1u + kFilterSpecWireSize, 0u);
    leg_tlv[0] = 1u;
    StoreU32(leg_tlv.data() + 1u, 0x00000099u);

    const auto req = MessageBuilder(kFlagRequest, 99u, msg::kInstallFilterRule)
                         .AddTlv(0x10u, leg_tlv)
                         .AddU32(0x11u, 5u)
                         .AddTlv(0x15u, ex_tlv)
                         .Finish();

    IpaServerState srv;
    const auto act = srv.HandleRequest(0x0000000000000010ull, ByteSpan(req));
    CHECK(act.send_response);
    CHECK_EQ(srv.InstalledRuleIds().size(), 2u);
    CHECK_EQ(srv.InstalledRuleIds()[0], 0x11223344u);
    CHECK_EQ(srv.InstalledRuleIds()[1], 0x55667788u);

    MessageView mv{};
    ResultCode rc{};
    CHECK(ParseMessage(ByteSpan(act.response), mv));
    CHECK_EQ(mv.header.flags, kFlagResponse);
    CHECK_EQ(mv.header.txn_id, 99u);
    CHECK_EQ(mv.header.msg_id, msg::kInstallFilterRule);
    CHECK(ParseResultCode(mv, rc));
    CHECK(rc.Ok());

    // Verify TLV 0x11 rule_id[]
    const auto* rids = mv.FindTlv(0x11u);
    CHECK(rids != nullptr && rids->length == 1u + 8u);
    if (rids && rids->length == 9u) {
        CHECK_EQ(rids->data[0], 2u);
        CHECK_EQ(LoadU32(rids->data + 1u), 0x11223344u);
        CHECK_EQ(LoadU32(rids->data + 5u), 0x55667788u);
    }

    // Verify TLV 0x10 filter_hdl_list[]
    const auto* hdls = mv.FindTlv(0x10u);
    CHECK(hdls != nullptr && hdls->length == 1u + 8u);
    if (hdls && hdls->length == 9u) {
        CHECK_EQ(hdls->data[0], 1u);
        CHECK_EQ(LoadU32(hdls->data + 1u), 1u);
        CHECK_EQ(LoadU32(hdls->data + 5u), 0x11223344u);
    }

    // Truncated TLV 0x15 must return MALFORMED_MSG failure
    std::vector<uint8_t> bad_ex(10u, 0u);
    bad_ex[0] = 1u;
    const auto bad_req = MessageBuilder(kFlagRequest, 100u, msg::kInstallFilterRule)
                             .AddTlv(0x15u, bad_ex)
                             .Finish();
    const auto bad_act = srv.HandleRequest(0x10ull, ByteSpan(bad_req));
    CHECK(bad_act.send_response);
    CHECK(ParseMessage(ByteSpan(bad_act.response), mv));
    CHECK(ParseResultCode(mv, rc));
    CHECK(!rc.Ok());
    CHECK_EQ(rc.error, err::kMalformedMsg);
}

EPI_TEST(server_ind_reg_cmplt_ssr_and_generic_fallback) {
    IpaServerState srv;
    constexpr uint64_t kPeer = 0x0000000000000020ull;

    // 1. Client registers before INIT_MODEM_DRIVER completes -> no IND yet
    const auto reg_req = BuildIpaIndRegReq(1u, true);
    auto act = srv.HandleRequest(kPeer, ByteSpan(reg_req));
    CHECK(act.send_response && !act.send_master_ind_now);

    // 2. INIT_MODEM_DRIVER completes -> TakePendingMasterInitInds yields 0x0022 once
    srv.MarkModemInitDone();
    auto pending = srv.TakePendingMasterInitInds();
    CHECK_EQ(pending.size(), 1u);
    CHECK_EQ(pending[0].first, kPeer);
    MessageView mv{};
    ResultCode rc{};
    CHECK(ParseMessage(ByteSpan(pending[0].second), mv));
    CHECK_EQ(mv.header.msg_id, msg::kMasterDriverInitCompleteInd);
    CHECK(srv.TakePendingMasterInitInds().empty());

    // 3. MPSS sends INIT_MODEM_DRIVER_CMPLT (0x0035) with status=0
    const auto cmplt = MessageBuilder(kFlagRequest, 2u, msg::kInitModemDriverCmplt).AddU8(0x01u, 0u).Finish();
    act = srv.HandleRequest(kPeer, ByteSpan(cmplt));
    CHECK(act.send_response);
    CHECK(ParseMessage(ByteSpan(act.response), mv) && ParseResultCode(mv, rc) && rc.Ok());
    CHECK_EQ(mv.header.msg_id, msg::kInitModemDriverCmplt);
    CHECK_EQ(srv.Stats().last_cmplt_status, 0u);

    // 4. Filter notif, enable/disable force clear, config, and unknown msg return SUCCESS
    const uint16_t misc_msgs[] = {
        msg::kFilterInstalledNotif,
        msg::kEnableForceClearDatapath,
        msg::kDisableForceClearDatapath,
        msg::kConfig,
        msg::kInitModemDriverCmpltLegacy,
        0x0044u,
    };
    for (uint16_t mid : misc_msgs) {
        const auto mreq = MessageBuilder(kFlagRequest, mid, mid).Finish();
        act = srv.HandleRequest(kPeer, ByteSpan(mreq));
        CHECK(act.send_response);
        CHECK(ParseMessage(ByteSpan(act.response), mv) && ParseResultCode(mv, rc) && rc.Ok());
        CHECK_EQ(mv.header.msg_id, mid);
    }

    // 5. SSR resets master_init_ind_sent so re-init triggers IND again
    srv.ResetModemInit();
    CHECK(!srv.IsModemInitDone());
    srv.MarkModemInitDone();
    CHECK_EQ(srv.TakePendingMasterInitInds().size(), 1u);

    // 6. Late-registering peer after init gets IND immediately on IND_REG
    const auto late_act = srv.HandleRequest(0x30ull, ByteSpan(BuildIpaIndRegReq(9u, true)));
    CHECK(late_act.send_response && late_act.send_master_ind_now);
    CHECK(ParseMessage(ByteSpan(late_act.master_ind), mv));
    CHECK_EQ(mv.header.msg_id, msg::kMasterDriverInitCompleteInd);
}

int main() {
    return ::epi::test::Registry::Get().RunAll("qmi_ipa_test");
}
