// SPDX-License-Identifier: MIT
// Host unit tests (ASan, /W4 /WX) for Stage 3A/3B QMI codecs in src/common/qmi_ims.hxx & qmi_services.hxx:
// PDC (0x24/0x28), IMSS (0x8F/0x90/0x98), IMSA (0x20/0x21/0x22/0x23/0x24/0x33),
// IMSDCM (0x0302: all 9 messages + 0x25 + ASCII IP), VOICE (0x09), WMS RAW_SEND (0x20), WDS BIND_SUB (0xAF).
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../src/common/qmi_ims.hxx"
#include "../src/common/qmi_services.hxx"
#include "../src/common/qmi_wire.hxx"
#include "test_util.hxx"

using namespace epi::modem;
namespace qims = epi::modem::qmi::ims;
namespace qdcm = epi::modem::qmi::ims::imsdcm;
namespace qvoice = epi::modem::qmi::ims::voice;

EPI_TEST(IpAsciiFormatting) {
    CHECK_EQ(qims::FormatIpv4HostOrder(0x0A141E28u), std::string("10.20.30.40"));
    CHECK_EQ(qims::FormatIpv6Compact({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), std::string("::"));
    CHECK_EQ(qims::FormatIpv6Compact({0x24, 0x00, 0x24, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}),
             std::string("2400:2410::1"));
    CHECK_EQ(qims::FormatIpv6Compact({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
             std::string("fe80::"));
    CHECK_EQ(qims::FormatIpv6Compact({0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6}),
             std::string("2001:db8:1:2:3:4:5:6"));
}

EPI_TEST(PdcListFixedAndGetConfigInfo) {
    // Fixed PDC_LIST_CONFIGS (0x24): TLV 0x10 u32 ind_token, 0x11 u32 list_length, 0x12 u8 multi_support.
    // Verified SM7325 max_wire = 18 B (7 + 7 + 4 = 18).
    auto lreq = qmi::BuildPdcListConfigsReq(1, 7, 25, 1);
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(lreq), mv));
    CHECK_EQ(mv.header.msg_id, qmi::msg::kPdcListConfigs);
    CHECK_EQ(mv.header.tlv_len, uint16_t(18));
    uint32_t u32 = 0;
    uint8_t u8 = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(u32) && u32 == 7);
    CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU32(u32) && u32 == 25);
    CHECK(mv.FindTlv(0x12) && mv.FindTlv(0x12)->AsU8(u8) && u8 == 1);

    // PDC_GET_CONFIG_INFO (0x28) request
    const std::vector<uint8_t> cid = {0xAA, 0xBB, 0xCC, 0xDD};
    auto ireq = qims::BuildPdcGetConfigInfoReq(2, qmi::kPdcConfigTypeSoftware, cid, 99);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ireq), mv));
    CHECK_EQ(mv.header.msg_id, uint16_t(0x0028));
    const auto* t01 = mv.FindTlv(0x01);
    CHECK(t01 && t01->length == 9 && qmi::LoadU32(t01->data) == 1 && t01->data[4] == 4 && t01->data[8] == 0xDD);
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(u32) && u32 == 99);

    // PDC_GET_CONFIG_INFO (0x28) indication with UTF-16LE path
    const std::string desc = "SoftBank-JP Commercial";
    std::vector<uint8_t> d_tlv(1 + desc.size());
    d_tlv[0] = static_cast<uint8_t>(desc.size());
    std::memcpy(d_tlv.data() + 1, desc.data(), desc.size());

    const std::string path = "jp/sb/mcfg.mbn";
    std::vector<uint8_t> p_tlv(1 + path.size() * 2);
    p_tlv[0] = static_cast<uint8_t>(path.size());
    for (size_t i = 0; i < path.size(); ++i) {
        qmi::StoreU16(p_tlv.data() + 1 + i * 2, static_cast<uint16_t>(path[i]));
    }

    auto ind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kPdcGetConfigInfo)
                   .AddResultCode(qmi::kResultSuccess, qmi::err::kNone)
                   .AddU32(0x10, 99)
                   .AddU32(0x11, 51200)
                   .AddTlv(0x12, d_tlv)
                   .AddU32(0x13, 0x0A010203u)
                   .AddU32(0x14, 1)
                   .AddTlv(0x15, p_tlv)
                   .AddU32(0x16, 0x0A010000u)
                   .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ind), mv));
    qmi::ResultCode rc{};
    qims::PdcConfigInfoInd info{};
    CHECK(qims::ParsePdcGetConfigInfoInd(mv, rc, info));
    CHECK(rc.Ok());
    CHECK_EQ(info.ind_token, uint32_t(99));
    CHECK(info.has_config_size && info.config_size == 51200u);
    CHECK_EQ(info.config_desc, desc);
    CHECK(info.has_config_version && info.config_version == 0x0A010203u);
    CHECK(info.has_storage && info.storage == 1u);
    CHECK_EQ(info.path_ascii, path);
    CHECK(info.has_base_version && info.base_version == 0x0A010000u);

    // PDC error ind in TLV 0x01
    uint8_t err01[4];
    qmi::StoreU16(err01, qmi::kResultFailure);
    qmi::StoreU16(err01 + 2, qmi::err::kInvalidId);
    auto eind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kPdcGetConfigInfo)
                    .AddTlv(0x01, err01, sizeof(err01))
                    .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(eind), mv));
    CHECK(qims::ParsePdcGetConfigInfoInd(mv, rc, info));
    CHECK(!rc.Ok() && rc.error == qmi::err::kInvalidId);
}

EPI_TEST(ImssBindAndServiceEnableConfig) {
    // BIND_SUBSCRIPTION (0x98): MAN 0x01 u32
    auto breq = qims::BuildImssBindSubscriptionReq(3, 1);
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(breq), mv));
    CHECK_EQ(mv.header.msg_id, uint16_t(0x0098));
    uint32_t sub = 99;
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsU32(sub) && sub == 1);

    // SET_SERVICE_ENABLE_CONFIG (0x8F)
    qims::ImssServiceEnableConfig set_cfg{};
    set_cfg.has_volte_enabled = true;
    set_cfg.volte_enabled = 1;
    set_cfg.has_vt_calling_enabled = true;
    set_cfg.vt_calling_enabled = 0;
    set_cfg.has_mobile_data_enabled = true;
    set_cfg.mobile_data_enabled = 1;
    set_cfg.has_service_mask_by_network_enabled = true;
    set_cfg.service_mask_by_network_enabled = 0x1122334455667788ULL;
    set_cfg.has_wifi_calling_enabled = true;
    set_cfg.wifi_calling_enabled = 1;
    set_cfg.has_wifi_call_preference = true;
    set_cfg.wifi_call_preference = 2;
    set_cfg.has_ims_service_status = true;
    set_cfg.ims_service_status = 1;
    set_cfg.extra_u8_tlvs.push_back({0x1C, 1});

    auto sreq = qims::BuildImssSetServiceEnableConfigReq(4, set_cfg);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sreq), mv));
    CHECK_EQ(mv.header.msg_id, uint16_t(0x008F));
    uint8_t u8 = 0;
    uint32_t u32 = 0;
    uint64_t u64 = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU8(u8) && u8 == 1);
    CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU8(u8) && u8 == 0);
    CHECK(mv.FindTlv(0x12) && mv.FindTlv(0x12)->AsU8(u8) && u8 == 1);
    CHECK(mv.FindTlv(0x13) && mv.FindTlv(0x13)->AsU64(u64) && u64 == 0x1122334455667788ULL);
    CHECK(mv.FindTlv(0x14) && mv.FindTlv(0x14)->AsU8(u8) && u8 == 1);
    CHECK(mv.FindTlv(0x15) && mv.FindTlv(0x15)->AsU32(u32) && u32 == 2);
    CHECK(mv.FindTlv(0x18) && mv.FindTlv(0x18)->AsU8(u8) && u8 == 1);
    CHECK(mv.FindTlv(0x1C) && mv.FindTlv(0x1C)->AsU8(u8) && u8 == 1);

    // GET_SERVICE_ENABLE_CONFIG (0x90) response (TLVs shifted +1 vs 0x8F)
    auto gresp = qmi::MessageBuilder(qmi::kFlagResponse, 5, qmi::msg::kImssGetServiceEnableConfig)
                     .AddSuccess()
                     .AddU8(0x10, 0)
                     .AddU8(0x11, 1)
                     .AddU8(0x12, 1)
                     .AddU8(0x13, 1)
                     .AddU64(0x14, 0x000000000000003FULL)
                     .AddU8(0x15, 0)
                     .AddU32(0x16, 1)
                     .AddU8(0x17, 2)
                     .AddU8(0x19, 1)
                     .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(gresp), mv));
    qmi::ResultCode rc{};
    qims::ImssServiceEnableConfig got{};
    CHECK(qims::ParseImssGetServiceEnableConfigResp(mv, rc, got));
    CHECK(rc.Ok());
    CHECK(got.has_settings_resp && got.settings_resp == 0);
    CHECK(got.has_volte_enabled && got.volte_enabled == 1);
    CHECK(got.has_vt_calling_enabled && got.vt_calling_enabled == 1);
    CHECK(got.has_mobile_data_enabled && got.mobile_data_enabled == 1);
    CHECK(got.has_service_mask_by_network_enabled && got.service_mask_by_network_enabled == 0x3FULL);
    CHECK(got.has_wifi_calling_enabled && got.wifi_calling_enabled == 0);
    CHECK(got.has_wifi_call_preference && got.wifi_call_preference == 1);
    CHECK(got.has_wifi_call_roaming && got.wifi_call_roaming == 2);
    CHECK(got.has_ims_service_status && got.ims_service_status == 1);
}

EPI_TEST(ImsaBindIndRegAndStatusInds) {
    // BIND_SUBSCRIPTION (0x33): OPT 0x10 u32
    auto breq = qims::BuildImsaBindSubscriptionReq(6, 0);
    qmi::MessageView mv;
    CHECK(qmi::ParseMessage(qmi::ByteSpan(breq), mv));
    CHECK_EQ(mv.header.msg_id, uint16_t(0x0033));
    uint32_t sub = 9;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(sub) && sub == 0);

    // IND_REG (0x22)
    auto ireq = qims::BuildImsaIndRegReq(7);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ireq), mv));
    uint8_t flag = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU8(flag) && flag == 1);
    CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU8(flag) && flag == 1);

    // REG_STATUS_IND (0x23) with URI list
    const std::string uri = "sip:+819012345678@ims.softbank.jp";
    std::vector<uint8_t> uris(2 + uri.size());
    uris[0] = 1;
    uris[1] = static_cast<uint8_t>(uri.size());
    std::memcpy(uris.data() + 2, uri.data(), uri.size());
    auto rind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kImsaRegStatusInd)
                    .AddU8(0x01, 1)
                    .AddU16(0x10, 200)
                    .AddU32(0x11, 2)
                    .AddString(0x12, "OK")
                    .AddU32(0x13, 2)
                    .AddTlv(0x14, uris)
                    .AddU32(0x15, 2)
                    .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(rind), mv));
    qims::ImsaRegStatusInfo reg{};
    CHECK(qims::ParseImsaRegStatusInd(mv, reg));
    CHECK(reg.has_legacy && reg.legacy_registered == 1);
    CHECK(reg.has_error_code && reg.error_code == 200);
    CHECK(reg.has_status && reg.status == 2);
    CHECK_EQ(reg.error_string, std::string("OK"));
    CHECK(reg.has_rat && reg.rat == 2);
    CHECK_EQ(reg.uris.size(), size_t(1));
    CHECK_EQ(reg.uris[0], uri);

    // SRV_STATUS_IND (0x24) & GET_SRV_STATUS_RESP (0x21): ALL u32 TLVs 0x10..0x17
    auto sind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kImsaSrvStatusInd)
                    .AddU32(0x10, 2)  // SMS FULL
                    .AddU32(0x11, 2)  // VoIP FULL
                    .AddU32(0x12, 0)  // VT NO_SERVICE
                    .AddU32(0x13, 2)  // SMS WWAN
                    .AddU32(0x14, 2)  // VoIP WWAN
                    .AddU32(0x15, 3)  // VT UNSPECIFIED
                    .AddU32(0x16, 2)  // UT FULL
                    .AddU32(0x17, 2)  // UT WWAN
                    .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sind), mv));
    qmi::ImsaSrvStatus srv{};
    CHECK(qims::ParseImsaSrvStatusInd(mv, srv));
    CHECK(srv.sms_valid && srv.sms_status == 2 && srv.sms_rat_valid && srv.sms_rat == 2);
    CHECK(srv.voip_valid && srv.voip_status == 2 && srv.voip_rat_valid && srv.voip_rat == 2);
    CHECK(srv.vt_valid && srv.vt_status == 0 && srv.vt_rat_valid && srv.vt_rat == 3);
    CHECK(srv.ut_valid && srv.ut_status == 2 && srv.ut_rat_valid && srv.ut_rat == 2);

    auto sresp = qmi::MessageBuilder(qmi::kFlagResponse, 8, qmi::msg::kImsaGetSrvStatus)
                     .AddSuccess()
                     .AddU32(0x10, 2)
                     .AddU32(0x11, 2)
                     .AddU32(0x13, 2)
                     .AddU32(0x14, 2)
                     .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sresp), mv));
    qmi::ResultCode rc{};
    CHECK(qmi::ParseImsaSrvStatusResp(mv, rc, srv) && rc.Ok());
    CHECK(srv.sms_valid && srv.sms_status == 2 && srv.voip_valid && srv.voip_status == 2);
    CHECK(srv.sms_rat_valid && srv.sms_rat == 2 && srv.voip_rat_valid && srv.voip_rat == 2);
}

EPI_TEST(ImsdcmAllNineMessagesAndAsciiIp) {
    qmi::MessageView mv;
    qmi::ResultCode rc{};

    // 1. 0x0020 PDP_ACTIVATE REQ/RSP/IND
    const std::string apn = "ims";
    std::vector<uint8_t> t01(1 + apn.size() + 16, 0);
    t01[0] = static_cast<uint8_t>(apn.size());
    std::memcpy(t01.data() + 1, apn.data(), apn.size());
    qmi::StoreU32(t01.data() + 1 + apn.size() + 0, qdcm::kApnIms);
    qmi::StoreU32(t01.data() + 1 + apn.size() + 4, 2);  // RAT
    qmi::StoreU32(t01.data() + 1 + apn.size() + 8, qdcm::kFamilyIpv6);
    qmi::StoreU32(t01.data() + 1 + apn.size() + 12, 3);  // profile_num
    auto act_req_wire = qmi::MessageBuilder(qmi::kFlagRequest, 10, qdcm::kMsgPdpActivate)
                            .AddTlv(0x01, t01)
                            .AddU32(0x10, 1234)
                            .AddU32(0x13, 0)
                            .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(act_req_wire), mv));
    qdcm::PdpActivateReq act{};
    CHECK(qdcm::ParsePdpActivateReq(mv, act));
    CHECK_EQ(act.apn_name, std::string("ims"));
    CHECK_EQ(act.apn_type, qdcm::kApnIms);
    CHECK_EQ(act.rat_type, uint32_t(2));
    CHECK_EQ(act.family_type, qdcm::kFamilyIpv6);
    CHECK_EQ(act.profile_num, uint32_t(3));
    CHECK(act.has_seq_no && act.seq_no == 1234);
    CHECK(act.has_instance_id && act.instance_id == 0);

    auto act_rsp = qdcm::BuildPdpActivateRsp(10, qmi::kResultSuccess, qmi::err::kNone, true, 5, true, 1234, true, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(act_rsp), mv));
    CHECK(qmi::ParseResultCode(mv, rc) && rc.Ok());
    uint8_t pdp_id = 0;
    uint32_t seq = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU8(pdp_id) && pdp_id == 5);
    CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU32(seq) && seq == 1234);

    const qdcm::IpAddrInfo v6{qdcm::kFamilyIpv6, "2400:2410:abcd::42"};
    auto act_ind = qdcm::BuildPdpActivateInd(1, qmi::kResultSuccess, qmi::err::kNone, 5, true, 1234, &v6, true, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(act_ind), mv));
    CHECK(qmi::ParseResultCode(mv, rc) && rc.Ok());
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsU8(pdp_id) && pdp_id == 5);
    qdcm::IpAddrInfo decoded_ip{};
    const auto* addr_tlv = mv.FindTlv(0x11);
    CHECK(addr_tlv && qdcm::DecodeIpAddrInfo(qmi::ByteSpan(addr_tlv->data, addr_tlv->length), decoded_ip));
    CHECK_EQ(decoded_ip.family, qdcm::kFamilyIpv6);
    CHECK_EQ(decoded_ip.ip_ascii, std::string("2400:2410:abcd::42"));

    // Verify oversized IP ASCII clamps safely to 40 bytes
    const qdcm::IpAddrInfo too_long{qdcm::kFamilyIpv6, std::string(60, 'a')};
    auto enc_long = qdcm::EncodeIpAddrInfo(too_long);
    CHECK_EQ(enc_long.size(), size_t(5 + 40));
    CHECK_EQ(enc_long[4], uint8_t(40));

    // 2. 0x0021 PDP_DEACTIVATE + 0x0025 IND
    auto deact_req_w = qmi::MessageBuilder(qmi::kFlagRequest, 11, qdcm::kMsgPdpDeactivate)
                           .AddU8(0x01, 5)
                           .AddU32(0x10, 0)
                           .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(deact_req_w), mv));
    qdcm::PdpIdInstanceReq deact{};
    CHECK(qdcm::ParsePdpDeactivateReq(mv, deact) && deact.pdp_id == 5 && deact.has_instance_id && deact.instance_id == 0);
    auto deact_rsp = qdcm::BuildPdpDeactivateRsp(11, qmi::kResultSuccess, qmi::err::kNone, true, 5, true, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(deact_rsp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok());
    auto deact_ind = qdcm::BuildPdpDeactivateInd(2, 5, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(deact_ind), mv) && mv.header.msg_id == qdcm::kMsgPdpDeactivateInd);

    // 3. 0x0022 GET_IP_ADDRESS REQ/RSP/IND
    auto gip_req_w = qmi::MessageBuilder(qmi::kFlagRequest, 12, qdcm::kMsgGetIpAddress)
                         .AddU8(0x01, 5)
                         .AddU32(0x10, 1)
                         .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(gip_req_w), mv));
    CHECK(qdcm::ParseGetIpAddressReq(mv, deact) && deact.pdp_id == 5 && deact.instance_id == 1);
    auto gip_rsp = qdcm::BuildGetIpAddressRsp(12, qmi::kResultSuccess, qmi::err::kNone, true, 5, true, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(gip_rsp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok());
    const qdcm::IpAddrInfo v4{qdcm::kFamilyIpv4, "10.123.45.67"};
    auto gip_ind = qdcm::BuildGetIpAddressInd(3, 5, &v4, true, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(gip_ind), mv));
    const auto* gip_addr = mv.FindTlv(0x10);
    CHECK(gip_addr && qdcm::DecodeIpAddrInfo(qmi::ByteSpan(gip_addr->data, gip_addr->length), decoded_ip));
    CHECK_EQ(decoded_ip.family, qdcm::kFamilyIpv4);
    CHECK_EQ(decoded_ip.ip_ascii, std::string("10.123.45.67"));

    // 4. 0x0023 LINK_ADDR REQ/RSP
    auto enc_v4 = qdcm::EncodeIpAddrInfo(v4);
    std::vector<uint8_t> la(2 + enc_v4.size());
    qmi::StoreU16(la.data(), 5060);
    std::memcpy(la.data() + 2, enc_v4.data(), enc_v4.size());
    auto la_req_w = qmi::MessageBuilder(qmi::kFlagRequest, 13, qdcm::kMsgLinkAddr).AddTlv(0x01, la).Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(la_req_w), mv));
    qdcm::LinkAddrReq lreq{};
    CHECK(qdcm::ParseLinkAddrReq(mv, lreq) && lreq.port == 5060 && lreq.addr.ip_ascii == "10.123.45.67");
    auto la_rsp = qdcm::BuildLinkAddrRsp(13);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(la_rsp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok());

    // 5. 0x0024 ADDRESS_CHANGE_IND
    auto ac_ind = qdcm::BuildAddressChangeInd(4, 5, &v6, true, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ac_ind), mv) && mv.header.msg_id == qdcm::kMsgAddressChangeInd);
    const auto* ac_addr = mv.FindTlv(0x10);
    CHECK(ac_addr && qdcm::DecodeIpAddrInfo(qmi::ByteSpan(ac_addr->data, ac_addr->length), decoded_ip));
    CHECK_EQ(decoded_ip.ip_ascii, v6.ip_ascii);

    // 6. 0x002E REGISTER_APP_STATE
    auto ra_req_w = qmi::MessageBuilder(qmi::kFlagRequest, 14, qdcm::kMsgRegisterAppState)
                        .AddU8(0x10, 1)
                        .AddU32(0x11, 0)
                        .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ra_req_w), mv));
    qdcm::RegisterAppStateReq rreq{};
    CHECK(qdcm::ParseRegisterAppStateReq(mv, rreq) && rreq.has_app_state && rreq.app_state == 1 &&
          rreq.has_instance_id && rreq.instance_id == 0);
    auto ra_rsp = qdcm::BuildRegisterAppStateRsp(14, qmi::kResultSuccess, qmi::err::kNone, true, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ra_rsp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok());

    // 7. 0x0032 WLAN_TZ
    auto tz_req_w = qmi::MessageBuilder(qmi::kFlagRequest, 15, qdcm::kMsgWlanTz)
                        .AddU8(0x01, 5)
                        .AddU32(0x02, 77)
                        .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(tz_req_w), mv));
    qdcm::WlanTzReq tzr{};
    CHECK(qdcm::ParseWlanTzReq(mv, tzr) && tzr.pdp_id == 5 && tzr.seq_no == 77);
    qdcm::WlanTzInfo tzi{45, 30, 14, 31, 12, 2026, 4, -36, 1798727445ULL};
    auto tz_rsp = qdcm::BuildWlanTzRsp(15, qmi::kResultSuccess, qmi::err::kNone, 5, 77, tzi);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(tz_rsp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok());
    const auto* t05 = mv.FindTlv(0x05);
    CHECK(t05 && t05->length == 24);
    CHECK_EQ(qmi::LoadU16(t05->data + 10), uint16_t(2026));
    CHECK_EQ(static_cast<int16_t>(qmi::LoadU16(t05->data + 14)), int16_t(-36));
    CHECK_EQ(qmi::LoadU64(t05->data + 16), 1798727445ULL);

    // 8. 0x0033 SUB_DESTROY_INSTANCE
    auto sd_req_w = qmi::MessageBuilder(qmi::kFlagRequest, 16, qdcm::kMsgSubDestroyInstance).AddU32(0x01, 1).Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sd_req_w), mv));
    uint32_t inst = 99;
    CHECK(qdcm::ParseSubDestroyInstanceReq(mv, inst) && inst == 1);
    auto sd_rsp = qdcm::BuildSubDestroyInstanceRsp(16);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(sd_rsp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok());

    // 9. 0x0034 SERVICE_ENABLE_STATUS
    auto se_req_w = qmi::MessageBuilder(qmi::kFlagRequest, 17, qdcm::kMsgServiceEnableStatus)
                        .AddU64(0x01, 0xA5ULL)
                        .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(se_req_w), mv));
    uint64_t mask = 0;
    CHECK(qdcm::ParseServiceEnableStatusReq(mv, mask) && mask == 0xA5ULL);
    auto se_rsp = qdcm::BuildServiceEnableStatusRsp(17);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(se_rsp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok());

    // Reject malformed PDP_ACTIVATE
    auto bad_act = qmi::MessageBuilder(qmi::kFlagRequest, 18, qdcm::kMsgPdpActivate).AddU8(0x01, 5).Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(bad_act), mv));
    CHECK(!qdcm::ParsePdpActivateReq(mv, act));
}

EPI_TEST(VoiceCallControlAndStatusInd) {
    qmi::MessageView mv;
    qmi::ResultCode rc{};

    // BIND_SUB (0x44)
    auto breq = qvoice::BuildBindSubscriptionReq(1, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(breq), mv) && mv.header.msg_id == qmi::msg::kVoiceBindSubscription);
    uint8_t u8 = 9;
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsU8(u8) && u8 == 0);

    // IND_REG (0x03)
    auto ireq = qvoice::BuildIndRegReq(2);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ireq), mv) && mv.header.msg_id == qmi::msg::kVoiceIndReg);

    // DIAL_CALL (0x20): VoLTE (0x02) + CS (0x00)
    auto dreq = qvoice::BuildDialCallReq(3, "111", qvoice::kCallTypeVoip);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(dreq), mv));
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsString() == "111");
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU8(u8) && u8 == qvoice::kCallTypeVoip);
    auto drsp = qmi::MessageBuilder(qmi::kFlagResponse, 3, qmi::msg::kVoiceDialCall)
                    .AddSuccess()
                    .AddU8(0x10, 1)
                    .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(drsp), mv));
    uint8_t cid = 0;
    bool has_cid = false;
    CHECK(qvoice::ParseDialCallResp(mv, rc, cid, has_cid) && rc.Ok() && has_cid && cid == 1);

    // END (0x21), ANSWER (0x22), BURST_DTMF (0x28), CONT_DTMF (0x29/0x2A), MANAGE (0x31)
    auto ereq = qvoice::BuildEndCallReq(4, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ereq), mv) && mv.header.msg_id == qmi::msg::kVoiceEndCall);
    auto areq = qvoice::BuildAnswerCallReq(5, 1, true, qvoice::kCallTypeVoip);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(areq), mv) && mv.header.msg_id == qmi::msg::kVoiceAnswerCall);
    auto dtmf = qvoice::BuildBurstDtmfReq(6, 1, "123#");
    CHECK(qmi::ParseMessage(qmi::ByteSpan(dtmf), mv));
    const auto* dt01 = mv.FindTlv(0x01);
    CHECK(dt01 && dt01->length == 6 && dt01->data[0] == 1 && dt01->data[1] == 4 && dt01->data[5] == '#');
    auto scd = qvoice::BuildStartContDtmfReq(7, 1, '5');
    CHECK(qmi::ParseMessage(qmi::ByteSpan(scd), mv) && mv.FindTlv(0x01)->data[1] == '5');
    auto stcd = qvoice::BuildStopContDtmfReq(8, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(stcd), mv) && mv.header.msg_id == qmi::msg::kVoiceStopContDtmf);
    auto mreq = qvoice::BuildManageCallsReq(9, 2, true, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(mreq), mv) && mv.header.msg_id == qmi::msg::kVoiceManageCalls);

    // ALL_CALL_STATUS_IND (0x2E) & GET_ALL_CALL_INFO (0x2F)
    const std::vector<uint8_t> ci_tlv = {1, 1, 0x03, 0x02, 0x01, 0x04, 0, 0};  // id=1 CONVERSATION VoIP MO LTE
    const std::string num = "09012345678";
    std::vector<uint8_t> rn_tlv(4 + num.size());
    rn_tlv[0] = 1;
    rn_tlv[1] = 1;  // call_id
    rn_tlv[2] = 0;  // pi
    rn_tlv[3] = static_cast<uint8_t>(num.size());
    std::memcpy(rn_tlv.data() + 4, num.data(), num.size());

    auto ind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kVoiceAllCallStatusInd)
                   .AddTlv(0x01, ci_tlv)
                   .AddTlv(0x10, rn_tlv)
                   .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(ind), mv));
    std::vector<qvoice::CallInfo> calls;
    CHECK(qvoice::ParseAllCallStatusInd(mv, calls));
    CHECK_EQ(calls.size(), size_t(1));
    CHECK_EQ(calls[0].call_id, uint8_t(1));
    CHECK_EQ(calls[0].call_state, uint8_t(0x03));
    CHECK_EQ(calls[0].call_type, qvoice::kCallTypeVoip);
    CHECK_EQ(calls[0].direction, uint8_t(0x01));
    CHECK_EQ(calls[0].mode, uint8_t(0x04));
    CHECK_EQ(calls[0].remote_number, num);

    auto gresp = qmi::MessageBuilder(qmi::kFlagResponse, 10, qmi::msg::kVoiceGetAllCallInfo)
                     .AddSuccess()
                     .AddTlv(0x10, ci_tlv)
                     .AddTlv(0x11, rn_tlv)
                     .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(gresp), mv));
    CHECK(qvoice::ParseGetAllCallInfoResp(mv, rc, calls) && rc.Ok() && calls.size() == 1 &&
          calls[0].remote_number == num);
}

EPI_TEST(WmsRawSendAndWdsBindSub) {
    qmi::MessageView mv;
    qmi::ResultCode rc{};

    // WMS_RAW_SEND (0x20) with sms_on_ims TLV 0x13 (binary-verified; 0x11 is follow_on_dc)
    const std::vector<uint8_t> pdu = {0x00, 0x11, 0x00, 0x04, 0x81, 0x21, 0x43, 0x00, 0x00, 0xFF, 0x01, 0x41};
    auto req = qims::wms::BuildRawSendReq(20, pdu, qims::wms::kFormatGwPp, true);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(req), mv));
    CHECK_EQ(mv.header.msg_id, qmi::msg::kWmsRawSend);
    const auto* t01 = mv.FindTlv(0x01);
    CHECK(t01 && t01->length == 3 + pdu.size() && t01->data[0] == 6 && qmi::LoadU16(t01->data + 1) == pdu.size());
    uint8_t ims_flag = 0;
    CHECK(mv.FindTlv(0x13) && mv.FindTlv(0x13)->AsU8(ims_flag) && ims_flag == 1);
    CHECK(mv.FindTlv(0x11) == nullptr);

    // WMS_RAW_SEND response with cause_code (0x10), error_class (0x11), gw_cause_info (0x12)
    uint8_t gw[3];
    qmi::StoreU16(gw, 0x0026);
    gw[2] = 0xD4;
    auto resp = qmi::MessageBuilder(qmi::kFlagResponse, 20, qmi::msg::kWmsRawSend)
                    .AddFailure(qmi::err::kInternal)
                    .AddU16(0x01, 42)
                    .AddU16(0x10, 0x0001)
                    .AddU8(0x11, 2)
                    .AddTlv(0x12, gw, sizeof(gw))
                    .Finish();
    CHECK(qmi::ParseMessage(qmi::ByteSpan(resp), mv));
    qims::wms::RawSendResp r{};
    CHECK(qims::wms::ParseRawSendResp(mv, rc, r));
    CHECK(!rc.Ok());
    CHECK(r.has_message_id && r.message_id == 42);
    CHECK(r.has_cause_code && r.cause_code == 1);
    CHECK(r.has_error_class && r.error_class == 2);
    CHECK(r.has_gw_cause_info && r.rp_cause == 0x0026 && r.tp_cause == 0xD4);

    // WDS_BIND_SUBSCRIPTION (0xAF): 1-based!
    auto wsub0 = qmi::BuildWdsBindSubscriptionReq(21, 0);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(wsub0), mv));
    uint32_t v = 0;
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsU32(v) && v == 1);
    auto wsub1 = qmi::BuildWdsBindSubscriptionReq(22, 1);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(wsub1), mv));
    CHECK(mv.FindTlv(0x01) && mv.FindTlv(0x01)->AsU32(v) && v == 2);
}

int main() { return epi::test::Registry::Get().RunAll("qmi_ims_test"); }
