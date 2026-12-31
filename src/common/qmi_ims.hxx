// SPDX-License-Identifier: MIT
// Binary-verified SM7325 QMI codecs for Stage 3A/3B:
//   - PDC (0x0024): GET_CONFIG_INFO (0x0028) request + indication, LIST_CONFIGS (0x0024) fixed request
//   - IMSS (0x0012): BIND_SUBSCRIPTION (0x0098), GET/SET_IMS_SERVICE_ENABLE_CONFIG (0x0090 / 0x008F)
//   - IMSA (0x0021): BIND_SUBSCRIPTION (0x0033), IND_REG (0x0022), REG_STATUS_IND (0x0023), SRV_STATUS_IND (0x0024)
//   - IMSDCM (0x0302, v1): AP-hosted server request decoders & response/indication encoders
//     (0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2E, 0x32, 0x33, 0x34)
//   - VOICE (0x0009, v2): BIND_SUBSCRIPTION (0x0044), IND_REG (0x0003), DIAL (0x0020), END (0x0021),
//     ANSWER (0x0022), BURST_DTMF (0x0028), START/STOP_CONT_DTMF (0x0029/0x002A),
//     ALL_CALL_STATUS_IND (0x002E), GET_ALL_CALL_INFO (0x002F), MANAGE_CALLS (0x0031)
//   - WMS (0x0005): RAW_SEND (0x0020) request builder & response parser (sms_on_ims TLV 0x13)
//
// Verified against Nothing Phone (1) stock vendor libs:
//   - libqmiservices.so (pdc v1.15, imss v1.103, imsa v1.44, voice v2.149, wms v1.35, wds v1.222)
//   - lib-imscommon.so (imsdcm v1.16 @ 0xc6128, ImsQmiDcmServiceImpl, QmiImssClient, QmiImsaClient)
//   - libqcrilNr.so (qmi_pdc_list_configs_follow_up_request, qcril_qmi_imss_store_get_ims_service_enable_resp,
//                    qcril_qmi_ims_create_ServiceStatusInfoList, qcril_sms_request_ims_send_sms, wds bind sub)
//
// Pure C++17, zero WDK or Win32 dependencies; 100% host unit-testable.
#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "qmi_services.hxx"
#include "qmi_wire.hxx"

namespace epi::modem::qmi::ims {

// ============================================================================
// IP ASCII formatting helpers (IMSDCM encodes IP addresses as ASCII strings)
// ============================================================================
inline std::string FormatIpv4HostOrder(uint32_t ip) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip >> 24) & 0xFFu, (ip >> 16) & 0xFFu, (ip >> 8) & 0xFFu, ip & 0xFFu);
    return buf;
}

inline std::string FormatIpv6Compact(const std::array<uint8_t, 16>& a) {
    uint16_t w[8];
    for (int i = 0; i < 8; ++i) {
        w[i] = static_cast<uint16_t>((static_cast<uint16_t>(a[i * 2]) << 8) | a[i * 2 + 1]);
    }
    int best_start = -1;
    int best_len = 0;
    int cur_start = -1;
    int cur_len = 0;
    for (int i = 0; i < 8; ++i) {
        if (w[i] == 0) {
            if (cur_start < 0) {
                cur_start = i;
                cur_len = 1;
            } else {
                ++cur_len;
            }
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) best_start = -1;

    std::string out;
    out.reserve(40);
    for (int i = 0; i < 8;) {
        if (i == best_start) {
            out += "::";
            i += best_len;
            continue;
        }
        if (!out.empty() && out.back() != ':') out.push_back(':');
        char seg[8];
        std::snprintf(seg, sizeof(seg), "%x", w[i]);
        out += seg;
        ++i;
    }
    return out;
}

// ============================================================================
// PDC (0x0024, v1.15)
// Note: verified from libqmiservices.so that 0x0027 is DELETE_CONFIG and
//       0x0028 is GET_CONFIG_INFO; REQ 0x0024 TLV 0x12 is u8 multi_support.
// ============================================================================
inline const char* PdcConfigTypeName(uint32_t t) {
    switch (t) {
        case kPdcConfigTypePlatform: return "HW";
        case kPdcConfigTypeSoftware: return "SW";
        default: return "UNKNOWN";
    }
}

inline std::vector<uint8_t> BuildPdcGetConfigInfoReq(uint16_t txn_id, uint32_t config_type,
                                                     const std::vector<uint8_t>& config_id,
                                                     uint32_t ind_token = 1) {
    if (config_id.size() > 124u) return {};
    MessageBuilder b(kFlagRequest, txn_id, msg::kPdcGetConfigInfo);
    std::vector<uint8_t> desc(5 + config_id.size(), 0);
    StoreU32(desc.data(), config_type);
    desc[4] = static_cast<uint8_t>(config_id.size());
    if (!config_id.empty()) std::memcpy(desc.data() + 5, config_id.data(), config_id.size());
    b.AddTlv(0x01, desc);
    if (ind_token != 0) b.AddU32(0x10, ind_token);
    return b.Finish();
}

struct PdcConfigInfoInd {
    uint32_t ind_token = 0;
    bool has_config_size = false;
    uint32_t config_size = 0;
    std::string config_desc;
    bool has_config_version = false;
    uint32_t config_version = 0;
    bool has_storage = false;
    uint32_t storage = 0;
    std::string path_ascii;
    bool has_base_version = false;
    uint32_t base_version = 0;
    std::string extra_desc;
};

inline bool ParsePdcVar1BBytesToString(const TlvView* t, std::string& out) {
    out.clear();
    if (!t || t->length < 1) return false;
    const uint8_t n = t->data[0];
    if (t->length < 1 + static_cast<size_t>(n)) return false;
    size_t len = n;
    while (len > 0 && t->data[1 + len - 1] == 0) --len;
    out.assign(reinterpret_cast<const char*>(t->data + 1), len);
    return true;
}

inline bool ParsePdcGetConfigInfoInd(const MessageView& m, ResultCode& rc, PdcConfigInfoInd& out) {
    out = PdcConfigInfoInd{};
    if (!ParsePdcIndResult(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10)) (void)t->AsU32(out.ind_token);
    if (const auto* t = m.FindTlv(0x11); t && t->AsU32(out.config_size)) out.has_config_size = true;
    if (const auto* t = m.FindTlv(0x12)) (void)ParsePdcVar1BBytesToString(t, out.config_desc);
    if (const auto* t = m.FindTlv(0x13); t && t->AsU32(out.config_version)) out.has_config_version = true;
    if (const auto* t = m.FindTlv(0x14); t && t->AsU32(out.storage)) out.has_storage = true;
    if (const auto* t = m.FindTlv(0x15); t && t->length >= 1) {
        // UTF-16LE code unit array: u8 count + count * u16.
        const uint8_t count = t->data[0];
        if (t->length >= 1 + static_cast<size_t>(count) * 2u) {
            out.path_ascii.reserve(count);
            for (uint8_t i = 0; i < count; ++i) {
                const uint16_t ch = LoadU16(t->data + 1 + static_cast<size_t>(i) * 2u);
                if (ch == 0) break;
                out.path_ascii.push_back((ch >= 0x20u && ch < 0x7Fu) ? static_cast<char>(ch) : '?');
            }
        }
    }
    if (const auto* t = m.FindTlv(0x16); t && t->AsU32(out.base_version)) out.has_base_version = true;
    if (const auto* t = m.FindTlv(0x17)) (void)ParsePdcVar1BBytesToString(t, out.extra_desc);
    return true;
}

// ============================================================================
// IMSS (0x0012, v1.103)
// Verified from QmiImssClient::bindToSubscription (0xae054) & libqcrilNr.so:
//   - BIND_SUBSCRIPTION (0x0098): MAN 0x01 u32 (0=PRIMARY, 1=SECONDARY)
//   - SET_SERVICE_ENABLE_CONFIG (0x008F): OPT 0x10..0x2A
//   - GET_SERVICE_ENABLE_CONFIG (0x0090): OPT 0x10=settings_resp, 0x11..0x2B (shifted +1 vs 0x8F)
// ============================================================================
inline std::vector<uint8_t> BuildImssBindSubscriptionReq(uint16_t txn_id, uint32_t sub_id) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kImssBindSubscription).AddU32(0x01, sub_id).Finish();
}

struct ImssServiceEnableConfig {
    bool has_settings_resp = false;
    uint8_t settings_resp = 0;

    bool has_volte_enabled = false;
    uint8_t volte_enabled = 0;

    bool has_vt_calling_enabled = false;
    uint8_t vt_calling_enabled = 0;

    bool has_mobile_data_enabled = false;
    uint8_t mobile_data_enabled = 0;

    bool has_service_mask_by_network_enabled = false;
    uint64_t service_mask_by_network_enabled = 0;

    bool has_wifi_calling_enabled = false;
    uint8_t wifi_calling_enabled = 0;

    bool has_wifi_call_preference = false;
    uint32_t wifi_call_preference = 0;

    bool has_wifi_call_roaming = false;
    uint8_t wifi_call_roaming = 0;

    bool has_ims_service_status = false;
    uint8_t ims_service_status = 0;

    // Optional raw TLV overrides for fields whose exact TLV slot is not statically confirmed (e.g. sms_enabled).
    struct RawU8Tlv {
        uint8_t tlv = 0;
        uint8_t val = 0;
    };
    std::vector<RawU8Tlv> extra_u8_tlvs;
};

inline std::vector<uint8_t> BuildImssSetServiceEnableConfigReq(uint16_t txn_id,
                                                               const ImssServiceEnableConfig& cfg) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kImssSetServiceEnableConfig);
    if (cfg.has_volte_enabled) b.AddU8(0x10, cfg.volte_enabled);
    if (cfg.has_vt_calling_enabled) b.AddU8(0x11, cfg.vt_calling_enabled);
    if (cfg.has_mobile_data_enabled) b.AddU8(0x12, cfg.mobile_data_enabled);
    if (cfg.has_service_mask_by_network_enabled) b.AddU64(0x13, cfg.service_mask_by_network_enabled);
    if (cfg.has_wifi_calling_enabled) b.AddU8(0x14, cfg.wifi_calling_enabled);
    if (cfg.has_wifi_call_preference) b.AddU32(0x15, cfg.wifi_call_preference);
    if (cfg.has_wifi_call_roaming) b.AddU8(0x16, cfg.wifi_call_roaming);
    if (cfg.has_ims_service_status) b.AddU8(0x18, cfg.ims_service_status);
    for (const auto& e : cfg.extra_u8_tlvs) {
        b.AddU8(e.tlv, e.val);
    }
    return b.Finish();
}

inline bool ParseImssSetServiceEnableConfigResp(const MessageView& m, ResultCode& rc,
                                                uint8_t& settings_resp, bool& has_settings_resp) {
    settings_resp = 0;
    has_settings_resp = false;
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU8(settings_resp)) has_settings_resp = true;
    return true;
}

inline bool ParseImssGetServiceEnableConfigResp(const MessageView& m, ResultCode& rc,
                                                ImssServiceEnableConfig& out) {
    out = ImssServiceEnableConfig{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU8(out.settings_resp)) out.has_settings_resp = true;
    if (const auto* t = m.FindTlv(0x11); t && t->AsU8(out.volte_enabled)) out.has_volte_enabled = true;
    if (const auto* t = m.FindTlv(0x12); t && t->AsU8(out.vt_calling_enabled)) out.has_vt_calling_enabled = true;
    if (const auto* t = m.FindTlv(0x13); t && t->AsU8(out.mobile_data_enabled)) out.has_mobile_data_enabled = true;
    if (const auto* t = m.FindTlv(0x14); t && t->AsU64(out.service_mask_by_network_enabled)) {
        out.has_service_mask_by_network_enabled = true;
    }
    if (const auto* t = m.FindTlv(0x15); t && t->AsU8(out.wifi_calling_enabled)) out.has_wifi_calling_enabled = true;
    if (const auto* t = m.FindTlv(0x16); t && t->AsU32(out.wifi_call_preference)) out.has_wifi_call_preference = true;
    if (const auto* t = m.FindTlv(0x17); t && t->AsU8(out.wifi_call_roaming)) out.has_wifi_call_roaming = true;
    if (const auto* t = m.FindTlv(0x19); t && t->AsU8(out.ims_service_status)) out.has_ims_service_status = true;
    return true;
}

// ============================================================================
// IMSA (0x0021, v1.44)
// Verified from QmiImsaClient (0xb1950 / 0xb1b2c) & create_ServiceStatusInfoList (0x921bac):
//   - BIND_SUBSCRIPTION (0x0033): OPT 0x10 u32 (0=PRIMARY, 1=SECONDARY)
//   - IND_REG (0x0022): OPT 0x10..0x22 u8 flags
//   - REG_STATUS_IND (0x0023): MAN 0x01 u8 legacy, OPT 0x10 u16 err, OPT 0x11 u32 status,
//                              OPT 0x12 string err_str, OPT 0x13 u32 rat, OPT 0x14 uri_list, OPT 0x15 u32
//   - SRV_STATUS_IND (0x0024) & GET_SRV_STATUS_RESP (0x0021): OPT 0x10..0x1D ALL u32!
// ============================================================================
inline const char* ImsaRatName(uint32_t rat) {
    switch (rat) {
        case 0: return "WLAN";
        case 1: return "WWAN/LTE";
        case 2: return "IWLAN";
        case 3: return "C_IWLAN";
        default: return "UNKNOWN";
    }
}

inline std::vector<uint8_t> BuildImsaBindSubscriptionReq(uint16_t txn_id, uint32_t sub_id) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kImsaBindSubscription).AddU32(0x10, sub_id).Finish();
}

struct ImsaIndRegConfig {
    bool set_reg_status = true;
    uint8_t reg_status = 1;       // TLV 0x10 -> IND 0x0023
    bool set_srv_status = true;
    uint8_t srv_status = 1;       // TLV 0x11 -> IND 0x0024
    bool set_rat_handover = false;
    uint8_t rat_handover = 0;     // TLV 0x12 -> IND 0x0025
    bool set_pdp_status = false;
    uint8_t pdp_status = 0;       // TLV 0x13 -> IND 0x0026
    bool set_acs_status = false;
    uint8_t acs_status = 0;       // TLV 0x14
};

inline std::vector<uint8_t> BuildImsaIndRegReq(uint16_t txn_id, const ImsaIndRegConfig& cfg = {}) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kImsaIndReg);
    if (cfg.set_reg_status) b.AddU8(0x10, cfg.reg_status);
    if (cfg.set_srv_status) b.AddU8(0x11, cfg.srv_status);
    if (cfg.set_rat_handover) b.AddU8(0x12, cfg.rat_handover);
    if (cfg.set_pdp_status) b.AddU8(0x13, cfg.pdp_status);
    if (cfg.set_acs_status) b.AddU8(0x14, cfg.acs_status);
    return b.Finish();
}

struct ImsaRegStatusInfo {
    bool has_legacy = false;
    uint8_t legacy_registered = 0;
    bool has_error_code = false;
    uint16_t error_code = 0;
    bool has_status = false;
    uint32_t status = 0;  // 0=NOT_REGISTERED, 1=REGISTERING, 2=REGISTERED, 3=LIMITED
    std::string error_string;
    bool has_rat = false;
    uint32_t rat = 0;
    std::vector<std::string> uris;
    bool has_reg_network = false;
    uint32_t reg_network = 0;
};

inline bool ParseImsaRegStatusInd(const MessageView& m, ImsaRegStatusInfo& out) {
    out = ImsaRegStatusInfo{};
    const auto* man = m.FindTlv(0x01);
    if (!man || !man->AsU8(out.legacy_registered)) return false;
    out.has_legacy = true;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU16(out.error_code)) out.has_error_code = true;
    if (const auto* t = m.FindTlv(0x11); t && t->AsU32(out.status)) out.has_status = true;
    if (const auto* t = m.FindTlv(0x12)) out.error_string = t->AsString();
    if (const auto* t = m.FindTlv(0x13); t && t->AsU32(out.rat)) out.has_rat = true;
    if (const auto* t = m.FindTlv(0x14); t && t->length >= 1) {
        const uint8_t count = t->data[0];
        size_t pos = 1;
        for (uint8_t i = 0; i < count && pos < t->length; ++i) {
            const uint8_t slen = t->data[pos++];
            if (pos + slen > t->length) break;
            out.uris.emplace_back(reinterpret_cast<const char*>(t->data + pos), slen);
            pos += slen;
        }
    }
    if (const auto* t = m.FindTlv(0x15); t && t->AsU32(out.reg_network)) out.has_reg_network = true;
    return true;
}

inline void ParseImsaSrvStatusFields(const MessageView& m, ImsaSrvStatus& out) {
    out = ImsaSrvStatus{};
    if (const auto* t = m.FindTlv(0x10); t && t->AsU32(out.sms_status)) out.sms_valid = true;
    if (const auto* t = m.FindTlv(0x11); t && t->AsU32(out.voip_status)) out.voip_valid = true;
    if (const auto* t = m.FindTlv(0x12); t && t->AsU32(out.vt_status)) out.vt_valid = true;
    if (const auto* t = m.FindTlv(0x13); t && t->AsU32(out.sms_rat)) out.sms_rat_valid = true;
    if (const auto* t = m.FindTlv(0x14); t && t->AsU32(out.voip_rat)) out.voip_rat_valid = true;
    if (const auto* t = m.FindTlv(0x15); t && t->AsU32(out.vt_rat)) out.vt_rat_valid = true;
    if (const auto* t = m.FindTlv(0x16); t && t->AsU32(out.ut_status)) out.ut_valid = true;
    if (const auto* t = m.FindTlv(0x17); t && t->AsU32(out.ut_rat)) out.ut_rat_valid = true;
}

inline bool ParseImsaSrvStatusInd(const MessageView& m, ImsaSrvStatus& out) {
    ParseImsaSrvStatusFields(m, out);
    return true;
}

// ============================================================================
// IMSDCM (0x0302, v1.16) — AP-hosted QMI CSI server
// Verified from lib-imscommon.so imsdcm_qmi_idl_service_object_v01 @ 0xc6128
// and ImsQmiDcmServiceImpl @ 0xb3a48..0xb7544.
// ============================================================================
namespace imsdcm {

constexpr uint32_t kServiceId = svc::kImsdcm;  // 0x0302
constexpr uint32_t kServiceVersion = 1;

constexpr uint16_t kMsgPdpActivate = 0x0020;
constexpr uint16_t kMsgPdpDeactivate = 0x0021;
constexpr uint16_t kMsgGetIpAddress = 0x0022;
constexpr uint16_t kMsgLinkAddr = 0x0023;
constexpr uint16_t kMsgAddressChangeInd = 0x0024;
constexpr uint16_t kMsgPdpDeactivateInd = 0x0025;
constexpr uint16_t kMsgRegisterAppState = 0x002E;
constexpr uint16_t kMsgWlanTz = 0x0032;
constexpr uint16_t kMsgSubDestroyInstance = 0x0033;
constexpr uint16_t kMsgServiceEnableStatus = 0x0034;

constexpr uint32_t kFamilyIpv4 = 0;  // getMappingFamilyType(0) -> AF_INET (1)
constexpr uint32_t kFamilyIpv6 = 1;  // getMappingFamilyType(1) -> AF_INET6 (2)

constexpr uint32_t kApnIms = 0;
constexpr uint32_t kApnInternet = 1;
constexpr uint32_t kApnEmergency = 2;
constexpr uint32_t kApnRcs = 3;
constexpr uint32_t kApnUt = 4;
constexpr uint32_t kApnOther = 5;

constexpr size_t kMaxIpAddrLen = 40;
constexpr size_t kMaxApnLen = 100;

inline const char* MsgName(uint16_t msg_id) {
    switch (msg_id) {
        case kMsgPdpActivate: return "PDP_ACTIVATE";
        case kMsgPdpDeactivate: return "PDP_DEACTIVATE";
        case kMsgGetIpAddress: return "GET_IP_ADDRESS";
        case kMsgLinkAddr: return "LINK_ADDR";
        case kMsgAddressChangeInd: return "ADDRESS_CHANGE_IND";
        case kMsgPdpDeactivateInd: return "PDP_DEACTIVATE_IND";
        case kMsgRegisterAppState: return "REGISTER_APP_STATE";
        case kMsgWlanTz: return "WLAN_TZ";
        case kMsgSubDestroyInstance: return "SUB_DESTROY_INSTANCE";
        case kMsgServiceEnableStatus: return "SERVICE_ENABLE_STATUS";
        default: return "UNKNOWN";
    }
}

inline const char* FamilyName(uint32_t fam) {
    switch (fam) {
        case kFamilyIpv4: return "IPv4";
        case kFamilyIpv6: return "IPv6";
        default: return "UNKNOWN";
    }
}

inline const char* ApnTypeName(uint32_t t) {
    switch (t) {
        case kApnIms: return "IMS";
        case kApnInternet: return "INTERNET";
        case kApnEmergency: return "EMERGENCY";
        case kApnRcs: return "RCS";
        case kApnUt: return "UT/XCAP";
        case kApnOther: return "OTHER";
        default: return "UNKNOWN";
    }
}

// Verified aggregate tid=0x0000: { u32 family; u8 len; char ip_ascii[len <= 40]; }
struct IpAddrInfo {
    uint32_t family = kFamilyIpv4;
    std::string ip_ascii;
};

inline std::vector<uint8_t> EncodeIpAddrInfo(const IpAddrInfo& info) {
    const size_t n = info.ip_ascii.size() > kMaxIpAddrLen ? kMaxIpAddrLen : info.ip_ascii.size();
    std::vector<uint8_t> buf(5 + n, 0);
    StoreU32(buf.data(), info.family);
    buf[4] = static_cast<uint8_t>(n);
    if (n > 0) std::memcpy(buf.data() + 5, info.ip_ascii.data(), n);
    return buf;
}

inline bool DecodeIpAddrInfo(ByteSpan s, IpAddrInfo& out) {
    out = IpAddrInfo{};
    if (!s.data || s.size < 5) return false;
    out.family = LoadU32(s.data);
    const uint8_t n = s.data[4];
    if (n > kMaxIpAddrLen || s.size < 5 + static_cast<size_t>(n)) return false;
    size_t len = n;
    while (len > 0 && s.data[5 + len - 1] == 0) --len;
    out.ip_ascii.assign(reinterpret_cast<const char*>(s.data + 5), len);
    return true;
}

// 0x0020 PDP_ACTIVATE_REQ
struct PdpActivateReq {
    std::string apn_name;
    uint32_t apn_type = 0;
    uint32_t rat_type = 0;
    uint32_t family_type = kFamilyIpv4;
    uint32_t profile_num = 0;

    bool has_seq_no = false;
    uint32_t seq_no = 0;
    bool has_opt11 = false;
    uint32_t opt11 = 0;
    bool has_opt12 = false;
    uint32_t opt12 = 0;
    bool has_instance_id = false;
    uint32_t instance_id = 0;
};

inline bool ParsePdpActivateReq(const MessageView& m, PdpActivateReq& out) {
    out = PdpActivateReq{};
    const auto* t01 = m.FindTlv(0x01);
    if (!t01 || t01->length < 1) return false;
    const uint8_t apn_len = t01->data[0];
    if (apn_len > kMaxApnLen || t01->length < 1 + static_cast<size_t>(apn_len) + 16u) return false;
    out.apn_name.assign(reinterpret_cast<const char*>(t01->data + 1), apn_len);
    const size_t off = 1 + static_cast<size_t>(apn_len);
    out.apn_type = LoadU32(t01->data + off + 0);
    out.rat_type = LoadU32(t01->data + off + 4);
    out.family_type = LoadU32(t01->data + off + 8);
    out.profile_num = LoadU32(t01->data + off + 12);
    if (const auto* t = m.FindTlv(0x10); t && t->AsU32(out.seq_no)) out.has_seq_no = true;
    if (const auto* t = m.FindTlv(0x11); t && t->AsU32(out.opt11)) out.has_opt11 = true;
    if (const auto* t = m.FindTlv(0x12); t && t->AsU32(out.opt12)) out.has_opt12 = true;
    if (const auto* t = m.FindTlv(0x13); t && t->AsU32(out.instance_id)) out.has_instance_id = true;
    return true;
}

inline std::vector<uint8_t> BuildPdpActivateRsp(uint16_t txn_id, uint16_t result, uint16_t error,
                                                bool has_pdp_id, uint8_t pdp_id,
                                                bool has_seq_no, uint32_t seq_no,
                                                bool has_instance_id, uint32_t instance_id) {
    MessageBuilder b(kFlagResponse, txn_id, kMsgPdpActivate);
    b.AddResultCode(result, error);
    if (has_pdp_id) b.AddU8(0x10, pdp_id);
    if (has_seq_no) b.AddU32(0x11, seq_no);
    if (has_instance_id) b.AddU32(0x12, instance_id);
    return b.Finish();
}

inline std::vector<uint8_t> BuildPdpActivateInd(uint16_t txn_id, uint16_t pdp_result, uint16_t pdp_error,
                                                uint8_t pdp_id, bool has_seq_no, uint32_t seq_no,
                                                const IpAddrInfo* addr, bool has_instance_id, uint32_t instance_id) {
    MessageBuilder b(kFlagIndication, txn_id, kMsgPdpActivate);
    b.AddResultCode(pdp_result, pdp_error);  // MAN 0x02: pdp_error
    b.AddU8(0x01, pdp_id);                   // MAN 0x01: pdp_id
    if (has_seq_no) b.AddU32(0x10, seq_no);
    if (addr) b.AddTlv(0x11, EncodeIpAddrInfo(*addr));
    if (has_instance_id) b.AddU32(0x12, instance_id);
    return b.Finish();
}

// 0x0021 PDP_DEACTIVATE
struct PdpIdInstanceReq {
    uint8_t pdp_id = 0;
    bool has_instance_id = false;
    uint32_t instance_id = 0;
};

inline bool ParsePdpDeactivateReq(const MessageView& m, PdpIdInstanceReq& out) {
    out = PdpIdInstanceReq{};
    const auto* t01 = m.FindTlv(0x01);
    if (!t01 || !t01->AsU8(out.pdp_id)) return false;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU32(out.instance_id)) out.has_instance_id = true;
    return true;
}

inline std::vector<uint8_t> BuildPdpDeactivateRsp(uint16_t txn_id, uint16_t result, uint16_t error,
                                                  bool has_pdp_id, uint8_t pdp_id,
                                                  bool has_instance_id, uint32_t instance_id) {
    MessageBuilder b(kFlagResponse, txn_id, kMsgPdpDeactivate);
    b.AddResultCode(result, error);
    if (has_pdp_id) b.AddU8(0x10, pdp_id);
    if (has_instance_id) b.AddU32(0x11, instance_id);
    return b.Finish();
}

inline std::vector<uint8_t> BuildPdpDeactivateInd(uint16_t txn_id, uint8_t pdp_id, uint32_t instance_id) {
    return MessageBuilder(kFlagIndication, txn_id, kMsgPdpDeactivateInd)
        .AddU8(0x01, pdp_id)
        .AddU32(0x02, instance_id)
        .Finish();
}

// 0x0022 GET_IP_ADDRESS
inline bool ParseGetIpAddressReq(const MessageView& m, PdpIdInstanceReq& out) {
    return ParsePdpDeactivateReq(m, out);
}

inline std::vector<uint8_t> BuildGetIpAddressRsp(uint16_t txn_id, uint16_t result, uint16_t error,
                                                 bool has_pdp_id, uint8_t pdp_id,
                                                 bool has_instance_id, uint32_t instance_id) {
    MessageBuilder b(kFlagResponse, txn_id, kMsgGetIpAddress);
    b.AddResultCode(result, error);
    if (has_pdp_id) b.AddU8(0x10, pdp_id);
    if (has_instance_id) b.AddU32(0x11, instance_id);
    return b.Finish();
}

inline std::vector<uint8_t> BuildGetIpAddressInd(uint16_t txn_id, uint8_t pdp_id, const IpAddrInfo* addr,
                                                 bool has_instance_id, uint32_t instance_id) {
    MessageBuilder b(kFlagIndication, txn_id, kMsgGetIpAddress);
    b.AddU8(0x01, pdp_id);
    if (addr) b.AddTlv(0x10, EncodeIpAddrInfo(*addr));
    if (has_instance_id) b.AddU32(0x11, instance_id);
    return b.Finish();
}

// 0x0023 LINK_ADDR
struct LinkAddrReq {
    uint16_t port = 0;
    IpAddrInfo addr{};
};

inline bool ParseLinkAddrReq(const MessageView& m, LinkAddrReq& out) {
    out = LinkAddrReq{};
    const auto* t01 = m.FindTlv(0x01);
    if (!t01 || t01->length < 7) return false;
    out.port = LoadU16(t01->data);
    return DecodeIpAddrInfo(ByteSpan(t01->data + 2, t01->length - 2), out.addr);
}

inline std::vector<uint8_t> BuildLinkAddrRsp(uint16_t txn_id, uint16_t result = kResultSuccess,
                                             uint16_t error = err::kNone) {
    return MessageBuilder(kFlagResponse, txn_id, kMsgLinkAddr).AddResultCode(result, error).Finish();
}

// 0x0024 ADDRESS_CHANGE_IND
inline std::vector<uint8_t> BuildAddressChangeInd(uint16_t txn_id, uint8_t pdp_id, const IpAddrInfo* addr,
                                                  bool has_instance_id, uint32_t instance_id) {
    MessageBuilder b(kFlagIndication, txn_id, kMsgAddressChangeInd);
    b.AddU8(0x01, pdp_id);
    if (addr) b.AddTlv(0x10, EncodeIpAddrInfo(*addr));
    if (has_instance_id) b.AddU32(0x11, instance_id);
    return b.Finish();
}

// 0x002E REGISTER_APP_STATE
struct RegisterAppStateReq {
    bool has_app_state = false;
    uint8_t app_state = 0;
    bool has_instance_id = false;
    uint32_t instance_id = 0;
};

inline bool ParseRegisterAppStateReq(const MessageView& m, RegisterAppStateReq& out) {
    out = RegisterAppStateReq{};
    if (const auto* t = m.FindTlv(0x10); t && t->AsU8(out.app_state)) out.has_app_state = true;
    if (const auto* t = m.FindTlv(0x11); t && t->AsU32(out.instance_id)) out.has_instance_id = true;
    return true;
}

inline std::vector<uint8_t> BuildRegisterAppStateRsp(uint16_t txn_id, uint16_t result, uint16_t error,
                                                     bool has_instance_id, uint32_t instance_id) {
    MessageBuilder b(kFlagResponse, txn_id, kMsgRegisterAppState);
    b.AddResultCode(result, error);
    if (has_instance_id) b.AddU32(0x10, instance_id);
    return b.Finish();
}

// 0x0032 WLAN_TZ
struct WlanTzReq {
    uint8_t pdp_id = 0;
    uint32_t seq_no = 0;
};

struct WlanTzInfo {
    uint16_t sec = 0;
    uint16_t min = 0;
    uint16_t hour = 0;
    uint16_t day = 1;
    uint16_t month = 1;    // 1..12
    uint16_t year = 2026;
    uint16_t wday = 0;     // 0=Sun..6=Sat
    int16_t tz_15min = 0;  // tz_minuteswest / 15 (UTC = local + tz_15min * 15m)
    uint64_t utc_sec = 0;
};

inline bool ParseWlanTzReq(const MessageView& m, WlanTzReq& out) {
    out = WlanTzReq{};
    const auto* t01 = m.FindTlv(0x01);
    const auto* t02 = m.FindTlv(0x02);
    if (!t01 || !t01->AsU8(out.pdp_id)) return false;
    if (!t02 || !t02->AsU32(out.seq_no)) return false;
    return true;
}

inline std::vector<uint8_t> BuildWlanTzRsp(uint16_t txn_id, uint16_t result, uint16_t error,
                                           uint8_t pdp_id, uint32_t seq_no, const WlanTzInfo& tz) {
    uint8_t b5[24];
    StoreU16(b5 + 0, tz.sec);
    StoreU16(b5 + 2, tz.min);
    StoreU16(b5 + 4, tz.hour);
    StoreU16(b5 + 6, tz.day);
    StoreU16(b5 + 8, tz.month);
    StoreU16(b5 + 10, tz.year);
    StoreU16(b5 + 12, tz.wday);
    StoreU16(b5 + 14, static_cast<uint16_t>(tz.tz_15min));
    StoreU64(b5 + 16, tz.utc_sec);
    return MessageBuilder(kFlagResponse, txn_id, kMsgWlanTz)
        .AddResultCode(result, error)
        .AddU8(0x03, pdp_id)
        .AddU32(0x04, seq_no)
        .AddTlv(0x05, b5, sizeof(b5))
        .Finish();
}

// 0x0033 SUB_DESTROY_INSTANCE
inline bool ParseSubDestroyInstanceReq(const MessageView& m, uint32_t& instance_id) {
    instance_id = 0;
    const auto* t01 = m.FindTlv(0x01);
    return t01 && t01->AsU32(instance_id);
}

inline std::vector<uint8_t> BuildSubDestroyInstanceRsp(uint16_t txn_id, uint16_t result = kResultSuccess,
                                                       uint16_t error = err::kNone) {
    return MessageBuilder(kFlagResponse, txn_id, kMsgSubDestroyInstance).AddResultCode(result, error).Finish();
}

// 0x0034 SERVICE_ENABLE_STATUS
inline bool ParseServiceEnableStatusReq(const MessageView& m, uint64_t& service_mask) {
    service_mask = 0;
    const auto* t01 = m.FindTlv(0x01);
    return t01 && t01->AsU64(service_mask);
}

inline std::vector<uint8_t> BuildServiceEnableStatusRsp(uint16_t txn_id, uint16_t result = kResultSuccess,
                                                        uint16_t error = err::kNone) {
    return MessageBuilder(kFlagResponse, txn_id, kMsgServiceEnableStatus).AddResultCode(result, error).Finish();
}

}  // namespace imsdcm

// ============================================================================
// VOICE (0x0009, v2.149)
// ============================================================================
namespace voice {

constexpr uint8_t kCallTypeVoice = 0x00;      // CS voice
constexpr uint8_t kCallTypeVoip = 0x02;       // VoLTE / VoIP
constexpr uint8_t kCallTypeVt = 0x03;         // Video telephony
constexpr uint8_t kCallTypeEmergency = 0x09;  // Emergency

inline const char* CallStateName(uint8_t s) {
    switch (s) {
        case 0x01: return "ORIGINATING";
        case 0x02: return "INCOMING";
        case 0x03: return "CONVERSATION";
        case 0x04: return "CC_IN_PROGRESS";
        case 0x05: return "ALERTING";
        case 0x06: return "HOLD";
        case 0x07: return "WAITING";
        case 0x08: return "DISCONNECTING";
        case 0x09: return "END";
        case 0x0A: return "SETUP";
        default: return "UNKNOWN";
    }
}

inline const char* CallTypeName(uint8_t t) {
    switch (t) {
        case 0x00: return "VOICE_CS";
        case 0x01: return "VOICE_FORCED";
        case 0x02: return "VOIP/VoLTE";
        case 0x03: return "VT";
        case 0x04: return "VIDEOSHARE";
        case 0x05: return "TEST";
        case 0x06: return "OTAPA";
        case 0x07: return "STD_OTASP";
        case 0x08: return "NON_STD_OTASP";
        case 0x09: return "EMERGENCY";
        case 0x0A: return "SUPS";
        case 0x0B: return "EMERGENCY_IP";
        case 0x0C: return "ECALL";
        default: return "UNKNOWN";
    }
}

inline const char* CallDirectionName(uint8_t d) {
    switch (d) {
        case 0x01: return "MO";
        case 0x02: return "MT";
        default: return "UNKNOWN";
    }
}

inline const char* CallModeName(uint8_t m) {
    switch (m) {
        case 0x00: return "NO_SRV";
        case 0x01: return "CDMA";
        case 0x02: return "GSM";
        case 0x03: return "UMTS";
        case 0x04: return "LTE";
        case 0x05: return "TDSCDMA";
        case 0x06: return "UNKNOWN";
        case 0x07: return "WLAN";
        case 0x08: return "NR5G";
        default: return "OTHER";
    }
}

inline std::vector<uint8_t> BuildBindSubscriptionReq(uint16_t txn_id, uint8_t sub_id) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kVoiceBindSubscription).AddU8(0x01, sub_id).Finish();
}

struct IndRegConfig {
    bool set_dtmf_events = true;
    uint8_t dtmf_events = 1;                // TLV 0x10
    bool set_sups_notification = false;
    uint8_t sups_notification = 0;          // TLV 0x12
    bool set_call_events = true;
    uint8_t call_events = 1;                // TLV 0x15 (optional on v2, ALL_CALL_STATUS_IND often always on)
};

inline std::vector<uint8_t> BuildIndRegReq(uint16_t txn_id, const IndRegConfig& cfg = {}) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kVoiceIndReg);
    if (cfg.set_dtmf_events) b.AddU8(0x10, cfg.dtmf_events);
    if (cfg.set_sups_notification) b.AddU8(0x12, cfg.sups_notification);
    if (cfg.set_call_events) b.AddU8(0x15, cfg.call_events);
    return b.Finish();
}

inline std::vector<uint8_t> BuildDialCallReq(uint16_t txn_id, const std::string& number,
                                             uint8_t call_type = kCallTypeVoip) {
    if (number.empty() || number.size() > 81u) return {};
    return MessageBuilder(kFlagRequest, txn_id, msg::kVoiceDialCall)
        .AddString(0x01, number, false)
        .AddU8(0x10, call_type)
        .Finish();
}

inline bool ParseDialCallResp(const MessageView& m, ResultCode& rc, uint8_t& call_id, bool& has_call_id) {
    call_id = 0;
    has_call_id = false;
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU8(call_id)) has_call_id = true;
    return true;
}

inline std::vector<uint8_t> BuildEndCallReq(uint16_t txn_id, uint8_t call_id) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kVoiceEndCall).AddU8(0x01, call_id).Finish();
}

inline std::vector<uint8_t> BuildAnswerCallReq(uint16_t txn_id, uint8_t call_id,
                                               bool has_call_type = false, uint8_t call_type = kCallTypeVoip) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kVoiceAnswerCall);
    b.AddU8(0x01, call_id);
    if (has_call_type) b.AddU8(0x10, call_type);
    return b.Finish();
}

inline std::vector<uint8_t> BuildBurstDtmfReq(uint16_t txn_id, uint8_t call_id, const std::string& digits) {
    if (digits.empty() || digits.size() > 32u) return {};
    std::vector<uint8_t> payload(2 + digits.size(), 0);
    payload[0] = call_id;
    payload[1] = static_cast<uint8_t>(digits.size());
    std::memcpy(payload.data() + 2, digits.data(), digits.size());
    return MessageBuilder(kFlagRequest, txn_id, msg::kVoiceBurstDtmf).AddTlv(0x01, payload).Finish();
}

inline std::vector<uint8_t> BuildStartContDtmfReq(uint16_t txn_id, uint8_t call_id, char digit) {
    const uint8_t payload[2] = {call_id, static_cast<uint8_t>(digit)};
    return MessageBuilder(kFlagRequest, txn_id, msg::kVoiceStartContDtmf)
        .AddTlv(0x01, payload, sizeof(payload))
        .Finish();
}

inline std::vector<uint8_t> BuildStopContDtmfReq(uint16_t txn_id, uint8_t call_id) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kVoiceStopContDtmf).AddU8(0x01, call_id).Finish();
}

inline std::vector<uint8_t> BuildManageCallsReq(uint16_t txn_id, uint8_t sups_type,
                                                bool has_call_id = false, uint8_t call_id = 0) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kVoiceManageCalls);
    b.AddU8(0x01, sups_type);
    if (has_call_id) b.AddU8(0x10, call_id);
    return b.Finish();
}

struct CallInfo {
    uint8_t call_id = 0;
    uint8_t call_state = 0;
    uint8_t call_type = 0;
    uint8_t direction = 0;
    uint8_t mode = 0;
    uint8_t is_mpty = 0;
    uint8_t als = 0;
    std::string remote_number;
    uint8_t num_pi = 0;
};

inline bool ParseCallInfoList(const MessageView& m, uint8_t call_info_tlv, uint8_t remote_num_tlv,
                              std::vector<CallInfo>& out) {
    out.clear();
    const auto* ci = m.FindTlv(call_info_tlv);
    if (!ci) return true;  // Absent TLV means 0 active calls.
    if (ci->length < 1) return false;
    const uint8_t count = ci->data[0];
    size_t pos = 1;
    if (ci->length < 1 + static_cast<size_t>(count) * 7u) return false;
    out.reserve(count);
    for (uint8_t i = 0; i < count; ++i) {
        CallInfo c{};
        c.call_id = ci->data[pos + 0];
        c.call_state = ci->data[pos + 1];
        c.call_type = ci->data[pos + 2];
        c.direction = ci->data[pos + 3];
        c.mode = ci->data[pos + 4];
        c.is_mpty = ci->data[pos + 5];
        c.als = ci->data[pos + 6];
        pos += 7;
        out.push_back(std::move(c));
    }

    if (const auto* rn = m.FindTlv(remote_num_tlv); rn && rn->length >= 1) {
        const uint8_t rcnt = rn->data[0];
        size_t rpos = 1;
        for (uint8_t i = 0; i < rcnt; ++i) {
            if (rn->length - rpos < 3) break;
            const uint8_t cid = rn->data[rpos + 0];
            const uint8_t pi = rn->data[rpos + 1];
            const uint8_t nlen = rn->data[rpos + 2];
            rpos += 3;
            if (rn->length - rpos < nlen) break;
            const std::string num(reinterpret_cast<const char*>(rn->data + rpos), nlen);
            rpos += nlen;
            for (auto& c : out) {
                if (c.call_id == cid) {
                    c.num_pi = pi;
                    c.remote_number = num;
                    break;
                }
            }
        }
    }
    return true;
}

inline bool ParseGetAllCallInfoResp(const MessageView& m, ResultCode& rc, std::vector<CallInfo>& out) {
    out.clear();
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    return ParseCallInfoList(m, 0x10, 0x11, out);
}

inline bool ParseAllCallStatusInd(const MessageView& m, std::vector<CallInfo>& out) {
    if (!m.FindTlv(0x01)) return false;
    return ParseCallInfoList(m, 0x01, 0x10, out);
}

}  // namespace voice

// ============================================================================
// WMS (0x0005, v1.35) — RAW_SEND (0x0020)
// Binary-verified from libqmiservices.so + qcril_sms_request_ims_send_sms @ 0xd0426c:
//   - MAN 0x01: { u8 format (6=GW_PP); u16 len; u8 raw[len <= 255]; }
//   - OPT 0x13: u8 sms_on_ims (1 = send over IMS/SMSoIP)  [Note: 0x11 is follow_on_dc!]
// ============================================================================
namespace wms {

constexpr uint8_t kFormatGwPp = 0x06;

inline std::vector<uint8_t> BuildRawSendReq(uint16_t txn_id, const std::vector<uint8_t>& pdu,
                                            uint8_t format = kFormatGwPp, bool sms_on_ims = false) {
    if (pdu.empty() || pdu.size() > 255u) return {};
    MessageBuilder b(kFlagRequest, txn_id, msg::kWmsRawSend);
    std::vector<uint8_t> raw(3 + pdu.size(), 0);
    raw[0] = format;
    StoreU16(raw.data() + 1, static_cast<uint16_t>(pdu.size()));
    std::memcpy(raw.data() + 3, pdu.data(), pdu.size());
    b.AddTlv(0x01, raw);
    if (sms_on_ims) b.AddU8(0x13, 1u);
    return b.Finish();
}

struct RawSendResp {
    bool has_message_id = false;
    uint16_t message_id = 0;
    bool has_cause_code = false;
    uint16_t cause_code = 0;
    bool has_error_class = false;
    uint8_t error_class = 0;
    bool has_gw_cause_info = false;
    uint16_t rp_cause = 0;
    uint8_t tp_cause = 0;
};

inline bool ParseRawSendResp(const MessageView& m, ResultCode& rc, RawSendResp& out) {
    out = RawSendResp{};
    if (!ParseResultCode(m, rc)) return false;
    if (const auto* t = m.FindTlv(0x01); t && t->AsU16(out.message_id)) out.has_message_id = true;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU16(out.cause_code)) out.has_cause_code = true;
    if (const auto* t = m.FindTlv(0x11); t && t->AsU8(out.error_class)) out.has_error_class = true;
    if (const auto* t = m.FindTlv(0x12); t && t->length >= 3) {
        out.has_gw_cause_info = true;
        out.rp_cause = LoadU16(t->data);
        out.tp_cause = t->data[2];
    }
    return true;
}

}  // namespace wms

}  // namespace epi::modem::qmi::ims
