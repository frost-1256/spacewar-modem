// SPDX-License-Identifier: MIT
// Pure C++17 QMI_IPA (Service 0x0031, v1) codec and handshake state machine for SM7325 / SC7280.
//
// Wire layout, service/instance IDs, message IDs, and SM7325 SRAM offsets are binary-verified
// against reference qcipa7325.sys (qmi_ipa_service_object_v01 @ 0x140077470,
// IPAQMIClientPopulateInitModemDrvMsg @ 0x14001c0d8, IPAQMIServerRunThread @ 0x14001dfa0,
// IPAQMIServerHandleRequestCb @ 0x14001d390, IPAQMIServerInstallFilters @ 0x14001cfa8,
// IPAQMIServerSendFltrInstallResp @ 0x14001c8b8, IPAQMIServerSendMasterDriverInitInd @ 0x14001dc10).
//
// Zero WDK or Win32 dependencies; 100% host unit-testable.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "qmi_wire.hxx"

namespace epi::modem::qmi::ipa {

// ============================================================================
// Service Metadata (verified from 0x140077470 and 0x14001e014)
// ============================================================================
constexpr uint32_t kServiceId = 0x0031u;
constexpr uint32_t kServiceVersion = 1u;
constexpr uint32_t kLibraryVersion = 6u;
constexpr uint32_t kApServerInstanceId = 1u;  // qmi_csi_register_with_options {1, 1}
constexpr uint16_t kMaxMsgLen = 0x5761u;

constexpr uint32_t kSm7325SramSize = 0x4AD0u;
constexpr uint32_t kMaxFilterRules = 64u;

// Packed wire sizes inside QMI_IPA_INSTALL_FILTER_RULE_REQ (0x0023), verified against max_len=0x5761:
//   4 + 64*172 + 7 + 7 + 7 + (4 + 64*4) + (4 + 64*173) == 22369 (0x5761)
constexpr size_t kFilterRuleWireSize = 150u;    // type[10]
constexpr size_t kFilterSpecWireSize = 172u;    // type[11] (TLV 0x10)
constexpr size_t kFilterSpecExWireSize = 173u;  // type[12] (TLV 0x15)
constexpr size_t kFilterSpecExRuleIdOffset = 168u;
constexpr size_t kFilterHdlWireSize = 8u;       // type[13] ({filter_spec_hdl, rule_id})

// ============================================================================
// Message IDs (verified from IDL tables @ 0x140073140 / 0x140073480 / 0x1400731b8)
// ============================================================================
namespace msg {
constexpr uint16_t kIndReg = 0x0020u;
constexpr uint16_t kInitModemDriver = 0x0021u;
constexpr uint16_t kMasterDriverInitCompleteInd = 0x0022u;
constexpr uint16_t kInstallFilterRule = 0x0023u;
constexpr uint16_t kFilterInstalledNotif = 0x0024u;
constexpr uint16_t kEnableForceClearDatapath = 0x0025u;
constexpr uint16_t kDisableForceClearDatapath = 0x0026u;
constexpr uint16_t kConfig = 0x0027u;
constexpr uint16_t kDisableLinkLowPwrState = 0x0028u;
constexpr uint16_t kEnablePerStats = 0x0029u;
constexpr uint16_t kInstallFilterRuleEx = 0x002Cu;     // optional alias (not in SM7325 IDL v1)
constexpr uint16_t kInitModemDriverCmpltLegacy = 0x002Fu;  // optional alias (not in SM7325 IDL v1)
constexpr uint16_t kGetDataStats = 0x0030u;
constexpr uint16_t kGetApnDataStats = 0x0031u;
constexpr uint16_t kSetDataUsageQuota = 0x0032u;
constexpr uint16_t kDataUsageQuotaReachedInd = 0x0033u;
constexpr uint16_t kStopDataUsageQuota = 0x0034u;
constexpr uint16_t kInitModemDriverCmplt = 0x0035u;    // actual SM7325 msg ID in qcipa7325.sys
}  // namespace msg

inline const char* MsgName(uint16_t msg_id) noexcept {
    switch (msg_id) {
        case msg::kIndReg: return "INDICATION_REGISTER";
        case msg::kInitModemDriver: return "INIT_MODEM_DRIVER";
        case msg::kMasterDriverInitCompleteInd: return "MASTER_DRIVER_INIT_COMPLETE_IND";
        case msg::kInstallFilterRule: return "INSTALL_FILTER_RULE";
        case msg::kFilterInstalledNotif: return "FILTER_INSTALLED_NOTIF";
        case msg::kEnableForceClearDatapath: return "ENABLE_FORCE_CLEAR_DATAPATH";
        case msg::kDisableForceClearDatapath: return "DISABLE_FORCE_CLEAR_DATAPATH";
        case msg::kConfig: return "CONFIG";
        case msg::kDisableLinkLowPwrState: return "DISABLE_LINK_LOW_PWR_STATE";
        case msg::kEnablePerStats: return "ENABLE_PER_STATS";
        case msg::kInstallFilterRuleEx: return "INSTALL_FILTER_RULE_EX";
        case msg::kInitModemDriverCmpltLegacy: return "INIT_MODEM_DRIVER_CMPLT_LEGACY";
        case msg::kGetDataStats: return "GET_DATA_STATS";
        case msg::kGetApnDataStats: return "GET_APN_DATA_STATS";
        case msg::kSetDataUsageQuota: return "SET_DATA_USAGE_QUOTA";
        case msg::kDataUsageQuotaReachedInd: return "DATA_USAGE_QUOTA_REACHED_IND";
        case msg::kStopDataUsageQuota: return "STOP_DATA_USAGE_QUOTA";
        case msg::kInitModemDriverCmplt: return "INIT_MODEM_DRIVER_CMPLT";
        default: return "UNKNOWN";
    }
}

// ============================================================================
// INIT_MODEM_DRIVER_REQ (0x0021) — Exact SM7325 SRAM Layout & Config
// ============================================================================
struct U32Pair {
    uint32_t first = 0;
    uint32_t second = 0;
};

struct IpaInitModemDriverParams {
    uint32_t platform_type = 4u;            // TLV 0x10 (MSM)
    U32Pair hdr_tbl = {0x0688u, 0x023Fu};   // TLV 0x11
    U32Pair v4_route_tbl = {0x0508u, 0x40u};// TLV 0x12
    U32Pair v6_route_tbl = {0x0608u, 0x40u};// TLV 0x13
    uint32_t v4_filter_tbl_start = 0x0308u; // TLV 0x14
    uint32_t v6_filter_tbl_start = 0x0408u; // TLV 0x15
    U32Pair modem_mem_part = {0x27D8u, 0x0800u}; // TLV 0x16
    uint32_t dest_endp = 9u;                // TLV 0x17
    uint8_t is_ssr_bootup = 0u;             // TLV 0x18
    U32Pair hdr_proc_ctx_tbl = {0x0AD0u, 0x1590u}; // TLV 0x19
    bool has_zip_tbl = false;               // TLV 0x1A (omitted by qcipa7325.sys)
    U32Pair zip_tbl = {0u, 0u};
    U32Pair v4_hash_route_tbl = {0x0488u, 0x40u};  // TLV 0x1B
    U32Pair v6_hash_route_tbl = {0x0588u, 0x40u};  // TLV 0x1C
    uint32_t v4_hash_filter_tbl_start = 0x0288u;   // TLV 0x1D
    uint32_t v6_hash_filter_tbl_start = 0x0388u;   // TLV 0x1E
};

constexpr IpaInitModemDriverParams Sm7325InitModemDriverDefaults(bool is_ssr_bootup = false) noexcept {
    IpaInitModemDriverParams p{};
    p.is_ssr_bootup = is_ssr_bootup ? 1u : 0u;
    return p;
}

constexpr bool ValidateInitParamsBounds(const IpaInitModemDriverParams& p,
                                        uint32_t sram_size = kSm7325SramSize) noexcept {
    auto fits = [sram_size](uint32_t off, uint32_t len) noexcept {
        return off <= sram_size && len <= (sram_size - off);
    };
    return fits(p.v4_hash_filter_tbl_start, 0x80u) &&
           fits(p.v4_filter_tbl_start, 0x80u) &&
           fits(p.v6_hash_filter_tbl_start, 0x80u) &&
           fits(p.v6_filter_tbl_start, 0x80u) &&
           fits(p.v4_hash_route_tbl.first, 0x80u) &&
           fits(p.v4_route_tbl.first, 0x80u) &&
           fits(p.v6_hash_route_tbl.first, 0x80u) &&
           fits(p.v6_route_tbl.first, 0x80u) &&
           fits(p.hdr_tbl.first, p.hdr_tbl.second) &&
           fits(p.hdr_proc_ctx_tbl.first, p.hdr_proc_ctx_tbl.second) &&
           fits(p.modem_mem_part.first, p.modem_mem_part.second);
}

static_assert(ValidateInitParamsBounds(Sm7325InitModemDriverDefaults()),
              "SM7325 QMI_IPA SRAM table parameters must fit within kSm7325SramSize (0x4AD0)");

inline MessageBuilder& AddPairTlv(MessageBuilder& b, uint8_t type, const U32Pair& pair) {
    uint8_t buf[8];
    StoreU32(buf, pair.first);
    StoreU32(buf + 4, pair.second);
    return b.AddTlv(type, buf, sizeof(buf));
}

// Builds QMI_IPA_INDICATION_REGISTER_REQ (0x0020).
inline std::vector<uint8_t> BuildIpaIndRegReq(uint16_t txn_id, bool report_master_init_complete = true,
                                              bool include_opt_11 = false, uint8_t opt_11 = 0u) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kIndReg);
    b.AddU8(0x10u, report_master_init_complete ? 1u : 0u);
    if (include_opt_11) {
        b.AddU8(0x11u, opt_11);
    }
    return b.Finish();
}

// Builds QMI_IPA_INIT_MODEM_DRIVER_REQ (0x0021) matching qcipa7325.sys 0x14001c0d8 byte-for-byte.
inline std::vector<uint8_t> BuildIpaInitModemDriverReq(
    uint16_t txn_id, const IpaInitModemDriverParams& p = Sm7325InitModemDriverDefaults()) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kInitModemDriver);
    b.AddU32(0x10u, p.platform_type);
    AddPairTlv(b, 0x11u, p.hdr_tbl);
    AddPairTlv(b, 0x12u, p.v4_route_tbl);
    AddPairTlv(b, 0x13u, p.v6_route_tbl);
    b.AddU32(0x14u, p.v4_filter_tbl_start);
    b.AddU32(0x15u, p.v6_filter_tbl_start);
    AddPairTlv(b, 0x16u, p.modem_mem_part);
    b.AddU32(0x17u, p.dest_endp);
    b.AddU8(0x18u, p.is_ssr_bootup);
    AddPairTlv(b, 0x19u, p.hdr_proc_ctx_tbl);
    if (p.has_zip_tbl) {
        AddPairTlv(b, 0x1Au, p.zip_tbl);
    }
    AddPairTlv(b, 0x1Bu, p.v4_hash_route_tbl);
    AddPairTlv(b, 0x1Cu, p.v6_hash_route_tbl);
    b.AddU32(0x1Du, p.v4_hash_filter_tbl_start);
    b.AddU32(0x1Eu, p.v6_hash_filter_tbl_start);
    return b.Finish();
}

struct IpaInitModemDriverResp {
    bool has_dest_endp = false;
    uint32_t dest_endp = 0u;           // TLV 0x10
    bool has_ctrl_comm_endp = false;
    uint32_t ctrl_comm_endp = 0u;      // TLV 0x11
    bool has_is_ssr_bootup = false;
    uint8_t is_ssr_bootup = 0u;        // TLV 0x12
};

inline bool ParseIpaInitModemDriverResp(const MessageView& m, ResultCode& rc, IpaInitModemDriverResp& out) {
    out = IpaInitModemDriverResp{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10u); t && t->AsU32(out.dest_endp)) out.has_dest_endp = true;
    if (const auto* t = m.FindTlv(0x11u); t && t->AsU32(out.ctrl_comm_endp)) out.has_ctrl_comm_endp = true;
    if (const auto* t = m.FindTlv(0x12u); t && t->AsU8(out.is_ssr_bootup)) out.has_is_ssr_bootup = true;
    return true;
}

// Builds QMI_IPA_MASTER_DRIVER_INIT_COMPLETE_IND (0x0022).
inline std::vector<uint8_t> BuildIpaMasterInitCompleteInd(uint16_t txn_id,
                                                          uint16_t result = kResultSuccess,
                                                          uint16_t error = err::kNone) {
    return MessageBuilder(kFlagIndication, txn_id, msg::kMasterDriverInitCompleteInd)
        .AddResultCode(result, error)
        .Finish();
}

// ============================================================================
// Server-Side Parsers & Response Builders (MPSS -> AP)
// ============================================================================
struct IpaIndRegReq {
    bool has_master_driver_init_complete = false;
    bool master_driver_init_complete = false;  // TLV 0x10
    bool has_data_usage_quota_reached = false;
    bool data_usage_quota_reached = false;     // TLV 0x11
};

inline bool ParseIpaIndRegReq(const MessageView& m, IpaIndRegReq& out) {
    out = IpaIndRegReq{};
    uint8_t v = 0u;
    if (const auto* t = m.FindTlv(0x10u); t && t->AsU8(v)) {
        out.has_master_driver_init_complete = true;
        out.master_driver_init_complete = (v != 0u);
    }
    if (const auto* t = m.FindTlv(0x11u); t && t->AsU8(v)) {
        out.has_data_usage_quota_reached = true;
        out.data_usage_quota_reached = (v != 0u);
    }
    return true;
}

struct IpaFilterHdlEntry {
    uint32_t filter_spec_hdl = 0u;
    uint32_t rule_id = 0u;
};

struct IpaInstallFilterRuleReq {
    std::vector<uint32_t> filter_spec_ids;  // from TLV 0x10 (172 B each)
    std::vector<uint32_t> rule_ids;         // from TLV 0x15 (173 B each, rule_id @ +168)
    bool has_source_pipe_index = false;
    uint32_t source_pipe_index = 0u;        // TLV 0x11
    bool has_num_iface_queries = false;
    uint32_t num_iface_queries = 0u;        // TLV 0x12
    bool has_num_eps = false;
    uint32_t num_eps = 0u;                  // TLV 0x13
    std::vector<uint32_t> ul_firewall_indices;  // TLV 0x14
};

inline bool ParseIpaInstallFilterRuleReq(const MessageView& m, IpaInstallFilterRuleReq& out) {
    out = IpaInstallFilterRuleReq{};
    if (const auto* t = m.FindTlv(0x10u); t && t->length >= 1u) {
        const size_t cnt = t->data[0];
        if (cnt > kMaxFilterRules || static_cast<size_t>(t->length) != (1u + cnt * kFilterSpecWireSize)) {
            return false;
        }
        out.filter_spec_ids.reserve(cnt);
        for (size_t i = 0; i < cnt; ++i) {
            out.filter_spec_ids.push_back(LoadU32(t->data + 1u + i * kFilterSpecWireSize));
        }
    }
    if (const auto* t = m.FindTlv(0x11u); t && t->AsU32(out.source_pipe_index)) {
        out.has_source_pipe_index = true;
    }
    if (const auto* t = m.FindTlv(0x12u); t && t->AsU32(out.num_iface_queries)) {
        out.has_num_iface_queries = true;
    }
    if (const auto* t = m.FindTlv(0x13u); t && t->AsU32(out.num_eps)) {
        out.has_num_eps = true;
    }
    if (const auto* t = m.FindTlv(0x14u); t && t->length >= 1u) {
        const size_t cnt = t->data[0];
        if (cnt > kMaxFilterRules || static_cast<size_t>(t->length) != (1u + cnt * 4u)) {
            return false;
        }
        out.ul_firewall_indices.reserve(cnt);
        for (size_t i = 0; i < cnt; ++i) {
            out.ul_firewall_indices.push_back(LoadU32(t->data + 1u + i * 4u));
        }
    }
    if (const auto* t = m.FindTlv(0x15u); t && t->length >= 1u) {
        const size_t cnt = t->data[0];
        if (cnt > kMaxFilterRules || static_cast<size_t>(t->length) != (1u + cnt * kFilterSpecExWireSize)) {
            return false;
        }
        out.rule_ids.reserve(cnt);
        for (size_t i = 0; i < cnt; ++i) {
            const uint8_t* elem = t->data + 1u + i * kFilterSpecExWireSize;
            out.rule_ids.push_back(LoadU32(elem + kFilterSpecExRuleIdOffset));
        }
    }
    return true;
}

inline std::vector<uint8_t> BuildIpaSimpleSuccessResp(uint16_t txn_id, uint16_t msg_id) {
    return MessageBuilder(kFlagResponse, txn_id, msg_id).AddSuccess().Finish();
}

inline std::vector<uint8_t> BuildIpaFailureResp(uint16_t txn_id, uint16_t msg_id, uint16_t error_code) {
    return MessageBuilder(kFlagResponse, txn_id, msg_id).AddFailure(error_code).Finish();
}

inline std::vector<uint8_t> BuildIpaInitModemDriverCmpltResp(
    uint16_t txn_id, uint16_t msg_id = msg::kInitModemDriverCmplt) {
    return BuildIpaSimpleSuccessResp(txn_id, msg_id);
}

inline std::vector<uint8_t> BuildIpaInstallFilterRuleResp(
    uint16_t txn_id, const std::vector<uint32_t>& rule_ids,
    const std::vector<IpaFilterHdlEntry>& hdls = {}, uint16_t msg_id = msg::kInstallFilterRule) {
    MessageBuilder b(kFlagResponse, txn_id, msg_id);
    b.AddSuccess();
    if (!hdls.empty()) {
        const size_t n = std::min<size_t>(hdls.size(), kMaxFilterRules);
        std::vector<uint8_t> buf(1u + n * kFilterHdlWireSize, 0u);
        buf[0] = static_cast<uint8_t>(n);
        for (size_t i = 0; i < n; ++i) {
            uint8_t* p = buf.data() + 1u + i * kFilterHdlWireSize;
            StoreU32(p, hdls[i].filter_spec_hdl);
            StoreU32(p + 4u, hdls[i].rule_id);
        }
        b.AddTlv(0x10u, buf);
    }
    if (!rule_ids.empty()) {
        const size_t n = std::min<size_t>(rule_ids.size(), kMaxFilterRules);
        std::vector<uint8_t> buf(1u + n * 4u, 0u);
        buf[0] = static_cast<uint8_t>(n);
        for (size_t i = 0; i < n; ++i) {
            StoreU32(buf.data() + 1u + i * 4u, rule_ids[i]);
        }
        b.AddTlv(0x11u, buf);
    }
    return b.Finish();
}

inline std::vector<uint8_t> BuildIpaInstallFilterRuleExResp(
    uint16_t txn_id, const std::vector<uint32_t>& rule_ids,
    const std::vector<IpaFilterHdlEntry>& hdls = {}) {
    return BuildIpaInstallFilterRuleResp(txn_id, rule_ids, hdls, msg::kInstallFilterRuleEx);
}

inline std::vector<uint8_t> BuildIpaFilterInstalledNotifResp(uint16_t txn_id) {
    return BuildIpaSimpleSuccessResp(txn_id, msg::kFilterInstalledNotif);
}

inline std::vector<uint8_t> BuildIpaConfigResp(uint16_t txn_id) {
    return BuildIpaSimpleSuccessResp(txn_id, msg::kConfig);
}

inline std::vector<uint8_t> BuildIpaForceClearResp(uint16_t txn_id, bool enable) {
    return BuildIpaSimpleSuccessResp(
        txn_id, enable ? msg::kEnableForceClearDatapath : msg::kDisableForceClearDatapath);
}

// ============================================================================
// Pure Host-Testable AP QMI_IPA Server State Machine
// ============================================================================
struct IpaServerClient {
    uint64_t peer_key = 0u;
    bool wants_master_init_ind = false;
    bool master_init_ind_sent = false;
};

struct IpaServerAction {
    bool send_response = false;
    std::vector<uint8_t> response;
    bool send_master_ind_now = false;
    uint16_t master_ind_txn = 0u;
    std::vector<uint8_t> master_ind;
    std::string summary;
};

struct IpaServerStats {
    uint64_t reqs_total = 0u;
    uint64_t ind_reg_reqs = 0u;
    uint64_t filter_reqs = 0u;
    uint64_t filter_rules_installed = 0u;
    uint64_t cmplt_reqs = 0u;
    uint64_t other_reqs = 0u;
    uint64_t master_inds_sent = 0u;
    uint8_t last_cmplt_status = 0xFFu;
};

class IpaServerState {
public:
    void MarkModemInitDone() noexcept { m_modem_init_done = true; }

    void ResetModemInit() noexcept {
        m_modem_init_done = false;
        for (auto& c : m_clients) {
            c.master_init_ind_sent = false;
        }
        m_installed_rule_ids.clear();
    }

    bool IsModemInitDone() const noexcept { return m_modem_init_done; }
    const IpaServerStats& Stats() const noexcept { return m_stats; }
    const std::vector<uint32_t>& InstalledRuleIds() const noexcept { return m_installed_rule_ids; }
    const std::vector<IpaServerClient>& Clients() const noexcept { return m_clients; }

    // Processes one incoming QMI request on the AP QMI_IPA server port.
    IpaServerAction HandleRequest(uint64_t peer_key, ByteSpan raw_req) {
        IpaServerAction act{};
        MessageView mv{};
        if (!ParseMessage(raw_req, mv)) {
            act.summary = "MALFORMED QMI message";
            return act;
        }
        if (mv.header.flags != kFlagRequest) {
            act.summary = "IGNORED non-request flags=" + std::to_string(mv.header.flags);
            return act;
        }
        ++m_stats.reqs_total;
        IpaServerClient& client = TouchClient(peer_key);

        switch (mv.header.msg_id) {
            case msg::kIndReg: {
                ++m_stats.ind_reg_reqs;
                IpaIndRegReq reg{};
                ParseIpaIndRegReq(mv, reg);
                if (reg.has_master_driver_init_complete) {
                    client.wants_master_init_ind = reg.master_driver_init_complete;
                }
                act.response = BuildIpaSimpleSuccessResp(mv.header.txn_id, msg::kIndReg);
                act.send_response = true;
                act.summary = "IND_REG master_ind=" +
                              std::to_string(client.wants_master_init_ind ? 1 : 0);
                // If INIT_MODEM_DRIVER already succeeded before client registered, emit IND right away.
                if (m_modem_init_done && client.wants_master_init_ind && !client.master_init_ind_sent) {
                    client.master_init_ind_sent = true;
                    act.send_master_ind_now = true;
                    act.master_ind_txn = NextIndTxn();
                    act.master_ind = BuildIpaMasterInitCompleteInd(act.master_ind_txn);
                    ++m_stats.master_inds_sent;
                }
                return act;
            }

            case msg::kInstallFilterRule:
            case msg::kInstallFilterRuleEx: {
                ++m_stats.filter_reqs;
                IpaInstallFilterRuleReq freq{};
                if (!ParseIpaInstallFilterRuleReq(mv, freq)) {
                    act.response = BuildIpaFailureResp(mv.header.txn_id, mv.header.msg_id, err::kMalformedMsg);
                    act.send_response = true;
                    act.summary = std::string(MsgName(mv.header.msg_id)) + " MALFORMED";
                    return act;
                }
                // Replace active rule list to mirror qcipa7325.sys QMIServerInstallFilters (0x14001d0d8).
                m_installed_rule_ids = freq.rule_ids;
                std::vector<IpaFilterHdlEntry> hdls;
                if (!freq.filter_spec_ids.empty()) {
                    hdls.reserve(freq.filter_spec_ids.size());
                    for (size_t i = 0; i < freq.filter_spec_ids.size(); ++i) {
                        const uint32_t rid = (i < freq.rule_ids.size()) ? freq.rule_ids[i] : freq.filter_spec_ids[i];
                        hdls.push_back(IpaFilterHdlEntry{m_next_hdl++, rid});
                    }
                }
                m_stats.filter_rules_installed += freq.rule_ids.size();
                act.response = BuildIpaInstallFilterRuleResp(mv.header.txn_id, freq.rule_ids, hdls, mv.header.msg_id);
                act.send_response = true;
                act.summary = std::string(MsgName(mv.header.msg_id)) + " ex_rules=" +
                              std::to_string(freq.rule_ids.size()) +
                              " legacy_specs=" + std::to_string(freq.filter_spec_ids.size());
                return act;
            }

            case msg::kInitModemDriverCmplt:
            case msg::kInitModemDriverCmpltLegacy: {
                ++m_stats.cmplt_reqs;
                uint8_t status = 0u;
                if (const auto* t = mv.FindTlv(0x01u)) {
                    t->AsU8(status);
                }
                m_stats.last_cmplt_status = status;
                act.response = BuildIpaInitModemDriverCmpltResp(mv.header.txn_id, mv.header.msg_id);
                act.send_response = true;
                act.summary = std::string(MsgName(mv.header.msg_id)) + " status=" + std::to_string(status);
                return act;
            }

            case msg::kFilterInstalledNotif:
                ++m_stats.other_reqs;
                act.response = BuildIpaFilterInstalledNotifResp(mv.header.txn_id);
                act.send_response = true;
                act.summary = MsgName(mv.header.msg_id);
                return act;

            case msg::kEnableForceClearDatapath:
            case msg::kDisableForceClearDatapath:
                ++m_stats.other_reqs;
                act.response = BuildIpaForceClearResp(mv.header.txn_id,
                                                      mv.header.msg_id == msg::kEnableForceClearDatapath);
                act.send_response = true;
                act.summary = MsgName(mv.header.msg_id);
                return act;

            case msg::kConfig:
                ++m_stats.other_reqs;
                act.response = BuildIpaConfigResp(mv.header.txn_id);
                act.send_response = true;
                act.summary = MsgName(mv.header.msg_id);
                return act;

            default:
                // Generic SUCCESS fallback so optional modem requests never stall handshake.
                ++m_stats.other_reqs;
                act.response = BuildIpaSimpleSuccessResp(mv.header.txn_id, mv.header.msg_id);
                act.send_response = true;
                act.summary = std::string(MsgName(mv.header.msg_id)) + " (generic SUCCESS)";
                return act;
        }
    }

    // Collects all clients that opted into MASTER_DRIVER_INIT_COMPLETE_IND and haven't received it yet.
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> TakePendingMasterInitInds() {
        std::vector<std::pair<uint64_t, std::vector<uint8_t>>> out;
        if (!m_modem_init_done) return out;
        for (auto& c : m_clients) {
            if (c.wants_master_init_ind && !c.master_init_ind_sent) {
                c.master_init_ind_sent = true;
                const uint16_t txn = NextIndTxn();
                out.emplace_back(c.peer_key, BuildIpaMasterInitCompleteInd(txn));
                ++m_stats.master_inds_sent;
            }
        }
        return out;
    }

private:
    IpaServerClient& TouchClient(uint64_t peer_key) {
        for (auto& c : m_clients) {
            if (c.peer_key == peer_key) return c;
        }
        m_clients.push_back(IpaServerClient{peer_key, false, false});
        return m_clients.back();
    }

    uint16_t NextIndTxn() noexcept {
        if (m_next_ind_txn == 0u) m_next_ind_txn = 1u;
        return m_next_ind_txn++;
    }

    bool m_modem_init_done = false;
    uint16_t m_next_ind_txn = 1u;
    uint32_t m_next_hdl = 1u;
    std::vector<IpaServerClient> m_clients;
    std::vector<uint32_t> m_installed_rule_ids;
    IpaServerStats m_stats{};
};

}  // namespace epi::modem::qmi::ipa
