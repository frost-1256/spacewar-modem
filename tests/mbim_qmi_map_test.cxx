// SPDX-License-Identifier: MIT
// Comprehensive host x64 ASan unit tests for src/common/mbim_qmi_map.hxx:
//   - Constant/UUID/wire parity with existing mbim_wire.hxx, qmi_wire.hxx, qmi_services.hxx, qmap_wire.hxx
//   - Full simulated WwanSvc startup sequence with golden QMI responses (including DMS=OFFLINE(3) & ONLINE(0))
//   - MBIMEx 2.0/3.0 version negotiation & Dual-SIM slot status/switching
//   - Multi-fragment command reassembly & oversized response splitting
//   - Malformed/truncated/wraparound MBIM & QMI TLV fuzz/bounds checks
//   - Multi-PDN SessionId (0..10) -> mux_id (0x81..0x8B) QMAPv5 TX/RX round-trip & qmap_wire interop
#include <cstring>
#include <functional>
#include <vector>

#include "../src/common/mbim_qmi_map.hxx"
#include "../src/common/mbim_wire.hxx"
#include "../src/common/qmap_wire.hxx"
#include "../src/common/qmi_services.hxx"
#include "../src/common/qmi_wire.hxx"
#include "../src/transport/ipcr_abi.hxx"
#include "test_util.hxx"

using namespace epi::modem;
namespace mm = epi::modem::mbim_map;

// Cross-header parity assertions (zero drift with existing repo headers).
static_assert(mm::qmi_k::kSvcWds == qmi::svc::kWds);
static_assert(mm::qmi_k::kSvcDms == qmi::svc::kDms);
static_assert(mm::qmi_k::kSvcNas == qmi::svc::kNas);
static_assert(mm::qmi_k::kSvcWms == qmi::svc::kWms);
static_assert(mm::qmi_k::kSvcUim == qmi::svc::kUim);
static_assert(mm::qmi_k::kWmsSetEventReport == qmi::msg::kWmsSetEventReport);
static_assert(mm::qmi_k::kWmsRawSend == qmi::msg::kWmsRawSend);
static_assert(mm::qmi_k::kWmsRawRead == qmi::msg::kWmsRawRead);
static_assert(mm::qmi_k::kWmsModifyTag == qmi::msg::kWmsModifyTag);
static_assert(mm::qmi_k::kWmsDelete == qmi::msg::kWmsDelete);
static_assert(mm::qmi_k::kWmsListMessages == qmi::msg::kWmsListMessages);
static_assert(mm::qmi_k::kWmsSetRoutes == qmi::msg::kWmsSetRoutes);
static_assert(mm::qmi_k::kWmsGetRoutes == qmi::msg::kWmsGetRoutes);
static_assert(mm::qmi_k::kWmsGetSmscAddress == qmi::msg::kWmsGetSmscAddress);
static_assert(mm::qmi_k::kWmsSetSmscAddress == qmi::msg::kWmsSetSmscAddress);
static_assert(mm::qmi_k::kWmsGetStoreMaxSize == qmi::msg::kWmsGetStoreMaxSize);
static_assert(mm::qmi_k::kWmsSendAck == qmi::msg::kWmsSendAck);
static_assert(mm::qmi_k::kWmsSetPrimaryClient == qmi::msg::kWmsSetPrimaryClient);
static_assert(mm::qmi_k::kWmsGetServiceReadyStatus == qmi::msg::kWmsGetServiceReadyStatus);
static_assert(mm::qmi_k::kWmsBindSubscription == qmi::msg::kWmsBindSubscription);
static_assert(mm::qmi_k::kNasGetSysInfo == qmi::msg::kNasGetSysInfo);
static_assert(mm::qmi_k::kSvcWda == qmi::svc::kWda);
static_assert(mm::qmi_k::kSvcDsd == qmi::svc::kDsd);
static_assert(mm::qmi_k::kSvcDpm == qmi::svc::kDpm);
static_assert(mm::qmi_k::kDmsGetIds == qmi::msg::kDmsGetIds);
static_assert(mm::qmi_k::kDmsGetOpMode == qmi::msg::kDmsGetOperatingMode);
static_assert(mm::qmi_k::kDmsSetOpMode == qmi::msg::kDmsSetOperatingMode);
static_assert(mm::qmi_k::kUimGetCardStatus == qmi::msg::kUimGetCardStatus);
static_assert(mm::qmi_k::kUimGetSlotsStatus == qmi::msg::kUimGetSlotsStatus);
static_assert(mm::pin_type::kPuk1 == 11u);
static_assert(mm::pin_type::kPuk2 == 12u);
static_assert(mm::qmi_k::kUimSwitchSlot == 0x0046u);
static_assert(mm::qmi_k::kUimSwitchSlot == qmi::msg::kUimSwitchSlot);
static_assert(mm::qmi_k::kNasNetworkScan == qmi::msg::kNasNetworkScan);
static_assert(mm::qmi_k::kNasInitiateNetworkRegister == qmi::msg::kNasInitiateNetworkRegister);
static_assert(mm::qmi_k::kNasGetServingSystem == qmi::msg::kNasGetServingSystem);
static_assert(mm::qmi_k::kNasGetHomeNetwork == qmi::msg::kNasGetHomeNetwork);
static_assert(mm::qmi_k::kNasBindSubscription == qmi::msg::kNasBindSubscription);
static_assert(mm::qmi_k::kNasGetSignalInfo == qmi::msg::kNasGetSignalInfo);
static_assert(mm::qmi_k::kDsdSwitchDds == qmi::msg::kDsdSwitchDds);
static_assert(mm::qmi_k::kDsdGetCurrentDds == qmi::msg::kDsdGetCurrentDds);
static_assert(mm::qmi_k::kWdsBindMuxDataPort == qmi::msg::kWdsBindMuxDataPort);
static_assert(mm::qmi_k::kWdsBindSubscription == qmi::msg::kWdsBindSubscription);
static_assert(mm::qmi_k::kWdsStartNetwork == qmi::msg::kWdsStartNetworkInterface);
static_assert(mm::qmi_k::kWdsStopNetwork == qmi::msg::kWdsStopNetworkInterface);
static_assert(mm::qmi_k::kWdsModifyProfile == qmi::msg::kWdsModifyProfileSettings);
static_assert(mm::qmi_k::kWdsGetProfileList == qmi::msg::kWdsGetProfileList);
static_assert(mm::qmi_k::kWdsGetProfileSettings == qmi::msg::kWdsGetProfileSettings);
static_assert(mm::qmi_k::kWdsSetLteAttachPdnList == qmi::msg::kWdsSetLteAttachPdnList);
static_assert(mm::qmi_k::kWdsGetLteAttachPdnList == qmi::msg::kWdsGetLteAttachPdnList);
static_assert(mm::qmi_k::kWdsGetRuntimeSettings == qmi::msg::kWdsGetRuntimeSettings);
static_assert(mm::qmi_k::kEpTypeEmbedded == qmi::kEpTypeEmbedded);
static_assert(mm::qmi_k::kEpTypeEmbedded == 4u);
static_assert(mm::qmi_k::kDefaultIfaceId == 1u);
static_assert(mm::qmi_k::kDefaultConsumerPipe == 2u);
static_assert(mm::qmi_k::kDefaultProducerPipe == 16u);
static_assert(mm::kQmapMuxIdBase == qmap::kMuxIdBase);
static_assert(mm::kQmapHeaderSize == qmap::kHeaderSize);
static_assert(mm::kQmapV5CsumExtSize == qmap::kCsumHeaderSize);
static_assert(mm::kCommandHeaderSize == mbim::kCommandHeaderSize);
static_assert(mm::kCommandDoneHeaderSize == mbim::kCommandDoneHeaderSize);
static_assert(mm::cid::kHomeProvider == 6u);
static_assert(mm::cid::kPreferredProviders == 7u);
static_assert(mbim::cid::kHomeProvider == 6u);
static_assert(mbim::cid::kPreferredProviders == 7u);
static_assert(mm::status::kNoDeviceSupport == 0x09u);
static_assert(mbim::status::kNoDeviceSupport == 0x09u);
static_assert(mm::status::kProviderNotVisible == 0x0Au);
static_assert(mm::status::kDataClassNotAvailable == 0x0Bu);
static_assert(mm::status::kMaxActivatedContexts == 0x0Du);
static_assert(mbim::status::kMaxActivatedContexts == 0x0Du);
static_assert(mm::status::kNotInitialized == 0x0Eu);
static_assert(mm::status::kContextNotActivated == 0x10u);
static_assert(mm::status::kInvalidAccessString == 0x12u);
static_assert(mm::status::kInvalidParameters == 0x15u);
static_assert(mm::status::kOperationNotAllowed == 0x1Cu);
static_assert(mm::status::kInvalidDeviceServiceOperation == 0x22u);
static_assert(mm::status::kAuthIncorrect == 0x23u);
static_assert(ipcr::kIoctlFindServices == 0x00122008u);
static_assert(ipcr::kIoctlWaitData == 0x00122017u);
static_assert(ipcr::kIoctlCreatePort == 0x0012201Fu);
static_assert(ipcr::kIoctlClosePort == 0x00122023u);

namespace {

struct RecordedCall {
    uint32_t svc = 0;
    uint16_t msg_id = 0;
    std::vector<uint8_t> req;
};

class MockQmi final : public mm::IQmiInvoker {
public:
    uint8_t op_mode = 3;          // Start OFFLINE (3) to verify graceful Hw=1, Sw=0!
    uint8_t card_state = 1;       // 0=Absent, 1=Present, 2=Error
    uint8_t app_state = 7;        // 2=PIN1_REQ, 3=PUK1_REQ, 7=READY
    uint8_t pin1_retries = 3;
    uint8_t puk1_retries = 10;
    uint8_t reg_state = 1;        // 1=Registered
    uint8_t roaming_ind = 1;      // 1=Home, 0=Roaming
    uint8_t radio_if = 8;         // 8=LTE, 12=5G_NR
    uint64_t dsd_so_mask = (1ULL << 16);  // 5G NSA
    int16_t lte_rsrp = -92;
    int16_t lte_snr_tenth_db = 120;
    int16_t nr_rsrp = -85;
    int16_t nr_snr_tenth_db = 180;
    bool has_lte_sig = true;
    bool include_nr_sig = true;
    bool include_gsm_sig = false;
    int8_t gsm_hdr_bogus = -110;
    int8_t gsm_rssi = -73;
    bool has_signal = true;
    bool include_sys_info = false;
    uint8_t sys_info_endc = 0;
    uint8_t sys_info_dcnr = 0;
    uint8_t sys_info_nr5g_srv = 0;

    // WMS (0x05) mock state
    struct MockSms {
        uint8_t storage = 0;
        uint32_t mem_idx = 0;
        uint8_t tag = 1;  // 0=MT_READ, 1=MT_NOT_READ, 2=MO_SENT, 3=MO_NOT_SENT
        uint8_t format = 6;
        std::vector<uint8_t> pdu;
    };
    uint32_t wms_call_count = 0;
    uint32_t wms_init_count = 0;
    uint32_t wms_uim_max = 50;
    uint32_t wms_uim_free = 48;
    uint32_t wms_nv_max = 100;
    uint32_t wms_nv_free = 100;
    bool wms_fail_uim_store = false;
    bool wms_reject_multi_route = false;
    std::string wms_smsc_type = "145";
    std::string wms_smsc_digits = "81903101652";
    uint16_t wms_next_msg_id = 42;
    uint32_t wms_last_ack_txn = 0;
    uint8_t wms_last_ack_proto = 0xFF;
    uint8_t wms_last_ack_ok = 0xFF;
    uint32_t wms_ack_count = 0;
    uint8_t wms_last_bound_sub = 0xFF;
    std::vector<uint8_t> wms_last_sent_pdu;
    std::vector<MockSms> wms_msgs;
    std::vector<std::vector<uint8_t>> wms_ind_queue;
    uint8_t active_phys_slot = 1;
    uint32_t next_handle = 0x1001u;
    uint8_t scope_ip_family[32] = {};
    uint8_t active_scope = 0;
    bool fail_all = false;
    bool truncate_uim = false;
    bool truncate_wds_rt = false;
    bool truncate_nas_ss = false;
    bool reject_set_op_mode = false;
    bool reject_dpm_wda = false;
    bool two_cards_sm7325 = false;
    bool iccid_fail_slot_sess = false;
    bool fail_set_op_mode_to_online = false;
    uint32_t dms_set_op_calls = 0;
    uint32_t sleep_calls = 0;
    uint8_t last_bound_mux = 0;
    std::string prof1_apn;
    std::string prof1_user;
    std::string prof1_pass;
    uint8_t prof1_pdp = 3;
    uint8_t prof1_auth = 0;
    std::vector<uint16_t> attach_pdn_list;
    uint32_t stopped_handles[4] = {};
    uint32_t last_wds_start_timeout_ms = 0;
    std::string home_net_name = "NTT DOCOMO";
    size_t stopped_count = 0;
    std::vector<RecordedCall> calls;

    uint32_t direct_call_count = 0;
    uint32_t scoped_call_count = 0;
    uint32_t scoped_non_wds_count = 0;
    uint32_t wds_scopes_seen_mask = 0;
    uint8_t last_nas_bound_sub = 0xFFu;
    uint32_t nas_bind_calls = 0;
    uint8_t last_reg_action = 0;
    uint16_t last_reg_mcc = 0;
    uint16_t last_reg_mnc = 0;
    uint8_t last_reg_rat = 0;
    uint32_t last_wds_bound_sub[32] = {};
    bool slot1_active_dsds = false;
    bool fail_slots_status = false;
    uint32_t fail_slots_status_after_calls = 0;  // if >0, fail GetSlotsStatus once slots_status_calls >= threshold
    uint32_t slots_status_calls = 0;
    bool malformed_slots_status = false;
    bool fail_wds_get_profile = false;
    bool fail_nas_bind = false;
    bool fail_wds_bind = false;
    bool fail_dds_switch = false;
    bool fail_second_uim_switch = false;
    uint32_t current_dds = 1u;  // 1=Primary, 2=Secondary
    uint32_t dds_switch_calls = 0;
    uint32_t uim_switch_calls = 0;
    uint8_t last_pin_gw_sess = 0xFFu;

    void SleepMs(uint32_t) noexcept override { ++sleep_calls; }

    bool Call(uint32_t service_id, uint16_t msg_id, const uint8_t* req, size_t req_len,
              uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept override {
        ++direct_call_count;
        return DispatchQmi(service_id, 0u, msg_id, req, req_len, resp, resp_cap, resp_len, timeout_ms);
    }

    bool CallScoped(uint32_t service_id, uint8_t scope_id, uint16_t msg_id, const uint8_t* req, size_t req_len,
                    uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept override {
        ++scoped_call_count;
        if (service_id != qmi::svc::kWds) ++scoped_non_wds_count;
        else if (scope_id < 32u) wds_scopes_seen_mask |= (1u << scope_id);
        return DispatchQmi(service_id, scope_id, msg_id, req, req_len, resp, resp_cap, resp_len, timeout_ms);
    }

    bool CallWms(uint16_t msg_id, const uint8_t* req, size_t req_len,
                 uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept override {
        ++wms_call_count;
        return DispatchQmi(qmi::svc::kWms, 0u, msg_id, req, req_len, resp, resp_cap, resp_len, timeout_ms);
    }

    bool PopWmsIndication(uint8_t* out, size_t out_cap, size_t& out_len) noexcept override {
        out_len = 0u;
        if (wms_ind_queue.empty()) return false;
        const auto& front = wms_ind_queue.front();
        if (front.size() > out_cap) return false;
        std::memcpy(out, front.data(), front.size());
        out_len = front.size();
        wms_ind_queue.erase(wms_ind_queue.begin());
        return true;
    }

    bool DispatchQmi(uint32_t service_id, uint8_t scope_id, uint16_t msg_id, const uint8_t* req, size_t req_len,
                     uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept {
        resp_len = 0;
        if (fail_all) return false;
        active_scope = scope_id & 31u;
        if (service_id == qmi::svc::kWds && msg_id == qmi::msg::kWdsStartNetworkInterface) {
            last_wds_start_timeout_ms = timeout_ms;
        }
        calls.push_back({service_id, msg_id, std::vector<uint8_t>(req, req + req_len)});

        qmi::MessageView rmv{};
        if (!qmi::ParseMessage(qmi::ByteSpan(req, req_len), rmv)) return false;
        const uint16_t txn = rmv.header.txn_id;

        std::vector<uint8_t> out;
        if (service_id == qmi::svc::kDms) {
            out = HandleDms(msg_id, txn, rmv);
        } else if (service_id == qmi::svc::kUim) {
            out = HandleUim(msg_id, txn, rmv);
        } else if (service_id == qmi::svc::kNas) {
            out = HandleNas(msg_id, txn, rmv);
        } else if (service_id == qmi::svc::kWms) {
            out = HandleWms(msg_id, txn, rmv);
        } else if (service_id == qmi::svc::kDsd) {
            out = HandleDsd(msg_id, txn, rmv);
        } else if (service_id == qmi::svc::kWds) {
            out = HandleWds(msg_id, txn, rmv);
        } else if (service_id == qmi::svc::kWda || service_id == qmi::svc::kDpm) {
            if (reject_dpm_wda) {
                out = qmi::MessageBuilder(qmi::kFlagResponse, txn, msg_id).AddFailure(qmi::err::kNotSupported).Finish();
            } else {
                out = qmi::MessageBuilder(qmi::kFlagResponse, txn, msg_id).AddSuccess().Finish();
            }
        } else {
            return false;
        }
        if (out.empty() || out.size() > resp_cap) return false;
        std::memcpy(resp, out.data(), out.size());
        resp_len = out.size();
        return true;
    }

private:
    std::vector<uint8_t> HandleDms(uint16_t msg_id, uint16_t txn, const qmi::MessageView& req) {
        qmi::MessageBuilder b(qmi::kFlagResponse, txn, msg_id);
        if (msg_id == qmi::msg::kDmsGetIds) {
            return b.AddSuccess().AddString(0x11, "354987654321098").Finish();
        }
        if (msg_id == qmi::msg::kDmsGetSwVersion) {
            return b.AddSuccess().AddString(0x01, "MPSS.HI.4.3.3-00781").Finish();
        }
        if (msg_id == qmi::msg::kDmsGetRev) {
            return b.AddSuccess().AddString(0x01, "MPSS.HI.4.3.3").Finish();
        }
        if (msg_id == qmi::msg::kDmsGetMsisdn) {
            return b.AddSuccess().AddString(0x01, "+819012345678").Finish();
        }
        if (msg_id == qmi::msg::kDmsGetOperatingMode) {
            return b.AddSuccess().AddU8(0x01, op_mode).Finish();
        }
        if (msg_id == qmi::msg::kDmsSetOperatingMode) {
            ++dms_set_op_calls;
            if (reject_set_op_mode) return b.AddFailure(qmi::err::kInvalidOperation).Finish();
            const auto* t = req.FindTlv(0x01);
            uint8_t next_mode = 0xFF;
            if (!t || !t->AsU8(next_mode)) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            if (fail_set_op_mode_to_online && next_mode == 0u) {
                return b.AddFailure(qmi::err::kInvalidOperation).Finish();
            }
            op_mode = next_mode;
            return b.AddSuccess().Finish();
        }
        return b.AddFailure(qmi::err::kNotSupported).Finish();
    }

    std::vector<uint8_t> HandleUim(uint16_t msg_id, uint16_t txn, const qmi::MessageView& req) {
        qmi::MessageBuilder b(qmi::kFlagResponse, txn, msg_id);
        if (msg_id == qmi::msg::kUimGetCardStatus) {
            if (truncate_uim) {
                const uint8_t bad[4] = {0, 0, 0, 0};
                return b.AddSuccess().AddTlv(0x10, bad, sizeof(bad)).Finish();
            }
            // 1 card with 1 USIM app (AID len 5).
            std::vector<uint8_t> cs;
            cs.push_back(0); cs.push_back(0);         // index_gw_pri = (card 0, app 0)
            cs.push_back(0xFF); cs.push_back(0xFF);   // index_1x_pri
            cs.push_back(0xFF); cs.push_back(0xFF);   // index_gw_sec
            cs.push_back(0xFF); cs.push_back(0xFF);   // index_1x_sec
            cs.push_back(two_cards_sm7325 ? 2 : 1);   // num_cards
            cs.push_back(card_state);
            cs.push_back(0); cs.push_back(0); cs.push_back(0); cs.push_back(0);
            cs.push_back(1);                          // num_apps = 1
            cs.push_back(2);                          // USIM
            cs.push_back(app_state);
            cs.push_back(0); cs.push_back(0); cs.push_back(0); cs.push_back(0);
            cs.push_back(5);                          // aid_len
            cs.push_back(0xA0); cs.push_back(0x00); cs.push_back(0x00); cs.push_back(0x00); cs.push_back(0x87);
            cs.push_back(0);                          // upin_replaces_pin1
            cs.push_back(app_state == 2 ? 1 : 0);     // pin1_state
            cs.push_back(pin1_retries);
            cs.push_back(puk1_retries);
            cs.push_back(0); cs.push_back(3); cs.push_back(10);
            if (two_cards_sm7325) {
                // Card[1]: ABSENT(0), apps=0
                cs.push_back(0);
                cs.push_back(0); cs.push_back(0); cs.push_back(0); cs.push_back(0);
                cs.push_back(0);
            }
            return b.AddSuccess().AddTlv(0x10, cs).Finish();
        }
        if (msg_id == qmi::msg::kUimReadTransparent) {
            const auto* sess = req.FindTlv(0x01);
            const auto* fid = req.FindTlv(0x02);
            if (!fid || fid->length < 2) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const uint16_t file_id = qmi::LoadU16(fid->data);
            if (file_id == 0x2FE2u && iccid_fail_slot_sess && sess && sess->length >= 1 && sess->data[0] == 6u) {
                return b.AddFailure(qmi::err::kNotSupported).Finish();
            }
            std::vector<uint8_t> content;
            if (file_id == 0x2FE2u) {
                // ICCID "8981102345678901234" in swapped BCD
                content = {0x98, 0x18, 0x01, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0xF4};
            } else if (file_id == 0x6F07u) {
                // EF_IMSI "440101234567890" (len=8, first='4', parity=9)
                content = {0x08, 0x49, 0x04, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09};
            } else {
                return b.AddFailure(qmi::err::kNoEntry).Finish();
            }
            std::vector<uint8_t> rr(2 + content.size());
            qmi::StoreU16(rr.data(), static_cast<uint16_t>(content.size()));
            std::memcpy(rr.data() + 2, content.data(), content.size());
            const uint8_t cr[2] = {0x90, 0x00};
            return b.AddSuccess().AddTlv(0x10, cr, 2).AddTlv(0x11, rr).Finish();
        }
        if (msg_id == qmi::msg::kUimGetSlotsStatus) {
            ++slots_status_calls;
            if (fail_slots_status ||
                (fail_slots_status_after_calls > 0u && slots_status_calls > fail_slots_status_after_calls)) {
                return b.AddFailure(qmi::err::kInternal).Finish();
            }
            if (malformed_slots_status) {
                std::vector<uint8_t> bad = {2, 2, 0, 0};  // Truncated TLV 0x10
                return b.AddSuccess().AddTlv(0x10, bad).Finish();
            }
            // 2 physical slots (real SM7325 QMI uint32 card_status + uint32 slot_status + u8 logical + u8 iccid_len):
            const uint8_t s0_act  = (slot1_active_dsds || active_phys_slot == 1u) ? 1u : 0u;
            const uint8_t s0_log  = s0_act ? 1u : 0u;
            const uint8_t s1_card = (slot1_active_dsds || active_phys_slot == 2u) ? 2u : 1u;
            const uint8_t s1_act  = (slot1_active_dsds || active_phys_slot == 2u) ? 1u : 0u;
            const uint8_t s1_log  = slot1_active_dsds ? 2u : ((active_phys_slot == 2u) ? 1u : 0u);
            std::vector<uint8_t> st = {
                2,
                2, 0, 0, 0,  s0_act, 0, 0, 0,  s0_log, 0,
                s1_card, 0, 0, 0,  s1_act, 0, 0, 0,  s1_log, 0
            };
            return b.AddSuccess().AddTlv(0x10, st).Finish();
        }
        if (msg_id == qmi::msg::kUimSwitchSlot) {
            const auto* ls = req.FindTlv(0x01);
            const auto* ps = req.FindTlv(0x02);
            uint8_t log_slot = 0;
            uint32_t phys = 0;
            if (!ls || !ls->AsU8(log_slot) || log_slot < 1 ||
                !ps || !ps->AsU32(phys) || phys < 1 || phys > 2) {
                return b.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            if (fail_second_uim_switch && uim_switch_calls >= 1u) {
                ++uim_switch_calls;
                return b.AddFailure(qmi::err::kInternal).Finish();
            }
            active_phys_slot = static_cast<uint8_t>(phys);
            ++uim_switch_calls;
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kUimVerifyPin) {
            if (const auto* s = req.FindTlv(0x01); s && s->length >= 1) last_pin_gw_sess = s->data[0];
            const auto* info = req.FindTlv(0x02);
            if (!info || info->length < 2) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const std::string pin(reinterpret_cast<const char*>(info->data + 2), info->data[1]);
            if (pin == "1234") {
                app_state = 7;
                pin1_retries = 3;
                return b.AddSuccess().Finish();
            }
            if (pin1_retries > 0) --pin1_retries;
            return b.AddFailure(qmi::err::kAccessDenied).Finish();
        }
        if (msg_id == mm::qmi_k::kUimUnblockPin) {
            const auto* info = req.FindTlv(0x02);
            if (!info || info->length < 3) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const uint8_t puk_len = info->data[1];
            if (info->length < 3 + puk_len) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const std::string puk(reinterpret_cast<const char*>(info->data + 2), puk_len);
            if (puk == "12345678") {
                app_state = 7;
                pin1_retries = 3;
                puk1_retries = 10;
                return b.AddSuccess().Finish();
            }
            return b.AddFailure(qmi::err::kAccessDenied).Finish();
        }
        return b.AddFailure(qmi::err::kNotSupported).Finish();
    }

    std::vector<uint8_t> HandleNas(uint16_t msg_id, uint16_t txn, const qmi::MessageView& req) {
        qmi::MessageBuilder b(qmi::kFlagResponse, txn, msg_id);
        if (msg_id == qmi::msg::kNasBindSubscription) {
            if (fail_nas_bind) return b.AddFailure(qmi::err::kInternal).Finish();
            const auto* st = req.FindTlv(0x01);
            uint8_t sv = 0xFFu;
            if (!st || !st->AsU8(sv) || sv > 2u) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            last_nas_bound_sub = sv;
            ++nas_bind_calls;
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kNasNetworkScan) {
            // 2 visible 3GPP networks: 440-20 SoftBank (Current+Home), 440-51 KDDI (Available)
            std::vector<uint8_t> t10;
            t10.push_back(2); t10.push_back(0);  // count = 2
            auto push_net = [&](uint16_t mcc, uint16_t mnc, uint8_t st, const char* nm) {
                t10.push_back(static_cast<uint8_t>(mcc & 0xFF)); t10.push_back(static_cast<uint8_t>(mcc >> 8));
                t10.push_back(static_cast<uint8_t>(mnc & 0xFF)); t10.push_back(static_cast<uint8_t>(mnc >> 8));
                t10.push_back(st);
                const uint8_t n = static_cast<uint8_t>(std::strlen(nm));
                t10.push_back(n);
                t10.insert(t10.end(), nm, nm + n);
            };
            push_net(440, 20, 0x06, "SoftBank");  // Current(2) | Home(1<<2)
            push_net(440, 51, 0x01, "KDDI");      // Available(1)
            return b.AddSuccess().AddTlv(0x10, t10).Finish();
        }
        if (msg_id == qmi::msg::kNasInitiateNetworkRegister) {
            const auto* act = req.FindTlv(0x01);
            if (!act || !act->AsU8(last_reg_action)) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            if (last_reg_action == 2u) {
                const auto* man = req.FindTlv(0x10);
                if (!man || man->length < 5u) return b.AddFailure(qmi::err::kInvalidArg).Finish();
                last_reg_mcc = qmi::LoadU16(man->data + 0);
                last_reg_mnc = qmi::LoadU16(man->data + 2);
                last_reg_rat = man->data[4];
            }
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kNasGetHomeNetwork) {
            const std::string& name = home_net_name;
            std::vector<uint8_t> hn(5 + name.size());
            qmi::StoreU16(hn.data(), 440);
            qmi::StoreU16(hn.data() + 2, 10);
            hn[4] = static_cast<uint8_t>(name.size());
            std::memcpy(hn.data() + 5, name.data(), name.size());
            const uint8_t pcs[3] = {0, 0, 0};  // 2-digit MNC
            return b.AddSuccess().AddTlv(0x01, hn).AddTlv(0x11, pcs, 3).Finish();
        }
        if (msg_id == qmi::msg::kNasGetServingSystem) {
            if (truncate_nas_ss) {
                const uint8_t bad[2] = {1, 1};
                return b.AddSuccess().AddTlv(0x01, bad, 2).Finish();
            }
            const std::vector<uint8_t> ss = {reg_state, 1, 1, 2, 1, radio_if};
            const std::string name = "NTT DOCOMO";
            std::vector<uint8_t> plmn(5 + name.size());
            qmi::StoreU16(plmn.data(), 440);
            qmi::StoreU16(plmn.data() + 2, 10);
            plmn[4] = static_cast<uint8_t>(name.size());
            std::memcpy(plmn.data() + 5, name.data(), name.size());
            return b.AddSuccess().AddTlv(0x01, ss).AddU8(0x10, roaming_ind).AddTlv(0x12, plmn).Finish();
        }
        if (msg_id == qmi::msg::kNasGetSysInfo) {
            if (!include_sys_info) return b.AddFailure(qmi::err::kNotSupported).Finish();
            b.AddSuccess();
            if (sys_info_nr5g_srv != 0) {
                const uint8_t nr[3] = {sys_info_nr5g_srv, sys_info_nr5g_srv, 0};
                b.AddTlv(0x4A, nr, sizeof(nr));
            }
            b.AddU8(0x4E, sys_info_endc);
            b.AddU8(0x4F, sys_info_dcnr);
            return b.Finish();
        }
        if (msg_id == qmi::msg::kNasGetSignalInfo) {
            b.AddSuccess();
            if (has_signal) {
                if (include_gsm_sig) {
                    b.AddU8(0x11, static_cast<uint8_t>(gsm_hdr_bogus));
                    b.AddU8(0x12, static_cast<uint8_t>(gsm_rssi));
                }
                if (has_lte_sig) {
                    uint8_t lte[6];
                    lte[0] = static_cast<uint8_t>(int8_t(-65));
                    lte[1] = static_cast<uint8_t>(int8_t(-10));
                    qmi::StoreU16(lte + 2, static_cast<uint16_t>(lte_rsrp));
                    qmi::StoreU16(lte + 4, static_cast<uint16_t>(lte_snr_tenth_db));
                    b.AddTlv(0x14, lte, sizeof(lte));
                }
                if (include_nr_sig) {
                    uint8_t nr[4];
                    qmi::StoreU16(nr, static_cast<uint16_t>(nr_rsrp));
                    qmi::StoreU16(nr + 2, static_cast<uint16_t>(nr_snr_tenth_db));
                    b.AddTlv(0x17, nr, sizeof(nr));
                }
            }
            return b.Finish();
        }
        return b.AddFailure(qmi::err::kNotSupported).Finish();
    }

    std::vector<uint8_t> HandleWms(uint16_t msg_id, uint16_t txn, const qmi::MessageView& req) {
        qmi::MessageBuilder b(qmi::kFlagResponse, txn, msg_id);
        if (msg_id == qmi::msg::kWmsBindSubscription) {
            uint8_t sub = 0;
            if (const auto* t = req.FindTlv(0x01); t && t->AsU8(sub)) wms_last_bound_sub = sub;
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWmsSetPrimaryClient) {
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWmsSetRoutes) {
            const auto* t = req.FindTlv(0x01);
            if (!t || t->length < 2) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const uint16_t cnt = qmi::LoadU16(t->data);
            if (wms_reject_multi_route && cnt > 1) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWmsSetEventReport) {
            ++wms_init_count;
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWmsGetStoreMaxSize) {
            uint8_t st = 0;
            if (const auto* t = req.FindTlv(0x01); !t || !t->AsU8(st)) {
                return b.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            if (st == 0u) {
                if (wms_fail_uim_store) return b.AddFailure(qmi::err::kInternal).Finish();
                return b.AddSuccess().AddU32(0x01, wms_uim_max).AddU32(0x10, wms_uim_free).Finish();
            }
            return b.AddSuccess().AddU32(0x01, wms_nv_max).AddU32(0x10, wms_nv_free).Finish();
        }
        if (msg_id == qmi::msg::kWmsGetSmscAddress) {
            std::vector<uint8_t> tlv(4 + wms_smsc_digits.size(), 0);
            std::memcpy(tlv.data(), wms_smsc_type.data(), wms_smsc_type.size() < 3 ? wms_smsc_type.size() : 3);
            tlv[3] = static_cast<uint8_t>(wms_smsc_digits.size());
            if (!wms_smsc_digits.empty()) {
                std::memcpy(tlv.data() + 4, wms_smsc_digits.data(), wms_smsc_digits.size());
            }
            return b.AddSuccess().AddTlv(0x01, tlv).Finish();
        }
        if (msg_id == qmi::msg::kWmsSetSmscAddress) {
            const auto* d = req.FindTlv(0x01);
            if (!d || d->length == 0) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            wms_smsc_digits.assign(reinterpret_cast<const char*>(d->data), d->length);
            if (const auto* tp = req.FindTlv(0x10); tp && tp->length >= 3) {
                wms_smsc_type.assign(reinterpret_cast<const char*>(tp->data), 3);
            }
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWmsListMessages) {
            uint8_t st = 0;
            if (const auto* t = req.FindTlv(0x01); !t || !t->AsU8(st)) {
                return b.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            bool filter_tag = false;
            uint8_t want_tag = 0;
            if (const auto* t = req.FindTlv(0x10); t && t->AsU8(want_tag)) filter_tag = true;

            std::vector<MockSms> matches;
            for (const auto& m : wms_msgs) {
                if (m.storage == st && (!filter_tag || m.tag == want_tag)) matches.push_back(m);
            }
            std::vector<uint8_t> buf(4 + matches.size() * 5, 0);
            qmi::StoreU32(buf.data(), static_cast<uint32_t>(matches.size()));  // u32 LE count!
            for (size_t i = 0; i < matches.size(); ++i) {
                qmi::StoreU32(buf.data() + 4 + i * 5, matches[i].mem_idx);
                buf[4 + i * 5 + 4] = matches[i].tag;
            }
            return b.AddSuccess().AddTlv(0x01, buf).Finish();
        }
        if (msg_id == qmi::msg::kWmsRawRead) {
            const auto* t = req.FindTlv(0x01);
            if (!t || t->length != 5) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const uint8_t st = t->data[0];
            const uint32_t idx = qmi::LoadU32(t->data + 1);
            for (const auto& m : wms_msgs) {
                if (m.storage == st && m.mem_idx == idx) {
                    std::vector<uint8_t> rbuf(4 + m.pdu.size(), 0);
                    rbuf[0] = m.tag;
                    rbuf[1] = m.format;
                    qmi::StoreU16(rbuf.data() + 2, static_cast<uint16_t>(m.pdu.size()));
                    if (!m.pdu.empty()) std::memcpy(rbuf.data() + 4, m.pdu.data(), m.pdu.size());
                    return b.AddSuccess().AddTlv(0x01, rbuf).Finish();
                }
            }
            return b.AddFailure(qmi::err::kNoEntry).Finish();
        }
        if (msg_id == qmi::msg::kWmsRawSend) {
            const auto* t = req.FindTlv(0x01);
            if (!t || t->length < 3 || t->data[0] != 6) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const uint16_t plen = qmi::LoadU16(t->data + 1);
            if (3 + static_cast<size_t>(plen) != t->length) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            wms_last_sent_pdu.assign(t->data + 3, t->data + 3 + plen);
            return b.AddSuccess().AddU16(0x01, wms_next_msg_id++).Finish();
        }
        if (msg_id == qmi::msg::kWmsDelete) {
            uint8_t st = 0;
            if (const auto* t = req.FindTlv(0x01); !t || !t->AsU8(st)) {
                return b.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            uint32_t del_idx = 0;
            uint8_t del_tag = 0;
            if (const auto* ti = req.FindTlv(0x10); ti && ti->AsU32(del_idx)) {
                for (auto it = wms_msgs.begin(); it != wms_msgs.end(); ++it) {
                    if (it->storage == st && it->mem_idx == del_idx) {
                        wms_msgs.erase(it);
                        return b.AddSuccess().Finish();
                    }
                }
                return b.AddFailure(qmi::err::kNoEntry).Finish();
            }
            if (const auto* tt = req.FindTlv(0x11); tt && tt->AsU8(del_tag)) {
                std::vector<MockSms> keep;
                for (const auto& m : wms_msgs) {
                    if (!(m.storage == st && m.tag == del_tag)) keep.push_back(m);
                }
                wms_msgs.swap(keep);
                return b.AddSuccess().Finish();
            }
            std::vector<MockSms> keep;
            for (const auto& m : wms_msgs) {
                if (m.storage != st) keep.push_back(m);
            }
            wms_msgs.swap(keep);
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWmsSendAck) {
            const auto* t = req.FindTlv(0x01);
            if (!t || t->length != 6) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            wms_last_ack_txn = qmi::LoadU32(t->data);
            wms_last_ack_proto = t->data[4];
            wms_last_ack_ok = t->data[5];
            ++wms_ack_count;
            return b.AddSuccess().Finish();
        }
        return b.AddFailure(qmi::err::kNotSupported).Finish();
    }

    std::vector<uint8_t> HandleDsd(uint16_t msg_id, uint16_t txn, const qmi::MessageView& req) {
        qmi::MessageBuilder b(qmi::kFlagResponse, txn, msg_id);
        if (msg_id == mm::qmi_k::kDsdGetSystemStatus) {
            uint8_t d[17] = {};
            d[0] = 1;
            qmi::StoreU32(d + 1, 0);        // technology = 3GPP
            qmi::StoreU32(d + 5, 0x0800u);  // RAT = LTE/NR
            qmi::StoreU64(d + 9, dsd_so_mask);
            return b.AddSuccess().AddTlv(0x10, d, sizeof(d)).Finish();
        }
        if (msg_id == mm::qmi_k::kDsdGetCurrentDds) {
            return b.AddSuccess().AddU32(0x10, current_dds).AddU32(0x11, 0u).Finish();
        }
        if (msg_id == mm::qmi_k::kDsdSwitchDds) {
            if (fail_dds_switch) return b.AddFailure(qmi::err::kInternal).Finish();
            const auto* s = req.FindTlv(0x01);
            uint32_t sub = 0;
            if (!s || !s->AsU32(sub) || (sub != 1u && sub != 2u)) {
                return b.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            current_dds = sub;
            ++dds_switch_calls;
            return b.AddSuccess().Finish();
        }
        return b.AddFailure(qmi::err::kNotSupported).Finish();
    }

    std::vector<uint8_t> HandleWds(uint16_t msg_id, uint16_t txn, const qmi::MessageView& req) {
        qmi::MessageBuilder b(qmi::kFlagResponse, txn, msg_id);
        if (msg_id == qmi::msg::kWdsBindSubscription) {
            if (fail_wds_bind) return b.AddFailure(qmi::err::kInternal).Finish();
            const auto* st = req.FindTlv(0x01);
            uint32_t sv = 0;
            if (!st || !st->AsU32(sv) || sv < 1u || sv > 3u) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            last_wds_bound_sub[active_scope] = sv;
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWdsBindMuxDataPort) {
            const auto* mx = req.FindTlv(0x11);
            if (!mx || !mx->AsU8(last_bound_mux)) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWdsSetClientIpFamilyPref) {
            const auto* fam = req.FindTlv(0x01);
            uint8_t fv = 0;
            if (!fam || !fam->AsU8(fv) || (fv != 4u && fv != 6u)) {
                return b.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            scope_ip_family[active_scope] = fv;
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWdsStartNetworkInterface) {
            return b.AddSuccess().AddU32(0x01, next_handle++).Finish();
        }
        if (msg_id == qmi::msg::kWdsStopNetworkInterface) {
            const auto* h = req.FindTlv(0x01);
            uint32_t hv = 0;
            if (h && h->AsU32(hv) && stopped_count < 4) stopped_handles[stopped_count++] = hv;
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWdsGetProfileSettings) {
            if (fail_wds_get_profile) return b.AddFailure(qmi::err::kInternal).Finish();
            b.AddSuccess();
            b.AddString(0x10, "prof1", false);
            b.AddU8(0x11, prof1_pdp);
            b.AddString(0x14, prof1_apn, false);
            b.AddString(0x1B, prof1_user, false);
            b.AddString(0x1C, prof1_pass, false);
            b.AddU8(0x1D, prof1_auth);
            return b.Finish();
        }
        if (msg_id == qmi::msg::kWdsModifyProfileSettings) {
            const auto* id = req.FindTlv(0x01);
            if (!id || id->length != 2 || id->data[0] != 0 || id->data[1] != 1) {
                return b.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            if (const auto* t = req.FindTlv(0x11)) t->AsU8(prof1_pdp);
            if (const auto* t = req.FindTlv(0x14)) prof1_apn = t->AsString();
            if (const auto* t = req.FindTlv(0x1B)) prof1_user = t->AsString();
            if (const auto* t = req.FindTlv(0x1C)) prof1_pass = t->AsString();
            if (const auto* t = req.FindTlv(0x1D)) t->AsU8(prof1_auth);
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWdsSetLteAttachPdnList) {
            const auto* t = req.FindTlv(0x01);
            if (!t || t->length < 1) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            const uint8_t n = t->data[0];
            if (t->length < 1 + static_cast<size_t>(n) * 2u) return b.AddFailure(qmi::err::kInvalidArg).Finish();
            attach_pdn_list.clear();
            for (uint8_t i = 0; i < n; ++i) attach_pdn_list.push_back(qmi::LoadU16(t->data + 1 + i * 2u));
            return b.AddSuccess().Finish();
        }
        if (msg_id == qmi::msg::kWdsGetLteAttachPdnList) {
            std::vector<uint8_t> buf(1 + attach_pdn_list.size() * 2u, 0);
            buf[0] = static_cast<uint8_t>(attach_pdn_list.size());
            for (size_t i = 0; i < attach_pdn_list.size(); ++i) {
                qmi::StoreU16(buf.data() + 1 + i * 2u, attach_pdn_list[i]);
            }
            return b.AddSuccess().AddTlv(0x10, buf).Finish();
        }
        if (msg_id == qmi::msg::kWdsGetRuntimeSettings) {
            if (truncate_wds_rt) {
                const uint8_t bad[2] = {1, 2};
                return b.AddSuccess().AddTlv(0x1E, bad, 2).Finish();
            }
            b.AddSuccess();
            if (scope_ip_family[active_scope] != 6u) {
                b.AddU32(0x1E, 0x0A141E28u);  // 10.20.30.40
                b.AddU32(0x21, 0xFFFFFF00u);  // /24
                b.AddU32(0x20, 0x0A141E01u);  // 10.20.30.1
                b.AddU32(0x15, 0x08080808u);  // 8.8.8.8
                b.AddU32(0x16, 0x01010101u);  // 1.1.1.1
                b.AddU32(0x29, 1428u);
            } else {
                const uint8_t v6a[17] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 64};
                const uint8_t v6gw[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
                const uint8_t v6d1[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88};
                b.AddTlv(0x25, v6a, sizeof(v6a));
                b.AddTlv(0x26, v6gw, sizeof(v6gw));
                b.AddTlv(0x27, v6d1, sizeof(v6d1));
                b.AddU32(0x29, 1420u);
            }
            return b.Finish();
        }
        return b.AddFailure(qmi::err::kNotSupported).Finish();
    }
};

std::vector<uint8_t> SendCmd(mm::MbimQmiEngine& eng, uint32_t txn, const mbim::Uuid& uuid, uint32_t cid,
                             uint32_t ctype, const std::vector<uint8_t>& info) {
    auto req = mbim::EncodeCommandMsg(txn, uuid, cid, ctype, info);
    std::vector<uint8_t> out(4096, 0);
    size_t out_len = 0;
    CHECK(eng.HandleMessage(req.data(), req.size(), out.data(), out.size(), out_len));
    out.resize(out_len);
    return out;
}

std::string ReadUtf16Field(const uint8_t* info, size_t info_len, size_t ol_pos) {
    const uint32_t off = qmi::LoadU32(info + ol_pos);
    const uint32_t sz = qmi::LoadU32(info + ol_pos + 4);
    CHECK(mbim::ValidateOffsetSize(info_len, off, sz));
    std::string out;
    CHECK(mbim::ReadUtf16LeAsAscii(info, info_len, off, sz, out));
    return out;
}

}  // namespace

EPI_TEST(FullWwanSvcBringupSequence) {
    MockQmi mock;
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);

    bool cb_seen = false;
    bool cb_active = false;
    uint32_t cb_sid = 99;
    struct CbCtx {
        bool* seen;
        bool* active;
        uint32_t* sid;
    } cb_ctx{&cb_seen, &cb_active, &cb_sid};
    eng.SetSessionCallback([](void* p, uint32_t sid, bool act, uint64_t, uint64_t, uint32_t) noexcept {
        auto* c = static_cast<CbCtx*>(p);
        *c->seen = true;
        *c->active = act;
        *c->sid = sid;
    }, &cb_ctx);

    // Commands before OPEN must return MBIM_FUNCTION_ERROR (kNotOpened).
    {
        auto req = mbim::EncodeCommandMsg(1, mbim::kUuidBasicConnect, mm::cid::kDeviceCaps, mbim::kCommandTypeQuery, {});
        uint8_t resp[256];
        size_t rlen = 0;
        CHECK(eng.HandleMessage(req.data(), req.size(), resp, sizeof(resp), rlen));
        CHECK_EQ(qmi::LoadU32(resp), mbim::msg_type::kFunctionError);
        CHECK_EQ(qmi::LoadU32(resp + 12), mm::error_code::kNotOpened);
    }

    // 1. OPEN
    {
        auto open = mbim::EncodeOpenMsg(1, 4096);
        uint8_t resp[64];
        size_t rlen = 0;
        CHECK(eng.HandleMessage(open.data(), open.size(), resp, sizeof(resp), rlen));
        CHECK_EQ(rlen, mm::kOpenDoneSize);
        CHECK_EQ(qmi::LoadU32(resp), mbim::msg_type::kOpenDone);
        CHECK_EQ(qmi::LoadU32(resp + 12), mbim::status::kSuccess);
        CHECK(eng.IsOpened());
    }

    // 2. DEVICE_SERVICES
    {
        auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kDeviceServices, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 4u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 0u);  // MaxDssSessions
        const uint32_t expected_counts[4] = {13u, 5u, 5u, 2u};
        for (uint32_t i = 0; i < 4; ++i) {
            const uint32_t off = qmi::LoadU32(dv.info_buf + 8 + i * 8);
            const uint32_t sz = qmi::LoadU32(dv.info_buf + 12 + i * 8);
            CHECK(mbim::ValidateOffsetSize(dv.info_len, off, sz));
            CHECK_EQ(off % 4, 0u);
            CHECK_EQ(sz, 28u + expected_counts[i] * 4u);
            CHECK_EQ(qmi::LoadU32(dv.info_buf + off + 16), 0u);  // DssPayload
            CHECK_EQ(qmi::LoadU32(dv.info_buf + off + 20), 0u);  // MaxDssInstances
            CHECK_EQ(qmi::LoadU32(dv.info_buf + off + 24), expected_counts[i]);  // CidCount
        }
        CHECK(std::memcmp(dv.info_buf + qmi::LoadU32(dv.info_buf + 8), mm::kUuidBasicConnect, 16) == 0);
        CHECK(std::memcmp(dv.info_buf + qmi::LoadU32(dv.info_buf + 16), mm::kUuidSms, 16) == 0);
        CHECK(std::memcmp(dv.info_buf + qmi::LoadU32(dv.info_buf + 24), mm::kUuidMsBasicConnectExt, 16) == 0);
        CHECK(std::memcmp(dv.info_buf + qmi::LoadU32(dv.info_buf + 32), mm::kUuidMsLteAttachContext, 16) == 0);
    }

    // 3. MS_VERSION negotiation (host offers 3.0, engine caps to configured 2.0)
    {
        std::vector<uint8_t> ver(4);
        qmi::StoreU16(ver.data(), 0x0100u);
        qmi::StoreU16(ver.data() + 2, 0x0300u);
        auto resp = SendCmd(eng, 3, mbim::kUuidMsBasicConnectExt, mm::cid::kMsVersion, mbim::kCommandTypeSet, ver);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU16(dv.info_buf), 0x0100u);
        CHECK_EQ(qmi::LoadU16(dv.info_buf + 2), 0x0200u);
        CHECK_EQ(eng.NegotiatedExVersion(), 0x0200u);
    }

    // 4. DEVICE_CAPS (cross-decoded with existing mbim_wire.hxx!)
    {
        auto resp = SendCmd(eng, 4, mbim::kUuidBasicConnect, mbim::cid::kDeviceCaps, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        mbim::DeviceCapsInfo caps{};
        CHECK(mbim::DecodeDeviceCapsInfo(dv.info_buf, dv.info_len, caps));
        CHECK_EQ(caps.device_id, std::string("354987654321098"));
        CHECK_EQ(caps.firmware_info, std::string("MPSS.HI.4.3.3-00781"));
        CHECK_EQ(caps.hardware_info, std::string("SM7325-X53"));
        CHECK_EQ(caps.max_sessions, 11u);
        CHECK((caps.data_class & (mm::data_class::kLte | mm::data_class::k5gNsa | mm::data_class::k5gSa)) ==
              (mm::data_class::kLte | mm::data_class::k5gNsa | mm::data_class::k5gSa));
    }

    // 5. MS_SYS_CAPS & MS_DEVICE_CAPS_V2
    {
        auto sresp = SendCmd(eng, 5, mbim::kUuidMsBasicConnectExt, mm::cid::kMsSysCaps, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 1u);  // 1 executor
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 2u);  // 2 physical slots
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), 1u);  // concurrency 1
        CHECK(qmi::LoadU64(dv.info_buf + 12) != 0ULL);

        auto cresp = SendCmd(eng, 6, mbim::kUuidMsBasicConnectExt, mm::cid::kMsDeviceCapsV2, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(cresp.data(), cresp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 64), 0u);  // ExecutorIndex = 0
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 40), std::string("354987654321098"));
    }

    // 6. SUBSCRIBER_READY_STATUS (cross-decoded with existing mbim_wire.hxx!)
    {
        auto resp = SendCmd(eng, 7, mbim::kUuidBasicConnect, mm::cid::kSubscriberReadyStatus, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        mbim::SubscriberReadyInfo sub{};
        CHECK(mbim::DecodeSubscriberReadyInfo(dv.info_buf, dv.info_len, sub));
        CHECK_EQ(sub.ready_state, mm::ready_state::kInitialized);
        CHECK_EQ(sub.subscriber_id, std::string("440101234567890"));
        CHECK_EQ(sub.sim_iccid, std::string("8981102345678901234"));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 24), 1u);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 28), std::string("+819012345678"));
    }

    // 7. RADIO_STATE: DMS=OFFLINE(3) -> graceful Hw=1, Sw=0! Then Set On -> ONLINE(0) -> Hw=1, Sw=1!
    {
        mock.op_mode = 3;  // OFFLINE
        auto resp = SendCmd(eng, 8, mbim::kUuidBasicConnect, mm::cid::kRadioState, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        mbim::RadioState rs{};
        CHECK(mbim::DecodeRadioState(dv.info_buf, dv.info_len, rs));
        CHECK_EQ(rs.hw_radio_state, 1u);
        CHECK_EQ(rs.sw_radio_state, 0u);

        mock.op_mode = 1;  // LPM
        resp = SendCmd(eng, 9, mbim::kUuidBasicConnect, mm::cid::kRadioState, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK(mbim::DecodeRadioState(dv.info_buf, dv.info_len, rs));
        CHECK_EQ(rs.hw_radio_state, 1u);
        CHECK_EQ(rs.sw_radio_state, 0u);

        std::vector<uint8_t> set_on(4);
        qmi::StoreU32(set_on.data(), 1u);
        resp = SendCmd(eng, 10, mbim::kUuidBasicConnect, mm::cid::kRadioState, mbim::kCommandTypeSet, set_on);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK(mbim::DecodeRadioState(dv.info_buf, dv.info_len, rs));
        CHECK_EQ(rs.hw_radio_state, 1u);
        CHECK_EQ(rs.sw_radio_state, 1u);
        CHECK_EQ(mock.op_mode, 0u);
    }

    // 8. HOME_PROVIDER
    {
        auto resp = SendCmd(eng, 11, mbim::kUuidBasicConnect, mm::cid::kHomeProvider, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 0), std::string("44010"));
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 12), std::string("NTT DOCOMO"));
    }

    // 9. REGISTER_STATE (MBIMEx 2.0 PreferredDataClasses at offset 48!)
    {
        auto resp = SendCmd(eng, 12, mbim::kUuidBasicConnect, mm::cid::kRegisterState, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::reg_state::kHome);
        CHECK((qmi::LoadU32(dv.info_buf + 12) & mm::data_class::kLte) != 0u);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 20), std::string("44010"));
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 28), std::string("NTT DOCOMO"));
        CHECK((qmi::LoadU32(dv.info_buf + 48) & mm::data_class::k5gSa) != 0u);
    }

    // 10. PACKET_SERVICE (MBIMEx 2.0 = 32 bytes incl. FrequencyRange at +28; NR5G RSRP present -> 5G NSA!)
    {
        auto resp = SendCmd(eng, 13, mbim::kUuidBasicConnect, mm::cid::kPacketService, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(dv.info_len, 32u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::pkt_state::kAttached);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), mm::data_class::k5gNsa);
        CHECK_EQ(qmi::LoadU64(dv.info_buf + 12), 150000000ULL);
        CHECK_EQ(qmi::LoadU64(dv.info_buf + 20), 1500000000ULL);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 28), 1u);  // FrequencyRange = sub-6
    }

    // 11. SIGNAL_STATE (5G NSA active with LTE+NR5G RSRP -> MBIM_RSRP_SNR populated, Rssi = 99!)
    {
        auto resp = SendCmd(eng, 14, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(dv.info_len, 72u);  // 28 + 4 + 2*20
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 99u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 20), 28u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 24), 44u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 28), 2u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 32 + 16), mm::data_class::kLte);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 52 + 16), mm::data_class::k5gNsa);
    }

    // 12. SLOT_INFO_STATUS & DEVICE_SLOT_MAPPINGS
    {
        std::vector<uint8_t> sreq(4);
        qmi::StoreU32(sreq.data(), 0u);
        auto resp = SendCmd(eng, 15, mbim::kUuidMsBasicConnectExt, mm::cid::kMsSlotInfoStatus, mbim::kCommandTypeQuery, sreq);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::slot_state::kActive);

        qmi::StoreU32(sreq.data(), 1u);
        resp = SendCmd(eng, 16, mbim::kUuidMsBasicConnectExt, mm::cid::kMsSlotInfoStatus, mbim::kCommandTypeQuery, sreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::slot_state::kOffEmpty);

        // Switch mapping to slot 1
        std::vector<uint8_t> mreq(16, 0);
        qmi::StoreU32(mreq.data() + 0, 1u);
        qmi::StoreU32(mreq.data() + 4, 12u);
        qmi::StoreU32(mreq.data() + 8, 4u);
        qmi::StoreU32(mreq.data() + 12, 1u);
        resp = SendCmd(eng, 17, mbim::kUuidMsBasicConnectExt, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, mreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(mock.active_phys_slot, 2u);
        CHECK_EQ(eng.ActiveSlot(), 1u);
    }

    // 13. CONNECT (Activate IPv4v6 on SessionId=0 -> mux_id=0x81)
    {
        mbim::InfoBufferBuilder b(60);
        b.PutU32(0, 0u);  // SessionId = 0
        b.PutU32(4, 1u);  // Activate
        b.AppendAsciiAsUtf16Le(8, "spmode.ne.jp");
        b.AppendAsciiAsUtf16Le(16, "");
        b.AppendAsciiAsUtf16Le(24, "");
        b.PutU32(32, 0u);  // no compression
        b.PutU32(36, 0u);  // auth none
        b.PutU32(40, mm::ip_type::kIpv4v6);
        std::vector<uint8_t> req = b.Take();
        std::memcpy(req.data() + 44, mm::kUuidContextInternet, 16);

        auto resp = SendCmd(eng, 18, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, req);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::activation_state::kActivated);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 12), mm::ip_type::kIpv4v6);
        CHECK_EQ(mock.last_bound_mux, uint8_t(0x81));
        CHECK(mock.last_wds_start_timeout_ms >= 5000u);
        CHECK(cb_seen && cb_active && cb_sid == 0u);

        // Verify DPM_OPEN_PORT (0x2F:0x20) and WDA_SET_DATA_FORMAT (0x1A:0x20) ran once BEFORE WDS_BIND_MUX_DATA_PORT
        size_t dpm_idx = SIZE_MAX, wda_idx = SIZE_MAX, bind_idx = SIZE_MAX;
        size_t dpm_cnt = 0, wda_cnt = 0;
        for (size_t i = 0; i < mock.calls.size(); ++i) {
            const auto& c = mock.calls[i];
            if (c.svc == qmi::svc::kDpm && c.msg_id == qmi::msg::kDpmOpenPort) {
                if (dpm_idx == SIZE_MAX) dpm_idx = i;
                ++dpm_cnt;
                qmi::MessageView mv{};
                CHECK(qmi::ParseMessage(qmi::ByteSpan(c.req), mv));
                const auto* hw = mv.FindTlv(0x11);
                CHECK(hw && hw->length == 17 && hw->data[0] == 1u);
                CHECK_EQ(qmi::LoadU32(hw->data + 1), 4u);   // DATA_EP_TYPE_EMBEDDED
                CHECK_EQ(qmi::LoadU32(hw->data + 5), 1u);   // iface_id = 1
                CHECK_EQ(qmi::LoadU32(hw->data + 9), 2u);   // consumer_pipe = ep 2
                CHECK_EQ(qmi::LoadU32(hw->data + 13), 16u); // producer_pipe = ep 16
            } else if (c.svc == qmi::svc::kWda && c.msg_id == qmi::msg::kWdaSetDataFormat) {
                if (wda_idx == SIZE_MAX) wda_idx = i;
                ++wda_cnt;
                qmi::MessageView mv{};
                CHECK(qmi::ParseMessage(qmi::ByteSpan(c.req), mv));
                uint8_t u8v = 0xFF;
                uint32_t u32v = 0;
                CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU8(u8v) && u8v == 0u);
                CHECK(mv.FindTlv(0x11) && mv.FindTlv(0x11)->AsU32(u32v) && u32v == 2u);
                CHECK(mv.FindTlv(0x12) && mv.FindTlv(0x12)->AsU32(u32v) && u32v == 9u);
                CHECK(mv.FindTlv(0x13) && mv.FindTlv(0x13)->AsU32(u32v) && u32v == 9u);
                CHECK(mv.FindTlv(0x15) && mv.FindTlv(0x15)->AsU32(u32v) && u32v == 16u);
                CHECK(mv.FindTlv(0x16) && mv.FindTlv(0x16)->AsU32(u32v) && u32v == 15360u);
                const auto* ep = mv.FindTlv(0x17);
                CHECK(ep && ep->length == 8 && qmi::LoadU32(ep->data) == 4u && qmi::LoadU32(ep->data + 4) == 1u);
                CHECK(mv.FindTlv(0x1B) && mv.FindTlv(0x1B)->AsU32(u32v) && u32v == 1u);
                CHECK(mv.FindTlv(0x1C) && mv.FindTlv(0x1C)->AsU32(u32v) && u32v == 2048u);
            } else if (c.svc == qmi::svc::kWds && c.msg_id == qmi::msg::kWdsBindMuxDataPort) {
                if (bind_idx == SIZE_MAX) bind_idx = i;
                qmi::MessageView mv{};
                CHECK(qmi::ParseMessage(qmi::ByteSpan(c.req), mv));
                const auto* ep = mv.FindTlv(0x10);
                CHECK(ep && ep->length == 8 && qmi::LoadU32(ep->data) == 4u && qmi::LoadU32(ep->data + 4) == 1u);
                uint32_t ct = 0;
                CHECK(mv.FindTlv(0x13) && mv.FindTlv(0x13)->AsU32(ct) && ct == 1u);
            }
        }
        CHECK_EQ(dpm_cnt, size_t(1));
        CHECK_EQ(wda_cnt, size_t(1));
        CHECK(dpm_idx < wda_idx && wda_idx < bind_idx);
    }

    // 14. IP_CONFIGURATION (verify exact IPv4 + IPv6 + GW + DNS + MTU + 4-byte alignment!)
    {
        std::vector<uint8_t> ireq(4, 0);
        auto resp = SendCmd(eng, 19, mbim::kUuidBasicConnect, mm::cid::kIpConfiguration, mbim::kCommandTypeQuery, ireq);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        const uint32_t v4_avail = qmi::LoadU32(dv.info_buf + 4);
        const uint32_t v6_avail = qmi::LoadU32(dv.info_buf + 8);
        CHECK_EQ(v4_avail, 0x0Fu);
        CHECK_EQ(v6_avail, 0x0Fu);

        const uint32_t v4_off = qmi::LoadU32(dv.info_buf + 16);
        CHECK_EQ(v4_off % 4, 0u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + v4_off), 24u);  // prefix /24
        CHECK_EQ(dv.info_buf[v4_off + 4], 10u);
        CHECK_EQ(dv.info_buf[v4_off + 5], 20u);
        CHECK_EQ(dv.info_buf[v4_off + 6], 30u);
        CHECK_EQ(dv.info_buf[v4_off + 7], 40u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 52), 1428u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 56), 1420u);
        const uint32_t v4_gw_off = qmi::LoadU32(dv.info_buf + 28);
        CHECK_EQ(dv.info_buf[v4_gw_off + 3], 1u);
        const uint32_t v4_dns_off = qmi::LoadU32(dv.info_buf + 40);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 36), 2u);
        CHECK_EQ(dv.info_buf[v4_dns_off + 0], 8u);
        CHECK_EQ(dv.info_buf[v4_dns_off + 4], 1u);
    }

    // 15. DISCONNECT (deactivates both v4 & v6 handles!)
    {
        std::vector<uint8_t> dreq(60, 0);
        qmi::StoreU32(dreq.data() + 0, 0u);
        qmi::StoreU32(dreq.data() + 4, 0u);  // Deactivate
        auto resp = SendCmd(eng, 20, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, dreq);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::activation_state::kDeactivated);
        CHECK_EQ(mock.stopped_count, size_t(2));
        CHECK(!cb_active);
    }

    // 16. SMS_CONFIGURATION
    {
        auto resp = SendCmd(eng, 21, mbim::kUuidSms, mm::cid::kSmsConfiguration, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK(dv.info_len >= 24u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 1u);   // Initialized
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 0u);   // PDU format
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), 50u);  // UIM max messages
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 16), std::string("+81903101652"));
    }

    // 17. CLOSE
    {
        auto close = mbim::EncodeCloseMsg(22);
        uint8_t resp[64];
        size_t rlen = 0;
        CHECK(eng.HandleMessage(close.data(), close.size(), resp, sizeof(resp), rlen));
        CHECK_EQ(rlen, mm::kCloseDoneSize);
        CHECK_EQ(qmi::LoadU32(resp), mbim::msg_type::kCloseDone);
        CHECK(!eng.IsOpened());
    }
}

EPI_TEST(PinAndSubscriberStatesAndMbim10Downgrade) {
    MockQmi mock;
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[64];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    // SIM absent
    mock.card_state = 0;
    auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kSubscriberReadyStatus, mbim::kCommandTypeQuery, {});
    mbim::CommandDoneView dv{};
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(qmi::LoadU32(dv.info_buf), mm::ready_state::kSimNotInserted);

    // PIN1 locked -> Verify wrong PIN -> Verify right PIN -> Ready!
    mock.card_state = 1;
    mock.app_state = 2;
    mock.pin1_retries = 3;
    resp = SendCmd(eng, 3, mbim::kUuidBasicConnect, mm::cid::kSubscriberReadyStatus, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(qmi::LoadU32(dv.info_buf), mm::ready_state::kDeviceLocked);

    resp = SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kPin, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), mm::pin_type::kPin1);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::pin_state::kLocked);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), 3u);

    auto make_pin = [](uint32_t pt, const char* p, const char* np) {
        mbim::InfoBufferBuilder b(24);
        b.PutU32(0, pt);
        b.PutU32(4, mm::pin_op::kEnter);
        b.AppendAsciiAsUtf16Le(8, p);
        b.AppendAsciiAsUtf16Le(16, np);
        return b.Take();
    };
    resp = SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kPin, mbim::kCommandTypeSet,
                   make_pin(mm::pin_type::kPin1, "9999", ""));
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, mm::status::kAuthIncorrect);
    CHECK_EQ(mock.pin1_retries, 2u);

    resp = SendCmd(eng, 6, mbim::kUuidBasicConnect, mm::cid::kPin, mbim::kCommandTypeSet,
                   make_pin(mm::pin_type::kPin1, "1234", ""));
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);
    CHECK_EQ(mock.app_state, 7u);

    // PUK1 unblock
    mock.app_state = 3;
    resp = SendCmd(eng, 7, mbim::kUuidBasicConnect, mm::cid::kPin, mbim::kCommandTypeSet,
                   make_pin(mm::pin_type::kPuk1, "12345678", "4321"));
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);

    // Downgrade to MBIMEx 1.0 -> REGISTER_STATE fixed header is 48B (no PreferredDataClasses).
    std::vector<uint8_t> ver(4);
    qmi::StoreU16(ver.data(), 0x0100u);
    qmi::StoreU16(ver.data() + 2, 0x0100u);
    resp = SendCmd(eng, 8, mbim::kUuidMsBasicConnectExt, mm::cid::kMsVersion, mbim::kCommandTypeSet, ver);
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(eng.NegotiatedExVersion(), 0x0100u);

    mock.roaming_ind = 0;  // Roaming
    mock.include_nr_sig = false;
    resp = SendCmd(eng, 9, mbim::kUuidBasicConnect, mm::cid::kRegisterState, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::reg_state::kRoaming);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 20), 48u);  // First string starts right at offset 48!

    // Signal falls back to LTE RSRP when NR TLV absent
    resp = SendCmd(eng, 10, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(qmi::LoadU32(dv.info_buf), mm::RsrpToMbimRssi(-92));

    // Unreachable signal -> 99
    mock.has_signal = false;
    resp = SendCmd(eng, 11, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(qmi::LoadU32(dv.info_buf), 99u);
}

EPI_TEST(MultiFragmentReassemblyAndSplit) {
    // Build a 3-fragment MBIM_COMMAND_MSG and reassemble it.
    std::vector<uint8_t> big_info(300, 0x5Au);
    auto full = mbim::EncodeCommandMsg(77, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, big_info);

    std::vector<std::vector<uint8_t>> frags;
    CHECK(mm::SplitMbimMessage(full.data(), full.size(), 140u, [&](const uint8_t* p, size_t n) {
        frags.emplace_back(p, p + n);
        return true;
    }));
    CHECK(frags.size() == 3u);

    mm::MbimFragmentReassembler reasm;
    const uint8_t* out = nullptr;
    size_t out_len = 0;
    CHECK(reasm.Push(frags[0].data(), frags[0].size(), out, out_len) == mm::ReassembleStatus::NeedMoreFragments);
    CHECK(reasm.Push(frags[1].data(), frags[1].size(), out, out_len) == mm::ReassembleStatus::NeedMoreFragments);
    CHECK(reasm.Push(frags[2].data(), frags[2].size(), out, out_len) == mm::ReassembleStatus::Complete);
    CHECK_EQ(out_len, full.size());
    CHECK(std::memcmp(out + mm::kCommandHeaderSize, big_info.data(), big_info.size()) == 0);

    // Out-of-order rejection
    CHECK(reasm.Push(frags[0].data(), frags[0].size(), out, out_len) == mm::ReassembleStatus::NeedMoreFragments);
    CHECK(reasm.Push(frags[2].data(), frags[2].size(), out, out_len) == mm::ReassembleStatus::ErrorOutOfSequence);

    // Wrong txn_id rejection
    CHECK(reasm.Push(frags[0].data(), frags[0].size(), out, out_len) == mm::ReassembleStatus::NeedMoreFragments);
    frags[1][8] ^= 0xFFu;
    CHECK(reasm.Push(frags[1].data(), frags[1].size(), out, out_len) == mm::ReassembleStatus::ErrorOutOfSequence);

    // Truncated fragment rejection
    CHECK(reasm.Push(full.data(), 10u, out, out_len) == mm::ReassembleStatus::ErrorLengthMismatch);
}

EPI_TEST(MalformedBoundsAndTruncatedQmiFuzz) {
    MockQmi mock;
    mm::MbimQmiEngine eng(mock);
    uint8_t out[512];
    size_t rlen = 0;

    // 0-byte, short header, mismatched length
    CHECK(!eng.HandleMessage(nullptr, 0, out, sizeof(out), rlen));
    uint8_t bad[8] = {};
    CHECK(!eng.HandleMessage(bad, sizeof(bad), out, sizeof(out), rlen));
    uint8_t mismatch[16] = {};
    qmi::StoreU32(mismatch, mbim::msg_type::kOpen);
    qmi::StoreU32(mismatch + 4, 99u);
    CHECK(eng.HandleMessage(mismatch, sizeof(mismatch), out, sizeof(out), rlen));
    CHECK_EQ(qmi::LoadU32(out), mbim::msg_type::kFunctionError);
    CHECK_EQ(qmi::LoadU32(out + 12), mm::error_code::kLengthMismatch);

    // Open cleanly
    auto open = mbim::EncodeOpenMsg(1, 4096);
    CHECK(eng.HandleMessage(open.data(), open.size(), out, sizeof(out), rlen));

    // Unaligned OL pair + uint32 wraparound in CONNECT
    std::vector<uint8_t> bad_conn(64, 0);
    qmi::StoreU32(bad_conn.data() + 0, 0u);
    qmi::StoreU32(bad_conn.data() + 4, 1u);
    qmi::StoreU32(bad_conn.data() + 8, 61u);  // unaligned!
    qmi::StoreU32(bad_conn.data() + 12, 2u);
    auto r1 = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, bad_conn);
    mbim::CommandDoneView dv{};
    CHECK(mbim::DecodeCommandDone(r1.data(), r1.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kInvalidParameters);

    qmi::StoreU32(bad_conn.data() + 8, 0xFFFFFFFCu);  // wraparound!
    qmi::StoreU32(bad_conn.data() + 12, 16u);
    r1 = SendCmd(eng, 3, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, bad_conn);
    CHECK(mbim::DecodeCommandDone(r1.data(), r1.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kInvalidParameters);

    // SessionId out of range (>= 11)
    qmi::StoreU32(bad_conn.data() + 0, 11u);
    qmi::StoreU32(bad_conn.data() + 8, 0u);
    qmi::StoreU32(bad_conn.data() + 12, 0u);
    r1 = SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, bad_conn);
    CHECK(mbim::DecodeCommandDone(r1.data(), r1.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kMaxActivatedContexts);

    // Truncated / offline QMI responses degrade safely instead of failing MbbCx startup
    mock.truncate_uim = true;
    r1 = SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kSubscriberReadyStatus, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(r1.data(), r1.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);
    CHECK_EQ(qmi::LoadU32(dv.info_buf), mm::ready_state::kNotInitialized);
    mock.truncate_uim = false;

    mock.truncate_nas_ss = true;
    r1 = SendCmd(eng, 6, mbim::kUuidBasicConnect, mm::cid::kRegisterState, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(r1.data(), r1.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), mm::reg_state::kDeregistered);
    mock.truncate_nas_ss = false;

    // Inactive IP_CONFIGURATION returns kContextNotActivated
    std::vector<uint8_t> sid0(4, 0);
    r1 = SendCmd(eng, 7, mbim::kUuidBasicConnect, mm::cid::kIpConfiguration, mbim::kCommandTypeQuery, sid0);
    CHECK(mbim::DecodeCommandDone(r1.data(), r1.size(), dv));
    CHECK_EQ(dv.status, mm::status::kContextNotActivated);
}

EPI_TEST(MultiPdnQmapV5RoundTripAndInterop) {
    // Build minimal valid IPv4 (21 bytes -> tests padding!) & IPv6 (40 bytes) packets.
    std::vector<uint8_t> ip4(21, 0x11);
    ip4[0] = 0x45;  // IPv4, IHL=5 (20 bytes)
    std::vector<uint8_t> ip6(40, 0x22);
    ip6[0] = 0x60;  // IPv6

    CHECK_EQ(mm::DetectIpVersion(ip4.data(), ip4.size()), 4u);
    CHECK_EQ(mm::DetectIpVersion(ip6.data(), ip6.size()), 6u);
    CHECK_EQ(mm::DetectIpVersion(ip4.data(), 10u), 0u);

    // Aggregate all 11 PDNs (SessionId 0..10 -> mux_id 0x81..0x8B) + 1 control + 1 V5 CSUM frame.
    std::vector<uint8_t> agg;
    for (uint32_t sid = 0; sid < mm::kMaxSessions; ++sid) {
        const auto& src = (sid & 1u) ? ip6 : ip4;
        uint8_t frame[128];
        size_t flen = 0;
        CHECK(mm::QmapEncodeTxPacket(sid, src.data(), src.size(), true, frame, sizeof(frame), flen));
        CHECK_EQ(frame[1], static_cast<uint8_t>(0x81u + sid));
        agg.insert(agg.end(), frame, frame + flen);
    }
    auto ctrl = qmap::EncodeControlPacket({0x81u, qmap::kCmdFlowControlDisable, qmap::kCmdTypeRequest, 0x1234u});
    agg.insert(agg.end(), ctrl.begin(), ctrl.end());

    qmap::V5CsumHeader v5{};
    v5.csum_valid_or_req = true;
    CHECK(qmap::EncodeDataFrame(0x83u, ip4.data(), ip4.size(), true, &v5, agg));

    // Demux using mbim_qmi_map.hxx helper!
    struct Seen {
        uint32_t sid;
        uint8_t mux;
        size_t len;
    };
    std::vector<Seen> seen;
    size_t data_cnt = 0, ctrl_cnt = 0;
    const auto st = mm::QmapDemuxRxBuffer(
        agg.data(), agg.size(),
        [](void* p, uint32_t sid, uint8_t mux, const uint8_t*, size_t len) noexcept {
            static_cast<std::vector<Seen>*>(p)->push_back({sid, mux, len});
        },
        &seen, data_cnt, ctrl_cnt);
    CHECK(st == mm::QmapRxStatus::Ok);
    CHECK_EQ(data_cnt, size_t(12));
    CHECK_EQ(ctrl_cnt, size_t(1));
    CHECK_EQ(seen.size(), size_t(12));
    for (uint32_t sid = 0; sid < mm::kMaxSessions; ++sid) {
        CHECK_EQ(seen[sid].sid, sid);
        CHECK_EQ(seen[sid].mux, static_cast<uint8_t>(0x81u + sid));
        CHECK_EQ(seen[sid].len, (sid & 1u) ? ip6.size() : ip4.size());
    }
    CHECK_EQ(seen[11].sid, 2u);  // mux 0x83 -> SessionId 2
    CHECK_EQ(seen[11].len, ip4.size());

    // Cross-verify exact wire compatibility with qmap_wire.hxx DemuxAggregatedFrames!
    const auto qres = qmap::DemuxAggregatedFrames(agg.data(), agg.size(), qmap::DemuxMode::PlainOrV5,
                                                  [](const qmap::DemuxedDataPacket&) {});
    CHECK(qres.status == qmap::DemuxStatus::Ok);
    CHECK_EQ(qres.data_packets, size_t(12));
    CHECK_EQ(qres.control_packets, size_t(1));

    // Malformed QMAP rejection
    const uint8_t zero_pl[4] = {0x00, 0x81, 0x00, 0x00};
    CHECK(mm::QmapDemuxRxBuffer(zero_pl, sizeof(zero_pl), nullptr, nullptr, data_cnt, ctrl_cnt) ==
          mm::QmapRxStatus::ZeroPayload);
    const uint8_t bad_pad[6] = {0x05, 0x81, 0x00, 0x02, 0xAA, 0xBB};
    CHECK(mm::QmapDemuxRxBuffer(bad_pad, sizeof(bad_pad), nullptr, nullptr, data_cnt, ctrl_cnt) ==
          mm::QmapRxStatus::InvalidPadding);
    const uint8_t trunc_pl[6] = {0x00, 0x81, 0x00, 0x10, 0x45, 0x00};
    CHECK(mm::QmapDemuxRxBuffer(trunc_pl, sizeof(trunc_pl), nullptr, nullptr, data_cnt, ctrl_cnt) ==
          mm::QmapRxStatus::TruncatedPayload);

    // Invalid SessionId (>= 11) rejected
    uint8_t dummy[64];
    size_t dlen = 0;
    CHECK(!mm::QmapEncodeTxPacket(11u, ip4.data(), ip4.size(), false, dummy, sizeof(dummy), dlen));
}

EPI_TEST(DpmWdaBestEffortAndResetReEmit) {
    MockQmi mock;
    mock.reject_dpm_wda = true;  // Best-effort: CONNECT must still succeed!
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);

    // Open MBIM
    uint8_t open_req[16]{};
    qmi::StoreU32(open_req + 0, mm::msg_type::kOpen);
    qmi::StoreU32(open_req + 4, 16u);
    qmi::StoreU32(open_req + 8, 1u);
    qmi::StoreU32(open_req + 12, mm::kMaxControlTransfer);
    uint8_t open_resp[64]{};
    size_t open_len = 0;
    CHECK(eng.HandleMessage(open_req, sizeof(open_req), open_resp, sizeof(open_resp), open_len));

    mbim::InfoBufferBuilder b(60);
    b.PutU32(0, 0u);
    b.PutU32(4, 1u);
    b.AppendAsciiAsUtf16Le(8, "internet");
    b.AppendAsciiAsUtf16Le(16, "");
    b.AppendAsciiAsUtf16Le(24, "");
    b.PutU32(32, 0u);
    b.PutU32(36, 0u);
    b.PutU32(40, mm::ip_type::kIpv4v6);
    std::vector<uint8_t> req = b.Take();
    std::memcpy(req.data() + 44, mm::kUuidContextInternet, 16);

    auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, req);
    mbim::CommandDoneView dv{};
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);

    // Second connect on session 1 must retry DPM/WDA because first connect failed them!
    mock.reject_dpm_wda = false;
    qmi::StoreU32(req.data() + 0, 1u);
    resp = SendCmd(eng, 3, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, req);
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);

    auto count_dpm_wda = [&]() {
        size_t dpm = 0, wda = 0;
        for (const auto& c : mock.calls) {
            if (c.svc == qmi::svc::kDpm && c.msg_id == qmi::msg::kDpmOpenPort) ++dpm;
            if (c.svc == qmi::svc::kWda && c.msg_id == qmi::msg::kWdaSetDataFormat) ++wda;
        }
        return std::pair<size_t, size_t>{dpm, wda};
    };
    auto c1 = count_dpm_wda();
    CHECK_EQ(c1.first, size_t(2));
    CHECK_EQ(c1.second, size_t(2));

    // Third connect on session 2 must NOT re-emit DPM/WDA once both succeeded.
    qmi::StoreU32(req.data() + 0, 2u);
    resp = SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, req);
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);
    auto c1b = count_dpm_wda();
    CHECK_EQ(c1b.first, size_t(2));
    CHECK_EQ(c1b.second, size_t(2));

    // After Reset(), next CONNECT emits DPM/WDA once again.
    eng.Reset();
    CHECK(eng.HandleMessage(open_req, sizeof(open_req), open_resp, sizeof(open_resp), open_len));
    qmi::StoreU32(req.data() + 0, 0u);
    resp = SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, req);
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, mbim::status::kSuccess);
    auto c2 = count_dpm_wda();
    CHECK_EQ(c2.first, size_t(3));
    CHECK_EQ(c2.second, size_t(3));
}

EPI_TEST(Sm7325CardStatusAndRadioTransitionsAndIndications) {
    MockQmi mock;
    mock.two_cards_sm7325 = true;
    mock.iccid_fail_slot_sess = true;  // Forces EF_ICCID fallback to session 0 (PRIMARY_GW)
    mock.op_mode = 5;                  // SHUTTING_DOWN
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);

    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t buf[2048];
    size_t rlen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), buf, sizeof(buf), rlen));

    // Real SM7325 2-card UIM payload -> ReadyState = kInitialized (1) with ICCID via fallback!
    {
        auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kSubscriberReadyStatus, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        mbim::SubscriberReadyInfo sub{};
        CHECK(mbim::DecodeSubscriberReadyInfo(dv.info_buf, dv.info_len, sub));
        CHECK_EQ(sub.ready_state, mm::ready_state::kInitialized);
        CHECK_EQ(sub.sim_iccid, std::string("8981102345678901234"));
        CHECK_EQ(sub.subscriber_id, std::string("440101234567890"));
        CHECK_EQ(eng.Diagnostics().uim_fetch_ok, 1u);
        CHECK_EQ(eng.Diagnostics().uim_card_state, 1u);
        CHECK_EQ(eng.Diagnostics().uim_app_state, 7u);
    }

    // SetRadioState(Sw=1) from SHUTTING_DOWN (5): must step 5 -> 1 -> 0 and queue indications!
    {
        std::vector<uint8_t> set_on(4);
        qmi::StoreU32(set_on.data(), 1u);
        auto resp = SendCmd(eng, 3, mbim::kUuidBasicConnect, mm::cid::kRadioState, mbim::kCommandTypeSet, set_on);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(mock.op_mode, 0u);
        mbim::RadioState rs{};
        CHECK(mbim::DecodeRadioState(dv.info_buf, dv.info_len, rs));
        CHECK_EQ(rs.hw_radio_state, 1u);
        CHECK_EQ(rs.sw_radio_state, 1u);
        CHECK(mock.sleep_calls >= 1u);

        std::vector<uint32_t> ind_cids;
        while (eng.HasPendingIndication()) {
            size_t ilen = 0;
            CHECK(eng.PopPendingIndication(buf, sizeof(buf), ilen));
            mbim::IndicateStatusView iv{};
            CHECK(mbim::DecodeIndicateStatus(buf, ilen, iv));
            ind_cids.push_back(iv.cid);
        }
        CHECK_EQ(ind_cids.size(), size_t(6));
        CHECK_EQ(ind_cids[0], mm::cid::kRadioState);
        CHECK_EQ(ind_cids[1], mm::cid::kSubscriberReadyStatus);
        CHECK_EQ(ind_cids[2], 6u);  // MBIM_CID_HOME_PROVIDER must be CID 6, never CID 7!
        CHECK_EQ(ind_cids[3], mm::cid::kRegisterState);
        CHECK_EQ(ind_cids[4], mm::cid::kPacketService);
        CHECK_EQ(ind_cids[5], mm::cid::kSignalState);
    }

    // Calling SetRadioState(Sw=1) while already ONLINE (0) must NOT issue another DMS_SET_OP_MODE!
    {
        const uint32_t prev_set_calls = mock.dms_set_op_calls;
        std::vector<uint8_t> set_on(4);
        qmi::StoreU32(set_on.data(), 1u);
        auto resp = SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kRadioState, mbim::kCommandTypeSet, set_on);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(mock.dms_set_op_calls, prev_set_calls);
        while (eng.HasPendingIndication()) {
            size_t ilen = 0;
            CHECK(eng.PopPendingIndication(buf, sizeof(buf), ilen));
        }
    }

    // When DMS stays in LPM (1) on SetRadioState(Sw=1), MUST return kFailure (never lie with Sw=On!).
    {
        mock.op_mode = 1u;
        mock.fail_set_op_mode_to_online = true;
        std::vector<uint8_t> set_on(4);
        qmi::StoreU32(set_on.data(), 1u);
        auto resp = SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kRadioState, mbim::kCommandTypeSet, set_on);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kFailure);
        CHECK_EQ(mock.op_mode, 1u);
    }

    // DEVICE_SERVICE_SUBSCRIBE_LIST echoes payload per MBIM 1.0 Table 10-79.
    {
        std::vector<uint8_t> sub(16, 0x33);
        auto resp = SendCmd(eng, 6, mbim::kUuidBasicConnect, mm::cid::kDeviceServiceSubscribeList, mbim::kCommandTypeSet, sub);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(dv.info_len, 16u);
        CHECK(std::memcmp(dv.info_buf, sub.data(), 16) == 0);
    }
}

EPI_TEST(ConnectAuthAndMsLteAttachConfigAndWdsProfileCodecs) {
    MockQmi mock;
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[64];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    // SetConnect with generic dummy APN + CHAP (2) + username + password
    {
        mbim::InfoBufferBuilder b(60);
        b.PutU32(0, 0u);
        b.PutU32(4, 1u);
        b.AppendAsciiAsUtf16Le(8, "example.apn");
        b.AppendAsciiAsUtf16Le(16, "testuser");
        b.AppendAsciiAsUtf16Le(24, "testpass");
        b.PutU32(32, 0u);
        b.PutU32(36, 2u);  // CHAP
        b.PutU32(40, mm::ip_type::kIpv4);
        std::vector<uint8_t> req = b.Take();
        std::memcpy(req.data() + 44, mm::kUuidContextInternet, 16);

        mock.calls.clear();
        auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, req);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);

        bool saw_start = false;
        for (const auto& c : mock.calls) {
            if (c.svc == qmi::svc::kWds && c.msg_id == qmi::msg::kWdsStartNetworkInterface) {
                saw_start = true;
                qmi::MessageView mv{};
                CHECK(qmi::ParseMessage(qmi::ByteSpan(c.req), mv));
                CHECK_EQ(mv.FindTlv(0x14)->AsString(), std::string("example.apn"));
                uint8_t auth = 0, fam = 0;
                CHECK(mv.FindTlv(0x16) && mv.FindTlv(0x16)->AsU8(auth) && auth == 2u);
                CHECK_EQ(mv.FindTlv(0x17)->AsString(), std::string("testuser"));
                CHECK_EQ(mv.FindTlv(0x18)->AsString(), std::string("testpass"));
                CHECK(mv.FindTlv(0x19) && mv.FindTlv(0x19)->AsU8(fam) && fam == 4u);
            }
        }
        CHECK(saw_start);
    }

    // MS_LTE_ATTACH_CONFIG Set (Home context) -> WDS_MODIFY_PROFILE_SETTINGS + WDS_SET_LTE_ATTACH_PDN_LIST
    {
        mbim::Uuid attach_uuid{};
        std::memcpy(attach_uuid.data(), mm::kUuidMsLteAttachContext, 16);

        mbim::InfoBufferBuilder elem(44);
        elem.PutU32(0, mm::ip_type::kIpv4v6);
        elem.PutU32(4, 0u);  // Home
        elem.PutU32(8, 1u);  // Admin
        elem.AppendAsciiAsUtf16Le(12, "attach.example.apn");
        elem.AppendAsciiAsUtf16Le(20, "u1");
        elem.AppendAsciiAsUtf16Le(28, "p1");
        elem.PutU32(36, 0u);
        elem.PutU32(40, 2u);  // CHAP
        auto elem_bytes = elem.Take();

        mbim::InfoBufferBuilder setb(16);
        setb.PutU32(0, 0u);  // Default (overwrite)
        setb.PutU32(4, 1u);  // ElementCount = 1
        setb.AppendBytes(8, elem_bytes.data(), elem_bytes.size());

        auto resp = SendCmd(eng, 3, attach_uuid, mm::cid::kMsLteAttachConfig, mbim::kCommandTypeSet, setb.Take());
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(mock.prof1_apn, std::string("attach.example.apn"));
        CHECK_EQ(mock.prof1_user, std::string("u1"));
        CHECK_EQ(mock.prof1_pass, std::string("p1"));
        CHECK_EQ(mock.prof1_pdp, uint8_t(3));
        CHECK_EQ(mock.prof1_auth, uint8_t(2));
        CHECK_EQ(mock.attach_pdn_list.size(), size_t(1));
        CHECK_EQ(mock.attach_pdn_list[0], uint16_t(1));

        // Query returns 3 roaming contexts with the saved APN
        auto qresp = SendCmd(eng, 4, attach_uuid, mm::cid::kMsLteAttachConfig, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(qresp.data(), qresp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 3u);
        const uint32_t c0_off = qmi::LoadU32(dv.info_buf + 8);
        const uint32_t c0_sz = qmi::LoadU32(dv.info_buf + 12);
        CHECK(mbim::ValidateOffsetSize(dv.info_len, c0_off, c0_sz));
        CHECK_EQ(ReadUtf16Field(dv.info_buf + c0_off, c0_sz, 12), std::string("attach.example.apn"));

        // Status returns attached + saved APN
        auto sresp = SendCmd(eng, 5, attach_uuid, mm::cid::kMsLteAttachStatus, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 1u);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 8), std::string("attach.example.apn"));

        // RestoreFactory clears cache cleanly
        std::vector<uint8_t> rf(8, 0);
        qmi::StoreU32(rf.data(), 1u);
        auto rfresp = SendCmd(eng, 6, attach_uuid, mm::cid::kMsLteAttachConfig, mbim::kCommandTypeSet, rf);
        CHECK(mbim::DecodeCommandDone(rfresp.data(), rfresp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
    }

    // qmi_services.hxx WDS profile list / settings / LTE attach PDN list round-trip
    {
        auto req = qmi::BuildWdsModifyProfileSettingsReq(9, 1, "demo.apn", qmi::kWdsPdpTypeIpv4v6,
                                                         qmi::kWdsAuthChap, "usr", "pwd");
        qmi::MessageView rmv{};
        CHECK(qmi::ParseMessage(qmi::ByteSpan(req), rmv));
        CHECK_EQ(rmv.header.msg_id, qmi::msg::kWdsModifyProfileSettings);
        CHECK_EQ(rmv.FindTlv(0x14)->AsString(), std::string("demo.apn"));
        CHECK_EQ(rmv.FindTlv(0x1B)->AsString(), std::string("usr"));
        CHECK_EQ(rmv.FindTlv(0x1C)->AsString(), std::string("pwd"));

        std::vector<uint8_t> plist_tlv = {1, 0, 1, 5, 'p', 'r', 'o', 'f', '1'};
        auto list_resp = qmi::MessageBuilder(qmi::kFlagResponse, 10, qmi::msg::kWdsGetProfileList)
                             .AddSuccess()
                             .AddTlv(0x01, plist_tlv)
                             .Finish();
        qmi::MessageView lmv{};
        qmi::ResultCode rc{};
        std::vector<qmi::WdsProfileEntry> list;
        CHECK(qmi::ParseMessage(qmi::ByteSpan(list_resp), lmv));
        CHECK(qmi::ParseWdsGetProfileListResp(lmv, rc, list) && rc.Ok());
        CHECK_EQ(list.size(), size_t(1));
        CHECK_EQ(list[0].profile_index, uint8_t(1));
        CHECK_EQ(list[0].profile_name, std::string("prof1"));

        auto set_att = qmi::BuildWdsSetLteAttachPdnListReq(11, {1, 2}, 1);
        qmi::MessageView amv{};
        CHECK(qmi::ParseMessage(qmi::ByteSpan(set_att), amv));
        const auto* al = amv.FindTlv(0x01);
        CHECK(al && al->length == 5 && al->data[0] == 2 && qmi::LoadU16(al->data + 1) == 1 &&
              qmi::LoadU16(al->data + 3) == 2);

        auto start_req = qmi::BuildWdsStartNetworkReq(12, "demo.apn", 4, qmi::kWdsAuthChap, "usr", "pwd");
        qmi::MessageView smv{};
        CHECK(qmi::ParseMessage(qmi::ByteSpan(start_req), smv));
        CHECK_EQ(smv.FindTlv(0x14)->AsString(), std::string("demo.apn"));
        uint8_t ap = 0, ipf = 0;
        CHECK(smv.FindTlv(0x16)->AsU8(ap) && ap == qmi::kWdsAuthChap);
        CHECK_EQ(smv.FindTlv(0x17)->AsString(), std::string("usr"));
        CHECK_EQ(smv.FindTlv(0x18)->AsString(), std::string("pwd"));
        CHECK(smv.FindTlv(0x19)->AsU8(ipf) && ipf == 4);
    }
}

EPI_TEST(HomeProviderCid6AndMbim10StatusCodes) {
    MockQmi mock;
    mock.home_net_name = "VERY LONG CARRIER NAME EXCEEDING TWENTY CHARS";
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[64];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    // Query CID 6 (MBIM_CID_HOME_PROVIDER): must succeed and clamp ProviderName to 20 chars.
    {
        auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, 6u, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.cid, 6u);
        CHECK_EQ(dv.status, 0u);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 0), std::string("44010"));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), 1u);   // ProviderState = HOME
        const std::string name = ReadUtf16Field(dv.info_buf, dv.info_len, 12);
        CHECK_EQ(name.size(), size_t(20));
        CHECK_EQ(name, std::string("VERY LONG CARRIER NA"));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 20), 1u);  // CellularClass = GSM
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 24), 99u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 28), 99u);
    }

    // Query CID 7 (MBIM_CID_PREFERRED_PROVIDERS, unimplemented): must return MBIM_STATUS_NO_DEVICE_SUPPORT (9),
    // never 0x12 (MBIM_STATUS_INVALID_ACCESS_STRING)!
    {
        auto resp = SendCmd(eng, 3, mbim::kUuidBasicConnect, 7u, mbim::kCommandTypeQuery, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, 0x09u);
    }

    // Set CID 6 (HomeProvider): must return MBIM_STATUS_INVALID_DEVICE_SERVICE_OPERATION (0x22).
    {
        auto resp = SendCmd(eng, 4, mbim::kUuidBasicConnect, 6u, mbim::kCommandTypeSet, {});
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, 0x22u);
    }

    // Inactive IP_CONFIGURATION returns MBIM_STATUS_CONTEXT_NOT_ACTIVATED (0x10), never 0x14 (RADIO_POWER_OFF).
    {
        std::vector<uint8_t> sid0(4, 0);
        auto resp = SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kIpConfiguration, mbim::kCommandTypeQuery, sid0);
        mbim::CommandDoneView dv{};
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, 0x10u);
    }
}

EPI_TEST(ControlCallsUseControlPortNotWdsScope) {
    MockQmi mock;
    mock.op_mode = 0;  // ONLINE
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[64];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    // Control-plane queries (DMS/UIM/NAS) must exclusively use Call() (portIdx=0), never CallScoped().
    (void)SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kDeviceCaps, mbim::kCommandTypeQuery, {});
    (void)SendCmd(eng, 3, mbim::kUuidBasicConnect, mm::cid::kSubscriberReadyStatus, mbim::kCommandTypeQuery, {});
    (void)SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kHomeProvider, mbim::kCommandTypeQuery, {});
    (void)SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kRegisterState, mbim::kCommandTypeQuery, {});
    (void)SendCmd(eng, 6, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
    CHECK(mock.direct_call_count >= 7u);
    CHECK_EQ(mock.scoped_call_count, 0u);
    CHECK_EQ(mock.scoped_non_wds_count, 0u);

    // Connect dual-stack (IPv4v6): DPM+WDA stay on Call(), WDS v4/v6 use CallScoped(0) & CallScoped(1).
    uint8_t cbuf[128] = {};
    mm::InfoBufWriter cw(cbuf, sizeof(cbuf), 60u);
    cw.PutU32(0u, 0u);   // SessionId=0
    cw.PutU32(4u, 1u);   // Activate
    cw.AppendAsciiUtf16Le(8u, "test.apn");
    cw.AppendAsciiUtf16Le(16u, "");
    cw.AppendAsciiUtf16Le(24u, "");
    cw.PutU32(32u, 0u);  // Compression=None
    cw.PutU32(36u, 0u);  // Auth=None
    cw.PutU32(40u, 3u);  // IPType=IPv4v6
    cw.PutBytes(44u, mm::kUuidContextInternet, mm::kUuidSize);
    CHECK(cw.Ok());
    std::vector<uint8_t> cinfo(cbuf, cbuf + cw.Size());
    auto cresp = SendCmd(eng, 7, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo);
    mbim::CommandDoneView cdv{};
    CHECK(mbim::DecodeCommandDone(cresp.data(), cresp.size(), cdv));
    CHECK_EQ(cdv.status, 0u);
    CHECK_EQ(mock.scoped_non_wds_count, 0u);
    CHECK_EQ(mock.wds_scopes_seen_mask, 0x03u);  // scope 0 (v4) and scope 1 (v6)

    // Duplicate Activate on active SessionId=0 (even with IPType=4 MBIMContextIPTypeIPv4AndIPv6) must be idempotent.
    cw.PutU32(40u, mm::ip_type::kIpv4AndIpv6);
    std::vector<uint8_t> cinfo2(cbuf, cbuf + cw.Size());
    auto cresp2 = SendCmd(eng, 8, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo2);
    mbim::CommandDoneView cdv2{};
    CHECK(mbim::DecodeCommandDone(cresp2.data(), cresp2.size(), cdv2));
    CHECK_EQ(cdv2.status, 0u);
    CHECK(eng.GetSession(0u).active);

    // Fresh SessionId=1 with IPType=4 (MBIMContextIPTypeIPv4AndIPv6) must bring up both v4 & v6!
    cw.PutU32(0u, 1u);
    cw.PutU32(40u, mm::ip_type::kIpv4AndIpv6);
    std::vector<uint8_t> cinfo3(cbuf, cbuf + cw.Size());
    auto cresp3 = SendCmd(eng, 9, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo3);
    mbim::CommandDoneView cdv3{};
    CHECK(mbim::DecodeCommandDone(cresp3.data(), cresp3.size(), cdv3));
    CHECK_EQ(cdv3.status, 0u);
    CHECK(eng.GetSession(1u).active);
    CHECK_EQ(eng.GetSession(1u).ip_type, mm::ip_type::kIpv4AndIpv6);
}

EPI_TEST(DualSimSlotSwitchBindsNasAndWds) {
    MockQmi mock;
    mock.op_mode = 0;
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[64];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    // Activate SessionId=0 on SIM1 (slot 0) -> WDS_BIND_SUBSCRIPTION(1 = Primary)
    uint8_t cbuf[128] = {};
    mm::InfoBufWriter cw(cbuf, sizeof(cbuf), 60u);
    cw.PutU32(0u, 0u);
    cw.PutU32(4u, 1u);
    cw.AppendAsciiUtf16Le(8u, "sim1.apn");
    cw.AppendAsciiUtf16Le(16u, "");
    cw.AppendAsciiUtf16Le(24u, "");
    cw.PutU32(32u, 0u);
    cw.PutU32(36u, 0u);
    cw.PutU32(40u, 3u);
    cw.PutBytes(44u, mm::kUuidContextInternet, mm::kUuidSize);
    CHECK(cw.Ok());
    std::vector<uint8_t> cinfo(cbuf, cbuf + cw.Size());
    auto cresp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo);
    mbim::CommandDoneView dv{};
    CHECK(mbim::DecodeCommandDone(cresp.data(), cresp.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK(eng.GetSession(0u).active);
    CHECK_EQ(mock.last_wds_bound_sub[0], 1u);  // v4 scope bound to Primary (1)
    CHECK_EQ(mock.last_wds_bound_sub[1], 1u);  // v6 scope bound to Primary (1)

    // Switch slot 0 -> 1 via MBIM_CID_MS_DEVICE_SLOT_MAPPINGS (DSDS: slot 1 already active -> no UIM_SWITCH_SLOT!)
    mock.slot1_active_dsds = true;
    std::vector<uint8_t> sm(16, 0);
    qmi::StoreU32(sm.data() + 0, 1u);   // MapCount=1
    qmi::StoreU32(sm.data() + 4, 12u);  // Offset=12
    qmi::StoreU32(sm.data() + 8, 4u);   // Size=4
    qmi::StoreU32(sm.data() + 12, 1u);  // SlotIndex=1 (SIM2)
    mbim::Uuid ms_ext_uuid{};
    std::memcpy(ms_ext_uuid.data(), mm::kUuidMsBasicConnectExt, 16u);
    auto sresp = SendCmd(eng, 3, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(eng.ActiveSlot(), 1u);
    CHECK_EQ(mock.uim_switch_calls, 0u);  // DSDS slot 1 already active -> must not call UIM_SWITCH_SLOT
    CHECK(!eng.GetSession(0u).active);    // Previous session deactivated cleanly
    CHECK_EQ(mock.nas_bind_calls, 1u);
    CHECK_EQ(mock.last_nas_bound_sub, uint8_t(1));  // NAS_SECONDARY_SUBSCRIPTION_V01 = 1
    CHECK_EQ(mock.dds_switch_calls, 1u);
    CHECK_EQ(mock.current_dds, 2u);                 // DSD_SECONDARY_SUBS_V01 = 2
    CHECK(eng.HasPendingIndication());

    // Drain all 6 unsolicited indications queued by slot switch (NotInitialized -> Initialized + Home + Reg + Pkt + Sig)
    uint8_t ibuf[1024];
    size_t ilen = 0;
    uint32_t ind_count = 0;
    while (eng.PopPendingIndication(ibuf, sizeof(ibuf), ilen)) {
        ++ind_count;
    }
    CHECK_EQ(ind_count, 6u);

    // WDS_BIND_SUBSCRIPTION failure must abort SetConnect (never silently connect on wrong SIM!)
    mock.fail_wds_bind = true;
    auto cfail = SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo);
    CHECK(mbim::DecodeCommandDone(cfail.data(), cfail.size(), dv));
    CHECK(dv.status != 0u);
    CHECK(!eng.GetSession(0u).active);
    mock.fail_wds_bind = false;

    // Activate SessionId=0 on SIM2 (slot 1) -> WDS_BIND_SUBSCRIPTION(2 = Secondary)
    auto cresp2 = SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo);
    CHECK(mbim::DecodeCommandDone(cresp2.data(), cresp2.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK(eng.GetSession(0u).active);
    CHECK_EQ(mock.last_wds_bound_sub[0], 2u);  // v4 scope bound to Secondary (2)
    CHECK_EQ(mock.last_wds_bound_sub[1], 2u);  // v6 scope bound to Secondary (2)

    // NAS_BIND_SUBSCRIPTION failure must fail SetSlotMappings cleanly without mutating m_active_slot
    // AND return current mapping (slot 1) in the error payload!
    mock.fail_nas_bind = true;
    qmi::StoreU32(sm.data() + 12, 0u);
    auto sfail = SendCmd(eng, 6, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sfail.data(), sfail.size(), dv));
    CHECK(dv.status != 0u);
    CHECK_EQ(dv.info_len, 16u);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 12), 1u);
    CHECK_EQ(eng.ActiveSlot(), 1u);
    mock.fail_nas_bind = false;

    // Failed or malformed UIM_GET_SLOTS_STATUS must fail SetSlotMappings cleanly & return current mapping!
    mock.fail_slots_status = true;
    auto sfail_q = SendCmd(eng, 7, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sfail_q.data(), sfail_q.size(), dv));
    CHECK(dv.status != 0u);
    CHECK_EQ(dv.info_len, 16u);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 12), 1u);
    CHECK_EQ(eng.ActiveSlot(), 1u);
    mock.fail_slots_status = false;

    mock.malformed_slots_status = true;
    auto sfail_m = SendCmd(eng, 8, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sfail_m.data(), sfail_m.size(), dv));
    CHECK(dv.status != 0u);
    CHECK_EQ(dv.info_len, 16u);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 12), 1u);
    CHECK_EQ(eng.ActiveSlot(), 1u);
    mock.malformed_slots_status = false;

    // Switch back 1 -> 0 -> NAS_PRIMARY_SUBSCRIPTION_V01 = 0
    auto sresp2 = SendCmd(eng, 9, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sresp2.data(), sresp2.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(eng.ActiveSlot(), 0u);
    CHECK_EQ(eng.ActiveLogicalSlot(), uint8_t(0));
    CHECK_EQ(mock.last_nas_bound_sub, uint8_t(0));

    // Single-stack remap test: SIM2 initially inactive -> UIM_SWITCH_SLOT remaps physical 2 onto logical 1!
    // (a) If NAS bind fails AFTER remap, engine rolls back physical remap to slot 0 and reports slot 0!
    mock.slot1_active_dsds = false;
    mock.active_phys_slot = 1;
    mock.uim_switch_calls = 0;
    mock.fail_nas_bind = true;
    qmi::StoreU32(sm.data() + 12, 1u);
    auto srb = SendCmd(eng, 10, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(srb.data(), srb.size(), dv));
    CHECK(dv.status != 0u);
    CHECK_EQ(mock.uim_switch_calls, 2u);       // 1 forward remap + 1 rollback remap
    CHECK_EQ(mock.active_phys_slot, uint8_t(1));
    CHECK_EQ(eng.ActiveSlot(), 0u);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 12), 0u);

    // (b) If rollback itself fails, engine reconciles m_active_slot & returned mapping to actual active slot (1)
    //     AND wipes old SIM attach credentials!
    // First populate LTE attach cache with SIM1 credentials so we can verify full wipe.
    {
        mock.prof1_apn = "sim1.secret.apn";
        mock.prof1_user = "sim1user";
        mock.prof1_pass = "sim1pass";
        mock.prof1_auth = qmi::kWdsAuthChap;
        mbim::Uuid lte_att_uuid{};
        std::memcpy(lte_att_uuid.data(), mm::kUuidMsLteAttachContext, 16u);
        auto qatt = SendCmd(eng, 100, lte_att_uuid, mm::cid::kMsLteAttachStatus, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(qatt.data(), qatt.size(), dv));
        CHECK_EQ(dv.status, 0u);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 8), std::string("sim1.secret.apn"));
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 16), std::string("sim1user"));
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 24), std::string("sim1pass"));
    }

    mock.uim_switch_calls = 0;
    mock.fail_second_uim_switch = true;
    auto srec = SendCmd(eng, 11, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(srec.data(), srec.size(), dv));
    CHECK(dv.status != 0u);
    CHECK_EQ(mock.active_phys_slot, uint8_t(2));
    CHECK_EQ(eng.ActiveSlot(), 1u);
    CHECK(!eng.IsSlotMappingUnknown());
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 12), 1u);
    // Verify old SIM1 attach credentials were wiped even if WDS_GET_PROFILE_SETTINGS fails on the new SIM!
    {
        mock.fail_wds_get_profile = true;
        mbim::Uuid lte_att_uuid{};
        std::memcpy(lte_att_uuid.data(), mm::kUuidMsLteAttachContext, 16u);
        auto qatt2 = SendCmd(eng, 101, lte_att_uuid, mm::cid::kMsLteAttachStatus, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(qatt2.data(), qatt2.size(), dv));
        CHECK_EQ(dv.status, 0u);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 8), std::string(""));
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 16), std::string(""));
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 24), std::string(""));
        mock.fail_wds_get_profile = false;
    }

    // (c) If BOTH reconciliation UIM_GET_SLOTS_STATUS reads fail after remap+NAS failure:
    //     mapping MUST be marked unknown, QuerySlotMappings MUST fail (no stale slot), and Connect MUST fail
    //     until a verified Query/SetSlotMappings succeeds!
    mock.fail_nas_bind = false;
    mock.fail_second_uim_switch = false;
    qmi::StoreU32(sm.data() + 12, 0u);
    auto sreset0 = SendCmd(eng, 102, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sreset0.data(), sreset0.size(), dv));
    CHECK_EQ(dv.status, 0u);

    mock.uim_switch_calls = 0;
    mock.slots_status_calls = 0;
    // Allow 1st GetSlotsStatus (pre-remap) + 2nd GetSlotsStatus (post-remap verify), then fail reconciliation reads!
    mock.fail_slots_status_after_calls = 2u;
    mock.fail_nas_bind = true;
    mock.fail_second_uim_switch = true;
    qmi::StoreU32(sm.data() + 12, 1u);
    auto sunk = SendCmd(eng, 103, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sunk.data(), sunk.size(), dv));
    CHECK(dv.status != 0u);
    CHECK_EQ(dv.info_len, 0u);  // Must NOT report stale slot when mapping is unknown!
    CHECK(eng.IsSlotMappingUnknown());

    // QuerySlotMappings while still unverified must fail (never report stale slot)
    auto qsm_unk = SendCmd(eng, 104, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(qsm_unk.data(), qsm_unk.size(), dv));
    CHECK(dv.status != 0u);

    // Connect while mapping is unknown must fail (never bind WDS to unverified SIM)
    auto conn_unk = SendCmd(eng, 105, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo);
    CHECK(mbim::DecodeCommandDone(conn_unk.data(), conn_unk.size(), dv));
    CHECK(dv.status != 0u);

    // Once UIM_GET_SLOTS_STATUS recovers, QuerySlotMappings re-verifies actual hardware slot (1) and clears unknown!
    mock.fail_slots_status_after_calls = 0u;
    mock.fail_nas_bind = false;
    mock.fail_second_uim_switch = false;
    auto qsm_rec = SendCmd(eng, 106, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeQuery, {});
    CHECK(mbim::DecodeCommandDone(qsm_rec.data(), qsm_rec.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK(!eng.IsSlotMappingUnknown());
    CHECK_EQ(eng.ActiveSlot(), 1u);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 12), 1u);

    // Reset back to slot 0, then verify clean single-stack remap SIM2 onto logical 1 -> NAS=0 & WDS=1!
    qmi::StoreU32(sm.data() + 12, 0u);
    auto sback = SendCmd(eng, 12, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sback.data(), sback.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(eng.ActiveSlot(), 0u);

    mock.uim_switch_calls = 0;
    qmi::StoreU32(sm.data() + 12, 1u);
    auto sremap = SendCmd(eng, 13, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
    CHECK(mbim::DecodeCommandDone(sremap.data(), sremap.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(mock.uim_switch_calls, 1u);
    CHECK_EQ(eng.ActiveSlot(), 1u);
    CHECK_EQ(eng.ActiveLogicalSlot(), uint8_t(0));       // Remapped onto logical 1 -> Primary (0)
    CHECK_EQ(mock.last_nas_bound_sub, uint8_t(0));       // NAS Primary (0)
    auto cresp3 = SendCmd(eng, 14, mbim::kUuidBasicConnect, mm::cid::kConnect, mbim::kCommandTypeSet, cinfo);
    CHECK(mbim::DecodeCommandDone(cresp3.data(), cresp3.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(mock.last_wds_bound_sub[0], 1u);            // WDS Primary (1), matching logical 1!
}

EPI_TEST(VisibleProvidersScanAndManualRegister) {
    MockQmi mock;
    mock.op_mode = 0;  // ONLINE
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[64];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    // Query MBIM_CID_VISIBLE_PROVIDERS (8) with Action=0 (FullScan)
    std::vector<uint8_t> scan_req(4, 0);
    auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kVisibleProviders, mbim::kCommandTypeQuery, scan_req);
    mbim::CommandDoneView dv{};
    CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 2u);  // 2 visible providers
    const uint32_t off0 = qmi::LoadU32(dv.info_buf + 4);
    const uint32_t sz0  = qmi::LoadU32(dv.info_buf + 8);
    CHECK(mbim::ValidateOffsetSize(dv.info_len, off0, sz0));
    CHECK_EQ(ReadUtf16Field(dv.info_buf + off0, sz0, 0), std::string("44020"));
    CHECK_EQ(ReadUtf16Field(dv.info_buf + off0, sz0, 12), std::string("SoftBank"));
    CHECK((qmi::LoadU32(dv.info_buf + off0 + 8) & 0x19u) == 0x19u);  // Home(1)|Visible(8)|Registered(10)

    const uint32_t off1 = qmi::LoadU32(dv.info_buf + 12);
    const uint32_t sz1  = qmi::LoadU32(dv.info_buf + 16);
    CHECK(mbim::ValidateOffsetSize(dv.info_len, off1, sz1));
    CHECK_EQ(ReadUtf16Field(dv.info_buf + off1, sz1, 0), std::string("44051"));
    CHECK_EQ(ReadUtf16Field(dv.info_buf + off1, sz1, 12), std::string("KDDI"));

    // Set MBIM_CID_REGISTER_STATE (9) Manual selection -> PLMN 44051 LTE
    uint8_t rbuf[64] = {};
    mm::InfoBufWriter rw(rbuf, sizeof(rbuf), 16u);
    rw.AppendAsciiUtf16Le(0u, "44051");
    rw.PutU32(8u, 1u);                    // Manual
    rw.PutU32(12u, mm::data_class::kLte); // LTE
    CHECK(rw.Ok());
    std::vector<uint8_t> rinfo(rbuf, rbuf + rw.Size());
    auto mresp = SendCmd(eng, 3, mbim::kUuidBasicConnect, mm::cid::kRegisterState, mbim::kCommandTypeSet, rinfo);
    CHECK(mbim::DecodeCommandDone(mresp.data(), mresp.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(mock.last_reg_action, uint8_t(2));
    CHECK_EQ(mock.last_reg_mcc, uint16_t(440));
    CHECK_EQ(mock.last_reg_mnc, uint16_t(51));
    CHECK_EQ(mock.last_reg_rat, uint8_t(8));

    // Set MBIM_CID_REGISTER_STATE (9) Automatic selection
    std::vector<uint8_t> auto_req(16, 0);
    auto aresp = SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kRegisterState, mbim::kCommandTypeSet, auto_req);
    CHECK(mbim::DecodeCommandDone(aresp.data(), aresp.size(), dv));
    CHECK_EQ(dv.status, 0u);
    CHECK_EQ(mock.last_reg_action, uint8_t(1));
}

EPI_TEST(SmsAllFiveCidsAndMtIndications) {
    MockQmi mock;
    mock.op_mode = 0;
    mock.wms_fail_uim_store = true;  // Force fallback to NV (1) storage
    mock.wms_reject_multi_route = true;  // Force fallback to single class-NONE route
    mock.wms_msgs = {
        {1u, 0u, 1u, 6u, {0x00, 0x04, 0x0B, 0x91, 0x18, 0x09, 0x11, 0x22, 0x33, 0x00, 0x00, 0x03, 0xC8, 0x32, 0x9B}},
        {1u, 2u, 0u, 6u, {0x00, 0x04, 0x04, 0x81, 0x12, 0x34, 0x00, 0x00, 0x02, 0xC1, 0x30}},
        {1u, 5u, 2u, 6u, {0x00, 0x01, 0x00, 0x0B, 0x91, 0x18, 0x09, 0x44, 0x55, 0x66, 0x00, 0x00, 0x02, 0x41, 0x30}},
    };
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[1024];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    mbim::CommandDoneView dv{};
    // 1. CID 1 Query (SMS_CONFIGURATION): NV fallback (max=100), SMSC "+81903101652"
    {
        auto resp = SendCmd(eng, 2, mbim::kUuidSms, mm::cid::kSmsConfiguration, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 1u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 0u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), 100u);
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 16), std::string("+81903101652"));
        CHECK_EQ(mock.wms_init_count, 1u);
        CHECK_EQ(mock.wms_last_bound_sub, uint8_t(0));
    }

    // 1b. CID 1 Set (SMS_CONFIGURATION): update SMSC with leading '+' -> type "145", stripped digits
    {
        mbim::InfoBufferBuilder b(12);
        b.PutU32(0, 0u);  // PDU
        b.AppendAsciiAsUtf16Le(4, "+819099998888");
        auto resp = SendCmd(eng, 3, mbim::kUuidSms, mm::cid::kSmsConfiguration, mbim::kCommandTypeSet, b.Take());
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(mock.wms_smsc_type, std::string("145"));
        CHECK_EQ(mock.wms_smsc_digits, std::string("819099998888"));
        CHECK_EQ(ReadUtf16Field(dv.info_buf, dv.info_len, 16), std::string("+819099998888"));

        // Reject non-PDU format
        std::vector<uint8_t> bad(12, 0);
        qmi::StoreU32(bad.data(), 1u);  // CDMA format rejected
        resp = SendCmd(eng, 4, mbim::kUuidSms, mm::cid::kSmsConfiguration, mbim::kCommandTypeSet, bad);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mm::status::kInvalidParameters);
    }

    // 2. CID 2 Query (SMS_READ): Index=0 rejected, Index=1 -> qmi_idx=0 (New=0, PduDataOffset=16), All -> 3 entries
    {
        std::vector<uint8_t> rreq(12, 0);
        qmi::StoreU32(rreq.data() + 4, 1u);  // Flag = Index
        qmi::StoreU32(rreq.data() + 8, 0u);  // Invalid 0 index
        auto resp = SendCmd(eng, 5, mbim::kUuidSms, mm::cid::kSmsRead, mbim::kCommandTypeQuery, rreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mm::status::kInvalidParameters);

        qmi::StoreU32(rreq.data() + 8, 1u);  // 1-based -> qmi_idx = 0
        resp = SendCmd(eng, 6, mbim::kUuidSms, mm::cid::kSmsRead, mbim::kCommandTypeQuery, rreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 0u);  // PDU
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 1u);  // 1 record
        const uint32_t off0 = qmi::LoadU32(dv.info_buf + 8);
        const uint32_t sz0 = qmi::LoadU32(dv.info_buf + 12);
        CHECK(mbim::ValidateOffsetSize(dv.info_len, off0, sz0));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + off0 + 0), 1u);   // MessageIndex = 1
        CHECK_EQ(qmi::LoadU32(dv.info_buf + off0 + 4), 0u);   // QMI tag 1 -> MBIM 0 (New)
        CHECK_EQ(qmi::LoadU32(dv.info_buf + off0 + 8), 16u);  // PduDataOffset relative to record start
        CHECK_EQ(qmi::LoadU32(dv.info_buf + off0 + 12), 15u);

        // Batch read All (Flag=0): parses WMS_LIST_MESSAGES u32 count!
        qmi::StoreU32(rreq.data() + 4, 0u);
        qmi::StoreU32(rreq.data() + 8, 0u);
        resp = SendCmd(eng, 7, mbim::kUuidSms, mm::cid::kSmsRead, mbim::kCommandTypeQuery, rreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 3u);
        // Check tag mapping: qmi 0->1(Old), 1->0(New), 2->3(Sent)
        const uint32_t r0 = qmi::LoadU32(dv.info_buf + 8);
        const uint32_t r1 = qmi::LoadU32(dv.info_buf + 16);
        const uint32_t r2 = qmi::LoadU32(dv.info_buf + 24);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + r0 + 0), 1u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + r0 + 4), 0u);  // New
        CHECK_EQ(qmi::LoadU32(dv.info_buf + r1 + 0), 3u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + r1 + 4), 1u);  // Old
        CHECK_EQ(qmi::LoadU32(dv.info_buf + r2 + 0), 6u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + r2 + 4), 3u);  // Sent

        // Batch read New (Flag=2) -> only 1 entry (index 1)
        qmi::StoreU32(rreq.data() + 4, 2u);
        resp = SendCmd(eng, 8, mbim::kUuidSms, mm::cid::kSmsRead, mbim::kCommandTypeQuery, rreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 1u);
    }

    // 3. CID 3 Set (SMS_SEND): PduDataOffset relative to info+4!
    {
        const std::vector<uint8_t> submit_pdu = {0x00, 0x11, 0x00, 0x0B, 0x91, 0x18, 0x09, 0x11, 0x22, 0x33, 0x00, 0x00, 0xAA, 0x02, 0x48, 0x32};
        std::vector<uint8_t> sreq(12 + submit_pdu.size(), 0);
        qmi::StoreU32(sreq.data() + 0, 0u);   // SmsFormat = PDU
        qmi::StoreU32(sreq.data() + 4, 8u);   // PduDataOffset = 8 (relative to offset +4 -> info+12)
        qmi::StoreU32(sreq.data() + 8, static_cast<uint32_t>(submit_pdu.size()));
        std::memcpy(sreq.data() + 12, submit_pdu.data(), submit_pdu.size());

        auto resp = SendCmd(eng, 9, mbim::kUuidSms, mm::cid::kSmsSend, mbim::kCommandTypeSet, sreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(dv.info_len, 4u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf), 42u);
        CHECK(mock.wms_last_sent_pdu == submit_pdu);

        // Bounds check: offset < 8 rejected
        qmi::StoreU32(sreq.data() + 4, 4u);
        resp = SendCmd(eng, 10, mbim::kUuidSms, mm::cid::kSmsSend, mbim::kCommandTypeSet, sreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mm::status::kInvalidParameters);
    }

    // 4. CID 5 Query (SMS_MESSAGE_STORE_STATUS): unread index 1, full when free==0
    {
        mock.wms_nv_free = 0u;
        auto resp = SendCmd(eng, 11, mbim::kUuidSms, mm::cid::kSmsMessageStoreStatus, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(dv.info_len, 8u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 0x03u);  // Full(1) | NewMessage(2)
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 4), 1u);     // qmi_idx 0 + 1
    }

    // 5. CID 4 Set (SMS_DELETE): index 0 rejected, index 3 (qmi_idx=2) deletes Old msg, All clears store
    {
        std::vector<uint8_t> dreq(8, 0);
        qmi::StoreU32(dreq.data() + 0, 1u);  // Index
        qmi::StoreU32(dreq.data() + 4, 0u);  // Invalid 0
        auto resp = SendCmd(eng, 12, mbim::kUuidSms, mm::cid::kSmsDelete, mbim::kCommandTypeSet, dreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mm::status::kInvalidParameters);

        qmi::StoreU32(dreq.data() + 4, 3u);  // qmi_idx = 2
        resp = SendCmd(eng, 13, mbim::kUuidSms, mm::cid::kSmsDelete, mbim::kCommandTypeSet, dreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(mock.wms_msgs.size(), size_t(2));

        // Delete New (Flag=2) -> removes qmi_idx 0, leaves Sent qmi_idx 5
        qmi::StoreU32(dreq.data() + 0, 2u);
        qmi::StoreU32(dreq.data() + 4, 0u);
        resp = SendCmd(eng, 14, mbim::kUuidSms, mm::cid::kSmsDelete, mbim::kCommandTypeSet, dreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK_EQ(mock.wms_msgs.size(), size_t(1));

        // Delete All (Flag=0)
        qmi::StoreU32(dreq.data() + 0, 0u);
        resp = SendCmd(eng, 15, mbim::kUuidSms, mm::cid::kSmsDelete, mbim::kCommandTypeSet, dreq);
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, mbim::status::kSuccess);
        CHECK(mock.wms_msgs.empty());
    }

    // 6. Unsolicited MT SMS: TLV 0x11 transfer_route_mt_message (ack_indicator=0 -> WMS_SEND_ACK!)
    {
        const std::vector<uint8_t> mt_pdu = {0x00, 0x04, 0x04, 0x81, 0x55, 0x66, 0x00, 0x00, 0x02, 0xC8, 0x32};
        std::vector<uint8_t> t11(8 + mt_pdu.size(), 0);
        t11[0] = 0u;  // SEND_ACK
        qmi::StoreU32(t11.data() + 1, 0x12345678u);
        t11[5] = 6u;  // GW_PP
        qmi::StoreU16(t11.data() + 6, static_cast<uint16_t>(mt_pdu.size()));
        std::memcpy(t11.data() + 8, mt_pdu.data(), mt_pdu.size());
        auto ind = qmi::MessageBuilder(qmi::kFlagIndication, 99, qmi::msg::kWmsSetEventReport)
                       .AddTlv(0x11, t11)
                       .Finish();
        mock.wms_ind_queue.push_back(ind);

        CHECK(eng.ProcessWmsIndications());
        CHECK_EQ(mock.wms_ack_count, 1u);
        CHECK_EQ(mock.wms_last_ack_txn, 0x12345678u);
        CHECK_EQ(mock.wms_last_ack_proto, uint8_t(1));
        CHECK_EQ(mock.wms_last_ack_ok, uint8_t(1));

        size_t ilen = 0;
        CHECK(eng.PopPendingIndication(obuf, sizeof(obuf), ilen));
        mbim::IndicateStatusView iv{};
        CHECK(mbim::DecodeIndicateStatus(obuf, ilen, iv));
        CHECK(std::memcmp(iv.service_uuid.data(), mm::kUuidSms, 16) == 0);
        CHECK_EQ(iv.cid, mm::cid::kSmsRead);
        CHECK_EQ(qmi::LoadU32(iv.info_buf + 4), 1u);
        CHECK_EQ(qmi::LoadU32(iv.info_buf + 16), 0u);  // synthetic index 0
        CHECK_EQ(qmi::LoadU32(iv.info_buf + 20), 0u);  // New
        CHECK_EQ(qmi::LoadU32(iv.info_buf + 24), 16u);
        CHECK_EQ(qmi::LoadU32(iv.info_buf + 28), static_cast<uint32_t>(mt_pdu.size()));
        CHECK(std::memcmp(iv.info_buf + 32, mt_pdu.data(), mt_pdu.size()) == 0);
    }

    // 7. Unsolicited MT SMS: TLV 0x10 mt_message (store-and-notify -> RAW_READ + CID 2 + CID 5!)
    {
        const std::vector<uint8_t> stored_pdu = {0x00, 0x04, 0x04, 0x81, 0x77, 0x88, 0x00, 0x00, 0x02, 0xD4, 0x34};
        mock.wms_msgs.push_back({1u, 7u, 1u, 6u, stored_pdu});
        uint8_t t10[5] = {1u, 7u, 0u, 0u, 0u};  // NV storage, mem_idx = 7
        auto ind = qmi::MessageBuilder(qmi::kFlagIndication, 100, qmi::msg::kWmsSetEventReport)
                       .AddTlv(0x10, t10, sizeof(t10))
                       .Finish();
        mock.wms_ind_queue.push_back(ind);

        CHECK(eng.ProcessWmsIndications());
        size_t ilen = 0;
        CHECK(eng.PopPendingIndication(obuf, sizeof(obuf), ilen));
        mbim::IndicateStatusView iv1{};
        CHECK(mbim::DecodeIndicateStatus(obuf, ilen, iv1));
        CHECK(std::memcmp(iv1.service_uuid.data(), mm::kUuidSms, 16) == 0);
        CHECK_EQ(iv1.cid, mm::cid::kSmsRead);
        CHECK_EQ(qmi::LoadU32(iv1.info_buf + 16), 8u);  // mem_idx 7 + 1 = 8
        CHECK_EQ(qmi::LoadU32(iv1.info_buf + 20), 0u);  // New

        CHECK(eng.PopPendingIndication(obuf, sizeof(obuf), ilen));
        mbim::IndicateStatusView iv2{};
        CHECK(mbim::DecodeIndicateStatus(obuf, ilen, iv2));
        CHECK(std::memcmp(iv2.service_uuid.data(), mm::kUuidSms, 16) == 0);
        CHECK_EQ(iv2.cid, mm::cid::kSmsMessageStoreStatus);
        CHECK_EQ(qmi::LoadU32(iv2.info_buf + 0), 2u);  // NewMessage
        CHECK_EQ(qmi::LoadU32(iv2.info_buf + 4), 8u);  // mem_idx 7 + 1 = 8
        CHECK(!eng.HasPendingIndication());
        CHECK(mock.wms_call_count >= 10u);
    }

    // 8. SIM slot switch re-binds & re-initializes WMS when WMS was active!
    {
        mock.slot1_active_dsds = true;
        std::vector<uint8_t> sm(16, 0);
        qmi::StoreU32(sm.data() + 0, 1u);
        qmi::StoreU32(sm.data() + 4, 12u);
        qmi::StoreU32(sm.data() + 8, 4u);
        qmi::StoreU32(sm.data() + 12, 1u);
        mbim::Uuid ms_ext_uuid{};
        std::memcpy(ms_ext_uuid.data(), mm::kUuidMsBasicConnectExt, 16u);
        auto sresp = SendCmd(eng, 16, ms_ext_uuid, mm::cid::kMsDeviceSlotMappings, mbim::kCommandTypeSet, sm);
        CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
        CHECK_EQ(dv.status, 0u);
        CHECK_EQ(mock.wms_init_count, 2u);
        CHECK_EQ(mock.wms_last_bound_sub, uint8_t(1));
    }
}

EPI_TEST(SignalGsmTlv12And5gNsaEndcAndRsrpSnr) {
    // 1. Verify qmi_services.hxx ParseNasSignalInfoResp reads GSM from TLV 0x12 (NOT 0x11!)
    {
        auto raw = qmi::MessageBuilder(qmi::kFlagResponse, 1, qmi::msg::kNasGetSignalInfo)
                       .AddSuccess()
                       .AddU8(0x11, static_cast<uint8_t>(int8_t(-110)))  // bogus HDR
                       .AddU8(0x12, static_cast<uint8_t>(int8_t(-73)))   // real GSM
                       .Finish();
        qmi::MessageView mv{};
        qmi::ResultCode rc{};
        qmi::NasSignalInfo sig{};
        CHECK(qmi::ParseMessage(qmi::ByteSpan(raw), mv));
        CHECK(qmi::ParseNasSignalInfoResp(mv, rc, sig) && rc.Ok());
        CHECK(sig.has_gsm);
        CHECK_EQ(sig.gsm_rssi, int8_t(-73));
    }

    // 2. Engine GSM-only signal state reads TLV 0x12 (NOT 0x11!) and keeps RsrpSnr absent
    MockQmi mock;
    mock.op_mode = 0;
    mock.has_lte_sig = false;
    mock.include_nr_sig = false;
    mock.include_gsm_sig = true;
    mock.gsm_hdr_bogus = -110;
    mock.gsm_rssi = -73;  // (-73 + 113) / 2 = 20
    mm::MbimQmiEngine eng(mock, mm::kMbimExVersion20);
    auto open = mbim::EncodeOpenMsg(1, 4096);
    uint8_t obuf[64];
    size_t olen = 0;
    CHECK(eng.HandleMessage(open.data(), open.size(), obuf, sizeof(obuf), olen));

    mbim::CommandDoneView dv{};
    {
        auto resp = SendCmd(eng, 2, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(dv.status, 0u);
        CHECK_EQ(dv.info_len, 28u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 20u);  // TLV 0x12 (-73 dBm)
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 20), 0u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 24), 0u);
    }

    // 3. LTE + EN-DC=1, DCNR=1 (restricted) and no NR signal -> stays LTE, Rssi populated
    mock.include_gsm_sig = false;
    mock.has_lte_sig = true;
    mock.include_nr_sig = false;
    mock.include_sys_info = true;
    mock.sys_info_endc = 1;
    mock.sys_info_dcnr = 1;
    {
        auto resp = SendCmd(eng, 3, mbim::kUuidBasicConnect, mm::cid::kPacketService, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), mm::data_class::kLte);

        auto sresp = SendCmd(eng, 4, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), mm::RsrpToMbimRssi(-92));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 20), 0u);
    }

    // 4. LTE + EN-DC=1, DCNR=0 -> 5G NSA detected! Without active NR RSRP, keep Rssi populated!
    mock.sys_info_dcnr = 0;
    {
        auto resp = SendCmd(eng, 5, mbim::kUuidBasicConnect, mm::cid::kPacketService, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), mm::data_class::k5gNsa);
        CHECK_EQ(qmi::LoadU64(dv.info_buf + 12), 150000000ULL);
        CHECK_EQ(qmi::LoadU64(dv.info_buf + 20), 1500000000ULL);

        auto sresp = SendCmd(eng, 6, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), mm::RsrpToMbimRssi(-92));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 20), 0u);
    }

    // 5. LTE + valid NR5G RSRP (-85 dBm, SNR 180) + LTE (-92 dBm, SNR 120) -> MBIM_RSRP_SNR (2 elements, Rssi=99)
    mock.include_nr_sig = true;
    mock.lte_rsrp = -92;   // -92 + 157 = 65
    mock.lte_snr_tenth_db = 120;  // (120 + 235)/5 = 71
    mock.nr_rsrp = -85;    // -85 + 157 = 72
    mock.nr_snr_tenth_db = 180;   // (180 + 235)/5 = 83
    {
        auto sresp = SendCmd(eng, 7, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
        CHECK_EQ(dv.info_len, 72u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 99u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 20), 28u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 24), 44u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 28), 2u);
        // Entry 0: LTE
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 32 + 0), 65u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 32 + 4), 71u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 32 + 16), mm::data_class::kLte);
        // Entry 1: 5G NSA
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 52 + 0), 72u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 52 + 4), 83u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 52 + 16), mm::data_class::k5gNsa);
    }

    // 6. 5G SA (radio_if=12) with NR5G only and invalid SNR (-32768 -> 128 unknown)
    mock.radio_if = 12;
    mock.has_lte_sig = false;
    mock.nr_rsrp = -100;  // -100 + 157 = 57
    mock.nr_snr_tenth_db = -32768;
    {
        auto resp = SendCmd(eng, 8, mbim::kUuidBasicConnect, mm::cid::kPacketService, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(resp.data(), resp.size(), dv));
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 8), mm::data_class::k5gSa);

        auto sresp = SendCmd(eng, 9, mbim::kUuidBasicConnect, mm::cid::kSignalState, mbim::kCommandTypeQuery, {});
        CHECK(mbim::DecodeCommandDone(sresp.data(), sresp.size(), dv));
        CHECK_EQ(dv.info_len, 52u);  // 28 + 4 + 20
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 0), 99u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 28), 1u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 32 + 0), 57u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 32 + 4), 128u);
        CHECK_EQ(qmi::LoadU32(dv.info_buf + 32 + 16), mm::data_class::k5gSa);
    }

    // 7. PDC indication parser accepts TLV 0x01 ind_result (SM7325 QMI PDC wire format)
    {
        const uint8_t ind_res[4] = {0, 0, 0, 0};
        const uint8_t act[5] = {4, 0xDE, 0xAD, 0xBE, 0xEF};
        auto sel_ind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kPdcGetSelectedConfig)
                           .AddTlv(0x01, ind_res, 4)
                           .AddTlv(0x10, act, sizeof(act))
                           .Finish();
        qmi::MessageView mv{};
        qmi::ResultCode rc{};
        qmi::PdcSelectedConfigInd sel{};
        CHECK(qmi::ParseMessage(qmi::ByteSpan(sel_ind), mv));
        CHECK(qmi::ParsePdcGetSelectedConfigInd(mv, rc, sel) && rc.Ok());
        CHECK_EQ(sel.active_id.size(), size_t(4));

        const uint8_t list_tlv[] = {1, 1, 0, 0, 0, 2, 0xAA, 0xBB};
        auto list_ind = qmi::MessageBuilder(qmi::kFlagIndication, 0, qmi::msg::kPdcListConfigs)
                            .AddTlv(0x01, ind_res, 4)
                            .AddTlv(0x11, list_tlv, sizeof(list_tlv))
                            .Finish();
        qmi::PdcListConfigsInd list{};
        CHECK(qmi::ParseMessage(qmi::ByteSpan(list_ind), mv));
        CHECK(qmi::ParsePdcListConfigsInd(mv, rc, list) && rc.Ok());
        CHECK_EQ(list.configs.size(), size_t(1));
        CHECK_EQ(list.configs[0].config_type, 1u);
        CHECK_EQ(list.configs[0].config_id.size(), size_t(2));
    }
}

int main() { return epi::test::Registry::Get().RunAll("mbim_qmi_map_test"); }
