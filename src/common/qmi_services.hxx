// SPDX-License-Identifier: MIT
// Verified SM7325 QMI service IDs and Stage 0 + Stage 1 request builders & response parsers.
// Pure C++17, zero WDK or Win32 dependencies.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "qmi_wire.hxx"

namespace epi::modem::qmi {

// Binary-verified SM7325 QMI service IDs (Nothing Phone 1 stock libqmiservices.so / lib-imscommon.so).
namespace svc {
constexpr uint32_t kWds = 0x0001;
constexpr uint32_t kDms = 0x0002;
constexpr uint32_t kNas = 0x0003;
constexpr uint32_t kQos = 0x0004;
constexpr uint32_t kWms = 0x0005;
constexpr uint32_t kVoice = 0x0009;
constexpr uint32_t kUim = 0x000B;
constexpr uint32_t kRmtfs = 0x000E;
constexpr uint32_t kImss = 0x0012;
constexpr uint32_t kWda = 0x001A;
constexpr uint32_t kImsa = 0x0021;
constexpr uint32_t kCoex = 0x0022;
constexpr uint32_t kPdc = 0x0024;
constexpr uint32_t kDsd = 0x002A;
constexpr uint32_t kSsctl = 0x002B;
constexpr uint32_t kDpm = 0x002F;
constexpr uint32_t kServregNotif = 0x0042;
constexpr uint32_t kImsdcm = 0x0302;

struct ServiceInfo {
    uint32_t id;
    uint32_t version;
    const char* name;
    const char* role;
};

constexpr ServiceInfo kKnownServices[] = {
    {kWds, 1, "WDS", "Packet data sessions (IPv4/IPv6/APN/DNS)"},
    {kDms, 1, "DMS", "Device identity, operating mode, SW version"},
    {kNas, 1, "NAS", "Registration, PLMN, LTE/5G NR signal"},
    {kQos, 1, "QOS", "Dedicated EPS/5GS bearers"},
    {kWms, 1, "WMS", "SMS (3GPP PDU / SMSoIP)"},
    {kVoice, 2, "VOICE", "CS & VoLTE/VoNR call control"},
    {kUim, 1, "UIM", "Dual-SIM status, ICCID/IMSI, PIN, APDU"},
    {kRmtfs, 1, "RMTFS", "AP-hosted CoW EFS server"},
    {kImss, 1, "IMSS", "IMS feature toggles & settings"},
    {kWda, 1, "WDA", "IPA/RMNET QMAPv4/v5 data format"},
    {kImsa, 1, "IMSA", "IMS registration & service status"},
    {kCoex, 1, "COEX", "WWAN/WLAN RF coexistence"},
    {kPdc, 1, "PDC", "Carrier MBN provisioning"},
    {kDsd, 1, "DSD", "Data system determination"},
    {kSsctl, 2, "SSCTL", "Subsystem restart/shutdown"},
    {kDpm, 1, "DPM", "Data Port Mapper (IPA HW pipes)"},
    {kServregNotif, 1, "SERVREG_NOTIF", "Modem PD liveness (msm/modem/root_pd)"},
    {kImsdcm, 1, "IMSDCM", "AP-hosted IMS Data Connection Manager"},
};
}  // namespace svc

// ============================================================================
// Message IDs
// ============================================================================
namespace msg {
// DMS (0x02)
constexpr uint16_t kDmsGetCapabilities = 0x0020;
constexpr uint16_t kDmsGetRev = 0x0023;
constexpr uint16_t kDmsGetMsisdn = 0x0024;
constexpr uint16_t kDmsGetIds = 0x0025;
constexpr uint16_t kDmsGetOperatingMode = 0x002D;
constexpr uint16_t kDmsSetOperatingMode = 0x002E;
constexpr uint16_t kDmsGetSwVersion = 0x0051;

// UIM (0x0B)
constexpr uint16_t kUimReadTransparent = 0x0020;
constexpr uint16_t kUimReadRecord = 0x0021;
constexpr uint16_t kUimVerifyPin = 0x0026;
constexpr uint16_t kUimGetCardStatus = 0x002F;
constexpr uint16_t kUimSwitchSlot = 0x0046;
constexpr uint16_t kUimGetSlotsStatus = 0x0047;

// NAS (0x03)
constexpr uint16_t kNasNetworkScan = 0x0021;
constexpr uint16_t kNasInitiateNetworkRegister = 0x0022;
constexpr uint16_t kNasGetServingSystem = 0x0024;
constexpr uint16_t kNasGetHomeNetwork = 0x0025;
constexpr uint16_t kNasGetSysSelPref = 0x0034;
constexpr uint16_t kNasBindSubscription = 0x0045;
constexpr uint16_t kNasGetSysInfo = 0x004D;
constexpr uint16_t kNasGetSignalInfo = 0x004F;
constexpr uint16_t kNasGetEndcStatus = 0x00E8;

// WMS (0x05) — binary-verified SM7325 libqmiservices.so & libqcrilNr.so
constexpr uint16_t kWmsSetEventReport = 0x0001;
constexpr uint16_t kWmsRawSend = 0x0020;
constexpr uint16_t kWmsRawRead = 0x0022;
constexpr uint16_t kWmsModifyTag = 0x0023;
constexpr uint16_t kWmsDelete = 0x0024;
constexpr uint16_t kWmsListMessages = 0x0031;
constexpr uint16_t kWmsSetRoutes = 0x0032;
constexpr uint16_t kWmsGetRoutes = 0x0033;
constexpr uint16_t kWmsGetSmscAddress = 0x0034;
constexpr uint16_t kWmsSetSmscAddress = 0x0035;
constexpr uint16_t kWmsGetStoreMaxSize = 0x0036;
constexpr uint16_t kWmsSendAck = 0x0037;
constexpr uint16_t kWmsSetPrimaryClient = 0x0045;
constexpr uint16_t kWmsGetServiceReadyStatus = 0x004A;
constexpr uint16_t kWmsBindSubscription = 0x004C;

// VOICE (0x09)
constexpr uint16_t kVoiceIndReg = 0x0003;
constexpr uint16_t kVoiceDialCall = 0x0020;
constexpr uint16_t kVoiceEndCall = 0x0021;
constexpr uint16_t kVoiceAnswerCall = 0x0022;
constexpr uint16_t kVoiceBurstDtmf = 0x0028;
constexpr uint16_t kVoiceStartContDtmf = 0x0029;
constexpr uint16_t kVoiceStopContDtmf = 0x002A;
constexpr uint16_t kVoiceAllCallStatusInd = 0x002E;
constexpr uint16_t kVoiceGetAllCallInfo = 0x002F;
constexpr uint16_t kVoiceManageCalls = 0x0031;
constexpr uint16_t kVoiceBindSubscription = 0x0044;

// IMSS (0x12)
constexpr uint16_t kImssSetServiceEnableConfig = 0x008F;
constexpr uint16_t kImssGetServiceEnableConfig = 0x0090;
constexpr uint16_t kImssBindSubscription = 0x0098;

// PDC (0x24) — verified from SM7325 libqmiservices.so (0x27=DELETE, 0x28=GET_CONFIG_INFO)
constexpr uint16_t kPdcReset = 0x0020;
constexpr uint16_t kPdcGetSelectedConfig = 0x0022;
constexpr uint16_t kPdcSetSelectedConfig = 0x0023;
constexpr uint16_t kPdcListConfigs = 0x0024;
constexpr uint16_t kPdcLoadConfig = 0x0025;
constexpr uint16_t kPdcActivateConfig = 0x0026;
constexpr uint16_t kPdcDeleteConfig = 0x0027;
constexpr uint16_t kPdcGetConfigInfo = 0x0028;
constexpr uint16_t kPdcDeactivateConfig = 0x0029;

// IMSA (0x21)
constexpr uint16_t kImsaGetRegStatus = 0x0020;
constexpr uint16_t kImsaGetSrvStatus = 0x0021;
constexpr uint16_t kImsaIndReg = 0x0022;
constexpr uint16_t kImsaRegStatusInd = 0x0023;
constexpr uint16_t kImsaSrvStatusInd = 0x0024;
constexpr uint16_t kImsaBindSubscription = 0x0033;

// SERVREG_NOTIF (0x42)
constexpr uint16_t kServregRegisterListener = 0x0020;
constexpr uint16_t kServregQueryState = 0x0021;

// DSD (0x2A) — binary-verified SM7325 libqmiservices.so / libqcrilNr.so
constexpr uint16_t kDsdGetSystemStatus = 0x0024;
constexpr uint16_t kDsdSwitchDds = 0x004E;
constexpr uint16_t kDsdGetCurrentDds = 0x004F;

// Stage 1 prep: DPM (0x2F), WDA (0x1A), WDS (0x01)
constexpr uint16_t kDpmOpenPort = 0x0020;
constexpr uint16_t kDpmClosePort = 0x0021;

constexpr uint16_t kWdaSetDataFormat = 0x0020;
constexpr uint16_t kWdaGetDataFormat = 0x0021;

constexpr uint16_t kWdsStartNetworkInterface = 0x0020;
constexpr uint16_t kWdsStopNetworkInterface = 0x0021;
constexpr uint16_t kWdsGetPktSrvcStatus = 0x0022;
constexpr uint16_t kWdsModifyProfileSettings = 0x0028;
constexpr uint16_t kWdsGetProfileList = 0x002A;
constexpr uint16_t kWdsGetProfileSettings = 0x002B;
constexpr uint16_t kWdsGetRuntimeSettings = 0x002D;
constexpr uint16_t kWdsSetClientIpFamilyPref = 0x004D;
constexpr uint16_t kWdsSetLteAttachPdnList = 0x0093;
constexpr uint16_t kWdsGetLteAttachPdnList = 0x0094;
constexpr uint16_t kWdsBindMuxDataPort = 0x00A2;
constexpr uint16_t kWdsBindSubscription = 0x00AF;
constexpr uint16_t kWdsGetBindSubscription = 0x00B0;
}  // namespace msg

// ============================================================================
// Common empty request builder
// ============================================================================
inline std::vector<uint8_t> BuildEmptyReq(uint16_t txn_id, uint16_t msg_id) {
    return MessageBuilder(kFlagRequest, txn_id, msg_id).Finish();
}

// ============================================================================
// DMS (0x02)
// ============================================================================
struct DmsIds {
    std::string esn;
    std::string imei;
    std::string meid;
    std::string imeisv;
};

inline bool ParseDmsIdsResp(const MessageView& m, ResultCode& rc, DmsIds& out) {
    out = DmsIds{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10)) out.esn = t->AsString();
    if (const auto* t = m.FindTlv(0x11)) out.imei = t->AsString();
    if (const auto* t = m.FindTlv(0x12)) out.meid = t->AsString();
    if (const auto* t = m.FindTlv(0x13)) out.imeisv = t->AsString();
    return true;
}

inline bool ParseDmsStringResp(const MessageView& m, ResultCode& rc, std::string& out, uint8_t tlv_type = 0x01) {
    out.clear();
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(tlv_type)) out = t->AsString();
    return true;
}

inline bool ParseDmsOperatingModeResp(const MessageView& m, ResultCode& rc, uint8_t& mode) {
    mode = 0xFF;
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    const auto* t = m.FindTlv(0x01);
    return t && t->AsU8(mode);
}

inline const char* DmsOperatingModeName(uint8_t mode) {
    switch (mode) {
        case 0: return "ONLINE";
        case 1: return "LOW_POWER (AIRPLANE)";
        case 2: return "FACTORY_TEST";
        case 3: return "OFFLINE";
        case 4: return "RESETTING";
        case 5: return "SHUTTING_DOWN";
        case 6: return "PERSISTENT_LOW_POWER";
        case 7: return "MODE_ONLY_LOW_POWER";
        default: return "UNKNOWN";
    }
}

// ============================================================================
// UIM (0x0B)
// ============================================================================
struct UimAppInfo {
    uint8_t app_type = 0;   // 1=SIM, 2=USIM, 3=RUIM, 4=CSIM, 5=ISIM
    uint8_t app_state = 0;  // 0=Unknown, 1=Detected, 2=PIN1_OR_UPIN_REQ, ..., 7=Ready
    uint8_t perso_state = 0;
    uint8_t perso_feature = 0;
    uint8_t perso_retries = 0;
    uint8_t perso_unblock_retries = 0;
    std::vector<uint8_t> aid;
    uint8_t upin_replaces_pin1 = 0;
    uint8_t pin1_state = 0;
    uint8_t pin1_retries = 0;
    uint8_t puk1_retries = 0;
    uint8_t pin2_state = 0;
    uint8_t pin2_retries = 0;
    uint8_t puk2_retries = 0;
};

struct UimCardInfo {
    uint8_t card_state = 0;  // 0=Absent, 1=Present, 2=Error
    uint8_t upin_state = 0;
    uint8_t upin_retries = 0;
    uint8_t upuk_retries = 0;
    uint8_t error_code = 0;
    std::vector<UimAppInfo> apps;
};

struct UimCardStatus {
    uint16_t index_gw_pri = 0xFFFF;
    uint16_t index_1x_pri = 0xFFFF;
    uint16_t index_gw_sec = 0xFFFF;
    uint16_t index_1x_sec = 0xFFFF;
    std::vector<UimCardInfo> cards;
};

inline const char* UimCardStateName(uint8_t s) {
    switch (s) {
        case 0: return "ABSENT";
        case 1: return "PRESENT";
        case 2: return "ERROR";
        default: return "UNKNOWN";
    }
}

inline const char* UimAppTypeName(uint8_t t) {
    switch (t) {
        case 1: return "SIM";
        case 2: return "USIM";
        case 3: return "RUIM";
        case 4: return "CSIM";
        case 5: return "ISIM";
        default: return "UNKNOWN";
    }
}

inline const char* UimAppStateName(uint8_t s) {
    switch (s) {
        case 0: return "UNKNOWN";
        case 1: return "DETECTED";
        case 2: return "PIN1_REQ";
        case 3: return "PUK1_REQ";
        case 4: return "CHECK_PERSO";
        case 5: return "PIN1_PERM_BLOCKED";
        case 6: return "ILLEGAL";
        case 7: return "READY";
        default: return "OTHER";
    }
}

inline bool ParseUimCardStatusResp(const MessageView& m, ResultCode& rc, UimCardStatus& out) {
    out = UimCardStatus{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    const auto* t = m.FindTlv(0x10);
    if (!t || t->length < 9) return false;

    const uint8_t* p = t->data;
    const size_t end = t->length;
    out.index_gw_pri = LoadU16(p + 0);
    out.index_1x_pri = LoadU16(p + 2);
    out.index_gw_sec = LoadU16(p + 4);
    out.index_1x_sec = LoadU16(p + 6);
    const uint8_t num_cards = p[8];
    size_t pos = 9;

    for (uint8_t c = 0; c < num_cards; ++c) {
        if (end - pos < 6) return false;
        UimCardInfo card{};
        card.card_state = p[pos++];
        card.upin_state = p[pos++];
        card.upin_retries = p[pos++];
        card.upuk_retries = p[pos++];
        card.error_code = p[pos++];
        const uint8_t num_apps = p[pos++];
        for (uint8_t a = 0; a < num_apps; ++a) {
            if (end - pos < 7) return false;
            UimAppInfo app{};
            app.app_type = p[pos++];
            app.app_state = p[pos++];
            app.perso_state = p[pos++];
            app.perso_feature = p[pos++];
            app.perso_retries = p[pos++];
            app.perso_unblock_retries = p[pos++];
            const uint8_t aid_len = p[pos++];
            if (end - pos < static_cast<size_t>(aid_len) + 7) return false;
            app.aid.assign(p + pos, p + pos + aid_len);
            pos += aid_len;
            app.upin_replaces_pin1 = p[pos++];
            app.pin1_state = p[pos++];
            app.pin1_retries = p[pos++];
            app.puk1_retries = p[pos++];
            app.pin2_state = p[pos++];
            app.pin2_retries = p[pos++];
            app.puk2_retries = p[pos++];
            card.apps.push_back(std::move(app));
        }
        out.cards.push_back(std::move(card));
    }
    return true;
}

struct UimSlotInfo {
    uint8_t physical_card_status = 0;  // 0=Unknown, 1=Absent, 2=Present
    uint8_t physical_slot_status = 0;  // 0=Inactive, 1=Active
    uint8_t logical_slot = 0;
    std::vector<uint8_t> iccid_raw;
};

inline std::string DecodeSwappedBcd(const std::vector<uint8_t>& raw) {
    std::string out;
    out.reserve(raw.size() * 2);
    for (uint8_t b : raw) {
        const uint8_t lo = b & 0x0Fu;
        const uint8_t hi = (b >> 4) & 0x0Fu;
        if (lo <= 9) out.push_back(static_cast<char>('0' + lo));
        if (hi <= 9) out.push_back(static_cast<char>('0' + hi));
    }
    return out;
}

// Decodes 3GPP TS 31.102 EF_IMSI (byte0 = length, byte1 low nibble = parity, upper nibble = 1st digit).
inline std::string DecodeEfImsi(const std::vector<uint8_t>& raw) {
    if (raw.size() < 2) return {};
    const size_t n = raw[0];
    if (n == 0 || 1 + n > raw.size()) return {};
    std::string out;
    const uint8_t first = (raw[1] >> 4) & 0x0Fu;
    if (first <= 9) out.push_back(static_cast<char>('0' + first));
    for (size_t i = 2; i < 1 + n; ++i) {
        const uint8_t lo = raw[i] & 0x0Fu;
        const uint8_t hi = (raw[i] >> 4) & 0x0Fu;
        if (lo <= 9) out.push_back(static_cast<char>('0' + lo));
        if (hi <= 9) out.push_back(static_cast<char>('0' + hi));
    }
    return out;
}

inline bool ParseUimSlotsStatusResp(const MessageView& m, ResultCode& rc, std::vector<UimSlotInfo>& out) {
    out.clear();
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    const auto* t = m.FindTlv(0x10);
    if (!t || t->length < 1) return false;

    const uint8_t* p = t->data;
    const size_t end = t->length;
    const uint8_t num_slots = p[0];
    size_t pos = 1;
    for (uint8_t i = 0; i < num_slots; ++i) {
        if (end - pos < 10) return false;
        UimSlotInfo s{};
        s.physical_card_status = static_cast<uint8_t>(LoadU32(p + pos));
        pos += 4;
        s.physical_slot_status = static_cast<uint8_t>(LoadU32(p + pos));
        pos += 4;
        s.logical_slot = p[pos++];
        const uint8_t iccid_len = p[pos++];
        if (end - pos < iccid_len) return false;
        s.iccid_raw.assign(p + pos, p + pos + iccid_len);
        pos += iccid_len;
        out.push_back(std::move(s));
    }
    return true;
}

// UIM_READ_TRANSPARENT (0x0020): session_type 0=PRIMARY_GW_PROVISIONING, 2=SECONDARY_GW, 6=CARD_ON_SLOT1, 7=SLOT2
inline std::vector<uint8_t> BuildUimReadTransparentReq(uint16_t txn_id, uint8_t session_type, uint16_t file_id,
                                                       const std::vector<uint8_t>& path, uint16_t offset = 0,
                                                       uint16_t length = 0) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kUimReadTransparent);
    const uint8_t sess[2] = {session_type, 0};  // aid_len = 0
    b.AddTlv(0x01, sess, sizeof(sess));

    std::vector<uint8_t> fid(3 + path.size(), 0);
    StoreU16(fid.data(), file_id);
    fid[2] = static_cast<uint8_t>(path.size());
    if (!path.empty()) std::memcpy(fid.data() + 3, path.data(), path.size());
    b.AddTlv(0x02, fid);

    uint8_t rt[4];
    StoreU16(rt, offset);
    StoreU16(rt + 2, length);
    b.AddTlv(0x03, rt, sizeof(rt));
    return b.Finish();
}

struct UimReadResult {
    uint8_t sw1 = 0;
    uint8_t sw2 = 0;
    std::vector<uint8_t> content;
};

inline bool ParseUimReadTransparentResp(const MessageView& m, ResultCode& rc, UimReadResult& out) {
    out = UimReadResult{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* cr = m.FindTlv(0x10); cr && cr->length >= 2) {
        out.sw1 = cr->data[0];
        out.sw2 = cr->data[1];
    }
    const auto* rr = m.FindTlv(0x11);
    if (!rr || rr->length < 2) return false;
    const uint16_t len = LoadU16(rr->data);
    if (rr->length < 2 + static_cast<size_t>(len)) return false;
    out.content.assign(rr->data + 2, rr->data + 2 + len);
    return true;
}

// ============================================================================
// NAS (0x03)
// ============================================================================
struct NasServingSystem {
    uint8_t registration_state = 0;  // 0=NotReg, 1=Reg, 2=NotRegSearching, 3=Denied, 4=Unknown
    uint8_t cs_attach_state = 0;     // 1=Attached, 2=Detached
    uint8_t ps_attach_state = 0;
    uint8_t selected_network = 0;
    std::vector<uint8_t> radio_ifs;  // 4=GSM, 5=UMTS, 8=LTE, 12=5G_NR
    bool has_roaming = false;
    uint8_t roaming_indicator = 0;   // 0=Roaming, 1=Off(Home)
    bool has_plmn = false;
    uint16_t mcc = 0;
    uint16_t mnc = 0;
    std::string operator_name;
};

inline const char* NasRegStateName(uint8_t s) {
    switch (s) {
        case 0: return "NOT_REGISTERED";
        case 1: return "REGISTERED";
        case 2: return "SEARCHING";
        case 3: return "REGISTRATION_DENIED";
        case 4: return "UNKNOWN";
        default: return "OTHER";
    }
}

inline const char* NasRadioIfName(uint8_t r) {
    switch (r) {
        case 0: return "NO_SVC";
        case 1: return "CDMA_1X";
        case 2: return "CDMA_EVDO";
        case 4: return "GSM";
        case 5: return "UMTS";
        case 8: return "LTE";
        case 9: return "TD_SCDMA";
        case 12: return "5G_NR";
        default: return "UNKNOWN";
    }
}

inline bool ParseNasServingSystemResp(const MessageView& m, ResultCode& rc, NasServingSystem& out) {
    out = NasServingSystem{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    const auto* ss = m.FindTlv(0x01);
    if (!ss || ss->length < 5) return false;
    out.registration_state = ss->data[0];
    out.cs_attach_state = ss->data[1];
    out.ps_attach_state = ss->data[2];
    out.selected_network = ss->data[3];
    const uint8_t n_if = ss->data[4];
    if (ss->length < 5 + static_cast<size_t>(n_if)) return false;
    out.radio_ifs.assign(ss->data + 5, ss->data + 5 + n_if);

    if (const auto* r = m.FindTlv(0x10); r && r->length >= 1) {
        out.has_roaming = true;
        out.roaming_indicator = r->data[0];
    }
    if (const auto* plmn = m.FindTlv(0x12); plmn && plmn->length >= 5) {
        out.mcc = LoadU16(plmn->data);
        out.mnc = LoadU16(plmn->data + 2);
        const uint8_t desc_len = plmn->data[4];
        if (plmn->length >= 5 + static_cast<size_t>(desc_len)) {
            out.has_plmn = true;
            out.operator_name.assign(reinterpret_cast<const char*>(plmn->data + 5), desc_len);
        }
    }
    return true;
}

struct NasSignalInfo {
    bool has_gsm = false;
    int8_t gsm_rssi = 0;

    bool has_wcdma = false;
    int8_t wcdma_rssi = 0;
    int16_t wcdma_ecio = 0;

    bool has_lte = false;
    int8_t lte_rssi = 0;
    int8_t lte_rsrq = 0;
    int16_t lte_rsrp = 0;
    int16_t lte_snr_tenth_db = 0;

    bool has_nr5g = false;
    int16_t nr5g_rsrp = 0;
    int16_t nr5g_snr_tenth_db = 0;
    bool has_nr5g_rsrq = false;
    int16_t nr5g_rsrq = 0;
};

inline bool ParseNasSignalInfoResp(const MessageView& m, ResultCode& rc, NasSignalInfo& out) {
    out = NasSignalInfo{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;

    if (const auto* t = m.FindTlv(0x12); t && t->length >= 1) {
        out.has_gsm = true;
        out.gsm_rssi = static_cast<int8_t>(t->data[0]);
    }
    if (const auto* t = m.FindTlv(0x13); t && t->length >= 3) {
        out.has_wcdma = true;
        out.wcdma_rssi = static_cast<int8_t>(t->data[0]);
        out.wcdma_ecio = LoadI16(t->data + 1);
    }
    if (const auto* t = m.FindTlv(0x14); t && t->length >= 6) {
        out.has_lte = true;
        out.lte_rssi = static_cast<int8_t>(t->data[0]);
        out.lte_rsrq = static_cast<int8_t>(t->data[1]);
        out.lte_rsrp = LoadI16(t->data + 2);
        out.lte_snr_tenth_db = LoadI16(t->data + 4);
    }
    if (const auto* t = m.FindTlv(0x17); t && t->length >= 4) {
        out.has_nr5g = true;
        out.nr5g_rsrp = LoadI16(t->data);
        out.nr5g_snr_tenth_db = LoadI16(t->data + 2);
    }
    if (const auto* t = m.FindTlv(0x18); t && t->length >= 2) {
        out.has_nr5g_rsrq = true;
        out.nr5g_rsrq = LoadI16(t->data);
    }
    return true;
}

// ============================================================================
// PDC (0x24) — Carrier MBN configuration listing
// ============================================================================
constexpr uint32_t kPdcConfigTypePlatform = 0;  // mcfg_hw
constexpr uint32_t kPdcConfigTypeSoftware = 1;  // mcfg_sw

struct PdcConfigEntry {
    uint32_t config_type = 0;
    std::vector<uint8_t> config_id;
};

struct PdcListConfigsInd {
    uint32_t ind_token = 0;
    bool more_available = false;
    std::vector<PdcConfigEntry> configs;
};

// Verified from SM7325 libqmiservices.so & libqcrilNr.so (qmi_pdc_list_configs_follow_up_request):
//   OPT 0x10 u32 ind_token, OPT 0x11 u32 list_length, OPT 0x12 u8 multi_support (max_wire = 18).
inline std::vector<uint8_t> BuildPdcListConfigsReq(uint16_t txn_id, uint32_t ind_token = 1,
                                                   uint32_t list_length = 25, uint8_t multi_support = 1) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kPdcListConfigs);
    b.AddU32(0x10, ind_token);
    b.AddU32(0x11, list_length);
    b.AddU8(0x12, multi_support);
    return b.Finish();
}

inline bool ParsePdcIndResult(const MessageView& m, ResultCode& rc) {
    if (ParseResultCode(m, rc)) return true;
    // QMI PDC indications report qmi_response_type_v01 in TLV 0x01 rather than 0x02.
    if (const auto* t = m.FindTlv(0x01); t && t->length == 4) {
        rc.result = LoadU16(t->data);
        rc.error = LoadU16(t->data + 2);
        return true;
    }
    return false;
}

inline bool ParsePdcListConfigsInd(const MessageView& m, ResultCode& rc, PdcListConfigsInd& out) {
    out = PdcListConfigsInd{};
    if (!ParsePdcIndResult(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* tok = m.FindTlv(0x10)) tok->AsU32(out.ind_token);
    if (const auto* more = m.FindTlv(0x12); more && more->length >= 1) out.more_available = (more->data[0] != 0);
    if (const auto* list = m.FindTlv(0x11); list && list->length >= 1) {
        const uint8_t count = list->data[0];
        size_t pos = 1;
        for (uint8_t i = 0; i < count; ++i) {
            if (list->length - pos < 5) return false;
            PdcConfigEntry e{};
            e.config_type = LoadU32(list->data + pos);
            pos += 4;
            const uint8_t id_len = list->data[pos++];
            if (list->length - pos < id_len) return false;
            e.config_id.assign(list->data + pos, list->data + pos + id_len);
            pos += id_len;
            out.configs.push_back(std::move(e));
        }
    }
    return true;
}

inline std::vector<uint8_t> BuildPdcGetSelectedConfigReq(uint16_t txn_id, uint32_t config_type, uint32_t sub_id = 0) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kPdcGetSelectedConfig);
    b.AddU32(0x01, config_type);
    b.AddU32(0x10, sub_id);
    return b.Finish();
}

struct PdcSelectedConfigInd {
    std::vector<uint8_t> active_id;
    std::vector<uint8_t> pending_id;
};

inline bool ParsePdcGetSelectedConfigInd(const MessageView& m, ResultCode& rc, PdcSelectedConfigInd& out) {
    out = PdcSelectedConfigInd{};
    if (!ParsePdcIndResult(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* act = m.FindTlv(0x10); act && act->length >= 1) {
        const uint8_t len = act->data[0];
        if (act->length >= 1 + static_cast<size_t>(len)) {
            out.active_id.assign(act->data + 1, act->data + 1 + len);
        }
    }
    if (const auto* pend = m.FindTlv(0x11); pend && pend->length >= 1) {
        const uint8_t len = pend->data[0];
        if (pend->length >= 1 + static_cast<size_t>(len)) {
            out.pending_id.assign(pend->data + 1, pend->data + 1 + len);
        }
    }
    return true;
}

// ============================================================================
// IMSA (0x21) — IMS Registration & Service Status
// ============================================================================
struct ImsaRegStatus {
    bool has_legacy = false;
    uint8_t legacy_registered = 0;
    bool has_status = false;
    uint32_t status = 0;  // 0=NOT_REGISTERED, 1=REGISTERING, 2=REGISTERED, 3=LIMITED
    uint16_t error_code = 0;
    std::string error_string;
};

inline const char* ImsaRegStatusName(uint32_t s) {
    switch (s) {
        case 0: return "NOT_REGISTERED";
        case 1: return "REGISTERING";
        case 2: return "REGISTERED";
        case 3: return "LIMITED";
        default: return "UNKNOWN";
    }
}

inline bool ParseImsaRegStatusResp(const MessageView& m, ResultCode& rc, ImsaRegStatus& out) {
    out = ImsaRegStatus{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU8(out.legacy_registered)) out.has_legacy = true;
    if (const auto* t = m.FindTlv(0x11)) t->AsU16(out.error_code);
    if (const auto* t = m.FindTlv(0x12); t && t->AsU32(out.status)) out.has_status = true;
    if (const auto* t = m.FindTlv(0x13)) out.error_string = t->AsString();
    return true;
}

struct ImsaSrvStatus {
    bool sms_valid = false;
    uint32_t sms_status = 0;   // 0=NO_SERVICE, 1=LIMITED, 2=FULL_SERVICE
    bool voip_valid = false;
    uint32_t voip_status = 0;
    bool vt_valid = false;
    uint32_t vt_status = 0;
    bool sms_rat_valid = false;
    uint32_t sms_rat = 0;      // 0=WLAN, 1=IWLAN, 2=WWAN, 3=UNSPECIFIED
    bool voip_rat_valid = false;
    uint32_t voip_rat = 0;
    bool vt_rat_valid = false;
    uint32_t vt_rat = 0;
    bool ut_valid = false;
    uint32_t ut_status = 0;
    bool ut_rat_valid = false;
    uint32_t ut_rat = 0;
};

inline const char* ImsaServiceStateName(uint32_t s) {
    switch (s) {
        case 0: return "NO_SERVICE";
        case 1: return "LIMITED_SERVICE";
        case 2: return "FULL_SERVICE";
        default: return "UNKNOWN";
    }
}

// Verified from SM7325 libqmiservices.so (imsa RSP 0x21 / IND 0x24: all TLVs 0x10..0x1D are u32)
// and libqcrilNr.so (qcril_qmi_ims_create_ServiceStatusInfoList @ 0x921bac).
inline bool ParseImsaSrvStatusResp(const MessageView& m, ResultCode& rc, ImsaSrvStatus& out) {
    out = ImsaSrvStatus{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10); t && t->AsU32(out.sms_status)) out.sms_valid = true;
    if (const auto* t = m.FindTlv(0x11); t && t->AsU32(out.voip_status)) out.voip_valid = true;
    if (const auto* t = m.FindTlv(0x12); t && t->AsU32(out.vt_status)) out.vt_valid = true;
    if (const auto* t = m.FindTlv(0x13); t && t->AsU32(out.sms_rat)) out.sms_rat_valid = true;
    if (const auto* t = m.FindTlv(0x14); t && t->AsU32(out.voip_rat)) out.voip_rat_valid = true;
    if (const auto* t = m.FindTlv(0x15); t && t->AsU32(out.vt_rat)) out.vt_rat_valid = true;
    if (const auto* t = m.FindTlv(0x16); t && t->AsU32(out.ut_status)) out.ut_valid = true;
    if (const auto* t = m.FindTlv(0x17); t && t->AsU32(out.ut_rat)) out.ut_rat_valid = true;
    return true;
}

// ============================================================================
// SERVREG_NOTIF (0x42) — Modem PD Liveness (msm/modem/root_pd, inst 180)
// ============================================================================
constexpr uint32_t kServregStateDown = 0x0FFFFFFFu;
constexpr uint32_t kServregStateUp = 0x1FFFFFFFu;
constexpr uint32_t kServregStateEarlyDown = 0x2FFFFFFFu;
constexpr uint32_t kServregStateUninit = 0x7FFFFFFFu;

inline const char* ServregStateName(uint32_t s) {
    switch (s) {
        case kServregStateUp: return "UP";
        case kServregStateDown: return "DOWN";
        case kServregStateEarlyDown: return "EARLY_DOWN";
        case kServregStateUninit: return "UNINIT";
        default: return "UNKNOWN";
    }
}

inline std::vector<uint8_t> BuildServregQueryStateReq(uint16_t txn_id, const std::string& domain_path) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kServregQueryState).AddString(0x01, domain_path, false).Finish();
}

inline bool ParseServregQueryStateResp(const MessageView& m, ResultCode& rc, uint32_t& state_out) {
    state_out = kServregStateUninit;
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    const auto* t = m.FindTlv(0x10);
    return t && t->AsU32(state_out);
}

// ============================================================================
// Stage 1 Prep: DPM (0x2F), WDA (0x1A), WDS (0x01)
// ============================================================================
// Binary-verified from Nothing Phone (1) stock libdsutils.so::ds_get_epid @ 0x11cc8 ("rmnet_ipa"):
//   DATA_EP_TYPE_EMBEDDED = 0x04, epid/iface_id = 0x01.
// (0x02 is DATA_EP_TYPE_HSUSB, 0x03 is PCIE, 0x05 is BAM_DMUX.)
constexpr uint32_t kEpTypeEmbedded = 0x04;
constexpr uint32_t kDefaultIfaceId = 0x01;
constexpr uint32_t kDefaultConsumerPipe = 2;   // AP_MODEM_TX (IPA_CLIENT_APPS_LAN_WAN_PROD)
constexpr uint32_t kDefaultProducerPipe = 16;  // AP_MODEM_RX (IPA_CLIENT_APPS_WAN_CONS)

struct DpmHwDataPort {
    uint32_t ep_type = kEpTypeEmbedded;
    uint32_t iface_id = kDefaultIfaceId;
    uint32_t rx_id = kDefaultConsumerPipe;  // consumer pipe
    uint32_t tx_id = kDefaultProducerPipe;  // producer pipe
};

inline std::vector<uint8_t> BuildDpmOpenPortReq(uint16_t txn_id, const std::vector<DpmHwDataPort>& hw_ports) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kDpmOpenPort);
    if (!hw_ports.empty()) {
        std::vector<uint8_t> buf(1 + hw_ports.size() * 16, 0);
        buf[0] = static_cast<uint8_t>(hw_ports.size());
        for (size_t i = 0; i < hw_ports.size(); ++i) {
            uint8_t* p = buf.data() + 1 + i * 16;
            StoreU32(p + 0, hw_ports[i].ep_type);
            StoreU32(p + 4, hw_ports[i].iface_id);
            StoreU32(p + 8, hw_ports[i].rx_id);
            StoreU32(p + 12, hw_ports[i].tx_id);
        }
        b.AddTlv(0x11, buf);
    }
    return b.Finish();
}

constexpr uint32_t kWdaLinkProto802_3 = 0x01;
constexpr uint32_t kWdaLinkProtoRawIp = 0x02;
constexpr uint32_t kWdaAggQmap = 0x05;
constexpr uint32_t kWdaAggQmapV4 = 0x08;
constexpr uint32_t kWdaAggQmapV5 = 0x09;

constexpr uint32_t kDefaultDlMaxDatagrams = 16;   // Matches EpiIpa ep=16 pkt_limit=16
constexpr uint32_t kDefaultDlMaxSize = 15360;     // Matches EpiIpa ep=16 aggr_byte_limit=15 KiB
constexpr uint32_t kDefaultUlMaxDatagrams = 1;    // Matches EpiIpa ep=2 kIpaEpAggrDisable
constexpr uint32_t kDefaultUlMaxSize = 2048;

struct WdaDataFormat {
    uint8_t qos_format = 0;
    uint32_t link_protocol = kWdaLinkProtoRawIp;
    uint32_t ul_agg_protocol = kWdaAggQmapV5;
    uint32_t dl_agg_protocol = kWdaAggQmapV5;
    uint32_t dl_max_datagrams = kDefaultDlMaxDatagrams;
    uint32_t dl_max_size = kDefaultDlMaxSize;
    uint32_t ul_max_datagrams = kDefaultUlMaxDatagrams;
    uint32_t ul_max_size = kDefaultUlMaxSize;
    uint32_t ep_type = kEpTypeEmbedded;
    uint32_t ep_iface_id = kDefaultIfaceId;
};

inline std::vector<uint8_t> BuildWdaSetDataFormatReq(uint16_t txn_id, const WdaDataFormat& fmt) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kWdaSetDataFormat);
    b.AddU8(0x10, fmt.qos_format);
    b.AddU32(0x11, fmt.link_protocol);
    b.AddU32(0x12, fmt.ul_agg_protocol);
    b.AddU32(0x13, fmt.dl_agg_protocol);
    b.AddU32(0x15, fmt.dl_max_datagrams);
    b.AddU32(0x16, fmt.dl_max_size);
    uint8_t ep[8];
    StoreU32(ep, fmt.ep_type);
    StoreU32(ep + 4, fmt.ep_iface_id);
    b.AddTlv(0x17, ep, sizeof(ep));
    b.AddU32(0x1B, fmt.ul_max_datagrams);
    b.AddU32(0x1C, fmt.ul_max_size);
    return b.Finish();
}

inline bool ParseWdaDataFormatResp(const MessageView& m, ResultCode& rc, WdaDataFormat& out) {
    out = WdaDataFormat{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10)) t->AsU8(out.qos_format);
    if (const auto* t = m.FindTlv(0x11)) t->AsU32(out.link_protocol);
    if (const auto* t = m.FindTlv(0x12)) t->AsU32(out.ul_agg_protocol);
    if (const auto* t = m.FindTlv(0x13)) t->AsU32(out.dl_agg_protocol);
    if (const auto* t = m.FindTlv(0x15)) t->AsU32(out.dl_max_datagrams);
    if (const auto* t = m.FindTlv(0x16)) t->AsU32(out.dl_max_size);
    if (const auto* t = m.FindTlv(0x1B)) t->AsU32(out.ul_max_datagrams);
    if (const auto* t = m.FindTlv(0x1C)) t->AsU32(out.ul_max_size);
    return true;
}

inline std::vector<uint8_t> BuildWdsBindMuxDataPortReq(uint16_t txn_id, uint32_t ep_type, uint32_t iface_id,
                                                       uint8_t mux_id, uint32_t client_type = 1) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kWdsBindMuxDataPort);
    uint8_t ep[8];
    StoreU32(ep, ep_type);
    StoreU32(ep + 4, iface_id);
    b.AddTlv(0x10, ep, sizeof(ep));
    b.AddU8(0x11, mux_id);
    b.AddU32(0x13, client_type);
    return b.Finish();
}

// Verified from SM7325 libqcrilNr.so: WDS_BIND_SUBSCRIPTION (0x00AF) MAN 0x01 u32 is 1-based
// (1=PRIMARY, 2=SECONDARY, 3=TERTIARY), unlike IMSS/IMSA/VOICE which are 0-based.
inline std::vector<uint8_t> BuildWdsBindSubscriptionReq(uint16_t txn_id, uint32_t sub_id_zero_based) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kWdsBindSubscription)
        .AddU32(0x01, sub_id_zero_based + 1u)
        .Finish();
}

inline std::vector<uint8_t> BuildWdsSetIpFamilyReq(uint16_t txn_id, uint8_t ip_family) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kWdsSetClientIpFamilyPref).AddU8(0x01, ip_family).Finish();
}

constexpr uint8_t kWdsProfileType3gpp = 0;
constexpr uint8_t kWdsProfileType3gpp2 = 1;

constexpr uint8_t kWdsPdpTypeIpv4 = 0;
constexpr uint8_t kWdsPdpTypePpp = 1;
constexpr uint8_t kWdsPdpTypeIpv6 = 2;
constexpr uint8_t kWdsPdpTypeIpv4v6 = 3;

constexpr uint8_t kWdsAuthNone = 0;
constexpr uint8_t kWdsAuthPap = 1;
constexpr uint8_t kWdsAuthChap = 2;
constexpr uint8_t kWdsAuthBoth = 3;

inline const char* WdsPdpTypeName(uint8_t pdp) {
    switch (pdp) {
        case kWdsPdpTypeIpv4: return "IPv4";
        case kWdsPdpTypePpp: return "PPP";
        case kWdsPdpTypeIpv6: return "IPv6";
        case kWdsPdpTypeIpv4v6: return "IPv4v6";
        default: return "UNKNOWN";
    }
}

inline const char* WdsAuthPrefName(uint8_t auth) {
    switch (auth & 0x03u) {
        case kWdsAuthNone: return "NONE";
        case kWdsAuthPap: return "PAP";
        case kWdsAuthChap: return "CHAP";
        case kWdsAuthBoth: return "PAP|CHAP";
        default: return "UNKNOWN";
    }
}

struct WdsProfileEntry {
    uint8_t profile_type = 0;
    uint8_t profile_index = 0;
    std::string profile_name;
};

inline std::vector<uint8_t> BuildWdsGetProfileListReq(uint16_t txn_id, uint8_t profile_type = kWdsProfileType3gpp) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kWdsGetProfileList).AddU8(0x10, profile_type).Finish();
}

inline bool ParseWdsGetProfileListResp(const MessageView& m, ResultCode& rc, std::vector<WdsProfileEntry>& out) {
    out.clear();
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    const auto* t = m.FindTlv(0x01);
    if (!t || t->length < 1) return false;
    const uint8_t count = t->data[0];
    size_t pos = 1;
    for (uint8_t i = 0; i < count; ++i) {
        if (t->length - pos < 3) return false;
        WdsProfileEntry e{};
        e.profile_type = t->data[pos++];
        e.profile_index = t->data[pos++];
        const uint8_t name_len = t->data[pos++];
        if (t->length - pos < name_len) return false;
        e.profile_name.assign(reinterpret_cast<const char*>(t->data + pos), name_len);
        pos += name_len;
        out.push_back(std::move(e));
    }
    return true;
}

struct WdsProfileSettings {
    std::string profile_name;
    bool has_pdp_type = false;
    uint8_t pdp_type = 0;
    std::string apn;
    std::string username;
    std::string password;
    bool has_auth = false;
    uint8_t auth_pref = 0;
};

inline std::vector<uint8_t> BuildWdsGetProfileSettingsReq(uint16_t txn_id, uint8_t profile_index,
                                                          uint8_t profile_type = kWdsProfileType3gpp) {
    const uint8_t id[2] = {profile_type, profile_index};
    return MessageBuilder(kFlagRequest, txn_id, msg::kWdsGetProfileSettings).AddTlv(0x01, id, sizeof(id)).Finish();
}

inline bool ParseWdsGetProfileSettingsResp(const MessageView& m, ResultCode& rc, WdsProfileSettings& out) {
    out = WdsProfileSettings{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x10)) out.profile_name = t->AsString();
    if (const auto* t = m.FindTlv(0x11); t && t->AsU8(out.pdp_type)) out.has_pdp_type = true;
    if (const auto* t = m.FindTlv(0x14)) out.apn = t->AsString();
    if (const auto* t = m.FindTlv(0x1B)) out.username = t->AsString();
    if (const auto* t = m.FindTlv(0x1C)) out.password = t->AsString();
    if (const auto* t = m.FindTlv(0x1D); t && t->AsU8(out.auth_pref)) out.has_auth = true;
    return true;
}

inline std::vector<uint8_t> BuildWdsModifyProfileSettingsReq(uint16_t txn_id, uint8_t profile_index,
                                                             const std::string& apn, uint8_t pdp_type,
                                                             uint8_t auth_pref, const std::string& username,
                                                             const std::string& password,
                                                             uint8_t profile_type = kWdsProfileType3gpp) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kWdsModifyProfileSettings);
    const uint8_t id[2] = {profile_type, profile_index};
    b.AddTlv(0x01, id, sizeof(id));
    b.AddU8(0x11, pdp_type);
    b.AddString(0x14, apn, false);
    b.AddString(0x1B, username, false);
    b.AddString(0x1C, password, false);
    b.AddU8(0x1D, auth_pref);
    return b.Finish();
}

struct WdsLteAttachPdnList {
    std::vector<uint16_t> current;
    std::vector<uint16_t> pending;
};

inline bool ParseWdsGetLteAttachPdnListResp(const MessageView& m, ResultCode& rc, WdsLteAttachPdnList& out) {
    out = WdsLteAttachPdnList{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    auto parse_u16_list = [](const TlvView* t, std::vector<uint16_t>& dst) -> bool {
        if (!t || t->length < 1) return false;
        const uint8_t n = t->data[0];
        if (t->length < 1 + static_cast<size_t>(n) * 2u) return false;
        for (uint8_t i = 0; i < n; ++i) {
            dst.push_back(LoadU16(t->data + 1 + static_cast<size_t>(i) * 2u));
        }
        return true;
    };
    if (const auto* t = m.FindTlv(0x10)) {
        if (!parse_u16_list(t, out.current)) return false;
    }
    if (const auto* t = m.FindTlv(0x11)) {
        if (!parse_u16_list(t, out.pending)) return false;
    }
    return true;
}

inline std::vector<uint8_t> BuildWdsSetLteAttachPdnListReq(uint16_t txn_id,
                                                           const std::vector<uint16_t>& profile_ids,
                                                           uint8_t action = 1) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kWdsSetLteAttachPdnList);
    std::vector<uint8_t> buf(1 + profile_ids.size() * 2u, 0);
    buf[0] = static_cast<uint8_t>(profile_ids.size());
    for (size_t i = 0; i < profile_ids.size(); ++i) {
        StoreU16(buf.data() + 1 + i * 2u, profile_ids[i]);
    }
    b.AddTlv(0x01, buf);
    if (action != 0) b.AddU8(0x10, action);  // 1=NONE, 2=DETACH_OR_PDN_DISCONNECT
    return b.Finish();
}

inline std::vector<uint8_t> BuildWdsStartNetworkReq(uint16_t txn_id, const std::string& apn, uint8_t ip_family = 4,
                                                    uint8_t auth_pref = 0, const std::string& username = {},
                                                    const std::string& password = {},
                                                    uint8_t profile_index = 0, uint8_t call_type = 0) {
    MessageBuilder b(kFlagRequest, txn_id, msg::kWdsStartNetworkInterface);
    if (!apn.empty()) b.AddString(0x14, apn, false);
    if (auth_pref != 0 || !username.empty() || !password.empty()) {
        b.AddU8(0x16, auth_pref);
        if (!username.empty()) b.AddString(0x17, username, false);
        if (!password.empty()) b.AddString(0x18, password, false);
    }
    b.AddU8(0x19, ip_family);
    if (profile_index != 0) b.AddU8(0x31, profile_index);  // 3GPP profile index (SM7325 libdsi_netctrl)
    if (call_type != 0) b.AddU8(0x35, call_type);          // 1 = EMBEDDED (SM7325 libqdi)
    return b.Finish();
}

inline bool ParseWdsStartNetworkResp(const MessageView& m, ResultCode& rc, uint32_t& pkt_handle) {
    pkt_handle = 0;
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    const auto* t = m.FindTlv(0x01);
    return t && t->AsU32(pkt_handle);
}

inline std::vector<uint8_t> BuildWdsStopNetworkReq(uint16_t txn_id, uint32_t pkt_handle) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kWdsStopNetworkInterface).AddU32(0x01, pkt_handle).Finish();
}

struct WdsRuntimeSettings {
    bool has_ipv4 = false;
    uint32_t ipv4_addr = 0;  // host-order packed from QMI u32
    uint32_t ipv4_subnet = 0;
    uint32_t ipv4_gateway = 0;
    uint32_t ipv4_dns1 = 0;
    uint32_t ipv4_dns2 = 0;

    bool has_ipv6 = false;
    std::array<uint8_t, 16> ipv6_addr{};
    uint8_t ipv6_prefix_len = 0;
    std::array<uint8_t, 16> ipv6_gateway{};
    uint8_t ipv6_gateway_prefix_len = 0;
    std::array<uint8_t, 16> ipv6_dns1{};
    std::array<uint8_t, 16> ipv6_dns2{};

    uint32_t mtu = 0;
};

inline std::vector<uint8_t> BuildWdsGetRuntimeSettingsReq(uint16_t txn_id, uint32_t requested_mask = 0x00002310u) {
    return MessageBuilder(kFlagRequest, txn_id, msg::kWdsGetRuntimeSettings).AddU32(0x10, requested_mask).Finish();
}

inline bool ParseWdsRuntimeSettingsResp(const MessageView& m, ResultCode& rc, WdsRuntimeSettings& out) {
    out = WdsRuntimeSettings{};
    if (!ParseResultCode(m, rc)) return false;
    if (!rc.Ok()) return true;
    if (const auto* t = m.FindTlv(0x15)) t->AsU32(out.ipv4_dns1);
    if (const auto* t = m.FindTlv(0x16)) t->AsU32(out.ipv4_dns2);
    if (const auto* t = m.FindTlv(0x1E); t && t->AsU32(out.ipv4_addr)) out.has_ipv4 = true;
    if (const auto* t = m.FindTlv(0x20)) t->AsU32(out.ipv4_gateway);
    if (const auto* t = m.FindTlv(0x21)) t->AsU32(out.ipv4_subnet);
    if (const auto* t = m.FindTlv(0x25); t && t->length == 17) {
        out.has_ipv6 = true;
        std::memcpy(out.ipv6_addr.data(), t->data, 16);
        out.ipv6_prefix_len = t->data[16];
    }
    if (const auto* t = m.FindTlv(0x26); t && t->length == 17) {
        std::memcpy(out.ipv6_gateway.data(), t->data, 16);
        out.ipv6_gateway_prefix_len = t->data[16];
    }
    if (const auto* t = m.FindTlv(0x27); t && t->length == 16) std::memcpy(out.ipv6_dns1.data(), t->data, 16);
    if (const auto* t = m.FindTlv(0x28); t && t->length == 16) std::memcpy(out.ipv6_dns2.data(), t->data, 16);
    if (const auto* t = m.FindTlv(0x29)) t->AsU32(out.mtu);
    return true;
}

}  // namespace epi::modem::qmi
