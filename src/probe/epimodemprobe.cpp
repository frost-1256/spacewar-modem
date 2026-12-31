// SPDX-License-Identifier: MIT
// Stage 0 ARM64 strictly read-only QMI modem diagnostic CLI over \\.\IPC.
// Commands: check | info | sim | net | pdc | ims | all

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "../common/phone_ipc.hxx"
#include "../common/qmi_ims.hxx"
#include "../common/qmi_services.hxx"
#include "../common/qmi_wire.hxx"
#include "../common/sms_ipc.hxx"
#include "../transport/ipcr_win.hxx"

namespace {

using namespace epi::modem;

struct CliOptions {
    std::string command;
    uint32_t timeout_ms = 3000;
    bool verbose = false;
    std::string apn;
    std::string user;
    std::string pass;
    std::string auth = "none";  // none|pap|chap|both
    std::string pdp = "ipv4v6"; // ipv4|ipv6|ipv4v6
    uint8_t profile = 1;
    bool reattach = false;
    uint8_t mux_id = 0x81;
    uint32_t ep_type = qmi::kEpTypeEmbedded;
    uint32_t iface_id = qmi::kDefaultIfaceId;
    uint32_t rx_pipe = qmi::kDefaultConsumerPipe;
    uint32_t tx_pipe = qmi::kDefaultProducerPipe;
    uint32_t hold_sec = 0;
    bool stop_after = false;
    uint32_t sub_id = 0;  // 0=Primary/SIM1, 1=Secondary/SIM2
    // Stage 3A/3B options
    bool has_volte = false;
    uint8_t volte_val = 1;
    bool has_vt = false;
    uint8_t vt_val = 0;
    bool has_data = false;
    uint8_t data_val = 0;
    bool has_wfc = false;
    uint8_t wfc_val = 0;
    bool has_ims_en = false;
    uint8_t ims_en_val = 1;
    bool has_sms_en = false;
    uint8_t sms_en_val = 1;
    bool has_sms_tlv = false;
    uint8_t sms_tlv = 0;
    std::string dial_number;
    uint8_t dial_call_type = qmi::ims::voice::kCallTypeVoip;
    bool has_dial_call_type = false;
    uint8_t call_id = 0;
    std::string dtmf_digits;
    std::string hex_pdu;
    bool sms_on_ims = false;
    bool has_sub = false;
    // WMS delete options
    bool has_sms_del_storage = false;
    uint8_t sms_del_storage = 0;  // 0=UIM, 1=NV
    bool has_sms_del_index = false;
    uint32_t sms_del_index = 0;
    // Stage 3D \\.\pipe\SpacewarPhone client options
    bool has_phone_route = false;
    uint32_t phone_route = epi::modem::phone_ipc::kRouteHandset;
    bool has_phone_mute = false;
    bool phone_mute = false;
    bool has_phone_vol = false;
    uint32_t phone_vol = 1;
    // SMS pipe client options (\\.\pipe\SpacewarMessages)
    std::string sms_to;
    std::string sms_text;
};

void PrintUsage() {
    std::printf(
        "epimodemprobe - QMI Modem Probe & WDS Config Tool for spacewar (SM7325)\n"
        "\n"
        "Usage: epimodemprobe <command> [options]\n"
        "Commands:\n"
        "  check          Scan all verified SM7325 QMI services on \\\\.\\IPC + SERVREG_NOTIF modem root_pd\n"
        "  info           Query DMS (IMEI/MEID, revision, SW version, operating mode, MSISDN)\n"
        "  sim            Query UIM (card status, dual-SIM slot status, ICCID/IMSI)\n"
        "  net            Query NAS (serving system, PLMN, LTE & 5G NR RSRP/RSRQ/SINR)\n"
        "  pdc            Query PDC (selected & listed carrier MBN configs, async IND)\n"
        "  ims            Query IMSA (IMS registration & VoLTE/SMSoIP/VT service status)\n"
        "  wms            Query WMS (ready, SMSC, store size UIM/NV, routes, list msgs, 0x4C sub bind)\n"
        "  5g             Query NAS 5G (sys_sel_pref 0x34, sys_info 0x4D, EN-DC 0xE8, signal 0x4F)\n"
        "  imss           Query IMSS (0x98 bind, 0x90 config, 0x20/0x22/0x34) & IMSA (0x33 bind, 0x20/0x21)\n"
        "  imss-enable    Set IMSS service enable config (0x8F): [--volte 0|1] [--vt 0|1] [--data 0|1]\n"
        "                 [--wfc 0|1] [--ims 0|1] [--sms 0|1 --sms-tlv <0xNN>] [--sub 0|1]\n"
        "  voice          Query VOICE (0x44 sub bind, 0x2F get_all_call_info)\n"
        "  voice-dial     Dial call: voice-dial <number> [--cs|--volte] [--sub 0|1]\n"
        "  voice-answer   Answer call: voice-answer <call_id> [--cs|--volte] [--sub 0|1]\n"
        "  voice-end      End call: voice-end <call_id> [--sub 0|1]\n"
        "  voice-dtmf     Send burst DTMF: voice-dtmf <call_id> <digits> [--sub 0|1]\n"
        "  wms-send-pdu   Send raw GW_PP SMS PDU (WMS 0x20): wms-send-pdu <hex_pdu> [--ims] [--sub 0|1]\n"
        "  wms-delete     Delete SMS (WMS 0x24): wms-delete <uim|nv> <index> [--sub 0|1]\n"
        "  phone-status   Query epiimsd via \\\\.\\pipe\\SpacewarPhone\n"
        "  phone-dial     Dial via epiimsd: phone-dial <number> [--cs|--volte] [--sub 0|1]\n"
        "  phone-end      End call(s) via epiimsd: phone-end [call_id] [--sub 0|1]\n"
        "  phone-audio    Set voice audio via epiimsd: [--route handset|speaker] [--mute 0|1] [--vol 0..7]\n"
        "  sms-status     Query SMS state via \\\\.\\pipe\\SpacewarMessages\n"
        "  sms-list       List SMS messages via \\\\.\\pipe\\SpacewarMessages\n"
        "  sms-send       Send SMS via epiimsd: sms-send <to> <text> [--sub 0|1]\n"
        "  all            Run all read-only probes sequentially\n"
        "  scan-all       Brute-scan QMI service IDs 0x0001..0x0060 & 0x0300..0x0310 (ver 0..2)\n"
        "  ssctl-restart  Send QMI_SSCTL_RESTART_REQ (0x0020) to MPSS (node=0) for clean SSR\n"
        "  online         Send QMI_DMS_SET_OPERATING_MODE(ONLINE=0)\n"
        "  lpm            Send QMI_DMS_SET_OPERATING_MODE(LOW_POWER=1)\n"
        "  wds-profiles   List 3GPP WDS profiles, LTE attach PDN list, and settings for profiles 1..4\n"
        "  set-attach-apn Modify 3GPP WDS profile & LTE attach PDN list (no hardcoded APNs)\n"
        "                 Options: --apn <apn> [--profile <1>] [--user <u>] [--pass <p>]\n"
        "                          [--auth none|pap|chap|both] [--pdp ipv4|ipv6|ipv4v6] [--reattach]\n"
        "  wds-test-data  Run DPM_OPEN_PORT -> WDA_SET_DATA_FORMAT(QMAPv5) -> WDS_BIND_MUX ->\n"
        "                 WDS_START_NETWORK_INTERFACE -> WDS_GET_RUNTIME_SETTINGS\n"
        "                 Options: --apn <apn> [--user <u>] [--pass <p>] [--auth none|pap|chap|both]\n"
        "                          [--pdp ipv4|ipv6|ipv4v6] [--mux <0x81>] [--ep-type <4>]\n"
        "                          [--iface-id <1>] [--rx-pipe <2>] [--tx-pipe <16>] [--hold <sec>] [--stop]\n"
        "Global options: [--timeout <ms>] [--verbose]\n");
}

void PrintHex(const char* tag, const std::vector<uint8_t>& buf) {
    std::printf("  [%s %zu B]", tag, buf.size());
    const size_t lim = buf.size() < 64 ? buf.size() : 64;
    for (size_t i = 0; i < lim; ++i) std::printf(" %02X", buf[i]);
    if (buf.size() > lim) std::printf(" ...");
    std::printf("\n");
}

std::string HexBytes(const std::vector<uint8_t>& v) {
    static const char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2);
    for (uint8_t b : v) {
        s.push_back(kHex[(b >> 4) & 0xFu]);
        s.push_back(kHex[b & 0xFu]);
    }
    return s;
}

bool FindFirstService(ipcr::IpcrWinPort& port, uint32_t svc_id, uint32_t ver, ipcr::RouterService& out) {
    std::vector<ipcr::RouterService> found;
    if (port.FindServices(svc_id, ver, found) != ipcr::TransportStatus::Ok || found.empty()) return false;
    out = found[0];
    return true;
}

bool FindServiceMpss(ipcr::IpcrWinPort& port, uint32_t svc_id, uint32_t ver, ipcr::RouterService& out) {
    std::vector<ipcr::RouterService> found;
    if (port.FindServices(svc_id, ver, found) != ipcr::TransportStatus::Ok || found.empty()) return false;
    out = found[0];
    for (const auto& s : found) {
        if (s.addr.node == 0) {
            out = s;
            break;
        }
    }
    return true;
}

void DumpTlvs(const qmi::MessageView& mv, const char* indent = "    ") {
    for (const auto& t : mv.tlvs) {
        if (t.type == 0x02) continue;
        std::printf("%sTLV 0x%02X (%u B):", indent, t.type, t.length);
        const uint16_t lim = t.length < 64 ? t.length : 64;
        for (uint16_t k = 0; k < lim; ++k) std::printf(" %02X", t.data[k]);
        if (t.length > lim) std::printf(" ...");
        std::printf("\n");
    }
}

bool DoQmi(ipcr::QmiClient& cli, const ipcr::RouterAddress& to, const std::vector<uint8_t>& req, qmi::MessageView& resp_view,
           std::vector<uint8_t>& resp_buf, const CliOptions& opt) {
    if (opt.verbose) PrintHex("TX", req);
    const auto st = cli.Transact(to, qmi::ByteSpan(req), resp_buf, opt.timeout_ms);
    if (st != ipcr::TransportStatus::Ok) {
        std::printf("  [!] Transport status=%u\n", static_cast<unsigned>(st));
        return false;
    }
    if (opt.verbose) PrintHex("RX", resp_buf);
    if (!qmi::ParseMessage(qmi::ByteSpan(resp_buf), resp_view)) {
        std::printf("  [!] Failed to parse QMI response\n");
        return false;
    }
    return true;
}

void RunCheck(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== QMI Service Scan (\\\\.\\IPC) ===\n");
    std::printf("%-7s %-14s %-6s %-10s %-8s %-8s\n", "SvcID", "Name", "Ver", "Instance", "Node", "Port");
    std::printf("------------------------------------------------------------\n");

    ipcr::RouterService modem_servreg{};
    bool has_modem_servreg = false;

    for (const auto& s : qmi::svc::kKnownServices) {
        std::vector<ipcr::RouterService> entries;
        const auto st = port.FindServices(s.id, s.version, entries);
        if (st != ipcr::TransportStatus::Ok) {
            std::printf("0x%04X  %-14s %-6u <error %lu>\n", s.id, s.name, s.version,
                        static_cast<unsigned long>(port.LastWin32Error()));
            continue;
        }
        if (entries.empty()) {
            std::printf("0x%04X  %-14s %-6u <absent>\n", s.id, s.name, s.version);
            continue;
        }
        for (const auto& e : entries) {
            std::printf("0x%04X  %-14s %-6u 0x%08X %-8u %-8u\n", e.service, s.name, s.version, e.instance, e.addr.node,
                        e.addr.port);
            if (e.service == qmi::svc::kServregNotif && ((e.instance >> 8) == 180 || e.instance == 180 || e.instance == 0xB4)) {
                modem_servreg = e;
                has_modem_servreg = true;
            }
        }
    }

    if (has_modem_servreg) {
        std::printf("\n=== SERVREG_NOTIF (msm/modem/root_pd @ node=%u port=%u) ===\n", modem_servreg.addr.node,
                    modem_servreg.addr.port);
        auto req = qmi::BuildServregQueryStateReq(cli.NextTxnId(), "msm/modem/root_pd");
        qmi::MessageView mv;
        std::vector<uint8_t> raw;
        if (DoQmi(cli, modem_servreg.addr, req, mv, raw, opt)) {
            qmi::ResultCode rc{};
            uint32_t state = 0;
            if (qmi::ParseServregQueryStateResp(mv, rc, state) && rc.Ok()) {
                std::printf("  root_pd state: %s (0x%08X)\n", qmi::ServregStateName(state), state);
            } else {
                std::printf("  root_pd query error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
            }
        }
    } else {
        std::printf("\n[info] SERVREG_NOTIF instance 180 (0xB4, msm/modem/root_pd) not currently published.\n");
    }
}

bool RunInfo(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== DMS Device Info ===\n");
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kDms, 1, svc)) {
        std::printf("  DMS (0x0002) not found.\n");
        return false;
    }
    std::printf("  DMS @ node=%u port=%u (inst=0x%08X)\n", svc.addr.node, svc.addr.port, svc.instance);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    bool any_ok = false;

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDmsGetIds), mv, raw, opt)) {
        qmi::DmsIds ids{};
        if (qmi::ParseDmsIdsResp(mv, rc, ids) && rc.Ok()) {
            any_ok = true;
            if (!ids.imei.empty()) std::printf("  IMEI   : %s\n", ids.imei.c_str());
            if (!ids.imeisv.empty()) std::printf("  IMEISV : %s\n", ids.imeisv.c_str());
            if (!ids.meid.empty()) std::printf("  MEID   : %s\n", ids.meid.c_str());
            if (!ids.esn.empty()) std::printf("  ESN    : %s\n", ids.esn.c_str());
        } else {
            std::printf("  GET_IDS error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDmsGetRev), mv, raw, opt)) {
        std::string rev;
        if (qmi::ParseDmsStringResp(mv, rc, rev) && rc.Ok()) std::printf("  Rev    : %s\n", rev.c_str());
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDmsGetSwVersion), mv, raw, opt)) {
        std::string sw;
        if (qmi::ParseDmsStringResp(mv, rc, sw) && rc.Ok()) std::printf("  SW Ver : %s\n", sw.c_str());
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDmsGetOperatingMode), mv, raw, opt)) {
        uint8_t mode = 0xFF;
        if (qmi::ParseDmsOperatingModeResp(mv, rc, mode) && rc.Ok()) {
            any_ok = true;
            std::printf("  Mode   : %s (%u)", qmi::DmsOperatingModeName(mode), mode);
            uint16_t reason = 0;
            if (const auto* t = mv.FindTlv(0x10); t && t->AsU16(reason)) {
                std::printf("  offline_reason=0x%04X", reason);
            }
            uint8_t hw = 0;
            if (const auto* t = mv.FindTlv(0x11); t && t->AsU8(hw)) {
                std::printf("  hw_restricted=%u", hw);
            }
            std::printf("\n");
        }
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDmsGetMsisdn), mv, raw, opt)) {
        std::string msisdn;
        if (qmi::ParseDmsStringResp(mv, rc, msisdn) && rc.Ok() && !msisdn.empty()) {
            std::printf("  MSISDN : %s\n", msisdn.c_str());
        }
    }
    return any_ok;
}

void RunSim(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== UIM / Dual-SIM Status ===\n");
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kUim, 1, svc)) {
        std::printf("  UIM (0x000B) not found.\n");
        return;
    }
    std::printf("  UIM @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kUimGetCardStatus), mv, raw, opt)) {
        qmi::UimCardStatus cs{};
        if (qmi::ParseUimCardStatusResp(mv, rc, cs) && rc.Ok()) {
            std::printf("  GW Pri=0x%04X  GW Sec=0x%04X  Cards=%zu\n", cs.index_gw_pri, cs.index_gw_sec, cs.cards.size());
            for (size_t i = 0; i < cs.cards.size(); ++i) {
                const auto& c = cs.cards[i];
                std::printf("  Card[%zu]: state=%s error=%u apps=%zu\n", i, qmi::UimCardStateName(c.card_state),
                            c.error_code, c.apps.size());
                for (size_t a = 0; a < c.apps.size(); ++a) {
                    const auto& app = c.apps[a];
                    std::printf("    App[%zu]: type=%s state=%s pin1_state=%u retries=%u\n", a,
                                qmi::UimAppTypeName(app.app_type), qmi::UimAppStateName(app.app_state), app.pin1_state,
                                app.pin1_retries);
                }
            }
        } else {
            std::printf("  GET_CARD_STATUS error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kUimGetSlotsStatus), mv, raw, opt)) {
        std::vector<qmi::UimSlotInfo> slots;
        if (qmi::ParseUimSlotsStatusResp(mv, rc, slots) && rc.Ok()) {
            for (size_t i = 0; i < slots.size(); ++i) {
                const auto& s = slots[i];
                const std::string iccid = qmi::DecodeSwappedBcd(s.iccid_raw);
                std::printf("  PhysicalSlot[%zu]: card=%u active=%u logical=%u ICCID=%s\n", i + 1,
                            s.physical_card_status, s.physical_slot_status, s.logical_slot,
                            iccid.empty() ? "<none>" : iccid.c_str());
            }
        } else {
            std::printf("  GET_SLOTS_STATUS error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }

    // Attempt read-only EF_ICCID (0x2FE2 under MF 0x3F00) and EF_IMSI (0x6F07 under ADF 0x3F00/0x7FFF) on Primary GW.
    auto iccid_req = qmi::BuildUimReadTransparentReq(cli.NextTxnId(), 0, 0x2FE2, {0x00, 0x3F});
    if (DoQmi(cli, svc.addr, iccid_req, mv, raw, opt)) {
        qmi::UimReadResult rr{};
        if (qmi::ParseUimReadTransparentResp(mv, rc, rr) && rc.Ok()) {
            std::printf("  Pri EF_ICCID : %s\n", qmi::DecodeSwappedBcd(rr.content).c_str());
        }
    }
    auto imsi_req = qmi::BuildUimReadTransparentReq(cli.NextTxnId(), 0, 0x6F07, {0x00, 0x3F, 0xFF, 0x7F});
    if (DoQmi(cli, svc.addr, imsi_req, mv, raw, opt)) {
        qmi::UimReadResult rr{};
        if (qmi::ParseUimReadTransparentResp(mv, rc, rr) && rc.Ok()) {
            std::printf("  Pri EF_IMSI  : %s\n", qmi::DecodeEfImsi(rr.content).c_str());
        }
    }
}

void RunNet(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== NAS Serving System & Signal ===\n");
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kNas, 1, svc)) {
        std::printf("  NAS (0x0003) not found.\n");
        return;
    }
    std::printf("  NAS @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    if (opt.sub_id > 0) {
        auto bq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kNasBindSubscription)
                      .AddU8(0x01, static_cast<uint8_t>(opt.sub_id))
                      .Finish();
        qmi::MessageView bmv;
        std::vector<uint8_t> braw;
        if (DoQmi(cli, svc.addr, bq, bmv, braw, opt)) {
            qmi::ResultCode brc{};
            (void)qmi::ParseResultCode(bmv, brc);
            std::printf("  NAS_BIND_SUBSCRIPTION(%u): result=%u error=%s (0x%04X)\n",
                        opt.sub_id, brc.result, qmi::ErrorName(brc.error), brc.error);
        }
    }
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kNasGetServingSystem), mv, raw, opt)) {
        qmi::NasServingSystem ss{};
        if (qmi::ParseNasServingSystemResp(mv, rc, ss) && rc.Ok()) {
            std::printf("  RegState : %s (CS=%u PS=%u)\n", qmi::NasRegStateName(ss.registration_state),
                        ss.cs_attach_state, ss.ps_attach_state);
            std::printf("  RadioIFs :");
            for (uint8_t r : ss.radio_ifs) std::printf(" %s(%u)", qmi::NasRadioIfName(r), r);
            std::printf("\n");
            if (ss.has_plmn) {
                std::printf("  PLMN     : %03u-%02u '%s'\n", ss.mcc, ss.mnc, ss.operator_name.c_str());
            }
            if (ss.has_roaming) {
                std::printf("  Roaming  : %s (%u)\n", ss.roaming_indicator == 1 ? "HOME" : "ROAMING",
                            ss.roaming_indicator);
            }
        } else {
            std::printf("  GET_SERVING_SYSTEM error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kNasGetSignalInfo), mv, raw, opt)) {
        qmi::NasSignalInfo sig{};
        if (qmi::ParseNasSignalInfoResp(mv, rc, sig) && rc.Ok()) {
            if (sig.has_lte) {
                std::printf("  LTE      : RSSI=%d dBm  RSRP=%d dBm  RSRQ=%d dB  SINR=%.1f dB\n", sig.lte_rssi,
                            sig.lte_rsrp, sig.lte_rsrq, sig.lte_snr_tenth_db / 10.0);
            }
            if (sig.has_nr5g) {
                std::printf("  5G NR    : RSRP=%d dBm  SINR=%.1f dB", sig.nr5g_rsrp, sig.nr5g_snr_tenth_db / 10.0);
                if (sig.has_nr5g_rsrq) std::printf("  RSRQ=%d dB", sig.nr5g_rsrq);
                std::printf("\n");
            }
            if (sig.has_wcdma) {
                std::printf("  WCDMA    : RSSI=%d dBm  ECIO=%d\n", sig.wcdma_rssi, sig.wcdma_ecio);
            }
            if (sig.has_gsm) {
                std::printf("  GSM      : RSSI=%d dBm\n", sig.gsm_rssi);
            }
            if (!sig.has_lte && !sig.has_nr5g && !sig.has_wcdma && !sig.has_gsm) {
                std::printf("  Signal   : <no active RF signal TLVs>\n");
            }
        } else {
            std::printf("  GET_SIGNAL_INFO error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }
}

void RunPdc(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== PDC Carrier MBN Configs ===\n");
    ipcr::RouterService svc{};
    if (!FindServiceMpss(port, qmi::svc::kPdc, 1, svc)) {
        std::printf("  PDC (0x0024) not found.\n");
        return;
    }
    std::printf("  PDC @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    auto printRespStatus = [](const char* tag, ipcr::TransportStatus st, const std::vector<uint8_t>& resp_buf,
                              const std::vector<uint8_t>& ind_buf) {
        std::printf("  [%s] status=%u resp=%zuB ind=%zuB", tag, static_cast<unsigned>(st), resp_buf.size(),
                    ind_buf.size());
        qmi::MessageView rmv{};
        qmi::ResultCode rrc{};
        if (!resp_buf.empty() && qmi::ParseMessage(qmi::ByteSpan(resp_buf), rmv) && qmi::ParseResultCode(rmv, rrc)) {
            std::printf(" (resp rc=%u err=%s 0x%04X)", rrc.result, qmi::ErrorName(rrc.error), rrc.error);
        }
        std::printf("\n");
    };

    auto printConfigInfo = [&](uint32_t cfg_type, const std::vector<uint8_t>& cfg_id, uint32_t token,
                               const char* indent) {
        if (cfg_id.empty()) return;
        std::vector<uint8_t> resp_buf, ind_buf;
        auto req = qmi::ims::BuildPdcGetConfigInfoReq(cli.NextTxnId(), cfg_type, cfg_id, token);
        if (req.empty()) return;
        const auto st = cli.TransactWithIndication(svc.addr, qmi::ByteSpan(req), resp_buf,
                                                   qmi::msg::kPdcGetConfigInfo, ind_buf, opt.timeout_ms);
        if (st != ipcr::TransportStatus::Ok || ind_buf.empty()) {
            std::printf("%sinfo: status=%u ind=%zuB\n", indent, static_cast<unsigned>(st), ind_buf.size());
            return;
        }
        qmi::MessageView imv;
        qmi::ResultCode rc{};
        qmi::ims::PdcConfigInfoInd info{};
        if (qmi::ParseMessage(qmi::ByteSpan(ind_buf), imv) &&
            qmi::ims::ParsePdcGetConfigInfoInd(imv, rc, info)) {
            if (rc.Ok()) {
                std::printf("%sdesc='%s'", indent, info.config_desc.c_str());
                if (info.has_config_version) std::printf(" ver=0x%08X", info.config_version);
                if (info.has_base_version) std::printf(" base=0x%08X", info.base_version);
                if (info.has_config_size) std::printf(" size=%u", info.config_size);
                if (info.has_storage) std::printf(" storage=%u", info.storage);
                if (!info.path_ascii.empty()) std::printf(" path='%s'", info.path_ascii.c_str());
                if (!info.extra_desc.empty()) std::printf(" extra='%s'", info.extra_desc.c_str());
                std::printf("\n");
            } else {
                std::printf("%sinfo err: rc=%u err=%s (0x%04X)\n", indent, rc.result, qmi::ErrorName(rc.error),
                            rc.error);
            }
            if (opt.verbose) DumpTlvs(imv, "      ");
        }
    };

    const uint32_t types[2] = {qmi::kPdcConfigTypePlatform, qmi::kPdcConfigTypeSoftware};
    const char* names[2] = {"HW (mcfg_hw)", "SW (mcfg_sw)"};
    uint32_t next_tok = 1;
    for (int i = 0; i < 2; ++i) {
        std::vector<uint8_t> resp_buf, ind_buf;
        auto sel_req = qmi::BuildPdcGetSelectedConfigReq(cli.NextTxnId(), types[i], opt.sub_id);
        const auto st = cli.TransactWithIndication(svc.addr, qmi::ByteSpan(sel_req), resp_buf,
                                                   qmi::msg::kPdcGetSelectedConfig, ind_buf, opt.timeout_ms);
        printRespStatus(names[i], st, resp_buf, ind_buf);
        if (st == ipcr::TransportStatus::Ok && !ind_buf.empty()) {
            qmi::MessageView imv;
            qmi::ResultCode rc{};
            qmi::PdcSelectedConfigInd sel{};
            if (qmi::ParseMessage(qmi::ByteSpan(ind_buf), imv)) {
                if (qmi::ParsePdcGetSelectedConfigInd(imv, rc, sel)) {
                    if (rc.Ok()) {
                        std::printf("  Selected %s: active=%s pending=%s\n", names[i],
                                    sel.active_id.empty() ? "<none>" : HexBytes(sel.active_id).c_str(),
                                    sel.pending_id.empty() ? "<none>" : HexBytes(sel.pending_id).c_str());
                        if (!sel.active_id.empty()) printConfigInfo(types[i], sel.active_id, next_tok++, "    active: ");
                        if (!sel.pending_id.empty()) {
                            printConfigInfo(types[i], sel.pending_id, next_tok++, "    pending: ");
                        }
                    } else {
                        std::printf("  Selected %s ind err: rc=%u err=%s (0x%04X)\n", names[i], rc.result,
                                    qmi::ErrorName(rc.error), rc.error);
                    }
                } else {
                    std::printf("  Selected %s ind raw TLVs:\n", names[i]);
                    DumpTlvs(imv, "    ");
                }
                if (opt.verbose) DumpTlvs(imv, "    ");
            }
        }
    }

    // Verified SM7325 PDC_LIST_CONFIGS (0x24): OPT 0x10 u32 ind_token, OPT 0x11 u32 list_length,
    // OPT 0x12 u8 multi_support=1 (returns both HW and SW entries tagged with config_type).
    std::vector<qmi::PdcConfigEntry> all_configs;
    for (int page = 0; page < 8; ++page) {
        std::vector<uint8_t> resp_buf, ind_buf;
        auto list_req = qmi::BuildPdcListConfigsReq(cli.NextTxnId(), next_tok++, 25, 1);
        const auto st = cli.TransactWithIndication(svc.addr, qmi::ByteSpan(list_req), resp_buf,
                                                   qmi::msg::kPdcListConfigs, ind_buf, opt.timeout_ms);
        printRespStatus("LIST_CONFIGS", st, resp_buf, ind_buf);
        if (st != ipcr::TransportStatus::Ok || ind_buf.empty()) break;
        qmi::MessageView imv;
        qmi::ResultCode rc{};
        qmi::PdcListConfigsInd list{};
        if (!qmi::ParseMessage(qmi::ByteSpan(ind_buf), imv)) break;
        if (!qmi::ParsePdcListConfigsInd(imv, rc, list)) {
            std::printf("  Listed raw TLVs:\n");
            DumpTlvs(imv, "    ");
            break;
        }
        if (opt.verbose) DumpTlvs(imv, "    ");
        if (!rc.Ok()) {
            std::printf("  Listed ind err: rc=%u err=%s (0x%04X)\n", rc.result, qmi::ErrorName(rc.error), rc.error);
            break;
        }
        for (auto& e : list.configs) all_configs.push_back(std::move(e));
        if (!list.more_available || list.configs.empty()) break;
    }

    std::printf("  Available Configs (%zu):\n", all_configs.size());
    for (size_t c = 0; c < all_configs.size(); ++c) {
        std::printf("    [%zu] %s(%u) id=%s\n", c, qmi::ims::PdcConfigTypeName(all_configs[c].config_type),
                    all_configs[c].config_type, HexBytes(all_configs[c].config_id).c_str());
        printConfigInfo(all_configs[c].config_type, all_configs[c].config_id, next_tok++, "        ");
    }
}

void RunWms(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== WMS SMS Diagnostics (0x0005) ===\n");
    ipcr::RouterService svc{};
    if (!FindServiceMpss(port, qmi::svc::kWms, 1, svc)) {
        std::printf("  WMS (0x0005) not found.\n");
        return;
    }
    std::printf("  WMS @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    // Probe WMS_BIND_SUBSCRIPTION (0x004C)
    {
        auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsBindSubscription)
                       .AddU8(0x01, static_cast<uint8_t>(opt.sub_id))
                       .Finish();
        if (DoQmi(cli, svc.addr, req, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
            std::printf("  WMS_BIND_SUBSCRIPTION(0x4C, sub=%u): rc=%u err=%s (0x%04X)\n",
                        opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
        }
    }

    // WMS_GET_SERVICE_READY_STATUS (0x004A)
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kWmsGetServiceReadyStatus), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        uint8_t ready = 0xFF;
        if (const auto* t = mv.FindTlv(0x10)) (void)t->AsU8(ready);
        std::printf("  WMS_GET_SERVICE_READY_STATUS(0x4A): rc=%u err=%s (0x%04X) ready=%u\n",
                    rc.result, qmi::ErrorName(rc.error), rc.error, ready);
        if (opt.verbose) DumpTlvs(mv);
    }

    // WMS_GET_SMSC_ADDRESS (0x0034)
    {
        auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsGetSmscAddress)
                       .AddU8(0x10, 0)
                       .Finish();
        if (DoQmi(cli, svc.addr, req, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
            std::printf("  WMS_GET_SMSC_ADDRESS(0x34): rc=%u err=%s (0x%04X)",
                        rc.result, qmi::ErrorName(rc.error), rc.error);
            if (rc.Ok()) {
                if (const auto* t = mv.FindTlv(0x01); t && t->length >= 4) {
                    const std::string type(reinterpret_cast<const char*>(t->data), 3);
                    const uint8_t dlen = t->data[3];
                    if (4 + static_cast<size_t>(dlen) <= t->length) {
                        const std::string digits(reinterpret_cast<const char*>(t->data + 4), dlen);
                        std::printf(" type='%s' smsc='%s%s'", type.c_str(),
                                    (type == "145" && !digits.empty() && digits[0] != '+') ? "+" : "",
                                    digits.c_str());
                    }
                }
            }
            std::printf("\n");
            if (opt.verbose) DumpTlvs(mv);
        }
    }

    // WMS_GET_STORE_MAX_SIZE (0x0036) for UIM (0) & NV (1)
    const char* st_names[2] = {"UIM", "NV"};
    for (uint8_t st = 0; st < 2; ++st) {
        auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsGetStoreMaxSize)
                       .AddU8(0x01, st)
                       .AddU8(0x10, 1)  // GW
                       .Finish();
        if (DoQmi(cli, svc.addr, req, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
            uint32_t max_sz = 0, free_sz = 0;
            bool has_free = false;
            if (const auto* t = mv.FindTlv(0x01)) (void)t->AsU32(max_sz);
            if (const auto* t = mv.FindTlv(0x10); t && t->AsU32(free_sz)) has_free = true;
            std::printf("  WMS_GET_STORE_MAX_SIZE(%s): rc=%u err=%s (0x%04X) max=%u",
                        st_names[st], rc.result, qmi::ErrorName(rc.error), rc.error, max_sz);
            if (has_free) std::printf(" free=%u", free_sz);
            std::printf("\n");
        }
    }

    // WMS_GET_ROUTES (0x0033)
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kWmsGetRoutes), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  WMS_GET_ROUTES(0x33): rc=%u err=%s (0x%04X)\n",
                    rc.result, qmi::ErrorName(rc.error), rc.error);
        if (rc.Ok()) {
            if (const auto* t = mv.FindTlv(0x01); t && t->length >= 2) {
                const uint16_t cnt = qmi::LoadU16(t->data);
                std::printf("    route_count=%u\n", cnt);
                for (uint16_t i = 0; i < cnt && 2 + static_cast<size_t>(i + 1) * 4 <= t->length; ++i) {
                    const uint8_t* e = t->data + 2 + static_cast<size_t>(i) * 4;
                    std::printf("    [%u] type=%u class=%u storage=%u action=%u\n", i, e[0], e[1], e[2], e[3]);
                }
            }
            uint8_t tind = 0xFF;
            if (const auto* t = mv.FindTlv(0x10); t && t->AsU8(tind)) {
                std::printf("    transfer_ind=%u\n", tind);
            }
        }
        if (opt.verbose) DumpTlvs(mv);
    }

    // WMS_LIST_MESSAGES (0x0031) for UIM (0) & NV (1)
    for (uint8_t st = 0; st < 2; ++st) {
        auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsListMessages)
                       .AddU8(0x01, st)
                       .AddU8(0x11, 1)  // GW
                       .Finish();
        if (DoQmi(cli, svc.addr, req, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
            std::printf("  WMS_LIST_MESSAGES(%s): rc=%u err=%s (0x%04X)",
                        st_names[st], rc.result, qmi::ErrorName(rc.error), rc.error);
            if (rc.Ok()) {
                if (const auto* t = mv.FindTlv(0x01); t && t->length >= 4) {
                    const uint32_t cnt = qmi::LoadU32(t->data);
                    std::printf(" count=%u\n", cnt);
                    const uint32_t max_e = static_cast<uint32_t>((t->length - 4) / 5);
                    for (uint32_t i = 0; i < cnt && i < max_e && i < 32; ++i) {
                        const uint32_t idx = qmi::LoadU32(t->data + 4 + static_cast<size_t>(i) * 5);
                        const uint8_t tag = t->data[4 + static_cast<size_t>(i) * 5 + 4];
                        std::printf("    [%u] mem_idx=%u tag=%u\n", i, idx, tag);
                    }
                } else {
                    std::printf("\n");
                }
            } else {
                std::printf("\n");
            }
        }
    }
}

void Run5g(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== NAS 5G NR / EN-DC Diagnostics (0x0003) ===\n");
    ipcr::RouterService svc{};
    if (!FindServiceMpss(port, qmi::svc::kNas, 1, svc)) {
        std::printf("  NAS (0x0003) not found.\n");
        return;
    }
    std::printf("  NAS @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    if (opt.sub_id > 0) {
        auto bq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kNasBindSubscription)
                      .AddU8(0x01, static_cast<uint8_t>(opt.sub_id))
                      .Finish();
        if (DoQmi(cli, svc.addr, bq, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
            std::printf("  NAS_BIND_SUBSCRIPTION(%u): rc=%u err=%s (0x%04X)\n",
                        opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
        }
    }

    // NAS_GET_SYSTEM_SELECTION_PREFERENCE (0x0034)
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kNasGetSysSelPref), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  NAS_GET_SYS_SEL_PREF(0x34): rc=%u err=%s (0x%04X)\n",
                    rc.result, qmi::ErrorName(rc.error), rc.error);
        if (rc.Ok()) {
            if (const auto* t11 = mv.FindTlv(0x11)) {
                uint32_t mode_pref = 0;
                if (t11->length == 2) mode_pref = qmi::LoadU16(t11->data);
                else if (t11->length == 4) mode_pref = qmi::LoadU32(t11->data);
                std::printf("    mode_pref=0x%X (len=%u) NR5G(0x40)=%s\n",
                            mode_pref, t11->length, (mode_pref & 0x40u) ? "SET" : "CLEAR");
            }
            DumpTlvs(mv);
        }
    }

    // NAS_GET_SYS_INFO (0x004D)
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kNasGetSysInfo), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  NAS_GET_SYS_INFO(0x4D): rc=%u err=%s (0x%04X)\n",
                    rc.result, qmi::ErrorName(rc.error), rc.error);
        if (rc.Ok()) {
            if (const auto* t4a = mv.FindTlv(0x4A); t4a && t4a->length >= 3) {
                std::printf("    NR5G srv_status_info(0x4A): srv=%u true_srv=%u is_pref_data=%u\n",
                            t4a->data[0], t4a->data[1], t4a->data[2]);
            }
            if (const auto* t4e = mv.FindTlv(0x4E); t4e && t4e->length >= 1) {
                std::printf("    endc_available(0x4E): %u\n", t4e->data[0]);
            }
            if (const auto* t4f = mv.FindTlv(0x4F); t4f && t4f->length >= 1) {
                std::printf("    dcnr_restriction_info(0x4F): %u\n", t4f->data[0]);
            }
            DumpTlvs(mv);
        }
    }

    // NAS 0x00E8 (EN-DC status)
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kNasGetEndcStatus), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  NAS_0xE8 (EN-DC): rc=%u err=%s (0x%04X)\n",
                    rc.result, qmi::ErrorName(rc.error), rc.error);
        DumpTlvs(mv);
    }

    // NAS_GET_SIGNAL_INFO (0x004F) with fixed GSM TLV 0x12
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kNasGetSignalInfo), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  NAS_GET_SIGNAL_INFO(0x4F): rc=%u err=%s (0x%04X)\n",
                    rc.result, qmi::ErrorName(rc.error), rc.error);
        qmi::NasSignalInfo sig{};
        if (qmi::ParseNasSignalInfoResp(mv, rc, sig) && rc.Ok()) {
            if (sig.has_gsm) std::printf("    GSM(0x12): RSSI=%d dBm\n", sig.gsm_rssi);
            if (sig.has_wcdma) std::printf("    WCDMA(0x13): RSSI=%d dBm ECIO=%d\n", sig.wcdma_rssi, sig.wcdma_ecio);
            if (sig.has_lte) {
                std::printf("    LTE(0x14): RSSI=%d dBm RSRP=%d dBm RSRQ=%d dB SINR=%.1f dB\n",
                            sig.lte_rssi, sig.lte_rsrp, sig.lte_rsrq, sig.lte_snr_tenth_db / 10.0);
            }
            if (sig.has_nr5g) {
                std::printf("    NR5G(0x17): RSRP=%d dBm SINR=%.1f dB", sig.nr5g_rsrp, sig.nr5g_snr_tenth_db / 10.0);
                if (sig.has_nr5g_rsrq) std::printf(" RSRQ(0x18)=%d dB", sig.nr5g_rsrq);
                std::printf("\n");
            }
            if (opt.verbose) DumpTlvs(mv);
        }
    }
}

void PrintVoiceCalls(const std::vector<qmi::ims::voice::CallInfo>& calls) {
    if (calls.empty()) {
        std::printf("    <no active calls>\n");
        return;
    }
    for (const auto& c : calls) {
        std::printf("    call_id=%u state=%s(%u) type=%s(%u) dir=%s(%u) mode=%s(%u) mpty=%u num='%s'\n",
                    c.call_id, qmi::ims::voice::CallStateName(c.call_state), c.call_state,
                    qmi::ims::voice::CallTypeName(c.call_type), c.call_type,
                    qmi::ims::voice::CallDirectionName(c.direction), c.direction,
                    qmi::ims::voice::CallModeName(c.mode), c.mode, c.is_mpty, c.remote_number.c_str());
    }
}

void PrintImsaSrvStatus(const qmi::ImsaSrvStatus& srv) {
    if (srv.voip_valid) {
        std::printf("    VoIP=%s", qmi::ImsaServiceStateName(srv.voip_status));
        if (srv.voip_rat_valid) std::printf(" rat=%s(%u)", qmi::ims::ImsaRatName(srv.voip_rat), srv.voip_rat);
        std::printf("\n");
    }
    if (srv.sms_valid) {
        std::printf("    SMSoIP=%s", qmi::ImsaServiceStateName(srv.sms_status));
        if (srv.sms_rat_valid) std::printf(" rat=%s(%u)", qmi::ims::ImsaRatName(srv.sms_rat), srv.sms_rat);
        std::printf("\n");
    }
    if (srv.vt_valid) {
        std::printf("    VT=%s", qmi::ImsaServiceStateName(srv.vt_status));
        if (srv.vt_rat_valid) std::printf(" rat=%s(%u)", qmi::ims::ImsaRatName(srv.vt_rat), srv.vt_rat);
        std::printf("\n");
    }
    if (srv.ut_valid) {
        std::printf("    UT/XCAP=%s", qmi::ImsaServiceStateName(srv.ut_status));
        if (srv.ut_rat_valid) std::printf(" rat=%s(%u)", qmi::ims::ImsaRatName(srv.ut_rat), srv.ut_rat);
        std::printf("\n");
    }
}

void RunImss(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== IMSS (0x0012) & IMSA (0x0021) Diagnostics (sub=%u) ===\n", opt.sub_id);
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    ipcr::RouterService imss{};
    if (!FindServiceMpss(port, qmi::svc::kImss, 1, imss)) {
        std::printf("  IMSS (0x0012) not found.\n");
    } else {
        std::printf("  IMSS @ node=%u port=%u\n", imss.addr.node, imss.addr.port);
        auto breq = qmi::ims::BuildImssBindSubscriptionReq(cli.NextTxnId(), opt.sub_id);
        if (DoQmi(cli, imss.addr, breq, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
            std::printf("  IMSS_BIND_SUBSCRIPTION(0x98, sub=%u): rc=%u err=%s (0x%04X)\n",
                        opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            if (opt.verbose) DumpTlvs(mv);
        }

        if (DoQmi(cli, imss.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImssGetServiceEnableConfig),
                  mv, raw, opt) &&
            qmi::ParseResultCode(mv, rc)) {
            std::printf("  IMSS_GET_SERVICE_ENABLE_CONFIG(0x90): rc=%u err=%s (0x%04X) tlvs=%zu\n",
                        rc.result, qmi::ErrorName(rc.error), rc.error, mv.tlvs.size());
            qmi::ims::ImssServiceEnableConfig cfg{};
            if (qmi::ims::ParseImssGetServiceEnableConfigResp(mv, rc, cfg) && rc.Ok()) {
                if (cfg.has_settings_resp) std::printf("    settings_resp(0x10)=%u\n", cfg.settings_resp);
                if (cfg.has_volte_enabled) std::printf("    volte_enabled(0x11)=%u\n", cfg.volte_enabled);
                if (cfg.has_vt_calling_enabled) std::printf("    vt_calling_enabled(0x12)=%u\n", cfg.vt_calling_enabled);
                if (cfg.has_mobile_data_enabled) {
                    std::printf("    mobile_data_enabled(0x13)=%u\n", cfg.mobile_data_enabled);
                }
                if (cfg.has_service_mask_by_network_enabled) {
                    std::printf("    service_mask(0x14)=0x%016llX\n",
                                static_cast<unsigned long long>(cfg.service_mask_by_network_enabled));
                }
                if (cfg.has_wifi_calling_enabled) {
                    std::printf("    wifi_calling_enabled(0x15)=%u\n", cfg.wifi_calling_enabled);
                }
                if (cfg.has_wifi_call_preference) {
                    std::printf("    wifi_call_preference(0x16)=%u\n", cfg.wifi_call_preference);
                }
                if (cfg.has_wifi_call_roaming) std::printf("    wifi_call_roaming(0x17)=%u\n", cfg.wifi_call_roaming);
                if (cfg.has_ims_service_status) std::printf("    ims_service_status(0x19)=%u\n", cfg.ims_service_status);
            }
            DumpTlvs(mv);
        }

        const struct {
            uint16_t id;
            const char* name;
        } queries[] = {
            {0x0020, "IMSS_0x20"},
            {0x0022, "IMSS_0x22"},
            {0x0034, "IMSS_0x34"},
        };
        for (const auto& q : queries) {
            if (DoQmi(cli, imss.addr, qmi::BuildEmptyReq(cli.NextTxnId(), q.id), mv, raw, opt) &&
                qmi::ParseResultCode(mv, rc)) {
                std::printf("  %s(0x%04X): rc=%u err=%s (0x%04X) tlvs=%zu\n",
                            q.name, q.id, rc.result, qmi::ErrorName(rc.error), rc.error, mv.tlvs.size());
                DumpTlvs(mv);
            }
        }
    }

    ipcr::RouterService imsa{};
    if (!FindServiceMpss(port, qmi::svc::kImsa, 1, imsa)) {
        std::printf("  IMSA (0x0021) not found.\n");
    } else {
        std::printf("  IMSA @ node=%u port=%u\n", imsa.addr.node, imsa.addr.port);
        auto breq = qmi::ims::BuildImsaBindSubscriptionReq(cli.NextTxnId(), opt.sub_id);
        if (DoQmi(cli, imsa.addr, breq, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
            std::printf("  IMSA_BIND_SUBSCRIPTION(0x33, sub=%u): rc=%u err=%s (0x%04X)\n",
                        opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
        }
        if (DoQmi(cli, imsa.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetRegStatus), mv, raw, opt) &&
            qmi::ParseResultCode(mv, rc)) {
            qmi::ImsaRegStatus reg{};
            std::printf("  IMSA_GET_REG_STATUS(0x20): rc=%u err=%s (0x%04X)\n",
                        rc.result, qmi::ErrorName(rc.error), rc.error);
            if (qmi::ParseImsaRegStatusResp(mv, rc, reg) && rc.Ok()) {
                if (reg.has_status) std::printf("    status=%s (%u)\n", qmi::ImsaRegStatusName(reg.status), reg.status);
                if (reg.has_legacy) std::printf("    legacy_reg=%u\n", reg.legacy_registered);
                if (reg.error_code != 0 || !reg.error_string.empty()) {
                    std::printf("    err=%u '%s'\n", reg.error_code, reg.error_string.c_str());
                }
            }
            DumpTlvs(mv);
        }
        if (DoQmi(cli, imsa.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetSrvStatus), mv, raw, opt) &&
            qmi::ParseResultCode(mv, rc)) {
            qmi::ImsaSrvStatus srv{};
            std::printf("  IMSA_GET_SRV_STATUS(0x21): rc=%u err=%s (0x%04X)\n",
                        rc.result, qmi::ErrorName(rc.error), rc.error);
            if (qmi::ParseImsaSrvStatusResp(mv, rc, srv) && rc.Ok()) {
                PrintImsaSrvStatus(srv);
            }
            DumpTlvs(mv);
        }
    }
}

bool RunImssEnable(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== IMSS_SET_IMS_SERVICE_ENABLE_CONFIG (0x008F, sub=%u) ===\n", opt.sub_id);
    ipcr::RouterService imss{};
    if (!FindServiceMpss(port, qmi::svc::kImss, 1, imss)) {
        std::printf("  IMSS (0x0012) not found.\n");
        return false;
    }
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (DoQmi(cli, imss.addr, qmi::ims::BuildImssBindSubscriptionReq(cli.NextTxnId(), opt.sub_id), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  IMSS_BIND_SUBSCRIPTION(0x98, sub=%u): rc=%u err=%s (0x%04X)\n",
                    opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
    }

    qmi::ims::ImssServiceEnableConfig cfg{};
    cfg.has_volte_enabled = opt.has_volte;
    cfg.volte_enabled = opt.volte_val;
    cfg.has_vt_calling_enabled = opt.has_vt;
    cfg.vt_calling_enabled = opt.vt_val;
    cfg.has_mobile_data_enabled = opt.has_data;
    cfg.mobile_data_enabled = opt.data_val;
    cfg.has_wifi_calling_enabled = opt.has_wfc;
    cfg.wifi_calling_enabled = opt.wfc_val;
    cfg.has_ims_service_status = opt.has_ims_en;
    cfg.ims_service_status = opt.ims_en_val;
    if (opt.has_sms_en) {
        if (opt.has_sms_tlv) {
            cfg.extra_u8_tlvs.push_back({opt.sms_tlv, opt.sms_en_val});
        } else {
            std::printf("  [warn] --sms ignored: exact sms_enabled TLV slot in IMSS 0x8F is not statically confirmed; pass --sms-tlv <0xNN> to override.\n");
        }
    }

    auto req = qmi::ims::BuildImssSetServiceEnableConfigReq(cli.NextTxnId(), cfg);
    if (!DoQmi(cli, imss.addr, req, mv, raw, opt)) return false;
    uint8_t settings_resp = 0;
    bool has_sr = false;
    if (!qmi::ims::ParseImssSetServiceEnableConfigResp(mv, rc, settings_resp, has_sr)) {
        std::printf("  Failed to parse IMSS 0x8F response.\n");
        return false;
    }
    std::printf("  IMSS_SET_SERVICE_ENABLE_CONFIG(0x8F): rc=%u err=%s (0x%04X)",
                rc.result, qmi::ErrorName(rc.error), rc.error);
    if (has_sr) std::printf(" settings_resp=%u", settings_resp);
    std::printf("\n");
    DumpTlvs(mv);
    return rc.Ok();
}

bool FindAndBindVoice(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt,
                      ipcr::RouterService& svc) {
    if (!FindServiceMpss(port, qmi::svc::kVoice, 2, svc) &&
        !FindServiceMpss(port, qmi::svc::kVoice, 1, svc)) {
        std::printf("  VOICE (0x0009) not found.\n");
        return false;
    }
    std::printf("  VOICE @ node=%u port=%u (inst=0x%08X)\n", svc.addr.node, svc.addr.port, svc.instance);
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    auto req = qmi::ims::voice::BuildBindSubscriptionReq(cli.NextTxnId(), static_cast<uint8_t>(opt.sub_id));
    if (DoQmi(cli, svc.addr, req, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
        std::printf("  VOICE_BIND_SUBSCRIPTION(0x44, sub=%u): rc=%u err=%s (0x%04X)\n",
                    opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
    }
    return true;
}

void RunVoice(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== VOICE Diagnostics (0x0009) ===\n");
    ipcr::RouterService svc{};
    if (!FindAndBindVoice(port, cli, opt, svc)) return;

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kVoiceGetAllCallInfo), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  VOICE_GET_ALL_CALL_INFO(0x2F): rc=%u err=%s (0x%04X) tlvs=%zu\n",
                    rc.result, qmi::ErrorName(rc.error), rc.error, mv.tlvs.size());
        std::vector<qmi::ims::voice::CallInfo> calls;
        if (qmi::ims::voice::ParseGetAllCallInfoResp(mv, rc, calls) && rc.Ok()) {
            PrintVoiceCalls(calls);
        }
        DumpTlvs(mv);
    }
}

bool RunVoiceDial(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== VOICE_DIAL_CALL (0x0020) -> '%s' type=%s(0x%02X) ===\n",
                opt.dial_number.c_str(), qmi::ims::voice::CallTypeName(opt.dial_call_type), opt.dial_call_type);
    ipcr::RouterService svc{};
    if (!FindAndBindVoice(port, cli, opt, svc)) return false;
    auto req = qmi::ims::voice::BuildDialCallReq(cli.NextTxnId(), opt.dial_number, opt.dial_call_type);
    if (req.empty()) {
        std::printf("  [!] Invalid number.\n");
        return false;
    }
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (!DoQmi(cli, svc.addr, req, mv, raw, opt)) return false;
    uint8_t cid = 0;
    bool has_cid = false;
    if (!qmi::ims::voice::ParseDialCallResp(mv, rc, cid, has_cid)) return false;
    std::printf("  VOICE_DIAL_CALL(0x20): rc=%u err=%s (0x%04X)", rc.result, qmi::ErrorName(rc.error), rc.error);
    if (has_cid) std::printf(" call_id=%u", cid);
    std::printf("\n");
    DumpTlvs(mv);
    return rc.Ok();
}

bool RunVoiceAnswer(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== VOICE_ANSWER_CALL (0x0022) call_id=%u ===\n", opt.call_id);
    ipcr::RouterService svc{};
    if (!FindAndBindVoice(port, cli, opt, svc)) return false;
    auto req = qmi::ims::voice::BuildAnswerCallReq(cli.NextTxnId(), opt.call_id,
                                                   opt.has_dial_call_type, opt.dial_call_type);
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (!DoQmi(cli, svc.addr, req, mv, raw, opt) || !qmi::ParseResultCode(mv, rc)) return false;
    std::printf("  VOICE_ANSWER_CALL(0x22): rc=%u err=%s (0x%04X)\n",
                rc.result, qmi::ErrorName(rc.error), rc.error);
    DumpTlvs(mv);
    return rc.Ok();
}

bool RunVoiceEnd(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== VOICE_END_CALL (0x0021) call_id=%u ===\n", opt.call_id);
    ipcr::RouterService svc{};
    if (!FindAndBindVoice(port, cli, opt, svc)) return false;
    auto req = qmi::ims::voice::BuildEndCallReq(cli.NextTxnId(), opt.call_id);
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (!DoQmi(cli, svc.addr, req, mv, raw, opt) || !qmi::ParseResultCode(mv, rc)) return false;
    std::printf("  VOICE_END_CALL(0x21): rc=%u err=%s (0x%04X)\n",
                rc.result, qmi::ErrorName(rc.error), rc.error);
    DumpTlvs(mv);
    return rc.Ok();
}

bool RunVoiceDtmf(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== VOICE_BURST_DTMF (0x0028) call_id=%u digits='%s' ===\n",
                opt.call_id, opt.dtmf_digits.c_str());
    ipcr::RouterService svc{};
    if (!FindAndBindVoice(port, cli, opt, svc)) return false;
    auto req = qmi::ims::voice::BuildBurstDtmfReq(cli.NextTxnId(), opt.call_id, opt.dtmf_digits);
    if (req.empty()) {
        std::printf("  [!] Invalid DTMF digits.\n");
        return false;
    }
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (!DoQmi(cli, svc.addr, req, mv, raw, opt) || !qmi::ParseResultCode(mv, rc)) return false;
    std::printf("  VOICE_BURST_DTMF(0x28): rc=%u err=%s (0x%04X)\n",
                rc.result, qmi::ErrorName(rc.error), rc.error);
    DumpTlvs(mv);
    return rc.Ok();
}

bool DecodeHexBytes(const std::string& hex, std::vector<uint8_t>& out) {
    out.clear();
    if (hex.empty() || (hex.size() % 2u) != 0u) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.reserve(hex.size() / 2u);
    for (size_t i = 0; i < hex.size(); i += 2u) {
        const int hi = nib(hex[i]);
        const int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool RunWmsSendPdu(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::vector<uint8_t> pdu;
    if (!DecodeHexBytes(opt.hex_pdu, pdu) || pdu.size() > 255u) {
        std::printf("  [!] Invalid hex PDU (must be even-length hex, 1..255 bytes).\n");
        return false;
    }
    std::printf("=== WMS_RAW_SEND (0x0020) len=%zu format=GW_PP(6) sms_on_ims=%u (TLV 0x13) sub=%u ===\n",
                pdu.size(), opt.sms_on_ims ? 1u : 0u, opt.sub_id);
    ipcr::RouterService svc{};
    if (!FindServiceMpss(port, qmi::svc::kWms, 1, svc)) {
        std::printf("  WMS (0x0005) not found.\n");
        return false;
    }
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    auto breq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsBindSubscription)
                    .AddU8(0x01, static_cast<uint8_t>(opt.sub_id))
                    .Finish();
    if (DoQmi(cli, svc.addr, breq, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
        std::printf("  WMS_BIND_SUBSCRIPTION(0x4C, sub=%u): rc=%u err=%s (0x%04X)\n",
                    opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
    }

    auto req = qmi::ims::wms::BuildRawSendReq(cli.NextTxnId(), pdu, qmi::ims::wms::kFormatGwPp, opt.sms_on_ims);
    if (!DoQmi(cli, svc.addr, req, mv, raw, opt)) return false;
    qmi::ims::wms::RawSendResp r{};
    if (!qmi::ims::wms::ParseRawSendResp(mv, rc, r)) {
        std::printf("  Failed to parse WMS_RAW_SEND response.\n");
        return false;
    }
    std::printf("  WMS_RAW_SEND(0x20): rc=%u err=%s (0x%04X)", rc.result, qmi::ErrorName(rc.error), rc.error);
    if (r.has_message_id) std::printf(" message_id=%u", r.message_id);
    if (r.has_cause_code) std::printf(" cause_code=%u(0x%04X)", r.cause_code, r.cause_code);
    if (r.has_error_class) std::printf(" error_class=%u", r.error_class);
    if (r.has_gw_cause_info) std::printf(" rp_cause=%u tp_cause=%u", r.rp_cause, r.tp_cause);
    std::printf("\n");
    DumpTlvs(mv);
    return rc.Ok();
}

bool RunWmsDelete(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    const char* sname = (opt.sms_del_storage == 0) ? "UIM" : "NV";
    std::printf("=== WMS_DELETE (0x0024) storage=%s(%u) index=%u mode=GW(1) sub=%u ===\n",
                sname, opt.sms_del_storage, opt.sms_del_index, opt.sub_id);
    ipcr::RouterService svc{};
    if (!FindServiceMpss(port, qmi::svc::kWms, 1, svc)) {
        std::printf("  WMS (0x0005) not found.\n");
        return false;
    }
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    auto breq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsBindSubscription)
                    .AddU8(0x01, static_cast<uint8_t>(opt.sub_id))
                    .Finish();
    if (DoQmi(cli, svc.addr, breq, mv, raw, opt) && qmi::ParseResultCode(mv, rc)) {
        std::printf("  WMS_BIND_SUBSCRIPTION(0x4C, sub=%u): rc=%u err=%s (0x%04X)\n",
                    opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
    }

    // Verified SM7325 libqmiservices.so WMS_DELETE (0x0024):
    //   MAN 0x01 u8 storage_type (0=UIM, 1=NV)
    //   OPT 0x10 u32 memory_index
    //   OPT 0x12 u8 message_mode (1=GW)
    auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsDelete)
                   .AddU8(0x01, opt.sms_del_storage)
                   .AddU32(0x10, opt.sms_del_index)
                   .AddU8(0x12, 1u)
                   .Finish();
    if (!DoQmi(cli, svc.addr, req, mv, raw, opt) || !qmi::ParseResultCode(mv, rc)) {
        std::printf("  Failed to parse WMS_DELETE response.\n");
        return false;
    }
    std::printf("  WMS_DELETE(0x24): rc=%u err=%s (0x%04X)\n",
                rc.result, qmi::ErrorName(rc.error), rc.error);
    DumpTlvs(mv);
    return rc.Ok();
}

int RunPhonePipeCmd(const CliOptions& opt) {
    namespace pipc = epi::modem::phone_ipc;
    std::string payload;
    bool expect_reply = true;
    char numbuf[64];
    if (opt.command == "phone-status") {
        payload = "{\"cmd\":\"status\",\"req_id\":1}\n";
        expect_reply = false;
    } else if (opt.command == "phone-dial") {
        payload = "{\"cmd\":\"dial\",\"number\":\"";
        payload += pipc::JsonEscape(opt.dial_number);
        const bool is_volte = (!opt.has_dial_call_type || opt.dial_call_type == qmi::ims::voice::kCallTypeVoip);
        payload += is_volte ? "\",\"volte\":true" : "\",\"volte\":false";
        if (opt.has_sub) {
            std::snprintf(numbuf, sizeof(numbuf), ",\"sub\":%u", opt.sub_id);
            payload += numbuf;
        }
        payload += ",\"req_id\":1}\n";
    } else if (opt.command == "phone-end") {
        payload = "{\"cmd\":\"end\"";
        if (opt.call_id != 0) {
            std::snprintf(numbuf, sizeof(numbuf), ",\"call_id\":%u", static_cast<unsigned>(opt.call_id));
            payload += numbuf;
        }
        if (opt.has_sub) {
            std::snprintf(numbuf, sizeof(numbuf), ",\"sub\":%u", opt.sub_id);
            payload += numbuf;
        }
        payload += ",\"req_id\":1}\n";
    } else if (opt.command == "phone-audio") {
        payload = "{\"cmd\":\"audio\"";
        if (opt.has_phone_route) {
            payload += ",\"route\":\"";
            payload += pipc::RouteName(opt.phone_route);
            payload += "\"";
        }
        if (opt.has_phone_mute) {
            payload += opt.phone_mute ? ",\"mute\":true" : ",\"mute\":false";
        }
        if (opt.has_phone_vol) {
            std::snprintf(numbuf, sizeof(numbuf), ",\"vol\":%u", opt.phone_vol);
            payload += numbuf;
        }
        payload += ",\"req_id\":1}\n";
    } else {
        return 2;
    }

    HANDLE hp = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 3; ++attempt) {
        hp = CreateFileW(pipc::kPipePathW, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                         OPEN_EXISTING, 0, nullptr);
        if (hp != INVALID_HANDLE_VALUE) break;
        const DWORD e = GetLastError();
        if (e != ERROR_PIPE_BUSY) break;
        (void)WaitNamedPipeW(pipc::kPipePathW, 1000u);
    }
    if (hp == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "ERROR: Failed to connect to %s (Win32 error %lu).\n",
                     pipc::kPipePathA, static_cast<unsigned long>(GetLastError()));
        return 3;
    }

    DWORD written = 0;
    if (!WriteFile(hp, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr) ||
        written != static_cast<DWORD>(payload.size())) {
        std::fprintf(stderr, "ERROR: WriteFile to pipe failed (%lu).\n",
                     static_cast<unsigned long>(GetLastError()));
        CloseHandle(hp);
        return 1;
    }

    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(opt.timeout_ms);
    std::string buf;
    bool got_ok = false;
    bool saw_response = false;
    while (GetTickCount64() < deadline && !saw_response) {
        DWORD avail = 0;
        if (!PeekNamedPipe(hp, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail == 0) {
            Sleep(20u);
            continue;
        }
        char chunk[512];
        DWORD to_read = avail < sizeof(chunk) ? avail : static_cast<DWORD>(sizeof(chunk));
        DWORD got = 0;
        if (!ReadFile(hp, chunk, to_read, &got, nullptr) || got == 0) break;
        buf.append(chunk, got);
        for (;;) {
            const size_t nl = buf.find('\n');
            if (nl == std::string::npos) break;
            std::string line = buf.substr(0, nl);
            buf.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            std::printf("%s\n", line.c_str());
            if (!expect_reply) {
                if (line.find("\"type\":\"state\"") != std::string::npos) {
                    got_ok = true;
                    saw_response = true;
                    break;
                }
            } else {
                if (line.find("\"type\":\"reply\"") != std::string::npos) {
                    got_ok = (line.find("\"ok\":true") != std::string::npos);
                    saw_response = true;
                    break;
                }
            }
        }
    }
    CloseHandle(hp);
    if (!saw_response) {
        std::fprintf(stderr, "ERROR: Timed out waiting for %s response from epiimsd.\n",
                     expect_reply ? "reply" : "state");
        return 1;
    }
    return got_ok ? 0 : 1;
}

int RunSmsPipeCmd(const CliOptions& opt) {
    namespace pipc = epi::modem::phone_ipc;
    namespace sipc = epi::modem::sms_ipc;
    std::string payload;
    const char* expect_type = "reply";
    if (opt.command == "sms-status") {
        payload = "{\"cmd\":\"status\",\"req_id\":1}\n";
        expect_type = "state";
    } else if (opt.command == "sms-list") {
        payload = "{\"cmd\":\"list\",\"req_id\":1}\n";
        expect_type = "messages";
    } else if (opt.command == "sms-send") {
        payload = "{\"cmd\":\"send\",\"to\":\"";
        payload += pipc::JsonEscape(opt.sms_to);
        payload += "\",\"text\":\"";
        payload += pipc::JsonEscape(opt.sms_text);
        if (opt.has_sub) {
            char subbuf[32];
            std::snprintf(subbuf, sizeof(subbuf), "\",\"sub\":%u,\"req_id\":1}\n", opt.sub_id);
            payload += subbuf;
        } else {
            payload += "\",\"req_id\":1}\n";
        }
    } else {
        return 2;
    }

    HANDLE hp = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 3; ++attempt) {
        hp = CreateFileW(sipc::kPipePathW, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hp != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY) break;
        (void)WaitNamedPipeW(sipc::kPipePathW, 1000u);
    }
    if (hp == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "ERROR: Failed to connect to %s (Win32 error %lu).\n",
                     sipc::kPipePathA, static_cast<unsigned long>(GetLastError()));
        return 3;
    }

    DWORD written = 0;
    if (!WriteFile(hp, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr) ||
        written != static_cast<DWORD>(payload.size())) {
        std::fprintf(stderr, "ERROR: WriteFile to SMS pipe failed (%lu).\n",
                     static_cast<unsigned long>(GetLastError()));
        CloseHandle(hp);
        return 1;
    }

    const uint32_t wait_ms = (opt.command == "sms-send" && opt.timeout_ms < 20000u) ? 20000u : opt.timeout_ms;
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(wait_ms);
    const std::string needle = std::string("\"type\":\"") + expect_type + "\"";
    std::string buf;
    bool saw = false;
    bool ok = false;
    while (GetTickCount64() < deadline && !saw) {
        DWORD avail = 0;
        if (!PeekNamedPipe(hp, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail == 0) {
            Sleep(20u);
            continue;
        }
        char chunk[512];
        DWORD to_read = avail < sizeof(chunk) ? avail : static_cast<DWORD>(sizeof(chunk));
        DWORD got = 0;
        if (!ReadFile(hp, chunk, to_read, &got, nullptr) || got == 0) break;
        buf.append(chunk, got);
        for (;;) {
            const size_t nl = buf.find('\n');
            if (nl == std::string::npos) break;
            std::string line = buf.substr(0, nl);
            buf.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            // Skip initial unsolicited state snapshot when waiting for messages/reply.
            if (std::strcmp(expect_type, "state") != 0 && line.find("\"type\":\"state\"") != std::string::npos) {
                continue;
            }
            std::printf("%s\n", line.c_str());
            if (line.find(needle) != std::string::npos) {
                saw = true;
                ok = (std::strcmp(expect_type, "reply") != 0) ||
                     (line.find("\"ok\":true") != std::string::npos);
                break;
            }
        }
    }
    CloseHandle(hp);
    if (!saw) {
        std::fprintf(stderr, "ERROR: Timed out waiting for %s response from epiimsd.\n", expect_type);
        return 1;
    }
    return ok ? 0 : 1;
}

void RunIms(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== IMSA IMS Registration & Services ===\n");
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kImsa, 1, svc)) {
        std::printf("  IMSA (0x0021) not found.\n");
        return;
    }
    std::printf("  IMSA @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    if (DoQmi(cli, svc.addr, qmi::ims::BuildImsaBindSubscriptionReq(cli.NextTxnId(), opt.sub_id), mv, raw, opt) &&
        qmi::ParseResultCode(mv, rc)) {
        std::printf("  IMSA_BIND_SUBSCRIPTION(0x33, sub=%u): rc=%u err=%s (0x%04X)\n",
                    opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetRegStatus), mv, raw, opt)) {
        qmi::ImsaRegStatus reg{};
        if (qmi::ParseImsaRegStatusResp(mv, rc, reg) && rc.Ok()) {
            if (reg.has_status) {
                std::printf("  IMS Reg  : %s (%u)\n", qmi::ImsaRegStatusName(reg.status), reg.status);
            } else if (reg.has_legacy) {
                std::printf("  IMS Reg  : %s (legacy=%u)\n", reg.legacy_registered ? "REGISTERED" : "NOT_REGISTERED",
                            reg.legacy_registered);
            }
            if (reg.error_code != 0 || !reg.error_string.empty()) {
                std::printf("  IMS Err  : %u '%s'\n", reg.error_code, reg.error_string.c_str());
            }
        } else {
            std::printf("  GET_IMS_REG_STATUS error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetSrvStatus), mv, raw, opt)) {
        qmi::ImsaSrvStatus srv{};
        if (qmi::ParseImsaSrvStatusResp(mv, rc, srv) && rc.Ok()) {
            PrintImsaSrvStatus(srv);
        } else {
            std::printf("  GET_IMS_SRV_STATUS error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }
}

void RunScanAll(ipcr::IpcrWinPort& port) {
    std::printf("=== Full QMI Service Scan (ver 0..2) ===\n");
    std::printf("%-7s %-4s %-10s %-8s %-8s\n", "SvcID", "Ver", "Instance", "Node", "Port");
    std::printf("--------------------------------------------\n");
    auto probe_range = [&](uint32_t lo, uint32_t hi) {
        for (uint32_t id = lo; id <= hi; ++id) {
            for (uint32_t ver = 0; ver <= 2; ++ver) {
                std::vector<ipcr::RouterService> entries;
                if (port.FindServices(id, ver, entries) == ipcr::TransportStatus::Ok) {
                    for (const auto& e : entries) {
                        std::printf("0x%04X  %-4u 0x%08X %-8u %-8u\n", e.service, ver, e.instance, e.addr.node,
                                    e.addr.port);
                    }
                }
            }
        }
    };
    probe_range(0x0001, 0x0060);
    probe_range(0x0300, 0x0310);
}

void RunSsctlRestart(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== SSCTL MPSS Restart (node=0) ===\n");
    std::vector<ipcr::RouterService> entries;
    if (port.FindServices(qmi::svc::kSsctl, 2, entries) != ipcr::TransportStatus::Ok) {
        std::printf("  [!] Failed to query SSCTL (0x002B)\n");
        return;
    }
    ipcr::RouterService mpss{};
    bool found = false;
    for (const auto& e : entries) {
        if (e.addr.node == 0) {
            mpss = e;
            found = true;
            break;
        }
    }
    if (!found) {
        std::printf("  [!] MPSS SSCTL (node=0) not found.\n");
        return;
    }
    std::printf("  Sending QMI_SSCTL_RESTART_REQ (0x0020) to node=%u port=%u (inst=0x%08X)...\n",
                mpss.addr.node, mpss.addr.port, mpss.instance);
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    if (DoQmi(cli, mpss.addr, qmi::BuildEmptyReq(cli.NextTxnId(), 0x0020), mv, raw, opt)) {
        qmi::ResultCode rc{};
        if (qmi::ParseResultCode(mv, rc)) {
            std::printf("  SSCTL RESTART resp: result=%u error=%s (0x%04X)\n", rc.result, qmi::ErrorName(rc.error),
                        rc.error);
        }
    }
}

void RunDiagRf(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== RF / Thermal / NAS / DMS / UIM Deep Diag ===\n");
    CliOptions vopt = opt;
    vopt.verbose = true;

    auto probeMsg = [&](uint32_t svc_id, uint32_t ver, const char* svc_name, uint16_t msg_id, const char* msg_name) {
        std::vector<ipcr::RouterService> found;
        if (port.FindServices(svc_id, ver, found) != ipcr::TransportStatus::Ok || found.empty()) {
            std::printf("  %s (0x%04X): absent\n", svc_name, svc_id);
            return;
        }
        ipcr::RouterService target = found[0];
        for (const auto& s : found) {
            if (s.addr.node == 0) { target = s; break; }
        }
        std::printf("  %s.%s (node=%u port=%u msg=0x%04X):\n", svc_name, msg_name, target.addr.node, target.addr.port, msg_id);
        qmi::MessageView mv;
        std::vector<uint8_t> raw;
        if (DoQmi(cli, target.addr, qmi::BuildEmptyReq(cli.NextTxnId(), msg_id), mv, raw, vopt)) {
            qmi::ResultCode rc{};
            if (qmi::ParseResultCode(mv, rc)) {
                std::printf("    rc=%u err=%s (0x%04X) tlvs=%zu\n", rc.result, qmi::ErrorName(rc.error), rc.error, mv.tlvs.size());
                for (const auto& t : mv.tlvs) {
                    if (t.type == 0x02) continue;
                    std::printf("    TLV 0x%02X (%u B):", t.type, t.length);
                    const uint16_t lim = t.length < 32 ? t.length : 32;
                    for (uint16_t k = 0; k < lim; ++k) std::printf(" %02X", t.data[k]);
                    std::printf("\n");
                }
            }
        }
    };

    probeMsg(0x0018, 1, "TMD", 0x0020, "GET_MITIGATION_DEVICE_LIST");
    {
        std::vector<ipcr::RouterService> found;
        if (port.FindServices(0x0018, 1, found) == ipcr::TransportStatus::Ok) {
            for (const auto& s : found) {
                if (s.addr.node != 0) continue;
                const char* devs[] = {"modem", "pa", "pa_fr1", "modem_proc", "cpuv_restriction_cold"};
                for (const char* d : devs) {
                    const size_t n = std::strlen(d);
                    std::vector<uint8_t> val(1 + n);
                    val[0] = static_cast<uint8_t>(n);
                    std::memcpy(val.data() + 1, d, n);
                    auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), 0x0022).AddTlv(0x01, val).Finish();
                    qmi::MessageView mv;
                    std::vector<uint8_t> raw;
                    CliOptions qopt = opt;
                    if (DoQmi(cli, s.addr, req, mv, raw, qopt)) {
                        uint8_t cur = 0xFF, reqv = 0xFF;
                        if (const auto* t = mv.FindTlv(0x10)) t->AsU8(cur);
                        if (const auto* t = mv.FindTlv(0x11)) t->AsU8(reqv);
                        std::printf("  TMD[%s]: current=%u requested=%u\n", d, cur, reqv);
                    }
                }
                break;
            }
        }
    }
    probeMsg(0x0002, 1, "DMS", 0x0020, "GET_DEVICE_CAP");
    probeMsg(0x0002, 1, "DMS", 0x0026, "GET_POWER_STATE");
    probeMsg(0x0002, 1, "DMS", 0x002D, "GET_OPERATING_MODE");
    probeMsg(0x0003, 1, "NAS", 0x0025, "GET_HOME_NETWORK");
    probeMsg(0x0003, 1, "NAS", 0x0031, "GET_RF_BAND_INFO");
    probeMsg(0x0003, 1, "NAS", 0x0034, "GET_SYS_SEL_PREF");
    probeMsg(0x0003, 1, "NAS", 0x004D, "GET_SYS_INFO");
    probeMsg(0x000B, 1, "UIM", 0x0047, "GET_SLOTS_STATUS");
}

bool RunSetOperatingMode(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt, uint8_t target_mode) {
    std::printf("=== DMS Set Operating Mode -> %s (%u) ===\n", qmi::DmsOperatingModeName(target_mode), target_mode);
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kDms, 1, svc)) {
        std::printf("  DMS (0x0002) not found.\n");
        return false;
    }
    const auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), 0x002E).AddU8(0x01, target_mode).Finish();
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    if (DoQmi(cli, svc.addr, req, mv, raw, opt)) {
        qmi::ResultCode rc{};
        if (qmi::ParseResultCode(mv, rc)) {
            std::printf("  SET_OPERATING_MODE result=%u error=%s (0x%04X)\n", rc.result, qmi::ErrorName(rc.error),
                        rc.error);
            return rc.Ok();
        }
    }
    return false;
}

bool ParseAuthPref(const std::string& s, uint8_t& out) {
    if (s == "none") { out = qmi::kWdsAuthNone; return true; }
    if (s == "pap") { out = qmi::kWdsAuthPap; return true; }
    if (s == "chap") { out = qmi::kWdsAuthChap; return true; }
    if (s == "both") { out = qmi::kWdsAuthBoth; return true; }
    return false;
}

bool ParsePdpType(const std::string& s, uint8_t& out) {
    if (s == "ipv4") { out = qmi::kWdsPdpTypeIpv4; return true; }
    if (s == "ipv6") { out = qmi::kWdsPdpTypeIpv6; return true; }
    if (s == "ipv4v6") { out = qmi::kWdsPdpTypeIpv4v6; return true; }
    return false;
}

std::string FormatIpv4HostOrder(uint32_t ip) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip >> 24) & 0xFFu, (ip >> 16) & 0xFFu, (ip >> 8) & 0xFFu, ip & 0xFFu);
    return buf;
}

std::string FormatIpv6(const std::array<uint8_t, 16>& a) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%x:%x:%x:%x:%x:%x:%x:%x",
                  (static_cast<unsigned>(a[0]) << 8) | a[1], (static_cast<unsigned>(a[2]) << 8) | a[3],
                  (static_cast<unsigned>(a[4]) << 8) | a[5], (static_cast<unsigned>(a[6]) << 8) | a[7],
                  (static_cast<unsigned>(a[8]) << 8) | a[9], (static_cast<unsigned>(a[10]) << 8) | a[11],
                  (static_cast<unsigned>(a[12]) << 8) | a[13], (static_cast<unsigned>(a[14]) << 8) | a[15]);
    return buf;
}

void PrintProfileSettings(ipcr::QmiClient& cli, const ipcr::RouterAddress& wds_addr, uint8_t idx,
                          const CliOptions& opt) {
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (!DoQmi(cli, wds_addr, qmi::BuildWdsGetProfileSettingsReq(cli.NextTxnId(), idx), mv, raw, opt)) {
        return;
    }
    qmi::WdsProfileSettings ps{};
    if (!qmi::ParseWdsGetProfileSettingsResp(mv, rc, ps) || !rc.Ok()) {
        std::printf("  Profile[%u]: error=%s (0x%04X)\n", idx, qmi::ErrorName(rc.error), rc.error);
        return;
    }
    std::printf("  Profile[%u]: name='%s' apn='%s' pdp=%s(%u) auth=%s(%u) user='%s' pass=%s\n",
                idx, ps.profile_name.c_str(), ps.apn.c_str(),
                ps.has_pdp_type ? qmi::WdsPdpTypeName(ps.pdp_type) : "<unset>", ps.pdp_type,
                ps.has_auth ? qmi::WdsAuthPrefName(ps.auth_pref) : "<unset>", ps.auth_pref,
                ps.username.c_str(), ps.password.empty() ? "<empty>" : "<set>");
}

void RunWdsProfiles(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== WDS 3GPP Profiles & LTE Attach PDN List ===\n");
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kWds, 1, svc)) {
        std::printf("  WDS (0x0001) not found.\n");
        return;
    }
    std::printf("  WDS @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    std::vector<qmi::WdsProfileEntry> entries;
    if (DoQmi(cli, svc.addr, qmi::BuildWdsGetProfileListReq(cli.NextTxnId(), qmi::kWdsProfileType3gpp), mv, raw, opt)) {
        if (qmi::ParseWdsGetProfileListResp(mv, rc, entries) && rc.Ok()) {
            std::printf("  Profile List (%zu entries):\n", entries.size());
            for (const auto& e : entries) {
                std::printf("    type=%u idx=%u name='%s'\n", e.profile_type, e.profile_index, e.profile_name.c_str());
            }
        } else {
            std::printf("  GET_PROFILE_LIST error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kWdsGetLteAttachPdnList), mv, raw, opt)) {
        qmi::WdsLteAttachPdnList plist{};
        if (qmi::ParseWdsGetLteAttachPdnListResp(mv, rc, plist) && rc.Ok()) {
            std::printf("  LTE Attach PDN List (current):");
            if (plist.current.empty()) std::printf(" <empty>");
            for (uint16_t id : plist.current) std::printf(" %u", id);
            std::printf("\n");
            if (!plist.pending.empty()) {
                std::printf("  LTE Attach PDN List (pending):");
                for (uint16_t id : plist.pending) std::printf(" %u", id);
                std::printf("\n");
            }
        } else {
            std::printf("  GET_LTE_ATTACH_PDN_LIST error: %s (0x%04X)\n", qmi::ErrorName(rc.error), rc.error);
        }
    }

    std::printf("  Profile Settings (1..4):\n");
    for (uint8_t idx = 1; idx <= 4; ++idx) {
        PrintProfileSettings(cli, svc.addr, idx, opt);
    }
}

void RunSetAttachApn(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== WDS Set Attach APN (profile=%u) ===\n", opt.profile);
    uint8_t auth_pref = 0;
    uint8_t pdp_type = 0;
    if (!ParseAuthPref(opt.auth, auth_pref) || !ParsePdpType(opt.pdp, pdp_type)) {
        std::printf("  [!] Invalid --auth or --pdp value.\n");
        return;
    }

    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kWds, 1, svc)) {
        std::printf("  WDS (0x0001) not found.\n");
        return;
    }
    std::printf("  WDS @ node=%u port=%u -> apn='%s' pdp=%s(%u) auth=%s(%u) user='%s' pass=(%zu chars)\n",
                svc.addr.node, svc.addr.port, opt.apn.c_str(), qmi::WdsPdpTypeName(pdp_type), pdp_type,
                qmi::WdsAuthPrefName(auth_pref), auth_pref, opt.user.c_str(), opt.pass.size());

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    const auto mod_req = qmi::BuildWdsModifyProfileSettingsReq(
        cli.NextTxnId(), opt.profile, opt.apn, pdp_type, auth_pref, opt.user, opt.pass, qmi::kWdsProfileType3gpp);
    if (DoQmi(cli, svc.addr, mod_req, mv, raw, opt)) {
        if (qmi::ParseResultCode(mv, rc)) {
            std::printf("  MODIFY_PROFILE_SETTINGS result=%u error=%s (0x%04X)\n",
                        rc.result, qmi::ErrorName(rc.error), rc.error);
        }
    }

    // Best-effort: ensure profile index is present in LTE Attach PDN list.
    std::vector<uint16_t> ids;
    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kWdsGetLteAttachPdnList), mv, raw, opt)) {
        qmi::WdsLteAttachPdnList plist{};
        if (qmi::ParseWdsGetLteAttachPdnListResp(mv, rc, plist) && rc.Ok()) {
            ids = plist.current;
        }
    }
    bool present = false;
    for (uint16_t id : ids) {
        if (id == opt.profile) present = true;
    }
    if (!present) ids.insert(ids.begin(), static_cast<uint16_t>(opt.profile));

    const auto set_req = qmi::BuildWdsSetLteAttachPdnListReq(cli.NextTxnId(), ids, 1);
    if (DoQmi(cli, svc.addr, set_req, mv, raw, opt)) {
        if (qmi::ParseResultCode(mv, rc)) {
            std::printf("  SET_LTE_ATTACH_PDN_LIST result=%u error=%s (0x%04X)\n",
                        rc.result, qmi::ErrorName(rc.error), rc.error);
        }
    }

    if (opt.reattach) {
        std::printf("  --reattach: cycling DMS LPM (1) -> ONLINE (0)...\n");
        RunSetOperatingMode(port, cli, opt, 1);
        Sleep(1000);
        RunSetOperatingMode(port, cli, opt, 0);
    }
}

void PrintStartNetworkError(const qmi::MessageView& mv) {
    uint16_t cer = 0;
    if (const auto* t = mv.FindTlv(0x10); t && t->AsU16(cer)) {
        std::printf("    call_end_reason=%u (0x%04X)\n", cer, cer);
    }
    if (const auto* t = mv.FindTlv(0x11); t && t->length >= 4) {
        const uint16_t vtype = qmi::LoadU16(t->data);
        const uint16_t vcode = qmi::LoadU16(t->data + 2);
        std::printf("    verbose_call_end_reason type=%u reason=%u (0x%04X)\n", vtype, vcode, vcode);
    }
}

bool StartAndPrintWdsFamily(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, uint8_t ip_family,
                            uint8_t auth_pref, const CliOptions& opt, uint32_t& out_handle,
                            ipcr::RouterAddress& out_wds_addr) {
    out_handle = 0;
    ipcr::RouterService wds{};
    if (!FindFirstService(port, qmi::svc::kWds, 1, wds)) {
        std::printf("  [IPv%u] WDS (0x0001) not found.\n", ip_family);
        return false;
    }
    out_wds_addr = wds.addr;
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    const auto bind_req = qmi::BuildWdsBindMuxDataPortReq(
        cli.NextTxnId(), opt.ep_type, opt.iface_id, opt.mux_id, 1);
    if (!DoQmi(cli, wds.addr, bind_req, mv, raw, opt) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        std::printf("  [IPv%u] WDS_BIND_MUX_DATA_PORT failed: result=%u error=%s (0x%04X)\n",
                    ip_family, rc.result, qmi::ErrorName(rc.error), rc.error);
        return false;
    }
    std::printf("  [IPv%u] WDS_BIND_MUX_DATA_PORT OK (ep_type=%u iface_id=%u mux=0x%02X)\n",
                ip_family, opt.ep_type, opt.iface_id, opt.mux_id);

    if (!DoQmi(cli, wds.addr, qmi::BuildWdsSetIpFamilyReq(cli.NextTxnId(), ip_family), mv, raw, opt) ||
        !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        std::printf("  [IPv%u] WDS_SET_CLIENT_IP_FAMILY_PREF failed: result=%u error=%s (0x%04X)\n",
                    ip_family, rc.result, qmi::ErrorName(rc.error), rc.error);
        return false;
    }

    const auto start_req = qmi::BuildWdsStartNetworkReq(
        cli.NextTxnId(), opt.apn, ip_family, auth_pref, opt.user, opt.pass);
    if (!DoQmi(cli, wds.addr, start_req, mv, raw, opt)) return false;
    if (!qmi::ParseWdsStartNetworkResp(mv, rc, out_handle) || !rc.Ok() || out_handle == 0) {
        std::printf("  [IPv%u] WDS_START_NETWORK_INTERFACE failed: result=%u error=%s (0x%04X)\n",
                    ip_family, rc.result, qmi::ErrorName(rc.error), rc.error);
        PrintStartNetworkError(mv);
        return false;
    }
    std::printf("  [IPv%u] WDS_START_NETWORK_INTERFACE OK pkt_data_handle=0x%08X\n", ip_family, out_handle);

    if (DoQmi(cli, wds.addr, qmi::BuildWdsGetRuntimeSettingsReq(cli.NextTxnId(), 0x00002390u), mv, raw, opt)) {
        qmi::WdsRuntimeSettings rt{};
        if (qmi::ParseWdsRuntimeSettingsResp(mv, rc, rt) && rc.Ok()) {
            if (rt.has_ipv4) {
                std::printf("    IPv4 addr : %s  mask=%s  gw=%s\n",
                            FormatIpv4HostOrder(rt.ipv4_addr).c_str(),
                            FormatIpv4HostOrder(rt.ipv4_subnet).c_str(),
                            FormatIpv4HostOrder(rt.ipv4_gateway).c_str());
                std::printf("    IPv4 DNS  : %s, %s\n",
                            FormatIpv4HostOrder(rt.ipv4_dns1).c_str(),
                            FormatIpv4HostOrder(rt.ipv4_dns2).c_str());
            }
            if (rt.has_ipv6) {
                std::printf("    IPv6 addr : %s/%u  gw=%s/%u\n",
                            FormatIpv6(rt.ipv6_addr).c_str(), rt.ipv6_prefix_len,
                            FormatIpv6(rt.ipv6_gateway).c_str(), rt.ipv6_gateway_prefix_len);
                std::printf("    IPv6 DNS  : %s, %s\n",
                            FormatIpv6(rt.ipv6_dns1).c_str(),
                            FormatIpv6(rt.ipv6_dns2).c_str());
            }
            std::printf("    MTU       : %u\n", rt.mtu);
        } else {
            std::printf("  [IPv%u] WDS_GET_RUNTIME_SETTINGS error: %s (0x%04X)\n",
                        ip_family, qmi::ErrorName(rc.error), rc.error);
        }
    }
    return true;
}

void RunWdsTestData(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== WDS Data Session Test (QMAPv5) ===\n");
    uint8_t auth_pref = 0;
    uint8_t pdp_type = 0;
    if (!ParseAuthPref(opt.auth, auth_pref) || !ParsePdpType(opt.pdp, pdp_type)) {
        std::printf("  [!] Invalid --auth or --pdp value.\n");
        return;
    }

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    // 1. DPM_OPEN_PORT (0x2F:0x20)
    ipcr::RouterService dpm{};
    if (FindFirstService(port, qmi::svc::kDpm, 1, dpm)) {
        qmi::DpmHwDataPort hw{opt.ep_type, opt.iface_id, opt.rx_pipe, opt.tx_pipe};
        if (DoQmi(cli, dpm.addr, qmi::BuildDpmOpenPortReq(cli.NextTxnId(), {hw}), mv, raw, opt) &&
            qmi::ParseResultCode(mv, rc)) {
            std::printf("  DPM_OPEN_PORT (ep_type=%u iface=%u rx=%u tx=%u): result=%u error=%s (0x%04X)\n",
                        hw.ep_type, hw.iface_id, hw.rx_id, hw.tx_id, rc.result, qmi::ErrorName(rc.error), rc.error);
        }
    } else {
        std::printf("  [warn] DPM (0x002F) not found; continuing.\n");
    }

    // 2. WDA_SET_DATA_FORMAT (0x1A:0x20, RAW_IP + QMAPv5)
    ipcr::RouterService wda{};
    if (FindFirstService(port, qmi::svc::kWda, 1, wda)) {
        qmi::WdaDataFormat fmt{};
        fmt.ep_type = opt.ep_type;
        fmt.ep_iface_id = opt.iface_id;
        if (DoQmi(cli, wda.addr, qmi::BuildWdaSetDataFormatReq(cli.NextTxnId(), fmt), mv, raw, opt)) {
            qmi::WdaDataFormat resp_fmt{};
            if (qmi::ParseWdaDataFormatResp(mv, rc, resp_fmt)) {
                std::printf("  WDA_SET_DATA_FORMAT (QMAPv5): result=%u error=%s (0x%04X) link=%u ul_agg=%u dl_agg=%u dl_max=%u/%u\n",
                            rc.result, qmi::ErrorName(rc.error), rc.error,
                            resp_fmt.link_protocol, resp_fmt.ul_agg_protocol, resp_fmt.dl_agg_protocol,
                            resp_fmt.dl_max_datagrams, resp_fmt.dl_max_size);
            }
        }
    } else {
        std::printf("  [warn] WDA (0x001A) not found; continuing.\n");
    }

    // 3. WDS_BIND_MUX_DATA_PORT + START_NETWORK_INTERFACE + GET_RUNTIME_SETTINGS
    const bool want_v4 = (pdp_type == qmi::kWdsPdpTypeIpv4 || pdp_type == qmi::kWdsPdpTypeIpv4v6);
    const bool want_v6 = (pdp_type == qmi::kWdsPdpTypeIpv6 || pdp_type == qmi::kWdsPdpTypeIpv4v6);

    uint32_t h_v4 = 0, h_v6 = 0;
    ipcr::RouterAddress addr_v4{}, addr_v6{};
    ipcr::IpcrWinPort port_v6;
    bool port_v6_open = false;

    if (want_v4) {
        (void)StartAndPrintWdsFamily(port, cli, 4, auth_pref, opt, h_v4, addr_v4);
    }
    if (want_v6) {
        if (want_v4 && port_v6.Open() == ERROR_SUCCESS) {
            port_v6_open = true;
            ipcr::QmiClient cli_v6(port_v6);
            (void)StartAndPrintWdsFamily(port_v6, cli_v6, 6, auth_pref, opt, h_v6, addr_v6);
        } else if (!want_v4) {
            (void)StartAndPrintWdsFamily(port, cli, 6, auth_pref, opt, h_v6, addr_v6);
        }
    }

    if (opt.hold_sec > 0 && (h_v4 != 0 || h_v6 != 0)) {
        std::printf("  Holding data session(s) for %u second(s)...\n", opt.hold_sec);
        Sleep(opt.hold_sec * 1000u);
    }

    if (opt.stop_after) {
        if (h_v4 != 0) {
            (void)DoQmi(cli, addr_v4, qmi::BuildWdsStopNetworkReq(cli.NextTxnId(), h_v4), mv, raw, opt);
            std::printf("  [IPv4] Stopped handle 0x%08X\n", h_v4);
        }
        if (h_v6 != 0) {
            if (port_v6_open) {
                ipcr::QmiClient cli_v6(port_v6);
                (void)DoQmi(cli_v6, addr_v6, qmi::BuildWdsStopNetworkReq(cli_v6.NextTxnId(), h_v6), mv, raw, opt);
            } else {
                (void)DoQmi(cli, addr_v6, qmi::BuildWdsStopNetworkReq(cli.NextTxnId(), h_v6), mv, raw, opt);
            }
            std::printf("  [IPv6] Stopped handle 0x%08X\n", h_v6);
        }
    }
    if (port_v6_open) port_v6.Close();
}

bool ParseU32Arg(const char* s, uint32_t& out) {
    char* end = nullptr;
    const unsigned long v = std::strtoul(s, &end, 0);
    if (!end || *end != '\0') return false;
    out = static_cast<uint32_t>(v);
    return true;
}

bool RunDds(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt, bool do_switch) {
    std::printf("=== DSD Current / Switch DDS ===\n");
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kDsd, 1, svc)) {
        std::printf("  DSD (0x002A) not found.\n");
        return false;
    }
    std::printf("  DSD @ node=%u port=%u\n", svc.addr.node, svc.addr.port);
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};
    if (do_switch) {
        const uint32_t dsd_sub = (opt.sub_id == 0u) ? 1u : 2u;  // 1=PRIMARY, 2=SECONDARY
        auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kDsdSwitchDds)
                       .AddU32(0x01, dsd_sub)
                       .AddU32(0x10, 0u)  // DSD_DDS_SWITCH_PERMANENT_V01 = 0
                       .Finish();
        if (!DoQmi(cli, svc.addr, req, mv, raw, opt)) return false;
        (void)qmi::ParseResultCode(mv, rc);
        std::printf("  DSD_SWITCH_DDS(sub=%u -> dsd=%u): result=%u error=%s (0x%04X)\n",
                    opt.sub_id, dsd_sub, rc.result, qmi::ErrorName(rc.error), rc.error);
        if (!rc.Ok()) return false;
    }
    if (!DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDsdGetCurrentDds), mv, raw, opt)) {
        return false;
    }
    (void)qmi::ParseResultCode(mv, rc);
    uint32_t cur_dds = 0;
    uint32_t sw_type = 0;
    if (const auto* t = mv.FindTlv(0x10)) (void)t->AsU32(cur_dds);
    if (const auto* t = mv.FindTlv(0x11)) (void)t->AsU32(sw_type);
    std::printf("  DSD_GET_CURRENT_DDS: result=%u error=%s dds=%u (1=Pri,2=Sec) switch_type=%u\n",
                rc.result, qmi::ErrorName(rc.error), cur_dds, sw_type);
    return rc.Ok();
}

bool ParseArgs(int argc, char** argv, CliOptions& opt) {
    if (argc < 2) return false;
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        uint32_t val = 0;
        if (std::strcmp(a, "--help") == 0 || std::strcmp(a, "-h") == 0) {
            PrintUsage();
            std::exit(0);
        } else if (std::strcmp(a, "--verbose") == 0) {
            opt.verbose = true;
        } else if (std::strcmp(a, "--reattach") == 0) {
            opt.reattach = true;
        } else if (std::strcmp(a, "--stop") == 0) {
            opt.stop_after = true;
        } else if (std::strcmp(a, "--timeout") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val == 0 || val > 60000) return false;
            opt.timeout_ms = val;
        } else if (std::strcmp(a, "--apn") == 0 && i + 1 < argc) {
            opt.apn = argv[++i];
        } else if (std::strcmp(a, "--user") == 0 && i + 1 < argc) {
            opt.user = argv[++i];
        } else if (std::strcmp(a, "--pass") == 0 && i + 1 < argc) {
            opt.pass = argv[++i];
        } else if (std::strcmp(a, "--auth") == 0 && i + 1 < argc) {
            opt.auth = argv[++i];
            uint8_t tmp = 0;
            if (!ParseAuthPref(opt.auth, tmp)) return false;
        } else if (std::strcmp(a, "--pdp") == 0 && i + 1 < argc) {
            opt.pdp = argv[++i];
            uint8_t tmp = 0;
            if (!ParsePdpType(opt.pdp, tmp)) return false;
        } else if (std::strcmp(a, "--profile") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val == 0 || val > 24) return false;
            opt.profile = static_cast<uint8_t>(val);
        } else if (std::strcmp(a, "--mux") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val == 0 || val > 255) return false;
            opt.mux_id = static_cast<uint8_t>(val);
        } else if (std::strcmp(a, "--ep-type") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 16) return false;
            opt.ep_type = val;
        } else if (std::strcmp(a, "--iface-id") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 255) return false;
            opt.iface_id = val;
        } else if (std::strcmp(a, "--rx-pipe") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 31) return false;
            opt.rx_pipe = val;
        } else if (std::strcmp(a, "--tx-pipe") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 31) return false;
            opt.tx_pipe = val;
        } else if (std::strcmp(a, "--hold") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 3600) return false;
            opt.hold_sec = val;
        } else if (std::strcmp(a, "--sub") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 1) return false;
            opt.sub_id = val;
            opt.has_sub = true;
        } else if (std::strcmp(a, "--route") == 0 && i + 1 < argc) {
            const std::string rs = argv[++i];
            if (!epi::modem::phone_ipc::ParseRouteName(rs, opt.phone_route)) return false;
            opt.has_phone_route = true;
        } else if (std::strcmp(a, "--mute") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 1) return false;
            opt.phone_mute = (val != 0);
            opt.has_phone_mute = true;
        } else if (std::strcmp(a, "--vol") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > epi::modem::phone_ipc::kMaxVolStep) return false;
            opt.phone_vol = val;
            opt.has_phone_vol = true;
        } else if (std::strcmp(a, "--volte") == 0) {
            if (i + 1 < argc && (std::strcmp(argv[i + 1], "0") == 0 || std::strcmp(argv[i + 1], "1") == 0)) {
                if (!ParseU32Arg(argv[++i], val)) return false;
                opt.has_volte = true;
                opt.volte_val = static_cast<uint8_t>(val);
            } else {
                opt.dial_call_type = qmi::ims::voice::kCallTypeVoip;
                opt.has_dial_call_type = true;
            }
        } else if (std::strcmp(a, "--cs") == 0) {
            opt.dial_call_type = qmi::ims::voice::kCallTypeVoice;
            opt.has_dial_call_type = true;
        } else if (std::strcmp(a, "--vt") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 1) return false;
            opt.has_vt = true;
            opt.vt_val = static_cast<uint8_t>(val);
        } else if (std::strcmp(a, "--data") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 1) return false;
            opt.has_data = true;
            opt.data_val = static_cast<uint8_t>(val);
        } else if (std::strcmp(a, "--wfc") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 1) return false;
            opt.has_wfc = true;
            opt.wfc_val = static_cast<uint8_t>(val);
        } else if (std::strcmp(a, "--ims") == 0) {
            if (i + 1 < argc && (std::strcmp(argv[i + 1], "0") == 0 || std::strcmp(argv[i + 1], "1") == 0)) {
                if (!ParseU32Arg(argv[++i], val)) return false;
                opt.has_ims_en = true;
                opt.ims_en_val = static_cast<uint8_t>(val);
            } else {
                opt.sms_on_ims = true;
            }
        } else if (std::strcmp(a, "--sms") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val > 1) return false;
            opt.has_sms_en = true;
            opt.sms_en_val = static_cast<uint8_t>(val);
        } else if (std::strcmp(a, "--sms-tlv") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], val) || val < 0x10 || val > 0x2A) return false;
            opt.has_sms_tlv = true;
            opt.sms_tlv = static_cast<uint8_t>(val);
        } else if (a[0] != '-' && opt.command.empty()) {
            opt.command = a;
        } else if (a[0] != '-' && (opt.command == "voice-dial" || opt.command == "phone-dial") &&
                   opt.dial_number.empty()) {
            opt.dial_number = a;
        } else if (a[0] != '-' && (opt.command == "voice-answer" || opt.command == "voice-end") &&
                   opt.call_id == 0) {
            if (!ParseU32Arg(a, val) || val == 0 || val > 255) return false;
            opt.call_id = static_cast<uint8_t>(val);
        } else if (a[0] != '-' && opt.command == "phone-end" && opt.call_id == 0) {
            if (!ParseU32Arg(a, val) || val > 255) return false;
            opt.call_id = static_cast<uint8_t>(val);
        } else if (a[0] != '-' && opt.command == "wms-delete") {
            if (!opt.has_sms_del_storage) {
                if (std::strcmp(a, "uim") == 0 || std::strcmp(a, "UIM") == 0) {
                    opt.sms_del_storage = 0;
                    opt.has_sms_del_storage = true;
                } else if (std::strcmp(a, "nv") == 0 || std::strcmp(a, "NV") == 0) {
                    opt.sms_del_storage = 1;
                    opt.has_sms_del_storage = true;
                } else {
                    return false;
                }
            } else if (!opt.has_sms_del_index) {
                if (!ParseU32Arg(a, val)) return false;
                opt.sms_del_index = val;
                opt.has_sms_del_index = true;
            } else {
                return false;
            }
        } else if (a[0] != '-' && opt.command == "voice-dtmf") {
            if (opt.call_id == 0) {
                if (!ParseU32Arg(a, val) || val == 0 || val > 255) return false;
                opt.call_id = static_cast<uint8_t>(val);
            } else if (opt.dtmf_digits.empty()) {
                opt.dtmf_digits = a;
            } else {
                return false;
            }
        } else if (a[0] != '-' && opt.command == "wms-send-pdu" && opt.hex_pdu.empty()) {
            opt.hex_pdu = a;
        } else if (a[0] != '-' && opt.command == "sms-send") {
            if (opt.sms_to.empty()) {
                opt.sms_to = a;
            } else if (opt.sms_text.empty()) {
                opt.sms_text = a;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    if ((opt.command == "set-attach-apn" || opt.command == "wds-test-data") && opt.apn.empty()) {
        return false;
    }
    if (opt.command == "voice-dial" && opt.dial_number.empty()) return false;
    if ((opt.command == "voice-answer" || opt.command == "voice-end") && opt.call_id == 0) return false;
    if (opt.command == "voice-dtmf" && (opt.call_id == 0 || opt.dtmf_digits.empty())) return false;
    if (opt.command == "wms-send-pdu" && opt.hex_pdu.empty()) return false;
    if (opt.command == "wms-delete" && (!opt.has_sms_del_storage || !opt.has_sms_del_index)) return false;
    if (opt.command == "phone-dial" && opt.dial_number.empty()) return false;
    if (opt.command == "phone-audio" && !opt.has_phone_route && !opt.has_phone_mute && !opt.has_phone_vol) {
        return false;
    }
    if (opt.command == "sms-send" && (opt.sms_to.empty() || opt.sms_text.empty())) return false;
    return opt.command == "check" || opt.command == "info" || opt.command == "sim" || opt.command == "net" ||
           opt.command == "pdc" || opt.command == "ims" || opt.command == "wms" || opt.command == "5g" ||
           opt.command == "imss" || opt.command == "imss-enable" || opt.command == "voice" ||
           opt.command == "voice-dial" || opt.command == "voice-answer" || opt.command == "voice-end" ||
           opt.command == "voice-dtmf" || opt.command == "wms-send-pdu" || opt.command == "wms-delete" ||
           opt.command == "phone-status" || opt.command == "phone-dial" || opt.command == "phone-end" ||
           opt.command == "phone-audio" || opt.command == "sms-status" || opt.command == "sms-list" ||
           opt.command == "sms-send" || opt.command == "all" ||
           opt.command == "scan-all" || opt.command == "ssctl-restart" || opt.command == "online" ||
           opt.command == "lpm" || opt.command == "diag-rf" || opt.command == "wds-profiles" ||
           opt.command == "set-attach-apn" || opt.command == "wds-test-data" || opt.command == "dds-get" ||
           opt.command == "dds-set";
}

}  // namespace

int main(int argc, char** argv) {
    CliOptions opt{};
    if (!ParseArgs(argc, argv, opt)) {
        PrintUsage();
        return 2;
    }

    if (opt.command == "phone-status" || opt.command == "phone-dial" ||
        opt.command == "phone-end" || opt.command == "phone-audio") {
        return RunPhonePipeCmd(opt);
    }
    if (opt.command == "sms-status" || opt.command == "sms-list" || opt.command == "sms-send") {
        return RunSmsPipeCmd(opt);
    }

    ipcr::IpcrWinPort port;
    const DWORD err = port.Open();
    if (err != ERROR_SUCCESS) {
        std::fprintf(stderr, "ERROR: Failed to open \\\\.\\IPC (Win32 error %lu).\n", static_cast<unsigned long>(err));
        return 3;
    }

    ipcr::QmiClient cli(port);
    int rc = 0;
    if (opt.command == "check") {
        RunCheck(port, cli, opt);
    } else if (opt.command == "info") {
        if (!RunInfo(port, cli, opt)) rc = 1;
    } else if (opt.command == "sim") {
        RunSim(port, cli, opt);
    } else if (opt.command == "net") {
        RunNet(port, cli, opt);
    } else if (opt.command == "pdc") {
        RunPdc(port, cli, opt);
    } else if (opt.command == "ims") {
        RunIms(port, cli, opt);
    } else if (opt.command == "wms") {
        RunWms(port, cli, opt);
    } else if (opt.command == "5g") {
        Run5g(port, cli, opt);
    } else if (opt.command == "imss") {
        RunImss(port, cli, opt);
    } else if (opt.command == "imss-enable") {
        if (!RunImssEnable(port, cli, opt)) rc = 1;
    } else if (opt.command == "voice") {
        RunVoice(port, cli, opt);
    } else if (opt.command == "voice-dial") {
        if (!RunVoiceDial(port, cli, opt)) rc = 1;
    } else if (opt.command == "voice-answer") {
        if (!RunVoiceAnswer(port, cli, opt)) rc = 1;
    } else if (opt.command == "voice-end") {
        if (!RunVoiceEnd(port, cli, opt)) rc = 1;
    } else if (opt.command == "voice-dtmf") {
        if (!RunVoiceDtmf(port, cli, opt)) rc = 1;
    } else if (opt.command == "wms-send-pdu") {
        if (!RunWmsSendPdu(port, cli, opt)) rc = 1;
    } else if (opt.command == "wms-delete") {
        if (!RunWmsDelete(port, cli, opt)) rc = 1;
    } else if (opt.command == "scan-all") {
        RunScanAll(port);
    } else if (opt.command == "ssctl-restart") {
        RunSsctlRestart(port, cli, opt);
    } else if (opt.command == "online") {
        if (!RunSetOperatingMode(port, cli, opt, 0)) rc = 1;
    } else if (opt.command == "lpm") {
        if (!RunSetOperatingMode(port, cli, opt, 1)) rc = 1;
    } else if (opt.command == "diag-rf") {
        RunDiagRf(port, cli, opt);
    } else if (opt.command == "wds-profiles") {
        RunWdsProfiles(port, cli, opt);
    } else if (opt.command == "set-attach-apn") {
        RunSetAttachApn(port, cli, opt);
    } else if (opt.command == "wds-test-data") {
        RunWdsTestData(port, cli, opt);
    } else if (opt.command == "dds-get") {
        if (!RunDds(port, cli, opt, false)) rc = 1;
    } else if (opt.command == "dds-set") {
        if (!RunDds(port, cli, opt, true)) rc = 1;
    } else if (opt.command == "all") {
        RunCheck(port, cli, opt);
        std::printf("\n");
        (void)RunInfo(port, cli, opt);
        std::printf("\n");
        RunSim(port, cli, opt);
        std::printf("\n");
        RunNet(port, cli, opt);
        std::printf("\n");
        RunPdc(port, cli, opt);
        std::printf("\n");
        RunIms(port, cli, opt);
    }

    port.Close();
    return rc;
}
