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

#include "../common/qmi_services.hxx"
#include "../common/qmi_wire.hxx"
#include "../transport/ipcr_win.hxx"

namespace {

using namespace epi::modem;

struct CliOptions {
    std::string command;
    uint32_t timeout_ms = 3000;
    bool verbose = false;
};

void PrintUsage() {
    std::printf(
        "epimodemprobe - Stage 0 Read-Only QMI Modem Probe for spacewar (SM7325)\n"
        "\n"
        "Usage: epimodemprobe <command> [--timeout <ms>] [--verbose]\n"
        "Commands:\n"
        "  check   Scan all verified SM7325 QMI services on \\\\.\\IPC + SERVREG_NOTIF modem root_pd\n"
        "  info    Query DMS (IMEI/MEID, revision, SW version, operating mode, MSISDN)\n"
        "  sim     Query UIM (card status, dual-SIM slot status, ICCID/IMSI)\n"
        "  net     Query NAS (serving system, PLMN, LTE & 5G NR RSRP/RSRQ/SINR)\n"
        "  pdc     Query PDC (selected & listed carrier MBN configs)\n"
        "  ims     Query IMSA (IMS registration & VoLTE/SMSoIP/VT service status)\n"
        "  all     Run all read-only probes sequentially\n"
        "  scan-all       Brute-scan QMI service IDs 0x0001..0x0060 & 0x0300..0x0310 (ver 0..2)\n"
        "  ssctl-restart  Send QMI_SSCTL_RESTART_REQ (0x0020) to MPSS (node=0) for clean SSR\n"
        "  online         Send QMI_DMS_SET_OPERATING_MODE(ONLINE=0)\n"
        "  lpm            Send QMI_DMS_SET_OPERATING_MODE(LOW_POWER=1)\n");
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

void RunInfo(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt) {
    std::printf("=== DMS Device Info ===\n");
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kDms, 1, svc)) {
        std::printf("  DMS (0x0002) not found.\n");
        return;
    }
    std::printf("  DMS @ node=%u port=%u (inst=0x%08X)\n", svc.addr.node, svc.addr.port, svc.instance);

    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    qmi::ResultCode rc{};

    if (DoQmi(cli, svc.addr, qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kDmsGetIds), mv, raw, opt)) {
        qmi::DmsIds ids{};
        if (qmi::ParseDmsIdsResp(mv, rc, ids) && rc.Ok()) {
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
    if (!FindFirstService(port, qmi::svc::kPdc, 1, svc)) {
        std::printf("  PDC (0x0024) not found.\n");
        return;
    }
    std::printf("  PDC @ node=%u port=%u\n", svc.addr.node, svc.addr.port);

    const uint32_t types[2] = {qmi::kPdcConfigTypePlatform, qmi::kPdcConfigTypeSoftware};
    const char* names[2] = {"HW (mcfg_hw)", "SW (mcfg_sw)"};
    for (int i = 0; i < 2; ++i) {
        std::vector<uint8_t> resp_buf, ind_buf;
        auto sel_req = qmi::BuildPdcGetSelectedConfigReq(cli.NextTxnId(), types[i], 0);
        if (cli.TransactWithIndication(svc.addr, qmi::ByteSpan(sel_req), resp_buf, qmi::msg::kPdcGetSelectedConfig,
                                       ind_buf, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
            !ind_buf.empty()) {
            qmi::MessageView imv;
            qmi::ResultCode rc{};
            qmi::PdcSelectedConfigInd sel{};
            if (qmi::ParseMessage(qmi::ByteSpan(ind_buf), imv) && qmi::ParsePdcGetSelectedConfigInd(imv, rc, sel) &&
                rc.Ok()) {
                std::printf("  Selected %s: active=%s pending=%s\n", names[i],
                            sel.active_id.empty() ? "<none>" : HexBytes(sel.active_id).c_str(),
                            sel.pending_id.empty() ? "<none>" : HexBytes(sel.pending_id).c_str());
            }
        }

        auto list_req = qmi::BuildPdcListConfigsReq(cli.NextTxnId(), types[i], static_cast<uint32_t>(i + 1), 25);
        resp_buf.clear();
        ind_buf.clear();
        if (cli.TransactWithIndication(svc.addr, qmi::ByteSpan(list_req), resp_buf, qmi::msg::kPdcListConfigs, ind_buf,
                                       opt.timeout_ms) == ipcr::TransportStatus::Ok &&
            !ind_buf.empty()) {
            qmi::MessageView imv;
            qmi::ResultCode rc{};
            qmi::PdcListConfigsInd list{};
            if (qmi::ParseMessage(qmi::ByteSpan(ind_buf), imv) && qmi::ParsePdcListConfigsInd(imv, rc, list) &&
                rc.Ok()) {
                std::printf("  Listed %s (%zu configs%s):\n", names[i], list.configs.size(),
                            list.more_available ? ", more available" : "");
                for (size_t c = 0; c < list.configs.size(); ++c) {
                    std::printf("    [%zu] id=%s\n", c, HexBytes(list.configs[c].config_id).c_str());
                }
            }
        }
    }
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
            if (srv.voip_valid) std::printf("  VoLTE/IP : %s\n", qmi::ImsaServiceStateName(srv.voip_status));
            if (srv.sms_valid) std::printf("  SMSoIP   : %s\n", qmi::ImsaServiceStateName(srv.sms_status));
            if (srv.vt_valid) std::printf("  ViLTE/VT : %s\n", qmi::ImsaServiceStateName(srv.vt_status));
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

void RunSetOperatingMode(ipcr::IpcrWinPort& port, ipcr::QmiClient& cli, const CliOptions& opt, uint8_t target_mode) {
    std::printf("=== DMS Set Operating Mode -> %s (%u) ===\n", qmi::DmsOperatingModeName(target_mode), target_mode);
    ipcr::RouterService svc{};
    if (!FindFirstService(port, qmi::svc::kDms, 1, svc)) {
        std::printf("  DMS (0x0002) not found.\n");
        return;
    }
    const auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), 0x002E).AddU8(0x01, target_mode).Finish();
    qmi::MessageView mv;
    std::vector<uint8_t> raw;
    if (DoQmi(cli, svc.addr, req, mv, raw, opt)) {
        qmi::ResultCode rc{};
        if (qmi::ParseResultCode(mv, rc)) {
            std::printf("  SET_OPERATING_MODE result=%u error=%s (0x%04X)\n", rc.result, qmi::ErrorName(rc.error),
                        rc.error);
        }
    }
}

bool ParseArgs(int argc, char** argv, CliOptions& opt) {
    if (argc < 2) return false;
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (std::strcmp(a, "--help") == 0 || std::strcmp(a, "-h") == 0) {
            PrintUsage();
            std::exit(0);
        } else if (std::strcmp(a, "--verbose") == 0) {
            opt.verbose = true;
        } else if (std::strcmp(a, "--timeout") == 0 && i + 1 < argc) {
            char* end = nullptr;
            const unsigned long v = std::strtoul(argv[++i], &end, 10);
            if (!end || *end != '\0' || v == 0 || v > 60000) return false;
            opt.timeout_ms = static_cast<uint32_t>(v);
        } else if (a[0] != '-' && opt.command.empty()) {
            opt.command = a;
        } else {
            return false;
        }
    }
    return opt.command == "check" || opt.command == "info" || opt.command == "sim" || opt.command == "net" ||
           opt.command == "pdc" || opt.command == "ims" || opt.command == "all" || opt.command == "scan-all" ||
           opt.command == "ssctl-restart" || opt.command == "online" || opt.command == "lpm";
}

}  // namespace

int main(int argc, char** argv) {
    CliOptions opt{};
    if (!ParseArgs(argc, argv, opt)) {
        PrintUsage();
        return 2;
    }

    ipcr::IpcrWinPort port;
    const DWORD err = port.Open();
    if (err != ERROR_SUCCESS) {
        std::fprintf(stderr, "ERROR: Failed to open \\\\.\\IPC (Win32 error %lu).\n", static_cast<unsigned long>(err));
        return 3;
    }

    ipcr::QmiClient cli(port);
    if (opt.command == "check") {
        RunCheck(port, cli, opt);
    } else if (opt.command == "info") {
        RunInfo(port, cli, opt);
    } else if (opt.command == "sim") {
        RunSim(port, cli, opt);
    } else if (opt.command == "net") {
        RunNet(port, cli, opt);
    } else if (opt.command == "pdc") {
        RunPdc(port, cli, opt);
    } else if (opt.command == "ims") {
        RunIms(port, cli, opt);
    } else if (opt.command == "scan-all") {
        RunScanAll(port);
    } else if (opt.command == "ssctl-restart") {
        RunSsctlRestart(port, cli, opt);
    } else if (opt.command == "online") {
        RunSetOperatingMode(port, cli, opt, 0);
    } else if (opt.command == "lpm") {
        RunSetOperatingMode(port, cli, opt, 1);
    } else if (opt.command == "all") {
        RunCheck(port, cli, opt);
        std::printf("\n");
        RunInfo(port, cli, opt);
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
    return 0;
}
