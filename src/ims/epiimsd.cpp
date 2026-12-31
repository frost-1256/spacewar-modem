// SPDX-License-Identifier: MIT
// Stage 3B/3D ARM64 user-mode IMS Data Connection Manager (QMI_IMSDCM 0x0302, v1) CSI server,
// live IMSA (0x0021) & VOICE (0x0009, v2) indication monitor, automatic \\.\EpiAudioVoice
// lifecycle manager, and multi-client \\.\pipe\SpacewarPhone JSON IPC server.
//
// Zero kernel driver changes; inbox DLLs only (kernel32.lib, advapi32.lib).
// Dedicated WDS PDN sessions use mux_id 0x82..0x88 by default so they never collide with
// EpiMbb's Internet PDN on mux_id 0x81.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <winioctl.h>

#include <share.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../common/epi_audio_voice_ioctl.h"
#include "../common/phone_ipc.hxx"
#include "../common/qmi_ims.hxx"
#include "../common/qmi_services.hxx"
#include "../common/qmi_wire.hxx"
#include "../common/sms_ipc.hxx"
#include "../common/sms_pdu.hxx"
#include "../transport/ipcr_win.hxx"

namespace {

using namespace epi::modem;
namespace qims = epi::modem::qmi::ims;
namespace qdcm = epi::modem::qmi::ims::imsdcm;
namespace qvoice = epi::modem::qmi::ims::voice;
namespace pipc = epi::modem::phone_ipc;
namespace sipc = epi::modem::sms_ipc;
namespace spdu = epi::modem::sms;

HANDLE g_stop_event = nullptr;
std::mutex g_log_mtx;
FILE* g_log_file = nullptr;
std::atomic<bool> g_server_failed{false};
std::atomic<bool> g_saw_pdp_req{false};

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
            if (g_stop_event) SetEvent(g_stop_event);
            return TRUE;
        default:
            return FALSE;
    }
}

void LogLine(const char* fmt, ...) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    std::lock_guard<std::mutex> lk(g_log_mtx);
    std::printf("[%02u:%02u:%02u.%03u] [epiimsd] %s\n",
                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
    if (g_log_file) {
        std::fprintf(g_log_file, "[%04u-%02u-%02u %02u:%02u:%02u.%03u] [epiimsd] %s\n",
                     st.wYear, st.wMonth, st.wDay,
                     st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
        std::fflush(g_log_file);
    }
}

void LogTlvs(const char* prefix, const qmi::MessageView& mv) {
    for (const auto& t : mv.tlvs) {
        char hex[196];
        size_t pos = 0;
        const uint16_t lim = t.length < 48u ? t.length : 48u;
        for (uint16_t i = 0; i < lim && pos + 3 < sizeof(hex); ++i) {
            const int n = std::snprintf(hex + pos, sizeof(hex) - pos, " %02X", t.data[i]);
            if (n > 0) pos += static_cast<size_t>(n);
        }
        hex[pos] = '\0';
        LogLine("  %s TLV 0x%02X (%u B):%s%s", prefix, t.type, t.length, hex, t.length > lim ? " ..." : "");
    }
}

bool ParseU32Arg(const char* s, uint32_t& out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(s, &end, 0);
    if (!end || *end != '\0' || v > 0xFFFFFFFFull) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

struct Options {
    uint32_t sub_id = 0;
    uint32_t ap_instance = 1;  // qcipcrouter encodes version=1 in low byte (matches epirmtfs & epiipaqmi)
    uint32_t ep_type = qmi::kEpTypeEmbedded;  // Verified SM7325 embedded IPA = 4 (override via --ep-type if needed)
    uint32_t iface_id = qmi::kDefaultIfaceId;
    uint8_t mux_base = 0x82;                  // 0x82..0x88 (never collides with EpiMbb's 0x81)
    uint32_t mux_count = 7;
    uint32_t timeout_ms = 5000;
    bool fallback_v4 = true;
    bool once = false;
    bool dry_run = false;
    bool verbose = false;
    std::string log_path;
    std::string stop_event_name;
};

void PrintUsage() {
    std::printf(
        "epiimsd - AP-hosted QMI_IMSDCM (0x0302, v1) Server & IMSA/VOICE Monitor for spacewar (SM7325)\n"
        "\n"
        "Usage: epiimsd [options]\n"
        "  --sub <0|1>           Default subscription ID for IMSA/VOICE/WDS (default: 0)\n"
        "  --ap-instance <n>     IMSDCM server instance ID (default: 0)\n"
        "  --ep-type <n>         WDS mux endpoint type (default: 4 = embedded IPA)\n"
        "  --iface-id <n>        WDS mux iface_id (default: 1)\n"
        "  --mux-base <n>        First mux_id for IMS PDNs (default: 0x82, pool size 7 -> 0x82..0x88)\n"
        "  --timeout <ms>        QMI client transaction timeout (default: 5000)\n"
        "  --no-v4-fallback      Do not try IPv4 if an IPv6 IMS PDN request fails\n"
        "  --log <path>          Append live-readable log (_SH_DENYNO) to <path>\n"
        "  --stop-event <name>   Named manual-reset event to stop cleanly\n"
        "  --once                Exit cleanly after handling one PDP_ACTIVATE cycle\n"
        "  --dry-run             Verify IMSDCM message codecs without opening \\\\.\\IPC\n"
        "  --verbose             Log raw QMI TLVs on RX/TX\n"
        "  --help                Show this help\n");
}

bool ParseArgs(int argc, char** argv, Options& opt) {
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        uint32_t v = 0;
        if (std::strcmp(a, "--help") == 0 || std::strcmp(a, "-h") == 0) {
            PrintUsage();
            std::exit(0);
        } else if (std::strcmp(a, "--sub") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], v) || v > 1) return false;
            opt.sub_id = v;
        } else if (std::strcmp(a, "--ap-instance") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], v)) return false;
            opt.ap_instance = v;
        } else if (std::strcmp(a, "--ep-type") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], v) || v > 16) return false;
            opt.ep_type = v;
        } else if (std::strcmp(a, "--iface-id") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], v) || v > 255) return false;
            opt.iface_id = v;
        } else if (std::strcmp(a, "--mux-base") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], v) || v == 0 || v > 248) return false;
            opt.mux_base = static_cast<uint8_t>(v);
        } else if (std::strcmp(a, "--timeout") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], v) || v == 0 || v > 60000) return false;
            opt.timeout_ms = v;
        } else if (std::strcmp(a, "--no-v4-fallback") == 0) {
            opt.fallback_v4 = false;
        } else if (std::strcmp(a, "--log") == 0 && i + 1 < argc) {
            opt.log_path = argv[++i];
        } else if (std::strcmp(a, "--stop-event") == 0 && i + 1 < argc) {
            opt.stop_event_name = argv[++i];
        } else if (std::strcmp(a, "--once") == 0) {
            opt.once = true;
        } else if (std::strcmp(a, "--dry-run") == 0) {
            opt.dry_run = true;
        } else if (std::strcmp(a, "--verbose") == 0) {
            opt.verbose = true;
        } else {
            std::fprintf(stderr, "[epiimsd] Unknown or incomplete argument: %s\n", a);
            return false;
        }
    }
    return true;
}

bool FindServiceMpss(ipcr::IpcrWinPort& port, uint32_t svc_id, uint32_t ver, ipcr::RouterService& out) {
    std::vector<ipcr::RouterService> found;
    if (port.FindServices(svc_id, ver, found) != ipcr::TransportStatus::Ok || found.empty()) return false;
    for (const auto& s : found) {
        if (s.addr.node == 0) {
            out = s;
            return true;
        }
    }
    return false;
}

struct PendingTx {
    ipcr::RouterAddress to{};
    std::vector<uint8_t> payload;
    std::string label;
};

struct PdnSession {
    uint8_t pdp_id = 0;
    uint8_t mux_id = 0;
    uint32_t instance_id = 0;
    uint32_t seq_no = 0;
    bool has_seq_no = false;
    bool has_instance_id = false;
    std::string apn_name;
    uint32_t apn_type = 0;
    uint32_t profile_num = 0;
    uint32_t req_family = qdcm::kFamilyIpv6;
    ipcr::RouterAddress client_addr{};

    std::unique_ptr<ipcr::IpcrWinPort> wds_port;
    ipcr::RouterAddress wds_addr{};
    uint32_t pkt_handle = 0;
    bool active = false;
    bool cancelled = false;
    bool has_ip = false;
    qdcm::IpAddrInfo ip_info{};
    uint32_t mtu = 0;
};

std::mutex g_tx_mtx;
std::deque<PendingTx> g_tx_queue;
std::mutex g_sess_mtx;
std::vector<std::shared_ptr<PdnSession>> g_sessions;
uint8_t g_next_pdp_id = 1;
std::atomic<uint16_t> g_ind_txn{1};

void EnqueueTx(const ipcr::RouterAddress& to, std::vector<uint8_t> payload, const char* label) {
    if (payload.empty()) return;
    std::lock_guard<std::mutex> lk(g_tx_mtx);
    g_tx_queue.push_back(PendingTx{to, std::move(payload), label ? label : "IND"});
}

uint16_t NextIndTxn() {
    uint16_t v = g_ind_txn.fetch_add(1);
    if (v == 0) v = g_ind_txn.fetch_add(1);
    return v;
}

uint8_t AllocMuxIdLocked(const Options& opt) {
    for (uint32_t i = 0; i < opt.mux_count; ++i) {
        const uint8_t cand = static_cast<uint8_t>(opt.mux_base + i);
        bool used = false;
        for (const auto& s : g_sessions) {
            if (s->mux_id == cand) {
                used = true;
                break;
            }
        }
        if (!used) return cand;
    }
    return 0;
}

uint8_t AllocPdpIdLocked() {
    for (int attempt = 0; attempt < 99; ++attempt) {
        const uint8_t cand = g_next_pdp_id++;
        if (g_next_pdp_id >= 100) g_next_pdp_id = 1;  // Keep < 100 so deactivate uses pdp_id mode
        bool used = false;
        for (const auto& s : g_sessions) {
            if (s->pdp_id == cand) {
                used = true;
                break;
            }
        }
        if (!used) return cand;
    }
    return 0;
}

qdcm::WlanTzInfo BuildCurrentWlanTz() {
    SYSTEMTIME local{};
    SYSTEMTIME utc{};
    GetLocalTime(&local);
    GetSystemTime(&utc);

    FILETIME ft{};
    SystemTimeToFileTime(&utc, &ft);
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kUnixEpochDiff100ns = 116444736000000000ULL;
    const uint64_t utc_sec = ui.QuadPart >= kUnixEpochDiff100ns ? (ui.QuadPart - kUnixEpochDiff100ns) / 10000000ULL : 0;

    TIME_ZONE_INFORMATION tzi{};
    const DWORD tz_id = GetTimeZoneInformation(&tzi);
    LONG bias_min = tzi.Bias;
    if (tz_id == TIME_ZONE_ID_DAYLIGHT) bias_min += tzi.DaylightBias;
    else if (tz_id == TIME_ZONE_ID_STANDARD) bias_min += tzi.StandardBias;

    qdcm::WlanTzInfo info{};
    info.sec = local.wSecond;
    info.min = local.wMinute;
    info.hour = local.wHour;
    info.day = local.wDay;
    info.month = local.wMonth;
    info.year = local.wYear;
    info.wday = local.wDayOfWeek;
    info.tz_15min = static_cast<int16_t>(bias_min / 15);
    info.utc_sec = utc_sec;
    return info;
}

void StopSessionWds(const std::shared_ptr<PdnSession>& sess, uint32_t timeout_ms) {
    if (!sess) return;
    if (sess->wds_port && sess->wds_port->IsOpen() && sess->pkt_handle != 0) {
        ipcr::QmiClient cli(*sess->wds_port);
        auto req = qmi::BuildWdsStopNetworkReq(cli.NextTxnId(), sess->pkt_handle);
        std::vector<uint8_t> resp;
        const auto st = cli.Transact(sess->wds_addr, qmi::ByteSpan(req), resp, timeout_ms);
        LogLine("[WDS] STOP pdp_id=%u mux=0x%02X handle=0x%08X status=%u",
                sess->pdp_id, sess->mux_id, sess->pkt_handle, static_cast<unsigned>(st));
        sess->pkt_handle = 0;
    }
    sess->active = false;
    if (sess->wds_port) {
        sess->wds_port->Close();
        sess->wds_port.reset();
    }
}

void LogRuntimePcscf(const qmi::MessageView& mv, uint8_t pdp_id) {
    if (const auto* t = mv.FindTlv(0x23); t && t->length >= 1) {
        const uint8_t cnt = t->data[0];
        for (uint8_t i = 0; i < cnt && 1 + static_cast<size_t>(i + 1) * 4u <= t->length; ++i) {
            const uint32_t ip = qmi::LoadU32(t->data + 1 + static_cast<size_t>(i) * 4u);
            LogLine("[WDS] pdp_id=%u P-CSCF IPv4[%u]=%s", pdp_id, i, qims::FormatIpv4HostOrder(ip).c_str());
        }
    }
    if (const auto* t = mv.FindTlv(0x2B); t && t->length >= 1) {
        LogLine("[WDS] pdp_id=%u P-CSCF TLV 0x2B (%u B)", pdp_id, t->length);
    }
    if (const auto* t = mv.FindTlv(0x2C); t && t->length >= 1) {
        LogLine("[WDS] pdp_id=%u P-CSCF TLV 0x2C (%u B)", pdp_id, t->length);
    }
}

bool BringUpWdsFamily(ipcr::QmiClient& cli, const ipcr::RouterAddress& wds_addr,
                      const std::shared_ptr<PdnSession>& sess, uint8_t ip_family,
                      const Options& opt, uint16_t& out_err) {
    out_err = qmi::err::kInternal;
    std::vector<uint8_t> resp;
    qmi::MessageView mv;
    qmi::ResultCode rc{};

    // Stock libdsi_netctrl.so order:
    // 1. WDS_BIND_MUX_DATA_PORT (0x00A2) FIRST (calling BIND_MUX after BIND_SUB resets binding to SIM 1!)
    auto mux_req = qmi::BuildWdsBindMuxDataPortReq(cli.NextTxnId(), opt.ep_type, opt.iface_id, sess->mux_id, 1);
    if (cli.Transact(wds_addr, qmi::ByteSpan(mux_req), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        out_err = rc.error ? rc.error : qmi::err::kInternal;
        LogLine("[WDS] pdp_id=%u BIND_MUX(ep=%u iface=%u mux=0x%02X) failed: err=%s(0x%04X)",
                sess->pdp_id, opt.ep_type, opt.iface_id, sess->mux_id, qmi::ErrorName(out_err), out_err);
        return false;
    }

    // 2. WDS_BIND_SUBSCRIPTION (0x00AF, 1-based on SM7325: 1=PRI, 2=SEC) SECOND.
    // IMSDCM TLV 0x13 instance_id is ALSO 1-based on SM7325 (1=SIM1/PRI, 2=SIM2/SEC).
    const uint32_t wds_sub_zero =
        (sess->has_instance_id && sess->instance_id >= 1u) ? (sess->instance_id - 1u) : opt.sub_id;
    auto sub_req = qmi::BuildWdsBindSubscriptionReq(cli.NextTxnId(), wds_sub_zero);
    if (cli.Transact(wds_addr, qmi::ByteSpan(sub_req), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        out_err = rc.error ? rc.error : qmi::err::kInternal;
        LogLine("[WDS] pdp_id=%u BIND_SUB(inst=%u -> wds_sub=%u) failed: err=%s(0x%04X)",
                sess->pdp_id, sess->instance_id, wds_sub_zero + 1u, qmi::ErrorName(out_err), out_err);
        return false;
    }
    LogLine("[WDS] pdp_id=%u BIND_SUB(inst=%u -> wds_sub=%u): rc=%u err=%s(0x%04X)",
            sess->pdp_id, sess->instance_id, wds_sub_zero + 1u,
            rc.result, qmi::ErrorName(rc.error), rc.error);

    // 3. WDS_SET_CLIENT_IP_FAMILY_PREF (0x004D) THIRD.
    auto fam_req = qmi::BuildWdsSetIpFamilyReq(cli.NextTxnId(), ip_family);
    if (cli.Transact(wds_addr, qmi::ByteSpan(fam_req), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        out_err = rc.error ? rc.error : qmi::err::kInternal;
        LogLine("[WDS] pdp_id=%u SET_IP_FAMILY(%u) failed: err=%s(0x%04X)",
                sess->pdp_id, ip_family, qmi::ErrorName(out_err), out_err);
        return false;
    }

    // 4. WDS_START_NETWORK_INTERFACE (0x0020) FOURTH, incl. 3GPP profile index (low 16 bits -> OPT 0x31)
    //    and EMBEDDED call_type=1 (OPT 0x35), matching SM7325 lib-imscommon/libqdi.
    const uint32_t prof16 = sess->profile_num & 0xFFFFu;
    const uint8_t prof_idx = (prof16 >= 1u && prof16 <= 254u) ? static_cast<uint8_t>(prof16) : 0u;
    constexpr uint8_t kWdsCallTypeEmbedded = 1u;
    auto start_req = qmi::BuildWdsStartNetworkReq(
        cli.NextTxnId(), sess->apn_name, ip_family, 0, {}, {}, prof_idx, kWdsCallTypeEmbedded);
    if (cli.Transact(wds_addr, qmi::ByteSpan(start_req), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
        out_err = qmi::err::kInternal;
        LogLine("[WDS] pdp_id=%u START(apn='%s', IPv%u, prof=%u, ct=%u) transport error",
                sess->pdp_id, sess->apn_name.c_str(), ip_family, prof_idx, kWdsCallTypeEmbedded);
        return false;
    }
    uint32_t handle = 0;
    if (!qmi::ParseWdsStartNetworkResp(mv, rc, handle) || !rc.Ok() || handle == 0) {
        out_err = rc.error ? rc.error : qmi::err::kInternal;
        uint16_t cer = 0;
        if (const auto* t = mv.FindTlv(0x10)) (void)t->AsU16(cer);
        uint16_t vtype = 0, vcode = 0;
        if (const auto* t = mv.FindTlv(0x11); t && t->length >= 4) {
            vtype = qmi::LoadU16(t->data);
            vcode = qmi::LoadU16(t->data + 2);
        }
        LogLine("[WDS] pdp_id=%u START(apn='%s', IPv%u, prof=%u, ct=%u) failed: err=%s(0x%04X) cer=%u verbose=(%u,%u)",
                sess->pdp_id, sess->apn_name.c_str(), ip_family, prof_idx, kWdsCallTypeEmbedded,
                qmi::ErrorName(out_err), out_err, cer, vtype, vcode);
        return false;
    }

    sess->pkt_handle = handle;
    sess->wds_addr = wds_addr;
    sess->active = true;
    LogLine("[WDS] pdp_id=%u START OK apn='%s' IPv%u prof=%u ct=%u mux=0x%02X handle=0x%08X",
            sess->pdp_id, sess->apn_name.c_str(), ip_family, prof_idx, kWdsCallTypeEmbedded, sess->mux_id, handle);

    // 5. WDS_GET_RUNTIME_SETTINGS (0x002D) incl. IP, DNS, GW, P-CSCF, MTU
    auto rt_req = qmi::BuildWdsGetRuntimeSettingsReq(cli.NextTxnId(), 0x00003FF0u);
    if (cli.Transact(wds_addr, qmi::ByteSpan(rt_req), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
        qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
        qmi::WdsRuntimeSettings rt{};
        if (qmi::ParseWdsRuntimeSettingsResp(mv, rc, rt) && rc.Ok()) {
            sess->mtu = rt.mtu;
            if (ip_family == 6 && rt.has_ipv6) {
                sess->has_ip = true;
                sess->ip_info = qdcm::IpAddrInfo{qdcm::kFamilyIpv6, qims::FormatIpv6Compact(rt.ipv6_addr)};
            } else if (rt.has_ipv4) {
                sess->has_ip = true;
                sess->ip_info = qdcm::IpAddrInfo{qdcm::kFamilyIpv4, qims::FormatIpv4HostOrder(rt.ipv4_addr)};
            } else if (rt.has_ipv6) {
                sess->has_ip = true;
                sess->ip_info = qdcm::IpAddrInfo{qdcm::kFamilyIpv6, qims::FormatIpv6Compact(rt.ipv6_addr)};
            }
            LogLine("[WDS] pdp_id=%u RUNTIME ip=%s(%s) mtu=%u",
                    sess->pdp_id,
                    sess->has_ip ? sess->ip_info.ip_ascii.c_str() : "<none>",
                    sess->has_ip ? qdcm::FamilyName(sess->ip_info.family) : "-",
                    rt.mtu);
            LogRuntimePcscf(mv, sess->pdp_id);
            if (opt.verbose) LogTlvs("WDS-RT", mv);
        }
    }
    out_err = qmi::err::kNone;
    return true;
}

void ActivateWorker(std::shared_ptr<PdnSession> sess, Options opt) {
    auto port = std::make_unique<ipcr::IpcrWinPort>();
    const DWORD open_err = port->Open();
    if (open_err != ERROR_SUCCESS) {
        LogLine("[WDS] pdp_id=%u failed to open \\\\.\\IPC (err=%lu)", sess->pdp_id, static_cast<unsigned long>(open_err));
        EnqueueTx(sess->client_addr,
                  qdcm::BuildPdpActivateInd(NextIndTxn(), qmi::kResultFailure, qmi::err::kInternal,
                                            sess->pdp_id, sess->has_seq_no, sess->seq_no, nullptr,
                                            sess->has_instance_id, sess->instance_id),
                  "PDP_ACTIVATE_IND(fail)");
        return;
    }

    ipcr::RouterService wds{};
    if (!FindServiceMpss(*port, qmi::svc::kWds, 1, wds)) {
        LogLine("[WDS] pdp_id=%u MPSS WDS (0x0001) absent", sess->pdp_id);
        port->Close();
        EnqueueTx(sess->client_addr,
                  qdcm::BuildPdpActivateInd(NextIndTxn(), qmi::kResultFailure, qmi::err::kDeviceNotReady,
                                            sess->pdp_id, sess->has_seq_no, sess->seq_no, nullptr,
                                            sess->has_instance_id, sess->instance_id),
                  "PDP_ACTIVATE_IND(no_wds)");
        return;
    }

    ipcr::QmiClient cli(*port);
    const uint8_t primary_fam = (sess->req_family == qdcm::kFamilyIpv6) ? 6u : 4u;
    uint16_t err = qmi::err::kInternal;
    bool ok = BringUpWdsFamily(cli, wds.addr, sess, primary_fam, opt, err);
    if (!ok && opt.fallback_v4 && primary_fam == 6u) {
        LogLine("[WDS] pdp_id=%u IPv6 failed, trying IPv4 fallback...", sess->pdp_id);
        ok = BringUpWdsFamily(cli, wds.addr, sess, 4u, opt, err);
    }

    if (ok) {
        bool was_cancelled = false;
        {
            std::lock_guard<std::mutex> lk(g_sess_mtx);
            if (sess->cancelled) {
                was_cancelled = true;
            } else {
                sess->wds_port = std::move(port);
            }
        }
        if (was_cancelled) {
            LogLine("[WDS] pdp_id=%u cancelled during bringup; tearing down immediately.", sess->pdp_id);
            sess->wds_port = std::move(port);
            StopSessionWds(sess, opt.timeout_ms);
            EnqueueTx(sess->client_addr,
                      qdcm::BuildPdpActivateInd(NextIndTxn(), qmi::kResultFailure, qmi::err::kAborted,
                                                sess->pdp_id, sess->has_seq_no, sess->seq_no, nullptr,
                                                sess->has_instance_id, sess->instance_id),
                      "PDP_ACTIVATE_IND(cancelled)");
        } else {
            EnqueueTx(sess->client_addr,
                      qdcm::BuildPdpActivateInd(NextIndTxn(), qmi::kResultSuccess, qmi::err::kNone,
                                                sess->pdp_id, sess->has_seq_no, sess->seq_no,
                                                sess->has_ip ? &sess->ip_info : nullptr,
                                                sess->has_instance_id, sess->instance_id),
                      "PDP_ACTIVATE_IND(ok)");
        }
    } else {
        port->Close();
        EnqueueTx(sess->client_addr,
                  qdcm::BuildPdpActivateInd(NextIndTxn(), qmi::kResultFailure, err,
                                            sess->pdp_id, sess->has_seq_no, sess->seq_no, nullptr,
                                            sess->has_instance_id, sess->instance_id),
                  "PDP_ACTIVATE_IND(fail)");
        std::lock_guard<std::mutex> lk(g_sess_mtx);
        for (auto it = g_sessions.begin(); it != g_sessions.end(); ++it) {
            if (*it == sess) {
                g_sessions.erase(it);
                break;
            }
        }
    }

    if (opt.once) {
        g_saw_pdp_req.store(true);
    }
}

void HandleImsdcmRequest(const ipcr::RouterAddress& from, qmi::ByteSpan raw, const Options& opt) {
    qmi::MessageView mv;
    if (!qmi::ParseMessage(raw, mv)) {
        LogLine("[IMSDCM] Unparseable %zu B from %u:%u", raw.size, from.node, from.port);
        return;
    }
    LogLine("[IMSDCM] RX %s(0x%04X) flags=0x%02X txn=%u from %u:%u",
            qdcm::MsgName(mv.header.msg_id), mv.header.msg_id,
            mv.header.flags, mv.header.txn_id, from.node, from.port);
    if (opt.verbose) LogTlvs("IMSDCM-RX", mv);
    if (mv.header.flags != qmi::kFlagRequest) return;

    const uint16_t txn = mv.header.txn_id;
    switch (mv.header.msg_id) {
        case qdcm::kMsgPdpActivate: {
            qdcm::PdpActivateReq req{};
            if (!qdcm::ParsePdpActivateReq(mv, req)) {
                LogLine("[IMSDCM] PDP_ACTIVATE malformed");
                EnqueueTx(from, qdcm::BuildPdpActivateRsp(txn, qmi::kResultFailure, qmi::err::kMalformedMsg,
                                                          false, 0, false, 0, false, 0),
                          "PDP_ACTIVATE_RSP(malformed)");
                return;
            }
            LogLine("[IMSDCM] PDP_ACTIVATE apn='%s' type=%s(%u) rat=%u fam=%s(%u) prof=%u seq=%u(%d) inst=%u(%d)",
                    req.apn_name.c_str(), qdcm::ApnTypeName(req.apn_type), req.apn_type,
                    req.rat_type, qdcm::FamilyName(req.family_type), req.family_type, req.profile_num,
                    req.seq_no, req.has_seq_no ? 1 : 0, req.instance_id, req.has_instance_id ? 1 : 0);

            std::shared_ptr<PdnSession> sess;
            {
                std::lock_guard<std::mutex> lk(g_sess_mtx);
                const uint8_t pdp_id = AllocPdpIdLocked();
                const uint8_t mux_id = AllocMuxIdLocked(opt);
                if (pdp_id == 0 || mux_id == 0) {
                    LogLine("[IMSDCM] No free pdp_id/mux_id slot");
                    EnqueueTx(from, qdcm::BuildPdpActivateRsp(txn, qmi::kResultFailure, qmi::err::kNoMemory,
                                                              false, 0, req.has_seq_no, req.seq_no,
                                                              req.has_instance_id, req.instance_id),
                              "PDP_ACTIVATE_RSP(nomem)");
                    return;
                }
                sess = std::make_shared<PdnSession>();
                sess->pdp_id = pdp_id;
                sess->mux_id = mux_id;
                sess->apn_name = req.apn_name;
                sess->apn_type = req.apn_type;
                sess->profile_num = req.profile_num;
                sess->req_family = req.family_type;
                sess->has_seq_no = req.has_seq_no;
                sess->seq_no = req.seq_no;
                sess->has_instance_id = req.has_instance_id;
                sess->instance_id = req.has_instance_id ? req.instance_id : opt.sub_id;
                sess->client_addr = from;
                g_sessions.push_back(sess);
            }

            EnqueueTx(from, qdcm::BuildPdpActivateRsp(txn, qmi::kResultSuccess, qmi::err::kNone,
                                                      true, sess->pdp_id, sess->has_seq_no, sess->seq_no,
                                                      sess->has_instance_id, sess->instance_id),
                      "PDP_ACTIVATE_RSP(ok)");
            std::thread(ActivateWorker, sess, opt).detach();
            break;
        }
        case qdcm::kMsgPdpDeactivate: {
            qdcm::PdpIdInstanceReq req{};
            if (!qdcm::ParsePdpDeactivateReq(mv, req)) {
                EnqueueTx(from, qdcm::BuildPdpDeactivateRsp(txn, qmi::kResultFailure, qmi::err::kMalformedMsg,
                                                            false, 0, false, 0),
                          "PDP_DEACTIVATE_RSP(malformed)");
                return;
            }
            std::shared_ptr<PdnSession> target;
            {
                std::lock_guard<std::mutex> lk(g_sess_mtx);
                for (auto it = g_sessions.begin(); it != g_sessions.end(); ++it) {
                    const bool match = (req.pdp_id >= 100u)
                                           ? ((*it)->has_seq_no && (*it)->seq_no == req.pdp_id)
                                           : ((*it)->pdp_id == req.pdp_id);
                    if (match) {
                        (*it)->cancelled = true;
                        target = *it;
                        g_sessions.erase(it);
                        break;
                    }
                }
            }
            if (!target) {
                LogLine("[IMSDCM] PDP_DEACTIVATE id=%u not found", req.pdp_id);
                EnqueueTx(from, qdcm::BuildPdpDeactivateRsp(txn, qmi::kResultFailure, qmi::err::kInvalidId,
                                                            true, req.pdp_id, req.has_instance_id, req.instance_id),
                          "PDP_DEACTIVATE_RSP(not_found)");
                return;
            }
            LogLine("[IMSDCM] PDP_DEACTIVATE pdp_id=%u mux=0x%02X apn='%s'",
                    target->pdp_id, target->mux_id, target->apn_name.c_str());
            EnqueueTx(from, qdcm::BuildPdpDeactivateRsp(txn, qmi::kResultSuccess, qmi::err::kNone,
                                                        true, target->pdp_id, req.has_instance_id, req.instance_id),
                      "PDP_DEACTIVATE_RSP(ok)");
            StopSessionWds(target, opt.timeout_ms);
            EnqueueTx(from, qdcm::BuildPdpDeactivateInd(NextIndTxn(), target->pdp_id, target->instance_id),
                      "PDP_DEACTIVATE_IND");
            break;
        }
        case qdcm::kMsgGetIpAddress: {
            qdcm::PdpIdInstanceReq req{};
            if (!qdcm::ParseGetIpAddressReq(mv, req)) {
                EnqueueTx(from, qdcm::BuildGetIpAddressRsp(txn, qmi::kResultFailure, qmi::err::kMalformedMsg,
                                                           false, 0, false, 0),
                          "GET_IP_ADDRESS_RSP(malformed)");
                return;
            }
            std::shared_ptr<PdnSession> target;
            {
                std::lock_guard<std::mutex> lk(g_sess_mtx);
                for (const auto& s : g_sessions) {
                    if (s->pdp_id == req.pdp_id) {
                        target = s;
                        break;
                    }
                }
            }
            EnqueueTx(from, qdcm::BuildGetIpAddressRsp(txn, qmi::kResultSuccess, qmi::err::kNone,
                                                       true, req.pdp_id, req.has_instance_id, req.instance_id),
                      "GET_IP_ADDRESS_RSP");
            if (target && target->has_ip) {
                EnqueueTx(from, qdcm::BuildGetIpAddressInd(NextIndTxn(), target->pdp_id, &target->ip_info,
                                                           req.has_instance_id, req.instance_id),
                          "GET_IP_ADDRESS_IND");
            }
            break;
        }
        case qdcm::kMsgLinkAddr: {
            qdcm::LinkAddrReq req{};
            if (qdcm::ParseLinkAddrReq(mv, req)) {
                LogLine("[IMSDCM] LINK_ADDR port=%u fam=%s ip='%s'",
                        req.port, qdcm::FamilyName(req.addr.family), req.addr.ip_ascii.c_str());
            }
            EnqueueTx(from, qdcm::BuildLinkAddrRsp(txn), "LINK_ADDR_RSP");
            break;
        }
        case qdcm::kMsgRegisterAppState: {
            qdcm::RegisterAppStateReq req{};
            (void)qdcm::ParseRegisterAppStateReq(mv, req);
            LogLine("[IMSDCM] REGISTER_APP_STATE state=%u(%d) inst=%u(%d)",
                    req.app_state, req.has_app_state ? 1 : 0, req.instance_id, req.has_instance_id ? 1 : 0);
            EnqueueTx(from, qdcm::BuildRegisterAppStateRsp(txn, qmi::kResultSuccess, qmi::err::kNone,
                                                           req.has_instance_id, req.instance_id),
                      "REGISTER_APP_STATE_RSP");
            break;
        }
        case qdcm::kMsgWlanTz: {
            qdcm::WlanTzReq req{};
            if (!qdcm::ParseWlanTzReq(mv, req)) {
                EnqueueTx(from, qmi::MessageBuilder(qmi::kFlagResponse, txn, qdcm::kMsgWlanTz)
                                    .AddFailure(qmi::err::kMalformedMsg)
                                    .Finish(),
                          "WLAN_TZ_RSP(malformed)");
                return;
            }
            const auto tz = BuildCurrentWlanTz();
            LogLine("[IMSDCM] WLAN_TZ pdp_id=%u seq=%u -> %04u-%02u-%02u %02u:%02u:%02u tz15=%d utc=%llu",
                    req.pdp_id, req.seq_no, tz.year, tz.month, tz.day, tz.hour, tz.min, tz.sec,
                    tz.tz_15min, static_cast<unsigned long long>(tz.utc_sec));
            EnqueueTx(from, qdcm::BuildWlanTzRsp(txn, qmi::kResultSuccess, qmi::err::kNone, req.pdp_id, req.seq_no, tz),
                      "WLAN_TZ_RSP");
            break;
        }
        case qdcm::kMsgSubDestroyInstance: {
            uint32_t inst = 0;
            (void)qdcm::ParseSubDestroyInstanceReq(mv, inst);
            LogLine("[IMSDCM] SUB_DESTROY_INSTANCE inst=%u", inst);
            std::vector<std::shared_ptr<PdnSession>> drop;
            {
                std::lock_guard<std::mutex> lk(g_sess_mtx);
                for (auto it = g_sessions.begin(); it != g_sessions.end();) {
                    if ((*it)->instance_id == inst) {
                        (*it)->cancelled = true;
                        drop.push_back(*it);
                        it = g_sessions.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            for (const auto& s : drop) StopSessionWds(s, opt.timeout_ms);
            EnqueueTx(from, qdcm::BuildSubDestroyInstanceRsp(txn), "SUB_DESTROY_INSTANCE_RSP");
            break;
        }
        case qdcm::kMsgServiceEnableStatus: {
            uint64_t mask = 0;
            (void)qdcm::ParseServiceEnableStatusReq(mv, mask);
            LogLine("[IMSDCM] SERVICE_ENABLE_STATUS mask=0x%016llX", static_cast<unsigned long long>(mask));
            EnqueueTx(from, qdcm::BuildServiceEnableStatusRsp(txn), "SERVICE_ENABLE_STATUS_RSP");
            break;
        }
        default: {
            LogLine("[IMSDCM] Unhandled msg 0x%04X; replying SUCCESS", mv.header.msg_id);
            EnqueueTx(from, qmi::MessageBuilder(qmi::kFlagResponse, txn, mv.header.msg_id).AddSuccess().Finish(),
                      "GENERIC_RSP");
            break;
        }
    }
}

void ServerThreadProc(Options opt) {
    ipcr::IpcrWinPort port;
    const DWORD open_err = port.Open();
    if (open_err != ERROR_SUCCESS) {
        LogLine("[IMSDCM] ERROR: Failed to open \\\\.\\IPC (Win32 error %lu)", static_cast<unsigned long>(open_err));
        g_server_failed.store(true);
        SetEvent(g_stop_event);
        return;
    }

    if (port.RegisterServer(qdcm::kServiceId, opt.ap_instance) != ipcr::TransportStatus::Ok) {
        LogLine("[IMSDCM] ERROR: RegisterServer(0x%04X, inst=%u) failed (Win32 error %lu)",
                qdcm::kServiceId, opt.ap_instance, static_cast<unsigned long>(port.LastWin32Error()));
        g_server_failed.store(true);
        SetEvent(g_stop_event);
        return;
    }
    LogLine("[IMSDCM] Registered AP QMI_IMSDCM (0x%04X, ver=%u, inst=%u) on \\\\.\\IPC",
            qdcm::kServiceId, qdcm::kServiceVersion, opt.ap_instance);

    port.SetWakeEvent(g_stop_event);
    std::vector<uint8_t> req;
    for (;;) {
        if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) break;

        // Drain outbound responses/indications from the server thread only (avoids m_io_event races).
        for (;;) {
            PendingTx tx{};
            {
                std::lock_guard<std::mutex> lk(g_tx_mtx);
                if (g_tx_queue.empty()) break;
                tx = std::move(g_tx_queue.front());
                g_tx_queue.pop_front();
            }
            const auto ss = port.Send(tx.to, qmi::ByteSpan(tx.payload));
            if (ss != ipcr::TransportStatus::Ok) {
                LogLine("[IMSDCM] WARN: TX %s -> %u:%u failed (err=%lu)",
                        tx.label.c_str(), tx.to.node, tx.to.port,
                        static_cast<unsigned long>(port.LastWin32Error()));
            } else if (opt.verbose) {
                LogLine("[IMSDCM] TX %s -> %u:%u (%zu B)",
                        tx.label.c_str(), tx.to.node, tx.to.port, tx.payload.size());
            }
        }

        if (opt.once && g_saw_pdp_req.load()) {
            // Brief flush already completed above.
            SetEvent(g_stop_event);
            break;
        }

        ipcr::RouterAddress from{};
        const auto rs = port.Receive(from, req, 100u);
        if (rs == ipcr::TransportStatus::Timeout) continue;
        if (rs != ipcr::TransportStatus::Ok) {
            LogLine("[IMSDCM] ERROR: Receive failed (Win32 error %lu)", static_cast<unsigned long>(port.LastWin32Error()));
            g_server_failed.store(true);
            SetEvent(g_stop_event);
            break;
        }
        HandleImsdcmRequest(from, qmi::ByteSpan(req), opt);
    }

    // Drain any final queued TX before closing.
    std::vector<std::shared_ptr<PdnSession>> all;
    {
        std::lock_guard<std::mutex> lk(g_sess_mtx);
        all.swap(g_sessions);
    }
    for (const auto& s : all) StopSessionWds(s, opt.timeout_ms);

    port.RemoveServer(qdcm::kServiceId, opt.ap_instance);
    port.Close();
    LogLine("[IMSDCM] Server stopped.");
}

// ============================================================================
// Stage 3D: Shared Phone State, Auto \\.\EpiAudioVoice Lifecycle & Named Pipe IPC
// ============================================================================
std::mutex g_phone_mtx;
pipc::PhoneState g_phone;
uint64_t g_last_start_fail_ms = 0;
uint64_t g_last_start_sig = 0;

std::mutex g_audio_mtx;  // Lock order: always g_audio_mtx BEFORE g_phone_mtx (never nested reverse).
HANDLE g_audio_handle = INVALID_HANDLE_VALUE;

struct PipeClient {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    HANDLE write_event = nullptr;
    HANDLE read_event = nullptr;
    std::mutex write_mtx;
    std::atomic<bool> closed{false};
    std::thread worker;
};

std::mutex g_pipe_mtx;
std::vector<std::shared_ptr<PipeClient>> g_pipe_clients;

pipc::PhoneState SnapshotPhoneState() {
    std::lock_guard<std::mutex> lk(g_phone_mtx);
    return g_phone;
}

bool WritePipeLine(const std::shared_ptr<PipeClient>& c, const std::string& line_with_nl) {
    if (!c || c->closed.load() || c->pipe == INVALID_HANDLE_VALUE) return false;
    std::lock_guard<std::mutex> lk(c->write_mtx);
    if (c->closed.load() || c->pipe == INVALID_HANDLE_VALUE) return false;

    const char* ptr = line_with_nl.data();
    size_t rem = line_with_nl.size();
    while (rem > 0) {
        ResetEvent(c->write_event);
        OVERLAPPED ov{};
        ov.hEvent = c->write_event;
        DWORD written = 0;
        const DWORD chunk = rem > 65536u ? 65536u : static_cast<DWORD>(rem);
        BOOL ok = WriteFile(c->pipe, ptr, chunk, &written, &ov);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                c->closed.store(true);
                return false;
            }
            const HANDLE evs[2] = {c->write_event, g_stop_event};
            const DWORD w = WaitForMultipleObjects(g_stop_event ? 2 : 1, evs, FALSE, 500u);
            if (w != WAIT_OBJECT_0) {
                CancelIoEx(c->pipe, &ov);
                GetOverlappedResult(c->pipe, &ov, &written, TRUE);
                c->closed.store(true);
                return false;
            }
            if (!GetOverlappedResult(c->pipe, &ov, &written, FALSE)) {
                c->closed.store(true);
                return false;
            }
        }
        if (written == 0) {
            c->closed.store(true);
            return false;
        }
        ptr += written;
        rem -= written;
    }
    return true;
}

void BroadcastState() {
    const std::string payload = pipc::SerializeStateJson(SnapshotPhoneState(), GetTickCount64()) + "\n";
    std::vector<std::shared_ptr<PipeClient>> targets;
    {
        std::lock_guard<std::mutex> lk(g_pipe_mtx);
        targets = g_pipe_clients;
    }
    for (const auto& c : targets) {
        if (!c->closed.load()) {
            (void)WritePipeLine(c, payload);
        }
    }
}

uint64_t ComputeStartSignature(uint32_t session_id, const std::vector<pipc::CallEntry>& calls) {
    uint64_t sig = static_cast<uint64_t>(session_id) << 56;
    for (const auto& c : calls) {
        if (pipc::IsCallAudioNeeded(c.state)) {
            sig ^= (static_cast<uint64_t>(c.id) << ((c.id & 7u) * 6u)) ^ (static_cast<uint64_t>(c.state) << 48);
        }
    }
    return sig;
}

void StopVoiceAudio(const char* reason) {
    bool did_stop = false;
    {
        std::lock_guard<std::mutex> alk(g_audio_mtx);
        if (g_audio_handle != INVALID_HANDLE_VALUE) {
            EPIAUDIO_VOICE_STATUS st{};
            DWORD ret = 0;
            const BOOL ok = DeviceIoControl(g_audio_handle, IOCTL_EPIAUDIO_VOICE_STOP,
                                            nullptr, 0, &st, sizeof(st), &ret, nullptr);
            const DWORD werr = ok ? ERROR_SUCCESS : GetLastError();
            LogLine("[AUDIO] STOP (%s): ok=%d win32=%lu overall=0x%08X step=%u dsp=0x%08X",
                    reason ? reason : "auto", ok ? 1 : 0, static_cast<unsigned long>(werr),
                    static_cast<unsigned>(st.Overall), st.LastStep, st.LastDspStatus);
            CloseHandle(g_audio_handle);
            g_audio_handle = INVALID_HANDLE_VALUE;
            did_stop = true;
        }
    }

    bool changed = false;
    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        if (g_phone.audio.active || did_stop) {
            g_phone.audio.active = false;
            g_phone.audio.mute = false;
            g_phone.audio.route = pipc::kRouteHandset;
            g_last_start_sig = 0;
            g_last_start_fail_ms = 0;
            changed = true;
        }
    }
    if (changed && (!reason || std::strcmp(reason, "daemon_exit") != 0)) {
        BroadcastState();
    }
}

void SyncVoiceAudio(const char* reason, uint32_t default_sub) {
    bool need_start = false;
    bool need_stop = false;
    uint32_t sess_id = 0;
    uint32_t route = pipc::kRouteHandset;
    bool mute = false;
    uint32_t vol = 1;
    uint64_t sig = 0;
    const uint64_t now_ms = GetTickCount64();

    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        if (pipc::ShouldAutoStartAudio(g_phone.calls, g_phone.audio.active)) {
            sess_id = pipc::ActiveAudioSessionId(g_phone.calls, default_sub);
            sig = ComputeStartSignature(sess_id, g_phone.calls);
            if (sig != g_last_start_sig || (now_ms - g_last_start_fail_ms) >= 3000ULL) {
                need_start = true;
                route = g_phone.audio.route;
                mute = g_phone.audio.mute;
                vol = g_phone.audio.vol;
            }
        } else if (pipc::ShouldAutoStopAudio(g_phone.calls, g_phone.audio.active)) {
            need_stop = true;
        }
    }

    if (need_stop) {
        StopVoiceAudio(reason);
        return;
    }
    if (!need_start) return;

    int32_t err_code = 0;
    bool started = false;
    {
        std::lock_guard<std::mutex> alk(g_audio_mtx);
        if (g_audio_handle != INVALID_HANDLE_VALUE) {
            started = true;
        } else {
            HANDLE h = CreateFileW(EPIAV_WIN32_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) {
                const DWORD werr = GetLastError();
                err_code = -static_cast<int32_t>(werr);
                LogLine("[AUDIO] START (%s): open %s failed (win32=%lu)",
                        reason ? reason : "auto", "\\\\.\\EpiAudioVoice", static_cast<unsigned long>(werr));
            } else {
                EPIAUDIO_VOICE_START_INPUT in{};
                in.SessionId = sess_id;
                in.Route = route;
                in.TxMute = mute ? 1u : 0u;
                in.RxVolumeStep = vol;
                in.Flags = 0;

                EPIAUDIO_VOICE_STATUS st{};
                DWORD ret = 0;
                const BOOL ok = DeviceIoControl(h, IOCTL_EPIAUDIO_VOICE_START,
                                                &in, sizeof(in), &st, sizeof(st), &ret, nullptr);
                const DWORD werr = ok ? ERROR_SUCCESS : GetLastError();
                if (ok && ret >= sizeof(st) && st.Overall >= 0) {
                    g_audio_handle = h;
                    started = true;
                    err_code = 0;
                    LogLine("[AUDIO] START OK (%s): sess=%u route=%s mute=%u vol=%u mvm=0x%04X cvs=0x%04X cvp=0x%04X "
                            "cvd='%.31s' vol_dsp=0x%08X",
                            reason ? reason : "auto", sess_id, pipc::RouteName(route), mute ? 1u : 0u, vol,
                            st.MvmHandle, st.CvsHandle, st.CvpHandle, st.CvdVersion, st.VolStepDsp);
                } else {
                    err_code = (st.Overall != 0) ? st.Overall : -static_cast<int32_t>(werr ? werr : ERROR_GEN_FAILURE);
                    LogLine("[AUDIO] START FAILED (%s): ok=%d win32=%lu ret=%lu overall=0x%08X step=%u dsp=0x%08X",
                            reason ? reason : "auto", ok ? 1 : 0, static_cast<unsigned long>(werr),
                            static_cast<unsigned long>(ret), static_cast<unsigned>(st.Overall),
                            st.LastStep, st.LastDspStatus);
                    CloseHandle(h);
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        g_phone.audio.active = started;
        g_phone.audio.last_err = err_code;
        if (started) {
            g_last_start_sig = 0;
            g_last_start_fail_ms = 0;
        } else {
            g_last_start_sig = sig;
            g_last_start_fail_ms = GetTickCount64();
        }
    }
    BroadcastState();
}

void ApplyAudioCommand(const pipc::ParsedCommand& cmd, bool& out_ok, int64_t& out_err, std::string& out_msg) {
    out_ok = true;
    out_err = 0;
    out_msg.clear();

    uint32_t route = pipc::kRouteHandset;
    bool mute = false;
    uint32_t vol = 1;
    bool active = false;
    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        if (cmd.has_route) g_phone.audio.route = cmd.route;
        if (cmd.has_mute) g_phone.audio.mute = cmd.mute;
        if (cmd.has_vol) g_phone.audio.vol = cmd.vol;
        route = g_phone.audio.route;
        mute = g_phone.audio.mute;
        vol = g_phone.audio.vol;
        active = g_phone.audio.active;
    }

    int32_t last_err = 0;
    if (active) {
        std::lock_guard<std::mutex> alk(g_audio_mtx);
        if (g_audio_handle != INVALID_HANDLE_VALUE) {
            // Update route and mute separately from volume so VOL_STEP ADSP_EFAILED never blocks them.
            const uint32_t rm_mask = (cmd.has_route ? EPIAV_UPD_ROUTE : 0u) |
                                     (cmd.has_mute ? EPIAV_UPD_TX_MUTE : 0u);
            if (rm_mask != 0) {
                EPIAUDIO_VOICE_UPDATE_INPUT in{};
                in.Mask = rm_mask;
                in.Route = route;
                in.TxMute = mute ? 1u : 0u;
                in.RxVolumeStep = vol;
                EPIAUDIO_VOICE_STATUS st{};
                DWORD ret = 0;
                const BOOL ok = DeviceIoControl(g_audio_handle, IOCTL_EPIAUDIO_VOICE_UPDATE,
                                                &in, sizeof(in), &st, sizeof(st), &ret, nullptr);
                const DWORD werr = ok ? ERROR_SUCCESS : GetLastError();
                if (!ok || (ret >= sizeof(st) && st.Overall < 0)) {
                    last_err = (st.Overall != 0) ? st.Overall : -static_cast<int32_t>(werr ? werr : ERROR_GEN_FAILURE);
                    out_ok = false;
                    out_err = last_err;
                    out_msg = "route_or_mute_update_failed";
                    LogLine("[AUDIO] UPDATE(route/mute) FAILED: win32=%lu overall=0x%08X step=%u dsp=0x%08X",
                            static_cast<unsigned long>(werr), static_cast<unsigned>(st.Overall),
                            st.LastStep, st.LastDspStatus);
                } else {
                    LogLine("[AUDIO] UPDATE OK: route=%s mute=%u", pipc::RouteName(route), mute ? 1u : 0u);
                }
            }

            if (cmd.has_vol) {
                EPIAUDIO_VOICE_UPDATE_INPUT in{};
                in.Mask = EPIAV_UPD_RX_VOLUME;
                in.Route = route;
                in.TxMute = mute ? 1u : 0u;
                in.RxVolumeStep = vol;
                EPIAUDIO_VOICE_STATUS st{};
                DWORD ret = 0;
                const BOOL ok = DeviceIoControl(g_audio_handle, IOCTL_EPIAUDIO_VOICE_UPDATE,
                                                &in, sizeof(in), &st, sizeof(st), &ret, nullptr);
                const DWORD werr = ok ? ERROR_SUCCESS : GetLastError();
                const bool dsp_vol_fail = (ret >= sizeof(st) && st.VolStepDsp != 0u && st.VolStepDsp != 0xFFFFFFFFu);
                if (!ok || (ret >= sizeof(st) && st.Overall < 0) || dsp_vol_fail) {
                    const int32_t verr = dsp_vol_fail
                                             ? static_cast<int32_t>(st.VolStepDsp)
                                             : ((st.Overall != 0) ? st.Overall
                                                                  : -static_cast<int32_t>(werr ? werr : ERROR_GEN_FAILURE));
                    last_err = verr;
                    if (!cmd.has_route && !cmd.has_mute) {
                        out_ok = false;
                        out_err = verr;
                    }
                    if (!out_msg.empty()) out_msg += ";";
                    out_msg += "vol_step_failed";
                    LogLine("[AUDIO] UPDATE(vol=%u) FAILED: win32=%lu overall=0x%08X vol_dsp=0x%08X",
                            vol, static_cast<unsigned long>(werr), static_cast<unsigned>(st.Overall), st.VolStepDsp);
                } else {
                    LogLine("[AUDIO] UPDATE OK: vol=%u", vol);
                }
            }
        }
    } else {
        LogLine("[AUDIO] Saved desired state (inactive): route=%s mute=%u vol=%u",
                pipc::RouteName(route), mute ? 1u : 0u, vol);
    }

    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        g_phone.audio.last_err = last_err;
    }
    BroadcastState();
}

void BroadcastState();
void BroadcastSmsState();
void BroadcastSmsMessage(const sipc::SmsMessage& m);
void BroadcastSmsMessages();

void SyncLegacyImsLocked() {
    if (g_phone.ims_subs[0].registered) {
        g_phone.ims = g_phone.ims_subs[0];
    } else if (g_phone.ims_subs[1].registered) {
        g_phone.ims = g_phone.ims_subs[1];
    } else {
        g_phone.ims = g_phone.ims_subs[0];
    }
}

void UpdateImsFromReg(uint32_t sub_id, bool has_status, uint32_t status, bool has_rat, uint32_t rat) {
    if (sub_id >= 2u) return;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        const pipc::ImsSnapshot before_sub = g_phone.ims_subs[sub_id];
        const pipc::ImsSnapshot before_top = g_phone.ims;
        if (has_status) {
            g_phone.ims_subs[sub_id].status = status;
            g_phone.ims_subs[sub_id].registered = (status == 2u);
        }
        if (has_rat) {
            g_phone.ims_subs[sub_id].rat = rat;
        }
        SyncLegacyImsLocked();
        changed = (g_phone.ims_subs[sub_id] != before_sub) || (g_phone.ims != before_top);
    }
    if (changed) {
        BroadcastState();
        BroadcastSmsState();
    }
}

void UpdateImsFromSrv(uint32_t sub_id, const qmi::ImsaSrvStatus& srv) {
    if (sub_id >= 2u) return;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        const pipc::ImsSnapshot before_sub = g_phone.ims_subs[sub_id];
        const pipc::ImsSnapshot before_top = g_phone.ims;
        if (srv.voip_valid) g_phone.ims_subs[sub_id].voip = (srv.voip_status == 2u);
        if (srv.sms_valid) g_phone.ims_subs[sub_id].smsoip = (srv.sms_status == 2u);
        if (srv.voip_rat_valid) g_phone.ims_subs[sub_id].rat = srv.voip_rat;
        SyncLegacyImsLocked();
        changed = (g_phone.ims_subs[sub_id] != before_sub) || (g_phone.ims != before_top);
    }
    if (changed) {
        BroadcastState();
        BroadcastSmsState();
    }
}

void UpdateCallsAndAudio(uint8_t sub, const std::vector<qvoice::CallInfo>& calls, uint32_t default_sub,
                         const char* reason) {
    bool changed = false;
    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        changed = pipc::UpdateCallTable(g_phone.calls, sub, calls, GetTickCount64());
    }
    SyncVoiceAudio(reason, default_sub);
    if (changed) BroadcastState();
}

bool OpenAndBindVoiceCmd(ipcr::IpcrWinPort& port, ipcr::RouterService& svc, uint32_t sub_id,
                         uint32_t timeout_ms, int64_t& out_err, std::string& out_msg) {
    const DWORD oerr = port.Open();
    if (oerr != ERROR_SUCCESS) {
        out_err = -static_cast<int64_t>(oerr);
        out_msg = "ipc_open_failed";
        return false;
    }
    if (!FindServiceMpss(port, qmi::svc::kVoice, 2, svc) &&
        !FindServiceMpss(port, qmi::svc::kVoice, 1, svc)) {
        out_err = -static_cast<int64_t>(ERROR_NOT_FOUND);
        out_msg = "voice_service_absent";
        return false;
    }
    ipcr::QmiClient cli(port);
    std::vector<uint8_t> resp;
    qmi::MessageView mv;
    qmi::ResultCode rc{};
    auto breq = qvoice::BuildBindSubscriptionReq(cli.NextTxnId(), static_cast<uint8_t>(sub_id));
    if (cli.Transact(svc.addr, qmi::ByteSpan(breq), resp, timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        out_err = rc.error ? static_cast<int64_t>(rc.error) : qmi::err::kInternal;
        out_msg = "voice_bind_failed";
        return false;
    }
    return true;
}

void RefreshVoiceSubCalls(uint32_t sub_id, uint32_t default_sub, uint32_t timeout_ms) {
    ipcr::IpcrWinPort port;
    ipcr::RouterService svc{};
    int64_t dummy_err = 0;
    std::string dummy_msg;
    if (!OpenAndBindVoiceCmd(port, svc, sub_id, timeout_ms, dummy_err, dummy_msg)) return;
    ipcr::QmiClient cli(port);
    std::vector<uint8_t> resp;
    qmi::MessageView mv;
    qmi::ResultCode rc{};
    auto req = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kVoiceGetAllCallInfo);
    if (cli.Transact(svc.addr, qmi::ByteSpan(req), resp, timeout_ms) == ipcr::TransportStatus::Ok &&
        qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
        std::vector<qvoice::CallInfo> calls;
        if (qvoice::ParseGetAllCallInfoResp(mv, rc, calls) && rc.Ok()) {
            UpdateCallsAndAudio(static_cast<uint8_t>(sub_id), calls, default_sub, "cmd_refresh");
        }
    }
    port.Close();
}

void HandlePipeCommand(const std::shared_ptr<PipeClient>& c, const std::string& line, const Options& opt) {
    pipc::ParsedCommand cmd{};
    std::string perr;
    if (!pipc::ParseCommandJson(line, cmd, perr)) {
        LogLine("[PIPE] Bad command '%s': %s", line.c_str(), perr.c_str());
        (void)WritePipeLine(c, pipc::SerializeReplyJson(false, 0, "", false, -1, false, 0, perr) + "\n");
        return;
    }

    const uint32_t sub = cmd.has_sub ? cmd.sub : opt.sub_id;
    if (cmd.cmd == "status") {
        (void)WritePipeLine(c, pipc::SerializeStateJson(SnapshotPhoneState(), GetTickCount64()) + "\n");
        return;
    }
    if (cmd.cmd == "audio") {
        bool ok = true;
        int64_t err = 0;
        std::string msg;
        ApplyAudioCommand(cmd, ok, err, msg);
        (void)WritePipeLine(c, pipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, ok, err, false, 0, msg) + "\n");
        return;
    }
    if (cmd.cmd == "dial") {
        const uint8_t call_type = (!cmd.has_volte || cmd.volte) ? qvoice::kCallTypeVoip : qvoice::kCallTypeVoice;
        ipcr::IpcrWinPort port;
        ipcr::RouterService svc{};
        int64_t err = 0;
        std::string msg;
        bool ok = false;
        uint8_t cid = 0;
        bool has_cid = false;
        if (OpenAndBindVoiceCmd(port, svc, sub, opt.timeout_ms, err, msg)) {
            ipcr::QmiClient cli(port);
            auto req = qvoice::BuildDialCallReq(cli.NextTxnId(), cmd.number, call_type);
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            if (!req.empty() &&
                cli.Transact(svc.addr, qmi::ByteSpan(req), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) &&
                qvoice::ParseDialCallResp(mv, rc, cid, has_cid)) {
                ok = rc.Ok();
                err = rc.error;
                if (!ok) msg = qmi::ErrorName(rc.error);
            } else {
                err = qmi::err::kInternal;
                msg = "voice_dial_transport_error";
            }
            port.Close();
        }
        LogLine("[PIPE] DIAL '%s' type=0x%02X sub=%u -> ok=%d call_id=%u err=%lld",
                cmd.number.c_str(), call_type, sub, ok ? 1 : 0, cid, static_cast<long long>(err));
        (void)WritePipeLine(c, pipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, ok, err, has_cid, cid, msg) + "\n");
        if (ok && sub != opt.sub_id) RefreshVoiceSubCalls(sub, opt.sub_id, opt.timeout_ms);
        return;
    }
    if (cmd.cmd == "answer") {
        ipcr::IpcrWinPort port;
        ipcr::RouterService svc{};
        int64_t err = 0;
        std::string msg;
        bool ok = false;
        if (OpenAndBindVoiceCmd(port, svc, sub, opt.timeout_ms, err, msg)) {
            ipcr::QmiClient cli(port);
            const uint8_t call_type = cmd.volte ? qvoice::kCallTypeVoip : qvoice::kCallTypeVoice;
            auto req = qvoice::BuildAnswerCallReq(cli.NextTxnId(), static_cast<uint8_t>(cmd.call_id),
                                                  cmd.has_volte, call_type);
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            if (cli.Transact(svc.addr, qmi::ByteSpan(req), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                ok = rc.Ok();
                err = rc.error;
                if (!ok) msg = qmi::ErrorName(rc.error);
            } else {
                err = qmi::err::kInternal;
                msg = "voice_answer_transport_error";
            }
            port.Close();
        }
        LogLine("[PIPE] ANSWER call_id=%u sub=%u -> ok=%d err=%lld",
                cmd.call_id, sub, ok ? 1 : 0, static_cast<long long>(err));
        (void)WritePipeLine(c, pipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, ok, err, true, cmd.call_id, msg) + "\n");
        if (ok && sub != opt.sub_id) RefreshVoiceSubCalls(sub, opt.sub_id, opt.timeout_ms);
        return;
    }
    if (cmd.cmd == "end") {
        struct EndTarget {
            uint8_t id;
            uint8_t sub;
        };
        std::vector<EndTarget> targets;
        if (cmd.has_call_id && cmd.call_id != 0) {
            targets.push_back({static_cast<uint8_t>(cmd.call_id), static_cast<uint8_t>(sub)});
        } else {
            const auto snap = SnapshotPhoneState();
            for (const auto& ce : snap.calls) {
                if (pipc::IsCallLive(ce.state) && (!cmd.has_sub || ce.sub == sub)) {
                    targets.push_back({ce.id, ce.sub});
                }
            }
        }
        if (targets.empty()) {
            (void)WritePipeLine(c, pipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, true, 0,
                                                            false, 0, "no_active_calls") + "\n");
            return;
        }

        bool all_ok = true;
        int64_t last_err = 0;
        std::string msg;
        for (const auto& t : targets) {
            ipcr::IpcrWinPort port;
            ipcr::RouterService svc{};
            int64_t err = 0;
            std::string emsg;
            bool ok = false;
            if (OpenAndBindVoiceCmd(port, svc, t.sub, opt.timeout_ms, err, emsg)) {
                ipcr::QmiClient cli(port);
                auto req = qvoice::BuildEndCallReq(cli.NextTxnId(), t.id);
                std::vector<uint8_t> resp;
                qmi::MessageView mv;
                qmi::ResultCode rc{};
                if (cli.Transact(svc.addr, qmi::ByteSpan(req), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                    qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                    ok = rc.Ok();
                    err = rc.error;
                    if (!ok) emsg = qmi::ErrorName(rc.error);
                } else {
                    err = qmi::err::kInternal;
                    emsg = "voice_end_transport_error";
                }
                port.Close();
            }
            LogLine("[PIPE] END call_id=%u sub=%u -> ok=%d err=%lld",
                    t.id, t.sub, ok ? 1 : 0, static_cast<long long>(err));
            if (!ok) {
                all_ok = false;
                last_err = err;
                msg = emsg;
            } else if (t.sub != opt.sub_id) {
                RefreshVoiceSubCalls(t.sub, opt.sub_id, opt.timeout_ms);
            }
        }
        (void)WritePipeLine(c, pipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, all_ok, last_err,
                                                        cmd.has_call_id && cmd.call_id != 0, cmd.call_id, msg) + "\n");
        return;
    }
    if (cmd.cmd == "dtmf") {
        ipcr::IpcrWinPort port;
        ipcr::RouterService svc{};
        int64_t err = 0;
        std::string msg;
        bool ok = false;
        if (OpenAndBindVoiceCmd(port, svc, sub, opt.timeout_ms, err, msg)) {
            ipcr::QmiClient cli(port);
            auto req = qvoice::BuildBurstDtmfReq(cli.NextTxnId(), static_cast<uint8_t>(cmd.call_id), cmd.digits);
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            if (!req.empty() &&
                cli.Transact(svc.addr, qmi::ByteSpan(req), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                ok = rc.Ok();
                err = rc.error;
                if (!ok) msg = qmi::ErrorName(rc.error);
            } else {
                err = qmi::err::kInternal;
                msg = "voice_dtmf_transport_error";
            }
            port.Close();
        }
        LogLine("[PIPE] DTMF call_id=%u digits='%s' sub=%u -> ok=%d err=%lld",
                cmd.call_id, cmd.digits.c_str(), sub, ok ? 1 : 0, static_cast<long long>(err));
        (void)WritePipeLine(c, pipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, ok, err,
                                                        true, cmd.call_id, msg) + "\n");
        return;
    }
}

void PipeClientThreadProc(std::shared_ptr<PipeClient> c, Options opt) {
    LogLine("[PIPE] Client connected.");
    (void)WritePipeLine(c, pipc::SerializeStateJson(SnapshotPhoneState(), GetTickCount64()) + "\n");

    std::string buf;
    buf.reserve(1024);
    char chunk[512];
    while (!c->closed.load() && WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        ResetEvent(c->read_event);
        OVERLAPPED ov{};
        ov.hEvent = c->read_event;
        DWORD got = 0;
        const BOOL ok = ReadFile(c->pipe, chunk, sizeof(chunk), &got, &ov);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) break;
            const HANDLE evs[2] = {c->read_event, g_stop_event};
            const DWORD w = WaitForMultipleObjects(2, evs, FALSE, INFINITE);
            if (w != WAIT_OBJECT_0) {
                CancelIoEx(c->pipe, &ov);
                GetOverlappedResult(c->pipe, &ov, &got, TRUE);
                break;
            }
            if (!GetOverlappedResult(c->pipe, &ov, &got, FALSE)) break;
        }
        if (got == 0) break;

        buf.append(chunk, got);
        for (;;) {
            const size_t nl = buf.find('\n');
            if (nl == std::string::npos) {
                if (buf.size() > pipc::kMaxLineBytes) {
                    LogLine("[PIPE] Dropping oversized client line (%zu B).", buf.size());
                    c->closed.store(true);
                    break;
                }
                break;
            }
            std::string line = buf.substr(0, nl);
            buf.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) HandlePipeCommand(c, line, opt);
        }
    }

    c->closed.store(true);
    {
        std::lock_guard<std::mutex> wlk(c->write_mtx);
        if (c->pipe != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(c->pipe);
            CloseHandle(c->pipe);
            c->pipe = INVALID_HANDLE_VALUE;
        }
    }
    LogLine("[PIPE] Client disconnected.");
}

void PruneClosedPipeClients() {
    std::vector<std::shared_ptr<PipeClient>> done;
    {
        std::lock_guard<std::mutex> lk(g_pipe_mtx);
        for (auto it = g_pipe_clients.begin(); it != g_pipe_clients.end();) {
            if ((*it)->closed.load()) {
                done.push_back(*it);
                it = g_pipe_clients.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (const auto& c : done) {
        if (c->worker.joinable()) c->worker.join();
        if (c->read_event) CloseHandle(c->read_event);
        if (c->write_event) CloseHandle(c->write_event);
    }
}

void PipeServerThreadProc(Options opt) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    const wchar_t* sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        LogLine("[PIPE] ERROR: ConvertStringSecurityDescriptorToSecurityDescriptorW failed (%lu)",
                static_cast<unsigned long>(GetLastError()));
        return;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    HANDLE conn_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!conn_ev) {
        LocalFree(sd);
        return;
    }

    LogLine("[PIPE] Listening on \\\\.\\pipe\\SpacewarPhone (max_clients=%u)", pipc::kMaxPipeClients);
    while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        PruneClosedPipeClients();
        HANDLE hp = CreateNamedPipeW(
            pipc::kPipePathW,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            pipc::kMaxPipeClients,
            16384,
            16384,
            0,
            &sa);
        if (hp == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_BUSY) {
                WaitForSingleObject(g_stop_event, 100u);
                continue;
            }
            LogLine("[PIPE] ERROR: CreateNamedPipeW failed (%lu)", static_cast<unsigned long>(err));
            WaitForSingleObject(g_stop_event, 500u);
            continue;
        }

        ResetEvent(conn_ev);
        OVERLAPPED ov{};
        ov.hEvent = conn_ev;
        BOOL connected = ConnectNamedPipe(hp, &ov);
        if (!connected) {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            } else if (err == ERROR_IO_PENDING) {
                const HANDLE evs[2] = {conn_ev, g_stop_event};
                const DWORD w = WaitForMultipleObjects(2, evs, FALSE, INFINITE);
                if (w != WAIT_OBJECT_0) {
                    CancelIoEx(hp, &ov);
                    DWORD dummy = 0;
                    GetOverlappedResult(hp, &ov, &dummy, TRUE);
                    CloseHandle(hp);
                    break;
                }
                DWORD dummy = 0;
                connected = GetOverlappedResult(hp, &ov, &dummy, FALSE);
            }
        }
        if (!connected) {
            CloseHandle(hp);
            continue;
        }

        auto c = std::make_shared<PipeClient>();
        c->pipe = hp;
        c->read_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        c->write_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!c->read_event || !c->write_event) {
            if (c->read_event) CloseHandle(c->read_event);
            if (c->write_event) CloseHandle(c->write_event);
            DisconnectNamedPipe(hp);
            CloseHandle(hp);
            continue;
        }
        {
            std::lock_guard<std::mutex> lk(g_pipe_mtx);
            g_pipe_clients.push_back(c);
        }
        c->worker = std::thread(PipeClientThreadProc, c, opt);
    }

    // Join all active client threads cleanly before returning.
    std::vector<std::shared_ptr<PipeClient>> remaining;
    {
        std::lock_guard<std::mutex> lk(g_pipe_mtx);
        remaining.swap(g_pipe_clients);
    }
    for (const auto& c : remaining) {
        c->closed.store(true);
        if (c->worker.joinable()) c->worker.join();
        if (c->read_event) CloseHandle(c->read_event);
        if (c->write_event) CloseHandle(c->write_event);
    }
    CloseHandle(conn_ev);
    LocalFree(sd);
    LogLine("[PIPE] Server stopped.");
}

void ImsaMonitorThreadProc(Options opt, uint32_t sub_id) {
    ipcr::IpcrWinPort port;
    if (port.Open() != ERROR_SUCCESS) return;
    port.SetWakeEvent(g_stop_event);
    ipcr::QmiClient cli(port);

    bool bound = false;
    ipcr::RouterAddress active{};
    for (;;) {
        if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) break;
        ipcr::RouterService svc{};
        if (!FindServiceMpss(port, qmi::svc::kImsa, 1, svc)) {
            if (bound) {
                LogLine("[IMSA sub=%u] Service disappeared; resetting monitor.", sub_id);
                bound = false;
            }
            if (WaitForSingleObject(g_stop_event, 1000u) == WAIT_OBJECT_0) break;
            continue;
        }
        if (!bound || svc.addr != active) {
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            auto breq = qims::BuildImsaBindSubscriptionReq(cli.NextTxnId(), sub_id);
            if (cli.Transact(svc.addr, qmi::ByteSpan(breq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[IMSA sub=%u] BIND_SUB(0x33, sub=%u): rc=%u err=%s(0x%04X)",
                        sub_id, sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto ireq = qims::BuildImsaIndRegReq(cli.NextTxnId());
            if (cli.Transact(svc.addr, qmi::ByteSpan(ireq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[IMSA sub=%u] IND_REG(0x22): rc=%u err=%s(0x%04X)",
                        sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto rreq = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetRegStatus);
            if (cli.Transact(svc.addr, qmi::ByteSpan(rreq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
                qmi::ImsaRegStatus reg{};
                if (qmi::ParseImsaRegStatusResp(mv, rc, reg)) {
                    uint32_t rat = 0;
                    bool has_rat = false;
                    if (const auto* t = mv.FindTlv(0x14); t && t->AsU32(rat)) has_rat = true;
                    UpdateImsFromReg(sub_id, reg.has_status, reg.status, has_rat, rat);
                    LogLine("[IMSA sub=%u] Initial REG: rc=%u err=%s status=%s(%u) legacy=%u err_code=%u '%s'",
                            sub_id, rc.result, qmi::ErrorName(rc.error),
                            qmi::ImsaRegStatusName(reg.status), reg.status, reg.legacy_registered,
                            reg.error_code, reg.error_string.c_str());
                }
            }
            auto sreq = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetSrvStatus);
            if (cli.Transact(svc.addr, qmi::ByteSpan(sreq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
                qmi::ImsaSrvStatus srv{};
                if (qmi::ParseImsaSrvStatusResp(mv, rc, srv) && rc.Ok()) {
                    UpdateImsFromSrv(sub_id, srv);
                    LogLine("[IMSA sub=%u] Initial SRV: VoIP=%s(%s) SMS=%s(%s) VT=%s(%s)",
                            sub_id,
                            srv.voip_valid ? qmi::ImsaServiceStateName(srv.voip_status) : "-",
                            srv.voip_rat_valid ? qims::ImsaRatName(srv.voip_rat) : "-",
                            srv.sms_valid ? qmi::ImsaServiceStateName(srv.sms_status) : "-",
                            srv.sms_rat_valid ? qims::ImsaRatName(srv.sms_rat) : "-",
                            srv.vt_valid ? qmi::ImsaServiceStateName(srv.vt_status) : "-",
                            srv.vt_rat_valid ? qims::ImsaRatName(srv.vt_rat) : "-");
                }
            }
            bound = true;
            active = svc.addr;
        }

        ipcr::RouterAddress from{};
        std::vector<uint8_t> pkt;
        if (port.Receive(from, pkt, 500u) != ipcr::TransportStatus::Ok) continue;
        qmi::MessageView mv;
        if (!qmi::ParseMessage(qmi::ByteSpan(pkt), mv) || mv.header.flags != qmi::kFlagIndication) continue;
        if (mv.header.msg_id == qmi::msg::kImsaRegStatusInd) {
            qims::ImsaRegStatusInfo reg{};
            if (qims::ParseImsaRegStatusInd(mv, reg)) {
                UpdateImsFromReg(sub_id, reg.has_status, reg.status, reg.has_rat, reg.rat);
                LogLine("[IMSA sub=%u] REG_STATUS_IND: status=%s(%u) legacy=%u rat=%s(%u) err=%u '%s'",
                        sub_id, qmi::ImsaRegStatusName(reg.status), reg.status, reg.legacy_registered,
                        qims::ImsaRatName(reg.rat), reg.rat, reg.error_code, reg.error_string.c_str());
            }
        } else if (mv.header.msg_id == qmi::msg::kImsaSrvStatusInd) {
            qmi::ImsaSrvStatus srv{};
            if (qims::ParseImsaSrvStatusInd(mv, srv)) {
                UpdateImsFromSrv(sub_id, srv);
                LogLine("[IMSA sub=%u] SRV_STATUS_IND: VoIP=%s(%s) SMS=%s(%s) VT=%s(%s)",
                        sub_id,
                        srv.voip_valid ? qmi::ImsaServiceStateName(srv.voip_status) : "-",
                        srv.voip_rat_valid ? qims::ImsaRatName(srv.voip_rat) : "-",
                        srv.sms_valid ? qmi::ImsaServiceStateName(srv.sms_status) : "-",
                        srv.sms_rat_valid ? qims::ImsaRatName(srv.sms_rat) : "-",
                        srv.vt_valid ? qmi::ImsaServiceStateName(srv.vt_status) : "-",
                        srv.vt_rat_valid ? qims::ImsaRatName(srv.vt_rat) : "-");
            }
        } else if (opt.verbose) {
            LogLine("[IMSA sub=%u] IND 0x%04X (%zu B)", sub_id, mv.header.msg_id, pkt.size());
        }
    }
    port.Close();
}

void VoiceMonitorThreadProc(Options opt, uint32_t sub_id) {
    ipcr::IpcrWinPort port;
    if (port.Open() != ERROR_SUCCESS) return;
    port.SetWakeEvent(g_stop_event);
    ipcr::QmiClient cli(port);

    bool bound = false;
    ipcr::RouterAddress active{};
    for (;;) {
        if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) break;
        ipcr::RouterService svc{};
        if (!FindServiceMpss(port, qmi::svc::kVoice, 2, svc) &&
            !FindServiceMpss(port, qmi::svc::kVoice, 1, svc)) {
            if (bound) {
                LogLine("[VOICE sub=%u] Service disappeared; resetting monitor.", sub_id);
                bound = false;
            }
            if (WaitForSingleObject(g_stop_event, 1000u) == WAIT_OBJECT_0) break;
            continue;
        }
        if (!bound || svc.addr != active) {
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            auto breq = qvoice::BuildBindSubscriptionReq(cli.NextTxnId(), static_cast<uint8_t>(sub_id));
            if (cli.Transact(svc.addr, qmi::ByteSpan(breq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[VOICE sub=%u] BIND_SUB(0x44, sub=%u): rc=%u err=%s(0x%04X)",
                        sub_id, sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto ireq = qvoice::BuildIndRegReq(cli.NextTxnId());
            if (cli.Transact(svc.addr, qmi::ByteSpan(ireq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[VOICE sub=%u] IND_REG(0x03): rc=%u err=%s(0x%04X)",
                        sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto creq = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kVoiceGetAllCallInfo);
            if (cli.Transact(svc.addr, qmi::ByteSpan(creq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
                std::vector<qvoice::CallInfo> calls;
                if (qvoice::ParseGetAllCallInfoResp(mv, rc, calls) && rc.Ok()) {
                    LogLine("[VOICE sub=%u] Initial calls: %zu", sub_id, calls.size());
                    UpdateCallsAndAudio(static_cast<uint8_t>(sub_id), calls, opt.sub_id, "initial_calls");
                }
            }
            bound = true;
            active = svc.addr;
        }

        ipcr::RouterAddress from{};
        std::vector<uint8_t> pkt;
        if (port.Receive(from, pkt, 500u) != ipcr::TransportStatus::Ok) continue;
        qmi::MessageView mv;
        if (!qmi::ParseMessage(qmi::ByteSpan(pkt), mv) || mv.header.flags != qmi::kFlagIndication) continue;
        if (mv.header.msg_id == qmi::msg::kVoiceAllCallStatusInd) {
            std::vector<qvoice::CallInfo> calls;
            if (qvoice::ParseAllCallStatusInd(mv, calls)) {
                for (const auto& c : calls) {
                    LogLine("[VOICE sub=%u] CALL_STATUS_IND id=%u state=%s(%u) type=%s(%u) dir=%s(%u) mode=%s(%u) num='%s'",
                            sub_id, c.call_id, qvoice::CallStateName(c.call_state), c.call_state,
                            qvoice::CallTypeName(c.call_type), c.call_type,
                            qvoice::CallDirectionName(c.direction), c.direction,
                            qvoice::CallModeName(c.mode), c.mode, c.remote_number.c_str());
                }
                UpdateCallsAndAudio(static_cast<uint8_t>(sub_id), calls, opt.sub_id, "call_status_ind");
            }
        } else if (opt.verbose) {
            LogLine("[VOICE sub=%u] IND 0x%04X (%zu B)", sub_id, mv.header.msg_id, pkt.size());
        }
    }
    port.Close();
}

// ============================================================================
// Dual-SIM SMS Backend (WMS 0x0005 monitor, JSONL store, \\.\pipe\SpacewarMessages)
// ============================================================================
std::mutex g_sms_mtx;  // Lock order: never acquire g_phone_mtx while holding g_sms_mtx.
std::array<sipc::SmsSubState, 2> g_sms_subs{};
sipc::SmsStore g_sms_store;
sipc::MultipartAssembler g_sms_assembler;
std::wstring g_sms_store_path;
std::atomic<uint8_t> g_sms_concat_ref{1};
std::atomic<uint8_t> g_sms_mr{1};

std::mutex g_sms_pipe_mtx;
std::vector<std::shared_ptr<PipeClient>> g_sms_pipe_clients;

int64_t CurrentUnixUtcSec() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kUnixEpochDiff100ns = 116444736000000000ULL;
    return ui.QuadPart >= kUnixEpochDiff100ns
               ? static_cast<int64_t>((ui.QuadPart - kUnixEpochDiff100ns) / 10000000ULL)
               : 0;
}

bool FileExistsW(const std::wstring& path) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring GetProgramDataDir() {
    wchar_t buf[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring base(buf, n);
        while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) base.pop_back();
        if (!base.empty()) return base;
    }
    return L"C:\\ProgramData";
}

std::wstring ComputeSmsStorePath(const Options& opt) {
    if (!opt.log_path.empty()) {
        const std::wstring lw = Utf8ToWide(opt.log_path);
        const size_t slash = lw.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            return lw.substr(0, slash + 1u) + L"sms_store.jsonl";
        }
        return L"sms_store.jsonl";
    }
    const std::wstring pd = GetProgramDataDir();
    const std::wstring primary_dir = pd + L"\\EpiModem";
    const std::wstring primary_store = primary_dir + L"\\sms_store.jsonl";
    const std::wstring legacy_store = pd + L"\\spacewar-modem\\sms_store.jsonl";
    if (!FileExistsW(primary_store) && FileExistsW(legacy_store)) {
        return legacy_store;
    }
    CreateDirectoryW(primary_dir.c_str(), nullptr);
    return primary_store;
}

void LoadSmsStoreFromDisk(const std::wstring& path) {
    FILE* fp = _wfsopen(path.c_str(), L"rb", _SH_DENYNO);
    if (!fp) return;
    std::string content;
    char buf[1024];
    for (;;) {
        const size_t n = std::fread(buf, 1, sizeof(buf), fp);
        if (n == 0) break;
        content.append(buf, n);
        if (content.size() > 2u * 1024u * 1024u) break;
    }
    std::fclose(fp);
    std::lock_guard<std::mutex> lk(g_sms_mtx);
    g_sms_store.LoadJsonlContent(content);
    LogLine("[SMS] Loaded %zu message(s) from store (unread=%u).",
            g_sms_store.Items().size(), g_sms_store.UnreadCount());
}

void RewriteSmsStoreLocked() {
    if (g_sms_store_path.empty()) return;
    const std::wstring tmp = g_sms_store_path + L".tmp";
    FILE* fp = _wfsopen(tmp.c_str(), L"wb", _SH_DENYNO);
    if (!fp) {
        LogLine("[SMS] WARN: Could not open temp store file for rewrite (err=%lu)",
                static_cast<unsigned long>(GetLastError()));
        return;
    }
    const std::string dump = g_sms_store.DumpJsonlContent();
    const bool write_ok = dump.empty() || std::fwrite(dump.data(), 1, dump.size(), fp) == dump.size();
    std::fflush(fp);
    std::fclose(fp);
    if (!write_ok || !MoveFileExW(tmp.c_str(), g_sms_store_path.c_str(),
                                  MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        LogLine("[SMS] WARN: Atomic store rewrite failed (err=%lu)", static_cast<unsigned long>(GetLastError()));
        DeleteFileW(tmp.c_str());
    }
}

void AppendSmsStoreLocked(const sipc::SmsMessage& m) {
    if (g_sms_store_path.empty()) return;
    FILE* fp = _wfsopen(g_sms_store_path.c_str(), L"ab", _SH_DENYNO);
    if (!fp) {
        LogLine("[SMS] WARN: Could not open store file for append (err=%lu)",
                static_cast<unsigned long>(GetLastError()));
        return;
    }
    const std::string line = sipc::SerializeMessageJson(m) + "\n";
    (void)std::fwrite(line.data(), 1, line.size(), fp);
    std::fflush(fp);
    std::fclose(fp);
}

std::string BuildSmsStateJson() {
    std::array<pipc::ImsSnapshot, 2> ims_snap{};
    {
        std::lock_guard<std::mutex> lk(g_phone_mtx);
        ims_snap = g_phone.ims_subs;
    }
    std::array<sipc::SmsSubState, 2> subs{};
    uint32_t unread = 0;
    {
        std::lock_guard<std::mutex> lk(g_sms_mtx);
        subs = g_sms_subs;
        unread = g_sms_store.UnreadCount();
    }
    for (size_t i = 0; i < 2u; ++i) {
        subs[i].smsoip = ims_snap[i].smsoip;
        subs[i].registered = ims_snap[i].registered;
    }
    return sipc::SerializeStateJson(subs, unread);
}

std::string BuildSmsMessagesJson() {
    std::vector<sipc::SmsMessage> items;
    {
        std::lock_guard<std::mutex> lk(g_sms_mtx);
        items = g_sms_store.Items();
    }
    return sipc::SerializeMessagesJson(items);
}

void BroadcastSmsLine(const std::string& line_with_nl) {
    std::vector<std::shared_ptr<PipeClient>> targets;
    {
        std::lock_guard<std::mutex> lk(g_sms_pipe_mtx);
        targets = g_sms_pipe_clients;
    }
    for (const auto& c : targets) {
        if (!c->closed.load()) {
            (void)WritePipeLine(c, line_with_nl);
        }
    }
}

void BroadcastSmsState() { BroadcastSmsLine(BuildSmsStateJson() + "\n"); }
void BroadcastSmsMessage(const sipc::SmsMessage& m) { BroadcastSmsLine(sipc::SerializeMessageEventJson(m) + "\n"); }
void BroadcastSmsMessages() { BroadcastSmsLine(BuildSmsMessagesJson() + "\n"); }

void CommitAssembledIncomingSms(const sipc::AssembledSms& sms_in) {
    sipc::SmsMessage stored{};
    bool inserted = false;
    {
        std::lock_guard<std::mutex> lk(g_sms_mtx);
        const int64_t ts = sms_in.ts > 0 ? sms_in.ts : CurrentUnixUtcSec();
        if (!g_sms_store.ContainsDuplicate(sms_in.sub, "in", sms_in.peer, sms_in.text, ts)) {
            bool trimmed = false;
            stored = g_sms_store.Add(sms_in.sub, "in", sms_in.peer, sms_in.text, ts, "received", false, trimmed);
            if (trimmed) {
                RewriteSmsStoreLocked();
            } else {
                AppendSmsStoreLocked(stored);
            }
            inserted = true;
        }
    }
    if (inserted) {
        LogLine("[SMS sub=%u] Stored MT id=%llu from '%s' (%zu B)",
                stored.sub, static_cast<unsigned long long>(stored.id),
                stored.peer.c_str(), stored.text.size());
        BroadcastSmsMessage(stored);
        BroadcastSmsState();
    }
}

void HandleDecodedMtSms(uint32_t sub_id, const spdu::DecodedSms& d) {
    sipc::AssembledSms assembled{};
    bool ready = false;
    const int64_t ts = d.ts_utc > 0 ? d.ts_utc : CurrentUnixUtcSec();
    {
        std::lock_guard<std::mutex> lk(g_sms_mtx);
        if (d.has_concat) {
            ready = g_sms_assembler.PushPart(sub_id, d.sender, d.concat_ref, d.concat_total,
                                             d.concat_seq, d.text, ts, GetTickCount64(), assembled);
        } else {
            assembled = sipc::AssembledSms{sub_id, d.sender, d.text, ts};
            ready = true;
        }
    }
    if (ready) {
        CommitAssembledIncomingSms(assembled);
    } else {
        LogLine("[SMS sub=%u] Buffered MT concat ref=%u part=%u/%u from '%s'",
                sub_id, d.concat_ref, d.concat_seq, d.concat_total, d.sender.c_str());
    }
}

void WmsDeleteStored(ipcr::QmiClient& cli, const ipcr::RouterAddress& addr, uint8_t storage,
                     uint32_t mem_idx, uint32_t timeout_ms, uint32_t sub_id) {
    auto req = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsDelete)
                   .AddU8(0x01, storage)
                   .AddU32(0x10, mem_idx)
                   .AddU8(0x12, 1u)  // GW
                   .Finish();
    std::vector<uint8_t> resp;
    qmi::MessageView mv;
    qmi::ResultCode rc{};
    if (cli.Transact(addr, qmi::ByteSpan(req), resp, timeout_ms) == ipcr::TransportStatus::Ok &&
        qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
        LogLine("[WMS sub=%u] DELETE storage=%u idx=%u: rc=%u err=%s(0x%04X)",
                sub_id, storage, mem_idx, rc.result, qmi::ErrorName(rc.error), rc.error);
    }
}

void WmsReadAndImportOne(ipcr::QmiClient& cli, const ipcr::RouterAddress& addr, uint8_t storage,
                         uint32_t mem_idx, uint32_t timeout_ms, uint32_t sub_id, bool delete_after) {
    uint8_t id_buf[5];
    id_buf[0] = storage;
    qmi::StoreU32(id_buf + 1, mem_idx);
    auto rreq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsRawRead)
                    .AddTlv(0x01, id_buf, sizeof(id_buf))
                    .AddU8(0x10, 1u)  // GW
                    .Finish();
    std::vector<uint8_t> resp;
    qmi::MessageView mv;
    qmi::ResultCode rc{};
    if (cli.Transact(addr, qmi::ByteSpan(rreq), resp, timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        return;
    }
    const auto* t = mv.FindTlv(0x01);
    if (!t || t->length < 4u) return;
    const uint8_t fmt = t->data[1];
    const uint16_t raw_len = qmi::LoadU16(t->data + 2);
    if (fmt != qims::wms::kFormatGwPp || raw_len == 0u || 4u + raw_len > t->length) return;
    spdu::DecodedSms dec{};
    if (spdu::DecodeDeliverPdu(t->data + 4, raw_len, dec)) {
        HandleDecodedMtSms(sub_id, dec);
        if (delete_after) WmsDeleteStored(cli, addr, storage, mem_idx, timeout_ms, sub_id);
    } else {
        LogLine("[WMS sub=%u] WARN: Failed to decode stored MT PDU (storage=%u idx=%u len=%u)",
                sub_id, storage, mem_idx, raw_len);
    }
}

void WmsMonitorThreadProc(Options opt, uint32_t sub_id) {
    ipcr::IpcrWinPort port;
    if (port.Open() != ERROR_SUCCESS) return;
    port.SetWakeEvent(g_stop_event);
    ipcr::QmiClient cli(port);

    bool bound = false;
    bool wms_ready_ok = false;
    bool wms_smsc_ok = false;
    uint64_t last_ready_poll_ms = 0;
    ipcr::RouterAddress active{};
    for (;;) {
        if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) break;

        // Flush expired multipart reassembly buffers regularly.
        std::vector<sipc::AssembledSms> expired;
        if (sub_id == 0u) {
            std::lock_guard<std::mutex> lk(g_sms_mtx);
            expired = g_sms_assembler.FlushExpired(GetTickCount64(), sipc::kMultipartTimeoutMs);
        }
        for (const auto& e : expired) CommitAssembledIncomingSms(e);

        ipcr::RouterService svc{};
        if (!FindServiceMpss(port, qmi::svc::kWms, 1, svc)) {
            if (bound) {
                LogLine("[WMS sub=%u] Service disappeared; resetting monitor.", sub_id);
                bound = false;
                wms_ready_ok = false;
                wms_smsc_ok = false;
                std::lock_guard<std::mutex> lk(g_sms_mtx);
                g_sms_subs[sub_id].ready = false;
            }
            if (WaitForSingleObject(g_stop_event, 1000u) == WAIT_OBJECT_0) break;
            continue;
        }
        if (!bound || svc.addr != active) {
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            auto breq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsBindSubscription)
                            .AddU8(0x01, static_cast<uint8_t>(sub_id))
                            .Finish();
            if (cli.Transact(svc.addr, qmi::ByteSpan(breq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[WMS sub=%u] BIND_SUB(0x4C, sub=%u): rc=%u err=%s(0x%04X)",
                        sub_id, sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }

            bool is_ready = false;
            auto ready_req = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kWmsGetServiceReadyStatus);
            if (cli.Transact(svc.addr, qmi::ByteSpan(ready_req),
                             resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok()) {
                uint8_t r = 0;
                if (const auto* t = mv.FindTlv(0x10); t && t->AsU8(r)) is_ready = (r != 0u);
            }

            std::string smsc;
            auto screq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsGetSmscAddress)
                             .AddU8(0x10, 0u)
                             .Finish();
            if (cli.Transact(svc.addr, qmi::ByteSpan(screq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc) && rc.Ok()) {
                if (const auto* t = mv.FindTlv(0x01); t && t->length >= 4u) {
                    const std::string type(reinterpret_cast<const char*>(t->data), 3);
                    const uint8_t dlen = t->data[3];
                    if (4u + static_cast<size_t>(dlen) <= t->length) {
                        const std::string digits(reinterpret_cast<const char*>(t->data + 4), dlen);
                        if (!digits.empty()) {
                            smsc = (type == "145" && digits[0] != '+') ? ("+" + digits) : digits;
                        }
                    }
                }
            }

            {
                std::lock_guard<std::mutex> lk(g_sms_mtx);
                g_sms_subs[sub_id].ready = is_ready;
                g_sms_subs[sub_id].smsc = smsc;
            }
            wms_ready_ok = is_ready;
            wms_smsc_ok = !smsc.empty();
            last_ready_poll_ms = GetTickCount64();
            LogLine("[WMS sub=%u] ready=%u smsc='%s'", sub_id, is_ready ? 1u : 0u, smsc.c_str());
            BroadcastSmsState();

            // Register MT event report (do NOT call SET_PRIMARY_CLIENT so we don't fight EpiMbb.sys).
            auto ereq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsSetEventReport)
                            .AddU8(0x10, 1u)
                            .Finish();
            if (cli.Transact(svc.addr, qmi::ByteSpan(ereq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[WMS sub=%u] SET_EVENT_REPORT(0x01, mt=1): rc=%u err=%s(0x%04X)",
                        sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }

            // Startup import of unread (tag=1 MT_NOT_READ) messages from UIM(0) and NV(1), then delete.
            for (uint8_t storage = 0; storage < 2u; ++storage) {
                auto lreq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsListMessages)
                                .AddU8(0x01, storage)
                                .AddU8(0x11, 1u)  // GW
                                .Finish();
                if (cli.Transact(svc.addr, qmi::ByteSpan(lreq), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
                    !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
                    continue;
                }
                const auto* t = mv.FindTlv(0x01);
                if (!t || t->length < 4u) continue;
                const uint32_t cnt = qmi::LoadU32(t->data);
                const uint32_t max_e = static_cast<uint32_t>((t->length - 4u) / 5u);
                std::vector<uint32_t> unread_idxs;
                for (uint32_t i = 0; i < cnt && i < max_e && i < 64u; ++i) {
                    const uint32_t idx = qmi::LoadU32(t->data + 4u + static_cast<size_t>(i) * 5u);
                    const uint8_t tag = t->data[4u + static_cast<size_t>(i) * 5u + 4u];
                    if (tag == 1u) unread_idxs.push_back(idx);
                }
                for (uint32_t idx : unread_idxs) {
                    LogLine("[WMS sub=%u] Importing unread stored MT storage=%u idx=%u", sub_id, storage, idx);
                    WmsReadAndImportOne(cli, svc.addr, storage, idx, opt.timeout_ms, sub_id, true);
                }
            }

            bound = true;
            active = svc.addr;
        }

        // At cold boot, WMS may not be ready until a few seconds after SIM init; retry every 2s until ready+SMSC.
        if (bound && (!wms_ready_ok || !wms_smsc_ok)) {
            const uint64_t now_ms = GetTickCount64();
            if (now_ms >= last_ready_poll_ms + 2000u) {
                last_ready_poll_ms = now_ms;
                std::vector<uint8_t> resp;
                qmi::MessageView rmv;
                qmi::ResultCode rrc{};
                bool new_ready = wms_ready_ok;
                if (!wms_ready_ok) {
                    auto rreq = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kWmsGetServiceReadyStatus);
                    if (cli.Transact(active, qmi::ByteSpan(rreq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                        qmi::ParseMessage(qmi::ByteSpan(resp), rmv) && qmi::ParseResultCode(rmv, rrc) && rrc.Ok()) {
                        uint8_t r = 0;
                        if (const auto* t = rmv.FindTlv(0x10); t && t->AsU8(r)) new_ready = (r != 0u);
                    }
                }
                std::string new_smsc;
                if (!wms_smsc_ok && new_ready) {
                    auto screq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsGetSmscAddress)
                                     .AddU8(0x10, 0u)
                                     .Finish();
                    if (cli.Transact(active, qmi::ByteSpan(screq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                        qmi::ParseMessage(qmi::ByteSpan(resp), rmv) && qmi::ParseResultCode(rmv, rrc) && rrc.Ok()) {
                        if (const auto* t = rmv.FindTlv(0x01); t && t->length >= 4u) {
                            const std::string type(reinterpret_cast<const char*>(t->data), 3);
                            const uint8_t dlen = t->data[3];
                            if (4u + static_cast<size_t>(dlen) <= t->length) {
                                const std::string digits(reinterpret_cast<const char*>(t->data + 4), dlen);
                                if (!digits.empty()) {
                                    new_smsc = (type == "145" && digits[0] != '+') ? ("+" + digits) : digits;
                                }
                            }
                        }
                    }
                }
                if (new_ready != wms_ready_ok || !new_smsc.empty()) {
                    const bool became_ready = !wms_ready_ok && new_ready;
                    wms_ready_ok = new_ready;
                    if (!new_smsc.empty()) wms_smsc_ok = true;
                    {
                        std::lock_guard<std::mutex> lk(g_sms_mtx);
                        g_sms_subs[sub_id].ready = wms_ready_ok;
                        if (!new_smsc.empty()) g_sms_subs[sub_id].smsc = new_smsc;
                    }
                    LogLine("[WMS sub=%u] Refresh ready=%u smsc='%s'",
                            sub_id, wms_ready_ok ? 1u : 0u, new_smsc.c_str());
                    if (became_ready) {
                        for (uint8_t storage = 0; storage < 2u; ++storage) {
                            auto lreq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsListMessages)
                                            .AddU8(0x01, storage)
                                            .AddU8(0x11, 1u)
                                            .Finish();
                            if (cli.Transact(active, qmi::ByteSpan(lreq), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
                                !qmi::ParseMessage(qmi::ByteSpan(resp), rmv) || !qmi::ParseResultCode(rmv, rrc) || !rrc.Ok()) {
                                continue;
                            }
                            const auto* t = rmv.FindTlv(0x01);
                            if (!t || t->length < 4u) continue;
                            const uint32_t cnt = qmi::LoadU32(t->data);
                            const uint32_t max_e = static_cast<uint32_t>((t->length - 4u) / 5u);
                            std::vector<uint32_t> unread_idxs;
                            for (uint32_t i = 0; i < cnt && i < max_e && i < 64u; ++i) {
                                const uint32_t idx = qmi::LoadU32(t->data + 4u + static_cast<size_t>(i) * 5u);
                                const uint8_t tag = t->data[4u + static_cast<size_t>(i) * 5u + 4u];
                                if (tag == 1u) unread_idxs.push_back(idx);
                            }
                            for (uint32_t idx : unread_idxs) {
                                LogLine("[WMS sub=%u] Importing unread stored MT storage=%u idx=%u", sub_id, storage, idx);
                                WmsReadAndImportOne(cli, active, storage, idx, opt.timeout_ms, sub_id, true);
                            }
                        }
                    }
                    BroadcastSmsState();
                }
            }
        }

        ipcr::RouterAddress from{};
        std::vector<uint8_t> pkt;
        if (port.Receive(from, pkt, 500u) != ipcr::TransportStatus::Ok) continue;
        qmi::MessageView mv;
        if (!qmi::ParseMessage(qmi::ByteSpan(pkt), mv) || mv.header.flags != qmi::kFlagIndication) continue;
        if (mv.header.msg_id != qmi::msg::kWmsSetEventReport) continue;

        if (const auto* t11 = mv.FindTlv(0x11); t11 && t11->length >= 8u) {
            // transfer_route_mt_message: { u8 ack_ind, u32 txn_id LE, u8 format, u16 raw_len LE, u8 raw[] }
            const uint8_t ack_ind = t11->data[0];
            const uint32_t wms_txn = qmi::LoadU32(t11->data + 1);
            const uint8_t fmt = t11->data[5];
            const uint16_t raw_len = qmi::LoadU16(t11->data + 6);
            if (static_cast<size_t>(raw_len) <= static_cast<size_t>(t11->length - 8u)) {
                // On sub=0, EpiMbb owns WMS_SEND_ACK; on sub=1, epiimsd MUST ack cleanly.
                if (sub_id == 1u && ack_ind == 0u) {
                    uint8_t ack_buf[6];
                    qmi::StoreU32(ack_buf, wms_txn);
                    ack_buf[4] = 1u;  // WCDMA/3GPP
                    ack_buf[5] = (fmt == qims::wms::kFormatGwPp) ? 1u : 0u;
                    auto areq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsSendAck)
                                    .AddTlv(0x01, ack_buf, sizeof(ack_buf))
                                    .Finish();
                    std::vector<uint8_t> aresp;
                    (void)cli.Transact(active, qmi::ByteSpan(areq), aresp, opt.timeout_ms);
                    LogLine("[WMS sub=%u] Sent WMS_SEND_ACK txn=%u ok=%u", sub_id, wms_txn, ack_buf[5]);
                }
                if (fmt == qims::wms::kFormatGwPp && raw_len > 0u) {
                    spdu::DecodedSms dec{};
                    if (spdu::DecodeDeliverPdu(t11->data + 8, raw_len, dec)) {
                        HandleDecodedMtSms(sub_id, dec);
                    } else {
                        LogLine("[WMS sub=%u] WARN: Failed to decode transfer-route MT PDU (len=%u)",
                                sub_id, raw_len);
                    }
                }
            }
            continue;
        }
        if (const auto* t10 = mv.FindTlv(0x10); t10 && t10->length >= 5u) {
            const uint8_t storage = t10->data[0];
            const uint32_t mem_idx = qmi::LoadU32(t10->data + 1);
            if (mem_idx != 0xFFFFFFFFu) {
                LogLine("[WMS sub=%u] MT stored event storage=%u idx=%u", sub_id, storage, mem_idx);
                WmsReadAndImportOne(cli, active, storage, mem_idx, opt.timeout_ms, sub_id, true);
            }
        }
    }
    port.Close();
}

void HandleSmsPipeCommand(const std::shared_ptr<PipeClient>& c, const std::string& line, const Options& opt) {
    sipc::ParsedCommand cmd{};
    std::string perr;
    if (!sipc::ParseCommandJson(line, cmd, perr)) {
        LogLine("[SMS-PIPE] Bad command '%s': %s", line.c_str(), perr.c_str());
        (void)WritePipeLine(c, sipc::SerializeReplyJson(false, 0, "", false, 0, 0, -1, perr) + "\n");
        return;
    }

    if (cmd.cmd == "status") {
        (void)WritePipeLine(c, BuildSmsStateJson() + "\n");
        return;
    }
    if (cmd.cmd == "list") {
        (void)WritePipeLine(c, BuildSmsMessagesJson() + "\n");
        return;
    }
    if (cmd.cmd == "mark_read") {
        uint32_t changed = 0;
        {
            std::lock_guard<std::mutex> lk(g_sms_mtx);
            changed = g_sms_store.MarkReadByPeer(cmd.peer);
            if (changed > 0u) RewriteSmsStoreLocked();
        }
        (void)WritePipeLine(c, sipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, true, 0, 0, 0) + "\n");
        if (changed > 0u) BroadcastSmsState();
        return;
    }
    if (cmd.cmd == "delete_thread") {
        uint32_t removed = 0;
        {
            std::lock_guard<std::mutex> lk(g_sms_mtx);
            removed = g_sms_store.DeleteThread(cmd.peer);
            if (removed > 0u) RewriteSmsStoreLocked();
        }
        (void)WritePipeLine(c, sipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, true, 0, 0, 0) + "\n");
        if (removed > 0u) {
            BroadcastSmsMessages();
            BroadcastSmsState();
        }
        return;
    }
    if (cmd.cmd == "delete_msg") {
        bool removed = false;
        {
            std::lock_guard<std::mutex> lk(g_sms_mtx);
            removed = g_sms_store.DeleteById(cmd.id);
            if (removed) RewriteSmsStoreLocked();
        }
        (void)WritePipeLine(c, sipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd,
                                                        removed, cmd.id, 0, removed ? 0 : -1,
                                                        removed ? "" : "not_found") + "\n");
        if (removed) {
            BroadcastSmsMessages();
            BroadcastSmsState();
        }
        return;
    }
    if (cmd.cmd == "send") {
        const uint32_t sub = cmd.has_sub ? cmd.sub : opt.sub_id;
        bool sms_on_ims = false;
        {
            std::lock_guard<std::mutex> lk(g_phone_mtx);
            if (sub < 2u) sms_on_ims = g_phone.ims_subs[sub].smsoip;
        }
        const uint8_t concat_ref = g_sms_concat_ref.fetch_add(1);
        std::vector<std::vector<uint8_t>> pdus;
        if (!spdu::EncodeSubmitPdus(cmd.to, cmd.text, concat_ref, pdus, {}, g_sms_mr.load())) {
            (void)WritePipeLine(c, sipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd,
                                                            false, 0, 0, -1, "invalid_pdu_or_recipient") + "\n");
            return;
        }
        g_sms_mr.fetch_add(static_cast<uint8_t>(pdus.size()));

        bool ok = false;
        int64_t err = 0;
        std::string err_text;
        ipcr::IpcrWinPort port;
        const DWORD oerr = port.Open();
        if (oerr != ERROR_SUCCESS) {
            err = -static_cast<int64_t>(oerr);
            err_text = "ipc_open_failed";
        } else {
            ipcr::RouterService svc{};
            if (!FindServiceMpss(port, qmi::svc::kWms, 1, svc)) {
                err = -static_cast<int64_t>(ERROR_NOT_FOUND);
                err_text = "wms_service_absent";
            } else {
                ipcr::QmiClient cli(port);
                std::vector<uint8_t> resp;
                qmi::MessageView mv;
                qmi::ResultCode rc{};
                auto breq = qmi::MessageBuilder(qmi::kFlagRequest, cli.NextTxnId(), qmi::msg::kWmsBindSubscription)
                                .AddU8(0x01, static_cast<uint8_t>(sub))
                                .Finish();
                if (cli.Transact(svc.addr, qmi::ByteSpan(breq), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
                    !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
                    err = rc.error ? static_cast<int64_t>(rc.error) : qmi::err::kInternal;
                    err_text = "wms_bind_failed";
                } else {
                    ok = true;
                    for (size_t i = 0; i < pdus.size(); ++i) {
                        auto sreq = qims::wms::BuildRawSendReq(cli.NextTxnId(), pdus[i],
                                                               qims::wms::kFormatGwPp, sms_on_ims);
                        if (sreq.empty() ||
                            cli.Transact(svc.addr, qmi::ByteSpan(sreq), resp, 15000u) != ipcr::TransportStatus::Ok ||
                            !qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
                            ok = false;
                            err = qmi::err::kInternal;
                            err_text = "wms_send_transport_error";
                            break;
                        }
                        qims::wms::RawSendResp sresp{};
                        if (!qims::wms::ParseRawSendResp(mv, rc, sresp) || !rc.Ok()) {
                            ok = false;
                            err = rc.error ? static_cast<int64_t>(rc.error) : qmi::err::kInternal;
                            char ebuf[128];
                            std::snprintf(ebuf, sizeof(ebuf), "%s(cause=%u,rp=%u,tp=%u)",
                                          qmi::ErrorName(rc.error), sresp.cause_code,
                                          sresp.rp_cause, sresp.tp_cause);
                            err_text = ebuf;
                            break;
                        }
                    }
                }
            }
            port.Close();
        }

        sipc::SmsMessage stored{};
        {
            std::lock_guard<std::mutex> lk(g_sms_mtx);
            bool trimmed = false;
            stored = g_sms_store.Add(sub, "out", cmd.to, cmd.text, CurrentUnixUtcSec(),
                                     ok ? "sent" : "failed", true, trimmed);
            if (trimmed) {
                RewriteSmsStoreLocked();
            } else {
                AppendSmsStoreLocked(stored);
            }
        }
        LogLine("[SMS-PIPE] SEND sub=%u to='%s' parts=%zu ims=%u -> ok=%d id=%llu err=%lld %s",
                sub, cmd.to.c_str(), pdus.size(), sms_on_ims ? 1u : 0u,
                ok ? 1 : 0, static_cast<unsigned long long>(stored.id),
                static_cast<long long>(err), err_text.c_str());

        (void)WritePipeLine(c, sipc::SerializeReplyJson(cmd.has_req_id, cmd.req_id, cmd.cmd, ok,
                                                        stored.id, static_cast<uint32_t>(pdus.size()),
                                                        err, err_text) + "\n");
        BroadcastSmsMessage(stored);
        return;
    }
}

void SmsPipeClientThreadProc(std::shared_ptr<PipeClient> c, Options opt) {
    LogLine("[SMS-PIPE] Client connected.");
    (void)WritePipeLine(c, BuildSmsStateJson() + "\n");

    std::string buf;
    buf.reserve(1024);
    char chunk[512];
    while (!c->closed.load() && WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        ResetEvent(c->read_event);
        OVERLAPPED ov{};
        ov.hEvent = c->read_event;
        DWORD got = 0;
        const BOOL ok = ReadFile(c->pipe, chunk, sizeof(chunk), &got, &ov);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) break;
            const HANDLE evs[2] = {c->read_event, g_stop_event};
            const DWORD w = WaitForMultipleObjects(2, evs, FALSE, INFINITE);
            if (w != WAIT_OBJECT_0) {
                CancelIoEx(c->pipe, &ov);
                GetOverlappedResult(c->pipe, &ov, &got, TRUE);
                break;
            }
            if (!GetOverlappedResult(c->pipe, &ov, &got, FALSE)) break;
        }
        if (got == 0) break;

        buf.append(chunk, got);
        for (;;) {
            const size_t nl = buf.find('\n');
            if (nl == std::string::npos) {
                if (buf.size() > sipc::kMaxLineBytes) {
                    LogLine("[SMS-PIPE] Dropping oversized client line (%zu B).", buf.size());
                    c->closed.store(true);
                    break;
                }
                break;
            }
            std::string line = buf.substr(0, nl);
            buf.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) HandleSmsPipeCommand(c, line, opt);
        }
    }

    c->closed.store(true);
    {
        std::lock_guard<std::mutex> wlk(c->write_mtx);
        if (c->pipe != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(c->pipe);
            CloseHandle(c->pipe);
            c->pipe = INVALID_HANDLE_VALUE;
        }
    }
    LogLine("[SMS-PIPE] Client disconnected.");
}

void PruneClosedSmsPipeClients() {
    std::vector<std::shared_ptr<PipeClient>> done;
    {
        std::lock_guard<std::mutex> lk(g_sms_pipe_mtx);
        for (auto it = g_sms_pipe_clients.begin(); it != g_sms_pipe_clients.end();) {
            if ((*it)->closed.load()) {
                done.push_back(*it);
                it = g_sms_pipe_clients.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (const auto& c : done) {
        if (c->worker.joinable()) c->worker.join();
        if (c->read_event) CloseHandle(c->read_event);
        if (c->write_event) CloseHandle(c->write_event);
    }
}

void SmsPipeServerThreadProc(Options opt) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    const wchar_t* sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        LogLine("[SMS-PIPE] ERROR: ConvertStringSecurityDescriptorToSecurityDescriptorW failed (%lu)",
                static_cast<unsigned long>(GetLastError()));
        return;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    HANDLE conn_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!conn_ev) {
        LocalFree(sd);
        return;
    }

    LogLine("[SMS-PIPE] Listening on \\\\.\\pipe\\SpacewarMessages (max_clients=%u)", sipc::kMaxPipeClients);
    while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        PruneClosedSmsPipeClients();
        HANDLE hp = CreateNamedPipeW(
            sipc::kPipePathW,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            sipc::kMaxPipeClients,
            32768,
            32768,
            0,
            &sa);
        if (hp == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_BUSY) {
                WaitForSingleObject(g_stop_event, 100u);
                continue;
            }
            LogLine("[SMS-PIPE] ERROR: CreateNamedPipeW failed (%lu)", static_cast<unsigned long>(err));
            WaitForSingleObject(g_stop_event, 500u);
            continue;
        }

        ResetEvent(conn_ev);
        OVERLAPPED ov{};
        ov.hEvent = conn_ev;
        BOOL connected = ConnectNamedPipe(hp, &ov);
        if (!connected) {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            } else if (err == ERROR_IO_PENDING) {
                const HANDLE evs[2] = {conn_ev, g_stop_event};
                const DWORD w = WaitForMultipleObjects(2, evs, FALSE, INFINITE);
                if (w != WAIT_OBJECT_0) {
                    CancelIoEx(hp, &ov);
                    DWORD dummy = 0;
                    GetOverlappedResult(hp, &ov, &dummy, TRUE);
                    CloseHandle(hp);
                    break;
                }
                DWORD dummy = 0;
                connected = GetOverlappedResult(hp, &ov, &dummy, FALSE);
            }
        }
        if (!connected) {
            CloseHandle(hp);
            continue;
        }

        auto c = std::make_shared<PipeClient>();
        c->pipe = hp;
        c->read_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        c->write_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!c->read_event || !c->write_event) {
            if (c->read_event) CloseHandle(c->read_event);
            if (c->write_event) CloseHandle(c->write_event);
            DisconnectNamedPipe(hp);
            CloseHandle(hp);
            continue;
        }
        {
            std::lock_guard<std::mutex> lk(g_sms_pipe_mtx);
            g_sms_pipe_clients.push_back(c);
        }
        c->worker = std::thread(SmsPipeClientThreadProc, c, opt);
    }

    std::vector<std::shared_ptr<PipeClient>> remaining;
    {
        std::lock_guard<std::mutex> lk(g_sms_pipe_mtx);
        remaining.swap(g_sms_pipe_clients);
    }
    for (const auto& c : remaining) {
        c->closed.store(true);
        if (c->worker.joinable()) c->worker.join();
        if (c->read_event) CloseHandle(c->read_event);
        if (c->write_event) CloseHandle(c->write_event);
    }
    CloseHandle(conn_ev);
    LocalFree(sd);
    LogLine("[SMS-PIPE] Server stopped.");
}

void PrintDryRun(const Options& opt) {
    qdcm::IpAddrInfo v6{qdcm::kFamilyIpv6, qims::FormatIpv6Compact({0x24, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})};
    const auto rsp = qdcm::BuildPdpActivateRsp(1, qmi::kResultSuccess, qmi::err::kNone, true, 1, true, 42, true, opt.sub_id);
    const auto ind = qdcm::BuildPdpActivateInd(1, qmi::kResultSuccess, qmi::err::kNone, 1, true, 42, &v6, true, opt.sub_id);
    const auto tz = qdcm::BuildWlanTzRsp(2, qmi::kResultSuccess, qmi::err::kNone, 1, 7, BuildCurrentWlanTz());
    std::printf("[epiimsd] Dry-run OK: svc=0x%04X ver=%u sub=%u ep_type=%u iface=%u mux=0x%02X..0x%02X\n",
                qdcm::kServiceId, qdcm::kServiceVersion, opt.sub_id, opt.ep_type, opt.iface_id,
                opt.mux_base, static_cast<unsigned>(opt.mux_base + opt.mux_count - 1));
    std::printf("  sample rsp=%zu B, ind=%zu B (ip='%s'), wlan_tz_rsp=%zu B, voice_status=%zu B\n",
                rsp.size(), ind.size(), v6.ip_ascii.c_str(), tz.size(), sizeof(EPIAUDIO_VOICE_STATUS));
    std::printf("  sample state=%s\n", pipc::SerializeStateJson(pipc::PhoneState{}, 0).c_str());
}

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);

    Options opt{};
    if (!ParseArgs(argc, argv, opt)) {
        PrintUsage();
        return 2;
    }
    if (opt.dry_run) {
        PrintDryRun(opt);
        return 0;
    }
    if (!opt.log_path.empty()) {
        const std::wstring wpath = Utf8ToWide(opt.log_path);
        g_log_file = _wfsopen(wpath.c_str(), L"a", _SH_DENYNO);
        if (!g_log_file) {
            std::fprintf(stderr, "[epiimsd] WARN: Could not open log file: %s\n", opt.log_path.c_str());
        }
    }

    if (!opt.stop_event_name.empty()) {
        g_stop_event = CreateEventA(nullptr, TRUE, FALSE, opt.stop_event_name.c_str());
    } else {
        g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    if (!g_stop_event) {
        LogLine("ERROR: CreateEvent failed (%lu)", static_cast<unsigned long>(GetLastError()));
        if (g_log_file) std::fclose(g_log_file);
        return 1;
    }
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    LogLine("Starting epiimsd (IMSDCM 0x%04X v%u, sub=%u, ep_type=%u, iface=%u, mux=0x%02X..0x%02X, v4_fb=%u)",
            qdcm::kServiceId, qdcm::kServiceVersion, opt.sub_id, opt.ep_type, opt.iface_id,
            opt.mux_base, static_cast<unsigned>(opt.mux_base + opt.mux_count - 1), opt.fallback_v4 ? 1u : 0u);

    g_sms_store_path = ComputeSmsStorePath(opt);
    LoadSmsStoreFromDisk(g_sms_store_path);

    std::thread srv(ServerThreadProc, opt);
    std::thread imsa0(ImsaMonitorThreadProc, opt, 0u);
    std::thread imsa1(ImsaMonitorThreadProc, opt, 1u);
    std::thread voice0(VoiceMonitorThreadProc, opt, 0u);
    std::thread voice1(VoiceMonitorThreadProc, opt, 1u);
    std::thread wms0(WmsMonitorThreadProc, opt, 0u);
    std::thread wms1(WmsMonitorThreadProc, opt, 1u);
    std::thread pipe(PipeServerThreadProc, opt);
    std::thread sms_pipe(SmsPipeServerThreadProc, opt);

    srv.join();
    SetEvent(g_stop_event);
    pipe.join();
    sms_pipe.join();
    imsa0.join();
    imsa1.join();
    voice0.join();
    voice1.join();
    wms0.join();
    wms1.join();
    StopVoiceAudio("daemon_exit");

    CloseHandle(g_stop_event);
    g_stop_event = nullptr;
    LogLine("Stopped.");
    if (g_log_file) {
        std::fclose(g_log_file);
        g_log_file = nullptr;
    }
    return g_server_failed.load() ? 3 : 0;
}
