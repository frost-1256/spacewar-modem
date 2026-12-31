// SPDX-License-Identifier: MIT
// Stage 3B ARM64 user-mode IMS Data Connection Manager (QMI_IMSDCM 0x0302, v1) CSI server
// plus live IMSA (0x0021) & VOICE (0x0009, v2) indication monitor daemon over \\.\IPC.
//
// Zero kernel driver changes; inbox DLLs only (kernel32.lib).
// Dedicated WDS PDN sessions use mux_id 0x82..0x88 by default so they never collide with
// EpiMbb's Internet PDN on mux_id 0x81.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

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

#include "../common/qmi_ims.hxx"
#include "../common/qmi_services.hxx"
#include "../common/qmi_wire.hxx"
#include "../transport/ipcr_win.hxx"

namespace {

using namespace epi::modem;
namespace qims = epi::modem::qmi::ims;
namespace qdcm = epi::modem::qmi::ims::imsdcm;
namespace qvoice = epi::modem::qmi::ims::voice;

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

    // 1. WDS_BIND_SUBSCRIPTION (0x00AF, 1-based on SM7325: 1=PRI, 2=SEC).
    // IMSDCM TLV 0x12 instance_id is ALSO 1-based on SM7325 (1=SIM1/PRI, 2=SIM2/SEC).
    const uint32_t wds_sub_zero =
        (sess->has_instance_id && sess->instance_id >= 1u) ? (sess->instance_id - 1u) : opt.sub_id;
    auto sub_req = qmi::BuildWdsBindSubscriptionReq(cli.NextTxnId(), wds_sub_zero);
    if (cli.Transact(wds_addr, qmi::ByteSpan(sub_req), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
        qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
        LogLine("[WDS] pdp_id=%u BIND_SUB(inst=%u -> wds_sub=%u): rc=%u err=%s(0x%04X)",
                sess->pdp_id, sess->instance_id, wds_sub_zero + 1u,
                rc.result, qmi::ErrorName(rc.error), rc.error);
    }

    // 2. WDS_BIND_MUX_DATA_PORT (0x00A2)
    auto mux_req = qmi::BuildWdsBindMuxDataPortReq(cli.NextTxnId(), opt.ep_type, opt.iface_id, sess->mux_id, 1);
    if (cli.Transact(wds_addr, qmi::ByteSpan(mux_req), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        out_err = rc.error ? rc.error : qmi::err::kInternal;
        LogLine("[WDS] pdp_id=%u BIND_MUX(ep=%u iface=%u mux=0x%02X) failed: err=%s(0x%04X)",
                sess->pdp_id, opt.ep_type, opt.iface_id, sess->mux_id, qmi::ErrorName(out_err), out_err);
        return false;
    }

    // 3. WDS_SET_CLIENT_IP_FAMILY_PREF (0x004D)
    auto fam_req = qmi::BuildWdsSetIpFamilyReq(cli.NextTxnId(), ip_family);
    if (cli.Transact(wds_addr, qmi::ByteSpan(fam_req), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv) || !qmi::ParseResultCode(mv, rc) || !rc.Ok()) {
        out_err = rc.error ? rc.error : qmi::err::kInternal;
        LogLine("[WDS] pdp_id=%u SET_IP_FAMILY(%u) failed: err=%s(0x%04X)",
                sess->pdp_id, ip_family, qmi::ErrorName(out_err), out_err);
        return false;
    }

    // 4. WDS_START_NETWORK_INTERFACE (0x0020)
    auto start_req = qmi::BuildWdsStartNetworkReq(cli.NextTxnId(), sess->apn_name, ip_family);
    if (cli.Transact(wds_addr, qmi::ByteSpan(start_req), resp, opt.timeout_ms) != ipcr::TransportStatus::Ok ||
        !qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
        out_err = qmi::err::kInternal;
        LogLine("[WDS] pdp_id=%u START(apn='%s', IPv%u) transport error",
                sess->pdp_id, sess->apn_name.c_str(), ip_family);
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
        LogLine("[WDS] pdp_id=%u START(apn='%s', IPv%u) failed: err=%s(0x%04X) cer=%u verbose=(%u,%u)",
                sess->pdp_id, sess->apn_name.c_str(), ip_family, qmi::ErrorName(out_err), out_err, cer, vtype, vcode);
        return false;
    }

    sess->pkt_handle = handle;
    sess->wds_addr = wds_addr;
    sess->active = true;
    LogLine("[WDS] pdp_id=%u START OK apn='%s' IPv%u mux=0x%02X handle=0x%08X",
            sess->pdp_id, sess->apn_name.c_str(), ip_family, sess->mux_id, handle);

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

void ImsaMonitorThreadProc(Options opt) {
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
                LogLine("[IMSA] Service disappeared; resetting monitor.");
                bound = false;
            }
            if (WaitForSingleObject(g_stop_event, 1000u) == WAIT_OBJECT_0) break;
            continue;
        }
        if (!bound || svc.addr != active) {
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            auto breq = qims::BuildImsaBindSubscriptionReq(cli.NextTxnId(), opt.sub_id);
            if (cli.Transact(svc.addr, qmi::ByteSpan(breq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[IMSA] BIND_SUB(0x33, sub=%u): rc=%u err=%s(0x%04X)",
                        opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto ireq = qims::BuildImsaIndRegReq(cli.NextTxnId());
            if (cli.Transact(svc.addr, qmi::ByteSpan(ireq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[IMSA] IND_REG(0x22): rc=%u err=%s(0x%04X)",
                        rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto rreq = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetRegStatus);
            if (cli.Transact(svc.addr, qmi::ByteSpan(rreq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
                qmi::ImsaRegStatus reg{};
                if (qmi::ParseImsaRegStatusResp(mv, rc, reg)) {
                    LogLine("[IMSA] Initial REG: rc=%u err=%s status=%s(%u) legacy=%u err_code=%u '%s'",
                            rc.result, qmi::ErrorName(rc.error),
                            qmi::ImsaRegStatusName(reg.status), reg.status, reg.legacy_registered,
                            reg.error_code, reg.error_string.c_str());
                }
            }
            auto sreq = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kImsaGetSrvStatus);
            if (cli.Transact(svc.addr, qmi::ByteSpan(sreq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
                qmi::ImsaSrvStatus srv{};
                if (qmi::ParseImsaSrvStatusResp(mv, rc, srv) && rc.Ok()) {
                    LogLine("[IMSA] Initial SRV: VoIP=%s(%s) SMS=%s(%s) VT=%s(%s)",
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
                LogLine("[IMSA] REG_STATUS_IND: status=%s(%u) legacy=%u rat=%s(%u) err=%u '%s'",
                        qmi::ImsaRegStatusName(reg.status), reg.status, reg.legacy_registered,
                        qims::ImsaRatName(reg.rat), reg.rat, reg.error_code, reg.error_string.c_str());
            }
        } else if (mv.header.msg_id == qmi::msg::kImsaSrvStatusInd) {
            qmi::ImsaSrvStatus srv{};
            if (qims::ParseImsaSrvStatusInd(mv, srv)) {
                LogLine("[IMSA] SRV_STATUS_IND: VoIP=%s(%s) SMS=%s(%s) VT=%s(%s)",
                        srv.voip_valid ? qmi::ImsaServiceStateName(srv.voip_status) : "-",
                        srv.voip_rat_valid ? qims::ImsaRatName(srv.voip_rat) : "-",
                        srv.sms_valid ? qmi::ImsaServiceStateName(srv.sms_status) : "-",
                        srv.sms_rat_valid ? qims::ImsaRatName(srv.sms_rat) : "-",
                        srv.vt_valid ? qmi::ImsaServiceStateName(srv.vt_status) : "-",
                        srv.vt_rat_valid ? qims::ImsaRatName(srv.vt_rat) : "-");
            }
        } else if (opt.verbose) {
            LogLine("[IMSA] IND 0x%04X (%zu B)", mv.header.msg_id, pkt.size());
        }
    }
    port.Close();
}

void VoiceMonitorThreadProc(Options opt) {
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
                LogLine("[VOICE] Service disappeared; resetting monitor.");
                bound = false;
            }
            if (WaitForSingleObject(g_stop_event, 1000u) == WAIT_OBJECT_0) break;
            continue;
        }
        if (!bound || svc.addr != active) {
            std::vector<uint8_t> resp;
            qmi::MessageView mv;
            qmi::ResultCode rc{};
            auto breq = qvoice::BuildBindSubscriptionReq(cli.NextTxnId(), static_cast<uint8_t>(opt.sub_id));
            if (cli.Transact(svc.addr, qmi::ByteSpan(breq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[VOICE] BIND_SUB(0x44, sub=%u): rc=%u err=%s(0x%04X)",
                        opt.sub_id, rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto ireq = qvoice::BuildIndRegReq(cli.NextTxnId());
            if (cli.Transact(svc.addr, qmi::ByteSpan(ireq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                LogLine("[VOICE] IND_REG(0x03): rc=%u err=%s(0x%04X)",
                        rc.result, qmi::ErrorName(rc.error), rc.error);
            }
            auto creq = qmi::BuildEmptyReq(cli.NextTxnId(), qmi::msg::kVoiceGetAllCallInfo);
            if (cli.Transact(svc.addr, qmi::ByteSpan(creq), resp, opt.timeout_ms) == ipcr::TransportStatus::Ok &&
                qmi::ParseMessage(qmi::ByteSpan(resp), mv)) {
                std::vector<qvoice::CallInfo> calls;
                if (qvoice::ParseGetAllCallInfoResp(mv, rc, calls) && rc.Ok()) {
                    LogLine("[VOICE] Initial calls: %zu", calls.size());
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
                    LogLine("[VOICE] CALL_STATUS_IND id=%u state=%s(%u) type=%s(%u) dir=%s(%u) mode=%s(%u) num='%s'",
                            c.call_id, qvoice::CallStateName(c.call_state), c.call_state,
                            qvoice::CallTypeName(c.call_type), c.call_type,
                            qvoice::CallDirectionName(c.direction), c.direction,
                            qvoice::CallModeName(c.mode), c.mode, c.remote_number.c_str());
                }
            }
        } else if (opt.verbose) {
            LogLine("[VOICE] IND 0x%04X (%zu B)", mv.header.msg_id, pkt.size());
        }
    }
    port.Close();
}

void PrintDryRun(const Options& opt) {
    qdcm::IpAddrInfo v6{qdcm::kFamilyIpv6, qims::FormatIpv6Compact({0x24, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})};
    const auto rsp = qdcm::BuildPdpActivateRsp(1, qmi::kResultSuccess, qmi::err::kNone, true, 1, true, 42, true, opt.sub_id);
    const auto ind = qdcm::BuildPdpActivateInd(1, qmi::kResultSuccess, qmi::err::kNone, 1, true, 42, &v6, true, opt.sub_id);
    const auto tz = qdcm::BuildWlanTzRsp(2, qmi::kResultSuccess, qmi::err::kNone, 1, 7, BuildCurrentWlanTz());
    std::printf("[epiimsd] Dry-run OK: svc=0x%04X ver=%u sub=%u ep_type=%u iface=%u mux=0x%02X..0x%02X\n",
                qdcm::kServiceId, qdcm::kServiceVersion, opt.sub_id, opt.ep_type, opt.iface_id,
                opt.mux_base, static_cast<unsigned>(opt.mux_base + opt.mux_count - 1));
    std::printf("  sample rsp=%zu B, ind=%zu B (ip='%s'), wlan_tz_rsp=%zu B\n",
                rsp.size(), ind.size(), v6.ip_ascii.c_str(), tz.size());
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

    std::thread srv(ServerThreadProc, opt);
    std::thread imsa(ImsaMonitorThreadProc, opt);
    std::thread voice(VoiceMonitorThreadProc, opt);

    srv.join();
    SetEvent(g_stop_event);
    imsa.join();
    voice.join();

    CloseHandle(g_stop_event);
    g_stop_event = nullptr;
    LogLine("Stopped.");
    if (g_log_file) {
        std::fclose(g_log_file);
        g_log_file = nullptr;
    }
    return g_server_failed.load() ? 3 : 0;
}
