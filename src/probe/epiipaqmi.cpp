// SPDX-License-Identifier: MIT
// ARM64 user-mode QMI_IPA (Service 0x0031, v1) Client + Server handshake daemon over \\.\IPC
// for Nothing Phone (1) "spacewar" (SM7325 / Snapdragon 778G+).
//
// Binary-verified protocol flow matching reference qcipa7325.sys:
//   1. Server thread registers AP QMI_IPA service (0x0031, instance=1) on its own \\.\IPC port,
//      replies to MPSS requests (0x0020 IND_REG, 0x0023 INSTALL_FILTER_RULE with rule_id[],
//      0x0035 INIT_MODEM_DRIVER_CMPLT, 0x0024/0x0025/0x0026/0x0027, plus generic SUCCESS).
//   2. Client thread discovers MPSS's QMI_IPA service (0x0031) on a separate \\.\IPC port,
//      filtering out our own AP server address, sends 0x0021 INIT_MODEM_DRIVER (exact SM7325
//      SRAM offsets; 0x0020 IND_REG is skipped by default matching qcipa7325.sys), then signals
//      the server thread to emit 0x0022 MASTER_DRIVER_INIT_COMPLETE_IND to registered MPSS clients.
//   3. Automatically resets and re-runs the handshake whenever MPSS disappears & reappears (SSR).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../common/qmi_ipa.hxx"
#include "../common/qmi_wire.hxx"
#include "../transport/ipcr_win.hxx"

namespace {

using namespace epi::modem;
namespace qipa = epi::modem::qmi::ipa;

HANDLE g_stop_event = nullptr;
std::mutex g_state_mtx;
qipa::IpaServerState g_server_state;
std::vector<ipcr::RouterAddress> g_self_addrs;
std::atomic<bool> g_pending_master_ind{false};
std::atomic<bool> g_handshake_succeeded{false};
std::atomic<bool> g_server_ready{false};
std::atomic<bool> g_server_failed{false};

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

uint64_t PackAddr(const ipcr::RouterAddress& a) {
    return (static_cast<uint64_t>(a.node) << 32) | static_cast<uint64_t>(a.port);
}

ipcr::RouterAddress UnpackAddr(uint64_t key) {
    return ipcr::RouterAddress{static_cast<uint32_t>(key >> 32), static_cast<uint32_t>(key & 0xFFFFFFFFu)};
}

void PrintHex(const char* tag, const std::vector<uint8_t>& buf) {
    std::printf("[epiipaqmi]   %s (%zu B):", tag, buf.size());
    const size_t lim = buf.size() < 96u ? buf.size() : 96u;
    for (size_t i = 0; i < lim; ++i) std::printf(" %02X", buf[i]);
    if (buf.size() > lim) std::printf(" ...");
    std::printf("\n");
}

void LogTlvs(const char* prefix, qmi::ByteSpan raw) {
    qmi::MessageView mv{};
    if (!qmi::ParseMessage(raw, mv)) {
        std::printf("[epiipaqmi]   %s <unparseable %zu B>\n", prefix, raw.size);
        return;
    }
    std::printf("[epiipaqmi]   %s flags=0x%02X txn=%u msg=0x%04X (%s) tlv_len=%u tlvs=%zu\n",
                prefix, mv.header.flags, mv.header.txn_id, mv.header.msg_id,
                qipa::MsgName(mv.header.msg_id), mv.header.tlv_len, mv.tlvs.size());
    for (const auto& t : mv.tlvs) {
        std::printf("[epiipaqmi]     TLV 0x%02X len=%u:", t.type, t.length);
        const size_t lim = t.length < 32u ? t.length : 32u;
        for (size_t i = 0; i < lim; ++i) std::printf(" %02X", t.data[i]);
        if (t.length > lim) std::printf(" ...");
        std::printf("\n");
    }
}

bool IsSelfAddrLocked(const ipcr::RouterAddress& a) {
    for (const auto& s : g_self_addrs) {
        if (s == a) return true;
    }
    return false;
}

bool ParseU32Arg(const char* s, uint32_t& out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(s, &end, 0);
    if (!end || *end != '\0' || v > 0xFFFFFFFFull) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

struct Options {
    uint32_t ap_instance = qipa::kApServerInstanceId;
    bool has_modem_instance = false;
    uint32_t modem_instance = 0u;
    uint32_t timeout_ms = 5000u;
    bool send_ind_reg = false;  // qcipa7325.sys never sends 0x0020 IND_REG as a client (MPSS returns INVALID_ARG)
    bool ssr_bootup = false;
    bool once = false;
    bool dry_run = false;
    bool verbose = false;
    std::string stop_event_name;
    std::string ready_event_name;
};

void PrintUsage() {
    std::printf(
        "epiipaqmi - Clean-room QMI_IPA (0x0031, v1) Client+Server Daemon for spacewar (SM7325)\n"
        "\n"
        "Usage: epiipaqmi [options]\n"
        "  --ap-instance <n>     AP QMI_IPA server instance ID (default: 1, from qcipa7325.sys)\n"
        "  --modem-instance <n>  Filter client lookup to a specific modem instance ID\n"
        "  --timeout <ms>        QMI client transaction timeout (default: 5000)\n"
        "  --send-ind-reg        Send client 0x0020 INDICATION_REGISTER before 0x0021 (default: off, matching qcipa7325.sys)\n"
        "  --no-ind-reg          Skip client 0x0020 INDICATION_REGISTER before 0x0021 INIT_MODEM_DRIVER (default)\n"
        "  --ssr-bootup          Set TLV 0x18 (is_ssr_bootup) to 1 in INIT_MODEM_DRIVER_REQ\n"
        "  --once                Exit 0 after completing one INIT_MODEM_DRIVER handshake\n"
        "  --dry-run             Print SM7325 SRAM layout and encoded messages without opening \\\\.\\IPC\n"
        "  --verbose             Log every TX/RX message header, TLVs, and hex bytes\n"
        "  --help                Show this help\n");
}

bool ParseArgs(int argc, char** argv, Options& opt) {
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (std::strcmp(a, "--help") == 0 || std::strcmp(a, "-h") == 0) {
            PrintUsage();
            std::exit(0);
        } else if (std::strcmp(a, "--ap-instance") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], opt.ap_instance)) return false;
        } else if (std::strcmp(a, "--modem-instance") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], opt.modem_instance)) return false;
            opt.has_modem_instance = true;
        } else if (std::strcmp(a, "--timeout") == 0 && i + 1 < argc) {
            if (!ParseU32Arg(argv[++i], opt.timeout_ms) || opt.timeout_ms == 0u) return false;
        } else if (std::strcmp(a, "--send-ind-reg") == 0) {
            opt.send_ind_reg = true;
        } else if (std::strcmp(a, "--no-ind-reg") == 0) {
            opt.send_ind_reg = false;
        } else if (std::strcmp(a, "--ssr-bootup") == 0) {
            opt.ssr_bootup = true;
        } else if (std::strcmp(a, "--once") == 0) {
            opt.once = true;
        } else if (std::strcmp(a, "--dry-run") == 0) {
            opt.dry_run = true;
        } else if (std::strcmp(a, "--stop-event") == 0 && i + 1 < argc) {
            opt.stop_event_name = argv[++i];
        } else if (std::strcmp(a, "--ready-event") == 0 && i + 1 < argc) {
            opt.ready_event_name = argv[++i];
        } else if (std::strcmp(a, "--verbose") == 0) {
            opt.verbose = true;
        } else {
            std::fprintf(stderr, "[epiipaqmi] Unknown or incomplete argument: %s\n", a);
            return false;
        }
    }
    return true;
}

void PrintDryRun(const Options& opt) {
    const auto params = qipa::Sm7325InitModemDriverDefaults(opt.ssr_bootup);
    std::printf("[epiipaqmi] Dry-run QMI_IPA (svc=0x%04X ver=%u ap_inst=%u):\n",
                qipa::kServiceId, qipa::kServiceVersion, opt.ap_instance);
    std::printf("  platform_type   (0x10) = %u\n", params.platform_type);
    std::printf("  hdr_tbl         (0x11) = {0x%04X, 0x%04X}\n", params.hdr_tbl.first, params.hdr_tbl.second);
    std::printf("  v4_route_tbl    (0x12) = {0x%04X, 0x%04X}\n", params.v4_route_tbl.first, params.v4_route_tbl.second);
    std::printf("  v6_route_tbl    (0x13) = {0x%04X, 0x%04X}\n", params.v6_route_tbl.first, params.v6_route_tbl.second);
    std::printf("  v4_filter_start (0x14) = 0x%04X\n", params.v4_filter_tbl_start);
    std::printf("  v6_filter_start (0x15) = 0x%04X\n", params.v6_filter_tbl_start);
    std::printf("  modem_mem_part  (0x16) = {0x%04X, 0x%04X}\n", params.modem_mem_part.first, params.modem_mem_part.second);
    std::printf("  dest_endp       (0x17) = %u\n", params.dest_endp);
    std::printf("  is_ssr_bootup   (0x18) = %u\n", params.is_ssr_bootup);
    std::printf("  hdr_proc_ctx    (0x19) = {0x%04X, 0x%04X}\n", params.hdr_proc_ctx_tbl.first, params.hdr_proc_ctx_tbl.second);
    std::printf("  v4_hash_route   (0x1B) = {0x%04X, 0x%04X}\n", params.v4_hash_route_tbl.first, params.v4_hash_route_tbl.second);
    std::printf("  v6_hash_route   (0x1C) = {0x%04X, 0x%04X}\n", params.v6_hash_route_tbl.first, params.v6_hash_route_tbl.second);
    std::printf("  v4_hash_filter  (0x1D) = 0x%04X\n", params.v4_hash_filter_tbl_start);
    std::printf("  v6_hash_filter  (0x1E) = 0x%04X\n", params.v6_hash_filter_tbl_start);

    const auto ind_reg = qipa::BuildIpaIndRegReq(1u, true);
    const auto init_req = qipa::BuildIpaInitModemDriverReq(2u, params);
    const auto master_ind = qipa::BuildIpaMasterInitCompleteInd(1u);
    if (opt.verbose) {
        PrintHex("IND_REG_REQ", ind_reg);
        PrintHex("INIT_MODEM_DRIVER_REQ", init_req);
        PrintHex("MASTER_DRIVER_INIT_COMPLETE_IND", master_ind);
    }
    std::printf("[epiipaqmi] Dry-run OK (ind_reg=%zu B, init_req=%zu B, master_ind=%zu B).\n",
                ind_reg.size(), init_req.size(), master_ind.size());
}

void FlushPendingMasterInds(ipcr::IpcrWinPort& server_port, bool verbose) {
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> inds;
    {
        std::lock_guard<std::mutex> lk(g_state_mtx);
        inds = g_server_state.TakePendingMasterInitInds();
    }
    for (const auto& item : inds) {
        const ipcr::RouterAddress dst = UnpackAddr(item.first);
        const auto ss = server_port.Send(dst, qmi::ByteSpan(item.second));
        std::printf("[epiipaqmi] [SRV] TX MASTER_DRIVER_INIT_COMPLETE_IND (0x0022) -> node=%u port=%u status=%u\n",
                    dst.node, dst.port, static_cast<unsigned>(ss));
        if (verbose) {
            LogTlvs("SRV-TX-IND", qmi::ByteSpan(item.second));
        }
    }
}

void ServerThreadProc(const Options& opt) {
    ipcr::IpcrWinPort port;
    const DWORD open_err = port.Open();
    if (open_err != ERROR_SUCCESS) {
        std::fprintf(stderr, "[epiipaqmi] [SRV] ERROR: Failed to open \\\\.\\IPC (Win32 error %lu).\n",
                     static_cast<unsigned long>(open_err));
        g_server_failed.store(true);
        SetEvent(g_stop_event);
        return;
    }

    // Snapshot existing 0x0031 entries before RegisterServer so we can identify our own local address.
    std::vector<ipcr::RouterService> before;
    (void)port.FindServices(qipa::kServiceId, qipa::kServiceVersion, before);

    if (port.RegisterServer(qipa::kServiceId, opt.ap_instance) != ipcr::TransportStatus::Ok) {
        std::fprintf(stderr, "[epiipaqmi] [SRV] ERROR: RegisterServer(0x%04X, inst=%u) failed (Win32 error %lu).\n",
                     qipa::kServiceId, opt.ap_instance, static_cast<unsigned long>(port.LastWin32Error()));
        g_server_failed.store(true);
        SetEvent(g_stop_event);
        return;
    }

    std::vector<ipcr::RouterService> after;
    (void)port.FindServices(qipa::kServiceId, qipa::kServiceVersion, after);
    {
        std::lock_guard<std::mutex> lk(g_state_mtx);
        for (const auto& e : after) {
            bool existed = false;
            for (const auto& b : before) {
                if (b.addr == e.addr && b.instance == e.instance) {
                    existed = true;
                    break;
                }
            }
            if (!existed) {
                g_self_addrs.push_back(e.addr);
                std::printf("[epiipaqmi] [SRV] Identified AP self endpoint node=%u port=%u inst=0x%08X\n",
                            e.addr.node, e.addr.port, e.instance);
            }
        }
    }

    std::printf("[epiipaqmi] [SRV] Registered AP QMI_IPA (0x%04X, ver=%u, inst=%u) on \\\\.\\IPC.\n",
                qipa::kServiceId, qipa::kServiceVersion, opt.ap_instance);
    g_server_ready.store(true);
    if (!opt.ready_event_name.empty()) {
        HANDLE hr = OpenEventA(EVENT_MODIFY_STATE, FALSE, opt.ready_event_name.c_str());
        if (hr) {
            SetEvent(hr);
            CloseHandle(hr);
        }
    }

    port.SetWakeEvent(g_stop_event);
    std::vector<uint8_t> req;
    for (;;) {
        if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) break;

        if (g_pending_master_ind.exchange(false)) {
            FlushPendingMasterInds(port, opt.verbose);
        }

        ipcr::RouterAddress from{};
        const auto rs = port.Receive(from, req, 100u);
        if (rs == ipcr::TransportStatus::Timeout) continue;
        if (rs != ipcr::TransportStatus::Ok) {
            std::fprintf(stderr, "[epiipaqmi] [SRV] ERROR: Receive failed (Win32 error %lu).\n",
                         static_cast<unsigned long>(port.LastWin32Error()));
            g_server_failed.store(true);
            SetEvent(g_stop_event);
            break;
        }

        if (opt.verbose) {
            std::printf("[epiipaqmi] [SRV] RX from node=%u port=%u:\n", from.node, from.port);
            LogTlvs("SRV-RX", qmi::ByteSpan(req));
            PrintHex("SRV-RX-RAW", req);
        }

        qipa::IpaServerAction act;
        {
            std::lock_guard<std::mutex> lk(g_state_mtx);
            act = g_server_state.HandleRequest(PackAddr(from), qmi::ByteSpan(req));
        }
        std::printf("[epiipaqmi] [SRV] %s (from node=%u port=%u)\n",
                    act.summary.c_str(), from.node, from.port);

        if (act.send_response && !act.response.empty()) {
            const auto ss = port.Send(from, qmi::ByteSpan(act.response));
            if (opt.verbose) {
                LogTlvs("SRV-TX", qmi::ByteSpan(act.response));
            }
            if (ss != ipcr::TransportStatus::Ok) {
                std::fprintf(stderr, "[epiipaqmi] [SRV] WARN: Send response failed (Win32 error %lu).\n",
                             static_cast<unsigned long>(port.LastWin32Error()));
            }
        }
        if (act.send_master_ind_now && !act.master_ind.empty()) {
            const auto ss = port.Send(from, qmi::ByteSpan(act.master_ind));
            std::printf("[epiipaqmi] [SRV] TX MASTER_DRIVER_INIT_COMPLETE_IND (0x0022) -> node=%u port=%u status=%u\n",
                        from.node, from.port, static_cast<unsigned>(ss));
            if (opt.verbose) {
                LogTlvs("SRV-TX-IND", qmi::ByteSpan(act.master_ind));
            }
        }
    }

    port.RemoveServer(qipa::kServiceId, opt.ap_instance);
    port.Close();
}

bool FindModemIpaService(ipcr::IpcrWinPort& port, const Options& opt, ipcr::RouterService& out) {
    const uint32_t versions[2] = {qipa::kServiceVersion, 0u};
    for (uint32_t ver : versions) {
        std::vector<ipcr::RouterService> found;
        if (port.FindServices(qipa::kServiceId, ver, found) != ipcr::TransportStatus::Ok) {
            continue;
        }
        // Strictly target MPSS (node == 0) so we never talk to our own or stale local AP (node == 1) endpoints.
        for (const auto& e : found) {
            if (e.addr.node != 0u) continue;
            {
                std::lock_guard<std::mutex> lk(g_state_mtx);
                if (IsSelfAddrLocked(e.addr)) continue;
            }
            if (opt.has_modem_instance && e.instance != opt.modem_instance) continue;
            out = e;
            return true;
        }
    }
    return false;
}

bool RunClientHandshake(ipcr::QmiClient& cli, const ipcr::RouterService& svc, const Options& opt) {
    std::printf("[epiipaqmi] [CLI] Starting QMI_IPA handshake with MPSS node=%u port=%u inst=0x%08X\n",
                svc.addr.node, svc.addr.port, svc.instance);

    if (opt.send_ind_reg) {
        const auto req = qipa::BuildIpaIndRegReq(cli.NextTxnId(), true);
        if (opt.verbose) {
            LogTlvs("CLI-TX", qmi::ByteSpan(req));
        }
        std::vector<uint8_t> resp;
        const auto st = cli.Transact(svc.addr, qmi::ByteSpan(req), resp, opt.timeout_ms);
        if (st == ipcr::TransportStatus::Ok) {
            qmi::MessageView mv{};
            qmi::ResultCode rc{};
            if (opt.verbose) LogTlvs("CLI-RX", qmi::ByteSpan(resp));
            if (qmi::ParseMessage(qmi::ByteSpan(resp), mv) && qmi::ParseResultCode(mv, rc)) {
                std::printf("[epiipaqmi] [CLI] IND_REG_RESP: result=%u error=0x%04X (%s)\n",
                            rc.result, rc.error, qmi::ErrorName(rc.error));
            } else {
                std::printf("[epiipaqmi] [CLI] WARN: IND_REG_RESP unparseable; continuing to INIT_MODEM_DRIVER.\n");
            }
        } else {
            std::printf("[epiipaqmi] [CLI] WARN: IND_REG_REQ transport status=%u; continuing to INIT_MODEM_DRIVER.\n",
                        static_cast<unsigned>(st));
        }
    }

    const auto params = qipa::Sm7325InitModemDriverDefaults(opt.ssr_bootup);
    const auto init_req = qipa::BuildIpaInitModemDriverReq(cli.NextTxnId(), params);
    if (opt.verbose) {
        LogTlvs("CLI-TX", qmi::ByteSpan(init_req));
        PrintHex("CLI-TX-RAW", init_req);
    }
    std::vector<uint8_t> init_resp;
    const auto st = cli.Transact(svc.addr, qmi::ByteSpan(init_req), init_resp, opt.timeout_ms);
    if (st != ipcr::TransportStatus::Ok) {
        std::printf("[epiipaqmi] [CLI] ERROR: INIT_MODEM_DRIVER_REQ transport status=%u\n",
                    static_cast<unsigned>(st));
        return false;
    }
    if (opt.verbose) {
        LogTlvs("CLI-RX", qmi::ByteSpan(init_resp));
        PrintHex("CLI-RX-RAW", init_resp);
    }

    qmi::MessageView mv{};
    qmi::ResultCode rc{};
    qipa::IpaInitModemDriverResp parsed{};
    if (!qmi::ParseMessage(qmi::ByteSpan(init_resp), mv) ||
        !qipa::ParseIpaInitModemDriverResp(mv, rc, parsed)) {
        std::printf("[epiipaqmi] [CLI] ERROR: INIT_MODEM_DRIVER_RESP parse failed.\n");
        return false;
    }
    std::printf("[epiipaqmi] [CLI] INIT_MODEM_DRIVER_RESP: result=%u error=0x%04X (%s) endp=%u(%d) ctrl=%u(%d) ssr=%u(%d)\n",
                rc.result, rc.error, qmi::ErrorName(rc.error),
                parsed.dest_endp, parsed.has_dest_endp ? 1 : 0,
                parsed.ctrl_comm_endp, parsed.has_ctrl_comm_endp ? 1 : 0,
                parsed.is_ssr_bootup, parsed.has_is_ssr_bootup ? 1 : 0);
    if (!rc.Ok()) {
        return false;
    }

    {
        std::lock_guard<std::mutex> lk(g_state_mtx);
        g_server_state.MarkModemInitDone();
    }
    g_pending_master_ind.store(true);
    g_handshake_succeeded.store(true);
    std::printf("[epiipaqmi] [CLI] Handshake complete! Triggered MASTER_DRIVER_INIT_COMPLETE_IND (0x0022).\n");
    return true;
}

void ClientThreadProc(const Options& opt) {
    // Wait briefly for server thread to register AP endpoint & record self address.
    for (int i = 0; i < 100 && !g_server_ready.load() && !g_server_failed.load(); ++i) {
        if (WaitForSingleObject(g_stop_event, 20u) == WAIT_OBJECT_0) return;
    }
    if (g_server_failed.load()) return;

    ipcr::IpcrWinPort port;
    const DWORD open_err = port.Open();
    if (open_err != ERROR_SUCCESS) {
        std::fprintf(stderr, "[epiipaqmi] [CLI] ERROR: Failed to open \\\\.\\IPC (Win32 error %lu).\n",
                     static_cast<unsigned long>(open_err));
        SetEvent(g_stop_event);
        return;
    }
    port.SetWakeEvent(g_stop_event);
    ipcr::QmiClient cli(port);

    bool handshaked = false;
    ipcr::RouterAddress active_addr{};
    bool logged_waiting = false;

    for (;;) {
        if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) break;

        ipcr::RouterService svc{};
        const bool found = FindModemIpaService(port, opt, svc);
        if (!found) {
            if (handshaked) {
                std::printf("[epiipaqmi] [CLI] [SSR] MPSS QMI_IPA (0x%04X) disappeared; resetting handshake.\n",
                            qipa::kServiceId);
                handshaked = false;
                active_addr = {};
                logged_waiting = false;
                std::lock_guard<std::mutex> lk(g_state_mtx);
                g_server_state.ResetModemInit();
            } else if (!logged_waiting) {
                std::printf("[epiipaqmi] [CLI] Waiting for MPSS QMI_IPA (0x%04X) on \\\\.\\IPC...\n",
                            qipa::kServiceId);
                logged_waiting = true;
            }
            if (WaitForSingleObject(g_stop_event, 250u) == WAIT_OBJECT_0) break;
            continue;
        }

        if (!handshaked || svc.addr != active_addr) {
            if (handshaked && svc.addr != active_addr) {
                std::printf("[epiipaqmi] [CLI] [SSR] MPSS QMI_IPA moved (%u:%u -> %u:%u); re-handshaking.\n",
                            active_addr.node, active_addr.port, svc.addr.node, svc.addr.port);
                std::lock_guard<std::mutex> lk(g_state_mtx);
                g_server_state.ResetModemInit();
            }
            if (RunClientHandshake(cli, svc, opt)) {
                handshaked = true;
                active_addr = svc.addr;
                logged_waiting = false;
                if (opt.once) {
                    // Allow server thread time to flush MASTER_DRIVER_INIT_COMPLETE_IND.
                    WaitForSingleObject(g_stop_event, 500u);
                    SetEvent(g_stop_event);
                    break;
                }
            } else {
                if (WaitForSingleObject(g_stop_event, 1000u) == WAIT_OBJECT_0) break;
            }
            continue;
        }

        // Drain any unsolicited indication on the client port cleanly while waiting.
        ipcr::RouterAddress from{};
        std::vector<uint8_t> pkt;
        const auto rs = port.Receive(from, pkt, 500u);
        if (rs == ipcr::TransportStatus::Ok && opt.verbose) {
            std::printf("[epiipaqmi] [CLI] Unsolicited RX from node=%u port=%u:\n", from.node, from.port);
            LogTlvs("CLI-IND", qmi::ByteSpan(pkt));
        }
    }

    port.Close();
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

    if (!opt.stop_event_name.empty()) {
        g_stop_event = CreateEventA(nullptr, TRUE, FALSE, opt.stop_event_name.c_str());
    } else {
        g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    if (!g_stop_event) {
        std::fprintf(stderr, "[epiipaqmi] ERROR: CreateEventW failed (%lu).\n",
                     static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    std::printf("[epiipaqmi] Starting QMI_IPA (0x%04X, v%u) daemon (ap_inst=%u, ind_reg=%u, ssr=%u, once=%u).\n",
                qipa::kServiceId, qipa::kServiceVersion, opt.ap_instance,
                opt.send_ind_reg ? 1u : 0u, opt.ssr_bootup ? 1u : 0u, opt.once ? 1u : 0u);

    std::thread srv_thread(ServerThreadProc, opt);
    std::thread cli_thread(ClientThreadProc, opt);

    cli_thread.join();
    SetEvent(g_stop_event);
    srv_thread.join();

    CloseHandle(g_stop_event);
    g_stop_event = nullptr;

    qipa::IpaServerStats st{};
    {
        std::lock_guard<std::mutex> lk(g_state_mtx);
        st = g_server_state.Stats();
    }
    std::printf(
        "[epiipaqmi] Stopped. Audit: handshake_ok=%u srv_reqs=%llu ind_reg=%llu filter_reqs=%llu "
        "filter_rules=%llu cmplt=%llu (last_status=%u) other=%llu master_inds=%llu\n",
        g_handshake_succeeded.load() ? 1u : 0u,
        static_cast<unsigned long long>(st.reqs_total),
        static_cast<unsigned long long>(st.ind_reg_reqs),
        static_cast<unsigned long long>(st.filter_reqs),
        static_cast<unsigned long long>(st.filter_rules_installed),
        static_cast<unsigned long long>(st.cmplt_reqs),
        static_cast<unsigned>(st.last_cmplt_status),
        static_cast<unsigned long long>(st.other_reqs),
        static_cast<unsigned long long>(st.master_inds_sent));

    if (g_server_failed.load()) return 3;
    if (opt.once && !g_handshake_succeeded.load()) return 4;
    return 0;
}
