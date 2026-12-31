// SPDX-License-Identifier: MIT
// Stage 0 ARM64 user-mode QMI RMTFS (0x0E) Copy-on-Write EFS server over \\.\IPC.
//
// CRITICAL DUAL-BOOT SAFETY:
//   - NEVER opens or writes raw UFS LUN 5 (\\.\PhysicalDrive* or QcSOCPartition).
//   - Serves golden/ snapshots strictly read-only.
//   - Rejects ALL writes to fsg and fsc with QMI_ERR_ACCESS_DENIED (0x0052).
//   - Directs modemst1 and modemst2 writes strictly to local active/ CoW files.
//   - When \\.\EpiRmtfsMem is installed, transfers real DMA bytes to/from the 3 MiB < 4 GiB
//     contiguous buffer via bounds-checked IOCTL_EPIRMTFSMEM_READ / IOCTL_EPIRMTFSMEM_WRITE.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "../common/epirmtfsmem_ioctl.h"
#include "../common/qmi_services.hxx"
#include "../common/rmtfs_cow.hxx"
#include "../common/rmtfs_mem_logic.hxx"
#include "../transport/ipcr_win.hxx"

namespace {

HANDLE g_stop_event = nullptr;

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

const char* AssignStateName(uint32_t st) {
    switch (st) {
        case EPIRMTFSMEM_STATE_UNALLOCATED:    return "Unallocated";
        case EPIRMTFSMEM_STATE_ALLOCATED_HLOS: return "AllocatedHlos";
        case EPIRMTFSMEM_STATE_SHARED_MSS:     return "SharedWithMss";
        case EPIRMTFSMEM_STATE_RECLAIMED_HLOS: return "ReclaimedHlos";
        default:                               return "Unknown";
    }
}

// Kernel-backed 3 MiB < 4 GiB physical DMA buffer exposed by EpiRmtfsMem.sys (\\.\EpiRmtfsMem).
class KernelRmtfsSharedMemory final : public epi::modem::rmtfs::ISharedMemory {
public:
    KernelRmtfsSharedMemory() = default;
    ~KernelRmtfsSharedMemory() override { Close(); }

    KernelRmtfsSharedMemory(const KernelRmtfsSharedMemory&) = delete;
    KernelRmtfsSharedMemory& operator=(const KernelRmtfsSharedMemory&) = delete;

    DWORD Open() {
        Close();
        HANDLE h = CreateFileW(EPIRMTFSMEM_USER_PATH, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return GetLastError();
        }
        m_handle = h;
        const DWORD err = RefreshInfo();
        if (err != ERROR_SUCCESS) {
            Close();
            return err;
        }
        if (!epi::modem::rmtfs_mem::IsPhysRangeBelow4GiB(m_info.physAddr, m_info.sizeBytes)) {
            Close();
            return ERROR_INVALID_DATA;
        }
        return ERROR_SUCCESS;
    }

    void Close() {
        if (m_handle != INVALID_HANDLE_VALUE) {
            CloseHandle(m_handle);
            m_handle = INVALID_HANDLE_VALUE;
        }
        m_info = {};
    }

    bool IsOpen() const { return m_handle != INVALID_HANDLE_VALUE; }
    const EPIRMTFSMEM_INFO& Info() const { return m_info; }

    DWORD RefreshInfo() {
        if (m_handle == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
        EPIRMTFSMEM_INFO info{};
        DWORD returned = 0;
        if (!DeviceIoControl(m_handle, IOCTL_EPIRMTFSMEM_GET_INFO, nullptr, 0,
                             &info, sizeof(info), &returned, nullptr)) {
            return GetLastError();
        }
        if (returned < sizeof(info)) return ERROR_INVALID_DATA;
        m_info = info;
        return ERROR_SUCCESS;
    }

    DWORD AssignMss() {
        if (m_handle == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
        EPIRMTFSMEM_INFO info{};
        DWORD returned = 0;
        const BOOL ok = DeviceIoControl(m_handle, IOCTL_EPIRMTFSMEM_ASSIGN_MSS, nullptr, 0,
                                        &info, sizeof(info), &returned, nullptr);
        const DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (returned >= sizeof(info)) {
            m_info = info;
        } else {
            (void)RefreshInfo();
        }
        return err;
    }

    DWORD ReclaimHlos() {
        if (m_handle == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
        EPIRMTFSMEM_INFO info{};
        DWORD returned = 0;
        const BOOL ok = DeviceIoControl(m_handle, IOCTL_EPIRMTFSMEM_RECLAIM_HLOS, nullptr, 0,
                                        &info, sizeof(info), &returned, nullptr);
        const DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (returned >= sizeof(info)) {
            m_info = info;
        } else {
            (void)RefreshInfo();
        }
        return err;
    }

    uint64_t PhysBase() const override { return m_info.physAddr; }
    size_t Size() const override { return static_cast<size_t>(m_info.sizeBytes); }

    bool Read(size_t offset, uint8_t* dst, size_t len) const override {
        if (len == 0) return true;
        if (m_handle == INVALID_HANDLE_VALUE || !dst) return false;
        const size_t total = static_cast<size_t>(m_info.sizeBytes);
        if (offset > total || len > total - offset) return false;

        size_t done = 0;
        while (done < len) {
            const uint32_t chunk = static_cast<uint32_t>(
                std::min<size_t>(len - done, static_cast<size_t>(EPIRMTFSMEM_MAX_CHUNK_SIZE)));
            EPIRMTFSMEM_READ_REQ req{};
            req.offset = static_cast<uint32_t>(offset + done);
            req.length = chunk;
            DWORD returned = 0;
            if (!DeviceIoControl(m_handle, IOCTL_EPIRMTFSMEM_READ, &req, sizeof(req),
                                 dst + done, chunk, &returned, nullptr) ||
                returned != chunk) {
                return false;
            }
            done += chunk;
        }
        return true;
    }

    bool Write(size_t offset, const uint8_t* src, size_t len) override {
        if (len == 0) return true;
        if (m_handle == INVALID_HANDLE_VALUE || !src) return false;
        const size_t total = static_cast<size_t>(m_info.sizeBytes);
        if (offset > total || len > total - offset) return false;

        size_t done = 0;
        while (done < len) {
            const uint32_t chunk = static_cast<uint32_t>(
                std::min<size_t>(len - done, static_cast<size_t>(EPIRMTFSMEM_MAX_CHUNK_SIZE)));
            m_write_buf.resize(sizeof(EPIRMTFSMEM_WRITE_REQ) + chunk);
            EPIRMTFSMEM_WRITE_REQ hdr{};
            hdr.offset = static_cast<uint32_t>(offset + done);
            hdr.length = chunk;
            std::memcpy(m_write_buf.data(), &hdr, sizeof(hdr));
            std::memcpy(m_write_buf.data() + sizeof(hdr), src + done, chunk);
            DWORD returned = 0;
            if (!DeviceIoControl(m_handle, IOCTL_EPIRMTFSMEM_WRITE,
                                 m_write_buf.data(), static_cast<DWORD>(m_write_buf.size()),
                                 nullptr, 0, &returned, nullptr)) {
                return false;
            }
            done += chunk;
        }
        return true;
    }

private:
    HANDLE m_handle = INVALID_HANDLE_VALUE;
    EPIRMTFSMEM_INFO m_info{};
    std::vector<uint8_t> m_write_buf;
};

struct Options {
    std::filesystem::path efs_dir;
    uint32_t instance = 1;
    uint64_t shared_pa = 0;
    size_t shared_size = EPIRMTFSMEM_BUFFER_SIZE;  // 3 MiB default (matches SM7325 MPSS_EFS)
    bool has_explicit_pa = false;
    bool reset_cow = false;
    bool dry_run = false;
    bool assign_mss = false;
    bool reclaim_hlos = false;
    bool reclaim_on_exit = false;
    bool require_kernel_mem = false;
    bool dma_selftest = false;
    bool verbose = false;
    std::string stop_event_name;
    std::string ready_event_name;
};

std::filesystem::path DefaultEfsDir() {
    wchar_t buf[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    std::filesystem::path base =
        (n > 0 && n < MAX_PATH) ? std::filesystem::path(buf) : std::filesystem::path(L"C:\\ProgramData");
    const std::filesystem::path primary = base / L"EpiModem" / L"efs";
    const std::filesystem::path legacy = base / L"spacewar-modem" / L"efs";
    std::error_code ec;
    const bool primary_exists = std::filesystem::exists(primary, ec) && std::filesystem::is_directory(primary, ec);
    ec.clear();
    const bool legacy_exists = std::filesystem::exists(legacy, ec) && std::filesystem::is_directory(legacy, ec);
    if (!primary_exists && legacy_exists) {
        return legacy;
    }
    return primary;
}

bool ParseU64(const char* s, uint64_t& out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(s, &end, 0);
    if (!end || *end != '\0') return false;
    out = static_cast<uint64_t>(v);
    return true;
}

void PrintUsage() {
    std::printf(
        "epirmtfs - Stage 0 Copy-on-Write QMI RMTFS (0x0E) EFS Server for spacewar (SM7325)\n"
        "\n"
        "Usage: epirmtfs [options]\n"
        "  --efs-dir <path>      EFS root containing golden\\ and active\\ (default: %%ProgramData%%\\EpiModem\\efs, fallback: %%ProgramData%%\\spacewar-modem\\efs)\n"
        "  --instance <n>        QMI RMTFS server instance ID (default: 1)\n"
        "  --shared-pa <hex>     Override physical address (local bounce fallback; bypasses \\\\.\\EpiRmtfsMem)\n"
        "  --shared-size <hex>   Fallback shared buffer size in bytes (default: 0x300000 = 3 MiB)\n"
        "  --assign-mss          Invoke IOCTL_EPIRMTFSMEM_ASSIGN_MSS (HLOS -> HLOS|MSS_MSA RW) before serving\n"
        "  --reclaim-hlos        Invoke IOCTL_EPIRMTFSMEM_RECLAIM_HLOS on \\\\.\\EpiRmtfsMem and exit\n"
        "  --reclaim-on-exit     Invoke IOCTL_EPIRMTFSMEM_RECLAIM_HLOS when stopping (only if MPSS is stopped)\n"
        "  --require-kernel-mem  Fail if \\\\.\\EpiRmtfsMem cannot be opened (never fall back to local RAM)\n"
        "  --reset-cow           Overwrite active\\modemst1.bin & modemst2.bin from golden\\\n"
        "  --dry-run             Validate EFS CoW store and DMA buffer config without opening \\\\.\\IPC\n"
        "  --dma-selftest        With --dry-run, verify 4 KiB DMA write/readback/zero on shared buffer\n"
        "  --verbose             Log every incoming QMI RMTFS transaction\n"
        "  --help                Show this help\n"
        "\n"
        "Dual-boot safety: golden\\ and fsg/fsc are strictly read-only; raw UFS LUN 5 is never accessed.\n");
}

bool ParseArgs(int argc, char** argv, Options& opt) {
    opt.efs_dir = DefaultEfsDir();
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (std::strcmp(a, "--help") == 0 || std::strcmp(a, "-h") == 0) {
            PrintUsage();
            std::exit(0);
        } else if (std::strcmp(a, "--efs-dir") == 0 && i + 1 < argc) {
            opt.efs_dir = argv[++i];
        } else if (std::strcmp(a, "--instance") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!ParseU64(argv[++i], v) || v > 0xFFFFFFFFu) return false;
            opt.instance = static_cast<uint32_t>(v);
        } else if (std::strcmp(a, "--shared-pa") == 0 && i + 1 < argc) {
            if (!ParseU64(argv[++i], opt.shared_pa) || opt.shared_pa == 0) return false;
            opt.has_explicit_pa = true;
        } else if (std::strcmp(a, "--shared-size") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!ParseU64(argv[++i], v) || v == 0 || v > 0x10000000u) return false;
            opt.shared_size = static_cast<size_t>(v);
        } else if (std::strcmp(a, "--assign-mss") == 0) {
            opt.assign_mss = true;
        } else if (std::strcmp(a, "--reclaim-hlos") == 0) {
            opt.reclaim_hlos = true;
        } else if (std::strcmp(a, "--reclaim-on-exit") == 0) {
            opt.reclaim_on_exit = true;
        } else if (std::strcmp(a, "--require-kernel-mem") == 0) {
            opt.require_kernel_mem = true;
        } else if (std::strcmp(a, "--reset-cow") == 0) {
            opt.reset_cow = true;
        } else if (std::strcmp(a, "--dry-run") == 0) {
            opt.dry_run = true;
        } else if (std::strcmp(a, "--dma-selftest") == 0) {
            opt.dma_selftest = true;
        } else if (std::strcmp(a, "--stop-event") == 0 && i + 1 < argc) {
            opt.stop_event_name = argv[++i];
        } else if (std::strcmp(a, "--ready-event") == 0 && i + 1 < argc) {
            opt.ready_event_name = argv[++i];
        } else if (std::strcmp(a, "--verbose") == 0) {
            opt.verbose = true;
        } else {
            std::fprintf(stderr, "Unknown or incomplete argument: %s\n", a);
            return false;
        }
    }
    if (opt.has_explicit_pa && (opt.require_kernel_mem || opt.assign_mss)) {
        std::fprintf(stderr, "ERROR: --shared-pa cannot be combined with --require-kernel-mem or --assign-mss.\n");
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    using namespace epi::modem;
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);

    Options opt{};
    if (!ParseArgs(argc, argv, opt)) {
        PrintUsage();
        return 2;
    }

    // Standalone reclaim utility mode: restore HLOS-only ownership on \\.\EpiRmtfsMem and exit.
    if (opt.reclaim_hlos) {
        KernelRmtfsSharedMemory kmem;
        const DWORD open_err = kmem.Open();
        if (open_err != ERROR_SUCCESS) {
            std::fprintf(stderr, "[epirmtfs] ERROR: Cannot open \\\\.\\EpiRmtfsMem (Win32 error %lu).\n",
                         static_cast<unsigned long>(open_err));
            return 4;
        }
        const DWORD rc = kmem.ReclaimHlos();
        const auto& info = kmem.Info();
        std::printf("[epirmtfs] RECLAIM_HLOS -> err=%lu PA=0x%016llx size=0x%x state=%s(%u) smcStatus=0x%08x flags=0x%x\n",
                    static_cast<unsigned long>(rc), static_cast<unsigned long long>(info.physAddr),
                    info.sizeBytes, AssignStateName(info.assignState), info.assignState,
                    info.smcAssignStatus, info.reserved);
        return rc == ERROR_SUCCESS ? 0 : 4;
    }

    std::printf("[epirmtfs] EFS root: %s\n", opt.efs_dir.string().c_str());
    rmtfs::CowFileStore store(opt.efs_dir);
    std::string init_err;
    if (!store.Initialize(opt.reset_cow, init_err)) {
        std::fprintf(stderr, "[epirmtfs] ERROR: %s\n", init_err.c_str());
        std::fprintf(stderr, "[epirmtfs] Hint: place read-only EFS snapshots (modemst1.bin, modemst2.bin, fsg.bin, fsc.bin) in %s\\golden\\\n",
                     opt.efs_dir.string().c_str());
        return 1;
    }

    const rmtfs::PartitionId all_parts[4] = {rmtfs::PartitionId::ModemSt1, rmtfs::PartitionId::ModemSt2,
                                             rmtfs::PartitionId::Fsg, rmtfs::PartitionId::Fsc};
    size_t present_count = 0;
    for (auto p : all_parts) {
        if (store.HasPartition(p)) {
            ++present_count;
            std::printf("[epirmtfs]   %-9s %-8s %10llu bytes -> %s\n", rmtfs::PartitionName(p),
                        rmtfs::IsReadOnlyPartition(p) ? "[RO]" : "[CoW-RW]",
                        static_cast<unsigned long long>(store.Size(p)), store.BackingPath(p).string().c_str());
        } else {
            std::printf("[epirmtfs]   %-9s [MISSING]\n", rmtfs::PartitionName(p));
        }
    }
    if (present_count == 0) {
        std::fprintf(stderr, "[epirmtfs] ERROR: No EFS snapshot files found in golden\\.\n");
        return 1;
    }

    // Resolve shared-memory backend:
    //   1. \\.\EpiRmtfsMem (real 3 MiB < 4 GiB contiguous DMA buffer via IOCTL_EPIRMTFSMEM_READ/WRITE)
    //   2. LocalSharedMemory fallback (for --dry-run, --shared-pa, or host testing without driver)
    std::unique_ptr<KernelRmtfsSharedMemory> kernel_shm;
    std::unique_ptr<rmtfs::LocalSharedMemory> local_shm;
    rmtfs::ISharedMemory* active_shm = nullptr;

    if (!opt.has_explicit_pa) {
        auto km = std::make_unique<KernelRmtfsSharedMemory>();
        const DWORD open_err = km->Open();
        if (open_err == ERROR_SUCCESS) {
            const auto& info = km->Info();
            std::printf("[epirmtfs] Shared buffer: \\\\.\\EpiRmtfsMem PA=0x%016llx size=0x%x state=%s(%u) smcStatus=0x%08x flags=0x%x\n",
                        static_cast<unsigned long long>(info.physAddr), info.sizeBytes,
                        AssignStateName(info.assignState), info.assignState,
                        info.smcAssignStatus, info.reserved);
            if (opt.assign_mss) {
                const DWORD assign_err = km->AssignMss();
                const auto& after = km->Info();
                std::printf("[epirmtfs] ASSIGN_MSS -> err=%lu state=%s(%u) smcStatus=0x%08x flags=0x%x\n",
                            static_cast<unsigned long>(assign_err), AssignStateName(after.assignState),
                            after.assignState, after.smcAssignStatus, after.reserved);
                if (assign_err != ERROR_SUCCESS) {
                    std::fprintf(stderr, "[epirmtfs] ERROR: IOCTL_EPIRMTFSMEM_ASSIGN_MSS failed (Win32 error %lu, smcStatus=0x%08x).\n",
                                 static_cast<unsigned long>(assign_err), after.smcAssignStatus);
                    return 4;
                }
            }
            kernel_shm = std::move(km);
            active_shm = kernel_shm.get();
        } else if (opt.require_kernel_mem || opt.assign_mss) {
            std::fprintf(stderr,
                         "[epirmtfs] ERROR: \\\\.\\EpiRmtfsMem required but failed to open (Win32 error %lu). "
                         "Install/start EpiRmtfsMem.sys and run elevated.\n",
                         static_cast<unsigned long>(open_err));
            return 4;
        } else {
            const uint64_t fallback_pa = 0xA0800000ULL;
            local_shm = std::make_unique<rmtfs::LocalSharedMemory>(fallback_pa, opt.shared_size);
            active_shm = local_shm.get();
            std::printf("[epirmtfs] Shared buffer: PA=0x%016llx size=0x%zx (local-fallback; \\\\.\\EpiRmtfsMem open err=%lu)\n",
                        static_cast<unsigned long long>(fallback_pa), opt.shared_size,
                        static_cast<unsigned long>(open_err));
        }
    } else {
        local_shm = std::make_unique<rmtfs::LocalSharedMemory>(opt.shared_pa, opt.shared_size);
        active_shm = local_shm.get();
        std::printf("[epirmtfs] Shared buffer: PA=0x%016llx size=0x%zx (explicit-pa local bounce buffer)\n",
                    static_cast<unsigned long long>(opt.shared_pa), opt.shared_size);
    }

    rmtfs::RmtfsServer server(store, *active_shm, [verbose = opt.verbose](const std::string& line) {
        if (verbose) std::printf("[epirmtfs] %s\n", line.c_str());
    });

    if (opt.dry_run) {
        if (opt.dma_selftest) {
            std::vector<uint8_t> pat(4096);
            for (size_t i = 0; i < pat.size(); ++i) pat[i] = static_cast<uint8_t>((i * 37u + 0x5Au) & 0xFFu);
            std::vector<uint8_t> got(4096, 0);
            std::vector<uint8_t> zeros(4096, 0);
            if (!active_shm->Write(0, pat.data(), pat.size()) ||
                !active_shm->Read(0, got.data(), got.size()) ||
                got != pat ||
                !active_shm->Write(0, zeros.data(), zeros.size())) {
                std::fprintf(stderr, "[epirmtfs] ERROR: DMA 4 KiB write/readback self-test FAILED.\n");
                return 5;
            }
            std::printf("[epirmtfs] DMA 4 KiB write/readback/zero self-test PASSED.\n");
        }
        std::printf("[epirmtfs] Dry-run validation complete. Ready to serve QMI RMTFS (0x%04X, inst=%u) on \\\\.\\IPC.\n",
                    qmi::svc::kRmtfs, opt.instance);
        return 0;
    }

    ipcr::IpcrWinPort port;
    const DWORD open_err = port.Open();
    if (open_err != ERROR_SUCCESS) {
        std::fprintf(stderr, "[epirmtfs] ERROR: Failed to open \\\\.\\IPC (Win32 error %lu). Is qcipcrouter7325.sys running and token elevated?\n",
                     static_cast<unsigned long>(open_err));
        return 3;
    }

    if (port.RegisterServer(qmi::svc::kRmtfs, opt.instance) != ipcr::TransportStatus::Ok) {
        std::fprintf(stderr, "[epirmtfs] ERROR: RegisterServer(RMTFS 0x%04X, inst=%u) failed (Win32 error %lu).\n",
                     qmi::svc::kRmtfs, opt.instance, static_cast<unsigned long>(port.LastWin32Error()));
        return 3;
    }

    if (!opt.stop_event_name.empty()) {
        g_stop_event = CreateEventA(nullptr, TRUE, FALSE, opt.stop_event_name.c_str());
    } else {
        g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    if (!opt.ready_event_name.empty()) {
        HANDLE hr = OpenEventA(EVENT_MODIFY_STATE, FALSE, opt.ready_event_name.c_str());
        if (hr) {
            SetEvent(hr);
            CloseHandle(hr);
        }
    }

    std::printf("[epirmtfs] Listening on \\\\.\\IPC as QMI RMTFS (0x%04X, inst=%u). Press Ctrl+C to stop.\n",
                qmi::svc::kRmtfs, opt.instance);
    std::fflush(stdout);

    const DWORD loop_err = port.RunServerLoop(
        [&server, verbose = opt.verbose](const ipcr::RouterAddress& from, qmi::ByteSpan req,
                                         std::vector<uint8_t>& resp) -> bool {
            if (verbose) {
                qmi::Header h{};
                if (qmi::DecodeHeader(req, h)) {
                    std::printf("[epirmtfs] RX from node=%u port=%u flags=0x%02X txn=%u msg=0x%04X len=%u\n",
                                from.node, from.port, h.flags, h.txn_id, h.msg_id, h.tlv_len);
                }
            }
            const bool ok = server.HandleMessage(req, resp);
            std::fflush(stdout);
            return ok;
        },
        g_stop_event);

    port.RemoveServer(qmi::svc::kRmtfs, opt.instance);
    port.Close();
    if (g_stop_event) {
        CloseHandle(g_stop_event);
        g_stop_event = nullptr;
    }

    if (opt.reclaim_on_exit && kernel_shm && kernel_shm->IsOpen()) {
        const DWORD rc = kernel_shm->ReclaimHlos();
        const auto& info = kernel_shm->Info();
        std::printf("[epirmtfs] Exit RECLAIM_HLOS -> err=%lu state=%s(%u) smcStatus=0x%08x\n",
                    static_cast<unsigned long>(rc), AssignStateName(info.assignState),
                    info.assignState, info.smcAssignStatus);
    }

    const auto& st = server.Stats();
    std::printf(
        "[epirmtfs] Stopped (status=%lu). Audit: opens=%llu closes=%llu allocs=%llu reads=%llu (%llu B) "
        "writes=%llu (%llu B) syncs=%llu rejected_ro=%llu rejected_bounds=%llu\n",
        static_cast<unsigned long>(loop_err), static_cast<unsigned long long>(st.opens),
        static_cast<unsigned long long>(st.closes), static_cast<unsigned long long>(st.allocs),
        static_cast<unsigned long long>(st.reads), static_cast<unsigned long long>(st.bytes_read),
        static_cast<unsigned long long>(st.writes), static_cast<unsigned long long>(st.bytes_written),
        static_cast<unsigned long long>(st.syncs), static_cast<unsigned long long>(st.rejected_ro_writes),
        static_cast<unsigned long long>(st.rejected_bounds));
    return loop_err == ERROR_SUCCESS ? 0 : 3;
}
