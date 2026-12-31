// SPDX-License-Identifier: MIT
// epimodemd.exe — Native Windows Service (SpacewarModem) for Nothing Phone (1) (SM7325)
// Brings up and supervises the independent OSS cellular modem stack in strict safety order:
//   1. Ensure AMSS (ACPI\QCOM0A1C\2&DABA3FF&0) ConfigFlags=1 before starting.
//   2. Wait for \\.\EpiIpa, load IPA v4.11 firmware (PAS 15), start GSI EE0 rings, and verify
//      via IOCTL_EPIIPA_DIAG that fwState == EPIIPA_FW_AUTHENTICATED && DATA_PATH_ACTIVE.
//   3. Launch CoW epirmtfs.exe and epiipaqmi.exe with CREATE_SUSPENDED -> AssignProcessToJobObject
//      -> ResumeThread, and wait on real named readiness events before touching AMSS.
//   4. Check existing AMSS DevNode state; enable if not running and IMMEDIATELY re-arm & verify
//      ConfigFlags=1 in HKLM so early boot ALWAYS remains safe.
//   5. Poll epimodemprobe info (real QMI exit code) -> bring RF ONLINE -> ensure WwanSvc running.
//   6. On STOP/SHUTDOWN, disable AMSS, verify ConfigFlags=1, signal named IPC stop events
//      (interruptible, zero GenerateConsoleCtrlEvent), wait cleanly, and close Job Object.
//
// Inbox DLLs only: kernel32.dll, advapi32.dll, cfgmgr32.dll.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <cfgmgr32.h>

#include <share.h>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "../common/epiipa_ioctl.h"

namespace {

constexpr wchar_t kServiceName[] = L"SpacewarModem";
constexpr wchar_t kServiceDisplayName[] = L"Spacewar OSS Cellular Modem Service";
constexpr wchar_t kServiceDesc[] =
    L"Brings up and supervises EpiIpa, CoW epirmtfs, epiipaqmi, and safe runtime AMSS activation on SM7325.";
constexpr wchar_t kAmssInstanceId[] = L"ACPI\\QCOM0A1C\\2&DABA3FF&0";
constexpr wchar_t kAmssRegSubkey[] = L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\QCOM0A1C\\2&DABA3FF&0";

constexpr wchar_t kRmtfsReadyEvt[]  = L"Global\\SpacewarModem_RmtfsReady";
constexpr wchar_t kRmtfsStopEvt[]   = L"Global\\SpacewarModem_RmtfsStop";
constexpr wchar_t kIpaQmiReadyEvt[] = L"Global\\SpacewarModem_IpaQmiReady";
constexpr wchar_t kIpaQmiStopEvt[]  = L"Global\\SpacewarModem_IpaQmiStop";
constexpr wchar_t kImsdStopEvt[]    = L"Global\\SpacewarModem_ImsdStop";

SERVICE_STATUS_HANDLE g_svc_handle = nullptr;
SERVICE_STATUS g_svc_status = {};
HANDLE g_stop_event = nullptr;
HANDLE g_job = nullptr;
FILE* g_log = nullptr;
CRITICAL_SECTION g_log_cs;
bool g_console_mode = false;
std::wstring g_exe_dir;
std::wstring g_data_dir;

void LogMsg(const char* fmt, ...) {
    EnterCriticalSection(&g_log_cs);
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    char line[1152];
    std::snprintf(line, sizeof(line), "[%04u-%02u-%02u %02u:%02u:%02u] %s\r\n",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, msg);
    if (g_log) {
        std::fputs(line, g_log);
        std::fflush(g_log);
    }
    if (g_console_mode) {
        std::fputs(line, stdout);
        std::fflush(stdout);
    }
    LeaveCriticalSection(&g_log_cs);
}

void ReportServiceStatus(DWORD state, DWORD exit_code = NO_ERROR, DWORD wait_hint = 0) {
    if (g_console_mode || !g_svc_handle) return;
    static DWORD checkpoint = 1;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = exit_code;
    g_svc_status.dwWaitHint = wait_hint;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        g_svc_status.dwControlsAccepted = 0;
        g_svc_status.dwCheckPoint = checkpoint++;
    } else {
        g_svc_status.dwControlsAccepted = (state == SERVICE_RUNNING)
                                              ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                                              : 0;
        g_svc_status.dwCheckPoint = 0;
    }
    SetServiceStatus(g_svc_handle, &g_svc_status);
}

bool IsStopping() {
    return g_stop_event && WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0;
}

bool SleepInterruptible(DWORD ms) {
    if (!g_stop_event) {
        Sleep(ms);
        return false;
    }
    return WaitForSingleObject(g_stop_event, ms) == WAIT_OBJECT_0;
}

std::wstring GetExeDirectory() {
    wchar_t buf[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"C:\\Program Files\\EpiModem";
    std::wstring path(buf, n);
    size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : path.substr(0, pos);
}

bool FileExistsW(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool DirExistsW(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring GetProgramDataDir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring base(buf, n);
        while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) base.pop_back();
        if (!base.empty()) return base;
    }
    return L"C:\\ProgramData";
}

std::wstring ResolveDataDir() {
    const std::wstring pd = GetProgramDataDir();
    const std::wstring primary_dir = pd + L"\\EpiModem";
    const std::wstring legacy_dir = pd + L"\\spacewar-modem";
    if (!DirExistsW(primary_dir + L"\\efs") && DirExistsW(legacy_dir + L"\\efs")) {
        return legacy_dir;
    }
    CreateDirectoryW(primary_dir.c_str(), nullptr);
    return primary_dir;
}

// Re-arm AMSS ConfigFlags = 1 in HKLM (setting bit 0 CONFIGFLAG_DISABLED, preserving other bits)
// and flush/verify read-back so early boot NEVER auto-starts AMSS before EpiIpa + epirmtfs.
bool ArmAmssBootDisabled() {
    HKEY hkey = nullptr;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kAmssRegSubkey, 0, KEY_READ | KEY_WRITE, &hkey);
    if (rc != ERROR_SUCCESS) {
        LogMsg("ERROR: RegOpenKeyEx(AMSS) failed rc=%ld", rc);
        return false;
    }
    DWORD cur = 0u;
    DWORD sz = sizeof(cur);
    DWORD type = 0u;
    if (RegQueryValueExW(hkey, L"ConfigFlags", nullptr, &type, reinterpret_cast<BYTE*>(&cur), &sz) != ERROR_SUCCESS ||
        type != REG_DWORD) {
        cur = 0u;
    }
    DWORD val = cur | 1u;
    rc = RegSetValueExW(hkey, L"ConfigFlags", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&val), sizeof(val));
    LONG flush_rc = (rc == ERROR_SUCCESS) ? RegFlushKey(hkey) : rc;
    DWORD read_back = 0u;
    sz = sizeof(read_back);
    type = 0u;
    LONG rc2 = RegQueryValueExW(hkey, L"ConfigFlags", nullptr, &type, reinterpret_cast<BYTE*>(&read_back), &sz);
    RegCloseKey(hkey);
    if (rc != ERROR_SUCCESS || flush_rc != ERROR_SUCCESS || rc2 != ERROR_SUCCESS ||
        type != REG_DWORD || (read_back & 1u) == 0u) {
        LogMsg("ERROR: Failed to flush/verify AMSS ConfigFlags|=1 (set=%ld flush=%ld query=%ld val=0x%lX)",
               rc, flush_rc, rc2, read_back);
        return false;
    }
    return true;
}

bool WaitForAmssQuiesced(DEVINST devinst, DWORD max_wait_ms) {
    const ULONGLONG deadline = GetTickCount64() + max_wait_ms;
    for (;;) {
        ULONG st = 0u, prob = 0u;
        CONFIGRET cr = CM_Get_DevNode_Status(&st, &prob, devinst, 0);
        if (cr == CR_NO_SUCH_DEVINST || (cr == CR_SUCCESS && (st & DN_STARTED) == 0u)) {
            LogMsg("AMSS verified QUIESCED (cr=0x%08lX st=0x%lX prob=%lu)",
                   static_cast<unsigned long>(cr), st, prob);
            return true;
        }
        if (GetTickCount64() >= deadline) {
            LogMsg("ERROR: Timed out waiting for AMSS quiescence (cr=0x%08lX st=0x%lX prob=%lu)",
                   static_cast<unsigned long>(cr), st, prob);
            return false;
        }
        Sleep(100);
    }
}

bool SetAmssDeviceEnabled(bool enable) {
    DEVINST devinst = 0;
    CONFIGRET cr = CM_Locate_DevNodeW(&devinst, const_cast<DEVINSTID_W>(kAmssInstanceId),
                                      CM_LOCATE_DEVNODE_PHANTOM);
    if (cr != CR_SUCCESS) {
        LogMsg("ERROR: CM_Locate_DevNodeW(AMSS) failed cr=0x%08lX", static_cast<unsigned long>(cr));
        (void)ArmAmssBootDisabled();
        return false;
    }

    ULONG st = 0u, prob = 0u;
    const bool got_st = (CM_Get_DevNode_Status(&st, &prob, devinst, 0) == CR_SUCCESS);
    const bool is_started = got_st && ((st & DN_STARTED) != 0u) && (prob == 0u);

    if (enable) {
        if (is_started) {
            LogMsg("AMSS is already STARTED (st=0x%lX prob=%lu); verifying ConfigFlags=1 re-arm", st, prob);
            if (!ArmAmssBootDisabled()) {
                LogMsg("ERROR: ConfigFlags=1 re-arm failed on running AMSS; persistently disabling AMSS!");
                (void)CM_Disable_DevNode(devinst, CM_DISABLE_UI_NOT_OK | CM_DISABLE_PERSIST);
                (void)WaitForAmssQuiesced(devinst, 10000);
                (void)ArmAmssBootDisabled();
                return false;
            }
            return true;
        }

        cr = CM_Enable_DevNode(devinst, 0);
        LogMsg("AMSS ENABLE via CfgMgr32: cr=0x%08lX", static_cast<unsigned long>(cr));
        const bool armed = ArmAmssBootDisabled();
        LogMsg("AMSS ConfigFlags=1 re-arm: %s", armed ? "OK" : "FAILED");
        if (!armed) {
            LogMsg("ERROR: ConfigFlags=1 re-arm failed after AMSS enable; persistently disabling AMSS!");
            (void)CM_Disable_DevNode(devinst, CM_DISABLE_UI_NOT_OK | CM_DISABLE_PERSIST);
            (void)WaitForAmssQuiesced(devinst, 10000);
            (void)ArmAmssBootDisabled();
            return false;
        }
        return (cr == CR_SUCCESS);
    }

    // enable == false: persistently disable, verify quiescence (DN_STARTED == 0), and verify ConfigFlags=1
    if (!got_st || (st & DN_STARTED) != 0u || prob != CM_PROB_DISABLED) {
        cr = CM_Disable_DevNode(devinst, CM_DISABLE_UI_NOT_OK | CM_DISABLE_PERSIST);
        LogMsg("AMSS DISABLE (PERSIST) via CfgMgr32: cr=0x%08lX", static_cast<unsigned long>(cr));
    } else {
        cr = CR_SUCCESS;
        LogMsg("AMSS is already DISABLED (st=0x%lX prob=%lu)", st, prob);
    }

    const bool quiesced = WaitForAmssQuiesced(devinst, 10000);
    const bool armed = ArmAmssBootDisabled();
    LogMsg("AMSS disable summary: cr=0x%08lX quiesced=%d armed=%d",
           static_cast<unsigned long>(cr), quiesced ? 1 : 0, armed ? 1 : 0);
    return (cr == CR_SUCCESS) && quiesced && armed;
}

struct ChildProc {
    std::wstring name;
    std::wstring cmdline;
    std::wstring log_path;
    HANDLE ready_event = nullptr;
    HANDLE stop_event = nullptr;
    HANDLE process = nullptr;
    DWORD pid = 0;
};

void CloseChildHandle(ChildProc& c) {
    if (c.process) {
        CloseHandle(c.process);
        c.process = nullptr;
    }
    c.pid = 0;
}

bool IsChildRunning(ChildProc& c) {
    if (!c.process) return false;
    DWORD rc = WaitForSingleObject(c.process, 0);
    if (rc == WAIT_TIMEOUT) return true;
    DWORD code = 0;
    GetExitCodeProcess(c.process, &code);
    LogMsg("Child %ls (pid=%lu) exited with code=%lu", c.name.c_str(), c.pid, code);
    CloseChildHandle(c);
    return false;
}

bool StartChild(ChildProc& c) {
    CloseChildHandle(c);
    if (c.ready_event) ResetEvent(c.ready_event);
    if (c.stop_event) ResetEvent(c.stop_event);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hlog = CreateFileW(c.log_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    if (hlog != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = INVALID_HANDLE_VALUE;
        si.hStdOutput = hlog;
        si.hStdError = hlog;
    }

    std::wstring mutable_cmd = c.cmdline;
    PROCESS_INFORMATION pi{};
    // CREATE_SUSPENDED ensures the child is strictly inside g_job BEFORE executing a single instruction!
    const DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
    BOOL ok = CreateProcessW(nullptr, &mutable_cmd[0], nullptr, nullptr,
                             (hlog != INVALID_HANDLE_VALUE) ? TRUE : FALSE,
                             flags, nullptr, g_data_dir.c_str(), &si, &pi);
    if (hlog != INVALID_HANDLE_VALUE) CloseHandle(hlog);
    if (!ok) {
        LogMsg("ERROR: CreateProcess(%ls) failed err=%lu", c.name.c_str(), GetLastError());
        return false;
    }
    if (!g_job || !AssignProcessToJobObject(g_job, pi.hProcess)) {
        LogMsg("ERROR: AssignProcessToJobObject(%ls) failed err=%lu — terminating child",
               c.name.c_str(), GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return false;
    }
    if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
        LogMsg("ERROR: ResumeThread(%ls) failed err=%lu — terminating child",
               c.name.c_str(), GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return false;
    }
    CloseHandle(pi.hThread);
    c.process = pi.hProcess;
    c.pid = pi.dwProcessId;
    LogMsg("Started %ls (pid=%lu, bound to job)", c.name.c_str(), c.pid);
    return true;
}

bool WaitForChildReady(ChildProc& c, DWORD timeout_ms, bool ignore_stop_event = false) {
    if (!c.process || !c.ready_event) return false;
    HANDLE handles[3] = {c.ready_event, c.process, g_stop_event};
    const DWORD count = (!ignore_stop_event && g_stop_event) ? 3u : 2u;
    DWORD rc = WaitForMultipleObjects(count, handles, FALSE, timeout_ms);
    if (rc == WAIT_OBJECT_0) {
        LogMsg("Child %ls signaled READY", c.name.c_str());
        return IsChildRunning(c);
    }
    if (rc == WAIT_OBJECT_0 + 1) {
        (void)IsChildRunning(c);
        LogMsg("ERROR: Child %ls exited before signaling READY", c.name.c_str());
        return false;
    }
    if (rc == WAIT_OBJECT_0 + 2) {
        LogMsg("WaitForChildReady(%ls) interrupted by service stop", c.name.c_str());
        return false;
    }
    LogMsg("ERROR: Child %ls timed out (%lu ms) waiting for READY", c.name.c_str(), timeout_ms);
    return false;
}

void StopChild(ChildProc& c) {
    if (!c.process) return;
    if (c.stop_event) {
        SetEvent(c.stop_event);
    }
    if (WaitForSingleObject(c.process, 4000) == WAIT_TIMEOUT) {
        LogMsg("WARN: Child %ls (pid=%lu) did not stop on IPC event; terminating", c.name.c_str(), c.pid);
        TerminateProcess(c.process, 0);
        WaitForSingleObject(c.process, 2000);
    }
    CloseChildHandle(c);
}

bool RunToolSync(const std::wstring& cmdline, DWORD timeout_ms, DWORD& exit_code) {
    exit_code = 0xFFFFFFFFu;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    std::wstring mutable_cmd = cmdline;
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(nullptr, &mutable_cmd[0], nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, g_data_dir.c_str(), &si, &pi);
    if (!ok) {
        LogMsg("ERROR: RunToolSync failed err=%lu cmd=%ls", GetLastError(), cmdline.c_str());
        return false;
    }
    if (!g_job || !AssignProcessToJobObject(g_job, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return false;
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    HANDLE handles[2] = {pi.hProcess, g_stop_event};
    const DWORD count = g_stop_event ? 2u : 1u;
    DWORD waited = WaitForMultipleObjects(count, handles, FALSE, timeout_ms);
    if (waited != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hProcess);
        LogMsg("WARN: Tool %s: %ls",
               (waited == WAIT_OBJECT_0 + 1) ? "interrupted by stop" : "timed out", cmdline.c_str());
        return false;
    }
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    return true;
}

bool QueryEpiIpaDiag(EPIIPA_DIAG_INFO& out) {
    memset(&out, 0, sizeof(out));
    HANDLE h = CreateFileW(L"\\\\.\\EpiIpa", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_EPIIPA_GET_DIAG, nullptr, 0, &out, sizeof(out), &ret, nullptr);
    CloseHandle(h);
    return ok && ret >= sizeof(out) && out.abiVersion == EPIIPA_ABI_VERSION;
}

bool WaitForEpiIpaDevice(DWORD max_wait_ms) {
    const ULONGLONG deadline = GetTickCount64() + max_wait_ms;
    while (!IsStopping()) {
        EPIIPA_DIAG_INFO d{};
        if (QueryEpiIpaDiag(d)) return true;
        if (GetTickCount64() >= deadline) break;
        if (SleepInterruptible(500)) return false;
    }
    return false;
}

bool EnsureEpiIpaReady(const std::wstring& ipa_probe) {
    EPIIPA_DIAG_INFO d{};
    if (!QueryEpiIpaDiag(d)) {
        LogMsg("ERROR: Cannot query \\\\.\\EpiIpa diagnostics");
        return false;
    }
    if (d.fw.state != EPIIPA_FW_AUTHENTICATED) {
        DWORD ec = 0;
        if (!RunToolSync(L"\"" + ipa_probe + L"\" load-fw", 15000, ec) || ec != 0) {
            LogMsg("ERROR: epiipaprobe load-fw failed (ec=%lu)", ec);
            return false;
        }
        LogMsg("epiipaprobe load-fw exit=0");
    } else {
        LogMsg("EpiIpa firmware already AUTHENTICATED");
    }

    if (!QueryEpiIpaDiag(d) || d.fw.state != EPIIPA_FW_AUTHENTICATED) {
        LogMsg("ERROR: EpiIpa fwState=%u (expected AUTHENTICATED=%u)", d.fw.state, EPIIPA_FW_AUTHENTICATED);
        return false;
    }

    if ((d.flags & EPIIPA_FLAG_DATA_PATH_ACTIVE) == 0u) {
        DWORD ec = 0;
        if (!RunToolSync(L"\"" + ipa_probe + L"\" start", 15000, ec) || ec != 0) {
            LogMsg("ERROR: epiipaprobe start failed (ec=%lu)", ec);
            return false;
        }
        LogMsg("epiipaprobe start exit=0");
    } else {
        LogMsg("EpiIpa data path already ACTIVE");
    }

    if (!QueryEpiIpaDiag(d) || d.fw.state != EPIIPA_FW_AUTHENTICATED ||
        (d.flags & EPIIPA_FLAG_DATA_PATH_ACTIVE) == 0u) {
        LogMsg("ERROR: EpiIpa post-start verify failed (fwState=%u flags=0x%08X)", d.fw.state, d.flags);
        return false;
    }
    LogMsg("EpiIpa verified READY (fwState=AUTHENTICATED, DATA_PATH_ACTIVE=1)");
    return true;
}

void RefreshWwanSvc() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, L"WwanSvc", SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START);
    if (svc) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st)) {
            if (st.dwCurrentState == SERVICE_RUNNING) {
                LogMsg("Restarting WwanSvc so Windows Cellular refreshes post-AMSS state...");
                if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
                    const ULONGLONG deadline = GetTickCount64() + 10000;
                    while (GetTickCount64() < deadline && !IsStopping()) {
                        if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
                        Sleep(250);
                    }
                }
            }
            if (!IsStopping() && QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) {
                if (StartServiceW(svc, 0, nullptr)) {
                    LogMsg("Started WwanSvc");
                } else {
                    LogMsg("WARN: StartService(WwanSvc) failed err=%lu", GetLastError());
                }
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

void RunModemSupervisor() {
    g_exe_dir = GetExeDirectory();
    g_data_dir = ResolveDataDir();
    std::wstring log_path = g_data_dir + L"\\epimodemd.log";
    g_log = _wfsopen(log_path.c_str(), L"wb", _SH_DENYNO);

    LogMsg("epimodemd starting (exe_dir=%ls, data_dir=%ls)", g_exe_dir.c_str(), g_data_dir.c_str());

    g_job = CreateJobObjectW(nullptr, nullptr);
    if (!g_job) {
        LogMsg("ERROR: CreateJobObjectW failed (%lu)", GetLastError());
        ReportServiceStatus(SERVICE_STOPPED, GetLastError());
        if (g_log) { std::fclose(g_log); g_log = nullptr; }
        return;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(g_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        LogMsg("ERROR: SetInformationJobObject failed (%lu)", GetLastError());
        CloseHandle(g_job);
        g_job = nullptr;
        ReportServiceStatus(SERVICE_STOPPED, GetLastError());
        if (g_log) { std::fclose(g_log); g_log = nullptr; }
        return;
    }

    // Step 0: Verify AMSS ConfigFlags=1 is flushed & readable before anything else
    if (!ArmAmssBootDisabled()) {
        LogMsg("ERROR: Aborting startup because AMSS ConfigFlags=1 could not be verified");
        CloseHandle(g_job);
        g_job = nullptr;
        ReportServiceStatus(SERVICE_STOPPED, ERROR_REGISTRY_IO_FAILED);
        if (g_log) { std::fclose(g_log); g_log = nullptr; }
        return;
    }

    const std::wstring ipa_probe = g_exe_dir + L"\\epiipaprobe.exe";
    const std::wstring rmtfs_exe = g_exe_dir + L"\\epirmtfs.exe";
    const std::wstring ipaqmi_exe = g_exe_dir + L"\\epiipaqmi.exe";
    const std::wstring imsd_exe = g_exe_dir + L"\\epiimsd.exe";
    const std::wstring modem_probe = g_exe_dir + L"\\epimodemprobe.exe";
    const std::wstring efs_dir = g_data_dir + L"\\efs";

    if (!FileExistsW(ipa_probe) || !FileExistsW(rmtfs_exe) || !FileExistsW(ipaqmi_exe)) {
        LogMsg("ERROR: Missing required binaries in %ls", g_exe_dir.c_str());
        CloseHandle(g_job);
        g_job = nullptr;
        ReportServiceStatus(SERVICE_STOPPED, ERROR_FILE_NOT_FOUND);
        if (g_log) { std::fclose(g_log); g_log = nullptr; }
        return;
    }

    ChildProc rmtfs{};
    rmtfs.name = L"epirmtfs";
    rmtfs.ready_event = CreateEventW(nullptr, TRUE, FALSE, kRmtfsReadyEvt);
    rmtfs.stop_event  = CreateEventW(nullptr, TRUE, FALSE, kRmtfsStopEvt);
    rmtfs.cmdline = L"\"" + rmtfs_exe + L"\" --efs-dir \"" + efs_dir +
                    L"\" --require-kernel-mem --assign-mss --ready-event \"" + kRmtfsReadyEvt +
                    L"\" --stop-event \"" + kRmtfsStopEvt + L"\"";
    rmtfs.log_path = g_data_dir + L"\\epirmtfs.log";

    ChildProc ipaqmi{};
    ipaqmi.name = L"epiipaqmi";
    ipaqmi.ready_event = CreateEventW(nullptr, TRUE, FALSE, kIpaQmiReadyEvt);
    ipaqmi.stop_event  = CreateEventW(nullptr, TRUE, FALSE, kIpaQmiStopEvt);
    ipaqmi.cmdline = L"\"" + ipaqmi_exe + L"\" --ready-event \"" + kIpaQmiReadyEvt +
                     L"\" --stop-event \"" + kIpaQmiStopEvt + L"\"";
    ipaqmi.log_path = g_data_dir + L"\\epiipaqmi.log";

    ChildProc imsd{};
    const bool has_imsd = FileExistsW(imsd_exe);
    if (has_imsd) {
        imsd.name = L"epiimsd";
        imsd.stop_event = CreateEventW(nullptr, TRUE, FALSE, kImsdStopEvt);
        imsd.cmdline = L"\"" + imsd_exe + L"\" --sub 0 --stop-event \"" + kImsdStopEvt + L"\"";
        imsd.log_path = g_data_dir + L"\\epiimsd.log";
    }

    // Report RUNNING early so Windows boot does not stall waiting on modem RF attach.
    ReportServiceStatus(SERVICE_RUNNING);

    // Step 1: Wait for \\.\EpiIpa, authenticate FW & verify DATA_PATH_ACTIVE
    bool ipa_ready = false;
    bool children_ready = false;
    DWORD service_exit_code = NO_ERROR;
    LogMsg("Step 1: Waiting for \\\\.\\EpiIpa...");
    if (!WaitForEpiIpaDevice(30000)) {
        LogMsg("ERROR: \\\\.\\EpiIpa not available within 30s");
    } else {
        ipa_ready = EnsureEpiIpaReady(ipa_probe);
    }

    if (IsStopping()) goto shutdown;
    if (!ipa_ready) {
        LogMsg("ERROR: Refusing to start AMSS because EpiIpa is not READY!");
        goto shutdown;
    }

    // Step 2: Launch CoW epirmtfs.exe and epiipaqmi.exe and wait for REAL QMI server readiness
    LogMsg("Step 2: Starting epirmtfs (CoW) and epiipaqmi...");
    if (StartChild(rmtfs) && StartChild(ipaqmi)) {
        children_ready = WaitForChildReady(rmtfs, 15000) && WaitForChildReady(ipaqmi, 15000);
    }

    if (IsStopping()) goto shutdown_children;

    // Step 3: Enable AMSS ONLY when IPA + epirmtfs + epiipaqmi are all verified READY,
    // and IMMEDIATELY re-arm ConfigFlags=1 (aborting & disabling AMSS on any failure)!
    if (ipa_ready && children_ready && IsChildRunning(rmtfs) && IsChildRunning(ipaqmi)) {
        LogMsg("Step 3: All prerequisites READY — enabling AMSS runtime & immediately re-arming ConfigFlags=1...");
        if (!SetAmssDeviceEnabled(true)) {
            LogMsg("ERROR: Failed to enable AMSS or re-arm ConfigFlags=1; tearing down!");
            service_exit_code = ERROR_GEN_FAILURE;
            goto shutdown_children;
        }
    } else {
        LogMsg("ERROR: Refusing to enable AMSS because epirmtfs/epiipaqmi did not become READY!");
        service_exit_code = ERROR_NOT_READY;
        goto shutdown_children;
    }

    // Step 4: Wait for MPSS QMI readiness (verified exit==0) & bring RF ONLINE
    if (FileExistsW(modem_probe) && !IsStopping()) {
        LogMsg("Step 4: Waiting for MPSS QMI readiness...");
        bool mpss_ready = false;
        for (int attempt = 0; attempt < 20 && !IsStopping(); ++attempt) {
            if (SleepInterruptible(2000)) break;
            DWORD ec = 0;
            if (RunToolSync(L"\"" + modem_probe + L"\" info", 6000, ec) && ec == 0) {
                LogMsg("MPSS QMI verified READY on attempt %d", attempt + 1);
                mpss_ready = true;
                break;
            }
        }
        if (mpss_ready && !IsStopping()) {
            DWORD ec = 0;
            if (RunToolSync(L"\"" + modem_probe + L"\" online", 10000, ec)) {
                LogMsg("epimodemprobe online exit=%lu", ec);
            }
            if (has_imsd && !IsStopping()) {
                LogMsg("Starting optional epiimsd (IMSDCM 0x0302 + IMSA/VOICE)...");
                (void)StartChild(imsd);
            }
            RefreshWwanSvc();
        }
    }

    // Step 5: Supervisor loop (auto-respawn with verified readiness + mandatory ConfigFlags=1)
    LogMsg("Step 5: Entering supervisor loop.");
    while (!SleepInterruptible(5000)) {
        if (!IsChildRunning(rmtfs)) {
            LogMsg("Respawning epirmtfs...");
            if (!StartChild(rmtfs) || !WaitForChildReady(rmtfs, 10000)) {
                LogMsg("ERROR: epirmtfs respawn failed readiness; shutting down AMSS!");
                service_exit_code = ERROR_PROCESS_ABORTED;
                break;
            }
        }
        if (!IsChildRunning(ipaqmi)) {
            LogMsg("Respawning epiipaqmi...");
            if (!StartChild(ipaqmi) || !WaitForChildReady(ipaqmi, 10000)) {
                LogMsg("ERROR: epiipaqmi respawn failed readiness; shutting down AMSS!");
                service_exit_code = ERROR_PROCESS_ABORTED;
                break;
            }
        }
        if (has_imsd && !IsChildRunning(imsd)) {
            LogMsg("Respawning optional epiimsd...");
            (void)StartChild(imsd);
        }
        if (!ArmAmssBootDisabled()) {
            LogMsg("ERROR: AMSS ConfigFlags=1 re-arm failed in supervisor loop; shutting down AMSS!");
            service_exit_code = ERROR_REGISTRY_IO_FAILED;
            break;
        }
    }

shutdown_children:
    LogMsg("Shutting down: persistently disabling AMSS and verifying quiescence before stopping children...");
    {
        bool amss_quiesced = false;
        for (int attempt = 1; attempt <= 3; ++attempt) {
            ReportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 15000);
            if (SetAmssDeviceEnabled(false)) {
                amss_quiesced = true;
                break;
            }
            LogMsg("WARN: AMSS disable/quiescence attempt %d/3 failed", attempt);
            Sleep(500);
        }
        if (amss_quiesced) {
            if (has_imsd) StopChild(imsd);
            StopChild(ipaqmi);
            StopChild(rmtfs);
        } else {
            // NEVER kill epirmtfs/epiipaqmi while AMSS is still active (starving MPSS of CoW EFS/QMI)!
            // Only release g_job if KILL_ON_JOB_CLOSE is VERIFIED cleared; otherwise keep supervising
            // helpers and retrying persistent AMSS disable until AMSS quiesces or detach succeeds.
            while (!amss_quiesced) {
                bool job_detached = false;
                if (!g_job) {
                    job_detached = true;
                } else {
                    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli_keep{};
                    jeli_keep.BasicLimitInformation.LimitFlags = 0;
                    if (SetInformationJobObject(g_job, JobObjectExtendedLimitInformation, &jeli_keep, sizeof(jeli_keep))) {
                        job_detached = true;
                    } else {
                        LogMsg("ERROR: SetInformationJobObject(clear KILL_ON_JOB_CLOSE) failed (%lu); "
                               "refusing to release job handle while AMSS may still run — continuing supervision",
                               GetLastError());
                    }
                }
                if (job_detached) {
                    LogMsg("CRITICAL: AMSS failed to quiesce; KILL_ON_JOB_CLOSE verified cleared so helpers stay alive.");
                    if (has_imsd) CloseChildHandle(imsd);
                    CloseChildHandle(ipaqmi);
                    CloseChildHandle(rmtfs);
                    if (service_exit_code == NO_ERROR) service_exit_code = ERROR_BUSY;
                    break;
                }
                ReportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 15000);
                if (!IsChildRunning(rmtfs)) {
                    LogMsg("Shutdown-supervision: respawning epirmtfs while AMSS still active...");
                    if (StartChild(rmtfs)) (void)WaitForChildReady(rmtfs, 10000, true);
                }
                if (!IsChildRunning(ipaqmi)) {
                    LogMsg("Shutdown-supervision: respawning epiipaqmi while AMSS still active...");
                    if (StartChild(ipaqmi)) (void)WaitForChildReady(ipaqmi, 10000, true);
                }
                Sleep(1000);
                if (SetAmssDeviceEnabled(false)) {
                    amss_quiesced = true;
                    if (has_imsd) StopChild(imsd);
                    StopChild(ipaqmi);
                    StopChild(rmtfs);
                    break;
                }
            }
        }
    }

shutdown:
    if (rmtfs.ready_event) CloseHandle(rmtfs.ready_event);
    if (rmtfs.stop_event) CloseHandle(rmtfs.stop_event);
    if (ipaqmi.ready_event) CloseHandle(ipaqmi.ready_event);
    if (ipaqmi.stop_event) CloseHandle(ipaqmi.stop_event);
    if (imsd.stop_event) CloseHandle(imsd.stop_event);
    if (!ArmAmssBootDisabled() && service_exit_code == NO_ERROR) {
        service_exit_code = ERROR_REGISTRY_IO_FAILED;
    }
    if (g_job) {
        CloseHandle(g_job);
        g_job = nullptr;
    }
    LogMsg("epimodemd stopped (exit=%lu).", service_exit_code);
    if (g_log) {
        std::fclose(g_log);
        g_log = nullptr;
    }
    ReportServiceStatus(SERVICE_STOPPED, service_exit_code);
}

DWORD WINAPI ServiceCtrlHandlerEx(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    switch (ctrl) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            ReportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 10000);
            if (g_stop_event) SetEvent(g_stop_event);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_svc_handle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceCtrlHandlerEx, nullptr);
    if (!g_svc_handle) return;

    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwServiceSpecificExitCode = 0;
    ReportServiceStatus(SERVICE_START_PENDING, NO_ERROR, 10000);

    g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    RunModemSupervisor();
    if (g_stop_event) {
        CloseHandle(g_stop_event);
        g_stop_event = nullptr;
    }
}

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrl) {
    if (ctrl == CTRL_C_EVENT || ctrl == CTRL_BREAK_EVENT || ctrl == CTRL_CLOSE_EVENT) {
        if (g_stop_event) SetEvent(g_stop_event);
        return TRUE;
    }
    return FALSE;
}

int InstallService() {
    wchar_t exe_path[MAX_PATH] = {};
    if (!GetModuleFileNameW(nullptr, exe_path, MAX_PATH)) {
        std::printf("ERROR: GetModuleFileNameW failed (%lu)\n", GetLastError());
        return 1;
    }
    std::wstring bin_path = L"\"";
    bin_path += exe_path;
    bin_path += L"\" --service";

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        std::printf("ERROR: OpenSCManagerW failed (%lu) — run as Administrator\n", GetLastError());
        return 1;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG);
    if (svc) {
        ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                             bin_path.c_str(), nullptr, nullptr, L"EpiIpa\0\0", nullptr, nullptr, kServiceDisplayName);
        std::printf("Updated existing service %ls\n", kServiceName);
    } else {
        svc = CreateServiceW(scm, kServiceName, kServiceDisplayName, SERVICE_ALL_ACCESS,
                             SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                             bin_path.c_str(), nullptr, nullptr, L"EpiIpa\0\0", nullptr, nullptr);
        if (!svc) {
            std::printf("ERROR: CreateServiceW failed (%lu)\n", GetLastError());
            CloseServiceHandle(scm);
            return 1;
        }
        std::printf("Installed service %ls (AUTO_START, LocalSystem)\n", kServiceName);
    }

    SERVICE_DESCRIPTIONW desc{};
    desc.lpDescription = const_cast<LPWSTR>(kServiceDesc);
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);

    SC_ACTION actions[3] = {
        {SC_ACTION_RESTART, 5000},
        {SC_ACTION_RESTART, 10000},
        {SC_ACTION_NONE, 0},
    };
    SERVICE_FAILURE_ACTIONSW fa{};
    fa.dwResetPeriod = 300;
    fa.cActions = 3;
    fa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

int UninstallService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        std::printf("ERROR: OpenSCManagerW failed (%lu)\n", GetLastError());
        return 1;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        std::printf("Service %ls not found (err=%lu)\n", kServiceName, GetLastError());
        CloseServiceHandle(scm);
        return 0;
    }
    SERVICE_STATUS st{};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    for (int i = 0; i < 20; ++i) {
        if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(500);
    }
    BOOL ok = DeleteService(svc);
    std::printf(ok ? "Uninstalled service %ls\n" : "ERROR: DeleteService failed (%lu)\n",
                kServiceName, GetLastError());
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok ? 0 : 1;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    InitializeCriticalSection(&g_log_cs);

    if (argc >= 2) {
        if (std::wcscmp(argv[1], L"--install") == 0) {
            return InstallService();
        }
        if (std::wcscmp(argv[1], L"--uninstall") == 0) {
            return UninstallService();
        }
        if (std::wcscmp(argv[1], L"--console") == 0) {
            g_console_mode = true;
            g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
            RunModemSupervisor();
            CloseHandle(g_stop_event);
            return 0;
        }
        if (std::wcscmp(argv[1], L"--service") != 0) {
            std::printf("Usage: epimodemd.exe [--install | --uninstall | --console | --service]\n");
            return 1;
        }
    }

    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(kServiceName), ServiceMain},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        DWORD err = GetLastError();
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            std::printf("epimodemd.exe: run as a Windows Service, or pass --install / --uninstall / --console\n");
            return 1;
        }
        return 1;
    }
    return 0;
}
