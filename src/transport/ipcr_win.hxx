// SPDX-License-Identifier: MIT
// Windows user-mode transport on Qualcomm Data IPC Router (\\.\IPC, ACPI\QCOM0A0D).
// Supports both QMI client transactions and QMI CSI server (RegisterServer / RemoveServer / event loop).
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <functional>
#include <vector>

#include "ipcr_abi.hxx"

namespace epi::modem::ipcr {

class IpcrWinPort final : public IIpcTransport {
public:
    IpcrWinPort() = default;
    IpcrWinPort(const IpcrWinPort&) = delete;
    IpcrWinPort& operator=(const IpcrWinPort&) = delete;
    ~IpcrWinPort() override { Close(); }

    // Opens \\.\IPC and creates a QRTR port. Returns Win32 error code (ERROR_SUCCESS on success).
    DWORD Open();
    void Close();
    bool IsOpen() const { return m_device != INVALID_HANDLE_VALUE && m_port_created; }

    // Optional auto-reset or manual-reset event to interrupt Receive() / RunServerLoop().
    void SetWakeEvent(HANDLE event) { m_wake_event = event; }
    DWORD LastWin32Error() const { return m_last_error; }

    // IIpcTransport implementation.
    TransportStatus FindServices(uint32_t service, uint32_t version, std::vector<RouterService>& out) override;
    TransportStatus RegisterServer(uint32_t service, uint32_t instance) override;
    TransportStatus RemoveServer(uint32_t service, uint32_t instance) override;
    TransportStatus Send(const RouterAddress& to, qmi::ByteSpan message) override;
    TransportStatus Receive(RouterAddress& from, std::vector<uint8_t>& message, uint32_t timeout_ms) override;
    uint64_t NowMs() override { return GetTickCount64(); }

    // Non-blocking drain of one control event (0x122000), if available.
    DWORD ReadControlEvent(ControlEventRaw& out);

    // Runs a QMI CSI server dispatch loop until wake_event is signaled or a fatal transport error occurs.
    // `handler(from, request, response)` returns true to send `response` back to `from`.
    using RequestHandler =
        std::function<bool(const RouterAddress& from, qmi::ByteSpan request, std::vector<uint8_t>& response)>;
    DWORD RunServerLoop(const RequestHandler& handler, HANDLE stop_event, uint32_t poll_ms = 500);

private:
    DWORD Control(DWORD code, void* in, DWORD in_size, void* out, DWORD out_size, DWORD& returned);
    DWORD Finish(BOOL started, OVERLAPPED& ov, DWORD& returned, DWORD timeout_ms);

    HANDLE m_device = INVALID_HANDLE_VALUE;
    HANDLE m_io_event = nullptr;
    HANDLE m_wait_event = nullptr;
    HANDLE m_wake_event = nullptr;  // not owned
    OVERLAPPED m_wait_ov = {};
    bool m_waiting = false;
    bool m_port_created = false;
    bool m_server_registered = false;
    ServerSpec m_registered_server{};
    DWORD m_last_error = ERROR_SUCCESS;
};

}  // namespace epi::modem::ipcr
