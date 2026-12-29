// SPDX-License-Identifier: MIT
#include "ipcr_win.hxx"

namespace epi::modem::ipcr {

namespace {
constexpr DWORD kIoTimeoutMs = 5000;
constexpr unsigned kBusyRetries = 50;
constexpr DWORD kBusyDelayMs = 20;
constexpr uint32_t kFindCapacity = 32;
}  // namespace

DWORD IpcrWinPort::Finish(BOOL started, OVERLAPPED& ov, DWORD& returned, DWORD timeout_ms) {
    if (!started) {
        const DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) return err;
        if (WaitForSingleObject(ov.hEvent, timeout_ms) != WAIT_OBJECT_0) {
            CancelIoEx(m_device, &ov);
        }
    }
    return GetOverlappedResult(m_device, &ov, &returned, TRUE) ? ERROR_SUCCESS : GetLastError();
}

DWORD IpcrWinPort::Control(DWORD code, void* in, DWORD in_size, void* out, DWORD out_size, DWORD& returned) {
    OVERLAPPED ov = {};
    ov.hEvent = m_io_event;
    returned = 0;
    return Finish(DeviceIoControl(m_device, code, in, in_size, out, out_size, nullptr, &ov), ov, returned,
                  kIoTimeoutMs);
}

DWORD IpcrWinPort::Open() {
    Close();
    m_io_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    m_wait_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!m_io_event || !m_wait_event) {
        m_last_error = GetLastError();
        Close();
        return m_last_error;
    }

    m_device = CreateFileW(kDevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (m_device == INVALID_HANDLE_VALUE) {
        m_last_error = GetLastError();
        Close();
        return m_last_error;
    }

    DWORD returned = 0;
    const DWORD err = Control(kIoctlCreatePort, nullptr, 0, nullptr, 0, returned);
    if (err != ERROR_SUCCESS) {
        m_last_error = err;
        Close();
        return err;
    }

    m_port_created = true;
    m_last_error = ERROR_SUCCESS;
    return ERROR_SUCCESS;
}

void IpcrWinPort::Close() {
    if (m_device != INVALID_HANDLE_VALUE) {
        DWORD returned = 0;
        if (m_waiting) {
            CancelIoEx(m_device, &m_wait_ov);
            GetOverlappedResult(m_device, &m_wait_ov, &returned, TRUE);
            m_waiting = false;
        }
        if (m_server_registered) {
            Control(kIoctlRemoveServer, &m_registered_server, sizeof(m_registered_server), nullptr, 0, returned);
            m_server_registered = false;
        }
        if (m_port_created) {
            Control(kIoctlClosePort, nullptr, 0, nullptr, 0, returned);
            m_port_created = false;
        }
        CloseHandle(m_device);
        m_device = INVALID_HANDLE_VALUE;
    }
    if (m_io_event) {
        CloseHandle(m_io_event);
        m_io_event = nullptr;
    }
    if (m_wait_event) {
        CloseHandle(m_wait_event);
        m_wait_event = nullptr;
    }
}

TransportStatus IpcrWinPort::FindServices(uint32_t service, uint32_t version, std::vector<RouterService>& out) {
    if (!IsOpen()) {
        m_last_error = ERROR_INVALID_HANDLE;
        return TransportStatus::TransportError;
    }
    FindRequest req = {service, version, 0xFFFFFFFFu, kFindCapacity};
    uint8_t reply[FindReplySize(kFindCapacity)] = {};
    DWORD returned = 0;
    const DWORD err = Control(kIoctlFindServices, &req, sizeof(req), reply, sizeof(reply), returned);
    if (err == ERROR_NOT_FOUND) {
        m_last_error = ERROR_SUCCESS;
        return TransportStatus::Ok;
    }
    if (err != ERROR_SUCCESS) {
        m_last_error = err;
        return TransportStatus::TransportError;
    }
    if (!ParseFindReply(reply, returned, kFindCapacity, out)) {
        m_last_error = ERROR_INVALID_DATA;
        return TransportStatus::TransportError;
    }
    m_last_error = ERROR_SUCCESS;
    return TransportStatus::Ok;
}

TransportStatus IpcrWinPort::RegisterServer(uint32_t service, uint32_t instance) {
    if (!IsOpen()) {
        m_last_error = ERROR_INVALID_HANDLE;
        return TransportStatus::TransportError;
    }
    ServerSpec spec = {service, instance};
    DWORD returned = 0;
    const DWORD err = Control(kIoctlRegisterServer, &spec, sizeof(spec), nullptr, 0, returned);
    m_last_error = err;
    if (err != ERROR_SUCCESS) return TransportStatus::TransportError;
    m_server_registered = true;
    m_registered_server = spec;
    return TransportStatus::Ok;
}

TransportStatus IpcrWinPort::RemoveServer(uint32_t service, uint32_t instance) {
    if (!IsOpen()) {
        m_last_error = ERROR_INVALID_HANDLE;
        return TransportStatus::TransportError;
    }
    ServerSpec spec = {service, instance};
    DWORD returned = 0;
    const DWORD err = Control(kIoctlRemoveServer, &spec, sizeof(spec), nullptr, 0, returned);
    m_last_error = err;
    if (err == ERROR_SUCCESS) m_server_registered = false;
    return err == ERROR_SUCCESS ? TransportStatus::Ok : TransportStatus::TransportError;
}

DWORD IpcrWinPort::ReadControlEvent(ControlEventRaw& out) {
    if (!IsOpen()) return ERROR_INVALID_HANDLE;
    DWORD returned = 0;
    return Control(kIoctlReadControlEvent, nullptr, 0, out.bytes.data(), static_cast<DWORD>(out.bytes.size()),
                   returned);
}

TransportStatus IpcrWinPort::Send(const RouterAddress& to, qmi::ByteSpan message) {
    if (!IsOpen()) {
        m_last_error = ERROR_INVALID_HANDLE;
        return TransportStatus::TransportError;
    }
    if (message.size > kMaxDatagram) {
        m_last_error = ERROR_INVALID_PARAMETER;
        return TransportStatus::TransportError;
    }
    const std::vector<uint8_t> raw = Frame(to, message);
    for (unsigned attempt = 0;; ++attempt) {
        OVERLAPPED ov = {};
        ov.hEvent = m_io_event;
        DWORD written = 0;
        m_last_error =
            Finish(WriteFile(m_device, raw.data(), static_cast<DWORD>(raw.size()), nullptr, &ov), ov, written,
                   kIoTimeoutMs);
        if (m_last_error == ERROR_BUSY && attempt < kBusyRetries) {
            Sleep(kBusyDelayMs);
            continue;
        }
        if (m_last_error == ERROR_SUCCESS && written != raw.size()) {
            m_last_error = ERROR_WRITE_FAULT;
        }
        return m_last_error == ERROR_SUCCESS ? TransportStatus::Ok : TransportStatus::TransportError;
    }
}

TransportStatus IpcrWinPort::Receive(RouterAddress& from, std::vector<uint8_t>& message, uint32_t timeout_ms) {
    if (!IsOpen()) {
        m_last_error = ERROR_INVALID_HANDLE;
        return TransportStatus::TransportError;
    }
    if (!m_waiting) {
        m_wait_ov = {};
        m_wait_ov.hEvent = m_wait_event;
        if (!DeviceIoControl(m_device, kIoctlWaitData, nullptr, 0, nullptr, 0, nullptr, &m_wait_ov)) {
            m_last_error = GetLastError();
            if (m_last_error != ERROR_IO_PENDING) return TransportStatus::TransportError;
        }
        m_waiting = true;
    }

    const HANDLE events[2] = {m_wait_event, m_wake_event};
    const DWORD wait = WaitForMultipleObjects(m_wake_event ? 2 : 1, events, FALSE, timeout_ms);
    if (wait == WAIT_TIMEOUT || wait == WAIT_OBJECT_0 + 1) {
        return TransportStatus::Timeout;
    }

    DWORD size = 0;
    const BOOL ok = (wait == WAIT_OBJECT_0) && GetOverlappedResult(m_device, &m_wait_ov, &size, FALSE);
    m_last_error = ok ? ERROR_SUCCESS : GetLastError();
    if (wait == WAIT_OBJECT_0) m_waiting = false;
    if (!ok) return TransportStatus::TransportError;
    if (size < kAddressSize || size > kAddressSize + kMaxDatagram) {
        m_last_error = ERROR_INVALID_DATA;
        return TransportStatus::TransportError;
    }

    message.assign(size, 0);
    OVERLAPPED ov = {};
    ov.hEvent = m_io_event;
    DWORD got = 0;
    m_last_error = Finish(ReadFile(m_device, message.data(), size, nullptr, &ov), ov, got, kIoTimeoutMs);
    if (m_last_error != ERROR_SUCCESS) return TransportStatus::TransportError;
    message.resize(got);
    if (!Unframe(message, from)) {
        m_last_error = ERROR_INVALID_DATA;
        return TransportStatus::TransportError;
    }
    return TransportStatus::Ok;
}

DWORD IpcrWinPort::RunServerLoop(const RequestHandler& handler, HANDLE stop_event, uint32_t poll_ms) {
    SetWakeEvent(stop_event);
    std::vector<uint8_t> req;
    std::vector<uint8_t> resp;
    for (;;) {
        if (stop_event && WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
            return ERROR_SUCCESS;
        }
        RouterAddress from{};
        const TransportStatus rs = Receive(from, req, poll_ms);
        if (rs == TransportStatus::Timeout) continue;
        if (rs != TransportStatus::Ok) return m_last_error ? m_last_error : ERROR_GEN_FAILURE;

        resp.clear();
        if (handler && handler(from, qmi::ByteSpan(req), resp) && !resp.empty()) {
            const TransportStatus ss = Send(from, qmi::ByteSpan(resp));
            if (ss != TransportStatus::Ok) {
                // Keep server alive on transient peer disconnect; log handled by caller if needed.
                continue;
            }
        }
    }
}

}  // namespace epi::modem::ipcr
