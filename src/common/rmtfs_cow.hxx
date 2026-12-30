// SPDX-License-Identifier: MIT
// Pure C++17 QMI RMTFS (0x0E) CSI server state machine and Copy-on-Write local EFS store.
// CRITICAL DUAL-BOOT SAFETY:
//   - NEVER accesses raw UFS LUN 5 or any physical disk device.
//   - golden/ snapshots are strictly read-only.
//   - fsg and fsc reject ALL write requests with QMI_ERR_ACCESS_DENIED (0x0052).
//   - modemst1 and modemst2 write ONLY to local active/ CoW files.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <string>
#include <vector>

#include "qmi_services.hxx"
#include "qmi_wire.hxx"

namespace epi::modem::rmtfs {

namespace msg {
constexpr uint16_t kOpen = 0x0001;
constexpr uint16_t kClose = 0x0002;
constexpr uint16_t kRwIovec = 0x0003;
constexpr uint16_t kAllocBuffVec = 0x0004;
constexpr uint16_t kGetDevError = 0x0005;
constexpr uint16_t kForceSync = 0x0006;
}  // namespace msg

constexpr uint32_t kSectorSize = 512;
constexpr size_t kMaxIovecCount = 32;
constexpr size_t kMaxOpenHandles = 16;
constexpr uint8_t kDirRead = 0;   // EFS -> shared buffer
constexpr uint8_t kDirWrite = 1;  // shared buffer -> EFS

enum class PartitionId : uint8_t {
    ModemSt1 = 0,
    ModemSt2 = 1,
    Fsg = 2,
    Fsc = 3,
    Count = 4,
};

inline const char* PartitionName(PartitionId id) {
    switch (id) {
        case PartitionId::ModemSt1: return "modemst1";
        case PartitionId::ModemSt2: return "modemst2";
        case PartitionId::Fsg: return "fsg";
        case PartitionId::Fsc: return "fsc";
        default: return "unknown";
    }
}

inline const char* PartitionFileName(PartitionId id) {
    switch (id) {
        case PartitionId::ModemSt1: return "modemst1.bin";
        case PartitionId::ModemSt2: return "modemst2.bin";
        case PartitionId::Fsg: return "fsg.bin";
        case PartitionId::Fsc: return "fsc.bin";
        default: return "";
    }
}

inline bool IsReadOnlyPartition(PartitionId id) {
    return id == PartitionId::Fsg || id == PartitionId::Fsc;
}

// Strict whitelist mapping from Qualcomm modem EFS path to logical PartitionId.
// Rejects traversal, drive letters, backslashes, device paths, and unknown names.
inline bool MapEfsPath(const std::string& raw_path, PartitionId& out) {
    if (raw_path.empty() || raw_path.size() > 255) return false;
    if (raw_path.find("..") != std::string::npos) return false;
    if (raw_path.find('\\') != std::string::npos) return false;
    if (raw_path.find(':') != std::string::npos) return false;

    if (raw_path == "/boot/modem_fs1" || raw_path == "modem_fs1" || raw_path == "modemst1" || raw_path == "/modemst1") {
        out = PartitionId::ModemSt1;
        return true;
    }
    if (raw_path == "/boot/modem_fs2" || raw_path == "modem_fs2" || raw_path == "modemst2" || raw_path == "/modemst2") {
        out = PartitionId::ModemSt2;
        return true;
    }
    if (raw_path == "/boot/modem_fsg" || raw_path == "modem_fsg" || raw_path == "fsg" || raw_path == "/fsg") {
        out = PartitionId::Fsg;
        return true;
    }
    if (raw_path == "/boot/modem_fsc" || raw_path == "modem_fsc" || raw_path == "fsc" || raw_path == "/fsc") {
        out = PartitionId::Fsc;
        return true;
    }
    return false;
}

// Abstract shared-memory buffer exposed to MPSS via ALLOC_BUFF_VEC.
class ISharedMemory {
public:
    virtual ~ISharedMemory() = default;
    virtual uint64_t PhysBase() const = 0;
    virtual size_t Size() const = 0;
    virtual bool Read(size_t offset, uint8_t* dst, size_t len) const = 0;
    virtual bool Write(size_t offset, const uint8_t* src, size_t len) = 0;
};

// Host-testable / dry-run local RAM shared buffer.
class LocalSharedMemory final : public ISharedMemory {
public:
    LocalSharedMemory(uint64_t phys_base, size_t size) : m_phys_base(phys_base), m_buf(size, 0) {}

    uint64_t PhysBase() const override { return m_phys_base; }
    size_t Size() const override { return m_buf.size(); }

    bool Read(size_t offset, uint8_t* dst, size_t len) const override {
        if (len == 0) return true;
        if (!dst || offset > m_buf.size() || len > m_buf.size() - offset) return false;
        std::memcpy(dst, m_buf.data() + offset, len);
        return true;
    }

    bool Write(size_t offset, const uint8_t* src, size_t len) override {
        if (len == 0) return true;
        if (!src || offset > m_buf.size() || len > m_buf.size() - offset) return false;
        std::memcpy(m_buf.data() + offset, src, len);
        return true;
    }

    std::vector<uint8_t>& Raw() { return m_buf; }
    const std::vector<uint8_t>& Raw() const { return m_buf; }

private:
    uint64_t m_phys_base = 0;
    std::vector<uint8_t> m_buf;
};

// Abstract partition storage backend.
class IPartitionBackend {
public:
    virtual ~IPartitionBackend() = default;
    virtual bool HasPartition(PartitionId id) const = 0;
    virtual uint64_t Size(PartitionId id) const = 0;
    virtual bool Read(PartitionId id, uint64_t offset, uint8_t* dst, size_t len) = 0;
    virtual bool Write(PartitionId id, uint64_t offset, const uint8_t* src, size_t len) = 0;
    virtual bool Flush(PartitionId id) = 0;
};

// Pure in-memory CoW backend (ideal for fast unit tests).
class MemoryPartitionBackend final : public IPartitionBackend {
public:
    void SetGolden(PartitionId id, std::vector<uint8_t> data) {
        const size_t idx = static_cast<size_t>(id);
        m_present[idx] = true;
        m_golden[idx] = std::move(data);
        if (!IsReadOnlyPartition(id)) m_active[idx] = m_golden[idx];
    }

    bool HasPartition(PartitionId id) const override { return m_present[static_cast<size_t>(id)]; }

    uint64_t Size(PartitionId id) const override {
        const size_t idx = static_cast<size_t>(id);
        if (!m_present[idx]) return 0;
        return IsReadOnlyPartition(id) ? m_golden[idx].size() : m_active[idx].size();
    }

    bool Read(PartitionId id, uint64_t offset, uint8_t* dst, size_t len) override {
        const size_t idx = static_cast<size_t>(id);
        if (!m_present[idx]) return false;
        const auto& src = IsReadOnlyPartition(id) ? m_golden[idx] : m_active[idx];
        if (len == 0) return true;
        if (!dst || offset > src.size() || len > src.size() - offset) return false;
        std::memcpy(dst, src.data() + offset, len);
        return true;
    }

    bool Write(PartitionId id, uint64_t offset, const uint8_t* src, size_t len) override {
        if (IsReadOnlyPartition(id)) return false;
        const size_t idx = static_cast<size_t>(id);
        if (!m_present[idx]) return false;
        auto& dst = m_active[idx];
        if (len == 0) return true;
        if (!src || offset > dst.size() || len > dst.size() - offset) return false;
        std::memcpy(dst.data() + offset, src, len);
        return true;
    }

    bool Flush(PartitionId id) override {
        if (!m_present[static_cast<size_t>(id)]) return false;
        ++m_flush_count[static_cast<size_t>(id)];
        return true;
    }

    const std::vector<uint8_t>& Golden(PartitionId id) const { return m_golden[static_cast<size_t>(id)]; }
    const std::vector<uint8_t>& Active(PartitionId id) const { return m_active[static_cast<size_t>(id)]; }
    uint32_t FlushCount(PartitionId id) const { return m_flush_count[static_cast<size_t>(id)]; }

private:
    std::array<bool, 4> m_present{};
    std::array<std::vector<uint8_t>, 4> m_golden{};
    std::array<std::vector<uint8_t>, 4> m_active{};
    std::array<uint32_t, 4> m_flush_count{};
};

// Local filesystem Copy-on-Write EFS store:
//   <root>/golden/{modemst1,modemst2,fsg,fsc}.bin  -> strictly read-only
//   <root>/active/{modemst1,modemst2}.bin          -> CoW read-write copies (never fsg/fsc)
class CowFileStore final : public IPartitionBackend {
public:
    explicit CowFileStore(std::filesystem::path root_dir) : m_root(std::move(root_dir)) {}

    // Initializes active/ CoW copies from golden/ if missing (or resets active/ if reset_cow == true).
    // Returns false with diagnostic message in `err_out` if golden/ is missing or I/O fails.
    bool Initialize(bool reset_cow, std::string& err_out) {
        namespace fs = std::filesystem;
        err_out.clear();
        const fs::path golden_dir = m_root / "golden";
        const fs::path active_dir = m_root / "active";

        std::error_code ec;
        if (!fs::exists(golden_dir, ec) || !fs::is_directory(golden_dir, ec)) {
            err_out = "Missing golden EFS directory: " + golden_dir.string();
            return false;
        }
        fs::create_directories(active_dir, ec);
        if (ec) {
            err_out = "Failed to create active EFS directory: " + ec.message();
            return false;
        }

        const PartitionId all_parts[4] = {PartitionId::ModemSt1, PartitionId::ModemSt2, PartitionId::Fsg,
                                          PartitionId::Fsc};
        for (PartitionId id : all_parts) {
            const size_t idx = static_cast<size_t>(id);
            const fs::path golden_path = golden_dir / PartitionFileName(id);
            if (!fs::exists(golden_path, ec) || !fs::is_regular_file(golden_path, ec)) {
                m_present[idx] = false;
                m_sizes[idx] = 0;
                continue;
            }

            const uint64_t gsz = fs::file_size(golden_path, ec);
            if (ec || gsz == 0 || (gsz % kSectorSize) != 0) {
                err_out = "Invalid golden file size (must be non-zero multiple of 512B): " + golden_path.string();
                return false;
            }

            if (IsReadOnlyPartition(id)) {
                // Strictly read-only: serve directly from golden/, NEVER create active/ copy or open for write.
                m_paths[idx] = golden_path;
                m_sizes[idx] = gsz;
                m_present[idx] = true;
            } else {
                const fs::path active_path = active_dir / PartitionFileName(id);
                const bool need_copy = reset_cow || !fs::exists(active_path, ec);
                if (need_copy) {
                    const fs::copy_options opts =
                        reset_cow ? fs::copy_options::overwrite_existing : fs::copy_options::none;
                    fs::copy_file(golden_path, active_path, opts, ec);
                    if (ec) {
                        err_out = "Failed to seed CoW file " + active_path.string() + ": " + ec.message();
                        return false;
                    }
                    // Ensure active CoW copy is writable even if golden snapshot is marked read-only.
                    fs::permissions(active_path, fs::perms::owner_write, fs::perm_options::add, ec);
                }
                const uint64_t asz = fs::file_size(active_path, ec);
                if (ec || asz == 0 || (asz % kSectorSize) != 0) {
                    err_out = "Invalid active CoW file size: " + active_path.string();
                    return false;
                }
                m_paths[idx] = active_path;
                m_sizes[idx] = asz;
                m_present[idx] = true;
            }
        }
        return true;
    }

    bool HasPartition(PartitionId id) const override { return m_present[static_cast<size_t>(id)]; }
    uint64_t Size(PartitionId id) const override { return m_sizes[static_cast<size_t>(id)]; }
    const std::filesystem::path& BackingPath(PartitionId id) const { return m_paths[static_cast<size_t>(id)]; }

    bool Read(PartitionId id, uint64_t offset, uint8_t* dst, size_t len) override {
        const size_t idx = static_cast<size_t>(id);
        if (!m_present[idx]) return false;
        if (len == 0) return true;
        if (!dst || offset > m_sizes[idx] || len > m_sizes[idx] - offset) return false;
        std::ifstream f(m_paths[idx], std::ios::binary | std::ios::in);
        if (!f.is_open()) return false;
        f.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
        if (!f.good()) return false;
        f.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
        return static_cast<size_t>(f.gcount()) == len;
    }

    bool Write(PartitionId id, uint64_t offset, const uint8_t* src, size_t len) override {
        // Hard safety barrier: golden/ and fsg/fsc can NEVER be written.
        if (IsReadOnlyPartition(id)) return false;
        const size_t idx = static_cast<size_t>(id);
        if (!m_present[idx]) return false;
        if (len == 0) return true;
        if (!src || offset > m_sizes[idx] || len > m_sizes[idx] - offset) return false;
        std::fstream f(m_paths[idx], std::ios::binary | std::ios::in | std::ios::out);
        if (!f.is_open()) return false;
        f.seekp(static_cast<std::streamoff>(offset), std::ios::beg);
        if (!f.good()) return false;
        f.write(reinterpret_cast<const char*>(src), static_cast<std::streamsize>(len));
        f.flush();
        return f.good();
    }

    bool Flush(PartitionId id) override {
        return m_present[static_cast<size_t>(id)];
    }

private:
    std::filesystem::path m_root;
    std::array<bool, 4> m_present{};
    std::array<uint64_t, 4> m_sizes{};
    std::array<std::filesystem::path, 4> m_paths{};
};

struct IovecEntry {
    uint32_t sector_addr = 0;
    uint32_t data_phy_addr_offset = 0;
    uint32_t num_sector = 0;
};

struct RmtfsStats {
    uint64_t opens = 0;
    uint64_t closes = 0;
    uint64_t allocs = 0;
    uint64_t reads = 0;
    uint64_t writes = 0;
    uint64_t syncs = 0;
    uint64_t dev_errors = 0;
    uint64_t rejected_ro_writes = 0;
    uint64_t rejected_bounds = 0;
    uint64_t rejected_other = 0;
    uint64_t bytes_read = 0;
    uint64_t bytes_written = 0;
};

// Pure C++17 QMI RMTFS (0x0E) CSI server state machine.
class RmtfsServer {
public:
    using LogCallback = std::function<void(const std::string&)>;

    RmtfsServer(IPartitionBackend& store, ISharedMemory& shm, LogCallback log = nullptr)
        : m_store(store), m_shm(shm), m_log(std::move(log)) {}

    const RmtfsStats& Stats() const { return m_stats; }
    size_t ActiveHandleCount() const {
        size_t n = 0;
        for (const auto& h : m_handles) {
            if (h.in_use) ++n;
        }
        return n;
    }

    // Processes one raw QMI RMTFS request message and produces the raw QMI response message.
    // Always returns true for any syntactically valid QMI frame (encoding QMI error codes in TLV 0x02).
    bool HandleMessage(qmi::ByteSpan request, std::vector<uint8_t>& response) {
        response.clear();
        qmi::MessageView m;
        if (!qmi::ParseMessage(request, m) || m.header.flags != qmi::kFlagRequest) {
            ++m_stats.rejected_other;
            return false;
        }

        switch (m.header.msg_id) {
            case msg::kOpen: response = HandleOpen(m); return true;
            case msg::kClose: response = HandleClose(m); return true;
            case msg::kRwIovec: response = HandleRwIovec(m); return true;
            case msg::kAllocBuffVec: response = HandleAllocBuffVec(m); return true;
            case msg::kGetDevError: response = HandleGetDevError(m); return true;
            case msg::kForceSync: response = HandleForceSync(m); return true;
            default: {
                ++m_stats.rejected_other;
                Log("RMTFS unknown msg_id");
                return BuildErr(m, qmi::err::kNotSupported, response);
            }
        }
    }

private:
    struct HandleSlot {
        bool in_use = false;
        uint32_t caller_id = 0;
        PartitionId partition = PartitionId::ModemSt1;
    };

    void Log(const std::string& s) const {
        if (m_log) m_log(s);
    }

    static bool BuildErr(const qmi::MessageView& req, uint16_t error, std::vector<uint8_t>& out) {
        out = qmi::MessageBuilder(qmi::kFlagResponse, req.header.txn_id, req.header.msg_id).AddFailure(error).Finish();
        return true;
    }

    HandleSlot* FindHandle(uint32_t caller_id) {
        if (caller_id == 0) return nullptr;
        for (auto& h : m_handles) {
            if (h.in_use && h.caller_id == caller_id) return &h;
        }
        return nullptr;
    }

    std::vector<uint8_t> HandleOpen(const qmi::MessageView& req) {
        qmi::MessageBuilder resp(qmi::kFlagResponse, req.header.txn_id, req.header.msg_id);
        const auto* path_tlv = req.FindTlv(0x01);
        if (!path_tlv || path_tlv->length == 0) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kMissingArg).Finish();
        }
        const std::string path = path_tlv->AsString();
        PartitionId part{};
        if (!MapEfsPath(path, part)) {
            ++m_stats.rejected_other;
            Log("OPEN rejected unknown/unsafe path: " + path);
            return resp.AddFailure(qmi::err::kAccessDenied).Finish();
        }
        if (!m_store.HasPartition(part)) {
            ++m_stats.rejected_other;
            Log("OPEN missing partition: " + std::string(PartitionName(part)));
            return resp.AddFailure(qmi::err::kNoEntry).Finish();
        }

        // Reuse an existing slot for the same partition (e.g. MPSS SSR reopening without CLOSE)
        // to match Qualcomm rmtfs behavior and avoid handle-table exhaustion across SSRs.
        HandleSlot* slot = nullptr;
        bool reused = false;
        for (auto& h : m_handles) {
            if (h.in_use && h.partition == part) {
                m_store.Flush(part);
                slot = &h;
                reused = true;
                break;
            }
        }
        if (!slot) {
            for (auto& h : m_handles) {
                if (!h.in_use) {
                    slot = &h;
                    break;
                }
            }
        }
        if (!slot) {
            ++m_stats.rejected_other;
            Log("OPEN rejected: handle table full");
            return resp.AddFailure(qmi::err::kNoMemory).Finish();
        }

        if (m_next_caller_id == 0) m_next_caller_id = 1;
        const uint32_t prev_cid = reused ? slot->caller_id : 0u;
        slot->in_use = true;
        slot->caller_id = m_next_caller_id++;
        slot->partition = part;
        ++m_stats.opens;

        Log("OPEN '" + path + "' -> " + PartitionName(part) +
            (IsReadOnlyPartition(part) ? " [RO]" : " [CoW-RW]") +
            " caller_id=" + std::to_string(slot->caller_id) +
            (reused ? (" (replaced caller_id=" + std::to_string(prev_cid) + ")") : ""));
        return resp.AddSuccess().AddU32(0x10, slot->caller_id).Finish();
    }

    std::vector<uint8_t> HandleClose(const qmi::MessageView& req) {
        qmi::MessageBuilder resp(qmi::kFlagResponse, req.header.txn_id, req.header.msg_id);
        uint32_t caller_id = 0;
        const auto* t = req.FindTlv(0x01);
        if (!t || !t->AsU32(caller_id)) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kMissingArg).Finish();
        }
        HandleSlot* slot = FindHandle(caller_id);
        if (!slot) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kInvalidHandle).Finish();
        }
        m_store.Flush(slot->partition);
        Log("CLOSE caller_id=" + std::to_string(caller_id) + " (" + PartitionName(slot->partition) + ")");
        slot->in_use = false;
        slot->caller_id = 0;
        ++m_stats.closes;
        return resp.AddSuccess().Finish();
    }

    std::vector<uint8_t> HandleAllocBuffVec(const qmi::MessageView& req) {
        qmi::MessageBuilder resp(qmi::kFlagResponse, req.header.txn_id, req.header.msg_id);
        uint32_t caller_id = 0;
        uint32_t buff_size = 0;
        const auto* t1 = req.FindTlv(0x01);
        const auto* t2 = req.FindTlv(0x02);
        if (t2 && t2->AsU32(buff_size)) {
            // Standard Qualcomm QMI RMTFS wire layout: TLV 0x01 = caller_id, TLV 0x02 = buff_size.
            if (t1) (void)t1->AsU32(caller_id);
        } else if (t1 && t1->AsU32(buff_size)) {
            // Legacy/test single-TLV form: TLV 0x01 = buff_size.
        } else {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kMissingArg).Finish();
        }
        if (buff_size == 0 || static_cast<size_t>(buff_size) > m_shm.Size()) {
            ++m_stats.rejected_bounds;
            Log("ALLOC_BUFF_VEC rejected caller_id=" + std::to_string(caller_id) +
                " size=" + std::to_string(buff_size) +
                " > shm=" + std::to_string(m_shm.Size()));
            return resp.AddFailure(qmi::err::kNoMemory).Finish();
        }
        ++m_stats.allocs;
        Log("ALLOC_BUFF_VEC caller_id=" + std::to_string(caller_id) +
            " size=" + std::to_string(buff_size) + " -> pa=0x" + ToHex64(m_shm.PhysBase()));
        return resp.AddSuccess().AddU64(0x10, m_shm.PhysBase()).Finish();
    }

    std::vector<uint8_t> HandleRwIovec(const qmi::MessageView& req) {
        qmi::MessageBuilder resp(qmi::kFlagResponse, req.header.txn_id, req.header.msg_id);
        uint32_t caller_id = 0;
        uint8_t direction = 0;
        uint8_t is_force_sync = 0;
        const auto* t_cid = req.FindTlv(0x01);
        const auto* t_dir = req.FindTlv(0x02);
        const auto* t_vec = req.FindTlv(0x03);
        const auto* t_sync = req.FindTlv(0x04);
        if (!t_cid || !t_cid->AsU32(caller_id) || !t_dir || !t_dir->AsU8(direction) || !t_vec || !t_sync ||
            !t_sync->AsU8(is_force_sync)) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kMissingArg).Finish();
        }
        if (direction != kDirRead && direction != kDirWrite) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kInvalidArg).Finish();
        }

        HandleSlot* slot = FindHandle(caller_id);
        if (!slot) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kInvalidHandle).Finish();
        }

        // CRITICAL DUAL-BOOT SAFETY: strictly block any write to fsg/fsc.
        if (direction == kDirWrite && IsReadOnlyPartition(slot->partition)) {
            ++m_stats.rejected_ro_writes;
            Log("RW_IOVEC WRITE BLOCKED on read-only partition " + std::string(PartitionName(slot->partition)));
            return resp.AddFailure(qmi::err::kAccessDenied).Finish();
        }

        if (t_vec->length < 1) {
            ++m_stats.rejected_bounds;
            return resp.AddFailure(qmi::err::kMalformedMsg).Finish();
        }
        const uint8_t count = t_vec->data[0];
        if (count == 0 || count > kMaxIovecCount ||
            t_vec->length != static_cast<size_t>(1) + static_cast<size_t>(count) * 12) {
            ++m_stats.rejected_bounds;
            return resp.AddFailure(qmi::err::kInvalidArg).Finish();
        }

        // Phase 1: parse and strictly validate ALL entries before doing any I/O (no partial writes on error).
        const uint64_t part_size = m_store.Size(slot->partition);
        const uint64_t shm_size = static_cast<uint64_t>(m_shm.Size());
        const uint64_t shm_base = m_shm.PhysBase();
        std::vector<IovecEntry> vecs(count);
        std::vector<size_t> shm_offs(count);
        for (uint8_t i = 0; i < count; ++i) {
            const uint8_t* p = t_vec->data + 1 + static_cast<size_t>(i) * 12;
            vecs[i].sector_addr = qmi::LoadU32(p + 0);
            vecs[i].data_phy_addr_offset = qmi::LoadU32(p + 4);
            vecs[i].num_sector = qmi::LoadU32(p + 8);

            if (vecs[i].num_sector == 0) {
                ++m_stats.rejected_bounds;
                return resp.AddFailure(qmi::err::kInvalidArg).Finish();
            }

            // Overflow-safe 64-bit sector -> byte conversion.
            const uint64_t byte_off = static_cast<uint64_t>(vecs[i].sector_addr) * kSectorSize;
            const uint64_t byte_len = static_cast<uint64_t>(vecs[i].num_sector) * kSectorSize;
            uint64_t shm_off = static_cast<uint64_t>(vecs[i].data_phy_addr_offset);
            // Qualcomm MPSS may pass either an offset from PhysBase or an absolute 32-bit PA >= PhysBase.
            if (shm_base != 0 && shm_off >= shm_base && (shm_off - shm_base) <= shm_size) {
                shm_off -= shm_base;
            }

            if (byte_off > part_size || byte_len > part_size - byte_off) {
                ++m_stats.rejected_bounds;
                Log("RW_IOVEC partition bounds violation on " + std::string(PartitionName(slot->partition)) +
                    " sec=" + std::to_string(vecs[i].sector_addr) +
                    " nsec=" + std::to_string(vecs[i].num_sector));
                return resp.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            if (shm_off > shm_size || byte_len > shm_size - shm_off) {
                ++m_stats.rejected_bounds;
                Log("RW_IOVEC shared-buffer bounds violation sec=" + std::to_string(vecs[i].sector_addr) +
                    " phy_off=0x" + ToHex64(vecs[i].data_phy_addr_offset) +
                    " nsec=" + std::to_string(vecs[i].num_sector) +
                    " bytes=" + std::to_string(byte_len));
                return resp.AddFailure(qmi::err::kInvalidArg).Finish();
            }
            shm_offs[i] = static_cast<size_t>(shm_off);
        }

        // Phase 2: execute validated IOVEC transfers.
        std::vector<uint8_t> bounce;
        uint64_t total_bytes = 0;
        for (size_t i = 0; i < vecs.size(); ++i) {
            const auto& v = vecs[i];
            const uint64_t byte_off = static_cast<uint64_t>(v.sector_addr) * kSectorSize;
            const size_t byte_len = static_cast<size_t>(static_cast<uint64_t>(v.num_sector) * kSectorSize);
            const size_t shm_off = shm_offs[i];
            bounce.resize(byte_len);

            if (direction == kDirRead) {
                if (!m_store.Read(slot->partition, byte_off, bounce.data(), byte_len) ||
                    !m_shm.Write(shm_off, bounce.data(), byte_len)) {
                    ++m_stats.rejected_other;
                    return resp.AddFailure(qmi::err::kInternal).Finish();
                }
            } else {
                if (!m_shm.Read(shm_off, bounce.data(), byte_len) ||
                    !m_store.Write(slot->partition, byte_off, bounce.data(), byte_len)) {
                    ++m_stats.rejected_other;
                    return resp.AddFailure(qmi::err::kInternal).Finish();
                }
            }
            total_bytes += byte_len;
        }

        if (direction == kDirRead) {
            ++m_stats.reads;
            m_stats.bytes_read += total_bytes;
        } else {
            ++m_stats.writes;
            m_stats.bytes_written += total_bytes;
            if (is_force_sync != 0) {
                m_store.Flush(slot->partition);
                ++m_stats.syncs;
            }
        }

        Log(std::string("RW_IOVEC ") + (direction == kDirRead ? "READ " : "WRITE ") +
            PartitionName(slot->partition) + " iovecs=" + std::to_string(count) +
            " bytes=" + std::to_string(total_bytes) + (is_force_sync ? " [SYNC]" : ""));
        return resp.AddSuccess().Finish();
    }

    std::vector<uint8_t> HandleGetDevError(const qmi::MessageView& req) {
        qmi::MessageBuilder resp(qmi::kFlagResponse, req.header.txn_id, req.header.msg_id);
        uint32_t caller_id = 0;
        const auto* t = req.FindTlv(0x01);
        if (!t || !t->AsU32(caller_id)) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kMissingArg).Finish();
        }
        if (!FindHandle(caller_id)) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kInvalidHandle).Finish();
        }
        ++m_stats.dev_errors;
        return resp.AddSuccess().AddU32(0x10, 0).Finish();
    }

    std::vector<uint8_t> HandleForceSync(const qmi::MessageView& req) {
        qmi::MessageBuilder resp(qmi::kFlagResponse, req.header.txn_id, req.header.msg_id);
        const auto* t = req.FindTlv(0x01);
        if (!t || t->length == 0) {
            ++m_stats.rejected_other;
            return resp.AddFailure(qmi::err::kMissingArg).Finish();
        }

        // Accept both single u32 caller_id (4 bytes) and Qualcomm array form (u8 count + u32[count]).
        std::vector<uint32_t> cids;
        if (t->length == 4) {
            cids.push_back(qmi::LoadU32(t->data));
        } else {
            const uint8_t n = t->data[0];
            if (n == 0 || t->length != static_cast<size_t>(1) + static_cast<size_t>(n) * 4) {
                ++m_stats.rejected_other;
                return resp.AddFailure(qmi::err::kMalformedMsg).Finish();
            }
            for (uint8_t i = 0; i < n; ++i) {
                cids.push_back(qmi::LoadU32(t->data + 1 + static_cast<size_t>(i) * 4));
            }
        }

        for (uint32_t cid : cids) {
            HandleSlot* slot = FindHandle(cid);
            if (!slot) {
                ++m_stats.rejected_other;
                return resp.AddFailure(qmi::err::kInvalidHandle).Finish();
            }
            m_store.Flush(slot->partition);
        }
        ++m_stats.syncs;
        Log("FORCE_SYNC handles=" + std::to_string(cids.size()));
        return resp.AddSuccess().Finish();
    }

    static std::string ToHex64(uint64_t v) {
        static const char kHex[] = "0123456789abcdef";
        std::string s(16, '0');
        for (int i = 15; i >= 0; --i) {
            s[static_cast<size_t>(i)] = kHex[v & 0xFu];
            v >>= 4;
        }
        return s;
    }

    IPartitionBackend& m_store;
    ISharedMemory& m_shm;
    LogCallback m_log;
    std::array<HandleSlot, kMaxOpenHandles> m_handles{};
    uint32_t m_next_caller_id = 1;
    RmtfsStats m_stats{};
};

// Client-side QMI RMTFS request builders (used by unit tests & self-test).
inline std::vector<uint8_t> BuildOpenReq(uint16_t txn_id, const std::string& path) {
    return qmi::MessageBuilder(qmi::kFlagRequest, txn_id, msg::kOpen).AddString(0x01, path, true).Finish();
}

inline std::vector<uint8_t> BuildCloseReq(uint16_t txn_id, uint32_t caller_id) {
    return qmi::MessageBuilder(qmi::kFlagRequest, txn_id, msg::kClose).AddU32(0x01, caller_id).Finish();
}

inline std::vector<uint8_t> BuildAllocBuffVecReq(uint16_t txn_id, uint32_t buff_size) {
    return qmi::MessageBuilder(qmi::kFlagRequest, txn_id, msg::kAllocBuffVec).AddU32(0x01, buff_size).Finish();
}

inline std::vector<uint8_t> BuildGetDevErrorReq(uint16_t txn_id, uint32_t caller_id) {
    return qmi::MessageBuilder(qmi::kFlagRequest, txn_id, msg::kGetDevError).AddU32(0x01, caller_id).Finish();
}

inline std::vector<uint8_t> BuildForceSyncReq(uint16_t txn_id, const std::vector<uint32_t>& caller_ids) {
    std::vector<uint8_t> buf(1 + caller_ids.size() * 4, 0);
    buf[0] = static_cast<uint8_t>(caller_ids.size());
    for (size_t i = 0; i < caller_ids.size(); ++i) {
        qmi::StoreU32(buf.data() + 1 + i * 4, caller_ids[i]);
    }
    return qmi::MessageBuilder(qmi::kFlagRequest, txn_id, msg::kForceSync).AddTlv(0x01, buf).Finish();
}

inline std::vector<uint8_t> BuildRwIovecReq(uint16_t txn_id, uint32_t caller_id, uint8_t direction,
                                            const std::vector<IovecEntry>& iovecs, uint8_t is_force_sync = 0) {
    std::vector<uint8_t> vec_buf(1 + iovecs.size() * 12, 0);
    vec_buf[0] = static_cast<uint8_t>(iovecs.size());
    for (size_t i = 0; i < iovecs.size(); ++i) {
        uint8_t* p = vec_buf.data() + 1 + i * 12;
        qmi::StoreU32(p + 0, iovecs[i].sector_addr);
        qmi::StoreU32(p + 4, iovecs[i].data_phy_addr_offset);
        qmi::StoreU32(p + 8, iovecs[i].num_sector);
    }
    return qmi::MessageBuilder(qmi::kFlagRequest, txn_id, msg::kRwIovec)
        .AddU32(0x01, caller_id)
        .AddU8(0x02, direction)
        .AddTlv(0x03, vec_buf)
        .AddU8(0x04, is_force_sync)
        .Finish();
}

}  // namespace epi::modem::rmtfs
