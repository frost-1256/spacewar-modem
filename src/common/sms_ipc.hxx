// SPDX-License-Identifier: MIT
// Pure C++17 SMS IPC protocol (\\.\pipe\SpacewarMessages newline-delimited UTF-8 JSON),
// in-memory/JSONL message store (max 500 entries), and multipart incoming SMS assembler.
// Zero Win32 or WDK dependencies; 100% host unit-testable.
#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "phone_ipc.hxx"

namespace epi::modem::sms_ipc {

constexpr wchar_t kPipePathW[] = L"\\\\.\\pipe\\SpacewarMessages";
constexpr char kPipePathA[] = "\\\\.\\pipe\\SpacewarMessages";
constexpr uint32_t kMaxPipeClients = 8;
constexpr size_t kMaxLineBytes = 16384;
constexpr size_t kMaxMessages = 500;
constexpr uint64_t kMultipartTimeoutMs = 15000;

struct SmsSubState {
    bool ready = false;
    bool smsoip = false;
    bool registered = false;
    std::string smsc;

    bool operator==(const SmsSubState& o) const {
        return ready == o.ready && smsoip == o.smsoip && registered == o.registered && smsc == o.smsc;
    }
    bool operator!=(const SmsSubState& o) const { return !(*this == o); }
};

struct SmsMessage {
    uint64_t id = 0;
    uint32_t sub = 0;
    std::string dir;     // "in" | "out"
    std::string peer;
    std::string text;
    int64_t ts = 0;      // UTC Unix epoch seconds
    std::string status;  // "received" | "sent" | "failed"
    bool read = false;
};

struct ParsedCommand {
    std::string cmd;
    bool has_req_id = false;
    int64_t req_id = 0;

    std::string to;
    std::string text;
    std::string peer;
    bool has_sub = false;
    uint32_t sub = 0;
    bool has_id = false;
    uint64_t id = 0;
};

inline bool ParseCommandJson(const std::string& line, ParsedCommand& out, std::string& err_msg) {
    out = ParsedCommand{};
    err_msg.clear();
    if (line.size() > kMaxLineBytes) {
        err_msg = "line_too_long";
        return false;
    }
    phone_ipc::detail::JsonCursor cur(line);
    if (!cur.Consume('{')) {
        err_msg = "expected_object";
        return false;
    }
    cur.SkipWs();
    if (cur.Consume('}')) {
        err_msg = "missing_cmd";
        return false;
    }

    for (;;) {
        std::string key;
        if (!cur.ParseString(key) || !cur.Consume(':')) {
            err_msg = "bad_field";
            return false;
        }
        if (key == "cmd") {
            if (!cur.ParseString(out.cmd)) { err_msg = "bad_cmd"; return false; }
        } else if (key == "req_id") {
            if (!cur.ParseInt64(out.req_id)) { err_msg = "bad_req_id"; return false; }
            out.has_req_id = true;
        } else if (key == "to") {
            if (!cur.ParseString(out.to)) { err_msg = "bad_to"; return false; }
        } else if (key == "text") {
            if (!cur.ParseString(out.text)) { err_msg = "bad_text"; return false; }
        } else if (key == "peer") {
            if (!cur.ParseString(out.peer)) { err_msg = "bad_peer"; return false; }
        } else if (key == "sub") {
            int64_t v = 0;
            if (!cur.ParseInt64(v) || v < 0 || v > 1) { err_msg = "bad_sub"; return false; }
            out.sub = static_cast<uint32_t>(v);
            out.has_sub = true;
        } else if (key == "id") {
            int64_t v = 0;
            if (!cur.ParseInt64(v) || v <= 0) { err_msg = "bad_id"; return false; }
            out.id = static_cast<uint64_t>(v);
            out.has_id = true;
        } else {
            if (!cur.SkipValue()) { err_msg = "bad_value"; return false; }
        }

        if (cur.Consume(',')) continue;
        if (!cur.Consume('}')) {
            err_msg = "expected_close_brace";
            return false;
        }
        break;
    }
    cur.SkipWs();
    if (!cur.End()) {
        err_msg = "trailing_data";
        return false;
    }

    if (out.cmd == "status" || out.cmd == "list") return true;
    if (out.cmd == "send") {
        if (out.to.empty() || out.to.size() > 32u) { err_msg = "invalid_to"; return false; }
        if (out.text.empty() || out.text.size() > 4096u) { err_msg = "invalid_text"; return false; }
        return true;
    }
    if (out.cmd == "mark_read" || out.cmd == "delete_thread") {
        if (out.peer.empty()) { err_msg = "missing_peer"; return false; }
        return true;
    }
    if (out.cmd == "delete_msg") {
        if (!out.has_id || out.id == 0) { err_msg = "missing_id"; return false; }
        return true;
    }
    err_msg = "unknown_cmd";
    return false;
}

inline std::string SerializeMessageJson(const SmsMessage& m) {
    char buf[128];
    std::string out;
    out.reserve(128 + m.peer.size() + m.text.size());
    std::snprintf(buf, sizeof(buf), "{\"id\":%llu,\"sub\":%u,\"dir\":\"",
                  static_cast<unsigned long long>(m.id), m.sub);
    out += buf;
    out += phone_ipc::JsonEscape(m.dir);
    out += "\",\"peer\":\"";
    out += phone_ipc::JsonEscape(m.peer);
    out += "\",\"text\":\"";
    out += phone_ipc::JsonEscape(m.text);
    std::snprintf(buf, sizeof(buf), "\",\"ts\":%lld,\"status\":\"", static_cast<long long>(m.ts));
    out += buf;
    out += phone_ipc::JsonEscape(m.status);
    std::snprintf(buf, sizeof(buf), "\",\"read\":%s}", m.read ? "true" : "false");
    out += buf;
    return out;
}

inline bool ParseMessageJsonLine(const std::string& line, SmsMessage& out) {
    out = SmsMessage{};
    phone_ipc::detail::JsonCursor cur(line);
    if (!cur.Consume('{')) return false;
    cur.SkipWs();
    if (cur.Consume('}')) return false;
    bool has_id = false;
    for (;;) {
        std::string key;
        if (!cur.ParseString(key) || !cur.Consume(':')) return false;
        if (key == "id") {
            int64_t v = 0;
            if (!cur.ParseInt64(v) || v <= 0) return false;
            out.id = static_cast<uint64_t>(v);
            has_id = true;
        } else if (key == "sub") {
            int64_t v = 0;
            if (!cur.ParseInt64(v) || v < 0 || v > 1) return false;
            out.sub = static_cast<uint32_t>(v);
        } else if (key == "dir") {
            if (!cur.ParseString(out.dir)) return false;
        } else if (key == "peer") {
            if (!cur.ParseString(out.peer)) return false;
        } else if (key == "text") {
            if (!cur.ParseString(out.text)) return false;
        } else if (key == "ts") {
            if (!cur.ParseInt64(out.ts)) return false;
        } else if (key == "status") {
            if (!cur.ParseString(out.status)) return false;
        } else if (key == "read") {
            if (!cur.ParseBool(out.read)) return false;
        } else {
            if (!cur.SkipValue()) return false;
        }
        if (cur.Consume(',')) continue;
        if (!cur.Consume('}')) return false;
        break;
    }
    return has_id && !out.dir.empty() && !out.peer.empty();
}

inline std::string SerializeStateJson(const std::array<SmsSubState, 2>& subs, uint32_t unread) {
    std::string out = "{\"type\":\"state\",\"subs\":[";
    char buf[128];
    for (size_t i = 0; i < 2u; ++i) {
        if (i > 0u) out.push_back(',');
        std::snprintf(buf, sizeof(buf),
                      "{\"sub\":%zu,\"ready\":%s,\"smsoip\":%s,\"registered\":%s,\"smsc\":\"",
                      i,
                      subs[i].ready ? "true" : "false",
                      subs[i].smsoip ? "true" : "false",
                      subs[i].registered ? "true" : "false");
        out += buf;
        out += phone_ipc::JsonEscape(subs[i].smsc);
        out += "\"}";
    }
    std::snprintf(buf, sizeof(buf), "],\"unread\":%u}", unread);
    out += buf;
    return out;
}

inline std::string SerializeMessagesJson(const std::vector<SmsMessage>& items) {
    std::string out = "{\"type\":\"messages\",\"items\":[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0u) out.push_back(',');
        out += SerializeMessageJson(items[i]);
    }
    out += "]}";
    return out;
}

inline std::string SerializeMessageEventJson(const SmsMessage& m) {
    return "{\"type\":\"message\",\"msg\":" + SerializeMessageJson(m) + "}";
}

inline std::string SerializeReplyJson(bool has_req_id, int64_t req_id, const std::string& cmd,
                                      bool ok, uint64_t msg_id = 0, uint32_t parts = 0,
                                      int64_t err = 0, const std::string& error_text = {}) {
    std::string out = "{\"type\":\"reply\"";
    char buf[128];
    if (has_req_id) {
        std::snprintf(buf, sizeof(buf), ",\"req_id\":%lld", static_cast<long long>(req_id));
        out += buf;
    }
    out += ",\"cmd\":\"";
    out += phone_ipc::JsonEscape(cmd);
    std::snprintf(buf, sizeof(buf),
                  "\",\"ok\":%s,\"msg_id\":%llu,\"parts\":%u,\"err\":%lld,\"error_text\":\"",
                  ok ? "true" : "false",
                  static_cast<unsigned long long>(msg_id),
                  parts,
                  static_cast<long long>(err));
    out += buf;
    out += phone_ipc::JsonEscape(error_text);
    out += "\"}";
    return out;
}

// ============================================================================
// In-memory store with JSONL persistence format & dedupe
// ============================================================================
class SmsStore {
public:
    void LoadJsonlContent(const std::string& content) {
        m_items.clear();
        m_next_id = 1;
        size_t pos = 0;
        while (pos < content.size()) {
            const size_t nl = content.find('\n', pos);
            const size_t end = (nl == std::string::npos) ? content.size() : nl;
            std::string line = content.substr(pos, end - pos);
            pos = (nl == std::string::npos) ? content.size() : (nl + 1u);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            SmsMessage m{};
            if (ParseMessageJsonLine(line, m)) {
                if (m.id >= m_next_id) m_next_id = m.id + 1u;
                m_items.push_back(std::move(m));
            }
        }
        TrimToMax();
    }

    std::string DumpJsonlContent() const {
        std::string out;
        for (const auto& m : m_items) {
            out += SerializeMessageJson(m);
            out.push_back('\n');
        }
        return out;
    }

    bool ContainsDuplicate(uint32_t sub, const std::string& dir, const std::string& peer,
                           const std::string& text, int64_t ts) const {
        for (const auto& m : m_items) {
            if (m.sub == sub && m.dir == dir && m.peer == peer && m.text == text && m.ts == ts) {
                return true;
            }
        }
        return false;
    }

    SmsMessage Add(uint32_t sub, const std::string& dir, const std::string& peer,
                   const std::string& text, int64_t ts, const std::string& status, bool read,
                   bool& out_trimmed) {
        SmsMessage m{};
        m.id = m_next_id++;
        m.sub = sub;
        m.dir = dir;
        m.peer = peer;
        m.text = text;
        m.ts = ts;
        m.status = status;
        m.read = read;
        m_items.push_back(m);
        out_trimmed = TrimToMax();
        return m;
    }

    uint32_t MarkReadByPeer(const std::string& peer) {
        uint32_t count = 0;
        for (auto& m : m_items) {
            if (m.dir == "in" && m.peer == peer && !m.read) {
                m.read = true;
                ++count;
            }
        }
        return count;
    }

    uint32_t DeleteThread(const std::string& peer) {
        const size_t before = m_items.size();
        m_items.erase(std::remove_if(m_items.begin(), m_items.end(),
                                     [&](const SmsMessage& m) { return m.peer == peer; }),
                      m_items.end());
        return static_cast<uint32_t>(before - m_items.size());
    }

    bool DeleteById(uint64_t id) {
        const size_t before = m_items.size();
        m_items.erase(std::remove_if(m_items.begin(), m_items.end(),
                                     [&](const SmsMessage& m) { return m.id == id; }),
                      m_items.end());
        return m_items.size() != before;
    }

    uint32_t UnreadCount() const {
        uint32_t n = 0;
        for (const auto& m : m_items) {
            if (m.dir == "in" && !m.read) ++n;
        }
        return n;
    }

    const std::vector<SmsMessage>& Items() const { return m_items; }

private:
    bool TrimToMax() {
        if (m_items.size() <= kMaxMessages) return false;
        const size_t drop = m_items.size() - kMaxMessages;
        m_items.erase(m_items.begin(), m_items.begin() + static_cast<ptrdiff_t>(drop));
        return true;
    }

    std::vector<SmsMessage> m_items;
    uint64_t m_next_id = 1;
};

// ============================================================================
// Incoming Multipart SMS Reassembler
// ============================================================================
struct AssembledSms {
    uint32_t sub = 0;
    std::string peer;
    std::string text;
    int64_t ts = 0;
};

class MultipartAssembler {
public:
    bool PushPart(uint32_t sub, const std::string& peer, uint16_t ref, uint8_t total, uint8_t seq,
                  const std::string& text, int64_t ts, uint64_t now_ms, AssembledSms& out) {
        if (total <= 1u || seq == 0u || seq > total) {
            out = AssembledSms{sub, peer, text, ts};
            return true;
        }
        const Key key{sub, peer, ref};
        auto& entry = m_pending[key];
        if (entry.total == 0u) {
            entry.total = total;
            entry.ts = ts;
            entry.first_seen_ms = now_ms;
        }
        entry.parts[seq] = text;
        if (entry.parts.size() >= entry.total) {
            out = Finalize(sub, peer, entry);
            m_pending.erase(key);
            return true;
        }
        return false;
    }

    std::vector<AssembledSms> FlushExpired(uint64_t now_ms, uint64_t timeout_ms = kMultipartTimeoutMs) {
        std::vector<AssembledSms> ready;
        for (auto it = m_pending.begin(); it != m_pending.end();) {
            if (now_ms >= it->second.first_seen_ms && (now_ms - it->second.first_seen_ms) >= timeout_ms) {
                ready.push_back(Finalize(it->first.sub, it->first.peer, it->second));
                it = m_pending.erase(it);
            } else {
                ++it;
            }
        }
        return ready;
    }

private:
    struct Key {
        uint32_t sub;
        std::string peer;
        uint16_t ref;
        bool operator<(const Key& o) const {
            if (sub != o.sub) return sub < o.sub;
            if (ref != o.ref) return ref < o.ref;
            return peer < o.peer;
        }
    };

    struct Pending {
        uint8_t total = 0;
        int64_t ts = 0;
        uint64_t first_seen_ms = 0;
        std::map<uint8_t, std::string> parts;
    };

    static AssembledSms Finalize(uint32_t sub, const std::string& peer, const Pending& p) {
        AssembledSms res{sub, peer, {}, p.ts};
        for (const auto& kv : p.parts) res.text += kv.second;
        return res;
    }

    std::map<Key, Pending> m_pending;
};

}  // namespace epi::modem::sms_ipc
