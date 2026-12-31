// SPDX-License-Identifier: MIT
// Pure C++17 Stage 3D Phone IPC protocol (\\.\pipe\SpacewarPhone newline-delimited UTF-8 JSON)
// and live Call -> Voice Audio state machine helpers.
// Zero Win32 or WDK dependencies; 100% host unit-testable.
#pragma once

#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "qmi_ims.hxx"

namespace epi::modem::phone_ipc {

constexpr wchar_t kPipePathW[] = L"\\\\.\\pipe\\SpacewarPhone";
constexpr char kPipePathA[] = "\\\\.\\pipe\\SpacewarPhone";
constexpr uint32_t kMaxPipeClients = 8;
constexpr size_t kMaxLineBytes = 8192;

// QMI VOICE call states (mirrors qmi_ims.hxx voice::CallStateName).
constexpr uint8_t kCallStateOriginating = 0x01;
constexpr uint8_t kCallStateIncoming = 0x02;
constexpr uint8_t kCallStateConversation = 0x03;
constexpr uint8_t kCallStateCcInProgress = 0x04;
constexpr uint8_t kCallStateAlerting = 0x05;
constexpr uint8_t kCallStateHold = 0x06;
constexpr uint8_t kCallStateWaiting = 0x07;
constexpr uint8_t kCallStateDisconnecting = 0x08;
constexpr uint8_t kCallStateEnd = 0x09;
constexpr uint8_t kCallStateSetup = 0x0A;

constexpr uint32_t kRouteHandset = 0;
constexpr uint32_t kRouteSpeaker = 1;
constexpr uint32_t kMaxVolStep = 7;

inline const char* RouteName(uint32_t route) {
    return route == kRouteSpeaker ? "speaker" : "handset";
}

inline bool ParseRouteName(const std::string& s, uint32_t& out) {
    if (s == "handset") {
        out = kRouteHandset;
        return true;
    }
    if (s == "speaker") {
        out = kRouteSpeaker;
        return true;
    }
    return false;
}

struct ImsSnapshot {
    bool registered = false;
    uint32_t status = 0;
    bool voip = false;
    bool smsoip = false;
    uint32_t rat = 0;

    bool operator==(const ImsSnapshot& o) const {
        return registered == o.registered && status == o.status && voip == o.voip &&
               smsoip == o.smsoip && rat == o.rat;
    }
    bool operator!=(const ImsSnapshot& o) const { return !(*this == o); }
};

struct AudioSnapshot {
    bool active = false;
    uint32_t route = kRouteHandset;
    bool mute = false;
    uint32_t vol = 1;
    int32_t last_err = 0;

    bool operator==(const AudioSnapshot& o) const {
        return active == o.active && route == o.route && mute == o.mute &&
               vol == o.vol && last_err == o.last_err;
    }
    bool operator!=(const AudioSnapshot& o) const { return !(*this == o); }
};

struct CallEntry {
    uint8_t id = 0;
    uint8_t state = 0;
    uint8_t type = 0;
    uint8_t dir = 0;
    uint8_t mode = 0;
    std::string number;
    uint8_t sub = 0;
    uint64_t connected_tick_ms = 0;

    bool operator==(const CallEntry& o) const {
        return id == o.id && state == o.state && type == o.type && dir == o.dir &&
               mode == o.mode && number == o.number && sub == o.sub;
    }
};

struct PhoneState {
    ImsSnapshot ims{};
    std::array<ImsSnapshot, 2> ims_subs{};
    AudioSnapshot audio{};
    std::vector<CallEntry> calls;
};

// ============================================================================
// Call -> Voice Audio state machine helpers
// ============================================================================
inline bool IsCallLive(uint8_t state) {
    return state != 0 && state != kCallStateEnd;
}

inline bool IsCallAudioNeeded(uint8_t state) {
    return state == kCallStateAlerting || state == kCallStateConversation;
}

inline bool ShouldAutoStartAudio(const std::vector<CallEntry>& calls, bool audio_active) {
    if (audio_active) return false;
    for (const auto& c : calls) {
        if (IsCallAudioNeeded(c.state)) return true;
    }
    return false;
}

inline bool ShouldAutoStopAudio(const std::vector<CallEntry>& calls, bool audio_active) {
    if (!audio_active) return false;
    for (const auto& c : calls) {
        if (IsCallLive(c.state)) return false;
    }
    return true;
}

inline uint32_t ActiveAudioSessionId(const std::vector<CallEntry>& calls, uint32_t default_sub) {
    for (const auto& c : calls) {
        if (IsCallAudioNeeded(c.state)) return c.sub == 1 ? 1u : 0u;
    }
    for (const auto& c : calls) {
        if (IsCallLive(c.state)) return c.sub == 1 ? 1u : 0u;
    }
    return default_sub == 1 ? 1u : 0u;
}

// Updates entries for `sub` using a full QMI VOICE snapshot for that subscription.
// Preserves `connected_tick_ms` across CONVERSATION updates and preserves `number`
// when subsequent indications omit the remote_party_number TLV.
// Returns true if the observable call list changed.
inline bool UpdateCallTable(std::vector<CallEntry>& table, uint8_t sub,
                            const std::vector<qmi::ims::voice::CallInfo>& incoming,
                            uint64_t now_ms) {
    std::vector<CallEntry> old_sub;
    std::vector<CallEntry> next;
    next.reserve(table.size() + incoming.size());
    for (const auto& e : table) {
        if (e.sub == sub) {
            old_sub.push_back(e);
        } else {
            next.push_back(e);
        }
    }

    std::vector<CallEntry> new_sub;
    new_sub.reserve(incoming.size());
    for (const auto& ci : incoming) {
        CallEntry e{};
        e.id = ci.call_id;
        e.state = ci.call_state;
        e.type = ci.call_type;
        e.dir = ci.direction;
        e.mode = ci.mode;
        e.number = ci.remote_number;
        e.sub = sub;
        for (const auto& prev : old_sub) {
            if (prev.id == ci.call_id) {
                if (e.number.empty() && IsCallLive(e.state)) {
                    e.number = prev.number;
                }
                if (e.state == kCallStateConversation) {
                    e.connected_tick_ms = prev.connected_tick_ms != 0 ? prev.connected_tick_ms : now_ms;
                }
                break;
            }
        }
        if (e.state == kCallStateConversation && e.connected_tick_ms == 0) {
            e.connected_tick_ms = now_ms;
        }
        new_sub.push_back(std::move(e));
    }

    const bool changed = (old_sub != new_sub);
    for (auto& e : new_sub) next.push_back(std::move(e));
    table.swap(next);
    return changed;
}

inline uint64_t CallDurationSec(const CallEntry& c, uint64_t now_ms) {
    if (c.state != kCallStateConversation || c.connected_tick_ms == 0 || now_ms < c.connected_tick_ms) {
        return 0;
    }
    return (now_ms - c.connected_tick_ms) / 1000ULL;
}

// ============================================================================
// Minimal strict JSON escaping, parsing, and serialization
// ============================================================================
inline std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (unsigned char ch : s) {
        switch (ch) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20u) {
                    char esc[8];
                    std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(ch));
                    out += esc;
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return out;
}

struct ParsedCommand {
    std::string cmd;
    bool has_req_id = false;
    int64_t req_id = 0;

    std::string number;
    bool has_volte = false;
    bool volte = true;
    bool has_sub = false;
    uint32_t sub = 0;
    bool has_call_id = false;
    uint32_t call_id = 0;
    std::string digits;

    bool has_route = false;
    uint32_t route = kRouteHandset;
    bool has_mute = false;
    bool mute = false;
    bool has_vol = false;
    uint32_t vol = 1;
};

namespace detail {

class JsonCursor {
public:
    explicit JsonCursor(const std::string& s) : m_s(s) {}

    void SkipWs() {
        while (m_pos < m_s.size()) {
            const unsigned char c = static_cast<unsigned char>(m_s[m_pos]);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++m_pos;
            } else {
                break;
            }
        }
    }

    bool End() const { return m_pos >= m_s.size(); }
    char Peek() const { return End() ? '\0' : m_s[m_pos]; }

    bool Consume(char c) {
        SkipWs();
        if (Peek() == c) {
            ++m_pos;
            return true;
        }
        return false;
    }

    bool ParseString(std::string& out) {
        SkipWs();
        if (Peek() != '"') return false;
        ++m_pos;
        out.clear();
        while (!End()) {
            const char c = m_s[m_pos++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20u) return false;
            if (c == '\\') {
                if (End()) return false;
                const char e = m_s[m_pos++];
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!ParseHex4(cp)) return false;
                        // Encode BMP code point as UTF-8 (replace surrogates cleanly with '?').
                        if (cp >= 0xD800u && cp <= 0xDFFFu) {
                            out.push_back('?');
                        } else if (cp < 0x80u) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800u) {
                            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                        } else {
                            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                        }
                        break;
                    }
                    default: return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool ParseBool(bool& out) {
        SkipWs();
        if (m_s.compare(m_pos, 4, "true") == 0) {
            m_pos += 4;
            out = true;
            return true;
        }
        if (m_s.compare(m_pos, 5, "false") == 0) {
            m_pos += 5;
            out = false;
            return true;
        }
        return false;
    }

    bool ParseInt64(int64_t& out) {
        SkipWs();
        const size_t start = m_pos;
        if (Peek() == '-') ++m_pos;
        if (End() || !std::isdigit(static_cast<unsigned char>(Peek()))) return false;
        if (m_s[m_pos] == '0' && m_pos + 1 < m_s.size() &&
            std::isdigit(static_cast<unsigned char>(m_s[m_pos + 1]))) {
            return false;  // Disallow leading zeros per JSON grammar.
        }
        while (!End() && std::isdigit(static_cast<unsigned char>(Peek()))) ++m_pos;
        if (!End() && (Peek() == '.' || Peek() == 'e' || Peek() == 'E')) return false;
        const std::string tok = m_s.substr(start, m_pos - start);
        char* endp = nullptr;
        const long long v = std::strtoll(tok.c_str(), &endp, 10);
        if (!endp || *endp != '\0') return false;
        out = static_cast<int64_t>(v);
        return true;
    }

    bool SkipValue(int depth = 0) {
        if (depth > 8) return false;
        SkipWs();
        if (End()) return false;
        const char c = Peek();
        if (c == '"') {
            std::string tmp;
            return ParseString(tmp);
        }
        if (c == 't') {
            bool b = false;
            return ParseBool(b);
        }
        if (c == 'f') {
            bool b = false;
            return ParseBool(b);
        }
        if (c == 'n' && m_s.compare(m_pos, 4, "null") == 0) {
            m_pos += 4;
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            if (c == '-') ++m_pos;
            if (End() || !std::isdigit(static_cast<unsigned char>(Peek()))) return false;
            while (!End() && std::isdigit(static_cast<unsigned char>(Peek()))) ++m_pos;
            if (!End() && Peek() == '.') {
                ++m_pos;
                if (End() || !std::isdigit(static_cast<unsigned char>(Peek()))) return false;
                while (!End() && std::isdigit(static_cast<unsigned char>(Peek()))) ++m_pos;
            }
            if (!End() && (Peek() == 'e' || Peek() == 'E')) {
                ++m_pos;
                if (!End() && (Peek() == '+' || Peek() == '-')) ++m_pos;
                if (End() || !std::isdigit(static_cast<unsigned char>(Peek()))) return false;
                while (!End() && std::isdigit(static_cast<unsigned char>(Peek()))) ++m_pos;
            }
            return true;
        }
        if (c == '[') {
            ++m_pos;
            SkipWs();
            if (Consume(']')) return true;
            for (;;) {
                if (!SkipValue(depth + 1)) return false;
                if (Consume(',')) continue;
                return Consume(']');
            }
        }
        if (c == '{') {
            ++m_pos;
            SkipWs();
            if (Consume('}')) return true;
            for (;;) {
                std::string k;
                if (!ParseString(k) || !Consume(':') || !SkipValue(depth + 1)) return false;
                if (Consume(',')) continue;
                return Consume('}');
            }
        }
        return false;
    }

private:
    bool ParseHex4(uint32_t& out) {
        if (m_pos + 4 > m_s.size()) return false;
        out = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = m_s[m_pos++];
            uint32_t d = 0;
            if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(c - 'A' + 10);
            else return false;
            out = (out << 4) | d;
        }
        return true;
    }

    const std::string& m_s;
    size_t m_pos = 0;
};

}  // namespace detail

inline bool ParseCommandJson(const std::string& line, ParsedCommand& out, std::string& err_msg) {
    out = ParsedCommand{};
    err_msg.clear();
    if (line.size() > kMaxLineBytes) {
        err_msg = "line_too_long";
        return false;
    }
    detail::JsonCursor cur(line);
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
        } else if (key == "number") {
            if (!cur.ParseString(out.number)) { err_msg = "bad_number"; return false; }
        } else if (key == "volte") {
            if (!cur.ParseBool(out.volte)) { err_msg = "bad_volte"; return false; }
            out.has_volte = true;
        } else if (key == "sub") {
            int64_t v = 0;
            if (!cur.ParseInt64(v) || v < 0 || v > 1) { err_msg = "bad_sub"; return false; }
            out.sub = static_cast<uint32_t>(v);
            out.has_sub = true;
        } else if (key == "call_id") {
            int64_t v = 0;
            if (!cur.ParseInt64(v) || v < 0 || v > 255) { err_msg = "bad_call_id"; return false; }
            out.call_id = static_cast<uint32_t>(v);
            out.has_call_id = true;
        } else if (key == "digits") {
            if (!cur.ParseString(out.digits)) { err_msg = "bad_digits"; return false; }
        } else if (key == "route") {
            std::string rs;
            if (!cur.ParseString(rs) || !ParseRouteName(rs, out.route)) {
                err_msg = "bad_route";
                return false;
            }
            out.has_route = true;
        } else if (key == "mute") {
            if (!cur.ParseBool(out.mute)) { err_msg = "bad_mute"; return false; }
            out.has_mute = true;
        } else if (key == "vol") {
            int64_t v = 0;
            if (!cur.ParseInt64(v) || v < 0 || v > static_cast<int64_t>(kMaxVolStep)) {
                err_msg = "bad_vol";
                return false;
            }
            out.vol = static_cast<uint32_t>(v);
            out.has_vol = true;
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

    if (out.cmd == "status") return true;
    if (out.cmd == "dial") {
        if (out.number.empty() || out.number.size() > 81u) {
            err_msg = "invalid_number";
            return false;
        }
        return true;
    }
    if (out.cmd == "answer") {
        if (!out.has_call_id || out.call_id == 0) {
            err_msg = "missing_call_id";
            return false;
        }
        return true;
    }
    if (out.cmd == "end") {
        return true;  // call_id == 0 (or omitted) means end all live calls.
    }
    if (out.cmd == "dtmf") {
        if (!out.has_call_id || out.call_id == 0) {
            err_msg = "missing_call_id";
            return false;
        }
        if (out.digits.empty() || out.digits.size() > 32u) {
            err_msg = "invalid_digits";
            return false;
        }
        return true;
    }
    if (out.cmd == "audio") {
        if (!out.has_route && !out.has_mute && !out.has_vol) {
            err_msg = "empty_audio_update";
            return false;
        }
        return true;
    }
    err_msg = "unknown_cmd";
    return false;
}

inline std::string SerializeStateJson(const PhoneState& st, uint64_t now_ms) {
    char buf[512];
    std::string out;
    out.reserve(512);
    std::snprintf(
        buf, sizeof(buf),
        "{\"type\":\"state\",\"ims\":{\"registered\":%s,\"status\":%u,\"voip\":%s,\"smsoip\":%s,\"rat\":%u},"
        "\"ims_subs\":[{\"sub\":0,\"registered\":%s,\"status\":%u,\"voip\":%s,\"smsoip\":%s,\"rat\":%u},"
        "{\"sub\":1,\"registered\":%s,\"status\":%u,\"voip\":%s,\"smsoip\":%s,\"rat\":%u}],"
        "\"audio\":{\"active\":%s,\"route\":\"%s\",\"mute\":%s,\"vol\":%u,\"last_err\":%d},\"calls\":[",
        st.ims.registered ? "true" : "false",
        st.ims.status,
        st.ims.voip ? "true" : "false",
        st.ims.smsoip ? "true" : "false",
        st.ims.rat,
        st.ims_subs[0].registered ? "true" : "false",
        st.ims_subs[0].status,
        st.ims_subs[0].voip ? "true" : "false",
        st.ims_subs[0].smsoip ? "true" : "false",
        st.ims_subs[0].rat,
        st.ims_subs[1].registered ? "true" : "false",
        st.ims_subs[1].status,
        st.ims_subs[1].voip ? "true" : "false",
        st.ims_subs[1].smsoip ? "true" : "false",
        st.ims_subs[1].rat,
        st.audio.active ? "true" : "false",
        RouteName(st.audio.route),
        st.audio.mute ? "true" : "false",
        st.audio.vol,
        st.audio.last_err);
    out += buf;

    for (size_t i = 0; i < st.calls.size(); ++i) {
        const auto& c = st.calls[i];
        if (i > 0) out.push_back(',');
        std::snprintf(
            buf, sizeof(buf),
            "{\"id\":%u,\"state\":%u,\"state_name\":\"%s\",\"type\":%u,\"dir\":%u,\"mode\":%u,\"number\":\"",
            c.id, c.state, qmi::ims::voice::CallStateName(c.state), c.type, c.dir, c.mode);
        out += buf;
        out += JsonEscape(c.number);
        std::snprintf(buf, sizeof(buf), "\",\"sub\":%u,\"duration_sec\":%llu}",
                      c.sub, static_cast<unsigned long long>(CallDurationSec(c, now_ms)));
        out += buf;
    }
    out += "]}";
    return out;
}

inline std::string SerializeReplyJson(bool has_req_id, int64_t req_id, const std::string& cmd,
                                      bool ok, int64_t err, bool has_call_id = false, uint32_t call_id = 0,
                                      const std::string& msg = {}) {
    std::string out = "{\"type\":\"reply\"";
    char buf[128];
    if (has_req_id) {
        std::snprintf(buf, sizeof(buf), ",\"req_id\":%lld", static_cast<long long>(req_id));
        out += buf;
    }
    out += ",\"cmd\":\"";
    out += JsonEscape(cmd);
    std::snprintf(buf, sizeof(buf), "\",\"ok\":%s", ok ? "true" : "false");
    out += buf;
    if (has_call_id) {
        std::snprintf(buf, sizeof(buf), ",\"call_id\":%u", call_id);
        out += buf;
    }
    std::snprintf(buf, sizeof(buf), ",\"err\":%lld", static_cast<long long>(err));
    out += buf;
    if (!msg.empty()) {
        out += ",\"msg\":\"";
        out += JsonEscape(msg);
        out.push_back('"');
    }
    out.push_back('}');
    return out;
}

}  // namespace epi::modem::phone_ipc
