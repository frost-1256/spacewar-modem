// SPDX-License-Identifier: MIT
// Pure C++17 GSM 03.40 / 03.38 SMS TPDU encoder & decoder (GW_PP format).
// Supports:
//   - MO SMS-SUBMIT encoding (0x00 SCA or international/unknown SMSC BCD)
//   - Auto GSM-7 (incl. extension table ^ { } \ [ ~ ] | €) vs UCS-2 (UTF-16BE, surrogate pairs)
//   - Automatic multipart UDH concatenation (05 00 03 <ref> <total> <seq>) with 1-bit fill alignment
//   - MT SMS-DELIVER decoding (SCA skip, international/national/alphanumeric OA, SCTS -> UTC epoch,
//     GSM-7/8-bit/UCS-2, UDH concat IEI 0x00 & 0x08 extraction)
// Zero Win32 or WDK dependencies; 100% host unit-testable.
#pragma once

#include <cctype>
#include <cstdint>
#include <string>
#include <vector>

namespace epi::modem::sms {

// ============================================================================
// UTF-8 <-> Unicode codepoint helpers
// ============================================================================
namespace detail {

inline bool DecodeUtf8Next(const std::string& s, size_t& pos, uint32_t& cp) {
    if (pos >= s.size()) return false;
    const uint8_t b0 = static_cast<uint8_t>(s[pos]);
    if (b0 < 0x80u) {
        cp = b0;
        pos += 1;
        return true;
    }
    if ((b0 & 0xE0u) == 0xC0u && pos + 1 < s.size()) {
        const uint8_t b1 = static_cast<uint8_t>(s[pos + 1]);
        if ((b1 & 0xC0u) == 0x80u) {
            cp = ((static_cast<uint32_t>(b0 & 0x1Fu)) << 6) | (b1 & 0x3Fu);
            if (cp >= 0x80u) {
                pos += 2;
                return true;
            }
        }
    } else if ((b0 & 0xF0u) == 0xE0u && pos + 2 < s.size()) {
        const uint8_t b1 = static_cast<uint8_t>(s[pos + 1]);
        const uint8_t b2 = static_cast<uint8_t>(s[pos + 2]);
        if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
            cp = ((static_cast<uint32_t>(b0 & 0x0Fu)) << 12) |
                 ((static_cast<uint32_t>(b1 & 0x3Fu)) << 6) |
                 (b2 & 0x3Fu);
            if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                pos += 3;
                return true;
            }
        }
    } else if ((b0 & 0xF8u) == 0xF0u && pos + 3 < s.size()) {
        const uint8_t b1 = static_cast<uint8_t>(s[pos + 1]);
        const uint8_t b2 = static_cast<uint8_t>(s[pos + 2]);
        const uint8_t b3 = static_cast<uint8_t>(s[pos + 3]);
        if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
            cp = ((static_cast<uint32_t>(b0 & 0x07u)) << 18) |
                 ((static_cast<uint32_t>(b1 & 0x3Fu)) << 12) |
                 ((static_cast<uint32_t>(b2 & 0x3Fu)) << 6) |
                 (b3 & 0x3Fu);
            if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                pos += 4;
                return true;
            }
        }
    }
    // Invalid byte -> replacement char U+FFFD
    cp = 0xFFFDu;
    pos += 1;
    return true;
}

inline void AppendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        AppendUtf8(out, 0xFFFDu);
    }
}

// GSM 03.38 default 7-bit alphabet -> Unicode code point.
inline uint32_t Gsm7ToUnicode(uint8_t c) {
    static constexpr uint32_t kTable[128] = {
        0x0040, 0x00A3, 0x0024, 0x00A5, 0x00E8, 0x00E9, 0x00F9, 0x00EC,
        0x00F2, 0x00C7, 0x000A, 0x00D8, 0x00F8, 0x000D, 0x00C5, 0x00E5,
        0x0394, 0x005F, 0x03A6, 0x0393, 0x039B, 0x03A9, 0x03A0, 0x03A8,
        0x03A3, 0x0398, 0x039E, 0x001B, 0x00C6, 0x00E6, 0x00DF, 0x00C9,
        0x0020, 0x0021, 0x0022, 0x0023, 0x00A4, 0x0025, 0x0026, 0x0027,
        0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
        0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037,
        0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F,
        0x00A1, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
        0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F,
        0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057,
        0x0058, 0x0059, 0x005A, 0x00C4, 0x00D6, 0x00D1, 0x00DC, 0x00A7,
        0x00BF, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067,
        0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F,
        0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
        0x0078, 0x0079, 0x007A, 0x00E4, 0x00F6, 0x00F1, 0x00FC, 0x00E0,
    };
    return kTable[c & 0x7Fu];
}

inline uint32_t Gsm7ExtToUnicode(uint8_t c) {
    switch (c & 0x7Fu) {
        case 0x0A: return 0x000C;  // form feed
        case 0x14: return '^';
        case 0x28: return '{';
        case 0x29: return '}';
        case 0x2F: return '\\';
        case 0x3C: return '[';
        case 0x3D: return '~';
        case 0x3E: return ']';
        case 0x40: return '|';
        case 0x65: return 0x20AC;  // Euro sign €
        default:   return ' ';
    }
}

// Encodes Unicode code point into 1 or 2 GSM-7 septets. Returns false if not representable.
inline bool UnicodeToGsm7(uint32_t cp, uint8_t& out0, uint8_t& out1, uint8_t& out_count) {
    out0 = 0;
    out1 = 0;
    out_count = 0;
    // Fast extension table check
    switch (cp) {
        case 0x000C: out0 = 0x1B; out1 = 0x0A; out_count = 2; return true;
        case '^':    out0 = 0x1B; out1 = 0x14; out_count = 2; return true;
        case '{':    out0 = 0x1B; out1 = 0x28; out_count = 2; return true;
        case '}':    out0 = 0x1B; out1 = 0x29; out_count = 2; return true;
        case '\\':   out0 = 0x1B; out1 = 0x2F; out_count = 2; return true;
        case '[':    out0 = 0x1B; out1 = 0x3C; out_count = 2; return true;
        case '~':    out0 = 0x1B; out1 = 0x3D; out_count = 2; return true;
        case ']':    out0 = 0x1B; out1 = 0x3E; out_count = 2; return true;
        case '|':    out0 = 0x1B; out1 = 0x40; out_count = 2; return true;
        case 0x20AC: out0 = 0x1B; out1 = 0x65; out_count = 2; return true;
        default: break;
    }
    if (cp == 0x001B) return false;  // Raw ESC reserved
    for (uint8_t i = 0; i < 128u; ++i) {
        if (i == 0x1Bu) continue;
        if (Gsm7ToUnicode(i) == cp) {
            out0 = i;
            out_count = 1;
            return true;
        }
    }
    return false;
}

inline bool TryEncodeAllGsm7(const std::string& utf8, std::vector<uint8_t>& septets) {
    septets.clear();
    septets.reserve(utf8.size());
    size_t pos = 0;
    while (pos < utf8.size()) {
        uint32_t cp = 0;
        if (!DecodeUtf8Next(utf8, pos, cp)) break;
        uint8_t s0 = 0, s1 = 0, cnt = 0;
        if (!UnicodeToGsm7(cp, s0, s1, cnt)) return false;
        septets.push_back(s0);
        if (cnt == 2) septets.push_back(s1);
    }
    return true;
}

inline std::vector<uint16_t> Utf8ToUtf16Units(const std::string& utf8) {
    std::vector<uint16_t> units;
    units.reserve(utf8.size());
    size_t pos = 0;
    while (pos < utf8.size()) {
        uint32_t cp = 0;
        if (!DecodeUtf8Next(utf8, pos, cp)) break;
        if (cp <= 0xFFFFu) {
            units.push_back(static_cast<uint16_t>(cp));
        } else {
            const uint32_t v = cp - 0x10000u;
            units.push_back(static_cast<uint16_t>(0xD800u | (v >> 10)));
            units.push_back(static_cast<uint16_t>(0xDC00u | (v & 0x3FFu)));
        }
    }
    return units;
}

inline std::string DecodeUtf16BeToUtf8(const uint8_t* data, size_t byte_len) {
    std::string out;
    const size_t n_units = byte_len / 2u;
    out.reserve(n_units * 2u);
    for (size_t i = 0; i < n_units; ++i) {
        const uint16_t u = static_cast<uint16_t>((static_cast<uint16_t>(data[i * 2u]) << 8) | data[i * 2u + 1u]);
        if (u >= 0xD800u && u <= 0xDBFFu && i + 1 < n_units) {
            const uint16_t lo = static_cast<uint16_t>(
                (static_cast<uint16_t>(data[(i + 1) * 2u]) << 8) | data[(i + 1) * 2u + 1u]);
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                const uint32_t cp = 0x10000u + (((static_cast<uint32_t>(u - 0xD800u)) << 10) | (lo - 0xDC00u));
                AppendUtf8(out, cp);
                ++i;
                continue;
            }
        }
        if (u >= 0xD800u && u <= 0xDFFFu) {
            AppendUtf8(out, 0xFFFDu);
        } else {
            AppendUtf8(out, u);
        }
    }
    return out;
}

inline std::vector<uint8_t> PackGsm7WithUdh(const std::vector<uint8_t>& udh,
                                            const std::vector<uint8_t>& septets,
                                            size_t offset, size_t count,
                                            uint8_t& out_udl_septets) {
    std::vector<uint8_t> ud = udh;
    const size_t hdr_bits = udh.size() * 8u;
    const size_t fill_bits = (7u - (hdr_bits % 7u)) % 7u;  // 1 fill bit for 6-byte UDH
    const size_t hdr_septets = (hdr_bits + fill_bits) / 7u;
    const size_t total_septets = hdr_septets + count;
    out_udl_septets = static_cast<uint8_t>(total_septets);

    const size_t total_bits = hdr_bits + fill_bits + count * 7u;
    const size_t total_bytes = (total_bits + 7u) / 8u;
    ud.resize(total_bytes, 0u);

    size_t bit_pos = hdr_bits + fill_bits;
    for (size_t i = 0; i < count; ++i) {
        const uint8_t s = septets[offset + i] & 0x7Fu;
        for (size_t b = 0; b < 7u; ++b) {
            if ((s >> b) & 1u) {
                ud[bit_pos >> 3] |= static_cast<uint8_t>(1u << (bit_pos & 7u));
            }
            ++bit_pos;
        }
    }

    // GSM 03.38 §6.1.2.1: if exactly 7 spare bits remain in the final octet, fill with <CR> (0x0D)
    // so legacy decoders don't misinterpret the padding as '@'.
    const size_t used_bits = bit_pos;
    if ((total_bytes * 8u) - used_bits == 7u) {
        const uint8_t cr = 0x0Du;
        for (size_t b = 0; b < 7u; ++b) {
            if ((cr >> b) & 1u) {
                ud[(used_bits + b) >> 3] |= static_cast<uint8_t>(1u << ((used_bits + b) & 7u));
            }
        }
    }
    return ud;
}

inline std::string UnpackGsm7(const uint8_t* data, size_t byte_len, size_t start_bit, size_t septet_count) {
    std::string out;
    out.reserve(septet_count);
    const size_t total_bits = byte_len * 8u;
    bool escaped = false;
    for (size_t i = 0; i < septet_count; ++i) {
        const size_t bit0 = start_bit + i * 7u;
        if (bit0 + 7u > total_bits) break;
        uint8_t s = 0;
        for (size_t b = 0; b < 7u; ++b) {
            const size_t bp = bit0 + b;
            if ((data[bp >> 3] >> (bp & 7u)) & 1u) {
                s |= static_cast<uint8_t>(1u << b);
            }
        }
        if (escaped) {
            AppendUtf8(out, Gsm7ExtToUnicode(s));
            escaped = false;
        } else if (s == 0x1Bu) {
            escaped = true;
        } else {
            AppendUtf8(out, Gsm7ToUnicode(s));
        }
    }
    return out;
}

inline int SemiOctetNibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch == '*') return 0xA;
    if (ch == '#') return 0xB;
    if (ch == 'a' || ch == 'A') return 0xC;
    if (ch == 'b' || ch == 'B') return 0xD;
    if (ch == 'c' || ch == 'C') return 0xE;
    return -1;
}

inline char DecodeSemiOctetNibble(uint8_t n) {
    if (n <= 9u) return static_cast<char>('0' + n);
    switch (n) {
        case 0xAu: return '*';
        case 0xBu: return '#';
        case 0xCu: return 'a';
        case 0xDu: return 'b';
        case 0xEu: return 'c';
        default:   return '\0';
    }
}

inline bool EncodeAddressDigits(const std::string& addr, bool& is_intl, std::vector<uint8_t>& bcd,
                                uint8_t& out_num_digits) {
    is_intl = false;
    bcd.clear();
    out_num_digits = 0;
    size_t pos = 0;
    if (!addr.empty() && addr[0] == '+') {
        is_intl = true;
        pos = 1;
    }
    std::vector<uint8_t> nibs;
    for (; pos < addr.size(); ++pos) {
        const char ch = addr[pos];
        if (ch == ' ' || ch == '-' || ch == '(' || ch == ')') continue;
        const int n = SemiOctetNibble(ch);
        if (n < 0) return false;
        nibs.push_back(static_cast<uint8_t>(n));
    }
    if (nibs.empty() || nibs.size() > 20u) return false;
    out_num_digits = static_cast<uint8_t>(nibs.size());
    for (size_t i = 0; i < nibs.size(); i += 2u) {
        const uint8_t lo = nibs[i];
        const uint8_t hi = (i + 1u < nibs.size()) ? nibs[i + 1u] : 0x0Fu;
        bcd.push_back(static_cast<uint8_t>(lo | (hi << 4)));
    }
    return true;
}

// Howard Hinnant days_from_civil (pure integer, UTC, no locale/TZ side effects).
inline int64_t DaysFromCivil(int y, unsigned m, unsigned d) {
    y -= (m <= 2u) ? 1 : 0;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2u ? -3 : 9)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return static_cast<int64_t>(era) * 146097LL + static_cast<int64_t>(doe) - 719468LL;
}

inline int64_t ParseSctsUtc(const uint8_t scts[7]) {
    auto bcd = [](uint8_t b) -> int { return static_cast<int>(b & 0x0Fu) * 10 + static_cast<int>((b >> 4) & 0x0Fu); };
    const int yy = bcd(scts[0]);
    const int year = (yy >= 70) ? (1900 + yy) : (2000 + yy);
    const int mon = bcd(scts[1]);
    const int day = bcd(scts[2]);
    const int hour = bcd(scts[3]);
    const int min = bcd(scts[4]);
    const int sec = bcd(scts[5]);
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59) return 0;

    // GSM 03.40 §9.2.3.11: byte 6 low nibble bit 3 (0x08) is sign (1 = negative).
    const int tz_neg = (scts[6] & 0x08u) != 0;
    const int tz_q = static_cast<int>(scts[6] & 0x07u) * 10 + static_cast<int>((scts[6] >> 4) & 0x0Fu);
    const int64_t tz_sec = static_cast<int64_t>(tz_q) * 15LL * 60LL * (tz_neg ? -1LL : 1LL);

    const int64_t days = DaysFromCivil(year, static_cast<unsigned>(mon), static_cast<unsigned>(day));
    return days * 86400LL + static_cast<int64_t>(hour) * 3600LL + static_cast<int64_t>(min) * 60LL +
           static_cast<int64_t>(sec) - tz_sec;
}

}  // namespace detail

// ============================================================================
// MO SMS-SUBMIT Encoder
// ============================================================================
inline bool EncodeSubmitPdus(const std::string& to, const std::string& text_utf8,
                             uint8_t concat_ref, std::vector<std::vector<uint8_t>>& out_pdus,
                             const std::string& smsc = {}, uint8_t mr_base = 0) {
    out_pdus.clear();
    bool to_intl = false;
    std::vector<uint8_t> da_bcd;
    uint8_t da_digits = 0;
    if (!detail::EncodeAddressDigits(to, to_intl, da_bcd, da_digits)) return false;

    std::vector<uint8_t> sca;
    if (smsc.empty()) {
        sca.push_back(0x00u);
    } else {
        bool sca_intl = false;
        std::vector<uint8_t> sca_bcd;
        uint8_t sca_digits = 0;
        if (!detail::EncodeAddressDigits(smsc, sca_intl, sca_bcd, sca_digits)) return false;
        sca.push_back(static_cast<uint8_t>(1u + sca_bcd.size()));
        sca.push_back(sca_intl ? 0x91u : 0x81u);
        sca.insert(sca.end(), sca_bcd.begin(), sca_bcd.end());
    }

    auto emit_pdu = [&](bool has_udh, uint8_t mr, uint8_t dcs, uint8_t udl, const std::vector<uint8_t>& ud) {
        std::vector<uint8_t> pdu;
        pdu.reserve(sca.size() + 6u + da_bcd.size() + ud.size());
        pdu.insert(pdu.end(), sca.begin(), sca.end());
        pdu.push_back(has_udh ? 0x41u : 0x01u);  // SMS-SUBMIT (+ TP-UDHI)
        pdu.push_back(mr);
        pdu.push_back(da_digits);
        pdu.push_back(to_intl ? 0x91u : 0x81u);
        pdu.insert(pdu.end(), da_bcd.begin(), da_bcd.end());
        pdu.push_back(0x00u);  // TP-PID
        pdu.push_back(dcs);
        pdu.push_back(udl);
        pdu.insert(pdu.end(), ud.begin(), ud.end());
        out_pdus.push_back(std::move(pdu));
    };

    std::vector<uint8_t> septets;
    if (detail::TryEncodeAllGsm7(text_utf8, septets)) {
        if (septets.size() <= 160u) {
            uint8_t udl = 0;
            const auto ud = detail::PackGsm7WithUdh({}, septets, 0, septets.size(), udl);
            emit_pdu(false, mr_base, 0x00u, udl, ud);
            return true;
        }
        // Split into chunks <= 153 septets without splitting an ESC (0x1B, ext) pair.
        struct Slice { size_t off; size_t cnt; };
        std::vector<Slice> slices;
        size_t off = 0;
        while (off < septets.size()) {
            size_t cnt = septets.size() - off;
            if (cnt > 153u) {
                cnt = 153u;
                if (septets[off + cnt - 1u] == 0x1Bu) --cnt;
            }
            slices.push_back({off, cnt});
            off += cnt;
        }
        if (slices.size() > 255u) return false;
        const uint8_t total = static_cast<uint8_t>(slices.size());
        for (size_t i = 0; i < slices.size(); ++i) {
            const std::vector<uint8_t> udh = {0x05u, 0x00u, 0x03u, concat_ref, total, static_cast<uint8_t>(i + 1u)};
            uint8_t udl = 0;
            const auto ud = detail::PackGsm7WithUdh(udh, septets, slices[i].off, slices[i].cnt, udl);
            emit_pdu(true, static_cast<uint8_t>(mr_base + i), 0x00u, udl, ud);
        }
        return true;
    }

    // UCS-2 (UTF-16BE)
    const auto units = detail::Utf8ToUtf16Units(text_utf8);
    if (units.size() <= 70u) {
        std::vector<uint8_t> ud;
        ud.reserve(units.size() * 2u);
        for (uint16_t u : units) {
            ud.push_back(static_cast<uint8_t>(u >> 8));
            ud.push_back(static_cast<uint8_t>(u & 0xFFu));
        }
        emit_pdu(false, mr_base, 0x08u, static_cast<uint8_t>(ud.size()), ud);
        return true;
    }
    struct Slice { size_t off; size_t cnt; };
    std::vector<Slice> slices;
    size_t off = 0;
    while (off < units.size()) {
        size_t cnt = units.size() - off;
        if (cnt > 67u) {
            cnt = 67u;
            // Don't split a UTF-16 surrogate pair across parts.
            if (units[off + cnt - 1u] >= 0xD800u && units[off + cnt - 1u] <= 0xDBFFu) --cnt;
        }
        slices.push_back({off, cnt});
        off += cnt;
    }
    if (slices.size() > 255u) return false;
    const uint8_t total = static_cast<uint8_t>(slices.size());
    for (size_t i = 0; i < slices.size(); ++i) {
        std::vector<uint8_t> ud = {0x05u, 0x00u, 0x03u, concat_ref, total, static_cast<uint8_t>(i + 1u)};
        ud.reserve(6u + slices[i].cnt * 2u);
        for (size_t j = 0; j < slices[i].cnt; ++j) {
            const uint16_t u = units[slices[i].off + j];
            ud.push_back(static_cast<uint8_t>(u >> 8));
            ud.push_back(static_cast<uint8_t>(u & 0xFFu));
        }
        emit_pdu(true, static_cast<uint8_t>(mr_base + i), 0x08u, static_cast<uint8_t>(ud.size()), ud);
    }
    return true;
}

// ============================================================================
// MT SMS-DELIVER Decoder
// ============================================================================
struct DecodedSms {
    std::string sender;
    std::string text;
    int64_t ts_utc = 0;
    uint8_t dcs = 0;
    bool has_concat = false;
    uint16_t concat_ref = 0;
    uint8_t concat_total = 0;
    uint8_t concat_seq = 0;
};

inline bool DecodeDeliverPdu(const uint8_t* pdu, size_t len, DecodedSms& out) {
    out = DecodedSms{};
    if (!pdu || len < 10u) return false;
    size_t pos = 0;

    // 1. Skip SCA
    const uint8_t sca_len = pdu[pos++];
    if (pos + sca_len >= len) return false;
    pos += sca_len;

    // 2. First octet (verify MTI = SMS-DELIVER = 0x00; accept 0x00/0x02)
    const uint8_t fo = pdu[pos++];
    if ((fo & 0x03u) != 0x00u) return false;
    const bool udhi = (fo & 0x40u) != 0u;

    // 3. Originating Address (OA)
    if (pos + 2u > len) return false;
    const uint8_t oa_digits = pdu[pos++];
    const uint8_t oa_ton = pdu[pos++];
    const size_t oa_bytes = (static_cast<size_t>(oa_digits) + 1u) / 2u;
    if (pos + oa_bytes > len) return false;

    const uint8_t ton = (oa_ton >> 4) & 0x07u;
    if (ton == 0x05u) {
        // Alphanumeric sender: GSM-7 packed across oa_digits semi-octets.
        const size_t septets = (static_cast<size_t>(oa_digits) * 4u) / 7u;
        out.sender = detail::UnpackGsm7(pdu + pos, oa_bytes, 0, septets);
    } else {
        if (ton == 0x01u && oa_digits > 0u) out.sender.push_back('+');
        for (size_t i = 0; i < oa_bytes; ++i) {
            const char c0 = detail::DecodeSemiOctetNibble(pdu[pos + i] & 0x0Fu);
            const char c1 = detail::DecodeSemiOctetNibble((pdu[pos + i] >> 4) & 0x0Fu);
            if (c0 != '\0') out.sender.push_back(c0);
            if (c1 != '\0') out.sender.push_back(c1);
        }
    }
    pos += oa_bytes;

    // 4. PID, DCS, SCTS (7 bytes), UDL
    if (pos + 10u > len) return false;
    pos += 1;  // TP-PID
    const uint8_t dcs = pdu[pos++];
    out.dcs = dcs;
    out.ts_utc = detail::ParseSctsUtc(pdu + pos);
    pos += 7u;
    const uint8_t udl = pdu[pos++];

    const uint8_t* ud = pdu + pos;
    const size_t ud_bytes = len - pos;

    // Determine alphabet: 0 = GSM-7, 1 = 8-bit, 2 = UCS-2
    int alpha = 0;
    if ((dcs & 0xC0u) == 0x00u || (dcs & 0xF0u) == 0xF0u) {
        alpha = (dcs >> 2) & 0x03u;
    } else if ((dcs & 0xF0u) == 0xE0u) {
        alpha = 2;
    } else {
        alpha = 0;
    }

    size_t hdr_octets = 0;
    if (udhi && ud_bytes >= 1u) {
        const size_t udhl = ud[0];
        if (1u + udhl > ud_bytes) return false;
        hdr_octets = 1u + udhl;
        size_t hpos = 1u;
        while (hpos + 2u <= hdr_octets) {
            const uint8_t iei = ud[hpos++];
            const uint8_t iedl = ud[hpos++];
            if (hpos + iedl > hdr_octets) break;
            if (iei == 0x00u && iedl == 3u) {
                out.has_concat = true;
                out.concat_ref = ud[hpos];
                out.concat_total = ud[hpos + 1u];
                out.concat_seq = ud[hpos + 2u];
            } else if (iei == 0x08u && iedl == 4u) {
                out.has_concat = true;
                out.concat_ref = static_cast<uint16_t>((static_cast<uint16_t>(ud[hpos]) << 8) | ud[hpos + 1u]);
                out.concat_total = ud[hpos + 2u];
                out.concat_seq = ud[hpos + 3u];
            }
            hpos += iedl;
        }
    }

    if (alpha == 0) {
        const size_t hdr_bits = hdr_octets * 8u;
        const size_t fill_bits = (hdr_octets > 0u) ? ((7u - (hdr_bits % 7u)) % 7u) : 0u;
        const size_t hdr_septets = (hdr_bits + fill_bits) / 7u;
        const size_t body_septets = (udl > hdr_septets) ? (udl - hdr_septets) : 0u;
        out.text = detail::UnpackGsm7(ud, ud_bytes, hdr_bits + fill_bits, body_septets);
    } else if (alpha == 2) {
        if (hdr_octets > ud_bytes) return false;
        const size_t avail = ud_bytes - hdr_octets;
        const size_t body_len = (udl > hdr_octets && static_cast<size_t>(udl - hdr_octets) < avail)
                                    ? static_cast<size_t>(udl - hdr_octets)
                                    : avail;
        out.text = detail::DecodeUtf16BeToUtf8(ud + hdr_octets, body_len & ~size_t(1u));
    } else {
        if (hdr_octets > ud_bytes) return false;
        const size_t avail = ud_bytes - hdr_octets;
        const size_t body_len = (udl > hdr_octets && static_cast<size_t>(udl - hdr_octets) < avail)
                                    ? static_cast<size_t>(udl - hdr_octets)
                                    : avail;
        out.text.reserve(body_len);
        for (size_t i = 0; i < body_len; ++i) {
            detail::AppendUtf8(out.text, ud[hdr_octets + i]);
        }
    }
    return true;
}

inline bool DecodeDeliverPdu(const std::vector<uint8_t>& pdu, DecodedSms& out) {
    return DecodeDeliverPdu(pdu.data(), pdu.size(), out);
}

}  // namespace epi::modem::sms
