// SPDX-License-Identifier: MIT
// Host unit tests (ASan, /W4 /WX) for src/common/sms_pdu.hxx and src/common/sms_ipc.hxx.
#include <cstdint>
#include <string>
#include <vector>

#include "../src/common/sms_ipc.hxx"
#include "../src/common/sms_pdu.hxx"
#include "test_util.hxx"

namespace spdu = epi::modem::sms;
namespace sipc = epi::modem::sms_ipc;

namespace {

// Helper: turn an encoded SMS-SUBMIT PDU into a synthetic SMS-DELIVER PDU (same UD/DCS/UDHI)
// with a caller-specified OA (raw TON + semi-octets) and SCTS so round-trip decoding is exact.
std::vector<uint8_t> SubmitToDeliver(const std::vector<uint8_t>& submit,
                                     uint8_t oa_digits, uint8_t oa_ton,
                                     const std::vector<uint8_t>& oa_bytes,
                                     const uint8_t scts[7]) {
    size_t pos = 0;
    const uint8_t sca_len = submit[pos++];
    pos += sca_len;
    const uint8_t fo = submit[pos++];
    pos += 1;  // MR
    const uint8_t da_digits = submit[pos++];
    pos += 1;  // DA TON
    pos += (static_cast<size_t>(da_digits) + 1u) / 2u;
    const uint8_t pid = submit[pos++];
    const uint8_t dcs = submit[pos++];
    const uint8_t udl = submit[pos++];

    std::vector<uint8_t> deliv;
    deliv.push_back(0x00u);                        // SCA len = 0
    deliv.push_back((fo & 0x40u) ? 0x40u : 0x00u); // SMS-DELIVER (+ UDHI)
    deliv.push_back(oa_digits);
    deliv.push_back(oa_ton);
    deliv.insert(deliv.end(), oa_bytes.begin(), oa_bytes.end());
    deliv.push_back(pid);
    deliv.push_back(dcs);
    deliv.insert(deliv.end(), scts, scts + 7);
    deliv.push_back(udl);
    deliv.insert(deliv.end(), submit.begin() + static_cast<ptrdiff_t>(pos), submit.end());
    return deliv;
}

}  // namespace

EPI_TEST(Gsm7SinglePartAndExtensions) {
    // Includes '@', basic ASCII, CR/LF, and ALL GSM-7 extension chars (^ { } \ [ ~ ] | €)
    const std::string text = "Hello @world!\r\n^{}\\[~]| \xE2\x82\xAC 123";
    std::vector<std::vector<uint8_t>> pdus;
    CHECK(spdu::EncodeSubmitPdus("+819000000001", text, 1, pdus));
    CHECK_EQ(pdus.size(), size_t(1));
    CHECK_EQ(pdus[0][0], uint8_t(0x00));  // 0x00 SCA
    CHECK_EQ(pdus[0][1], uint8_t(0x01));  // SMS-SUBMIT without UDHI
    CHECK_EQ(pdus[0][3], uint8_t(12));    // 12 digits in +819000000001
    CHECK_EQ(pdus[0][4], uint8_t(0x91));  // international

    // SCTS: 2025-12-31 12:34:56 +09:00 (JST = +36 quarters -> byte 0x63)
    const uint8_t scts_jst[7] = {0x52, 0x21, 0x13, 0x21, 0x43, 0x65, 0x63};
    const auto deliv = SubmitToDeliver(pdus[0], 12, 0x91, {0x18, 0x09, 0x00, 0x00, 0x00, 0x10}, scts_jst);
    spdu::DecodedSms dec{};
    CHECK(spdu::DecodeDeliverPdu(deliv, dec));
    CHECK_EQ(dec.sender, std::string("+819000000001"));
    CHECK_EQ(dec.text, text);
    CHECK(!dec.has_concat);
    // 2025-12-31 03:34:56 UTC == 1767152096
    CHECK_EQ(dec.ts_utc, int64_t(1767152096));

    // Also verify SMSC BCD encoding path and 160-char boundary / 7-spare-bit <CR> padding
    const std::string exact160(160, 'A');
    CHECK(spdu::EncodeSubmitPdus("09000000001", exact160, 2, pdus, "+819000000099"));
    CHECK_EQ(pdus.size(), size_t(1));
    CHECK_EQ(pdus[0][0], uint8_t(7));     // 1 TON + 6 BCD bytes
    CHECK_EQ(pdus[0][1], uint8_t(0x91));
    const uint8_t scts_est[7] = {0x52, 0x21, 0x13, 0x00, 0x00, 0x00, 0x0A};  // 2025-12-31 00:00:00 -05:00
    const auto d160 = SubmitToDeliver(pdus[0], 11, 0x81, {0x90, 0x00, 0x00, 0x00, 0x00, 0xF1}, scts_est);
    CHECK(spdu::DecodeDeliverPdu(d160, dec));
    CHECK_EQ(dec.sender, std::string("09000000001"));
    CHECK_EQ(dec.text, exact160);
    // 2025-12-31 05:00:00 UTC == 1767157200
    CHECK_EQ(dec.ts_utc, int64_t(1767157200));

    // 7-char GSM-7 leaves 7 spare bits in octet 6 (must pad with 0x0D and decode cleanly to 7 chars).
    const std::string seven = "1234567";
    CHECK(spdu::EncodeSubmitPdus("+819000000001", seven, 3, pdus));
    CHECK_EQ(pdus.size(), size_t(1));
    const auto d7 = SubmitToDeliver(pdus[0], 12, 0x91, {0x18, 0x09, 0x00, 0x00, 0x00, 0x10}, scts_jst);
    CHECK(spdu::DecodeDeliverPdu(d7, dec));
    CHECK_EQ(dec.text, seven);
}

EPI_TEST(Gsm7MultipartUdhAndEscBoundary) {
    // 152 'A's + '^' (2 septets = 154) + 10 'B's = 164 septets -> must split without breaking ESC pair.
    const std::string text = std::string(152, 'A') + "^" + std::string(10, 'B');
    std::vector<std::vector<uint8_t>> pdus;
    CHECK(spdu::EncodeSubmitPdus("+819000000001", text, 0x42, pdus));
    CHECK_EQ(pdus.size(), size_t(2));
    CHECK_EQ(pdus[0][1], uint8_t(0x41));  // TP-UDHI set
    CHECK_EQ(pdus[1][1], uint8_t(0x41));

    const uint8_t scts[7] = {0x52, 0x21, 0x13, 0x00, 0x00, 0x00, 0x00};
    std::string combined;
    for (size_t i = 0; i < pdus.size(); ++i) {
        const auto d = SubmitToDeliver(pdus[i], 12, 0x91, {0x18, 0x09, 0x00, 0x00, 0x00, 0x10}, scts);
        spdu::DecodedSms dec{};
        CHECK(spdu::DecodeDeliverPdu(d, dec));
        CHECK(dec.has_concat);
        CHECK_EQ(dec.concat_ref, uint16_t(0x42));
        CHECK_EQ(dec.concat_total, uint8_t(2));
        CHECK_EQ(dec.concat_seq, uint8_t(i + 1));
        combined += dec.text;
    }
    CHECK_EQ(combined, text);
}

EPI_TEST(Ucs2JapaneseEmojiAndMultipart) {
    // Japanese UTF-8 + emoji (surrogate pair U+1F600 = \xF0\x9F\x98\x80)
    const std::string jp = "\xE3\x81\x93\xE3\x82\x93\xE3\x81\xAB\xE3\x81\xA1\xE3\x81\xAF\xE4\xB8\x96\xE7\x95\x8C\xF0\x9F\x98\x80";
    std::vector<std::vector<uint8_t>> pdus;
    CHECK(spdu::EncodeSubmitPdus("+819000000001", jp, 5, pdus));
    CHECK_EQ(pdus.size(), size_t(1));
    const uint8_t scts[7] = {0x52, 0x21, 0x13, 0x00, 0x00, 0x00, 0x00};
    const auto d = SubmitToDeliver(pdus[0], 12, 0x91, {0x18, 0x09, 0x00, 0x00, 0x00, 0x10}, scts);
    spdu::DecodedSms dec{};
    CHECK(spdu::DecodeDeliverPdu(d, dec));
    CHECK_EQ(dec.dcs, uint8_t(0x08));
    CHECK_EQ(dec.text, jp);

    // 66 BMP JP chars ('あ' = U+3042) + 1 emoji (2 UTF-16 units -> 68 units total) + 5 'あ' = 73 units.
    // Must split cleanly without slicing the surrogate pair at unit 66/67.
    std::string long_jp;
    for (int i = 0; i < 66; ++i) long_jp += "\xE3\x81\x82";
    long_jp += "\xF0\x9F\x98\x80";
    for (int i = 0; i < 5; ++i) long_jp += "\xE3\x81\x82";

    CHECK(spdu::EncodeSubmitPdus("+819000000001", long_jp, 0x77, pdus));
    CHECK_EQ(pdus.size(), size_t(2));
    std::string rebuilt;
    for (size_t i = 0; i < pdus.size(); ++i) {
        const auto dp = SubmitToDeliver(pdus[i], 12, 0x91, {0x18, 0x09, 0x00, 0x00, 0x00, 0x10}, scts);
        spdu::DecodedSms decp{};
        CHECK(spdu::DecodeDeliverPdu(dp, decp));
        CHECK(decp.has_concat && decp.concat_ref == 0x77 && decp.concat_total == 2);
        rebuilt += decp.text;
    }
    CHECK_EQ(rebuilt, long_jp);
}

EPI_TEST(DecodeAlphanumericSenderAnd16BitConcat) {
    // Alphanumeric OA "TestSMS" (7 septets -> 49 bits -> 7 bytes = 13 semi-octets)
    std::vector<uint8_t> alpha_septets = {'T', 'e', 's', 't', 'S', 'M', 'S'};
    uint8_t dummy_udl = 0;
    const auto alpha_bytes = spdu::detail::PackGsm7WithUdh({}, alpha_septets, 0, alpha_septets.size(), dummy_udl);
    const uint8_t oa_semi = static_cast<uint8_t>((alpha_septets.size() * 7u + 3u) / 4u);  // 13 semi-octets

    // Build SMS-DELIVER with IEI 0x08 (16-bit concat ref=0x1234, total=3, seq=2) and 8-bit DCS=0x04
    const uint8_t scts[7] = {0x52, 0x21, 0x13, 0x00, 0x00, 0x00, 0x00};
    std::vector<uint8_t> pdu = {0x00u, 0x40u, oa_semi, 0xD0u};
    pdu.insert(pdu.end(), alpha_bytes.begin(), alpha_bytes.end());
    pdu.push_back(0x00u);  // PID
    pdu.push_back(0x04u);  // DCS = 8-bit data
    pdu.insert(pdu.end(), scts, scts + 7);
    pdu.push_back(10u);    // UDL = 7 UDH + 3 body
    const uint8_t ud[] = {0x06u, 0x08u, 0x04u, 0x12u, 0x34u, 0x03u, 0x02u, 'O', 'K', '!'};
    pdu.insert(pdu.end(), ud, ud + sizeof(ud));

    spdu::DecodedSms dec{};
    CHECK(spdu::DecodeDeliverPdu(pdu, dec));
    CHECK_EQ(dec.sender, std::string("TestSMS"));
    CHECK(dec.has_concat);
    CHECK_EQ(dec.concat_ref, uint16_t(0x1234));
    CHECK_EQ(dec.concat_total, uint8_t(3));
    CHECK_EQ(dec.concat_seq, uint8_t(2));
    CHECK_EQ(dec.text, std::string("OK!"));
}

EPI_TEST(SmsIpcCommandsJsonAndStore) {
    sipc::ParsedCommand cmd{};
    std::string err;
    CHECK(sipc::ParseCommandJson("{\"cmd\":\"status\",\"req_id\":1}", cmd, err));
    CHECK(sipc::ParseCommandJson("{\"cmd\":\"list\",\"req_id\":2}", cmd, err));
    CHECK(sipc::ParseCommandJson("{\"cmd\":\"send\",\"to\":\"+819000000001\",\"text\":\"hi\",\"sub\":1,\"req_id\":3}", cmd, err));
    CHECK_EQ(cmd.sub, uint32_t(1));
    CHECK(sipc::ParseCommandJson("{\"cmd\":\"mark_read\",\"peer\":\"+819000000001\",\"req_id\":4}", cmd, err));
    CHECK(sipc::ParseCommandJson("{\"cmd\":\"delete_thread\",\"peer\":\"+819000000001\",\"req_id\":5}", cmd, err));
    CHECK(sipc::ParseCommandJson("{\"cmd\":\"delete_msg\",\"id\":42,\"req_id\":6}", cmd, err));
    CHECK_EQ(cmd.id, uint64_t(42));
    CHECK(!sipc::ParseCommandJson("{\"cmd\":\"send\",\"to\":\"\",\"text\":\"hi\"}", cmd, err));
    CHECK(!sipc::ParseCommandJson("{\"cmd\":\"delete_msg\",\"id\":0}", cmd, err));

    std::array<sipc::SmsSubState, 2> subs{};
    subs[0] = {true, true, true, "+819000000099"};
    subs[1] = {true, false, true, ""};
    CHECK_EQ(sipc::SerializeStateJson(subs, 2), std::string(
        "{\"type\":\"state\",\"subs\":["
        "{\"sub\":0,\"ready\":true,\"smsoip\":true,\"registered\":true,\"smsc\":\"+819000000099\"},"
        "{\"sub\":1,\"ready\":true,\"smsoip\":false,\"registered\":true,\"smsc\":\"\"}],\"unread\":2}"));

    sipc::SmsStore store;
    bool trimmed = false;
    const auto m1 = store.Add(0, "in", "+819000000001", "first", 100, "received", false, trimmed);
    CHECK(!trimmed && m1.id == 1 && store.UnreadCount() == 1);
    CHECK(store.ContainsDuplicate(0, "in", "+819000000001", "first", 100));
    CHECK_EQ(sipc::SerializeMessageEventJson(m1), std::string(
        "{\"type\":\"message\",\"msg\":{\"id\":1,\"sub\":0,\"dir\":\"in\",\"peer\":\"+819000000001\","
        "\"text\":\"first\",\"ts\":100,\"status\":\"received\",\"read\":false}}"));
    CHECK_EQ(sipc::SerializeReplyJson(true, 3, "send", true, 1, 2, 0, ""), std::string(
        "{\"type\":\"reply\",\"req_id\":3,\"cmd\":\"send\",\"ok\":true,\"msg_id\":1,\"parts\":2,\"err\":0,\"error_text\":\"\"}"));

    // JSONL reload preserves next_id and contents
    const std::string dump = store.DumpJsonlContent();
    sipc::SmsStore reloaded;
    reloaded.LoadJsonlContent(dump);
    CHECK_EQ(reloaded.Items().size(), size_t(1));
    const auto m2 = reloaded.Add(1, "out", "+819000000002", "reply", 200, "sent", true, trimmed);
    CHECK_EQ(m2.id, uint64_t(2));
    CHECK_EQ(reloaded.MarkReadByPeer("+819000000001"), uint32_t(1));
    CHECK_EQ(reloaded.UnreadCount(), uint32_t(0));
    CHECK(reloaded.DeleteById(1));
    CHECK_EQ(reloaded.DeleteThread("+819000000002"), uint32_t(1));
    CHECK(reloaded.Items().empty());

    // Trim cap at 500
    for (int i = 0; i < 505; ++i) {
        (void)reloaded.Add(0, "in", "+819000000001", "m", 1000 + i, "received", true, trimmed);
    }
    CHECK_EQ(reloaded.Items().size(), size_t(500));
    CHECK_EQ(reloaded.Items().front().ts, int64_t(1005));
}

EPI_TEST(MultipartAssemblerOutOfOrderAndTimeout) {
    sipc::MultipartAssembler asmblr;
    sipc::AssembledSms out{};
    CHECK(!asmblr.PushPart(0, "+819000000001", 9, 3, 3, "C", 100, 1000, out));
    CHECK(!asmblr.PushPart(0, "+819000000001", 9, 3, 1, "A", 100, 1100, out));
    CHECK(asmblr.PushPart(0, "+819000000001", 9, 3, 2, "B", 100, 1200, out));
    CHECK_EQ(out.text, std::string("ABC"));

    // Timeout flush after 15s
    CHECK(!asmblr.PushPart(1, "+819000000002", 4, 2, 1, "partial", 200, 5000, out));
    CHECK(asmblr.FlushExpired(19999).empty());
    const auto exp = asmblr.FlushExpired(20000);
    CHECK_EQ(exp.size(), size_t(1));
    CHECK_EQ(exp[0].sub, uint32_t(1));
    CHECK_EQ(exp[0].text, std::string("partial"));
}

int main() { return epi::test::Registry::Get().RunAll("sms_pdu_test"); }
