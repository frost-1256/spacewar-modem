// SPDX-License-Identifier: MIT
// Host unit tests (ASan, /W4 /WX) for src/common/phone_ipc.hxx:
// JSON escaping, command parsing/validation, state/reply serialization,
// and live Call -> Voice Audio state machine transitions.
#include <cstdint>
#include <string>
#include <vector>

#include "../src/common/phone_ipc.hxx"
#include "test_util.hxx"

using namespace epi::modem;
namespace pipc = epi::modem::phone_ipc;
namespace qvoice = epi::modem::qmi::ims::voice;

EPI_TEST(JsonEscapeAndRoundTrip) {
    CHECK_EQ(pipc::JsonEscape("11112"), std::string("11112"));
    CHECK_EQ(pipc::JsonEscape("a\"b\\c\n\r\t\b\f\x01"), std::string("a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001"));
    CHECK_EQ(pipc::JsonEscape("+819012345678"), std::string("+819012345678"));
}

EPI_TEST(ParseAllCommandsValid) {
    pipc::ParsedCommand cmd{};
    std::string err;

    CHECK(pipc::ParseCommandJson("{\"cmd\":\"status\",\"req_id\":10}", cmd, err));
    CHECK_EQ(cmd.cmd, std::string("status"));
    CHECK(cmd.has_req_id && cmd.req_id == 10);

    CHECK(pipc::ParseCommandJson("{\"cmd\":\"dial\",\"number\":\"11112\",\"volte\":true,\"sub\":0,\"req_id\":1}", cmd, err));
    CHECK_EQ(cmd.cmd, std::string("dial"));
    CHECK_EQ(cmd.number, std::string("11112"));
    CHECK(cmd.has_volte && cmd.volte);
    CHECK(cmd.has_sub && cmd.sub == 0);
    CHECK_EQ(cmd.req_id, int64_t(1));

    CHECK(pipc::ParseCommandJson("{\"cmd\":\"answer\",\"call_id\":2,\"volte\":false,\"sub\":1,\"req_id\":2}", cmd, err));
    CHECK(cmd.has_call_id && cmd.call_id == 2 && cmd.has_volte && !cmd.volte && cmd.sub == 1);

    // end without call_id means end all live calls
    CHECK(pipc::ParseCommandJson("{\"cmd\":\"end\",\"sub\":0,\"req_id\":3}", cmd, err));
    CHECK(!cmd.has_call_id && cmd.call_id == 0);

    CHECK(pipc::ParseCommandJson("{\"cmd\":\"end\",\"call_id\":1,\"req_id\":4}", cmd, err));
    CHECK(cmd.has_call_id && cmd.call_id == 1);

    CHECK(pipc::ParseCommandJson("{\"cmd\":\"dtmf\",\"call_id\":1,\"digits\":\"12#\",\"sub\":0,\"req_id\":5}", cmd, err));
    CHECK(cmd.call_id == 1 && cmd.digits == "12#");

    // Partial & full audio updates
    CHECK(pipc::ParseCommandJson("{\"cmd\":\"audio\",\"route\":\"speaker\",\"req_id\":6}", cmd, err));
    CHECK(cmd.has_route && cmd.route == pipc::kRouteSpeaker && !cmd.has_mute && !cmd.has_vol);

    CHECK(pipc::ParseCommandJson("{\"cmd\":\"audio\",\"route\":\"handset\",\"mute\":true,\"vol\":7,\"req_id\":7}", cmd, err));
    CHECK(cmd.has_route && cmd.route == pipc::kRouteHandset && cmd.has_mute && cmd.mute && cmd.has_vol && cmd.vol == 7);

    // Unknown extra field skipped cleanly
    CHECK(pipc::ParseCommandJson("{\"cmd\":\"status\",\"extra\":[1,true,null,{\"k\":\"v\"}]}", cmd, err));
    CHECK_EQ(cmd.cmd, std::string("status"));

    // Escaped string in number
    CHECK(pipc::ParseCommandJson("{\"cmd\":\"dial\",\"number\":\"\\u0031\\u0031\\u0031\"}", cmd, err));
    CHECK_EQ(cmd.number, std::string("111"));
}

EPI_TEST(ParseCommandsRejectInvalid) {
    pipc::ParsedCommand cmd{};
    std::string err;

    CHECK(!pipc::ParseCommandJson("", cmd, err));
    CHECK(!pipc::ParseCommandJson("{}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"bogus\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"dial\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"dial\",\"number\":\"\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"dial\",\"number\":\"" + std::string(82, '1') + "\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"dial\",\"number\":\"111\",\"sub\":2}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"answer\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"answer\",\"call_id\":0}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"dtmf\",\"call_id\":1}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"dtmf\",\"call_id\":1,\"digits\":\"" + std::string(33, '1') + "\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"audio\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"audio\",\"route\":\"bluetooth\"}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"audio\",\"vol\":8}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"audio\",\"vol\":-1}", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"status\"} garbage", cmd, err));
    CHECK(!pipc::ParseCommandJson("{\"cmd\":\"status\",\"req_id\":01}", cmd, err));
}

EPI_TEST(SerializeStateAndReplyExactSchema) {
    pipc::PhoneState st{};
    st.ims = {true, 2, true, true, 1};
    st.ims_subs[0] = {true, 2, true, true, 1};
    st.ims_subs[1] = {false, 0, false, false, 0};
    st.audio = {true, pipc::kRouteSpeaker, false, 3, 0};
    st.calls.push_back(pipc::CallEntry{1, pipc::kCallStateConversation, 2, 1, 4, "111\"12", 0, 1000});

    const std::string json = pipc::SerializeStateJson(st, 5500);
    CHECK_EQ(json, std::string(
        "{\"type\":\"state\",\"ims\":{\"registered\":true,\"status\":2,\"voip\":true,\"smsoip\":true,\"rat\":1},"
        "\"ims_subs\":[{\"sub\":0,\"registered\":true,\"status\":2,\"voip\":true,\"smsoip\":true,\"rat\":1},"
        "{\"sub\":1,\"registered\":false,\"status\":0,\"voip\":false,\"smsoip\":false,\"rat\":0}],"
        "\"audio\":{\"active\":true,\"route\":\"speaker\",\"mute\":false,\"vol\":3,\"last_err\":0},"
        "\"calls\":[{\"id\":1,\"state\":3,\"state_name\":\"CONVERSATION\",\"type\":2,\"dir\":1,\"mode\":4,"
        "\"number\":\"111\\\"12\",\"sub\":0,\"duration_sec\":4}]}"));

    const std::string rep = pipc::SerializeReplyJson(true, 1, "dial", true, 0, true, 1);
    CHECK_EQ(rep, std::string("{\"type\":\"reply\",\"req_id\":1,\"cmd\":\"dial\",\"ok\":true,\"call_id\":1,\"err\":0}"));

    const std::string rep2 = pipc::SerializeReplyJson(true, 5, "audio", false, -1, false, 0, "vol\"fail");
    CHECK_EQ(rep2, std::string("{\"type\":\"reply\",\"req_id\":5,\"cmd\":\"audio\",\"ok\":false,\"err\":-1,\"msg\":\"vol\\\"fail\"}"));
}

EPI_TEST(CallToAudioStateMachine) {
    std::vector<pipc::CallEntry> table;

    // ORIGINATING does not auto-start audio.
    qvoice::CallInfo c1{1, pipc::kCallStateOriginating, 2, 1, 4, 0, 0, "11112", 0};
    CHECK(pipc::UpdateCallTable(table, 0, {c1}, 1000));
    CHECK(!pipc::ShouldAutoStartAudio(table, false));
    CHECK(!pipc::ShouldAutoStopAudio(table, false));

    // INCOMING does not auto-start audio.
    qvoice::CallInfo c_in{1, pipc::kCallStateIncoming, 2, 2, 4, 0, 0, "09012345678", 0};
    CHECK(pipc::UpdateCallTable(table, 0, {c_in}, 1500));
    CHECK(!pipc::ShouldAutoStartAudio(table, false));

    // ALERTING triggers auto-START.
    c1.call_state = pipc::kCallStateAlerting;
    c1.remote_number.clear();  // Verify previous remote number preserved while live.
    CHECK(pipc::UpdateCallTable(table, 0, {c1}, 2000));
    CHECK_EQ(table[0].number, std::string("09012345678"));
    CHECK(pipc::ShouldAutoStartAudio(table, false));
    CHECK(!pipc::ShouldAutoStartAudio(table, true));
    CHECK_EQ(pipc::ActiveAudioSessionId(table, 0), uint32_t(0));

    // CONVERSATION sets connected_tick_ms and keeps audio active; HOLD keeps audio active.
    c1.call_state = pipc::kCallStateConversation;
    CHECK(pipc::UpdateCallTable(table, 0, {c1}, 5000));
    CHECK_EQ(table[0].connected_tick_ms, uint64_t(5000));
    CHECK(!pipc::ShouldAutoStopAudio(table, true));

    // Repeated CONVERSATION update preserves connected_tick_ms and reports changed == false.
    c1.remote_number = "09012345678";
    CHECK(!pipc::UpdateCallTable(table, 0, {c1}, 9000));
    CHECK_EQ(table[0].connected_tick_ms, uint64_t(5000));
    CHECK_EQ(pipc::CallDurationSec(table[0], 9500), uint64_t(4));

    // Dual-SIM isolation: sub 1 call does not clobber sub 0.
    qvoice::CallInfo s1{2, pipc::kCallStateAlerting, 2, 1, 4, 0, 0, "117", 0};
    CHECK(pipc::UpdateCallTable(table, 1, {s1}, 10000));
    CHECK_EQ(table.size(), size_t(2));

    // HOLD keeps audio active even if sub 1 ends.
    c1.call_state = pipc::kCallStateHold;
    CHECK(pipc::UpdateCallTable(table, 0, {c1}, 11000));
    CHECK(pipc::UpdateCallTable(table, 1, {}, 11000));
    CHECK(!pipc::ShouldAutoStopAudio(table, true));

    // END triggers auto-STOP.
    c1.call_state = pipc::kCallStateEnd;
    CHECK(pipc::UpdateCallTable(table, 0, {c1}, 12000));
    CHECK(pipc::ShouldAutoStopAudio(table, true));
    CHECK_EQ(pipc::CallDurationSec(table[0], 15000), uint64_t(0));

    // Empty list also triggers auto-STOP.
    CHECK(pipc::UpdateCallTable(table, 0, {}, 13000));
    CHECK(table.empty());
    CHECK(pipc::ShouldAutoStopAudio(table, true));
    CHECK(!pipc::ShouldAutoStopAudio(table, false));

    // Session selection for sub 1
    CHECK(pipc::UpdateCallTable(table, 1, {s1}, 14000));
    CHECK_EQ(pipc::ActiveAudioSessionId(table, 0), uint32_t(1));
}

int main() { return epi::test::Registry::Get().RunAll("phone_ipc_test"); }
