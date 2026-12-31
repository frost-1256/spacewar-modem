#include "../src/common/ipa_pm_state.hxx"
#include <stdio.h>
using namespace epi::modem::ipa;
#define CHECK(x) do { ++checks; if (!(x)) { printf("FAILED line %d\n", __LINE__); return 1; } } while (0)
int main() {
    unsigned checks = 0;
    IpaPm p{};
    uint32_t slot = 0;
    CHECK(!p.Accessible() && !p.Queue(slot));
    p.Start();
    CHECK(!p.BeginIdle(0, UINT64_MAX, false));
    CHECK(!p.BeginIdle(2000, 1999, false));
    CHECK(!p.BeginIdle(2000, 2000, true));
    CHECK(!p.Hold(PmReason::Smp2pClockQuery));
    CHECK(!p.BeginIdle(2000, 2000, false));
    p.query = false;
    CHECK(p.BeginIdle(2000, 2000, false));
    CHECK(!p.Accessible() && p.Queue(slot) && slot == 0 && p.wake);
    p.Offline();
    CHECK(!p.Accessible() && p.Queue(slot) && slot == 1);
    CHECK(p.Hold(PmReason::Smp2pClockQuery) && p.query);
    p.BeginResume();
    CHECK(!p.Accessible() && p.Queue(slot) && slot == 2);
    for (unsigned i = 3; i < p.Capacity; ++i) CHECK(p.Queue(slot) && slot == i);
    CHECK(!p.Queue(slot));
    p.Ready();
    CHECK(p.Accessible() && !p.wake);
    p.query = false;
    CHECK(!p.BeginIdle(1, 2, false));
    p.Pop();
    CHECK(p.Queue(slot) && slot == 0);
    while (p.pending) p.Pop();
    CHECK(p.BeginIdle(1, 2, false));
    p.Offline();
    CHECK(p.Hold(PmReason::SuspendIrq) && !p.Accessible());
    p.BeginResume();
    CHECK(p.Hold(PmReason::Ioctl) && !p.Accessible());
    p.Ready();
    CHECK(p.BeginIdle(1, 1, false));
    p.Offline();
    CHECK(p.Queue(slot));
    p.Hold(PmReason::D0Exit);
    CHECK(!p.Accessible() && !p.pending && !p.Queue(slot));
    p.Start();
    CHECK(p.Accessible() && !p.query && !p.wake);
    // Exercise each wake source at each transition boundary. Model the fast
    // path as an admitted reader and check it never reaches unpowered MMIO.
    const PmReason reasons[] = {PmReason::UlTx, PmReason::SuspendIrq,
                                PmReason::Smp2pClockQuery, PmReason::Ioctl};
    unsigned unclocked = 0;
    for (auto reason : reasons) {
        for (int phase = 0; phase < 3; ++phase) {
            p.Start();
            CHECK(p.BeginIdle(20, 21, false));
            if (phase >= 1) p.Offline();
            if (phase == 2) p.BeginResume();
            CHECK(p.Hold(reason));
            CHECK(p.wake && !p.Accessible());
            if (phase == 0) p.Offline();
            if (p.Accessible()) ++unclocked;
            p.BeginResume();
            CHECK(p.Queue(slot) && !p.Accessible());
            if (p.Accessible()) ++unclocked;
            p.Ready();
            CHECK(p.pending == 1 && p.Accessible());
            p.Pop();
            CHECK(p.BeginIdle(1, 1, false) == (reason != PmReason::Smp2pClockQuery));
            p.Hold(PmReason::D0Exit);
            CHECK(!p.Accessible() && !p.Hold(reason));
        }
    }
    CHECK(!unclocked);
    printf("ipa_pm_state: %u checks passed, 0 failures\n", checks);
}
