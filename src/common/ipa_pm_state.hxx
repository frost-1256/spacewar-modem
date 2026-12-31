#pragma once
#include <stdint.h>

namespace epi::modem::ipa {
enum class PmState : uint32_t { Active, Suspending, Suspended, Resuming };
enum class PmReason { UlTx, Smp2pClockQuery, SuspendIrq, Ioctl, D0Exit };

// Callers serialize transitions. A closed gate also requires draining readers
// admitted before BeginIdle before issuing any hardware suspend command.
struct IpaPm {
    PmState state;
    bool running, clocked, query, wake;
    uint32_t head, pending;
    static constexpr uint32_t Capacity = 16;
    void Start() noexcept { *this = {}; running = clocked = true; }
    bool Accessible() const noexcept { return running && clocked && state == PmState::Active; }
    bool BeginIdle(uint32_t ms, uint64_t elapsed, bool busy) noexcept {
        if (!Accessible() || !ms || elapsed < ms || busy || query || pending || wake) return false;
        state = PmState::Suspending;
        return true;
    }
    bool Hold(PmReason reason) noexcept {
        if (reason == PmReason::D0Exit) {
            running = false;
            pending = 0;
            return false;
        }
        if (!running) return false;
        if (reason == PmReason::Smp2pClockQuery) query = true;
        if (!Accessible()) wake = true;
        return wake;
    }
    bool Queue(uint32_t& slot) noexcept {
        if (!running || pending == Capacity) return false;
        slot = (head + pending++) % Capacity;
        Hold(PmReason::UlTx);
        return true;
    }
    void Pop() noexcept { head = (head + 1) % Capacity; --pending; }
    void Offline() noexcept { clocked = false; state = PmState::Suspended; }
    void BeginResume() noexcept { state = PmState::Resuming; }
    void Ready() noexcept { clocked = true; state = PmState::Active; wake = false; }
};
}
