// SPDX-License-Identifier: MIT
// Lightweight host unit-test harness (pure C++17, zero external dependencies).
#pragma once

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace epi::test {

struct Registry {
    struct Case {
        const char* name;
        void (*fn)();
    };
    std::vector<Case> cases;
    int failures = 0;

    static Registry& Get() {
        static Registry r;
        return r;
    }

    int RunAll(const char* suite_name) {
        int passed = 0;
        for (const auto& c : cases) {
            const int before = failures;
            c.fn();
            if (failures == before) {
                ++passed;
            } else {
                std::fprintf(stderr, "  [FAIL] %s\n", c.name);
            }
        }
        std::printf("%s: %d/%zu passed, %d assertion failures\n", suite_name, passed, cases.size(), failures);
        return failures == 0 ? 0 : 1;
    }
};

struct Registrar {
    Registrar(const char* name, void (*fn)()) { Registry::Get().cases.push_back({name, fn}); }
};

inline void Fail(const char* expr, const char* file, int line) {
    ++Registry::Get().failures;
    std::fprintf(stderr, "  ASSERT FAILED: %s (%s:%d)\n", expr, file, line);
}

}  // namespace epi::test

#define EPI_TEST(name)                                      \
    static void Test_##name();                              \
    static ::epi::test::Registrar Reg_##name(#name, Test_##name); \
    static void Test_##name()

#define CHECK(cond)                                            \
    do {                                                       \
        if (!(cond)) ::epi::test::Fail(#cond, __FILE__, __LINE__); \
    } while (0)

#define CHECK_EQ(a, b)                                               \
    do {                                                             \
        if (!((a) == (b))) ::epi::test::Fail(#a " == " #b, __FILE__, __LINE__); \
    } while (0)
