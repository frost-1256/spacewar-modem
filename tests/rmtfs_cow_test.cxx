// SPDX-License-Identifier: MIT
// Host unit tests for QMI RMTFS (0x0E) CSI server state machine and Copy-on-Write EFS store.
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

#include "../src/common/rmtfs_cow.hxx"
#include "test_util.hxx"

using namespace epi::modem;

namespace {

qmi::ResultCode MustHandle(rmtfs::RmtfsServer& srv, const std::vector<uint8_t>& req, qmi::MessageView& out_mv,
                           std::vector<uint8_t>& out_buf) {
    const bool ok = srv.HandleMessage(qmi::ByteSpan(req), out_buf);
    CHECK(ok);
    CHECK(qmi::ParseMessage(qmi::ByteSpan(out_buf), out_mv));
    qmi::ResultCode rc{};
    CHECK(qmi::ParseResultCode(out_mv, rc));
    return rc;
}

}  // namespace

EPI_TEST(PathMappingAndTraversalRejection) {
    rmtfs::PartitionId p{};
    CHECK(rmtfs::MapEfsPath("/boot/modem_fs1", p) && p == rmtfs::PartitionId::ModemSt1);
    CHECK(rmtfs::MapEfsPath("modemst1", p) && p == rmtfs::PartitionId::ModemSt1);
    CHECK(rmtfs::MapEfsPath("/boot/modem_fs2", p) && p == rmtfs::PartitionId::ModemSt2);
    CHECK(rmtfs::MapEfsPath("modemst2", p) && p == rmtfs::PartitionId::ModemSt2);
    CHECK(rmtfs::MapEfsPath("/boot/modem_fsg", p) && p == rmtfs::PartitionId::Fsg);
    CHECK(rmtfs::MapEfsPath("fsg", p) && p == rmtfs::PartitionId::Fsg);
    CHECK(rmtfs::MapEfsPath("/boot/modem_fsc", p) && p == rmtfs::PartitionId::Fsc);
    CHECK(rmtfs::MapEfsPath("fsc", p) && p == rmtfs::PartitionId::Fsc);

    CHECK(rmtfs::IsReadOnlyPartition(rmtfs::PartitionId::Fsg));
    CHECK(rmtfs::IsReadOnlyPartition(rmtfs::PartitionId::Fsc));
    CHECK(!rmtfs::IsReadOnlyPartition(rmtfs::PartitionId::ModemSt1));
    CHECK(!rmtfs::IsReadOnlyPartition(rmtfs::PartitionId::ModemSt2));

    // Unsafe paths must be rejected.
    CHECK(!rmtfs::MapEfsPath("", p));
    CHECK(!rmtfs::MapEfsPath("../modemst1", p));
    CHECK(!rmtfs::MapEfsPath("/boot/../etc/passwd", p));
    CHECK(!rmtfs::MapEfsPath("\\\\.\\PhysicalDrive5", p));
    CHECK(!rmtfs::MapEfsPath("C:\\modemst1.bin", p));
    CHECK(!rmtfs::MapEfsPath("/boot/modem_fs3", p));
}

EPI_TEST(FullRoundTripAndCowIsolationInMemory) {
    rmtfs::MemoryPartitionBackend store;
    std::vector<uint8_t> fs1(4096, 0x11);
    std::vector<uint8_t> fs2(4096, 0x22);
    std::vector<uint8_t> fsg(4096, 0xAA);
    std::vector<uint8_t> fsc(2048, 0xCC);
    store.SetGolden(rmtfs::PartitionId::ModemSt1, fs1);
    store.SetGolden(rmtfs::PartitionId::ModemSt2, fs2);
    store.SetGolden(rmtfs::PartitionId::Fsg, fsg);
    store.SetGolden(rmtfs::PartitionId::Fsc, fsc);

    rmtfs::LocalSharedMemory shm(0xA0800000ULL, 65536);
    rmtfs::RmtfsServer srv(store, shm);

    qmi::MessageView mv;
    std::vector<uint8_t> resp;

    // 1. ALLOC_BUFF_VEC (legacy single-TLV + Qualcomm 2-TLV {caller_id, buff_size} form)
    auto rc = MustHandle(srv, rmtfs::BuildAllocBuffVecReq(1, 32768), mv, resp);
    CHECK(rc.Ok());
    uint64_t pa = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU64(pa) && pa == 0xA0800000ULL);

    const auto qcom_alloc = qmi::MessageBuilder(qmi::kFlagRequest, 99, rmtfs::msg::kAllocBuffVec)
                                .AddU32(0x01, 1)
                                .AddU32(0x02, 32768)
                                .Finish();
    rc = MustHandle(srv, qcom_alloc, mv, resp);
    CHECK(rc.Ok());
    pa = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU64(pa) && pa == 0xA0800000ULL);

    // 2. OPEN /boot/modem_fs1
    rc = MustHandle(srv, rmtfs::BuildOpenReq(2, "/boot/modem_fs1"), mv, resp);
    CHECK(rc.Ok());
    uint32_t cid1 = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(cid1) && cid1 > 0);

    // 3. RW_IOVEC READ sectors [1..2] (1024 B) -> shm offset 512 (relative) and absolute PA (PhysBase + 1536)
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(3, cid1, rmtfs::kDirRead, {{1, 512, 2}}, 0), mv, resp);
    CHECK(rc.Ok());
    CHECK_EQ(shm.Raw()[512], uint8_t(0x11));
    CHECK_EQ(shm.Raw()[512 + 1023], uint8_t(0x11));

    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(100, cid1, rmtfs::kDirRead, {{1, 0xA0800000u + 1536u, 1}}, 0), mv, resp);
    CHECK(rc.Ok());
    CHECK_EQ(shm.Raw()[1536], uint8_t(0x11));
    CHECK_EQ(shm.Raw()[1536 + 511], uint8_t(0x11));

    // 4. RW_IOVEC WRITE sector 2 (512 B) from shm offset 2048 with pattern 0x5A + force_sync=1
    std::memset(shm.Raw().data() + 2048, 0x5A, 512);
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(4, cid1, rmtfs::kDirWrite, {{2, 2048, 1}}, 1), mv, resp);
    CHECK(rc.Ok());
    // Active updated; golden untouched!
    CHECK_EQ(store.Active(rmtfs::PartitionId::ModemSt1)[1024], uint8_t(0x5A));
    CHECK_EQ(store.Active(rmtfs::PartitionId::ModemSt1)[1023], uint8_t(0x11));
    CHECK_EQ(store.Golden(rmtfs::PartitionId::ModemSt1)[1024], uint8_t(0x11));
    CHECK_EQ(store.FlushCount(rmtfs::PartitionId::ModemSt1), uint32_t(1));

    // 5. GET_DEV_ERROR
    rc = MustHandle(srv, rmtfs::BuildGetDevErrorReq(5, cid1), mv, resp);
    CHECK(rc.Ok());
    uint32_t dev_err = 99;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(dev_err) && dev_err == 0);

    // 6. FORCE_SYNC
    rc = MustHandle(srv, rmtfs::BuildForceSyncReq(6, {cid1}), mv, resp);
    CHECK(rc.Ok());
    CHECK_EQ(store.FlushCount(rmtfs::PartitionId::ModemSt1), uint32_t(2));

    // 7. CLOSE
    rc = MustHandle(srv, rmtfs::BuildCloseReq(7, cid1), mv, resp);
    CHECK(rc.Ok());
    CHECK_EQ(srv.ActiveHandleCount(), size_t(0));
    // Double close fails with INVALID_HANDLE
    rc = MustHandle(srv, rmtfs::BuildCloseReq(8, cid1), mv, resp);
    CHECK(!rc.Ok() && rc.error == qmi::err::kInvalidHandle);
}

EPI_TEST(ReadOnlyPartitionsRejectWrites) {
    rmtfs::MemoryPartitionBackend store;
    store.SetGolden(rmtfs::PartitionId::Fsg, std::vector<uint8_t>(2048, 0xAA));
    store.SetGolden(rmtfs::PartitionId::Fsc, std::vector<uint8_t>(2048, 0xCC));
    rmtfs::LocalSharedMemory shm(0xA0800000ULL, 8192);
    rmtfs::RmtfsServer srv(store, shm);

    qmi::MessageView mv;
    std::vector<uint8_t> resp;

    for (const char* path : {"/boot/modem_fsg", "/boot/modem_fsc"}) {
        auto rc = MustHandle(srv, rmtfs::BuildOpenReq(10, path), mv, resp);
        CHECK(rc.Ok());
        uint32_t cid = 0;
        CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(cid));

        // Reads succeed
        rc = MustHandle(srv, rmtfs::BuildRwIovecReq(11, cid, rmtfs::kDirRead, {{0, 0, 2}}, 0), mv, resp);
        CHECK(rc.Ok());

        // Writes MUST be rejected with ACCESS_DENIED
        std::memset(shm.Raw().data(), 0xFF, 512);
        rc = MustHandle(srv, rmtfs::BuildRwIovecReq(12, cid, rmtfs::kDirWrite, {{0, 0, 1}}, 1), mv, resp);
        CHECK(!rc.Ok());
        CHECK_EQ(rc.error, qmi::err::kAccessDenied);
    }

    CHECK_EQ(store.Golden(rmtfs::PartitionId::Fsg)[0], uint8_t(0xAA));
    CHECK_EQ(store.Golden(rmtfs::PartitionId::Fsc)[0], uint8_t(0xCC));
    CHECK_EQ(srv.Stats().rejected_ro_writes, uint64_t(2));
}

EPI_TEST(BoundsOverflowAndAtomicIovecValidation) {
    rmtfs::MemoryPartitionBackend store;
    store.SetGolden(rmtfs::PartitionId::ModemSt1, std::vector<uint8_t>(2048, 0x33));  // 4 sectors
    rmtfs::LocalSharedMemory shm(0xA0800000ULL, 4096);
    rmtfs::RmtfsServer srv(store, shm);

    qmi::MessageView mv;
    std::vector<uint8_t> resp;

    // Alloc larger than shared buffer -> NO_MEMORY
    auto rc = MustHandle(srv, rmtfs::BuildAllocBuffVecReq(1, 8192), mv, resp);
    CHECK(!rc.Ok() && rc.error == qmi::err::kNoMemory);

    rc = MustHandle(srv, rmtfs::BuildOpenReq(2, "modemst1"), mv, resp);
    CHECK(rc.Ok());
    uint32_t cid = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(cid));

    // Integer overflow in sector_addr / num_sector
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(3, cid, rmtfs::kDirRead, {{0xFFFFFFFFu, 0, 2}}, 0), mv, resp);
    CHECK(!rc.Ok() && rc.error == qmi::err::kInvalidArg);

    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(4, cid, rmtfs::kDirRead, {{0, 0, 0x10000000u}}, 0), mv, resp);
    CHECK(!rc.Ok() && rc.error == qmi::err::kInvalidArg);

    // Shared buffer offset overflow
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(5, cid, rmtfs::kDirRead, {{0, 4096 - 256, 1}}, 0), mv, resp);
    CHECK(!rc.Ok() && rc.error == qmi::err::kInvalidArg);

    // Atomic multi-IOVEC: 1st entry is valid write, 2nd entry is OOB -> NEITHER may be written!
    std::memset(shm.Raw().data(), 0x77, 512);
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(6, cid, rmtfs::kDirWrite, {{0, 0, 1}, {4, 0, 1}}, 0), mv, resp);
    CHECK(!rc.Ok() && rc.error == qmi::err::kInvalidArg);
    CHECK_EQ(store.Active(rmtfs::PartitionId::ModemSt1)[0], uint8_t(0x33));

    // Repeated reopen across 32 simulated SSRs without CLOSE must reuse per-partition slots.
    store.SetGolden(rmtfs::PartitionId::ModemSt2, std::vector<uint8_t>(2048, 0x44));
    uint32_t last_fs1 = cid;
    uint32_t last_fs2 = 0;
    for (int i = 0; i < 32; ++i) {
        const uint32_t old_fs1 = last_fs1;
        rc = MustHandle(srv, rmtfs::BuildOpenReq(static_cast<uint16_t>(20 + i * 2), "/boot/modem_fs1"), mv, resp);
        CHECK(rc.Ok());
        CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(last_fs1) && last_fs1 > old_fs1);

        // Previous caller_id for modemst1 is invalidated after replacement.
        rc = MustHandle(srv, rmtfs::BuildRwIovecReq(static_cast<uint16_t>(200 + i), old_fs1, rmtfs::kDirRead, {{0, 0, 1}}, 0), mv, resp);
        CHECK(!rc.Ok() && rc.error == qmi::err::kInvalidHandle);

        const uint32_t old_fs2 = last_fs2;
        rc = MustHandle(srv, rmtfs::BuildOpenReq(static_cast<uint16_t>(21 + i * 2), "/boot/modem_fs2"), mv, resp);
        CHECK(rc.Ok());
        CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(last_fs2) && last_fs2 > old_fs2);

        CHECK_EQ(srv.ActiveHandleCount(), size_t(2));
    }
    // Latest handles remain fully usable for read/write.
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(300, last_fs1, rmtfs::kDirRead, {{0, 0, 1}}, 0), mv, resp);
    CHECK(rc.Ok());
    CHECK_EQ(shm.Raw()[0], uint8_t(0x33));
    std::memset(shm.Raw().data(), 0x88, 512);
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(301, last_fs2, rmtfs::kDirWrite, {{0, 0, 1}}, 1), mv, resp);
    CHECK(rc.Ok());
    CHECK_EQ(store.Active(rmtfs::PartitionId::ModemSt2)[0], uint8_t(0x88));
    CHECK_EQ(store.Golden(rmtfs::PartitionId::ModemSt2)[0], uint8_t(0x44));
}

EPI_TEST(FilesystemCowFileStoreIsolation) {
    namespace fs = std::filesystem;
    const fs::path tmp = fs::temp_directory_path() / "spacewar_modem_rmtfs_test";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp / "golden", ec);

    auto write_file = [](const fs::path& p, uint8_t fill, size_t sz) {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        std::vector<uint8_t> d(sz, fill);
        f.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };
    auto read_byte = [](const fs::path& p, size_t off) -> uint8_t {
        std::ifstream f(p, std::ios::binary);
        f.seekg(static_cast<std::streamoff>(off));
        char c = 0;
        f.read(&c, 1);
        return static_cast<uint8_t>(c);
    };

    write_file(tmp / "golden" / "modemst1.bin", 0x11, 2048);
    write_file(tmp / "golden" / "modemst2.bin", 0x22, 2048);
    write_file(tmp / "golden" / "fsg.bin", 0xAA, 2048);
    write_file(tmp / "golden" / "fsc.bin", 0xCC, 1024);

    rmtfs::CowFileStore store(tmp);
    std::string err;
    CHECK(store.Initialize(false, err));
    CHECK(fs::exists(tmp / "active" / "modemst1.bin"));
    CHECK(fs::exists(tmp / "active" / "modemst2.bin"));
    // fsg/fsc MUST NOT be copied into active/
    CHECK(!fs::exists(tmp / "active" / "fsg.bin"));
    CHECK(!fs::exists(tmp / "active" / "fsc.bin"));

    rmtfs::LocalSharedMemory shm(0xA0800000ULL, 8192);
    rmtfs::RmtfsServer srv(store, shm);
    qmi::MessageView mv;
    std::vector<uint8_t> resp;

    auto rc = MustHandle(srv, rmtfs::BuildOpenReq(1, "/boot/modem_fs1"), mv, resp);
    CHECK(rc.Ok());
    uint32_t cid = 0;
    CHECK(mv.FindTlv(0x10) && mv.FindTlv(0x10)->AsU32(cid));

    std::memset(shm.Raw().data(), 0xE7, 512);
    rc = MustHandle(srv, rmtfs::BuildRwIovecReq(2, cid, rmtfs::kDirWrite, {{1, 0, 1}}, 1), mv, resp);
    CHECK(rc.Ok());

    // Active file changed; golden file untouched!
    CHECK_EQ(read_byte(tmp / "active" / "modemst1.bin", 512), uint8_t(0xE7));
    CHECK_EQ(read_byte(tmp / "golden" / "modemst1.bin", 512), uint8_t(0x11));

    // Re-initializing with reset_cow=false preserves active/ writes!
    rmtfs::CowFileStore store2(tmp);
    CHECK(store2.Initialize(false, err));
    CHECK_EQ(read_byte(tmp / "active" / "modemst1.bin", 512), uint8_t(0xE7));

    // Re-initializing with reset_cow=true restores active/ from golden/!
    rmtfs::CowFileStore store3(tmp);
    CHECK(store3.Initialize(true, err));
    CHECK_EQ(read_byte(tmp / "active" / "modemst1.bin", 512), uint8_t(0x11));

    fs::remove_all(tmp, ec);
}

int main() { return epi::test::Registry::Get().RunAll("rmtfs_cow_test"); }
