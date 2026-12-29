#include "doctest/doctest.h"
#include "core/fingerprint_engine.hpp"
#include "scanners/deep_forensics_scanner.hpp"
#include "scanners/memory_hooks_scanner.hpp"

#include <cstring>
#include <filesystem>
#include <vector>

using namespace isittrue;

TEST_CASE("FingerprintEngine: CNG MD5/SHA1/SHA256/SHA512 match standard RFC/NIST vectors") {
    auto d = FingerprintEngine::ComputeMultiHashString("abc");
    CHECK(d.md5 == "900150983cd24fb0d6963f7d28e17f72");
    CHECK(d.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d");
    CHECK(d.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(d.sha512 == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
}

TEST_CASE("FingerprintEngine: CollectAll + SaveBaselineJson + CompareWithBaselineJson") {
    auto fp1 = FingerprintEngine::CollectAll();
    CHECK(fp1.generated);
    CHECK(fp1.master_hardware.sha256.size() == 64);
    CHECK(fp1.master_full_system.sha512.size() == 128);
    CHECK(fp1.components.size() >= 8);

    std::string tmp_path = (std::filesystem::temp_directory_path() / "isittrue_test_baseline.json").string();
    REQUIRE(FingerprintEngine::SaveBaselineJson(fp1, tmp_path));

    auto fp2 = fp1;
    // Mutate one component hash to verify CHANGED detection
    fp2.components[0].hashes.sha256 = std::string(64, 'a');
    std::string err;
    REQUIRE(FingerprintEngine::CompareWithBaselineJson(fp2, tmp_path, err));
    CHECK(fp2.has_baseline_diff);

    bool found_changed = false;
    bool found_match = false;
    for (const auto& df : fp2.diffs) {
        if (df.id == fp2.components[0].id) {
            CHECK(df.status == "CHANGED");
            found_changed = true;
        } else if (df.id == "MASTER_HARDWARE") {
            CHECK(df.status == "MATCH");
            found_match = true;
        }
    }
    CHECK(found_changed);
    CHECK(found_match);
    std::filesystem::remove(tmp_path);
}

TEST_CASE("MemoryHooks: AnalyzePrologueBytes detects E9 and MOV RAX JMP RAX detours") {
    uint8_t clean[12] = {0x4C, 0x8B, 0xD1, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3, 0x90};
    auto r_ok = AnalyzePrologueBytes(clean, clean, 12, 0x100000);
    CHECK_FALSE(r_ok.modified);
    CHECK_FALSE(r_ok.is_detour_opcode);

    uint8_t hook_e9[12] = {0xE9, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3, 0x90};
    auto r_e9 = AnalyzePrologueBytes(hook_e9, clean, 12, 0x100000);
    CHECK(r_e9.modified);
    CHECK(r_e9.is_detour_opcode);
    CHECK(r_e9.detour_target == 0x100015);

    uint8_t hook_abs[12] = {0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xE0};
    auto r_abs = AnalyzePrologueBytes(hook_abs, clean, 12, 0x100000);
    CHECK(r_abs.modified);
    CHECK(r_abs.is_detour_opcode);
    CHECK(r_abs.detour_target == 0x12345678ULL);
}

TEST_CASE("AppCompatCache: ParseAppCompatCachePaths extracts Windows 10/11 10ts entries") {
    std::vector<uint8_t> buf(64, 0);
    // Insert a synthetic "10ts" record at offset 52
    buf[52] = '1'; buf[53] = '0'; buf[54] = 't'; buf[55] = 's';
    std::wstring wpath = L"C:\\Temp\\kdmapper.exe";
    uint16_t byte_len = static_cast<uint16_t>(wpath.size() * sizeof(wchar_t));
    // Total record needs 14 + byte_len bytes from offset 52
    buf.resize(52 + 14 + byte_len, 0);
    std::memcpy(buf.data() + 52 + 12, &byte_len, 2);
    std::memcpy(buf.data() + 52 + 14, wpath.data(), byte_len);

    auto paths = ParseAppCompatCachePaths(buf.data(), buf.size());
    REQUIRE(paths.size() == 1);
    CHECK(paths[0] == "C:\\Temp\\kdmapper.exe");
}
