#include "doctest/doctest.h"
#include "core/allowlist.hpp"
#include "core/anomaly_engine.hpp"
#include "core/config.hpp"
#include "core/redactor.hpp"
#include "core/rules_loader.hpp"
#include "scanners/deep_forensics_scanner.hpp"

#include <cstring>
#include <filesystem>
#include <vector>

using namespace isittrue;

TEST_CASE("Redactor: masks MAC, UUID, SID, User path, and VolumeSerial accurately") {
    std::string raw = "Host C:\\Users\\Alice\\Temp\\x.sys MAC=AA:BB:CC:DD:EE:FF "
                      "UUID=12345678-90AB-CDEF-1234-567890ABCDEF "
                      "SID=S-1-5-21-111111-222222-333333-1001 VolumeSerial=1A40-7972";
    std::string red = Redactor::RedactText(raw);

    CHECK(red.find("Alice") == std::string::npos);
    CHECK(red.find("<REDACTED>") != std::string::npos);
    CHECK(red.find("CC:DD:EE") == std::string::npos);
    CHECK(red.find("AA:BB:**:**:**:FF") != std::string::npos);
    CHECK(red.find("90AB-CDEF-1234") == std::string::npos);
    CHECK(red.find("111111-222222") == std::string::npos);
    CHECK(red.find("1A40-7972") == std::string::npos);
}

TEST_CASE("Redactor: RedactReport preserves scores while optionally masking hashes") {
    ScanReport rep;
    rep.hostname = "MY-SECRET-PC";
    rep.global_anomaly_ratio_pct = 19.0;
    rep.fingerprints.generated = true;
    rep.fingerprints.master_hardware.sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    ScanReport rep_keep_hash = rep;
    Redactor::RedactReport(rep_keep_hash, false);
    CHECK(rep_keep_hash.hostname == "[REDACTED-HOST]");
    CHECK(rep_keep_hash.global_anomaly_ratio_pct == doctest::Approx(19.0));
    CHECK(rep_keep_hash.fingerprints.master_hardware.sha256 == rep.fingerprints.master_hardware.sha256);

    ScanReport rep_mask_hash = rep;
    Redactor::RedactReport(rep_mask_hash, true);
    CHECK(rep_mask_hash.fingerprints.master_hardware.sha256.find("****") != std::string::npos);
}

TEST_CASE("RulesLoader: parses external BYOVD rules JSON and falls back cleanly") {
    std::string j = R"({"byovd_drivers":[{"name":"testdrv.sys","description":"Test BYOVD"}],"spoofer_artifact_keywords":["customspoof"]})";
    auto r = RulesLoader::ParseJsonString(j);
    REQUIRE(r.byovd_drivers.size() == 1);
    CHECK(r.byovd_drivers[0].name_lower == "testdrv.sys");
    REQUIRE(r.spoofer_keywords.size() == 1);
    CHECK(r.spoofer_keywords[0] == "customspoof");

    auto def = RulesLoader::ParseJsonString("{}");
    CHECK(def.byovd_drivers.size() >= 10);
    CHECK(def.spoofer_keywords.size() >= 10);
}

TEST_CASE("UsnJournal Parser: extracts UTF-16 filename from synthetic USN_RECORD_V2") {
    std::wstring wname = L"xk9m2qpt.sys";
    uint16_t fn_len = static_cast<uint16_t>(wname.size() * sizeof(wchar_t));
    uint16_t fn_off = 60;
    uint32_t rec_len = fn_off + fn_len;
    std::vector<uint8_t> buf(rec_len, 0);
    std::memcpy(buf.data(), &rec_len, 4);
    uint16_t major = 2;
    std::memcpy(buf.data() + 4, &major, 2);
    std::memcpy(buf.data() + 56, &fn_len, 2);
    std::memcpy(buf.data() + 58, &fn_off, 2);
    std::memcpy(buf.data() + fn_off, wname.data(), fn_len);

    auto names = ParseUsnJournalRecords(buf.data(), buf.size());
    REQUIRE(names.size() == 1);
    CHECK(names[0] == "xk9m2qpt.sys");
}

TEST_CASE("ScanConfig: v1.0 optional toggles and redact CLI flags") {
    ScanConfig cfg;
    std::string err;
    const char* argv[] = {"IsItTrue.exe", "--cli", "--preset", "deep", "--redact", "--disable", "deep_usn"};
    REQUIRE(ParseCliArguments(7, const_cast<char**>(argv), cfg, err));
    CHECK(cfg.redact_pii);
    CHECK_FALSE(cfg.redact_hashes);
    CHECK_FALSE(cfg.checks.deep_usn_journal);
    CHECK(cfg.preset == ScanPreset::Custom);
}

TEST_CASE("Allowlist & MANUAL_PASS: manually passing an anomaly recalculates score to CLEAN") {
    ScanReport rep;
    EvidenceItem a;
    a.id = "NET_MAC_SPOOFED_Ethernet";
    a.layer = LayerId::NETWORK;
    a.status = CheckStatus::ANOMALY;
    a.weight = 0.78;
    a.confidence = 0.90;

    EvidenceItem ok;
    ok.id = "BIOS_OK";
    ok.layer = LayerId::BIOS;
    ok.status = CheckStatus::PASS;

    rep.items = {a, ok};
    AnomalyEngine::Evaluate(rep);
    CHECK(rep.global_anomaly_ratio_pct > 0.0);

    std::string tmp_al = (std::filesystem::temp_directory_path() / "isittrue_allowlist_test.json").string();
    std::set<std::string> ids = {"NET_MAC_SPOOFED_Ethernet"};
    REQUIRE(AllowlistManager::SaveIds(ids, tmp_al));
    auto loaded = AllowlistManager::LoadIds(tmp_al);
    CHECK(loaded.count("NET_MAC_SPOOFED_Ethernet") == 1);

    AllowlistManager::ApplyToReport(rep, loaded);
    AnomalyEngine::Evaluate(rep);
    CHECK(rep.items[0].status == CheckStatus::MANUAL_PASS);
    CHECK(rep.global_anomaly_ratio_pct == doctest::Approx(0.0));
    CHECK(rep.verdict == Verdict::CLEAN);
    std::filesystem::remove(tmp_al);
}
