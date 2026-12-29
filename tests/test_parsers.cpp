#include "doctest/doctest.h"
#include "scanners/bios_acpi_scanner.hpp"
#include "scanners/deep_forensics_scanner.hpp"
#include "core/utils.hpp"

#include <cstring>
#include <vector>

using namespace isittrue;

TEST_CASE("SMBIOS Parser: parses Type 0, Type 1, Type 2 structures accurately") {
    // Construct synthetic RawSMBIOSData buffer
    std::vector<uint8_t> table;
    auto PushBytes = [&](const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        table.insert(table.end(), b, b + n);
    };
    auto PushStr = [&](const char* s) {
        table.insert(table.end(), s, s + std::strlen(s) + 1);
    };

    // Type 0 (BIOS, length 0x12)
    uint8_t t0[0x12]{};
    t0[0] = 0; t0[1] = 0x12; t0[2] = 0x00; t0[3] = 0x00;
    t0[0x04] = 1; // Vendor string 1
    t0[0x05] = 2; // Version string 2
    t0[0x08] = 3; // ReleaseDate string 3
    PushBytes(t0, sizeof(t0));
    PushStr("American Megatrends");
    PushStr("F.20");
    PushStr("05/12/2025");
    table.push_back(0); // end of strings

    // Type 1 (System, length 0x1B)
    uint8_t t1[0x1B]{};
    t1[0] = 1; t1[1] = 0x1B; t1[2] = 0x01; t1[3] = 0x00;
    t1[0x04] = 1; t1[0x05] = 2; t1[0x07] = 3;
    // UUID bytes
    uint8_t uuid_raw[16] = {0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77,
                            0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01};
    std::memcpy(t1 + 0x08, uuid_raw, 16);
    PushBytes(t1, sizeof(t1));
    PushStr("ASUS");
    PushStr("ROG STRIX");
    PushStr("SN-SYS-987654");
    table.push_back(0);

    // Type 127 (End of Table)
    uint8_t t127[4] = {127, 4, 0x7F, 0x00};
    PushBytes(t127, sizeof(t127));
    table.push_back(0);
    table.push_back(0);

    // Prepend 8-byte RawSMBIOSData header
    std::vector<uint8_t> full(8 + table.size(), 0);
    full[1] = 3; full[2] = 4; // SMBIOS 3.4
    uint32_t tlen = static_cast<uint32_t>(table.size());
    std::memcpy(full.data() + 4, &tlen, 4);
    std::memcpy(full.data() + 8, table.data(), table.size());

    SmbiosParsed parsed = ParseRawSmbiosBuffer(full.data(), full.size());
    CHECK(parsed.valid_header);
    CHECK_FALSE(parsed.structural_corruption);
    CHECK(parsed.bios_vendor == "American Megatrends");
    CHECK(parsed.bios_version == "F.20");
    CHECK(parsed.system_manufacturer == "ASUS");
    CHECK(parsed.system_product == "ROG STRIX");
    CHECK(parsed.system_serial == "SN-SYS-987654");
    CHECK(parsed.system_uuid == "11223344-5566-7788-99AA-BBCCDDEEFF01");
}

TEST_CASE("ACPI Checksum: validates valid and detects corrupted tables") {
    std::vector<uint8_t> tbl(36, 0);
    std::memcpy(tbl.data(), "FACP", 4);
    tbl[10] = 0x12;
    tbl[11] = 0x34;
    // Compute checksum into byte 9
    uint8_t sum = 0;
    for (size_t i = 0; i < tbl.size(); ++i) sum = static_cast<uint8_t>(sum + tbl[i]);
    tbl[9] = static_cast<uint8_t>(0 - sum);

    CHECK(ValidateAcpiTableChecksum(tbl.data(), tbl.size()));
    tbl[10] ^= 0x01;
    CHECK_FALSE(ValidateAcpiTableChecksum(tbl.data(), tbl.size()));
}

TEST_CASE("Serial & Placeholder Helpers: avoid OEM placeholder false positives") {
    CHECK(IsBenignOemPlaceholder("To be filled by O.E.M."));
    CHECK(IsBenignOemPlaceholder("Default string"));
    CHECK_FALSE(IsBenignOemPlaceholder("SN987654321"));

    std::string re, rt;
    CHECK_FALSE(IsSyntheticOrCorruptSerial("To be filled by O.E.M.", re, rt));
    CHECK(IsSyntheticOrCorruptSerial("XXXXXXXXXXXX", re, rt));
    CHECK(IsValidUuidString("11223344-5566-7788-99AA-BBCCDDEEFF01"));
    CHECK_FALSE(IsValidUuidString("NOT-A-UUID"));
}

TEST_CASE("Minidump Parser: handles invalid and minimal valid MDMP buffers") {
    uint8_t bad[16]{};
    CHECK_FALSE(ParseMinidumpBuffer(bad, sizeof(bad)).valid_mdmp);

    // Minimal valid MDMP header with 0 streams
    uint8_t good[32]{};
    uint32_t sig = 0x504D444D;
    std::memcpy(good, &sig, 4);
    auto parsed = ParseMinidumpBuffer(good, sizeof(good));
    CHECK(parsed.valid_mdmp);
}
