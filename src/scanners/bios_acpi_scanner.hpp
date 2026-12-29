#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace isittrue {

struct MemoryDeviceInfo {
    std::string manufacturer;
    std::string part_number;
    std::string serial;
    uint16_t size_mb = 0;
    uint16_t speed_mhz = 0;
};

struct SmbiosParsed {
    bool valid_header = false;
    uint8_t major_version = 0;
    uint8_t minor_version = 0;
    int structure_count = 0;
    bool structural_corruption = false;

    std::string bios_vendor;
    std::string bios_version;
    std::string bios_release_date;

    std::string system_manufacturer;
    std::string system_product;
    std::string system_version;
    std::string system_serial;
    std::string system_uuid;

    std::string board_manufacturer;
    std::string board_product;
    std::string board_serial;

    std::string chassis_manufacturer;
    std::string chassis_serial;

    uint64_t processor_id_raw = 0;
    std::string processor_version;

    std::vector<std::string> memory_serials;
    std::vector<MemoryDeviceInfo> memory_devices;
};

SmbiosParsed ParseRawSmbiosBuffer(const uint8_t* data, size_t len);
SmbiosParsed ReadLocalSmbios(std::vector<uint8_t>* out_raw = nullptr);
bool ValidateAcpiTableChecksum(const uint8_t* data, size_t len);

} // namespace isittrue
