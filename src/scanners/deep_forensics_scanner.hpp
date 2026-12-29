#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace isittrue {

struct MinidumpParsed {
    bool valid_mdmp = false;
    uint32_t crash_exception_code = 0;
    std::vector<std::string> module_paths;
};

MinidumpParsed ParseMinidumpBuffer(const uint8_t* data, size_t len);
std::vector<std::string> ParseAppCompatCachePaths(const uint8_t* data, size_t len);
std::vector<std::string> ParseUsnJournalRecords(const uint8_t* data, size_t len);

} // namespace isittrue
