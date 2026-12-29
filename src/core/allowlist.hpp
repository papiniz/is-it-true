#pragma once

#include "core/evidence.hpp"
#include <set>
#include <string>

namespace isittrue {

class AllowlistManager {
public:
    static std::string DefaultPath();
    static std::set<std::string> LoadIds(const std::string& path = "");
    static bool SaveIds(const std::set<std::string>& ids, const std::string& path = "");
    static void ApplyToReport(ScanReport& report, const std::set<std::string>& manual_pass_ids);
};

} // namespace isittrue
