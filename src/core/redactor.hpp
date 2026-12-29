#pragma once

#include "core/evidence.hpp"
#include <string>

namespace isittrue {

class Redactor {
public:
    static std::string RedactText(const std::string& input);
    static void RedactReport(ScanReport& report, bool redact_hashes = false);
};

} // namespace isittrue
