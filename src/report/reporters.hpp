#pragma once

#include "core/evidence.hpp"
#include "core/i18n.hpp"
#include <string>

namespace isittrue {

void PrintConsoleReport(const ScanReport& report, Language lang);
std::string BuildJsonReport(const ScanReport& report);
bool WriteJsonReport(const ScanReport& report, const std::string& path);
std::string BuildHtmlReport(const ScanReport& report, Language lang);
bool WriteHtmlReport(const ScanReport& report, Language lang, const std::string& path);

} // namespace isittrue
