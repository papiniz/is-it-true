#include "report/reporters.hpp"
#include <fstream>
#include <iomanip>
#include <sstream>

namespace isittrue {

namespace {
std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}
} // namespace

std::string BuildJsonReport(const ScanReport& report) {
    std::ostringstream o;
    o << std::fixed << std::setprecision(2);
    o << "{\n";
    o << "  \"app\": \"Is It True?\",\n";
    o << "  \"version\": \"" << JsonEscape(report.app_version) << "\",\n";
    o << "  \"timestamp_utc\": \"" << JsonEscape(report.timestamp_utc) << "\",\n";
    o << "  \"hostname\": \"" << JsonEscape(report.hostname) << "\",\n";
    o << "  \"preset\": \"" << JsonEscape(PresetName(report.preset, Language::EN)) << "\",\n";
    o << "  \"duration_ms\": " << report.duration_ms << ",\n";
    o << "  \"global_anomaly_ratio_pct\": " << report.global_anomaly_ratio_pct << ",\n";
    o << "  \"overall_coverage_pct\": " << report.overall_coverage_pct << ",\n";
    o << "  \"converging_layers\": " << report.converging_layers << ",\n";
    o << "  \"convergence_multiplier\": " << report.convergence_multiplier << ",\n";
    o << "  \"verdict\": \"" << JsonEscape(VerdictName(report.verdict, Language::EN)) << "\",\n";
    o << "  \"baseline\": {\n";
    o << "    \"elevated_admin\": " << (report.baseline.is_elevated_admin ? "true" : "false") << ",\n";
    o << "    \"is_vm\": " << (report.baseline.is_vm ? "true" : "false") << ",\n";
    o << "    \"vm_vendor\": \"" << JsonEscape(report.baseline.vm_vendor) << "\",\n";
    o << "    \"hyperv_host\": " << (report.baseline.hyperv_host_present ? "true" : "false") << ",\n";
    o << "    \"vbs_hvci\": " << (report.baseline.vbs_hvci_enabled ? "true" : "false") << ",\n";
    o << "    \"secure_boot\": " << (report.baseline.secure_boot_enabled ? "true" : "false") << ",\n";
    o << "    \"test_signing\": " << (report.baseline.test_signing_enabled ? "true" : "false") << ",\n";
    o << "    \"kernel_driver_loaded\": " << (report.baseline.kernel_driver_loaded ? "true" : "false") << ",\n";
    o << "    \"os_version\": \"" << JsonEscape(report.baseline.os_version) << "\",\n";
    o << "    \"system_manufacturer\": \"" << JsonEscape(report.baseline.system_manufacturer) << "\",\n";
    o << "    \"system_product\": \"" << JsonEscape(report.baseline.system_product) << "\"\n";
    o << "  },\n";

    o << "  \"layers\": [\n";
    for (size_t i = 0; i < report.layer_summaries.size(); ++i) {
        const auto& l = report.layer_summaries[i];
        o << "    {\n";
        o << "      \"layer\": \"" << JsonEscape(LayerName(l.layer, Language::EN)) << "\",\n";
        o << "      \"anomaly_ratio_pct\": " << l.anomaly_ratio_pct << ",\n";
        o << "      \"coverage_pct\": " << l.coverage_pct << ",\n";
        o << "      \"total\": " << l.checks_total << ",\n";
        o << "      \"passed\": " << l.checks_passed << ",\n";
        o << "      \"manual_passed\": " << l.checks_manual_passed << ",\n";
        o << "      \"anomalies\": " << l.checks_anomalies << ",\n";
        o << "      \"suppressed\": " << l.checks_suppressed << ",\n";
        o << "      \"skipped\": " << l.checks_skipped << "\n";
        o << "    }" << (i + 1 < report.layer_summaries.size() ? "," : "") << "\n";
    }
    o << "  ],\n";

    o << "  \"evidence\": [\n";
    for (size_t i = 0; i < report.items.size(); ++i) {
        const auto& it = report.items[i];
        o << "    {\n";
        o << "      \"id\": \"" << JsonEscape(it.id) << "\",\n";
        o << "      \"layer\": \"" << JsonEscape(LayerName(it.layer, Language::EN)) << "\",\n";
        o << "      \"status\": \"" << JsonEscape(StatusName(it.status, Language::EN)) << "\",\n";
        o << "      \"severity\": \"" << JsonEscape(SeverityName(it.severity, Language::EN)) << "\",\n";
        o << "      \"title_en\": \"" << JsonEscape(it.title_en) << "\",\n";
        o << "      \"title_tr\": \"" << JsonEscape(it.title_tr) << "\",\n";
        o << "      \"detail_en\": \"" << JsonEscape(it.detail_en) << "\",\n";
        o << "      \"detail_tr\": \"" << JsonEscape(it.detail_tr) << "\",\n";
        o << "      \"source_a\": \"" << JsonEscape(it.source_a) << "\",\n";
        o << "      \"source_b\": \"" << JsonEscape(it.source_b) << "\",\n";
        o << "      \"weight\": " << it.weight << ",\n";
        o << "      \"confidence\": " << it.confidence << ",\n";
        o << "      \"suppression_reason_en\": \"" << JsonEscape(it.suppression_reason_en) << "\"\n";
        o << "    }" << (i + 1 < report.items.size() ? "," : "") << "\n";
    }
    o << "  ],\n";

    o << "  \"fingerprints\": {\n";
    o << "    \"generated\": " << (report.fingerprints.generated ? "true" : "false") << ",\n";
    o << "    \"master_hardware\": {\n";
    o << "      \"md5\": \"" << report.fingerprints.master_hardware.md5 << "\",\n";
    o << "      \"sha1\": \"" << report.fingerprints.master_hardware.sha1 << "\",\n";
    o << "      \"sha256\": \"" << report.fingerprints.master_hardware.sha256 << "\",\n";
    o << "      \"sha512\": \"" << report.fingerprints.master_hardware.sha512 << "\"\n";
    o << "    },\n";
    o << "    \"master_full_system\": {\n";
    o << "      \"md5\": \"" << report.fingerprints.master_full_system.md5 << "\",\n";
    o << "      \"sha1\": \"" << report.fingerprints.master_full_system.sha1 << "\",\n";
    o << "      \"sha256\": \"" << report.fingerprints.master_full_system.sha256 << "\",\n";
    o << "      \"sha512\": \"" << report.fingerprints.master_full_system.sha512 << "\"\n";
    o << "    },\n";
    o << "    \"components\": [\n";
    for (size_t i = 0; i < report.fingerprints.components.size(); ++i) {
        const auto& c = report.fingerprints.components[i];
        o << "      {\n";
        o << "        \"id\": \"" << JsonEscape(c.id) << "\",\n";
        o << "        \"name_en\": \"" << JsonEscape(c.name_en) << "\",\n";
        o << "        \"name_tr\": \"" << JsonEscape(c.name_tr) << "\",\n";
        o << "        \"summary\": \"" << JsonEscape(c.summary) << "\",\n";
        o << "        \"md5\": \"" << c.hashes.md5 << "\",\n";
        o << "        \"sha1\": \"" << c.hashes.sha1 << "\",\n";
        o << "        \"sha256\": \"" << c.hashes.sha256 << "\",\n";
        o << "        \"sha512\": \"" << c.hashes.sha512 << "\"\n";
        o << "      }" << (i + 1 < report.fingerprints.components.size() ? "," : "") << "\n";
    }
    o << "    ]\n";
    o << "  }\n";
    o << "}\n";
    return o.str();
}

bool WriteJsonReport(const ScanReport& report, const std::string& path) {
    std::ofstream f(path, std::ios::binary);
    if (!f.is_open()) return false;
    std::string content = BuildJsonReport(report);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    return f.good();
}

} // namespace isittrue
