#include "core/allowlist.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace isittrue {

std::string AllowlistManager::DefaultPath() {
    wchar_t exe[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe, MAX_PATH) > 0) {
        return (fs::path(exe).parent_path() / L"allowlist.json").string();
    }
    return "allowlist.json";
}

std::set<std::string> AllowlistManager::LoadIds(const std::string& path) {
    std::set<std::string> ids;
    std::vector<std::string> candidates;
    if (!path.empty()) candidates.push_back(path);
    candidates.push_back("allowlist.json");
    candidates.push_back(DefaultPath());

    for (const auto& cand : candidates) {
        std::vector<uint8_t> raw;
        if (!ReadFileBytes(Utf8ToWide(cand), raw, 1024 * 1024)) continue;
        std::string txt(reinterpret_cast<const char*>(raw.data()), raw.size());
        size_t arr_pos = txt.find("\"manual_pass_ids\"");
        if (arr_pos == std::string::npos) continue;
        size_t ab = txt.find('[', arr_pos);
        size_t ae = txt.find(']', ab);
        if (ab == std::string::npos || ae == std::string::npos) continue;
        size_t p = ab + 1;
        while (p < ae) {
            size_t q1 = txt.find('"', p);
            if (q1 == std::string::npos || q1 >= ae) break;
            size_t q2 = txt.find('"', q1 + 1);
            if (q2 == std::string::npos || q2 >= ae) break;
            std::string val = Trim(txt.substr(q1 + 1, q2 - q1 - 1));
            if (!val.empty()) ids.insert(val);
            p = q2 + 1;
        }
        break;
    }
    return ids;
}

bool AllowlistManager::SaveIds(const std::set<std::string>& ids, const std::string& path) {
    std::string target = path.empty() ? DefaultPath() : path;
    std::ofstream f(target, std::ios::binary);
    if (!f.is_open()) return false;
    f << "{\n  \"schema\": \"is-it-true-allowlist-v1\",\n  \"manual_pass_ids\": [\n";
    size_t idx = 0;
    for (const auto& id : ids) {
        f << "    \"" << id << "\"" << (++idx < ids.size() ? "," : "") << "\n";
    }
    f << "  ]\n}\n";
    return f.good();
}

void AllowlistManager::ApplyToReport(ScanReport& report, const std::set<std::string>& manual_pass_ids) {
    if (manual_pass_ids.empty()) return;
    for (auto& it : report.items) {
        if (manual_pass_ids.count(it.id) &&
            (it.status == CheckStatus::ANOMALY || it.status == CheckStatus::INFO || it.status == CheckStatus::SUPPRESSED)) {
            it.status = CheckStatus::MANUAL_PASS;
            if (it.suppression_reason_en.empty()) {
                it.suppression_reason_en = "Manually passed by user allowlist.";
                it.suppression_reason_tr = "Kullanıcı tarafından manuel olarak geçildi (allowlist).";
            }
        }
    }
}

} // namespace isittrue
