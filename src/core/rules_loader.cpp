#include "core/rules_loader.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <filesystem>
#include <vector>

namespace fs = std::filesystem;

namespace isittrue {

namespace {

SignatureRules DefaultRules() {
    SignatureRules r;
    r.byovd_drivers = {
        {"iqvw64e.sys", "Intel Network Diagnostic (commonly abused by kdmapper)"},
        {"gdrv.sys", "Gigabyte GDRV physical memory driver"},
        {"rtcore64.sys", "Micro-Star RTCore64 (also used by MSI Afterburner)"},
        {"rtcore32.sys", "Micro-Star RTCore32"},
        {"ene.sys", "ENE Technology IO driver"},
        {"eneio64.sys", "ENE Technology IO64 driver"},
        {"winring0x64.sys", "WinRing0 hardware access driver"},
        {"winring0.sys", "WinRing0 32-bit driver"},
        {"dbutil_2_3.sys", "Dell BIOS utility driver (CVE-2021-21551)"},
        {"zam64.sys", "Zemana AntiMalware driver"},
        {"asio2.sys", "ASUS AsIO2 driver"},
        {"asio3.sys", "ASUS AsIO3 driver"},
        {"msio64.sys", "MICSYS MsIo64 driver"},
        {"glckio2.sys", "ASRock/ENE GLCKIO2 driver"},
        {"speedfan.sys", "SpeedFan IO driver"},
        {"viragt64.sys", "Vir.IT eXplorer driver"}
    };
    r.spoofer_keywords = {
        "kdmapper", "drvmap", "hwidspoofer", "hwid_spoofer", "amidwin", "amidewin",
        "dmiedit", "afuwin", "iqvw64e", "rtcore64", "gdrv.sys", "efispoof", "spoofer"
    };
    return r;
}

std::string FindJsonStringValue(const std::string& obj, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t k = obj.find(pat);
    if (k == std::string::npos) return {};
    size_t c = obj.find(':', k + pat.size());
    if (c == std::string::npos) return {};
    size_t q1 = obj.find('"', c + 1);
    if (q1 == std::string::npos) return {};
    size_t q2 = obj.find('"', q1 + 1);
    if (q2 == std::string::npos) return {};
    return obj.substr(q1 + 1, q2 - q1 - 1);
}

} // namespace

SignatureRules RulesLoader::ParseJsonString(const std::string& json_text) {
    SignatureRules out;
    size_t by_pos = json_text.find("\"byovd_drivers\"");
    if (by_pos != std::string::npos) {
        size_t ab = json_text.find('[', by_pos);
        size_t ae = json_text.find(']', ab);
        if (ab != std::string::npos && ae != std::string::npos) {
            std::string arr = json_text.substr(ab, ae - ab + 1);
            size_t p = 0;
            while (p < arr.size()) {
                size_t ob = arr.find('{', p);
                if (ob == std::string::npos) break;
                size_t cb = arr.find('}', ob);
                if (cb == std::string::npos) break;
                std::string obj = arr.substr(ob, cb - ob + 1);
                std::string nm = ToLower(Trim(FindJsonStringValue(obj, "name")));
                std::string desc = Trim(FindJsonStringValue(obj, "description"));
                if (!nm.empty()) out.byovd_drivers.push_back({nm, desc});
                p = cb + 1;
            }
        }
    }

    size_t kw_pos = json_text.find("\"spoofer_artifact_keywords\"");
    if (kw_pos != std::string::npos) {
        size_t ab = json_text.find('[', kw_pos);
        size_t ae = json_text.find(']', ab);
        if (ab != std::string::npos && ae != std::string::npos) {
            std::string arr = json_text.substr(ab, ae - ab + 1);
            size_t p = 0;
            while (p < arr.size()) {
                size_t q1 = arr.find('"', p);
                if (q1 == std::string::npos) break;
                size_t q2 = arr.find('"', q1 + 1);
                if (q2 == std::string::npos) break;
                std::string kw = ToLower(Trim(arr.substr(q1 + 1, q2 - q1 - 1)));
                if (!kw.empty()) out.spoofer_keywords.push_back(kw);
                p = q2 + 1;
            }
        }
    }

    if (out.byovd_drivers.empty() || out.spoofer_keywords.empty()) {
        auto def = DefaultRules();
        if (out.byovd_drivers.empty()) out.byovd_drivers = std::move(def.byovd_drivers);
        if (out.spoofer_keywords.empty()) out.spoofer_keywords = std::move(def.spoofer_keywords);
    }
    return out;
}

SignatureRules RulesLoader::Load(const std::string& custom_path) {
    std::vector<fs::path> candidates;
    if (!custom_path.empty()) {
        candidates.emplace_back(Utf8ToWide(custom_path));
    }
    candidates.emplace_back(L"rules\\signatures.json");

    wchar_t exe_path[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_path, MAX_PATH) > 0) {
        fs::path exe_dir = fs::path(exe_path).parent_path();
        candidates.push_back(exe_dir / L"rules" / L"signatures.json");
        candidates.push_back(exe_dir.parent_path().parent_path() / L"rules" / L"signatures.json");
    }

    for (const auto& cand : candidates) {
        std::vector<uint8_t> raw;
        if (ReadFileBytes(cand.wstring(), raw, 2 * 1024 * 1024)) {
            std::string txt(reinterpret_cast<const char*>(raw.data()), raw.size());
            SignatureRules r = ParseJsonString(txt);
            r.loaded_from_file = true;
            r.source_path = cand.string();
            return r;
        }
    }
    return DefaultRules();
}

} // namespace isittrue
