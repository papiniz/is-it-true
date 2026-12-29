#include "core/config.hpp"
#include "core/fingerprint_engine.hpp"
#include "gui/imgui_app.hpp"
#include "report/reporters.hpp"
#include "scanners/scanners.hpp"

#include <windows.h>
#include <iostream>

namespace {

void PrintHelp(isittrue::Language lang) {
    using isittrue::Tr;
    std::cout << "Is It True? (is-it-true) v1.0.0\n"
              << Tr(lang,
                    "Multi-layer HWID Spoofer & Forensic Detector (Dear ImGui GUI + CLI)\n\n",
                    "Çok katmanlı HWID Spoofer ve Adli Analiz Aracı (Dear ImGui Arayüz + CLI)\n\n")
              << "Usage:\n"
              << "  IsItTrue.exe                      Launch Dear ImGui desktop UI\n"
              << "  IsItTrue.exe --cli [options]      Run headless CLI scan\n\n"
              << "Options:\n"
              << "  --preset <medium|full|deep>       Select scan preset (default: full)\n"
              << "  --lang <en|tr>                    Output language (en / tr)\n"
              << "  --enable <check_id>               Enable a specific check\n"
              << "  --disable <check_id>              Disable a specific check\n"
              << "  --list-checks                     List all toggleable check IDs\n"
              << "  --fingerprint-only                Generate MD5/SHA1/SHA256/SHA512 fingerprints only\n"
              << "  --save-baseline <path>            Save component fingerprint baseline JSON\n"
              << "  --compare-baseline <path>         Compare current fingerprints against baseline JSON\n"
              << "  --redact                          Privacy mode: mask PII (serials, MACs, GUIDs, SID, paths)\n"
              << "  --redact-hashes                   Privacy mode + also mask MD5/SHA1/SHA256/SHA512 digests\n"
              << "  --rules <path>                    Custom external rules JSON (default: rules/signatures.json)\n"
              << "  --out-json <path>                 Write full forensic JSON report\n"
              << "  --out-html <path>                 Write self-contained HTML report\n"
              << "  --simulate-spoof                  Run dry-run multi-layer spoof fixture\n"
              << "  -h, --help                        Show this help message\n";
}

} // namespace

int main(int argc, char** argv) {
    isittrue::ScanConfig config;
    std::string err;
    if (!isittrue::ParseCliArguments(argc, argv, config, err)) {
        std::cerr << "Argument error: " << err << "\n";
        PrintHelp(config.language);
        return 1;
    }

    if (config.show_help) {
        PrintHelp(config.language);
        return 0;
    }

    if (config.list_checks) {
        for (const auto& name : isittrue::ScanConfig::ListCheckNames()) {
            std::cout << "  " << name << "\n";
        }
        return 0;
    }

    if (!config.cli_mode) {
        // Hide/detach transient console when double-clicked from Explorer
        DWORD pids[2]{};
        if (GetConsoleProcessList(pids, 2) <= 1) {
            FreeConsole();
        }
        return isittrue::RunImGuiApp(config);
    }

    isittrue::ScanReport report = isittrue::ExecuteScan(
        config,
        [](int step, int total, const std::string& msg) {
            std::cout << "[" << step << "/" << total << "] " << msg << "\n";
        });

    isittrue::PrintConsoleReport(report, config.language);

    if (!config.save_baseline_path.empty() && report.fingerprints.generated) {
        if (isittrue::FingerprintEngine::SaveBaselineJson(report.fingerprints, config.save_baseline_path)) {
            std::cout << "Fingerprint baseline saved to: " << config.save_baseline_path << "\n";
        } else {
            std::cerr << "Failed to save baseline: " << config.save_baseline_path << "\n";
        }
    }

    if (!config.out_json_path.empty()) {
        if (isittrue::WriteJsonReport(report, config.out_json_path)) {
            std::cout << "JSON report written to: " << config.out_json_path << "\n";
        } else {
            std::cerr << "Failed to write JSON report: " << config.out_json_path << "\n";
        }
    }

    if (!config.out_html_path.empty()) {
        if (isittrue::WriteHtmlReport(report, config.language, config.out_html_path)) {
            std::cout << "HTML report written to: " << config.out_html_path << "\n";
        } else {
            std::cerr << "Failed to write HTML report: " << config.out_html_path << "\n";
        }
    }

    if (report.verdict == isittrue::Verdict::SUSPICIOUS ||
        report.verdict == isittrue::Verdict::HIGH_CONFIDENCE_SPOOFED) {
        return 2;
    }
    return 0;
}
