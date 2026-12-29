#include "report/reporters.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace isittrue {

namespace {
void EnableAnsiConsole() {
    SetConsoleOutputCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(hOut, &mode)) {
            SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

const char* VerdictColor(Verdict v) {
    switch (v) {
        case Verdict::CLEAN:                   return "\x1b[92m";
        case Verdict::LOW_ANOMALY:             return "\x1b[93m";
        case Verdict::SUSPICIOUS:              return "\x1b[33m";
        case Verdict::HIGH_CONFIDENCE_SPOOFED: return "\x1b[91m";
    }
    return "\x1b[0m";
}
} // namespace

void PrintConsoleReport(const ScanReport& report, Language lang) {
    EnableAnsiConsole();
    const char* R = "\x1b[0m";
    const char* B = "\x1b[1m";
    const char* C = "\x1b[96m";
    const char* G = "\x1b[90m";

    std::cout << "\n" << B << C << "====================================================================\n";
    std::cout << "  Is It True? v" << report.app_version << "  |  "
              << Tr(lang, "Multi-Layer HWID Spoofer & Forensic Detector", "Çok Katmanlı HWID Spoofer ve Adli Tespit Sistemi") << "\n";
    std::cout << "====================================================================" << R << "\n";
    std::cout << "  " << Tr(lang, "Host", "Bilgisayar") << ": " << report.hostname
              << "  |  " << Tr(lang, "Preset", "Ön Ayar") << ": " << PresetName(report.preset, lang)
              << "  |  " << Tr(lang, "Duration", "Süre") << ": " << report.duration_ms << " ms\n";
    std::cout << "  " << Tr(lang, "OS", "Sistem") << ": " << report.baseline.os_version
              << "  |  Admin: " << (report.baseline.is_elevated_admin ? "YES" : "NO")
              << "  |  VM: " << (report.baseline.is_vm ? report.baseline.vm_vendor : "NO")
              << "  |  Drv: " << (report.baseline.kernel_driver_loaded ? "LOADED" : "USER-MODE ONLY") << "\n\n";

    std::cout << B << "  " << Tr(lang, "GLOBAL ANOMALY RATIO", "GENEL TUHAFLIK ORANI") << ": "
              << VerdictColor(report.verdict)
              << std::fixed << std::setprecision(1) << report.global_anomaly_ratio_pct << "%" << R
              << "  |  " << Tr(lang, "Coverage", "Kapsam") << ": " << std::setprecision(1) << report.overall_coverage_pct << "%"
              << "  |  " << Tr(lang, "Converging Layers", "Yakınsayan Katman") << ": " << report.converging_layers << "\n";
    std::cout << B << "  " << Tr(lang, "VERDICT", "KARAR") << ": " << VerdictColor(report.verdict)
              << VerdictName(report.verdict, lang) << R << "\n\n";

    std::cout << B << "  " << Tr(lang, "--- Layer Breakdown ---", "--- Katman Özeti ---") << R << "\n";
    for (const auto& ls : report.layer_summaries) {
        if (ls.checks_total == 0) continue;
        std::cout << "  " << std::left << std::setw(30) << LayerName(ls.layer, lang)
                  << " | " << Tr(lang, "Anomaly", "Tuhaflık") << ": " << std::right << std::setw(5)
                  << std::fixed << std::setprecision(1) << ls.anomaly_ratio_pct << "%"
                  << " | Pass=" << ls.checks_passed
                  << " Anom=" << ls.checks_anomalies
                  << " Sup=" << ls.checks_suppressed
                  << " Skip=" << ls.checks_skipped << "\n";
    }

    std::cout << "\n" << B << "  " << Tr(lang, "--- Findings & Evidence ---", "--- Bulgular ve Kanıtlar ---") << R << "\n";
    for (const auto& item : report.items) {
        const char* col = G;
        if (item.status == CheckStatus::ANOMALY) col = "\x1b[91m";
        else if (item.status == CheckStatus::PASS) col = "\x1b[92m";
        else if (item.status == CheckStatus::SUPPRESSED) col = "\x1b[93m";
        else if (item.status == CheckStatus::SKIPPED) col = "\x1b[90m";

        std::cout << "  " << col << "[" << std::setw(10) << std::left << StatusName(item.status, lang) << "]" << R
                  << " [" << LayerName(item.layer, lang) << "] "
                  << TrStr(lang, item.title_en, item.title_tr) << "\n";
        std::string det = TrStr(lang, item.detail_en, item.detail_tr);
        if (!det.empty()) {
            std::cout << G << "      " << det << R << "\n";
        }
        std::string sup = TrStr(lang, item.suppression_reason_en, item.suppression_reason_tr);
        if (!sup.empty()) {
            std::cout << "\x1b[33m      " << Tr(lang, "Suppressed because: ", "Bastırılma nedeni: ") << sup << R << "\n";
        }
    }
    std::cout << "\n";
}

} // namespace isittrue
