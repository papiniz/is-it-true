#pragma once

#include "core/config.hpp"
#include "core/fingerprint_engine.hpp"
#include "core/i18n.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace isittrue {

enum class LayerId {
    EFI = 0,
    BIOS,
    KERNEL,
    STORAGE,
    NETWORK,
    TPM,
    PERIPHERALS,
    TELEMETRY,
    DEEP_FORENSICS,
    COUNT
};

enum class CheckStatus {
    PASS,
    MANUAL_PASS,
    INFO,
    ANOMALY,
    SUPPRESSED,
    SKIPPED,
    ERR
};

enum class Severity {
    NONE,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

enum class Verdict {
    CLEAN,
    LOW_ANOMALY,
    SUSPICIOUS,
    HIGH_CONFIDENCE_SPOOFED
};

struct EnvironmentBaseline {
    bool is_elevated_admin = false;
    bool is_vm = false;
    std::string vm_vendor;
    bool hyperv_host_present = false;
    bool vbs_hvci_enabled = false;
    bool secure_boot_enabled = false;
    bool test_signing_enabled = false;
    bool kernel_debugger_enabled = false;
    bool is_dual_boot = false;
    bool kernel_driver_loaded = false;
    std::string os_version;
    uint64_t os_install_date_unix = 0;
    std::string system_manufacturer;
    std::string system_product;
};

struct EvidenceItem {
    std::string id;
    LayerId layer = LayerId::BIOS;
    CheckStatus status = CheckStatus::PASS;
    Severity severity = Severity::NONE;

    std::string title_en;
    std::string title_tr;
    std::string detail_en;
    std::string detail_tr;

    std::string source_a;
    std::string source_b;

    double weight = 0.0;      // [0.0, 1.0] impact if anomalous
    double confidence = 1.0;  // [0.0, 1.0] signal reliability
    double env_multiplier = 1.0;

    std::string suppression_reason_en;
    std::string suppression_reason_tr;
};

struct LayerSummary {
    LayerId layer = LayerId::BIOS;
    double anomaly_ratio_pct = 0.0;   // [0, 100]
    double coverage_pct = 0.0;        // [0, 100]
    int checks_total = 0;
    int checks_passed = 0;
    int checks_manual_passed = 0;
    int checks_info = 0;
    int checks_anomalies = 0;
    int checks_suppressed = 0;
    int checks_skipped = 0;
    int checks_errors = 0;
};

struct ScanReport {
    std::string app_version = "1.0.0";
    std::string timestamp_utc;
    std::string hostname;
    ScanPreset preset = ScanPreset::Full;
    Language language = Language::EN;
    uint64_t duration_ms = 0;

    EnvironmentBaseline baseline;
    std::vector<EvidenceItem> items;
    std::vector<LayerSummary> layer_summaries;
    SystemFingerprintReport fingerprints;

    double global_anomaly_ratio_pct = 0.0; // [0, 100]
    double convergence_multiplier = 1.0;
    int converging_layers = 0;
    double overall_coverage_pct = 0.0;
    Verdict verdict = Verdict::CLEAN;
};

const char* LayerName(LayerId layer, Language lang);
const char* StatusName(CheckStatus st, Language lang);
const char* SeverityName(Severity sev, Language lang);
const char* VerdictName(Verdict v, Language lang);

} // namespace isittrue
