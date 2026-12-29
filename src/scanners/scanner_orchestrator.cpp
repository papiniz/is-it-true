#include "scanners/scanners.hpp"
#include "core/allowlist.hpp"
#include "core/anomaly_engine.hpp"
#include "core/environment_classifier.hpp"
#include "core/fingerprint_engine.hpp"
#include "core/redactor.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <chrono>

namespace isittrue {

namespace {

void InjectSimulatedSpoofFixture(ScanReport& report) {
    report.items.clear();
    report.baseline.is_vm = false;
    report.baseline.is_elevated_admin = true;
    report.baseline.system_manufacturer = "ASUSTeK COMPUTER INC.";
    report.baseline.system_product = "ROG STRIX Z790-E";

    EvidenceItem e1;
    e1.id = "SIM_BIOS_MISMATCH";
    e1.layer = LayerId::BIOS;
    e1.status = CheckStatus::ANOMALY;
    e1.severity = Severity::HIGH;
    e1.title_en = "[SIMULATED] Cross-layer SMBIOS / WMI discrepancy";
    e1.title_tr = "[SİMÜLASYON] Katmanlar arası SMBIOS / WMI uyuşmazlığı";
    e1.detail_en = "RSMB UUID != WMI Win32_ComputerSystemProduct.UUID";
    e1.detail_tr = "RSMB UUID != WMI Win32_ComputerSystemProduct.UUID";
    e1.weight = 0.85;
    e1.confidence = 0.92;
    report.items.push_back(e1);

    EvidenceItem e2;
    e2.id = "SIM_NVME_MISMATCH";
    e2.layer = LayerId::STORAGE;
    e2.status = CheckStatus::ANOMALY;
    e2.severity = Severity::CRITICAL;
    e2.title_en = "[SIMULATED] PhysicalDrive0: StorageDeviceProperty != Raw NVMe Identify";
    e2.title_tr = "[SİMÜLASYON] PhysicalDrive0: StorageDeviceProperty != Ham NVMe Identify";
    e2.detail_en = "IOCTL('S5P9NX0T112233') != NVMe('S4EVNG0M998877')";
    e2.detail_tr = "IOCTL('S5P9NX0T112233') != NVMe('S4EVNG0M998877')";
    e2.weight = 0.92;
    e2.confidence = 0.95;
    report.items.push_back(e2);

    EvidenceItem e3;
    e3.id = "SIM_RANDOM_DRIVER";
    e3.layer = LayerId::KERNEL;
    e3.status = CheckStatus::ANOMALY;
    e3.severity = Severity::HIGH;
    e3.title_en = "[SIMULATED] Suspicious / random-named unsigned driver: xk9m2qpt.sys";
    e3.title_tr = "[SİMÜLASYON] Şüpheli / rastgele isimli imzasız sürücü: xk9m2qpt.sys";
    e3.detail_en = "Path=C:\\Users\\Temp\\xk9m2qpt.sys (Unsigned)";
    e3.detail_tr = "Yol=C:\\Users\\Temp\\xk9m2qpt.sys (İmzasız)";
    e3.weight = 0.82;
    e3.confidence = 0.90;
    report.items.push_back(e3);
}

} // namespace

ScanReport ExecuteScan(const ScanConfig& cfg, ProgressCallback on_progress) {
    auto t0 = std::chrono::steady_clock::now();

    ScanReport report;
    report.timestamp_utc = CurrentUtcIso8601();
    report.preset = cfg.preset;
    report.language = cfg.language;

    wchar_t comp_name[256]{};
    DWORD cn_len = 256;
    if (GetComputerNameW(comp_name, &cn_len)) {
        report.hostname = WideToUtf8(comp_name);
    }

    if (cfg.simulate_spoof_fixture) {
        InjectSimulatedSpoofFixture(report);
        auto allow_ids = AllowlistManager::LoadIds(cfg.allowlist_path);
        for (const auto& pid : cfg.manual_pass_ids) {
            if (!pid.empty()) allow_ids.insert(pid);
        }
        AllowlistManager::ApplyToReport(report, allow_ids);

        AnomalyEngine::Evaluate(report);
        report.duration_ms = 5;
        return report;
    }

    const int kTotalSteps = 12;
    auto ReportStep = [&](int idx, const char* en, const char* tr) {
        if (on_progress) on_progress(idx, kTotalSteps, Tr(cfg.language, en, tr));
    };

    ReportStep(1, "Classifying environment baseline...", "Ortam referansı sınıflandırılıyor...");
    report.baseline = ClassifyEnvironment();

    if (!cfg.fingerprint_only) {
        ReportStep(2, "Scanning EFI / NVRAM / Measured Boot...", "EFI / NVRAM / Measured Boot taranıyor...");
        if (cfg.checks.efi_nvram_vars || cfg.checks.efi_esp_binaries || cfg.checks.efi_measured_boot_tcg) {
            RunEfiScanner(cfg, report.baseline, report.items);
        }

        ReportStep(3, "Scanning BIOS / SMBIOS / ACPI...", "BIOS / SMBIOS / ACPI taranıyor...");
        if (cfg.checks.bios_smbios_cross_check || cfg.checks.bios_smbios_entropy_format || cfg.checks.bios_acpi_tables) {
            RunBiosAcpiScanner(cfg, report.baseline, report.items);
        }

        ReportStep(4, "Checking CPUID / SMBIOS Type 4 & Hypervisor Timing...", "CPUID / SMBIOS Tip 4 ve Hipervizör Zamanlaması kontrol ediliyor...");
        if (cfg.checks.cpu_hypervisor_timing) {
            RunCpuHypervisorScanner(cfg, report.baseline, report.items);
        }

        ReportStep(5, "Checking NTDLL / Win32 API Inline Hooks & ETW/WMI...", "NTDLL / Win32 API Kancaları ve ETW/WMI kontrol ediliyor...");
        if (cfg.checks.api_inline_hooks || cfg.checks.etw_amsi_wmi_integrity) {
            RunMemoryHooksScanner(cfg, report.baseline, report.items);
        }

        ReportStep(6, "Scanning Kernel modules, BigPool & random-named drivers...", "Kernel modülleri, BigPool ve rastgele isimli sürücüler taranıyor...");
        if (cfg.checks.kernel_loaded_modules_sig || cfg.checks.kernel_random_driver_names ||
            cfg.checks.kernel_unlinked_hidden_drivers || cfg.checks.kernel_byovd_artifacts ||
            cfg.checks.kernel_code_integrity || cfg.checks.kernel_optional_driver_ioctl ||
            cfg.checks.kernel_bigpool_ci_logs) {
            RunKernelScanner(cfg, report.baseline, report.items);
        }

        ReportStep(7, "Scanning Storage / NVMe / SMART / NTFS VBR...", "Depolama / NVMe / SMART / NTFS VBR taranıyor...");
        if (cfg.checks.storage_cross_ioctl_wmi_reg || cfg.checks.storage_raw_nvme_ata ||
            cfg.checks.storage_filter_drivers || cfg.checks.storage_volume_serial ||
            cfg.checks.storage_gpt_ntfs_smart) {
            RunStorageScanner(cfg, report.baseline, report.items);
        }

        ReportStep(8, "Scanning Network / NDIS / IPv6 DUID / ARP & DHCP...", "Ağ / NDIS / IPv6 DUID / ARP & DHCP taranıyor...");
        if (cfg.checks.network_permanent_vs_current_mac || cfg.checks.network_oui_laa_check ||
            cfg.checks.network_ndis_filters || cfg.checks.network_ipv6_duid_leak ||
            cfg.checks.network_arp_dhcp_leaks) {
            RunNetworkScanner(cfg, report.baseline, report.items);
        }

        ReportStep(9, "Scanning TPM & Attestation...", "TPM ve Doğrulama taranıyor...");
        if (cfg.checks.tpm_capabilities_pcr || cfg.checks.tpm_ek_certificate) {
            RunTpmScanner(cfg, report.baseline, report.items);
        }

        ReportStep(10, "Scanning GPU / EDID / USB & Telemetry...", "GPU / EDID / USB ve Telemetri taranıyor...");
        if (cfg.checks.peripheral_gpu_dxgi_pci || cfg.checks.peripheral_monitor_edid || cfg.checks.peripheral_usb_history) {
            RunPeripheralScanner(cfg, report.baseline, report.items);
        }
        if (cfg.checks.telemetry_guid_timestamp_correlation || cfg.checks.telemetry_basic_event_logs) {
            RunTelemetryScanner(cfg, report.baseline, report.items);
        }

        ReportStep(11, "Running Deep Forensics (BSOD, Logs, Shimcache, USN Journal)...", "Derin Adli Analiz (BSOD, Loglar, Shimcache, USN Journal) çalışıyor...");
        if (cfg.checks.deep_bsod_minidumps || cfg.checks.deep_full_event_logs ||
            cfg.checks.deep_execution_artifacts || cfg.checks.deep_shimcache_sid ||
            cfg.checks.deep_usn_journal) {
            RunDeepForensicsScanner(cfg, report.baseline, report.items);
        }

        auto allow_ids = AllowlistManager::LoadIds(cfg.allowlist_path);
        for (const auto& pid : cfg.manual_pass_ids) {
            if (!pid.empty()) allow_ids.insert(pid);
        }
        AllowlistManager::ApplyToReport(report, allow_ids);

        AnomalyEngine::Evaluate(report);
    }

    ReportStep(12, "Generating Multi-Hash System Fingerprints (MD5/SHA1/SHA256/SHA512)...",
               "Çoklu Sistem Parmak İzi Üretiliyor (MD5/SHA1/SHA256/SHA512)...");
    if (cfg.checks.fingerprint_enabled || cfg.fingerprint_only) {
        report.fingerprints = FingerprintEngine::CollectAll();
        if (!cfg.compare_baseline_path.empty()) {
            std::string berr;
            FingerprintEngine::CompareWithBaselineJson(report.fingerprints, cfg.compare_baseline_path, berr);
        }
    }

    if (cfg.redact_pii) {
        Redactor::RedactReport(report, cfg.redact_hashes);
    }

    auto t1 = std::chrono::steady_clock::now();
    report.duration_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());
    return report;
}

} // namespace isittrue
