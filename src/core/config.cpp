#include "core/config.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>

namespace isittrue {

namespace {
std::string ToLowerStr(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool ChecksEqual(const ScanChecksConfig& a, const ScanChecksConfig& b) {
    return std::memcmp(&a, &b, sizeof(ScanChecksConfig)) == 0;
}
} // namespace

void ScanConfig::ApplyPreset(ScanPreset p) {
    preset = p;
    if (p == ScanPreset::Custom) {
        return;
    }

    // Start all false
    checks = ScanChecksConfig{};
    checks.efi_nvram_vars = false;
    checks.efi_esp_binaries = false;
    checks.efi_measured_boot_tcg = false;
    checks.bios_smbios_cross_check = false;
    checks.bios_smbios_entropy_format = false;
    checks.bios_acpi_tables = false;
    checks.kernel_loaded_modules_sig = false;
    checks.kernel_random_driver_names = false;
    checks.kernel_unlinked_hidden_drivers = false;
    checks.kernel_byovd_artifacts = false;
    checks.kernel_code_integrity = false;
    checks.kernel_optional_driver_ioctl = false;
    checks.storage_cross_ioctl_wmi_reg = false;
    checks.storage_raw_nvme_ata = false;
    checks.storage_filter_drivers = false;
    checks.storage_volume_serial = false;
    checks.network_permanent_vs_current_mac = false;
    checks.network_oui_laa_check = false;
    checks.network_ndis_filters = false;
    checks.tpm_capabilities_pcr = false;
    checks.tpm_ek_certificate = false;
    checks.peripheral_gpu_dxgi_pci = false;
    checks.peripheral_monitor_edid = false;
    checks.peripheral_usb_history = false;
    checks.telemetry_guid_timestamp_correlation = false;
    checks.telemetry_basic_event_logs = false;
    checks.deep_bsod_minidumps = false;
    checks.deep_full_event_logs = false;
    checks.deep_execution_artifacts = false;
    checks.deep_esp_pe_entropy = false;
    checks.deep_shimcache_sid = false;
    checks.deep_usn_journal = false;
    checks.api_inline_hooks = false;
    checks.etw_amsi_wmi_integrity = false;
    checks.cpu_hypervisor_timing = false;
    checks.storage_gpt_ntfs_smart = false;
    checks.network_ipv6_duid_leak = false;
    checks.network_arp_dhcp_leaks = false;
    checks.kernel_bigpool_ci_logs = false;
    checks.fingerprint_enabled = true;

    // Medium: Fast core identity checks
    checks.bios_smbios_cross_check = true;
    checks.bios_smbios_entropy_format = true;
    checks.kernel_code_integrity = true;
    checks.kernel_random_driver_names = true;
    checks.storage_cross_ioctl_wmi_reg = true;
    checks.storage_volume_serial = true;
    checks.network_permanent_vs_current_mac = true;
    checks.telemetry_guid_timestamp_correlation = true;
    checks.api_inline_hooks = true;

    if (p == ScanPreset::Medium) {
        return;
    }

    // Full: All standard EFI, BIOS, Kernel, Storage, Network, TPM, Peripherals, Telemetry
    checks.efi_nvram_vars = true;
    checks.efi_esp_binaries = true;
    checks.efi_measured_boot_tcg = true;
    checks.bios_acpi_tables = true;
    checks.kernel_loaded_modules_sig = true;
    checks.kernel_unlinked_hidden_drivers = true;
    checks.kernel_byovd_artifacts = true;
    checks.kernel_optional_driver_ioctl = true;
    checks.storage_raw_nvme_ata = true;
    checks.storage_filter_drivers = true;
    checks.storage_gpt_ntfs_smart = true;
    checks.network_oui_laa_check = true;
    checks.network_ndis_filters = true;
    checks.network_ipv6_duid_leak = true;
    checks.network_arp_dhcp_leaks = true;
    checks.tpm_capabilities_pcr = true;
    checks.tpm_ek_certificate = true;
    checks.peripheral_gpu_dxgi_pci = true;
    checks.peripheral_monitor_edid = true;
    checks.peripheral_usb_history = true;
    checks.telemetry_basic_event_logs = true;
    checks.etw_amsi_wmi_integrity = true;
    checks.cpu_hypervisor_timing = true;
    checks.kernel_bigpool_ci_logs = true;

    if (p == ScanPreset::Full) {
        return;
    }

    // Deep: Everything in Full + BSOD minidumps, full logs, execution artifacts, deep ESP PE entropy, Shimcache/SID, USN Journal
    checks.deep_bsod_minidumps = true;
    checks.deep_full_event_logs = true;
    checks.deep_execution_artifacts = true;
    checks.deep_esp_pe_entropy = true;
    checks.deep_shimcache_sid = true;
    checks.deep_usn_journal = true;
}

void ScanConfig::SyncPresetFromChecks() {
    ScanConfig tmp;
    tmp.ApplyPreset(ScanPreset::Medium);
    if (ChecksEqual(checks, tmp.checks)) {
        preset = ScanPreset::Medium;
        return;
    }
    tmp.ApplyPreset(ScanPreset::Full);
    if (ChecksEqual(checks, tmp.checks)) {
        preset = ScanPreset::Full;
        return;
    }
    tmp.ApplyPreset(ScanPreset::Deep);
    if (ChecksEqual(checks, tmp.checks)) {
        preset = ScanPreset::Deep;
        return;
    }
    preset = ScanPreset::Custom;
}

bool ScanConfig::SetCheckByName(const std::string& name, bool enabled) {
    const std::string k = ToLowerStr(name);
    if (k == "efi_nvram") checks.efi_nvram_vars = enabled;
    else if (k == "efi_esp") checks.efi_esp_binaries = enabled;
    else if (k == "efi_tcg") checks.efi_measured_boot_tcg = enabled;
    else if (k == "bios_smbios") checks.bios_smbios_cross_check = enabled;
    else if (k == "bios_entropy") checks.bios_smbios_entropy_format = enabled;
    else if (k == "bios_acpi") checks.bios_acpi_tables = enabled;
    else if (k == "kernel_modules") checks.kernel_loaded_modules_sig = enabled;
    else if (k == "kernel_random_names") checks.kernel_random_driver_names = enabled;
    else if (k == "kernel_unlinked") checks.kernel_unlinked_hidden_drivers = enabled;
    else if (k == "kernel_byovd") checks.kernel_byovd_artifacts = enabled;
    else if (k == "kernel_ci") checks.kernel_code_integrity = enabled;
    else if (k == "kernel_driver_ioctl") checks.kernel_optional_driver_ioctl = enabled;
    else if (k == "storage_cross") checks.storage_cross_ioctl_wmi_reg = enabled;
    else if (k == "storage_raw") checks.storage_raw_nvme_ata = enabled;
    else if (k == "storage_filters") checks.storage_filter_drivers = enabled;
    else if (k == "storage_volume") checks.storage_volume_serial = enabled;
    else if (k == "net_mac") checks.network_permanent_vs_current_mac = enabled;
    else if (k == "net_oui") checks.network_oui_laa_check = enabled;
    else if (k == "net_filters") checks.network_ndis_filters = enabled;
    else if (k == "tpm_caps") checks.tpm_capabilities_pcr = enabled;
    else if (k == "tpm_ek") checks.tpm_ek_certificate = enabled;
    else if (k == "gpu_pci") checks.peripheral_gpu_dxgi_pci = enabled;
    else if (k == "monitor_edid") checks.peripheral_monitor_edid = enabled;
    else if (k == "usb_history") checks.peripheral_usb_history = enabled;
    else if (k == "telemetry_guids") checks.telemetry_guid_timestamp_correlation = enabled;
    else if (k == "telemetry_logs") checks.telemetry_basic_event_logs = enabled;
    else if (k == "deep_bsod") checks.deep_bsod_minidumps = enabled;
    else if (k == "deep_logs") checks.deep_full_event_logs = enabled;
    else if (k == "deep_artifacts") checks.deep_execution_artifacts = enabled;
    else if (k == "deep_esp_entropy") checks.deep_esp_pe_entropy = enabled;
    else if (k == "deep_shimcache") checks.deep_shimcache_sid = enabled;
    else if (k == "deep_usn") checks.deep_usn_journal = enabled;
    else if (k == "api_hooks") checks.api_inline_hooks = enabled;
    else if (k == "etw_amsi_wmi") checks.etw_amsi_wmi_integrity = enabled;
    else if (k == "cpu_timing") checks.cpu_hypervisor_timing = enabled;
    else if (k == "storage_gpt_smart") checks.storage_gpt_ntfs_smart = enabled;
    else if (k == "net_duid_leak") checks.network_ipv6_duid_leak = enabled;
    else if (k == "net_arp_dhcp") checks.network_arp_dhcp_leaks = enabled;
    else if (k == "kernel_bigpool_ci") checks.kernel_bigpool_ci_logs = enabled;
    else if (k == "fingerprint") checks.fingerprint_enabled = enabled;
    else return false;

    SyncPresetFromChecks();
    return true;
}

std::vector<std::string> ScanConfig::ListCheckNames() {
    return {
        "efi_nvram", "efi_esp", "efi_tcg",
        "bios_smbios", "bios_entropy", "bios_acpi",
        "kernel_modules", "kernel_random_names", "kernel_unlinked", "kernel_byovd", "kernel_ci", "kernel_driver_ioctl",
        "storage_cross", "storage_raw", "storage_filters", "storage_volume",
        "net_mac", "net_oui", "net_filters",
        "tpm_caps", "tpm_ek",
        "gpu_pci", "monitor_edid", "usb_history",
        "telemetry_guids", "telemetry_logs",
        "deep_bsod", "deep_logs", "deep_artifacts", "deep_esp_entropy", "deep_shimcache", "deep_usn",
        "api_hooks", "etw_amsi_wmi", "cpu_timing", "storage_gpt_smart", "net_duid_leak", "net_arp_dhcp", "kernel_bigpool_ci", "fingerprint"
    };
}

const char* PresetName(ScanPreset preset, Language lang) {
    switch (preset) {
        case ScanPreset::Medium: return Tr(lang, "Medium", "Orta (Medium)");
        case ScanPreset::Full:   return Tr(lang, "Full", "Tam (Full)");
        case ScanPreset::Deep:   return Tr(lang, "Deep", "Derin (Deep)");
        case ScanPreset::Custom: return Tr(lang, "Custom", "Özel (Custom)");
    }
    return "Full";
}

ScanPreset ParsePreset(const std::string& s) {
    const std::string k = ToLowerStr(s);
    if (k == "medium" || k == "med" || k == "orta") return ScanPreset::Medium;
    if (k == "deep" || k == "derin") return ScanPreset::Deep;
    if (k == "custom" || k == "ozel") return ScanPreset::Custom;
    return ScanPreset::Full;
}

bool ParseCliArguments(int argc, char** argv, ScanConfig& config, std::string& error_msg) {
    config.ApplyPreset(ScanPreset::Full);

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        std::string low = ToLowerStr(arg);

        if (low == "--cli" || low == "-c") {
            config.cli_mode = true;
        } else if (low == "--help" || low == "-h") {
            config.cli_mode = true;
            config.show_help = true;
        } else if (low == "--list-checks") {
            config.cli_mode = true;
            config.list_checks = true;
        } else if (low == "--simulate-spoof") {
            config.cli_mode = true;
            config.simulate_spoof_fixture = true;
        } else if (low == "--fingerprint-only") {
            config.cli_mode = true;
            config.fingerprint_only = true;
        } else if (low == "--redact") {
            config.cli_mode = true;
            config.redact_pii = true;
        } else if (low == "--redact-hashes") {
            config.cli_mode = true;
            config.redact_pii = true;
            config.redact_hashes = true;
        } else if (low == "--rules" && i + 1 < argc) {
            config.cli_mode = true;
            config.rules_path = argv[++i];
        } else if (low == "--allowlist" && i + 1 < argc) {
            config.cli_mode = true;
            config.allowlist_path = argv[++i];
        } else if (low == "--pass-id" && i + 1 < argc) {
            config.cli_mode = true;
            config.manual_pass_ids.push_back(argv[++i]);
        } else if (low == "--save-baseline" && i + 1 < argc) {
            config.cli_mode = true;
            config.save_baseline_path = argv[++i];
        } else if (low == "--compare-baseline" && i + 1 < argc) {
            config.cli_mode = true;
            config.compare_baseline_path = argv[++i];
        } else if (low == "--preset" && i + 1 < argc) {
            config.cli_mode = true;
            config.ApplyPreset(ParsePreset(argv[++i]));
        } else if (low == "--lang" && i + 1 < argc) {
            config.language = ParseLanguage(argv[++i]);
        } else if (low == "--out-json" && i + 1 < argc) {
            config.cli_mode = true;
            config.out_json_path = argv[++i];
        } else if (low == "--out-html" && i + 1 < argc) {
            config.cli_mode = true;
            config.out_html_path = argv[++i];
        } else if (low == "--enable" && i + 1 < argc) {
            config.cli_mode = true;
            if (!config.SetCheckByName(argv[++i], true)) {
                error_msg = "Unknown check name for --enable: " + std::string(argv[i]);
                return false;
            }
        } else if (low == "--disable" && i + 1 < argc) {
            config.cli_mode = true;
            if (!config.SetCheckByName(argv[++i], false)) {
                error_msg = "Unknown check name for --disable: " + std::string(argv[i]);
                return false;
            }
        } else {
            error_msg = "Unknown or incomplete argument: " + arg;
            return false;
        }
    }
    return true;
}

} // namespace isittrue
