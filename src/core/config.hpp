#pragma once

#include "core/i18n.hpp"
#include <string>
#include <vector>

namespace isittrue {

enum class ScanPreset {
    Medium,
    Full,
    Deep,
    Custom
};

struct ScanChecksConfig {
    // EFI / Boot
    bool efi_nvram_vars = true;
    bool efi_esp_binaries = true;
    bool efi_measured_boot_tcg = true;

    // BIOS / SMBIOS & ACPI
    bool bios_smbios_cross_check = true;
    bool bios_smbios_entropy_format = true;
    bool bios_acpi_tables = true;

    // Kernel & Drivers
    bool kernel_loaded_modules_sig = true;
    bool kernel_random_driver_names = true;
    bool kernel_unlinked_hidden_drivers = true;
    bool kernel_byovd_artifacts = true;
    bool kernel_code_integrity = true;
    bool kernel_optional_driver_ioctl = true;

    // Storage / NVMe / SMART
    bool storage_cross_ioctl_wmi_reg = true;
    bool storage_raw_nvme_ata = true;
    bool storage_filter_drivers = true;
    bool storage_volume_serial = true;

    // Network / NDIS / MAC
    bool network_permanent_vs_current_mac = true;
    bool network_oui_laa_check = true;
    bool network_ndis_filters = true;

    // TPM / Crypto
    bool tpm_capabilities_pcr = true;
    bool tpm_ek_certificate = true;

    // Peripherals / GPU / EDID / USB
    bool peripheral_gpu_dxgi_pci = true;
    bool peripheral_monitor_edid = true;
    bool peripheral_usb_history = true;

    // Telemetry / Registry / Basic Event Logs
    bool telemetry_guid_timestamp_correlation = true;
    bool telemetry_basic_event_logs = true;

    // Deep Forensics (BSOD minidumps, full logs, execution traces, deep ESP PE entropy)
    bool deep_bsod_minidumps = false;
    bool deep_full_event_logs = false;
    bool deep_execution_artifacts = false;
    bool deep_esp_pe_entropy = false;
    bool deep_shimcache_sid = false;
    bool deep_usn_journal = false;

    // Advanced Integrity Vectors & System Fingerprint (all optional)
    bool api_inline_hooks = true;
    bool etw_amsi_wmi_integrity = true;
    bool cpu_hypervisor_timing = true;
    bool storage_gpt_ntfs_smart = true;
    bool network_ipv6_duid_leak = true;
    bool network_arp_dhcp_leaks = true;
    bool kernel_bigpool_ci_logs = true;
    bool fingerprint_enabled = true;
};

struct ScanConfig {
    ScanPreset preset = ScanPreset::Full;
    Language language = Language::EN;
    bool cli_mode = false;
    bool list_checks = false;
    bool show_help = false;
    bool simulate_spoof_fixture = false;
    bool fingerprint_only = false;
    bool redact_pii = false;
    bool redact_hashes = false;
    std::string rules_path;
    std::string allowlist_path;
    std::vector<std::string> manual_pass_ids;
    std::string out_json_path;
    std::string out_html_path;
    std::string save_baseline_path;
    std::string compare_baseline_path;
    ScanChecksConfig checks;

    void ApplyPreset(ScanPreset p);
    void SyncPresetFromChecks();
    bool SetCheckByName(const std::string& name, bool enabled);
    static std::vector<std::string> ListCheckNames();
};

const char* PresetName(ScanPreset preset, Language lang = Language::EN);
ScanPreset ParsePreset(const std::string& s);
bool ParseCliArguments(int argc, char** argv, ScanConfig& config, std::string& error_msg);

} // namespace isittrue
