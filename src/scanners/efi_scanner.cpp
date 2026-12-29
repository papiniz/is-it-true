#include "scanners/scanners.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <winioctl.h>
#include <tbs.h>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace isittrue {

namespace {

constexpr wchar_t kEfiGlobalGuid[] = L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";

// GPT EFI System Partition GUID: {C12A7328-F81F-11D2-BA4B-00A0C93EC93B}
const GUID kEfiSystemPartitionGuid = {
    0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}
};

struct ParsedBootOption {
    uint16_t id = 0;
    uint32_t attributes = 0;
    std::string description;
    std::string file_hint;
};

bool ReadUefiVar(const wchar_t* name, std::vector<uint8_t>& out) {
    out.resize(4096);
    DWORD attrs = 0;
    DWORD got = GetFirmwareEnvironmentVariableExW(name, kEfiGlobalGuid, out.data(),
                                                  static_cast<DWORD>(out.size()), &attrs);
    if (got == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        out.resize(65536);
        got = GetFirmwareEnvironmentVariableExW(name, kEfiGlobalGuid, out.data(),
                                              static_cast<DWORD>(out.size()), &attrs);
    }
    if (got == 0) {
        out.clear();
        return false;
    }
    out.resize(got);
    return true;
}

ParsedBootOption ParseEfiLoadOption(uint16_t id, const std::vector<uint8_t>& raw) {
    ParsedBootOption opt;
    opt.id = id;
    if (raw.size() < 8) return opt;

    std::memcpy(&opt.attributes, raw.data(), 4);
    uint16_t fp_len = 0;
    std::memcpy(&fp_len, raw.data() + 4, 2);

    // Null-terminated UTF-16 description starts at offset 6
    size_t pos = 6;
    std::wstring desc;
    while (pos + 1 < raw.size()) {
        wchar_t wc = static_cast<wchar_t>(raw[pos] | (raw[pos + 1] << 8));
        pos += 2;
        if (wc == L'\0') break;
        desc.push_back(wc);
    }
    opt.description = WideToUtf8(desc);

    // Extract printable UTF-16 file path strings inside DevicePath nodes
    std::string hint;
    while (pos + 4 <= raw.size()) {
        uint8_t type = raw[pos];
        uint8_t subtype = raw[pos + 1];
        uint16_t node_len = static_cast<uint16_t>(raw[pos + 2] | (raw[pos + 3] << 8));
        if (node_len < 4 || pos + node_len > raw.size()) break;
        if (type == 0x7F && subtype == 0xFF) break; // End of Hardware Device Path
        if (type == 4 && subtype == 4 && node_len > 4) { // Media File Path Device Path
            std::wstring fp;
            for (size_t k = pos + 4; k + 1 < pos + node_len; k += 2) {
                wchar_t wc = static_cast<wchar_t>(raw[k] | (raw[k + 1] << 8));
                if (wc == L'\0') break;
                fp.push_back(wc);
            }
            hint += WideToUtf8(fp);
        }
        pos += node_len;
    }
    opt.file_hint = hint;
    return opt;
}

std::string FindEfiSystemVolumeRoot() {
    wchar_t vol_name[MAX_PATH]{};
    HANDLE hFind = FindFirstVolumeW(vol_name, MAX_PATH);
    if (hFind == INVALID_HANDLE_VALUE) return {};

    std::string found;
    do {
        std::wstring vol_no_slash = vol_name;
        if (!vol_no_slash.empty() && vol_no_slash.back() == L'\\') {
            vol_no_slash.pop_back();
        }
        HANDLE hVol = CreateFileW(vol_no_slash.c_str(), FILE_READ_ATTRIBUTES,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_EXISTING, 0, nullptr);
        if (hVol != INVALID_HANDLE_VALUE) {
            PARTITION_INFORMATION_EX pix{};
            DWORD bytes = 0;
            if (DeviceIoControl(hVol, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0,
                                &pix, sizeof(pix), &bytes, nullptr)) {
                if (pix.PartitionStyle == PARTITION_STYLE_GPT &&
                    std::memcmp(&pix.Gpt.PartitionType, &kEfiSystemPartitionGuid, sizeof(GUID)) == 0) {
                    found = WideToUtf8(vol_name);
                    CloseHandle(hVol);
                    break;
                }
            }
            CloseHandle(hVol);
        }
    } while (FindNextVolumeW(hFind, vol_name, MAX_PATH));

    FindVolumeClose(hFind);
    return found;
}

bool IsKnownLegitimateBootloaderPath(const std::string& rel_lower) {
    static const char* kKnown[] = {
        "\\efi\\microsoft\\", "\\efi\\boot\\bootx64.efi", "\\efi\\boot\\bootia32.efi",
        "\\efi\\ubuntu\\", "\\efi\\debian\\", "\\efi\\fedora\\", "\\efi\\arch\\",
        "\\efi\\systemd\\", "\\efi\\refind\\", "\\efi\\dell\\", "\\efi\\hp\\",
        "\\efi\\lenovo\\", "\\efi\\asus\\", "\\efi\\msi\\", "\\efi\\gigabyte\\",
        "\\efi\\asrock\\", "\\efi\\acer\\", "\\efi\\insyde\\", "\\efi\\ami\\"
    };
    for (const char* p : kKnown) {
        if (rel_lower.find(p) != std::string::npos) return true;
    }
    return false;
}

void InspectPeBinaryDeep(const fs::path& path, const std::string& rel_lower,
                         bool deep_entropy, std::vector<EvidenceItem>& out,
                         bool& found_suspicious_efi) {
    std::vector<uint8_t> data;
    if (!ReadFileBytes(path.wstring(), data, 8 * 1024 * 1024) || data.size() < 256) {
        return;
    }

    SignatureInfo sig = VerifyFileSignature(path.wstring());

    // Check if Windows boot path has unsigned or non-Microsoft EFI binary
    const bool in_ms_or_default_boot =
        (rel_lower.find("\\efi\\microsoft\\boot\\bootmgfw.efi") != std::string::npos ||
         rel_lower.find("\\efi\\boot\\bootx64.efi") != std::string::npos);

    if (in_ms_or_default_boot && !sig.trust_valid) {
        found_suspicious_efi = true;
        EvidenceItem item;
        item.id = "EFI_BOOT_BINARY_UNSIGNED";
        item.layer = LayerId::EFI;
        item.status = CheckStatus::ANOMALY;
        item.severity = Severity::CRITICAL;
        item.title_en = "Unsigned primary EFI boot binary";
        item.title_tr = "İmzasız birincil EFI önyükleme ikilisi";
        item.detail_en = "Primary UEFI boot binary has no valid Authenticode signature: " + rel_lower + " (" + sig.status_detail + ")";
        item.detail_tr = "Birincil UEFI önyükleme dosyasında geçerli dijital imza yok: " + rel_lower + " (" + sig.status_detail + ")";
        item.source_a = rel_lower;
        item.source_b = sig.status_detail;
        item.weight = 0.85;
        item.confidence = 0.90;
        out.push_back(item);
    }

    if (!deep_entropy) return;

    // Parse PE headers for high-entropy sections & suspicious pre-boot spoofer strings
    if (data[0] != 'M' || data[1] != 'Z') return;
    uint32_t pe_off = 0;
    std::memcpy(&pe_off, data.data() + 0x3C, 4);
    if (pe_off + 24 + sizeof(IMAGE_OPTIONAL_HEADER64) > data.size()) return;
    if (std::memcmp(data.data() + pe_off, "PE\0\0", 4) != 0) return;

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, data.data() + pe_off + 4, sizeof(fh));
    size_t sec_off = pe_off + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;

    double max_sec_ent = 0.0;
    for (uint16_t s = 0; s < fh.NumberOfSections && sec_off + sizeof(IMAGE_SECTION_HEADER) <= data.size(); ++s) {
        IMAGE_SECTION_HEADER sh{};
        std::memcpy(&sh, data.data() + sec_off, sizeof(sh));
        sec_off += sizeof(IMAGE_SECTION_HEADER);
        if (sh.SizeOfRawData > 512 && sh.PointerToRawData + sh.SizeOfRawData <= data.size()) {
            double ent = CalculateShannonEntropy(data.data() + sh.PointerToRawData, sh.SizeOfRawData);
            if (ent > max_sec_ent) max_sec_ent = ent;
        }
    }

    // Search printable ASCII lowercase strings for spoofer indicators inside non-MS EFI files
    std::string ascii_low;
    ascii_low.reserve(data.size());
    for (uint8_t b : data) {
        ascii_low.push_back((b >= 32 && b <= 126) ? static_cast<char>(std::tolower(b)) : ' ');
    }

    int keyword_hits = 0;
    std::string matched_kw;
    static const char* kSpooferTerms[] = {
        "hwid", "spoofer", "smbios", "serialnumber", "nvme", "bootkit", "efispoof", "dmi"
    };
    for (const char* kw : kSpooferTerms) {
        if (ascii_low.find(kw) != std::string::npos) {
            keyword_hits++;
            if (!matched_kw.empty()) matched_kw += ", ";
            matched_kw += kw;
        }
    }

    if (!sig.is_microsoft && (max_sec_ent > 7.25 || keyword_hits >= 3)) {
        found_suspicious_efi = true;
        EvidenceItem item;
        item.id = "EFI_DEEP_BINARY_ANOMALY";
        item.layer = LayerId::EFI;
        item.status = CheckStatus::ANOMALY;
        item.severity = (keyword_hits >= 3) ? Severity::HIGH : Severity::MEDIUM;
        item.title_en = "Suspicious EFI binary characteristics (entropy/strings)";
        item.title_tr = "Şüpheli EFI ikilisi özellikleri (entropi/dize)";
        std::ostringstream oss;
        oss << rel_lower << " (max_entropy=" << max_sec_ent << ", hits=" << matched_kw << ", signed=" << (sig.trust_valid ? "yes" : "no") << ")";
        item.detail_en = oss.str();
        item.detail_tr = oss.str();
        item.source_a = rel_lower;
        item.source_b = sig.signer_name.empty() ? "Unsigned" : sig.signer_name;
        item.weight = (keyword_hits >= 3 && !sig.trust_valid) ? 0.78 : 0.48;
        item.confidence = 0.80;
        out.push_back(item);
    }
}

void CheckTcgMeasuredBoot(std::vector<EvidenceItem>& out) {
    wchar_t win_dir[MAX_PATH]{};
    GetWindowsDirectoryW(win_dir, MAX_PATH);
    fs::path mb_dir = fs::path(win_dir) / L"Logs" / L"MeasuredBoot";

    std::error_code ec;
    if (!fs::exists(mb_dir, ec)) {
        EvidenceItem item;
        item.id = "EFI_TCG_LOG_MISSING";
        item.layer = LayerId::EFI;
        item.status = CheckStatus::INFO;
        item.severity = Severity::NONE;
        item.title_en = "TCG Measured Boot log directory not present";
        item.title_tr = "TCG Measured Boot günlük klasörü bulunamadı";
        item.detail_en = "C:\\Windows\\Logs\\MeasuredBoot does not exist (TPM may be disabled or legacy boot).";
        item.detail_tr = "C:\\Windows\\Logs\\MeasuredBoot mevcut değil (TPM devre dışı veya legacy önyükleme olabilir).";
        out.push_back(item);
        return;
    }

    fs::path newest_log;
    fs::file_time_type newest_time{};
    for (const auto& entry : fs::directory_iterator(mb_dir, ec)) {
        if (entry.is_regular_file(ec) && entry.path().extension() == L".log") {
            auto ft = entry.last_write_time(ec);
            if (newest_log.empty() || ft > newest_time) {
                newest_time = ft;
                newest_log = entry.path();
            }
        }
    }

    if (newest_log.empty()) {
        EvidenceItem item;
        item.id = "EFI_TCG_LOG_EMPTY";
        item.layer = LayerId::EFI;
        item.status = CheckStatus::INFO;
        item.severity = Severity::NONE;
        item.title_en = "No MeasuredBoot binary log files found";
        item.title_tr = "MeasuredBoot ikili günlük dosyası bulunamadı";
        out.push_back(item);
        return;
    }

    std::vector<uint8_t> log_bytes;
    if (!ReadFileBytes(newest_log.wstring(), log_bytes, 16 * 1024 * 1024) || log_bytes.size() < 32) {
        return;
    }

    // Parse TCG_PCClientPCREvent + TCG_PCR_EVENT2 stream
    uint32_t event_count = 0;
    uint32_t bs_driver_count = 0;
    uint32_t rt_driver_count = 0;

    // First legacy header event: PCRIndex(4) + EventType(4) + Digest(20) + EventSize(4) = 32 bytes
    uint32_t first_sz = 0;
    std::memcpy(&first_sz, log_bytes.data() + 28, 4);
    size_t pos = 32 + first_sz;

    while (pos + 12 <= log_bytes.size() && event_count < 20000) {
        uint32_t pcr_index = 0, evt_type = 0, digest_count = 0;
        std::memcpy(&pcr_index, log_bytes.data() + pos, 4);
        std::memcpy(&evt_type, log_bytes.data() + pos + 4, 4);
        std::memcpy(&digest_count, log_bytes.data() + pos + 8, 4);
        pos += 12;

        if (digest_count > 8) break;
        bool ok = true;
        for (uint32_t d = 0; d < digest_count; ++d) {
            if (pos + 2 > log_bytes.size()) { ok = false; break; }
            uint16_t alg_id = 0;
            std::memcpy(&alg_id, log_bytes.data() + pos, 2);
            pos += 2;
            size_t dsize = 32; // SHA256 default
            if (alg_id == 0x0004) dsize = 20;      // SHA1
            else if (alg_id == 0x000B) dsize = 32; // SHA256
            else if (alg_id == 0x000C) dsize = 48; // SHA384
            else if (alg_id == 0x000D) dsize = 64; // SHA512
            else { ok = false; break; }
            if (pos + dsize > log_bytes.size()) { ok = false; break; }
            pos += dsize;
        }
        if (!ok || pos + 4 > log_bytes.size()) break;

        uint32_t evt_size = 0;
        std::memcpy(&evt_size, log_bytes.data() + pos, 4);
        pos += 4;
        if (pos + evt_size > log_bytes.size()) break;

        if (evt_type == 0x80000004) bs_driver_count++; // EV_EFI_BOOT_SERVICES_DRIVER
        if (evt_type == 0x80000005) rt_driver_count++; // EV_EFI_RUNTIME_SERVICES_DRIVER

        pos += evt_size;
        event_count++;
    }

    EvidenceItem item;
    item.id = "EFI_TCG_MEASURED_BOOT";
    item.layer = LayerId::EFI;
    item.status = (event_count > 0) ? CheckStatus::PASS : CheckStatus::INFO;
    item.severity = Severity::NONE;
    item.title_en = "TCG2 Measured Boot event log parsed";
    item.title_tr = "TCG2 Measured Boot olay günlüğü çözümlendi";
    std::ostringstream oss_en, oss_tr;
    oss_en << "Events=" << event_count << ", BootServicesDrivers=" << bs_driver_count
           << ", RuntimeDrivers=" << rt_driver_count << " (" << newest_log.filename().string() << ")";
    oss_tr << "Olay=" << event_count << ", BootServicesDriver=" << bs_driver_count
           << ", RuntimeDriver=" << rt_driver_count << " (" << newest_log.filename().string() << ")";
    item.detail_en = oss_en.str();
    item.detail_tr = oss_tr.str();
    out.push_back(item);
}

} // namespace

void RunEfiScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    FIRMWARE_TYPE fw_type = FirmwareTypeUnknown;
    GetFirmwareType(&fw_type);

    if (fw_type != FirmwareTypeUefi) {
        EvidenceItem info;
        info.id = "EFI_LEGACY_BIOS";
        info.layer = LayerId::EFI;
        info.status = CheckStatus::INFO;
        info.title_en = "System booted in Legacy BIOS mode (non-UEFI)";
        info.title_tr = "Sistem Legacy BIOS modunda başlatılmış (UEFI değil)";
        info.detail_en = "UEFI NVRAM and ESP checks are skipped on Legacy BIOS systems.";
        info.detail_tr = "Legacy BIOS sistemlerde UEFI NVRAM ve ESP kontrolleri atlanır.";
        out.push_back(info);
        return;
    }

    // 1. UEFI NVRAM Variables
    if (cfg.checks.efi_nvram_vars) {
        EnablePrivilege(L"SeSystemEnvironmentPrivilege");
        std::vector<uint8_t> boot_order, boot_next, setup_mode;

        if (!ReadUefiVar(L"BootOrder", boot_order)) {
            EvidenceItem sk;
            sk.id = "EFI_NVRAM_VARS";
            sk.layer = LayerId::EFI;
            sk.status = base.is_elevated_admin ? CheckStatus::INFO : CheckStatus::SKIPPED;
            sk.title_en = "UEFI NVRAM BootOrder inaccessible";
            sk.title_tr = "UEFI NVRAM BootOrder değişkenine erişilemedi";
            sk.detail_en = base.is_elevated_admin
                ? "Firmware denied NVRAM read or no BootOrder variable."
                : "Administrator privileges required for SeSystemEnvironmentPrivilege.";
            sk.detail_tr = base.is_elevated_admin
                ? "Firmware NVRAM okumayı reddetti veya BootOrder mevcut değil."
                : "SeSystemEnvironmentPrivilege için Yönetici yetkisi gerekir.";
            out.push_back(sk);
        } else {
            bool suspicious_boot_entry = false;
            std::string suspicious_detail;
            std::ostringstream summary;

            for (size_t i = 0; i + 1 < boot_order.size(); i += 2) {
                uint16_t bid = static_cast<uint16_t>(boot_order[i] | (boot_order[i + 1] << 8));
                wchar_t vname[16]{};
                swprintf_s(vname, L"Boot%04X", bid);
                std::vector<uint8_t> raw;
                if (ReadUefiVar(vname, raw)) {
                    auto opt = ParseEfiLoadOption(bid, raw);
                    std::string low_hint = ToLower(opt.file_hint);
                    std::string low_desc = ToLower(opt.description);
                    if (!summary.str().empty()) summary << "; ";
                    summary << opt.description;
                    if (low_hint.find("spoof") != std::string::npos || low_desc.find("spoof") != std::string::npos ||
                        low_hint.find("hwid") != std::string::npos || low_desc.find("hwid") != std::string::npos) {
                        suspicious_boot_entry = true;
                        suspicious_detail = opt.description + " -> " + opt.file_hint;
                    }
                }
            }

            if (ReadUefiVar(L"SetupMode", setup_mode) && !setup_mode.empty() && setup_mode[0] == 1) {
                EvidenceItem sm;
                sm.id = "EFI_SETUP_MODE";
                sm.layer = LayerId::EFI;
                sm.status = CheckStatus::ANOMALY;
                sm.severity = Severity::MEDIUM;
                sm.title_en = "UEFI Firmware is in SetupMode (Secure Boot PK cleared)";
                sm.title_tr = "UEFI Firmware SetupMode durumunda (Secure Boot PK temizlenmiş)";
                sm.detail_en = "SetupMode=1 allows enrolling custom UEFI keys or loading unsigned boot modules.";
                sm.detail_tr = "SetupMode=1 özel UEFI anahtarları eklenmesine veya imzasız modül yüklenmesine izin verir.";
                sm.weight = 0.45;
                sm.confidence = 0.85;
                out.push_back(sm);
            }

            EvidenceItem item;
            item.id = "EFI_NVRAM_BOOT_ORDER";
            item.layer = LayerId::EFI;
            if (suspicious_boot_entry) {
                item.status = CheckStatus::ANOMALY;
                item.severity = Severity::HIGH;
                item.title_en = "Suspicious UEFI BootOrder entry detected";
                item.title_tr = "Şüpheli UEFI BootOrder girdisi tespit edildi";
                item.detail_en = suspicious_detail;
                item.detail_tr = suspicious_detail;
                item.weight = 0.80;
                item.confidence = 0.90;
            } else {
                item.status = CheckStatus::PASS;
                item.title_en = "UEFI NVRAM BootOrder entries verified";
                item.title_tr = "UEFI NVRAM BootOrder girdileri doğrulandı";
                item.detail_en = "Boot entries: " + summary.str();
                item.detail_tr = "Önyükleme girdileri: " + summary.str();
            }
            out.push_back(item);

            if (ReadUefiVar(L"BootNext", boot_next) && boot_next.size() >= 2) {
                EvidenceItem bn;
                bn.id = "EFI_BOOT_NEXT_SET";
                bn.layer = LayerId::EFI;
                bn.status = CheckStatus::INFO;
                bn.title_en = "UEFI BootNext variable is active";
                bn.title_tr = "UEFI BootNext değişkeni ayarlı";
                bn.detail_en = "A one-time BootNext target is currently configured in NVRAM.";
                bn.detail_tr = "NVRAM içinde tek seferlik bir BootNext hedefi tanımlı.";
                out.push_back(bn);
            }
        }
    }

    // 2. EFI System Partition (ESP) Binaries
    if (cfg.checks.efi_esp_binaries) {
        std::string esp_root = FindEfiSystemVolumeRoot();
        if (esp_root.empty()) {
            EvidenceItem sk;
            sk.id = "EFI_ESP_SCAN";
            sk.layer = LayerId::EFI;
            sk.status = base.is_elevated_admin ? CheckStatus::INFO : CheckStatus::SKIPPED;
            sk.title_en = "EFI System Partition volume could not be enumerated";
            sk.title_tr = "EFI Sistem Bölümü (ESP) birimi açılamadı";
            sk.detail_en = base.is_elevated_admin
                ? "No GPT EFI System Partition GUID volume was accessible."
                : "Administrator privileges required to inspect ESP volume directly.";
            sk.detail_tr = base.is_elevated_admin
                ? "GPT EFI Sistem Bölümü GUID hacmine erişilemedi."
                : "ESP bölümünü doğrudan incelemek için Yönetici yetkisi gerekir.";
            out.push_back(sk);
        } else {
            fs::path efi_dir = fs::path(Utf8ToWide(esp_root)) / L"EFI";
            std::error_code ec;
            int efi_files_scanned = 0;
            bool found_suspicious = false;
            std::vector<std::string> unknown_efi_paths;

            if (fs::exists(efi_dir, ec)) {
                for (auto it = fs::recursive_directory_iterator(efi_dir, fs::directory_options::skip_permission_denied, ec);
                     it != fs::recursive_directory_iterator(); it.increment(ec)) {
                    if (ec) continue;
                    if (!it->is_regular_file(ec)) continue;
                    std::string ext = ToLower(it->path().extension().string());
                    if (ext != ".efi") continue;

                    efi_files_scanned++;
                    std::string rel_low = ToLower(it->path().string());
                    if (!IsKnownLegitimateBootloaderPath(rel_low)) {
                        unknown_efi_paths.push_back(it->path().filename().string());
                    }
                    InspectPeBinaryDeep(it->path(), rel_low, cfg.checks.deep_esp_pe_entropy, out, found_suspicious);
                }
            }

            if (!unknown_efi_paths.empty()) {
                EvidenceItem unk;
                unk.id = "EFI_NONSTANDARD_LOADERS";
                unk.layer = LayerId::EFI;
                unk.status = base.is_dual_boot ? CheckStatus::SUPPRESSED : CheckStatus::INFO;
                unk.severity = Severity::LOW;
                unk.title_en = "Non-standard .efi binaries found on ESP";
                unk.title_tr = "ESP üzerinde standart dışı .efi ikilileri bulundu";
                std::string list;
                for (size_t i = 0; i < unknown_efi_paths.size() && i < 8; ++i) {
                    if (i > 0) list += ", ";
                    list += unknown_efi_paths[i];
                }
                unk.detail_en = "Files: " + list;
                unk.detail_tr = "Dosyalar: " + list;
                if (base.is_dual_boot) {
                    unk.suppression_reason_en = "Dual-boot environment detected.";
                    unk.suppression_reason_tr = "Çift önyükleme (dual-boot) ortamı tespit edildi.";
                }
                out.push_back(unk);
            }

            if (!found_suspicious) {
                EvidenceItem pass;
                pass.id = "EFI_ESP_CLEAN";
                pass.layer = LayerId::EFI;
                if (efi_files_scanned == 0 && !base.is_elevated_admin) {
                    pass.status = CheckStatus::SKIPPED;
                    pass.title_en = "EFI System Partition .efi scan requires Administrator";
                    pass.title_tr = "EFI Sistem Bölümü .efi taraması Yönetici yetkisi gerektirir";
                    pass.detail_en = "ESP directory access was denied in non-elevated mode.";
                    pass.detail_tr = "Yönetici yetkisi olmadan ESP dizin içeriği okunamadı.";
                } else {
                    pass.status = CheckStatus::PASS;
                    pass.title_en = "EFI System Partition binaries verified";
                    pass.title_tr = "EFI Sistem Bölümü ikilileri doğrulandı";
                    pass.detail_en = "Scanned " + std::to_string(efi_files_scanned) + " .efi binaries on ESP without tampering indicators.";
                    pass.detail_tr = "ESP üzerindeki " + std::to_string(efi_files_scanned) + " adet .efi dosyası tarandı, müdahale belirtisi yok.";
                }
                out.push_back(pass);
            }
        }
    }

    // 3. TCG Measured Boot Log
    if (cfg.checks.efi_measured_boot_tcg) {
        CheckTcgMeasuredBoot(out);
    }
}

} // namespace isittrue
