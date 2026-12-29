#include "scanners/scanners.hpp"
#include "core/utils.hpp"
#include "ioctl_contract.h"

#include <windows.h>
#include <winternl.h>
#include <winevt.h>
#include <algorithm>
#include <cstring>
#include <set>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

typedef NTSTATUS(NTAPI* PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* PFN_NtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS(NTAPI* PFN_NtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);

struct RTL_PROCESS_MODULE_INFORMATION_LOCAL {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
};

struct RTL_PROCESS_MODULES_LOCAL {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION_LOCAL Modules[1];
};

struct OBJECT_DIRECTORY_INFORMATION_LOCAL {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
};

struct LoadedModuleEntry {
    std::string full_path;
    std::string resolved_path;
    std::string base_name;
    uint64_t image_base = 0;
    uint32_t image_size = 0;
};

std::vector<LoadedModuleEntry> EnumerateLoadedKernelModules() {
    std::vector<LoadedModuleEntry> mods;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return mods;

    auto pNtQuery = reinterpret_cast<PFN_NtQuerySystemInformation>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (!pNtQuery) return mods;

    ULONG needed = 0;
    pNtQuery(11 /*SystemModuleInformation*/, nullptr, 0, &needed);
    if (needed == 0) needed = 1024 * 1024;

    std::vector<uint8_t> buf(needed + 65536);
    if (pNtQuery(11, buf.data(), static_cast<ULONG>(buf.size()), &needed) != 0) {
        return mods;
    }

    auto* pm = reinterpret_cast<RTL_PROCESS_MODULES_LOCAL*>(buf.data());
    for (ULONG i = 0; i < pm->NumberOfModules; ++i) {
        const auto& m = pm->Modules[i];
        LoadedModuleEntry e;
        e.full_path = reinterpret_cast<const char*>(m.FullPathName);
        e.resolved_path = ResolveKernelPath(e.full_path);
        e.base_name = reinterpret_cast<const char*>(m.FullPathName + m.OffsetToFileName);
        e.image_base = reinterpret_cast<uint64_t>(m.ImageBase);
        e.image_size = m.ImageSize;
        mods.push_back(std::move(e));
    }
    return mods;
}

bool IsHighRiskStagingPath(const std::string& path) {
    std::string low = ToLower(path);
    return (low.find("\\temp\\") != std::string::npos ||
            low.find("\\appdata\\") != std::string::npos);
}

bool IsKnownByovdName(const std::string& base_lower, std::string& family) {
    struct ByovdEntry { const char* name; const char* desc; };
    static const ByovdEntry kTable[] = {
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
    for (const auto& k : kTable) {
        if (base_lower == k.name) {
            family = k.desc;
            return true;
        }
    }
    return false;
}

bool IsInboxVirtualModule(const std::string& base_lower, const std::string& resolved_path) {
    if (base_lower == "ntoskrnl.exe" || base_lower == "hal.dll" ||
        base_lower == "kdcom.dll" || base_lower == "mcupdate_genuineintel.dll" ||
        base_lower == "mcupdate_authenticamd.dll" || base_lower == "pshed.dll" ||
        base_lower == "bootvid.dll" || base_lower == "clfs.sys") {
        return true;
    }
    // Windows crash-dump stack clones drivers in memory with "dump_" prefix (e.g., dump_diskdump.sys -> diskdump.sys)
    if (base_lower.rfind("dump_", 0) == 0 && base_lower.size() > 5) {
        std::string orig = base_lower.substr(5);
        size_t pos = ToLower(resolved_path).rfind("dump_" + orig);
        if (pos != std::string::npos) {
            std::string candidate = resolved_path.substr(0, pos) + orig;
            if (GetFileAttributesW(Utf8ToWide(candidate).c_str()) != INVALID_FILE_ATTRIBUTES) {
                return true;
            }
        }
    }
    return false;
}

std::set<std::string> EnumDriverObjectNames() {
    std::set<std::string> names;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return names;

    auto pOpenDir = reinterpret_cast<PFN_NtOpenDirectoryObject>(GetProcAddress(ntdll, "NtOpenDirectoryObject"));
    auto pQueryDir = reinterpret_cast<PFN_NtQueryDirectoryObject>(GetProcAddress(ntdll, "NtQueryDirectoryObject"));
    if (!pOpenDir || !pQueryDir) return names;

    UNICODE_STRING dir_name{};
    RtlInitUnicodeString(&dir_name, L"\\Driver");
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &dir_name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE hDir = nullptr;
    if (pOpenDir(&hDir, 0x0001 /*DIRECTORY_QUERY*/, &oa) != 0 || !hDir) {
        return names;
    }

    std::vector<uint8_t> buf(65536);
    ULONG ctx = 0;
    BOOLEAN first = TRUE;
    while (pQueryDir(hDir, buf.data(), static_cast<ULONG>(buf.size()), FALSE, first, &ctx, nullptr) >= 0) {
        first = FALSE;
        auto* entries = reinterpret_cast<OBJECT_DIRECTORY_INFORMATION_LOCAL*>(buf.data());
        int count = 0;
        for (int i = 0; entries[i].Name.Buffer != nullptr && i < 1024; ++i) {
            std::wstring w(entries[i].Name.Buffer, entries[i].Name.Length / sizeof(wchar_t));
            names.insert(ToLower(WideToUtf8(w)));
            count++;
        }
        if (count == 0) break;
    }
    CloseHandle(hDir);
    return names;
}

} // namespace

void RunKernelScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    // 1. Code Integrity / TestSigning / Kernel Debugger
    if (cfg.checks.kernel_code_integrity) {
        if (base.test_signing_enabled || base.kernel_debugger_enabled) {
            EvidenceItem ci;
            ci.id = "KERNEL_CODE_INTEGRITY";
            ci.layer = LayerId::KERNEL;
            ci.status = CheckStatus::ANOMALY;
            ci.severity = Severity::MEDIUM;
            ci.title_en = "Driver signature enforcement weakened (TestSigning / Kernel Debugger)";
            ci.title_tr = "Sürücü imza zorlaması zayıflatılmış (TestSigning / Kernel Debugger)";
            ci.detail_en = std::string("TestSigning=") + (base.test_signing_enabled ? "ON" : "OFF") +
                           ", KernelDebugger=" + (base.kernel_debugger_enabled ? "ON" : "OFF") +
                           " (allows loading self-signed spoofer drivers).";
            ci.detail_tr = std::string("TestSigning=") + (base.test_signing_enabled ? "AÇIK" : "KAPALI") +
                           ", KernelDebugger=" + (base.kernel_debugger_enabled ? "AÇIK" : "KAPALI") +
                           " (imzasız/öz-imzalı spoofer sürücülerinin yüklenmesine izin verir).";
            ci.weight = 0.50;
            ci.confidence = 0.85;
            out.push_back(ci);
        } else {
            EvidenceItem ci;
            ci.id = "KERNEL_CODE_INTEGRITY";
            ci.layer = LayerId::KERNEL;
            ci.status = CheckStatus::PASS;
            ci.title_en = "Kernel Code Integrity (DSE) active";
            ci.title_tr = "Çekirdek Kod Bütünlüğü (DSE) aktif";
            ci.detail_en = std::string("TestSigning=OFF, KernelDebugger=OFF, HVCI=") + (base.vbs_hvci_enabled ? "ON" : "OFF");
            ci.detail_tr = std::string("TestSigning=KAPALI, KernelDebugger=KAPALI, HVCI=") + (base.vbs_hvci_enabled ? "AÇIK" : "KAPALI");
            out.push_back(ci);
        }
    }

    auto modules = EnumerateLoadedKernelModules();

    // 2. Loaded modules Authenticode + unbacked/staging path + random-named drivers
    if (cfg.checks.kernel_loaded_modules_sig || cfg.checks.kernel_random_driver_names || cfg.checks.kernel_byovd_artifacts) {
        int unsigned_count = 0;
        int unbacked_count = 0;
        int random_named_count = 0;
        int byovd_count = 0;
        std::vector<std::string> suspicious_examples;

        for (const auto& m : modules) {
            std::string low_name = ToLower(m.base_name);
            if (IsInboxVirtualModule(low_name, m.resolved_path)) continue;

            // BYOVD check
            if (cfg.checks.kernel_byovd_artifacts) {
                std::string family;
                if (IsKnownByovdName(low_name, family)) {
                    byovd_count++;
                    EvidenceItem by;
                    by.id = "KERNEL_BYOVD_LOADED_" + low_name;
                    by.layer = LayerId::KERNEL;
                    by.status = CheckStatus::ANOMALY;
                    by.severity = Severity::MEDIUM;
                    by.title_en = "Vulnerable / BYOVD-class kernel driver currently loaded: " + m.base_name;
                    by.title_tr = "Savunmasız / BYOVD sınıfı çekirdek sürücüsü yüklü: " + m.base_name;
                    by.detail_en = family + " (Path: " + m.resolved_path + "). May be used by hardware/RGB utilities OR manual-mapping spoofers.";
                    by.detail_tr = family + " (Yol: " + m.resolved_path + "). Donanım/RGB yazılımları VEYA spoofer mapper'lar tarafından kullanılıyor olabilir.";
                    by.source_a = m.base_name;
                    by.source_b = m.resolved_path;
                    by.weight = 0.55;
                    by.confidence = 0.75;
                    out.push_back(by);
                }
            }

            // Signature & disk backing check (skip deep WinVerifyTrust if neither sig nor random checks need it, but we run when enabled)
            SignatureInfo sig;
            bool checked_sig = false;
            auto EnsureSig = [&]() {
                if (!checked_sig) {
                    sig = VerifyFileSignature(Utf8ToWide(m.resolved_path));
                    checked_sig = true;
                }
            };

            if (cfg.checks.kernel_loaded_modules_sig) {
                EnsureSig();
                if (!sig.file_exists) {
                    unbacked_count++;
                    EvidenceItem ub;
                    ub.id = "KERNEL_UNBACKED_MODULE";
                    ub.layer = LayerId::KERNEL;
                    ub.status = CheckStatus::ANOMALY;
                    ub.severity = Severity::CRITICAL;
                    ub.title_en = "Loaded kernel module has no backing file on disk: " + m.base_name;
                    ub.title_tr = "Yüklü çekirdek modülünün diskte dosyası bulunamadı: " + m.base_name;
                    ub.detail_en = "Path '" + m.resolved_path + "' does not exist on disk (strong unlinked/deleted-file or manual-mapped driver indicator).";
                    ub.detail_tr = "'" + m.resolved_path + "' yolu diskte mevcut değil (silinmiş dosya veya manuel map edilmiş sürücü belirtisi).";
                    ub.weight = 0.88;
                    ub.confidence = 0.90;
                    out.push_back(ub);
                } else if (!sig.trust_valid || IsHighRiskStagingPath(m.resolved_path)) {
                    // Note: Some legacy drivers rely on catalog (.cat) signing rather than embedded Authenticode.
                    // WinVerifyTrust with WTD_CHOICE_FILE checks embedded signatures; catalog-signed inbox drivers
                    // live inside System32\drivers or System32\DriverStore. So ONLY flag unsigned if outside System32/DriverStore OR invalid signature!
                    std::string low_path = ToLower(m.resolved_path);
                    const bool in_system_drivers =
                        (low_path.find("\\windows\\system32\\") != std::string::npos);

                    if (IsHighRiskStagingPath(m.resolved_path) || (!in_system_drivers && !sig.trust_valid)) {
                        unsigned_count++;
                        EvidenceItem us;
                        us.id = "KERNEL_SUSPICIOUS_DRIVER_PATH_OR_SIG";
                        us.layer = LayerId::KERNEL;
                        us.status = CheckStatus::ANOMALY;
                        us.severity = Severity::HIGH;
                        us.title_en = "Untrusted or unusual-path kernel driver: " + m.base_name;
                        us.title_tr = "Güvensiz imzalı veya olağandışı konumlu sürücü: " + m.base_name;
                        us.detail_en = "Path=" + m.resolved_path + ", Sig=" + sig.status_detail;
                        us.detail_tr = "Yol=" + m.resolved_path + ", İmza=" + sig.status_detail;
                        us.weight = 0.72;
                        us.confidence = 0.85;
                        out.push_back(us);
                    }
                }
            }

            if (cfg.checks.kernel_random_driver_names) {
                DriverNameAnalysis dna = AnalyzeDriverNameSuspicion(m.base_name);
                if (dna.is_suspicious) {
                    EnsureSig();
                    if (sig.trust_valid) {
                        EvidenceItem sup;
                        sup.id = "KERNEL_RANDOM_NAME_SUPPRESSED_" + low_name;
                        sup.layer = LayerId::KERNEL;
                        sup.status = CheckStatus::SUPPRESSED;
                        sup.title_en = "Unusual driver name suppressed (Trusted signature): " + m.base_name;
                        sup.title_tr = "Olağandışı sürücü ismi bastırıldı (Güvenilir imzalı): " + m.base_name;
                        sup.detail_en = "Reason: " + dna.reason_en + " | Signer=" + sig.signer_name;
                        sup.detail_tr = "Neden: " + dna.reason_tr + " | İmzalayan=" + sig.signer_name;
                        sup.suppression_reason_en = "Valid Authenticode/Catalog signature (" + sig.signer_name + ").";
                        sup.suppression_reason_tr = "Geçerli dijital imza mevcut (" + sig.signer_name + ").";
                        out.push_back(sup);
                    } else {
                        random_named_count++;
                        EvidenceItem rn;
                        rn.id = "KERNEL_RANDOM_DRIVER_NAME_" + low_name;
                        rn.layer = LayerId::KERNEL;
                        rn.status = CheckStatus::ANOMALY;
                        rn.severity = sig.trust_valid ? Severity::MEDIUM : Severity::HIGH;
                        rn.title_en = "Suspicious / random-named kernel driver: " + m.base_name;
                        rn.title_tr = "Şüpheli / rastgele isimli çekirdek sürücüsü: " + m.base_name;
                        rn.detail_en = dna.reason_en + " | Path=" + m.resolved_path + " | Sig=" + sig.status_detail;
                        rn.detail_tr = dna.reason_tr + " | Yol=" + m.resolved_path + " | İmza=" + sig.status_detail;
                        rn.weight = sig.trust_valid ? 0.50 : 0.80;
                        rn.confidence = 0.86;
                        out.push_back(rn);
                    }
                }
            }
        }

        // Also scan registered kernel services in Registry for random names or Temp paths (even if stopped/transient)
        if (cfg.checks.kernel_random_driver_names) {
            HKEY hServices = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0,
                              KEY_READ | KEY_WOW64_64KEY, &hServices) == ERROR_SUCCESS) {
                wchar_t subname[256]{};
                DWORD idx = 0;
                while (true) {
                    DWORD slen = 256;
                    if (RegEnumKeyExW(hServices, idx++, subname, &slen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                        break;
                    }
                    std::wstring key_path = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + subname;
                    uint32_t svc_type = 0;
                    if (!ReadRegDword(HKEY_LOCAL_MACHINE, key_path.c_str(), L"Type", svc_type)) continue;
                    if (svc_type != 1 && svc_type != 2) continue; // KERNEL_DRIVER or FILE_SYSTEM_DRIVER

                    std::string img_path;
                    ReadRegString(HKEY_LOCAL_MACHINE, key_path.c_str(), L"ImagePath", img_path);
                    std::string svc_str = WideToUtf8(subname);
                    DriverNameAnalysis dna_svc = AnalyzeDriverNameSuspicion(svc_str);
                    std::string resolved = ResolveKernelPath(img_path);

                    if (dna_svc.is_suspicious && (img_path.empty() || IsHighRiskStagingPath(resolved))) {
                        SignatureInfo svc_sig = img_path.empty() ? SignatureInfo{} : VerifyFileSignature(Utf8ToWide(resolved));
                        if (svc_sig.trust_valid) {
                            EvidenceItem sup;
                            sup.id = "KERNEL_RANDOM_SERVICE_SUPPRESSED_" + svc_str;
                            sup.layer = LayerId::KERNEL;
                            sup.status = CheckStatus::SUPPRESSED;
                            sup.title_en = "Unusual driver service name suppressed (Valid signature): " + svc_str;
                            sup.title_tr = "Olağandışı sürücü servis ismi bastırıldı (Geçerli imzalı): " + svc_str;
                            sup.detail_en = "ImagePath=" + img_path + " | Signer=" + svc_sig.signer_name;
                            sup.detail_tr = "ImagePath=" + img_path + " | İmzalayan=" + svc_sig.signer_name;
                            sup.suppression_reason_en = "Valid Authenticode signature on backing driver binary.";
                            sup.suppression_reason_tr = "Sürücü dosyasında geçerli dijital imza mevcut.";
                            out.push_back(sup);
                        } else {
                            random_named_count++;
                            EvidenceItem rs;
                            rs.id = "KERNEL_RANDOM_SERVICE_" + svc_str;
                            rs.layer = LayerId::KERNEL;
                            rs.status = CheckStatus::ANOMALY;
                            rs.severity = Severity::HIGH;
                            rs.title_en = "Random-named kernel driver service in Registry: " + svc_str;
                            rs.title_tr = "Kayıt defterinde rastgele isimli çekirdek sürücü servisi: " + svc_str;
                            rs.detail_en = dna_svc.reason_en + " | ImagePath=" + (img_path.empty() ? "<empty>" : img_path);
                            rs.detail_tr = dna_svc.reason_tr + " | ImagePath=" + (img_path.empty() ? "<boş>" : img_path);
                            rs.weight = 0.72;
                            rs.confidence = 0.85;
                            out.push_back(rs);
                        }
                    }
                }
                RegCloseKey(hServices);
            }
        }

        if (unsigned_count == 0 && unbacked_count == 0 && random_named_count == 0 && byovd_count == 0) {
            EvidenceItem pass;
            pass.id = "KERNEL_MODULES_CLEAN";
            pass.layer = LayerId::KERNEL;
            pass.status = CheckStatus::PASS;
            pass.title_en = "Loaded kernel modules & driver names verified";
            pass.title_tr = "Yüklü çekirdek modülleri ve sürücü isimleri doğrulandı";
            pass.detail_en = "Checked " + std::to_string(modules.size()) + " loaded kernel modules.";
            pass.detail_tr = std::to_string(modules.size()) + " yüklü çekirdek modülü kontrol edildi.";
            out.push_back(pass);
        }
    }

    // 3. \Driver Object Directory vs Loaded Modules
    if (cfg.checks.kernel_unlinked_hidden_drivers) {
        auto drv_objs = EnumDriverObjectNames();
        if (drv_objs.empty()) {
            EvidenceItem sk;
            sk.id = "KERNEL_DRIVER_OBJ_ENUM";
            sk.layer = LayerId::KERNEL;
            sk.status = base.is_elevated_admin ? CheckStatus::INFO : CheckStatus::SKIPPED;
            sk.title_en = "\\Driver object directory could not be enumerated";
            sk.title_tr = "\\Driver nesne dizini listelenemedi";
            out.push_back(sk);
        } else {
            // Check for random-named \Driver objects
            int weird_objs = 0;
            for (const auto& obj : drv_objs) {
                DriverNameAnalysis dna = AnalyzeDriverNameSuspicion(obj);
                if (dna.is_suspicious) {
                    weird_objs++;
                    EvidenceItem wo;
                    wo.id = "KERNEL_DRIVER_OBJ_RANDOM_" + obj;
                    wo.layer = LayerId::KERNEL;
                    wo.status = CheckStatus::ANOMALY;
                    wo.severity = Severity::HIGH;
                    wo.title_en = "Suspicious random-named \\Driver object: \\Driver\\" + obj;
                    wo.title_tr = "Şüpheli rastgele isimli \\Driver nesnesi: \\Driver\\" + obj;
                    wo.detail_en = dna.reason_en;
                    wo.detail_tr = dna.reason_tr;
                    wo.weight = 0.70;
                    wo.confidence = 0.80;
                    out.push_back(wo);
                }
            }
            if (weird_objs == 0) {
                EvidenceItem pass;
                pass.id = "KERNEL_DRIVER_OBJECTS_CLEAN";
                pass.layer = LayerId::KERNEL;
                pass.status = CheckStatus::PASS;
                pass.title_en = "\\Driver object namespace clean";
                pass.title_tr = "\\Driver nesne ad alanı temiz";
                pass.detail_en = "Inspected " + std::to_string(drv_objs.size()) + " \\Driver kernel objects.";
                pass.detail_tr = std::to_string(drv_objs.size()) + " adet \\Driver çekirdek nesnesi incelendi.";
                out.push_back(pass);
            }
        }
    }

    // 4. Optional Companion Kernel Driver IOCTL checks (IRP MajorFunction hooks + PsLoadedModuleList)
    if (cfg.checks.kernel_optional_driver_ioctl) {
        HANDLE hDrv = CreateFileW(ISITTRUE_DRV_USER_PATH, GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hDrv == INVALID_HANDLE_VALUE) {
            EvidenceItem sk;
            sk.id = "KERNEL_COMPANION_DRIVER";
            sk.layer = LayerId::KERNEL;
            sk.status = CheckStatus::SKIPPED;
            sk.title_en = "Deep IRP MajorFunction hook check (Optional Kernel Driver not loaded)";
            sk.title_tr = "Derin IRP MajorFunction kanca kontrolü (Opsiyonel Kernel Sürücü yüklü değil)";
            sk.detail_en = "Load IsItTrueDrv.sys (driver/) under TestSigning or valid signature to enable direct kernel-pointer IRP hook detection.";
            sk.detail_tr = "Doğrudan çekirdek işaretçisi (IRP hook) doğrulaması için IsItTrueDrv.sys sürücüsünü yükleyin.";
            out.push_back(sk);
        } else {
            ISITTRUE_IRP_HOOK_RESPONSE irp_resp{};
            DWORD ret_bytes = 0;
            if (DeviceIoControl(hDrv, static_cast<DWORD>(IOCTL_ISITTRUE_CHECK_IRP_HOOKS), nullptr, 0,
                                &irp_resp, sizeof(irp_resp), &ret_bytes, nullptr)) {
                int hooked = 0;
                for (ULONG i = 0; i < irp_resp.EntryCount && i < ISITTRUE_MAX_IRP_ENTRIES; ++i) {
                    const auto& e = irp_resp.Entries[i];
                    if (e.DriverFound && e.IsHooked) {
                        hooked++;
                        EvidenceItem hk;
                        hk.id = std::string("KERNEL_IRP_HOOK_") + e.DriverName;
                        hk.layer = LayerId::KERNEL;
                        hk.status = CheckStatus::ANOMALY;
                        hk.severity = Severity::CRITICAL;
                        hk.title_en = std::string("Kernel IRP MajorFunction hook detected on ") + e.DriverName;
                        hk.title_tr = std::string("Çekirdek IRP MajorFunction kancası tespit edildi: ") + e.DriverName;
                        char addr_buf[256];
                        std::snprintf(addr_buf, sizeof(addr_buf),
                                      "IRP[%lu] Handler=0x%llX outside [0x%llX..0x%llX] (Resolved module: %s)",
                                      e.MajorIndex, e.HandlerAddress, e.ImageBase, e.ImageEnd, e.ResolvedModule);
                        hk.detail_en = addr_buf;
                        hk.detail_tr = addr_buf;
                        hk.weight = 0.96;
                        hk.confidence = 0.98;
                        out.push_back(hk);
                    }
                }
                if (hooked == 0) {
                    EvidenceItem pass;
                    pass.id = "KERNEL_IRP_HOOKS_CLEAN";
                    pass.layer = LayerId::KERNEL;
                    pass.status = CheckStatus::PASS;
                    pass.title_en = "Kernel IRP MajorFunction pointers verified (no hooks)";
                    pass.title_tr = "Çekirdek IRP MajorFunction işaretçileri doğrulandı (kanca yok)";
                    pass.detail_en = "Checked " + std::to_string(irp_resp.EntryCount) + " critical storage/network/TPM dispatch pointers via IsItTrueDrv.sys.";
                    pass.detail_tr = "IsItTrueDrv.sys üzerinden " + std::to_string(irp_resp.EntryCount) + " kritik disk/ağ/TPM dispatch işaretçisi doğrulandı.";
                    out.push_back(pass);
                }
            }

            ISITTRUE_ENUM_DRIVERS_RESPONSE drv_resp{};
            if (DeviceIoControl(hDrv, static_cast<DWORD>(IOCTL_ISITTRUE_ENUM_DRIVERS), nullptr, 0,
                                &drv_resp, sizeof(drv_resp), &ret_bytes, nullptr)) {
                int unlinked = 0;
                for (ULONG i = 0; i < drv_resp.EntryCount && i < ISITTRUE_MAX_DRV_ENTRIES; ++i) {
                    const auto& d = drv_resp.Entries[i];
                    if (!d.InPsLoadedModuleList) {
                        unlinked++;
                        EvidenceItem ul;
                        ul.id = std::string("KERNEL_UNLINKED_DRV_") + d.DriverObjectName;
                        ul.layer = LayerId::KERNEL;
                        ul.status = CheckStatus::ANOMALY;
                        ul.severity = Severity::CRITICAL;
                        ul.title_en = std::string("Driver object unlinked from PsLoadedModuleList: ") + d.DriverObjectName;
                        ul.title_tr = std::string("PsLoadedModuleList listesinden gizlenmiş sürücü: ") + d.DriverObjectName;
                        ul.detail_en = "DriverStart=0x" + HexEncode(reinterpret_cast<const uint8_t*>(&d.DriverStart), 8);
                        ul.detail_tr = ul.detail_en;
                        ul.weight = 0.94;
                        ul.confidence = 0.95;
                        out.push_back(ul);
                    }
                }
                if (unlinked == 0) {
                    EvidenceItem pass;
                    pass.id = "KERNEL_PSLOADED_CLEAN";
                    pass.layer = LayerId::KERNEL;
                    pass.status = CheckStatus::PASS;
                    pass.title_en = "PsLoadedModuleList matches \\Driver objects";
                    pass.title_tr = "PsLoadedModuleList ile \\Driver nesneleri uyumlu";
                    out.push_back(pass);
                }
            }
            CloseHandle(hDrv);
        }
    }

    // 5. BigPool & CodeIntegrity Operational Logs (3001/3002/3033/3077)
    if (cfg.checks.kernel_bigpool_ci_logs) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) {
            auto pNtQuery = reinterpret_cast<PFN_NtQuerySystemInformation>(
                GetProcAddress(ntdll, "NtQuerySystemInformation"));
            if (pNtQuery) {
                ULONG sz = 1024 * 1024;
                std::vector<uint8_t> bp(sz);
                ULONG ret = 0;
                NTSTATUS st = pNtQuery(66 /*SystemBigPoolInformation*/, bp.data(), sz, &ret);
                if (st == static_cast<NTSTATUS>(0xC0000004L) && ret > sz) {
                    bp.resize(ret + 65536);
                    st = pNtQuery(66, bp.data(), static_cast<ULONG>(bp.size()), &ret);
                }
                if (st == 0 && ret >= sizeof(ULONG)) {
                    struct BIGPOOL_ENTRY_LOCAL {
                        PVOID VirtualAddress;
                        ULONG_PTR SizeInBytes;
                        CHAR Tag[4];
                        UCHAR NonPaged;
                        UCHAR Reserved[3];
                    };
                    ULONG count = *reinterpret_cast<ULONG*>(bp.data());
                    auto* entries = reinterpret_cast<BIGPOOL_ENTRY_LOCAL*>(bp.data() + sizeof(ULONG_PTR));
                    int suspicious_pool = 0;
                    for (ULONG i = 0; i < count && (sizeof(ULONG_PTR) + (i + 1) * sizeof(BIGPOOL_ENTRY_LOCAL)) <= bp.size(); ++i) {
                        // NonPaged large pool with 'enoN' ("None") tag >= 2 MB is often manual-mapped driver pool
                        if (entries[i].NonPaged && entries[i].SizeInBytes >= (2ULL * 1024 * 1024) &&
                            std::memcmp(entries[i].Tag, "enoN", 4) == 0) {
                            suspicious_pool++;
                        }
                    }
                    EvidenceItem bpe;
                    bpe.id = "KERNEL_BIGPOOL_SCAN";
                    bpe.layer = LayerId::KERNEL;
                    if (suspicious_pool > 0) {
                        bpe.status = CheckStatus::ANOMALY;
                        bpe.severity = Severity::MEDIUM;
                        bpe.title_en = "Large untagged NonPaged BigPool allocation ('None' >= 2MB)";
                        bpe.title_tr = "Büyük etiketsiz NonPaged BigPool tahsisi ('None' >= 2MB)";
                        bpe.detail_en = "Count=" + std::to_string(suspicious_pool);
                        bpe.detail_tr = "Adet=" + std::to_string(suspicious_pool);
                        bpe.weight = 0.55;
                        bpe.confidence = 0.72;
                    } else {
                        bpe.status = CheckStatus::PASS;
                        bpe.title_en = "SystemBigPoolInformation clean (no suspicious 'None' >=2MB pools)";
                        bpe.title_tr = "SystemBigPoolInformation temiz (şüpheli >=2MB 'None' havuzu yok)";
                        bpe.detail_en = "Inspected " + std::to_string(count) + " BigPool entries.";
                        bpe.detail_tr = std::to_string(count) + " BigPool girdisi incelendi.";
                    }
                    out.push_back(bpe);
                }
            }
        }

        // CodeIntegrity Operational blocked/unsigned driver events
        EVT_HANDLE hCi = EvtQuery(nullptr, L"Microsoft-Windows-CodeIntegrity/Operational",
                                  L"*[System[(EventID=3001 or EventID=3002 or EventID=3033 or EventID=3077)]]",
                                  EvtQueryChannelPath | EvtQueryReverseDirection);
        if (hCi) {
            EVT_HANDLE evts[32]{};
            DWORD got = 0;
            int blocked_hits = 0;
            if (EvtNext(hCi, 32, evts, 2000, 0, &got)) {
                blocked_hits = static_cast<int>(got);
                for (DWORD i = 0; i < got; ++i) EvtClose(evts[i]);
            }
            EvtClose(hCi);
            EvidenceItem ci_ev;
            ci_ev.id = "KERNEL_CI_OPERATIONAL_LOG";
            ci_ev.layer = LayerId::KERNEL;
            ci_ev.status = CheckStatus::INFO;
            ci_ev.title_en = "CodeIntegrity Operational blocked-driver log checked";
            ci_ev.title_tr = "CodeIntegrity Operational engellenen sürücü günlüğü incelendi";
            ci_ev.detail_en = "Recent CI block/enforcement events (3001/3002/3033/3077): " + std::to_string(blocked_hits);
            ci_ev.detail_tr = "Son CI engelleme/denetim olayları (3001/3002/3033/3077): " + std::to_string(blocked_hits);
            out.push_back(ci_ev);
        }
    }
}

} // namespace isittrue
