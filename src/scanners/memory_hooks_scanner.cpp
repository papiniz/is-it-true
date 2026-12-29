#include "scanners/scanners.hpp"
#include "scanners/memory_hooks_scanner.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <tlhelp32.h>
#include <cstring>
#include <vector>

namespace isittrue {

namespace {

bool RvaToFileOffset(const uint8_t* pe, size_t pe_size, uint32_t rva, uint32_t& out_off) {
    if (pe_size < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(pe);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > pe_size) return false;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(pe + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (reinterpret_cast<const uint8_t*>(&sec[i + 1]) > pe + pe_size) break;
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vsz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vsz) {
            uint32_t off = sec[i].PointerToRawData + (rva - va);
            if (off < pe_size) {
                out_off = off;
                return true;
            }
        }
    }
    return false;
}

bool IsTargetAddressTrustedModule(uintptr_t addr, std::string& out_mod) {
    if (addr == 0) return false;
    HMODULE hMod = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(addr), &hMod) || !hMod) {
        out_mod = "<UNBACKED_MEMORY>";
        return false;
    }
    wchar_t path[MAX_PATH]{};
    if (GetModuleFileNameW(hMod, path, MAX_PATH) == 0) return false;
    out_mod = WideToUtf8(path);
    SignatureInfo sig = VerifyFileSignature(path);
    return sig.trust_valid;
}

} // namespace

InlineHookCheckResult AnalyzePrologueBytes(
    const uint8_t* mem_bytes,
    const uint8_t* disk_bytes,
    size_t len,
    uintptr_t mem_func_addr)
{
    InlineHookCheckResult res;
    if (!mem_bytes || !disk_bytes || len < 6) return res;
    if (std::memcmp(mem_bytes, disk_bytes, len) == 0) return res;

    res.modified = true;

    // E9 rel32 (JMP rel32)
    if (mem_bytes[0] == 0xE9) {
        res.is_detour_opcode = true;
        int32_t rel = 0;
        std::memcpy(&rel, mem_bytes + 1, 4);
        res.detour_target = static_cast<uintptr_t>(static_cast<intptr_t>(mem_func_addr + 5) + rel);
    }
    // FF 25 rel32 (JMP [rip+rel32])
    else if (mem_bytes[0] == 0xFF && mem_bytes[1] == 0x25 && len >= 6) {
        res.is_detour_opcode = true;
        int32_t rel = 0;
        std::memcpy(&rel, mem_bytes + 2, 4);
        uintptr_t ptr_addr = static_cast<uintptr_t>(static_cast<intptr_t>(mem_func_addr + 6) + rel);
        if (!IsBadReadPtr(reinterpret_cast<const void*>(ptr_addr), sizeof(uintptr_t))) {
            std::memcpy(&res.detour_target, reinterpret_cast<const void*>(ptr_addr), sizeof(uintptr_t));
        }
    }
    // 48 B8 <imm64> FF E0 (MOV RAX, imm64; JMP RAX)
    else if (len >= 12 && mem_bytes[0] == 0x48 && mem_bytes[1] == 0xB8 &&
             mem_bytes[10] == 0xFF && mem_bytes[11] == 0xE0) {
        res.is_detour_opcode = true;
        std::memcpy(&res.detour_target, mem_bytes + 2, 8);
    }

    return res;
}

void RunMemoryHooksScanner(const ScanConfig& cfg, const EnvironmentBaseline&, std::vector<EvidenceItem>& out) {
    if (cfg.checks.api_inline_hooks) {
        struct TargetApi {
            const wchar_t* dll_name;
            const char* func_name;
        };
        static const TargetApi kTargets[] = {
            {L"ntdll.dll",    "NtDeviceIoControlFile"},
            {L"ntdll.dll",    "NtQuerySystemInformation"},
            {L"ntdll.dll",    "NtOpenKey"},
            {L"kernel32.dll", "GetSystemFirmwareTable"},
            {L"kernel32.dll", "GetVolumeInformationW"},
            {L"iphlpapi.dll", "GetAdaptersAddresses"}
        };

        wchar_t sys_dir[MAX_PATH]{};
        GetSystemDirectoryW(sys_dir, MAX_PATH);

        int checked = 0;
        int suspicious_hooks = 0;
        int trusted_edr_hooks = 0;

        for (const auto& t : kTargets) {
            HMODULE hMod = GetModuleHandleW(t.dll_name);
            if (!hMod) hMod = LoadLibraryW(t.dll_name);
            if (!hMod) continue;

            FARPROC proc = GetProcAddress(hMod, t.func_name);
            if (!proc) continue;

            std::wstring disk_path = std::wstring(sys_dir) + L"\\" + t.dll_name;
            std::vector<uint8_t> disk_pe;
            if (!ReadFileBytes(disk_path, disk_pe, 16 * 1024 * 1024)) continue;

            uint32_t rva = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(proc) - reinterpret_cast<uintptr_t>(hMod));
            uint32_t file_off = 0;
            if (!RvaToFileOffset(disk_pe.data(), disk_pe.size(), rva, file_off) || file_off + 12 > disk_pe.size()) {
                continue;
            }

            checked++;
            const uint8_t* mem_ptr = reinterpret_cast<const uint8_t*>(proc);
            InlineHookCheckResult hr = AnalyzePrologueBytes(mem_ptr, disk_pe.data() + file_off, 12,
                                                            reinterpret_cast<uintptr_t>(proc));
            if (hr.modified && hr.is_detour_opcode) {
                std::string target_mod;
                bool trusted = IsTargetAddressTrustedModule(hr.detour_target, target_mod);
                if (trusted) {
                    trusted_edr_hooks++;
                    EvidenceItem sup;
                    sup.id = std::string("API_HOOK_TRUSTED_") + t.func_name;
                    sup.layer = LayerId::KERNEL;
                    sup.status = CheckStatus::SUPPRESSED;
                    sup.title_en = std::string("API detour suppressed (Trusted signed module): ") + t.func_name;
                    sup.title_tr = std::string("API kancası bastırıldı (Güvenilir imzalı modül): ") + t.func_name;
                    sup.detail_en = "Detour target: " + target_mod;
                    sup.detail_tr = "Kanca hedefi: " + target_mod;
                    sup.suppression_reason_en = "Target module has valid Authenticode signature (likely AV/EDR).";
                    sup.suppression_reason_tr = "Hedef modül geçerli dijital imzaya sahip (muhtemelen AV/EDR).";
                    out.push_back(sup);
                } else {
                    suspicious_hooks++;
                    EvidenceItem hk;
                    hk.id = std::string("API_INLINE_HOOK_") + t.func_name;
                    hk.layer = LayerId::KERNEL;
                    hk.status = CheckStatus::ANOMALY;
                    hk.severity = Severity::HIGH;
                    hk.title_en = std::string("Untrusted user-mode inline API hook on ") + t.func_name;
                    hk.title_tr = std::string("Güvensiz user-mode inline API kancası: ") + t.func_name;
                    hk.detail_en = "Memory prologue patched vs clean disk DLL; target=" + target_mod;
                    hk.detail_tr = "Bellekteki fonksiyon başlangıcı diskteki DLL ile uyuşmuyor; hedef=" + target_mod;
                    hk.weight = 0.85;
                    hk.confidence = 0.92;
                    out.push_back(hk);
                }
            }
        }

        if (suspicious_hooks == 0 && checked > 0) {
            EvidenceItem pass;
            pass.id = "KERNEL_USERMODE_API_INTEGRITY";
            pass.layer = LayerId::KERNEL;
            pass.status = CheckStatus::PASS;
            pass.title_en = "Critical NTDLL / Win32 API prologues clean vs disk";
            pass.title_tr = "Kritik NTDLL / Win32 API başlangıç baytları temiz";
            pass.detail_en = "Verified " + std::to_string(checked) + " API entry points (" +
                             std::to_string(trusted_edr_hooks) + " signed AV/EDR detours suppressed).";
            pass.detail_tr = std::to_string(checked) + " API giriş noktası doğrulandı (" +
                             std::to_string(trusted_edr_hooks) + " imzalı AV/EDR kancası bastırıldı).";
            out.push_back(pass);
        }
    }

    // ETW / AMSI & WMI Provider Integrity (cimwin32.dll + wmiprvse.exe)
    if (cfg.checks.etw_amsi_wmi_integrity) {
        wchar_t sys_dir[MAX_PATH]{};
        GetSystemDirectoryW(sys_dir, MAX_PATH);
        std::wstring cim_path = std::wstring(sys_dir) + L"\\wbem\\cimwin32.dll";
        SignatureInfo cim_sig = VerifyFileSignature(cim_path);

        // Check EtwEventWrite / NtTraceEvent for RET patch (0xC3 / 0x33 0xC0 0xC3)
        bool etw_patched = false;
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (hNt) {
            for (const char* fn : {"EtwEventWrite", "NtTraceEvent"}) {
                FARPROC p = GetProcAddress(hNt, fn);
                if (!p) continue;
                const uint8_t* b = reinterpret_cast<const uint8_t*>(p);
                if (b[0] == 0xC3 || (b[0] == 0x33 && b[1] == 0xC0 && b[2] == 0xC3) ||
                    (b[0] == 0x48 && b[1] == 0x33 && b[2] == 0xC0 && b[3] == 0xC3)) {
                    etw_patched = true;
                }
            }
        }

        // Check wmiprvse.exe loaded modules if process is active
        bool wmi_suspicious_mod = false;
        std::string wmi_bad_mod;
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hSnap, &pe)) {
                do {
                    if (ToLower(WideToUtf8(pe.szExeFile)) == "wmiprvse.exe") {
                        HANDLE hModSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pe.th32ProcessID);
                        if (hModSnap != INVALID_HANDLE_VALUE) {
                            MODULEENTRY32W me{};
                            me.dwSize = sizeof(me);
                            if (Module32FirstW(hModSnap, &me)) {
                                do {
                                    std::string mp = ToLower(WideToUtf8(me.szExePath));
                                    if (mp.find("\\temp\\") != std::string::npos ||
                                        mp.find("\\appdata\\") != std::string::npos) {
                                        wmi_suspicious_mod = true;
                                        wmi_bad_mod = WideToUtf8(me.szExePath);
                                    }
                                } while (Module32NextW(hModSnap, &me));
                            }
                            CloseHandle(hModSnap);
                        }
                    }
                } while (Process32NextW(hSnap, &pe));
            }
            CloseHandle(hSnap);
        }

        EvidenceItem ev;
        ev.id = "KERNEL_ETW_WMI_INTEGRITY";
        ev.layer = LayerId::KERNEL;
        if (etw_patched || wmi_suspicious_mod || (cim_sig.file_exists && !cim_sig.trust_valid)) {
            ev.status = CheckStatus::ANOMALY;
            ev.severity = Severity::HIGH;
            ev.title_en = "ETW / WMI Provider integrity violation detected";
            ev.title_tr = "ETW / WMI Sağlayıcı bütünlük ihlali tespit edildi";
            ev.detail_en = std::string("etw_patched=") + (etw_patched ? "YES" : "NO") +
                           ", cimwin32=" + cim_sig.status_detail +
                           (wmi_suspicious_mod ? (", wmiprvse_injected=" + wmi_bad_mod) : "");
            ev.detail_tr = std::string("etw_yamali=") + (etw_patched ? "EVET" : "HAYIR") +
                           ", cimwin32=" + cim_sig.status_detail +
                           (wmi_suspicious_mod ? (", wmiprvse_enjekte=" + wmi_bad_mod) : "");
            ev.weight = 0.80;
            ev.confidence = 0.88;
        } else {
            ev.status = CheckStatus::PASS;
            ev.title_en = "ETW telemetry & WMI Provider (cimwin32.dll) verified";
            ev.title_tr = "ETW telemetrisi ve WMI Sağlayıcısı (cimwin32.dll) doğrulandı";
            ev.detail_en = "cimwin32.dll=" + cim_sig.status_detail + ", EtwEventWrite=clean";
            ev.detail_tr = "cimwin32.dll=" + cim_sig.status_detail + ", EtwEventWrite=temiz";
        }
        out.push_back(ev);
    }
}

} // namespace isittrue
