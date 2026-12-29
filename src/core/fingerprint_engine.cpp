#include "core/fingerprint_engine.hpp"
#include "core/utils.hpp"
#include "scanners/bios_acpi_scanner.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <intrin.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <winioctl.h>
#include <ntddstor.h>
#include <dxgi.h>
#include <tbs.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

std::string ComputeSingleCngHash(const wchar_t* alg_id, const uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, alg_id, nullptr, 0) != 0 || !hAlg) {
        return {};
    }

    DWORD obj_len = 0, cb_data = 0, hash_len = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &cb_data, 0);

    std::vector<uint8_t> hash_obj(obj_len);
    std::vector<uint8_t> digest(hash_len);

    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string hex;
    if (BCryptCreateHash(hAlg, &hHash, hash_obj.data(), obj_len, nullptr, 0, 0) == 0 && hHash) {
        if (len == 0 || BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0) {
            if (BCryptFinishHash(hHash, digest.data(), hash_len, 0) == 0) {
                hex = HexEncode(digest.data(), digest.size(), false);
            }
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hex;
}

#ifndef IOCTL_NDIS_QUERY_GLOBAL_STATS
#define IOCTL_NDIS_QUERY_GLOBAL_STATS CTL_CODE(FILE_DEVICE_PHYSICAL_NETCARD, 0, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#endif

std::string FormatMacFp(const uint8_t* mac) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

std::string FormatGuidFp(const GUID& g) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  g.Data1, g.Data2, g.Data3,
                  g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                  g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return buf;
}

std::string JsonEscapeFp(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c >= 0x20) out.push_back(static_cast<char>(c));
    }
    return out;
}

// Lightweight purpose-built extraction of component id -> sha256 pairs from our baseline JSON
std::map<std::string, std::string> ParseBaselineSha256Map(const std::string& json_text) {
    std::map<std::string, std::string> out;
    auto ExtractPair = [&](const std::string& block) {
        auto FindStr = [&](const std::string& key) -> std::string {
            std::string pat = "\"" + key + "\"";
            size_t k = block.find(pat);
            if (k == std::string::npos) return {};
            size_t colon = block.find(':', k + pat.size());
            if (colon == std::string::npos) return {};
            size_t q1 = block.find('"', colon + 1);
            if (q1 == std::string::npos) return {};
            size_t q2 = block.find('"', q1 + 1);
            if (q2 == std::string::npos) return {};
            return block.substr(q1 + 1, q2 - q1 - 1);
        };
        std::string id = FindStr("id");
        std::string sha = FindStr("sha256");
        if (!id.empty() && !sha.empty()) {
            out[id] = sha;
        }
    };

    // Extract top-level/component JSON objects respecting string literals and brace depth
    size_t pos = 0;
    while (pos < json_text.size()) {
        size_t ob = json_text.find('{', pos);
        if (ob == std::string::npos) break;
        int depth = 0;
        bool in_str = false;
        bool esc = false;
        size_t cb = std::string::npos;
        for (size_t i = ob; i < json_text.size(); ++i) {
            char ch = json_text[i];
            if (esc) { esc = false; continue; }
            if (in_str) {
                if (ch == '\\') esc = true;
                else if (ch == '"') in_str = false;
                continue;
            }
            if (ch == '"') in_str = true;
            else if (ch == '{') depth++;
            else if (ch == '}') {
                depth--;
                if (depth == 0) { cb = i; break; }
            }
        }
        if (cb == std::string::npos) break;
        std::string sub = json_text.substr(ob, cb - ob + 1);
        if (sub.find("\"sha256\"") != std::string::npos && sub.find("\"id\"") != std::string::npos) {
            ExtractPair(sub);
        }
        pos = ob + 1;
    }
    return out;
}

} // namespace

MultiHashDigest FingerprintEngine::ComputeMultiHash(const uint8_t* data, size_t len) {
    MultiHashDigest d;
    d.md5    = ComputeSingleCngHash(BCRYPT_MD5_ALGORITHM, data, len);
    d.sha1   = ComputeSingleCngHash(BCRYPT_SHA1_ALGORITHM, data, len);
    d.sha256 = ComputeSingleCngHash(BCRYPT_SHA256_ALGORITHM, data, len);
    d.sha512 = ComputeSingleCngHash(BCRYPT_SHA512_ALGORITHM, data, len);
    return d;
}

MultiHashDigest FingerprintEngine::ComputeMultiHashString(const std::string& input) {
    return ComputeMultiHash(reinterpret_cast<const uint8_t*>(input.data()), input.size());
}

std::string GetMachineSidString() {
    LSA_OBJECT_ATTRIBUTES oa{};
    LSA_HANDLE hPol = nullptr;
    if (LsaOpenPolicy(nullptr, &oa, POLICY_VIEW_LOCAL_INFORMATION, &hPol) != 0 || !hPol) {
        return {};
    }
    PPOLICY_ACCOUNT_DOMAIN_INFO pInfo = nullptr;
    std::string sid_str;
    if (LsaQueryInformationPolicy(hPol, PolicyAccountDomainInformation,
                                  reinterpret_cast<PVOID*>(&pInfo)) == 0 && pInfo) {
        if (pInfo->DomainSid) {
            LPWSTR wsid = nullptr;
            if (ConvertSidToStringSidW(pInfo->DomainSid, &wsid) && wsid) {
                sid_str = WideToUtf8(wsid);
                LocalFree(wsid);
            }
        }
        LsaFreeMemory(pInfo);
    }
    LsaClose(hPol);
    return sid_str;
}

SystemFingerprintReport FingerprintEngine::CollectAll() {
    SystemFingerprintReport fp;
    fp.generated = true;

    auto AddComp = [&](const std::string& id, const std::string& en, const std::string& tr,
                       const std::string& summary, const std::string& canonical) {
        ComponentFingerprint c;
        c.id = id;
        c.name_en = en;
        c.name_tr = tr;
        c.summary = summary;
        c.canonical = canonical;
        c.hashes = ComputeMultiHashString(canonical);
        fp.components.push_back(std::move(c));
    };

    // 1. BIOS / SMBIOS
    std::vector<uint8_t> raw_rsmb;
    SmbiosParsed sm = ReadLocalSmbios(&raw_rsmb);
    {
        std::ostringstream can;
        can << "BIOS|" << sm.bios_vendor << "|" << sm.bios_version << "|" << sm.bios_release_date
            << "|SYS|" << sm.system_manufacturer << "|" << sm.system_product << "|" << sm.system_serial << "|" << sm.system_uuid
            << "|BRD|" << sm.board_manufacturer << "|" << sm.board_product << "|" << sm.board_serial
            << "|CHS|" << sm.chassis_serial;
        std::string sum = sm.system_manufacturer + " " + sm.system_product + " | UUID=" + sm.system_uuid +
                          " | BoardSN=" + sm.board_serial;
        AddComp("BIOS_SMBIOS", "BIOS / SMBIOS / Motherboard", "BIOS / SMBIOS / Anakart", sum, can.str());
    }

    // 2. CPU
    {
        int regs[4]{};
        __cpuid(regs, 0);
        char vendor[13]{};
        std::memcpy(vendor + 0, &regs[1], 4);
        std::memcpy(vendor + 4, &regs[3], 4);
        std::memcpy(vendor + 8, &regs[2], 4);

        __cpuid(regs, 1);
        uint32_t cpuid_sig = static_cast<uint32_t>(regs[0]);

        char brand[49]{};
        int max_ext[4]{};
        __cpuid(max_ext, static_cast<int>(0x80000000));
        if (static_cast<uint32_t>(max_ext[0]) >= 0x80000004) {
            for (int i = 0; i < 3; ++i) {
                int b[4]{};
                __cpuid(b, static_cast<int>(0x80000002 + i));
                std::memcpy(brand + i * 16, b, 16);
            }
        }
        SYSTEM_INFO si{};
        GetSystemInfo(&si);

        std::string brand_trim = Trim(brand);
        std::ostringstream can;
        can << "CPU|" << Trim(vendor) << "|" << brand_trim << "|SIG=" << std::hex << cpuid_sig
            << "|CORES=" << std::dec << si.dwNumberOfProcessors
            << "|SMBIOS_PROCID=" << std::hex << sm.processor_id_raw;
        std::string sum = brand_trim + " (" + std::to_string(si.dwNumberOfProcessors) + " threads)";
        AddComp("CPU", "Processor / CPU", "İşlemci / CPU", sum, can.str());
    }

    // 3. RAM (SMBIOS Type 17)
    {
        std::vector<std::string> dimms;
        for (const auto& d : sm.memory_devices) {
            std::ostringstream ds;
            ds << d.size_mb << "MB@" << d.speed_mhz << "|" << d.manufacturer << "|" << d.part_number << "|" << d.serial;
            dimms.push_back(ds.str());
        }
        std::sort(dimms.begin(), dimms.end());
        std::ostringstream can;
        can << "RAM|COUNT=" << dimms.size();
        for (const auto& d : dimms) can << "|" << d;
        std::string sum = std::to_string(dimms.size()) + " DIMM slot(s)";
        AddComp("MEMORY_RAM", "Memory / RAM (DIMMs)", "Bellek / RAM Modülleri", sum, can.str());
    }

    // 4. TPM 2.0
    {
        std::string tpm_can = "TPM|NONE";
        std::string tpm_sum = "Unavailable";
        TBS_CONTEXT_PARAMS2 params{};
        params.version = TBS_CONTEXT_VERSION_TWO;
        params.includeTpm20 = 1;
        TBS_HCONTEXT hCtx = nullptr;
        if (Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &hCtx) == TBS_SUCCESS && hCtx) {
            uint8_t cmd_mfg[22] = {
                0x80,0x01, 0x00,0x00,0x00,0x16, 0x00,0x00,0x01,0x7A,
                0x00,0x00,0x00,0x06, 0x00,0x00,0x01,0x05, 0x00,0x00,0x00,0x01
            };
            uint8_t resp[256]{};
            UINT32 rlen = sizeof(resp);
            std::string mfg = "TPM2";
            if (Tbsip_Submit_Command(hCtx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                                     cmd_mfg, sizeof(cmd_mfg), resp, &rlen) == TBS_SUCCESS && rlen >= 27) {
                char mbuf[5]{
                    static_cast<char>(resp[23]), static_cast<char>(resp[24]),
                    static_cast<char>(resp[25]), static_cast<char>(resp[26]), 0
                };
                mfg = Trim(mbuf);
            }
            uint8_t cmd_pcr[20] = {
                0x80,0x01, 0x00,0x00,0x00,0x14, 0x00,0x00,0x01,0x7E,
                0x00,0x00,0x00,0x01, 0x00,0x0B, 0x03, 0x01,0x00,0x00
            };
            rlen = sizeof(resp);
            std::string pcr0;
            if (Tbsip_Submit_Command(hCtx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                                     cmd_pcr, sizeof(cmd_pcr), resp, &rlen) == TBS_SUCCESS && rlen >= 50) {
                pcr0 = HexEncode(resp + rlen - 32, 32, false);
            }
            Tbsip_Context_Close(hCtx);
            tpm_can = "TPM|" + mfg + "|PCR0=" + pcr0;
            tpm_sum = "Manufacturer=" + mfg + (pcr0.empty() ? "" : (" | PCR0=" + pcr0.substr(0, 12) + "..."));
        }
        AddComp("TPM", "TPM 2.0 Security Module", "TPM 2.0 Güvenlik Modülü", tpm_sum, tpm_can);
    }

    // 5. Storage / Disks
    {
        std::vector<std::string> disks;
        for (int i = 0; i < 16; ++i) {
            wchar_t dev_path[64]{};
            swprintf_s(dev_path, L"\\\\.\\PhysicalDrive%d", i);
            HANDLE hDev = CreateFileW(dev_path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      nullptr, OPEN_EXISTING, 0, nullptr);
            if (hDev == INVALID_HANDLE_VALUE) continue;

            STORAGE_PROPERTY_QUERY q{};
            q.PropertyId = StorageDeviceProperty;
            q.QueryType = PropertyStandardQuery;
            std::vector<uint8_t> buf(4096, 0);
            DWORD bytes = 0;
            std::string model, serial;
            if (DeviceIoControl(hDev, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                                buf.data(), static_cast<DWORD>(buf.size()), &bytes, nullptr) &&
                bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
                auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
                if (d->ProductIdOffset && d->ProductIdOffset < bytes)
                    model = Trim(reinterpret_cast<const char*>(buf.data() + d->ProductIdOffset));
                if (d->SerialNumberOffset && d->SerialNumberOffset < bytes)
                    serial = NormalizeSerial(reinterpret_cast<const char*>(buf.data() + d->SerialNumberOffset));
            }

            std::string disk_guid;
            std::vector<uint8_t> lay_buf(sizeof(DRIVE_LAYOUT_INFORMATION_EX) + 128 * sizeof(PARTITION_INFORMATION_EX));
            if (DeviceIoControl(hDev, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0,
                                lay_buf.data(), static_cast<DWORD>(lay_buf.size()), &bytes, nullptr)) {
                auto* lay = reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(lay_buf.data());
                if (lay->PartitionStyle == PARTITION_STYLE_GPT) {
                    disk_guid = FormatGuidFp(lay->Gpt.DiskId);
                } else if (lay->PartitionStyle == PARTITION_STYLE_MBR) {
                    char mb[16];
                    std::snprintf(mb, sizeof(mb), "MBR:%08lX", lay->Mbr.Signature);
                    disk_guid = mb;
                }
            }
            CloseHandle(hDev);
            disks.push_back("DISK" + std::to_string(i) + "|" + model + "|SN=" + serial + "|ID=" + disk_guid);
        }
        std::ostringstream can;
        can << "STORAGE|COUNT=" << disks.size();
        for (const auto& d : disks) can << "|" << d;
        std::string sum = std::to_string(disks.size()) + " physical drive(s)";
        AddComp("STORAGE", "Storage / NVMe / Disks", "Depolama / NVMe / Diskler", sum, can.str());
    }

    // 6. Network (Permanent MACs)
    {
        std::vector<std::string> nics;
        ULONG blen = 65536;
        std::vector<uint8_t> buf(blen);
        auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, addrs, &blen) == ERROR_BUFFER_OVERFLOW) {
            buf.resize(blen);
            addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        }
        if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, addrs, &blen) == NO_ERROR) {
            for (auto* a = addrs; a != nullptr; a = a->Next) {
                if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
                if (a->PhysicalAddressLength != 6) continue;
                std::string desc = WideToUtf8(a->Description ? a->Description : L"");
                std::string low = ToLower(desc);
                if (low.find("virtual") != std::string::npos || low.find("vmware") != std::string::npos ||
                    low.find("vbox") != std::string::npos || low.find("hyper-v") != std::string::npos ||
                    low.find("tap-") != std::string::npos || low.find("wan miniport") != std::string::npos) {
                    continue;
                }
                std::string perm_mac = FormatMacFp(a->PhysicalAddress);
                if (a->AdapterName) {
                    std::wstring dev = L"\\\\.\\" + Utf8ToWide(a->AdapterName);
                    HANDLE h = CreateFileW(dev.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (h != INVALID_HANDLE_VALUE) {
                        DWORD oid = 0x01010101;
                        uint8_t pm[6]{};
                        DWORD rb = 0;
                        if (DeviceIoControl(h, IOCTL_NDIS_QUERY_GLOBAL_STATS, &oid, sizeof(oid), pm, 6, &rb, nullptr) && rb >= 6) {
                            perm_mac = FormatMacFp(pm);
                        }
                        CloseHandle(h);
                    }
                }
                nics.push_back(desc + "|PERM=" + perm_mac);
            }
        }
        std::sort(nics.begin(), nics.end());
        std::ostringstream can;
        can << "NET|COUNT=" << nics.size();
        for (const auto& n : nics) can << "|" << n;
        std::string sum = std::to_string(nics.size()) + " physical NIC(s)";
        AddComp("NETWORK", "Network / Physical NICs", "Ağ / Fiziksel Kartlar", sum, can.str());
    }

    // 7. GPU
    {
        std::vector<std::string> gpus;
        IDXGIFactory1* fac = nullptr;
        if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&fac))) && fac) {
            IDXGIAdapter1* ad = nullptr;
            for (UINT i = 0; fac->EnumAdapters1(i, &ad) != DXGI_ERROR_NOT_FOUND; ++i) {
                DXGI_ADAPTER_DESC1 desc{};
                if (SUCCEEDED(ad->GetDesc1(&desc)) && !(desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE)) {
                    char gb[128];
                    std::snprintf(gb, sizeof(gb), "%04X:%04X:%08X:R%u",
                                  desc.VendorId, desc.DeviceId, desc.SubSysId, desc.Revision);
                    gpus.push_back(WideToUtf8(desc.Description) + "|" + gb);
                }
                ad->Release();
            }
            fac->Release();
        }
        std::sort(gpus.begin(), gpus.end());
        std::ostringstream can;
        can << "GPU|COUNT=" << gpus.size();
        for (const auto& g : gpus) can << "|" << g;
        std::string sum = gpus.empty() ? "None" : gpus.front();
        AddComp("GPU", "Graphics / GPU", "Ekran Kartı / GPU", sum, can.str());
    }

    // 8. Monitors / EDID
    {
        std::vector<std::string> edids;
        HKEY hDisp = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY", 0,
                          KEY_READ | KEY_WOW64_64KEY, &hDisp) == ERROR_SUCCESS) {
            wchar_t mon_id[128]{};
            DWORD i = 0;
            while (true) {
                DWORD l1 = 128;
                if (RegEnumKeyExW(hDisp, i++, mon_id, &l1, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                HKEY hMon = nullptr;
                if (RegOpenKeyExW(hDisp, mon_id, 0, KEY_READ | KEY_WOW64_64KEY, &hMon) != ERROR_SUCCESS) continue;
                wchar_t inst[256]{};
                DWORD j = 0;
                while (true) {
                    DWORD l2 = 256;
                    if (RegEnumKeyExW(hMon, j++, inst, &l2, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                    std::wstring dp = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\") +
                                      mon_id + L"\\" + inst + L"\\Device Parameters";
                    std::vector<uint8_t> raw;
                    if (ReadRegBinary(HKEY_LOCAL_MACHINE, dp.c_str(), L"EDID", raw) && raw.size() >= 128) {
                        auto h = ComputeMultiHash(raw.data(), 128);
                        edids.push_back(WideToUtf8(mon_id) + "|" + h.sha256);
                    }
                }
                RegCloseKey(hMon);
            }
            RegCloseKey(hDisp);
        }
        std::sort(edids.begin(), edids.end());
        std::ostringstream can;
        can << "EDID|COUNT=" << edids.size();
        for (const auto& e : edids) can << "|" << e;
        std::string sum = std::to_string(edids.size()) + " monitor EDID(s)";
        AddComp("DISPLAY_EDID", "Monitors / EDID", "Monitörler / EDID", sum, can.str());
    }

    // 9. OS Identity
    {
        std::string mg, hw, sqm, pid;
        uint32_t inst = 0;
        DWORD vol = 0;
        ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", mg);
        ReadRegString(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", L"HwProfileGuid", hw);
        ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", sqm);
        ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", pid);
        ReadRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", inst);
        GetVolumeInformationW(L"C:\\", nullptr, 0, &vol, nullptr, nullptr, nullptr, 0);
        std::string msid = GetMachineSidString();

        std::ostringstream can;
        can << "OS|MG=" << mg << "|HW=" << hw << "|SQM=" << sqm << "|SID=" << msid
            << "|VOL=" << std::hex << vol << "|INST=" << std::dec << inst;
        std::string sum = "MachineGuid=" + mg + " | SID=" + msid;
        AddComp("OS_IDENTITY", "OS / Windows Identity", "İşletim Sistemi Kimliği", sum, can.str());
    }

    // Compute Master "One Fingerprints"
    std::ostringstream hw_master, full_master;
    for (const auto& c : fp.components) {
        full_master << c.id << "=" << c.hashes.sha256 << ";";
        if (c.id != "OS_IDENTITY") {
            hw_master << c.id << "=" << c.hashes.sha256 << ";";
        }
    }
    fp.master_hardware = ComputeMultiHashString(hw_master.str());
    fp.master_full_system = ComputeMultiHashString(full_master.str());
    return fp;
}

bool FingerprintEngine::SaveBaselineJson(const SystemFingerprintReport& fp, const std::string& path) {
    std::ofstream f(path, std::ios::binary);
    if (!f.is_open()) return false;
    f << "{\n";
    f << "  \"schema\": \"is-it-true-baseline-v1\",\n";
    f << "  \"master_hardware\": {\"id\": \"MASTER_HARDWARE\", \"md5\": \"" << fp.master_hardware.md5
      << "\", \"sha1\": \"" << fp.master_hardware.sha1
      << "\", \"sha256\": \"" << fp.master_hardware.sha256
      << "\", \"sha512\": \"" << fp.master_hardware.sha512 << "\"},\n";
    f << "  \"master_full_system\": {\"id\": \"MASTER_FULL_SYSTEM\", \"md5\": \"" << fp.master_full_system.md5
      << "\", \"sha1\": \"" << fp.master_full_system.sha1
      << "\", \"sha256\": \"" << fp.master_full_system.sha256
      << "\", \"sha512\": \"" << fp.master_full_system.sha512 << "\"},\n";
    f << "  \"components\": [\n";
    for (size_t i = 0; i < fp.components.size(); ++i) {
        const auto& c = fp.components[i];
        f << "    {\"id\": \"" << JsonEscapeFp(c.id)
          << "\", \"summary\": \"" << JsonEscapeFp(c.summary)
          << "\", \"md5\": \"" << c.hashes.md5
          << "\", \"sha1\": \"" << c.hashes.sha1
          << "\", \"sha256\": \"" << c.hashes.sha256
          << "\", \"sha512\": \"" << c.hashes.sha512 << "\"}"
          << (i + 1 < fp.components.size() ? "," : "") << "\n";
    }
    f << "  ]\n}\n";
    return f.good();
}

bool FingerprintEngine::CompareWithBaselineJson(
    SystemFingerprintReport& current,
    const std::string& baseline_path,
    std::string& error_msg)
{
    std::vector<uint8_t> raw;
    if (!ReadFileBytes(Utf8ToWide(baseline_path), raw, 4 * 1024 * 1024)) {
        error_msg = "Failed to open baseline file: " + baseline_path;
        return false;
    }
    std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
    auto old_map = ParseBaselineSha256Map(text);
    if (old_map.empty()) {
        error_msg = "Invalid or empty baseline JSON: " + baseline_path;
        return false;
    }

    current.has_baseline_diff = true;
    current.baseline_source_path = baseline_path;
    current.diffs.clear();

    auto AddDiff = [&](const std::string& id, const std::string& en, const std::string& tr, const std::string& new_sha) {
        FingerprintDiffEntry e;
        e.id = id;
        e.name_en = en;
        e.name_tr = tr;
        e.new_sha256 = new_sha;
        auto it = old_map.find(id);
        if (it == old_map.end()) {
            e.status = "ADDED";
        } else {
            e.old_sha256 = it->second;
            e.status = (it->second == new_sha) ? "MATCH" : "CHANGED";
        }
        current.diffs.push_back(std::move(e));
    };

    AddDiff("MASTER_HARDWARE", "One Fingerprint (Hardware Only)", "Tek Parmak İzi (Yalnızca Donanım)", current.master_hardware.sha256);
    AddDiff("MASTER_FULL_SYSTEM", "One Fingerprint (Full System)", "Tek Parmak İzi (Tam Sistem)", current.master_full_system.sha256);
    for (const auto& c : current.components) {
        AddDiff(c.id, c.name_en, c.name_tr, c.hashes.sha256);
    }
    return true;
}

} // namespace isittrue
