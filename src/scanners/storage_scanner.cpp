#include "scanners/scanners.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <winioctl.h>
#include <ntddstor.h>
#include <ntddscsi.h>
#include <comdef.h>
#include <wbemidl.h>
#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

std::string SwapPairs(const std::string& s) {
    std::string out = s;
    for (size_t i = 0; i + 1 < out.size(); i += 2) {
        std::swap(out[i], out[i + 1]);
    }
    return out;
}

std::string DecodeHexAsciiIfApplicable(const std::string& hex) {
    if (hex.size() < 8 || (hex.size() % 2) != 0) return {};
    for (char c : hex) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return {};
    }
    std::string decoded;
    decoded.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned int v = 0;
        std::sscanf(hex.substr(i, 2).c_str(), "%2x", &v);
        if (v < 0x20 || v > 0x7E) return {};
        decoded.push_back(static_cast<char>(v));
    }
    return NormalizeSerial(decoded);
}

// Handles Windows ATA/NVMe byte-order and hex-encoded WMI serial representation quirks
bool SerialsEquivalent(const std::string& a_raw, const std::string& b_raw) {
    std::string a = NormalizeSerial(a_raw);
    std::string b = NormalizeSerial(b_raw);
    if (a.empty() || b.empty()) return true; // Missing on one channel isn't a mismatch by itself
    if (a == b) return true;
    if (SwapPairs(a) == b || a == SwapPairs(b)) return true;
    std::string da = DecodeHexAsciiIfApplicable(a);
    std::string db = DecodeHexAsciiIfApplicable(b);
    if (!da.empty() && (da == b || SwapPairs(da) == b)) return true;
    if (!db.empty() && (db == a || SwapPairs(db) == a)) return true;
    return false;
}

struct DiskIoctlInfo {
    int index = -1;
    std::string vendor;
    std::string product;
    std::string serial;
    STORAGE_BUS_TYPE bus_type = BusTypeUnknown;
    std::string raw_nvme_serial;
};

bool QueryStorageDeviceProperty(HANDLE hDev, DiskIoctlInfo& info) {
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;

    std::vector<uint8_t> buf(4096, 0);
    DWORD bytes = 0;
    if (!DeviceIoControl(hDev, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                         buf.data(), static_cast<DWORD>(buf.size()), &bytes, nullptr)) {
        return false;
    }
    if (bytes < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return false;
    auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
    info.bus_type = desc->BusType;

    auto ReadOff = [&](DWORD off) -> std::string {
        if (off == 0 || off >= bytes) return {};
        return Trim(reinterpret_cast<const char*>(buf.data() + off));
    };
    info.vendor = ReadOff(desc->VendorIdOffset);
    info.product = ReadOff(desc->ProductIdOffset);
    info.serial = ReadOff(desc->SerialNumberOffset);
    return true;
}

bool QueryRawNvmeIdentifySerial(HANDLE hDev, std::string& out_serial) {
    // STORAGE_PROTOCOL_COMMAND + NVMe Identify Controller (4096 bytes)
    constexpr DWORD kDataLen = 4096;
    const DWORD total_sz = sizeof(STORAGE_PROTOCOL_COMMAND) + 64 + kDataLen;
    std::vector<uint8_t> buf(total_sz, 0);

    auto* cmd = reinterpret_cast<STORAGE_PROTOCOL_COMMAND*>(buf.data());
    cmd->Version = STORAGE_PROTOCOL_STRUCTURE_VERSION;
    cmd->Length = sizeof(STORAGE_PROTOCOL_COMMAND);
    cmd->ProtocolType = ProtocolTypeNvme;
    cmd->Flags = STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST;
    cmd->CommandLength = STORAGE_PROTOCOL_COMMAND_LENGTH_NVME;
    cmd->ErrorInfoLength = 0;
    cmd->DataFromDeviceTransferLength = kDataLen;
    cmd->TimeOutValue = 10;
    cmd->DataFromDeviceBufferOffset = sizeof(STORAGE_PROTOCOL_COMMAND) + 64;

    // NVMe Identify Controller Command (Opcode 0x06, CNS = 0x01 at CDW10)
    auto* nvme_cmd = reinterpret_cast<uint32_t*>(cmd->Command);
    nvme_cmd[0] = 0x06; // OPC = Identify
    nvme_cmd[10] = 0x01; // CNS = 1 (Controller)

    DWORD bytes = 0;
    if (!DeviceIoControl(hDev, IOCTL_STORAGE_PROTOCOL_COMMAND, buf.data(), total_sz,
                         buf.data(), total_sz, &bytes, nullptr)) {
        return false;
    }
    if (cmd->ReturnStatus != STORAGE_PROTOCOL_STATUS_SUCCESS) {
        return false;
    }
    const char* sn_ptr = reinterpret_cast<const char*>(buf.data() + cmd->DataFromDeviceBufferOffset + 4);
    out_serial = Trim(std::string(sn_ptr, 20));
    return !out_serial.empty();
}

std::map<int, std::string> QueryWmiDiskSerials() {
    std::map<int, std::string> result;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool did_init = SUCCEEDED(hr);

    IWbemLocator* loc = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IWbemLocator, reinterpret_cast<void**>(&loc))) && loc) {
        IWbemServices* svc = nullptr;
        if (SUCCEEDED(loc->ConnectServer(bstr_t(L"ROOT\\CIMV2"), nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc)) && svc) {
            CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                              RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
            IEnumWbemClassObject* en = nullptr;
            if (SUCCEEDED(svc->ExecQuery(bstr_t(L"WQL"),
                                         bstr_t(L"SELECT Index, SerialNumber FROM Win32_DiskDrive"),
                                         WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en)) && en) {
                IWbemClassObject* obj = nullptr;
                ULONG ret = 0;
                while (en->Next(3000, 1, &obj, &ret) == S_OK && obj) {
                    VARIANT v_idx{}, v_sn{};
                    VariantInit(&v_idx);
                    VariantInit(&v_sn);
                    if (SUCCEEDED(obj->Get(L"Index", 0, &v_idx, nullptr, nullptr)) &&
                        SUCCEEDED(obj->Get(L"SerialNumber", 0, &v_sn, nullptr, nullptr))) {
                        int idx = (v_idx.vt == VT_I4 || v_idx.vt == VT_UI4) ? static_cast<int>(v_idx.ulVal) : -1;
                        std::string sn = (v_sn.vt == VT_BSTR && v_sn.bstrVal) ? Trim(WideToUtf8(v_sn.bstrVal)) : "";
                        if (idx >= 0) result[idx] = sn;
                    }
                    VariantClear(&v_idx);
                    VariantClear(&v_sn);
                    obj->Release();
                }
                en->Release();
            }
            svc->Release();
        }
        loc->Release();
    }
    if (did_init) CoUninitialize();
    return result;
}

} // namespace

void RunStorageScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    auto wmi_serials = cfg.checks.storage_cross_ioctl_wmi_reg ? QueryWmiDiskSerials() : std::map<int, std::string>{};

    int drives_found = 0;
    int mismatches = 0;
    std::set<std::string> seen_nonempty_serials;
    bool duplicate_serial_across_drives = false;

    for (int i = 0; i < 16; ++i) {
        wchar_t dev_path[64]{};
        swprintf_s(dev_path, L"\\\\.\\PhysicalDrive%d", i);
        HANDLE hDev = CreateFileW(dev_path, GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_EXISTING, 0, nullptr);
        if (hDev == INVALID_HANDLE_VALUE) {
            hDev = CreateFileW(dev_path, FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        }
        if (hDev == INVALID_HANDLE_VALUE) continue;

        drives_found++;
        DiskIoctlInfo info;
        info.index = i;
        QueryStorageDeviceProperty(hDev, info);

        if (cfg.checks.storage_raw_nvme_ata && info.bus_type == BusTypeNvme) {
            QueryRawNvmeIdentifySerial(hDev, info.raw_nvme_serial);
        }
        CloseHandle(hDev);

        std::string norm = NormalizeSerial(info.serial);
        if (!norm.empty() && !IsBenignOemPlaceholder(info.serial)) {
            if (seen_nonempty_serials.count(norm)) {
                duplicate_serial_across_drives = true;
            }
            seen_nonempty_serials.insert(norm);
        }

        // Cross-check IOCTL StorageDeviceProperty <-> Raw NVMe Identify <-> WMI
        if (cfg.checks.storage_raw_nvme_ata && !info.raw_nvme_serial.empty() && !info.serial.empty()) {
            if (!SerialsEquivalent(info.serial, info.raw_nvme_serial)) {
                mismatches++;
                EvidenceItem mm;
                mm.id = "STORAGE_RAW_NVME_MISMATCH_" + std::to_string(i);
                mm.layer = LayerId::STORAGE;
                mm.status = CheckStatus::ANOMALY;
                mm.severity = Severity::CRITICAL;
                mm.title_en = "PhysicalDrive" + std::to_string(i) + ": StorageDeviceProperty != Raw NVMe Identify serial";
                mm.title_tr = "PhysicalDrive" + std::to_string(i) + ": StorageDeviceProperty != Ham NVMe Identify seri no";
                mm.detail_en = "IOCTL_STORAGE_QUERY_PROPERTY('" + info.serial + "') != NVMe Identify('" + info.raw_nvme_serial + "'). Strong indicator of storage driver IRP hook.";
                mm.detail_tr = "IOCTL_STORAGE_QUERY_PROPERTY('" + info.serial + "') != NVMe Identify('" + info.raw_nvme_serial + "'). Disk sürücüsü IRP kancası belirtisi.";
                mm.source_a = info.serial;
                mm.source_b = info.raw_nvme_serial;
                mm.weight = 0.92;
                mm.confidence = 0.95;
                out.push_back(mm);
            }
        }

        if (cfg.checks.storage_cross_ioctl_wmi_reg && wmi_serials.count(i)) {
            const std::string& wmi_sn = wmi_serials[i];
            if (!info.serial.empty() && !wmi_sn.empty() && !SerialsEquivalent(info.serial, wmi_sn)) {
                mismatches++;
                EvidenceItem wm;
                wm.id = "STORAGE_WMI_IOCTL_MISMATCH_" + std::to_string(i);
                wm.layer = LayerId::STORAGE;
                wm.status = CheckStatus::ANOMALY;
                wm.severity = Severity::HIGH;
                wm.title_en = "PhysicalDrive" + std::to_string(i) + ": IOCTL serial != WMI Win32_DiskDrive serial";
                wm.title_tr = "PhysicalDrive" + std::to_string(i) + ": IOCTL seri no != WMI Win32_DiskDrive seri no";
                wm.detail_en = "IOCTL('" + info.serial + "') != WMI('" + wmi_sn + "')";
                wm.detail_tr = "IOCTL('" + info.serial + "') != WMI('" + wmi_sn + "')";
                wm.source_a = info.serial;
                wm.source_b = wmi_sn;
                wm.weight = 0.80;
                wm.confidence = 0.88;
                out.push_back(wm);
            }
        }

        std::string r_en, r_tr;
        if (IsSyntheticOrCorruptSerial(info.serial, r_en, r_tr)) {
            EvidenceItem syn;
            syn.id = "STORAGE_SYNTHETIC_SERIAL_" + std::to_string(i);
            syn.layer = LayerId::STORAGE;
            syn.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::ANOMALY;
            syn.severity = Severity::MEDIUM;
            syn.title_en = "PhysicalDrive" + std::to_string(i) + ": Synthetic/corrupt disk serial";
            syn.title_tr = "PhysicalDrive" + std::to_string(i) + ": Sentetik/bozuk disk seri numarası";
            syn.detail_en = r_en + " (" + info.serial + ")";
            syn.detail_tr = r_tr + " (" + info.serial + ")";
            syn.weight = 0.60;
            syn.confidence = 0.82;
            if (base.is_vm) {
                syn.suppression_reason_en = "Virtual machine disk (" + base.vm_vendor + ").";
                syn.suppression_reason_tr = "Sanal makine diski (" + base.vm_vendor + ").";
            }
            out.push_back(syn);
        }
    }

    if (duplicate_serial_across_drives) {
        EvidenceItem dup;
        dup.id = "STORAGE_DUPLICATE_DISK_SERIAL";
        dup.layer = LayerId::STORAGE;
        dup.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::ANOMALY;
        dup.severity = Severity::HIGH;
        dup.title_en = "Multiple physical drives report identical serial number";
        dup.title_tr = "Birden fazla fiziksel disk birebir aynı seri numarasını bildiriyor";
        dup.detail_en = "Distinct physical drives should have globally unique hardware serials unless hooked by a spoofer.";
        dup.detail_tr = "Farklı fiziksel disklerin aynı seri numarasını bildirmesi global disk kancası belirtisidir.";
        dup.weight = 0.82;
        dup.confidence = 0.90;
        if (base.is_vm) {
            dup.suppression_reason_en = "Virtual machine environment.";
            dup.suppression_reason_tr = "Sanal makine ortamı.";
        }
        out.push_back(dup);
    }

    if (cfg.checks.storage_cross_ioctl_wmi_reg && mismatches == 0 && drives_found > 0) {
        EvidenceItem pass;
        pass.id = "STORAGE_CROSS_CHECK_PASS";
        pass.layer = LayerId::STORAGE;
        pass.status = CheckStatus::PASS;
        pass.title_en = "Disk serials consistent across IOCTL, NVMe, and WMI";
        pass.title_tr = "Disk seri numaraları IOCTL, NVMe ve WMI arasında tutarlı";
        pass.detail_en = "Verified " + std::to_string(drives_found) + " physical drive(s).";
        pass.detail_tr = std::to_string(drives_found) + " fiziksel disk doğrulandı.";
        out.push_back(pass);
    }

    // Check DiskDrive Class UpperFilters / LowerFilters
    if (cfg.checks.storage_filter_drivers) {
        const wchar_t* kDiskClassKey = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e967-e325-11ce-bfc1-08002be10318}";
        std::vector<std::string> upper, lower;
        ReadRegMultiString(HKEY_LOCAL_MACHINE, kDiskClassKey, L"UpperFilters", upper);
        ReadRegMultiString(HKEY_LOCAL_MACHINE, kDiskClassKey, L"LowerFilters", lower);

        std::vector<std::string> unknown_filters;
        auto CheckList = [&](const std::vector<std::string>& lst) {
            for (const auto& f : lst) {
                std::string lf = ToLower(Trim(f));
                if (lf.empty() || lf == "partmgr" || lf == "ehstorclass" || lf == "disk") continue;
                unknown_filters.push_back(f);
            }
        };
        CheckList(upper);
        CheckList(lower);

        EvidenceItem flt;
        flt.id = "STORAGE_CLASS_FILTERS";
        flt.layer = LayerId::STORAGE;
        if (!unknown_filters.empty()) {
            flt.status = CheckStatus::ANOMALY;
            flt.severity = Severity::MEDIUM;
            flt.title_en = "Non-standard DiskDrive class filter driver registered";
            flt.title_tr = "DiskDrive sınıfında standart dışı filtre sürücüsü kayıtlı";
            std::string names;
            for (size_t i = 0; i < unknown_filters.size(); ++i) {
                if (i > 0) names += ", ";
                names += unknown_filters[i];
            }
            flt.detail_en = "Filters: " + names;
            flt.detail_tr = "Filtreler: " + names;
            flt.weight = 0.55;
            flt.confidence = 0.78;
        } else {
            flt.status = CheckStatus::PASS;
            flt.title_en = "DiskDrive class filter drivers are standard";
            flt.title_tr = "DiskDrive sınıfı filtre sürücüleri standart";
            flt.detail_en = "Only standard inbox disk class filters present.";
            flt.detail_tr = "Yalnızca standart Windows disk sınıfı filtreleri mevcut.";
        }
        out.push_back(flt);
    }

    // Volume serial check
    if (cfg.checks.storage_volume_serial) {
        DWORD vol_serial = 0;
        if (GetVolumeInformationW(L"C:\\", nullptr, 0, &vol_serial, nullptr, nullptr, nullptr, 0)) {
            char vs_buf[32];
            std::snprintf(vs_buf, sizeof(vs_buf), "%04X-%04X", (vol_serial >> 16) & 0xFFFF, vol_serial & 0xFFFF);
            EvidenceItem vs;
            vs.id = "STORAGE_VOLUME_SERIAL";
            vs.layer = LayerId::STORAGE;
            if (vol_serial == 0 || vol_serial == 0xFFFFFFFF || vol_serial == 0x12345678) {
                vs.status = CheckStatus::ANOMALY;
                vs.severity = Severity::LOW;
                vs.title_en = "Synthetic C:\\ Volume Serial Number";
                vs.title_tr = "Sentetik C:\\ Birim Seri Numarası";
                vs.detail_en = std::string("VolumeSerial=") + vs_buf;
                vs.detail_tr = std::string("BirimSeriNo=") + vs_buf;
                vs.weight = 0.35;
                vs.confidence = 0.75;
            } else {
                vs.status = CheckStatus::INFO;
                vs.title_en = "C:\\ Volume Serial Number recorded";
                vs.title_tr = "C:\\ Birim Seri Numarası okundu";
                vs.detail_en = std::string("VolumeSerial=") + vs_buf;
                vs.detail_tr = std::string("BirimSeriNo=") + vs_buf;
            }
            out.push_back(vs);
        }
    }

    // Raw NTFS $Boot Volume Serial + GPT MountedDevices + NVMe SMART Health
    if (cfg.checks.storage_gpt_ntfs_smart) {
        DWORD api_vol_serial = 0;
        bool got_api_vol = GetVolumeInformationW(L"C:\\", nullptr, 0, &api_vol_serial, nullptr, nullptr, nullptr, 0) != FALSE;

        HANDLE hVol = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, 0, nullptr);
        if (hVol == INVALID_HANDLE_VALUE) {
            EvidenceItem sk;
            sk.id = "STORAGE_RAW_NTFS_BOOT";
            sk.layer = LayerId::STORAGE;
            sk.status = base.is_elevated_admin ? CheckStatus::INFO : CheckStatus::SKIPPED;
            sk.title_en = "Raw NTFS $Boot sector check requires Administrator";
            sk.title_tr = "Ham NTFS $Boot sektör kontrolü Yönetici yetkisi gerektirir";
            sk.detail_en = "Could not open \\\\.\\C: for direct VBR verification.";
            sk.detail_tr = "Doğrudan VBR doğrulaması için \\\\.\\C: açılamadı.";
            out.push_back(sk);
        } else {
            uint8_t sec[512]{};
            DWORD rd = 0;
            if (ReadFile(hVol, sec, sizeof(sec), &rd, nullptr) && rd == 512) {
                if (std::memcmp(sec + 3, "NTFS    ", 8) == 0 && got_api_vol) {
                    uint32_t raw_vbr_sn = 0;
                    std::memcpy(&raw_vbr_sn, sec + 0x48, 4);
                    char a[16], b[16];
                    std::snprintf(a, sizeof(a), "%08X", api_vol_serial);
                    std::snprintf(b, sizeof(b), "%08X", raw_vbr_sn);
                    EvidenceItem vbr;
                    vbr.id = "STORAGE_RAW_NTFS_BOOT";
                    vbr.layer = LayerId::STORAGE;
                    if (raw_vbr_sn != api_vol_serial) {
                        vbr.status = CheckStatus::ANOMALY;
                        vbr.severity = Severity::HIGH;
                        vbr.title_en = "C:\\ GetVolumeInformation != Raw NTFS $Boot serial";
                        vbr.title_tr = "C:\\ GetVolumeInformation != Ham NTFS $Boot seri no";
                        vbr.detail_en = std::string("API=") + a + ", RawVBR=" + b;
                        vbr.detail_tr = std::string("API=") + a + ", HamVBR=" + b;
                        vbr.weight = 0.84;
                        vbr.confidence = 0.92;
                    } else {
                        vbr.status = CheckStatus::PASS;
                        vbr.title_en = "Raw NTFS $Boot serial matches GetVolumeInformation";
                        vbr.title_tr = "Ham NTFS $Boot seri numarası GetVolumeInformation ile uyumlu";
                        vbr.detail_en = std::string("VBR Serial=") + b;
                        vbr.detail_tr = std::string("VBR Seri=") + b;
                    }
                    out.push_back(vbr);
                }
            }
            CloseHandle(hVol);
        }

        // Check NVMe SMART Power-On Hours via StorageDeviceProtocolSpecificProperty
        for (int i = 0; i < 4; ++i) {
            wchar_t dp[64]{};
            swprintf_s(dp, L"\\\\.\\PhysicalDrive%d", i);
            HANDLE hD = CreateFileW(dp, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (hD == INVALID_HANDLE_VALUE) continue;

            // Query NVMe Health Information Log (LogPage = 0x02)
            constexpr DWORD kHdrSz = offsetof(STORAGE_PROPERTY_QUERY, AdditionalParameters) +
                                     sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
            std::vector<uint8_t> qbuf(kHdrSz + 512, 0);
            auto* q = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(qbuf.data());
            q->PropertyId = StorageDeviceProtocolSpecificProperty;
            q->QueryType = PropertyStandardQuery;
            auto* psd = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA*>(q->AdditionalParameters);
            psd->ProtocolType = ProtocolTypeNvme;
            psd->DataType = NVMeDataTypeLogPage;
            psd->ProtocolDataRequestValue = 0x02; // SMART / Health Log
            psd->ProtocolDataRequestSubValue = 0xFFFFFFFF;
            psd->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
            psd->ProtocolDataLength = 512;

            DWORD ret_b = 0;
            if (DeviceIoControl(hD, IOCTL_STORAGE_QUERY_PROPERTY, qbuf.data(), static_cast<DWORD>(qbuf.size()),
                                qbuf.data(), static_cast<DWORD>(qbuf.size()), &ret_b, nullptr)) {
                auto* out_desc = reinterpret_cast<STORAGE_PROTOCOL_DATA_DESCRIPTOR*>(qbuf.data());
                if (out_desc->ProtocolSpecificData.ProtocolDataOffset > 0 &&
                    ret_b >= offsetof(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData) +
                             out_desc->ProtocolSpecificData.ProtocolDataOffset + 144) {
                    const uint8_t* smart = reinterpret_cast<const uint8_t*>(&out_desc->ProtocolSpecificData) +
                                           out_desc->ProtocolSpecificData.ProtocolDataOffset;
                    uint64_t poh = 0;
                    std::memcpy(&poh, smart + 128, 8);
                    uint64_t now_u = static_cast<uint64_t>(_time64(nullptr));
                    bool old_os = (base.os_install_date_unix > 0 && now_u > base.os_install_date_unix + 7 * 86400ULL);
                    if (poh == 0 && old_os && !base.is_vm) {
                        EvidenceItem sm;
                        sm.id = "STORAGE_NVME_SMART_ZERO_POH_" + std::to_string(i);
                        sm.layer = LayerId::STORAGE;
                        sm.status = CheckStatus::ANOMALY;
                        sm.severity = Severity::MEDIUM;
                        sm.title_en = "PhysicalDrive" + std::to_string(i) + ": NVMe SMART PowerOnHours=0 despite older OS install";
                        sm.title_tr = "PhysicalDrive" + std::to_string(i) + ": Eski OS kurulumuna rağmen NVMe SMART PowerOnHours=0";
                        sm.detail_en = "PowerOnHours=0 (possible zeroed/hooked NVMe SMART response).";
                        sm.detail_tr = "PowerOnHours=0 (sıfırlanmış veya kancalanmış NVMe SMART yanıtı olabilir).";
                        sm.weight = 0.45;
                        sm.confidence = 0.72;
                        out.push_back(sm);
                    }
                }
            }
            CloseHandle(hD);
        }
    }
}

} // namespace isittrue
