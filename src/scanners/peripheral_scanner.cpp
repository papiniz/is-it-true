#include "scanners/scanners.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <dxgi.h>
#include <setupapi.h>
#include <devguid.h>
#include <algorithm>
#include <cstring>
#include <set>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

bool ValidateEdidChecksum(const std::vector<uint8_t>& edid) {
    if (edid.size() < 128) return false;
    static const uint8_t kHeader[8] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    if (std::memcmp(edid.data(), kHeader, 8) != 0) return false;
    uint8_t sum = 0;
    for (size_t i = 0; i < 128; ++i) sum = static_cast<uint8_t>(sum + edid[i]);
    return sum == 0;
}

} // namespace

void RunPeripheralScanner(const ScanConfig& cfg, const EnvironmentBaseline&, std::vector<EvidenceItem>& out) {
    // 1. GPU DXGI <-> SetupAPI PCI cross-check
    if (cfg.checks.peripheral_gpu_dxgi_pci) {
        std::set<std::string> dxgi_ids;
        std::string gpu_summary;
        IDXGIFactory1* factory = nullptr;
        if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&factory))) && factory) {
            IDXGIAdapter1* adapter = nullptr;
            for (UINT i = 0; factory->EnumAdapters1(i, &adapter) != DXGI_ERROR_NOT_FOUND; ++i) {
                DXGI_ADAPTER_DESC1 desc{};
                if (SUCCEEDED(adapter->GetDesc1(&desc))) {
                    if (!(desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE)) {
                        char idbuf[32];
                        std::snprintf(idbuf, sizeof(idbuf), "VEN_%04X&DEV_%04X", desc.VendorId, desc.DeviceId);
                        dxgi_ids.insert(idbuf);
                        if (!gpu_summary.empty()) gpu_summary += "; ";
                        gpu_summary += WideToUtf8(desc.Description) + " (" + idbuf + ")";
                    }
                }
                adapter->Release();
            }
            factory->Release();
        }

        std::set<std::string> pci_ids;
        HDEVINFO hDev = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, nullptr, nullptr, DIGCF_PRESENT);
        if (hDev != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA did{};
            did.cbSize = sizeof(did);
            for (DWORD idx = 0; SetupDiEnumDeviceInfo(hDev, idx, &did); ++idx) {
                wchar_t hw_id[512]{};
                if (SetupDiGetDeviceRegistryPropertyW(hDev, &did, SPDRP_HARDWAREID, nullptr,
                                                      reinterpret_cast<PBYTE>(hw_id), sizeof(hw_id), nullptr)) {
                    std::string s = ToUpper(WideToUtf8(hw_id));
                    auto pos = s.find("VEN_");
                    if (pos != std::string::npos && pos + 17 <= s.size()) {
                        pci_ids.insert(s.substr(pos, 17));
                    }
                }
            }
            SetupDiDestroyDeviceInfoList(hDev);
        }

        bool gpu_mismatch = false;
        if (!dxgi_ids.empty() && !pci_ids.empty()) {
            for (const auto& d : dxgi_ids) {
                if (pci_ids.find(d) == pci_ids.end()) {
                    gpu_mismatch = true;
                }
            }
        }

        EvidenceItem gpu;
        gpu.id = "PERIPH_GPU_DXGI_PCI";
        gpu.layer = LayerId::PERIPHERALS;
        if (gpu_mismatch) {
            gpu.status = CheckStatus::ANOMALY;
            gpu.severity = Severity::HIGH;
            gpu.title_en = "DXGI GPU hardware IDs diverge from SetupAPI PCI registry";
            gpu.title_tr = "DXGI GPU donanım kimlikleri SetupAPI PCI kayıtlarıyla uyuşmuyor";
            gpu.detail_en = "DXGI=" + gpu_summary;
            gpu.detail_tr = "DXGI=" + gpu_summary;
            gpu.weight = 0.75;
            gpu.confidence = 0.85;
        } else {
            gpu.status = CheckStatus::PASS;
            gpu.title_en = "GPU DXGI and PCI SetupAPI hardware IDs consistent";
            gpu.title_tr = "GPU DXGI ve PCI SetupAPI kimlikleri tutarlı";
            gpu.detail_en = gpu_summary.empty() ? "No hardware DXGI adapter found." : gpu_summary;
            gpu.detail_tr = gpu_summary.empty() ? "Donanımsal DXGI bağdaştırıcı bulunamadı." : gpu_summary;
        }
        out.push_back(gpu);
    }

    // 2. Monitor EDID integrity
    if (cfg.checks.peripheral_monitor_edid) {
        int edid_ok = 0;
        int edid_bad = 0;
        HKEY hDisp = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY", 0,
                          KEY_READ | KEY_WOW64_64KEY, &hDisp) == ERROR_SUCCESS) {
            wchar_t mon_id[128]{};
            DWORD i = 0;
            while (true) {
                DWORD len1 = 128;
                if (RegEnumKeyExW(hDisp, i++, mon_id, &len1, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                HKEY hMon = nullptr;
                if (RegOpenKeyExW(hDisp, mon_id, 0, KEY_READ | KEY_WOW64_64KEY, &hMon) != ERROR_SUCCESS) continue;
                wchar_t inst_id[256]{};
                DWORD j = 0;
                while (true) {
                    DWORD len2 = 256;
                    if (RegEnumKeyExW(hMon, j++, inst_id, &len2, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                    std::wstring dp = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\") +
                                      mon_id + L"\\" + inst_id + L"\\Device Parameters";
                    std::vector<uint8_t> edid;
                    if (ReadRegBinary(HKEY_LOCAL_MACHINE, dp.c_str(), L"EDID", edid)) {
                        if (ValidateEdidChecksum(edid)) edid_ok++;
                        else edid_bad++;
                    }
                }
                RegCloseKey(hMon);
            }
            RegCloseKey(hDisp);
        }

        EvidenceItem ed;
        ed.id = "PERIPH_MONITOR_EDID";
        ed.layer = LayerId::PERIPHERALS;
        if (edid_bad > 0) {
            ed.status = CheckStatus::ANOMALY;
            ed.severity = Severity::MEDIUM;
            ed.title_en = "Corrupted or patched monitor EDID block detected";
            ed.title_tr = "Bozuk veya yamalanmış monitör EDID bloğu tespit edildi";
            ed.detail_en = "Valid EDID=" + std::to_string(edid_ok) + ", Invalid=" + std::to_string(edid_bad);
            ed.detail_tr = "Geçerli EDID=" + std::to_string(edid_ok) + ", Geçersiz=" + std::to_string(edid_bad);
            ed.weight = 0.50;
            ed.confidence = 0.80;
        } else {
            ed.status = (edid_ok > 0) ? CheckStatus::PASS : CheckStatus::INFO;
            ed.title_en = "Monitor EDID blocks verified";
            ed.title_tr = "Monitör EDID blokları doğrulandı";
            ed.detail_en = "Verified " + std::to_string(edid_ok) + " EDID registry block(s).";
            ed.detail_tr = std::to_string(edid_ok) + " adet EDID kayıt defteri bloğu doğrulandı.";
        }
        out.push_back(ed);
    }

    // 3. USB Storage history
    if (cfg.checks.peripheral_usb_history) {
        int usb_count = 0;
        HKEY hUsb = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", 0,
                          KEY_READ | KEY_WOW64_64KEY, &hUsb) == ERROR_SUCCESS) {
            wchar_t name[256]{};
            DWORD idx = 0;
            while (true) {
                DWORD nlen = 256;
                if (RegEnumKeyExW(hUsb, idx++, name, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                usb_count++;
            }
            RegCloseKey(hUsb);
        }
        EvidenceItem usb;
        usb.id = "PERIPH_USBSTOR_HISTORY";
        usb.layer = LayerId::PERIPHERALS;
        usb.status = CheckStatus::INFO;
        usb.title_en = "USBSTOR device history enumerated";
        usb.title_tr = "USBSTOR cihaz geçmişi listelendi";
        usb.detail_en = std::to_string(usb_count) + " USB storage device class(es) recorded.";
        usb.detail_tr = std::to_string(usb_count) + " adet USB depolama cihaz sınıfı kayıtlı.";
        out.push_back(usb);
    }
}

} // namespace isittrue
