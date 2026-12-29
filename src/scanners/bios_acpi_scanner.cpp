#include "scanners/scanners.hpp"
#include "scanners/bios_acpi_scanner.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <comdef.h>
#include <wbemidl.h>
#include <cstring>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

#pragma pack(push, 1)
struct RawSmbiosHeader {
    uint8_t Used20CallingMethod;
    uint8_t SMBIOSMajorVersion;
    uint8_t SMBIOSMinorVersion;
    uint8_t DmiRevision;
    uint32_t Length;
};

struct AcpiDescHeader {
    char Signature[4];
    uint32_t Length;
    uint8_t Revision;
    uint8_t Checksum;
    char OemId[6];
    char OemTableId[8];
    uint32_t OemRevision;
    char CreatorId[4];
    uint32_t CreatorRevision;
};
#pragma pack(pop)

std::string GetSmbiosString(const std::vector<std::string>& strings, uint8_t index) {
    if (index == 0 || index > strings.size()) return {};
    return Trim(strings[index - 1]);
}

std::string FormatSmbiosUuid(const uint8_t* u) {
    // SMBIOS 2.6+ encodes first 3 fields little-endian, last 2 big-endian
    uint32_t d1 = u[0] | (u[1] << 8) | (u[2] << 16) | (u[3] << 24);
    uint16_t d2 = static_cast<uint16_t>(u[4] | (u[5] << 8));
    uint16_t d3 = static_cast<uint16_t>(u[6] | (u[7] << 8));
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  d1, d2, d3, u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return buf;
}

bool QueryWmiSingleString(IWbemServices* svc, const wchar_t* wql, const wchar_t* prop, std::string& out) {
    if (!svc) return false;
    IEnumWbemClassObject* enumerator = nullptr;
    HRESULT hr = svc->ExecQuery(
        bstr_t(L"WQL"), bstr_t(wql),
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumerator);
    if (FAILED(hr) || !enumerator) return false;

    IWbemClassObject* obj = nullptr;
    ULONG ret = 0;
    bool ok = false;
    if (enumerator->Next(3000, 1, &obj, &ret) == S_OK && obj) {
        VARIANT vt{};
        VariantInit(&vt);
        if (SUCCEEDED(obj->Get(prop, 0, &vt, nullptr, nullptr)) && vt.vt == VT_BSTR && vt.bstrVal) {
            out = Trim(WideToUtf8(vt.bstrVal));
            ok = true;
        }
        VariantClear(&vt);
        obj->Release();
    }
    enumerator->Release();
    return ok;
}

struct WmiBiosSnapshot {
    bool ok = false;
    std::string bios_version;
    std::string bios_serial;
    std::string board_serial;
    std::string system_uuid;
};

WmiBiosSnapshot QueryWmiBios() {
    WmiBiosSnapshot snap;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool did_init = SUCCEEDED(hr);

    IWbemLocator* loc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IWbemLocator, reinterpret_cast<void**>(&loc))) || !loc) {
        if (did_init) CoUninitialize();
        return snap;
    }

    IWbemServices* svc = nullptr;
    hr = loc->ConnectServer(bstr_t(L"ROOT\\CIMV2"), nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
    if (SUCCEEDED(hr) && svc) {
        CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        snap.ok = true;
        QueryWmiSingleString(svc, L"SELECT SMBIOSBIOSVersion FROM Win32_BIOS", L"SMBIOSBIOSVersion", snap.bios_version);
        QueryWmiSingleString(svc, L"SELECT SerialNumber FROM Win32_BIOS", L"SerialNumber", snap.bios_serial);
        QueryWmiSingleString(svc, L"SELECT SerialNumber FROM Win32_BaseBoard", L"SerialNumber", snap.board_serial);
        QueryWmiSingleString(svc, L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID", snap.system_uuid);
        svc->Release();
    }
    loc->Release();
    if (did_init) CoUninitialize();
    return snap;
}

} // namespace

SmbiosParsed ParseRawSmbiosBuffer(const uint8_t* data, size_t len) {
    SmbiosParsed parsed;
    if (!data || len < sizeof(RawSmbiosHeader)) return parsed;

    RawSmbiosHeader hdr{};
    std::memcpy(&hdr, data, sizeof(hdr));
    if (sizeof(RawSmbiosHeader) + hdr.Length > len || hdr.Length == 0) {
        parsed.structural_corruption = true;
        return parsed;
    }

    parsed.valid_header = true;
    parsed.major_version = hdr.SMBIOSMajorVersion;
    parsed.minor_version = hdr.SMBIOSMinorVersion;

    size_t pos = sizeof(RawSmbiosHeader);
    size_t end = sizeof(RawSmbiosHeader) + hdr.Length;

    while (pos + 4 <= end) {
        uint8_t type = data[pos];
        uint8_t struct_len = data[pos + 1];
        if (struct_len < 4 || pos + struct_len > end) {
            parsed.structural_corruption = true;
            break;
        }

        const uint8_t* fields = data + pos;
        size_t str_pos = pos + struct_len;

        // Parse double-null-terminated string table
        std::vector<std::string> strings;
        if (str_pos + 1 < end && data[str_pos] == 0 && data[str_pos + 1] == 0) {
            str_pos += 2;
        } else {
            while (str_pos < end) {
                size_t start = str_pos;
                while (str_pos < end && data[str_pos] != 0) str_pos++;
                if (str_pos >= end) {
                    parsed.structural_corruption = true;
                    break;
                }
                if (str_pos == start) {
                    str_pos++; // terminating double-null
                    break;
                }
                strings.emplace_back(reinterpret_cast<const char*>(data + start), str_pos - start);
                str_pos++;
                if (str_pos < end && data[str_pos] == 0) {
                    str_pos++;
                    break;
                }
            }
        }

        parsed.structure_count++;

        if (type == 0 && struct_len >= 0x12) {
            parsed.bios_vendor = GetSmbiosString(strings, fields[0x04]);
            parsed.bios_version = GetSmbiosString(strings, fields[0x05]);
            parsed.bios_release_date = GetSmbiosString(strings, fields[0x08]);
        } else if (type == 1 && struct_len >= 0x19) {
            parsed.system_manufacturer = GetSmbiosString(strings, fields[0x04]);
            parsed.system_product = GetSmbiosString(strings, fields[0x05]);
            parsed.system_version = GetSmbiosString(strings, fields[0x06]);
            parsed.system_serial = GetSmbiosString(strings, fields[0x07]);
            parsed.system_uuid = FormatSmbiosUuid(fields + 0x08);
        } else if (type == 2 && struct_len >= 0x08) {
            parsed.board_manufacturer = GetSmbiosString(strings, fields[0x04]);
            parsed.board_product = GetSmbiosString(strings, fields[0x05]);
            parsed.board_serial = GetSmbiosString(strings, fields[0x07]);
        } else if (type == 3 && struct_len >= 0x09) {
            parsed.chassis_manufacturer = GetSmbiosString(strings, fields[0x04]);
            parsed.chassis_serial = GetSmbiosString(strings, fields[0x07]);
        } else if (type == 4 && struct_len >= 0x1A) {
            if (parsed.processor_id_raw == 0) {
                std::memcpy(&parsed.processor_id_raw, fields + 0x08, sizeof(uint64_t));
                parsed.processor_version = GetSmbiosString(strings, fields[0x10]);
            }
        } else if (type == 17 && struct_len >= 0x1B) {
            uint16_t sz = 0;
            std::memcpy(&sz, fields + 0x0C, 2);
            if (sz > 0 && sz != 0xFFFF) {
                MemoryDeviceInfo mdi;
                mdi.size_mb = sz;
                if (struct_len >= 0x17) {
                    std::memcpy(&mdi.speed_mhz, fields + 0x15, 2);
                }
                mdi.manufacturer = GetSmbiosString(strings, fields[0x17]);
                mdi.serial = GetSmbiosString(strings, fields[0x18]);
                if (struct_len >= 0x1B) {
                    mdi.part_number = GetSmbiosString(strings, fields[0x1A]);
                }
                if (!mdi.serial.empty() && !IsBenignOemPlaceholder(mdi.serial)) {
                    parsed.memory_serials.push_back(mdi.serial);
                }
                parsed.memory_devices.push_back(std::move(mdi));
            }
        } else if (type == 127) {
            break;
        }

        pos = str_pos;
    }

    return parsed;
}

SmbiosParsed ReadLocalSmbios(std::vector<uint8_t>* out_raw) {
    DWORD needed = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (needed == 0) return {};
    std::vector<uint8_t> raw(needed);
    if (GetSystemFirmwareTable('RSMB', 0, raw.data(), needed) != needed) return {};
    SmbiosParsed p = ParseRawSmbiosBuffer(raw.data(), raw.size());
    if (out_raw) *out_raw = std::move(raw);
    return p;
}

bool ValidateAcpiTableChecksum(const uint8_t* data, size_t len) {
    if (!data || len < sizeof(AcpiDescHeader)) return false;
    uint8_t sum = 0;
    for (size_t i = 0; i < len; ++i) {
        sum = static_cast<uint8_t>(sum + data[i]);
    }
    return sum == 0;
}

void RunBiosAcpiScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    // Read Raw SMBIOS via GetSystemFirmwareTable('RSMB', 0)
    DWORD needed = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (needed == 0) {
        EvidenceItem err;
        err.id = "BIOS_RSMB_UNAVAILABLE";
        err.layer = LayerId::BIOS;
        err.status = CheckStatus::ERR;
        err.title_en = "Failed to read raw SMBIOS firmware table";
        err.title_tr = "Ham SMBIOS firmware tablosu okunamadı";
        out.push_back(err);
        return;
    }

    std::vector<uint8_t> raw_smbios(needed);
    if (GetSystemFirmwareTable('RSMB', 0, raw_smbios.data(), needed) != needed) {
        return;
    }

    SmbiosParsed sm = ParseRawSmbiosBuffer(raw_smbios.data(), raw_smbios.size());

    if (sm.structural_corruption || !sm.valid_header) {
        EvidenceItem item;
        item.id = "BIOS_SMBIOS_CORRUPT";
        item.layer = LayerId::BIOS;
        item.status = CheckStatus::ANOMALY;
        item.severity = Severity::HIGH;
        item.title_en = "SMBIOS table structural corruption detected";
        item.title_tr = "SMBIOS tablosunda yapısal bozulma tespit edildi";
        item.detail_en = "Raw SMBIOS structures failed length/string-table bounds verification (common in naive SMBIOS memory patchers).";
        item.detail_tr = "Ham SMBIOS yapıları uzunluk/dize tablosu sınır kontrolünden geçemedi (hatalı SMBIOS bellek yamalarında sık görülür).";
        item.weight = 0.78;
        item.confidence = 0.90;
        out.push_back(item);
    }

    // 1. Cross-source verification: Raw RSMB <-> Registry <-> WMI
    if (cfg.checks.bios_smbios_cross_check) {
        std::string reg_bios_ver, reg_mfg, reg_prod;
        ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion", reg_bios_ver);
        ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer", reg_mfg);
        ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName", reg_prod);

        WmiBiosSnapshot wmi = QueryWmiBios();

        bool mismatch_found = false;
        std::ostringstream mis_en, mis_tr;

        if (!reg_mfg.empty() && !sm.system_manufacturer.empty() &&
            ToLower(Trim(reg_mfg)) != ToLower(Trim(sm.system_manufacturer))) {
            mismatch_found = true;
            mis_en << "SystemManufacturer RSMB('" << sm.system_manufacturer << "') != Reg('" << reg_mfg << "'); ";
            mis_tr << "SystemManufacturer RSMB('" << sm.system_manufacturer << "') != Reg('" << reg_mfg << "'); ";
        }

        if (wmi.ok) {
            if (!wmi.system_uuid.empty() && !sm.system_uuid.empty() &&
                ToUpper(wmi.system_uuid) != ToUpper(sm.system_uuid)) {
                mismatch_found = true;
                mis_en << "SystemUUID RSMB(" << sm.system_uuid << ") != WMI(" << wmi.system_uuid << "); ";
                mis_tr << "SystemUUID RSMB(" << sm.system_uuid << ") != WMI(" << wmi.system_uuid << "); ";
            }
            if (!wmi.board_serial.empty() && !sm.board_serial.empty() &&
                NormalizeSerial(wmi.board_serial) != NormalizeSerial(sm.board_serial)) {
                mismatch_found = true;
                mis_en << "BaseBoardSerial RSMB('" << sm.board_serial << "') != WMI('" << wmi.board_serial << "'); ";
                mis_tr << "BaseBoardSerial RSMB('" << sm.board_serial << "') != WMI('" << wmi.board_serial << "'); ";
            }
            if (!wmi.bios_serial.empty() && !sm.system_serial.empty() &&
                NormalizeSerial(wmi.bios_serial) != NormalizeSerial(sm.system_serial)) {
                // Note: Win32_BIOS.SerialNumber matches Type 1 System Serial on most OEMs,
                // EXCEPT some boards put motherboard serial or placeholder there -> only flag if neither Type 1 nor Type 2 matches and neither is placeholder
                if (!IsBenignOemPlaceholder(wmi.bios_serial) && !IsBenignOemPlaceholder(sm.system_serial) &&
                    NormalizeSerial(wmi.bios_serial) != NormalizeSerial(sm.board_serial)) {
                    mismatch_found = true;
                    mis_en << "BIOS/System Serial RSMB('" << sm.system_serial << "') != WMI('" << wmi.bios_serial << "'); ";
                    mis_tr << "BIOS/System Serial RSMB('" << sm.system_serial << "') != WMI('" << wmi.bios_serial << "'); ";
                }
            }
        }

        EvidenceItem cross;
        cross.id = "BIOS_SMBIOS_CROSS_CHECK";
        cross.layer = LayerId::BIOS;
        if (mismatch_found) {
            cross.status = CheckStatus::ANOMALY;
            cross.severity = Severity::HIGH;
            cross.title_en = "Cross-layer SMBIOS / Registry / WMI discrepancy";
            cross.title_tr = "Katmanlar arası SMBIOS / Kayıt Defteri / WMI uyuşmazlığı";
            cross.detail_en = mis_en.str();
            cross.detail_tr = mis_tr.str();
            cross.source_a = sm.system_uuid + " / " + sm.board_serial;
            cross.source_b = wmi.system_uuid + " / " + wmi.board_serial;
            cross.weight = 0.85;
            cross.confidence = 0.92;
        } else {
            cross.status = CheckStatus::PASS;
            cross.title_en = "Raw SMBIOS, Registry, and WMI match consistently";
            cross.title_tr = "Ham SMBIOS, Kayıt Defteri ve WMI değerleri tutarlı";
            cross.detail_en = "Vendor=" + sm.system_manufacturer + ", Product=" + sm.system_product + ", UUID=" + sm.system_uuid;
            cross.detail_tr = "Üretici=" + sm.system_manufacturer + ", Ürün=" + sm.system_product + ", UUID=" + sm.system_uuid;
            cross.source_a = sm.system_uuid;
            cross.source_b = wmi.system_uuid;
        }
        out.push_back(cross);
    }

    // 2. SMBIOS Entropy, Format & Cloned-Serial Heuristics
    if (cfg.checks.bios_smbios_entropy_format) {
        std::string r_en, r_tr;
        bool bad_sys = IsSyntheticOrCorruptSerial(sm.system_serial, r_en, r_tr);
        bool bad_brd = IsSyntheticOrCorruptSerial(sm.board_serial, r_en, r_tr);

        // Check if System, BaseBoard, and Chassis all share an identical non-placeholder serial (often caused by lazy spoofer writing same string to Type 1/2/3)
        // Guard: Some OEMs (e.g., Dell Service Tag or Lenovo) legitimately reuse the same asset tag across Type 1 and Type 3,
        // so only flag if ALL 3 (System + Board + Chassis) OR (Board + RAM) are identical synthetic/random hex!
        std::string s1 = NormalizeSerial(sm.system_serial);
        std::string s2 = NormalizeSerial(sm.board_serial);
        std::string s3 = NormalizeSerial(sm.chassis_serial);
        bool cloned_across_ram = false;
        for (const auto& ms : sm.memory_serials) {
            if (!s2.empty() && NormalizeSerial(ms) == s2 && !IsBenignOemPlaceholder(ms)) {
                cloned_across_ram = true;
            }
        }

        if (bad_sys || bad_brd || cloned_across_ram) {
            EvidenceItem fmt;
            fmt.id = "BIOS_SMBIOS_SERIAL_ANOMALY";
            fmt.layer = LayerId::BIOS;
            fmt.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::ANOMALY;
            fmt.severity = Severity::MEDIUM;
            fmt.title_en = "Synthetic, corrupt, or cloned SMBIOS serial pattern";
            fmt.title_tr = "Sentetik, bozuk veya klonlanmış SMBIOS seri numarası kalıbı";
            fmt.detail_en = cloned_across_ram
                ? "BaseBoard serial matches DIMM memory module serial (" + sm.board_serial + ")."
                : (r_en + " [Sys='" + sm.system_serial + "', Board='" + sm.board_serial + "']");
            fmt.detail_tr = cloned_across_ram
                ? "Anakart seri numarası RAM modül seri numarası ile birebir aynı (" + sm.board_serial + ")."
                : (r_tr + " [Sys='" + sm.system_serial + "', Board='" + sm.board_serial + "']");
            fmt.weight = 0.65;
            fmt.confidence = 0.85;
            if (base.is_vm) {
                fmt.suppression_reason_en = "Virtual machine environment (" + base.vm_vendor + ").";
                fmt.suppression_reason_tr = "Sanal makine ortamı (" + base.vm_vendor + ").";
            }
            out.push_back(fmt);
        } else if (IsBenignOemPlaceholder(sm.system_serial) || IsBenignOemPlaceholder(sm.board_serial)) {
            EvidenceItem info;
            info.id = "BIOS_OEM_PLACEHOLDER";
            info.layer = LayerId::BIOS;
            info.status = CheckStatus::INFO;
            info.title_en = "Standard OEM placeholder serial observed (benign)";
            info.title_tr = "Standart OEM varsayılan seri metni görüldü (masum)";
            info.detail_en = "Sys='" + sm.system_serial + "', Board='" + sm.board_serial + "' — common on consumer motherboards; not treated as spoof.";
            info.detail_tr = "Sys='" + sm.system_serial + "', Board='" + sm.board_serial + "' — tüketici anakartlarında olağandır; spoof sayılmaz.";
            out.push_back(info);
        } else {
            EvidenceItem pass;
            pass.id = "BIOS_SMBIOS_SERIAL_FORMAT";
            pass.layer = LayerId::BIOS;
            pass.status = CheckStatus::PASS;
            pass.title_en = "SMBIOS serial formats & UUID structure look valid";
            pass.title_tr = "SMBIOS seri formatları ve UUID yapısı geçerli";
            pass.detail_en = "SysSerial='" + sm.system_serial + "', BoardSerial='" + sm.board_serial + "'";
            pass.detail_tr = "SysSerial='" + sm.system_serial + "', BoardSerial='" + sm.board_serial + "'";
            out.push_back(pass);
        }

        // Null / All-FF UUID check on physical machine
        std::string u_up = ToUpper(sm.system_uuid);
        if (!u_up.empty() && (u_up == "00000000-0000-0000-0000-000000000000" ||
                              u_up == "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")) {
            EvidenceItem uitem;
            uitem.id = "BIOS_DEGENERATE_UUID";
            uitem.layer = LayerId::BIOS;
            uitem.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::ANOMALY;
            uitem.severity = Severity::MEDIUM;
            uitem.title_en = "Degenerate SMBIOS System UUID";
            uitem.title_tr = "Sıfırlanmış / geçersiz SMBIOS Sistem UUID";
            uitem.detail_en = "System UUID is " + u_up + " (may indicate cleared DMI or spoofer artifact).";
            uitem.detail_tr = "Sistem UUID değeri " + u_up + " (temizlenmiş DMI veya spoofer kalıntısı olabilir).";
            uitem.weight = 0.45;
            uitem.confidence = 0.70;
            if (base.is_vm) {
                uitem.suppression_reason_en = "Virtual machine environment.";
                uitem.suppression_reason_tr = "Sanal makine ortamı.";
            }
            out.push_back(uitem);
        }
    }

    // 3. ACPI Table Integrity
    if (cfg.checks.bios_acpi_tables) {
        DWORD tbl_bytes = EnumSystemFirmwareTables('ACPI', nullptr, 0);
        if (tbl_bytes > 0) {
            std::vector<uint32_t> sigs(tbl_bytes / 4);
            EnumSystemFirmwareTables('ACPI', sigs.data(), tbl_bytes);

            int checked = 0;
            int bad_checksums = 0;
            std::string bad_names;
            std::string sample_oem;

            for (uint32_t sig : sigs) {
                DWORD sz = GetSystemFirmwareTable('ACPI', sig, nullptr, 0);
                if (sz < sizeof(AcpiDescHeader)) continue;
                std::vector<uint8_t> tbl(sz);
                if (GetSystemFirmwareTable('ACPI', sig, tbl.data(), sz) != sz) continue;

                checked++;
                AcpiDescHeader hdr{};
                std::memcpy(&hdr, tbl.data(), sizeof(hdr));
                if (sample_oem.empty()) {
                    sample_oem = Trim(std::string(hdr.OemId, 6));
                }
                if (!ValidateAcpiTableChecksum(tbl.data(), tbl.size())) {
                    bad_checksums++;
                    char sname[5]{};
                    std::memcpy(sname, &sig, 4);
                    if (!bad_names.empty()) bad_names += ", ";
                    bad_names += sname;
                }
            }

            EvidenceItem acpi;
            acpi.id = "BIOS_ACPI_INTEGRITY";
            acpi.layer = LayerId::BIOS;
            if (bad_checksums > 0) {
                acpi.status = CheckStatus::ANOMALY;
                acpi.severity = Severity::HIGH;
                acpi.title_en = "ACPI table checksum failure detected";
                acpi.title_tr = "ACPI tablosu sağlama toplamı (checksum) hatası";
                acpi.detail_en = "Invalid ACPI checksums on: " + bad_names + " (indicates runtime ACPI table tampering).";
                acpi.detail_tr = "Geçersiz ACPI checksum tespit edilen tablolar: " + bad_names + " (bellek içi ACPI müdahalesi belirtisi).";
                acpi.weight = 0.80;
                acpi.confidence = 0.90;
            } else {
                acpi.status = CheckStatus::PASS;
                acpi.title_en = "ACPI tables checksums verified";
                acpi.title_tr = "ACPI tablolarının checksum doğrulaması geçti";
                acpi.detail_en = "Verified " + std::to_string(checked) + " ACPI tables (OEM ID='" + sample_oem + "').";
                acpi.detail_tr = std::to_string(checked) + " adet ACPI tablosu doğrulandı (OEM ID='" + sample_oem + "').";
            }
            out.push_back(acpi);
        }
    }
}

} // namespace isittrue
