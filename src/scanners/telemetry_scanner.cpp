#include "scanners/scanners.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <cmath>
#include <cstdint>
#include <sstream>

namespace isittrue {

void RunTelemetryScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    if (cfg.checks.telemetry_guid_timestamp_correlation) {
        std::string machine_guid, hw_profile_guid, sqm_id, product_id;
        ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", machine_guid);
        ReadRegString(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001",
                      L"HwProfileGuid", hw_profile_guid);
        ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", sqm_id);
        ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", product_id);

        bool invalid_fmt = false;
        if (!machine_guid.empty() && !IsValidUuidString(machine_guid)) invalid_fmt = true;
        if (!hw_profile_guid.empty() && !IsValidUuidString(hw_profile_guid)) invalid_fmt = true;

        if (invalid_fmt) {
            EvidenceItem fmt;
            fmt.id = "TELEMETRY_INVALID_GUID_FORMAT";
            fmt.layer = LayerId::TELEMETRY;
            fmt.status = CheckStatus::ANOMALY;
            fmt.severity = Severity::MEDIUM;
            fmt.title_en = "Malformed MachineGuid or HwProfileGuid format";
            fmt.title_tr = "Bozuk MachineGuid veya HwProfileGuid biçimi";
            fmt.detail_en = "MachineGuid='" + machine_guid + "', HwProfileGuid='" + hw_profile_guid + "'";
            fmt.detail_tr = "MachineGuid='" + machine_guid + "', HwProfileGuid='" + hw_profile_guid + "'";
            fmt.weight = 0.55;
            fmt.confidence = 0.85;
            out.push_back(fmt);
        }

        uint64_t ts_crypto = 0, ts_hwprof = 0;
        GetRegKeyLastWriteUnix(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", ts_crypto);
        GetRegKeyLastWriteUnix(HKEY_LOCAL_MACHINE,
                               L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001",
                               ts_hwprof);

        // Correlated batch GUID tampering signal:
        // Both Cryptography and HwProfileGuid keys modified within 180 seconds of each other,
        // AND more than 48 hours after OS InstallDate!
        bool batch_modified = false;
        if (ts_crypto > 0 && ts_hwprof > 0 && base.os_install_date_unix > 0) {
            uint64_t diff_between_keys = (ts_crypto > ts_hwprof) ? (ts_crypto - ts_hwprof) : (ts_hwprof - ts_crypto);
            uint64_t after_install_c = (ts_crypto > base.os_install_date_unix) ? (ts_crypto - base.os_install_date_unix) : 0;
            uint64_t after_install_h = (ts_hwprof > base.os_install_date_unix) ? (ts_hwprof - base.os_install_date_unix) : 0;

            if (diff_between_keys <= 180 && after_install_c > 172800 && after_install_h > 172800) {
                batch_modified = true;
            }
        }

        EvidenceItem item;
        item.id = "TELEMETRY_GUID_CORRELATION";
        item.layer = LayerId::TELEMETRY;
        if (batch_modified) {
            item.status = CheckStatus::ANOMALY;
            item.severity = Severity::HIGH;
            item.title_en = "Simultaneous post-install modification of MachineGuid & HwProfileGuid";
            item.title_tr = "Kurulum sonrası MachineGuid ve HwProfileGuid eşzamanlı değiştirilmiş";
            item.detail_en = "Install=" + UnixToIso8601(base.os_install_date_unix) +
                             ", CryptoKey=" + UnixToIso8601(ts_crypto) +
                             ", HwProfileKey=" + UnixToIso8601(ts_hwprof);
            item.detail_tr = "Kurulum=" + UnixToIso8601(base.os_install_date_unix) +
                             ", CryptoAnahtar=" + UnixToIso8601(ts_crypto) +
                             ", HwProfileAnahtar=" + UnixToIso8601(ts_hwprof);
            item.weight = 0.72;
            item.confidence = 0.85;
        } else {
            item.status = CheckStatus::PASS;
            item.title_en = "OS hardware GUID timestamps & formats verified";
            item.title_tr = "İşletim sistemi donanım GUID zaman damgaları ve biçimleri doğrulandı";
            item.detail_en = "MachineGuid=" + machine_guid + ", HwProfileGuid=" + hw_profile_guid;
            item.detail_tr = "MachineGuid=" + machine_guid + ", HwProfileGuid=" + hw_profile_guid;
        }
        out.push_back(item);
    }

    if (cfg.checks.telemetry_basic_event_logs) {
        // Basic check: verify EventLog service is active and not disabled
        uint32_t ev_start = 0;
        if (ReadRegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog", L"Start", ev_start)) {
            EvidenceItem ev;
            ev.id = "TELEMETRY_EVENTLOG_SERVICE";
            ev.layer = LayerId::TELEMETRY;
            if (ev_start == 4) {
                ev.status = CheckStatus::ANOMALY;
                ev.severity = Severity::HIGH;
                ev.title_en = "Windows EventLog service is disabled (Start=4)";
                ev.title_tr = "Windows EventLog servisi devre dışı bırakılmış (Start=4)";
                ev.detail_en = "Disabling EventLog prevents auditing driver loads and hardware changes.";
                ev.detail_tr = "EventLog servisinin kapatılması sürücü yüklemelerinin denetlenmesini engeller.";
                ev.weight = 0.68;
                ev.confidence = 0.90;
            } else {
                ev.status = CheckStatus::PASS;
                ev.title_en = "Windows EventLog service enabled";
                ev.title_tr = "Windows EventLog servisi etkin";
                ev.detail_en = "EventLog Start=" + std::to_string(ev_start);
                ev.detail_tr = "EventLog Start=" + std::to_string(ev_start);
            }
            out.push_back(ev);
        }
    }
}

} // namespace isittrue
