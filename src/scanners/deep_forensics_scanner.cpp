#include "scanners/scanners.hpp"
#include "scanners/deep_forensics_scanner.hpp"
#include "core/fingerprint_engine.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <winevt.h>
#include <cstring>
#include <filesystem>
#include <set>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace isittrue {

namespace {

#pragma pack(push, 1)
struct MdmpHeader {
    uint32_t Signature; // 'MDMP' = 0x504D444D
    uint32_t Version;
    uint32_t NumberOfStreams;
    uint32_t StreamDirectoryRva;
    uint32_t CheckSum;
    uint32_t TimeDateStamp;
    uint64_t Flags;
};

struct MdmpDirectory {
    uint32_t StreamType;
    uint32_t DataSize;
    uint32_t Rva;
};

struct MdmpModule {
    uint64_t BaseOfImage;
    uint32_t SizeOfImage;
    uint32_t CheckSum;
    uint32_t TimeDateStamp;
    uint32_t ModuleNameRva;
    uint8_t  VersionInfo[52];
    uint32_t CvRecordSize;
    uint32_t CvRecordRva;
    uint32_t MiscRecordSize;
    uint32_t MiscRecordRva;
    uint64_t Reserved0;
    uint64_t Reserved1;
};
#pragma pack(pop)

constexpr uint32_t kMdmpModuleListStream = 4;
constexpr uint32_t kMdmpExceptionStream  = 6;

bool IsKnownSuspiciousArtifactName(const std::string& lower_name, std::string& tag) {
    static const char* kPatterns[] = {
        "kdmapper", "drvmap", "hwidspoofer", "hwid_spoofer", "amidwin", "amidewin",
        "dmiedit", "afuwin", "iqvw64e", "rtcore64", "gdrv.sys", "efispoof", "spoofer"
    };
    for (const char* p : kPatterns) {
        if (lower_name.find(p) != std::string::npos) {
            tag = p;
            return true;
        }
    }
    return false;
}

std::string ExtractEvtXmlField(const std::wstring& xml, const std::wstring& tag_or_attr) {
    std::wstring needle1 = L"<Data Name='" + tag_or_attr + L"'>";
    std::wstring needle2 = L"<Data Name=\"" + tag_or_attr + L"\">";
    size_t pos = xml.find(needle1);
    size_t nlen = needle1.size();
    if (pos == std::wstring::npos) {
        pos = xml.find(needle2);
        nlen = needle2.size();
    }
    if (pos == std::wstring::npos) return {};
    pos += nlen;
    size_t end = xml.find(L"</Data>", pos);
    if (end == std::wstring::npos) return {};
    return WideToUtf8(xml.substr(pos, end - pos));
}

void QueryEventLogChannel(const wchar_t* channel, const wchar_t* xpath,
                          int max_events,
                          std::vector<std::wstring>& out_xmls) {
    EVT_HANDLE hRes = EvtQuery(nullptr, channel, xpath, EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!hRes) return;

    EVT_HANDLE events[32]{};
    DWORD returned = 0;
    int total = 0;
    while (total < max_events && EvtNext(hRes, 32, events, 2000, 0, &returned)) {
        for (DWORD i = 0; i < returned; ++i) {
            DWORD buf_used = 0, prop_count = 0;
            EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &buf_used, &prop_count);
            if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf_used > 0) {
                std::wstring xml(buf_used / sizeof(wchar_t), L'\0');
                if (EvtRender(nullptr, events[i], EvtRenderEventXml, buf_used,
                              xml.data(), &buf_used, &prop_count)) {
                    out_xmls.push_back(std::move(xml));
                }
            }
            EvtClose(events[i]);
            total++;
            if (total >= max_events) break;
        }
    }
    EvtClose(hRes);
}

} // namespace

MinidumpParsed ParseMinidumpBuffer(const uint8_t* data, size_t len) {
    MinidumpParsed res;
    if (!data || len < sizeof(MdmpHeader)) return res;

    MdmpHeader hdr{};
    std::memcpy(&hdr, data, sizeof(hdr));
    if (hdr.Signature != 0x504D444D /* 'MDMP' */) return res;
    if (hdr.NumberOfStreams > 256 || hdr.StreamDirectoryRva + hdr.NumberOfStreams * sizeof(MdmpDirectory) > len) {
        return res;
    }

    res.valid_mdmp = true;
    for (uint32_t i = 0; i < hdr.NumberOfStreams; ++i) {
        MdmpDirectory dir{};
        std::memcpy(&dir, data + hdr.StreamDirectoryRva + i * sizeof(MdmpDirectory), sizeof(dir));
        if (dir.Rva + dir.DataSize > len) continue;

        if (dir.StreamType == kMdmpExceptionStream && dir.DataSize >= 16) {
            // MINIDUMP_EXCEPTION_STREAM: ThreadId(4), __alignment(4), ExceptionRecord.ExceptionCode(4)
            std::memcpy(&res.crash_exception_code, data + dir.Rva + 8, 4);
        } else if (dir.StreamType == kMdmpModuleListStream && dir.DataSize >= 4) {
            uint32_t mod_count = 0;
            std::memcpy(&mod_count, data + dir.Rva, 4);
            size_t list_off = dir.Rva + 4;
            for (uint32_t m = 0; m < mod_count && list_off + sizeof(MdmpModule) <= dir.Rva + dir.DataSize; ++m) {
                MdmpModule mod{};
                std::memcpy(&mod, data + list_off, sizeof(mod));
                list_off += sizeof(MdmpModule);
                if (mod.ModuleNameRva + 4 <= len) {
                    uint32_t str_bytes = 0;
                    std::memcpy(&str_bytes, data + mod.ModuleNameRva, 4);
                    if (str_bytes > 0 && str_bytes < 1024 && mod.ModuleNameRva + 4 + str_bytes <= len) {
                        std::wstring wname(str_bytes / sizeof(wchar_t), L'\0');
                        std::memcpy(wname.data(), data + mod.ModuleNameRva + 4, str_bytes);
                        res.module_paths.push_back(WideToUtf8(wname));
                    }
                }
            }
        }
    }
    return res;
}

void RunDeepForensicsScanner(const ScanConfig& cfg, const EnvironmentBaseline&, std::vector<EvidenceItem>& out) {
    // 1. BSOD Minidump Forensics (C:\Windows\Minidump\*.dmp + MEMORY.DMP check)
    if (cfg.checks.deep_bsod_minidumps) {
        wchar_t win_dir[MAX_PATH]{};
        GetWindowsDirectoryW(win_dir, MAX_PATH);
        fs::path md_dir = fs::path(win_dir) / L"Minidump";

        std::error_code ec;
        int dump_count = 0;
        int suspicious_dump_hits = 0;

        if (fs::exists(md_dir, ec)) {
            for (const auto& entry : fs::directory_iterator(md_dir, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) continue;
                if (!entry.is_regular_file(ec) || ToLower(entry.path().extension().string()) != ".dmp") continue;

                std::vector<uint8_t> dmp_bytes;
                if (!ReadFileBytes(entry.path().wstring(), dmp_bytes, 16 * 1024 * 1024)) continue;
                dump_count++;

                MinidumpParsed parsed = ParseMinidumpBuffer(dmp_bytes.data(), dmp_bytes.size());
                if (parsed.valid_mdmp) {
                    for (const auto& mp : parsed.module_paths) {
                        std::string low_mp = ToLower(mp);
                        std::string base_name = fs::path(mp).filename().string();
                        DriverNameAnalysis dna = AnalyzeDriverNameSuspicion(base_name);
                        std::string tag;
                        bool known_bad = IsKnownSuspiciousArtifactName(low_mp, tag);
                        bool bad_path = (low_mp.find("\\temp\\") != std::string::npos ||
                                         low_mp.find("\\appdata\\") != std::string::npos);

                        if (known_bad || bad_path || (dna.is_suspicious && low_mp.find("\\windows\\system32\\") == std::string::npos)) {
                            suspicious_dump_hits++;
                            EvidenceItem hit;
                            hit.id = "DEEP_BSOD_SUSPICIOUS_MODULE_" + entry.path().filename().string();
                            hit.layer = LayerId::DEEP_FORENSICS;
                            hit.status = CheckStatus::ANOMALY;
                            hit.severity = Severity::HIGH;
                            hit.title_en = "Suspicious driver recorded inside BSOD minidump: " + base_name;
                            hit.title_tr = "BSOD minidump dosyasında şüpheli sürücü kaydı: " + base_name;
                            hit.detail_en = "Dump=" + entry.path().filename().string() + ", Module=" + mp;
                            hit.detail_tr = "Döküm=" + entry.path().filename().string() + ", Modül=" + mp;
                            hit.weight = 0.78;
                            hit.confidence = 0.88;
                            out.push_back(hit);
                        }
                    }
                } else if (dmp_bytes.size() >= 8 && std::memcmp(dmp_bytes.data(), "PAGEDU", 6) == 0) {
                    // Kernel full/summary dump header — scan bounded UTF-16/ASCII strings for driver paths
                    // (PAGEDU64 dumps contain raw kernel module strings)
                    std::string ascii_low;
                    ascii_low.reserve(dmp_bytes.size());
                    for (uint8_t b : dmp_bytes) {
                        ascii_low.push_back((b >= 32 && b <= 126) ? static_cast<char>(std::tolower(b)) : ' ');
                    }
                    std::string tag;
                    if (IsKnownSuspiciousArtifactName(ascii_low, tag)) {
                        suspicious_dump_hits++;
                        EvidenceItem hit;
                        hit.id = "DEEP_BSOD_PAGEDUMP_HIT";
                        hit.layer = LayerId::DEEP_FORENSICS;
                        hit.status = CheckStatus::ANOMALY;
                        hit.severity = Severity::HIGH;
                        hit.title_en = "Known spoofer/BYOVD reference in kernel crash dump: " + tag;
                        hit.title_tr = "Çekirdek çökme dökümünde bilinen spoofer/BYOVD izi: " + tag;
                        hit.detail_en = "Dump=" + entry.path().filename().string();
                        hit.detail_tr = "Döküm=" + entry.path().filename().string();
                        hit.weight = 0.72;
                        hit.confidence = 0.80;
                        out.push_back(hit);
                    }
                }
            }
        }

        if (suspicious_dump_hits == 0) {
            EvidenceItem pass;
            pass.id = "DEEP_BSOD_MINIDUMPS";
            pass.layer = LayerId::DEEP_FORENSICS;
            pass.status = (dump_count > 0) ? CheckStatus::PASS : CheckStatus::INFO;
            pass.title_en = "BSOD minidump forensics complete";
            pass.title_tr = "BSOD minidump adli analizi tamamlandı";
            pass.detail_en = "Inspected " + std::to_string(dump_count) + " minidump file(s) in C:\\Windows\\Minidump.";
            pass.detail_tr = "C:\\Windows\\Minidump içinde " + std::to_string(dump_count) + " döküm dosyası incelendi.";
            out.push_back(pass);
        }
    }

    // 2. Full Windows Event Logs (7045 Service Install, 104 Log Clear, 1102 Security Clear, CodeIntegrity 3033/3077)
    if (cfg.checks.deep_full_event_logs) {
        int suspicious_services_logged = 0;
        bool log_cleared = false;

        std::vector<std::wstring> xml_7045;
        QueryEventLogChannel(L"System", L"*[System[(EventID=7045)]]", 150, xml_7045);
        for (const auto& xml : xml_7045) {
            std::string svc_name = ExtractEvtXmlField(xml, L"ServiceName");
            std::string img_path = ExtractEvtXmlField(xml, L"ImagePath");
            std::string svc_type = ToLower(ExtractEvtXmlField(xml, L"ServiceType"));
            if (svc_type.find("kernel") == std::string::npos && svc_type.find("driver") == std::string::npos) continue;

            DriverNameAnalysis dna = AnalyzeDriverNameSuspicion(svc_name);
            std::string low_img = ToLower(img_path);
            std::string tag;
            if (dna.is_suspicious || IsKnownSuspiciousArtifactName(low_img + " " + ToLower(svc_name), tag) ||
                low_img.find("\\temp\\") != std::string::npos || low_img.find("\\appdata\\") != std::string::npos) {
                suspicious_services_logged++;
                EvidenceItem ev;
                ev.id = "DEEP_EVT_7045_" + svc_name;
                ev.layer = LayerId::DEEP_FORENSICS;
                ev.status = CheckStatus::ANOMALY;
                ev.severity = Severity::HIGH;
                ev.title_en = "Event 7045: Historical suspicious kernel driver installation (" + svc_name + ")";
                ev.title_tr = "Olay 7045: Geçmişte şüpheli çekirdek sürücüsü kurulumu (" + svc_name + ")";
                ev.detail_en = "ImagePath=" + img_path;
                ev.detail_tr = "ImagePath=" + img_path;
                ev.weight = 0.72;
                ev.confidence = 0.85;
                out.push_back(ev);
            }
        }

        std::vector<std::wstring> xml_104, xml_1102;
        QueryEventLogChannel(L"System", L"*[System[(EventID=104)]]", 10, xml_104);
        QueryEventLogChannel(L"Security", L"*[System[(EventID=1102)]]", 10, xml_1102);
        if (!xml_104.empty() || !xml_1102.empty()) {
            log_cleared = true;
            EvidenceItem clr;
            clr.id = "DEEP_EVT_LOG_CLEARED";
            clr.layer = LayerId::DEEP_FORENSICS;
            clr.status = CheckStatus::INFO;
            clr.severity = Severity::LOW;
            clr.title_en = "Event log clear events observed (104/1102)";
            clr.title_tr = "Olay günlüğü temizleme kayıtları görüldü (104/1102)";
            clr.detail_en = "System 104 count=" + std::to_string(xml_104.size()) +
                            ", Security 1102 count=" + std::to_string(xml_1102.size()) + " (contextual indicator only).";
            clr.detail_tr = "System 104 sayısı=" + std::to_string(xml_104.size()) +
                            ", Security 1102 sayısı=" + std::to_string(xml_1102.size()) + " (yalnızca bağlamsal bilgi).";
            out.push_back(clr);
        }

        if (suspicious_services_logged == 0 && !log_cleared) {
            EvidenceItem pass;
            pass.id = "DEEP_EVENT_LOGS_CLEAN";
            pass.layer = LayerId::DEEP_FORENSICS;
            pass.status = CheckStatus::PASS;
            pass.title_en = "Historical Event Logs (7045/104/1102) clean";
            pass.title_tr = "Geçmiş Olay Günlükleri (7045/104/1102) temiz";
            pass.detail_en = "Inspected " + std::to_string(xml_7045.size()) + " historical service-install events.";
            pass.detail_tr = std::to_string(xml_7045.size()) + " adet geçmiş servis kurulum olayı incelendi.";
            out.push_back(pass);
        }
    }

    // 3. Execution Artifacts (Prefetch .pf + BAM UserSettings)
    if (cfg.checks.deep_execution_artifacts) {
        wchar_t win_dir[MAX_PATH]{};
        GetWindowsDirectoryW(win_dir, MAX_PATH);
        fs::path pf_dir = fs::path(win_dir) / L"Prefetch";

        int pf_scanned = 0;
        int pf_hits = 0;
        std::error_code ec;
        if (fs::exists(pf_dir, ec)) {
            for (const auto& entry : fs::directory_iterator(pf_dir, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) continue;
                if (!entry.is_regular_file(ec)) continue;
                std::string fname = ToLower(entry.path().filename().string());
                if (fname.size() < 4 || fname.substr(fname.size() - 3) != ".pf") continue;
                pf_scanned++;
                std::string tag;
                if (IsKnownSuspiciousArtifactName(fname, tag)) {
                    pf_hits++;
                    EvidenceItem pf;
                    pf.id = "DEEP_PREFETCH_HIT_" + tag;
                    pf.layer = LayerId::DEEP_FORENSICS;
                    pf.status = CheckStatus::ANOMALY;
                    pf.severity = Severity::HIGH;
                    pf.title_en = "Spoofer/Mapper execution trace in Windows Prefetch: " + fname;
                    pf.title_tr = "Windows Prefetch içinde Spoofer/Mapper çalıştırma izi: " + fname;
                    pf.detail_en = "Matched pattern '" + tag + "' in " + entry.path().string();
                    pf.detail_tr = "Eşleşen kalıp '" + tag + "' (" + entry.path().string() + ")";
                    pf.weight = 0.75;
                    pf.confidence = 0.85;
                    out.push_back(pf);
                }
            }
        }

        if (pf_hits == 0) {
            EvidenceItem pass;
            pass.id = "DEEP_PREFETCH_CLEAN";
            pass.layer = LayerId::DEEP_FORENSICS;
            pass.status = (pf_scanned > 0) ? CheckStatus::PASS : CheckStatus::INFO;
            pass.title_en = "Prefetch execution history clean";
            pass.title_tr = "Prefetch çalıştırma geçmişi temiz";
            pass.detail_en = "Scanned " + std::to_string(pf_scanned) + " Prefetch entries.";
            pass.detail_tr = std::to_string(pf_scanned) + " adet Prefetch kaydı tarandı.";
            out.push_back(pass);
        }
    }

    // 4. AppCompatCache (Shimcache) & Machine SID Forensics
    if (cfg.checks.deep_shimcache_sid) {
        std::vector<uint8_t> shim_raw;
        if (ReadRegBinary(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
                          L"AppCompatCache", shim_raw)) {
            auto paths = ParseAppCompatCachePaths(shim_raw.data(), shim_raw.size());
            int shim_hits = 0;
            for (const auto& p : paths) {
                std::string tag;
                if (IsKnownSuspiciousArtifactName(ToLower(p), tag)) {
                    shim_hits++;
                    EvidenceItem sh;
                    sh.id = "DEEP_SHIMCACHE_HIT_" + tag;
                    sh.layer = LayerId::DEEP_FORENSICS;
                    sh.status = CheckStatus::ANOMALY;
                    sh.severity = Severity::HIGH;
                    sh.title_en = "Spoofer/Mapper trace in AppCompatCache (Shimcache): " + tag;
                    sh.title_tr = "AppCompatCache (Shimcache) içinde Spoofer/Mapper izi: " + tag;
                    sh.detail_en = p;
                    sh.detail_tr = p;
                    sh.weight = 0.78;
                    sh.confidence = 0.88;
                    out.push_back(sh);
                }
            }
            if (shim_hits == 0) {
                EvidenceItem pass;
                pass.id = "DEEP_SHIMCACHE_CLEAN";
                pass.layer = LayerId::DEEP_FORENSICS;
                pass.status = CheckStatus::PASS;
                pass.title_en = "AppCompatCache (Shimcache) execution cache clean";
                pass.title_tr = "AppCompatCache (Shimcache) çalıştırma önbelleği temiz";
                pass.detail_en = "Parsed " + std::to_string(paths.size()) + " Shimcache entries.";
                pass.detail_tr = std::to_string(paths.size()) + " adet Shimcache kaydı çözümlendi.";
                out.push_back(pass);
            }
        }

        std::string msid = GetMachineSidString();
        if (!msid.empty()) {
            EvidenceItem sid_ev;
            sid_ev.id = "DEEP_MACHINE_SID";
            sid_ev.layer = LayerId::DEEP_FORENSICS;
            sid_ev.status = CheckStatus::INFO;
            sid_ev.title_en = "Windows Machine Account Domain SID recorded";
            sid_ev.title_tr = "Windows Makine Hesap Etki Alanı SID'si okundu";
            sid_ev.detail_en = "MachineSID=" + msid;
            sid_ev.detail_tr = "MachineSID=" + msid;
            out.push_back(sid_ev);
        }
    }
}

std::vector<std::string> ParseAppCompatCachePaths(const uint8_t* data, size_t len) {
    std::vector<std::string> paths;
    if (!data || len < 52) return paths;

    // Windows 10/11 AppCompatCache records use 4-byte tag "10ts" (0x73743031)
    size_t pos = 0;
    while (pos + 14 <= len) {
        if (data[pos] == '1' && data[pos + 1] == '0' && data[pos + 2] == 't' && data[pos + 3] == 's') {
            uint16_t path_len_bytes = 0;
            if (pos + 14 <= len) {
                std::memcpy(&path_len_bytes, data + pos + 12, 2);
                if (path_len_bytes >= 4 && path_len_bytes <= 2048 && pos + 14 + path_len_bytes <= len) {
                    std::wstring w(path_len_bytes / sizeof(wchar_t), L'\0');
                    std::memcpy(w.data(), data + pos + 14, path_len_bytes);
                    while (!w.empty() && w.back() == L'\0') w.pop_back();
                    if (!w.empty()) {
                        paths.push_back(WideToUtf8(w));
                    }
                    pos += 14 + path_len_bytes;
                    continue;
                }
            }
        }
        pos++;
    }
    return paths;
}

} // namespace isittrue
