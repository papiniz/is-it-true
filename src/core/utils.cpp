#include "core/utils.hpp"

#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <mscat.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace isittrue {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), size, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int size = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring out(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), size);
    return out;
}

std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string ToUpper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return s;
}

std::string Trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && (std::isspace(static_cast<unsigned char>(s[start])) || s[start] == '\0')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (std::isspace(static_cast<unsigned char>(s[end - 1])) || s[end - 1] == '\0')) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string NormalizeSerial(const std::string& s) {
    std::string t = Trim(s);
    std::string out;
    out.reserve(t.size());
    for (unsigned char c : t) {
        if (c == '-' || c == '_' || c == ' ' || c == '.') continue;
        out.push_back(static_cast<char>(std::toupper(c)));
    }
    return out;
}

std::string HexEncode(const uint8_t* data, size_t len, bool upper) {
    static const char* kHexUpper = "0123456789ABCDEF";
    static const char* kHexLower = "0123456789abcdef";
    const char* table = upper ? kHexUpper : kHexLower;
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(table[(data[i] >> 4) & 0x0F]);
        out.push_back(table[data[i] & 0x0F]);
    }
    return out;
}

double CalculateShannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    std::array<size_t, 256> counts{};
    for (size_t i = 0; i < len; ++i) {
        counts[data[i]]++;
    }
    double entropy = 0.0;
    const double inv = 1.0 / static_cast<double>(len);
    for (size_t c : counts) {
        if (c == 0) continue;
        double p = static_cast<double>(c) * inv;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

double CalculateStringEntropy(const std::string& s) {
    return CalculateShannonEntropy(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

bool IsBenignOemPlaceholder(const std::string& value) {
    const std::string low = ToLower(Trim(value));
    if (low.empty()) return true;
    static const char* kPlaceholders[] = {
        "to be filled by o.e.m.",
        "to be filled by oem",
        "default string",
        "system serial number",
        "system product name",
        "system manufacturer",
        "chassis serial number",
        "not specified",
        "not applicable",
        "none",
        "n/a",
        "oem",
        "unknown",
        "0123456789",
        "123456789",
        "mb-1234567890",
        "invalid",
        "ffffffff",
        "00000000"
    };
    for (const char* p : kPlaceholders) {
        if (low == p) return true;
    }
    return false;
}

bool IsSyntheticOrCorruptSerial(const std::string& value, std::string& reason_en, std::string& reason_tr) {
    const std::string t = Trim(value);
    if (t.empty() || IsBenignOemPlaceholder(t)) {
        return false;
    }

    // Non-printable ASCII characters inside SMBIOS/Storage serials indicate memory patching errors
    for (unsigned char c : t) {
        if (c < 0x20 || c > 0x7E) {
            reason_en = "Contains non-printable or corrupted characters";
            reason_tr = "Yazdırılamayan veya bozuk karakterler içeriyor";
            return true;
        }
    }

    // All identical characters (e.g. "XXXXXXXXXX" or "000000000000")
    bool all_same = std::all_of(t.begin(), t.end(), [&](char ch) { return ch == t[0]; });
    if (all_same && t.size() >= 6) {
        reason_en = "Degenerate repeating character serial";
        reason_tr = "Tekrar eden tek karakterli yapay seri numarası";
        return true;
    }

    return false;
}

bool IsValidUuidString(const std::string& uuid_str) {
    std::string s = Trim(uuid_str);
    if (s.size() == 38 && s.front() == '{' && s.back() == '}') {
        s = s.substr(1, 36);
    }
    if (s.size() != 36) return false;
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else if (!std::isxdigit(static_cast<unsigned char>(s[i]))) {
            return false;
        }
    }
    return true;
}

DriverNameAnalysis AnalyzeDriverNameSuspicion(const std::string& filename) {
    DriverNameAnalysis res;
    std::string low = ToLower(Trim(filename));
    // Extract basename
    size_t slash = low.find_last_of("\\/");
    if (slash != std::string::npos) low = low.substr(slash + 1);
    if (low.size() > 4 && low.substr(low.size() - 4) == ".sys") {
        low.resize(low.size() - 4);
    }
    if (low.empty()) return res;

    // Known legitimate abbreviated inbox/OEM/anti-cheat driver names
    static const char* kAllowlist[] = {
        "ntoskrnl", "hal", "kdcom", "clfs", "tm", "pshed", "bootvid", "cng", "ksecdd", "ksecpkg",
        "pcw", "msrpc", "werkernel", "acpi", "acpiex", "wdf01000", "wdfldr", "pci", "msisadrv",
        "vdrvroot", "volmgr", "volmgrx", "mountmgr", "partmgr", "disk", "storport", "stornvme",
        "storahci", "ehstorclass", "fltmgr", "fileinfo", "wof", "ntfs", "refs", "exfat", "fastfat",
        "ndis", "tcpip", "fwpkclnt", "wfplwfs", "netbt", "nsiproxy", "tdx", "afd", "http",
        "nvlddmkm", "amdkmdag", "igdkmd64", "igdkmdn64", "dxgkrnl", "dxgmms2",
        "kbdclass", "mouclass", "i8042prt", "hidclass", "hidparse", "usbhub3", "usbxhci",
        "rt640x64", "rtwlane", "e1d68x64", "e1r68x64", "e2f68", "Netwtw10", "netwtw12", "netwtw14",
        "wdfilter", "wdboot", "wdnisdrv", "mssecflt", "vmbus", "vmbkmcl", "hvservice", "hvsocket",
        "vgk", "vgc", "bedaisy", "easyanticheat", "easyanticheat_eos", "ace-base", "xhunter1"
    };
    for (const char* ok : kAllowlist) {
        if (low == ToLower(ok)) return res;
    }

    // Strip common trailing architecture/OS tokens for morphological inspection
    std::string stem = low;
    for (const char* suffix : {"_win10", "_win11", "win10", "win11", "_x64", "x64", "amd64", "_64", "64", "_32"}) {
        size_t slen = std::strlen(suffix);
        if (stem.size() > slen + 3 && stem.compare(stem.size() - slen, slen, suffix) == 0) {
            stem.resize(stem.size() - slen);
        }
    }

    res.entropy = CalculateStringEntropy(stem);

    int digits = 0;
    int vowels = 0;
    int consonants = 0;
    int max_consonant_run = 0;
    int cur_consonant_run = 0;
    int digit_letter_transitions = 0;
    bool prev_is_digit = false;
    bool has_prev = false;
    bool all_hex = true;

    for (unsigned char c : stem) {
        bool is_d = std::isdigit(c) != 0;
        bool is_a = std::isalpha(c) != 0;
        if (!std::isxdigit(c)) all_hex = false;

        if (is_d) {
            digits++;
            cur_consonant_run = 0;
        } else if (is_a) {
            if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' || c == 'y') {
                vowels++;
                cur_consonant_run = 0;
            } else {
                consonants++;
                cur_consonant_run++;
                if (cur_consonant_run > max_consonant_run) {
                    max_consonant_run = cur_consonant_run;
                }
            }
        } else {
            cur_consonant_run = 0;
        }

        if (has_prev && (is_d != prev_is_digit) && (is_d || is_a)) {
            digit_letter_transitions++;
        }
        if (is_d || is_a) {
            prev_is_digit = is_d;
            has_prev = true;
        }
    }

    double score = 0.0;
    std::vector<std::string> reasons_en;
    std::vector<std::string> reasons_tr;

    // Pure hex string >= 8 chars (e.g., "a8f4c91b.sys")
    if (all_hex && stem.size() >= 8 && digits >= 2 && (vowels + consonants) >= 2) {
        score += 0.65;
        reasons_en.push_back("hex-like random stem");
        reasons_tr.push_back("rastgele hex benzeri isim");
    }

    // Interleaved letters and digits (e.g. "k9x4m2p")
    if (digit_letter_transitions >= 3 && stem.size() >= 6) {
        score += 0.50;
        reasons_en.push_back("interleaved random alphanumeric pattern");
        reasons_tr.push_back("karışık rastgele harf-rakam dizilimi");
    }

    // No vowels in >= 6 char stem or extreme consonant cluster
    if (stem.size() >= 6 && vowels == 0 && consonants >= 4) {
        score += 0.45;
        reasons_en.push_back("no vowels in stem");
        reasons_tr.push_back("isim gövdesinde sesli harf yok");
    } else if (max_consonant_run >= 6 && stem.size() >= 7) {
        score += 0.35;
        reasons_en.push_back("long consonant cluster");
        reasons_tr.push_back("uzun ünsüz harf kümesi");
    }

    // High Shannon entropy for short/medium name
    if (stem.size() >= 8 && res.entropy >= 3.25) {
        score += 0.25;
        reasons_en.push_back("elevated name entropy");
        reasons_tr.push_back("yüksek isim entropisi");
    }

    res.suspicion_score = std::min(1.0, score);
    res.is_suspicious = (res.suspicion_score >= 0.55);

    for (size_t i = 0; i < reasons_en.size(); ++i) {
        if (i > 0) {
            res.reason_en += ", ";
            res.reason_tr += ", ";
        }
        res.reason_en += reasons_en[i];
        res.reason_tr += reasons_tr[i];
    }
    return res;
}

SignatureInfo VerifyFileSignature(const std::wstring& path) {
    SignatureInfo info;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        info.file_exists = false;
        info.status_detail = "File not found";
        return info;
    }
    info.file_exists = true;

    WINTRUST_FILE_INFO file_data{};
    file_data.cbStruct = sizeof(WINTRUST_FILE_INFO);
    file_data.pcwszFilePath = path.c_str();

    WINTRUST_DATA wt{};
    wt.cbStruct = sizeof(WINTRUST_DATA);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.pFile = &file_data;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;
    wt.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy, &wt);

    if (status == ERROR_SUCCESS) {
        info.is_signed = true;
        info.trust_valid = true;
        info.status_detail = "Valid signature";
    } else if (status == TRUST_E_NOSIGNATURE) {
        // Fallback: check Windows System Catalogs under DRIVER_ACTION_VERIFY (SHA256 then SHA1)
        static const GUID kDriverActionVerify = {0xF750E6C3, 0x38EE, 0x11D1, {0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}};
        bool cat_verified = false;
        HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            for (const wchar_t* hash_alg : {BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM}) {
                if (cat_verified) break;
                HCATADMIN hCatAdmin = nullptr;
                if (!CryptCATAdminAcquireContext2(&hCatAdmin, &kDriverActionVerify, hash_alg, nullptr, 0)) {
                    continue;
                }
                SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
                DWORD hash_len = 64;
                BYTE hash_buf[64]{};
                if (CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hash_len, hash_buf, 0)) {
                    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash_buf, hash_len, 0, nullptr);
                    if (hCatInfo) {
                        CATALOG_INFO cat_info{};
                        cat_info.cbStruct = sizeof(cat_info);
                        if (CryptCATCatalogInfoFromContext(hCatInfo, &cat_info, 0)) {
                            WINTRUST_CATALOG_INFO wci{};
                            wci.cbStruct = sizeof(wci);
                            wci.pcwszCatalogFilePath = cat_info.wszCatalogFile;
                            wci.pcwszMemberFilePath = path.c_str();
                            wci.pbCalculatedFileHash = hash_buf;
                            wci.cbCalculatedFileHash = hash_len;

                            WINTRUST_DATA cat_wt{};
                            cat_wt.cbStruct = sizeof(cat_wt);
                            cat_wt.dwUIChoice = WTD_UI_NONE;
                            cat_wt.fdwRevocationChecks = WTD_REVOKE_NONE;
                            cat_wt.dwUnionChoice = WTD_CHOICE_CATALOG;
                            cat_wt.pCatalog = &wci;
                            cat_wt.dwStateAction = WTD_STATEACTION_VERIFY;
                            cat_wt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

                            if (WinVerifyTrust(nullptr, &policy, &cat_wt) == ERROR_SUCCESS) {
                                cat_verified = true;
                                info.is_signed = true;
                                info.trust_valid = true;
                                info.is_microsoft = true;
                                info.signer_name = "Microsoft Windows (Catalog)";
                                info.status_detail = "Valid catalog signature";
                            }
                            cat_wt.dwStateAction = WTD_STATEACTION_CLOSE;
                            WinVerifyTrust(nullptr, &policy, &cat_wt);
                        }
                        CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                    }
                }
                CryptCATAdminReleaseContext(hCatAdmin, 0);
            }
            CloseHandle(hFile);
        }
        if (!cat_verified) {
            info.is_signed = false;
            info.trust_valid = false;
            info.status_detail = "Unsigned";
        }
    } else {
        info.is_signed = true;
        info.trust_valid = false;
        char buf[64];
        std::snprintf(buf, sizeof(buf), "Untrusted/Invalid (0x%08lX)", static_cast<unsigned long>(status));
        info.status_detail = buf;
    }

    // Extract signer info from CryptQueryObject if present
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD enc = 0, content_type = 0, fmt_type = 0;
    if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
                         CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                         CERT_QUERY_FORMAT_FLAG_BINARY,
                         0, &enc, &content_type, &fmt_type, &hStore, &hMsg, nullptr)) {
        info.is_signed = true;
        DWORD signer_size = 0;
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_size) && signer_size > 0) {
            std::vector<uint8_t> buf(signer_size);
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &signer_size)) {
                auto* si = reinterpret_cast<PCMSG_SIGNER_INFO>(buf.data());
                CERT_INFO ci{};
                ci.Issuer = si->Issuer;
                ci.SerialNumber = si->SerialNumber;
                PCCERT_CONTEXT cert = CertFindCertificateInStore(
                    hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                if (cert) {
                    wchar_t name_buf[256]{};
                    if (CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name_buf, 256) > 1) {
                        info.signer_name = WideToUtf8(name_buf);
                    }
                    if (CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nullptr, name_buf, 256) > 1) {
                        info.issuer_name = WideToUtf8(name_buf);
                    }
                    std::string low_signer = ToLower(info.signer_name);
                    if (low_signer.find("microsoft") != std::string::npos) {
                        info.is_microsoft = true;
                    }
                    CertFreeCertificateContext(cert);
                }
            }
        }
        if (hMsg) CryptMsgClose(hMsg);
        if (hStore) CertCloseStore(hStore, 0);
    }

    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &wt);
    return info;
}

bool EnablePrivilege(const wchar_t* privilege_name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_PRIVILEGES tp{};
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, privilege_name, &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE
             && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

bool IsProcessElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elev{};
    DWORD ret_len = 0;
    bool elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &ret_len)) {
        elevated = (elev.TokenIsElevated != 0);
    }
    CloseHandle(token);
    return elevated;
}

bool ReadRegString(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::string& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(hKey, value_name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || bytes == 0) {
        RegCloseKey(hKey);
        return false;
    }
    std::wstring wbuf(bytes / sizeof(wchar_t), L'\0');
    bool ok = (RegQueryValueExW(hKey, value_name, nullptr, &type,
                                reinterpret_cast<LPBYTE>(wbuf.data()), &bytes) == ERROR_SUCCESS);
    RegCloseKey(hKey);
    if (!ok) return false;
    while (!wbuf.empty() && wbuf.back() == L'\0') wbuf.pop_back();
    out = WideToUtf8(wbuf);
    return true;
}

bool ReadRegDword(HKEY root, const wchar_t* subkey, const wchar_t* value_name, uint32_t& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD val = 0;
    DWORD bytes = sizeof(val);
    bool ok = (RegQueryValueExW(hKey, value_name, nullptr, &type,
                                reinterpret_cast<LPBYTE>(&val), &bytes) == ERROR_SUCCESS &&
               type == REG_DWORD);
    RegCloseKey(hKey);
    if (ok) out = val;
    return ok;
}

bool ReadRegBinary(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::vector<uint8_t>& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(hKey, value_name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS || bytes == 0) {
        RegCloseKey(hKey);
        return false;
    }
    out.resize(bytes);
    bool ok = (RegQueryValueExW(hKey, value_name, nullptr, &type, out.data(), &bytes) == ERROR_SUCCESS);
    RegCloseKey(hKey);
    if (ok) out.resize(bytes);
    return ok;
}

bool ReadRegMultiString(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::vector<std::string>& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(hKey, value_name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
        (type != REG_MULTI_SZ && type != REG_SZ) || bytes == 0) {
        RegCloseKey(hKey);
        return false;
    }
    std::wstring wbuf(bytes / sizeof(wchar_t), L'\0');
    bool ok = (RegQueryValueExW(hKey, value_name, nullptr, &type,
                                reinterpret_cast<LPBYTE>(wbuf.data()), &bytes) == ERROR_SUCCESS);
    RegCloseKey(hKey);
    if (!ok) return false;
    out.clear();
    if (type == REG_SZ) {
        while (!wbuf.empty() && wbuf.back() == L'\0') wbuf.pop_back();
        if (!wbuf.empty()) out.push_back(WideToUtf8(wbuf));
        return true;
    }
    size_t i = 0;
    while (i < wbuf.size()) {
        size_t j = i;
        while (j < wbuf.size() && wbuf[j] != L'\0') ++j;
        if (j > i) {
            out.push_back(WideToUtf8(wbuf.substr(i, j - i)));
        }
        i = j + 1;
        if (i < wbuf.size() && wbuf[i] == L'\0') break;
    }
    return true;
}

uint64_t FileTimeToUnix(const FILETIME& ft) {
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    const uint64_t kEpochDiff = 116444736000000000ULL;
    if (ui.QuadPart < kEpochDiff) return 0;
    return (ui.QuadPart - kEpochDiff) / 10000000ULL;
}

bool GetRegKeyLastWriteUnix(HKEY root, const wchar_t* subkey, uint64_t& out_unix) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    FILETIME ft{};
    bool ok = (RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, nullptr, nullptr,
                                nullptr, nullptr, nullptr, nullptr, nullptr, &ft) == ERROR_SUCCESS);
    RegCloseKey(hKey);
    if (!ok) return false;
    out_unix = FileTimeToUnix(ft);
    return true;
}

std::string UnixToIso8601(uint64_t unix_sec) {
    if (unix_sec == 0) return "1970-01-01T00:00:00Z";
    std::time_t t = static_cast<std::time_t>(unix_sec);
    std::tm tm_utc{};
    gmtime_s(&tm_utc, &t);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return buf;
}

std::string CurrentUtcIso8601() {
    std::time_t now = std::time(nullptr);
    return UnixToIso8601(static_cast<uint64_t>(now));
}

std::string ResolveKernelPath(const std::string& nt_or_dos_path) {
    std::string p = Trim(nt_or_dos_path);
    if (p.empty()) return p;

    wchar_t win_dir[MAX_PATH]{};
    GetWindowsDirectoryW(win_dir, MAX_PATH);
    std::string win = WideToUtf8(win_dir);

    std::string low = ToLower(p);
    if (low.rfind("\\systemroot\\", 0) == 0) {
        return win + "\\" + p.substr(12);
    }
    if (low.rfind("system32\\", 0) == 0) {
        return win + "\\" + p;
    }
    if (low.rfind("\\??\\", 0) == 0) {
        return p.substr(4);
    }
    if (low.find(':') == std::string::npos && low.find('\\') == std::string::npos) {
        return win + "\\System32\\drivers\\" + p;
    }
    return p;
}

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& out, size_t max_bytes) {
    std::ifstream f(std::filesystem::path(path), std::ios::binary | std::ios::ate);
    if (!f.is_open()) return false;
    auto sz = f.tellg();
    if (sz <= 0) return false;
    size_t to_read = std::min(static_cast<size_t>(sz), max_bytes);
    out.resize(to_read);
    f.seekg(0, std::ios::beg);
    f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(to_read));
    return f.good() || f.eof();
}

} // namespace isittrue
