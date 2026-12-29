#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace isittrue {

struct SignatureInfo {
    bool file_exists = false;
    bool is_signed = false;
    bool trust_valid = false;
    bool is_microsoft = false;
    std::string signer_name;
    std::string issuer_name;
    std::string status_detail;
};

struct DriverNameAnalysis {
    bool is_suspicious = false;
    double suspicion_score = 0.0; // [0.0, 1.0]
    double entropy = 0.0;
    std::string reason_en;
    std::string reason_tr;
};

std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);
std::string ToLower(std::string s);
std::string ToUpper(std::string s);
std::string Trim(const std::string& s);
std::string NormalizeSerial(const std::string& s);
std::string HexEncode(const uint8_t* data, size_t len, bool upper = true);

double CalculateShannonEntropy(const uint8_t* data, size_t len);
double CalculateStringEntropy(const std::string& s);

bool IsBenignOemPlaceholder(const std::string& value);
bool IsSyntheticOrCorruptSerial(const std::string& value, std::string& reason_en, std::string& reason_tr);
bool IsValidUuidString(const std::string& uuid_str);

DriverNameAnalysis AnalyzeDriverNameSuspicion(const std::string& filename);

SignatureInfo VerifyFileSignature(const std::wstring& path);
bool EnablePrivilege(const wchar_t* privilege_name);
bool IsProcessElevated();

bool ReadRegString(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::string& out);
bool ReadRegDword(HKEY root, const wchar_t* subkey, const wchar_t* value_name, uint32_t& out);
bool ReadRegBinary(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::vector<uint8_t>& out);
bool ReadRegMultiString(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::vector<std::string>& out);
bool GetRegKeyLastWriteUnix(HKEY root, const wchar_t* subkey, uint64_t& out_unix);

std::string UnixToIso8601(uint64_t unix_sec);
std::string CurrentUtcIso8601();
uint64_t FileTimeToUnix(const FILETIME& ft);

std::string ResolveKernelPath(const std::string& nt_or_dos_path);
bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& out, size_t max_bytes = 64 * 1024 * 1024);

} // namespace isittrue
