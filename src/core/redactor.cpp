#include "core/redactor.hpp"
#include <regex>

namespace isittrue {

namespace {

std::string MaskMiddle(const std::string& s, size_t keep_front = 4, size_t keep_back = 4) {
    if (s.empty()) return {};
    if (s.size() <= keep_front + keep_back) return std::string(s.size(), '*');
    return s.substr(0, keep_front) + std::string(4, '*') + s.substr(s.size() - keep_back);
}

void RedactDigest(MultiHashDigest& d) {
    if (!d.md5.empty())    d.md5    = MaskMiddle(d.md5, 4, 4);
    if (!d.sha1.empty())   d.sha1   = MaskMiddle(d.sha1, 4, 4);
    if (!d.sha256.empty()) d.sha256 = MaskMiddle(d.sha256, 6, 6);
    if (!d.sha512.empty()) d.sha512 = MaskMiddle(d.sha512, 6, 6);
}

} // namespace

std::string Redactor::RedactText(const std::string& input) {
    if (input.empty()) return {};
    std::string out = input;

    // 1. Mask Windows user profile paths: C:\Users\<name>\ -> C:\Users\<REDACTED>\ (case-insensitive)
    static const std::regex re_user(R"(([A-Za-z]:\\Users\\)([^\\/\s]+))", std::regex::icase);
    out = std::regex_replace(out, re_user, "$1<REDACTED>");

    // 2. Mask MAC addresses: AA:BB:CC:DD:EE:FF -> AA:BB:**:**:**:FF
    static const std::regex re_mac(R"(\b([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}):[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:([0-9A-Fa-f]{2})\b)");
    out = std::regex_replace(out, re_mac, "$1:**:**:**:$2");

    // 3. Mask UUIDs/GUIDs: 12345678-1234-1234-1234-1234567890AB -> 12345678-****-****-****-****90AB
    static const std::regex re_uuid(R"(\b([0-9A-Fa-f]{8})-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{8}([0-9A-Fa-f]{4})\b)");
    out = std::regex_replace(out, re_uuid, "$1-****-****-****-****$2");

    // 4. Mask Windows SIDs: S-1-5-21-...
    static const std::regex re_sid(R"(\b(S-1-5-21)-\d+-\d+-\d+(-\d+)?\b)");
    out = std::regex_replace(out, re_sid, "$1-****-****-****");

    // 5. Mask VolumeSerial=XXXX-XXXX or BirimSeriNo=XXXX-XXXX
    static const std::regex re_vol(R"(\b(VolumeSerial|BirimSeriNo|VBR Serial|VBR Seri)=([0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}|[0-9A-Fa-f]{8})\b)");
    out = std::regex_replace(out, re_vol, "$1=****-****");

    // 6. Mask BoardSN=... / SysSerial=... / NetworkAddress=...
    static const std::regex re_kv(R"(\b(BoardSN|SysSerial|BoardSerial|NetworkAddress)=([^\s,;\|]+))");
    out = std::regex_replace(out, re_kv, "$1=<REDACTED>");

    return out;
}

void Redactor::RedactReport(ScanReport& report, bool redact_hashes) {
    report.hostname = "[REDACTED-HOST]";

    for (auto& it : report.items) {
        it.detail_en = RedactText(it.detail_en);
        it.detail_tr = RedactText(it.detail_tr);
        if (!it.source_a.empty()) it.source_a = MaskMiddle(RedactText(it.source_a), 3, 3);
        if (!it.source_b.empty()) it.source_b = MaskMiddle(RedactText(it.source_b), 3, 3);
    }

    if (report.fingerprints.generated) {
        for (auto& c : report.fingerprints.components) {
            c.summary = RedactText(c.summary);
            c.canonical.clear();
            if (redact_hashes) {
                RedactDigest(c.hashes);
            }
        }
        if (redact_hashes) {
            RedactDigest(report.fingerprints.master_hardware);
            RedactDigest(report.fingerprints.master_full_system);
        }
    }
}

} // namespace isittrue
