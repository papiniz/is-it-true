#pragma once

#include "core/i18n.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace isittrue {

struct MultiHashDigest {
    std::string md5;
    std::string sha1;
    std::string sha256;
    std::string sha512;
};

struct ComponentFingerprint {
    std::string id;         // e.g. "BIOS_SMBIOS", "CPU", "STORAGE"
    std::string name_en;
    std::string name_tr;
    std::string summary;    // human-readable canonical summary
    std::string canonical;  // deterministic serialized input hashed
    MultiHashDigest hashes;
};

struct FingerprintDiffEntry {
    std::string id;
    std::string name_en;
    std::string name_tr;
    std::string status;     // "MATCH", "CHANGED", "ADDED", "MISSING"
    std::string old_sha256;
    std::string new_sha256;
};

struct SystemFingerprintReport {
    bool generated = false;
    MultiHashDigest master_hardware;    // One Fingerprint: Hardware-Only (OS-reinstall invariant)
    MultiHashDigest master_full_system; // One Fingerprint: Hardware + OS Identity
    std::vector<ComponentFingerprint> components;

    bool has_baseline_diff = false;
    std::string baseline_source_path;
    std::vector<FingerprintDiffEntry> diffs;
};

class FingerprintEngine {
public:
    static MultiHashDigest ComputeMultiHash(const uint8_t* data, size_t len);
    static MultiHashDigest ComputeMultiHashString(const std::string& input);

    static SystemFingerprintReport CollectAll();

    static bool SaveBaselineJson(const SystemFingerprintReport& fp, const std::string& path);
    static bool CompareWithBaselineJson(
        SystemFingerprintReport& current,
        const std::string& baseline_path,
        std::string& error_msg);
};

std::string GetMachineSidString();

} // namespace isittrue
