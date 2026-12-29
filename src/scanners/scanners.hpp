#pragma once

#include "core/config.hpp"
#include "core/evidence.hpp"
#include <functional>
#include <string>
#include <vector>

namespace isittrue {

using ProgressCallback = std::function<void(int step_index, int total_steps, const std::string& status_msg)>;

void RunEfiScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunBiosAcpiScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunKernelScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunStorageScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunNetworkScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunTpmScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunPeripheralScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunTelemetryScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunDeepForensicsScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunMemoryHooksScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);
void RunCpuHypervisorScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out);

ScanReport ExecuteScan(const ScanConfig& cfg, ProgressCallback on_progress = nullptr);

} // namespace isittrue
