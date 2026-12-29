#include "scanners/scanners.hpp"
#include "scanners/bios_acpi_scanner.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <intrin.h>
#include <algorithm>
#include <cstring>
#include <sstream>
#include <vector>

namespace isittrue {

void RunCpuHypervisorScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    if (!cfg.checks.cpu_hypervisor_timing) return;

    // 1. CPUID(1).EAX vs SMBIOS Type 4 Processor ID + Brand String vs Registry
    int regs[4]{};
    __cpuid(regs, 1);
    uint32_t cpu_sig = static_cast<uint32_t>(regs[0]);

    char brand[49]{};
    int max_ext[4]{};
    __cpuid(max_ext, static_cast<int>(0x80000000));
    if (static_cast<uint32_t>(max_ext[0]) >= 0x80000004) {
        for (int i = 0; i < 3; ++i) {
            int b[4]{};
            __cpuid(b, static_cast<int>(0x80000002 + i));
            std::memcpy(brand + i * 16, b, 16);
        }
    }
    std::string cpuid_brand = Trim(brand);
    std::string reg_brand;
    ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                  L"ProcessorNameString", reg_brand);
    reg_brand = Trim(reg_brand);

    SmbiosParsed sm = ReadLocalSmbios();
    bool cpu_mismatch = false;
    std::string mis_detail;

    if (sm.processor_id_raw != 0) {
        uint32_t smbios_eax = static_cast<uint32_t>(sm.processor_id_raw & 0xFFFFFFFFULL);
        if (smbios_eax != cpu_sig) {
            cpu_mismatch = true;
            char buf[128];
            std::snprintf(buf, sizeof(buf), "CPUID(1).EAX=0x%08X != SMBIOS Type4 ProcessorId.Low=0x%08X",
                          cpu_sig, smbios_eax);
            mis_detail = buf;
        }
    }
    if (!cpuid_brand.empty() && !reg_brand.empty() &&
        ToLower(cpuid_brand) != ToLower(reg_brand)) {
        cpu_mismatch = true;
        if (!mis_detail.empty()) mis_detail += "; ";
        mis_detail += "CPUID('" + cpuid_brand + "') != Registry('" + reg_brand + "')";
    }

    EvidenceItem cpu_ev;
    cpu_ev.id = "CPU_SMBIOS_REG_MATCH";
    cpu_ev.layer = LayerId::BIOS;
    if (cpu_mismatch) {
        cpu_ev.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::ANOMALY;
        cpu_ev.severity = Severity::HIGH;
        cpu_ev.title_en = "CPU signature / brand diverges from SMBIOS Type 4 or Registry";
        cpu_ev.title_tr = "CPU imzası / adı SMBIOS Tip 4 veya Kayıt Defteri ile uyuşmuyor";
        cpu_ev.detail_en = mis_detail;
        cpu_ev.detail_tr = mis_detail;
        cpu_ev.weight = 0.78;
        cpu_ev.confidence = 0.90;
        if (base.is_vm) {
            cpu_ev.suppression_reason_en = "Virtual machine environment.";
            cpu_ev.suppression_reason_tr = "Sanal makine ortamı.";
        }
    } else {
        cpu_ev.status = CheckStatus::PASS;
        cpu_ev.title_en = "CPUID signature & brand match SMBIOS Type 4 and Registry";
        cpu_ev.title_tr = "CPUID imzası ve modeli SMBIOS Tip 4 ve Kayıt Defteri ile uyumlu";
        cpu_ev.detail_en = cpuid_brand;
        cpu_ev.detail_tr = cpuid_brand;
    }
    out.push_back(cpu_ev);

    // 2. RDTSC / CPUID Hypervisor Timing Side-Channel (only on non-VM, non-Hyper-V physical hosts)
    std::vector<uint64_t> deltas;
    deltas.reserve(64);
    for (int i = 0; i < 72; ++i) {
        unsigned int aux = 0;
        int dummy[4]{};
        uint64_t t0 = __rdtscp(&aux);
        __cpuid(dummy, 0);
        uint64_t t1 = __rdtscp(&aux);
        if (i >= 8 && t1 >= t0) {
            deltas.push_back(t1 - t0);
        }
    }
    std::sort(deltas.begin(), deltas.end());
    uint64_t median_cycles = deltas.empty() ? 0 : deltas[deltas.size() / 2];

    EvidenceItem tim;
    tim.id = "CPU_RDTSC_CPUID_TIMING";
    tim.layer = LayerId::KERNEL;
    if (base.is_vm || base.hyperv_host_present) {
        tim.status = CheckStatus::SUPPRESSED;
        tim.title_en = "RDTSC/CPUID hypervisor timing suppressed (Hyper-V/VBS/VM active)";
        tim.title_tr = "RDTSC/CPUID hipervizör zamanlaması bastırıldı (Hyper-V/VBS/VM aktif)";
        tim.detail_en = "Median CPUID cycles=" + std::to_string(median_cycles);
        tim.detail_tr = "Medyan CPUID döngüsü=" + std::to_string(median_cycles);
        tim.suppression_reason_en = base.is_vm ? ("Guest VM (" + base.vm_vendor + ")") : "Legitimate Windows Hyper-V/VBS host.";
        tim.suppression_reason_tr = base.is_vm ? ("Sanal makine (" + base.vm_vendor + ")") : "Meşru Windows Hyper-V/VBS ana bilgisayarı.";
    } else if (median_cycles > 2500) {
        tim.status = CheckStatus::ANOMALY;
        tim.severity = Severity::MEDIUM;
        tim.title_en = "Elevated CPUID execution latency without Hyper-V/VM baseline";
        tim.title_tr = "Hyper-V/VM olmadan yüksek CPUID yürütme gecikmesi";
        tim.detail_en = "Median CPUID=" + std::to_string(median_cycles) + " cycles (threshold > 2500; possible stealth hypervisor intercept).";
        tim.detail_tr = "Medyan CPUID=" + std::to_string(median_cycles) + " döngü (eşik > 2500; gizli hipervizör müdahalesi olabilir).";
        tim.weight = 0.55;
        tim.confidence = 0.72;
    } else {
        tim.status = CheckStatus::PASS;
        tim.title_en = "CPUID execution timing consistent with bare-metal execution";
        tim.title_tr = "CPUID yürütme zamanlaması fiziksel donanım ile tutarlı";
        tim.detail_en = "Median CPUID=" + std::to_string(median_cycles) + " cycles.";
        tim.detail_tr = "Medyan CPUID=" + std::to_string(median_cycles) + " döngü.";
    }
    out.push_back(tim);
}

} // namespace isittrue
