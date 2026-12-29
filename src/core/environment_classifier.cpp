#include "core/environment_classifier.hpp"
#include "core/utils.hpp"
#include "ioctl_contract.h"

#include <windows.h>
#include <intrin.h>
#include <winternl.h>
#include <cstring>

namespace isittrue {

namespace {

typedef NTSTATUS(NTAPI* PFN_NtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

#ifndef SystemCodeIntegrityInformation
#define SystemCodeIntegrityInformation 103
#endif
#ifndef SystemKernelDebuggerInformation
#define SystemKernelDebuggerInformation 35
#endif

struct SYSTEM_CODEINTEGRITY_INFO_LOCAL {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

struct SYSTEM_KERNEL_DEBUGGER_INFO_LOCAL {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
};

} // namespace

EnvironmentBaseline ClassifyEnvironment() {
    EnvironmentBaseline base;
    base.is_elevated_admin = IsProcessElevated();

    ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer", base.system_manufacturer);
    ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName", base.system_product);

    std::string prod_name, display_ver, build_num;
    ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName", prod_name);
    ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion", display_ver);
    ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuildNumber", build_num);
    base.os_version = Trim(prod_name + " " + display_ver + " (Build " + build_num + ")");

    uint32_t install_dt = 0;
    if (ReadRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", install_dt)) {
        base.os_install_date_unix = install_dt;
    }

    // CPUID Hypervisor check
    int regs[4]{};
    __cpuid(regs, 1);
    const bool hv_bit = (regs[2] & (1 << 31)) != 0;
    std::string hv_vendor;
    if (hv_bit) {
        int hv_regs[4]{};
        __cpuid(hv_regs, 0x40000000);
        char vbuf[13]{};
        std::memcpy(vbuf + 0, &hv_regs[1], 4);
        std::memcpy(vbuf + 4, &hv_regs[2], 4);
        std::memcpy(vbuf + 8, &hv_regs[3], 4);
        hv_vendor = Trim(vbuf);
    }

    const std::string low_mfg = ToLower(base.system_manufacturer);
    const std::string low_prd = ToLower(base.system_product);
    const std::string low_hv = ToLower(hv_vendor);

    // Distinguish Hyper-V host (WSL2/VBS) vs actual Guest VM
    if (low_hv.find("vmware") != std::string::npos || low_mfg.find("vmware") != std::string::npos) {
        base.is_vm = true;
        base.vm_vendor = "VMware";
    } else if (low_hv.find("vbox") != std::string::npos || low_mfg.find("innotek") != std::string::npos ||
               low_prd.find("virtualbox") != std::string::npos) {
        base.is_vm = true;
        base.vm_vendor = "VirtualBox";
    } else if (low_hv.find("kvm") != std::string::npos || low_hv.find("tcgtcg") != std::string::npos ||
               low_mfg.find("qemu") != std::string::npos || low_prd.find("standard pc") != std::string::npos) {
        base.is_vm = true;
        base.vm_vendor = "QEMU/KVM";
    } else if (low_hv.find("xenvmm") != std::string::npos || low_mfg.find("xen") != std::string::npos) {
        base.is_vm = true;
        base.vm_vendor = "Xen";
    } else if (low_hv.find("microsoft hv") != std::string::npos) {
        if (low_prd.find("virtual machine") != std::string::npos) {
            base.is_vm = true;
            base.vm_vendor = "Hyper-V Guest";
        } else {
            base.hyperv_host_present = true;
        }
    }

    // Secure Boot state
    uint32_t sb = 0;
    if (ReadRegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled", sb)) {
        base.secure_boot_enabled = (sb == 1);
    }

    // VBS / HVCI
    uint32_t hvci = 0;
    if (ReadRegDword(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                     L"Enabled", hvci)) {
        base.vbs_hvci_enabled = (hvci == 1);
    }

    // Code Integrity / TestSigning / Kernel Debugger
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        auto pNtQuery = reinterpret_cast<PFN_NtQuerySystemInformation>(
            GetProcAddress(ntdll, "NtQuerySystemInformation"));
        if (pNtQuery) {
            SYSTEM_CODEINTEGRITY_INFO_LOCAL sci{};
            sci.Length = sizeof(sci);
            if (pNtQuery(SystemCodeIntegrityInformation, &sci, sizeof(sci), nullptr) == 0) {
                if (sci.CodeIntegrityOptions & 0x00000002) { // CODEINTEGRITY_OPTION_TESTSIGN
                    base.test_signing_enabled = true;
                }
                if (sci.CodeIntegrityOptions & 0x00001000) { // CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED
                    base.vbs_hvci_enabled = true;
                }
            }
            SYSTEM_KERNEL_DEBUGGER_INFO_LOCAL kdbg{};
            if (pNtQuery(SystemKernelDebuggerInformation, &kdbg, sizeof(kdbg), nullptr) == 0) {
                base.kernel_debugger_enabled = (kdbg.KernelDebuggerEnabled != 0);
            }
        }
    }

    // Check optional companion kernel driver
    HANDLE hDrv = CreateFileW(ISITTRUE_DRV_USER_PATH, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hDrv != INVALID_HANDLE_VALUE) {
        base.kernel_driver_loaded = true;
        CloseHandle(hDrv);
    }

    return base;
}

} // namespace isittrue
