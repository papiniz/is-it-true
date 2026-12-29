<p align="center">
  <img src="Assets/logo.png" alt="Is It True? Logo" width="128" />
</p>

<h1 align="center">Is It True? (<code>is-it-true</code>)</h1>

<p align="center">
  <strong>Multi-Layer, Low-False-Positive HWID Spoofer &amp; Forensic Integrity Detector for Windows</strong><br/>
  Dear ImGui (DirectX 11) Desktop UI &bull; Full CLI &bull; Bilingual (EN / TR) &bull; Optional Read-Only WDK Kernel Driver
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6.svg" alt="Windows x64">
  <img src="https://img.shields.io/badge/C%2B%2B-20-00599C.svg" alt="C++20">
  <img src="https://img.shields.io/badge/UI-Dear%20ImGui%20DX11-4F6DF5.svg" alt="Dear ImGui DX11">
</p>

---

## Philosophy: Why Not Just Check 2 Serials?

Most naive HWID checkers inspect one or two SMBIOS or registry strings and immediately label a PC as "spoofed" — causing massive false positives on consumer motherboards with `"To be filled by O.E.M."`, virtual machines, Wi-Fi MAC randomization, or Hyper-V/WSL2 hosts.

**Is It True?** takes a **forensic, multi-layer convergence approach**:

1. **Environment Baseline Normalization (`EnvironmentClassifier`)**: Distinguishes physical machines, Hyper-V/VBS/WSL2 hosts, Guest VMs (VMware, VirtualBox, QEMU, Hyper-V), dual-boot setups, and OEM placeholder strings *before* scoring.
2. **Cross-Source Verification**: Compares hardware identities across independent layers (e.g., Raw `RSMB` firmware table vs Registry vs WMI; `IOCTL_STORAGE_QUERY_PROPERTY` vs Raw NVMe Identify vs WMI; NDIS Permanent MAC vs Active MAC).
3. **Weighted Anomaly Ratio & Convergence Scoring**:
   - Individual layer anomaly ratio via Noisy-OR probability combination:
     `S_L = 1 - Π (1 - weight_i * confidence_i * env_multiplier_i)`
   - **Convergence Guard**: An isolated single-layer quirk is damped and capped below `36%` (`LOW ANOMALY`) rather than declaring `SPOOFED`. Only when **multiple independent hardware/OS layers converge** (or an indisputable kernel hook / unbacked module is found) does the verdict escalate to `SUSPICIOUS` or `HIGH CONFIDENCE SPOOFED`.
4. **Transparent Coverage Reporting**: When optional capabilities (such as the read-only companion kernel driver) are not loaded, they are marked `SKIPPED` and reflected in `Coverage %` rather than treated as errors or false positives.

---

## Scan Presets & Fully Modular Checks

Every check in **Is It True?** can be toggled individually in both the **Dear ImGui UI** and the **CLI**:

| Preset | Scope | Typical Speed |
| :--- | :--- | :--- |
| **Medium** | Core identity cross-checks: Raw SMBIOS vs WMI/Reg, serial entropy, Code Integrity (DSE/TestSign), random-named drivers, NTDLL/Win32 API inline hooks, Disk IOCTL vs WMI, Volume Serial, NIC Permanent vs Active MAC, GUID timestamp correlation, Multi-Hash Fingerprints. | Fast (~1–2s) |
| **Full** | Everything in Medium **plus** UEFI NVRAM (`BootOrder`, `SetupMode`), EFI System Partition `.efi` signature scan, TCG2 Measured Boot logs, ACPI table checksums, CPUID/SMBIOS Type 4 & RDTSC hypervisor timing, ETW/AMSI & WMI provider integrity, `SystemBigPoolInformation` & CodeIntegrity logs, Raw NTFS `$Boot` & NVMe SMART Power-On Hours, IPv6 `Dhcpv6DUID` & ARP/DHCP checks, TPM 2.0 PCR0 & EK cert, GPU DXGI/PCI, Monitor EDID, USBSTOR history. | Standard (~3–6s) |
| **Deep** | Everything in Full **plus** **BSOD Minidump forensics** (`C:\Windows\Minidump\*.dmp`), full historical Windows Event Logs (`7045`, `104`, `1102`), Prefetch & **AppCompatCache (Shimcache)** execution traces, Machine SID, **NTFS USN Journal (`$UsnJrnl`)** deleted driver traces, and deep section-by-section PE entropy/string inspection of ESP `.efi` binaries. | Thorough (longer) |
| **Custom** | Toggle any individual check on or off in the UI or via `--enable` / `--disable`. | Custom |

### Suspicious & Random-Named Kernel Driver Detection
Inspects loaded kernel modules, registered kernel driver services, `\Driver` objects, and historical `7045` / BSOD minidump entries for:
- High-entropy or vowel-less random stems (e.g., `xk9m2qpt.sys`, `a8f4c91b.sys`),
- Staging paths in `\Temp\`, `\AppData\`, `\Users\`, `\ProgramData\`,
- Unbacked in-memory drivers (no file on disk) or untrusted signatures outside `System32\drivers`,
- Known BYOVD / mapper drivers (`iqvw64e.sys`, `gdrv.sys`, `RTCore64.sys`, `ene.sys`, `WinRing0x64.sys`, etc.),
- **False-positive protection**: Legitimate abbreviated drivers with valid Microsoft Authenticode signatures in `System32\drivers` are automatically suppressed.

### System & Component Fingerprinting (`MD5 / SHA-1 / SHA-256 / SHA-512`)
Using Windows CNG (`bcrypt.dll`), **Is It True?** computes cryptographic digests across **MD5, SHA-1, SHA-256, and SHA-512**:
- **Individual Component Signatures:** Separate hashes for `BIOS/SMBIOS`, `CPU`, `RAM (DIMMs)`, `TPM 2.0`, `Storage/NVMe`, `Physical NICs`, `GPU`, `Monitor EDID`, and `OS Identity (MachineGuid + SID)`.
- **One Fingerprint (Master):** Both a **Hardware-Only** digest (invariant across Windows reinstalls) and a **Full-System** digest.
- **Baseline Save & Compare:** Save a known-good `baseline.json` (`--save-baseline` or GUI button) and later diff against it (`--compare-baseline`) to pinpoint exactly which component changed.

---

## Building from Source (Windows x64)

### Prerequisites
- **Visual Studio 2022** (MSVC C++20) + Windows 10/11 SDK
- **CMake 3.24+**
- *(Optional, for kernel driver)* **Windows Driver Kit (WDK)**

### Build Main Application (GUI + CLI + Tests)
```powershell
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

### Build Optional Read-Only Kernel Driver (`driver/`)
```powershell
powershell -ExecutionPolicy Bypass -File .\driver\build_driver.ps1
```
> **Note:** Loading an unsigned/test-signed `.sys` driver on Windows requires `Test Signing` mode (`bcdedit /set testsigning on`) or signing with a valid certificate. `IsItTrue.exe` runs **100% standalone in Admin User-Mode** without requiring the driver.

---

## Usage

### Desktop UI Mode (Dear ImGui + DirectX 11)
Simply double-click `build\Release\IsItTrue.exe` (Run as Administrator for full EFI, NVMe, and NDIS hardware access).

### CLI Mode
```powershell
# Run Full scan in Turkish and export HTML + JSON reports
.\build\Release\IsItTrue.exe --cli --preset full --lang tr --out-json report.json --out-html report.html

# Run Deep scan (BSOD minidumps + full event logs + Prefetch + ESP entropy)
.\build\Release\IsItTrue.exe --cli --preset deep --lang en --out-html deep_report.html

# Run Medium scan with a custom override
.\build\Release\IsItTrue.exe --cli --preset medium --enable deep_bsod

# Generate only multi-hash fingerprints and save a clean baseline
.\build\Release\IsItTrue.exe --cli --fingerprint-only --save-baseline baseline.json

# Compare current system fingerprints against a saved baseline
.\build\Release\IsItTrue.exe --cli --preset medium --compare-baseline baseline.json

# Privacy-redacted report safe for public sharing (masks serials, MACs, GUIDs, SIDs, paths)
.\build\Release\IsItTrue.exe --cli --preset full --redact --out-html safe_report.html

# Use custom external BYOVD / spoofer signature rules
.\build\Release\IsItTrue.exe --cli --rules rules\signatures.json

# List all toggleable check IDs
.\build\Release\IsItTrue.exe --list-checks
```

---

## License

This project is licensed under the **MIT License** — Copyright (c) 2026 **papiniz**. See [LICENSE](LICENSE).
