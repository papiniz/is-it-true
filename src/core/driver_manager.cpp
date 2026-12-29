#include "core/driver_manager.hpp"
#include "core/utils.hpp"
#include "ioctl_contract.h"

#include <windows.h>
#include <filesystem>
#include <vector>

namespace fs = std::filesystem;

namespace isittrue {

namespace {
constexpr wchar_t kServiceName[] = L"IsItTrueDrv";
} // namespace

bool DriverManager::IsLoaded() {
    HANDLE h = CreateFileW(ISITTRUE_DRV_USER_PATH, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return true;
    }
    return false;
}

std::string DriverManager::FindSysFilePath() {
    std::vector<fs::path> cands = {
        L"driver\\out\\IsItTrueDrv.sys",
        L"IsItTrueDrv.sys"
    };
    wchar_t exe[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe, MAX_PATH) > 0) {
        fs::path d = fs::path(exe).parent_path();
        cands.push_back(d / L"IsItTrueDrv.sys");
        cands.push_back(d / L"driver" / L"out" / L"IsItTrueDrv.sys");
        cands.push_back(d.parent_path().parent_path() / L"driver" / L"out" / L"IsItTrueDrv.sys");
    }
    std::error_code ec;
    for (const auto& c : cands) {
        if (fs::exists(c, ec)) {
            return fs::absolute(c, ec).string();
        }
    }
    return {};
}

DriverOpResult DriverManager::LoadDiagnosticDriver() {
    if (IsLoaded()) {
        return {true, "Diagnostic driver is already loaded.", "Tanılama sürücüsü zaten yüklü."};
    }
    if (!IsProcessElevated()) {
        return {false, "Administrator privileges required to load kernel driver.",
                "Çekirdek sürücüsünü yüklemek için Yönetici yetkisi gerekir."};
    }

    std::string sys_path = FindSysFilePath();
    if (sys_path.empty()) {
        return {false, "IsItTrueDrv.sys not found. Run driver\\build_driver.ps1 first.",
                "IsItTrueDrv.sys bulunamadı. Önce driver\\build_driver.ps1 çalıştırın."};
    }

    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!hScm) {
        return {false, "Failed to open Service Control Manager.", "Service Control Manager açılamadı."};
    }

    std::wstring wsys = Utf8ToWide(sys_path);
    SC_HANDLE hSvc = OpenServiceW(hScm, kServiceName, SERVICE_ALL_ACCESS);
    if (!hSvc) {
        hSvc = CreateServiceW(hScm, kServiceName, kServiceName, SERVICE_ALL_ACCESS,
                              SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                              wsys.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    }
    if (!hSvc) {
        DWORD err = GetLastError();
        CloseServiceHandle(hScm);
        return {false, "CreateService failed (err=" + std::to_string(err) + ")",
                "CreateService başarısız (kod=" + std::to_string(err) + ")"};
    }

    BOOL started = StartServiceW(hSvc, 0, nullptr);
    DWORD err = started ? 0 : GetLastError();
    if (!started && err == ERROR_SERVICE_ALREADY_RUNNING) {
        started = TRUE;
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);

    if (!started) {
        if (err == ERROR_INVALID_IMAGE_HASH) {
            return {false,
                    "Driver blocked by Driver Signature Enforcement (enable TestSigning or sign .sys).",
                    "Sürücü İmza Zorlaması nedeniyle engellendi (TestSigning açın veya imzalayın)."};
        }
        return {false, "StartService failed (err=" + std::to_string(err) + ")",
                "StartService başarısız (kod=" + std::to_string(err) + ")"};
    }

    return {true, "IsItTrueDrv.sys loaded successfully.", "IsItTrueDrv.sys başarıyla yüklendi."};
}

DriverOpResult DriverManager::UnloadDiagnosticDriver() {
    if (!IsProcessElevated()) {
        return {false, "Administrator privileges required.", "Yönetici yetkisi gerekir."};
    }
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return {false, "OpenSCManager failed.", "OpenSCManager başarısız."};

    SC_HANDLE hSvc = OpenServiceW(hScm, kServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!hSvc) {
        CloseServiceHandle(hScm);
        return {true, "Driver service not registered.", "Sürücü servisi kayıtlı değil."};
    }

    SERVICE_STATUS st{};
    ControlService(hSvc, SERVICE_CONTROL_STOP, &st);
    DeleteService(hSvc);
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return {true, "Diagnostic driver stopped and unregistered.", "Tanılama sürücüsü durduruldu ve kaldırıldı."};
}

} // namespace isittrue
