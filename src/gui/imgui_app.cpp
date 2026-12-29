#include "gui/imgui_app.hpp"
#include "core/allowlist.hpp"
#include "core/anomaly_engine.hpp"
#include "core/driver_manager.hpp"
#include "core/fingerprint_engine.hpp"
#include "core/redactor.hpp"
#include "core/utils.hpp"
#include "report/reporters.hpp"
#include "scanners/scanners.hpp"
#include "resource.h"

#include <windows.h>
#include <commdlg.h>
#include <d3d11.h>
#include <dwmapi.h>
#include <shellapi.h>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace isittrue {

namespace {

ID3D11Device*           g_pd3dDevice = nullptr;
ID3D11DeviceContext*    g_pd3dDeviceContext = nullptr;
IDXGISwapChain*         g_pSwapChain = nullptr;
ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
UINT                    g_ResizeWidth = 0;
UINT                    g_ResizeHeight = 0;

void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer = nullptr;
    if (SUCCEEDED(g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer))) && pBackBuffer) {
        g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
        pBackBuffer->Release();
    }
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) {
        g_mainRenderTargetView->Release();
        g_mainRenderTargetView = nullptr;
    }
}

bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    D3D_FEATURE_LEVEL featureLevel{};
    const D3D_FEATURE_LEVEL featureLevelArray[2] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    HRESULT res = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
        featureLevelArray, 2, D3D11_SDK_VERSION,
        &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (res == DXGI_ERROR_UNSUPPORTED) {
        res = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0,
            featureLevelArray, 2, D3D11_SDK_VERSION,
            &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    }
    if (FAILED(res)) return false;

    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg) {
        case WM_SIZE:
            if (wParam == SIZE_MINIMIZED) return 0;
            g_ResizeWidth = LOWORD(lParam);
            g_ResizeHeight = HIWORD(lParam);
            return 0;
        case WM_SYSCOMMAND:
            if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

ID3D11ShaderResourceView* LoadLogoTexture(int& out_w, int& out_h) {
    std::vector<uint8_t> raw;
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_LOGO_PNG), RT_RCDATA);
    if (hRes) {
        HGLOBAL hMem = LoadResource(nullptr, hRes);
        if (hMem) {
            DWORD sz = SizeofResource(nullptr, hRes);
            const void* ptr = LockResource(hMem);
            if (ptr && sz > 0) {
                raw.assign(static_cast<const uint8_t*>(ptr), static_cast<const uint8_t*>(ptr) + sz);
            }
        }
    }
    if (raw.empty()) {
        ReadFileBytes(L"Assets\\logo.png", raw);
    }
    if (raw.empty()) return nullptr;

    int channels = 0;
    unsigned char* pixels = stbi_load_from_memory(raw.data(), static_cast<int>(raw.size()), &out_w, &out_h, &channels, 4);
    if (!pixels) return nullptr;

    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = static_cast<UINT>(out_w);
    desc.Height = static_cast<UINT>(out_h);
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

    D3D11_SUBRESOURCE_DATA subResource{};
    subResource.pSysMem = pixels;
    subResource.SysMemPitch = static_cast<UINT>(out_w * 4);

    ID3D11Texture2D* pTexture = nullptr;
    ID3D11ShaderResourceView* srv = nullptr;
    if (SUCCEEDED(g_pd3dDevice->CreateTexture2D(&desc, &subResource, &pTexture)) && pTexture) {
        D3D11_SHADER_RESOURCE_VIEW_DESC srvDesc{};
        srvDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        srvDesc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
        srvDesc.Texture2D.MipLevels = 1;
        g_pd3dDevice->CreateShaderResourceView(pTexture, &srvDesc, &srv);
        pTexture->Release();
    }
    stbi_image_free(pixels);
    return srv;
}

void ApplyForensicDarkStyle() {
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowRounding = 8.0f;
    s.ChildRounding = 8.0f;
    s.FrameRounding = 6.0f;
    s.PopupRounding = 6.0f;
    s.GrabRounding = 6.0f;
    s.TabRounding = 6.0f;
    s.FramePadding = ImVec2(10.0f, 6.0f);
    s.ItemSpacing = ImVec2(10.0f, 7.0f);
    s.WindowPadding = ImVec2(14.0f, 14.0f);

    ImVec4* c = s.Colors;
    c[ImGuiCol_WindowBg]        = ImVec4(0.051f, 0.067f, 0.090f, 1.00f); // #0d1117
    c[ImGuiCol_ChildBg]         = ImVec4(0.086f, 0.106f, 0.133f, 1.00f); // #161b22
    c[ImGuiCol_PopupBg]         = ImVec4(0.086f, 0.106f, 0.133f, 0.98f);
    c[ImGuiCol_Border]          = ImVec4(0.188f, 0.212f, 0.239f, 1.00f); // #30363d
    c[ImGuiCol_FrameBg]         = ImVec4(0.129f, 0.149f, 0.176f, 1.00f); // #21262d
    c[ImGuiCol_FrameBgHovered]  = ImVec4(0.180f, 0.210f, 0.250f, 1.00f);
    c[ImGuiCol_FrameBgActive]   = ImVec4(0.220f, 0.260f, 0.320f, 1.00f);
    c[ImGuiCol_TitleBgActive]   = ImVec4(0.086f, 0.106f, 0.133f, 1.00f);
    c[ImGuiCol_Button]          = ImVec4(0.145f, 0.176f, 0.224f, 1.00f);
    c[ImGuiCol_ButtonHovered]   = ImVec4(0.240f, 0.350f, 0.780f, 0.90f);
    c[ImGuiCol_ButtonActive]    = ImVec4(0.310f, 0.427f, 0.961f, 1.00f); // #4f6df5 logo cobalt
    c[ImGuiCol_CheckMark]       = ImVec4(0.380f, 0.510f, 1.000f, 1.00f);
    c[ImGuiCol_Header]          = ImVec4(0.160f, 0.210f, 0.310f, 0.85f);
    c[ImGuiCol_HeaderHovered]   = ImVec4(0.230f, 0.330f, 0.600f, 0.85f);
    c[ImGuiCol_PlotHistogram]   = ImVec4(0.310f, 0.427f, 0.961f, 1.00f);
    c[ImGuiCol_Text]            = ImVec4(0.902f, 0.929f, 0.953f, 1.00f);
    c[ImGuiCol_TextDisabled]    = ImVec4(0.545f, 0.580f, 0.620f, 1.00f);
}

ImVec4 VerdictColorVec(Verdict v) {
    switch (v) {
        case Verdict::CLEAN:                   return ImVec4(0.24f, 0.73f, 0.31f, 1.0f);
        case Verdict::LOW_ANOMALY:             return ImVec4(0.85f, 0.65f, 0.15f, 1.0f);
        case Verdict::SUSPICIOUS:              return ImVec4(0.90f, 0.45f, 0.16f, 1.0f);
        case Verdict::HIGH_CONFIDENCE_SPOOFED: return ImVec4(0.97f, 0.32f, 0.29f, 1.0f);
    }
    return ImVec4(0.4f, 0.6f, 1.0f, 1.0f);
}

ImVec4 StatusColorVec(CheckStatus st) {
    switch (st) {
        case CheckStatus::PASS:        return ImVec4(0.25f, 0.75f, 0.35f, 1.0f);
        case CheckStatus::MANUAL_PASS: return ImVec4(0.30f, 0.82f, 0.68f, 1.0f);
        case CheckStatus::INFO:        return ImVec4(0.40f, 0.68f, 0.96f, 1.0f);
        case CheckStatus::ANOMALY:     return ImVec4(0.97f, 0.34f, 0.31f, 1.0f);
        case CheckStatus::SUPPRESSED:  return ImVec4(0.85f, 0.64f, 0.15f, 1.0f);
        case CheckStatus::SKIPPED:     return ImVec4(0.55f, 0.58f, 0.62f, 1.0f);
        case CheckStatus::ERR:         return ImVec4(0.90f, 0.40f, 0.40f, 1.0f);
    }
    return ImVec4(0.9f, 0.9f, 0.9f, 1.0f);
}

int StatusSortRank(CheckStatus st) {
    switch (st) {
        case CheckStatus::ANOMALY:     return 0;
        case CheckStatus::MANUAL_PASS: return 1;
        case CheckStatus::PASS:        return 2;
        case CheckStatus::SUPPRESSED:  return 3;
        case CheckStatus::INFO:        return 4;
        case CheckStatus::SKIPPED:     return 5;
        case CheckStatus::ERR:         return 6;
    }
    return 7;
}

std::string NativeFileDialog(HWND owner, bool save_mode, const wchar_t* filter, const wchar_t* def_ext, const wchar_t* def_name) {
    wchar_t file_buf[MAX_PATH]{};
    if (def_name) wcsncpy_s(file_buf, def_name, MAX_PATH - 1);
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = def_ext;
    ofn.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | (save_mode ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    BOOL ok = save_mode ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn);
    return ok ? WideToUtf8(file_buf) : std::string{};
}

} // namespace

int RunImGuiApp(ScanConfig initial_config) {
    HINSTANCE hInst = GetModuleHandleW(nullptr);
    HICON hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hIcon = hIcon;
    wc.hIconSm = hIcon;
    wc.lpszClassName = L"IsItTrueWindowClass";
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowW(
        wc.lpszClassName, L"Is It True? — HWID Spoofer & Forensic Detector",
        WS_OVERLAPPEDWINDOW, 100, 80, 1360, 840,
        nullptr, nullptr, wc.hInstance, nullptr);

    BOOL dark_bar = TRUE;
    DwmSetWindowAttribute(hwnd, 20 /*DWMWA_USE_IMMUTABLE_DARK_MODE*/, &dark_bar, sizeof(dark_bar));

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;

    ApplyForensicDarkStyle();

    // Load Segoe UI with Latin + Turkish extended characters (0x0020..0x017F)
    static const ImWchar kTurkishRanges[] = {0x0020, 0x00FF, 0x0100, 0x017F, 0};
    if (GetFileAttributesW(L"C:\\Windows\\Fonts\\segoeui.ttf") != INVALID_FILE_ATTRIBUTES) {
        io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 17.0f, nullptr, kTurkishRanges);
    }

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    int logo_w = 0, logo_h = 0;
    ID3D11ShaderResourceView* logo_srv = LoadLogoTexture(logo_w, logo_h);

    // Application state
    ScanConfig cfg = initial_config;
    std::atomic<bool> is_scanning{false};
    std::atomic<int> prog_step{0};
    std::atomic<int> prog_total{12};
    std::mutex state_mtx;
    std::string prog_msg;
    ScanReport current_report;
    bool has_report = false;
    std::string export_banner;
    int status_filter = 0; // 0=All, 1=Anomalies, 2=ManualPass, 3=Suppressed, 4=Pass, 5=Skipped
    bool group_by_category = true;
    bool hide_info_suppressed = false;
    std::set<std::string> manual_pass_ids = AllowlistManager::LoadIds(cfg.allowlist_path);
    std::map<std::string, CheckStatus> pre_manual_status;
    char search_buf[128]{};
    std::thread worker;

    auto LaunchScan = [&]() {
        if (is_scanning.load()) return;
        if (worker.joinable()) worker.join();
        is_scanning = true;
        prog_step = 0;
        ScanConfig scan_copy = cfg;
        scan_copy.manual_pass_ids.assign(manual_pass_ids.begin(), manual_pass_ids.end());
        worker = std::thread([&, scan_copy]() {
            ScanReport rep = ExecuteScan(scan_copy, [&](int step, int total, const std::string& msg) {
                prog_step = step;
                prog_total = total;
                std::lock_guard<std::mutex> lk(state_mtx);
                prog_msg = msg;
            });
            {
                std::lock_guard<std::mutex> lk(state_mtx);
                current_report = std::move(rep);
                has_report = true;
                export_banner.clear();
            }
            is_scanning = false;
        });
    };

    bool done = false;
    while (!done) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_ResizeWidth = g_ResizeHeight = 0;
            CreateRenderTarget();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        const ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->WorkPos);
        ImGui::SetNextWindowSize(vp->WorkSize);
        ImGui::Begin("##MainRoot", nullptr,
                     ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                     ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse);

        const Language lang = cfg.language;

        // Top Bar
        ImGui::BeginChild("##TopBar", ImVec2(0, 68), true);
        if (logo_srv) {
            ImGui::Image(reinterpret_cast<ImTextureID>(logo_srv), ImVec2(44, 44));
            ImGui::SameLine();
        }
        ImGui::BeginGroup();
        ImGui::Text("Is It True?");
        ImGui::TextDisabled("%s", Tr(lang, "Multi-Layer HWID Spoofer & Forensic Detector",
                                     "Çok Katmanlı HWID Spoofer ve Adli Tespit Sistemi"));
        ImGui::EndGroup();

        ImGui::SameLine(380);
        ImGui::BeginDisabled(is_scanning.load());
        auto PresetBtn = [&](const char* label, ScanPreset p) {
            bool active = (cfg.preset == p);
            if (active) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.31f, 0.43f, 0.96f, 1.0f));
            if (ImGui::Button(label)) cfg.ApplyPreset(p);
            if (active) ImGui::PopStyleColor();
            ImGui::SameLine();
        };
        PresetBtn(Tr(lang, "Medium", "Orta"), ScanPreset::Medium);
        PresetBtn(Tr(lang, "Full", "Tam"), ScanPreset::Full);
        PresetBtn(Tr(lang, "Deep", "Derin"), ScanPreset::Deep);
        if (cfg.preset == ScanPreset::Custom) {
            ImGui::TextColored(ImVec4(0.9f, 0.7f, 0.2f, 1.0f), "[%s]", PresetName(ScanPreset::Custom, lang));
            ImGui::SameLine();
        }

        ImGui::SetCursorPosX(ImGui::GetWindowWidth() - 310);
        if (ImGui::Button(lang == Language::TR ? "Lang: TR" : "Lang: EN", ImVec2(90, 34))) {
            cfg.language = (cfg.language == Language::TR) ? Language::EN : Language::TR;
        }
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.24f, 0.46f, 0.96f, 1.0f));
        if (ImGui::Button(is_scanning.load() ? Tr(lang, "Scanning...", "Taranıyor...")
                                             : Tr(lang, "Start Scan", "Taramayı Başlat"),
                          ImVec2(180, 34))) {
            LaunchScan();
        }
        ImGui::PopStyleColor();
        ImGui::EndDisabled();
        ImGui::EndChild();

        // Left Sidebar: Modular Check Toggles
        ImGui::BeginChild("##Sidebar", ImVec2(320, 0), true);
        ImGui::Text("%s", Tr(lang, "Scan Modules & Checks", "Tarama Modülleri ve Ayarlar"));
        ImGui::Separator();

        ImGui::BeginDisabled(is_scanning.load());
        auto ToggleCheck = [&](const char* label_en, const char* label_tr, bool& flag) {
            if (ImGui::Checkbox(Tr(lang, label_en, label_tr), &flag)) {
                cfg.SyncPresetFromChecks();
            }
        };

        if (ImGui::CollapsingHeader(Tr(lang, "EFI / Boot", "EFI / Önyükleme"), ImGuiTreeNodeFlags_DefaultOpen)) {
            ToggleCheck("UEFI NVRAM Boot Variables", "UEFI NVRAM Önyükleme Değişkenleri", cfg.checks.efi_nvram_vars);
            ToggleCheck("ESP Partition .efi Signatures", "ESP Bölümü .efi İmzaları", cfg.checks.efi_esp_binaries);
            ToggleCheck("TCG2 Measured Boot Logs", "TCG2 Measured Boot Günlükleri", cfg.checks.efi_measured_boot_tcg);
        }
        if (ImGui::CollapsingHeader(Tr(lang, "BIOS / SMBIOS & ACPI", "BIOS / SMBIOS & ACPI"), ImGuiTreeNodeFlags_DefaultOpen)) {
            ToggleCheck("RSMB <-> WMI <-> Reg Cross-Check", "RSMB <-> WMI <-> Reg Çapraz Kontrol", cfg.checks.bios_smbios_cross_check);
            ToggleCheck("SMBIOS Entropy & Format", "SMBIOS Entropi & Format", cfg.checks.bios_smbios_entropy_format);
            ToggleCheck("ACPI Table Checksums", "ACPI Tablo Sağlaması", cfg.checks.bios_acpi_tables);
        }
        if (ImGui::CollapsingHeader(Tr(lang, "Kernel & Drivers", "Kernel & Sürücüler"), ImGuiTreeNodeFlags_DefaultOpen)) {
            ToggleCheck("Module Backing & Signatures", "Modül Disk Varlığı & İmzalar", cfg.checks.kernel_loaded_modules_sig);
            ToggleCheck("Random-Named / Temp Drivers", "Rastgele İsimli / Temp Sürücüler", cfg.checks.kernel_random_driver_names);
            ToggleCheck("\\Driver Object Namespace", "\\Driver Nesne Dizini", cfg.checks.kernel_unlinked_hidden_drivers);
            ToggleCheck("BYOVD / Mapper Drivers", "BYOVD / Mapper Sürücüleri", cfg.checks.kernel_byovd_artifacts);
            ToggleCheck("Code Integrity (DSE/TestSign)", "Kod Bütünlüğü (DSE/TestSign)", cfg.checks.kernel_code_integrity);
            ToggleCheck("NTDLL/Win32 API Inline Hooks", "NTDLL/Win32 API Inline Kancaları", cfg.checks.api_inline_hooks);
            ToggleCheck("ETW / AMSI / WMI Provider", "ETW / AMSI / WMI Sağlayıcı Bütünlüğü", cfg.checks.etw_amsi_wmi_integrity);
            ToggleCheck("CPUID / RDTSC Hypervisor Timing", "CPUID / RDTSC Hipervizör Zamanlaması", cfg.checks.cpu_hypervisor_timing);
            ToggleCheck("BigPool & CI Operational Logs", "BigPool & CI Engelleme Günlükleri", cfg.checks.kernel_bigpool_ci_logs);
            ToggleCheck("Optional Driver IRP Hooks", "Opsiyonel Sürücü IRP Kancaları", cfg.checks.kernel_optional_driver_ioctl);
        }
        if (ImGui::CollapsingHeader(Tr(lang, "Storage / Network / TPM", "Depolama / Ağ / TPM"))) {
            ToggleCheck("Disk IOCTL <-> WMI Cross-Check", "Disk IOCTL <-> WMI Çapraz Kontrol", cfg.checks.storage_cross_ioctl_wmi_reg);
            ToggleCheck("Raw NVMe Identify Query", "Ham NVMe Identify Sorgusu", cfg.checks.storage_raw_nvme_ata);
            ToggleCheck("Raw NTFS $Boot & NVMe SMART", "Ham NTFS $Boot & NVMe SMART", cfg.checks.storage_gpt_ntfs_smart);
            ToggleCheck("Disk Class Filter Drivers", "Disk Sınıfı Filtre Sürücüleri", cfg.checks.storage_filter_drivers);
            ToggleCheck("Volume Serial Number", "Birim Seri Numarası", cfg.checks.storage_volume_serial);
            ToggleCheck("NIC Permanent vs Active MAC", "Ağ Kartı Kalıcı vs Aktif MAC", cfg.checks.network_permanent_vs_current_mac);
            ToggleCheck("OUI / LAA MAC Check", "OUI / LAA MAC Kontrolü", cfg.checks.network_oui_laa_check);
            ToggleCheck("Registry MAC Overrides", "Kayıt Defteri MAC Ezmesi", cfg.checks.network_ndis_filters);
            ToggleCheck("IPv6 Dhcpv6DUID MAC Leak", "IPv6 Dhcpv6DUID MAC Sızıntısı", cfg.checks.network_ipv6_duid_leak);
            ToggleCheck("ARP Cache & DHCP Leases", "ARP Önbelleği & DHCP Kayıtları", cfg.checks.network_arp_dhcp_leaks);
            ToggleCheck("TPM 2.0 Capabilities & PCR0", "TPM 2.0 Özellikleri & PCR0", cfg.checks.tpm_capabilities_pcr);
            ToggleCheck("TPM EK Certificate", "TPM EK Sertifikası", cfg.checks.tpm_ek_certificate);
        }
        if (ImGui::CollapsingHeader(Tr(lang, "Peripherals & Telemetry", "Çevre Birimleri & Telemetri"))) {
            ToggleCheck("GPU DXGI <-> PCI Check", "GPU DXGI <-> PCI Kontrolü", cfg.checks.peripheral_gpu_dxgi_pci);
            ToggleCheck("Monitor EDID Checksum", "Monitör EDID Sağlaması", cfg.checks.peripheral_monitor_edid);
            ToggleCheck("USBSTOR History", "USBSTOR Geçmişi", cfg.checks.peripheral_usb_history);
            ToggleCheck("GUID Timestamp Correlation", "GUID Zaman Korelasyonu", cfg.checks.telemetry_guid_timestamp_correlation);
            ToggleCheck("EventLog Service Health", "EventLog Servis Durumu", cfg.checks.telemetry_basic_event_logs);
            ToggleCheck("Multi-Hash System Fingerprints", "Çoklu Sistem Parmak İzleri", cfg.checks.fingerprint_enabled);
        }
        if (ImGui::CollapsingHeader(Tr(lang, "Deep Forensics (Slow)", "Derin Adli Analiz (Yavaş)"), ImGuiTreeNodeFlags_DefaultOpen)) {
            ToggleCheck("BSOD Minidump Forensics", "BSOD Minidump Analizi", cfg.checks.deep_bsod_minidumps);
            ToggleCheck("Full Event Logs (7045/104/1102)", "Tam Olay Günlükleri (7045/104/1102)", cfg.checks.deep_full_event_logs);
            ToggleCheck("Prefetch Execution Traces", "Prefetch Çalıştırma İzleri", cfg.checks.deep_execution_artifacts);
            ToggleCheck("Shimcache (AppCompat) & SID", "Shimcache (AppCompat) & SID", cfg.checks.deep_shimcache_sid);
            ToggleCheck("NTFS USN Journal Deleted Drivers", "NTFS USN Journal Silinen Sürücüler", cfg.checks.deep_usn_journal);
            ToggleCheck("Deep ESP PE Entropy & Strings", "Derin ESP PE Entropi & Dizeler", cfg.checks.deep_esp_pe_entropy);
        }
        if (ImGui::CollapsingHeader(Tr(lang, "Privacy & Diagnostic Driver", "Gizlilik & Tanılama Sürücüsü"))) {
            ImGui::Checkbox(Tr(lang, "Privacy Mode (Redact PII)", "Gizlilik Modu (Seri/MAC/GUID Gizle)"), &cfg.redact_pii);
            if (cfg.redact_pii) {
                ImGui::Checkbox(Tr(lang, "Also Mask Fingerprint Hashes", "Parmak İzi Hash'lerini de Gizle"), &cfg.redact_hashes);
            }
            ImGui::Separator();
            bool drv_up = DriverManager::IsLoaded();
            ImGui::Text("%s: %s", Tr(lang, "Kernel Driver", "Kernel Sürücü"), drv_up ? "LOADED" : "OFF");
            if (!drv_up) {
                if (ImGui::SmallButton(Tr(lang, "Load IsItTrueDrv.sys", "IsItTrueDrv.sys Yükle"))) {
                    auto dr = DriverManager::LoadDiagnosticDriver();
                    export_banner = TrStr(lang, dr.message_en, dr.message_tr);
                }
            } else {
                if (ImGui::SmallButton(Tr(lang, "Unload Driver", "Sürücüyü Kaldır"))) {
                    auto dr = DriverManager::UnloadDiagnosticDriver();
                    export_banner = TrStr(lang, dr.message_en, dr.message_tr);
                }
            }
        }
        ImGui::EndDisabled();
        ImGui::EndChild();

        ImGui::SameLine();

        // Main Results Panel
        ImGui::BeginChild("##ResultsPanel", ImVec2(0, 0), true);
        if (is_scanning.load()) {
            std::string cur_msg;
            {
                std::lock_guard<std::mutex> lk(state_mtx);
                cur_msg = prog_msg;
            }
            float frac = static_cast<float>(prog_step.load()) / static_cast<float>(std::max(1, prog_total.load()));
            ImGui::Text("%s", cur_msg.c_str());
            ImGui::ProgressBar(frac, ImVec2(-1, 24));
        }

        ScanReport rep_copy;
        bool show_rep = false;
        {
            std::lock_guard<std::mutex> lk(state_mtx);
            if (has_report) {
                rep_copy = current_report;
                show_rep = true;
            }
        }

        if (!show_rep) {
            ImGui::Spacing();
            ImGui::TextDisabled("%s", Tr(lang,
                "Select a preset (Medium / Full / Deep) or customize individual checks on the left, then click 'Start Scan'.",
                "Soldan bir ön ayar (Orta / Tam / Derin) seçin veya kontrolleri özelleştirin, ardından 'Taramayı Başlat'a tıklayın."));
        } else {
            // Verdict & Metrics Header
            ImGui::Columns(3, "##SummaryCols", true);
            ImGui::TextDisabled("%s", Tr(lang, "GLOBAL ANOMALY RATIO", "GENEL TUHAFLIK ORANI"));
            ImGui::SetWindowFontScale(1.8f);
            ImGui::TextColored(VerdictColorVec(rep_copy.verdict), "%.1f%%", rep_copy.global_anomaly_ratio_pct);
            ImGui::SetWindowFontScale(1.0f);
            ImGui::TextColored(VerdictColorVec(rep_copy.verdict), "%s", VerdictName(rep_copy.verdict, lang));

            ImGui::NextColumn();
            ImGui::TextDisabled("%s", Tr(lang, "COVERAGE & CONVERGENCE", "KAPSAM & YAKINSAMA"));
            ImGui::Text("%s: %.1f%%", Tr(lang, "Coverage", "Kapsam"), rep_copy.overall_coverage_pct);
            ImGui::Text("%s: %d (x%.2f)", Tr(lang, "Converging Layers", "Yakınsayan Katman"),
                        rep_copy.converging_layers, rep_copy.convergence_multiplier);
            ImGui::Text("%s: %llu ms", Tr(lang, "Duration", "Süre"), rep_copy.duration_ms);

            ImGui::NextColumn();
            ImGui::TextDisabled("%s", Tr(lang, "ENVIRONMENT & EXPORT", "ORTAM & DIŞA AKTAR"));
            ImGui::Text("Admin: %s | VM: %s",
                        rep_copy.baseline.is_elevated_admin ? "YES" : "NO",
                        rep_copy.baseline.is_vm ? rep_copy.baseline.vm_vendor.c_str() : "Physical");
            ImGui::Text("SecureBoot: %s | KernelDrv: %s",
                        rep_copy.baseline.secure_boot_enabled ? "ON" : "OFF",
                        rep_copy.baseline.kernel_driver_loaded ? "YES" : "NO");
            if (ImGui::Button(Tr(lang, "Export JSON...", "JSON Kaydet..."))) {
                std::string p = NativeFileDialog(hwnd, true, L"JSON Files (*.json)\0*.json\0All Files\0*.*\0", L"json", L"report.json");
                if (!p.empty()) {
                    ScanReport to_save = rep_copy;
                    if (cfg.redact_pii) Redactor::RedactReport(to_save, cfg.redact_hashes);
                    if (WriteJsonReport(to_save, p)) {
                        export_banner = Tr(lang, "Saved JSON report", "JSON raporu kaydedildi");
                    }
                }
            }
            ImGui::SameLine();
            if (ImGui::Button(Tr(lang, "Export HTML...", "HTML Kaydet..."))) {
                std::string p = NativeFileDialog(hwnd, true, L"HTML Files (*.html)\0*.html\0All Files\0*.*\0", L"html", L"report.html");
                if (!p.empty()) {
                    ScanReport to_save = rep_copy;
                    if (cfg.redact_pii) Redactor::RedactReport(to_save, cfg.redact_hashes);
                    if (WriteHtmlReport(to_save, lang, p)) {
                        export_banner = Tr(lang, "Saved HTML report", "HTML raporu kaydedildi");
                        ShellExecuteW(nullptr, L"open", Utf8ToWide(p).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                    }
                }
            }
            if (!export_banner.empty()) {
                ImGui::TextColored(ImVec4(0.3f, 0.85f, 0.45f, 1.0f), "%s", export_banner.c_str());
            }
            ImGui::Columns(1);
            ImGui::Separator();

            if (ImGui::BeginTabBar("##MainTabs")) {
                if (ImGui::BeginTabItem(Tr(lang, "Forensic Scan & Anomaly Report", "Adli Tarama ve Tuhaflık Raporu"))) {
                    // Layer Anomaly Bars
                    if (ImGui::CollapsingHeader(Tr(lang, "Layer Anomaly Ratios", "Katman Tuhaflık Oranları"), ImGuiTreeNodeFlags_DefaultOpen)) {
                        ImGui::Columns(3, "##LayerBars", false);
                        for (const auto& l : rep_copy.layer_summaries) {
                            if (l.checks_total == 0) continue;
                            ImGui::Text("%s (%.1f%%)", LayerName(l.layer, lang), l.anomaly_ratio_pct);
                            ImVec4 bar_col = (l.anomaly_ratio_pct >= 50.0) ? ImVec4(0.95f, 0.30f, 0.28f, 1.0f)
                                           : (l.anomaly_ratio_pct >= 20.0) ? ImVec4(0.85f, 0.64f, 0.15f, 1.0f)
                                                                           : ImVec4(0.24f, 0.72f, 0.32f, 1.0f);
                            ImGui::PushStyleColor(ImGuiCol_PlotHistogram, bar_col);
                            ImGui::ProgressBar(static_cast<float>(l.anomaly_ratio_pct / 100.0), ImVec2(-1, 10), "");
                            ImGui::PopStyleColor();
                            ImGui::NextColumn();
                        }
                        ImGui::Columns(1);
                    }

                    // Evidence Filter, Grouping & Manual Pass Controls
                    ImGui::Separator();
                    auto FltBtn = [&](const char* lbl, int idx) {
                        if (status_filter == idx) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.31f, 0.43f, 0.96f, 1.0f));
                        if (ImGui::Button(lbl)) status_filter = idx;
                        if (status_filter == idx) ImGui::PopStyleColor();
                        ImGui::SameLine();
                    };
                    FltBtn(Tr(lang, "All", "Tümü"), 0);
                    FltBtn(Tr(lang, "Anomalies", "Anomaliler"), 1);
                    FltBtn(Tr(lang, "Manual Pass", "Manuel Geçilen"), 2);
                    FltBtn(Tr(lang, "Suppressed", "Bastırılanlar"), 3);
                    FltBtn(Tr(lang, "Passed", "Geçenler"), 4);
                    FltBtn(Tr(lang, "Skipped", "Atlananlar"), 5);
                    ImGui::SetNextItemWidth(175);
                    ImGui::InputTextWithHint("##Search", Tr(lang, "Filter text...", "Ara..."), search_buf, sizeof(search_buf));

                    ImGui::Checkbox(Tr(lang, "Categorize by Layer", "Katmana Göre Kategorize Et"), &group_by_category);
                    ImGui::SameLine();
                    ImGui::Checkbox(Tr(lang, "Hide Info / Suppressed", "Bilgi / Bastırılanları Gizle"), &hide_info_suppressed);
                    ImGui::SameLine();
                    if (ImGui::SmallButton(Tr(lang, "Save Allowlist", "İzin Listesini Kaydet"))) {
                        if (AllowlistManager::SaveIds(manual_pass_ids, cfg.allowlist_path)) {
                            export_banner = Tr(lang, "Allowlist saved (allowlist.json)", "İzin listesi kaydedildi (allowlist.json)");
                        }
                    }
                    ImGui::SameLine();
                    if (ImGui::SmallButton(Tr(lang, "Clear Manual Passes", "Manuel Geçişleri Temizle"))) {
                        std::lock_guard<std::mutex> lk(state_mtx);
                        manual_pass_ids.clear();
                        for (auto& it : current_report.items) {
                            if (it.status == CheckStatus::MANUAL_PASS) {
                                auto prev = pre_manual_status.find(it.id);
                                it.status = (prev != pre_manual_status.end()) ? prev->second
                                            : (it.weight > 0.0 ? CheckStatus::ANOMALY : CheckStatus::INFO);
                                it.suppression_reason_en.clear();
                                it.suppression_reason_tr.clear();
                            }
                        }
                        AnomalyEngine::Evaluate(current_report);
                        export_banner = Tr(lang, "Cleared manual passes", "Manuel geçişler temizlendi");
                    }

                    std::string q = ToLower(search_buf);
                    auto MatchesFilters = [&](const EvidenceItem& it) -> bool {
                        if (status_filter == 1 && it.status != CheckStatus::ANOMALY) return false;
                        if (status_filter == 2 && it.status != CheckStatus::MANUAL_PASS) return false;
                        if (status_filter == 3 && it.status != CheckStatus::SUPPRESSED) return false;
                        if (status_filter == 4 && it.status != CheckStatus::PASS) return false;
                        if (status_filter == 5 && it.status != CheckStatus::SKIPPED) return false;
                        if (hide_info_suppressed && status_filter == 0 &&
                            (it.status == CheckStatus::INFO || it.status == CheckStatus::SUPPRESSED)) {
                            return false;
                        }
                        if (!q.empty()) {
                            std::string title = TrStr(lang, it.title_en, it.title_tr);
                            std::string det = TrStr(lang, it.detail_en, it.detail_tr);
                            if (ToLower(title).find(q) == std::string::npos &&
                                ToLower(det).find(q) == std::string::npos &&
                                ToLower(it.id).find(q) == std::string::npos) {
                                return false;
                            }
                        }
                        return true;
                    };

                    std::string toggle_pass_id;
                    bool toggle_to_pass = true;

                    auto RenderItemRow = [&](const EvidenceItem& it, int row_uid) {
                        std::string title = TrStr(lang, it.title_en, it.title_tr);
                        std::string det = TrStr(lang, it.detail_en, it.detail_tr);
                        ImGui::TableNextRow();
                        ImGui::TableSetColumnIndex(0);
                        ImGui::TextColored(StatusColorVec(it.status), "%s", StatusName(it.status, lang));
                        ImGui::TableSetColumnIndex(1);
                        ImGui::TextUnformatted(LayerName(it.layer, lang));
                        ImGui::TableSetColumnIndex(2);
                        ImGui::TextWrapped("%s", title.c_str());
                        ImGui::TableSetColumnIndex(3);
                        ImGui::TextWrapped("%s", det.c_str());
                        if (!it.suppression_reason_en.empty()) {
                            ImGui::TextColored(ImVec4(0.85f, 0.64f, 0.15f, 1.0f), "(%s)",
                                               TrStr(lang, it.suppression_reason_en, it.suppression_reason_tr).c_str());
                        }
                        ImGui::TableSetColumnIndex(4);
                        if (it.status == CheckStatus::ANOMALY) {
                            if (ImGui::SmallButton((std::string(Tr(lang, "Pass##", "Geç##")) + std::to_string(row_uid)).c_str())) {
                                toggle_pass_id = it.id;
                                toggle_to_pass = true;
                            }
                        } else if (it.status == CheckStatus::MANUAL_PASS) {
                            if (ImGui::SmallButton((std::string(Tr(lang, "Restore##", "Geri Al##")) + std::to_string(row_uid)).c_str())) {
                                toggle_pass_id = it.id;
                                toggle_to_pass = false;
                            }
                        }
                    };

                    ImGui::BeginChild("##FindingsScroll", ImVec2(0, 0), false);
                    if (group_by_category) {
                        // Order layers so layers with anomalies appear first
                        std::vector<const LayerSummary*> ordered_layers;
                        for (const auto& l : rep_copy.layer_summaries) {
                            if (l.checks_total > 0) ordered_layers.push_back(&l);
                        }
                        std::sort(ordered_layers.begin(), ordered_layers.end(),
                                  [](const LayerSummary* a, const LayerSummary* b) {
                                      if (a->checks_anomalies != b->checks_anomalies)
                                          return a->checks_anomalies > b->checks_anomalies;
                                      return a->anomaly_ratio_pct > b->anomaly_ratio_pct;
                                  });

                        int uid = 0;
                        for (const LayerSummary* l : ordered_layers) {
                            std::vector<const EvidenceItem*> layer_items;
                            for (const auto& it : rep_copy.items) {
                                if (it.layer == l->layer && MatchesFilters(it)) {
                                    layer_items.push_back(&it);
                                }
                            }
                            if (layer_items.empty()) continue;

                            std::sort(layer_items.begin(), layer_items.end(),
                                      [](const EvidenceItem* a, const EvidenceItem* b) {
                                          return StatusSortRank(a->status) < StatusSortRank(b->status);
                                      });

                            char hdr[256];
                            std::snprintf(hdr, sizeof(hdr), "%s  |  %.1f%%  (Anom: %d, Pass: %d, ManPass: %d, Sup: %d)###Cat_%d",
                                          LayerName(l->layer, lang), l->anomaly_ratio_pct,
                                          l->checks_anomalies, l->checks_passed, l->checks_manual_passed, l->checks_suppressed,
                                          static_cast<int>(l->layer));
                            ImGuiTreeNodeFlags flags = (l->checks_anomalies > 0 || status_filter != 0 || !q.empty())
                                                       ? ImGuiTreeNodeFlags_DefaultOpen : 0;
                            if (l->checks_anomalies > 0) {
                                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.98f, 0.45f, 0.42f, 1.0f));
                            }
                            bool open = ImGui::CollapsingHeader(hdr, flags);
                            if (l->checks_anomalies > 0) {
                                ImGui::PopStyleColor();
                            }
                            if (open) {
                                std::string tbl_id = "##CatTbl_" + std::to_string(static_cast<int>(l->layer));
                                if (ImGui::BeginTable(tbl_id.c_str(), 5,
                                    ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable)) {
                                    ImGui::TableSetupColumn(Tr(lang, "Status", "Durum"), ImGuiTableColumnFlags_WidthFixed, 115.0f);
                                    ImGui::TableSetupColumn(Tr(lang, "Layer", "Katman"), ImGuiTableColumnFlags_WidthFixed, 145.0f);
                                    ImGui::TableSetupColumn(Tr(lang, "Check", "Kontrol"), ImGuiTableColumnFlags_WidthStretch, 0.42f);
                                    ImGui::TableSetupColumn(Tr(lang, "Details", "Detaylar"), ImGuiTableColumnFlags_WidthStretch, 0.58f);
                                    ImGui::TableSetupColumn(Tr(lang, "Action", "İşlem"), ImGuiTableColumnFlags_WidthFixed, 82.0f);
                                    ImGui::TableHeadersRow();
                                    for (const auto* pit : layer_items) {
                                        RenderItemRow(*pit, uid++);
                                    }
                                    ImGui::EndTable();
                                }
                            }
                        }
                    } else {
                        std::vector<const EvidenceItem*> flat_items;
                        for (const auto& it : rep_copy.items) {
                            if (MatchesFilters(it)) flat_items.push_back(&it);
                        }
                        std::sort(flat_items.begin(), flat_items.end(),
                                  [](const EvidenceItem* a, const EvidenceItem* b) {
                                      return StatusSortRank(a->status) < StatusSortRank(b->status);
                                  });
                        if (ImGui::BeginTable("##EvidenceTable", 5,
                            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                            ImGui::TableSetupColumn(Tr(lang, "Status", "Durum"), ImGuiTableColumnFlags_WidthFixed, 115.0f);
                            ImGui::TableSetupColumn(Tr(lang, "Layer", "Katman"), ImGuiTableColumnFlags_WidthFixed, 165.0f);
                            ImGui::TableSetupColumn(Tr(lang, "Check", "Kontrol"), ImGuiTableColumnFlags_WidthStretch, 0.42f);
                            ImGui::TableSetupColumn(Tr(lang, "Details", "Detaylar"), ImGuiTableColumnFlags_WidthStretch, 0.58f);
                            ImGui::TableSetupColumn(Tr(lang, "Action", "İşlem"), ImGuiTableColumnFlags_WidthFixed, 82.0f);
                            ImGui::TableHeadersRow();
                            int uid = 0;
                            for (const auto* pit : flat_items) {
                                RenderItemRow(*pit, uid++);
                            }
                            ImGui::EndTable();
                        }
                    }
                    ImGui::EndChild();

                    if (!toggle_pass_id.empty()) {
                        std::lock_guard<std::mutex> lk(state_mtx);
                        for (auto& it : current_report.items) {
                            if (it.id == toggle_pass_id) {
                                if (toggle_to_pass) {
                                    pre_manual_status[it.id] = it.status;
                                    it.status = CheckStatus::MANUAL_PASS;
                                    it.suppression_reason_en = "Manually passed by user.";
                                    it.suppression_reason_tr = "Kullanıcı tarafından manuel geçildi.";
                                    manual_pass_ids.insert(it.id);
                                } else {
                                    auto prev = pre_manual_status.find(it.id);
                                    it.status = (prev != pre_manual_status.end()) ? prev->second : CheckStatus::ANOMALY;
                                    it.suppression_reason_en.clear();
                                    it.suppression_reason_tr.clear();
                                    manual_pass_ids.erase(it.id);
                                }
                            }
                        }
                        AnomalyEngine::Evaluate(current_report);
                    }
                    ImGui::EndTabItem();
                }

                if (ImGui::BeginTabItem(Tr(lang, "System Fingerprint (MD5/SHA1/SHA256/SHA512)",
                                           "Sistem Parmak İzi (MD5/SHA1/SHA256/SHA512)"))) {
                    if (!rep_copy.fingerprints.generated) {
                        ImGui::TextDisabled("%s", Tr(lang, "Fingerprints disabled in current config.", "Mevcut ayarlarda parmak izi kapalı."));
                    } else {
                        const auto& fp = rep_copy.fingerprints;
                        if (ImGui::Button(Tr(lang, "Save Baseline...", "Referans Kaydet..."))) {
                            std::string p = NativeFileDialog(hwnd, true, L"JSON Files (*.json)\0*.json\0", L"json", L"baseline.json");
                            if (!p.empty() && FingerprintEngine::SaveBaselineJson(fp, p)) {
                                export_banner = Tr(lang, "Baseline saved", "Referans kaydedildi");
                            }
                        }
                        ImGui::SameLine();
                        if (ImGui::Button(Tr(lang, "Compare Baseline...", "Referans Karşılaştır..."))) {
                            std::string p = NativeFileDialog(hwnd, false, L"JSON Files (*.json)\0*.json\0", L"json", L"baseline.json");
                            if (!p.empty()) {
                                std::lock_guard<std::mutex> lk(state_mtx);
                                std::string berr;
                                if (FingerprintEngine::CompareWithBaselineJson(current_report.fingerprints, p, berr)) {
                                    export_banner = Tr(lang, "Baseline compared", "Referans karşılaştırıldı");
                                } else {
                                    export_banner = berr;
                                }
                            }
                        }

                        auto RenderMasterCard = [&](const char* uid, const char* title, const MultiHashDigest& d) {
                            ImGui::BeginChild(uid, ImVec2(0, 125), true);
                            ImGui::TextColored(ImVec4(0.45f, 0.68f, 1.0f, 1.0f), "%s", title);
                            ImGui::SameLine(ImGui::GetWindowWidth() - 360);
                            if (ImGui::SmallButton((std::string("Copy MD5##") + uid).c_str())) ImGui::SetClipboardText(d.md5.c_str());
                            ImGui::SameLine();
                            if (ImGui::SmallButton((std::string("Copy SHA1##") + uid).c_str())) ImGui::SetClipboardText(d.sha1.c_str());
                            ImGui::SameLine();
                            if (ImGui::SmallButton((std::string("Copy SHA256##") + uid).c_str())) ImGui::SetClipboardText(d.sha256.c_str());
                            ImGui::SameLine();
                            if (ImGui::SmallButton((std::string("Copy SHA512##") + uid).c_str())) ImGui::SetClipboardText(d.sha512.c_str());

                            ImGui::Text("MD5   : %s", d.md5.c_str());
                            ImGui::Text("SHA1  : %s", d.sha1.c_str());
                            ImGui::Text("SHA256: %s", d.sha256.c_str());
                            ImGui::TextWrapped("SHA512: %s", d.sha512.c_str());
                            ImGui::EndChild();
                        };

                        RenderMasterCard("##MasterHW", Tr(lang, "ONE FINGERPRINT — HARDWARE ONLY (OS-Invariant)",
                                                             "TEK PARMAK İZİ — YALNIZCA DONANIM"), fp.master_hardware);
                        RenderMasterCard("##MasterFull", Tr(lang, "ONE FINGERPRINT — FULL SYSTEM (Hardware + OS)",
                                                               "TEK PARMAK İZİ — TAM SİSTEM (Donanım + OS)"), fp.master_full_system);

                        if (fp.has_baseline_diff) {
                            ImGui::TextColored(ImVec4(0.9f, 0.8f, 0.3f, 1.0f), "%s (%s)",
                                               Tr(lang, "Baseline Comparison Results", "Referans Karşılaştırma Sonuçları"),
                                               fp.baseline_source_path.c_str());
                            if (ImGui::BeginTable("##DiffTbl", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg)) {
                                ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 95.0f);
                                ImGui::TableSetupColumn("Component", ImGuiTableColumnFlags_WidthFixed, 240.0f);
                                ImGui::TableSetupColumn("SHA-256", ImGuiTableColumnFlags_WidthStretch);
                                ImGui::TableHeadersRow();
                                for (const auto& df : fp.diffs) {
                                    ImGui::TableNextRow();
                                    ImGui::TableSetColumnIndex(0);
                                    ImGui::TextColored(df.status == "MATCH" ? ImVec4(0.25f, 0.75f, 0.35f, 1.0f)
                                                                            : ImVec4(0.97f, 0.34f, 0.31f, 1.0f),
                                                       "%s", df.status.c_str());
                                    ImGui::TableSetColumnIndex(1);
                                    ImGui::TextUnformatted(TrStr(lang, df.name_en, df.name_tr).c_str());
                                    ImGui::TableSetColumnIndex(2);
                                    ImGui::TextWrapped("%s", df.new_sha256.c_str());
                                }
                                ImGui::EndTable();
                            }
                        }

                        if (ImGui::BeginTable("##CompFpTable", 4,
                            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                            ImGui::TableSetupColumn(Tr(lang, "Component", "Parça"), ImGuiTableColumnFlags_WidthFixed, 200.0f);
                            ImGui::TableSetupColumn(Tr(lang, "Summary", "Özet"), ImGuiTableColumnFlags_WidthStretch, 0.35f);
                            ImGui::TableSetupColumn("MD5 / SHA-1 / SHA-256 / SHA-512", ImGuiTableColumnFlags_WidthStretch, 0.65f);
                            ImGui::TableSetupColumn(Tr(lang, "Copy", "Kopyala"), ImGuiTableColumnFlags_WidthFixed, 90.0f);
                            ImGui::TableHeadersRow();

                            for (const auto& c : fp.components) {
                                ImGui::TableNextRow();
                                ImGui::TableSetColumnIndex(0);
                                ImGui::TextWrapped("%s", TrStr(lang, c.name_en, c.name_tr).c_str());
                                ImGui::TableSetColumnIndex(1);
                                ImGui::TextWrapped("%s", c.summary.c_str());
                                ImGui::TableSetColumnIndex(2);
                                ImGui::TextWrapped("MD5: %s\nSHA1: %s\nSHA256: %s\nSHA512: %s",
                                                   c.hashes.md5.c_str(), c.hashes.sha1.c_str(),
                                                   c.hashes.sha256.c_str(), c.hashes.sha512.c_str());
                                ImGui::TableSetColumnIndex(3);
                                if (ImGui::SmallButton((std::string("Copy##") + c.id).c_str())) {
                                    std::string all = c.id + "\nMD5=" + c.hashes.md5 +
                                                      "\nSHA1=" + c.hashes.sha1 +
                                                      "\nSHA256=" + c.hashes.sha256 +
                                                      "\nSHA512=" + c.hashes.sha512;
                                    ImGui::SetClipboardText(all.c_str());
                                }
                            }
                            ImGui::EndTable();
                        }
                    }
                    ImGui::EndTabItem();
                }
                ImGui::EndTabBar();
            }
        }
        ImGui::EndChild();

        ImGui::End();

        ImGui::Render();
        const float clear_color[4] = {0.051f, 0.067f, 0.090f, 1.0f};
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        g_pSwapChain->Present(1, 0);
    }

    if (worker.joinable()) worker.join();
    if (logo_srv) logo_srv->Release();
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    return 0;
}

} // namespace isittrue
