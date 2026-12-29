cmake_minimum_required(VERSION 3.24)
project(IsItTrue VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "Is It True? targets Windows (Win32 / NTAPI / DirectX 11).")
endif()

add_compile_definitions(
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _CRT_SECURE_NO_WARNINGS
)

include(FetchContent)

# Dear ImGui (docking branch)
FetchContent_Declare(
    imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        v1.93.1-docking
    GIT_SHALLOW    TRUE
)

# doctest for unit testing
FetchContent_Declare(
    doctest
    GIT_REPOSITORY https://github.com/doctest/doctest.git
    GIT_TAG        v2.5.3
    GIT_SHALLOW    TRUE
)

# stb_image for loading Assets/logo.png into DX11 texture
FetchContent_Declare(
    stb
    GIT_REPOSITORY https://github.com/nothings/stb.git
    GIT_TAG        master
    GIT_SHALLOW    TRUE
)

FetchContent_MakeAvailable(imgui doctest stb)

# Build Dear ImGui static library (Win32 + DX11 backends)
add_library(imgui_dx11 STATIC
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp
)
target_include_directories(imgui_dx11 PUBLIC
    ${imgui_SOURCE_DIR}
    ${imgui_SOURCE_DIR}/backends
)
target_link_libraries(imgui_dx11 PUBLIC d3d11 dxgi d3dcompiler dwmapi)

# Core detection & scoring library
add_library(is_it_true_core STATIC
    src/core/i18n.cpp
    src/core/config.cpp
    src/core/evidence.cpp
    src/core/utils.cpp
    src/core/environment_classifier.cpp
    src/core/anomaly_engine.cpp
    src/core/fingerprint_engine.cpp
    src/core/rules_loader.cpp
    src/core/redactor.cpp
    src/core/driver_manager.cpp
    src/core/allowlist.cpp
    src/scanners/efi_scanner.cpp
    src/scanners/bios_acpi_scanner.cpp
    src/scanners/kernel_scanner.cpp
    src/scanners/storage_scanner.cpp
    src/scanners/network_scanner.cpp
    src/scanners/tpm_scanner.cpp
    src/scanners/peripheral_scanner.cpp
    src/scanners/telemetry_scanner.cpp
    src/scanners/deep_forensics_scanner.cpp
    src/scanners/memory_hooks_scanner.cpp
    src/scanners/cpu_hypervisor_scanner.cpp
    src/scanners/scanner_orchestrator.cpp
    src/report/console_reporter.cpp
    src/report/json_reporter.cpp
    src/report/html_reporter.cpp
)

target_include_directories(is_it_true_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/shared
    ${stb_SOURCE_DIR}
)

target_link_libraries(is_it_true_core PUBLIC
    ntdll
    setupapi
    wbemuuid
    ole32
    oleaut32
    wintrust
    crypt32
    iphlpapi
    ws2_32
    dxgi
    tbs
    ncrypt
    wevtapi
    advapi32
    bcrypt
    secur32
    comdlg32
    version
    shell32
)

if(MSVC)
    target_compile_options(is_it_true_core PRIVATE /W4 /utf-8 /EHsc)
endif()

# Main executable (GUI + CLI)
add_executable(IsItTrue
    src/main.cpp
    src/gui/imgui_app.cpp
    src/resources.rc
)

target_link_libraries(IsItTrue PRIVATE
    is_it_true_core
    imgui_dx11
)

if(MSVC)
    target_compile_options(IsItTrue PRIVATE /W4 /utf-8 /EHsc)
    set_target_properties(IsItTrue PROPERTIES
        VS_DEBUGGER_WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    )
endif()

# Unit tests
enable_testing()
add_executable(is_it_true_tests
    tests/test_main.cpp
    tests/test_anomaly_engine.cpp
    tests/test_parsers.cpp
    tests/test_advanced_and_fingerprint.cpp
    tests/test_v1_complete.cpp
)
target_link_libraries(is_it_true_tests PRIVATE
    is_it_true_core
    doctest::doctest
)
if(MSVC)
    target_compile_options(is_it_true_tests PRIVATE /W4 /utf-8 /EHsc)
endif()

add_test(NAME IsItTrueUnitTests COMMAND is_it_true_tests)
