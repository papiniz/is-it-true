#pragma once

#include <string>

namespace isittrue {

struct DriverOpResult {
    bool ok = false;
    std::string message_en;
    std::string message_tr;
};

class DriverManager {
public:
    static bool IsLoaded();
    static std::string FindSysFilePath();
    static DriverOpResult LoadDiagnosticDriver();
    static DriverOpResult UnloadDiagnosticDriver();
};

} // namespace isittrue
