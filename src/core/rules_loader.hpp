#pragma once

#include <string>
#include <vector>

namespace isittrue {

struct ByovdRule {
    std::string name_lower;
    std::string description;
};

struct SignatureRules {
    bool loaded_from_file = false;
    std::string source_path;
    std::vector<ByovdRule> byovd_drivers;
    std::vector<std::string> spoofer_keywords;
};

class RulesLoader {
public:
    static SignatureRules Load(const std::string& custom_path = "");
    static SignatureRules ParseJsonString(const std::string& json_text);
};

} // namespace isittrue
