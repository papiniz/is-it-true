#include "core/i18n.hpp"
#include <algorithm>
#include <cctype>

namespace isittrue {

const char* LanguageCode(Language lang) {
    return (lang == Language::TR) ? "tr" : "en";
}

Language ParseLanguage(const std::string& str) {
    std::string lower = str;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "tr" || lower == "turkish" || lower == "turkce") {
        return Language::TR;
    }
    return Language::EN;
}

} // namespace isittrue
