#pragma once

#include <string>

namespace isittrue {

enum class Language {
    EN,
    TR
};

inline const char* Tr(Language lang, const char* en, const char* tr) {
    return (lang == Language::TR) ? tr : en;
}

inline std::string TrStr(Language lang, const std::string& en, const std::string& tr) {
    return (lang == Language::TR) ? tr : en;
}

const char* LanguageCode(Language lang);
Language ParseLanguage(const std::string& str);

} // namespace isittrue
