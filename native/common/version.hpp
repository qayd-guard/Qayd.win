#pragma once

#include <sstream>
#include <string>
#include <tuple>

namespace qayd::version {

inline constexpr char kQaydVersion[] = "2.9.1";
inline constexpr wchar_t kQaydVersionW[] = L"2.9.1";
inline constexpr char kGitHubRepo[] = "qayd-guard/Qayd.win";
inline constexpr wchar_t kGitHubLatestApiPath[] = L"/repos/qayd-guard/Qayd.win/releases/latest";
inline constexpr char kAllowedDownloadPrefix[] = "https://github.com/qayd-guard/Qayd.win/releases/download/";

inline std::tuple<int, int, int> ParseSemVer(std::string v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t' || v.front() == 'v' || v.front() == 'V')) {
        v.erase(v.begin());
    }
    int major = 0, minor = 0, patch = 0;
    char dot1 = 0, dot2 = 0;
    std::istringstream iss(v);
    iss >> major;
    if (iss.peek() == '.') { iss >> dot1 >> minor; }
    if (iss.peek() == '.') { iss >> dot2 >> patch; }
    return { major, minor, patch };
}

// Returns +1 if a > b, -1 if a < b, 0 if equal.
inline int CompareVersions(const std::string& a, const std::string& b) {
    auto ta = ParseSemVer(a);
    auto tb = ParseSemVer(b);
    if (ta > tb) return 1;
    if (ta < tb) return -1;
    return 0;
}

} // namespace qayd::version
